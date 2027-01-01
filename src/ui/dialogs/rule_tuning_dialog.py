"""Rule Tuning — every detection setting in ``thresholds.yaml`` in one tabbed dialog.

Tabs: Authentication · Execution & Sigma · Files & Persistence · Auto-Scan · Scoring · Raw YAML.
Values are checked as they change with the same validator the save uses
(``ConfigRulesLoader.preview_thresholds``). Save & Apply runs ``save_thresholds`` on the pool,
which writes the file atomically, adds one audit entry per change and emits ``thresholds_changed``,
so the engine, scoring, auto-scan and file watcher pick the values up without a restart.

``summary_rows`` is the read-only summary the Settings card shows.
"""
from __future__ import annotations

import copy
import getpass
import os
from typing import Any, Callable

from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox, QFileDialog, QFrame, QGridLayout, QHBoxLayout, QLineEdit, QPlainTextEdit, QPushButton,
    QScrollArea, QSizePolicy, QSpinBox, QTabWidget, QVBoxLayout, QWidget,
)

from src.core.config_loader import DEFAULT_THRESHOLDS, FIELD_LABELS, ConfigError, numeric_limits
from src.engines.scoring import LEVEL_BASE
from src.ui.dialogs.confirm_dialog import ConfirmDialog, ModalDialog
from src.ui.theme import PALETTE
from src.ui.widgets.common import button, clear_layout, label, set_prop, show_toast
from src.ui.widgets.icons import load_icon
from src.ui.workers import run_db

# Sections the dialog edits. Everything else in the file (app, scanner, offline_import, retention,
# pipeline, collectors) is only shown in the Raw YAML tab.
TUNING_SECTIONS = ("brute_force", "password_spraying", "valid_accounts", "encoded_command", "sigma",
                   "temp_drops", "persistence", "auto_scan", "scoring")


def _actor() -> str:
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover
        return "analyst"


def duration(seconds: int) -> str:
    """60 → '60 s', 600 → '10 min', 3600 → '1 h'."""
    s = int(seconds)
    if s >= 3600 and s % 3600 == 0:
        return f"{s // 3600} h"
    if s >= 120 and s % 60 == 0:
        return f"{s // 60} min"
    return f"{s} s"


def _n(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def summary_rows(th: dict[str, Any]) -> list[tuple[str, str]]:
    """The Active Thresholds card: (name, value) rows from a validated thresholds dict."""
    bf, ps, va = th.get("brute_force", {}), th.get("password_spraying", {}), th.get("valid_accounts", {})
    ec, td, pc = th.get("encoded_command", {}), th.get("temp_drops", {}), th.get("persistence", {})
    au, sc = th.get("auto_scan", {}), th.get("scoring", {})
    rows = [("Brute force", f"{bf.get('failed_logins')} fails / {duration(bf.get('window_seconds', 0))} · "
                            f"critical at {bf.get('critical_count')} · cooldown {duration(bf.get('cooldown_seconds', 0))}")]
    rows.append(("Spraying", f"{_n(ps.get('distinct_users', 0), 'user')} / {duration(ps.get('window_seconds', 0))}"
                 if ps.get("enabled") else "Off"))
    rows.append(("Valid accounts", f"{duration(va.get('sequence_window_seconds', 0))} after brute force · "
                                   f"{va.get('baseline_learning_hours')} h baseline" if va.get("enabled") else "Off"))
    rows.append(("Encoded PS", f"On · {_n(len(ec.get('critical_keywords', [])), 'critical keyword')}"
                 if ec.get("enabled") else "Off"))
    rows.append(("Sigma rules", "On" if th.get("sigma", {}).get("enabled") else "Off"))
    temp = _n(len(td.get("watch_paths", [])), "temp path") if td.get("enabled") else "temp drops off"
    startup = _n(len(pc.get("watch_paths", [])), "startup path") if pc.get("enabled") else "startup off"
    rows.append(("Watched", f"{temp} · {startup} · {_n(len(td.get('exclude_names', [])), 'exclusion')}"))
    rows.append(("Auto-scan", f"On · {_n(len(au.get('user_writable_paths', [])), 'folder')} · "
                              f"{au.get('max_scans_per_minute')} / min" if au.get("enabled") else "Off"))
    rows.append(("Scoring", f"+{sc.get('privileged_target')} privileged · +{sc.get('public_source_ip')} public IP · "
                            f"+{sc.get('attack_chain')} chain ({duration(sc.get('chain_window_seconds', 0))}) · "
                            f"+{sc.get('critical_keyword')} keyword"))
    return rows


# ---------------------------------------------------------------------------------- fields
class _Notifier(QObject):
    changed = Signal()


class Field:
    """One editable value: ``section.key`` ↔ a widget."""

    def __init__(self, section: str, key: str, widget: QWidget, tab: int) -> None:
        self.section, self.key, self.widget, self.tab = section, key, widget, tab
        self.notify = _Notifier()

    @property
    def path(self) -> str:
        return f"{self.section}.{self.key}"

    def get(self) -> Any:
        raise NotImplementedError

    def set(self, value: Any) -> None:
        raise NotImplementedError

    def mark(self, state: str) -> None:
        set_prop(self.widget, "state", state)


class IntField(Field):
    def __init__(self, section: str, key: str, tab: int) -> None:
        spin = QSpinBox()
        limits = numeric_limits(section, key)
        lo, hi = (int(limits[1]), int(limits[2])) if limits else (0, 1_000_000)
        spin.setRange(lo, hi)
        unit = FIELD_LABELS.get((section, key), ("", ""))[1]
        if unit:
            spin.setSuffix(f" {unit.strip()}")
        spin.setButtonSymbols(QSpinBox.ButtonSymbols.NoButtons)
        spin.setMinimumHeight(36)
        spin.setToolTip(f"{lo:,} – {hi:,}")
        super().__init__(section, key, spin, tab)
        spin.valueChanged.connect(lambda _v: self.notify.changed.emit())

    def get(self) -> int:
        return self.widget.value()

    def set(self, value: Any) -> None:
        self.widget.blockSignals(True)
        self.widget.setValue(int(value))
        self.widget.blockSignals(False)


class BoolField(Field):
    def __init__(self, section: str, key: str, text: str, tab: int) -> None:
        box = QCheckBox(text)
        box.setCursor(Qt.CursorShape.PointingHandCursor)
        super().__init__(section, key, box, tab)
        box.toggled.connect(lambda _v: self.notify.changed.emit())

    def get(self) -> bool:
        return self.widget.isChecked()

    def set(self, value: Any) -> None:
        self.widget.blockSignals(True)
        self.widget.setChecked(bool(value))
        self.widget.blockSignals(False)


class ListField(Field):
    """Editable list: one row per entry (× removes it), a text box + Add, and optionally Add Folder."""

    def __init__(self, section: str, key: str, tab: int, placeholder: str, ints: bool = False,
                 lower: bool = False, folders: bool = False, mono: bool = True) -> None:
        box = QFrame()
        box.setProperty("role", "list-box")
        super().__init__(section, key, box, tab)
        self.ints, self.lower, self.mono = ints, lower, mono
        self._values: list[Any] = []
        outer = QVBoxLayout(box)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        self.rows = QVBoxLayout()
        self.rows.setContentsMargins(0, 0, 0, 0)
        self.rows.setSpacing(0)
        outer.addLayout(self.rows)
        entry = QWidget()
        entry.setObjectName("PathRow")
        entry.setProperty("divided", True)
        el = QHBoxLayout(entry)
        el.setContentsMargins(8, 6, 8, 6)
        el.setSpacing(8)
        self.edit = QLineEdit()
        self.edit.setPlaceholderText(placeholder)
        self.edit.setProperty("role", "mono-field")
        self.edit.setMinimumHeight(32)
        self.edit.returnPressed.connect(self._add_typed)
        self.edit.textChanged.connect(lambda _t: self.note.hide())
        el.addWidget(self.edit, 1)
        add = QPushButton("Add")
        add.setProperty("variant", "link")
        add.setIcon(load_icon("plus", PALETTE["primary_light"]))
        add.setCursor(Qt.CursorShape.PointingHandCursor)
        add.clicked.connect(self._add_typed)
        el.addWidget(add)
        if folders:
            browse = QPushButton("Add Folder")
            browse.setProperty("variant", "link")
            browse.setIcon(load_icon("folder", PALETTE["primary_light"]))
            browse.setCursor(Qt.CursorShape.PointingHandCursor)
            browse.clicked.connect(self._browse)
            el.addWidget(browse)
        outer.addWidget(entry)
        self.note = label("", "warning-note")
        self.note.setContentsMargins(12, 0, 12, 8)
        self.note.hide()
        outer.addWidget(self.note)

    # values -------------------------------------------------------------------------------
    def get(self) -> list[Any]:
        return list(self._values)

    def set(self, value: Any) -> None:
        self._values = list(value or [])
        self._render()

    def add(self, text: str) -> bool:
        """Add one entry; False (with a note under the list) if it is empty, malformed or a duplicate."""
        text = text.strip()
        if not text:
            return False
        value: Any = text.lower() if self.lower else text
        if self.ints:
            try:
                value = int(text)
            except ValueError:
                return self._warn(f"'{text}' is not a whole number")
        if any(self._same(value, v) for v in self._values):
            return self._warn(f"'{text}' is already in the list")
        self._values.append(value)
        self._render()
        self.notify.changed.emit()
        return True

    def remove(self, value: Any) -> None:
        self._values = [v for v in self._values if v != value]
        self._render()
        self.notify.changed.emit()

    def _same(self, a: Any, b: Any) -> bool:
        if self.ints:
            return a == b
        return os.path.normcase(str(a)) == os.path.normcase(str(b))

    def _warn(self, text: str) -> bool:
        self.note.setText(text)
        self.note.show()
        return False

    def _add_typed(self) -> None:
        if self.add(self.edit.text()):
            self.edit.clear()

    def _browse(self) -> None:
        folder = QFileDialog.getExistingDirectory(self.widget, "Add Folder to Watch",
                                                  os.environ.get("TEMP", os.path.expanduser("~")))
        if folder:
            self.add(os.path.normpath(folder))

    def _render(self) -> None:
        clear_layout(self.rows)
        if not self._values:
            empty = label("Empty", "muted")
            empty.setContentsMargins(14, 10, 14, 10)
            self.rows.addWidget(empty)
        for i, v in enumerate(self._values):
            row = QWidget()
            row.setObjectName("PathRow")
            row.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
            if i:
                row.setProperty("divided", True)
            lay = QHBoxLayout(row)
            lay.setContentsMargins(14, 0, 8, 0)
            lay.setSpacing(10)
            text = label(str(v), "value-mono" if self.mono else "value-sm")
            text.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            text.setToolTip(os.path.expandvars(str(v)))
            lay.addWidget(text, 1)
            rm = QPushButton()
            rm.setProperty("variant", "icon")
            rm.setIcon(load_icon("x", PALETTE["text_soft"]))
            rm.setToolTip("Remove")
            rm.setCursor(Qt.CursorShape.PointingHandCursor)
            rm.clicked.connect(lambda _c=False, value=v: self.remove(value))
            lay.addWidget(rm)
            row.setFixedHeight(36)
            self.rows.addWidget(row)


# ---------------------------------------------------------------------------------- dialog
class _Section(QFrame):
    """Inset block: title (+ optional on/off switch) and a two-column grid of fields."""

    def __init__(self, title: str, hint: str = "") -> None:
        super().__init__()
        self.setProperty("role", "inset")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 16)
        lay.setSpacing(10)
        self.head = QHBoxLayout()
        self.head.addWidget(label(title.upper(), "section-label"))
        self.head.addStretch(1)
        lay.addLayout(self.head)
        if hint:
            lay.addWidget(label(hint, "muted", wrap=True))
        self.grid = QGridLayout()
        self.grid.setHorizontalSpacing(16)
        self.grid.setVerticalSpacing(6)
        self.grid.setColumnStretch(0, 1)
        self.grid.setColumnStretch(1, 1)
        lay.addLayout(self.grid)
        self._row = 0
        self._col = 0
        self.members: list[Field] = []
        self.switch: BoolField | None = None

    def add_switch(self, f: BoolField) -> None:
        self.switch = f
        self.head.addWidget(f.widget)

    def add(self, f: Field, title: str, hint: str = "", wide: bool = False) -> None:
        self.members.append(f)
        if wide and self._col:
            self._row, self._col = self._row + 2, 0
        cell = QVBoxLayout()
        cell.setSpacing(4)
        if title:
            cell.addWidget(label(title, "field-label"))
        cell.addWidget(f.widget)
        if hint:
            cell.addWidget(label(hint, "mono-muted", wrap=True))
        self.grid.addLayout(cell, self._row, self._col, 1, 2 if wide else 1, Qt.AlignmentFlag.AlignTop)
        if wide or self._col:
            self._row, self._col = self._row + 1, 0
        else:
            self._col = 1

    def sync_enabled(self) -> None:
        on = self.switch is None or self.switch.get()
        for f in self.members:
            f.widget.setEnabled(on)


class RuleTuningDialog(ModalDialog):
    """Edit all detection parameters; Save & Apply writes, audits and hot-reloads them."""

    TAB_NAMES = ("Authentication", "Execution & Sigma", "Files & Persistence", "Auto-Scan", "Scoring", "Raw YAML")

    def __init__(self, parent: QWidget | None, config: Any, on_saved: Callable[[dict[str, Any]], None] | None = None,
                 actor: str | None = None) -> None:
        super().__init__(parent, "Rule Tuning", "gauge", PALETTE["primary_light"], width=880)
        self.config = config
        self.on_saved = on_saved
        self.actor = actor or _actor()
        self.fields: dict[str, Field] = {}
        self.sections: list[_Section] = []
        self._saved = config.thresholds
        self._changes: list[str] = []
        self._error: ConfigError | None = None
        self._saving = False

        self.tabs = QTabWidget()
        self.tabs.setObjectName("SettingsTabs")
        self.tabs.setFixedHeight(560)
        self.body.setContentsMargins(20, 8, 20, 16)
        self.body.addWidget(self.tabs)
        self._build_auth(self._page(0))
        self._build_exec(self._page(1))
        self._build_files(self._page(2))
        self._build_autoscan(self._page(3))
        self._build_scoring(self._page(4))
        self._build_raw()

        self.reset_btn = button("Reset to Defaults", None, "refresh")
        self.reset_btn.setToolTip("Put every value in this dialog back to the built-in defaults (nothing is "
                                  "saved until Save & Apply)")
        self.reset_btn.clicked.connect(self.reset_to_defaults)
        self.footer.insertWidget(0, self.reset_btn)
        self.status = label("", "muted")
        self.status.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.footer.takeAt(1)                     # the frame's spacer: the status line takes the free width
        self.footer.insertWidget(1, self.status, 1)
        self.cancel_btn = self.add_footer_button(button("Cancel"))
        self.cancel_btn.clicked.connect(self.reject)
        self.save_btn = self.add_footer_button(button("Save & Apply", "primary", "save"))
        self.save_btn.clicked.connect(self.save)

        self._load(self._saved)
        for f in self.fields.values():
            f.notify.changed.connect(self._refresh)
        self._refresh()

    # ------------------------------------------------------------------ building
    def _page(self, index: int) -> QVBoxLayout:
        scroll = QScrollArea()
        scroll.setObjectName("CardScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        content = QWidget()
        content.setObjectName("ScrollContent")
        lay = QVBoxLayout(content)
        lay.setContentsMargins(0, 14, 8, 4)
        lay.setSpacing(14)
        scroll.setWidget(content)
        self.tabs.addTab(scroll, self.TAB_NAMES[index].replace("&", "&&"))
        return lay

    def _reg(self, f: Field) -> Field:
        self.fields[f.path] = f
        return f

    def _int(self, sec: _Section, tab: int, section: str, key: str, title: str, hint: str = "") -> None:
        sec.add(self._reg(IntField(section, key, tab)), title, hint)

    def _list(self, sec: _Section, tab: int, section: str, key: str, title: str, placeholder: str,
              hint: str = "", **kw: Any) -> None:
        sec.add(self._reg(ListField(section, key, tab, placeholder, **kw)), title, hint, wide=True)

    def _section(self, lay: QVBoxLayout, title: str, hint: str = "", switch: tuple[str, str] | None = None,
                 tab: int = 0) -> _Section:
        sec = _Section(title, hint)
        if switch:
            sw = self._reg(BoolField(switch[0], switch[1], "Enabled", tab))
            sec.add_switch(sw)   # type: ignore[arg-type]
            sw.notify.changed.connect(sec.sync_enabled)
        self.sections.append(sec)
        lay.addWidget(sec)
        return sec

    def _build_auth(self, lay: QVBoxLayout) -> None:
        t = 0
        s = self._section(lay, "Brute Force", "Failed logins from one host / source IP / user within the window "
                                              "raise an alert; reaching 'critical at' raises it to Critical.", tab=t)
        self._int(s, t, "brute_force", "failed_logins", "Failed logins")
        self._int(s, t, "brute_force", "window_seconds", "Time window")
        self._int(s, t, "brute_force", "critical_count", "Critical at", "Must be at least the failed logins")
        self._int(s, t, "brute_force", "cooldown_seconds", "Cooldown", "Quiet time before the same key alerts again")
        self._list(s, t, "brute_force", "windows_event_ids", "Windows event IDs", "Event ID, e.g. 4625", ints=True)
        self._list(s, t, "brute_force", "linux_patterns", "Linux log patterns", "Text in a failed-login line",
                   mono=False)
        s = self._section(lay, "Password Spraying", "One source failing for many different usernames.",
                          ("password_spraying", "enabled"), t)
        self._int(s, t, "password_spraying", "distinct_users", "Distinct usernames")
        self._int(s, t, "password_spraying", "window_seconds", "Time window")
        self._int(s, t, "password_spraying", "cooldown_seconds", "Cooldown")
        s = self._section(lay, "Valid Accounts", "A successful logon soon after a brute-force or spraying alert, "
                                                 "and privileged remote logons from a source not seen before.",
                          ("valid_accounts", "enabled"), t)
        self._int(s, t, "valid_accounts", "sequence_window_seconds", "Logon within")
        self._int(s, t, "valid_accounts", "baseline_learning_hours", "Baseline learning",
                  "Per host, learn normal sources before alerting")
        lay.addStretch(1)

    def _build_exec(self, lay: QVBoxLayout) -> None:
        t = 1
        s = self._section(lay, "Encoded PowerShell", "PowerShell started with -EncodedCommand. A decoded script "
                                                     "containing a critical keyword is raised to Critical.",
                          ("encoded_command", "enabled"), t)
        self._int(s, t, "encoded_command", "min_b64_length", "Minimum Base64 length")
        self._list(s, t, "encoded_command", "critical_keywords", "Critical keywords", "e.g. DownloadString")
        s = self._section(lay, "Sigma Rules", "Turns every loaded Sigma rule and correlation on or off. Single "
                                              "rules are switched in the Rule Inspector.", ("sigma", "enabled"), t)
        lay.addStretch(1)

    def _build_files(self, lay: QVBoxLayout) -> None:
        t = 2
        s = self._section(lay, "Temp & Download Drops", "Risky files created in these folders raise an alert. "
                                                        "Wildcards (*) and %VARIABLES% are allowed.",
                          ("temp_drops", "enabled"), t)
        s.add(self._reg(BoolField("temp_drops", "auto_scan", "Scan dropped files with the file scanner", t)),
              "Scanning", wide=True)
        self._list(s, t, "temp_drops", "watch_paths", "Watch paths", r"Folder or pattern, e.g. C:\Users\*\Downloads",
                   folders=True)
        self._list(s, t, "temp_drops", "risky_extensions", "Risky extensions", "e.g. .exe", lower=True,
                   hint="Each must start with a dot")
        self._list(s, t, "temp_drops", "exclude_names", "Excluded file names", "Name or wildcard, e.g. setup_*.tmp",
                   hint="Known-benign names that never alert")
        s = self._section(lay, "Startup Folders (Persistence)", "Any new file in these folders is reported, not only "
                                                                "risky extensions.", ("persistence", "enabled"), t)
        self._list(s, t, "persistence", "watch_paths", "Watch paths", "Startup folder path", folders=True)
        lay.addStretch(1)

    def _build_autoscan(self, lay: QVBoxLayout) -> None:
        t = 3
        s = self._section(lay, "Scan on Suspicious Execution", "The isolated scanner reads the file (it never runs "
                                                               "it).", ("auto_scan", "enabled"), t)
        for key, text in (("on_rule_alerts", "Any alert whose event names a local file"),
                          ("on_user_writable_exec", "Programs started from the user-writable folders below"),
                          ("removable_drives", "Files on USB sticks and other removable drives")):
            s.add(self._reg(BoolField("auto_scan", key, text, t)), "", wide=True)
        self._list(s, t, "auto_scan", "user_writable_paths", "User-writable paths", r"Pattern, e.g. C:\Users\Public\*")
        self._int(s, t, "auto_scan", "dedup_seconds", "Reuse a scan of the same file for",
                  "0 scans every time")
        self._int(s, t, "auto_scan", "max_scans_per_minute", "Scans per minute (max)",
                  "Extra requests are counted and noted on the alert")
        lay.addStretch(1)

    def _build_scoring(self, lay: QVBoxLayout) -> None:
        t = 4
        base = " · ".join(f"{k} {v}" for k, v in LEVEL_BASE.items() if k != "informational")
        s = self._section(lay, "Severity Score", f"Score = rule level ({base}) plus the bonuses below, at most 100.",
                          tab=t)
        self._int(s, t, "scoring", "privileged_target", "Privileged target account")
        self._int(s, t, "scoring", "public_source_ip", "Public source IP")
        self._int(s, t, "scoring", "attack_chain", "Attack chain", "Host has alerts in 2+ other ATT&CK tactics")
        self._int(s, t, "scoring", "chain_window_seconds", "Attack chain window")
        self._int(s, t, "scoring", "critical_keyword", "Critical keyword")
        s.grid.addWidget(QWidget(), s._row, 1)
        s._row, s._col = s._row + 1, 0
        self._list(s, t, "scoring", "privileged_users", "Privileged users", "Account or group name", lower=True,
                   mono=False, hint="Matched without case")
        self.example = label("", "mono-muted", wrap=True)
        s.layout().addWidget(self.example)
        lay.addStretch(1)

    def _build_raw(self) -> None:
        lay = self._page(5)
        self.raw_note = label("", "muted", wrap=True)
        lay.addWidget(self.raw_note)
        self.raw = QPlainTextEdit()
        self.raw.setReadOnly(True)
        self.raw.setProperty("role", "code")
        self.raw.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        lay.addWidget(self.raw, 1)

    # ------------------------------------------------------------------ state
    def _load(self, th: dict[str, Any]) -> None:
        for f in self.fields.values():
            f.set(th.get(f.section, {}).get(f.key))
        for s in self.sections:
            s.sync_enabled()

    def pending(self) -> dict[str, Any]:
        """The tuning sections as they would be saved (saved values overlaid with the fields)."""
        out = {sec: copy.deepcopy(self._saved.get(sec, {})) for sec in TUNING_SECTIONS}
        for f in self.fields.values():
            out[f.section][f.key] = f.get()
        return out

    def is_dirty(self) -> bool:
        return bool(self._changes)

    def _refresh(self, *_: Any) -> None:
        pending = self.pending()
        self._error = None
        try:
            _merged, text, self._changes = self.config.preview_thresholds(pending)
        except ConfigError as exc:
            self._error = exc
            self._changes = ["(invalid)"]
            text = None
        changed_paths = {f.path for f in self.fields.values()
                         if f.get() != self._saved.get(f.section, {}).get(f.key)}
        for path, f in self.fields.items():
            if self._error is not None and self._error.field_path == path:
                f.mark("invalid")
            else:
                f.mark("dirty" if path in changed_paths else "")
        dirty_tabs = {self.fields[p].tab for p in changed_paths}
        for i, name in enumerate(self.TAB_NAMES[:-1]):
            self.tabs.setTabText(i, (name + ("  •" if i in dirty_tabs else "")).replace("&", "&&"))
        n = len(changed_paths)
        if self._error is not None:
            lbl = FIELD_LABELS.get(tuple(self._error.field_path.split(".", 1)), (self._error.field_path, ""))[0]
            self.status.setText(f"{lbl}: {self._error.message}")
            self.status.setToolTip(self.status.text())
            set_prop(self.status, "role", "error-text")
        elif n:
            self.status.setToolTip("\n".join(self._changes))
            self.status.setText(f"{_n(n, 'unsaved change')} · applies live, no restart")
            set_prop(self.status, "role", "warning-text")
        else:
            self.status.setToolTip("")
            self.status.setText("No changes")
            set_prop(self.status, "role", "muted")
        self.save_btn.setEnabled(n > 0 and self._error is None and not self._saving)
        if text is not None:
            self.raw.setPlainText(text)
            self.raw_note.setText(
                (f"{_n(n, 'unsaved change')} shown. " if n else "No unsaved changes. ")
                + "This is exactly what Save & Apply writes to thresholds.yaml.")
        else:
            self.raw_note.setText("Fix the highlighted value to see the file that would be written.")
        self._update_example()

    def _update_example(self) -> None:
        f = self.fields
        ip, chain = f["scoring.public_source_ip"].get(), f["scoring.attack_chain"].get()
        total = LEVEL_BASE["high"] + ip + chain
        self.example.setText(f"Example: high rule {LEVEL_BASE['high']} + public IP {ip} + attack chain {chain} "
                             f"= {min(100, total)}" + (f" (capped from {total})" if total > 100 else ""))

    def reset_to_defaults(self) -> None:
        self._load(DEFAULT_THRESHOLDS)
        self._refresh()

    # ------------------------------------------------------------------ save / close
    def save(self) -> None:
        if self._error is not None:
            f = self.fields.get(self._error.field_path)
            if f is not None:
                self.tabs.setCurrentIndex(f.tab)
                f.widget.setFocus()
            return
        if not self.is_dirty() or self._saving:
            return
        self._saving = True
        self.save_btn.setEnabled(False)
        count = len(self._changes)

        def done(applied: dict[str, Any]) -> None:
            self._saving = False
            self._saved = applied
            self._changes = []
            parent = self.parentWidget() or self
            show_toast(parent, f"Rule tuning applied live ({_n(count, 'change')}) — no restart needed.", "success")
            if callable(self.on_saved):
                self.on_saved(applied)
            super(RuleTuningDialog, self).accept()

        def failed(msg: str) -> None:
            self._saving = False
            first = msg.splitlines()[0] if msg else "unknown error"
            if first.startswith("ConfigError: "):
                first = first[len("ConfigError: "):]
            path = first.split(":", 1)[0].strip()
            if path in self.fields:
                self._error = ConfigError(path, first.split(":", 1)[1].strip())
                self.fields[path].mark("invalid")
                self.tabs.setCurrentIndex(self.fields[path].tab)
            self.status.setText("Not saved: " + first)
            set_prop(self.status, "role", "error-text")
            self.save_btn.setEnabled(True)

        run_db(self.config.save_thresholds, self.pending(), self.actor, on_result=done, on_error=failed, owner=self)

    def reject(self) -> None:
        if self._saving:
            return
        if self.is_dirty() and not ConfirmDialog.ask(
                self, "Discard Changes?", "You changed rule tuning values without saving. Close and discard them?",
                "Discard", icon="alert-triangle", icon_color=PALETTE["warning"], variant="danger",
                cancel_text="Keep Editing"):
            return
        super().reject()
