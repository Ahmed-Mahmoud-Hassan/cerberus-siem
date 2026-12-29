"""Screen 6 — System Settings & Detection Rules (states 6A–6E, plan §8.2, UI_SPEC Screen 5).

Every write (thresholds, imports, reloads, cleanup) runs on the pool through
``ConfigRulesLoader`` / ``RetentionManager`` and is audited; the cards follow the
EventBus (rules_reloaded, thresholds_changed, db_stats, audit_appended, cleanup_done).
"""
from __future__ import annotations

import copy
import getpass
import logging
import os
import sys
import time
from typing import Any

from PySide6.QtCore import QSize, Qt, QTimer, Slot
from PySide6.QtWidgets import (
    QFileDialog, QFrame, QGridLayout, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QProgressBar, QPushButton,
    QScrollArea, QSizePolicy, QSpinBox, QVBoxLayout, QWidget,
)

from src.core import paths
from src.core.config_loader import ConfigError
from src.core.event_bus import bus
from src.engines.retention import RetentionManager
from src.ui.dialogs.confirm_dialog import ConfirmDialog, ModalDialog
from src.ui.dialogs.signature_inspector_dialog import SignatureInspectorDialog
from src.ui.theme import PALETTE
from src.ui.widgets.common import (
    Banner, Card, Divider, PageHeader, button, clear_layout, label, set_prop, show_toast,
)
from src.ui.widgets.icons import load_icon, load_pixmap
from src.ui.workers import run_db

log = logging.getLogger(__name__)


def _actor() -> str:
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover
        return "analyst"


def config_dir_world_writable() -> str | None:
    """US-SEC-02 best-effort check: does a broad group (Users / Everyone / Authenticated Users) have
    write access to config/? Returns a description or None. Windows only; never raises."""
    if sys.platform != "win32":
        return None
    try:
        import ntsecuritycon as con
        import win32security
        sd = win32security.GetFileSecurity(str(paths.CONFIG_DIR), win32security.DACL_SECURITY_INFORMATION)
        dacl = sd.GetSecurityDescriptorDacl()
        broad = {"S-1-1-0": "Everyone", "S-1-5-11": "Authenticated Users", "S-1-5-32-545": "Users"}
        write_mask = con.FILE_GENERIC_WRITE | con.FILE_WRITE_DATA | con.FILE_APPEND_DATA
        hits = []
        for i in range(dacl.GetAceCount()):
            (ace_type, _flags), mask, sid = dacl.GetAce(i)
            if ace_type == win32security.ACCESS_ALLOWED_ACE_TYPE and mask & write_mask:
                name = broad.get(win32security.ConvertSidToStringSid(sid))
                if name and name not in hits:
                    hits.append(name)
        return ", ".join(hits) or None
    except Exception:
        log.debug("config ACL check failed", exc_info=True)
        return None


# ---------------------------------------------------------------------------------- small pieces
class StateBadge(QLabel):
    """'Live Config' (blue) / 'Unsaved Changes' (amber) / 'Validated' (green) / 'Validation Failed' (red)."""

    def __init__(self, text: str, state: str, parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.setProperty("role", "state-badge")
        self.set(text, state)

    def set(self, text: str, state: str) -> None:
        self.setText(text)
        set_prop(self, "state", state)


class StatTile(QPushButton):
    def __init__(self, title: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("StatTile")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 10, 14, 10)
        lay.setSpacing(4)
        t = label(title, "section-label")
        self._title = t
        self.value = label("…", "tile-value")
        for w in (t, self.value):
            w.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            lay.addWidget(w)
        self.setMinimumHeight(66)
        self.setToolTip("Inspect the loaded signatures")

    def set_value(self, text: str) -> None:
        self.value.setText(text)
        self.setMinimumWidth(max(self._title.sizeHint().width(), self.value.sizeHint().width()) + 34)


class LeaveDialog(ModalDialog):
    SAVE, DISCARD = 2, 3

    def __init__(self, parent: QWidget | None) -> None:
        super().__init__(parent, "Unsaved Threshold Changes", "alert-triangle", PALETTE["warning"], width=480)
        msg = label("You changed detection thresholds without saving. Save and apply them now, or discard the "
                    "changes?", wrap=True)
        msg.setObjectName("ModalBody")
        self.body.addWidget(msg)
        cancel = self.add_footer_button(button("Cancel"))
        cancel.clicked.connect(self.reject)
        discard = self.add_footer_button(button("Discard"))
        discard.clicked.connect(lambda: self.done(self.DISCARD))
        save = self.add_footer_button(button("Save & Apply", "primary", "save"))
        save.setDefault(True)
        save.clicked.connect(lambda: self.done(self.SAVE))


# ---------------------------------------------------------------------------------- view
def _wrap_label(lbl: QLabel) -> QLabel:
    lbl.setWordWrap(True)
    return lbl


class SettingsView(QWidget):
    def __init__(self, ctx: Any, retention: RetentionManager, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Page")
        self.ctx = ctx
        self.db = ctx.db
        self.config = ctx.config
        self.retention = retention
        self._saved: dict[str, Any] = {}         # last applied snapshot (dirty-state reference)
        self._paths: list[str] = []
        self._import_failed = False
        self._summary: dict[str, Any] = {}

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        content = QWidget()
        content.setObjectName("ScrollContent")
        root = QVBoxLayout(content)
        root.setContentsMargins(24, 22, 24, 20)
        root.setSpacing(16)
        scroll.setWidget(content)
        outer.addWidget(scroll)

        header = PageHeader("System Settings & Detection Rules")
        self.reload_btn = button("Reload Active Rules", None, "refresh")
        self.reload_btn.clicked.connect(self._reload_rules)
        header.add_right(self.reload_btn)
        root.addWidget(header)

        grid = QGridLayout()
        grid.setHorizontalSpacing(18)
        grid.setVerticalSpacing(18)
        grid.addWidget(self._build_thresholds(), 0, 0)
        grid.addWidget(self._build_rules(), 0, 1)
        grid.addWidget(self._build_storage(), 1, 0)
        grid.addWidget(self._build_audit(), 1, 1)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        root.addLayout(grid)
        root.addStretch(1)

        self._chain_timer = QTimer(self, singleShot=True, interval=800, timeout=self._verify_chain)
        b = bus()
        b.rules_reloaded.connect(self._on_rules_summary)
        b.thresholds_changed.connect(self._on_thresholds_changed)
        b.db_stats.connect(self._on_db_stats)
        b.audit_appended.connect(self._on_audit)
        b.cleanup_done.connect(self._on_cleanup_done)

    # ------------------------------------------------------------------ cards
    def _build_thresholds(self) -> Card:
        card = Card("Detection Thresholds", padding=20)
        self.th_badge = StateBadge("Live Config", "live")
        card.add_header_widget(self.th_badge)
        fields = QGridLayout()
        fields.setHorizontalSpacing(16)
        fields.setVerticalSpacing(8)
        self.spin_logins = QSpinBox()
        self.spin_logins.setRange(1, 100)
        self.spin_window = QSpinBox()
        self.spin_window.setRange(10, 3600)
        for col, (title, spin) in enumerate((("Brute-Force Failed Logins", self.spin_logins),
                                             ("Time Window (Seconds)", self.spin_window))):
            spin.setMinimumHeight(38)
            spin.setButtonSymbols(QSpinBox.ButtonSymbols.NoButtons)
            spin.valueChanged.connect(self._update_dirty)
            fields.addWidget(label(title, "field-label"), 0, col)
            fields.addWidget(spin, 1, col)
            fields.setColumnStretch(col, 1)
        self.spin_logins.setToolTip("Failed logins from one host / source IP / user that trigger an alert")
        self.spin_window.setToolTip("Sliding window the failures must fall within")
        card.body.addLayout(fields)

        row = QHBoxLayout()
        row.addWidget(label("TEMP FOLDER WATCH PATHS", "section-label"))
        row.addStretch(1)
        add = QPushButton("Add Folder")
        add.setProperty("variant", "link")
        add.setIcon(load_icon("plus", PALETTE["primary_light"]))
        add.setCursor(Qt.CursorShape.PointingHandCursor)
        add.clicked.connect(self._add_folder)
        row.addWidget(add)
        card.body.addLayout(row)
        self.paths_box = QFrame()
        self.paths_box.setProperty("role", "list-box")
        self.paths_layout = QVBoxLayout(self.paths_box)
        self.paths_layout.setContentsMargins(0, 0, 0, 0)
        self.paths_layout.setSpacing(0)
        card.body.addWidget(self.paths_box)

        self.acl_note = label("", "warning-note", wrap=True)
        self.acl_note.hide()
        card.body.addWidget(self.acl_note)
        card.body.addWidget(Divider())
        foot = QHBoxLayout()
        self.th_hint = label("Applies immediately without restart", "muted")
        foot.addWidget(self.th_hint, 1)
        self.save_btn = button("Save & Apply Thresholds", "primary", "save")
        self.save_btn.clicked.connect(self.save_thresholds)
        foot.addWidget(self.save_btn)
        card.body.addLayout(foot)
        card.body.addStretch(1)
        return card

    def _build_rules(self) -> Card:
        card = Card("YARA Rules & Hash Lists", padding=20)
        self.rules_badge = StateBadge("Validated", "valid")
        card.add_header_widget(self.rules_badge)
        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self.tile_rules = StatTile("LOADED YARA RULES")
        self.tile_hashes = StatTile("MALICIOUS HASHES")
        for t in (self.tile_rules, self.tile_hashes):
            t.clicked.connect(self._open_inspector)
            tiles.addWidget(t)
        tiles.addStretch(1)
        card.body.addLayout(tiles)
        self.coverage_label = _wrap_label(label("Detections: checking telemetry…", "muted"))
        card.body.addWidget(self.coverage_label)
        btns = QHBoxLayout()
        btns.setSpacing(12)
        self.import_yar_btn = button("Import .yar Rule File", None, "plus")
        self.import_yar_btn.clicked.connect(self._import_yar)
        self.import_hash_btn = button("Import SHA-256 Hash List", None, "plus")
        self.import_hash_btn.clicked.connect(self._import_hashes)
        btns.addWidget(self.import_yar_btn)
        btns.addWidget(self.import_hash_btn)
        btns.addStretch(1)
        card.body.addLayout(btns)
        card.body.addStretch(1)
        self.banner = Banner()
        card.body.addWidget(self.banner)
        return card

    def _build_storage(self) -> Card:
        card = Card("Log Storage & Retention", padding=20)
        card.add_header_widget(label(paths.DB_PATH.name, "mono-muted"))
        row = QHBoxLayout()
        self.usage_label = label("DB Usage: … rows", "value")
        row.addWidget(self.usage_label, 1)
        self.usage_pct = label("", "pct")
        row.addWidget(self.usage_pct)
        card.body.addLayout(row)
        self.usage_bar = QProgressBar()
        self.usage_bar.setRange(0, 1000)
        self.usage_bar.setTextVisible(False)
        self.usage_bar.setFixedHeight(8)
        card.body.addWidget(self.usage_bar)
        trig = QFrame()
        trig.setProperty("role", "inset")
        tl = QHBoxLayout(trig)
        tl.setContentsMargins(12, 12, 12, 12)
        tl.addWidget(label("Auto-Cleanup Trigger", "muted"))
        tl.addStretch(1)
        self.trigger_value = label("", "mono")
        tl.addWidget(self.trigger_value)
        self.trigger_box = trig
        card.body.addWidget(trig)
        card.body.addWidget(Divider())
        foot = QHBoxLayout()
        foot.addWidget(label("Purges oldest INFO logs first", "muted"), 1)
        self.cleanup_btn = button("Run Manual Cleanup Now", None, "broom")
        self.cleanup_btn.clicked.connect(self._manual_cleanup)
        foot.addWidget(self.cleanup_btn)
        card.body.addLayout(foot)
        card.body.addStretch(1)          # keep content top-aligned when the grid row is taller
        return card

    def _build_audit(self) -> Card:
        card = Card("Internal Admin Audit Log", padding=20)
        card.add_header_widget(label("Read-Only", "muted-strong"))
        self.audit_list = QListWidget()
        self.audit_list.setObjectName("AuditList")
        self.audit_list.setSelectionMode(QListWidget.SelectionMode.NoSelection)
        self.audit_list.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.audit_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.audit_list.setMinimumHeight(180)
        card.body.addWidget(self.audit_list, 1)
        foot = QHBoxLayout()
        self.chain_chip = label("Verifying hash chain…", "chain-chip")
        foot.addWidget(self.chain_chip)
        foot.addStretch(1)
        self.audit_count = label("", "mono-muted")
        foot.addWidget(self.audit_count)
        card.body.addLayout(foot)
        return card

    # ------------------------------------------------------------------ activation
    def on_activated(self) -> None:
        if not self.is_dirty():
            self._load_thresholds(self.config.thresholds)
        run_db(self.config.summary, on_result=self._on_rules_summary, owner=self)
        run_db(self._coverage_snapshot, on_result=self._on_coverage, owner=self)
        run_db(self.db.list_audit, 200, on_result=self._fill_audit, owner=self)
        run_db(self._storage_snapshot, on_result=self._on_storage, owner=self)
        run_db(config_dir_world_writable, on_result=self._on_acl, owner=self)
        self._verify_chain()

    def _coverage_snapshot(self) -> dict[str, Any]:
        """Worker thread: which detections can see data on this machine (telemetry flags)."""
        from src.engines import telemetry
        engine = self.ctx.extras.get("detection_engine")
        if engine is None:
            from src.engines.detection_engine import DetectionEngine
            engine = DetectionEngine(self.config.thresholds)
        rules = engine.active_rules()
        summary = telemetry.coverage_summary(rules, telemetry.detect_flags(self.config.thresholds))
        summary["blind_rules"] = [
            f"{r['name']} — needs " + ", ".join(telemetry.describe_requirement(m) for m in
                                              telemetry.missing_requirements(r.get("requires", []), summary["flags"]))
            for r in rules if r.get("enabled", True)
            and telemetry.missing_requirements(r.get("requires", []), summary["flags"])]
        summary["sigma_errors"] = list(getattr(engine, "sigma_errors", []))
        return summary

    def _on_coverage(self, summary: dict[str, Any]) -> None:
        from src.engines.telemetry import coverage_text
        self.coverage_label.setText(coverage_text(summary))
        tip = summary.get("blind_rules") or []
        errs = summary.get("sigma_errors") or []
        lines = (["Blind detections:", *tip] if tip else ["Every detection has the data it needs."]) + \
            (["", "Rejected Sigma rules:", *errs] if errs else [])
        self.coverage_label.setToolTip("\n".join(lines))

    def _storage_snapshot(self) -> tuple[int, int, float]:
        import psutil
        cap = int(self.config.thresholds["app"]["db_row_cap"])
        return self.db.count_logs(), cap, float(psutil.disk_usage(str(self.db.path.parent)).percent)

    def _on_storage(self, snap: tuple[int, int, float]) -> None:
        self._on_db_stats(*snap)

    # ------------------------------------------------------------------ thresholds (6A / 6B)
    def _current_values(self) -> dict[str, Any]:
        return {"failed_logins": self.spin_logins.value(), "window_seconds": self.spin_window.value(),
                "watch_paths": list(self._paths)}

    def _load_thresholds(self, th: dict[str, Any]) -> None:
        bf, td = th.get("brute_force", {}), th.get("temp_drops", {})
        self._saved = {"failed_logins": int(bf.get("failed_logins", 5)), "window_seconds": int(bf.get("window_seconds", 60)),
                       "watch_paths": list(td.get("watch_paths", []))}
        for spin, key in ((self.spin_logins, "failed_logins"), (self.spin_window, "window_seconds")):
            spin.blockSignals(True)
            spin.setValue(self._saved[key])
            spin.blockSignals(False)
        self._paths = list(self._saved["watch_paths"])
        self._render_paths()
        self._update_dirty()
        trig = int(th.get("retention", {}).get("disk_cleanup_percent", 80))
        self.trigger_value.setText(f"{trig}% Disk Capacity")

    def is_dirty(self) -> bool:
        return bool(self._saved) and self._current_values() != self._saved

    def _update_dirty(self, *_: Any) -> None:
        dirty = self.is_dirty()
        for spin, key in ((self.spin_logins, "failed_logins"), (self.spin_window, "window_seconds")):
            set_prop(spin, "state", "dirty" if self._saved and spin.value() != self._saved.get(key) else "")
        set_prop(self.paths_box, "state", "dirty" if self._saved and self._paths != self._saved.get("watch_paths")
                 else "")
        self.th_badge.set("Unsaved Changes" if dirty else "Live Config", "dirty" if dirty else "live")
        self.th_hint.setText("Pending changes — click Save to apply without restart" if dirty
                             else "Applies immediately without restart")
        set_prop(self.th_hint, "role", "warning-text" if dirty else "muted")
        set_prop(self.save_btn, "state", "attention" if dirty else "")

    def _render_paths(self) -> None:
        clear_layout(self.paths_layout)
        if not self._paths:
            empty = label("No watch folders — temp-drop detection is idle", "muted")
            empty.setContentsMargins(14, 12, 14, 12)
            self.paths_layout.addWidget(empty)
        for i, p in enumerate(self._paths):
            row = QWidget()
            row.setObjectName("PathRow")
            row.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
            if i:
                row.setProperty("divided", True)
            lay = QHBoxLayout(row)
            lay.setContentsMargins(14, 0, 8, 0)
            lay.setSpacing(10)
            ic = QLabel()
            ic.setPixmap(load_pixmap("folder", PALETTE["primary_light"], 16))
            lay.addWidget(ic)
            text = label(p, "value-mono")
            text.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            text.setToolTip(os.path.expandvars(p))
            lay.addWidget(text, 1)
            rm = QPushButton()
            rm.setProperty("variant", "icon")
            rm.setIcon(load_icon("x", PALETTE["text_soft"]))
            rm.setToolTip("Stop watching this folder")
            rm.setCursor(Qt.CursorShape.PointingHandCursor)
            rm.clicked.connect(lambda _c=False, path=p: self._remove_path(path))
            lay.addWidget(rm)
            row.setFixedHeight(42)
            self.paths_layout.addWidget(row)

    def _add_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Add Temp / Download Folder to Watch",
                                                  os.environ.get("TEMP", os.path.expanduser("~")))
        if not folder:
            return
        folder = os.path.normpath(folder)
        if any(os.path.normcase(os.path.expandvars(p)) == os.path.normcase(folder) for p in self._paths):
            show_toast(self, f"{folder} is already watched.", "info")
            return
        self._paths.append(folder)
        self._render_paths()
        self._update_dirty()

    def _remove_path(self, path: str) -> None:
        self._paths = [p for p in self._paths if p != path]
        self._render_paths()
        self._update_dirty()

    @Slot()
    def save_thresholds(self, on_done: Any = None) -> None:
        values = self._current_values()
        new = copy.deepcopy(self.config.thresholds)
        new["brute_force"]["failed_logins"] = values["failed_logins"]
        new["brute_force"]["window_seconds"] = values["window_seconds"]
        new["temp_drops"]["watch_paths"] = values["watch_paths"]
        bumped = ""
        if new["brute_force"]["critical_count"] < values["failed_logins"]:   # keep critical ≥ alert threshold
            new["brute_force"]["critical_count"] = values["failed_logins"]
            bumped = f" (critical escalation raised to {values['failed_logins']})"
        self.save_btn.setEnabled(False)

        def done(applied: dict[str, Any]) -> None:
            self.save_btn.setEnabled(True)
            self._load_thresholds(applied)
            show_toast(self, f"Thresholds applied live — no restart needed{bumped}.", "success")
            if callable(on_done):
                on_done()

        def failed(msg: str) -> None:
            self.save_btn.setEnabled(True)
            show_toast(self, "Thresholds not saved: " + msg.splitlines()[0], "error", 6000)

        run_db(self.config.save_thresholds, new, _actor(), on_result=done, on_error=failed, owner=self)

    @Slot(object)
    def _on_thresholds_changed(self, th: dict[str, Any]) -> None:
        if not self.is_dirty():
            self._load_thresholds(th)

    def confirm_leave(self) -> bool:
        """MainWindow asks before navigating away (plan §8.2: Save / Discard / Cancel)."""
        if not self.is_dirty():
            return True
        code = LeaveDialog(self).exec()
        if code == LeaveDialog.SAVE:
            self.save_thresholds()
            return True
        if code == LeaveDialog.DISCARD:
            self._load_thresholds(self.config.thresholds)
            return True
        return False

    # ------------------------------------------------------------------ YARA & hashes (6C / 6D)
    @Slot(object)
    def _on_rules_summary(self, summary: dict[str, Any]) -> None:
        self._summary = {**self._summary, **summary}
        n_rules = int(self._summary.get("yara_rules") or 0)
        n_hash = int(self._summary.get("hash_count") or 0)
        self.tile_rules.set_value(f"{n_rules:,} Active")
        self.tile_hashes.set_value(f"{n_hash:,} SHA-256")
        invalid = self._summary.get("invalid_files") or []
        failed = self._import_failed or bool(invalid)
        self.rules_badge.set("Validation Failed" if failed else "Validated", "invalid" if failed else "valid")
        self.rules_badge.setToolTip("Invalid rule files skipped: " + ", ".join(invalid) if invalid else "")

    def _import_yar(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Import YARA Rule File", os.path.expanduser("~"),
                                              "YARA rules (*.yar *.yara)")
        if not path:
            return
        self.import_yar_btn.setEnabled(False)

        def work() -> tuple[Any, dict[str, Any]]:
            return self.config.import_yara_file(path, _actor()), self.config.summary()

        def done(result: tuple[Any, dict[str, Any]]) -> None:
            res, summary = result
            self.import_yar_btn.setEnabled(True)
            self._import_failed = not res.ok
            if res.ok:
                self.banner.show_message("valid", f"Status: {res.banner_text()} — {res.rule_count} rule(s) added, "
                                                  f"{summary.get('yara_rules', 0)} active")
            else:
                self.banner.show_message("invalid", f"Error: {res.banner_text()} — import aborted "
                                                    f"({summary.get('yara_rules', 0)} active rules unchanged)")
                self.banner.setToolTip(res.error or "")
            self._on_rules_summary(summary)

        run_db(work, on_result=done, owner=self,
               on_error=lambda m: (self.import_yar_btn.setEnabled(True),
                                   self.banner.show_message("invalid", "Error: " + m.splitlines()[0])))

    def _import_hashes(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Import SHA-256 Hash List", os.path.expanduser("~"),
                                              "Hash lists (*.txt *.csv *.sha256 *.lst);;All files (*)")
        if not path:
            return
        self.import_hash_btn.setEnabled(False)

        def work() -> tuple[tuple[int, int], dict[str, Any]]:
            return self.config.import_hash_list(path, _actor()), self.config.summary()

        def done(result: tuple[tuple[int, int], dict[str, Any]]) -> None:
            (added, skipped), summary = result
            self.import_hash_btn.setEnabled(True)
            self.banner.show_message("valid" if added or not skipped else "warning",
                                     f"Status: Imported {added:,} SHA-256 hashes from {os.path.basename(path)} "
                                     f"({skipped:,} invalid lines skipped)")
            self._on_rules_summary(summary)

        run_db(work, on_result=done, owner=self,
               on_error=lambda m: (self.import_hash_btn.setEnabled(True),
                                   self.banner.show_message("invalid", "Error: " + m.splitlines()[0])))

    def _open_inspector(self) -> None:
        run_db(lambda: (self.config.summary(), self.config.rule_meta),
               on_result=lambda r: SignatureInspectorDialog(self, r[0], r[1]).exec(), owner=self)

    def _reload_rules(self) -> None:
        self.reload_btn.setEnabled(False)

        def done(summary: dict[str, Any]) -> None:
            self.reload_btn.setEnabled(True)
            self._import_failed = False
            self._on_rules_summary(summary)
            run_db(self._coverage_snapshot, on_result=self._on_coverage, owner=self)
            show_toast(self, f"Active rules reloaded ({summary.get('yara_rules', 0)} YARA, "
                             f"{summary.get('hash_count', 0):,} hashes) — ingestion uninterrupted.", "success")

        def reload_all(actor: str) -> dict[str, Any]:
            summary = self.config.reload_all(actor)
            engine = self.ctx.extras.get("detection_engine")
            if engine is not None:
                engine.load_sigma()           # built-in + custom Sigma rules, same no-downtime swap
            return summary

        run_db(reload_all, _actor(), on_result=done, owner=self,
               on_error=lambda m: (self.reload_btn.setEnabled(True),
                                   show_toast(self, "Reload failed: " + m.splitlines()[0], "error")))

    # ------------------------------------------------------------------ storage (6E)
    @Slot(int, int, float)
    def _on_db_stats(self, rows: int, cap: int, disk: float) -> None:
        pct = rows / cap * 100 if cap else 0.0
        self.usage_label.setText(f"DB Usage: {rows:,} / {cap:,} rows")
        self.usage_pct.setText(f"{pct:.1f}%")
        self.usage_bar.setValue(min(1000, int(pct * 10)))
        level = "CRITICAL" if pct >= 90 else "HIGH" if pct >= 70 else ""
        set_prop(self.usage_bar, "severity", level)
        set_prop(self.usage_pct, "severity", level)
        trig = int(self.config.thresholds.get("retention", {}).get("disk_cleanup_percent", 80))
        self.trigger_value.setText(f"{trig}% Disk Capacity")
        self.trigger_box.setToolTip(f"Current disk usage of the database volume: {disk:.1f}% — automatic "
                                    f"cleanup starts at {trig}%")

    def _manual_cleanup(self) -> None:
        self.cleanup_btn.setEnabled(False)
        run_db(self.retention.manual_batch, on_result=self._confirm_cleanup, owner=self,
               on_error=lambda m: self.cleanup_btn.setEnabled(True))

    def _confirm_cleanup(self, n: int) -> None:
        self.cleanup_btn.setEnabled(True)
        if n <= 0:
            show_toast(self, "No purgeable INFO logs — alert evidence is always kept.", "info")
            return
        ok = ConfirmDialog.ask(
            self, "Confirm Log Database Cleanup",
            f"Purge the oldest <span style='font-family:monospace;color:{PALETTE['text']}'>{n:,}</span> archived "
            f"<span style='font-family:monospace;color:{PALETTE['text']}'>INFO</span> logs from "
            f"<span style='font-family:monospace;color:{PALETTE['text']}'>{paths.DB_PATH.name}</span> to reclaim "
            "disk space? Active alerts, incidents, and investigation notes will remain untouched.",
            "Purge Oldest INFO Logs", icon="broom", icon_color=PALETTE["warning"], confirm_icon="trash")
        if not ok:
            return
        self.cleanup_btn.setEnabled(False)
        run_db(self.retention.run_manual, n, _actor(),
               on_result=lambda purged: (self.cleanup_btn.setEnabled(True),
                                         show_toast(self, f"Purged {purged:,} logs from {paths.DB_PATH.name}.",
                                                    "success")),
               on_error=lambda m: (self.cleanup_btn.setEnabled(True),
                                   show_toast(self, "Cleanup failed: " + m.splitlines()[0], "error")),
               owner=self)

    @Slot(int, str)
    def _on_cleanup_done(self, _purged: int, _reason: str) -> None:
        run_db(self._storage_snapshot, on_result=self._on_storage, owner=self)

    # ------------------------------------------------------------------ audit log
    def _audit_item(self, entry: dict[str, Any]) -> None:
        item = QListWidgetItem()
        w = QWidget()
        lay = QHBoxLayout(w)
        lay.setContentsMargins(14, 0, 14, 0)
        text = label(entry["details"], "value-sm")
        text.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        lay.addWidget(text, 1)
        lay.addWidget(label(time.strftime("%H:%M:%S", time.localtime(entry["ts"])), "mono-muted"))
        w.setToolTip(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(entry['ts']))} · {entry['action']} · "
                     f"actor: {entry['actor']}\n{entry['details']}\nentry hash: {entry['entry_hash']}")
        item.setSizeHint(QSize(0, 40))
        self.audit_list.insertItem(0, item)
        self.audit_list.setItemWidget(item, w)

    def _fill_audit(self, entries: list[Any]) -> None:
        self.audit_list.clear()
        for e in reversed(entries):            # oldest first so the newest ends up on top
            self._audit_item(e.to_dict())
        self._audit_total = len(entries)
        self._render_audit_count()

    @Slot(object)
    def _on_audit(self, entry: dict[str, Any]) -> None:
        self._audit_item(entry)
        while self.audit_list.count() > 200:
            self.audit_list.takeItem(self.audit_list.count() - 1)
        self._audit_total = getattr(self, "_audit_total", 0) + 1
        self._render_audit_count()
        self._chain_timer.start()

    def _render_audit_count(self) -> None:
        shown = self.audit_list.count()
        self.audit_count.setText(f"{shown} entr{'y' if shown == 1 else 'ies'} shown")

    def _verify_chain(self) -> None:
        run_db(self.db.verify_audit_chain, on_result=self._on_chain, owner=self)

    def _on_chain(self, ok: bool) -> None:
        self.chain_chip.setText("Chain verified ✓" if ok else "Chain broken ✗ — audit log was tampered with")
        set_prop(self.chain_chip, "state", "ok" if ok else "broken")

    def _on_acl(self, groups: str | None) -> None:
        if groups:
            self.acl_note.setText(f"⚠ config/ is writable by {groups}. Restrict it to administrators "
                                  "for production deployments.")
            self.acl_note.show()
        else:
            self.acl_note.hide()
