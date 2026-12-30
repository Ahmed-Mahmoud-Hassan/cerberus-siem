"""Screen 6 — System Settings & Detection Rules (states 6A–6E, plan §8.2, UI_SPEC Screen 5).

Every write (thresholds, imports, reloads, cleanup) runs on the pool through
``ConfigRulesLoader`` / ``RuleRegistry`` / ``RetentionManager`` and is audited; the cards follow
the EventBus (rules_reloaded, detection_rules_changed, thresholds_changed, db_stats,
audit_appended, cleanup_done).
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
    QCheckBox, QFileDialog, QFrame, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem,
    QProgressBar, QPushButton, QScrollArea, QSizePolicy, QSpinBox, QTabWidget, QVBoxLayout, QWidget,
)

from src.core import paths
from src.core.config_loader import ConfigError
from src.core.event_bus import bus
from src.engines.retention import RetentionManager
from src.ui.dialogs.confirm_dialog import ConfirmDialog, ModalDialog
from src.ui.dialogs.rule_inspector_dialog import RuleInspectorDialog
from src.ui.dialogs.signature_inspector_dialog import SignatureInspectorDialog
from src.ui.theme import PALETTE
from src.ui.widgets.common import (
    Banner, Card, CopyButton, Divider, PageHeader, StatusDot, button, clear_layout, label, set_prop, show_toast,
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
    def __init__(self, title: str, parent: QWidget | None = None, tooltip: str = "Inspect the loaded signatures") -> None:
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
        self.setToolTip(tooltip)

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
        outer.setContentsMargins(24, 22, 24, 0)
        outer.setSpacing(12)
        header = PageHeader("System Settings & Detection Rules")
        self.reload_btn = button("Reload Active Rules", None, "refresh")
        self.reload_btn.clicked.connect(self._reload_rules)
        header.add_right(self.reload_btn)
        outer.addWidget(header)

        # Tabs keep each area compact; later phases add their own (remote listener, AI triage).
        self.tabs = QTabWidget()
        self.tabs.setObjectName("SettingsTabs")
        self.tabs.addTab(self._tab([(self._build_thresholds(), 0, 0, 1, 1), (self._build_rules(), 0, 1, 1, 1),
                                    (self._build_detection(), 1, 0, 1, 2)]), "Detection && Rules")
        self.tabs.addTab(self._tab([(self._build_collectors(), 0, 0, 1, 1),
                                    (self._build_telemetry(), 0, 1, 1, 1),
                                    (self._build_remote(), 1, 0, 1, 2)]), "Collection && Remote Agent")
        self.tabs.addTab(self._tab([(self._build_storage(), 0, 0, 1, 1), (self._build_audit(), 0, 1, 1, 1)]),
                         "Storage && Audit")
        self.tabs.addTab(self._tab([(self._build_triage(), 0, 0, 1, 1), (self._build_triage_help(), 0, 1, 1, 1)]),
                         "AI Triage")
        outer.addWidget(self.tabs, 1)

        self._chain_timer = QTimer(self, singleShot=True, interval=800, timeout=self._verify_chain)
        b = bus()
        b.rules_reloaded.connect(self._on_rules_summary)
        b.detection_rules_changed.connect(self._on_detection_summary)
        b.thresholds_changed.connect(self._on_thresholds_changed)
        b.db_stats.connect(self._on_db_stats)
        b.audit_appended.connect(self._on_audit)
        b.cleanup_done.connect(self._on_cleanup_done)
        b.collector_status.connect(self._on_collector_status)
        self._remote_timer = QTimer(self, interval=2000, timeout=self._poll_remote)
        self._remote_busy = False
        self._remote_status: dict[str, Any] = {}
        for name, (state, detail) in (self.ctx.extras.get("collector_states") or dict)().items():
            self._on_collector_status(name, state, detail)

    # ------------------------------------------------------------------ cards
    @staticmethod
    def _tab(cards: list[tuple[QWidget, int, int, int, int]]) -> QScrollArea:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        content = QWidget()
        content.setObjectName("ScrollContent")
        root = QVBoxLayout(content)
        root.setContentsMargins(0, 16, 0, 20)
        grid = QGridLayout()
        grid.setHorizontalSpacing(18)
        grid.setVerticalSpacing(18)
        for w, r, c, rs, cs in cards:
            grid.addWidget(w, r, c, rs, cs)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        root.addLayout(grid)
        root.addStretch(1)
        scroll.setWidget(content)
        return scroll

    def _build_collectors(self) -> Card:
        card = Card("Log Collectors", padding=20)
        self.collector_badge = StateBadge("Starting…", "live")
        card.add_header_widget(self.collector_badge)
        self.collector_box = QVBoxLayout()
        self.collector_box.setSpacing(8)
        card.body.addLayout(self.collector_box)
        self.collector_empty = _wrap_label(label("No collector has reported yet.", "muted"))
        self.collector_box.addWidget(self.collector_empty)
        self._collector_rows: dict[str, tuple[Any, QLabel, QLabel]] = {}
        self._collector_frames: dict[str, QFrame] = {}
        card.body.addWidget(Divider())
        btns = QHBoxLayout()
        btns.setSpacing(12)
        self.collector_btns: list[QPushButton] = []
        for key, text, icon in (("reconnect", "Reconnect", "refresh"), ("pause", "Pause", "pause"),
                                ("resume", "Resume", "play")):
            b = button(text, None, icon)
            b.setEnabled(False)                     # until collectors report (the pipeline is running)
            b.clicked.connect(lambda _c=False, k=key: (self.ctx.extras.get("collector_action") or {}).get(
                k, lambda: None)())
            self.collector_btns.append(b)
            btns.addWidget(b)
        btns.addStretch(1)
        card.body.addLayout(btns)
        card.body.addStretch(1)
        return card

    def _build_telemetry(self) -> Card:
        card = Card("Telemetry Sources", padding=20)
        self.telemetry_badge = StateBadge("Checking…", "live")
        card.add_header_widget(self.telemetry_badge)
        card.body.addWidget(_wrap_label(label(
            "What this machine records. Rules that need a missing source stay Blind until it is turned on.",
            "muted")))
        self.telemetry_box = QVBoxLayout()
        self.telemetry_box.setSpacing(10)
        card.body.addLayout(self.telemetry_box)
        card.body.addStretch(1)
        return card

    # ------------------------------------------------------------------ collection tab
    @Slot(str, str, str)
    def _on_collector_status(self, name: str, state: str, detail: str) -> None:
        state = state.lower()
        for b in self.collector_btns:
            b.setEnabled("collector_action" in self.ctx.extras)
        row = self._collector_rows.get(name)
        if row is None:
            self.collector_empty.hide()
            frame = QFrame()
            frame.setProperty("role", "inset")
            lay = QHBoxLayout(frame)
            lay.setContentsMargins(12, 10, 12, 10)
            lay.setSpacing(10)
            dot = StatusDot(state)
            lay.addWidget(dot, 0, Qt.AlignmentFlag.AlignVCenter)
            text = QVBoxLayout()
            text.setSpacing(2)
            text.addWidget(label(name, "value-sm"))
            det = _wrap_label(label("", "muted"))
            text.addWidget(det)
            lay.addLayout(text, 1)
            st = label("", "mono-muted")
            lay.addWidget(st, 0, Qt.AlignmentFlag.AlignVCenter)
            row = (dot, det, st)
            self._collector_rows[name] = row
            self._collector_frames[name] = frame
            for i, n in enumerate(sorted(self._collector_frames)):       # stable order, not arrival order
                self.collector_box.insertWidget(i + 1, self._collector_frames[n])
        dot, det, st = row
        dot.set_state("idle" if state == "unavailable" else state)      # not installed is not a fault
        det.setText(detail or "")
        det.setVisible(bool(detail))
        st.setText(state.capitalize())
        states = [s for s in ((self.ctx.extras.get("collector_states") or dict)() or {}).values()]
        live = sum(1 for s, _d in states if s in ("active", "idle"))
        problems = sum(1 for s, _d in states if s in ("degraded", "reconnecting", "stopped"))
        if states:
            self.collector_badge.set(f"{live} / {len(states)} running", "dirty" if problems else "valid")

    def _render_telemetry(self, summary: dict[str, Any]) -> None:
        from src.engines import telemetry
        flags = summary.get("flags") or {}
        needs = summary.get("needs") or {}
        clear_layout(self.telemetry_box)
        on = total = 0
        for flag, name in telemetry.FLAG_LABELS.items():
            if not telemetry.flag_applies(flag):
                continue
            total += 1
            value = flags.get(flag)
            frame = QFrame()
            frame.setProperty("role", "inset")
            lay = QHBoxLayout(frame)
            lay.setContentsMargins(12, 10, 12, 10)
            lay.setSpacing(10)
            if value is True:
                state, text, hint = "active", "Collected", ""
                on += 1
            elif value == "partial":
                state, text, hint = "degraded", "Partial", telemetry.PARTIAL_NOTE.get(flag, "")
                on += 1
            else:
                state, text, hint = "idle", "Not collected", telemetry.FLAG_HOWTO.get(flag, "")
            lay.addWidget(StatusDot(state), 0, Qt.AlignmentFlag.AlignTop)
            col = QVBoxLayout()
            col.setSpacing(2)
            col.addWidget(label(name[:1].upper() + name[1:], "value-sm"))
            blind = sum(n for lbl, n in needs.items() if name.lower() in lbl.lower())
            if hint:
                col.addWidget(_wrap_label(label(hint, "muted")))
            if blind and value is not True:
                col.addWidget(label(f"{blind} blind rule{'s' if blind != 1 else ''} need this", "mono-muted"))
            lay.addLayout(col, 1)
            lay.addWidget(label(text, "mono-muted"), 0, Qt.AlignmentFlag.AlignTop)
            self.telemetry_box.addWidget(frame)
        self.telemetry_badge.set(f"{on} / {total} sources", "valid" if on == total else "dirty")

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

    def _build_detection(self) -> Card:
        card = Card("Detection Rules", padding=20)
        self.det_badge = StateBadge("Checking…", "live")
        card.add_header_widget(self.det_badge)
        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self.det_tiles: dict[str, StatTile] = {}
        for key, title, tip in (("Active", "ACTIVE", "Rules running with the data they need"),
                                ("Blind", "BLIND", "Rules running, but this machine does not collect their data"),
                                ("Disabled", "DISABLED", "Rules switched off"),
                                ("Rejected", "INVALID / UNSUPPORTED", "Rule files that did not load")):
            tile = StatTile(title, tooltip=tip + " — click to inspect")
            tile.set_value("…")
            tile.clicked.connect(lambda _c=False, k=key: self._open_rule_inspector(k))
            self.det_tiles[key] = tile
            tiles.addWidget(tile)
        tiles.addStretch(1)
        card.body.addLayout(tiles)
        self.coverage_label = _wrap_label(label("Detections: checking telemetry…", "muted"))
        card.body.addWidget(self.coverage_label)
        self.autoscan_label = _wrap_label(label("", "muted"))
        card.body.addWidget(self.autoscan_label)
        btns = QHBoxLayout()
        btns.setSpacing(12)
        self.import_sigma_btn = button("Import Sigma Rule Files", None, "plus")
        self.import_sigma_btn.clicked.connect(self._import_sigma_files)
        self.import_sigma_dir_btn = button("Import Rule Folder", None, "folder")
        self.import_sigma_dir_btn.clicked.connect(self._import_sigma_folder)
        self.inspect_btn = button("Open Rule Inspector", None, "shield-search")
        self.inspect_btn.clicked.connect(lambda: self._open_rule_inspector(""))
        for w in (self.import_sigma_btn, self.import_sigma_dir_btn, self.inspect_btn):
            btns.addWidget(w)
        btns.addStretch(1)
        btns.addWidget(label("Imported rules go to config/sigma_rules/custom/", "mono-muted"))
        card.body.addLayout(btns)
        self.det_banner = Banner()
        card.body.addWidget(self.det_banner)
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
        self._sync_detection()
        run_db(self.db.list_audit, 200, on_result=self._fill_audit, owner=self)
        run_db(self._storage_snapshot, on_result=self._on_storage, owner=self)
        run_db(config_dir_world_writable, on_result=self._on_acl, owner=self)
        self._verify_chain()
        self._poll_remote()
        self._load_triage()

    def showEvent(self, event) -> None:  # noqa: N802
        super().showEvent(event)
        if self._remote_service() is not None:
            self._remote_timer.start()

    def hideEvent(self, event) -> None:  # noqa: N802
        self._remote_timer.stop()
        super().hideEvent(event)

    # ------------------------------------------------------------------ AI triage (FR-18)
    def _build_triage(self) -> Card:
        card = Card("AI Triage", padding=20)
        self.triage_badge = StateBadge("Not tested", "idle")
        card.add_header_widget(self.triage_badge)
        card.body.addWidget(_wrap_label(label(
            "Investigation can summarise a case with a small language model served by Ollama. Without it, "
            "the summary is built from the rules' guidance and ATT&CK mitigations.", "muted")))
        self.triage_enabled = QCheckBox("Use the language model (otherwise always rule-based)")
        card.body.addWidget(self.triage_enabled)
        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(10)
        self.triage_endpoint = QLineEdit()
        self.triage_endpoint.setPlaceholderText("http://127.0.0.1:11434/api/generate")
        self.triage_model = QLineEdit()
        self.triage_model.setPlaceholderText("llama3.2:3b")
        self.triage_timeout = QSpinBox()
        self.triage_timeout.setRange(5, 600)
        self.triage_timeout.setSuffix(" s")
        for w in (self.triage_endpoint, self.triage_model, self.triage_timeout):
            w.setMinimumHeight(36)
        for r, (text, w) in enumerate((("Endpoint", self.triage_endpoint), ("Model", self.triage_model),
                                       ("Timeout", self.triage_timeout))):
            grid.addWidget(label(text, "field-label"), r, 0)
            grid.addWidget(w, r, 1)
        grid.setColumnStretch(1, 1)
        card.body.addLayout(grid)
        self.triage_remote = QCheckBox("Allow a non-local endpoint (alert data will leave this machine)")
        self.triage_remote.toggled.connect(self._on_triage_remote)
        card.body.addWidget(self.triage_remote)
        self.triage_banner = Banner()
        card.body.addWidget(self.triage_banner)
        btns = QHBoxLayout()
        btns.addStretch(1)
        self.triage_test = button("Test Connection", None, "plug")
        self.triage_test.clicked.connect(self._test_triage)
        btns.addWidget(self.triage_test)
        self.triage_save_btn = button("Save", "primary", "save")
        self.triage_save_btn.clicked.connect(self._save_triage)
        btns.addWidget(self.triage_save_btn)
        card.body.addLayout(btns)
        card.body.addStretch(1)
        self._triage_loaded = False
        return card

    def _build_triage_help(self) -> Card:
        card = Card("Setting Up Ollama", padding=20)
        steps = [
            "1. Install Ollama from ollama.com and start it (it listens on 127.0.0.1:11434).",
            "2. Download a small model, for example:  ollama pull llama3.2:3b",
            "3. Enter the model name here and press Test Connection.",
            "Each summary sends the case's alerts, up to 25 normalized evidence events, the ATT&CK tags and "
            "scan verdicts to the endpoint. With the default local endpoint nothing leaves this machine.",
            "A non-local endpoint needs the opt-in on the left; every case sent to it is written to the audit log.",
        ]
        for text in steps:
            lbl = _wrap_label(label(text, "muted"))
            lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            card.body.addWidget(lbl)
        card.body.addStretch(1)
        return card

    def _triage_fields(self) -> Any:
        from src.engines.slm_triage import TriageConfig
        return TriageConfig(enabled=self.triage_enabled.isChecked(),
                            endpoint=self.triage_endpoint.text().strip() or self.triage_endpoint.placeholderText(),
                            model=self.triage_model.text().strip() or self.triage_model.placeholderText(),
                            timeout_s=int(self.triage_timeout.value()), allow_remote=self.triage_remote.isChecked())

    def _load_triage(self) -> None:
        from src.engines import slm_triage

        def done(cfg: Any) -> None:
            if self._triage_loaded:
                return
            self._triage_loaded = True
            self.triage_enabled.setChecked(cfg.enabled)
            self.triage_endpoint.setText(cfg.endpoint)
            self.triage_model.setText(cfg.model)
            self.triage_timeout.setValue(int(cfg.timeout_s))
            self.triage_remote.blockSignals(True)
            self.triage_remote.setChecked(cfg.allow_remote)
            self.triage_remote.blockSignals(False)
            self._triage_endpoint_note()
        run_db(slm_triage.load_config, self.db, on_result=done, owner=self)

    def _triage_endpoint_note(self) -> None:
        from src.engines.slm_triage import is_local, validate_endpoint
        url = self.triage_endpoint.text().strip()
        if url and validate_endpoint(url) is None and not is_local(url):
            if self.triage_remote.isChecked():
                self.triage_banner.show_message("warning", "Summaries will send alert data to this endpoint. "
                                                           "Each case sent is recorded in the audit log.")
            else:
                self.triage_banner.show_message("info", "This endpoint is not on this machine. Summaries stay "
                                                        "rule-based until you allow a non-local endpoint.")
        else:
            self.triage_banner.hide()

    def _on_triage_remote(self, on: bool) -> None:
        if on and not ConfirmDialog.ask(
                self, "Allow a Non-Local Endpoint?",
                "Triage summaries will send the case's alerts, evidence events (including host names, user names, "
                "IP addresses and command lines) and scan verdicts to the configured endpoint. Only allow this "
                "for a server you control.", "Allow", icon="alert-triangle", icon_color=PALETTE["warning"],
                variant="danger"):
            self.triage_remote.blockSignals(True)
            self.triage_remote.setChecked(False)
            self.triage_remote.blockSignals(False)
        self._triage_endpoint_note()

    def _save_triage(self) -> None:
        from src.engines import slm_triage
        cfg = self._triage_fields()
        actor = _actor()
        run_db(slm_triage.save_config, self.db, cfg, actor,
               on_result=lambda _c: (show_toast(self, "AI triage settings saved", "success"),
                                     self._triage_endpoint_note()),
               on_error=lambda m: self.triage_banner.show_message("invalid", m.splitlines()[0].split(": ", 1)[-1]),
               owner=self)

    def _test_triage(self) -> None:
        from src.engines import slm_triage
        self.triage_test.setEnabled(False)
        self.triage_badge.set("Testing…", "live")

        def done(res: dict[str, Any]) -> None:
            self.triage_test.setEnabled(True)
            self.triage_badge.set("Connected" if res["ok"] else "Not available", "valid" if res["ok"] else "invalid")
            self.triage_banner.show_message("valid" if res["ok"] else "invalid", res["message"])
        run_db(slm_triage.test_connection, self._triage_fields(), on_result=done,
               on_error=lambda m: (self.triage_test.setEnabled(True), self.triage_badge.set("Error", "invalid")),
               owner=self)

    # ------------------------------------------------------------------ remote listener
    def _build_remote(self) -> Card:
        card = Card("Remote Listener", padding=20)
        self.remote_badge = StateBadge("Stopped", "idle")
        card.add_header_widget(self.remote_badge)
        card.body.addWidget(_wrap_label(label(
            "Receives events from the Cerberus agent on other Windows or Linux machines over HTTPS. Off by "
            "default and bound to this machine only; agents must send the token below.", "muted")))

        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(10)
        self.remote_host = QLineEdit()
        self.remote_host.setPlaceholderText("127.0.0.1")
        self.remote_host.setToolTip("127.0.0.1 accepts agents on this machine only. Use this machine's LAN "
                                    "address (or 0.0.0.0 for every interface) to accept other machines.")
        self.remote_port = QSpinBox()
        self.remote_port.setRange(1, 65535)
        self.remote_port.setValue(8443)
        self.remote_cert = QLineEdit()
        self.remote_cert.setPlaceholderText("Certificate (.crt / .pem)")
        self.remote_key = QLineEdit()
        self.remote_key.setPlaceholderText("Private key (.key / .pem)")
        for w in (self.remote_host, self.remote_port, self.remote_cert, self.remote_key):
            w.setMinimumHeight(36)
        grid.addWidget(label("Bind Address", "field-label"), 0, 0)
        grid.addWidget(self.remote_host, 0, 1)
        grid.addWidget(label("Port", "field-label"), 0, 2)
        grid.addWidget(self.remote_port, 0, 3)
        for row, (text, edit, title) in enumerate((("Certificate", self.remote_cert, "Choose the certificate"),
                                                   ("Private Key", self.remote_key, "Choose the private key")), 1):
            grid.addWidget(label(text, "field-label"), row, 0)
            grid.addWidget(edit, row, 1, 1, 2)
            browse = button("Browse…", None, "folder-open")
            browse.clicked.connect(lambda _c=False, e=edit, t=title: self._browse_cert(e, t))
            grid.addWidget(browse, row, 3)
        grid.setColumnStretch(1, 1)
        card.body.addLayout(grid)

        cert_row = QHBoxLayout()
        self.remote_cert_hint = _wrap_label(label("", "muted"))
        self.remote_cert_hint.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        cert_row.addWidget(self.remote_cert_hint, 1)
        self.remote_mkcert = button("Create Self-Signed Certificate", None, "shield-lock")
        self.remote_mkcert.clicked.connect(self._make_cert)
        cert_row.addWidget(self.remote_mkcert, 0, Qt.AlignmentFlag.AlignTop)
        card.body.addLayout(cert_row)

        card.body.addWidget(Divider())
        tok = QHBoxLayout()
        tok.setSpacing(12)
        tl = QVBoxLayout()
        tl.setSpacing(2)
        tl.addWidget(label("Agent Token", "field-label"))
        self.remote_token = label("Not set", "mono-muted")
        tl.addWidget(self.remote_token)
        tok.addLayout(tl, 1)
        self.remote_token_btn = button("Generate Token", None, "lock")
        self.remote_token_btn.clicked.connect(self._regen_token)
        tok.addWidget(self.remote_token_btn, 0, Qt.AlignmentFlag.AlignVCenter)
        card.body.addLayout(tok)

        stats = QHBoxLayout()
        stats.setSpacing(28)
        self.remote_stats: dict[str, QLabel] = {}
        for key, text in (("endpoint", "Endpoint"), ("received", "Received"), ("rejected", "Rejected"),
                          ("unauthorized", "Unauthorized"), ("last", "Last Agent")):
            col = QVBoxLayout()
            col.setSpacing(2)
            col.addWidget(label(text, "field-label"))
            v = label("—", "mono-muted" if key in ("endpoint", "last") else "value-sm")
            v.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            col.addWidget(v)
            self.remote_stats[key] = v
            stats.addLayout(col, 2 if key == "endpoint" else 1)
        card.body.addLayout(stats)

        self.remote_banner = Banner()
        card.body.addWidget(self.remote_banner)
        btns = QHBoxLayout()
        btns.setSpacing(12)
        self.remote_save = button("Save Settings", None, "save")
        self.remote_save.clicked.connect(lambda: self._remote_apply(start=None))
        self.remote_toggle = button("Start Listener", "primary", "play")
        self.remote_toggle.clicked.connect(self._remote_toggle)
        btns.addStretch(1)
        btns.addWidget(self.remote_save)
        btns.addWidget(self.remote_toggle)
        card.body.addLayout(btns)
        self._remote_enable(False)
        return card

    def _remote_service(self) -> Any:
        return self.ctx.extras.get("remote_listener")

    def _remote_enable(self, on: bool) -> None:
        for w in (self.remote_save, self.remote_toggle, self.remote_token_btn, self.remote_mkcert):
            w.setEnabled(on)

    def _browse_cert(self, edit: QLineEdit, title: str) -> None:
        start = edit.text().strip() or str(paths.CERTS_DIR if paths.CERTS_DIR.is_dir() else paths.ROOT)
        path, _ = QFileDialog.getOpenFileName(self, title, start,
                                              "Certificates and keys (*.crt *.cer *.pem *.key);;All files (*)")
        if path:
            edit.setText(os.path.normpath(path))

    def _poll_remote(self) -> None:
        svc = self._remote_service()
        if svc is None or self._remote_busy:
            return
        self._remote_busy = True

        def done(st: dict[str, Any]) -> None:
            self._remote_busy = False
            self._render_remote(st)

        def failed(_m: str) -> None:
            self._remote_busy = False
        run_db(svc.status, on_result=done, on_error=failed, owner=self)

    def _render_remote(self, st: dict[str, Any], fields: bool = False) -> None:
        first = not self._remote_status
        self._remote_status = st
        self._remote_enable(True)
        if first or fields:
            self.remote_host.setText(st["host"])
            self.remote_port.setValue(int(st["port"]))
            self.remote_cert.setText(st["cert_path"])
            self.remote_key.setText(st["key_path"])
        running = st["running"]
        if running:
            self.remote_badge.set("Running", "valid")
        elif st.get("error"):
            self.remote_badge.set("Error", "invalid")
        else:
            self.remote_badge.set("Stopped", "idle")
        self.remote_toggle.setText("Stop Listener" if running else "Start Listener")
        self.remote_toggle.setIcon(load_icon("pause" if running else "play",
                                             PALETTE["text_soft"] if running else "#FFFFFF"))
        set_prop(self.remote_toggle, "variant", "" if running else "primary")
        self.remote_token.setText(f"••••••••••••{st['token_hint']}" if st["has_token"] else "Not set — generate one")
        self.remote_token_btn.setText("Regenerate Token" if st["has_token"] else "Generate Token")
        sn = st.get("stats") or {}
        host, port = (sn.get("host"), sn.get("port")) if running else (st["host"], st["port"])
        self.remote_stats["endpoint"].setText(f"https://{host}:{port}/api/v1/logs")
        self.remote_stats["received"].setText(f"{sn.get('received', 0):,}")
        self.remote_stats["rejected"].setText(f"{sn.get('rejected', 0) + sn.get('busy', 0):,}")
        self.remote_stats["unauthorized"].setText(f"{sn.get('unauthorized', 0):,}")
        self.remote_stats["last"].setText(
            f"{sn['last_client']} · {time.strftime('%H:%M:%S', time.localtime(sn['last_at']))}"
            if sn.get("last_client") else "—")
        how = st.get("self_signed")
        self.remote_mkcert.setVisible(how is not None)
        if st["cert_path"] and st["key_path"]:
            self.remote_cert_hint.setText("Agents on other machines need this certificate file as their "
                                          "--cafile (see tools/README_agent.md).")
        elif how:
            self.remote_cert_hint.setText("No certificate yet? Create a self-signed one for testing, then give "
                                          "agents the .crt file (their --cafile).")
        else:
            from src.engines.remote_listener import openssl_command
            self.remote_cert_hint.setText(
                "Create a certificate with OpenSSL, then choose both files above:\n" + openssl_command(
                    "listener.crt", "listener.key"))
        if st.get("error"):
            self.remote_banner.show_message("invalid", st["error"])
        elif running and not st.get("loopback"):
            self.remote_banner.show_message(
                "warning", f"Listening on {st['host']}, which other machines can reach. Only agents with the "
                           "token are accepted; keep the host firewall limited to your agents.")
        else:
            self.remote_banner.hide()

    def _remote_fields(self) -> tuple[str, int, str, str]:
        return (self.remote_host.text().strip() or "127.0.0.1", int(self.remote_port.value()),
                self.remote_cert.text().strip(), self.remote_key.text().strip())

    def _confirm_exposure(self, host: str) -> bool:
        from src.engines.remote_listener import is_loopback
        if is_loopback(host):
            return True
        what = "every network interface" if host in ("0.0.0.0", "::") else f"the address {host}"
        return ConfirmDialog.ask(
            self, "Accept Connections From Other Machines?",
            f"The listener will be reachable on <b>{what}</b>. Any machine that can reach this port can try to "
            "send events; only requests with the agent token are accepted. Allow the port only for your "
            "agents in the host firewall.", "Listen on Network", icon="alert-triangle",
            icon_color=PALETTE["warning"], variant="danger")

    def _remote_apply(self, start: bool | None) -> None:
        """Save the fields; ``start`` True starts, False stops, None keeps the running state."""
        svc = self._remote_service()
        if svc is None:
            return
        host, port, cert, key = self._remote_fields()
        will_run = start if start is not None else self._remote_status.get("running", False)
        changed_host = host != self._remote_status.get("host")
        if will_run and (start or changed_host) and not self._confirm_exposure(host):
            return
        actor = _actor()

        def work() -> dict[str, Any]:
            st = svc.update(actor, host, port, cert, key)
            if start is True:
                st = svc.start(actor)
            elif start is False:
                st = svc.stop(actor)
            return st

        def done(st: dict[str, Any]) -> None:
            self._render_remote(st, fields=True)
            msg = {True: "Remote listener started", False: "Remote listener stopped", None: "Settings saved"}[start]
            show_toast(self, msg, "success" if start is not False else "info")

        def failed(m: str) -> None:
            self._remote_enable(True)
            text = m.splitlines()[0].split(": ", 1)[-1]
            self.remote_banner.show_message("invalid", text)
            self.remote_badge.set("Error", "invalid")
            self._poll_remote()
        self._remote_enable(False)
        run_db(work, on_result=done, on_error=failed, owner=self)

    def _remote_toggle(self) -> None:
        running = self._remote_status.get("running", False)
        if not running and not self._remote_status.get("has_token"):
            self.remote_banner.show_message("warning", "Generate an agent token first; agents need it to connect.")
            return
        self._remote_apply(start=not running)

    def _regen_token(self) -> None:
        svc = self._remote_service()
        if svc is None:
            return
        if self._remote_status.get("has_token") and not ConfirmDialog.ask(
                self, "Regenerate Agent Token",
                "Agents using the current token will be refused until they are given the new one.",
                "Regenerate", icon="alert-triangle", icon_color=PALETTE["warning"], variant="danger"):
            return
        actor = _actor()

        def done(res: tuple[str, dict[str, Any]]) -> None:
            tok, st = res
            self._render_remote(st)
            _TokenDialog(self, tok).exec()
        run_db(svc.regenerate_token, actor, on_result=done,
               on_error=lambda m: self.remote_banner.show_message("invalid", m.splitlines()[0]), owner=self)

    def _make_cert(self) -> None:
        svc = self._remote_service()
        if svc is None:
            return
        cert = paths.CERTS_DIR / "listener.crt"
        if cert.exists() and not ConfirmDialog.ask(
                self, "Replace Certificate",
                f"<span style='font-family:monospace'>{cert}</span> already exists. Agents trusting it will "
                "need the new file.", "Replace", icon="alert-triangle", icon_color=PALETTE["warning"]):
            return
        actor = _actor()

        def done(st: dict[str, Any]) -> None:
            self._render_remote(st, fields=True)
            show_toast(self, f"Certificate created in {paths.CERTS_DIR}", "success", 6000)
        self._remote_enable(False)
        run_db(svc.make_certificate, actor, str(paths.CERTS_DIR), on_result=done,
               on_error=lambda m: (self._remote_enable(True), self.remote_banner.show_message(
                   "invalid", m.splitlines()[0].split(": ", 1)[-1])), owner=self)

    # ------------------------------------------------------------------ detection rules (Sigma + built-in)
    def _registry(self) -> Any:
        reg = self.ctx.extras.get("rule_registry")
        if reg is None:
            from src.engines.rule_registry import RuleRegistry
            reg = RuleRegistry(self.db, self.config, lambda: self.ctx.extras.get("detection_engine"))
            self.ctx.extras["rule_registry"] = reg
        return reg

    def _sync_detection(self, reload: bool = False) -> None:
        reg = self._registry()
        run_db(reg.sync, reload, on_result=self._emit_detection_summary, owner=self,
               on_error=lambda m: self.coverage_label.setText("Detections: could not check rules — "
                                                              + m.splitlines()[0]))

    def _emit_detection_summary(self, summary: dict[str, Any]) -> None:
        bus().detection_rules_changed.emit(summary)

    @Slot(object)
    def _on_detection_summary(self, summary: dict[str, Any]) -> None:
        from src.engines.rule_registry import summary_text
        c = summary["counts"]
        self._render_telemetry(summary)
        self.det_tiles["Active"].set_value(f"{c['Active']:,}")
        self.det_tiles["Blind"].set_value(f"{c['Blind']:,}")
        self.det_tiles["Disabled"].set_value(f"{c['Disabled']:,}")
        rejected = c["Invalid"] + c["Unsupported"]
        self.det_tiles["Rejected"].set_value(f"{c['Invalid']:,} / {c['Unsupported']:,}")
        self.coverage_label.setText(summary_text(summary))
        if c["Invalid"]:
            self.det_badge.set(f"{c['Invalid']} Invalid", "invalid")
        elif rejected:
            self.det_badge.set(f"{c['Unsupported']} Unsupported", "dirty")
        else:
            self.det_badge.set("Validated", "valid")
        self.coverage_label.setToolTip("Open the Rule Inspector for each rule's state, source file and ATT&CK tags.")
        stats_fn = self.ctx.extras.get("auto_scan_stats")
        if callable(stats_fn):
            st = stats_fn()
            text = (f"Scan on suspicious execution: {st.get('scan', 0):,} scanned · "
                    f"{st.get('cached', 0) + st.get('joined', 0):,} reused (same file) · "
                    f"{st.get('missing', 0):,} file gone")
            if st.get("rate_limited"):
                text += f" · {st['rate_limited']:,} skipped by the {self._autoscan_limit()}/min limit"
            self.autoscan_label.setText(text)
            self.autoscan_label.setToolTip("Files named by alerts, and programs started from user-writable "
                                           "folders, are read by the isolated scanner (never run). "
                                           "Configure in thresholds.yaml → auto_scan.")

    def _autoscan_limit(self) -> int:
        return int(self.config.thresholds.get("auto_scan", {}).get("max_scans_per_minute", 30))

    def _open_rule_inspector(self, state: str) -> None:
        reg = self._registry()

        def work() -> list[dict[str, Any]]:
            reg.sync()                       # fresh states (telemetry, switches) before showing them
            return self.db.list_detection_rules()

        def show(rows: list[dict[str, Any]]) -> None:
            filt = "" if state == "Rejected" else state
            dlg = RuleInspectorDialog(self, self.db, reg, rows, filt, on_changed=self._emit_detection_summary)
            if state == "Rejected":
                dlg.search.setText("")
                i = dlg.state_combo.findData("Invalid" if any(r["state"] == "Invalid" for r in rows)
                                             else "Unsupported")
                dlg.state_combo.setCurrentIndex(max(0, i))
            dlg.exec()
            self._sync_detection()

        run_db(work, on_result=show, owner=self,
               on_error=lambda m: show_toast(self, "Could not open the Rule Inspector: " + m.splitlines()[0], "error"))

    def _import_sigma_files(self) -> None:
        files, _ = QFileDialog.getOpenFileNames(self, "Import Sigma Rule Files", os.path.expanduser("~"),
                                                "Sigma rules (*.yml *.yaml)")
        if files:
            self._import_sigma(files)

    def _import_sigma_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Import a Folder of Sigma Rules", os.path.expanduser("~"))
        if folder:
            self._import_sigma([folder])

    def _import_sigma(self, sources: list[str]) -> None:
        reg = self._registry()
        for b in (self.import_sigma_btn, self.import_sigma_dir_btn):
            b.setEnabled(False)
        self.det_banner.show_message("info", "Importing and validating rules — ingestion continues…")

        def done(res: Any) -> None:
            for b in (self.import_sigma_btn, self.import_sigma_dir_btn):
                b.setEnabled(True)
            bad = res.states.get("invalid", 0) + res.states.get("unsupported", 0)
            state = "invalid" if res.states.get("invalid") else "warning" if bad or res.skipped else "valid"
            text = "Status: " + res.text() + " — live now, no restart."
            if res.problems:
                first = res.problems[0]
                where = f" line {first['line']}" if first.get("line") else ""
                text += f" First problem: {first['file']}{where}: {first['error']}"
                if bad > 1:
                    text += f" (+{bad - 1} more in the Rule Inspector)"
            self.det_banner.show_message(state, text)
            self.det_banner.setToolTip("\n".join(res.skipped[:20]))
            self._emit_detection_summary(res.summary)

        def failed(msg: str) -> None:
            for b in (self.import_sigma_btn, self.import_sigma_dir_btn):
                b.setEnabled(True)
            self.det_banner.show_message("invalid", "Error: " + msg.splitlines()[0])

        run_db(reg.import_paths, sources, _actor(), on_result=done, on_error=failed, owner=self)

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

        reg = self._registry()

        def done(result: tuple[dict[str, Any], dict[str, Any]]) -> None:
            summary, det = result
            self.reload_btn.setEnabled(True)
            self._import_failed = False
            self._on_rules_summary(summary)
            self._emit_detection_summary(det)
            show_toast(self, f"Active rules reloaded ({summary.get('yara_rules', 0)} YARA, "
                             f"{summary.get('hash_count', 0):,} hashes, {det['counts']['Active']} active "
                             "detections) — ingestion uninterrupted.", "success")

        def reload_all(actor: str) -> tuple[dict[str, Any], dict[str, Any]]:
            summary = self.config.reload_all(actor)
            det = reg.reload(actor)           # built-in + custom Sigma rules, same no-downtime swap
            return summary, det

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


class _TokenDialog(ModalDialog):
    """Shows a newly generated agent token once."""

    def __init__(self, parent: QWidget, token: str) -> None:
        super().__init__(parent, "Agent Token", "lock", width=560)
        self.body.addWidget(_wrap_label(label(
            "Copy this token now and give it to your agents (--token-file is safer than the command line). "
            "Cerberus keeps only a hash of it, so it cannot be shown again.", "muted")))
        row = QHBoxLayout()
        row.setSpacing(8)
        edit = QLineEdit(token)
        edit.setReadOnly(True)
        edit.setProperty("role", "mono-field")
        edit.setMinimumHeight(36)
        edit.selectAll()
        row.addWidget(edit, 1)
        row.addWidget(CopyButton(lambda: token))
        self.body.addLayout(row)
        ok = self.add_footer_button(button("Done", "primary"))
        ok.clicked.connect(self.accept)
