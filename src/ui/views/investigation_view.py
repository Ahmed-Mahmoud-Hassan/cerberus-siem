"""Screen 5 — Alert / Incident Detail (states 5A–5E, plan §7.5, UI_SPEC Screen 4B).

``load_alert(id)`` fetches the alert, notes, correlated logs and scan result in one
background task. Status changes, notes and deletes go through ``AlertIncidentController``
on the pool; the view follows the EventBus (alert_updated / alert_deleted / note_added).
"""
from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime
from typing import Any

from PySide6.QtCore import QSize, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QColor, QDesktopServices, QIcon, QKeySequence, QPainter, QPixmap, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFileDialog, QFrame, QHBoxLayout, QHeaderView, QLabel, QListWidget,
    QListWidgetItem, QMenu, QPlainTextEdit, QPushButton, QScrollArea, QSizePolicy, QStackedWidget, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget,
)

from src.core import paths
from src.core.alert_controller import AlertIncidentController
from src.core.event_bus import bus
from src.core import mitre
from src.core.models import LogEvent, SecurityAlert, format_alert_id, strip_requirement_codes
from src.engines.scoring import breakdown_of
from src.core.report_exporter import export_case, format_size
from src.ui.dialogs.confirm_dialog import ConfirmDialog, ask_delete, ask_resolve
from src.ui.dialogs.incident_dialogs import LinkAlertsDialog
from src.ui.theme import PALETTE
from src.ui.widgets.common import (
    Card, CopyButton, EmptyState, JsonViewer, SeverityBadge, button, clear_layout, label, set_prop, show_toast,
)
from src.ui.widgets.icons import load_icon
from src.ui.workers import run_db

log = logging.getLogger(__name__)


def _actor() -> str:
    import getpass
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001
        return "analyst"

STATUSES = [("Open", PALETTE["primary"]), ("In Progress", PALETTE["warning"]), ("Resolved", PALETTE["success"])]
SOURCE_NAMES = {"Windows": "Windows Event Log", "Linux": "Linux Syslog", "File Scanner": "File Scanner",
                "Manual": "Manual Entry"}


def _dot_icon(color: str) -> QIcon:
    px = QPixmap(16, 16)
    px.fill(Qt.GlobalColor.transparent)
    p = QPainter(px)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(color))
    p.drawEllipse(4, 4, 8, 8)
    p.end()
    return QIcon(px)


def _fmt(ts: float, fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    return datetime.fromtimestamp(ts).strftime(fmt)


def fetch_case(db: Any, alert_id: int) -> dict[str, Any] | None:
    """One background read for the whole workspace. For a grouped case, ``group`` lists every alert of
    the case (primary first) and ``logs`` is the combined evidence timeline of all of them."""
    alert = db.get_alert(alert_id)
    if alert is None:
        return None
    case_id = db.case_id_of(alert_id)
    group = db.case_alerts(case_id)
    logs, purged = db.correlated_logs(alert_id)
    log_owner: dict[int, int] = {e.id: alert_id for e in logs if e.id is not None}
    verdicts: dict[int, str] = {}
    if len(group) > 1:
        seen = set(log_owner)
        for other in group:
            if other.scan_id:
                sr = db.get_scan_result(other.scan_id)
                if sr is not None:
                    verdicts[int(other.id)] = sr.verdict
            if other.id == alert_id:
                continue
            more, gone = db.correlated_logs(int(other.id))
            for e in more:
                if e.id not in seen:
                    seen.add(e.id)
                    log_owner[e.id] = int(other.id)
                    logs.append(e)
            purged.extend(i for i in gone if i not in purged)
        logs.sort(key=lambda e: (e.ts, e.id or 0), reverse=True)
    scan = db.get_scan_result(alert.scan_id) if alert.scan_id else None
    if scan is not None:
        verdicts[alert_id] = scan.verdict
    return {"alert": alert, "notes": db.list_notes(alert_id), "logs": logs, "purged": purged, "scan": scan,
            "case_id": case_id, "group": group if len(group) > 1 else [], "log_owner": log_owner,
            "verdicts": verdicts}


def breakable(text: str) -> str:
    """Let long Windows / POSIX paths wrap after separators (zero-width spaces)."""
    return (text or "").replace("\\", "\\\u200b").replace("/", "/\u200b")


def _wrap(lbl: QLabel) -> QLabel:
    lbl.setWordWrap(True)
    lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
    lbl.setMinimumWidth(40)
    return lbl


class LinkButton(QPushButton):
    def __init__(self, text: str, parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.setProperty("variant", "link")
        self.setIcon(load_icon("chevron-right", PALETTE["primary_light"]))
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.setCursor(Qt.CursorShape.PointingHandCursor)


# ---------------------------------------------------------------------------------- note card
class NoteCard(QFrame):
    def __init__(self, note: dict[str, Any], latest_analyst: bool, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        analyst = note["author_role"] == "Tier 1 Analyst"
        self.setProperty("role", "note-card")
        self.setProperty("author", "analyst" if analyst else "system")
        if latest_analyst:
            self.setProperty("state", "latest")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 12, 14, 12)
        lay.setSpacing(6)
        head = QHBoxLayout()
        who = label(note["author_role"], "note-author")
        who.setProperty("author", "analyst" if analyst else "system")
        head.addWidget(who)
        head.addStretch(1)
        ts = label(_fmt(note["created_at"], "%H:%M:%S"), "mono-muted")
        ts.setToolTip(_fmt(note["created_at"]))
        head.addWidget(ts)
        lay.addLayout(head)
        text = note["body"] if analyst else strip_requirement_codes(note["body"])
        body = _wrap(label(text, "note-body" if analyst else "note-body-system"))
        body.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        lay.addWidget(body)


# ---------------------------------------------------------------------------------- view
class InvestigationView(QWidget):
    request_alerts = Signal(dict)
    request_logs = Signal(dict)
    request_scan_result = Signal(int)

    def __init__(self, ctx: Any, controller: AlertIncidentController, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Page")
        self.ctx = ctx
        self.db = ctx.db
        self.controller = controller
        self.alert: SecurityAlert | None = None
        self.case: dict[str, Any] | None = None
        self._req = 0
        self._note_ids: set[int] = set()
        self._notes: list[dict[str, Any]] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 22, 24, 20)
        root.setSpacing(0)
        self.pages = QStackedWidget()
        root.addWidget(self.pages)
        self.pages.addWidget(self._build_empty())
        self.pages.addWidget(self._build_case())

        self._reload_later = QTimer(self, singleShot=True, interval=120, timeout=self._reload)
        self._saved_reset = QTimer(self, singleShot=True, interval=3000, timeout=self._sync_idle)
        b = bus()
        b.alert_updated.connect(self._on_alert_updated)
        b.alert_deleted.connect(self._on_alert_deleted)
        b.incident_changed.connect(self._on_incident_changed)
        b.note_added.connect(self._on_note_added)

    # ------------------------------------------------------------------ empty state
    def _build_empty(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(16)
        lay.addWidget(label("INVESTIGATION", "page-title"))
        card = Card()
        empty = EmptyState("shield-search", "No case selected",
                           "Open a case from the Alerts queue, or pick one of the most recent active alerts below.")
        card.body.addWidget(empty)
        self.recent_box = QVBoxLayout()
        self.recent_box.setSpacing(8)
        holder = QWidget()
        holder.setLayout(self.recent_box)
        holder.setMaximumWidth(760)
        card.body.addWidget(holder, 0, Qt.AlignmentFlag.AlignHCenter)
        card.body.addStretch(1)
        lay.addWidget(card, 1)
        return page

    def _fill_recent(self, alerts: list[SecurityAlert]) -> None:
        clear_layout(self.recent_box)
        if not alerts:
            self.recent_box.addWidget(label("No Open or In-Progress alerts in siem_logs.db.", "muted"))
        for a in alerts:
            b = QPushButton(f"  {format_alert_id(a.id, a.status)}   ·   {a.severity}   ·   {a.title}")
            b.setProperty("variant", "recent-case")
            b.setProperty("severity", a.severity)
            b.setIcon(load_icon("shield-search", PALETTE["critical_light"] if a.severity == "CRITICAL"
                                else PALETTE["primary_light"]))
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.setMinimumWidth(620)
            b.clicked.connect(lambda _c=False, i=a.id: self.load_alert(int(i)))
            self.recent_box.addWidget(b)

    # ------------------------------------------------------------------ case page
    def _build_case(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(16)

        head = QHBoxLayout()
        head.setSpacing(12)
        self.back_btn = button("Back to Alerts", None, "arrow-left")
        self.back_btn.clicked.connect(self._back)
        head.addWidget(self.back_btn)
        self.title = label("ALERT / INCIDENT DETAIL", "page-title")
        head.addWidget(self.title)
        head.addStretch(1)
        head.addWidget(label("Status:", "muted"))
        self.status_combo = QComboBox()
        self.status_combo.setObjectName("StatusCombo")
        for name, color in STATUSES:
            self.status_combo.addItem(_dot_icon(color), name, name)
        self.status_combo.setMinimumWidth(150)
        self.status_combo.setMinimumHeight(36)
        self.status_combo.activated.connect(self._on_status_picked)
        head.addWidget(self.status_combo)
        self.link_btn = button("Link Alerts", None, "plus", tooltip="Add other alerts to this case")
        self.link_btn.clicked.connect(self._link_alerts)
        head.addWidget(self.link_btn)
        self.export_btn = button("Export Case", None, "download")
        menu = QMenu(self.export_btn)
        menu.addAction(load_icon("file-text", PALETTE["primary_light"]), "Case Dossier (.pdf)",
                       lambda: self._export("pdf"))
        menu.addAction(load_icon("file", PALETTE["primary_light"]), "Case Data (.json)", lambda: self._export("json"))
        self.export_btn.setMenu(menu)
        head.addWidget(self.export_btn)
        self.delete_btn = button("Delete", "danger", "trash", PALETTE["critical_light"])
        self.delete_btn.clicked.connect(self._delete)
        head.addWidget(self.delete_btn)
        lay.addLayout(head)

        self.banner = QFrame()
        self.banner.setProperty("role", "case-banner")
        bl = QVBoxLayout(self.banner)
        bl.setContentsMargins(18, 14, 18, 14)
        bl.setSpacing(8)
        brow = QHBoxLayout()
        brow.setSpacing(12)
        self.banner_badge = SeverityBadge("HIGH")
        brow.addWidget(self.banner_badge, 0, Qt.AlignmentFlag.AlignVCenter)
        self.banner_title = _wrap(label("", "case-title"))
        brow.addWidget(self.banner_title, 1)
        bl.addLayout(brow)
        self.banner_meta = _wrap(label("", "case-meta"))
        self.banner_meta.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        bl.addWidget(self.banner_meta)
        lay.addWidget(self.banner)
        lay.addWidget(self._build_linked())

        cols = QHBoxLayout()
        cols.setSpacing(18)
        cols.addWidget(self._build_evidence_card(), 55)
        cols.addWidget(self._build_notes_card(), 45)
        lay.addLayout(cols, 1)
        return page

    def _build_linked(self) -> QFrame:
        """Compact Linked Alerts table, shown when the case has two or more alerts."""
        box = QFrame()
        box.setProperty("role", "inset-card")
        lay = QVBoxLayout(box)
        lay.setContentsMargins(14, 10, 14, 12)
        lay.setSpacing(8)
        row = QHBoxLayout()
        self.linked_title = label("LINKED ALERTS", "section-label")
        row.addWidget(self.linked_title)
        self.linked_hint = label("", "muted")
        row.addWidget(self.linked_hint, 1)
        self.open_case_btn = LinkButton("Open Case Alert")
        self.open_case_btn.clicked.connect(lambda: self._case and self.load_alert(int(self._case)))
        row.addWidget(self.open_case_btn)
        self.unlink_btn = button("Unlink Selected", None, "x-circle")
        self.unlink_btn.clicked.connect(self._unlink_selected)
        row.addWidget(self.unlink_btn)
        lay.addLayout(row)
        t = QTableWidget(0, 7)
        t.setObjectName("LinkedAlerts")
        t.setHorizontalHeaderLabels(["ID", "SEVERITY", "TITLE", "ATT&CK", "DETECTED", "SCAN", "STATUS"])
        t.verticalHeader().setVisible(False)
        t.verticalHeader().setDefaultSectionSize(30)
        t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        t.setShowGrid(False)
        t.setWordWrap(False)
        hh = t.horizontalHeader()
        hh.setHighlightSections(False)
        hh.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for col, w in ((0, 100), (1, 90), (3, 90), (4, 150), (5, 100), (6, 100)):
            hh.resizeSection(col, w)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        t.cellDoubleClicked.connect(lambda r, _c: self._open_linked(r))
        t.itemSelectionChanged.connect(self._sync_unlink)
        self.linked_table = t
        lay.addWidget(t)
        self._case: int | None = None
        self.linked_box = box
        box.hide()
        return box

    # ------------------------------------------------------------------ AI triage (FR-18)
    def _build_triage(self) -> QFrame:
        box = QFrame()
        box.setProperty("role", "inset-card")
        box.setObjectName("TriageCard")
        lay = QVBoxLayout(box)
        lay.setContentsMargins(14, 10, 14, 12)
        lay.setSpacing(8)
        head = QHBoxLayout()
        head.setSpacing(8)
        self.triage_toggle = QPushButton()
        self.triage_toggle.setProperty("variant", "icon")
        self.triage_toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        self.triage_toggle.clicked.connect(lambda: self._set_triage_open(not self._triage_open))
        head.addWidget(self.triage_toggle)
        title = label("AI TRIAGE SUMMARY", "section-label")
        head.addWidget(title)
        self.triage_badge = label("", "chip")
        self.triage_badge.hide()
        head.addWidget(self.triage_badge)
        head.addStretch(1)
        self.triage_btn = button("Generate Summary", "primary", "activity")
        self.triage_btn.setToolTip("Summarise this case with the local language model (rule-based if it is "
                                   "unavailable)")
        self.triage_btn.clicked.connect(self._run_triage)
        head.addWidget(self.triage_btn)
        lay.addLayout(head)
        self.triage_body = QWidget()
        bl = QVBoxLayout(self.triage_body)
        bl.setContentsMargins(0, 0, 0, 0)
        bl.setSpacing(6)
        self.triage_status = _wrap(label("Generate a summary of this case: what happened, the likely impact and "
                                         "the next steps.", "muted"))
        bl.addWidget(self.triage_status)
        self.triage_sections: dict[str, QLabel] = {}
        for key, text in (("summary", "Summary"), ("impact", "Likely Impact"),
                          ("remediation", "Recommended Remediation")):
            head_lbl = label(text.upper(), "section-label")
            body = _wrap(label("", "value"))
            body.setTextFormat(Qt.TextFormat.PlainText)          # model output is untrusted text
            body.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            bl.addWidget(head_lbl)
            bl.addWidget(body)
            self.triage_sections[key] = body
            head_lbl.setVisible(False)
            body.setVisible(False)
            body.setProperty("_head", head_lbl)
        foot = QHBoxLayout()
        self.triage_meta = label("", "mono-muted")
        foot.addWidget(self.triage_meta, 1)
        self.triage_save = button("Save as Note", None, "save")
        self.triage_save.clicked.connect(self._save_triage_note)
        self.triage_save.hide()
        foot.addWidget(self.triage_save)
        bl.addLayout(foot)
        lay.addWidget(self.triage_body)
        self._triage_cache: dict[int, dict[str, Any]] = {}
        self._triage_running: set[int] = set()
        self._triage_open = True
        self._set_triage_open(True)
        return box

    def _set_triage_open(self, on: bool) -> None:
        self._triage_open = on
        self.triage_body.setVisible(on)
        self.triage_toggle.setIcon(load_icon("chevron-down" if on else "chevron-right", PALETTE["text_soft"]))
        self.triage_toggle.setToolTip("Collapse" if on else "Expand")

    def _triage_case(self) -> int | None:
        if self.alert is None:
            return None
        return int((self.case or {}).get("case_id") or self.alert.id)

    def _render_triage(self) -> None:
        cid = self._triage_case()
        res = self._triage_cache.get(cid) if cid is not None else None
        running = cid in self._triage_running
        self.triage_btn.setEnabled(not running)
        self.triage_btn.setText("Generating…" if running else ("Regenerate" if res else "Generate Summary"))
        self.triage_btn.setIcon(load_icon("loader" if running else "activity", "#FFFFFF"))
        for body in self.triage_sections.values():
            body.setVisible(bool(res))
            body.property("_head").setVisible(bool(res))
        self.triage_save.setVisible(bool(res))
        if running:
            self.triage_status.setText("Asking the language model… (falls back to the rule-based summary if it "
                                       "does not answer in time)")
            self.triage_status.show()
        elif res is None:
            self.triage_status.setText("Generate a summary of this case: what happened, the likely impact and "
                                       "the next steps.")
            self.triage_status.show()
        if res is None:
            self.triage_badge.hide()
            self.triage_meta.setText("")
            return
        fallback = res["source"] == "Rule-Based Fallback"
        self.triage_badge.setText(res["source"])
        set_prop(self.triage_badge, "state", "warning" if fallback else "success")
        self.triage_badge.show()
        if fallback and res.get("reason"):
            self.triage_status.setText(f"The language model was not used: {res['reason']}.")
            self.triage_status.show()
        elif not running:
            self.triage_status.hide()
        self.triage_sections["summary"].setText(res["summary"])
        self.triage_sections["impact"].setText(res["impact"])
        self.triage_sections["remediation"].setText(
            "\n".join(f"{i}. {step}" for i, step in enumerate(res["remediation"], 1)))
        meta = [time.strftime("%H:%M:%S", time.localtime(res["created_at"])), f"{res['elapsed_s']} s"]
        if res.get("model") and not fallback:
            meta.insert(0, res["model"])
        self.triage_meta.setText("  ·  ".join(meta))

    def _run_triage(self) -> None:
        cid = self._triage_case()
        if cid is None or cid in self._triage_running:
            return
        from src.engines import slm_triage
        self._triage_running.add(cid)
        self._render_triage()
        aid = int(self.alert.id)  # type: ignore[union-attr]

        def done(res: Any) -> None:
            self._triage_running.discard(cid)
            self._triage_cache[cid] = res.to_dict()
            if self._triage_case() == cid:
                self._render_triage()

        def failed(m: str) -> None:
            self._triage_running.discard(cid)
            if self._triage_case() == cid:
                self._render_triage()
            show_toast(self, "AI triage failed: " + m.splitlines()[0].split(": ", 1)[-1], "error")
        run_db(slm_triage.triage, self.db, aid, None, _actor(), on_result=done, on_error=failed, owner=self)

    def _save_triage_note(self) -> None:
        cid = self._triage_case()
        res = self._triage_cache.get(cid) if cid is not None else None
        if res is None or self.alert is None:
            return
        from src.engines.slm_triage import TriageResult
        text = TriageResult(**res).as_note()[:5000]
        aid = int(self.alert.id)
        run_db(self.controller.add_note, aid, text,
               on_result=lambda _n: show_toast(self, "Triage summary saved to the notes timeline.", "success"),
               on_error=lambda m: show_toast(self, "Note not saved: " + m.splitlines()[0], "error"), owner=self)

    def _render_linked(self, case: dict[str, Any]) -> None:
        group: list[SecurityAlert] = case.get("group") or []
        self._case = case.get("case_id")
        a: SecurityAlert = case["alert"]
        self.linked_box.setVisible(bool(group))
        if not group:
            return
        verdicts = case.get("verdicts") or {}
        self.linked_title.setText(f"LINKED ALERTS · CASE #{self._case} ({len(group)})")
        self.linked_hint.setText("  This is the case alert; status changes apply to every alert below."
                                 if a.id == self._case else
                                 f"  Linked under case #{self._case}; status changes apply to the whole case.")
        self.open_case_btn.setVisible(a.id != self._case)
        t = self.linked_table
        t.setRowCount(len(group))
        for r, g in enumerate(group):
            tag = next((m.technique_id for m in g.mitre if m.primary), g.mitre[0].technique_id if g.mitre else "—")
            cells = [g.display_id + (" ★" if g.id == self._case else ""), g.severity, g.title, tag,
                     _fmt(g.created_at), verdicts.get(int(g.id), "—"), g.status]
            for c, text in enumerate(cells):
                item = QTableWidgetItem(text)
                item.setData(Qt.ItemDataRole.UserRole, g.id)
                if c == 0 and g.id == self._case:
                    item.setToolTip("Case alert")
                if g.id == a.id:
                    f = item.font()
                    f.setBold(True)
                    item.setFont(f)
                if c == 1:
                    item.setForeground(QColor({"CRITICAL": PALETTE["critical_light"], "HIGH": PALETTE["warning"]}
                                              .get(g.severity, PALETTE["text_soft"])))
                if c == 5 and text == "MALICIOUS":
                    item.setForeground(QColor(PALETTE["critical_light"]))
                t.setItem(r, c, item)
        t.setFixedHeight(min(len(group), 5) * 30 + t.horizontalHeader().height() + 4)
        self._sync_unlink()

    def _linked_id(self, row: int) -> int | None:
        item = self.linked_table.item(row, 0)
        return int(item.data(Qt.ItemDataRole.UserRole)) if item is not None else None

    def _open_linked(self, row: int) -> None:
        aid = self._linked_id(row)
        if aid is not None and (self.alert is None or aid != self.alert.id):
            self.load_alert(aid)

    def _sync_unlink(self) -> None:
        rows = self.linked_table.selectionModel().selectedRows()
        aid = self._linked_id(rows[0].row()) if rows else None
        self.unlink_btn.setEnabled(aid is not None and aid != self._case)
        self.unlink_btn.setToolTip("" if aid != self._case else "The case alert itself cannot be unlinked")

    def _unlink_selected(self) -> None:
        rows = self.linked_table.selectionModel().selectedRows()
        aid = self._linked_id(rows[0].row()) if rows else None
        if aid is None or aid == self._case:
            return
        if not ConfirmDialog.ask(self, "Unlink Alert", f"Take alert #{aid} out of case #{self._case}? It keeps "
                                 "its current status and notes.", "Unlink", icon="x-circle"):
            return
        run_db(self.controller.unlink_alert, aid, _actor(),
               on_result=lambda c: (show_toast(self, f"Alert #{aid} unlinked from case #{c}.", "info"), self._reload()),
               on_error=lambda m: show_toast(self, m.splitlines()[0], "error"), owner=self)

    def _link_alerts(self) -> None:
        if self.alert is None:
            return
        case_id = int(self.case.get("case_id") or self.alert.id) if self.case else int(self.alert.id)
        in_case = {int(g.id) for g in (self.case or {}).get("group") or []} | {int(self.alert.id)}

        def load() -> list[SecurityAlert]:
            from src.core.models import AlertFilter
            rows = self.db.query_alerts(AlertFilter(ts_from=time.time() - 7 * 86400, limit=200))
            return [r for r in rows if r.status != "Resolved" and int(r.id) not in in_case]

        def ask(cands: list[SecurityAlert]) -> None:
            dlg = LinkAlertsDialog(self, case_id, cands)
            if not dlg.exec():
                return
            ids = [i for i in dlg.chosen() if i not in in_case]
            if not ids:
                return
            run_db(self.controller.group_alerts, ids, case_id, _actor(),
                   on_result=lambda c: (show_toast(self, f"{len(ids)} alert(s) linked to case #{c}.", "success"),
                                        self._reload()),
                   on_error=lambda m: show_toast(self, m.splitlines()[0].split(": ", 1)[-1], "error"), owner=self)
        run_db(load, on_result=ask, owner=self)

    def _section_header(self, text: str, right: QWidget | None = None) -> tuple[QHBoxLayout, QLabel]:
        row = QHBoxLayout()
        lbl = label(text, "section-label")
        row.addWidget(lbl)
        row.addStretch(1)
        if right is not None:
            row.addWidget(right)
        return row, lbl

    def _build_evidence_card(self) -> Card:
        card = Card("Forensic Evidence & Trigger Data", padding=20)
        card.body.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setObjectName("CardScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        inner = QWidget()
        inner.setObjectName("ScrollContent")
        lay = QVBoxLayout(inner)
        lay.setContentsMargins(20, 20, 20, 20)
        lay.setSpacing(14)

        trig = QFrame()
        trig.setProperty("role", "inset-card")
        tl = QVBoxLayout(trig)
        tl.setContentsMargins(14, 12, 14, 12)
        tl.setSpacing(6)
        tl.addWidget(label("TRIGGER SUMMARY", "section-label"))
        self.trigger = _wrap(label("", "value"))
        self.trigger.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        tl.addWidget(self.trigger)
        lay.addWidget(trig)
        lay.addWidget(self._build_triage())

        # -- MITRE ATT&CK mapping + severity score breakdown (FR-12)
        self.mitre_box = QFrame()
        self.mitre_box.setProperty("role", "inset-card")
        mb = QVBoxLayout(self.mitre_box)
        mb.setContentsMargins(14, 12, 14, 12)
        mb.setSpacing(8)
        mrow = QHBoxLayout()
        mrow.addWidget(label("MITRE ATT&CK", "section-label"))
        mrow.addStretch(1)
        self.score_label = label("", "chip")
        mrow.addWidget(self.score_label)
        mb.addLayout(mrow)
        self.mitre_rows = QVBoxLayout()
        self.mitre_rows.setSpacing(10)
        mb.addLayout(self.mitre_rows)
        mb.addWidget(label("SEVERITY SCORE BREAKDOWN", "section-label"))
        self.score_breakdown = _wrap(label("", "mono-muted"))
        self.score_breakdown.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        mb.addWidget(self.score_breakdown)
        lay.addWidget(self.mitre_box)

        # -- log-evidence variant (5A)
        self.logs_box = QWidget()
        ll = QVBoxLayout(self.logs_box)
        ll.setContentsMargins(0, 0, 0, 0)
        ll.setSpacing(8)
        self.open_logs_btn = LinkButton("Open All in Log Explorer")
        self.open_logs_btn.clicked.connect(self._open_logs)
        row, self.logs_title = self._section_header("CORRELATED LOG EVENTS (0)", self.open_logs_btn)
        ll.addLayout(row)
        self.log_list = QListWidget()
        self.log_list.setObjectName("EvidenceList")
        self.log_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.log_list.currentRowChanged.connect(self._on_log_selected)
        ll.addWidget(self.log_list)
        lay.addWidget(self.logs_box)

        # -- malware variant (5E)
        self.malware_box = QFrame()
        self.malware_box.setProperty("role", "inset-card")
        ml = QVBoxLayout(self.malware_box)
        ml.setContentsMargins(14, 12, 14, 14)
        ml.setSpacing(8)
        self.open_scan_btn = LinkButton("Open in File Scanner")
        self.open_scan_btn.clicked.connect(self._open_scan)
        row, _ = self._section_header("TARGET ARTIFACT & YARA EVIDENCE", self.open_scan_btn)
        ml.addLayout(row)
        frow = QHBoxLayout()
        fcol = QVBoxLayout()
        fcol.setSpacing(3)
        fcol.addWidget(label("Target File Summary", "muted"))
        self.target_path = _wrap(label("", "value-mono"))
        self.target_path.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        fcol.addWidget(self.target_path)
        frow.addLayout(fcol, 1)
        self.target_meta = label("", "mono-muted")
        frow.addWidget(self.target_meta, 0, Qt.AlignmentFlag.AlignTop)
        ml.addLayout(frow)
        hash_box = QFrame()
        hash_box.setProperty("role", "inset")
        hb = QHBoxLayout(hash_box)
        hb.setContentsMargins(12, 10, 10, 10)
        hcol = QVBoxLayout()
        hcol.setSpacing(4)
        hcol.addWidget(label("SHA-256 Hash", "muted"))
        self.sha_label = _wrap(label("", "hash"))
        self.sha_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        hcol.addWidget(self.sha_label)
        hb.addLayout(hcol, 1)
        self._sha = ""
        hb.addWidget(CopyButton(lambda: self._sha, "Copy"), 0, Qt.AlignmentFlag.AlignVCenter)
        ml.addWidget(hash_box)
        ml.addWidget(label("Matched YARA Rules", "muted"))
        self.chips_box = QVBoxLayout()
        self.chips_box.setSpacing(6)
        ml.addLayout(self.chips_box)
        lay.addWidget(self.malware_box)

        self.copy_json = CopyButton(lambda: self.raw_view.toPlainText(), "Copy JSON")
        row, self.raw_title = self._section_header("RAW EVIDENCE PAYLOAD", self.copy_json)
        lay.addLayout(row)
        self.raw_view = JsonViewer()
        self.raw_view.setMinimumHeight(220)
        lay.addWidget(self.raw_view, 1)
        scroll.setWidget(inner)
        card.body.addWidget(scroll, 1)
        return card

    def _build_notes_card(self) -> Card:
        card = Card("Investigation Notes Timeline", padding=20)
        self.sync_label = label("Synced to siem_logs.db", "sync-status")
        card.add_header_widget(self.sync_label)
        card.body.setContentsMargins(0, 0, 0, 0)
        card.body.setSpacing(0)
        scroll = QScrollArea()
        scroll.setObjectName("CardScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        feed = QWidget()
        feed.setObjectName("ScrollContent")
        self.feed = QVBoxLayout(feed)
        self.feed.setContentsMargins(20, 20, 20, 20)
        self.feed.setSpacing(10)
        self.feed.addStretch(1)
        scroll.setWidget(feed)
        self.feed_scroll = scroll
        card.body.addWidget(scroll, 1)

        composer = QWidget()
        composer.setObjectName("NoteComposer")
        cl = QVBoxLayout(composer)
        cl.setContentsMargins(20, 16, 20, 18)
        cl.setSpacing(10)
        cl.addWidget(label("ADD INVESTIGATION NOTE", "section-label"))
        self.editor = QPlainTextEdit()
        self.editor.setPlaceholderText("Write investigation note or remediation action taken…")
        self.editor.setFixedHeight(86)
        cl.addWidget(self.editor)
        row = QHBoxLayout()
        row.addWidget(label("Ctrl+Enter to commit", "mono-muted"))
        row.addStretch(1)
        self.save_btn = button("Save Note", None, "save")
        self.save_btn.clicked.connect(self._save_note)
        row.addWidget(self.save_btn)
        cl.addLayout(row)
        for seq in ("Ctrl+Return", "Ctrl+Enter"):
            QShortcut(QKeySequence(seq), self.editor, activated=self._save_note,
                      context=Qt.ShortcutContext.WidgetShortcut)
        card.body.addWidget(composer)
        return card

    # ------------------------------------------------------------------ routing
    def on_activated(self) -> None:
        if self.alert is None:
            self.pages.setCurrentIndex(0)
            run_db(self.db.recent_active_alerts, 5, on_result=self._fill_recent, owner=self)

    @Slot(int)
    def load_alert(self, alert_id: int) -> None:
        self._req += 1
        token = self._req
        run_db(fetch_case, self.db, int(alert_id), on_result=lambda c, t=token: self._on_case(t, alert_id, c),
               on_error=lambda m: show_toast(self, "Could not load the case: " + m.splitlines()[0], "error"),
               owner=self)

    def _reload(self) -> None:
        if self.alert is not None and self.alert.id is not None:
            self.load_alert(self.alert.id)

    def _on_case(self, token: int, alert_id: int, case: dict[str, Any] | None) -> None:
        if token != self._req:
            return
        if case is None:
            show_toast(self, f"Alert #{alert_id} no longer exists.", "warning")
            self.alert = None
            self.on_activated()
            return
        same_case = self.alert is not None and self.alert.id == case["alert"].id
        self.case = case
        self.alert = a = case["alert"]
        self.pages.setCurrentIndex(1)
        self.title.setText(f"ALERT / INCIDENT DETAIL: #{a.id}")
        self.status_combo.blockSignals(True)
        self.status_combo.setCurrentIndex(self.status_combo.findData(a.status))
        self.status_combo.blockSignals(False)
        set_prop(self.status_combo, "state", {"Open": "", "In Progress": "warning", "Resolved": "success"}[a.status])
        set_prop(self.banner, "severity", a.severity)
        self.banner_badge.set_severity(a.severity)
        self.banner_title.setText(a.title)
        set_prop(self.banner_title, "severity", a.severity)
        meta = [f"Detected: {_fmt(a.created_at)}", f"Rule: {a.rule_id}",
                f"Source: {SOURCE_NAMES.get(a.source, a.source)}"]
        if a.severity_score is not None:
            meta.append(f"Score: {a.severity_score}/100")
        if a.host:
            meta.append(f"Host: {a.host}")
        if a.assignee:
            meta.append(f"Assignee: {a.assignee}")
        self.banner_meta.setText("     ".join(meta))
        self.trigger.setText(breakable(strip_requirement_codes(a.summary)))
        self._render_mitre(a)
        self._render_linked(case)
        self._render_triage()
        self._render_evidence(case)
        self._render_notes(case["notes"], keep_scroll=same_case)

    # ------------------------------------------------------------------ ATT&CK panel
    def _render_mitre(self, a: SecurityAlert) -> None:
        clear_layout(self.mitre_rows)
        if a.severity_score is not None:
            self.score_label.setText(f"Score {a.severity_score} / 100")
            set_prop(self.score_label, "state", {"CRITICAL": "critical", "HIGH": "warning"}.get(a.severity, ""))
            self.score_label.show()
        else:
            self.score_label.hide()
        by_tech: dict[str, list[str]] = {}
        primary_first: list[str] = []
        for t in sorted(a.mitre, key=lambda t: not t.primary):
            if t.technique_id not in by_tech:
                by_tech[t.technique_id] = []
                primary_first.append(t.technique_id)
            by_tech[t.technique_id].append(t.tactic)
        if not by_tech:
            self.mitre_rows.addWidget(label("No ATT&CK technique is mapped to this alert.", "muted"))
        for tid in primary_first:
            row = QVBoxLayout()
            row.setSpacing(4)
            head = QHBoxLayout()
            head.setSpacing(8)
            head.addWidget(label(tid, "value-mono"))
            head.addWidget(_wrap(label(mitre.name(tid), "value")), 1)
            row.addLayout(head)
            chips = QHBoxLayout()
            chips.setSpacing(6)
            for tac in by_tech[tid]:
                chips.addWidget(label(mitre.tactic_name(tac), "chip"))
            chips.addStretch(1)
            row.addLayout(chips)
            tech = mitre.technique(tid)
            if tech is not None and tech.description:
                desc = tech.description + (f"  Mitigation: {tech.mitigation}" if tech.mitigation else "")
                row.addWidget(_wrap(label(desc, "muted")))
            holder = QWidget()
            holder.setLayout(row)
            self.mitre_rows.addWidget(holder)
        lines = breakdown_of(a)
        if not lines and a.severity_score is not None:
            lines = [f"base: {a.severity.lower()} alert from before scoring existed → {a.severity_score}",
                     f"= {a.severity_score} ({a.severity})"]
        self.score_breakdown.setText("\n".join(lines) if lines else "Not scored.")

    # ------------------------------------------------------------------ evidence
    def _render_evidence(self, case: dict[str, Any]) -> None:
        a: SecurityAlert = case["alert"]
        scan = case["scan"]
        malware = a.category.startswith("Malware") or scan is not None
        self.malware_box.setVisible(malware)
        logs: list[LogEvent] = case["logs"]
        purged: list[int] = case["purged"]
        self.logs_box.setVisible(bool(logs or purged) or not malware)
        self.raw_title.setText("RAW SCANNER PAYLOAD" if malware else "RAW EVIDENCE PAYLOAD")
        if malware:
            self._render_scan(a, scan)
        grouped = bool(case.get("group"))
        self._log_owner = (case.get("log_owner") or {}) if grouped else {}
        self.logs_title.setText(("CASE TIMELINE · ALL LINKED ALERTS" if grouped else "CORRELATED LOG EVENTS")
                                + f" ({len(logs) + len(purged)})")
        self.open_logs_btn.setEnabled(bool(logs) or bool(a.source_ip or a.username))
        self.log_list.blockSignals(True)
        self.log_list.clear()
        for e in logs:
            item = QListWidgetItem(self.log_list)
            item.setData(Qt.ItemDataRole.UserRole, e)
            w = self._log_row(e)
            item.setSizeHint(QSize(0, 34))
            self.log_list.setItemWidget(item, w)
        for lid in purged:
            item = QListWidgetItem(f"   log #{lid} purged by retention", self.log_list)
            item.setFlags(Qt.ItemFlag.NoItemFlags)
            item.setForeground(QColor(PALETTE["text_faint"]))
        if not logs and not purged:
            item = QListWidgetItem("   No log events are linked to this case", self.log_list)
            item.setFlags(Qt.ItemFlag.NoItemFlags)
            item.setForeground(QColor(PALETTE["text_muted"]))
        rows = max(1, min(self.log_list.count(), 7))
        self.log_list.setFixedHeight(rows * 34 + 4)
        self.log_list.blockSignals(False)
        self.raw_view.set_payload(a.evidence_json or "{}")

    def _log_row(self, e: LogEvent) -> QWidget:
        w = QWidget()
        lay = QHBoxLayout(w)
        lay.setContentsMargins(12, 0, 12, 0)
        where = e.source_ip if e.source_ip and e.source_ip != "Local" else (e.host or "")
        eid = f"Event {e.event_id}" if e.os_source == "Windows" else (e.event_id or "syslog")
        owner = getattr(self, "_log_owner", {}).get(e.id)
        prefix = f"#{owner}  ·  " if owner is not None else ""
        left = label(f"{prefix}{_fmt(e.ts, '%H:%M:%S')}  ·  {eid}  ·  {where}", "evidence-row")
        left.setToolTip(f"{_fmt(e.ts)}  {e.summary}")
        lay.addWidget(left, 1)
        try:
            raw = json.loads(e.raw)
        except (TypeError, ValueError):
            raw = {}
        status = raw.get("SubStatus") or raw.get("Status") if isinstance(raw, dict) else None
        right = label(f"Status: {status}" if status else (e.event_label or e.severity), "evidence-status")
        lay.addWidget(right)
        return w

    def _on_log_selected(self, row: int) -> None:
        item = self.log_list.item(row)
        ev = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
        if isinstance(ev, LogEvent):
            self.raw_view.set_payload(ev.raw)
            self.raw_title.setText(f"RAW EVIDENCE PAYLOAD · LOG #{ev.id}")

    def _render_scan(self, a: SecurityAlert, scan: Any) -> None:
        clear_layout(self.chips_box)
        self.open_scan_btn.setEnabled(scan is not None)
        if scan is None:
            # No stored scan row (e.g. demo data, or purged): rebuild the card from the alert's evidence JSON.
            try:
                ev = json.loads(a.evidence_json or "{}")
            except ValueError:
                ev = {}
            ev = ev if isinstance(ev, dict) else {}
            self.target_path.setText(breakable(str(ev.get("file_path") or a.file_path or "—")))
            size, ftype = ev.get("file_size_bytes"), ev.get("file_type")
            self.target_meta.setText(" · ".join(x for x in (format_size(int(size)) if isinstance(size, int) else "",
                                                          str(ftype or "")) if x) or "no stored scan record")
            self._sha = str(ev.get("sha256") or "")
            self.sha_label.setText("​".join(self._sha[i:i + 8] for i in range(0, len(self._sha), 8)) or "—")
            self.open_scan_btn.setToolTip("No stored scan record for this alert")
            for m in ev.get("yara_matches") or []:
                if isinstance(m, dict):
                    chip = label(f"{m.get('rule')} (Offset {m.get('offset', '?')})", "yara-chip")
                    chip.setProperty("severity", str(m.get("severity", "MEDIUM")).upper())
                else:
                    chip = label(str(m), "yara-chip")
                self.chips_box.addWidget(chip, 0, Qt.AlignmentFlag.AlignLeft)
            return
        self.open_scan_btn.setToolTip("Show the stored scan result in the File Scanner")
        self.target_path.setText(breakable(scan.file_path))
        self.target_meta.setText(f"{format_size(scan.file_size)} · {scan.file_type}")
        self._sha = scan.sha256
        self.sha_label.setText("​".join(scan.sha256[i:i + 8] for i in range(0, len(scan.sha256), 8)))
        if scan.hash_match_id is not None:
            chip = label(f"SHA-256 Match: Threat DB #{scan.hash_match_id}", "yara-chip")
            chip.setProperty("severity", "CRITICAL")
            self.chips_box.addWidget(chip, 0, Qt.AlignmentFlag.AlignLeft)
        for m in scan.yara_matches:
            chip = label(f"{m.rule} (Offset 0x{m.offset:04X})", "yara-chip")
            chip.setProperty("severity", m.severity)
            chip.setToolTip(f"{m.severity} · {m.description or ''}\nStrings: {', '.join(m.strings)}")
            self.chips_box.addWidget(chip, 0, Qt.AlignmentFlag.AlignLeft)
        if not scan.yara_matches and scan.hash_match_id is None:
            self.chips_box.addWidget(label("No YARA signatures matched", "muted"))

    # ------------------------------------------------------------------ notes
    def _render_notes(self, notes: list[Any], keep_scroll: bool) -> None:
        self._notes = sorted((n.to_dict() for n in notes), key=lambda n: (n["created_at"], n["id"] or 0),
                             reverse=True)
        self._note_ids = {n["id"] for n in self._notes}
        self._rebuild_feed(keep_scroll)

    def _rebuild_feed(self, keep_scroll: bool = False) -> None:
        sb = self.feed_scroll.verticalScrollBar()
        pos = sb.value()
        while self.feed.count() > 1:   # keep the trailing stretch
            item = self.feed.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        latest = next((n["id"] for n in self._notes if n["author_role"] == "Tier 1 Analyst"), None)
        for i, n in enumerate(self._notes):        # newest first
            self.feed.insertWidget(i, NoteCard(n, n["id"] == latest))
        if not self._notes:
            self.feed.insertWidget(0, label("No notes yet — document your first finding below.", "muted"))
        if keep_scroll:
            QTimer.singleShot(0, lambda: sb.setValue(pos))
        else:
            QTimer.singleShot(0, lambda: sb.setValue(0))

    @Slot(int, object)
    def _on_note_added(self, alert_id: int, note: dict[str, Any]) -> None:
        if self.alert is None or alert_id != self.alert.id or note.get("id") in self._note_ids:
            return
        self._note_ids.add(note["id"])
        self._notes.insert(0, note)
        self._rebuild_feed()

    def _save_note(self) -> None:
        text = self.editor.toPlainText().strip()
        if not text or self.alert is None:
            return
        if len(text) > 5000:
            show_toast(self, "Notes are limited to 5,000 characters.", "warning")
            return
        self.save_btn.setEnabled(False)
        aid = self.alert.id

        def done(_note: Any) -> None:
            self.save_btn.setEnabled(True)
            self.editor.clear()
            self.sync_label.setText("✓ Saved to siem_logs.db")
            set_prop(self.sync_label, "state", "saved")
            self._saved_reset.start()

        def failed(msg: str) -> None:
            self.save_btn.setEnabled(True)
            show_toast(self, "Note not saved: " + msg.splitlines()[0], "error")

        run_db(self.controller.add_note, aid, text, on_result=done, on_error=failed, owner=self)

    def _sync_idle(self) -> None:
        self.sync_label.setText("Synced to siem_logs.db")
        set_prop(self.sync_label, "state", "")

    # ------------------------------------------------------------------ status / delete / export
    def _on_status_picked(self, index: int) -> None:
        if self.alert is None:
            return
        new = self.status_combo.itemData(index)
        old = self.alert.status
        if new == old:
            return
        if new == "Resolved" and not ask_resolve(self, self.alert.id):
            self._revert_combo()
            return
        aid = self.alert.id
        run_db(self.controller.set_status, aid, new,
               on_result=lambda _r: self.load_alert(aid),
               on_error=lambda m: (self._revert_combo(),
                                   show_toast(self, "Status change failed: " + m.splitlines()[0], "error")),
               owner=self)

    def _revert_combo(self) -> None:
        if self.alert is not None:
            self.status_combo.blockSignals(True)   # US-USA-04: cancel reverts without emitting
            self.status_combo.setCurrentIndex(self.status_combo.findData(self.alert.status))
            self.status_combo.blockSignals(False)

    @Slot(int, str, str)
    def _on_alert_updated(self, alert_id: int, _old: str, _new: str) -> None:
        if self.alert is None:
            return
        in_case = {int(g.id) for g in (self.case or {}).get("group") or []}
        if alert_id == self.alert.id or alert_id in in_case:
            self._reload_later.start()

    @Slot(int)
    def _on_incident_changed(self, case_id: int) -> None:
        if self.alert is None:
            return
        in_case = {int(g.id) for g in (self.case or {}).get("group") or []} | {int(self.alert.id)}
        if case_id in in_case or (self.case or {}).get("case_id") == case_id:
            self._reload_later.start()

    @Slot(int)
    def _on_alert_deleted(self, alert_id: int) -> None:
        if self.alert is not None and alert_id == self.alert.id:
            self.alert = None
            self.case = None
            if self.isVisible():
                self.request_alerts.emit({})
            else:
                self.pages.setCurrentIndex(0)

    def _delete(self) -> None:
        if self.alert is None:
            return
        aid = self.alert.id
        if not ask_delete(self, aid, len(self._notes)):
            return
        run_db(self.controller.delete_alert, aid,
               on_result=lambda n: show_toast(self, f"Case #{aid} and {n} note(s) deleted.", "success"),
               on_error=lambda m: show_toast(self, "Delete failed: " + m.splitlines()[0], "error"), owner=self)

    def _back(self) -> None:
        self.request_alerts.emit({"tab": self.alert.status} if self.alert else {})

    def _open_logs(self) -> None:
        if self.alert is None:
            return
        if self.case and self.case["logs"]:
            self.request_logs.emit({"alert_id": self.alert.id})
        else:
            self.request_logs.emit({"keyword": self.alert.source_ip or self.alert.username or ""})

    def _open_scan(self) -> None:
        if self.case and self.case.get("scan") is not None:
            self.request_scan_result.emit(int(self.case["scan"].id))

    def _export(self, fmt: str) -> None:
        if self.alert is None:
            return
        aid = self.alert.id
        paths.EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
        default = paths.EXPORTS_DIR / time.strftime(f"case_{aid}_%Y%m%d_%H%M%S.{fmt}")
        filt = "PDF dossier (*.pdf)" if fmt == "pdf" else "JSON data (*.json)"
        target, _ = QFileDialog.getSaveFileName(self, "Export Case", str(default), filt)
        if not target:
            return

        def work() -> str:
            case = fetch_case(self.db, aid)
            if case is None:
                raise LookupError(f"Case #{aid} no longer exists")
            linked = [g for g in case.get("group") or [] if g.id != aid]
            return export_case(case["alert"], case["notes"], case["logs"], case["scan"], target, fmt, case["purged"],
                               linked)

        def done(path: str) -> None:
            folder = os.path.dirname(path)
            show_toast(self, f"Case #{aid} exported: {os.path.basename(path)}", "success", 6000,
                       action=("Open folder", lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(folder))))
        run_db(work, on_result=done, on_error=lambda m: show_toast(self, "Export failed: " + m.splitlines()[0],
                                                                    "error"), owner=self)
