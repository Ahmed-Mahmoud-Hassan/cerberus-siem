"""Screen 4 — Security Alerts & Incidents (states 4A–4H, plan §7.3, UI_SPEC Screen 4A).

Every query runs through ``run_db``; results carry a request token so stale results are
dropped. New alerts that match the active filters are inserted live at the top; status
changes and deletions refresh the queue and the lifecycle tab counts.
"""
from __future__ import annotations

import logging
import os
import time
from typing import Any

from PySide6.QtCore import QModelIndex, QPoint, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QAbstractItemView, QButtonGroup, QComboBox, QFileDialog, QFrame, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QMenu, QPushButton, QStackedWidget, QTableView, QVBoxLayout, QWidget,
)

from src.core import mitre, paths
from src.core.alert_controller import AlertIncidentController
from src.core.event_bus import bus
from src.core.models import ALERT_CATEGORIES, AlertFilter
from src.core.report_exporter import export_alerts
from src.ui.dialogs.confirm_dialog import ask_resolve
from src.ui.dialogs.incident_dialogs import GroupIncidentDialog
from src.ui.dialogs.manual_incident_dialog import ManualIncidentDialog
from src.ui.models.alert_table_model import (
    ALERT_ID_ROLE, COL_ACTION, COL_CAT, COL_ID, COL_SEV, COL_SOURCE, COL_STATUS, COL_SUMMARY, COL_TIME,
    MITRE_ROLE, SEVERITY_ROLE, AlertTableModel,
)
from src.ui.theme import PALETTE
from src.ui.widgets.common import Card, EmptyState, PageHeader, button, label, set_prop, show_toast
from src.ui.widgets.delegates import (
    AccentDelegate, BadgeDelegate, ButtonDelegate, ChipTextDelegate, RowTintDelegate, StatusDelegate,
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

TABS: list[tuple[str, str, str]] = [   # status, label, tone
    ("Open", "Unacknowledged Alerts", "critical"),
    ("In Progress", "Active Incidents", "primary"),
    ("Resolved", "Resolved History", "success"),
]
SOURCE_OPTIONS = [("All Sources", None), ("Windows Event Log", "Windows"), ("Linux Syslog", "Linux"),
                  ("Malware File Scanner", "File Scanner"), ("Manual", "Manual")]
TIME_OPTIONS = [("Last 15 Minutes", 900), ("Last 1 Hour", 3600), ("Last 24 Hours", 86400),
                ("Last 7 Days", 7 * 86400), ("All Time", None)]
DEFAULT_TIME = 2
SEVERITY_OPTIONS = [("All Severities", None), ("Critical", "CRITICAL"), ("High", "HIGH"), ("Medium", "MEDIUM"),
                    ("Low", "LOW")]


# ---------------------------------------------------------------------------------- lifecycle tabs
class LifecycleTab(QPushButton):
    def __init__(self, text: str, tone: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("LifecycleTab")
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.tone = tone
        lay = QHBoxLayout(self)
        lay.setContentsMargins(16, 0, 16, 0)
        lay.setSpacing(8)
        self.text_label = QLabel(text, self)
        self.text_label.setObjectName("LifecycleTabText")
        self.count = QLabel("0", self)
        self.count.setObjectName("LifecycleCount")
        self.count.setAlignment(Qt.AlignmentFlag.AlignCenter)
        for w in (self.text_label, self.count):
            w.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.count.setFixedHeight(20)
        lay.addWidget(self.text_label, 0, Qt.AlignmentFlag.AlignVCenter)
        lay.addWidget(self.count, 0, Qt.AlignmentFlag.AlignVCenter)
        self.setFixedHeight(46)
        self.toggled.connect(self._sync)
        self._sync(False)

    def set_count(self, n: int) -> None:
        self.count.setText(f"{n:,}")
        self.count.setMinimumWidth(max(22, self.count.sizeHint().width()))
        self.setMinimumWidth(self.text_label.sizeHint().width() + self.count.minimumWidth() + 48)

    def _sync(self, checked: bool) -> None:
        set_prop(self.text_label, "state", "on" if checked else "")
        # the unacknowledged count stays red; the others light up only when their tab is active
        tone = self.tone if (checked or self.tone == "critical") else "muted"
        set_prop(self.count, "tone", tone)
        set_prop(self.count, "state", "on" if checked else "")


# ---------------------------------------------------------------------------------- view
class AlertsView(QWidget):
    request_investigation = Signal(int)
    request_logs = Signal(dict)

    def __init__(self, ctx: Any, controller: AlertIncidentController, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Page")
        self.ctx = ctx
        self.db = ctx.db
        self.controller = controller
        self._status = "Open"
        self._req = 0
        self._count_req = 0
        self._loaded = False
        self._mitre_in_use: list[tuple[str, str, int]] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 22, 24, 20)
        root.setSpacing(16)
        header = PageHeader("Security Alerts & Incidents")
        self.group_btn = button("Group Selected into Incident", None, "list",
                                tooltip="Select alerts (Ctrl / Shift + click) and group them into one case")
        self.group_btn.setEnabled(False)
        self.group_btn.clicked.connect(self._group_selected)
        header.add_right(self.group_btn)
        self.manual_btn = button("Log Manual Incident", "primary", "plus")
        self.manual_btn.clicked.connect(self._log_manual)
        header.add_right(self.manual_btn)
        root.addWidget(header)
        root.addWidget(self._build_tabs())
        root.addWidget(self._build_filters())
        root.addWidget(self._build_table(), 1)

        self._debounce = QTimer(self, singleShot=True, interval=300, timeout=lambda: self.reload())
        self._refresh_later = QTimer(self, singleShot=True, interval=150, timeout=lambda: self.reload())
        b = bus()
        b.alert_created.connect(self._on_alert_created)
        b.alert_updated.connect(lambda *_: self._refresh_later.start())
        b.incident_changed.connect(lambda *_: self._refresh_later.start())
        b.alert_deleted.connect(self._on_alert_deleted)

    # ------------------------------------------------------------------ construction
    def _build_tabs(self) -> QFrame:
        bar = QFrame()
        bar.setProperty("role", "card")
        bar.setObjectName("LifecycleBar")
        lay = QHBoxLayout(bar)
        lay.setContentsMargins(16, 0, 16, 0)
        lay.setSpacing(8)
        self.tab_group = QButtonGroup(self)
        self.tab_group.setExclusive(True)
        self.tabs: dict[str, LifecycleTab] = {}
        for status, text, tone in TABS:
            t = LifecycleTab(text, tone)
            t.clicked.connect(lambda _c=False, s=status: self.set_tab(s))
            self.tab_group.addButton(t)
            self.tabs[status] = t
            lay.addWidget(t)
        lay.addStretch(1)
        self.tabs["Open"].setChecked(True)
        return bar

    def _combo(self, options: list[tuple[str, Any]], width: int) -> QComboBox:
        c = QComboBox()
        for text, value in options:
            c.addItem(text, value)
        c.setMinimumWidth(width)
        c.setMinimumHeight(36)
        c.setCursor(Qt.CursorShape.PointingHandCursor)
        c.currentIndexChanged.connect(self._on_filter_changed)
        return c

    def _build_filters(self) -> Card:
        card = Card(padding=16)
        row1 = QHBoxLayout()
        row1.setSpacing(10)
        self.search = QLineEdit()
        self.search.setObjectName("SearchBox")
        self.search.setPlaceholderText("Search alert ID, rule, host, IP…")
        self.search.addAction(load_icon("search", PALETTE["text_muted"]), QLineEdit.ActionPosition.LeadingPosition)
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumHeight(38)
        self.search.textChanged.connect(lambda _t: self._debounce.start())
        row1.addWidget(self.search, 1)
        self.category = self._combo([("All Categories", None)] + [(c, c) for c in ALERT_CATEGORIES], 200)
        self.source = self._combo(SOURCE_OPTIONS, 170)
        row1.addWidget(label("Category:", "muted"))
        row1.addWidget(self.category)
        row1.addSpacing(4)
        row1.addWidget(label("Source:", "muted"))
        row1.addWidget(self.source)
        row1.addSpacing(4)
        self.time = self._combo(TIME_OPTIONS, 150)
        self.time.blockSignals(True)
        self.time.setCurrentIndex(DEFAULT_TIME)
        self.time.blockSignals(False)
        row1.addWidget(label("Time Range:", "muted"))
        row1.addWidget(self.time)
        card.body.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(10)
        self.severity = self._combo(SEVERITY_OPTIONS, 160)
        self.tactic = self._combo([("All Tactics", None)], 210)
        self.tactic.setToolTip("ATT&CK tactic of the alert's techniques")
        self.technique = self._combo([("All Techniques", None)], 300)
        self.technique.setToolTip("ATT&CK technique; a technique also matches its sub-techniques")
        for combo, width in ((self.tactic, 210), (self.technique, 300)):   # long names: elide, wide popup
            combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
            combo.setMaximumWidth(width + 40)
            combo.view().setMinimumWidth(width + 120)
        self.tactic.currentIndexChanged.disconnect(self._on_filter_changed)
        self.tactic.currentIndexChanged.connect(lambda _i: (self._fill_techniques(), self._on_filter_changed()))
        self._fill_tactics()
        for text, combo in (("Severity:", self.severity), ("Tactic:", self.tactic),
                            ("Technique:", self.technique)):
            row2.addWidget(label(text, "muted"))
            row2.addWidget(combo)
            row2.addSpacing(4)
        row2.addStretch(1)
        self.reset_btn = button("Clear Filters", None, "x-circle",
                                tooltip="Clear the search and every filter (the lifecycle tab stays)")
        self.reset_btn.clicked.connect(self.reset_filters)
        row2.addWidget(self.reset_btn)
        self.export_btn = button("Export", None, "download")
        menu = QMenu(self.export_btn)
        menu.addAction(load_icon("file-text", PALETTE["primary_light"]), "Export Filtered View as PDF",
                       lambda: self._export("pdf"))
        menu.addAction(load_icon("list", PALETTE["primary_light"]), "Export Filtered View as CSV",
                       lambda: self._export("csv"))
        self.export_btn.setMenu(menu)
        row2.addWidget(self.export_btn)
        card.body.addLayout(row2)
        return card

    def _build_table(self) -> Card:
        card = Card(padding=0)
        card.body.setContentsMargins(0, 0, 0, 0)
        self.model = AlertTableModel(self)
        t = QTableView()
        t.setObjectName("AlertTable")
        t.setModel(self.model)
        t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        t.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        t.setShowGrid(False)
        t.setWordWrap(False)
        t.setMouseTracking(True)
        t.setTextElideMode(Qt.TextElideMode.ElideRight)
        t.verticalHeader().setVisible(False)
        t.verticalHeader().setDefaultSectionSize(52)
        t.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        t.setItemDelegate(RowTintDelegate(SEVERITY_ROLE, t))      # crimson CRITICAL rows (US-USA-01)
        t.setItemDelegateForColumn(COL_ID, AccentDelegate(SEVERITY_ROLE, t))
        t.setItemDelegateForColumn(COL_SEV, BadgeDelegate(SEVERITY_ROLE, t, tint_role=SEVERITY_ROLE))
        t.setItemDelegateForColumn(COL_CAT, ChipTextDelegate(MITRE_ROLE, t, tint_role=SEVERITY_ROLE))
        t.setItemDelegateForColumn(COL_STATUS, StatusDelegate(t, tint_role=SEVERITY_ROLE))
        self.action_delegate = ButtonDelegate(SEVERITY_ROLE, t)
        self.action_delegate.clicked.connect(self._open_row)
        t.setItemDelegateForColumn(COL_ACTION, self.action_delegate)
        hh = t.horizontalHeader()
        hh.setHighlightSections(False)
        hh.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        hh.setMinimumSectionSize(70)
        for col, w in ((COL_ID, 112), (COL_SEV, 112), (COL_CAT, 160), (COL_SOURCE, 112), (COL_STATUS, 112),
                       (COL_TIME, 178), (COL_ACTION, 160)):
            hh.resizeSection(col, w)
            hh.setSectionResizeMode(col, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(COL_SUMMARY, QHeaderView.ResizeMode.Stretch)
        t.doubleClicked.connect(lambda ix: self._open_row(ix.row()))
        t.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        t.customContextMenuRequested.connect(self._context_menu)
        self.table = t
        t.selectionModel().selectionChanged.connect(lambda *_: self._sync_group_btn())

        self.stack = QStackedWidget()
        self.stack.addWidget(t)
        self.empty = EmptyState("inbox", "No alerts match the current filters",
                                "Try another lifecycle tab, widen the time range or press Reset.")
        self.stack.addWidget(self.empty)
        card.body.addWidget(self.stack, 1)
        return card

    # ------------------------------------------------------------------ filters
    def _filter_combos(self) -> list[tuple[QComboBox, int]]:
        return [(self.category, 0), (self.source, 0), (self.time, DEFAULT_TIME), (self.severity, 0),
                (self.tactic, 0), (self.technique, 0)]

    def _fill_tactics(self) -> None:
        cur = self.tactic.currentData()
        self.tactic.blockSignals(True)
        self.tactic.clear()
        self.tactic.addItem("All Tactics", None)
        used = {t for t, _tid, _n in self._mitre_in_use}
        cat = mitre.catalogue().tactics
        for slug, name in cat.items():
            self.tactic.addItem(name, slug)
        for slug in sorted(used - set(cat)):                 # tactics only a Sigma tag introduced
            self.tactic.addItem(mitre.tactic_name(slug), slug)
        self.tactic.setCurrentIndex(max(0, self.tactic.findData(cur)))
        self.tactic.blockSignals(False)
        self._fill_techniques()

    def _fill_techniques(self) -> None:
        """Techniques under the chosen tactic: the catalogue's plus any an alert carries, with counts."""
        tactic = self.tactic.currentData()
        cur = self.technique.currentData()
        counts: dict[str, int] = {}
        for tac, tid, n in self._mitre_in_use:
            if tactic is None or tac == tactic:
                counts[tid] = counts.get(tid, 0) + n
        ids = set(counts)
        for t in mitre.catalogue().techniques.values():
            if tactic is None or tactic in t.tactics:
                ids.add(t.id)
        self.technique.blockSignals(True)
        self.technique.clear()
        self.technique.addItem("All Techniques", None)
        for tid in sorted(ids):
            n = counts.get(tid)
            self.technique.addItem(f"{tid} · {mitre.name(tid)}" + (f"  ({n})" if n else ""), tid)
        idx = self.technique.findData(cur)
        self.technique.setCurrentIndex(max(0, idx))
        self.technique.blockSignals(False)
        set_prop(self.technique, "state", "active" if self.technique.currentIndex() else "")

    def _load_mitre_options(self) -> None:
        def done(rows: list[tuple[str, str, int]]) -> None:
            if rows != self._mitre_in_use:
                self._mitre_in_use = rows
                self._fill_tactics()
        run_db(self.db.mitre_in_use, on_result=done, owner=self)

    def current_filter(self, with_status: bool = True) -> AlertFilter:
        window = self.time.currentData()
        return AlertFilter(status=self._status if with_status else None, keyword=self.search.text().strip(),
                           category=self.category.currentData(), source=self.source.currentData(),
                           severity=self.severity.currentData(), tactic=self.tactic.currentData(),
                           technique=self.technique.currentData(),
                           ts_from=(time.time() - window) if window else None, limit=1000)

    def filters_description(self) -> str:
        parts = [f"Tab: {dict((s, t) for s, t, _ in TABS)[self._status]}"]
        if self.search.text().strip():
            parts.append(f"Search: '{self.search.text().strip()}'")
        for name, combo, default in (("Category", self.category, 0), ("Source", self.source, 0),
                                     ("Time Range", self.time, DEFAULT_TIME), ("Severity", self.severity, 0),
                                     ("Tactic", self.tactic, 0), ("Technique", self.technique, 0)):
            if combo.currentIndex() != default or name == "Time Range":
                parts.append(f"{name}: {combo.currentText()}")
        return " | ".join(parts)

    def _on_filter_changed(self, *_: Any) -> None:
        for combo, default in self._filter_combos():
            set_prop(combo, "state", "active" if combo.currentIndex() != default else "")
        self.reload()

    @Slot()
    def reset_filters(self) -> None:
        for combo, default in self._filter_combos():
            combo.blockSignals(True)
            combo.setCurrentIndex(default)
            combo.blockSignals(False)
            set_prop(combo, "state", "")
        self._fill_techniques()
        self.search.blockSignals(True)
        self.search.clear()
        self.search.blockSignals(False)
        self.reload()

    @Slot(dict)
    def apply_filters(self, filters: dict[str, Any]) -> None:
        """Inbound route (Dashboard / Coverage drill-downs, Investigation 'Back'):
        {tab, severity, category, source, tactic, technique, time}."""
        for key, combo in (("severity", self.severity), ("category", self.category), ("source", self.source),
                           ("tactic", self.tactic)):
            if key in filters:
                combo.blockSignals(True)
                combo.setCurrentIndex(max(0, combo.findData(filters[key])))
                combo.blockSignals(False)
        if "tactic" in filters or "technique" in filters:
            self._fill_techniques()
        if "technique" in filters:
            tid = filters["technique"]
            if tid is not None and self.technique.findData(tid) < 0:
                self.technique.addItem(f"{tid} · {mitre.name(tid)}", tid)
            self.technique.blockSignals(True)
            self.technique.setCurrentIndex(max(0, self.technique.findData(tid)))
            self.technique.blockSignals(False)
        if filters.get("time") == "all":
            self.time.blockSignals(True)
            self.time.setCurrentIndex(len(TIME_OPTIONS) - 1)
            self.time.blockSignals(False)
        for combo, default in self._filter_combos():
            set_prop(combo, "state", "active" if combo.currentIndex() != default else "")
        if filters.get("tab") in self.tabs:
            self.set_tab(filters["tab"])
        else:
            self.reload()

    def set_tab(self, status: str) -> None:
        self._status = status
        self.tabs[status].setChecked(True)
        self.reload()

    def on_activated(self) -> None:
        self._load_mitre_options()
        self.reload()

    # ------------------------------------------------------------------ data
    def reload(self) -> None:
        self._loaded = True
        self._req += 1
        token = self._req
        f = self.current_filter()
        run_db(self.db.query_alerts, f, on_result=lambda rows, t=token: self._on_rows(t, rows),
               on_error=lambda m: show_toast(self, "Alert query failed: " + m.splitlines()[0], "error"), owner=self)
        self._refresh_counts()

    def _refresh_counts(self) -> None:
        self._count_req += 1
        token = self._count_req
        run_db(self.db.alert_status_counts, self.current_filter(with_status=False),
               on_result=lambda c, t=token: self._on_counts(t, c), owner=self)

    def _on_rows(self, token: int, rows: list[Any]) -> None:
        if token != self._req:
            return
        selected = self._selected_ids()
        self.model.set_rows([a.to_dict() for a in rows])
        self.stack.setCurrentWidget(self.table if rows else self.empty)
        sm = self.table.selectionModel()
        for aid in selected:
            if (i := self.model.find(aid)) >= 0:
                sm.select(self.model.index(i, 0), sm.SelectionFlag.Select | sm.SelectionFlag.Rows)
        self._sync_group_btn()

    def _on_counts(self, token: int, counts: dict[str, int]) -> None:
        if token != self._count_req:
            return
        for status, tab in self.tabs.items():
            tab.set_count(counts.get(status, 0))

    def _matches(self, a: dict[str, Any]) -> bool:
        f = self.current_filter()
        if a["status"] != f.status:
            return False
        for key in ("category", "source", "severity"):
            want = getattr(f, key)
            if want and a.get(key) != want:
                return False
        if f.ts_from is not None and a["created_at"] < f.ts_from:
            return False
        if f.tactic or f.technique:
            tech = (f.technique or "").upper()
            if not any((not f.tactic or t.get("tactic") == f.tactic)
                       and (not tech or t.get("technique_id") == tech
                            or ("." not in tech and str(t.get("technique_id", "")).startswith(tech + ".")))
                       for t in a.get("mitre") or []):
                return False
        kw = f.keyword.lower().lstrip("#")
        if kw:
            digits = kw.removeprefix("alt-").removeprefix("inc-")
            if digits.isdigit():
                return a["id"] == int(digits)
            hay = " ".join(str(a.get(k) or "") for k in ("title", "rule_id", "host", "source_ip", "summary",
                                                          "username", "file_path", "category")).lower()
            return kw in hay
        return True

    @Slot(object)
    def _on_alert_created(self, alert: dict[str, Any]) -> None:
        if not self._loaded:
            return
        if self._matches(alert):
            self.model.upsert(alert)
            self.stack.setCurrentWidget(self.table)
        self._refresh_counts()

    @Slot(int)
    def _on_alert_deleted(self, alert_id: int) -> None:
        self.model.remove(alert_id)
        if self.model.rowCount() == 0:
            self.stack.setCurrentWidget(self.empty)
        self._refresh_counts()

    # ------------------------------------------------------------------ actions
    def _selected_id(self) -> int | None:
        ids = self._selected_ids()
        return ids[0] if ids else None

    def _selected_ids(self) -> list[int]:
        rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
        return [int(r.data(ALERT_ID_ROLE)) for r in sorted(rows, key=lambda r: r.row())]

    def _sync_group_btn(self) -> None:
        n = len(self._selected_ids())
        self.group_btn.setEnabled(n >= 1)
        self.group_btn.setText(f"Group {n} into Incident" if n >= 2 else "Group Selected into Incident")

    def _group_selected(self, ids: list[int] | None = None) -> None:
        ids = ids or self._selected_ids()
        if not ids:
            return

        def load() -> tuple[list[Any], list[Any]]:
            alerts = [a for a in (self.db.get_alert(i) for i in ids) if a is not None]
            return alerts, self.db.open_cases()

        def ask(res: tuple[list[Any], list[Any]]) -> None:
            alerts, cases = res
            if not alerts:
                return
            dlg = GroupIncidentDialog(self, alerts, cases)
            if not dlg.exec():
                return
            members, case_id, new = dlg.result_target()
            run_db(self.controller.group_alerts, members, None if new else case_id, _actor(),
                   on_result=lambda cid: (show_toast(self, f"Grouped into case #{cid}.", "success", 6000,
                                                     action=("Open Case",
                                                             lambda: self.request_investigation.emit(int(cid))))),
                   on_error=lambda m: show_toast(self, m.splitlines()[0].split(": ", 1)[-1], "error"),
                   owner=self)
        run_db(load, on_result=ask, owner=self)

    def _open_row(self, row: int) -> None:
        a = self.model.row(row)
        if a is not None:
            self.request_investigation.emit(int(a["id"]))

    def _context_menu(self, pos: QPoint) -> None:
        index: QModelIndex = self.table.indexAt(pos)
        if not index.isValid():
            return
        a = self.model.row(index.row())
        if a is None:
            return
        aid = int(a["id"])
        selected = self._selected_ids()
        if aid not in selected:
            self.table.selectRow(index.row())
            selected = [aid]
        menu = QMenu(self)
        if len(selected) > 1:
            menu.addAction(load_icon("list", PALETTE["primary_light"]), f"Group {len(selected)} Alerts into Incident…",
                           lambda: self._group_selected(selected))
            menu.exec(self.table.viewport().mapToGlobal(pos))
            return
        menu.addAction(load_icon("shield-search", PALETTE["primary_light"]), "Open in Investigation",
                       lambda: self.request_investigation.emit(aid))
        if a["status"] == "Open":
            menu.addAction(load_icon("user", PALETTE["warning"]), "Claim & Mark In Progress",
                           lambda: self._set_status(aid, "In Progress"))
        if a["status"] != "Resolved":
            menu.addAction(load_icon("check-circle", PALETTE["success"]), "Mark as Resolved…",
                           lambda: self._resolve(aid))
        else:
            menu.addAction(load_icon("refresh", PALETTE["text_soft"]), "Reopen Case",
                           lambda: self._set_status(aid, "Open"))
        menu.addSeparator()
        menu.addAction(load_icon("list", PALETTE["primary_light"]), "Add to Incident…",
                       lambda: self._group_selected([aid]))
        if a.get("incident_id"):
            case = int(a["incident_id"])
            menu.addAction(load_icon("x-circle", PALETTE["text_soft"]), f"Unlink from Case #{case}",
                           lambda: run_db(self.controller.unlink_alert, aid, _actor(),
                                          on_result=lambda c: show_toast(self, f"Alert #{aid} unlinked from case #{c}.",
                                                                         "info"),
                                          on_error=lambda m: show_toast(self, m.splitlines()[0], "error"),
                                          owner=self))
        menu.addSeparator()
        menu.addAction(load_icon("logs-search", PALETTE["primary_light"]), "View Source Logs in Log Explorer",
                       lambda: self.request_logs.emit({"alert_id": aid}))
        menu.exec(self.table.viewport().mapToGlobal(pos))

    def _resolve(self, alert_id: int) -> None:
        if ask_resolve(self, alert_id):
            self._set_status(alert_id, "Resolved")

    def _set_status(self, alert_id: int, status: str) -> None:
        def done(result: tuple[str, str]) -> None:
            old, new = result
            if old != new:
                prefix = "INC" if new != "Open" else "ALT"
                show_toast(self, f"Case #{alert_id} → {new} ({prefix}-{alert_id}).", "success")
        run_db(self.controller.set_status, alert_id, status, on_result=done,
               on_error=lambda m: show_toast(self, "Status change failed: " + m.splitlines()[0], "error"),
               owner=self)

    def _log_manual(self) -> None:
        values = ManualIncidentDialog.ask(self)
        if not values:
            return
        run_db(self.controller.create_manual_incident, values["title"], values["severity"], values["category"],
               values["source"], values["notes"],
               on_result=lambda aid: (show_toast(self, f"Manual incident INC-{aid} created.", "success"),
                                      self.request_investigation.emit(int(aid))),
               on_error=lambda m: show_toast(self, "Could not create the incident: " + m.splitlines()[0], "error"),
               owner=self)

    def _export(self, fmt: str) -> None:
        paths.EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
        default = paths.EXPORTS_DIR / time.strftime(f"alerts_%Y%m%d_%H%M%S.{fmt}")
        filt = "PDF report (*.pdf)" if fmt == "pdf" else "CSV (Excel) (*.csv)"
        target, _ = QFileDialog.getSaveFileName(self, "Export Filtered View", str(default), filt)
        if not target:
            return
        f = self.current_filter()
        desc = self.filters_description()

        def work() -> tuple[str, int]:
            rows = self.db.query_alerts(f)
            return export_alerts(rows, desc, target, fmt), len(rows)

        def done(result: tuple[str, int]) -> None:
            path, n = result
            folder = os.path.dirname(path)
            show_toast(self, f"Exported {n} alert(s) to {os.path.basename(path)}", "success", 6000,
                       action=("Open folder", lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(folder))))
        run_db(work, on_result=done, on_error=lambda m: show_toast(self, "Export failed: " + m.splitlines()[0],
                                                                    "error"), owner=self)
