"""Screen 2 — Log Explorer & Search (states 2A–2E, plan §5.6, UI_SPEC Screen 2).

All SQL runs through ``run_db`` (QThreadPool). Every query carries a request token so
late results from superseded queries (fast typing, rapid paging) are dropped.
"""
from __future__ import annotations

import json
import logging
import math
import time
from typing import Any

from PySide6.QtCore import QModelIndex, QPoint, Qt, Signal, Slot
from PySide6.QtGui import QAction, QGuiApplication, QMouseEvent
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFileDialog, QFrame, QGridLayout, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QMenu, QProgressBar, QPushButton, QSplitter, QStackedWidget, QTableView, QTabWidget, QVBoxLayout, QWidget,
)

from src.core.alert_controller import AlertIncidentController
from src.core.event_bus import bus
from src.core.models import LogEvent, LogPage, LogQuery, strip_requirement_codes
from src.engines import offline_importer
from src.ui.dialogs.custom_range_dialog import CustomRangeDialog
from src.ui.dialogs.import_dialogs import ImportSetupDialog, ImportSummaryDialog
from src.ui.models.log_table_model import (
    COL_CAT, COL_DST_IP, COL_EVENT_ID, COL_FILE, COL_HOST, COL_INGEST, COL_OS, COL_PID, COL_SEV, COL_SRC_IP,
    COL_SUMMARY, COL_TS, COL_USER, COLUMN_LABELS, COLUMNS, DEFAULT_COLUMNS, LOG_ID_ROLE, SEVERITY_ROLE, LogTableModel, format_ts, row_from_event,
    row_matches,
)
from src.ui.theme import PALETTE
from src.ui.widgets.common import (
    Card, Chip, CopyButton, EmptyState, JsonViewer, PageHeader, StatusDot, button, label, set_prop,
    show_toast,
)
from src.ui.widgets.delegates import BadgeDelegate
from src.ui.widgets.icons import icon_size, load_icon
from src.ui.workers import run_db

log = logging.getLogger(__name__)


def _import_actor() -> str:
    import getpass
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001
        return "analyst"

SEVERITY_OPTIONS: list[tuple[str, str | None]] = [
    ("All Severities", None), ("Critical", "CRITICAL"), ("High", "HIGH"), ("Warning", "WARNING"), ("Info", "INFO")]
SOURCE_OPTIONS: list[tuple[str, str | None]] = [("All Sources", None), ("Windows", "Windows"), ("Linux", "Linux")]
INGEST_OPTIONS: list[tuple[str, str | None]] = [
    ("All", None), ("Live (this machine)", "local_os"), ("Imported", "offline_import"), ("Remote Agents", "remote_agent")]
ALL_TIME_INDEX = 4
COLUMNS_SETTING = "log_explorer_columns"
IMPORT_FILTER = ("Log files (*.evtx *.log *.txt *.csv *.json *.jsonl *.ndjson *.gz);;"
                 "Windows event logs (*.evtx);;All files (*)")
CUSTOM = "custom"
TIME_OPTIONS: list[tuple[str, Any]] = [
    ("Last 15 Minutes", 900), ("Last 1 Hour", 3600), ("Last 24 Hours", 86400), ("Last 7 Days", 7 * 86400),
    ("All Time", None), ("Custom Range…", CUSTOM)]
DEFAULT_TIME_INDEX = 2
PAGE_SIZES = (50, 100, 250)


def _blank(v: Any) -> bool:
    return v is None or str(v).strip() in ("", "None", "-")


# ---------------------------------------------------------------------------------- small widgets
class LiveTailToggle(QPushButton):
    """Green '● Live Tail: ON' / amber '● Live Tail: PAUSED (+N new)'."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("LiveTail")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(12, 0, 14, 0)
        lay.setSpacing(8)
        self.dot = StatusDot("active", self)
        self.text = QLabel(self)
        self.text.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        lay.addWidget(self.dot)
        lay.addWidget(self.text)
        self.setFixedHeight(34)
        self.set_live(True)

    def set_live(self, live: bool, pending: int = 0) -> None:
        if live:
            self.text.setText("Live Tail: ON")
            self.setToolTip("New events stream into the top of the table. Click a row or search to pause.")
        else:
            extra = f"  +{pending:,} new" if pending else ""
            self.text.setText(f"Live Tail: PAUSED{extra}")
            self.setToolTip("Click to resume: clears the keyword, jumps to page 1 and streams new events.")
        self.dot.set_state("active" if live else "paused")
        set_prop(self, "state", "on" if live else "paused")
        set_prop(self.text, "state", "on" if live else "paused")
        self.setFixedWidth(self.text.sizeHint().width() + 46)


class LinkLabel(QLabel):
    clicked = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._enabled = False

    def set_link(self, enabled: bool) -> None:
        self._enabled = enabled
        self.setCursor(Qt.CursorShape.PointingHandCursor if enabled else Qt.CursorShape.ArrowCursor)

    def mousePressEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        if self._enabled and event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()
        super().mousePressEvent(event)


class _Field(QWidget):
    """Inspector label/value pair."""

    def __init__(self, title: str, link: bool = False, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(5)
        lay.addWidget(label(title, "section-label"))
        self.value = LinkLabel(self) if link else QLabel(self)
        self.value.setWordWrap(True)
        if not link:
            self.value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        lay.addWidget(self.value)
        lay.addStretch(1)

    def set(self, text: str, role: str = "value") -> None:
        self.value.setText(text)
        set_prop(self.value, "role", role)


# ---------------------------------------------------------------------------------- view
class LogExplorerView(QWidget):
    request_scan = Signal(list, bool)
    request_investigation = Signal(int)
    request_alerts = Signal(dict)

    def __init__(self, ctx: Any, controller: AlertIncidentController, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Page")
        self.ctx = ctx
        self.db = ctx.db
        self.controller = controller

        self._live = True
        self._pending_new = 0
        self._page_index = 0
        self._cursors: list[tuple[float, int] | None] = [None]
        self._page_size = PAGE_SIZES[0]
        self._sort_desc = True
        self._total: int | None = None
        self._count_key: tuple[Any, ...] | None = None
        self._active_keyword = ""
        self._custom_range: tuple[float, float] | None = None
        self._time_index = DEFAULT_TIME_INDEX
        self._evidence: tuple[int, tuple[int, ...]] | None = None   # (alert_id, linked log ids)
        self._req = 0
        self._count_req = 0
        self._inspect_req = 0
        self._loaded = False
        self._selected_id: int | None = None
        self._selected_event: LogEvent | None = None
        self._escalating = False
        self._import_job: offline_importer.ImportJob | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 22, 24, 20)
        root.setSpacing(16)

        header = PageHeader("Log Explorer & Search")
        self.showing = label("", "mono-muted")
        header.add_right(self.showing)
        self.import_btn = button("Import Offline Logs", None, "upload",
                                 tooltip="Import .evtx, syslog, CSV or JSON files from another machine or an "
                                         "earlier time")
        self.import_btn.clicked.connect(self._choose_import)
        self.columns_btn = button("Columns", None, "list", tooltip="Choose which columns the log table shows")
        self.columns_menu = QMenu(self.columns_btn)
        self._column_actions: dict[int, Any] = {}
        for col, text in COLUMN_LABELS.items():
            act = self.columns_menu.addAction(text)
            act.setCheckable(True)
            act.toggled.connect(lambda on, c=col: self._toggle_column(c, on))
            self._column_actions[col] = act
        self.columns_menu.addSeparator()
        self.columns_menu.addAction("Reset to Default", lambda: self._apply_columns(DEFAULT_COLUMNS))
        self.columns_btn.setMenu(self.columns_menu)
        header.add_right(self.columns_btn)
        header.add_right(self.import_btn)
        root.addWidget(header)
        root.addWidget(self._build_filter_card())

        splitter = QSplitter(Qt.Orientation.Vertical, self)
        splitter.setObjectName("PageSplitter")
        splitter.setChildrenCollapsible(False)
        splitter.setHandleWidth(14)
        splitter.addWidget(self._build_table_card())
        splitter.addWidget(self._build_inspector_card())
        # Extra height (maximized / full screen) goes to the table; the inspector keeps its size.
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 0)
        splitter.setSizes([520, 330])
        self.splitter = splitter
        self._split_initialized = False
        self._user_split = False
        splitter.splitterMoved.connect(lambda *_: setattr(self, "_user_split", True))
        root.addWidget(splitter, 1)

        b = bus()
        b.logs_ingested.connect(self._on_logs_ingested)
        self._update_footer()

    # ------------------------------------------------------------------ construction
    def _build_filter_card(self) -> Card:
        card = Card(padding=16)
        row1 = QHBoxLayout()
        row1.setSpacing(10)
        self.search = QLineEdit()
        self.search.setObjectName("SearchBox")
        self.search.setPlaceholderText("Search keywords, IP, user, process, or file path…")
        self.search.addAction(load_icon("search", PALETTE["text_muted"]), QLineEdit.ActionPosition.LeadingPosition)
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumHeight(38)
        self.search.textEdited.connect(self._on_search_edited)
        self.search.textChanged.connect(self._on_search_changed)
        self.search.returnPressed.connect(self.run_search)
        row1.addWidget(self.search, 1)
        self.search_btn = button("Search", "primary")
        self.search_btn.setMinimumHeight(38)
        self.search_btn.clicked.connect(self.run_search)
        row1.addWidget(self.search_btn)
        self.reset_btn = button("Reset")
        self.reset_btn.setMinimumHeight(38)
        self.reset_btn.clicked.connect(self.reset_filters)
        row1.addWidget(self.reset_btn)
        card.body.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(8)
        self.severity = self._combo(SEVERITY_OPTIONS, 150)
        self.source = self._combo(SOURCE_OPTIONS, 150)
        self.ingest = self._combo(INGEST_OPTIONS, 170)
        self.ingest.setToolTip("Where the rows came from: collected live on this machine, imported from a file, "
                               "or sent by a remote agent")
        self.time = self._combo(TIME_OPTIONS, 176)
        self.time.setCurrentIndex(DEFAULT_TIME_INDEX)
        for text, combo in (("Severity:", self.severity), ("Source:", self.source), ("Ingest:", self.ingest),
                            ("Time:", self.time)):
            row2.addWidget(label(text, "muted"))
            row2.addWidget(combo)
            row2.addSpacing(6)
        self.severity.currentIndexChanged.connect(lambda _i: self.run_query(reset_page=True))
        self.source.currentIndexChanged.connect(lambda _i: self.run_query(reset_page=True))
        self.ingest.currentIndexChanged.connect(lambda _i: self.run_query(reset_page=True))
        self.time.activated.connect(self._on_time_activated)
        self.evidence_chip = QPushButton()
        self.evidence_chip.setObjectName("FilterChip")
        self.evidence_chip.setIcon(load_icon("x", PALETTE["primary_light"]))
        self.evidence_chip.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.evidence_chip.setCursor(Qt.CursorShape.PointingHandCursor)
        self.evidence_chip.setToolTip("Showing only the log rows linked to this alert — click to clear")
        self.evidence_chip.clicked.connect(lambda: self._clear_evidence())
        self.evidence_chip.hide()
        row2.addWidget(self.evidence_chip)
        row2.addStretch(1)
        self.live_toggle = LiveTailToggle()
        self.live_toggle.clicked.connect(self._on_live_clicked)
        row2.addWidget(self.live_toggle)
        card.body.addLayout(row2)

        # offline import progress (hidden when idle)
        self.import_strip = QFrame()
        self.import_strip.setProperty("role", "inset")
        il = QHBoxLayout(self.import_strip)
        il.setContentsMargins(12, 8, 8, 8)
        il.setSpacing(12)
        self.import_text = label("", "progress-text")
        il.addWidget(self.import_text)
        self.import_bar = QProgressBar()
        self.import_bar.setRange(0, 100)
        self.import_bar.setTextVisible(False)
        self.import_bar.setFixedHeight(8)
        il.addWidget(self.import_bar, 1)
        self.import_pct = label("0%", "progress-pct")
        il.addWidget(self.import_pct)
        self.import_cancel = button("Cancel", None, "x-circle")
        self.import_cancel.clicked.connect(self._cancel_import)
        il.addWidget(self.import_cancel)
        self.import_strip.hide()
        card.body.addWidget(self.import_strip)
        return card

    @staticmethod
    def _combo(options: list[tuple[str, Any]], width: int) -> QComboBox:
        combo = QComboBox()
        for text, value in options:
            combo.addItem(text, value)
        combo.setMinimumWidth(width)
        combo.setCursor(Qt.CursorShape.PointingHandCursor)
        return combo

    def _build_table_card(self) -> Card:
        card = Card(padding=0)
        card.body.setContentsMargins(0, 0, 0, 0)
        card.body.setSpacing(0)

        self.model = LogTableModel(self)
        self.table = QTableView()
        self.table.setObjectName("LogTable")
        self.table.setModel(self.model)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(False)
        self.table.setWordWrap(False)
        self.table.setMouseTracking(True)
        self.table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.table.setIconSize(icon_size(16))
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(42)
        self.table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._on_context_menu)
        self.table.setItemDelegateForColumn(COL_SEV, BadgeDelegate(SEVERITY_ROLE, self.table))
        hh = self.table.horizontalHeader()
        hh.setHighlightSections(False)
        hh.setSectionsClickable(True)
        hh.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        hh.setStretchLastSection(True)
        hh.setMinimumSectionSize(64)
        for col, width in ((COL_TS, 210), (COL_SEV, 122), (COL_OS, 128), (COL_CAT, 170), (COL_INGEST, 120),
                           (COL_EVENT_ID, 100), (COL_SRC_IP, 140), (COL_DST_IP, 140), (COL_PID, 80),
                           (COL_USER, 150), (COL_HOST, 160), (COL_FILE, 260)):
            hh.resizeSection(col, width)
        hh.moveSection(hh.visualIndex(COL_SUMMARY), len(COLUMNS) - 1)   # the message stays last and stretches
        self._apply_columns(DEFAULT_COLUMNS, save=False)
        run_db(self.db.get_setting, COLUMNS_SETTING, on_result=self._restore_columns, owner=self)
        hh.sectionClicked.connect(self._on_header_clicked)
        self.table.selectionModel().currentRowChanged.connect(self._on_current_row_changed)
        self.table.pressed.connect(lambda _i: self._pause("row selected"))

        self.table_stack = QStackedWidget()
        self.table_stack.addWidget(self.table)
        self.empty_table = EmptyState("search", "No logs match the current filters",
                                      "Try widening the time range, choosing All Severities / All Sources, "
                                      "or clearing the keyword.")
        self.table_stack.addWidget(self.empty_table)
        self.loading = EmptyState("loader", "Loading logs…", "Querying siem_logs.db in the background.")
        self.table_stack.addWidget(self.loading)
        self.table_stack.setCurrentWidget(self.loading)
        card.body.addWidget(self.table_stack, 1)

        footer = QWidget()
        footer.setObjectName("TableFooter")
        fl = QHBoxLayout(footer)
        fl.setContentsMargins(16, 10, 16, 10)
        fl.setSpacing(10)
        self.query_chip = Chip("Query: —", "success")
        fl.addWidget(self.query_chip)
        self.matching = label("", "muted")
        fl.addWidget(self.matching)
        fl.addStretch(1)
        fl.addWidget(label("Rows:", "muted"))
        self.page_size_combo = QComboBox()
        for n in PAGE_SIZES:
            self.page_size_combo.addItem(str(n), n)
        self.page_size_combo.setMinimumWidth(78)
        self.page_size_combo.currentIndexChanged.connect(self._on_page_size)
        fl.addWidget(self.page_size_combo)
        fl.addSpacing(6)
        self.prev_btn = button("Prev", icon="chevron-left")
        self.prev_btn.clicked.connect(self.prev_page)
        fl.addWidget(self.prev_btn)
        self.page_label = label("Page 1 / 1", "mono")
        fl.addWidget(self.page_label)
        self.next_btn = button("Next", icon="chevron-right")
        self.next_btn.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.next_btn.clicked.connect(self.next_page)
        fl.addWidget(self.next_btn)
        card.body.addWidget(footer)
        return card

    def _build_inspector_card(self) -> Card:
        card = Card("Log Event Inspector", padding=20)
        self.inspector_card = card
        self.selected_chip = Chip("Selected Row: —")
        assert card.header_layout is not None
        card.header_layout.insertWidget(1, self.selected_chip)
        self.scan_btn = button("Scan Referenced File", icon="scanner")
        self.scan_btn.setEnabled(False)
        self.scan_btn.setToolTip("Enabled when the selected event references a file path")
        self.scan_btn.clicked.connect(self._scan_referenced_file)
        card.add_header_widget(self.scan_btn)
        self.escalate_btn = button("Escalate to Incident", "primary", "bell-alert")
        self.escalate_btn.setEnabled(False)
        self.escalate_btn.clicked.connect(self._escalate_selected)
        card.add_header_widget(self.escalate_btn)
        card.body.setContentsMargins(0, 0, 0, 0)

        self.inspector_stack = QStackedWidget()
        self.inspector_empty = EmptyState("logs-search", "Select a row to inspect",
                                          "Parsed fields and the raw log payload of the selected event appear here.")
        self.inspector_stack.addWidget(self.inspector_empty)

        self.tabs = QTabWidget()
        self.tabs.setObjectName("InspectorTabs")
        self.tabs.setDocumentMode(True)
        self.tabs.tabBar().setDrawBase(False)
        fields_page = QWidget()
        grid = QGridLayout(fields_page)
        grid.setContentsMargins(20, 18, 20, 18)
        grid.setHorizontalSpacing(28)
        grid.setVerticalSpacing(16)
        self.f_ts = _Field("TIMESTAMP")
        self.f_host = _Field("HOST")
        self.f_event = _Field("EVENT ID")
        self.f_ip = _Field("SOURCE IP", link=True)
        self.f_user = _Field("USERNAME", link=True)
        self.f_rule = _Field("RULE MATCH")
        self.f_proc = _Field("PROCESS / COMMAND")
        self.f_path = _Field("FILE PATH")
        self.f_channel = _Field("CHANNEL")
        self._fields = (self.f_ts, self.f_host, self.f_event, self.f_ip, self.f_user, self.f_rule,
                        self.f_proc, self.f_path, self.f_channel)
        self._fields_grid = grid
        self._compact: bool | None = None
        self._layout_fields(compact=False)
        self.f_ip.value.clicked.connect(lambda: self._filter_by(self._selected_event.source_ip
                                                                if self._selected_event else None))
        self.f_user.value.clicked.connect(lambda: self._filter_by(self._selected_event.username
                                                                  if self._selected_event else None))
        self.tabs.addTab(fields_page, "Parsed Fields")

        raw_page = QWidget()
        rl = QGridLayout(raw_page)
        rl.setContentsMargins(20, 16, 20, 16)
        self.raw_view = JsonViewer()
        rl.addWidget(self.raw_view, 0, 0)
        self.copy_raw = CopyButton(lambda: self.raw_view.toPlainText(), "Copy Raw Log")
        holder = QWidget()
        hl = QHBoxLayout(holder)
        hl.setContentsMargins(0, 10, 24, 0)   # clear of the border and the scrollbar
        hl.addWidget(self.copy_raw)
        rl.addWidget(holder, 0, 0, Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignRight)
        self.tabs.addTab(raw_page, "Raw Log Payload")

        norm_page = QWidget()
        nl = QGridLayout(norm_page)
        nl.setContentsMargins(20, 16, 20, 16)
        self.norm_view = JsonViewer()
        self.norm_view.setToolTip("The event in Cerberus's normalized schema, the same shape remote agents send")
        nl.addWidget(self.norm_view, 0, 0)
        self.copy_norm = CopyButton(lambda: self.norm_view.toPlainText(), "Copy JSON")
        nholder = QWidget()
        nhl = QHBoxLayout(nholder)
        nhl.setContentsMargins(0, 10, 24, 0)
        nhl.addWidget(self.copy_norm)
        nl.addWidget(nholder, 0, 0, Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignRight)
        self.tabs.addTab(norm_page, "Normalized JSON")
        self.inspector_stack.addWidget(self.tabs)
        card.body.addWidget(self.inspector_stack, 1)
        return card

    # ------------------------------------------------------------------ activation / routing
    # ------------------------------------------------------------------ responsive layout
    COMPACT_BELOW = 820   # page height (px) below which the inspector goes compact

    def _layout_fields(self, compact: bool) -> None:
        """3 × 3 field grid normally; 5 columns × 2 rows on short windows."""
        if compact == self._compact:
            return
        self._compact = compact
        grid = self._fields_grid
        for f in self._fields:
            grid.removeWidget(f)
        for r in range(4):
            grid.setRowStretch(r, 0)
        for c in range(5):
            grid.setColumnStretch(c, 0)
        cols = 5 if compact else 3
        for i, f in enumerate(self._fields):
            grid.addWidget(f, i // cols, i % cols)
        for c in range(cols):
            grid.setColumnStretch(c, 1)
        rows = (len(self._fields) + cols - 1) // cols
        grid.setRowStretch(rows, 1)  # keep the fields packed at the top when the pane is tall
        grid.setContentsMargins(20, 12 if compact else 18, 20, 12 if compact else 18)
        grid.setVerticalSpacing(10 if compact else 16)
        grid.setHorizontalSpacing(20 if compact else 28)

    def _apply_split(self) -> None:
        """Default split: inspector ≈35 % of the height (250–360 px), 215 px when compact.
        Once the analyst drags the handle their split is kept."""
        if self._user_split or self.splitter.height() <= 200:
            return
        total = sum(self.splitter.sizes())
        inspector = 215 if self._compact else max(250, min(360, int(total * 0.35)))
        self.splitter.setSizes([total - inspector, inspector])
        self._split_initialized = True

    def resizeEvent(self, event: Any) -> None:  # noqa: N802
        super().resizeEvent(event)
        compact = self.height() < self.COMPACT_BELOW
        if compact != self._compact:
            self._layout_fields(compact)
            if self.isVisible():
                self._apply_split()

    def showEvent(self, event: Any) -> None:  # noqa: N802
        super().showEvent(event)
        if not self._split_initialized:
            self._layout_fields(self.height() < self.COMPACT_BELOW)
            self._apply_split()

    def on_activated(self) -> None:
        if not self._loaded:
            self.run_query(reset_page=True)

    @Slot(dict)
    def apply_filters(self, filters: dict[str, Any]) -> None:
        """Inbound route (plan §3.2): {keyword?, severity?, source?, ts_from?, ts_to?, live_tail?}."""
        blockers = [self.severity.blockSignals(True), self.source.blockSignals(True), self.ingest.blockSignals(True)]
        try:
            if "severity" in filters:
                self.severity.setCurrentIndex(max(0, self.severity.findData(filters["severity"])))
            if "source" in filters:
                self.source.setCurrentIndex(max(0, self.source.findData(filters["source"])))
            if "ingest" in filters:
                self.ingest.setCurrentIndex(max(0, self.ingest.findData(filters["ingest"])))
        finally:
            self.severity.blockSignals(blockers[0])
            self.source.blockSignals(blockers[1])
            self.ingest.blockSignals(blockers[2])
        if filters.get("time") == "all":
            self._custom_range = None
            self.time.setCurrentIndex(ALL_TIME_INDEX)
            self._time_index = ALL_TIME_INDEX
        if filters.get("ts_from") is not None or filters.get("ts_to") is not None:
            self._set_custom_range(float(filters.get("ts_from") or 0.0), float(filters.get("ts_to") or time.time()))
        if filters.get("live_tail"):
            self._resume_live()
            return
        if filters.get("alert_id") is not None:
            self._load_evidence(int(filters["alert_id"]))
            return
        if "keyword" in filters:
            self._clear_evidence(requery=False)
            self.search.blockSignals(True)
            self.search.setText(str(filters["keyword"] or ""))
            self.search.blockSignals(False)
            self._active_keyword = str(filters["keyword"] or "").strip()
            if filters["keyword"]:
                self._pause("filter applied")
        self.run_query(reset_page=True)

    # ------------------------------------------------------------------ columns
    def _visible_columns(self) -> list[int]:
        return [c for c in range(len(COLUMNS)) if not self.table.isColumnHidden(c)]

    def _apply_columns(self, cols: Any, save: bool = True) -> None:
        want = {c for c in cols if 0 <= c < len(COLUMNS)} or set(DEFAULT_COLUMNS)
        for c in range(len(COLUMNS)):
            self.table.setColumnHidden(c, c not in want)
            act = self._column_actions.get(c)
            if act is not None:
                act.blockSignals(True)
                act.setChecked(c in want)
                act.blockSignals(False)
        if save:
            self._save_columns()

    def _toggle_column(self, col: int, on: bool) -> None:
        if not on and len(self._visible_columns()) <= 1:         # keep at least one column
            act = self._column_actions[col]
            act.blockSignals(True)
            act.setChecked(True)
            act.blockSignals(False)
            return
        self.table.setColumnHidden(col, not on)
        self._save_columns()

    def _save_columns(self) -> None:
        names = json.dumps([COLUMNS[c] for c in self._visible_columns()])
        run_db(self.db.set_setting, COLUMNS_SETTING, names, owner=self)

    def _restore_columns(self, text: str | None) -> None:
        if not text:
            return
        try:
            names = json.loads(text)
        except ValueError:
            return
        cols = [COLUMNS.index(n) for n in names if isinstance(n, str) and n in COLUMNS]
        if cols:
            self._apply_columns(cols, save=False)

    # ------------------------------------------------------------------ offline import (FR-04)
    def _choose_import(self) -> None:
        if self._import_job is not None:
            return
        path, _ = QFileDialog.getOpenFileName(self, "Import Offline Logs", "", IMPORT_FILTER)
        if not path:
            return
        self.import_btn.setEnabled(False)
        self._set_import_progress(f"Checking {path.replace(chr(92), '/').rsplit('/', 1)[-1]}…", 0)
        run_db(offline_importer.prepare_import, self.db, path, self.ctx.config.thresholds,
               on_result=self._on_prepared, on_error=self._on_prepare_failed, owner=self)

    def _on_prepare_failed(self, message: str) -> None:
        self._import_idle()
        show_toast(self, message.splitlines()[0].split(": ", 1)[-1], "error", 6000)

    def _on_prepared(self, prep: offline_importer.Prepared) -> None:
        if prep.error:
            self._import_idle()
            show_toast(self, prep.error, "error", 6000)
            return
        dlg = ImportSetupDialog(self, prep)
        if not dlg.exec():
            self._import_idle()
            return
        opts = offline_importer.ImportOptions(
            path=prep.path, fmt=prep.fmt or "", sha256=prep.sha256, size=prep.size,
            detections=dlg.detect.isChecked(), csv_mapping=dlg.mapping() or None,
            csv_time_format=dlg.time_format(), csv_os=dlg.os_source(), actor=_import_actor())
        job = offline_importer.ImportJob(self.db, self.ctx.config.thresholds, self.controller, opts, self)
        job.progressed.connect(self._on_import_progress)
        job.completed.connect(self._on_import_done)
        job.finished.connect(job.deleteLater)
        self._import_job = job
        self.import_cancel.setEnabled(True)
        self._set_import_progress(f"Reading {prep.file_name}…", 0)
        job.start()

    def _set_import_progress(self, text: str, pct: int) -> None:
        self.import_strip.show()
        self.import_text.setText(text)
        self.import_bar.setValue(pct)
        self.import_pct.setText(f"{pct}%")

    @Slot(object)
    def _on_import_progress(self, p: dict[str, Any]) -> None:
        if p["phase"] == "reading":
            text = (f"Reading {self._import_job.opts.path.replace(chr(92), '/').rsplit('/', 1)[-1] if self._import_job else ''}"
                    f" — {p['processed']:,} records, {p['skipped']:,} skipped")
        else:
            text = f"Running detections — {p['processed']:,} / {p['imported']:,} events, {p['alerts']} alert(s)"
        self._set_import_progress(text, int(p["percent"]))

    def _cancel_import(self) -> None:
        if self._import_job is not None:
            self._import_job.cancel()
            self.import_cancel.setEnabled(False)
            self.import_text.setText("Cancelling…")

    @Slot(object)
    def _on_import_done(self, summary: dict[str, Any]) -> None:
        self._import_job = None
        self._import_idle()
        bus().logs_imported.emit(summary)
        dlg = ImportSummaryDialog(self, summary)
        dlg.exec()
        if dlg.choice == "logs":
            self._clear_evidence(requery=False)
            self.apply_filters({"ingest": "offline_import", "time": "all", "keyword": ""})
        elif dlg.choice == "alerts":
            self.request_alerts.emit({"time": "all", "tab": "Open"})
        elif self._loaded:
            self.run_query(reset_page=True)

    def _import_idle(self) -> None:
        self.import_strip.hide()
        self.import_btn.setEnabled(True)

    # ------------------------------------------------------------------ alert evidence pivot (Pass 4)
    def _load_evidence(self, alert_id: int) -> None:
        """'View Source Logs' / 'Open All in Log Explorer': only the alert's linked log rows."""
        def fetch() -> tuple[list[int], str | None]:
            ids = self.db.linked_log_ids(alert_id)
            a = self.db.get_alert(alert_id)
            return ids, (a.source_ip or a.username) if a is not None else None

        def done(result: tuple[list[int], str | None]) -> None:
            ids, fallback = result
            self._pause("alert evidence")
            if not ids:   # nothing linked (e.g. manual case): fall back to the alert's IP / user
                self._clear_evidence(requery=False)
                self.search.setText(fallback or "")
                self._active_keyword = (fallback or "").strip()
                if fallback:
                    show_toast(self, f"Alert #{alert_id} has no linked logs — searching for '{fallback}'.", "info")
                self.run_query(reset_page=True)
                return
            self._evidence = (alert_id, tuple(ids))
            self._active_keyword = ""
            self.search.blockSignals(True)
            self.search.clear()
            self.search.blockSignals(False)
            all_time = next(i for i, (_t, v) in enumerate(TIME_OPTIONS) if v is None)
            self.time.setCurrentIndex(all_time)
            self._time_index = all_time
            self.evidence_chip.setText(f"Evidence of Alert #{alert_id} ({len(ids)})")
            self.evidence_chip.show()
            self.run_query(reset_page=True)

        run_db(fetch, on_result=done, owner=self)

    def _clear_evidence(self, requery: bool = True) -> None:
        if self._evidence is None:
            return
        self._evidence = None
        self.evidence_chip.hide()
        if requery:
            self.run_query(reset_page=True)

    # ------------------------------------------------------------------ query building
    def _time_bounds(self) -> tuple[float | None, float | None]:
        value = self.time.itemData(self._time_index)
        if value == CUSTOM and self._custom_range:
            return self._custom_range
        if isinstance(value, int):
            return time.time() - value, None
        return None, None

    def _build_query(self) -> LogQuery:
        ts_from, ts_to = self._time_bounds()
        return LogQuery(keyword=self._active_keyword, severity=self.severity.currentData(),
                        os_source=self.source.currentData(), ingest_source=self.ingest.currentData(),
                        ts_from=ts_from, ts_to=ts_to,
                        sort_desc=self._sort_desc, page_size=self._page_size,
                        after=self._cursors[self._page_index] if self._page_index < len(self._cursors) else None,
                        page_index=self._page_index,
                        log_ids=self._evidence[1] if self._evidence else None)

    def _filter_key(self) -> tuple[Any, ...]:
        return (self._active_keyword, self.severity.currentData(), self.source.currentData(),
                self.ingest.currentData(), self._time_index, self._custom_range, self._evidence)

    def run_query(self, reset_page: bool = False) -> None:
        if reset_page:
            self._page_index = 0
            self._cursors = [None]
        self._loaded = True
        q = self._build_query()
        self._req += 1
        token = self._req
        self.search_btn.setEnabled(True)
        run_db(self.db.search_logs, q, on_result=lambda page, t=token: self._on_page(t, page),
               on_error=lambda msg, t=token: self._on_query_error(t, msg), owner=self)
        key = self._filter_key()
        if key != self._count_key or self._total is None:
            self._count_key = key
            self._total = None
            self._count_req += 1
            ctoken = self._count_req
            run_db(self.db.count_logs_matching, q, on_result=lambda n, t=ctoken: self._on_count(t, n),
                   on_error=lambda msg: log.warning("count failed: %s", msg.splitlines()[0]), owner=self)
        self._update_footer()

    @Slot()
    def run_search(self) -> None:
        self._active_keyword = self.search.text().strip()
        self._pause("search")
        self.run_query(reset_page=True)

    @Slot()
    def reset_filters(self) -> None:
        for combo, idx in ((self.severity, 0), (self.source, 0), (self.ingest, 0)):
            combo.blockSignals(True)
            combo.setCurrentIndex(idx)
            combo.blockSignals(False)
        self._custom_range = None
        self.time.setItemText(len(TIME_OPTIONS) - 1, TIME_OPTIONS[-1][0])
        self.time.setCurrentIndex(DEFAULT_TIME_INDEX)
        self._time_index = DEFAULT_TIME_INDEX
        self._resume_live()

    # ------------------------------------------------------------------ results
    def _on_page(self, token: int, page: LogPage) -> None:
        if token != self._req:
            return  # superseded
        rows = [row_from_event(e) for e in page.rows]
        self.model.set_rows(rows)
        if self._page_index == 0 and self._live:
            self._pending_new = 0
        self.query_chip.setText(f"Query: {page.elapsed_s:.2f}s")
        self.query_chip.set_state("success" if page.elapsed_s < 2.0 else "warning")
        self.table_stack.setCurrentWidget(self.table if rows else self.empty_table)
        self._restore_selection()
        self._update_footer()

    def _on_count(self, token: int, total: int) -> None:
        if token != self._count_req:
            return
        self._total = int(total)
        self._update_footer()

    def _on_query_error(self, token: int, message: str) -> None:
        if token != self._req:
            return
        self.query_chip.setText("Query failed")
        self.query_chip.set_state("critical")
        show_toast(self, "Log query failed: " + message.splitlines()[0], "error", 6000)

    def _restore_selection(self) -> None:
        target = self._selected_id
        row = self.model.find_row(target) if target is not None else -1
        sm = self.table.selectionModel()
        if row >= 0:
            sm.blockSignals(True)
            self.table.selectRow(row)
            sm.blockSignals(False)
        elif self.model.rowCount() > 0:
            self.table.selectRow(0)   # 2A / 2B: first row inspected after a (new) query
        else:
            sm.blockSignals(True)
            self.table.clearSelection()
            sm.blockSignals(False)

    def _update_footer(self) -> None:
        n = self.model.rowCount()
        start = self._page_index * self._page_size
        total = self._total
        filtered = bool(self._active_keyword or self.severity.currentData() or self.source.currentData()
                        or self._time_index != DEFAULT_TIME_INDEX or self._evidence)
        noun = "matching logs" if filtered else "logs"
        total_txt = f"{total:,}" if total is not None else "…"
        self.showing.setText(f"Showing {start + 1 if n else 0}-{start + n} of {total_txt} {noun}")
        self.matching.setText(f"{total_txt} matching records")
        pages = max(1, math.ceil(total / self._page_size)) if total is not None else None
        self.page_label.setText(f"Page {self._page_index + 1} / {f'{pages:,}' if pages else '…'}")
        self.prev_btn.setEnabled(self._page_index > 0)
        if total is not None:
            self.next_btn.setEnabled(start + n < total and n == self._page_size)
        else:
            self.next_btn.setEnabled(n == self._page_size)

    # ------------------------------------------------------------------ live tail
    @Slot(object)
    def _on_logs_ingested(self, rows: list[dict[str, Any]]) -> None:
        if not self._loaded:
            return
        ts_from, ts_to = self._time_bounds()
        sev, src = self.severity.currentData(), self.source.currentData()
        ingest = self.ingest.currentData()
        matching = [r for r in rows if row_matches(r, sev, src, ts_from, ts_to, ingest)]
        if not matching:
            return
        if self._live and self._page_index == 0 and not self._active_keyword and self._sort_desc \
                and self._evidence is None:
            was_empty = self.model.rowCount() == 0
            sb = self.table.verticalScrollBar()
            pinned = sb.value() <= sb.minimum()
            self.model.prepend_live(matching, self._page_size)
            if pinned:  # Live Tail keeps the newest row in view
                self.table.scrollToTop()
            if self._total is not None:
                self._total += len(matching)
            if was_empty:
                self.table_stack.setCurrentWidget(self.table)
                self._restore_selection()
            self._update_footer()
        else:
            self._pending_new += len(matching)
            if not self._live:
                self.live_toggle.set_live(False, self._pending_new)

    def _pause(self, reason: str) -> None:
        if self._live:
            self._live = False
            self._pending_new = 0
            log.debug("Live tail paused (%s)", reason)
            self.live_toggle.set_live(False)

    def _resume_live(self) -> None:
        self._clear_evidence(requery=False)
        self._live = True
        self._pending_new = 0
        self._active_keyword = ""
        self.search.blockSignals(True)
        self.search.clear()
        self.search.blockSignals(False)
        self._sort_desc = True
        self.model.set_sort_desc(True)
        self.live_toggle.set_live(True)
        self.run_query(reset_page=True)

    @Slot()
    def _on_live_clicked(self) -> None:
        if self._live:
            self._pause("toggle")
        else:
            self._resume_live()

    # ------------------------------------------------------------------ filter / paging handlers
    def _on_search_edited(self, _text: str) -> None:
        self._pause("typing")

    def _on_search_changed(self, text: str) -> None:
        if not text and self._active_keyword:  # cleared with the ✕ button
            self._active_keyword = ""
            self.run_query(reset_page=True)

    def _on_time_activated(self, index: int) -> None:
        if self.time.itemData(index) == CUSTOM:
            picked = CustomRangeDialog.pick(self, *(self._custom_range or (None, None)))
            if picked is None:
                self.time.setCurrentIndex(self._time_index)
                return
            self._set_custom_range(*picked)
        else:
            self._time_index = index
        self.run_query(reset_page=True)

    def _set_custom_range(self, ts_from: float, ts_to: float) -> None:
        self._custom_range = (ts_from, ts_to)
        idx = len(TIME_OPTIONS) - 1
        self.time.setItemText(idx, f"{format_ts(ts_from)[5:16]} → {format_ts(ts_to)[5:16]}")
        self.time.setCurrentIndex(idx)
        self._time_index = idx

    def _on_page_size(self, _index: int) -> None:
        self._page_size = int(self.page_size_combo.currentData())
        self.run_query(reset_page=True)

    def next_page(self) -> None:
        last = self.model.row_dict(self.model.rowCount() - 1)
        if last is None:
            return
        self._pause("paging")
        cursor = (float(last["ts"]), int(last["id"]))
        self._page_index += 1
        del self._cursors[self._page_index:]
        self._cursors.append(cursor)
        self.run_query()

    def prev_page(self) -> None:
        if self._page_index == 0:
            return
        self._pause("paging")
        self._page_index -= 1
        del self._cursors[self._page_index + 1:]
        self.run_query()

    def _on_header_clicked(self, section: int) -> None:
        if section != COL_TS:
            return
        self._sort_desc = not self._sort_desc
        self.model.set_sort_desc(self._sort_desc)
        if not self._sort_desc:
            self._pause("sorted oldest first")
        self.run_query(reset_page=True)

    # ------------------------------------------------------------------ selection & inspector
    def _on_current_row_changed(self, current: QModelIndex, _previous: QModelIndex) -> None:
        if not current.isValid():
            return
        log_id = current.data(LOG_ID_ROLE)
        if log_id is None or log_id == self._selected_id and self._selected_event is not None:
            return
        self._selected_id = int(log_id)
        self.selected_chip.setText(f"Selected Row: #{self._selected_id:,}")
        self._inspect_req += 1
        token = self._inspect_req
        run_db(self.db.get_log, self._selected_id, on_result=lambda ev, t=token: self._show_event(t, ev),
               owner=self)

    def _show_event(self, token: int, ev: LogEvent | None) -> None:
        if token != self._inspect_req:
            return
        self._selected_event = ev
        if ev is None:
            self.inspector_stack.setCurrentWidget(self.inspector_empty)
            self.scan_btn.setEnabled(False)
            self.escalate_btn.setEnabled(False)
            return
        self.inspector_stack.setCurrentWidget(self.tabs)
        self.f_ts.set(format_ts(ev.ts, ms=True), "value-mono")
        host = ev.host or "—"
        self.f_host.set(f"{host} ({ev.host_os})" if ev.host_os else host)
        label_txt = f"{ev.event_id} ({ev.event_label})" if ev.event_label and ev.event_label != ev.event_id \
            else (ev.event_id or "—")
        self.f_event.set(label_txt, "value-mono")
        ip_link = not _blank(ev.source_ip) and ev.source_ip != "Local"
        self.f_ip.set(ev.source_ip or "—", "value-link" if ip_link else "value-mono")
        self.f_ip.value.set_link(ip_link)
        self.f_ip.value.setToolTip("Filter logs by this IP" if ip_link else "")
        user_link = not _blank(ev.username)
        self.f_user.set(ev.username or "—", "value-link" if user_link else "value-muted")
        self.f_user.value.set_link(user_link)
        self.f_user.value.setToolTip("Filter logs by this user" if user_link else "")
        if ev.rule_match:
            self.f_rule.set(strip_requirement_codes(ev.rule_match), "value-critical" if ev.severity in ("CRITICAL", "HIGH") else "value-accent")
        else:
            self.f_rule.set("—", "value-muted")
        self.f_proc.set(ev.process or "—", "value-mono" if ev.process else "value-muted")
        has_path = not _blank(ev.file_path)
        self.f_path.set(ev.file_path if has_path else "None", "value-link-mono" if has_path else "value-muted-mono")
        self.f_channel.set(ev.channel or "—", "value-mono" if ev.channel else "value-muted")
        self.raw_view.set_payload(ev.raw)
        try:
            self.norm_view.set_payload(ev.to_normalized_dict())
        except Exception:  # noqa: BLE001 - a display helper must never break the inspector
            self.norm_view.setPlainText("(this event could not be shown in the normalized schema)")
        self.scan_btn.setEnabled(has_path)
        set_prop(self.scan_btn, "variant", "accent" if has_path else "")
        self.scan_btn.setIcon(load_icon("scanner", PALETTE["primary_light"] if has_path else PALETTE["text_faint"]))
        self.escalate_btn.setEnabled(not self._escalating)

    def _scan_referenced_file(self) -> None:
        ev = self._selected_event
        if ev is None or _blank(ev.file_path):
            return
        self.request_scan.emit([ev.file_path], True)

    def _escalate_selected(self) -> None:
        if self._selected_id is not None:
            self.escalate(self._selected_id)

    def escalate(self, log_id: int) -> None:
        if self._escalating:
            return
        self._escalating = True
        self.escalate_btn.setEnabled(False)

        def done(result: tuple[int, bool]) -> None:
            self._escalating = False
            self.escalate_btn.setEnabled(self._selected_event is not None)
            alert_id, created = result
            if created:
                show_toast(self, f"Log #{log_id:,} escalated to ALT-{alert_id} (Open). Opening investigation…",
                           "success")
            else:
                show_toast(self, f"Log #{log_id:,} is already escalated as alert #{alert_id}.", "info")
            self.request_investigation.emit(alert_id)

        def failed(message: str) -> None:
            self._escalating = False
            self.escalate_btn.setEnabled(self._selected_event is not None)
            show_toast(self, "Escalation failed: " + message.splitlines()[0], "error", 6000)

        run_db(self.controller.escalate_log, log_id, on_result=done, on_error=failed, owner=self)

    # ------------------------------------------------------------------ context menu (2E)
    def _on_context_menu(self, pos: QPoint) -> None:
        index = self.table.indexAt(pos)
        if not index.isValid():
            return
        self._pause("context menu")
        self.table.selectRow(index.row())
        row = self.model.row_dict(index.row())
        if row is None:
            return
        menu = QMenu(self)
        ip, user = row.get("source_ip"), row.get("username")
        ip_ok = not _blank(ip) and ip != "Local"
        a_ip = QAction(load_icon("filter", PALETTE["primary_light"]),
                       f"Filter by Source IP ({ip})" if ip_ok else "Filter by Source IP", menu)
        a_ip.setEnabled(ip_ok)
        a_ip.triggered.connect(lambda: self._filter_by(ip))
        a_user = QAction(load_icon("user", PALETTE["primary_light"]),
                         f"Filter by Username ({user})" if not _blank(user) else "Filter by Username", menu)
        a_user.setEnabled(not _blank(user))
        a_user.triggered.connect(lambda: self._filter_by(user))
        a_copy = QAction(load_icon("copy", PALETTE["text_soft"]), "Copy Normalized Summary", menu)
        a_copy.triggered.connect(lambda: self._copy_summary(row.get("summary") or ""))
        a_esc = QAction(load_icon("bell-alert", PALETTE["critical"]), "Escalate to Incident", menu)
        a_esc.triggered.connect(lambda: self.escalate(int(row["id"])))
        for a in (a_ip, a_user, a_copy):
            menu.addAction(a)
        menu.addSeparator()
        menu.addAction(a_esc)
        menu.exec(self.table.viewport().mapToGlobal(pos))

    def _filter_by(self, value: str | None) -> None:
        if _blank(value):
            return
        self.search.setText(str(value))
        self.run_search()

    def _copy_summary(self, text: str) -> None:
        QGuiApplication.clipboard().setText(text)
        show_toast(self, "Normalized summary copied to clipboard", "success", 2000)
