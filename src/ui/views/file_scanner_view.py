"""Screen 3 — Malware File Scanner (states 3A–3E, plan §6.4, UI_SPEC Screen 3).

Scanning runs on the engine's dedicated QThread; folder expansion, DB reads and report
exports run on the pool via ``run_db``. The view only reacts to EventBus signals
(scan_progress / scan_file_done / scan_batch_done / rules_reloaded).
"""
from __future__ import annotations

import logging
import os
import time
from pathlib import Path
from typing import Any

from PySide6.QtCore import QModelIndex, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QDesktopServices, QDragEnterEvent, QDragLeaveEvent, QDropEvent, QMouseEvent
from PySide6.QtWidgets import (
    QAbstractItemView, QFileDialog, QFrame, QHBoxLayout, QHeaderView, QLabel, QMenu, QProgressBar, QPushButton,
    QScrollArea, QSizePolicy, QStackedWidget, QTableView, QVBoxLayout, QWidget,
)

from src.core import paths
from src.core.alert_controller import AlertIncidentController
from src.core.event_bus import bus
from src.core.models import format_alert_id
from src.core.report_exporter import export_scan_report, format_size
from src.engines.malware_scanner import MalwareScannerEngine, auto_scan_origin, expand_paths
from src.ui.models.scan_queue_model import (
    CANCELLED, COL_NAME, COL_TIME, COL_VERDICT, QUEUED, ROW_ROLE, SCANNING, STATUS_ROLE, ScanQueueModel,
)
from src.ui.theme import PALETTE
from src.ui.widgets.common import (
    Card, Chip, CopyButton, Divider, EmptyState, PageHeader, SeverityBadge, StatusDot, button, clear_layout, label,
    set_prop, show_toast,
)
from src.ui.widgets.delegates import BadgeDelegate
from src.ui.widgets.icons import icon_size, load_icon, load_pixmap
from src.ui.workers import run_db

log = logging.getLogger(__name__)

_VERDICT_ICONS = {"MALICIOUS": ("shield-x", "critical_light"), "SUSPICIOUS": ("alert-triangle", "warning_light"),
                  "CLEAN": ("shield-check", "success_light"), "ERROR": ("x-circle", "text_soft")}


def _breakable(text: str, every: int = 4) -> str:
    """Insert zero-width spaces so a 64-char hash wraps inside a QLabel."""
    return "​".join(text[i:i + every] for i in range(0, len(text), every))


def _breakable_path(path: str) -> str:
    """Allow wrapping after path separators (long paths have no spaces)."""
    return path.replace("\\", "\\​").replace("/", "/​")


def _shrinkable(lbl: QLabel) -> QLabel:
    """Wrapping label that never forces its container wider than the pane (no horizontal clipping)."""
    lbl.setWordWrap(True)
    lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
    lbl.setMinimumWidth(40)
    return lbl


# ---------------------------------------------------------------------------------- header pills
class _Pill(QFrame):
    def __init__(self, state: str | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("role", "pill")
        if state:
            self.setProperty("state", state)
        self.lay = QHBoxLayout(self)
        self.lay.setContentsMargins(12, 5, 12, 5)
        self.lay.setSpacing(8)


class RulesPill(_Pill):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(None, parent)
        ic = QLabel(self)
        ic.setPixmap(load_pixmap("shield", PALETTE["primary_light"], 14))
        self.lay.addWidget(ic)
        self.text = label("Active Rules: …", "pill-mono")
        self.lay.addWidget(self.text)

    def set_summary(self, summary: dict[str, Any]) -> None:
        self.text.setText(f"Active Rules: {summary.get('yara_rules', 0):,} YARA | "
                          f"{summary.get('hash_count', 0):,} Hashes")
        bad = summary.get("invalid_files") or []
        self.setToolTip("Invalid rule files skipped: " + ", ".join(bad) if bad else
                        "Compiled yara_x rules and SHA-256 Threat DB entries used for every scan")


class IsolationPill(_Pill):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__("active", parent)
        self.lay.addWidget(StatusDot("active", self))
        self.lay.addWidget(label("Isolated Raw-Byte Mode: Active", "pill-success"))
        self.setToolTip("Files are only read as raw bytes (open(path, 'rb')): never executed, imported or opened "
                        "by another program. No network calls.")


# ---------------------------------------------------------------------------------- drop zone
class DropZone(QFrame):
    files_dropped = Signal(list)
    pick_files = Signal()
    pick_folder = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("role", "dropzone")
        self.setAcceptDrops(True)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 24, 24, 24)
        lay.setSpacing(8)
        self._lay = lay
        tile = QLabel(self)
        self._tile = tile
        tile.setProperty("role", "icon-tile")
        tile.setFixedSize(44, 44)
        tile.setAlignment(Qt.AlignmentFlag.AlignCenter)
        tile.setPixmap(load_pixmap("shield-lock", PALETTE["primary_light"], 22))
        lay.addWidget(tile, 0, Qt.AlignmentFlag.AlignHCenter)
        lay.addSpacing(6)
        title = label("Drag & Drop Suspicious Files or Folder Here (Max 50 Files)", "dropzone-title")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(title)
        sub = label("Offline Raw-Byte Mode · Zero internet calls and zero risk of binary execution", "muted")
        sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(sub)
        lay.addSpacing(8)
        row = QHBoxLayout()
        row.setSpacing(12)
        row.addStretch(1)
        self.files_btn = button("Select File(s)", "primary", "file-plus")
        self.files_btn.clicked.connect(self.pick_files)
        self.folder_btn = button("Select Folder", None, "folder-open")
        self.folder_btn.clicked.connect(self.pick_folder)
        row.addWidget(self.files_btn)
        row.addWidget(self.folder_btn)
        row.addStretch(1)
        lay.addLayout(row)

    def set_compact(self, compact: bool) -> None:
        """Shorter drop zone for small windows (e.g. 1080p at 125 % scaling)."""
        self._tile.setVisible(not compact)
        m = 14 if compact else 24
        self._lay.setContentsMargins(24, m, 24, m)
        self._lay.setSpacing(4 if compact else 8)

    @staticmethod
    def _local_paths(event: QDragEnterEvent | QDropEvent) -> list[str]:
        md = event.mimeData()
        if not md.hasUrls():
            return []
        return [u.toLocalFile() for u in md.urls() if u.isLocalFile() and u.toLocalFile()]

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802
        if self._local_paths(event):
            event.acceptProposedAction()
            set_prop(self, "state", "hover")
        else:
            event.ignore()

    def dragLeaveEvent(self, event: QDragLeaveEvent) -> None:  # noqa: N802
        set_prop(self, "state", "")
        super().dragLeaveEvent(event)

    def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802
        set_prop(self, "state", "")
        local = self._local_paths(event)
        if local:
            event.acceptProposedAction()
            self.files_dropped.emit(local)


# ---------------------------------------------------------------------------------- YARA match card
class YaraMatchCard(QFrame):
    """Collapsed: chevron · rule · severity + 'Offset 0x04A0 · Strings: …'.
    Expanded (3E): blue border, author/severity/description and the hex preview."""

    def __init__(self, match: dict[str, Any], expanded: bool = False, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("role", "yara-card")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.match = match
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 12, 14, 12)
        lay.setSpacing(6)
        head = QHBoxLayout()
        head.setSpacing(8)
        self.chevron = QLabel(self)
        head.addWidget(self.chevron)
        name = _shrinkable(label(match.get("rule", "?"), "yara-rule"))
        head.addWidget(name, 1)
        head.addWidget(SeverityBadge(match.get("severity", "MEDIUM"), self), 0, Qt.AlignmentFlag.AlignTop)
        lay.addLayout(head)
        offset = int(match.get("offset", 0))
        strings = ", ".join(match.get("strings") or []) or "—"
        sub = _shrinkable(label(f"Offset 0x{offset:04X} · Strings: {strings}", "yara-sub"))
        sub.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        lay.addWidget(sub)

        self.details = QWidget(self)
        dl = QVBoxLayout(self.details)
        dl.setContentsMargins(0, 6, 0, 0)
        dl.setSpacing(8)
        dl.addWidget(Divider(self.details))
        meta = f"Author: {match.get('author') or 'Unknown'} · Rule Severity: {match.get('severity', '—')}"
        if match.get("description"):
            meta += f"\n({match['description']})"
        dl.addWidget(_shrinkable(label(meta, "yara-meta")))
        hex_box = QFrame(self.details)
        hex_box.setProperty("role", "inset")
        hl = QHBoxLayout(hex_box)
        hl.setContentsMargins(12, 8, 12, 8)
        hx = _shrinkable(label(f"0x{offset:04X}:  {match.get('preview_hex') or '—'}", "hex-preview"))
        hx.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        hx.setToolTip(f"ASCII: |{match.get('preview_ascii', '')}|  ({len((match.get('preview_hex') or '').split())} "
                      f"bytes at offset 0x{offset:04X}, raw file bytes — never executed)")
        hl.addWidget(hx, 1)
        dl.addWidget(hex_box)
        lay.addWidget(self.details)
        self.set_expanded(expanded)

    def set_expanded(self, expanded: bool) -> None:
        self.expanded = expanded
        self.details.setVisible(expanded)
        self.chevron.setPixmap(load_pixmap("chevron-up" if expanded else "chevron-down", PALETTE["text_soft"], 14))
        set_prop(self, "state", "expanded" if expanded else "")

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        if event.button() == Qt.MouseButton.LeftButton:
            self.set_expanded(not self.expanded)
        super().mouseReleaseEvent(event)


# ---------------------------------------------------------------------------------- verdict details pane
class VerdictDetails(QWidget):
    """Right card body for a completed scan result dict."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        self.banner = QFrame(self)
        self.banner.setProperty("role", "verdict")
        bl = QVBoxLayout(self.banner)
        bl.setContentsMargins(16, 14, 16, 14)
        bl.setSpacing(6)
        row = QHBoxLayout()
        row.setSpacing(10)
        self.banner_icon = QLabel(self.banner)
        row.addWidget(self.banner_icon)
        self.banner_title = _shrinkable(label("", "verdict-title"))
        row.addWidget(self.banner_title, 1)
        bl.addLayout(row)
        self.banner_file = _shrinkable(label("", "verdict-file"))
        self.banner_file.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        bl.addWidget(self.banner_file)
        self.banner_meta = _shrinkable(label("", "verdict-meta"))
        bl.addWidget(self.banner_meta)
        self.banner_origin = _shrinkable(label("", "verdict-meta"))
        self.banner_origin.setProperty("tone", "auto")
        bl.addWidget(self.banner_origin)
        lay.addWidget(self.banner)

        hrow = QHBoxLayout()
        hrow.addWidget(label("SHA-256 HASH", "section-label"))
        hrow.addStretch(1)
        self.match_badge = SeverityBadge("CLEAN", self)
        hrow.addWidget(self.match_badge)
        lay.addLayout(hrow)
        hash_box = QFrame(self)
        hash_box.setProperty("role", "inset")
        hb = QHBoxLayout(hash_box)
        hb.setContentsMargins(12, 10, 10, 10)
        hb.setSpacing(10)
        self.hash_label = _shrinkable(label("", "hash"))
        self.hash_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        hb.addWidget(self.hash_label, 1)
        self._sha = ""
        self.copy_btn = CopyButton(lambda: self._sha, icon_only=True)
        self.copy_btn.setToolTip("Copy SHA-256")
        hb.addWidget(self.copy_btn, 0, Qt.AlignmentFlag.AlignVCenter)
        lay.addWidget(hash_box)

        self.rules_title = label("MATCHED YARA RULES (0)", "section-label")
        lay.addWidget(self.rules_title)
        self.rules_box = QVBoxLayout()
        self.rules_box.setSpacing(10)
        lay.addLayout(self.rules_box)
        lay.addStretch(1)
        self.cards: list[YaraMatchCard] = []

    def show_result(self, r: dict[str, Any]) -> None:
        verdict = r.get("verdict", "ERROR")
        icon, color = _VERDICT_ICONS.get(verdict, _VERDICT_ICONS["ERROR"])
        set_prop(self.banner, "state", verdict.lower())
        self.banner_icon.setPixmap(load_pixmap(icon, PALETTE[color], 20))
        self.banner_title.setText(f"VERDICT: {verdict}")
        set_prop(self.banner_title, "state", verdict.lower())
        self.banner_file.setText(f"File: {_breakable_path(r.get('file_path', ''))}")
        if verdict == "ERROR":
            self.banner_meta.setText(f"Scan failed: {r.get('error') or 'unknown error'}"
                                     + (f" · Size: {format_size(r['file_size'])}" if r.get("file_size") else ""))
        else:
            self.banner_meta.setText(f"Size: {format_size(int(r.get('file_size') or 0))} · "
                                     f"Type: {r.get('file_type', 'Unknown')}")

        origin = auto_scan_origin(r.get("batch_id"), r.get("alert_id"))
        self.banner_origin.setText(origin or "")
        self.banner_origin.setVisible(bool(origin))

        sha = r.get("sha256") or ""
        self._sha = sha
        self.hash_label.setText(_breakable(sha) if sha else "— (file could not be read)")
        self.copy_btn.setEnabled(bool(sha))
        if r.get("hash_match_id") is not None:
            self.match_badge.set_severity("MALICIOUS", f"Match: Threat DB #{r['hash_match_id']}")
        elif sha:
            self.match_badge.set_severity("CLEAN", "No Threat DB Match")
        else:
            self.match_badge.set_severity("LOW", "Not Hashed")

        clear_layout(self.rules_box)
        self.cards = []
        matches = r.get("yara_matches") or []
        self.rules_title.setText(f"MATCHED YARA RULES ({len(matches)})")
        if verdict == "ERROR":
            self.rules_box.addWidget(self._note("x-circle", PALETTE["text_muted"],
                                                "File was not scanned — no YARA rules evaluated"))
        elif not matches:
            self.rules_box.addWidget(self._note("check-circle", PALETTE["success"],
                                                "0 YARA signatures matched — file passed local static inspection"))
        for i, m in enumerate(matches):
            card = YaraMatchCard(m, expanded=False, parent=self)
            self.cards.append(card)
            self.rules_box.addWidget(card)

    def _note(self, icon: str, color: str, text: str) -> QFrame:
        f = QFrame(self)
        f.setProperty("role", "yara-card")
        lay = QHBoxLayout(f)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(10)
        ic = QLabel(f)
        ic.setPixmap(load_pixmap(icon, color, 18))
        lay.addWidget(ic)
        lay.addWidget(label(text, "value-muted", wrap=True), 1)
        return f


# ---------------------------------------------------------------------------------- the view
class FileScannerView(QWidget):
    request_investigation = Signal(int)

    def __init__(self, ctx: Any, controller: AlertIncidentController, engine: MalwareScannerEngine,
                 parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Page")
        self.ctx = ctx
        self.db = ctx.db
        self.controller = controller
        self.engine = engine
        self.last_dir = ""
        self._batches: dict[str, dict[str, Any]] = {}   # my batch_id → {total, done, started, rows}
        self._current_batch: str | None = None
        self._shown_row = -1
        self._token = 0

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 22, 24, 20)
        root.setSpacing(18)
        header = PageHeader("Malware File Scanner")
        self.rules_pill = RulesPill()
        header.add_right(self.rules_pill)
        header.add_right(IsolationPill())
        root.addWidget(header)

        self.drop = DropZone()
        self.drop.files_dropped.connect(lambda p: self.enqueue(p, True))
        self.drop.pick_files.connect(self._pick_files)
        self.drop.pick_folder.connect(self._pick_folder)
        root.addWidget(self.drop)

        cols = QHBoxLayout()
        cols.setSpacing(18)
        cols.addWidget(self._build_queue_card(), 59)
        cols.addWidget(self._build_details_card(), 41)
        root.addLayout(cols, 1)

        self._tick = QTimer(self, interval=100, timeout=self.model.tick)
        b = bus()
        b.scan_progress.connect(self._on_progress)
        b.scan_file_done.connect(self._on_file_done)
        b.scan_batch_done.connect(self._on_batch_done)
        b.rules_reloaded.connect(self.rules_pill.set_summary)
        b.alert_updated.connect(lambda *_: self._refresh_shown())
        self._update_controls()
        self._set_progress_idle()

    # ------------------------------------------------------------------ layout
    def _build_queue_card(self) -> Card:
        card = Card("Scan Queue & Batch Results", padding=20)
        card.body.setContentsMargins(0, 0, 0, 0)
        card.body.setSpacing(0)
        self.count_chip = Chip("0 / 50")
        card.header_layout.insertWidget(1, self.count_chip)  # chip sits right after the title
        self.cancel_btn = button("Cancel Scan", None, "x-circle")
        self.cancel_btn.clicked.connect(self._cancel)
        card.add_header_widget(self.cancel_btn)

        strip = QWidget()
        strip.setObjectName("ProgressStrip")
        sl = QVBoxLayout(strip)
        sl.setContentsMargins(20, 14, 20, 14)
        sl.setSpacing(8)
        prow = QHBoxLayout()
        self.progress_text = label("", "progress-text")
        prow.addWidget(self.progress_text, 1)
        self.progress_pct = label("0%", "progress-pct")
        prow.addWidget(self.progress_pct)
        sl.addLayout(prow)
        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setTextVisible(False)
        sl.addWidget(self.progress)
        card.body.addWidget(strip)
        card.body.addWidget(Divider())

        self.model = ScanQueueModel(self)
        self.table = QTableView()
        self.table.setObjectName("ScanTable")
        self.table.setModel(self.model)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.setMouseTracking(True)
        self.table.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        self.table.setIconSize(icon_size(16))
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(50)
        self.table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.table.setItemDelegateForColumn(COL_VERDICT, BadgeDelegate(STATUS_ROLE, self.table))
        hh = self.table.horizontalHeader()
        hh.setHighlightSections(False)
        hh.setSectionResizeMode(COL_NAME, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(COL_VERDICT, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(COL_TIME, QHeaderView.ResizeMode.Fixed)
        hh.resizeSection(COL_VERDICT, 170)
        hh.resizeSection(COL_TIME, 100)
        self.table.selectionModel().currentRowChanged.connect(self._on_current_changed)
        self.table.selectionModel().selectionChanged.connect(lambda *_: self._update_controls())

        self.queue_stack = QStackedWidget()
        self.queue_stack.addWidget(self.table)
        self.queue_empty = EmptyState("inbox", "", "Drop files or click Select File(s) above to begin isolated scanning")
        self.queue_empty.title.hide()
        self.queue_stack.addWidget(self.queue_empty)
        card.body.addWidget(self.queue_stack, 1)

        footer = QWidget()
        footer.setObjectName("TableFooter")
        fl = QHBoxLayout(footer)
        fl.setContentsMargins(20, 12, 20, 12)
        self.clear_btn = button("Clear Queue", None, "broom")
        self.clear_btn.clicked.connect(self._clear_queue)
        self.rescan_btn = button("Re-Scan Selected", None, "refresh")
        self.rescan_btn.clicked.connect(self._rescan_selected)
        fl.addWidget(self.clear_btn)
        fl.addStretch(1)
        fl.addWidget(self.rescan_btn)
        card.body.addWidget(footer)
        return card

    def _build_details_card(self) -> Card:
        card = Card("Scan Verdict & Forensic Details", padding=20)
        card.body.setContentsMargins(0, 0, 0, 0)
        card.body.setSpacing(0)
        self.details_stack = QStackedWidget()
        self.details_empty = EmptyState("scanner", "No File Selected",
                                        "Select a scanned file from the queue to inspect its SHA-256 hash "
                                        "and YARA rule matches")
        self.details_empty.subtitle.setFixedWidth(300)
        self.details_stack.addWidget(self.details_empty)
        self.details_pending = EmptyState("loader", "", "")
        self.details_pending.subtitle.setFixedWidth(300)
        self.details_stack.addWidget(self.details_pending)
        scroll = QScrollArea()
        scroll.setObjectName("DetailsScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        holder = QWidget()
        holder.setObjectName("ScrollContent")
        hl = QVBoxLayout(holder)
        hl.setContentsMargins(20, 20, 20, 20)
        self.details = VerdictDetails(holder)
        hl.addWidget(self.details)
        scroll.setWidget(holder)
        self.details_stack.addWidget(scroll)
        self.details_scroll = scroll
        card.body.addWidget(self.details_stack, 1)

        self.details_footer = QWidget()
        self.details_footer.setObjectName("TableFooter")
        fl = QHBoxLayout(self.details_footer)
        fl.setContentsMargins(20, 12, 20, 12)
        self.alert_btn = button("Open Alert", "primary", "external-link")
        self.alert_btn.clicked.connect(self._open_alert)
        self.incident_btn = button("Create Incident", None, "bell-alert")
        self.incident_btn.clicked.connect(self._create_incident)
        self.export_btn = button("Export Scan Report", None, "download")
        menu = QMenu(self.export_btn)
        menu.addAction(load_icon("file-text", PALETTE["text_soft"]), "PDF Report (.pdf)", lambda: self._export("pdf"))
        menu.addAction(load_icon("file", PALETTE["text_soft"]), "JSON Data (.json)", lambda: self._export("json"))
        self.export_btn.setMenu(menu)
        fl.addWidget(self.alert_btn)
        fl.addWidget(self.incident_btn)
        fl.addStretch(1)
        fl.addWidget(self.export_btn)
        card.body.addWidget(self.details_footer)
        self.details_footer.hide()
        return card

    def resizeEvent(self, event: Any) -> None:  # noqa: N802
        super().resizeEvent(event)
        self.drop.set_compact(self.height() < 860)

    # ------------------------------------------------------------------ activation
    def on_activated(self) -> None:
        run_db(self.ctx.config.summary, on_result=self.rules_pill.set_summary, owner=self)

    # ------------------------------------------------------------------ inbound slots (plan §3.2)
    @Slot(list, bool)
    def enqueue(self, paths_in: list, auto_start: bool = True) -> None:
        paths_in = [str(p) for p in paths_in if p]
        if not paths_in:
            return
        cap = self.engine.max_batch_files
        run_db(expand_paths, paths_in, cap * 4, on_result=lambda files: self._on_expanded(files, auto_start),
               on_error=lambda m: show_toast(self, "Could not read the selection: " + m.splitlines()[0], "error"),
               owner=self)

    @Slot(int)
    def show_scan(self, scan_id: int) -> None:
        for i, r in enumerate(self.model.rows):
            if r.get("scan_id") == scan_id:
                self.table.selectRow(i)
                return
        run_db(self.db.get_scan_result, scan_id, on_result=self._on_stored_scan, owner=self)

    def _on_stored_scan(self, scan: Any) -> None:
        if scan is None:
            show_toast(self, "That scan result is no longer stored in siem_logs.db.", "warning")
            return
        rows, overflow = self.model.add_paths([scan.file_path], self.engine.max_batch_files)
        if overflow or not rows:
            show_toast(self, "Scan queue is full (50 files) — clear it to open a stored result.", "warning")
            return
        i = rows[0]
        r = self.model.rows[i]
        r.update(status=scan.verdict, scan_id=scan.id, duration_ms=scan.duration_ms, error=scan.error,
                 result=scan.to_dict())
        self.model.update_result(i, scan.to_dict())
        self.table.selectRow(i)
        self._update_controls()

    # ------------------------------------------------------------------ queueing
    def _on_expanded(self, files: list[str], auto_start: bool) -> None:
        if not files:
            show_toast(self, "No files found in the selection.", "info")
            return
        cap = self.engine.max_batch_files
        if not self._batches:  # a full history of finished rows must not block a new scan
            fresh = sum(1 for f in dict.fromkeys(files) if self.model.find_path(f) < 0)
            if self.model.evict_finished(self.model.rowCount() + fresh - cap):
                self._shown_row = -1
                self._show_row(-1)
        rows, overflow = self.model.add_paths(files, cap)
        if overflow:
            show_toast(self, f"Scan queue is limited to {cap} files — {overflow} file(s) were not queued.",
                       "warning", 5000)
        if rows and auto_start:
            self._start_batch(rows)
        self._update_controls()

    def _start_batch(self, rows: list[int]) -> None:
        rows = [i for i in rows if self.model.rows[i]["status"] != SCANNING]
        if not rows:
            return
        self.model.reset_rows(rows)
        paths = [self.model.rows[i]["path"] for i in rows]
        batch_id = self.engine.scan_files(paths)
        self.model.assign_batch(batch_id, rows)
        self._batches[batch_id] = {"total": len(rows), "done": 0, "started": time.monotonic(), "rows": rows}
        if self._current_batch is None:
            self._current_batch = batch_id
            self._set_progress(f"Starting isolated scan of {len(rows)} file(s)…", 0, "")
        self._tick.start()
        self._update_controls()

    def _pick_files(self) -> None:
        start = self.last_dir or self._default_dir()
        files, _ = QFileDialog.getOpenFileNames(self, "Select File(s) for Isolated YARA & SHA-256 Scan", start)
        if files:
            self.last_dir = os.path.dirname(files[0])
            self.enqueue(files, True)

    def _pick_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Select Folder to Scan", self.last_dir or self._default_dir())
        if folder:
            self.last_dir = folder
            self.enqueue([folder], True)

    def _default_dir(self) -> str:
        return os.environ.get("TEMP") or os.environ.get("TMPDIR") or str(Path.home())

    # ------------------------------------------------------------------ engine signals
    @Slot(str, int, int, str)
    def _on_progress(self, batch_id: str, index: int, total: int, name: str) -> None:
        if batch_id not in self._batches:
            return
        self._current_batch = batch_id
        self.model.set_scanning(batch_id, index)
        pct = int((index + 1) * 100 / max(total, 1))
        self._set_progress(f"Scanning file {index + 1} of {total} ({name})…", pct, "")
        self.count_chip.setText(f"{index} / {total}")

    @Slot(object)
    def _on_file_done(self, result: dict) -> None:
        batch_id = result.get("batch_id")
        info = self._batches.get(batch_id)
        if info is None:
            return
        info["done"] += 1
        i = self.model.set_result(batch_id, int(result.get("index", -1)), result)
        self.count_chip.setText(f"{info['done']} / {info['total']}")
        if i < 0:
            return
        if not self.table.selectionModel().hasSelection():
            self.table.selectRow(i)
        elif i == self._shown_row:
            self._show_row(i)

    @Slot(str, int, float, bool)
    def _on_batch_done(self, batch_id: str, count: int, secs: float, cancelled: bool) -> None:
        info = self._batches.pop(batch_id, None)
        if info is None:
            return
        n_cancel = self.model.cancel_batch(batch_id) if cancelled else 0
        self.model.finish_batch(batch_id)
        total = info["total"]
        if cancelled:
            pct = int(count * 100 / max(total, 1))
            self._set_progress(f"Batch Cancelled ({count} of {total} files scanned, {n_cancel} cancelled)", pct,
                               f" · {secs:.1f}s", "warning")
        else:
            self._set_progress(f"Batch Complete ({count} of {total} files scanned)", 100, f" · {secs:.1f}s total",
                               "success")
        self.count_chip.setText(f"{count} / {total}")
        if self._current_batch == batch_id:
            self._current_batch = next(iter(self._batches), None)
        if not self._batches:
            self._tick.stop()
        if self._shown_row >= 0:
            self._show_row(self._shown_row)
        mal = sum(1 for i in info["rows"] if i < len(self.model.rows) and self.model.rows[i]["status"] == "MALICIOUS")
        if mal and not cancelled:
            show_toast(self, f"{mal} malicious file(s) detected — alert(s) raised for investigation.", "error", 5000)
        self._update_controls()

    # ------------------------------------------------------------------ progress strip
    def _set_progress_idle(self) -> None:
        self._set_progress("Idle — ready for isolated raw-byte ingestion", 0, "")

    def _set_progress(self, text: str, pct: int, suffix: str, state: str = "") -> None:
        self.progress_text.setText(text)
        self.progress_pct.setText(f"{pct}%{suffix}")
        set_prop(self.progress_pct, "state", state)
        set_prop(self.progress, "severity", {"warning": "HIGH"}.get(state, ""))
        self.progress.setValue(pct)

    # ------------------------------------------------------------------ selection → details
    def _on_current_changed(self, current: QModelIndex, _prev: QModelIndex) -> None:
        self._show_row(current.row() if current.isValid() else -1)

    def _show_row(self, i: int) -> None:
        self._shown_row = i
        row = self.model.row(i)
        if row is None:
            self.details_stack.setCurrentWidget(self.details_empty)
            self.details_footer.hide()
            return
        status = row["status"]
        if row.get("result") is None or status in (QUEUED, SCANNING, CANCELLED):
            texts = {QUEUED: ("Waiting in Queue", "This file will be read as raw bytes when its batch runs."),
                     SCANNING: ("Scanning…", "Hashing and matching raw bytes against the active YARA rules."),
                     CANCELLED: ("Scan Cancelled", "The batch was cancelled before this file was read. "
                                                   "Use Re-Scan Selected to scan it.")}
            title, sub = texts.get(status, ("No Result", ""))
            self.details_pending.title.setText(title)
            self.details_pending.subtitle.setText(f"{row['name']}\n{sub}")
            self.details_stack.setCurrentWidget(self.details_pending)
            self.details_footer.hide()
            return
        result = row["result"]
        self.details.show_result(result)
        self.details_stack.setCurrentWidget(self.details_scroll)
        self.details_footer.show()
        self._update_detail_buttons(result)

    def _update_detail_buttons(self, result: dict[str, Any]) -> None:
        alert_id = result.get("alert_id")
        verdict = result.get("verdict")
        if alert_id is not None:
            status = result.get("_alert_status", "Open")
            self.alert_btn.setText(f"Open Alert #{alert_id} >")
            self.alert_btn.setToolTip(f"{format_alert_id(alert_id, status)} — open in Investigation")
            self.alert_btn.show()
            self.incident_btn.hide()
        else:
            self.alert_btn.hide()
            self.incident_btn.show()
            can = verdict in ("SUSPICIOUS", "MALICIOUS") and result.get("id") is not None
            self.incident_btn.setEnabled(can)
            self.incident_btn.setToolTip("Raise a MEDIUM, Open incident from this result" if can else
                                         "Only SUSPICIOUS / MALICIOUS results can be escalated")
        primary_export = alert_id is None and not self.incident_btn.isEnabled()
        set_prop(self.export_btn, "variant", "primary" if primary_export else "")
        self.export_btn.setIcon(load_icon("download", "#FFFFFF" if primary_export else PALETTE["text_soft"]))

    def _refresh_shown(self) -> None:
        if self._shown_row >= 0:
            self._show_row(self._shown_row)

    # ------------------------------------------------------------------ actions
    def _cancel(self) -> None:
        if self._batches:
            for batch_id in list(self._batches):      # only this view's batches, never queued auto-scans
                self.engine.cancel(batch_id)
            self._set_progress("Cancelling — finishing the current file…", self.progress.value(), "", "warning")
            self.cancel_btn.setEnabled(False)

    def _clear_queue(self) -> None:
        if self._batches:
            return
        self.model.clear()
        self._shown_row = -1
        self._show_row(-1)
        self._set_progress_idle()
        self._update_controls()

    def _selected_rows(self) -> list[int]:
        return sorted({ix.row() for ix in self.table.selectionModel().selectedRows()})

    def _rescan_selected(self) -> None:
        rows = [i for i in self._selected_rows() if self.model.rows[i]["status"] not in (SCANNING,)
                and not (self.model.rows[i]["status"] == QUEUED and self.model.rows[i]["batch_id"])]
        if not rows:  # nothing selected → start every idle queued row
            rows = [i for i, r in enumerate(self.model.rows) if r["status"] == QUEUED and not r["batch_id"]]
        if not rows:
            show_toast(self, "Select one or more finished rows to re-scan.", "info")
            return
        self._start_batch(rows)

    def _open_alert(self) -> None:
        row = self.model.row(self._shown_row)
        if row and row.get("result") and row["result"].get("alert_id") is not None:
            self.request_investigation.emit(int(row["result"]["alert_id"]))

    def _create_incident(self) -> None:
        i = self._shown_row
        row = self.model.row(i)
        if not row or not row.get("result") or row["result"].get("id") is None:
            return
        scan_id = int(row["result"]["id"])
        self.incident_btn.setEnabled(False)

        def done(alert_id: int) -> None:
            r = self.model.row(i)
            if r is not None and r.get("result") and r["result"].get("id") == scan_id:
                r["result"] = {**r["result"], "alert_id": alert_id}
                self.model.update_result(i, r["result"])
                if self._shown_row == i:
                    self._show_row(i)
            show_toast(self, f"Incident {format_alert_id(alert_id, 'Open')} created (MEDIUM, Open) from "
                             f"{row['name']}.", "success")

        def failed(msg: str) -> None:
            self.incident_btn.setEnabled(True)
            show_toast(self, "Could not create the incident: " + msg.splitlines()[0], "error")

        run_db(self.controller.create_incident_from_scan, scan_id, on_result=done, on_error=failed, owner=self)

    def _export(self, fmt: str) -> None:
        selected = self._selected_rows()
        rows = selected if len(selected) > 1 else range(len(self.model.rows))
        ids = [self.model.rows[i]["scan_id"] for i in rows if self.model.rows[i].get("scan_id") is not None]
        if not ids:
            show_toast(self, "No completed scan results to export yet.", "info")
            return
        paths.EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
        default = paths.EXPORTS_DIR / time.strftime(f"scan_report_%Y%m%d_%H%M%S.{fmt}")
        filt = "PDF report (*.pdf)" if fmt == "pdf" else "JSON data (*.json)"
        target, _ = QFileDialog.getSaveFileName(self, "Export Scan Report", str(default), filt)
        if not target:
            return

        def work() -> str:
            return export_scan_report(self.db.get_scan_results(ids), target, fmt)

        def done(path: str) -> None:
            folder = os.path.dirname(path)
            show_toast(self, f"Scan report exported ({len(ids)} file(s)): {os.path.basename(path)}", "success", 6000,
                       action=("Open folder", lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(folder))))

        run_db(work, on_result=done,
               on_error=lambda m: show_toast(self, "Export failed: " + m.splitlines()[0], "error"), owner=self)

    # ------------------------------------------------------------------ control state
    def _update_controls(self) -> None:
        busy = bool(self._batches)
        self.cancel_btn.setEnabled(busy)
        set_prop(self.cancel_btn, "variant", "danger" if busy else "")
        self.cancel_btn.setIcon(load_icon("x-circle", PALETTE["critical_light"] if busy else PALETTE["text_faint"]))
        self.clear_btn.setEnabled(not busy and self.model.rowCount() > 0)
        self.rescan_btn.setEnabled(self.model.rowCount() > 0)
        self.queue_stack.setCurrentWidget(self.table if self.model.rowCount() else self.queue_empty)
        if not busy:
            n = self.model.rowCount()
            if n == 0:
                self.count_chip.setText(f"0 / {self.engine.max_batch_files}")
                self._set_progress_idle()
