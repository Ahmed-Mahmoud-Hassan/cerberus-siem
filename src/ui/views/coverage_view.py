"""Threat Coverage page: telemetry sources and the ATT&CK matrix of what the rules can see.

Data comes off the GUI thread (``run_db``): the rule inventory and alert counts from
``siem_logs.db`` and the telemetry flags from the rule registry. Clicking a technique tile
opens the Alerts page filtered to that tactic and technique over all time.
"""
from __future__ import annotations

import logging
import time
from typing import Any

from PySide6.QtCore import Qt, QTimer, Signal, Slot
from PySide6.QtGui import QKeyEvent, QMouseEvent
from PySide6.QtWidgets import (
    QFrame, QGridLayout, QHBoxLayout, QLabel, QScrollArea, QVBoxLayout, QWidget,
)

from src.core import mitre
from src.core.event_bus import bus
from src.engines import coverage
from src.ui.widgets.common import Card, PageHeader, StatusDot, button, clear_layout, label
from src.ui.workers import run_db

log = logging.getLogger(__name__)

TILE_WIDTH = 150
STATE_TEXT = {"active": "Detectable", "blind": "Blind: telemetry missing", "disabled": "Rules switched off",
              "none": "No loaded rule"}


def fetch_coverage(db: Any, registry: Any) -> dict[str, Any]:
    """Worker-thread fetch: rule inventory, telemetry flags and per-technique alert counts."""
    rules = db.list_detection_rules()
    try:
        flags = registry.flags() if registry is not None else {}
    except Exception:  # pragma: no cover - telemetry checks never raise, but stay safe
        log.exception("telemetry flags failed")
        flags = {}
    matrix = coverage.build_matrix(rules, db.coverage_counts(), flags)
    return {"matrix": matrix, "flags": flags, "telemetry": coverage.telemetry_rows(flags, coverage.blind_needs(rules, flags)),
            "tagged": db.tagged_alert_count(), "rules": len([r for r in rules if r.get("kind") != "file"])}


class TechniqueTile(QFrame):
    """One technique: a clickable (mouse or Enter / Space) card."""
    clicked = Signal()

    def __init__(self, tile: coverage.Tile, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.tile = tile
        self.setObjectName("CovTile")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover)
        state = tile.state
        self.setProperty("state", state)
        sub = tile.parent is not None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(10, 7, 8, 7)
        lay.setSpacing(2)
        dim = "true" if state != "active" else "false"
        tid = label(("↳ " if sub else "") + tile.technique_id, "cov-id")
        tid.setProperty("dim", dim)
        lay.addWidget(tid)
        name = label(tile.name, "cov-name", wrap=True)
        name.setProperty("dim", dim)
        lay.addWidget(name)
        rules = tile.rule_count
        meta = label(f"{rules} rule{'s' if rules != 1 else ''} · {STATE_TEXT[state].split(':')[0]}"
                     if rules else STATE_TEXT[state], "cov-meta")
        lay.addWidget(meta)
        hits = label(f"{tile.alerts:,} alert{'s' if tile.alerts != 1 else ''}" if tile.alerts else "No alerts",
                     "cov-meta")
        if tile.alerts:
            hits.setProperty("tone", "hit")
        lay.addWidget(hits)
        for w in (tid, hits, name, meta):
            w.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        width = TILE_WIDTH - (14 if sub else 0)
        self.setFixedWidth(width)
        self.setToolTip(self._tooltip())

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            self.clicked.emit()
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self.clicked.emit()
            return
        super().keyPressEvent(event)

    def _tooltip(self) -> str:
        t = self.tile
        lines = [f"{t.technique_id} · {mitre.name(t.technique_id)}",
                 f"Tactic: {mitre.tactic_name(t.tactic)}", STATE_TEXT[t.state]]
        for title, ids in (("Active rules", t.active), ("Blind rules", t.blind), ("Switched off", t.disabled)):
            if ids:
                shown = ", ".join(ids[:6]) + (f" (+{len(ids) - 6} more)" if len(ids) > 6 else "")
                lines.append(f"{title}: {shown}")
        if t.needs:
            lines.append("Needs: " + ", ".join(t.needs))
        if t.parent is None and "." not in t.technique_id:
            lines.append("Counts include sub-techniques.")
        lines.append(f"{t.alerts:,} alert{'s' if t.alerts != 1 else ''} · click to open them in Alerts")
        return "\n".join(lines)


class StatBox(QFrame):
    def __init__(self, title: str, tone: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("CovStat")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 12, 16, 12)
        lay.setSpacing(2)
        lay.addWidget(label(title, "kpi-title"))
        self.value = label("—", "cov-stat-value")
        self.value.setProperty("tone", tone)
        lay.addWidget(self.value)
        self.sub = label("", "muted")
        lay.addWidget(self.sub)

    def set(self, value: str, sub: str = "") -> None:
        self.value.setText(value)
        self.sub.setText(sub)


class CoverageView(QWidget):
    request_alerts = Signal(dict)

    def __init__(self, ctx: Any, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Page")
        self.ctx = ctx
        self.db = ctx.db
        self._req = 0
        self._loaded = False
        self._busy = False

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        outer.addWidget(scroll)
        body = QWidget()
        body.setObjectName("Page")
        scroll.setWidget(body)
        root = QVBoxLayout(body)
        root.setContentsMargins(24, 22, 24, 20)
        root.setSpacing(16)

        header = PageHeader("Threat Coverage")
        self.updated = label("", "mono-muted")
        header.add_right(self.updated)
        self.refresh_btn = button("Refresh", None, "refresh", tooltip="Re-check telemetry and recount alerts")
        self.refresh_btn.clicked.connect(lambda: self.reload(fresh=True))
        header.add_right(self.refresh_btn)
        root.addWidget(header)

        stats = QHBoxLayout()
        stats.setSpacing(16)
        self.stat_active = StatBox("DETECTABLE TECHNIQUES", "active")
        self.stat_blind = StatBox("BLIND TECHNIQUES", "blind")
        self.stat_none = StatBox("NOT COVERED", "none")
        self.stat_alerts = StatBox("ALERTS WITH ATT&CK TAGS", "")
        for s in (self.stat_active, self.stat_blind, self.stat_none, self.stat_alerts):
            stats.addWidget(s, 1)
        root.addLayout(stats)

        root.addWidget(self._build_telemetry())
        root.addWidget(self._build_matrix(), 1)

        self._debounce = QTimer(self, singleShot=True, interval=1500, timeout=self.reload)
        b = bus()
        b.detection_rules_changed.connect(lambda _s: self._schedule())
        b.alert_created.connect(lambda *_a: self._schedule())
        b.alert_deleted.connect(lambda *_a: self._schedule())
        b.logs_imported.connect(lambda *_a: self._schedule())

    # ------------------------------------------------------------------ cards
    def _build_telemetry(self) -> Card:
        card = Card("Telemetry Sources", padding=20)
        self.telemetry_note = label("", "mono-muted")
        card.add_header_widget(self.telemetry_note)
        card.body.addWidget(label("Rules that need a source this machine does not collect are blind: they stay "
                                  "loaded but cannot fire. Each source below says how to turn it on.", "muted",
                                  wrap=True))
        self.telemetry_grid = QGridLayout()
        self.telemetry_grid.setHorizontalSpacing(12)
        self.telemetry_grid.setVerticalSpacing(12)
        card.body.addLayout(self.telemetry_grid)
        return card

    def _build_matrix(self) -> Card:
        card = Card("ATT&CK Matrix", padding=20)
        legend = QHBoxLayout()
        legend.setSpacing(6)
        for state, text in (("active", "Detectable"), ("blind", "Blind"), ("none", "Off / no rule")):
            sw = QLabel()
            sw.setProperty("role", "cov-swatch")
            sw.setProperty("state", state)
            legend.addWidget(sw)
            legend.addWidget(label(text, "cov-legend"))
            legend.addSpacing(8)
        holder = QWidget()
        holder.setLayout(legend)
        card.add_header_widget(holder)
        card.body.addWidget(label("One tile per technique under each tactic, with the alerts tagged with it. "
                                  "Click a tile to open those alerts.", "muted", wrap=True))
        self.matrix_scroll = QScrollArea()
        self.matrix_scroll.setWidgetResizable(True)
        self.matrix_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.matrix_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.matrix_host = QWidget()
        self.matrix_host.setObjectName("Page")
        self.matrix_row = QHBoxLayout(self.matrix_host)
        self.matrix_row.setContentsMargins(0, 0, 0, 8)
        self.matrix_row.setSpacing(10)
        self.matrix_scroll.setWidget(self.matrix_host)
        card.body.addWidget(self.matrix_scroll, 1)
        self.empty_note = label("", "mono-muted", wrap=True)
        card.body.addWidget(self.empty_note)
        return card

    # ------------------------------------------------------------------ data
    def on_activated(self) -> None:
        self.reload()

    def _schedule(self) -> None:
        if self._loaded and self.isVisible():
            self._debounce.start()
        else:
            self._loaded = False          # reload on the next visit

    @Slot()
    def reload(self, fresh: bool = False) -> None:
        self._loaded = True
        self._req += 1
        token = self._req
        registry = self.ctx.extras.get("rule_registry")
        self.refresh_btn.setEnabled(False)
        if fresh and registry is not None:
            def job() -> dict[str, Any]:
                registry.flags(0)          # re-run the telemetry checks
                return fetch_coverage(self.db, registry)
            fn: Any = job
        else:
            fn = lambda: fetch_coverage(self.db, registry)  # noqa: E731
        run_db(fn, on_result=lambda data: self._render(token, data), on_error=self._on_error, owner=self)

    def _on_error(self, message: str) -> None:
        self.refresh_btn.setEnabled(True)
        self.updated.setText("Could not load coverage")
        log.warning("coverage load failed: %s", message)

    def _render(self, token: int, data: dict[str, Any]) -> None:
        if token != self._req:
            return
        self.refresh_btn.setEnabled(True)
        self._render_telemetry(data["telemetry"])
        matrix: coverage.Matrix = data["matrix"]
        counts = matrix.counts()
        total = sum(counts.values()) or 1
        self.stat_active.set(f"{counts['active']:,}", f"{counts['active'] * 100 // total}% of {total} tiles")
        self.stat_blind.set(f"{counts['blind']:,}", "rules loaded, telemetry missing")
        self.stat_none.set(f"{counts['disabled'] + counts['none']:,}", "rules off or not loaded")
        tagged = sum(1 for tiles in matrix.tiles.values() for t in tiles if t.alerts and t.parent is None)
        self.stat_alerts.set(f"{data['tagged']:,}", f"across {tagged} technique tile{'s' if tagged != 1 else ''}")
        self._render_matrix(matrix)
        self.updated.setText(f"{data['rules']} rules · updated {time.strftime('%H:%M:%S')}")

    def _render_telemetry(self, rows: list[dict[str, Any]]) -> None:
        clear_layout(self.telemetry_grid)
        on = 0
        for i, row in enumerate(rows):
            frame = QFrame()
            frame.setProperty("role", "inset")
            lay = QHBoxLayout(frame)
            lay.setContentsMargins(12, 10, 12, 10)
            lay.setSpacing(10)
            lay.addWidget(StatusDot(row["state"]), 0, Qt.AlignmentFlag.AlignTop)
            col = QVBoxLayout()
            col.setSpacing(2)
            col.addWidget(label(row["name"], "value-sm"))
            if row["hint"]:
                col.addWidget(label(row["hint"], "muted", wrap=True))
            if row["blind_rules"]:
                n = row["blind_rules"]
                col.addWidget(label(f"{n} blind rule{'s' if n != 1 else ''} need this", "mono-muted"))
            col.addStretch(1)
            lay.addLayout(col, 1)
            lay.addWidget(label(row["text"], "mono-muted"), 0, Qt.AlignmentFlag.AlignTop)
            self.telemetry_grid.addWidget(frame, i // 3, i % 3)
            on += row["state"] != "idle"
        for c in range(3):
            self.telemetry_grid.setColumnStretch(c, 1)
        self.telemetry_note.setText(f"{on} / {len(rows)} collected")

    def _render_matrix(self, matrix: coverage.Matrix) -> None:
        clear_layout(self.matrix_row)
        self._columns: list[QVBoxLayout] = []
        for tactic, title in matrix.tactics:
            tiles = matrix.tiles[tactic]
            col = QVBoxLayout()
            col.setSpacing(6)
            head = QHBoxLayout()
            head_label = label(title, "cov-tactic", wrap=True)
            head_label.setMinimumHeight(40)          # one- and two-line tactic names keep the tiles aligned
            head_label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
            head.addWidget(head_label, 1)
            live = sum(1 for t in tiles if t.state == "active")
            head.addWidget(label(f"{live}/{len(tiles)}", "cov-tactic-count"), 0, Qt.AlignmentFlag.AlignTop)
            col.addLayout(head)
            for t in tiles:
                tile = TechniqueTile(t)
                tile.clicked.connect(lambda tt=t: self._open(tt))
                col.addWidget(tile, 0, Qt.AlignmentFlag.AlignRight)
            col.addStretch(1)
            holder = QWidget()
            holder.setFixedWidth(TILE_WIDTH)
            holder.setLayout(col)
            col.setContentsMargins(0, 0, 0, 0)
            self.matrix_row.addWidget(holder, 0, Qt.AlignmentFlag.AlignTop)
            self._columns.append(col)
        self.matrix_row.addStretch(1)
        QTimer.singleShot(0, self._fit_matrix)
        self.empty_note.setText("No loaded rule covers: " + ", ".join(matrix.empty_tactics)
                                if matrix.empty_tactics else "")
        self.empty_note.setVisible(bool(matrix.empty_tactics))

    def _fit_matrix(self) -> None:
        """Show every tile without a vertical scrollbar: the tallest column at its real (wrapped) height."""
        tallest = 0
        for col in getattr(self, "_columns", []):
            h = col.totalHeightForWidth(TILE_WIDTH) if col.hasHeightForWidth() else col.totalSizeHint().height()
            tallest = max(tallest, h)
        bar = self.matrix_scroll.horizontalScrollBar().sizeHint().height()
        self.matrix_scroll.setFixedHeight(tallest + bar + 12)

    def _open(self, tile: coverage.Tile) -> None:
        self.request_alerts.emit({"tactic": tile.tactic, "technique": tile.technique_id, "time": "all"})
