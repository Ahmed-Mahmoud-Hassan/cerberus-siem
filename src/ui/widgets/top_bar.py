"""Persistent top status bar: collector health pill, ingestion rate, Quick File Scan (UI_SPEC §1)."""
from __future__ import annotations

import sys

from PySide6.QtCore import Qt, Signal, Slot
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QMenu, QPushButton, QWidget

from src.core.event_bus import bus
from src.ui.theme import PALETTE
from src.ui.widgets.common import StatusDot, button
from src.ui.widgets.icons import load_icon, load_pixmap

PRIMARY_STREAM = "Windows Event Stream" if sys.platform == "win32" else "Linux Syslog Stream"
_STATE_ORDER = {"stopped": 4, "reconnecting": 3, "degraded": 2, "paused": 1, "active": 0, "idle": 0}


class CollectorPill(QPushButton):
    """Aggregates collector_status signals; click opens reconnect / pause controls."""

    reconnect_requested = Signal()
    pause_requested = Signal()
    resume_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("CollectorPill")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(10, 0, 12, 0)
        lay.setSpacing(8)
        self.dot = StatusDot("idle", self)
        self.text = QLabel(self)
        self.text.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        lay.addWidget(self.dot)
        lay.addWidget(self.text)
        self.setFixedHeight(28)
        self._collectors: dict[str, tuple[str, str]] = {}

        menu = QMenu(self)
        self.act_reconnect = menu.addAction(load_icon("refresh", PALETTE["text_soft"]), "Reconnect Collectors")
        self.act_pause = menu.addAction(load_icon("pause", PALETTE["text_soft"]), "Pause Collection")
        self.act_resume = menu.addAction(load_icon("play", PALETTE["text_soft"]), "Resume Collection")
        self.act_reconnect.triggered.connect(self.reconnect_requested)
        self.act_pause.triggered.connect(self.pause_requested)
        self.act_resume.triggered.connect(self.resume_requested)
        self.set_controls_enabled(False)
        self.setMenu(menu)

        self._render()
        bus().collector_status.connect(self.on_collector_status)

    def states(self) -> dict[str, tuple[str, str]]:
        """Last reported (state, detail) per collector, for views created after the first reports."""
        return dict(self._collectors)

    def set_controls_enabled(self, enabled: bool) -> None:
        for act in (self.act_reconnect, self.act_pause, self.act_resume):
            act.setEnabled(enabled)

    @Slot(str, str, str)
    def on_collector_status(self, name: str, state: str, detail: str) -> None:
        self._collectors[name] = (state.lower(), detail)
        self._render()

    def _render(self) -> None:
        if not self._collectors:
            state, label_state = "stopped", "Stopped"
            tip = "No log collectors are running."
        else:
            live = [s for s, _ in self._collectors.values() if s != "unavailable"] or ["stopped"]
            state = max(live, key=lambda s: _STATE_ORDER.get(s, 0))
            label_state = state.capitalize()
            tip = "\n".join(f"{n}: {s.capitalize()}{' — ' + d if d else ''}"
                            for n, (s, d) in sorted(self._collectors.items()))
        self.dot.set_state(state)
        self.text.setText(f"{PRIMARY_STREAM}: {label_state}")
        self.setToolTip(tip)
        self.setFixedWidth(self.text.sizeHint().width() + 46)


class TopBar(QFrame):
    quick_scan_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("TopBar")
        self.setFixedHeight(52)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(24, 0, 24, 0)
        lay.setSpacing(16)

        self.collector_pill = CollectorPill(self)
        lay.addWidget(self.collector_pill)

        rate_icon = QLabel(self)
        rate_icon.setPixmap(load_pixmap("gauge", PALETTE["primary_light"], 16))
        lay.addWidget(rate_icon)
        self.rate = QLabel("Queue: 0 ev/s", self)
        self.rate.setObjectName("RateBadge")
        self.rate.setToolTip("Real-time ingestion rate (updates every 500 ms)")
        lay.addWidget(self.rate)
        lay.addStretch(1)

        self.quick_scan = button("Quick File Scan", "primary", "plus")
        self.quick_scan.setToolTip("Scan file(s) with local YARA rules and SHA-256 hash lists")
        self.quick_scan.clicked.connect(self.quick_scan_requested)
        lay.addWidget(self.quick_scan)

        bus().ingest_rate.connect(self.on_rate)

    @Slot(float)
    def on_rate(self, rate: float) -> None:
        self.rate.setText(f"Queue: {rate:,.0f} ev/s")
