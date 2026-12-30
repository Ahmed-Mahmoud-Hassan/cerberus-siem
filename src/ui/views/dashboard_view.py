"""Screen 1 — Dashboard Overview (states 1A–1D, plan §8.3, UI_SPEC Screen 1).

Event-driven: bus signals update the KPIs and the feed immediately (the CRITICAL pulse
starts in the same event-loop turn as ``alert_created``, US-PERF-05); a 5 s fallback
timer reconciles everything while the page is visible. All SQL runs through ``run_db``
and each query kind is coalesced (at most one in flight).
"""
from __future__ import annotations

import logging
import time
from datetime import datetime
from typing import Any

import numpy as np
import pyqtgraph as pg
from PySide6.QtCore import QEasingCurve, QEvent, QObject, QPointF, QRectF, Qt, QTimer, QVariantAnimation, Signal, Slot
from PySide6.QtGui import (
    QBrush, QColor, QFont, QGradient, QIcon, QLinearGradient, QMouseEvent, QPainter, QPen, QPixmap,
)
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFrame, QGraphicsDropShadowEffect, QHBoxLayout, QHeaderView, QLabel,
    QProgressBar, QPushButton, QScrollArea, QTableView, QVBoxLayout, QWidget,
)

from src.core.event_bus import bus
from src.core.models import DASHBOARD_CATEGORY_GROUPS
from src.ui.models.alert_table_model import (
    ALERT_ID_ROLE, F_ACTION, F_CAT, F_OS, F_SEV, F_STATUS, F_SUMMARY, F_TIME, HIGHLIGHT_ROLE, SEVERITY_ROLE,
    FeedTableModel,
)
from src.ui.theme import PALETTE, font_family
from src.ui.widgets.common import Card, PageHeader, label, set_prop, show_toast
from src.ui.widgets.delegates import BadgeDelegate, ButtonDelegate, HighlightTintDelegate, StatusDelegate
from src.ui.widgets.icons import load_pixmap
from src.ui.workers import run_db

log = logging.getLogger(__name__)

# label, range seconds, bucket seconds (plan §8.3)
TIME_RANGES: list[tuple[str, int, int]] = [
    ("Last 15 Minutes", 900, 60), ("Last 1 Hour", 3600, 300), ("24 Hours", 86400, 3600),
    ("Last 7 Days", 7 * 86400, 6 * 3600)]
DEFAULT_RANGE = 2
FEED_LIMIT = 10
FEED_FILTERS = [("All", None), ("Critical", "CRITICAL"), ("High", "HIGH"), ("Medium", "MEDIUM"), ("Low", "LOW")]
CATEGORY_TONES = ("CRITICAL", "HIGH", "", "LOW", "")   # red / amber / blue / muted / blue, in §0.4 order
SHORT_CATEGORY = {"Brute-Force Login": "Brute-Force", "Encoded Command": "Encoded Cmd", "Temp Executable": "Temp Exec",
                  "Malware (YARA)": "YARA", "Malware (Hash)": "Hash", "Auth Anomaly": "Auth", "Manual / Other": "Manual"}


def _qcolor(hex_: str, alpha: float = 1.0) -> QColor:
    c = QColor(hex_)
    c.setAlphaF(alpha)
    return c


def _fill_brush(hex_: str, top_alpha: float) -> QBrush:
    g = QLinearGradient(0, 0, 0, 1)
    g.setCoordinateMode(QGradient.CoordinateMode.ObjectMode)
    g.setColorAt(0.0, _qcolor(hex_, top_alpha))
    g.setColorAt(1.0, _qcolor(hex_, 0.0))
    return QBrush(g)


def _compact(v: float) -> str:
    if v >= 1000:
        return f"{v / 1000:.1f}k"
    return f"{v:g}" if v != int(v) else f"{int(v)}"


# ---------------------------------------------------------------------------------- KPI card
class KpiCard(QFrame):
    clicked = Signal()

    def __init__(self, title: str, icon: str, color: str, critical: bool = False,
                 parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("role", "kpi")
        if critical:
            self.setProperty("tone", "critical")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._pulse = 0.0
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(6)
        head = QHBoxLayout()
        self.title = label(title, "kpi-title")
        if critical:
            self.title.setProperty("tone", "critical")
        head.addWidget(self.title)
        head.addStretch(1)
        ic = QLabel()
        ic.setPixmap(load_pixmap(icon, color, 18))
        head.addWidget(ic)
        lay.addLayout(head)
        self.value = label("—", "kpi-value")
        if critical:
            self.value.setProperty("tone", "critical")
        lay.addWidget(self.value)
        self.sub = label("", "kpi-sub" if not critical else "kpi-sub-critical")
        self.sub.setWordWrap(False)
        lay.addWidget(self.sub)
        self._anim = QVariantAnimation(self)
        self._anim.setDuration(600)
        self._anim.setLoopCount(3)
        self._anim.setStartValue(0.0)
        self._anim.setKeyValueAt(0.5, 1.0)
        self._anim.setEndValue(0.0)
        self._anim.setEasingCurve(QEasingCurve.Type.InOutSine)
        self._anim.valueChanged.connect(self._on_pulse)
        self._anim.finished.connect(self._pulse_done)
        self._glow: QGraphicsDropShadowEffect | None = None

    def set_alarm(self, on: bool) -> None:
        set_prop(self, "state", "alarm" if on else "")

    def pulse(self) -> None:
        """Animate border colour/width #EF4444 ↔ #FCA5A5 and a red glow (600 ms × 3)."""
        if self._glow is None:
            self._glow = QGraphicsDropShadowEffect(self)
            self._glow.setOffset(0, 0)
            self._glow.setColor(_qcolor(PALETTE["critical"], 0.75))
            self.setGraphicsEffect(self._glow)
        self._anim.stop()
        self._anim.start()

    @property
    def pulsing(self) -> bool:
        return self._anim.state() == QVariantAnimation.State.Running

    def _on_pulse(self, v: Any) -> None:
        self._pulse = float(v)
        if self._glow is not None:
            self._glow.setBlurRadius(6 + 30 * self._pulse)
        self.update()

    def _pulse_done(self) -> None:
        self._pulse = 0.0
        self.setGraphicsEffect(None)
        self._glow = None
        self.update()

    def paintEvent(self, event: Any) -> None:  # noqa: N802
        super().paintEvent(event)
        if self._pulse <= 0:
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        a, b = QColor(PALETTE["critical"]), QColor(PALETTE["critical_light"])
        t = self._pulse
        col = QColor(int(a.red() + (b.red() - a.red()) * t), int(a.green() + (b.green() - a.green()) * t),
                     int(a.blue() + (b.blue() - a.blue()) * t))
        w = 1.0 + 2.0 * t
        p.setPen(QPen(col, w))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawRoundedRect(QRectF(self.rect()).adjusted(w / 2, w / 2, -w / 2, -w / 2), 8, 8)
        p.end()

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            self.clicked.emit()
        super().mouseReleaseEvent(event)


# ---------------------------------------------------------------------------------- chart
class CountAxis(pg.AxisItem):
    def tickStrings(self, values: list[float], scale: float, spacing: float) -> list[str]:  # noqa: N802
        return [_compact(max(0.0, v)) for v in values]


class TrendChart(QWidget):
    """Logs/min (blue, left axis) vs. alerts (red, secondary linked ViewBox) with hover + drill-down."""

    bucket_clicked = Signal(float, float)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        pg.setConfigOptions(antialias=True)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        self.plot = pg.PlotWidget(axisItems={"left": CountAxis("left")}, background=PALETTE["bg"])
        self.plot.setObjectName("TrendPlot")
        lay.addWidget(self.plot)
        pi = self.plot.getPlotItem()
        self.pi = pi
        pi.hideButtons()
        pi.setMenuEnabled(False)
        pi.setMouseEnabled(False, False)
        pi.layout.setContentsMargins(10, 14, 18, 8)
        pi.showGrid(x=False, y=True, alpha=0.10)
        mono = QFont(font_family("mono"))
        mono.setPixelSize(11)
        for name in ("left", "bottom"):
            ax = pi.getAxis(name)
            ax.setPen(pg.mkPen(PALETTE["bg"]))
            ax.setTextPen(pg.mkPen(PALETTE["text_muted"]))
            ax.setStyle(tickFont=mono, tickLength=0, tickTextOffset=8)
        pi.getAxis("left").setWidth(44)
        self.logs_curve = pg.PlotDataItem(pen=pg.mkPen(PALETTE["primary"], width=2), fillLevel=0,
                                          brush=_fill_brush(PALETTE["primary"], 0.45))
        pi.addItem(self.logs_curve)
        self.vb2 = pg.ViewBox(enableMouse=False)
        pi.scene().addItem(self.vb2)
        self.vb2.setXLink(pi.vb)
        self.alert_curve = pg.PlotDataItem(pen=pg.mkPen(PALETTE["critical"], width=2), fillLevel=0,
                                           brush=_fill_brush(PALETTE["critical"], 0.30))
        self.vb2.addItem(self.alert_curve)
        self.peak = pg.ScatterPlotItem(size=9, brush=pg.mkBrush(PALETTE["critical"]),
                                       pen=pg.mkPen(PALETTE["critical_light"], width=1.5))
        self.vb2.addItem(self.peak)
        self.hover_pt = pg.ScatterPlotItem(size=11, brush=pg.mkBrush(PALETTE["critical"]),
                                           pen=pg.mkPen("#FFFFFF", width=1.5))
        self.vb2.addItem(self.hover_pt)
        self.vline = pg.InfiniteLine(angle=90, pen=pg.mkPen(PALETTE["text_muted"], width=1,
                                                            style=Qt.PenStyle.DashLine))
        pi.addItem(self.vline, ignoreBounds=True)
        self.vline.hide()
        pi.vb.sigResized.connect(self._sync_views)

        self.tip = QFrame(self.plot)
        self.tip.setObjectName("ChartTooltip")
        tl = QVBoxLayout(self.tip)
        tl.setContentsMargins(12, 9, 12, 9)
        tl.setSpacing(4)
        self.tip_title = label("", "tip-title")
        self.tip_logs = label("", "tip-line")
        self.tip_alerts = label("", "tip-line")
        for w in (self.tip_title, self.tip_logs, self.tip_alerts):
            tl.addWidget(w)
        self.tip.hide()
        self.tip.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)

        self._starts: list[float] = []
        self._bucket_s = 3600
        self._rate: np.ndarray = np.zeros(0)
        self._alerts: np.ndarray = np.zeros(0)
        self._by_cat: list[dict[str, int]] = []
        self._fmt = "%H:%M"
        self._proxy = pg.SignalProxy(self.plot.scene().sigMouseMoved, rateLimit=60, slot=self._on_move)
        self.plot.scene().sigMouseClicked.connect(self._on_click)
        self.plot.viewport().installEventFilter(self)
        self.plot.viewport().setMouseTracking(True)

    def _sync_views(self) -> None:
        self.vb2.setGeometry(self.pi.vb.sceneBoundingRect())
        self.vb2.linkedViewChanged(self.pi.vb, self.vb2.XAxis)

    def set_series(self, starts: list[float], logs: list[int], alerts: list[int], by_cat: list[dict[str, int]],
                   bucket_s: int, fmt: str) -> None:
        n = len(starts)
        self._starts, self._bucket_s, self._by_cat, self._fmt = starts, bucket_s, by_cat, fmt
        x = np.arange(n, dtype=float)
        self._rate = np.asarray(logs, dtype=float) / max(1.0, bucket_s / 60.0)     # logs per minute
        self._alerts = np.asarray(alerts, dtype=float)
        self.logs_curve.setData(x, self._rate)
        self.alert_curve.setData(x, self._alerts)
        ymax = float(self._rate.max()) if n else 0.0
        self.pi.vb.setYRange(0, max(1.0, ymax * 1.18), padding=0)
        amax = float(self._alerts.max()) if n else 0.0
        self.vb2.setYRange(0, max(1.0, amax * 2.2), padding=0)     # alerts stay readable under the log volume
        self.pi.vb.setXRange(0, max(1, n - 1), padding=0.02)
        if n and amax > 0:
            i = int(self._alerts.argmax())
            self.peak.setData([float(i)], [amax])
        else:
            self.peak.setData([], [])
        step = max(1, (n - 1) // 4)
        idx = sorted({*range(0, n, step), n - 1}) if n else []
        ticks = [(float(i), datetime.fromtimestamp(starts[i]).strftime(fmt)) for i in idx]
        self.pi.getAxis("bottom").setTicks([ticks, []])
        self._sync_views()

    def set_visible_series(self, logs: bool, alerts: bool) -> None:
        self.logs_curve.setVisible(logs)
        self.alert_curve.setVisible(alerts)
        self.peak.setVisible(alerts)

    def _index_at(self, scene_pos: QPointF) -> int | None:
        if not self._starts or not self.pi.vb.sceneBoundingRect().contains(scene_pos):
            return None
        x = self.pi.vb.mapSceneToView(scene_pos).x()
        return int(min(len(self._starts) - 1, max(0, round(x))))

    def _on_move(self, evt: tuple[Any, ...]) -> None:
        pos = evt[0]
        i = self._index_at(pos)
        if i is None:
            self._hide_hover()
            return
        self.vline.setPos(i)
        self.vline.show()
        self.hover_pt.setData([float(i)], [float(self._alerts[i])])
        t = datetime.fromtimestamp(self._starts[i]).strftime(self._fmt)
        peak = len(self._alerts) and self._alerts[i] > 0 and self._alerts[i] == self._alerts.max()
        self.tip_title.setText(f"{t} — Peak Window" if peak else t)
        self.tip_logs.setText(f"<span style='color:{PALETTE['primary']}'>●</span>  Logs / min: "
                              f"<b>{self._rate[i]:,.0f}</b>")
        cats = self._by_cat[i] if i < len(self._by_cat) else {}
        detail = ", ".join(f"{n} {SHORT_CATEGORY.get(c, c)}" for c, n in sorted(cats.items(), key=lambda kv: -kv[1]))
        self.tip_alerts.setText(f"<span style='color:{PALETTE['critical']}'>●</span>  Alerts: "
                                f"<b>{int(self._alerts[i])}</b>" + (f"  ({detail})" if detail else ""))
        self.tip.adjustSize()
        anchor = self.plot.mapFromScene(self.pi.vb.mapViewToScene(QPointF(i, 0)))
        vb_rect = self.plot.mapFromScene(self.pi.vb.sceneBoundingRect()).boundingRect()
        x = anchor.x() - self.tip.width() / 2
        x = max(vb_rect.left(), min(x, vb_rect.right() - self.tip.width()))
        self.tip.move(int(x), int(vb_rect.top() + 4))
        self.tip.show()
        self.tip.raise_()
        self.plot.setCursor(Qt.CursorShape.PointingHandCursor)

    def _hide_hover(self) -> None:
        self.vline.hide()
        self.hover_pt.setData([], [])
        self.tip.hide()
        self.plot.unsetCursor()

    def eventFilter(self, obj: QObject, event: QEvent) -> bool:  # noqa: N802
        if event.type() == QEvent.Type.Leave:
            self._hide_hover()
        return False

    def _on_click(self, event: Any) -> None:
        if event.button() != Qt.MouseButton.LeftButton:
            return
        i = self._index_at(event.scenePos())
        if i is not None:
            start = self._starts[i]
            self.bucket_clicked.emit(start, start + self._bucket_s)


class LegendChip(QPushButton):
    """Clickable legend entry: a coloured dot + series name; unchecked = series hidden (dimmed chip)."""

    def __init__(self, text: str, color: str, parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.setObjectName("LegendChip")
        self.setCheckable(True)
        self.setChecked(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setToolTip(f"Show / hide {text}")
        self._color = color
        self.toggled.connect(self._sync)
        self._sync(True)

    @staticmethod
    def _dot(color: str) -> QIcon:
        px = QPixmap(12, 12)
        px.fill(Qt.GlobalColor.transparent)
        p = QPainter(px)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(color))
        p.drawEllipse(2, 2, 8, 8)
        p.end()
        return QIcon(px)

    def _sync(self, on: bool) -> None:
        self.setIcon(self._dot(self._color if on else PALETTE["text_faint"]))
        set_prop(self, "state", "on" if on else "off")


class CategoryRow(QFrame):
    clicked = Signal(str)

    def __init__(self, group: str, tone: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("CategoryRow")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.group = group
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 6, 0, 6)
        lay.setSpacing(8)
        row = QHBoxLayout()
        self.name = label(group, "cat-name")
        row.addWidget(self.name, 1)
        self.count = label("0", "mono")
        row.addWidget(self.count)
        lay.addLayout(row)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(6)
        self.bar.setRange(0, 1000)
        self.bar.setProperty("severity", tone)
        lay.addWidget(self.bar)

    def set_value(self, n: int, max_n: int) -> None:
        self.count.setText(f"{n:,}")
        self.bar.setValue(int(1000 * n / max_n) if max_n else 0)
        set_prop(self.name, "state", "" if n else "zero")
        self.setToolTip(f"{n} alert(s) — click to open them in Alerts")

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit(self.group)
        super().mouseReleaseEvent(event)


# ---------------------------------------------------------------------------------- view
class DashboardView(QWidget):
    request_logs = Signal(dict)
    request_alerts = Signal(dict)
    request_investigation = Signal(int)
    request_scan = Signal(list, bool)

    def __init__(self, ctx: Any, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Page")
        self.ctx = ctx
        self.db = ctx.db
        self._inflight: set[str] = set()
        self._pending: set[str] = set()
        self._total_logs: int | None = None
        self._last_hr = 0
        self._kpis: Any = None
        self._loaded = False
        self._anims: dict[int, QVariantAnimation] = {}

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
        root.setSpacing(18)
        scroll.setWidget(content)
        outer.addWidget(scroll)

        header = PageHeader("Dashboard Overview")
        header.add_right(label("Time Range:", "muted"))
        self.range_combo = QComboBox()
        for text, _r, _b in TIME_RANGES:
            self.range_combo.addItem(text)
        self.range_combo.setCurrentIndex(DEFAULT_RANGE)
        self.range_combo.setMinimumWidth(150)
        self.range_combo.setMinimumHeight(36)
        self.range_combo.currentIndexChanged.connect(lambda _i: self.refresh(("chart", "cats")))
        header.add_right(self.range_combo)
        root.addWidget(header)

        kpis = QHBoxLayout()
        kpis.setSpacing(18)
        self.kpi_logs = KpiCard("TOTAL LOGS INGESTED", "database", PALETTE["primary_light"])
        self.kpi_active = KpiCard("ACTIVE ALERTS", "shield", PALETTE["warning"])
        self.kpi_critical = KpiCard("CRITICAL THREATS", "alert-triangle", PALETTE["critical"], critical=True)
        self.kpi_logs.clicked.connect(lambda: self.request_logs.emit({"live_tail": True}))
        self.kpi_active.clicked.connect(lambda: self.request_alerts.emit({"tab": "Open"}))
        self.kpi_critical.clicked.connect(lambda: self.request_alerts.emit({"severity": "CRITICAL", "tab": "Open"}))
        self.kpi_logs.setToolTip("Open Log Explorer with Live Tail ON")
        self.kpi_active.setToolTip("Open the Alerts queue")
        self.kpi_critical.setToolTip("Open Alerts filtered to CRITICAL")
        for k in (self.kpi_logs, self.kpi_active, self.kpi_critical):
            k.setMinimumHeight(132)
            kpis.addWidget(k, 1)
        root.addLayout(kpis)

        mid = QHBoxLayout()
        mid.setSpacing(18)
        mid.addWidget(self._build_chart_card(), 64)
        mid.addWidget(self._build_category_card(), 36)
        root.addLayout(mid)
        root.addWidget(self._build_feed_card())
        root.addStretch(1)

        self._fallback = QTimer(self, interval=5000, timeout=lambda: self.refresh())
        self._debounce = QTimer(self, singleShot=True, interval=300, timeout=lambda: self.refresh())
        b = bus()
        b.logs_ingested.connect(self._on_logs)
        b.alert_created.connect(self._on_alert_created)
        b.alert_updated.connect(lambda *_: self._debounce.start())
        b.alert_deleted.connect(lambda *_: self._debounce.start())
        b.rules_reloaded.connect(self._on_rules)
        b.thresholds_changed.connect(lambda th: self.engine_label.setText(
            f"Rule Engine v{th.get('app', {}).get('engine_version', '2.4')}"))

    # ------------------------------------------------------------------ construction
    def _build_chart_card(self) -> Card:
        card = Card(padding=20)
        head = QHBoxLayout()
        titles = QVBoxLayout()
        titles.setSpacing(3)
        titles.addWidget(label("Log Activity & Threat Trends", "card-heading"))
        titles.addWidget(label("Normal OS log volume (logs/min) vs. detected security alerts", "muted"))
        head.addLayout(titles, 1)
        self.leg_logs = LegendChip("Logs / min", PALETTE["primary"])
        self.leg_alerts = LegendChip("Alerts", PALETTE["critical"])
        for chip in (self.leg_logs, self.leg_alerts):
            chip.toggled.connect(lambda _on: self.chart.set_visible_series(self.leg_logs.isChecked(),
                                                                           self.leg_alerts.isChecked()))
            head.addWidget(chip, 0, Qt.AlignmentFlag.AlignTop)
        card.body.addLayout(head)
        frame = QFrame()
        frame.setObjectName("ChartFrame")
        fl = QVBoxLayout(frame)
        fl.setContentsMargins(6, 6, 6, 6)
        self.chart = TrendChart()
        self.chart.setMinimumHeight(250)
        self.chart.bucket_clicked.connect(lambda a, b: self.request_logs.emit(
            {"ts_from": a, "ts_to": b, "live_tail": False}))
        self.chart.setToolTip("")
        fl.addWidget(self.chart)
        card.body.addWidget(frame, 1)
        return card

    def _build_category_card(self) -> Card:
        card = Card(padding=20)
        card.body.addWidget(label("Alerts by Category", "card-heading"))
        self.cat_sub = label("…", "muted")
        card.body.addWidget(self.cat_sub)
        card.body.addSpacing(6)
        self.cat_rows: list[CategoryRow] = []
        for group, tone in zip(DASHBOARD_CATEGORY_GROUPS, CATEGORY_TONES):
            row = CategoryRow(group, tone)
            row.clicked.connect(self._open_category)
            self.cat_rows.append(row)
            card.body.addWidget(row)
        card.body.addStretch(1)
        line = QFrame()
        line.setProperty("role", "divider")
        line.setFixedHeight(1)
        card.body.addWidget(line)
        foot = QHBoxLayout()
        th = self.ctx.config.thresholds
        self.engine_label = label(f"Rule Engine v{th.get('app', {}).get('engine_version', '2.4')}", "muted-strong")
        foot.addWidget(self.engine_label)
        foot.addStretch(1)
        self.rules_state = label("All Rules Active", "rules-ok")
        foot.addWidget(self.rules_state)
        card.body.addLayout(foot)
        return card

    def _build_feed_card(self) -> Card:
        card = Card("Live Security Alerts Feed", padding=20)
        chip = label("Real-Time", "chip")
        assert card.header_layout is not None
        card.header_layout.insertWidget(1, chip)
        card.add_header_widget(label("Filter:", "muted"))
        self.feed_filter = QComboBox()
        for text, value in FEED_FILTERS:
            self.feed_filter.addItem(text, value)
        self.feed_filter.setMinimumWidth(110)
        self.feed_filter.currentIndexChanged.connect(self._on_feed_filter)
        card.add_header_widget(self.feed_filter)
        view_all = QPushButton("View All")
        view_all.setCursor(Qt.CursorShape.PointingHandCursor)
        view_all.clicked.connect(lambda: self.request_alerts.emit({}))
        card.add_header_widget(view_all)
        card.body.setContentsMargins(0, 0, 0, 0)

        self.feed = FeedTableModel(self)
        t = QTableView()
        t.setObjectName("FeedTable")
        t.setModel(self.feed)
        t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        t.setShowGrid(False)
        t.setWordWrap(False)
        t.setMouseTracking(True)
        t.setTextElideMode(Qt.TextElideMode.ElideRight)
        t.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        t.verticalHeader().setVisible(False)
        t.verticalHeader().setDefaultSectionSize(52)
        t.setItemDelegate(HighlightTintDelegate(SEVERITY_ROLE, HIGHLIGHT_ROLE, t))
        t.setItemDelegateForColumn(F_SEV, BadgeDelegate(SEVERITY_ROLE, t, tint_role=SEVERITY_ROLE))
        t.setItemDelegateForColumn(F_STATUS, StatusDelegate(t, tint_role=SEVERITY_ROLE))
        self.action = ButtonDelegate(SEVERITY_ROLE, t)
        self.action.clicked.connect(self._quick_action)
        t.setItemDelegateForColumn(F_ACTION, self.action)
        hh = t.horizontalHeader()
        hh.setHighlightSections(False)
        hh.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for col, w in ((F_TIME, 110), (F_SEV, 118), (F_CAT, 180), (F_OS, 158), (F_STATUS, 116), (F_ACTION, 150)):
            hh.resizeSection(col, w)
            hh.setSectionResizeMode(col, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(F_SUMMARY, QHeaderView.ResizeMode.Stretch)
        t.doubleClicked.connect(lambda ix: self._open_row(ix.row()))
        self.feed_table = t
        self._fit_feed()
        card.body.addWidget(t)
        self.feed.rowsInserted.connect(lambda *_: self._fit_feed())
        self.feed.rowsRemoved.connect(lambda *_: self._fit_feed())
        self.feed.modelReset.connect(self._fit_feed)
        return card

    def _fit_feed(self) -> None:
        rows = max(1, self.feed.rowCount())
        self.feed_table.setFixedHeight(self.feed_table.horizontalHeader().sizeHint().height() + rows * 52 + 2)

    # ------------------------------------------------------------------ activation & refresh
    def on_activated(self) -> None:
        self._loaded = True
        self.refresh()
        run_db(self.ctx.config.summary, on_result=self._on_rules, owner=self)
        self._fallback.start()

    def hideEvent(self, event: Any) -> None:  # noqa: N802
        self._fallback.stop()   # the 5 s fallback only runs while the dashboard is visible
        super().hideEvent(event)

    def showEvent(self, event: Any) -> None:  # noqa: N802
        super().showEvent(event)
        if self._loaded:
            self._fallback.start()

    def _range(self) -> tuple[int, int]:
        _text, r, b = TIME_RANGES[self.range_combo.currentIndex()]
        return r, b

    def refresh(self, kinds: tuple[str, ...] = ("kpis", "chart", "cats", "feed")) -> None:
        if not self._loaded:
            return
        for kind in kinds:
            if kind in self._inflight:          # coalesce: at most one query of each kind in flight
                self._pending.add(kind)
                continue
            self._inflight.add(kind)
            r, b = self._range()
            fn, args, cb = {
                "kpis": (self.db.kpis, (), self._on_kpis),
                "chart": (self.db.trend_buckets, (r, b), self._on_chart),
                "cats": (self.db.alerts_by_category, (r,), self._on_cats),
                "feed": (self.db.recent_alerts, (FEED_LIMIT, self.feed_filter.currentData()), self._on_feed),
            }[kind]
            run_db(fn, *args, on_result=lambda res, k=kind, c=cb: self._done(k, c, res),
                   on_error=lambda m, k=kind: self._failed(k, m), owner=self)

    def _done(self, kind: str, cb: Any, result: Any) -> None:
        self._inflight.discard(kind)
        cb(result)
        if kind in self._pending:
            self._pending.discard(kind)
            self.refresh((kind,))

    def _failed(self, kind: str, message: str) -> None:
        self._inflight.discard(kind)
        log.warning("dashboard %s query failed: %s", kind, message.splitlines()[0])

    # ------------------------------------------------------------------ KPIs
    def _on_kpis(self, k: Any) -> None:
        self._kpis = k
        self._total_logs = k.total_logs
        self._last_hr = k.logs_last_hour
        self._render_logs_kpi()
        active = k.open_alerts + k.in_progress_alerts
        self.kpi_active.value.setText(f"{active:,}")
        self.kpi_active.sub.setText(f"{k.open_alerts:,} Open · {k.in_progress_alerts:,} In Progress")
        self._render_critical(k.critical_active, k.latest_critical_title)

    def _render_logs_kpi(self) -> None:
        if self._total_logs is None:
            return
        self.kpi_logs.value.setText(f"{self._total_logs:,}")
        stats_fn = self.ctx.extras.get("pipeline_stats")
        p95 = None
        if callable(stats_fn):
            try:
                p95 = float(stats_fn().get("latency_p95_ms") or 0.0)
            except Exception:
                p95 = None
        lat = "< 500ms latency" if p95 is None or p95 < 500 else f"{p95:,.0f}ms p95 latency"
        self.kpi_logs.sub.setText(f"+{self._last_hr:,} last hr · {lat}")

    def _render_critical(self, n: int, title: str | None) -> None:
        self.kpi_critical.value.setText(f"{n:,}")
        self.kpi_critical.sub.setText(title or "No active critical threats")
        self.kpi_critical.sub.setToolTip(title or "")
        self.kpi_critical.set_alarm(n > 0)

    @Slot(object)
    def _on_logs(self, rows: list[dict[str, Any]]) -> None:
        if self._total_logs is None:
            return
        self._total_logs += len(rows)       # live counter; the 5 s refresh reconciles the true count
        self._last_hr += len(rows)
        self._render_logs_kpi()

    @Slot(object)
    def _on_alert_created(self, alert: dict[str, Any]) -> None:
        t0 = time.perf_counter()
        if alert.get("origin") == "import":
            # Historical alerts from an offline import: no pulse, no live-feed highlight; just refresh.
            self._debounce.start()
            return
        if alert.get("severity") == "CRITICAL":
            self.kpi_critical.pulse()                         # same event-loop turn (US-PERF-05)
            k = self._kpis
            n = (k.critical_active if k else 0) + 1
            if k:
                k.critical_active = n
            self._render_critical(n, alert.get("title"))
        if self._kpis is not None:
            self._kpis.open_alerts += 1
            active = self._kpis.open_alerts + self._kpis.in_progress_alerts
            self.kpi_active.value.setText(f"{active:,}")
            self.kpi_active.sub.setText(f"{self._kpis.open_alerts:,} Open · {self._kpis.in_progress_alerts:,} "
                                        "In Progress")
        want = self.feed_filter.currentData()
        if self._loaded and (want is None or alert.get("severity") == want):
            self.feed.prepend(alert, FEED_LIMIT)
            self._fade(int(alert["id"]))
        log.debug("dashboard reacted to alert %s in %.1f ms", alert.get("id"), (time.perf_counter() - t0) * 1000)
        self._debounce.start()

    def _fade(self, alert_id: int) -> None:
        anim = QVariantAnimation(self)
        anim.setDuration(900)
        anim.setStartValue(1.0)
        anim.setEndValue(0.0)
        anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        anim.valueChanged.connect(lambda v, i=alert_id: self.feed.set_highlight(i, float(v)))
        anim.finished.connect(lambda i=alert_id: self._anims.pop(i, None))
        self._anims[alert_id] = anim
        anim.start()

    # ------------------------------------------------------------------ chart & categories
    def _on_chart(self, series: Any) -> None:
        r, b = self._range()
        fmt = "%a %H:%M" if r > 86400 else "%H:%M"
        self.chart.set_series(series.bucket_starts, series.logs, series.alerts, series.alerts_by_category, b, fmt)

    def _on_cats(self, counts: dict[str, int]) -> None:
        self._cat_counts = dict(counts)
        values = [sum(counts.get(c, 0) for c in cats) for cats in DASHBOARD_CATEGORY_GROUPS.values()]
        top = max(values) if values else 0
        for row, n in zip(self.cat_rows, values):
            row.set_value(n, top)
        total = sum(counts.values())
        self.cat_sub.setText(f"{total:,} detection{'s' if total != 1 else ''} across detection rules · "
                             f"{TIME_RANGES[self.range_combo.currentIndex()][0].lower()}")

    def _open_category(self, group: str) -> None:
        cats = DASHBOARD_CATEGORY_GROUPS[group]
        counts = getattr(self, "_cat_counts", {})
        best = max(cats, key=lambda c: counts.get(c, 0))   # busiest category of the group (5th bar has several)
        self.request_alerts.emit({"category": best, "time": "all"})

    @Slot(object)
    def _on_rules(self, summary: dict[str, Any]) -> None:
        invalid = summary.get("invalid_files") or []
        if invalid:
            self.rules_state.setText(f"{len(invalid)} Rule File{'s' if len(invalid) != 1 else ''} Invalid")
            set_prop(self.rules_state, "role", "rules-bad")
            self.rules_state.setToolTip(", ".join(invalid))
        else:
            self.rules_state.setText("All Rules Active")
            set_prop(self.rules_state, "role", "rules-ok")
            self.rules_state.setToolTip(f"{summary.get('yara_rules', 0)} YARA rules · "
                                        f"{summary.get('hash_count', 0):,} hashes")

    # ------------------------------------------------------------------ feed
    def _on_feed(self, alerts: list[Any]) -> None:
        current = [r["id"] for r in self.feed.rows]
        fresh = [a.to_dict() for a in alerts]
        if [a["id"] for a in fresh] != current or any(
                a["status"] != r["status"] or a["severity"] != r["severity"] for a, r in zip(fresh, self.feed.rows)):
            hl = {r["id"]: r.get("_hl", 0.0) for r in self.feed.rows}
            self.feed.set_rows([{**a, "_hl": hl.get(a["id"], 0.0)} for a in fresh])

    def _on_feed_filter(self, _i: int) -> None:
        want = self.feed_filter.currentData()
        self.feed.set_rows([r for r in self.feed.rows if want is None or r["severity"] == want])   # instant
        self.refresh(("feed",))

    def _open_row(self, row: int) -> None:
        a = self.feed.row(row)
        if a is not None:
            self.request_investigation.emit(int(a["id"]))

    def _quick_action(self, row: int) -> None:
        a = self.feed.row(row)
        if a is None:
            return
        if a.get("file_path") and a["status"] != "Resolved":
            show_toast(self, f"Sending {a['file_path']} to the isolated File Scanner…", "info")
            self.request_scan.emit([a["file_path"]], True)
        else:
            self.request_investigation.emit(int(a["id"]))
