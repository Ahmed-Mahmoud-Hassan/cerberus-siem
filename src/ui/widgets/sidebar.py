"""Persistent 220 px left sidebar: brand, navigation, live telemetry footer (UI_SPEC §1)."""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal, Slot
from PySide6.QtWidgets import (
    QButtonGroup, QFrame, QHBoxLayout, QLabel, QProgressBar, QPushButton, QVBoxLayout, QWidget,
)

from src.core.event_bus import bus
from src.ui.theme import PALETTE
from src.ui.widgets.common import label, set_prop
from src.ui.widgets.icons import icon_size, load_icon, logo_pixmap

SIDEBAR_WIDTH = 220


def _compact(n: int) -> str:
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M".replace(".0M", "M")
    if n >= 1_000:
        return f"{n / 1_000:.0f}k"
    return str(n)


def _bytes_short(n: int) -> str:
    mb = n / (1024 * 1024)
    return f"{mb / 1024:.1f}G" if mb >= 1024 else f"{mb:.0f}M"


class NavButton(QPushButton):
    def __init__(self, key: str, text: str, icon: str, parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.key = key
        self._icon_name = icon
        self.setObjectName("NavButton")
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setIconSize(icon_size(18))
        self.setMinimumHeight(38)
        self.toggled.connect(self._sync_icon)
        self._sync_icon(False)

    def _sync_icon(self, checked: bool) -> None:
        self.setIcon(load_icon(self._icon_name, "#FFFFFF" if checked else PALETTE["text_muted"]))


class Sidebar(QFrame):
    navigate_requested = Signal(str)

    def __init__(self, pages: list[tuple[str, str, str]], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Sidebar")
        self.setFixedWidth(SIDEBAR_WIDTH)
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # ---- brand
        brand = QWidget(self)
        bl = QHBoxLayout(brand)
        bl.setContentsMargins(18, 12, 12, 12)
        bl.setSpacing(10)
        logo = QLabel(brand)
        logo.setPixmap(logo_pixmap(28))
        logo.setFixedSize(28, 28)
        bl.addWidget(logo)
        name = QLabel("Cerberus", brand)
        name.setObjectName("BrandName")
        bl.addWidget(name)
        bl.addStretch(1)
        brand.setFixedHeight(52)
        root.addWidget(brand)

        # ---- navigation
        nav = QWidget(self)
        nl = QVBoxLayout(nav)
        nl.setContentsMargins(12, 12, 12, 12)
        nl.setSpacing(4)
        self._group = QButtonGroup(self)
        self._group.setExclusive(True)
        self.buttons: dict[str, NavButton] = {}
        self.alert_badge = QLabel("0")
        for key, text, icon in pages:
            btn = NavButton(key, text, icon, nav)
            self._group.addButton(btn)
            self.buttons[key] = btn
            btn.clicked.connect(lambda _=False, k=key: self.navigate_requested.emit(k))
            if key == "alerts":
                self._attach_badge(btn)
            nl.addWidget(btn)
        root.addWidget(nav)
        root.addStretch(1)

        # ---- telemetry footer
        footer = QFrame(self)
        footer.setObjectName("TelemetryFooter")
        fl = QVBoxLayout(footer)
        fl.setContentsMargins(16, 14, 16, 16)
        fl.setSpacing(8)
        row = QHBoxLayout()
        row.addWidget(label("DB Storage", "muted"))
        row.addStretch(1)
        self.db_label = label("— / —", "mono-muted")
        row.addWidget(self.db_label)
        fl.addLayout(row)
        self.db_bar = QProgressBar(footer)
        self.db_bar.setRange(0, 1000)
        self.db_bar.setValue(0)
        self.db_bar.setTextVisible(False)
        fl.addWidget(self.db_bar)
        fl.addSpacing(6)
        self.telemetry = QLabel("CPU: —      RAM: —", footer)
        self.telemetry.setObjectName("TelemetryBox")
        fl.addWidget(self.telemetry)
        root.addWidget(footer)

        b = bus()
        b.system_stats.connect(self.on_system_stats)
        b.db_stats.connect(self.on_db_stats)
        b.open_alert_count.connect(self.set_alert_count)
        self.set_alert_count(0)

    def _attach_badge(self, btn: NavButton) -> None:
        lay = QHBoxLayout(btn)
        lay.setContentsMargins(0, 0, 10, 0)
        lay.addStretch(1)
        self.alert_badge.setParent(btn)
        self.alert_badge.setObjectName("AlertBadge")
        self.alert_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.alert_badge.setFixedHeight(18)
        self.alert_badge.setMinimumWidth(18)
        self.alert_badge.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        lay.addWidget(self.alert_badge)

    def set_current(self, key: str) -> None:
        btn = self.buttons.get(key)
        if btn is not None and not btn.isChecked():
            btn.setChecked(True)

    @Slot(int)
    def set_alert_count(self, count: int) -> None:
        self.alert_badge.setText(str(count) if count < 100 else "99+")
        self.alert_badge.setVisible(count > 0)
        if "alerts" in self.buttons:
            self.buttons["alerts"].setToolTip(f"{count} unacknowledged alert(s)")

    @Slot(float, int, float)
    def on_system_stats(self, cpu: float, rss: int, host_ram: float) -> None:
        self.telemetry.setText(f"CPU: {cpu:.0f}%      RAM: {_bytes_short(rss)}")
        self.telemetry.setToolTip(f"Host CPU {cpu:.1f}% · Cerberus RSS {_bytes_short(rss)} · Host RAM {host_ram:.0f}% used")

    @Slot(int, int, float)
    def on_db_stats(self, rows: int, cap: int, disk_pct: float) -> None:
        self.db_label.setText(f"{_compact(rows)} / {_compact(cap)}")
        ratio = rows / cap if cap else 0.0
        self.db_bar.setValue(int(min(1.0, ratio) * 1000))
        set_prop(self.db_bar, "severity", "CRITICAL" if ratio >= 0.9 else "HIGH" if ratio >= 0.7 else "")
        self.db_bar.setToolTip(f"{rows:,} / {cap:,} rows ({ratio:.1%}) · disk {disk_pct:.0f}% used")
