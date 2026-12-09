"""SVG icon loading with runtime tinting (``currentColor`` → requested color)."""
from __future__ import annotations

from functools import lru_cache

from PySide6.QtCore import QByteArray, QRectF, QSize, Qt
from PySide6.QtGui import QGuiApplication, QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

from src.core import paths

ICON_SIZES = (16, 18, 20, 24, 32)


@lru_cache(maxsize=None)
def svg_source(name: str) -> str:
    return (paths.ICONS_DIR / f"{name}.svg").read_text(encoding="utf-8")


def _render(svg: str, size: int, dpr: float) -> QPixmap:
    renderer = QSvgRenderer(QByteArray(svg.encode("utf-8")))
    px = QPixmap(int(size * dpr), int(size * dpr))
    px.fill(Qt.GlobalColor.transparent)
    painter = QPainter(px)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    renderer.render(painter, QRectF(0, 0, size * dpr, size * dpr))
    painter.end()
    px.setDevicePixelRatio(dpr)
    return px


def _dpr() -> float:
    screen = QGuiApplication.primaryScreen()
    return max(1.0, screen.devicePixelRatio()) if screen else 1.0


@lru_cache(maxsize=512)
def load_pixmap(name: str, color: str = "#94A3B8", size: int = 18) -> QPixmap:
    return _render(svg_source(name).replace("currentColor", color), size, _dpr())


@lru_cache(maxsize=512)
def load_icon(name: str, color: str = "#94A3B8") -> QIcon:
    svg = svg_source(name).replace("currentColor", color)
    icon = QIcon()
    for s in ICON_SIZES:
        icon.addPixmap(_render(svg, s, 1.0))
        icon.addPixmap(_render(svg, s, 2.0))
    return icon


@lru_cache(maxsize=8)
def logo_pixmap(size: int = 28) -> QPixmap:
    return _render(paths.LOGO_PATH.read_text(encoding="utf-8"), size, _dpr())


def logo_icon() -> QIcon:
    svg = paths.LOGO_PATH.read_text(encoding="utf-8")
    icon = QIcon()
    for s in (16, 24, 32, 48, 64, 128, 256):
        icon.addPixmap(_render(svg, s, 1.0))
    return icon


def icon_size(px: int = 18) -> QSize:
    return QSize(px, px)
