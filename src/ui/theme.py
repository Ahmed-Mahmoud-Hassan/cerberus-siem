"""Design tokens + QSS loader (plan §0.3 / §4.6).

``theme.qss`` is a template: ``${token}`` placeholders are filled from PALETTE /
font stacks at load time, so the palette lives in exactly one place. Code that
must paint colors itself (pyqtgraph pens, delegates) reads PALETTE too.
"""
from __future__ import annotations

import ctypes
import logging
import sys
import tempfile
from pathlib import Path
from string import Template

from PySide6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PySide6.QtWidgets import QApplication, QWidget

from src.core import paths

log = logging.getLogger(__name__)

PALETTE: dict[str, str] = {
    "bg": "#0F172A",
    "bg_deep": "#0B1222",
    "surface": "#1E293B",
    "surface_hover": "#253349",
    "surface_alt": "#162033",
    "border": "#334155",
    "border_strong": "#475569",
    "primary": "#3B82F6",
    "primary_hover": "#2563EB",
    "primary_pressed": "#1D4ED8",
    "primary_light": "#60A5FA",
    "primary_tint": "#1E3A8A",
    "primary_bg": "#172554",
    "critical": "#EF4444",
    "critical_light": "#FCA5A5",
    "critical_tint": "#450A0A",
    "warning": "#F59E0B",
    "warning_light": "#FCD34D",
    "warning_tint": "#451A03",
    "success": "#10B981",
    "success_light": "#6EE7B7",
    "success_tint": "#064E3B",
    "text": "#F8FAFC",
    "text_soft": "#CBD5E1",
    "text_muted": "#94A3B8",
    "text_faint": "#64748B",
    "overlay": "rgba(2, 6, 23, 170)",
}

SEVERITY_COLORS: dict[str, str] = {
    "CRITICAL": PALETTE["critical"], "HIGH": PALETTE["warning"], "WARNING": PALETTE["warning"],
    "MEDIUM": PALETTE["primary"], "INFO": PALETTE["primary"], "LOW": PALETTE["text_muted"],
}

UI_FONT_CANDIDATES = ["Inter", "Segoe UI", "Helvetica Neue", "Arial"]
DISPLAY_FONT_CANDIDATES = ["Inter Display", "Bahnschrift", "Segoe UI Semibold", "Segoe UI"]
MONO_FONT_CANDIDATES = ["JetBrains Mono", "Cascadia Mono", "Cascadia Code", "Consolas", "Menlo", "DejaVu Sans Mono"]

_FONTS: dict[str, str] = {}
QSS_ICON_COLOR = PALETTE["text_muted"]


def _pick_family(candidates: list[str]) -> str:
    available = set(QFontDatabase.families())
    for name in candidates:
        if name in available:
            return name
    return candidates[-1]


def font_family(kind: str = "ui") -> str:
    if not _FONTS:
        _FONTS["ui"] = _pick_family(UI_FONT_CANDIDATES)
        _FONTS["display"] = _pick_family(DISPLAY_FONT_CANDIDATES)
        _FONTS["mono"] = _pick_family(MONO_FONT_CANDIDATES)
    return _FONTS[kind]


def mono_font(point_size: float = 9.5) -> QFont:
    f = QFont(font_family("mono"))
    f.setPointSizeF(point_size)
    f.setStyleHint(QFont.StyleHint.Monospace)
    return f


def _qss_icon_dir() -> Path:
    d = Path(tempfile.gettempdir()) / "cerberus_qss_icons"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _tinted_icon_url(name: str, color: str) -> str:
    """Write a tinted copy of an icon for use in QSS ``image: url(...)``."""
    src = paths.ICONS_DIR / f"{name}.svg"
    dest = _qss_icon_dir() / f"{name}_{color.lstrip('#')}.svg"
    text = src.read_text(encoding="utf-8").replace("currentColor", color)
    if not dest.exists() or dest.read_text(encoding="utf-8") != text:
        dest.write_text(text, encoding="utf-8")
    return dest.as_posix()


def build_stylesheet() -> str:
    template = Template(paths.QSS_PATH.read_text(encoding="utf-8"))
    tokens = dict(PALETTE)
    tokens.update(
        font_ui=f'"{font_family("ui")}"',
        font_display=f'"{font_family("display")}"',
        font_mono=f'"{font_family("mono")}"',
        icon_chevron_down=_tinted_icon_url("chevron-down", PALETTE["text_muted"]),
        icon_chevron_up=_tinted_icon_url("chevron-up", PALETTE["text_muted"]),
        icon_check=_tinted_icon_url("check", PALETTE["primary_light"]),
        icon_check_white=_tinted_icon_url("check", "#FFFFFF"),
    )
    return template.substitute(tokens)


def apply(app: QApplication) -> None:
    app.setStyle("Fusion")
    pal = QPalette()
    roles = {
        QPalette.ColorRole.Window: PALETTE["bg"], QPalette.ColorRole.WindowText: PALETTE["text"],
        QPalette.ColorRole.Base: PALETTE["bg"], QPalette.ColorRole.AlternateBase: PALETTE["surface"],
        QPalette.ColorRole.Text: PALETTE["text"], QPalette.ColorRole.Button: PALETTE["surface"],
        QPalette.ColorRole.ButtonText: PALETTE["text"], QPalette.ColorRole.Highlight: PALETTE["primary"],
        QPalette.ColorRole.HighlightedText: "#FFFFFF", QPalette.ColorRole.ToolTipBase: PALETTE["bg"],
        QPalette.ColorRole.ToolTipText: PALETTE["text"], QPalette.ColorRole.PlaceholderText: PALETTE["text_faint"],
        QPalette.ColorRole.Link: PALETTE["primary_light"],
    }
    for role, color in roles.items():
        pal.setColor(role, QColor(color))
    pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text, QColor(PALETTE["text_faint"]))
    pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText, QColor(PALETTE["text_faint"]))
    app.setPalette(pal)
    font = QFont(font_family("ui"))
    font.setPointSizeF(9.75)
    font.setHintingPreference(QFont.HintingPreference.PreferNoHinting)
    app.setFont(font)
    app.setStyleSheet(build_stylesheet())


def enable_dark_titlebar(widget: QWidget) -> None:
    """Best-effort dark native title bar on Windows 10 1809+ / 11."""
    if sys.platform != "win32":
        return
    try:
        hwnd = int(widget.winId())
        value = ctypes.c_int(1)
        for attr in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE (new, old)
            if ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(value), ctypes.sizeof(value)) == 0:
                break
        caption = ctypes.c_int(0x002A170F)  # COLORREF 0x00BBGGRR for #0F172A
        ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 35, ctypes.byref(caption), ctypes.sizeof(caption))
    except Exception:  # pragma: no cover - cosmetic only
        log.debug("dark title bar not available", exc_info=True)
