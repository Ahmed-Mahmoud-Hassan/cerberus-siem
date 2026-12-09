"""Reusable themed building blocks (plan §1 widgets/common.py)."""
from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QEvent, QObject, QPoint, QRect, Qt, QTimer
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QLayout, QPlainTextEdit, QPushButton, QSizePolicy, QVBoxLayout, QWidget,
)

from src.ui.theme import PALETTE
from src.ui.widgets.icons import icon_size, load_icon, load_pixmap


# ---------------------------------------------------------------------------------- helpers
def repolish(w: QWidget) -> None:
    style = w.style()
    style.unpolish(w)
    style.polish(w)
    w.update()


def set_prop(w: QWidget, name: str, value: Any) -> None:
    if w.property(name) != value:
        w.setProperty(name, value)
        repolish(w)


def label(text: str = "", role: str | None = None, parent: QWidget | None = None,
          wrap: bool = False) -> QLabel:
    lbl = QLabel(text, parent)
    if role:
        lbl.setProperty("role", role)
    lbl.setWordWrap(wrap)
    return lbl


def button(text: str = "", variant: str | None = None, icon: str | None = None,
           icon_color: str | None = None, parent: QWidget | None = None, tooltip: str | None = None) -> QPushButton:
    btn = QPushButton(text.replace("&", "&&"), parent)  # literal '&' (e.g. "Confirm & Resolve"), not a mnemonic
    if variant:
        btn.setProperty("variant", variant)
    if icon:
        color = icon_color or ("#FFFFFF" if variant == "primary" else PALETTE["text_soft"])
        btn.setIcon(load_icon(icon, color))
        btn.setIconSize(icon_size(16))
    if tooltip:
        btn.setToolTip(tooltip)
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    return btn


def clear_layout(layout: QLayout) -> None:
    while layout.count():
        item = layout.takeAt(0)
        if item.widget():
            item.widget().deleteLater()
        elif item.layout():
            clear_layout(item.layout())


class Divider(QFrame):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("role", "divider")
        self.setFixedHeight(1)


# ---------------------------------------------------------------------------------- containers
class Card(QFrame):
    """Surface card with optional header row (title + right-aligned slot) and divider."""

    def __init__(self, title: str | None = None, parent: QWidget | None = None, padding: int = 20,
                 divider: bool = True) -> None:
        super().__init__(parent)
        self.setProperty("role", "card")
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        self.header_layout: QHBoxLayout | None = None
        self.title_label: QLabel | None = None
        if title is not None:
            header = QWidget(self)
            self.header_layout = QHBoxLayout(header)
            self.header_layout.setContentsMargins(padding, 16, padding, 14)
            self.header_layout.setSpacing(10)
            self.title_label = label(title.upper(), "card-title")
            self.header_layout.addWidget(self.title_label)
            self.header_layout.addStretch(1)
            outer.addWidget(header)
            if divider:
                outer.addWidget(Divider(self))
        body = QWidget(self)
        self.body = QVBoxLayout(body)
        self.body.setContentsMargins(padding, padding if title is None else 16, padding, padding)
        self.body.setSpacing(12)
        outer.addWidget(body, 1)

    def add_header_widget(self, w: QWidget) -> None:
        if self.header_layout is not None:
            self.header_layout.addWidget(w)


class PageHeader(QWidget):
    def __init__(self, title: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        self.title = label(title.upper(), "page-title")
        lay.addWidget(self.title)
        lay.addStretch(1)
        self.right = lay

    def add_right(self, w: QWidget) -> None:
        self.right.addWidget(w)


# ---------------------------------------------------------------------------------- status widgets
class SeverityBadge(QLabel):
    def __init__(self, severity: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("role", "badge")
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self.set_severity(severity)

    def set_severity(self, severity: str, text: str | None = None) -> None:
        self.setText((text or severity).upper())
        set_prop(self, "severity", severity.upper())


class StatusDot(QLabel):
    def __init__(self, state: str = "idle", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("role", "dot")
        self.setFixedSize(8, 8)
        self.set_state(state)

    def set_state(self, state: str) -> None:
        set_prop(self, "state", state.lower())


class Chip(QLabel):
    def __init__(self, text: str = "", state: str | None = None, parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.setProperty("role", "chip")
        if state:
            self.setProperty("state", state)
        self.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)

    def set_state(self, state: str | None) -> None:
        set_prop(self, "state", state or "")


class Banner(QFrame):
    """Feedback banner: valid (green) / invalid (crimson) / warning / info."""
    _ICONS = {"valid": ("check-circle", "success"), "invalid": ("alert-circle", "critical_light"),
              "warning": ("alert-triangle", "warning"), "info": ("info", "primary_light")}

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("role", "banner")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(14, 12, 14, 12)
        lay.setSpacing(10)
        self._icon = QLabel(self)
        self._icon.setFixedSize(18, 18)
        self._text = label("", "banner-text", wrap=True)
        lay.addWidget(self._icon, 0, Qt.AlignmentFlag.AlignTop)
        lay.addWidget(self._text, 1)
        self.hide()

    def show_message(self, state: str, text: str) -> None:
        icon, color_key = self._ICONS.get(state, self._ICONS["info"])
        self._icon.setPixmap(load_pixmap(icon, PALETTE[color_key], 18))
        self._text.setText(text)
        set_prop(self, "state", state)
        self.show()


class WrapLabel(QLabel):
    """Word-wrapped label that always reserves the height its wrapped text needs.

    A plain QLabel with wordWrap inside a stretched layout is often given only one line of
    height, which clips the second line through the middle. This keeps the minimum height in
    sync with heightForWidth whenever the text, width, font or style changes.
    """

    def __init__(self, text: str = "", parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.setWordWrap(True)
        self._fit()

    def _fit(self) -> None:
        w = self.width() if self.width() > 0 else self.maximumWidth()
        if not 0 < w < 16_777_215:
            return
        # Measure the wrapped text directly: QLabel.heightForWidth() folds in the current
        # minimum height, so feeding it back into setMinimumHeight() would ratchet upwards.
        m = self.contentsMargins()
        inner = max(1, w - m.left() - m.right() - 2 * self.margin())
        rect = self.fontMetrics().boundingRect(QRect(0, 0, inner, 100_000),
                                               int(Qt.TextFlag.TextWordWrap | self.alignment()), self.text())
        need = rect.height() + m.top() + m.bottom() + 2 * self.margin()
        if self.minimumHeight() != need:
            self.setMinimumHeight(need)

    def setText(self, text: str) -> None:  # noqa: N802
        super().setText(text)
        self._fit()

    def setFixedWidth(self, w: int) -> None:  # noqa: N802
        super().setFixedWidth(w)
        self._fit()

    def resizeEvent(self, event: QEvent) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._fit()

    def changeEvent(self, event: QEvent) -> None:  # noqa: N802
        super().changeEvent(event)
        if event.type() in (QEvent.Type.FontChange, QEvent.Type.StyleChange):
            self._fit()


class EmptyState(QWidget):
    def __init__(self, icon: str, title: str, subtitle: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 32, 24, 32)
        lay.setSpacing(10)
        lay.addStretch(1)
        tile = QLabel(self)
        tile.setProperty("role", "icon-tile-muted")
        tile.setFixedSize(48, 48)
        tile.setAlignment(Qt.AlignmentFlag.AlignCenter)
        tile.setPixmap(load_pixmap(icon, PALETTE["text_soft"], 24))
        lay.addWidget(tile, 0, Qt.AlignmentFlag.AlignHCenter)
        self.title = label(title, "empty-title")
        self.title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(self.title)
        self.subtitle = WrapLabel(subtitle, self)
        self.subtitle.setProperty("role", "muted")
        self.subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.subtitle.setFixedWidth(460)  # WrapLabel reserves the wrapped height for this width
        lay.addWidget(self.subtitle, 0, Qt.AlignmentFlag.AlignHCenter)
        lay.addStretch(1)


class CopyButton(QPushButton):
    """Copies ``provider()`` to the clipboard and flashes a 'Copied' state."""

    def __init__(self, provider: Callable[[], str], text: str = "Copy", parent: QWidget | None = None,
                 icon_only: bool = False) -> None:
        super().__init__("" if icon_only else text, parent)
        self._provider = provider
        self._text = "" if icon_only else text
        self._icon_only = icon_only
        self.setIcon(load_icon("copy", PALETTE["text_soft"]))
        self.setIconSize(icon_size(15))
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        if icon_only:
            self.setProperty("variant", "icon")
            self.setToolTip("Copy to clipboard")
        self.clicked.connect(self._copy)
        self._reset = QTimer(self, singleShot=True, interval=1500, timeout=self._restore)

    def _copy(self) -> None:
        QGuiApplication.clipboard().setText(self._provider() or "")
        self.setIcon(load_icon("check", PALETTE["success_light"]))
        self.setText("Copied")
        set_prop(self, "state", "success")
        self._reset.start()

    def _restore(self) -> None:
        self.setIcon(load_icon("copy", PALETTE["text_soft"]))
        self.setText(self._text)
        set_prop(self, "state", "")


class JsonViewer(QPlainTextEdit):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("role", "code")
        self.setReadOnly(True)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)

    def set_payload(self, payload: Any) -> None:
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except ValueError:
                self.setPlainText(payload)
                return
        self.setPlainText(json.dumps(payload, indent=2, ensure_ascii=False))


# ---------------------------------------------------------------------------------- toast
class Toast(QFrame):
    """Transient bottom-right notification anchored to a top-level window."""
    _ICONS = {"success": ("check-circle", "success"), "error": ("x-circle", "critical"),
              "warning": ("alert-triangle", "warning"), "info": ("info", "primary_light")}

    def __init__(self, window: QWidget, text: str, kind: str = "info", msec: int = 3500,
                 action: tuple[str, Callable[[], None]] | None = None) -> None:
        super().__init__(window)
        self.setObjectName("Toast")
        self.setProperty("state", kind)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(14, 10, 16, 10)
        lay.setSpacing(10)
        icon_name, color_key = self._ICONS.get(kind, self._ICONS["info"])
        ic = QLabel(self)
        ic.setPixmap(load_pixmap(icon_name, PALETTE[color_key], 18))
        lay.addWidget(ic)
        txt = QLabel(text, self)
        txt.setWordWrap(True)
        txt.setMaximumWidth(420)
        lay.addWidget(txt)
        if action is not None:
            act_text, callback = action
            link = QPushButton(act_text, self)
            link.setProperty("variant", "ghost")
            link.setCursor(Qt.CursorShape.PointingHandCursor)
            link.clicked.connect(callback)
            link.clicked.connect(self._dismiss)
            lay.addWidget(link)
        self._dismissed = False
        self.adjustSize()
        self._window = window
        stack = Toast._stacks.setdefault(id(window), [])
        stack.append(self)
        window.installEventFilter(self)
        self.show()
        Toast._restack(window)
        QTimer.singleShot(msec, self._dismiss)

    # Live toasts per window, oldest first; they stack upwards instead of overlapping.
    _stacks: dict[int, list["Toast"]] = {}
    _GAP = 10
    _MARGIN = 24

    @staticmethod
    def _restack(window: QWidget) -> None:
        y = window.height() - Toast._MARGIN
        for toast in reversed(Toast._stacks.get(id(window), [])):   # newest at the bottom
            y -= toast.height()
            toast.move(QPoint(window.width() - toast.width() - Toast._MARGIN, y))
            toast.raise_()
            y -= Toast._GAP

    def eventFilter(self, obj: QObject, event: QEvent) -> bool:  # noqa: N802 (Qt API)
        if obj is self._window and event.type() == QEvent.Type.Resize:
            Toast._restack(self._window)
        return False

    def _dismiss(self) -> None:
        if self._dismissed:
            return
        self._dismissed = True
        self._window.removeEventFilter(self)
        stack = Toast._stacks.get(id(self._window), [])
        if self in stack:
            stack.remove(self)
        self.hide()
        Toast._restack(self._window)
        self.deleteLater()


def show_toast(widget: QWidget, text: str, kind: str = "info", msec: int = 3500,
               action: tuple[str, Callable[[], None]] | None = None) -> Toast:
    return Toast(widget.window(), text, kind, msec, action)


# ---------------------------------------------------------------------------------- placeholder (C9)
class PlaceholderPage(QWidget):
    """Build-time placeholder for screens delivered in a later pass (conflict C9). No fake data."""

    def __init__(self, title: str, pass_no: int, description: str, icon: str,
                 parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Page")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 24)
        lay.setSpacing(18)
        lay.addWidget(PageHeader(title))
        card = Card()
        card.body.addWidget(EmptyState(icon, f"Available after Pass {pass_no}", description))
        lay.addWidget(card, 1)

    def on_activated(self) -> None:
        """Pages refresh when shown; placeholders have nothing to load."""
