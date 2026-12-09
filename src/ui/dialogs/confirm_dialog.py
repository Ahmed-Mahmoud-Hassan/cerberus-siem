"""Styled modal dialogs (look of states 4C / 5D / 6E).

``ModalDialog`` is the shared frame (header with icon + title + ×, body, footer)
that later passes' dialogs subclass. While open it dims the parent window with
an overlay. ``ConfirmDialog.ask(...)`` is the one-call confirmation helper.
"""
from __future__ import annotations

from PySide6.QtCore import QEvent, QObject, Qt
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from src.ui.theme import PALETTE
from src.ui.widgets.common import button, label
from src.ui.widgets.icons import icon_size, load_icon, load_pixmap


class _Overlay(QWidget):
    def __init__(self, window: QWidget) -> None:
        super().__init__(window)
        self.setObjectName("ModalOverlay")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self._window = window
        self.setGeometry(window.rect())
        window.installEventFilter(self)
        self.show()
        self.raise_()

    def eventFilter(self, obj: QObject, event: QEvent) -> bool:  # noqa: N802
        if obj is self._window and event.type() == QEvent.Type.Resize:
            self.setGeometry(self._window.rect())
        return False

    def close_overlay(self) -> None:
        self._window.removeEventFilter(self)
        self.hide()
        self.deleteLater()


class ModalDialog(QDialog):
    def __init__(self, parent: QWidget | None, title: str, icon: str | None = None,
                 icon_color: str | None = None, width: int = 520) -> None:
        super().__init__(parent, Qt.WindowType.Dialog | Qt.WindowType.FramelessWindowHint)
        self.setObjectName("ModalDialog")
        self.setModal(True)
        self.setFixedWidth(width)
        self._overlay: _Overlay | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        header = QWidget(self)
        header.setObjectName("ModalHeader")
        hl = QHBoxLayout(header)
        hl.setContentsMargins(20, 16, 14, 16)
        hl.setSpacing(10)
        if icon:
            ic = QLabel(header)
            ic.setPixmap(load_pixmap(icon, icon_color or PALETTE["primary_light"], 22))
            hl.addWidget(ic)
        self.title_label = QLabel(title, header)
        self.title_label.setObjectName("ModalTitle")
        hl.addWidget(self.title_label, 1)
        close = QPushButton(header)
        close.setProperty("variant", "icon")
        close.setIcon(load_icon("x", PALETTE["text_soft"]))
        close.setIconSize(icon_size(18))
        close.setCursor(Qt.CursorShape.PointingHandCursor)
        close.clicked.connect(self.reject)
        hl.addWidget(close)
        root.addWidget(header)

        body_w = QWidget(self)
        self.body = QVBoxLayout(body_w)
        self.body.setContentsMargins(20, 20, 20, 20)
        self.body.setSpacing(12)
        root.addWidget(body_w)

        footer = QWidget(self)
        footer.setObjectName("ModalFooter")
        self.footer = QHBoxLayout(footer)
        self.footer.setContentsMargins(20, 14, 20, 14)
        self.footer.setSpacing(10)
        self.footer.addStretch(1)
        root.addWidget(footer)

    def add_footer_button(self, btn: QPushButton) -> QPushButton:
        self.footer.addWidget(btn)
        return btn

    def showEvent(self, event) -> None:  # noqa: N802
        parent = self.parentWidget()
        if parent is not None and self._overlay is None:
            self._overlay = _Overlay(parent.window())
            geo = parent.window().geometry()
            self.adjustSize()
            self.move(geo.center().x() - self.width() // 2, geo.top() + max(60, (geo.height() - self.height()) // 3))
        super().showEvent(event)

    def done(self, result: int) -> None:
        if self._overlay is not None:
            self._overlay.close_overlay()
            self._overlay = None
        super().done(result)


class ConfirmDialog(ModalDialog):
    def __init__(self, parent: QWidget | None, title: str, message_html: str, confirm_text: str,
                 icon: str = "alert-circle", icon_color: str | None = None, variant: str = "primary",
                 confirm_icon: str | None = None, cancel_text: str = "Cancel") -> None:
        super().__init__(parent, title, icon, icon_color)
        msg = label(message_html, wrap=True)
        msg.setObjectName("ModalBody")
        msg.setTextFormat(Qt.TextFormat.RichText)
        self.body.addWidget(msg)
        self.cancel_button = self.add_footer_button(button(cancel_text))
        self.cancel_button.clicked.connect(self.reject)
        self.confirm_button = self.add_footer_button(button(confirm_text, variant, confirm_icon))
        self.confirm_button.clicked.connect(self.accept)
        self.confirm_button.setDefault(True)

    @classmethod
    def ask(cls, parent: QWidget | None, title: str, message_html: str, confirm_text: str, **kwargs) -> bool:
        return cls(parent, title, message_html, confirm_text, **kwargs).exec() == QDialog.DialogCode.Accepted


def ask_resolve(parent: QWidget | None, alert_id: int) -> bool:
    """The 5D 'Confirm Incident Resolution' modal (US-USA-04)."""
    return ConfirmDialog.ask(
        parent, "Confirm Incident Resolution",
        f"Are you sure you want to mark <span style='font-family:monospace;color:{PALETTE['text']}'>"
        f"Case #{alert_id}</span> as <b style='color:{PALETTE['success']}'>Resolved</b>? Ensure all final "
        "remediation findings and investigation notes are documented before closing.",
        "Confirm & Resolve", icon="check-circle", icon_color=PALETTE["success"], confirm_icon="check")


def ask_delete(parent: QWidget | None, alert_id: int, n_notes: int) -> bool:
    return ConfirmDialog.ask(
        parent, "Delete Case",
        f"Permanently delete <span style='font-family:monospace;color:{PALETTE['text']}'>Case #{alert_id}</span> "
        f"and all {n_notes} investigation note{'s' if n_notes != 1 else ''}? <b>This cannot be undone.</b>",
        "Delete Case", icon="trash", icon_color=PALETTE["critical"], variant="danger", confirm_icon="trash")
