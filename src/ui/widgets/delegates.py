"""Item delegates for themed tables (plan §1 widgets/delegates.py).

``BadgeDelegate`` paints the severity / verdict / status pill inside a cell with the
same colors as ``QLabel[role="badge"]`` in theme.qss. Colors come from ``PALETTE``.
"""
from __future__ import annotations

from typing import Any

from PySide6.QtCore import QEvent, QModelIndex, QPersistentModelIndex, QPointF, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QFontMetrics, QMouseEvent, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QStyle, QStyledItemDelegate, QStyleOptionViewItem, QWidget

from src.ui.theme import PALETTE, font_family
from src.ui.widgets.icons import load_pixmap

# text, fill, border
BADGE_STYLES: dict[str, tuple[str, str, str]] = {
    "CRITICAL": (PALETTE["critical_light"], PALETTE["critical_tint"], PALETTE["critical"]),
    "MALICIOUS": (PALETTE["critical_light"], PALETTE["critical_tint"], PALETTE["critical"]),
    "HIGH": (PALETTE["warning_light"], PALETTE["warning_tint"], PALETTE["warning"]),
    "WARNING": (PALETTE["warning_light"], PALETTE["warning_tint"], PALETTE["warning"]),
    "SUSPICIOUS": (PALETTE["warning_light"], PALETTE["warning_tint"], PALETTE["warning"]),
    "MEDIUM": ("#93C5FD", PALETTE["primary_bg"], PALETTE["primary"]),
    "INFO": ("#93C5FD", PALETTE["primary_bg"], PALETTE["primary"]),
    "LOW": (PALETTE["text_soft"], PALETTE["surface_alt"], PALETTE["border_strong"]),
    "CLEAN": (PALETTE["success_light"], PALETTE["success_tint"], PALETTE["success"]),
    # scan queue states (3B)
    "SCANNING…": ("#93C5FD", PALETTE["primary_bg"], PALETTE["primary"]),
    "QUEUED": (PALETTE["text_soft"], "transparent", PALETTE["border_strong"]),
    "CANCELLED": (PALETTE["text_muted"], "transparent", PALETTE["border"]),
    "ERROR": (PALETTE["text_soft"], PALETTE["surface_alt"], PALETTE["text_faint"]),
    # detection rule states (Rule Inspector)
    "ACTIVE": (PALETTE["success_light"], PALETTE["success_tint"], PALETTE["success"]),
    "BLIND": (PALETTE["warning_light"], PALETTE["warning_tint"], PALETTE["warning"]),
    "DISABLED": (PALETTE["text_muted"], "transparent", PALETTE["border_strong"]),
    "INVALID": (PALETTE["critical_light"], PALETTE["critical_tint"], PALETTE["critical"]),
    "UNSUPPORTED": (PALETTE["text_soft"], PALETTE["surface_alt"], PALETTE["text_faint"]),
}
BADGE_ICONS: dict[str, str] = {"SCANNING…": "loader"}


class BadgeDelegate(QStyledItemDelegate):
    def __init__(self, role: int = Qt.ItemDataRole.DisplayRole, parent: QWidget | None = None,
                 tint_role: int | None = None) -> None:
        super().__init__(parent)
        self._role = role
        self._tint_role = tint_role
        self._font = QFont(font_family("ui"))
        self._font.setPixelSize(11)
        self._font.setWeight(QFont.Weight.DemiBold)

    def paint(self, painter: QPainter, option: QStyleOptionViewItem,
              index: QModelIndex | QPersistentModelIndex) -> None:
        paint_row_tint(painter, option, index, self._tint_role)
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        value = str(index.data(self._role) or "")
        opt.text = ""
        style = opt.widget.style() if opt.widget else None
        if style is not None:
            style.drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget)
        if not value:
            return
        text = value.upper()
        fg, bg, border = BADGE_STYLES.get(text, (PALETTE["text_soft"], "transparent", PALETTE["border_strong"]))
        fm = QFontMetrics(self._font)
        icon = BADGE_ICONS.get(text)
        pad = 14 if icon else 0
        w = fm.horizontalAdvance(text) + 16 + pad
        h = fm.height() + 6
        r = option.rect
        rect = QRectF(r.left() + 8.5, r.center().y() - h / 2 + 0.5, w, h)
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(QColor(border), 1))
        painter.setBrush(QColor(bg) if bg != "transparent" else Qt.BrushStyle.NoBrush)
        painter.drawRoundedRect(rect, 4, 4)
        if icon:
            pm = load_pixmap(icon, fg, 11)
            painter.drawPixmap(int(rect.left() + 7), int(rect.center().y() - 5.5), pm)
            rect = rect.adjusted(pad, 0, 0, 0)
        painter.setFont(self._font)
        painter.setPen(QColor(fg))
        painter.drawText(rect, int(Qt.AlignmentFlag.AlignCenter), text)
        painter.restore()

    def sizeHint(self, option: QStyleOptionViewItem, index: QModelIndex | QPersistentModelIndex) -> QSize:  # noqa: N802
        fm = QFontMetrics(self._font)
        text = str(index.data(self._role) or "").upper()
        return QSize(fm.horizontalAdvance(text) + 32 + (14 if text in BADGE_ICONS else 0), fm.height() + 16)


def badge_colors(value: str) -> tuple[str, str, str]:
    return BADGE_STYLES.get(value.upper(), (PALETTE["text_soft"], "transparent", PALETTE["border_strong"]))


__all__: list[Any] = ["BadgeDelegate", "BADGE_STYLES", "BADGE_ICONS", "badge_colors"]


# ---------------------------------------------------------------------------------- Pass 4: alerts queue

STATUS_PILLS: dict[str, tuple[str, str, str] | None] = {
    "New Alert": None,  # plain bold text (4A)
    "In Progress": (PALETTE["warning_light"], PALETTE["warning_tint"], PALETTE["warning"]),
    "Resolved": (PALETTE["success_light"], PALETTE["success_tint"], PALETTE["success"]),
    "Historical": (PALETTE["primary_light"], PALETTE["primary_tint"], PALETTE["primary"]),
}


def paint_row_tint(painter: QPainter, option: QStyleOptionViewItem, index: QModelIndex | QPersistentModelIndex,
                   tint_role: int | None) -> None:
    """Crimson background for CRITICAL rows (US-USA-01). The stylesheet's ::item rules override the
    model's BackgroundRole, so tinted tables paint it in their delegates (selection still wins)."""
    if tint_role is None or option.state & QStyle.StateFlag.State_Selected:
        return
    if str(index.data(tint_role) or "") == "CRITICAL":
        painter.fillRect(option.rect, QColor(PALETTE["critical_tint"]))


class RowTintDelegate(QStyledItemDelegate):
    """Default text cells with the CRITICAL row tint."""

    def __init__(self, tint_role: int, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._tint_role = tint_role

    def paint(self, painter: QPainter, option: QStyleOptionViewItem,
              index: QModelIndex | QPersistentModelIndex) -> None:
        paint_row_tint(painter, option, index, self._tint_role)
        super().paint(painter, option, index)


def _paint_base(option: QStyleOptionViewItem, painter: QPainter, index: QModelIndex | QPersistentModelIndex,
                delegate: QStyledItemDelegate, tint_role: int | None = None) -> None:
    paint_row_tint(painter, option, index, tint_role)
    opt = QStyleOptionViewItem(option)
    delegate.initStyleOption(opt, index)
    opt.text = ""
    opt.icon = opt.icon.__class__()
    style = opt.widget.style() if opt.widget else None
    if style is not None:
        style.drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget)


class StatusDelegate(QStyledItemDelegate):
    """'New Alert' (bold text) / amber 'In Progress' / green 'Resolved' pills, mixed case (4A/4B/4G)."""

    def __init__(self, parent: QWidget | None = None, tint_role: int | None = None) -> None:
        super().__init__(parent)
        self._tint_role = tint_role
        self._font = QFont(font_family("ui"))
        self._font.setPixelSize(11)
        self._font.setWeight(QFont.Weight.DemiBold)

    def paint(self, painter: QPainter, option: QStyleOptionViewItem,
              index: QModelIndex | QPersistentModelIndex) -> None:
        _paint_base(option, painter, index, self, self._tint_role)
        text = str(index.data(Qt.ItemDataRole.DisplayRole) or "")
        style = STATUS_PILLS.get(text)
        fm = QFontMetrics(self._font)
        r = option.rect
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setFont(self._font)
        if style is None:
            painter.setPen(QColor(PALETTE["text"]))
            painter.drawText(r.adjusted(8, 0, 0, 0), int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft),
                             text)
        else:
            fg, bg, border = style
            w, h = fm.horizontalAdvance(text) + 16, fm.height() + 6
            rect = QRectF(r.left() + 8.5, r.center().y() - h / 2 + 0.5, w, h)
            painter.setPen(QPen(QColor(border), 1))
            painter.setBrush(QColor(bg))
            painter.drawRoundedRect(rect, 4, 4)
            painter.setPen(QColor(fg))
            painter.drawText(rect, int(Qt.AlignmentFlag.AlignCenter), text)
        painter.restore()


class AccentDelegate(QStyledItemDelegate):
    """Paints the 3 px crimson left accent on CRITICAL rows (US-USA-01); used on the first column."""

    def __init__(self, severity_role: int, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._role = severity_role

    def paint(self, painter: QPainter, option: QStyleOptionViewItem,
              index: QModelIndex | QPersistentModelIndex) -> None:
        paint_row_tint(painter, option, index, self._role)
        super().paint(painter, option, index)
        if str(index.data(self._role) or "") == "CRITICAL":
            painter.fillRect(option.rect.left(), option.rect.top(), 3, option.rect.height(), QColor(PALETTE["critical"]))


class ButtonDelegate(QStyledItemDelegate):
    """Painted per-row action button ('Investigate >' / 'Open Case >' / 'View Case >').

    No per-row widgets: clicks are hit-tested in ``editorEvent`` and reported via ``clicked(row)``.
    Filled Cyber Blue on the selected row or a CRITICAL row (4A), outlined otherwise.
    """

    clicked = Signal(int)

    def __init__(self, severity_role: int, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._sev_role = severity_role
        self._font = QFont(font_family("ui"))
        self._font.setPixelSize(13)
        self._font.setWeight(QFont.Weight.DemiBold)
        self._pressed: int | None = None

    def _button_rect(self, option: QStyleOptionViewItem, text: str) -> QRectF:
        fm = QFontMetrics(self._font)
        w = fm.horizontalAdvance(text) + (40 if not text.startswith("Inspect") else 28)
        h = 30
        r = option.rect
        return QRectF(r.right() - w - 12.5, r.center().y() - h / 2 + 0.5, w, h)

    def paint(self, painter: QPainter, option: QStyleOptionViewItem,
              index: QModelIndex | QPersistentModelIndex) -> None:
        _paint_base(option, painter, index, self, self._sev_role)
        text = str(index.data(Qt.ItemDataRole.DisplayRole) or "")
        if not text:
            return
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        hot = selected or str(index.data(self._sev_role) or "") == "CRITICAL"
        hover = bool(option.state & QStyle.StateFlag.State_MouseOver)
        rect = self._button_rect(option, text)
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if hot:
            painter.setPen(QPen(QColor(PALETTE["primary_light"] if hover else PALETTE["primary"]), 1))
            painter.setBrush(QColor(PALETTE["primary_hover"] if hover else PALETTE["primary"]))
            fg = QColor("#FFFFFF")
        else:
            painter.setPen(QPen(QColor(PALETTE["border_strong"] if hover else PALETTE["border"]), 1))
            painter.setBrush(QColor(PALETTE["surface_hover"] if hover else PALETTE["surface"]))
            fg = QColor(PALETTE["text"])
        painter.drawRoundedRect(rect, 6, 6)
        painter.setFont(self._font)
        painter.setPen(fg)
        chevron = not text.startswith("Inspect")          # 'Inspect File' has no chevron (1A)
        text_rect = rect.adjusted(14, 0, -24, 0) if chevron else rect
        painter.drawText(text_rect, int(Qt.AlignmentFlag.AlignVCenter | (Qt.AlignmentFlag.AlignLeft if chevron
                                                                         else Qt.AlignmentFlag.AlignHCenter)), text)
        if not chevron:
            painter.restore()
            return
        # chevron
        cx, cy = rect.right() - 16, rect.center().y()
        path = QPainterPath(QPointF(cx - 2.5, cy - 4))
        path.lineTo(QPointF(cx + 1.5, cy))
        path.lineTo(QPointF(cx - 2.5, cy + 4))
        painter.setPen(QPen(fg, 1.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawPath(path)
        painter.restore()

    def editorEvent(self, event: QEvent, model: Any, option: QStyleOptionViewItem,  # noqa: N802
                    index: QModelIndex | QPersistentModelIndex) -> bool:
        if not isinstance(event, QMouseEvent) or event.button() != Qt.MouseButton.LeftButton:
            return False
        text = str(index.data(Qt.ItemDataRole.DisplayRole) or "")
        inside = bool(text) and self._button_rect(option, text).contains(event.position())
        if event.type() == QEvent.Type.MouseButtonPress and inside:
            self._pressed = index.row()
            return False  # let the view select the row too
        if event.type() == QEvent.Type.MouseButtonRelease:
            row, self._pressed = self._pressed, None
            if inside and row == index.row():
                self.clicked.emit(index.row())
                return True
        return False

    def sizeHint(self, option: QStyleOptionViewItem, index: QModelIndex | QPersistentModelIndex) -> QSize:  # noqa: N802
        fm = QFontMetrics(self._font)
        return QSize(fm.horizontalAdvance(str(index.data(Qt.ItemDataRole.DisplayRole) or "")) + 66, 44)


class HighlightTintDelegate(RowTintDelegate):
    """RowTintDelegate + a fading Cyber Blue highlight for freshly prepended feed rows (1A, < 1 s)."""

    def __init__(self, tint_role: int, highlight_role: int, parent: QWidget | None = None) -> None:
        super().__init__(tint_role, parent)
        self._hl_role = highlight_role

    def paint(self, painter: QPainter, option: QStyleOptionViewItem,
              index: QModelIndex | QPersistentModelIndex) -> None:
        paint_row_tint(painter, option, index, self._tint_role)
        hl = float(index.data(self._hl_role) or 0.0)
        if hl > 0:
            c = QColor(PALETTE["primary"])
            c.setAlphaF(0.35 * hl)
            painter.fillRect(option.rect, c)
        QStyledItemDelegate.paint(self, painter, option, index)


class ChipTextDelegate(QStyledItemDelegate):
    """Cell text on the first line with a small monospace chip below it (e.g. the alert's primary
    ATT&CK technique under its category). No chip value → the text is centred as usual."""

    def __init__(self, chip_role: int, parent: QWidget | None = None, tint_role: int | None = None) -> None:
        super().__init__(parent)
        self._chip_role = chip_role
        self._tint_role = tint_role
        self._chip_font = QFont(font_family("mono"))
        self._chip_font.setPixelSize(11)

    def paint(self, painter: QPainter, option: QStyleOptionViewItem,
              index: QModelIndex | QPersistentModelIndex) -> None:
        chip = str(index.data(self._chip_role) or "")
        if not chip:
            paint_row_tint(painter, option, index, self._tint_role)
            super().paint(painter, option, index)
            return
        _paint_base(option, painter, index, self, self._tint_role)
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        r = option.rect.adjusted(8, 0, -8, 0)
        fm = QFontMetrics(opt.font)
        cfm = QFontMetrics(self._chip_font)
        chip_h = cfm.height() + 4
        gap = 4
        top = r.center().y() - (fm.height() + gap + chip_h) / 2
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        fg = index.data(Qt.ItemDataRole.ForegroundRole)
        painter.setFont(opt.font)
        painter.setPen(fg.color() if hasattr(fg, "color") else QColor(fg) if fg else QColor(PALETTE["text"]))
        text = fm.elidedText(str(index.data(Qt.ItemDataRole.DisplayRole) or ""), Qt.TextElideMode.ElideRight, r.width())
        painter.drawText(QRectF(r.left(), top, r.width(), fm.height()),
                         int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter), text)
        w = cfm.horizontalAdvance(chip) + 12
        rect = QRectF(r.left() + 0.5, top + fm.height() + gap + 0.5, min(w, r.width()), chip_h)
        painter.setPen(QPen(QColor(PALETTE["primary"]), 1))
        painter.setBrush(QColor(PALETTE["primary_bg"]))
        painter.drawRoundedRect(rect, 3, 3)
        painter.setFont(self._chip_font)
        painter.setPen(QColor("#93C5FD"))
        painter.drawText(rect, int(Qt.AlignmentFlag.AlignCenter), chip)
        painter.restore()
