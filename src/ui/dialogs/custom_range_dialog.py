"""Log Explorer 'Custom Range…' picker (plan §5.6): two QDateTimeEdit fields in the modal frame."""
from __future__ import annotations

import time

from PySide6.QtCore import QDateTime
from PySide6.QtWidgets import QDateTimeEdit, QDialog, QGridLayout, QWidget

from src.ui.dialogs.confirm_dialog import ModalDialog
from src.ui.widgets.common import Banner, button, label


class CustomRangeDialog(ModalDialog):
    def __init__(self, parent: QWidget | None, ts_from: float | None = None, ts_to: float | None = None) -> None:
        super().__init__(parent, "Custom Time Range", "clock", width=460)
        now = time.time()
        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(8)
        self.start = self._editor(ts_from if ts_from is not None else now - 86400)
        self.end = self._editor(ts_to if ts_to is not None else now)
        grid.addWidget(label("FROM", "section-label"), 0, 0)
        grid.addWidget(label("TO", "section-label"), 0, 1)
        grid.addWidget(self.start, 1, 0)
        grid.addWidget(self.end, 1, 1)
        self.body.addLayout(grid)
        hint = label("Times are local to this workstation. Logs are matched on their event timestamp.",
                     "muted", wrap=True)
        self.body.addWidget(hint)
        self.error = Banner(self)
        self.body.addWidget(self.error)

        cancel = self.add_footer_button(button("Cancel"))
        cancel.clicked.connect(self.reject)
        apply_btn = self.add_footer_button(button("Apply Range", "primary", "check"))
        apply_btn.setDefault(True)
        apply_btn.clicked.connect(self._apply)

    @staticmethod
    def _editor(ts: float) -> QDateTimeEdit:
        ed = QDateTimeEdit(QDateTime.fromSecsSinceEpoch(int(ts)))
        ed.setCalendarPopup(True)
        ed.setDisplayFormat("yyyy-MM-dd HH:mm:ss")
        ed.setMinimumWidth(190)
        return ed

    def _apply(self) -> None:
        if self.start.dateTime() >= self.end.dateTime():
            self.error.show_message("invalid", "The start time must be before the end time.")
            self.adjustSize()
            return
        self.accept()

    def range(self) -> tuple[float, float]:
        return (float(self.start.dateTime().toSecsSinceEpoch()), float(self.end.dateTime().toSecsSinceEpoch()))

    @classmethod
    def pick(cls, parent: QWidget | None, ts_from: float | None, ts_to: float | None) -> tuple[float, float] | None:
        dlg = cls(parent, ts_from, ts_to)
        return dlg.range() if dlg.exec() == QDialog.DialogCode.Accepted else None
