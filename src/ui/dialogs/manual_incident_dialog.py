"""'Log Manual Security Incident' modal (state 4C, plan §7.4, US-USA-02)."""
from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QComboBox, QGridLayout, QLineEdit, QPlainTextEdit, QVBoxLayout, QWidget

from src.core.models import ALERT_CATEGORIES, ALERT_SOURCES
from src.ui.dialogs.confirm_dialog import ModalDialog
from src.ui.theme import PALETTE
from src.ui.widgets.common import button, label

SEVERITIES = [("Critical", "CRITICAL"), ("High", "HIGH"), ("Medium", "MEDIUM"), ("Low", "LOW")]
SOURCE_LABELS = {"Windows": "Windows", "Linux": "Linux", "File Scanner": "File Scanner", "Manual": "Manual"}


def _field(title: str, widget: QWidget) -> QWidget:
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(7)
    lay.addWidget(label(title, "section-label"))
    lay.addWidget(widget)
    return w


class ManualIncidentDialog(ModalDialog):
    def __init__(self, parent: QWidget | None) -> None:
        super().__init__(parent, "Log Manual Security Incident", "bell-alert", PALETTE["primary_light"], width=672)
        self.title_edit = QLineEdit()
        self.title_edit.setPlaceholderText("e.g. Password Brute-Force Attempt Detected on LAB-PC-04")
        self.title_edit.setMaxLength(200)
        self.title_edit.setMinimumHeight(36)
        self.body.addWidget(_field("INCIDENT TITLE", self.title_edit))

        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        self.severity = QComboBox()
        for text, value in SEVERITIES:
            self.severity.addItem(text, value)
        self.severity.setCurrentIndex(1)
        self.category = QComboBox()
        for c in ALERT_CATEGORIES:
            self.category.addItem(c, c)
        self.category.setCurrentIndex(ALERT_CATEGORIES.index("Manual / Other"))
        self.source = QComboBox()
        for s in ALERT_SOURCES:
            self.source.addItem(SOURCE_LABELS.get(s, s), s)
        self.source.setCurrentIndex(ALERT_SOURCES.index("Manual"))
        for col, (title, combo) in enumerate((("SEVERITY", self.severity), ("THREAT CATEGORY", self.category),
                                              ("OS SOURCE", self.source))):
            combo.setMinimumHeight(36)
            grid.addWidget(_field(title, combo), 0, col)
            grid.setColumnStretch(col, 1)
        self.body.addLayout(grid)

        self.notes = QPlainTextEdit()
        self.notes.setPlaceholderText("Initial findings, affected assets, containment steps taken…")
        self.notes.setFixedHeight(96)
        self.body.addWidget(_field("INITIAL INVESTIGATION NOTES", self.notes))

        cancel = self.add_footer_button(button("Cancel"))
        cancel.clicked.connect(self.reject)
        self.create_btn = self.add_footer_button(button("Create & Open Case", "primary", "chevron-right"))
        self.create_btn.setLayoutDirection(Qt.LayoutDirection.RightToLeft)   # chevron after the text (4C)
        self.create_btn.setDefault(True)
        self.create_btn.clicked.connect(self._submit)
        self.title_edit.textChanged.connect(self._validate)
        self._validate()
        self.title_edit.setFocus()

    def _validate(self, *_: Any) -> None:
        ok = bool(self.title_edit.text().strip())
        self.create_btn.setEnabled(ok)
        self.create_btn.setToolTip("" if ok else "An incident title is required")

    def _submit(self) -> None:
        if self.title_edit.text().strip():
            self.accept()

    def values(self) -> dict[str, str]:
        return {"title": self.title_edit.text().strip(), "severity": self.severity.currentData(),
                "category": self.category.currentData(), "source": self.source.currentData(),
                "notes": self.notes.toPlainText().strip()}

    @classmethod
    def ask(cls, parent: QWidget | None) -> dict[str, str] | None:
        dlg = cls(parent)
        return dlg.values() if dlg.exec() == ModalDialog.DialogCode.Accepted else None
