"""Incident grouping dialogs: group selected alerts into a case, and link more alerts to a case."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QButtonGroup, QComboBox, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QRadioButton,
    QWidget,
)

from src.core.models import SecurityAlert
from src.ui.dialogs.confirm_dialog import ModalDialog
from src.ui.widgets.common import WrapLabel, button, label


def alert_line(a: SecurityAlert) -> str:
    tag = next((t.technique_id for t in a.mitre if t.primary), a.mitre[0].technique_id if a.mitre else "")
    score = f"score {a.severity_score}" if a.severity_score is not None else "unscored"
    return f"{a.display_id}  ·  {a.severity}  ·  {a.title[:70]}" + (f"  ·  {tag}" if tag else "") + f"  ·  {score}"


def default_primary(alerts: list[SecurityAlert]) -> SecurityAlert:
    """Same rule as the controller: highest score, then higher severity, then the earliest."""
    from src.core.models import SEVERITY_RANK
    return min(alerts, key=lambda a: (-(a.severity_score if a.severity_score is not None else -1),
                                      -SEVERITY_RANK.get(a.severity, 0), a.created_at, a.id or 0))


def _muted(text: str) -> QLabel:
    w = WrapLabel(text)
    w.setProperty("role", "muted")
    return w


class GroupIncidentDialog(ModalDialog):
    """Group the selected alerts: into a new case (pick the primary) or into an existing open case."""

    def __init__(self, parent: QWidget | None, selected: list[SecurityAlert], open_cases: list[SecurityAlert]) -> None:
        super().__init__(parent, "Group Selected into Incident", "list", width=640)
        self.selected = selected
        ids = {a.id for a in selected}
        self.cases = [c for c in open_cases if c.id not in ids]
        self.body.addWidget(_muted(
            f"{len(selected)} alert(s) selected. The alerts of one case share its status, notes stay on each "
            "alert, and the case dossier lists them all."))

        self.mode = QButtonGroup(self)
        self.new_radio = QRadioButton("Create a new case from these alerts")
        self.attach_radio = QRadioButton("Add them to an existing open case")
        self.mode.addButton(self.new_radio)
        self.mode.addButton(self.attach_radio)

        self.body.addWidget(self.new_radio)
        row = QHBoxLayout()
        row.setContentsMargins(26, 0, 0, 0)
        row.addWidget(label("Case alert:", "muted"))
        self.primary = QComboBox()
        self.primary.setMinimumHeight(36)
        best = default_primary(selected) if selected else None
        for a in sorted(selected, key=lambda a: a.id or 0):
            self.primary.addItem(alert_line(a) + ("   (suggested)" if a is best else ""), a.id)
        if best is not None:
            self.primary.setCurrentIndex(self.primary.findData(best.id))
        row.addWidget(self.primary, 1)
        self.body.addLayout(row)
        hint = _muted("The suggested case alert has the highest severity score. The case takes the most "
                      "active status among the alerts (In Progress, else Open).")
        hint.setContentsMargins(26, 0, 0, 0)
        self.body.addWidget(hint)

        self.body.addWidget(self.attach_radio)
        row2 = QHBoxLayout()
        row2.setContentsMargins(26, 0, 0, 0)
        row2.addWidget(label("Case:", "muted"))
        self.case = QComboBox()
        self.case.setMinimumHeight(36)
        for c in self.cases:
            extra = f"  ({c.linked_count + 1} alerts)" if c.linked_count else ""
            self.case.addItem(alert_line(c) + extra, c.id)
        row2.addWidget(self.case, 1)
        self.body.addLayout(row2)
        if not self.cases:
            self.attach_radio.setEnabled(False)
            self.case.setEnabled(False)
            self.case.addItem("No open case to add to")

        self.add_footer_button(button("Cancel")).clicked.connect(self.reject)
        self.ok = self.add_footer_button(button("Group Alerts", "primary", "check"))
        self.ok.clicked.connect(self.accept)

        self.new_radio.toggled.connect(self._sync)       # after self.ok exists: _sync enables it
        if len(selected) >= 2:
            self.new_radio.setChecked(True)
        else:
            self.new_radio.setEnabled(False)
            self.attach_radio.setChecked(True)
        self._sync()

    def _sync(self) -> None:
        new = self.new_radio.isChecked()
        self.primary.setEnabled(new)
        self.case.setEnabled(not new and bool(self.cases))
        self.ok.setEnabled(new or (self.attach_radio.isChecked() and bool(self.cases)))

    def result_target(self) -> tuple[list[int], int | None, bool]:
        """(alert ids, case id, new case?) for ``controller.group_alerts``."""
        ids = [int(a.id) for a in self.selected if a.id is not None]
        if self.new_radio.isChecked():
            primary = int(self.primary.currentData())
            return [primary, *[i for i in ids if i != primary]], primary, True
        return ids, int(self.case.currentData()), False


class LinkAlertsDialog(ModalDialog):
    """Pick alerts to link to the current case (from recent open alerts, or by ID)."""

    def __init__(self, parent: QWidget | None, case_id: int, candidates: list[SecurityAlert]) -> None:
        super().__init__(parent, f"Link Alerts to Case #{case_id}", "plus", width=640)
        self.body.addWidget(_muted("Tick alerts to add to this case, or type alert IDs. Alerts already in "
                                   "another case move to this one; they take this case's status."))
        self.list = QListWidget()
        self.list.setMinimumHeight(260)
        for a in candidates:
            item = QListWidgetItem(alert_line(a) + (f"   (in case #{a.incident_id})" if a.incident_id else ""))
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Unchecked)
            item.setData(Qt.ItemDataRole.UserRole, a.id)
            self.list.addItem(item)
        if not candidates:
            self.list.addItem("No other open alerts in the last 7 days")
        self.body.addWidget(self.list)
        row = QHBoxLayout()
        row.addWidget(label("Alert IDs:", "muted"))
        self.ids = QLineEdit()
        self.ids.setPlaceholderText("e.g. 1042, 1043")
        self.ids.setMinimumHeight(36)
        row.addWidget(self.ids, 1)
        self.body.addLayout(row)
        self.add_footer_button(button("Cancel")).clicked.connect(self.reject)
        ok = self.add_footer_button(button("Link Alerts", "primary", "check"))
        ok.clicked.connect(self.accept)

    def chosen(self) -> list[int]:
        out: list[int] = []
        for i in range(self.list.count()):
            item = self.list.item(i)
            if item.checkState() == Qt.CheckState.Checked and item.data(Qt.ItemDataRole.UserRole) is not None:
                out.append(int(item.data(Qt.ItemDataRole.UserRole)))
        for part in self.ids.text().replace(";", ",").split(","):
            p = part.strip().lower().lstrip("#").removeprefix("alt-").removeprefix("inc-")
            if p.isdigit():
                out.append(int(p))
        return list(dict.fromkeys(out))

