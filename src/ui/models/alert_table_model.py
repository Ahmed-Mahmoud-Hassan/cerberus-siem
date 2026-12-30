"""Alerts queue table model (plan §7.3): ID | SEVERITY | THREAT CATEGORY | TRIGGER SUMMARY | SOURCE |
STATUS | DETECTED AT | ACTION. Rows are plain alert dicts (``SecurityAlert.to_dict()``)."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, Qt
from PySide6.QtGui import QColor, QFont

from src.core.models import format_alert_id, strip_requirement_codes
from src.ui.theme import PALETTE, font_family

COLUMNS = ("ID", "SEVERITY", "THREAT CATEGORY", "TRIGGER SUMMARY", "SOURCE", "STATUS", "DETECTED AT", "ACTION")
COL_ID, COL_SEV, COL_CAT, COL_SUMMARY, COL_SOURCE, COL_STATUS, COL_TIME, COL_ACTION = range(8)

ALERT_ID_ROLE = Qt.ItemDataRole.UserRole
SEVERITY_ROLE = Qt.ItemDataRole.UserRole + 1
ROW_ROLE = Qt.ItemDataRole.UserRole + 2
MITRE_ROLE = Qt.ItemDataRole.UserRole + 3      # primary ATT&CK technique id, shown as a chip under the category

ACTION_LABELS = {"Open": "Investigate", "In Progress": "Open Case", "Resolved": "View Case"}
STATUS_LABELS = {"Open": "New Alert", "In Progress": "In Progress", "Resolved": "Resolved"}
_MONO_RE = re.compile(r"(?i)^([a-z]:\\|/)|\.exe\b|\s-enc\b|\s-e\s|\.ps1\b")


def looks_like_command(text: str) -> bool:
    """Trigger summaries that are a path or a command line render in monospace (4A)."""
    return bool(_MONO_RE.search(text or ""))


def format_detected(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")



def primary_technique(a: dict[str, Any]) -> str | None:
    tags = a.get("mitre") or []
    if not tags:
        return None
    return next((t for t in tags if t.get("primary")), tags[0]).get("technique_id")


def mitre_tooltip(a: dict[str, Any]) -> str | None:
    """Primary ATT&CK technique of an alert row (``SecurityAlert.to_dict()``), for the category cell."""
    tags = a.get("mitre") or []
    if not tags:
        return None
    primary = next((t for t in tags if t.get("primary")), tags[0])
    try:
        from src.core import mitre
        name = mitre.name(primary["technique_id"])
        tactic = mitre.tactic_name(primary["tactic"])
    except Exception:  # catalogue problems never break the table
        name, tactic = primary["technique_id"], primary["tactic"]
    extra = len({t["technique_id"] for t in tags}) - 1
    more = f" (+{extra} more)" if extra > 0 else ""
    return f"MITRE ATT&CK {primary['technique_id']} — {name}\nTactic: {tactic}{more}"

class AlertTableModel(QAbstractTableModel):
    def __init__(self, parent: Any = None) -> None:
        super().__init__(parent)
        self._rows: list[dict[str, Any]] = []
        self._mono = QFont(font_family("mono"))
        self._mono.setPixelSize(12)
        self._mono_id = QFont(font_family("mono"))
        self._mono_id.setPixelSize(13)
        self._crit_bg = QColor(PALETTE["critical_tint"])
        self._text = QColor(PALETTE["text"])
        self._soft = QColor(PALETTE["text_soft"])
        self._muted = QColor(PALETTE["text_muted"])

    # -- Qt API ---------------------------------------------------------------------------------
    def rowCount(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(self, section: int, orientation: Qt.Orientation,  # noqa: N802
                   role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if orientation != Qt.Orientation.Horizontal:
            return None
        if role == Qt.ItemDataRole.DisplayRole:
            return COLUMNS[section]
        if role == Qt.ItemDataRole.TextAlignmentRole:
            right = section == COL_ACTION
            return int((Qt.AlignmentFlag.AlignRight if right else Qt.AlignmentFlag.AlignLeft)
                       | Qt.AlignmentFlag.AlignVCenter)
        return None

    def data(self, index: QModelIndex | QPersistentModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        a = self._rows[index.row()]
        col = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            if col == COL_ID:
                text = format_alert_id(a["id"], a["status"])
                if a.get("linked_count"):
                    return f"{text} +{a['linked_count']}"      # a case with linked alerts
                if a.get("incident_id"):
                    return f"{text} ↳"                         # linked under another case
                return text
            if col == COL_SEV:
                return a["severity"]
            if col == COL_CAT:
                return a["category"]
            if col == COL_SUMMARY:
                return strip_requirement_codes(a["summary"])
            if col == COL_SOURCE:
                return a["source"]
            if col == COL_STATUS:
                if a["status"] == "Open" and a.get("origin") == "import":
                    return "Historical"
                return STATUS_LABELS.get(a["status"], a["status"])
            if col == COL_TIME:
                return format_detected(a["created_at"])
            if col == COL_ACTION:
                return ACTION_LABELS.get(a["status"], "Open Case")
        elif role == Qt.ItemDataRole.ToolTipRole:
            if col == COL_SUMMARY:
                return f"{a['title']}\n{strip_requirement_codes(a['summary'])}"
            if col == COL_ID:
                score = f" · score {a['severity_score']}" if a.get("severity_score") is not None else ""
                case = ""
                if a.get("linked_count"):
                    case = f"\nCase of {a['linked_count'] + 1} alerts"
                elif a.get("incident_id"):
                    case = f"\nLinked to case #{a['incident_id']}"
                return f"Alert #{a['id']} · {a['rule_id']}{score}{case}"
            if col == COL_CAT:
                return mitre_tooltip(a)
        elif role == Qt.ItemDataRole.FontRole:
            if col == COL_ID:
                return self._mono_id
            if col == COL_TIME or (col == COL_SUMMARY and looks_like_command(a["summary"])):
                return self._mono
        elif role == Qt.ItemDataRole.ForegroundRole:
            if col in (COL_TIME,):
                return self._muted
            if col in (COL_SUMMARY, COL_SOURCE):
                return self._soft
            return self._text
        elif role == Qt.ItemDataRole.BackgroundRole:
            if a["severity"] == "CRITICAL":
                return self._crit_bg          # crimson row tint (US-USA-01)
        elif role == ALERT_ID_ROLE:
            return a["id"]
        elif role == SEVERITY_ROLE:
            return a["severity"]
        elif role == ROW_ROLE:
            return a
        elif role == MITRE_ROLE and col == COL_CAT:
            return primary_technique(a)
        return None

    # -- data -----------------------------------------------------------------------------------
    @property
    def rows(self) -> list[dict[str, Any]]:
        return self._rows

    def set_rows(self, rows: list[dict[str, Any]]) -> None:
        self.beginResetModel()
        self._rows = list(rows)
        self.endResetModel()

    def row(self, i: int) -> dict[str, Any] | None:
        return self._rows[i] if 0 <= i < len(self._rows) else None

    def find(self, alert_id: int) -> int:
        for i, r in enumerate(self._rows):
            if r["id"] == alert_id:
                return i
        return -1

    def upsert(self, alert: dict[str, Any]) -> int:
        """Insert a new alert at the top (newest first) or refresh an existing row in place."""
        i = self.find(alert["id"])
        if i >= 0:
            self._rows[i] = alert
            self.dataChanged.emit(self.index(i, 0), self.index(i, len(COLUMNS) - 1))
            return i
        self.beginInsertRows(QModelIndex(), 0, 0)
        self._rows.insert(0, alert)
        self.endInsertRows()
        return 0

    def remove(self, alert_id: int) -> bool:
        i = self.find(alert_id)
        if i < 0:
            return False
        self.beginRemoveRows(QModelIndex(), i, i)
        del self._rows[i]
        self.endRemoveRows()
        return True


# ---------------------------------------------------------------------------------- dashboard live feed (1A)
FEED_COLUMNS = ("TIMESTAMP", "SEVERITY", "THREAT CATEGORY", "OS SOURCE", "SUMMARY / RULE MATCHED", "STATUS",
                "QUICK ACTION")
F_TIME, F_SEV, F_CAT, F_OS, F_SUMMARY, F_STATUS, F_ACTION = range(7)
HIGHLIGHT_ROLE = Qt.ItemDataRole.UserRole + 3


def os_source_detail(a: dict[str, Any]) -> str:
    """'Windows Security' / 'PowerShell' / 'Sysmon Event 11' … from the alert's evidence (1A)."""
    import json
    if a.get("source") == "File Scanner":
        return "File Scanner"
    if a.get("source") == "Manual":
        return "Manual Entry"
    if a.get("source") == "Linux":
        return "Linux Syslog"
    try:
        ev = json.loads(a.get("evidence_json") or "{}")
    except ValueError:
        ev = {}
    eid = str((ev.get("event_id") if isinstance(ev, dict) else "") or "")
    if eid.upper().startswith("SYSMON-"):
        return f"Sysmon Event {eid.split('-', 1)[1]}"
    if eid.upper().startswith("FILE-"):
        return "Temp Folder Watcher"
    if eid in ("4103", "4104") or a.get("rule_id") == "ENCODED_PS_01" and eid not in ("4688",):
        return "PowerShell"
    return "Windows Security"


class FeedTableModel(QAbstractTableModel):
    """Last N alerts, newest first; new rows fade in via HIGHLIGHT_ROLE (0..1)."""

    def __init__(self, parent: Any = None) -> None:
        super().__init__(parent)
        self._rows: list[dict[str, Any]] = []
        self._mono = QFont(font_family("mono"))
        self._mono.setPixelSize(13)
        self._mono_sm = QFont(font_family("mono"))
        self._mono_sm.setPixelSize(12)
        self._bold = QFont(font_family("ui"))
        self._bold.setPixelSize(14)
        self._bold.setWeight(QFont.Weight.DemiBold)
        self._text, self._soft, self._muted = QColor(PALETTE["text"]), QColor(PALETTE["text_soft"]), \
            QColor(PALETTE["text_muted"])

    def rowCount(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(FEED_COLUMNS)

    def headerData(self, section: int, orientation: Qt.Orientation,  # noqa: N802
                   role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if orientation == Qt.Orientation.Horizontal:
            if role == Qt.ItemDataRole.DisplayRole:
                return FEED_COLUMNS[section]
            if role == Qt.ItemDataRole.TextAlignmentRole:
                return int((Qt.AlignmentFlag.AlignRight if section == F_ACTION else Qt.AlignmentFlag.AlignLeft)
                           | Qt.AlignmentFlag.AlignVCenter)
        return None

    def data(self, index: QModelIndex | QPersistentModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        a = self._rows[index.row()]
        col = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            if col == F_TIME:
                return datetime.fromtimestamp(a["created_at"]).strftime("%H:%M:%S")
            if col == F_SEV:
                return a["severity"]
            if col == F_CAT:
                return a["category"]
            if col == F_OS:
                return os_source_detail(a)
            if col == F_SUMMARY:
                return strip_requirement_codes(a["summary"])
            if col == F_STATUS:
                return a["status"]
            if col == F_ACTION:
                return "Inspect File" if a.get("file_path") and a["status"] != "Resolved" else "Investigate"
        elif role == Qt.ItemDataRole.ToolTipRole:
            if col == F_SUMMARY:
                return (f"{format_alert_id(a['id'], a['status'])} · {a['title']}\n"
                        f"{strip_requirement_codes(a['summary'])}")
            if col == F_CAT:
                return mitre_tooltip(a)
            if col == F_TIME:
                return format_detected(a["created_at"])
        elif role == Qt.ItemDataRole.FontRole:
            if col == F_TIME:
                return self._mono
            if col == F_SUMMARY and looks_like_command(a["summary"]):
                return self._mono_sm
            if col == F_CAT:
                return self._bold
        elif role == Qt.ItemDataRole.ForegroundRole:
            if col == F_TIME:
                return self._muted if a["severity"] != "CRITICAL" else self._text
            if col in (F_OS, F_SUMMARY):
                return self._soft
            return self._text
        elif role == ALERT_ID_ROLE:
            return a["id"]
        elif role == SEVERITY_ROLE:
            return a["severity"]
        elif role == ROW_ROLE:
            return a
        elif role == HIGHLIGHT_ROLE:
            return a.get("_hl", 0.0)
        return None

    @property
    def rows(self) -> list[dict[str, Any]]:
        return self._rows

    def set_rows(self, rows: list[dict[str, Any]]) -> None:
        self.beginResetModel()
        self._rows = list(rows)
        self.endResetModel()

    def row(self, i: int) -> dict[str, Any] | None:
        return self._rows[i] if 0 <= i < len(self._rows) else None

    def prepend(self, alert: dict[str, Any], limit: int) -> None:
        if any(r["id"] == alert["id"] for r in self._rows):
            return
        self.beginInsertRows(QModelIndex(), 0, 0)
        self._rows.insert(0, {**alert, "_hl": 1.0})
        self.endInsertRows()
        if len(self._rows) > limit:
            self.beginRemoveRows(QModelIndex(), limit, len(self._rows) - 1)
            del self._rows[limit:]
            self.endRemoveRows()

    def set_highlight(self, alert_id: int, value: float) -> None:
        for i, r in enumerate(self._rows):
            if r["id"] == alert_id:
                r["_hl"] = value
                self.dataChanged.emit(self.index(i, 0), self.index(i, len(FEED_COLUMNS) - 1))
                return
