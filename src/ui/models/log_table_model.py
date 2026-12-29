"""Log Explorer table model (plan §5.5): plain row dicts, server-side sorting & paging."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, Qt
from PySide6.QtGui import QColor, QFont

from src.core.models import strip_requirement_codes
from src.ui.theme import PALETTE, font_family
from src.ui.widgets.icons import load_icon

COLUMNS = ("TIMESTAMP", "SEVERITY", "OS SOURCE", "EVENT CATEGORY", "NORMALIZED SUMMARY")
COL_TS, COL_SEV, COL_OS, COL_CAT, COL_SUMMARY = range(5)

LOG_ID_ROLE = Qt.ItemDataRole.UserRole
SEVERITY_ROLE = Qt.ItemDataRole.UserRole + 1
ROW_ROLE = Qt.ItemDataRole.UserRole + 2

ROW_KEYS = ("id", "ts", "severity", "os_source", "category", "summary", "channel", "event_id",
            "event_label", "host", "source_ip", "username", "process", "file_path", "rule_match")

# Raw command / firewall lines read better in monospace (screenshots 2A/2B).
_MONO_SUMMARY_CATEGORIES = {"Process Execution", "Firewall"}


def format_ts(ts: float, ms: bool = False) -> str:
    dt = datetime.fromtimestamp(ts)
    return dt.strftime("%Y-%m-%d %H:%M:%S") + (f".{dt.microsecond // 1000:03d}" if ms else "")


def mono_summary(row: dict[str, Any]) -> bool:
    cat = row.get("category")
    return cat in _MONO_SUMMARY_CATEGORIES or (row.get("os_source") == "Linux" and cat == "System")


def row_from_event(ev: Any) -> dict[str, Any]:
    row = {k: getattr(ev, k) for k in ROW_KEYS}
    row["summary"] = strip_requirement_codes(row["summary"])
    if row["rule_match"]:
        row["rule_match"] = strip_requirement_codes(row["rule_match"])
    return row


def row_matches(row: dict[str, Any], severity: str | None, os_source: str | None,
                ts_from: float | None, ts_to: float | None) -> bool:
    """Client-side predicate used by Live Tail for streamed rows."""
    if severity and row.get("severity") != severity:
        return False
    if os_source and row.get("os_source") != os_source:
        return False
    ts = row.get("ts") or 0.0
    if ts_from is not None and ts < ts_from:
        return False
    if ts_to is not None and ts > ts_to:
        return False
    return True


class LogTableModel(QAbstractTableModel):
    def __init__(self, parent: Any = None) -> None:
        super().__init__(parent)
        self._rows: list[dict[str, Any]] = []
        self.sort_desc = True
        self._mono = QFont(font_family("mono"))
        self._mono.setPixelSize(12)
        self._icons = {
            "Windows": load_icon("monitor", PALETTE["primary_light"]),
            "Linux": load_icon("terminal", PALETTE["text_soft"]),
            "File": load_icon("folder", PALETTE["primary_light"]),
        }
        self._muted = QColor(PALETTE["text_soft"])
        self._text = QColor(PALETTE["text"])

    # -- Qt model API -----------------------------------------------------------------------------
    def rowCount(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(self, section: int, orientation: Qt.Orientation,  # noqa: N802
                   role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if orientation != Qt.Orientation.Horizontal:
            return None
        if role == Qt.ItemDataRole.DisplayRole:
            name = COLUMNS[section]
            if section == COL_TS:
                return f"{name}  {'↓' if self.sort_desc else '↑'}"
            return name
        if role == Qt.ItemDataRole.ToolTipRole and section == COL_TS:
            return "Click to toggle newest / oldest first"
        if role == Qt.ItemDataRole.TextAlignmentRole:
            return int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        return None

    def data(self, index: QModelIndex | QPersistentModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        row = self._rows[index.row()]
        col = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            if col == COL_TS:
                return format_ts(row["ts"])
            if col == COL_SEV:
                return row["severity"]
            if col == COL_OS:
                return row["os_source"]
            if col == COL_CAT:
                return row["category"]
            if col == COL_SUMMARY:
                return row["summary"]
        elif role == Qt.ItemDataRole.ToolTipRole and col == COL_SUMMARY:
            return row["summary"]
        elif role == Qt.ItemDataRole.FontRole:
            if col == COL_TS or (col == COL_SUMMARY and mono_summary(row)):
                return self._mono
        elif role == Qt.ItemDataRole.ForegroundRole:
            if col in (COL_TS, COL_SUMMARY):
                return self._muted
            return self._text
        elif role == Qt.ItemDataRole.DecorationRole and col == COL_OS:
            key = "File" if row["category"] == "File System" else row["os_source"]
            return self._icons.get(key)
        elif role == LOG_ID_ROLE:
            return row["id"]
        elif role == SEVERITY_ROLE:
            return row["severity"]
        elif role == ROW_ROLE:
            return row
        return None

    # -- data management --------------------------------------------------------------------------
    def set_rows(self, rows: list[dict[str, Any]]) -> None:
        self.beginResetModel()
        self._rows = list(rows)
        self.endResetModel()

    def set_sort_desc(self, desc: bool) -> None:
        self.sort_desc = desc
        self.headerDataChanged.emit(Qt.Orientation.Horizontal, COL_TS, COL_TS)

    def prepend_live(self, rows: list[dict[str, Any]], page_size: int) -> int:
        """Insert newest-first rows at the top, trimming the page back to ``page_size``."""
        known = {r["id"] for r in self._rows}
        fresh = [r for r in rows if r.get("id") not in known]
        if not fresh:
            return 0
        fresh.sort(key=lambda r: (r["ts"], r["id"]), reverse=True)
        fresh = fresh[:page_size]
        self.beginInsertRows(QModelIndex(), 0, len(fresh) - 1)
        self._rows[0:0] = fresh
        self.endInsertRows()
        overflow = len(self._rows) - page_size
        if overflow > 0:
            self.beginRemoveRows(QModelIndex(), page_size, len(self._rows) - 1)
            del self._rows[page_size:]
            self.endRemoveRows()
        return len(fresh)

    def row_dict(self, i: int) -> dict[str, Any] | None:
        return self._rows[i] if 0 <= i < len(self._rows) else None

    def find_row(self, log_id: int) -> int:
        for i, r in enumerate(self._rows):
            if r["id"] == log_id:
                return i
        return -1

    def update_row(self, log_id: int, **changes: Any) -> None:
        i = self.find_row(log_id)
        if i >= 0:
            self._rows[i].update(changes)
            self.dataChanged.emit(self.index(i, 0), self.index(i, len(COLUMNS) - 1))

    @property
    def rows(self) -> list[dict[str, Any]]:
        return self._rows
