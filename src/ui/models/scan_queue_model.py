"""File Scanner queue model (plan §6.4): FILE NAME | VERDICT | SCAN TIME.

Rows are plain dicts. A row's status is ``QUEUED`` → ``SCANNING…`` → a verdict
(``MALICIOUS`` / ``SUSPICIOUS`` / ``CLEAN`` / ``ERROR``) or ``CANCELLED``. Each batch
keeps the list of row numbers it covers so engine progress (batch_id, index) maps
straight back to a row.
"""
from __future__ import annotations

import os
import time
from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, Qt
from PySide6.QtGui import QColor, QFont

from src.ui.theme import PALETTE, font_family
from src.ui.widgets.icons import load_icon

COLUMNS = ("FILE NAME", "VERDICT", "SCAN TIME")
COL_NAME, COL_VERDICT, COL_TIME = range(3)
STATUS_ROLE = Qt.ItemDataRole.UserRole
ROW_ROLE = Qt.ItemDataRole.UserRole + 1

QUEUED, SCANNING, CANCELLED = "QUEUED", "SCANNING…", "CANCELLED"
VERDICTS = ("MALICIOUS", "SUSPICIOUS", "CLEAN", "ERROR")

_EXEC_EXT = {".exe", ".dll", ".scr", ".com", ".sys", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta",
             ".jar", ".sh", ".elf", ".bin", ".so"}
_DOC_EXT = {".xlsm", ".docm", ".pptm", ".doc", ".xls", ".ppt", ".docx", ".xlsx", ".pptx", ".pdf", ".rtf"}
_TEXT_EXT = {".txt", ".log", ".csv", ".md", ".ini", ".cfg", ".json", ".xml", ".yaml", ".yml"}
_ICON_COLORS = {"MALICIOUS": PALETTE["critical_light"], "SUSPICIOUS": PALETTE["warning_light"],
                "CLEAN": PALETTE["text_soft"], SCANNING: PALETTE["primary_light"]}


def file_icon_name(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    if ext in _EXEC_EXT:
        return "terminal"
    if ext in _DOC_EXT:
        return "file-text"
    if ext in _TEXT_EXT:
        return "list"
    return "file"


def format_duration(ms: float) -> str:
    return f"{ms / 1000:.1f}s" if ms < 60_000 else f"{ms / 60_000:.1f}m"


class ScanQueueModel(QAbstractTableModel):
    def __init__(self, parent: Any = None) -> None:
        super().__init__(parent)
        self._rows: list[dict[str, Any]] = []
        self._batches: dict[str, list[int]] = {}
        self._mono = QFont(font_family("mono"))
        self._mono.setPixelSize(13)
        self._icons: dict[tuple[str, str], Any] = {}

    # ------------------------------------------------------------------ Qt API
    def rowCount(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole) -> Any:  # noqa: N802
        if orientation == Qt.Orientation.Horizontal:
            if role == Qt.ItemDataRole.DisplayRole:
                return COLUMNS[section]
            if role == Qt.ItemDataRole.TextAlignmentRole:
                right = section == COL_TIME
                return int((Qt.AlignmentFlag.AlignRight if right else Qt.AlignmentFlag.AlignLeft)
                           | Qt.AlignmentFlag.AlignVCenter)
        return None

    def data(self, index: QModelIndex | QPersistentModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        row = self._rows[index.row()]
        col = index.column()
        status = row["status"]
        if role == ROW_ROLE:
            return row
        if role == STATUS_ROLE:
            return status
        if role == Qt.ItemDataRole.DisplayRole:
            if col == COL_NAME:
                return row["name"]
            if col == COL_VERDICT:
                return None  # painted by BadgeDelegate(STATUS_ROLE)
            return self._time_text(row)
        if role == Qt.ItemDataRole.ToolTipRole:
            if col == COL_NAME:
                return row["path"]
            if col == COL_VERDICT and row.get("error"):
                return row["error"]
        if role == Qt.ItemDataRole.DecorationRole and col == COL_NAME:
            return self._icon(file_icon_name(row["path"]), _ICON_COLORS.get(status, PALETTE["text_muted"]))
        if role == Qt.ItemDataRole.FontRole and col in (COL_NAME, COL_TIME):
            return self._mono
        if role == Qt.ItemDataRole.ForegroundRole:
            if status in (QUEUED, CANCELLED):
                return QColor(PALETTE["text_muted"])
            if col == COL_TIME:
                return QColor(PALETTE["primary_light"] if status == SCANNING else PALETTE["text_soft"])
            return QColor(PALETTE["text"])
        if role == Qt.ItemDataRole.TextAlignmentRole and col == COL_TIME:
            return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        return None

    def _icon(self, name: str, color: str) -> Any:
        key = (name, color)
        if key not in self._icons:
            self._icons[key] = load_icon(name, color)
        return self._icons[key]

    @staticmethod
    def _time_text(row: dict[str, Any]) -> str:
        status = row["status"]
        if status == SCANNING and row.get("started"):
            return format_duration((time.monotonic() - row["started"]) * 1000)
        if status in VERDICTS and row.get("duration_ms") is not None:
            return format_duration(row["duration_ms"])
        return "–"

    # ------------------------------------------------------------------ queue operations
    @property
    def rows(self) -> list[dict[str, Any]]:
        return self._rows

    def row(self, i: int) -> dict[str, Any] | None:
        return self._rows[i] if 0 <= i < len(self._rows) else None

    def find_path(self, path: str) -> int:
        key = os.path.normcase(os.path.abspath(path))
        for i, r in enumerate(self._rows):
            if r["key"] == key:
                return i
        return -1

    def add_paths(self, paths: list[str], capacity: int) -> tuple[list[int], int]:
        """Queue paths (re-using rows for paths already listed). Returns (row numbers, overflow count)."""
        rows: list[int] = []
        overflow = 0
        new: list[dict[str, Any]] = []
        for p in paths:
            existing = self.find_path(p)
            if existing >= 0:
                if self._rows[existing]["status"] != SCANNING and existing not in rows:
                    self.reset_rows([existing])
                    rows.append(existing)
                continue
            if any(n["key"] == os.path.normcase(os.path.abspath(p)) for n in new):
                continue
            if len(self._rows) + len(new) >= capacity:
                overflow += 1
                continue
            new.append(self._new_row(p))
        if new:
            first = len(self._rows)
            self.beginInsertRows(QModelIndex(), first, first + len(new) - 1)
            self._rows.extend(new)
            self.endInsertRows()
            rows.extend(range(first, first + len(new)))
        return rows, overflow

    @staticmethod
    def _new_row(path: str) -> dict[str, Any]:
        ap = os.path.abspath(path)
        return {"path": ap, "key": os.path.normcase(ap), "name": os.path.basename(ap) or ap, "status": QUEUED,
                "batch_id": None, "scan_id": None, "duration_ms": None, "started": None, "error": None,
                "result": None}

    def reset_rows(self, rows: list[int]) -> None:
        for i in rows:
            r = self._rows[i]
            r.update(status=QUEUED, batch_id=None, scan_id=None, duration_ms=None, started=None, error=None,
                     result=None)
            self._changed(i)

    def assign_batch(self, batch_id: str, rows: list[int]) -> None:
        self._batches[batch_id] = list(rows)
        for i in rows:
            self._rows[i]["batch_id"] = batch_id

    def batch_rows(self, batch_id: str) -> list[int]:
        return self._batches.get(batch_id, [])

    def row_for(self, batch_id: str, index: int) -> int:
        rows = self._batches.get(batch_id)
        if rows is None or not 0 <= index < len(rows):
            return -1
        i = rows[index]
        return i if i < len(self._rows) and self._rows[i]["batch_id"] == batch_id else -1

    def set_scanning(self, batch_id: str, index: int) -> int:
        i = self.row_for(batch_id, index)
        if i >= 0:
            self._rows[i].update(status=SCANNING, started=time.monotonic())
            self._changed(i)
        return i

    def set_result(self, batch_id: str, index: int, result: dict[str, Any]) -> int:
        i = self.row_for(batch_id, index)
        if i >= 0:
            self._rows[i].update(status=result.get("verdict", "ERROR"), scan_id=result.get("id"),
                                 duration_ms=result.get("duration_ms"), started=None, error=result.get("error"),
                                 result=result)
            self._changed(i)
        return i

    def update_result(self, i: int, result: dict[str, Any]) -> None:
        if 0 <= i < len(self._rows):
            self._rows[i]["result"] = result
            self._rows[i]["scan_id"] = result.get("id")
            self._changed(i)

    def cancel_batch(self, batch_id: str) -> int:
        n = 0
        for i in self._batches.get(batch_id, []):
            if i < len(self._rows) and self._rows[i]["batch_id"] == batch_id \
                    and self._rows[i]["status"] in (QUEUED, SCANNING):
                self._rows[i].update(status=CANCELLED, started=None)
                self._changed(i)
                n += 1
        return n

    def finish_batch(self, batch_id: str) -> None:
        self._batches.pop(batch_id, None)

    def tick(self) -> None:
        """Refresh the live elapsed time of scanning rows."""
        for i, r in enumerate(self._rows):
            if r["status"] == SCANNING:
                ix = self.index(i, COL_TIME)
                self.dataChanged.emit(ix, ix, [Qt.ItemDataRole.DisplayRole])

    def evict_finished(self, n: int) -> int:
        """Drop up to ``n`` oldest finished/cancelled rows to make room. Only call while no batch
        is running (batches address rows by position)."""
        if n <= 0 or self._batches:
            return 0
        victims = [i for i, r in enumerate(self._rows) if r["status"] in (*VERDICTS, CANCELLED)][:n]
        for i in reversed(victims):
            self.beginRemoveRows(QModelIndex(), i, i)
            del self._rows[i]
            self.endRemoveRows()
        return len(victims)

    def clear(self) -> None:
        self.beginResetModel()
        self._rows.clear()
        self._batches.clear()
        self.endResetModel()

    def count_status(self, *statuses: str) -> int:
        return sum(1 for r in self._rows if r["status"] in statuses)

    def _changed(self, i: int) -> None:
        self.dataChanged.emit(self.index(i, 0), self.index(i, len(COLUMNS) - 1))
