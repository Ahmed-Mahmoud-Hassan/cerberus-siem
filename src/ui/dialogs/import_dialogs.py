"""Offline import dialogs (FR-04): set-up (format, re-import warning, CSV column mapping,
detections switch) and the summary shown when the import finishes."""
from __future__ import annotations

import time
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QGridLayout, QHBoxLayout, QHeaderView, QLabel, QListWidget,
    QTableWidget, QTableWidgetItem, QWidget,
)

from src.core.report_exporter import format_size
from src.engines.offline_importer import _CSV_TIME_FORMATS, CSV_FIELDS, FORMAT_LABELS, Prepared, detect_time_format
from src.ui.dialogs.confirm_dialog import ModalDialog
from src.ui.theme import PALETTE
from src.ui.widgets.common import Banner, WrapLabel, button, label

_TIME_LABELS = {None: "ISO 8601 / epoch", "%m/%d/%Y %I:%M:%S %p": "MM/DD/YYYY hh:mm:ss AM/PM",
                "%d/%m/%Y %I:%M:%S %p": "DD/MM/YYYY hh:mm:ss AM/PM", "%m/%d/%Y %H:%M:%S": "MM/DD/YYYY HH:MM:SS",
                "%d/%m/%Y %H:%M:%S": "DD/MM/YYYY HH:MM:SS", "%d.%m.%Y %H:%M:%S": "DD.MM.YYYY HH:MM:SS",
                "%Y/%m/%d %H:%M:%S": "YYYY/MM/DD HH:MM:SS", "%m/%d/%Y %H:%M": "MM/DD/YYYY HH:MM",
                "%d/%m/%Y %H:%M": "DD/MM/YYYY HH:MM", "%b %d %Y %H:%M:%S": "Mon DD YYYY HH:MM:SS",
                "%d %b %Y %H:%M:%S": "DD Mon YYYY HH:MM:SS", "%Y-%m-%d %H:%M:%S": "YYYY-MM-DD HH:MM:SS"}


def _muted(text: str) -> WrapLabel:
    w = WrapLabel(text)
    w.setProperty("role", "muted")
    return w


def _fmt_time(ts: float | None) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "—"


def _kv(grid: QGridLayout, row: int, key: str, value: str, role: str = "mono") -> QLabel:
    grid.addWidget(label(key, "muted"), row, 0, Qt.AlignmentFlag.AlignTop)
    v = label(value, role)
    v.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    v.setWordWrap(True)
    grid.addWidget(v, row, 1)
    return v


class ImportSetupDialog(ModalDialog):
    """Shown after the file was hashed and sniffed. ``mapping()`` etc. are read after accept()."""

    def __init__(self, parent: QWidget | None, prep: Prepared) -> None:
        csv = prep.fmt == "csv"
        super().__init__(parent, "Import Offline Logs", "upload", width=760 if csv else 560)
        self.prep = prep
        info = QGridLayout()
        info.setHorizontalSpacing(16)
        info.setVerticalSpacing(6)
        info.setColumnStretch(1, 1)
        _kv(info, 0, "File", prep.file_name)
        _kv(info, 1, "Format", FORMAT_LABELS.get(prep.fmt or "", "Unknown"), "value-sm")
        _kv(info, 2, "Size", format_size(prep.size), "value-sm")
        _kv(info, 3, "SHA-256", prep.sha256)
        self.body.addLayout(info)

        self.banner = Banner()
        self.body.addWidget(self.banner)
        if prep.previous:
            last = prep.previous[0]
            self.banner.show_message("warning", (
                f"This file was already imported on {_fmt_time(last['finished_at'] or last['started_at'])} "
                f"({last['imported']:,} events, {last['alerts']} alert(s)). Importing it again stores the same "
                "events a second time."))

        self.combos: dict[str, QComboBox] = {}
        if csv:
            self._build_mapping(prep)

        self.detect = QCheckBox("Run detections on the imported events")
        self.detect.setChecked(True)
        self.body.addWidget(self.detect)
        self.body.addWidget(_muted(
            "Detections run in a separate engine, in event-time order. Alerts are marked Historical, keep the "
            "original event times and do not raise live notifications."))

        cancel = self.add_footer_button(button("Cancel"))
        cancel.clicked.connect(self.reject)
        self.ok = self.add_footer_button(button("Import Again" if prep.previous else "Import", "primary", "upload"))
        self.ok.clicked.connect(self._accept)
        self._validate()

    # -- CSV mapping step -----------------------------------------------------------------------
    def _build_mapping(self, prep: Prepared) -> None:
        self.body.addWidget(label("COLUMN MAPPING", "section-label"))
        self.body.addWidget(_muted("Choose which CSV column holds each field. Timestamp and Message are "
                                   "required; the rest is optional."))
        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(6)
        headers = [h or f"(column {i + 1})" for i, h in enumerate(prep.csv_headers)]
        for n, (target, text, required) in enumerate(CSV_FIELDS):
            combo = QComboBox()
            combo.addItem("— not in file —", None)
            for i, h in enumerate(headers):
                combo.addItem(h, i)
            if target in prep.csv_mapping:
                combo.setCurrentIndex(combo.findData(prep.csv_mapping[target]))
            combo.currentIndexChanged.connect(self._on_mapping_changed)
            self.combos[target] = combo
            r, c = divmod(n, 2)
            grid.addWidget(label(text + (" *" if required else ""), "muted"), r, c * 2)
            grid.addWidget(combo, r, c * 2 + 1)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)
        self.body.addLayout(grid)

        row = QHBoxLayout()
        row.addWidget(label("Date format", "muted"))
        self.time_combo = QComboBox()
        for fmt in _CSV_TIME_FORMATS:
            self.time_combo.addItem(_TIME_LABELS.get(fmt, str(fmt)), fmt)
        idx = self.time_combo.findData(prep.csv_time_format)
        self.time_combo.setCurrentIndex(max(0, idx))
        self.time_combo.currentIndexChanged.connect(self._validate)
        row.addWidget(self.time_combo, 1)
        row.addSpacing(12)
        row.addWidget(label("Events are from", "muted"))
        self.os_combo = QComboBox()
        for os_name in ("Windows", "Linux"):
            self.os_combo.addItem(os_name, os_name)
        self.os_combo.setCurrentIndex(self.os_combo.findData(prep.csv_os))
        row.addWidget(self.os_combo)
        self.body.addLayout(row)

        table = QTableWidget(len(prep.csv_preview), len(headers))
        table.setObjectName("PreviewTable")
        table.setHorizontalHeaderLabels(headers)
        table.verticalHeader().setVisible(False)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        table.horizontalHeader().setDefaultSectionSize(130)
        for r, values in enumerate(prep.csv_preview):
            for c, v in enumerate(values[: len(headers)]):
                table.setItem(r, c, QTableWidgetItem(v))
        table.setFixedHeight(min(200, 34 + 28 * max(1, len(prep.csv_preview))))
        self.body.addWidget(table)

    def _on_mapping_changed(self, *_: Any) -> None:
        ts_col = self.combos["timestamp"].currentData()
        if ts_col is not None:
            fmt = detect_time_format([r[ts_col] for r in self.prep.csv_preview if ts_col < len(r)])
            i = self.time_combo.findData(fmt)
            if i >= 0:
                self.time_combo.blockSignals(True)
                self.time_combo.setCurrentIndex(i)
                self.time_combo.blockSignals(False)
        self._validate()

    def _validate(self, *_: Any) -> None:
        problem = None
        if self.prep.fmt == "csv":
            missing = [text for target, text, req in CSV_FIELDS if req and self.combos[target].currentData() is None]
            if missing:
                problem = "Choose the " + " and ".join(missing) + " column" + ("s" if len(missing) > 1 else "") + "."
            else:
                ts_col = self.combos["timestamp"].currentData()
                samples = [r[ts_col] for r in self.prep.csv_preview if ts_col < len(r)]
                if samples and detect_time_format(samples) is None:
                    problem = "The Timestamp column's values don't match any known date format."
        if problem:
            self.banner.show_message("invalid", problem)
        elif not self.prep.previous:
            self.banner.hide()
        self.ok.setEnabled(problem is None)

    def _accept(self) -> None:
        self._validate()
        if self.ok.isEnabled():
            self.accept()

    # -- results ----------------------------------------------------------------------------------
    def mapping(self) -> dict[str, int]:
        return {t: c.currentData() for t, c in self.combos.items() if c.currentData() is not None}

    def time_format(self) -> str | None:
        return self.time_combo.currentData() if self.prep.fmt == "csv" else None

    def os_source(self) -> str:
        return self.os_combo.currentData() if self.prep.fmt == "csv" else "Windows"


class ImportSummaryDialog(ModalDialog):
    """Result of one import. ``choice`` is 'logs', 'alerts' or None after it closes."""

    def __init__(self, parent: QWidget | None, s: dict[str, Any]) -> None:
        status = s.get("status")
        icon, color = {"done": ("check-circle", PALETTE["success"]), "cancelled": ("x-circle", PALETTE["text_soft"]),
                       }.get(status, ("alert-circle", PALETTE["critical_light"]))
        title = {"done": "Import Complete", "cancelled": "Import Cancelled"}.get(status, "Import Failed")
        super().__init__(parent, title, icon, color, width=600)
        self.choice: str | None = None
        grid = QGridLayout()
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(6)
        grid.setColumnStretch(1, 1)
        rows = [("File", s.get("file_name", ""), "mono"),
                ("Format", FORMAT_LABELS.get(s.get("fmt", ""), s.get("fmt", "")), "value-sm"),
                ("Records read", f"{s.get('processed', 0):,}", "value-sm"),
                ("Imported", f"{s.get('imported', 0):,}", "value-sm"),
                ("Skipped / malformed", f"{s.get('skipped', 0):,}", "value-sm")]
        if s.get("detections"):
            rows.append(("Historical alerts", f"{s.get('alerts', 0):,}", "value-sm"))
        else:
            rows.append(("Detections", "Not run", "value-sm"))
        if s.get("first_ts"):
            rows.append(("Event time span", f"{_fmt_time(s.get('first_ts'))}  →  {_fmt_time(s.get('last_ts'))}",
                         "mono"))
        rows.append(("Duration", f"{s.get('elapsed_s', 0):.1f} s", "value-sm"))
        for i, (k, v, role) in enumerate(rows):
            _kv(grid, i, k, v, role)
        self.body.addLayout(grid)
        if s.get("error"):
            b = Banner()
            b.show_message("invalid", s["error"])
            self.body.addWidget(b)
        for note in s.get("notes") or []:
            b = Banner()
            b.show_message("warning" if "stopped" in note or "cap" in note else "info", note)
            self.body.addWidget(b)
        samples = s.get("samples") or []
        if samples:
            self.body.addWidget(label(f"SKIPPED RECORDS (first {len(samples)})", "section-label"))
            lst = QListWidget()
            lst.setObjectName("SampleList")
            lst.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
            lst.addItems(samples)
            lst.setFixedHeight(min(150, 26 * len(samples) + 8))
            self.body.addWidget(lst)
        close = self.add_footer_button(button("Close"))
        close.clicked.connect(self.reject)
        if status == "done" and s.get("alerts"):
            b = self.add_footer_button(button("View Alerts", None, "bell"))
            b.clicked.connect(lambda: self._pick("alerts"))
        if status == "done" and s.get("imported"):
            b = self.add_footer_button(button("Show Imported Logs", "primary", "logs-search"))
            b.clicked.connect(lambda: self._pick("logs"))

    def _pick(self, choice: str) -> None:
        self.choice = choice
        self.accept()

