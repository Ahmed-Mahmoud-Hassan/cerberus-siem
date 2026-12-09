"""Quick File Scan modal (state 1E, plan §6.5, conflict resolution C1).

TopBar "+ Quick File Scan" → native ``QFileDialog.getOpenFileNames`` → this dialog
(confirm / uncheck files) → ``MainWindow.open_file_scanner(checked, True)``.
File sizes are read on the pool via ``run_db`` (never on the GUI thread).
"""
from __future__ import annotations

import os
from typing import Any

from PySide6.QtCore import QSize, Qt
from PySide6.QtWidgets import (
    QCheckBox, QFrame, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QWidget,
)

from src.core.report_exporter import format_size
from src.ui.dialogs.confirm_dialog import ModalDialog
from src.ui.models.scan_queue_model import file_icon_name
from src.ui.theme import PALETTE
from src.ui.widgets.common import button, label, set_prop
from src.ui.widgets.icons import load_pixmap
from src.ui.workers import run_db

ROW_HEIGHT = 39
MAX_VISIBLE_ROWS = 8


def _sizes(paths: list[str]) -> list[int | None]:
    out: list[int | None] = []
    for p in paths:
        try:
            out.append(os.path.getsize(p))
        except OSError:
            out.append(None)
    return out


class _FileRow(QWidget):
    def __init__(self, path: str, on_toggle, parent: QWidget | None = None, show_name_only: bool = False) -> None:
        super().__init__(parent)
        self.setObjectName("QuickScanRow")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.path = path
        lay = QHBoxLayout(self)
        lay.setContentsMargins(12, 0, 14, 0)
        lay.setSpacing(10)
        self.check = QCheckBox(self)
        self.check.setChecked(True)
        self.check.toggled.connect(self._toggled)
        self.check.toggled.connect(on_toggle)
        lay.addWidget(self.check)
        ic = QLabel(self)
        ic.setPixmap(load_pixmap(file_icon_name(path), PALETTE["text_soft"], 16))
        lay.addWidget(ic)
        name = label(os.path.basename(path) if show_name_only else path, "value-mono")
        name.setToolTip(path)
        name.setMinimumWidth(60)
        lay.addWidget(name, 1)
        self.size = label("…", "value-mono")
        self.size.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        lay.addWidget(self.size)
        self.setFixedHeight(ROW_HEIGHT)
        self._toggled(True)

    def _toggled(self, on: bool) -> None:
        set_prop(self, "checked", "true" if on else "false")

    def mousePressEvent(self, event: Any) -> None:  # noqa: N802 - click anywhere toggles
        if event.button() == Qt.MouseButton.LeftButton:
            self.check.toggle()
        super().mousePressEvent(event)


class QuickScanDialog(ModalDialog):
    def __init__(self, parent: QWidget | None, files: list[str]) -> None:
        super().__init__(parent, "Select File(s) for Isolated YARA & SHA-256 Scan", "scanner",
                         PALETTE["primary_light"], width=560)
        dirs = {os.path.normpath(os.path.dirname(f)) for f in files}
        single_dir = len(dirs) == 1
        directory = next(iter(dirs)) if single_dir else (os.path.commonpath(files) if files else "") or "Multiple folders"

        dir_row = QFrame(self)
        dir_row.setObjectName("QuickScanDir")
        dl = QHBoxLayout(dir_row)
        dl.setContentsMargins(12, 8, 12, 8)
        dl.addWidget(label("Directory:", "value-muted-mono"))
        d = label(directory, "value-mono")
        d.setToolTip(directory)
        d.setText(d.fontMetrics().elidedText(directory, Qt.TextElideMode.ElideMiddle, 250))
        dl.addWidget(d, 1)
        mode = label("Offline Raw-Byte Mode", "link")
        mode.setToolTip("Files are read as raw bytes only — never executed, opened or uploaded.")
        dl.addWidget(mode)
        self.body.addWidget(dir_row)

        self.list = QListWidget(self)
        self.list.setObjectName("QuickScanList")
        self.list.setSelectionMode(QListWidget.SelectionMode.NoSelection)
        self.list.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.rows: list[_FileRow] = []
        for f in files:
            item = QListWidgetItem(self.list)
            row = _FileRow(os.path.normpath(f), self._update_count, show_name_only=single_dir)
            item.setSizeHint(QSize(0, ROW_HEIGHT))
            self.list.setItemWidget(item, row)
            self.rows.append(row)
        self.list.setFixedHeight(min(len(files), MAX_VISIBLE_ROWS) * ROW_HEIGHT + 2)
        self.body.addWidget(self.list)

        self.cancel_button = self.add_footer_button(button("Cancel"))
        self.cancel_button.clicked.connect(self.reject)
        self.scan_button = self.add_footer_button(button("Scan Selected", "primary", "scanner"))
        self.scan_button.clicked.connect(self.accept)
        self.scan_button.setDefault(True)
        self._update_count()
        run_db(_sizes, [r.path for r in self.rows], on_result=self._on_sizes, owner=self)

    def _on_sizes(self, sizes: list[int | None]) -> None:
        for row, size in zip(self.rows, sizes):
            row.size.setText(format_size(size) if size is not None else "unreadable")
            if size is None:
                set_prop(row.size, "role", "value-critical")

    def _update_count(self, *_: Any) -> None:
        n = len(self.checked_paths())
        self.scan_button.setText(f"Scan Selected ({n})")
        self.scan_button.setEnabled(n > 0)

    def checked_paths(self) -> list[str]:
        return [r.path for r in self.rows if r.check.isChecked()]

    @classmethod
    def pick(cls, parent: QWidget | None, files: list[str]) -> list[str]:
        dlg = cls(parent, files)
        return dlg.checked_paths() if dlg.exec() == ModalDialog.DialogCode.Accepted else []
