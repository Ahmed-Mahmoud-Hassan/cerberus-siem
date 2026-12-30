"""Rule Inspector: every detection rule with its state, source and ATT&CK tags.

Rows come from the ``detection_rules`` table (``Database.list_detection_rules``), read on a
worker; the dialog never opens a rule file itself. Enable / disable and deleting an imported
file go through ``RuleRegistry`` on the pool, then the rows are re-read.
"""
from __future__ import annotations

import getpass
import os
from typing import Any, Callable

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFrame, QHBoxLayout, QHeaderView, QLineEdit, QTableView, QVBoxLayout, QWidget,
)

from src.ui.dialogs.confirm_dialog import ConfirmDialog, ModalDialog
from src.ui.theme import PALETTE
from src.ui.widgets.common import SeverityBadge, WrapLabel, button, label, show_toast
from src.ui.widgets.delegates import BadgeDelegate
from src.ui.widgets.icons import load_icon
from src.ui.workers import run_db

COLS = ("State", "Rule", "Title", "Type", "Source", "ATT&CK")
KIND_LABEL = {"python": "Built-in logic", "sigma": "Sigma", "correlation": "Sigma correlation", "file": "Rule file"}
STATE_ROLE = Qt.ItemDataRole.UserRole + 1
ROW_ROLE = Qt.ItemDataRole.UserRole + 2


def _actor() -> str:
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover
        return "analyst"


def _primary(row: dict[str, Any]) -> str:
    tags = row.get("mitre") or []
    first = next((t for t in tags if t.get("primary")), tags[0] if tags else None)
    return first["technique_id"] if first else "—"


class RuleTableModel(QAbstractTableModel):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.rows: list[dict[str, Any]] = []

    def set_rows(self, rows: list[dict[str, Any]]) -> None:
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def rowCount(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(COLS)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole) -> Any:  # noqa: N802
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return COLS[section].upper()
        return None

    def data(self, index: QModelIndex | QPersistentModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        r = self.rows[index.row()]
        col = index.column()
        if role == STATE_ROLE:
            return r["state"]
        if role == ROW_ROLE:
            return r
        if role == Qt.ItemDataRole.DisplayRole:
            if col == 0:
                return ""                              # painted by the badge delegate
            if col == 1:
                return r.get("rule_id") or "—"
            if col == 2:
                return r.get("title") or ""
            if col == 3:
                return KIND_LABEL.get(r.get("kind", ""), r.get("kind", ""))
            if col == 4:
                return "Built-in" if r.get("builtin") else "Imported"
            if col == 5:
                return _primary(r)
        if role == Qt.ItemDataRole.ToolTipRole:
            return r.get("error") or r.get("detail") or r.get("title")
        if role == Qt.ItemDataRole.ForegroundRole and col in (1, 5):
            from PySide6.QtGui import QColor
            return QColor(PALETTE["text_soft"])
        return None


class RuleFilter(QSortFilterProxyModel):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.state = ""
        self.source = ""
        self.needle = ""

    def set_filter(self, state: str, source: str, needle: str) -> None:
        self.state, self.source, self.needle = state, source, needle.strip().lower()
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row: int, source_parent: QModelIndex | QPersistentModelIndex) -> bool:  # noqa: N802
        r = self.sourceModel().rows[source_row]  # type: ignore[attr-defined]
        if self.state and r["state"] != self.state:
            return False
        if self.source == "builtin" and not r.get("builtin"):
            return False
        if self.source == "custom" and r.get("builtin"):
            return False
        if self.needle:
            hay = " ".join(str(x) for x in (
                r.get("rule_id"), r.get("title"), r.get("path"), r.get("category"), r.get("error"), r.get("detail"),
                *(f"{t.get('technique_id')} {t.get('name')} {t.get('tactic_name')}" for t in r.get("mitre") or []),
            ) if x).lower()
            return self.needle in hay
        return True


class RuleInspectorDialog(ModalDialog):
    def __init__(self, parent: QWidget | None, db: Any, registry: Any, rows: list[dict[str, Any]],
                 state: str = "", on_changed: Callable[[dict[str, Any]], None] | None = None) -> None:
        super().__init__(parent, "Detection Rule Inspector", "shield-search", PALETTE["primary_light"], width=1000)
        self.db = db
        self.registry = registry
        self.on_changed = on_changed
        self._current: dict[str, Any] | None = None

        bar = QHBoxLayout()
        bar.setSpacing(10)
        self.search = QLineEdit()
        self.search.setObjectName("SearchBox")
        self.search.setPlaceholderText("Search rule id, title, technique, file or error…")
        self.search.addAction(load_icon("search", PALETTE["text_muted"]), QLineEdit.ActionPosition.LeadingPosition)
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumHeight(36)
        bar.addWidget(self.search, 1)
        self.state_combo = QComboBox()
        self.state_combo.addItem("All states", "")
        for s in ("Active", "Blind", "Disabled", "Invalid", "Unsupported"):
            self.state_combo.addItem(s, s)
        self.state_combo.setMinimumWidth(150)
        bar.addWidget(self.state_combo)
        self.source_combo = QComboBox()
        for text, value in (("All sources", ""), ("Built-in", "builtin"), ("Imported", "custom")):
            self.source_combo.addItem(text, value)
        self.source_combo.setMinimumWidth(140)
        bar.addWidget(self.source_combo)
        self.body.addLayout(bar)

        self.model = RuleTableModel(self)
        self.proxy = RuleFilter(self)
        self.proxy.setSourceModel(self.model)
        t = QTableView()
        t.setObjectName("RuleTable")
        t.setModel(self.proxy)
        t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        t.setShowGrid(False)
        t.setWordWrap(False)
        t.setTextElideMode(Qt.TextElideMode.ElideRight)
        t.verticalHeader().setVisible(False)
        t.verticalHeader().setDefaultSectionSize(38)
        t.setItemDelegateForColumn(0, BadgeDelegate(STATE_ROLE, t))
        hh = t.horizontalHeader()
        hh.setHighlightSections(False)
        for col, width in ((0, 132), (1, 210), (3, 140), (4, 90), (5, 90)):
            hh.setSectionResizeMode(col, QHeaderView.ResizeMode.Fixed)
            hh.resizeSection(col, width)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        t.setFixedHeight(300)
        self.table = t
        self.body.addWidget(t)

        self.detail = QFrame()
        self.detail.setProperty("role", "inset")
        dl = QVBoxLayout(self.detail)
        dl.setContentsMargins(16, 14, 16, 14)
        dl.setSpacing(6)
        head = QHBoxLayout()
        self.d_title = label("", "value")
        head.addWidget(self.d_title, 1)
        self.d_badge = SeverityBadge("")
        head.addWidget(self.d_badge)
        dl.addLayout(head)
        self.d_meta = label("", "value-muted-mono")
        self.d_meta.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        dl.addWidget(self.d_meta)
        self.d_file = WrapLabel("")
        self.d_file.setProperty("role", "value-muted-mono")
        self.d_file.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        dl.addWidget(self.d_file)
        self.d_error = WrapLabel("")
        self.d_error.setProperty("role", "rule-error")
        self.d_error.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        dl.addWidget(self.d_error)
        self.d_text = WrapLabel("")
        self.d_text.setProperty("role", "value-muted")
        self.d_text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        dl.addWidget(self.d_text)
        self.detail.setMinimumHeight(170)
        self.body.addWidget(self.detail)

        self.count_label = label("", "mono-muted")
        self.footer.insertWidget(0, self.count_label)
        self.delete_btn = self.add_footer_button(button("Delete File", None, "trash"))
        self.delete_btn.clicked.connect(self._delete_file)
        self.toggle_btn = self.add_footer_button(button("Disable Rule"))
        self.toggle_btn.clicked.connect(self._toggle)
        close = self.add_footer_button(button("Close", "primary"))
        close.clicked.connect(self.accept)

        self.search.textChanged.connect(self._refilter)
        self.state_combo.currentIndexChanged.connect(self._refilter)
        self.source_combo.currentIndexChanged.connect(self._refilter)
        t.selectionModel().currentRowChanged.connect(lambda cur, _prev: self._show(cur))
        if state:
            i = self.state_combo.findData(state)
            if i >= 0:
                self.state_combo.setCurrentIndex(i)
        self.set_rows(rows)

    # ------------------------------------------------------------------ data
    def set_rows(self, rows: list[dict[str, Any]], keep_key: str | None = None) -> None:
        self.model.set_rows(rows)
        self._refilter()
        target = 0
        if keep_key:
            for i in range(self.proxy.rowCount()):
                if self.proxy.index(i, 0).data(ROW_ROLE)["key"] == keep_key:
                    target = i
                    break
        if self.proxy.rowCount():
            self.table.selectRow(target)
            self._show(self.proxy.index(target, 0))
        else:
            self._show(QModelIndex())

    def _refilter(self, *_: Any) -> None:
        self.proxy.set_filter(self.state_combo.currentData() or "", self.source_combo.currentData() or "",
                              self.search.text())
        shown, total = self.proxy.rowCount(), self.model.rowCount()
        self.count_label.setText(f"{total:,} rules · showing {shown:,}" if shown != total else f"{total:,} rules")
        if shown and not self.table.currentIndex().isValid():
            self.table.selectRow(0)

    # ------------------------------------------------------------------ detail
    def _show(self, index: QModelIndex) -> None:
        r = index.data(ROW_ROLE) if index.isValid() else None
        self._current = r
        if r is None:
            self.d_title.setText("No rule selected")
            self.d_badge.hide()
            for w in (self.d_meta, self.d_file, self.d_error, self.d_text):
                w.setText("")
            self.toggle_btn.setEnabled(False)
            self.delete_btn.setEnabled(False)
            return
        self.d_badge.show()
        self.d_badge.set_severity(r["state"])
        self.d_title.setText(r.get("title") or "")
        meta = [r.get("rule_id") or "rejected file", KIND_LABEL.get(r["kind"], r["kind"])]
        if r.get("level"):
            meta.append(f"level {r['level']}")
        if r.get("category"):
            meta.append(r["category"])
        meta.append("built-in" if r.get("builtin") else "imported")
        self.d_meta.setText("  ·  ".join(meta))
        path = r.get("path")
        self.d_file.setText(f"File: {path}" + (f" : line {r['line']}" if r.get("line") else "") if path else
                            "Source: Cerberus detection logic (Python)")
        self.d_error.setText(r.get("error") or "")
        self.d_error.setVisible(bool(r.get("error")))
        self.d_text.setText("\n".join(self._detail_lines(r)))
        info = r.get("info") or {}
        switchable = bool(info.get("switchable")) and r.get("rule_id")
        self.toggle_btn.setEnabled(bool(switchable))
        self.toggle_btn.setText("Enable Rule" if switchable and not r.get("enabled") else "Disable Rule")
        custom = path and not r.get("builtin")
        self.delete_btn.setEnabled(bool(custom))
        self.delete_btn.setToolTip("" if custom else "Only imported rule files can be deleted")

    @staticmethod
    def _detail_lines(r: dict[str, Any]) -> list[str]:
        lines: list[str] = []
        if r.get("detail"):
            lines.append(r["detail"])
        for t in r.get("mitre") or []:
            name = f" {t['name']}" if t.get("name") else ""
            lines.append(f"ATT&CK: {t['technique_id']}{name} — {t.get('tactic_name') or t.get('tactic')}"
                         + ("" if t.get("primary") else " (secondary)"))
        if r.get("requires"):
            from src.engines.telemetry import describe_requirement
            lines.append("Requires: " + ", ".join(describe_requirement(x) for x in r["requires"]))
        info = r.get("info") or {}
        if info.get("correlation_type"):
            lines.append(f"Correlation: {info['correlation_type']} {info.get('condition', '')} within "
                         f"{info.get('timespan', '?')} over {', '.join(info.get('base_rules') or [])}"
                         + (f", grouped by {', '.join(info['group_by'])}" if info.get("group_by") else ""))
        if info.get("inferred"):
            lines.append("Defaults used (no cerberus: block entry): " + ", ".join(info["inferred"]))
        return lines

    # ------------------------------------------------------------------ actions
    def _reload_rows(self, summary: dict[str, Any], keep: str | None) -> None:
        if self.on_changed is not None:
            self.on_changed(summary)
        run_db(self.db.list_detection_rules, on_result=lambda rows: self.set_rows(rows, keep), owner=self)

    def _toggle(self) -> None:
        r = self._current
        if not r or not r.get("rule_id"):
            return
        enable = not r.get("enabled")
        self.toggle_btn.setEnabled(False)
        key = r["key"]
        run_db(self.registry.set_enabled, r["rule_id"], enable, _actor(), owner=self,
               on_result=lambda summary: (show_toast(self, f"{r['rule_id']} {'enabled' if enable else 'disabled'} — "
                                                           "applies to the next events, no restart.", "success"),
                                          self._reload_rows(summary, key)),
               on_error=lambda m: (self.toggle_btn.setEnabled(True),
                                   show_toast(self, "Could not change the rule: " + m.splitlines()[0], "error")))

    def _delete_file(self) -> None:
        r = self._current
        if not r or not r.get("path") or r.get("builtin"):
            return
        name = os.path.basename(r["path"])
        if not ConfirmDialog.ask(self, "Delete Imported Rule File",
                                 f"Delete <b>{name}</b> from the custom rule folder? Every rule in the file stops "
                                 "immediately. Alerts it already raised are kept.",
                                 "Delete File", icon="trash", icon_color=PALETTE["critical"], variant="danger",
                                 confirm_icon="trash"):
            return
        self.delete_btn.setEnabled(False)
        run_db(self.registry.delete_custom_file, r["path"], _actor(), owner=self,
               on_result=lambda summary: (show_toast(self, f"{name} deleted.", "success"),
                                          self._reload_rows(summary, None)),
               on_error=lambda m: (self.delete_btn.setEnabled(True),
                                   show_toast(self, "Could not delete: " + m.splitlines()[0], "error")))
