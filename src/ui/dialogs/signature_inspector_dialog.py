"""'Active Detection Signatures' modal (state 6D, plan §8.2): searchable list of loaded
YARA rule files; expanding a file lists its rule identifiers with severity."""
from __future__ import annotations

import time
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel, QLineEdit, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget

from src.ui.dialogs.confirm_dialog import ModalDialog
from src.ui.theme import PALETTE
from src.ui.widgets.common import SeverityBadge, button, label
from src.ui.widgets.icons import load_icon


def _hms(ts: float | None) -> str:
    return time.strftime("%H:%M:%S", time.localtime(ts)) if ts else "—"


class _FileRow(QWidget):
    def __init__(self, info: dict[str, Any], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(4, 8, 10, 8)
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label(info["file_name"], "value-mono"))
        when = (f"Imported {_hms(info.get('imported_at'))}" if info.get("imported_at")
                else f"Last compiled {_hms(info.get('last_compiled_at'))}")
        n = int(info.get("rule_count") or 0)
        col.addWidget(label(f"{n} rule{'s' if n != 1 else ''} · {when}", "muted"))
        lay.addLayout(col, 1)
        valid = info.get("status") == "Valid"
        badge = SeverityBadge("CLEAN" if valid else "CRITICAL")
        badge.set_severity("CLEAN" if valid else "CRITICAL", "Valid" if valid else "Invalid")
        if not valid and info.get("error"):
            badge.setToolTip(str(info["error"]))
            self.setToolTip(str(info["error"]))
        lay.addWidget(badge, 0, Qt.AlignmentFlag.AlignVCenter)


class SignatureInspectorDialog(ModalDialog):
    def __init__(self, parent: QWidget | None, summary: dict[str, Any], rule_meta: dict[str, dict[str, Any]]) -> None:
        super().__init__(parent, "Active Detection Signatures", "shield-search", PALETTE["primary_light"], width=576)
        self.search = QLineEdit()
        self.search.setObjectName("SearchBox")
        self.search.setPlaceholderText("Search loaded .yar files or signatures…")
        self.search.addAction(load_icon("search", PALETTE["text_muted"]), QLineEdit.ActionPosition.LeadingPosition)
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumHeight(36)
        self.search.textChanged.connect(self._filter)
        self.body.addWidget(self.search)

        self.tree = QTreeWidget()
        self.tree.setObjectName("SignatureTree")
        self.tree.setHeaderHidden(True)
        self.tree.setColumnCount(1)
        self.tree.setIndentation(18)
        self.tree.setRootIsDecorated(True)
        self.tree.setFixedHeight(300)
        self.tree.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        files = summary.get("files") or []
        for info in files:
            top = QTreeWidgetItem(self.tree)
            top.setData(0, Qt.ItemDataRole.UserRole, info["file_name"].lower())
            self.tree.setItemWidget(top, 0, _FileRow(info))
            stem = info["file_name"].rsplit(".", 1)[0]
            for key, meta in sorted(rule_meta.items()):
                if ":" not in key or key.split(":", 1)[0] != stem:
                    continue
                rule = key.split(":", 1)[1]
                child = QTreeWidgetItem(top, [f"{rule}   ·   {meta.get('severity', '—')}"])
                child.setData(0, Qt.ItemDataRole.UserRole, rule.lower())
                child.setToolTip(0, str(meta.get("description") or ""))
                child.setForeground(0, Qt.GlobalColor.lightGray)
        if not files:
            QTreeWidgetItem(self.tree, ["No .yar rule files are loaded"])
        self.body.addWidget(self.tree)

        n_rules = int(summary.get("yara_rules") or 0)
        n_hash = int(summary.get("hash_count") or 0)
        self.footer.insertWidget(0, label(f"{n_rules:,} active rules · {n_hash:,} SHA-256 hashes", "mono-muted"))
        close = self.add_footer_button(button("Close"))
        close.clicked.connect(self.accept)

    def _filter(self, text: str) -> None:
        needle = text.strip().lower()
        for i in range(self.tree.topLevelItemCount()):
            top = self.tree.topLevelItem(i)
            file_hit = not needle or needle in str(top.data(0, Qt.ItemDataRole.UserRole) or "")
            child_hit = False
            for j in range(top.childCount()):
                c = top.child(j)
                hit = file_hit or needle in str(c.data(0, Qt.ItemDataRole.UserRole) or "")
                c.setHidden(not hit)
                child_hit = child_hit or (bool(needle) and needle in str(c.data(0, Qt.ItemDataRole.UserRole) or ""))
            top.setHidden(not (file_hit or child_hit))
            top.setExpanded(bool(needle) and child_hit and not file_hit)
