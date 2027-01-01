"""Phase 4 UI (offscreen): Log Explorer column choice persists, Settings has the expected tabs, and the
group / link dialogs return what the analyst picked."""
from __future__ import annotations

import json
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from PySide6.QtCore import QThreadPool
from PySide6.QtWidgets import QApplication, QWidget

from src.core.alert_controller import AlertIncidentController
from src.core.config_loader import ConfigRulesLoader
from src.core.database import Database
from src.core.models import MitreTag, SecurityAlert
from src.ui import theme

_APP = QApplication.instance() or QApplication([])
theme.apply(_APP)


def pump(until=lambda: False, timeout: float = 5.0) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        QThreadPool.globalInstance().waitForDone(20)
        _APP.processEvents()
        if until():
            return


def alert(score: int, tid: str = "T1110.001", tactic: str = "credential-access", **kw) -> SecurityAlert:
    base = dict(severity="HIGH", category="Brute-Force Login", rule_id="BRUTE_FORCE_01", rule_ref="FR-05",
                title="Password Brute-Force Attempt Detected", summary="5 failed logins", source="Windows",
                host="LAB-PC-04", severity_score=score, mitre=[MitreTag(tactic, tid, True)])
    base.update(kw)
    return SecurityAlert(**base)


class UiCase(unittest.TestCase):
    def setUp(self) -> None:
        from src.ui.main_window import AppContext
        self.tmp = Path(tempfile.mkdtemp(prefix="cerberus_p4ui_"))
        self.db = Database(self.tmp / "siem_logs.db")
        self.db.migrate(backup=False)
        self.ctx = AppContext(db=self.db, config=ConfigRulesLoader(self.db))
        self.controller = AlertIncidentController(self.db)
        self.widgets: list[QWidget] = []

    def tearDown(self) -> None:
        for w in self.widgets:
            w.close()
            w.deleteLater()
        pump(timeout=0.3)
        QThreadPool.globalInstance().waitForDone(3000)
        self.db.close_all()
        shutil.rmtree(self.tmp, ignore_errors=True)


class LogColumnTests(UiCase):
    def test_columns_persist_and_restore(self) -> None:
        from src.ui.models.log_table_model import COLUMNS, DEFAULT_COLUMNS
        from src.ui.views.log_explorer_view import COLUMNS_SETTING, LogExplorerView
        v = LogExplorerView(self.ctx, self.controller)
        self.widgets.append(v)
        pump(timeout=0.5)
        self.assertEqual(v._visible_columns(), sorted(DEFAULT_COLUMNS))
        pid = COLUMNS.index("PID")
        v._toggle_column(pid, True)
        pump(lambda: self.db.get_setting(COLUMNS_SETTING) is not None)
        saved = json.loads(self.db.get_setting(COLUMNS_SETTING))
        self.assertIn("PID", saved)
        # a new view (next start) restores the choice
        v2 = LogExplorerView(self.ctx, self.controller)
        self.widgets.append(v2)
        pump(lambda: not v2.table.isColumnHidden(pid))
        self.assertFalse(v2.table.isColumnHidden(pid))
        # the last visible column cannot be hidden
        v2._apply_columns([pid])
        v2._toggle_column(pid, False)
        self.assertFalse(v2.table.isColumnHidden(pid))
        # unknown names in the setting are ignored
        v2._restore_columns(json.dumps(["NOPE"]))
        self.assertFalse(v2.table.isColumnHidden(pid))


class SettingsTabsTests(UiCase):
    def test_settings_has_no_threat_coverage_tab(self) -> None:
        from src.engines.retention import RetentionManager
        from src.ui.main_window import PAGE_SPECS
        from src.ui.views.settings_view import SettingsView
        self.assertNotIn("coverage", [k for k, *_ in PAGE_SPECS])
        s = SettingsView(self.ctx, RetentionManager(self.db, self.ctx.config))
        self.widgets.append(s)
        names = [s.tabs.tabText(i).replace("&&", "&") for i in range(s.tabs.count())]
        self.assertEqual(names, ["Detection & Rules", "Collection & Remote Agent", "Storage & Audit", "AI Triage"])


class IncidentDialogTests(UiCase):
    def test_group_and_link_dialogs(self) -> None:
        from src.ui.dialogs.incident_dialogs import GroupIncidentDialog, LinkAlertsDialog
        ids = [self.db.insert_alert(alert(s)) for s in (30, 90, 60)]
        alerts = [self.db.get_alert(i) for i in ids]
        parent = QWidget()
        self.widgets.append(parent)
        d = GroupIncidentDialog(parent, alerts, self.db.open_cases())
        members, case_id, new = d.result_target()
        self.assertTrue(new)
        self.assertEqual(case_id, ids[1])                        # highest score suggested
        self.assertEqual(members[0], ids[1])
        self.assertTrue(d.ok.isEnabled())
        one = GroupIncidentDialog(parent, alerts[:1], [])
        self.assertFalse(one.ok.isEnabled())                     # one alert and no open case: nothing to do
        link = LinkAlertsDialog(parent, ids[0], alerts[1:])
        link.ids.setText("ALT-1042; #7, junk")
        self.assertEqual(link.chosen(), [1042, 7])


if __name__ == "__main__":
    unittest.main()
