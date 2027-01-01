"""Rule Tuning dialog (offscreen): loads every tuning field from thresholds.yaml, tracks dirty state,
validates with the save's validator, saves atomically with audit entries and hot-reloads the engine,
scoring and the folder watcher. Also the Active Thresholds summary and the 'needs' line."""
from __future__ import annotations

import copy
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

import yaml
from PySide6.QtCore import QThreadPool
from PySide6.QtWidgets import QApplication, QWidget

from src.core.config_loader import DEFAULT_THRESHOLDS, ConfigRulesLoader, dump_thresholds
from src.core.database import Database
from src.core.event_bus import bus
from src.core.seed import make_win_logon_failure
from src.engines.detection_engine import DetectionEngine
from src.engines.rule_registry import needed_sources, summary_text
from src.ui import theme
from src.ui.dialogs import rule_tuning_dialog as rt

_APP = QApplication.instance() or QApplication([])
theme.apply(_APP)

T0 = 1_800_000_000.0


def pump(until=lambda: False, timeout: float = 5.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        QThreadPool.globalInstance().waitForDone(20)
        _APP.processEvents()
        if until():
            return True
    return until()


class TuningCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cerberus_tuning_"))
        self.db = Database(self.tmp / "siem_logs.db")
        self.db.migrate(backup=False)
        self.path = self.tmp / "thresholds.yaml"
        self.config = ConfigRulesLoader(self.db, thresholds_path=self.path)
        self.config.load_thresholds()                     # writes the defaults
        self.parent = QWidget()
        self.received: list[dict[str, Any]] = []
        bus().thresholds_changed.connect(self._got)

    def _got(self, th: dict[str, Any]) -> None:
        self.received.append(th)

    def tearDown(self) -> None:
        bus().thresholds_changed.disconnect(self._got)
        self.parent.deleteLater()
        pump(timeout=0.2)
        QThreadPool.globalInstance().waitForDone(3000)
        self.db.close_all()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def dialog(self) -> rt.RuleTuningDialog:
        d = rt.RuleTuningDialog(self.parent, self.config, actor="tester")
        self.addCleanup(d.deleteLater)
        return d

    def save(self, d: rt.RuleTuningDialog) -> None:
        self.assertTrue(d.save_btn.isEnabled())
        d.save_btn.click()
        self.assertTrue(pump(lambda: not d._saving and not d.is_dirty()), d.status.text())


class DialogTests(TuningCase):
    def test_every_tuning_key_in_the_file_has_a_field(self) -> None:
        d = self.dialog()
        on_disk = yaml.safe_load(self.path.read_text(encoding="utf-8"))
        expected = {f"{sec}.{key}" for sec in rt.TUNING_SECTIONS for key in on_disk[sec]}
        self.assertEqual(set(d.fields), expected)
        for path, f in d.fields.items():
            sec, key = path.split(".")
            self.assertEqual(f.get(), on_disk[sec][key], path)
        self.assertNotIn("scanner.max_batch_files", d.fields)          # scanner limits stay out
        self.assertEqual([d.tabs.tabText(i).replace("&&", "&") for i in range(d.tabs.count())],
                         list(rt.RuleTuningDialog.TAB_NAMES))
        self.assertEqual(d.raw.toPlainText(), dump_thresholds(self.config.thresholds))

    def test_save_disabled_until_dirty_and_reverting_clears_it(self) -> None:
        d = self.dialog()
        self.assertFalse(d.save_btn.isEnabled())
        spin = d.fields["password_spraying.window_seconds"].widget
        spin.setValue(300)
        self.assertTrue(d.save_btn.isEnabled())
        self.assertEqual(spin.property("state"), "dirty")
        self.assertTrue(d.tabs.tabText(0).endswith("•"))
        self.assertIn("window_seconds: 300", d.raw.toPlainText())
        spin.setValue(600)
        self.assertFalse(d.save_btn.isEnabled())
        self.assertEqual(spin.property("state"), "")
        self.assertFalse(d.tabs.tabText(0).endswith("•"))

    def test_invalid_cross_field_value_blocks_save_and_points_at_the_field(self) -> None:
        d = self.dialog()
        d.fields["brute_force.failed_logins"].widget.setValue(9)          # critical_count stays 7
        self.assertFalse(d.save_btn.isEnabled())
        self.assertEqual(d.fields["brute_force.critical_count"].widget.property("state"), "invalid")
        self.assertIn("Brute-Force critical at", d.status.text())
        d.tabs.setCurrentIndex(4)
        d.save()                                                           # jumps to the field, writes nothing
        self.assertEqual(d.tabs.currentIndex(), 0)
        self.assertEqual(yaml.safe_load(self.path.read_text(encoding="utf-8"))["brute_force"]["failed_logins"], 5)
        d.fields["brute_force.critical_count"].widget.setValue(12)
        self.assertTrue(d.save_btn.isEnabled())

    def test_list_field_rejects_duplicates_and_non_numbers(self) -> None:
        d = self.dialog()
        ids = d.fields["brute_force.windows_event_ids"]
        self.assertFalse(ids.add("abc"))
        self.assertFalse(ids.add("4625"))                                  # already there
        self.assertTrue(ids.add("4740"))
        self.assertEqual(ids.get(), [4625, 4771, 4776, 4740])
        ext = d.fields["temp_drops.risky_extensions"]
        self.assertTrue(ext.add(".PS1X"))
        self.assertEqual(ext.get()[-1], ".ps1x")                           # lower-cased like the validator
        self.assertFalse(ext.add("   "))
        self.assertTrue(ext.add("com"))                                    # missing dot → validator error
        self.assertEqual(ext.widget.property("state"), "invalid")
        self.assertFalse(d.save_btn.isEnabled())

    def test_section_switch_dims_its_fields(self) -> None:
        d = self.dialog()
        sw = d.fields["password_spraying.enabled"].widget
        sw.setChecked(False)
        self.assertFalse(d.fields["password_spraying.distinct_users"].widget.isEnabled())
        sw.setChecked(True)
        self.assertTrue(d.fields["password_spraying.distinct_users"].widget.isEnabled())

    def test_reset_to_defaults_only_marks_changes_until_saved(self) -> None:
        self.config.save_thresholds({"scoring": {"attack_chain": 30}, "app": {"db_row_cap": 123_000}})
        d = self.dialog()
        self.assertEqual(d.fields["scoring.attack_chain"].get(), 30)
        d.reset_to_defaults()
        self.assertEqual(d.fields["scoring.attack_chain"].get(), DEFAULT_THRESHOLDS["scoring"]["attack_chain"])
        self.assertTrue(d.is_dirty())
        self.assertEqual(self.config.thresholds["scoring"]["attack_chain"], 30)   # nothing saved yet
        self.save(d)
        saved = yaml.safe_load(self.path.read_text(encoding="utf-8"))
        self.assertEqual(saved["scoring"]["attack_chain"], 15)
        self.assertEqual(saved["app"]["db_row_cap"], 123_000)              # sections outside the dialog kept

    def test_cancel_with_changes_asks_before_discarding(self) -> None:
        from src.ui.dialogs import confirm_dialog
        d = self.dialog()
        d.fields["scoring.public_source_ip"].widget.setValue(20)
        answers = iter([False, True])
        orig = confirm_dialog.ConfirmDialog.ask
        confirm_dialog.ConfirmDialog.ask = classmethod(lambda cls, *a, **k: next(answers))
        try:
            d.reject()
            self.assertEqual(d.result(), 0)
            self.assertTrue(d.isVisible() or d.is_dirty())                  # kept open, still dirty
            d.reject()
        finally:
            confirm_dialog.ConfirmDialog.ask = orig
        self.assertEqual(self.config.thresholds["scoring"]["public_source_ip"], 10)

    def test_save_writes_atomically_audits_and_emits(self) -> None:
        d = self.dialog()
        d.fields["password_spraying.window_seconds"].widget.setValue(300)
        d.fields["valid_accounts.enabled"].widget.setChecked(False)
        d.fields["temp_drops.watch_paths"].add(str(self.tmp / "Drops"))
        self.save(d)
        on_disk = yaml.safe_load(self.path.read_text(encoding="utf-8"))
        self.assertEqual(on_disk["password_spraying"]["window_seconds"], 300)
        self.assertFalse(on_disk["valid_accounts"]["enabled"])
        self.assertIn(str(self.tmp / "Drops"), on_disk["temp_drops"]["watch_paths"])
        self.assertFalse(self.path.with_name("thresholds.yaml.tmp").exists())
        details = [e.details for e in self.db.list_audit()]
        self.assertIn("Threshold updated (Password Spraying window: 600s → 300s)", details)
        self.assertIn("Threshold updated (Valid Accounts: on → off)", details)
        self.assertTrue(any(x.startswith("Threshold updated (Temp watch paths: +") for x in details))
        self.assertTrue(self.db.verify_audit_chain())
        self.assertEqual(self.received[-1]["password_spraying"]["window_seconds"], 300)
        self.assertEqual(d.result(), 1)                                    # closed as accepted


class HotReloadTests(TuningCase):
    def test_engine_and_scoring_use_new_values_without_restart(self) -> None:
        from src.core.alert_controller import AlertIncidentController
        engine = DetectionEngine(self.config.thresholds)
        controller = AlertIncidentController(self.db, scoring_weights=self.config.thresholds["scoring"])
        bus().thresholds_changed.connect(engine.update_thresholds)
        bus().thresholds_changed.connect(controller.configure_scoring)
        self.addCleanup(lambda: bus().thresholds_changed.disconnect(engine.update_thresholds))
        self.addCleanup(lambda: bus().thresholds_changed.disconnect(controller.configure_scoring))

        def fails(n: int, start: float) -> list:
            return [make_win_logon_failure(start + i * 5, "LAB-PC-04", "Windows 11", "j.doe", "192.168.1.45")
                    for i in range(n)]
        self.assertEqual(len(engine.evaluate(fails(3, T0)).alerts), 0)      # default needs 5
        d = self.dialog()
        d.fields["brute_force.failed_logins"].widget.setValue(3)
        d.fields["scoring.public_source_ip"].widget.setValue(25)
        self.save(d)
        self.assertEqual(len(engine.evaluate(fails(3, T0 + 10_000)).alerts), 1)
        self.assertEqual(controller.scorer.weights["public_source_ip"], 25)

    def test_folder_watcher_restarts_when_a_watch_path_is_added(self) -> None:
        from src.engines.collectors import ACTIVE, UNAVAILABLE, TempFolderWatcher
        th = copy.deepcopy(self.config.thresholds)
        th["temp_drops"]["watch_paths"] = [str(self.tmp / "missing")]
        th["persistence"]["watch_paths"] = []
        w = TempFolderWatcher(th, lambda _r: True, lambda *_a: None, None, poll_interval=0.05)
        w.start()
        self.addCleanup(w.stop)
        self.assertTrue(pump(lambda: w.state == UNAVAILABLE and not w.alive, 5))
        drop = self.tmp / "Drops"
        drop.mkdir()
        th["temp_drops"]["watch_paths"] = [str(drop)]
        w.reconfigure(th)
        self.assertTrue(pump(lambda: w.state == ACTIVE, 5), w.detail)
        self.assertEqual(w.watched, [str(drop)])

    def test_watcher_reports_off_when_both_folder_watches_are_disabled(self) -> None:
        from src.engines.collectors import UNAVAILABLE, TempFolderWatcher
        th = copy.deepcopy(self.config.thresholds)
        th["temp_drops"]["enabled"] = False
        th["persistence"]["enabled"] = False
        w = TempFolderWatcher(th, lambda _r: True, lambda *_a: None, None, poll_interval=0.05)
        w.start()
        self.addCleanup(w.stop)
        self.assertTrue(pump(lambda: w.state == UNAVAILABLE, 5))
        self.assertIn("turned off", w.detail)


class SummaryTests(TuningCase):
    def test_summary_rows_follow_the_config(self) -> None:
        rows = dict(rt.summary_rows(self.config.thresholds))
        self.assertEqual(rows["Brute force"], "5 fails / 60 s · critical at 7 · cooldown 5 min")
        self.assertEqual(rows["Spraying"], "5 users / 10 min")
        self.assertEqual(rows["Sigma rules"], "On")
        th = copy.deepcopy(self.config.thresholds)
        th["password_spraying"]["enabled"] = False
        th["temp_drops"]["exclude_names"] = ["a", "b"]
        rows = dict(rt.summary_rows(th))
        self.assertEqual(rows["Spraying"], "Off")
        self.assertTrue(rows["Watched"].endswith("2 exclusions"))
        self.assertEqual(rt.duration(3600), "1 h")
        self.assertEqual(rt.duration(90), "90 s")

    def test_settings_card_shows_summary_and_refreshes_after_save(self) -> None:
        from src.engines.retention import RetentionManager
        from src.ui.main_window import AppContext
        from src.ui.views.settings_view import SettingsView
        view = SettingsView(AppContext(db=self.db, config=self.config), RetentionManager(self.db, self.config))
        self.addCleanup(view.deleteLater)
        self.assertFalse(hasattr(view, "spin_logins"))
        self.assertFalse(hasattr(view, "confirm_leave"))
        view._load_thresholds(self.config.thresholds)
        self.assertIn("5 fails", view.th_values["Brute force"].text())
        self.config.save_thresholds({"brute_force": {"failed_logins": 4}})
        self.assertTrue(pump(lambda: "4 fails" in view.th_values["Brute force"].text(), 2))

    def test_needs_line_lists_each_source_once(self) -> None:
        needs = {"command-line auditing or Sysmon": 11, "Sysmon": 3, "Linux syslog": 4}
        self.assertEqual(needed_sources(needs), ["Sysmon", "command-line auditing", "Linux syslog"])
        text = summary_text({"counts": {"Active": 30, "Blind": 18}, "needs": needs})
        self.assertEqual(text, "Detections: 30 active · 18 blind (needs Sysmon, command-line auditing, Linux syslog)")
        self.assertEqual(text.count("Sysmon"), 1)


if __name__ == "__main__":
    unittest.main()
