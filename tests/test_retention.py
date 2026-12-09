"""Pass 5 — retention (ASR-06) and dashboard queries (FR-15/16)."""
from __future__ import annotations

import shutil
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from PySide6.QtCore import QCoreApplication

from src.core.alert_controller import AlertIncidentController
from src.core.config_loader import ConfigRulesLoader
from src.core.database import Database
from src.core.event_bus import bus
from src.core.models import LogEvent, SecurityAlert
from src.engines.retention import RetentionManager

_APP = QCoreApplication.instance() or QCoreApplication([])
NOW = time.time()


def ev(i: int, severity: str = "INFO", ts: float | None = None) -> LogEvent:
    return LogEvent(ts=ts if ts is not None else NOW - 100_000 + i, severity=severity, os_source="Windows",
                    category="System", summary=f"event {i}", raw="{}", host="H")


class RetentionTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cerberus_ret_"))
        self.db = Database(self.tmp / "siem_logs.db")
        self.db.migrate()
        self.config = ConfigRulesLoader(self.db, self.tmp / "thresholds.yaml", self.tmp / "rules",
                                        self.tmp / "hashes", emit=False)
        self.config.load_thresholds()
        self.disk = [10.0]
        self.ret = RetentionManager(self.db, self.config, disk_percent=lambda: self.disk[0])
        self.done: list[tuple[int, str]] = []
        self._slot = lambda n, r: self.done.append((n, r))
        bus().cleanup_done.connect(self._slot)

    def tearDown(self) -> None:
        bus().cleanup_done.disconnect(self._slot)
        self.ret.stop()
        self.db.close_all()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def set_cfg(self, section: str, key: str, value) -> None:
        self.config._thresholds[section][key] = value


class PurgeTests(RetentionTestCase):
    def test_purges_oldest_info_first_and_keeps_alert_evidence(self) -> None:
        ids = self.db.insert_logs([ev(i) for i in range(100)] + [ev(100 + i, "HIGH") for i in range(10)])
        ctl = AlertIncidentController(self.db)
        evidence = ids[:3]                                         # the three OLDEST rows are evidence
        aid = ctl.create_alert(SecurityAlert(severity="HIGH", category="Manual / Other", rule_id="R", rule_ref="X",
                                             title="t", summary="s", source="Windows"), evidence)
        ctl.add_note(aid, "keep me")
        self.assertEqual(self.db.count_purgeable(), 97)
        purged = self.db.purge_oldest_logs(20)
        self.assertEqual(purged, 20)
        remaining = {r[0] for r in self.db.connect().execute("SELECT id FROM logs")}
        self.assertTrue(set(evidence) <= remaining)                # evidence survives
        self.assertEqual(sorted(set(ids[:23]) - remaining), sorted(ids[3:23]))   # next 20 oldest INFO gone
        self.assertEqual(self.db.count_logs_by_severity()["HIGH"], 10)
        self.assertIsNotNone(self.db.get_alert(aid))
        self.assertEqual([n.body for n in self.db.list_notes(aid)], ["keep me"])
        self.assertEqual(self.db.purge_oldest_logs(10_000), 77)     # never more than what is purgeable
        self.assertEqual(self.db.count_purgeable(), 0)

    def test_manual_cleanup_audited_and_signalled(self) -> None:
        self.db.insert_logs([ev(i) for i in range(500)])
        self.set_cfg("retention", "manual_purge_batch", 120)
        self.assertEqual(self.ret.manual_batch(), 120)
        self.assertEqual(self.ret.run_manual(actor="analyst"), 120)
        self.assertEqual(self.db.count_logs(), 380)
        audit = self.db.list_audit(1)[0]
        self.assertEqual((audit.action, audit.actor), ("MANUAL_CLEANUP", "analyst"))
        self.assertIn("purged 120 oldest INFO logs", audit.details)
        self.assertTrue(self.db.verify_audit_chain())
        self.assertEqual(self.done, [(120, "manual")])

    def test_auto_cap_trims_to_target_info_then_warning(self) -> None:
        self.set_cfg("app", "db_row_cap", 1000)
        self.db.insert_logs([ev(i) for i in range(900)] + [ev(900 + i, "WARNING") for i in range(250)]
                            + [ev(2000 + i, "CRITICAL") for i in range(50)])      # 1,200 rows > cap
        purged, reason = self.ret.check_once()
        self.assertEqual(reason, "auto-cap")
        self.assertEqual(self.db.count_logs(), 900)                 # 0.90 × 1000
        self.assertEqual(purged, 300)
        sev = self.db.count_logs_by_severity()
        self.assertEqual((sev["INFO"], sev["WARNING"], sev["CRITICAL"]), (600, 250, 50))   # INFO only needed
        self.set_cfg("app", "db_row_cap", 300)
        self.ret.check_once()
        sev = self.db.count_logs_by_severity()
        self.assertEqual((sev["INFO"], sev["CRITICAL"]), (0, 50))  # then WARNING; CRITICAL never
        self.assertEqual(self.db.count_logs(), 270)
        self.assertEqual([a.action for a in self.db.list_audit()], ["AUTO_CLEANUP", "AUTO_CLEANUP"])

    def test_disk_threshold_batches_until_below(self) -> None:
        self.db.insert_logs([ev(i) for i in range(1000)])
        self.set_cfg("retention", "manual_purge_batch", 100)
        self.disk[0] = 85.0
        calls = {"n": 0}

        def disk() -> float:      # drops below 80 % after three batches
            calls["n"] += 1
            return 85.0 if calls["n"] <= 3 else 70.0
        self.ret._disk_percent = disk
        self.ret._disk_total = lambda: self.db.db_file_size() * 10      # DB is 10 % of the volume
        purged, reason = self.ret.check_once()
        self.assertEqual((purged, reason), (300, "auto-disk"))

    def test_disk_pressure_from_other_data_never_purges(self) -> None:
        """A nearly full drive with a tiny database: purging cannot help, so evidence is kept."""
        self.db.insert_logs([ev(i) for i in range(1000)])
        self.disk[0] = 95.0
        self.ret._disk_total = lambda: 400 * 10**9                       # 400 GB volume, DB is a few MB
        with self.assertLogs("src.engines.retention", "WARNING"):
            self.assertEqual(self.ret.check_once(), (0, None))
        self.assertEqual(self.db.count_logs(), 1000)
        self.assertEqual(self.ret.last_run["reason"], "auto-disk-skipped")
        self.assertEqual(self.done, [])

    def test_below_limits_noop_and_thread_runs(self) -> None:
        self.db.insert_logs([ev(i) for i in range(50)])
        self.assertEqual(self.ret.check_once(), (0, None))
        self.assertEqual(self.done, [])
        self.set_cfg("app", "db_row_cap", 20)
        self.ret.start()
        deadline = time.time() + 5
        while time.time() < deadline and self.db.count_logs() != 18:
            time.sleep(0.05)
        self.assertEqual(self.db.count_logs(), 18)

    def test_audit_log_rejects_manual_tampering(self) -> None:
        self.db.append_audit("X", "entry")
        conn = sqlite3.connect(self.db.path)
        with self.assertRaises(sqlite3.DatabaseError):
            conn.execute("UPDATE audit_log SET details = 'forged'")
        with self.assertRaises(sqlite3.DatabaseError):
            conn.execute("DELETE FROM audit_log")
        conn.close()


class DashboardQueryTests(RetentionTestCase):
    def test_kpis_match_sql(self) -> None:
        self.db.insert_logs([ev(i, ts=NOW - 7200 + i) for i in range(30)] + [ev(100 + i, ts=NOW - 60 + i)
                                                                            for i in range(12)])
        ctl = AlertIncidentController(self.db)
        mk = lambda sev, title: SecurityAlert(severity=sev, category="Brute-Force Login", rule_id="R", rule_ref="F",
                                              title=title, summary="s", source="Windows")
        a1 = ctl.create_alert(mk("CRITICAL", "older critical"))
        time.sleep(0.01)
        ctl.create_alert(mk("CRITICAL", "Brute-Force Attempt Detected"))
        a3 = ctl.create_alert(mk("HIGH", "h"))
        ctl.set_status(a3, "In Progress")
        ctl.set_status(a1, "Resolved")
        k = self.db.kpis()
        self.assertEqual((k.total_logs, k.logs_last_hour), (42, 12))
        self.assertEqual((k.open_alerts, k.in_progress_alerts, k.critical_active), (1, 1, 1))
        self.assertEqual(k.latest_critical_title, "Brute-Force Attempt Detected")

    def test_trend_buckets_and_categories(self) -> None:
        bucket = 3600
        now = (int(NOW) // bucket) * bucket + 1800              # middle of an hour
        logs = [ev(i, ts=now - 3 * 3600 + i) for i in range(10)] + [ev(50 + i, ts=now - 60) for i in range(4)]
        self.db.insert_logs(logs)
        ctl = AlertIncidentController(self.db)
        for cat, t in (("Brute-Force Login", now - 120), ("Brute-Force Login", now - 100),
                       ("Encoded Command", now - 3 * 3600 + 5)):
            ctl.create_alert(SecurityAlert(severity="HIGH", category=cat, rule_id="R", rule_ref="F", title="t",
                                           summary="s", source="Windows", created_at=t))
        series = self.db.trend_buckets(24 * 3600, bucket, now=now)
        self.assertEqual(len(series.logs), 24)
        self.assertEqual(series.logs[-1], 4)
        self.assertEqual(series.logs[-4], 10)
        self.assertEqual(sum(series.logs), 14)
        self.assertEqual(series.alerts[-1], 2)
        self.assertEqual(series.alerts_by_category[-1], {"Brute-Force Login": 2})
        self.assertEqual(series.alerts_by_category[-4], {"Encoded Command": 1})
        self.assertEqual(series.bucket_starts[1] - series.bucket_starts[0], bucket)
        self.assertEqual(self.db.alerts_by_category(3600, now=now), {"Brute-Force Login": 2})
        self.assertEqual(len(self.db.recent_alerts(10)), 3)
        self.assertEqual(len(self.db.recent_alerts(10, "CRITICAL")), 0)


if __name__ == "__main__":
    unittest.main()
