"""Pass 4 — alert lifecycle, queue queries and detection → alert integration (plan §7.2 / §7.6)."""
from __future__ import annotations

import shutil
import tempfile
import time
import unittest
from pathlib import Path

from PySide6.QtCore import QCoreApplication

from src.core.alert_controller import AlertIncidentController
from src.core.config_loader import ConfigRulesLoader
from src.core.database import Database
from src.core.event_bus import bus
from src.core.models import AlertFilter, LogQuery, SecurityAlert
from src.core.seed import make_win_logon_failure
from src.engines.detection_engine import DetectionCoordinator, DetectionEngine
from src.engines.parsers import RawRecord
from src.engines.pipeline import LogPipelineManager, close_parser_logs

_APP = QCoreApplication.instance() or QCoreApplication([])


def alert(**kw) -> SecurityAlert:
    base = dict(severity="HIGH", category="Brute-Force Login", rule_id="BRUTE_FORCE_01", rule_ref="FR-05",
                title="Password Brute-Force Attempt Detected", summary="5 failed logins", source="Windows",
                host="LAB-PC-04", source_ip="10.0.0.14", username="j.doe")   # non-privileged: no score uplift
    base.update(kw)
    return SecurityAlert(**base)


class Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple] = []
        b = bus()
        self._conns = [(b.alert_created, lambda a: self.calls.append(("created", a["id"]))),
                       (b.alert_updated, lambda i, o, n: self.calls.append(("updated", i, o, n))),
                       (b.alert_deleted, lambda i: self.calls.append(("deleted", i))),
                       (b.note_added, lambda i, n: self.calls.append(("note", i, n["author_role"])))]
        for sig, fn in self._conns:
            sig.connect(fn)

    def close(self) -> None:
        for sig, fn in self._conns:
            sig.disconnect(fn)


class ControllerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cerberus_ctl_"))
        self.db = Database(self.tmp / "siem_logs.db")
        self.db.migrate()
        self.ctl = AlertIncidentController(self.db)
        self.rec = Recorder()

    def tearDown(self) -> None:
        self.rec.close()
        self.db.close_all()
        shutil.rmtree(self.tmp, ignore_errors=True)


class LifecycleTests(ControllerTestCase):
    def test_status_workflow_notes_audit_and_signals(self) -> None:
        aid = self.ctl.create_alert(alert())
        self.assertEqual(self.ctl.set_status(aid, "In Progress"), ("Open", "In Progress"))
        a = self.db.get_alert(aid)
        self.assertEqual((a.status, a.assignee, a.display_id), ("In Progress", "Tier 1 Analyst", f"INC-{aid}"))
        self.ctl.set_status(aid, "Resolved")
        self.assertIsNotNone(self.db.get_alert(aid).resolved_at)
        self.ctl.set_status(aid, "Open")
        self.assertIsNone(self.db.get_alert(aid).resolved_at)
        bodies = [n.body for n in reversed(self.db.list_notes(aid))]
        self.assertEqual(bodies, [
            "Alert promoted to Tracked Incident (Status: Open → In Progress).",
            "Incident resolved by analyst (Status: In Progress → Resolved).",
            "Incident reopened (Status: Resolved → Open).",
        ])
        audits = [e.details for e in self.db.list_audit() if e.action == "STATUS_CHANGE"]
        self.assertEqual(len(audits), 3)
        self.assertIn(("updated", aid, "Open", "In Progress"), self.rec.calls)
        self.assertEqual(self.ctl.set_status(aid, "Open"), ("Open", "Open"))   # no-op
        with self.assertRaises(ValueError):
            self.ctl.set_status(aid, "Closed")
        with self.assertRaises(LookupError):
            self.ctl.set_status(99999, "Resolved")

    def test_notes_validation(self) -> None:
        aid = self.ctl.create_alert(alert())
        note = self.ctl.add_note(aid, "  Verified source IP is internal.  ")
        self.assertEqual((note.body, note.author_role), ("Verified source IP is internal.", "Tier 1 Analyst"))
        for bad in ("", "   \n ", "x" * 5001):
            with self.subTest(bad=bad[:5]), self.assertRaises(ValueError):
                self.ctl.add_note(aid, bad)
        with self.assertRaises(LookupError):
            self.ctl.add_note(4242, "orphan")
        self.assertIn(("note", aid, "Tier 1 Analyst"), self.rec.calls)

    def test_note_survives_reopen_of_database(self) -> None:
        aid = self.ctl.create_alert(alert())
        self.ctl.add_note(aid, "committed immediately")
        self.db.close_all()
        db2 = Database(self.tmp / "siem_logs.db")
        self.assertEqual(db2.list_notes(aid)[0].body, "committed immediately")
        db2.close_all()

    def test_manual_incident(self) -> None:
        aid = self.ctl.create_manual_incident("Password Brute-Force Attempt Detected on LAB-PC-04", "CRITICAL",
                                              "Brute-Force Login", "Windows", "7 failed attempts.\nEscalating.")
        a = self.db.get_alert(aid)
        self.assertEqual((a.status, a.assignee, a.rule_id, a.severity), ("In Progress", "Tier 1 Analyst",
                                                                         "MANUAL", "CRITICAL"))
        roles = sorted(n.author_role for n in self.db.list_notes(aid))
        self.assertEqual(roles, ["System Auto-Log", "Tier 1 Analyst"])
        with self.assertRaises(ValueError):
            self.ctl.create_manual_incident("   ", "HIGH", "Manual / Other", "Manual")

    def test_delete_cascades_and_audits(self) -> None:
        (lid,) = self.db.insert_logs([make_win_logon_failure(time.time(), "H", "W", "u", "1.1.1.1")])
        aid = self.ctl.create_alert(alert(), [lid], auto_note="auto {display_id}")
        self.ctl.add_note(aid, "n1")
        self.assertEqual(self.ctl.delete_alert(aid), 2)
        self.assertIsNone(self.db.get_alert(aid))
        self.assertEqual(self.db.list_notes(aid), [])
        self.assertEqual(self.db.linked_log_ids(aid), [])
        self.assertIsNotNone(self.db.get_log(lid))          # evidence logs are kept
        self.assertTrue(any(e.action == "INCIDENT_DELETE" for e in self.db.list_audit()))
        self.assertIn(("deleted", aid), self.rec.calls)
        self.assertTrue(self.db.verify_audit_chain())

    def test_escalate_alert(self) -> None:
        aid = self.ctl.create_alert(alert())
        self.ctl.escalate_alert(aid, "CRITICAL", "7 failed logins", "Escalated.")
        self.assertEqual(self.db.get_alert(aid).severity, "CRITICAL")
        self.ctl.escalate_alert(aid, "HIGH", None, "lower: ignored")
        self.assertEqual(self.db.get_alert(aid).severity, "CRITICAL")
        self.ctl.set_status(aid, "Resolved")
        rid = self.ctl.create_alert(alert(severity="LOW"))
        self.ctl.set_status(rid, "Resolved")
        self.ctl.escalate_alert(rid, "CRITICAL", None, "resolved: ignored")
        self.assertEqual(self.db.get_alert(rid).severity, "LOW")


class QueueQueryTests(ControllerTestCase):
    def setUp(self) -> None:
        super().setUp()
        now = time.time()
        self.ids = [
            self.ctl.create_alert(alert(severity="CRITICAL", created_at=now - 60)),
            self.ctl.create_alert(alert(severity="HIGH", category="Encoded Command", rule_id="ENCODED_PS_01",
                                        host="LAB-PC-02", source_ip=None, created_at=now - 3600 * 2)),
            self.ctl.create_alert(alert(severity="MEDIUM", category="Malware (YARA)", source="File Scanner",
                                        created_at=now - 86400 * 3)),
            self.ctl.create_alert(alert(severity="LOW", source="Linux", host="ubuntu-node-01",
                                        source_ip="10.0.4.22", created_at=now - 30)),
        ]
        self.ctl.set_status(self.ids[1], "In Progress")
        self.ctl.set_status(self.ids[2], "Resolved")

    def q(self, **kw):
        return [a.id for a in self.db.query_alerts(AlertFilter(**kw))]

    def test_filters(self) -> None:
        self.assertEqual(self.q(status="Open"), [self.ids[3], self.ids[0]])     # newest first
        self.assertEqual(self.q(category="Encoded Command"), [self.ids[1]])
        self.assertEqual(self.q(source="File Scanner"), [self.ids[2]])
        self.assertEqual(self.q(severity="CRITICAL"), [self.ids[0]])
        self.assertEqual(self.q(ts_from=time.time() - 86400), [self.ids[3], self.ids[0], self.ids[1]])
        self.assertEqual(self.q(status="Open", source="Linux"), [self.ids[3]])

    def test_keyword_ids_and_text(self) -> None:
        target = self.ids[1]
        for kw in (str(target), f"ALT-{target}", f"inc-{target}", f"#{target}"):
            with self.subTest(kw=kw):
                self.assertEqual(self.q(keyword=kw), [target])
        self.assertEqual(self.q(keyword="ubuntu"), [self.ids[3]])
        self.assertEqual(self.q(keyword="ENCODED_PS"), [self.ids[1]])
        self.assertEqual(self.q(keyword="10.0.4.22"), [self.ids[3]])
        self.assertEqual(self.q(keyword="100%_"), [])

    def test_status_counts_follow_other_filters(self) -> None:
        self.assertEqual(self.db.alert_status_counts(AlertFilter()), {"Open": 2, "In Progress": 1, "Resolved": 1})
        self.assertEqual(self.db.alert_status_counts(AlertFilter(status="Resolved", ts_from=time.time() - 86400)),
                         {"Open": 2, "In Progress": 1, "Resolved": 0})
        sql = dict(self.db.connect().execute("SELECT status, count(*) FROM alerts GROUP BY status").fetchall())
        self.assertEqual(self.db.alert_status_counts(AlertFilter()), {**{"Open": 0, "In Progress": 0,
                                                                         "Resolved": 0}, **sql})

    def test_recent_active_and_log_id_query(self) -> None:
        self.assertEqual([a.id for a in self.db.recent_active_alerts(5)], [self.ids[3], self.ids[0], self.ids[1]])
        ids = self.db.insert_logs([make_win_logon_failure(time.time() - i, "H", "W", "u", "1.1.1.1")
                                   for i in range(3)])
        page = self.db.search_logs(LogQuery(log_ids=tuple(ids[:2])), with_total=True)
        self.assertEqual((page.total, sorted(e.id for e in page.rows)), (2, sorted(ids[:2])))
        self.assertEqual(self.db.search_logs(LogQuery(log_ids=()), with_total=True).total, 0)


# ---------------------------------------------------------------------------------- pipeline integration
class DetectionPipelineTests(ControllerTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.config = ConfigRulesLoader(self.db, self.tmp / "thresholds.yaml", self.tmp / "rules",
                                        self.tmp / "hashes", emit=False)
        self.config.load_thresholds()

    def tearDown(self) -> None:
        close_parser_logs()
        super().tearDown()

    def pipeline(self) -> LogPipelineManager:
        coord = DetectionCoordinator(DetectionEngine(self.config.thresholds), self.db, self.ctl)
        mgr = LogPipelineManager(self.db, self.config, detection=coord, collector_factory=lambda m: [],
                                 parser_error_path=self.tmp / "pe.log")
        self.addCleanup(lambda: (mgr.stop(5), bus().thresholds_changed.disconnect(mgr._on_thresholds_changed)))
        mgr.start()
        return mgr

    @staticmethod
    def win_fail(i: int, ts: float) -> RawRecord:
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ts)) + f".{int(ts * 1000) % 1000:03d}Z"
        xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
               "<Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><Level>0</Level>"
               f"<TimeCreated SystemTime='{stamp}'/><EventRecordID>{i}</EventRecordID><Channel>Security</Channel>"
               "<Computer>LAB-PC-04</Computer><Security/></System><EventData>"
               "<Data Name='TargetUserName'>j.doe</Data><Data Name='IpAddress'>192.168.1.45</Data>"
               "<Data Name='SubStatus'>0xc000006a</Data></EventData></Event>")
        return RawRecord(kind="windows", payload=xml)

    def test_failed_logons_raise_alert_with_evidence_and_annotation(self) -> None:
        mgr = self.pipeline()
        now = time.time()
        t0 = time.perf_counter()
        for i in range(7):
            mgr.submit_raw(self.win_fail(i, now - 20 + i * 2))
            if i == 4:
                self.assertTrue(mgr.wait_idle(10))
        self.assertTrue(mgr.wait_idle(10))
        latency = time.perf_counter() - t0
        alerts = self.db.query_alerts(AlertFilter())
        self.assertEqual(len(alerts), 1)                     # one alert, escalated — never a duplicate
        a = alerts[0]
        self.assertEqual((a.severity, a.status, a.category), ("CRITICAL", "Open", "Brute-Force Login"))
        self.assertEqual(len(self.db.linked_log_ids(a.id)), 7)
        trig = self.db.search_logs(LogQuery(keyword="attempts in 60s", page_size=10)).rows
        self.assertTrue(trig and all(e.rule_match == "Brute-Force (>5/1m)" for e in trig))
        notes = [n.body for n in self.db.list_notes(a.id)]
        self.assertTrue(any("Escalated to CRITICAL" in n for n in notes))
        self.assertTrue(any(n.startswith(f"Alert ALT-{a.id} raised by Detection Engine") for n in notes))
        self.assertLess(latency, 5)

    def test_restart_does_not_duplicate_alert(self) -> None:
        mgr = self.pipeline()
        now = time.time()
        for i in range(5):
            mgr.submit_raw(self.win_fail(i, now - 30 + i))
        self.assertTrue(mgr.wait_idle(10))
        mgr.stop(5)
        mgr2 = self.pipeline()                               # fresh engine: windows primed from the DB
        mgr2.submit_raw(self.win_fail(99, now - 10))
        self.assertTrue(mgr2.wait_idle(10))
        self.assertEqual(len(self.db.query_alerts(AlertFilter())), 1)
        self.assertEqual(len(self.db.linked_log_ids(self.db.query_alerts(AlertFilter())[0].id)), 6)

    def test_hot_reload_through_bus(self) -> None:
        mgr = self.pipeline()
        th = self.config.thresholds
        th["brute_force"]["failed_logins"] = 3
        bus().thresholds_changed.emit(th)
        now = time.time()
        for i in range(3):
            mgr.submit_raw(self.win_fail(i, now - 10 + i))
        self.assertTrue(mgr.wait_idle(10))
        self.assertEqual(len(self.db.query_alerts(AlertFilter())), 1)


if __name__ == "__main__":
    unittest.main()
