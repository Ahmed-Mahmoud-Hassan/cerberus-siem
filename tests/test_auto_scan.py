"""Phase 2: scan on suspicious execution (dedup, cache, rate limit, triggers, escalation)."""
from __future__ import annotations

import copy
import dataclasses
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from src.core.config_loader import DEFAULT_THRESHOLDS
from src.core.models import AlertFilter, LogEvent
from src.engines import auto_scan
from src.engines import malware_scanner as ms
from src.engines.auto_scan import AutoScanPolicy, CachedResult
from src.engines.detection_engine import DetectionCoordinator, DetectionEngine
from src.engines.scoring import band, breakdown_of
from tests.attack_fixtures import load_events, load_fixture
from tests.test_malware_scanner import BENIGN, DROPPER, ScannerTestCase, wait_until


class Clock:
    def __init__(self, t: float = 1_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def cfg(**over) -> dict:
    th = copy.deepcopy(DEFAULT_THRESHOLDS)
    th["auto_scan"].update(over)
    return th


def ok(scan_id: int = 1, verdict: str = "CLEAN") -> CachedResult:
    return CachedResult(scan_id, verdict, "ab" * 32, [], None, 0.0)


# ---------------------------------------------------------------------------------- policy
class PolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cerberus_auto_"))
        self.clock = Clock()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def file(self, name: str = "a.exe", data: bytes = b"MZ data") -> str:
        p = self.tmp / name
        p.write_bytes(data)
        return str(p)

    def policy(self, **over) -> AutoScanPolicy:
        return AutoScanPolicy(cfg(**over), clock=self.clock)

    def test_missing_file_is_counted_not_scanned(self) -> None:
        pol = self.policy()
        d = pol.request(str(self.tmp / "gone.exe"), 7)
        self.assertEqual(d.action, auto_scan.MISSING)
        self.assertEqual(pol.request(str(self.tmp), 7).action, auto_scan.MISSING, "a folder is not a file")
        self.assertEqual(pol.snapshot()["missing"], 2)

    def test_duplicate_triggers_join_one_scan(self) -> None:
        pol = self.policy()
        path = self.file()
        self.assertEqual(pol.request(path, 1).action, auto_scan.SCAN)
        self.clock.t += 5
        self.assertEqual(pol.request(path, 2).action, auto_scan.JOINED)
        self.assertEqual(pol.request(path.upper() if os.name == "nt" else path, 2).action, auto_scan.JOINED,
                         "same path, same alert: joined once")
        self.assertEqual(pol.request(path, None, "user_writable_exec").action, auto_scan.JOINED)
        self.assertEqual(pol.complete(path, ok()), [1, 2], "every waiting alert gets the verdict")
        self.clock.t += 10                              # inside dedup_seconds: reuse the fresh result
        d = pol.request(path, 3)
        self.assertEqual((d.action, d.cached.scan_id), (auto_scan.CACHED, 1))
        self.assertEqual(pol.snapshot()["scan"], 1)

    def test_unchanged_file_reuses_cached_verdict_after_dedup_window(self) -> None:
        pol = self.policy()
        path = self.file()
        pol.request(path, 1)
        pol.complete(path, ok(5))
        self.clock.t += 3600
        d = pol.request(path, 2)
        self.assertEqual((d.action, d.cached.scan_id), (auto_scan.CACHED, 5), "path + size + mtime unchanged")

    def test_modified_file_is_rescanned(self) -> None:
        pol = self.policy()
        path = self.file()
        pol.request(path, 1)
        pol.complete(path, ok(5))
        self.clock.t += 120
        Path(path).write_bytes(b"MZ changed payload, longer")
        self.assertEqual(pol.request(path, 2).action, auto_scan.SCAN)

    def test_error_results_are_not_cached(self) -> None:
        pol = self.policy()
        path = self.file()
        pol.request(path, 1)
        self.assertEqual(pol.complete(path, CachedResult(9, "ERROR", "", [], "locked", 0.0)), [1])
        self.clock.t += 1
        self.assertEqual(pol.request(path, 2).action, auto_scan.SCAN, "a locked file may be readable later")
        self.assertEqual(pol.snapshot()["errors"], 1)

    def test_rate_limit_counts_excess_and_recovers(self) -> None:
        pol = self.policy(max_scans_per_minute=3)
        paths = [self.file(f"f{i}.exe", b"MZ" + bytes([i])) for i in range(5)]
        got = [pol.request(p, i).action for i, p in enumerate(paths)]
        self.assertEqual(got, [auto_scan.SCAN] * 3 + [auto_scan.RATE_LIMITED] * 2)
        self.assertEqual(pol.snapshot()["rate_limited"], 2)
        self.clock.t += 61
        self.assertEqual(pol.request(paths[3], 3).action, auto_scan.SCAN, "the window slides after 60 s")

    def test_disabled_triggers(self) -> None:
        path = self.file()
        self.assertEqual(self.policy(enabled=False).request(path, 1).action, auto_scan.DISABLED)
        pol = self.policy(on_rule_alerts=False)
        self.assertEqual(pol.request(path, 1, "rule_alert").action, auto_scan.DISABLED)
        self.assertEqual(pol.request(path, None, "user_writable_exec").action, auto_scan.SCAN)
        pol = self.policy(on_user_writable_exec=False)
        self.assertFalse(pol.trigger_enabled("user_writable_exec"))
        self.assertTrue(pol.trigger_enabled("rule_alert"))

    def test_configure_applies_new_limits(self) -> None:
        pol = self.policy()
        pol.configure(cfg(max_scans_per_minute=1, dedup_seconds=5))
        self.assertEqual((pol.max_per_minute, pol.dedup_s), (1, 5.0))

    def test_user_writable_paths(self) -> None:
        pol = self.policy(removable_drives=False,
                          user_writable_paths=["C:\\Users\\*\\Downloads\\*", "/tmp/*", str(self.tmp / "*")])
        self.assertTrue(pol.is_user_writable(str(self.tmp / "x.exe")))
        self.assertFalse(pol.is_user_writable("C:\\Program Files\\App\\app.exe"))
        self.assertFalse(pol.is_user_writable(""))
        if os.name == "nt":
            self.assertTrue(pol.is_user_writable("c:\\users\\bob\\DOWNLOADS\\setup.exe"), "case-insensitive")
        else:
            self.assertTrue(pol.is_user_writable("/tmp/payload"))
        # the shipped defaults expand %TEMP% / ~ for this machine
        default = self.policy(removable_drives=False)
        self.assertTrue(default.is_user_writable(os.path.join(tempfile.gettempdir(), "dropper.exe")))

    def test_eligible_event(self) -> None:
        base = dict(ts=0.0, severity="INFO", os_source="Windows", summary="", raw="{}")
        self.assertTrue(AutoScanPolicy.eligible_event(LogEvent(category="Process Execution", **base)))
        self.assertFalse(AutoScanPolicy.eligible_event(LogEvent(category="Auth Failure", **base)),
                         "a logon's file_path is the logon process, not a dropped file")
        self.assertFalse(AutoScanPolicy.eligible_event(
            LogEvent(category="Process Execution", ingest_source="remote_agent", **base)),
            "paths from another host would name the wrong local file")
        self.assertTrue(AutoScanPolicy.eligible_event(None))


# ---------------------------------------------------------------------------------- scanner integration
class AutoScanIntegrationTests(ScannerTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.eng, self.ctl = self.engine()

    def origin_alert(self, path: Path, severity: str = "HIGH") -> int:
        """A real Office-shell alert whose event names ``path``, created through the pipeline."""
        events = load_events(load_fixture("SIGMA_OFFICE_SHELL_01", "positive"))
        for ev in events:
            ev.file_path = str(path)
        coord = DetectionCoordinator(DetectionEngine(self.config.thresholds), self.db, self.ctl)
        out = coord.before_insert(events)
        self.db.insert_logs(events)
        coord.after_insert(out)
        (a,) = self.db.query_alerts(AlertFilter())
        self.assertEqual(a.severity, severity)
        return a.id

    def notes(self, alert_id: int) -> list[str]:
        return [n.body for n in self.db.list_notes(alert_id)]

    def wait_idle(self) -> None:
        self.assertTrue(wait_until(lambda: not self.eng.is_busy, 20), "scanner did not finish")

    def test_malicious_file_escalates_origin_alert(self) -> None:
        dropper = self.write("payload_dropper.exe", DROPPER)
        alert_id = self.origin_alert(dropper)
        self.assertEqual(self.eng.request_auto_scan(str(dropper), alert_id), auto_scan.SCAN)
        self.wait_idle()
        a = self.db.get_alert(alert_id)
        self.assertEqual(a.severity, "CRITICAL")
        self.assertEqual(band(a.severity_score), a.severity)
        self.assertIsNotNone(a.scan_id)
        self.assertEqual(self.db.get_scan_result(a.scan_id).verdict, "MALICIOUS")
        self.assertTrue(any(ln.startswith("escalation:") and "MALICIOUS" in ln for ln in breakdown_of(a)),
                        breakdown_of(a))
        self.assertTrue(any("Escalated to CRITICAL by isolated auto-scan" in n for n in self.notes(alert_id)))
        scan = self.db.get_scan_result(a.scan_id)
        self.assertTrue(scan.batch_id.startswith("AUTO-ALERT-"), scan.batch_id)
        self.assertEqual(ms.auto_scan_origin(scan.batch_id, scan.alert_id), f"Auto-triggered by alert #{alert_id}")
        self.assertEqual(len(self.db.query_alerts(AlertFilter())), 1, "no separate scan alert")

        # a second alert on the same unchanged file reuses the verdict without a rescan
        second = self.ctl.create_alert(dataclasses.replace(a, id=None, dedup_key="other", severity="HIGH",
                                                           severity_score=80, scan_id=None), ())
        self.assertEqual(self.eng.request_auto_scan(str(dropper), second), auto_scan.CACHED)
        b = self.db.get_alert(second)
        self.assertEqual((b.severity, b.scan_id), ("CRITICAL", a.scan_id))
        self.assertTrue(any("earlier result reused" in n for n in self.notes(second)))
        self.assertEqual(self.eng.auto_scan_stats()["scan"], 1)

    def test_benign_file_adds_note_only(self) -> None:
        doc = self.write("notes.txt", BENIGN)
        alert_id = self.origin_alert(doc)
        self.eng.request_auto_scan(str(doc), alert_id)
        self.wait_idle()
        a = self.db.get_alert(alert_id)
        self.assertEqual(a.severity, "HIGH")
        self.assertIsNotNone(a.scan_id)
        self.assertTrue(any("Isolated auto-scan of" in n and "CLEAN" in n for n in self.notes(alert_id)))

    def test_missing_file_note(self) -> None:
        gone = self.samples / "deleted.exe"
        alert_id = self.origin_alert(gone)
        self.assertEqual(self.eng.request_auto_scan(str(gone), alert_id), auto_scan.MISSING)
        self.assertTrue(any("no longer exists" in n for n in self.notes(alert_id)))
        self.assertIsNone(self.db.get_alert(alert_id).scan_id)

    @unittest.skipUnless(sys.platform == "win32", "byte-range locks are Windows-only")
    def test_locked_file_reports_failure_and_is_not_cached(self) -> None:
        import msvcrt
        locked = self.write("locked.exe", DROPPER)
        alert_id = self.origin_alert(locked)
        fh = open(locked, "r+b")
        try:
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, len(DROPPER))
            self.eng.request_auto_scan(str(locked), alert_id)
            self.wait_idle()
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, len(DROPPER))
        finally:
            fh.close()
        self.assertTrue(any("failed" in n for n in self.notes(alert_id)), self.notes(alert_id))
        self.assertEqual(self.db.get_alert(alert_id).severity, "HIGH")
        self.assertEqual(self.eng.auto_scan_stats()["errors"], 1)
        # unlocked now: the next request scans again instead of reusing the error
        self.eng.auto_policy._clock = lambda: 10**12          # past the dedup window
        self.assertEqual(self.eng.request_auto_scan(str(locked), alert_id), auto_scan.SCAN)
        self.wait_idle()
        self.assertEqual(self.db.get_alert(alert_id).severity, "CRITICAL")

    def test_rate_limit_note(self) -> None:
        self.eng.auto_policy.configure(cfg(max_scans_per_minute=1))
        a = self.write("a.txt", BENIGN)
        b = self.write("b.txt", BENIGN + b"x")
        alert_id = self.origin_alert(b)
        self.assertEqual(self.eng.request_auto_scan(str(a), None, "user_writable_exec"), auto_scan.SCAN)
        self.assertEqual(self.eng.request_auto_scan(str(b), alert_id), auto_scan.RATE_LIMITED)
        self.assertTrue(any("limit of 1 scans per minute" in n for n in self.notes(alert_id)))
        self.wait_idle()

    def test_exec_trigger_without_origin_creates_scan_alert(self) -> None:
        dropper = self.write("payload_dropper.exe", DROPPER)
        self.eng.request_auto_scan(str(dropper), None, "user_writable_exec")
        self.wait_idle()
        (a,) = self.db.query_alerts(AlertFilter())
        self.assertEqual(a.severity, "CRITICAL")
        self.assertIsNotNone(a.scan_id)
        scan = self.db.get_scan_result(a.scan_id)
        self.assertTrue(scan.batch_id.startswith("AUTO-EXEC-"), scan.batch_id)
        self.assertIn("user-writable folder", ms.auto_scan_origin(scan.batch_id, scan.alert_id))


class OriginLabelTests(unittest.TestCase):
    def test_analyst_scans_have_no_origin_label(self) -> None:
        self.assertIsNone(ms.auto_scan_origin(ms.new_batch_id(), 5))
        self.assertIsNone(ms.auto_scan_origin(None))
        self.assertEqual(ms.auto_scan_origin("AUTO-ALERT-x"), "Auto-triggered by a detection alert")

    def test_primary_technique_for_category_chip(self) -> None:
        from src.ui.models.alert_table_model import primary_technique
        self.assertIsNone(primary_technique({"mitre": []}))
        tags = [{"technique_id": "T1059", "primary": False}, {"technique_id": "T1204.002", "primary": True}]
        self.assertEqual(primary_technique({"mitre": tags}), "T1204.002")
        self.assertEqual(primary_technique({"mitre": tags[:1]}), "T1059", "no primary flag: first tag")


# ---------------------------------------------------------------------------------- coordinator triggers
class FakeScanner:
    def __init__(self, thresholds: dict) -> None:
        self.auto_policy = AutoScanPolicy(thresholds)
        self.calls: list[tuple] = []

    def request_auto_scan(self, path, origin=None, trigger="rule_alert") -> str:
        self.calls.append((path, origin, trigger))
        return auto_scan.SCAN


class CoordinatorTriggerTests(ScannerTestCase):
    def coord(self, **over) -> tuple[DetectionCoordinator, FakeScanner]:
        th = cfg(removable_drives=False, user_writable_paths=[str(self.samples / "*")], **over)
        fake = FakeScanner(th)
        from src.core.alert_controller import AlertIncidentController
        return DetectionCoordinator(DetectionEngine(th), self.db, AlertIncidentController(self.db), fake), fake

    def run_batch(self, coord: DetectionCoordinator, events: list[LogEvent]) -> None:
        out = coord.before_insert(events)
        self.db.insert_logs(events)
        coord.after_insert(out)

    def office(self, image: str, **ev_over) -> list[LogEvent]:
        events = load_events(load_fixture("SIGMA_OFFICE_SHELL_01", "positive"))
        for ev in events:
            ev.file_path = image
            for k, v in ev_over.items():
                setattr(ev, k, v)
        return events

    def test_rule_alert_with_file_requests_scan(self) -> None:
        coord, fake = self.coord()
        self.run_batch(coord, self.office("C:\\Windows\\System32\\cmd.exe"))
        (a,) = self.db.query_alerts(AlertFilter())
        self.assertIn(("C:\\Windows\\System32\\cmd.exe", a.id, "rule_alert"), fake.calls)
        self.assertFalse([c for c in fake.calls if c[2] == "user_writable_exec"], "System32 is not user-writable")

    def test_exec_in_user_writable_path_requests_scan(self) -> None:
        coord, fake = self.coord(on_rule_alerts=False)
        image = str(self.samples / "evil.exe")
        self.run_batch(coord, self.office(image))
        self.assertIn((image, None, "user_writable_exec"), fake.calls)

    def test_remote_events_never_trigger(self) -> None:
        coord, fake = self.coord()
        self.run_batch(coord, self.office(str(self.samples / "evil.exe"), ingest_source="remote_agent"))
        self.assertEqual(fake.calls, [])

    def test_brute_force_alert_does_not_scan_logon_process(self) -> None:
        coord, fake = self.coord()
        self.run_batch(coord, load_events(load_fixture("BRUTE_FORCE_01", "positive")))
        self.assertTrue(self.db.query_alerts(AlertFilter()))
        self.assertEqual(fake.calls, [])

    def test_exec_trigger_disabled(self) -> None:
        coord, fake = self.coord(on_user_writable_exec=False, on_rule_alerts=False)
        self.run_batch(coord, self.office(str(self.samples / "evil.exe")))
        self.assertEqual([c for c in fake.calls if c[2] == "user_writable_exec"], [])


if __name__ == "__main__":
    unittest.main()
