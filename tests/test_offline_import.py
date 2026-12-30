"""Phase 3: offline import (formats, cancel, re-import, CSV mapping, historical alerts) and the
shared event schema used by the importer and the remote listener.

Every fixture is generated at runtime; the .evtx test exports a few records from this machine's
Application log with wevtutil and is skipped where that is not possible.
"""
from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from PySide6.QtCore import QCoreApplication

from src.core.alert_controller import AlertIncidentController
from src.core.config_loader import DEFAULT_THRESHOLDS, validate_thresholds
from src.core.database import MIGRATIONS, Database
from src.core.models import AlertFilter, LogEvent, LogQuery, MitreTag, SecurityAlert
from src.engines import offline_importer as oi
from src.engines.event_schema import SchemaError, event_from_object, parse_timestamp
from src.ui.models.log_table_model import row_matches

_APP = QCoreApplication.instance() or QCoreApplication([])


def brute_force_lines(n: int = 8, junk_at: int | None = 3) -> list[str]:
    lines = [f"Dec 28 10:00:{i:02d} web01 sshd[{900 + i}]: Failed password for root from 203.0.113.9 "
             f"port {4000 + i} ssh2" for i in range(n)]
    if junk_at is not None:
        lines.insert(junk_at, "garbage line that is not syslog")
    return lines


class ImportTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cerberus_import_"))
        self.db = Database(self.tmp / "siem_logs.db")
        self.db.migrate()
        self.ctl = AlertIncidentController(self.db)
        self.th = copy.deepcopy(DEFAULT_THRESHOLDS)

    def tearDown(self) -> None:
        self.db.close_all()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, name: str, text: str, encoding: str = "utf-8") -> str:
        p = self.tmp / name
        p.write_text(text, encoding=encoding)
        return str(p)

    def run_file(self, path: str, detections: bool = True, cancelled=None, progress=None,
                 **over) -> oi.ImportSummary:
        prep = oi.prepare_import(self.db, path, self.th)
        self.assertIsNone(prep.error, prep.error)
        opts = oi.ImportOptions(path=prep.path, fmt=prep.fmt or "", sha256=prep.sha256, size=prep.size,
                                detections=detections, csv_mapping=prep.csv_mapping or None,
                                csv_time_format=prep.csv_time_format, csv_os=prep.csv_os, actor="tester")
        for k, v in over.items():
            setattr(opts, k, v)
        return oi.run_import(self.db, self.th, self.ctl, opts, progress=progress or (lambda p: None),
                             cancelled=cancelled or (lambda: False))

    def imported(self, job: int | None = None) -> list[LogEvent]:
        page = self.db.search_logs(LogQuery(ingest_source="offline_import", page_size=10_000))
        return [r for r in page.rows if job is None or r.import_job == job]

    def alerts(self) -> list[SecurityAlert]:
        return self.db.query_alerts(AlertFilter(limit=500))


# ---------------------------------------------------------------------------------- schema
class MigrationV4Tests(ImportTestCase):
    def test_import_jobs_table_and_column(self) -> None:
        self.assertGreaterEqual(len(MIGRATIONS), 4)
        conn = self.db._conn()
        self.assertGreaterEqual(conn.execute("PRAGMA user_version").fetchone()[0], 4)
        cols = {r[1] for r in conn.execute("PRAGMA table_info(logs)")}
        self.assertIn("import_job", cols)
        jcols = {r[1] for r in conn.execute("PRAGMA table_info(import_jobs)")}
        for c in ("sha256", "format", "status", "imported", "skipped", "alerts", "first_ts", "last_ts"):
            self.assertIn(c, jcols)

    def test_config_key_validated(self) -> None:
        self.assertEqual(validate_thresholds(DEFAULT_THRESHOLDS)["offline_import"]["max_file_mb"], 1024)
        bad = copy.deepcopy(DEFAULT_THRESHOLDS)
        bad["offline_import"]["max_file_mb"] = 0
        with self.assertRaises(Exception):
            validate_thresholds(bad)


class FormatDetectionTests(ImportTestCase):
    def test_extension_and_sniffing(self) -> None:
        self.assertEqual(oi.detect_format(self.write("a.log", "x\n")), "syslog")
        self.assertEqual(oi.detect_format(self.write("a.csv", "a,b\n1,2\n")), "csv")
        self.assertEqual(oi.detect_format(self.write("a.jsonl", '{"a":1}\n')), "json")
        self.assertEqual(oi.detect_format(self.write("noext", '[{"a": 1}]')), "json")
        self.assertEqual(oi.detect_format(self.write("noext2", brute_force_lines(2, None)[0] + "\n")), "syslog")

    def test_size_limit_refused_before_reading(self) -> None:
        p = self.tmp / "big.log"
        p.write_bytes(b"x" * (2 * 1024 * 1024))
        self.th["offline_import"]["max_file_mb"] = 1
        with self.assertRaises(oi.ImportError_) as cm:
            oi.prepare_import(self.db, str(p), self.th)
        self.assertIn("max_file_mb", str(cm.exception))

    def test_missing_file(self) -> None:
        with self.assertRaises(oi.ImportError_):
            oi.prepare_import(self.db, str(self.tmp / "nope.log"), self.th)


# ---------------------------------------------------------------------------------- formats
class SyslogImportTests(ImportTestCase):
    def test_import_counts_and_tags(self) -> None:
        path = self.write("auth.log", "\n".join(brute_force_lines()) + "\n")
        s = self.run_file(path)
        self.assertEqual((s.status, s.processed, s.imported, s.skipped), ("done", 9, 8, 1))
        rows = self.imported(s.job_id)
        self.assertEqual(len(rows), 8)
        self.assertTrue(all(r.ingest_source == "offline_import" and r.import_job == s.job_id for r in rows))
        self.assertTrue(all(r.os_source == "Linux" for r in rows))
        job = self.db.get_import_job(s.job_id)
        self.assertEqual((job["status"], job["imported"], job["skipped"], job["format"]), ("done", 8, 1, "syslog"))
        self.assertTrue(s.samples, "skipped lines are sampled for the summary")
        # the audit trail records the import
        self.assertTrue(any(e.action == "LOG_IMPORT" for e in self.db.list_audit(20)))

    def test_historical_alert_keeps_event_time(self) -> None:
        path = self.write("auth.log", "\n".join(brute_force_lines()) + "\n")
        s = self.run_file(path)
        self.assertGreaterEqual(s.alerts, 1)
        hist = [a for a in self.alerts() if a.origin == "import"]
        self.assertTrue(hist)
        rows = self.imported(s.job_id)
        last_event = max(r.ts for r in rows)
        for a in hist:
            self.assertLessEqual(a.created_at, last_event + 1)
            self.assertLess(a.created_at, time.time() - 3600, "historical alerts are not stamped 'now'")
        notes = self.db.list_notes(hist[0].id)
        self.assertTrue(any("Historical alert" in n.body for n in notes))
        # rule matches are written back onto the imported rows
        self.assertTrue(any(r.rule_match for r in self.imported(s.job_id)))

    def test_detections_off(self) -> None:
        path = self.write("auth.log", "\n".join(brute_force_lines()) + "\n")
        s = self.run_file(path, detections=False)
        self.assertEqual((s.imported, s.alerts), (8, 0))
        self.assertFalse(self.alerts())

    def test_no_dedup_against_live_alerts(self) -> None:
        """A live alert with the same dedup key must neither swallow nor absorb the historical one."""
        path = self.write("auth.log", "\n".join(brute_force_lines()) + "\n")
        s1 = self.run_file(path)
        hist = [a for a in self.alerts() if a.origin == "import"]
        self.assertTrue(hist)
        live = SecurityAlert(rule_id=hist[0].rule_id, rule_ref=hist[0].rule_ref, severity=hist[0].severity, category=hist[0].category,
                             title="live", summary="live copy", source=hist[0].source, host=hist[0].host,
                             created_at=time.time(), dedup_key=hist[0].dedup_key)
        live_id = self.ctl.create_alert(live, [], "live alert")
        s2 = self.run_file(path)
        self.assertGreaterEqual(s2.alerts, 1)
        self.assertNotEqual(s1.job_id, s2.job_id)
        live_after = self.db.get_alert(live_id)
        self.assertEqual(live_after.origin, "live")
        self.assertGreater(len([a for a in self.alerts() if a.origin == "import"]), len(hist))


class JsonImportTests(ImportTestCase):
    OBJS = [
        {"timestamp": "2026-12-01T10:00:00Z", "os_source": "Windows", "event_id": "1", "summary": "hello",
         "host": "PC1"},
        {"EventID": 4625, "SystemTime": "2026-12-01T10:00:05Z", "Channel": "Security", "Computer": "PC1",
         "EventData": {"TargetUserName": "bob", "IpAddress": "10.0.0.5", "LogonType": "3",
                       "SubStatus": "0xc000006a"}},
        {"nope": 1},
    ]

    def check(self, s: oi.ImportSummary) -> None:
        self.assertEqual((s.processed, s.imported, s.skipped), (3, 2, 1))
        rows = sorted(self.imported(s.job_id), key=lambda r: r.ts)
        self.assertEqual(rows[0].summary, "hello")
        self.assertEqual(rows[1].event_id, "4625")
        self.assertEqual(rows[1].username, "bob")
        self.assertEqual(rows[1].ts, parse_timestamp("2026-12-01T10:00:05Z"))

    def test_array(self) -> None:
        self.check(self.run_file(self.write("e.json", json.dumps(self.OBJS))))

    def test_jsonl(self) -> None:
        self.check(self.run_file(self.write("e.jsonl", "\n".join(json.dumps(o) for o in self.OBJS))))

    def test_events_wrapper(self) -> None:
        self.check(self.run_file(self.write("w.json", json.dumps({"events": self.OBJS}))))


class CsvImportTests(ImportTestCase):
    EVENT_VIEWER = 'Level,Date and Time,Source,Event ID,Task Category,\n' + "\n".join(
        f'Information,12/29/2026 6:52:{59 - i:02d} PM,Service Control Manager,7036,None,'
        f'"The service {i} entered the running state."' for i in range(5))

    def test_auto_mapping_and_time_format(self) -> None:
        path = self.write("ev.csv", self.EVENT_VIEWER, encoding="utf-8-sig")
        prep = oi.prepare_import(self.db, path, self.th)
        self.assertEqual(prep.fmt, "csv")
        self.assertEqual(prep.csv_headers[:4], ["Level", "Date and Time", "Source", "Event ID"])
        self.assertEqual(prep.csv_mapping.get("timestamp"), 1)
        self.assertEqual(prep.csv_mapping.get("event_id"), 3)
        self.assertEqual(prep.csv_time_format, "%m/%d/%Y %I:%M:%S %p")
        s = self.run_file(path)
        self.assertEqual((s.imported, s.skipped), (5, 0))
        rows = self.imported(s.job_id)
        self.assertTrue(all(r.os_source == "Windows" and r.event_id == "7036" for r in rows))
        self.assertIn(time.localtime(min(r.ts for r in rows)).tm_hour, (18,))

    def test_manual_mapping(self) -> None:
        text = "when;who;what\n2026-12-01 08:00:00;alice;login ok\n2026-12-01 08:00:01;bob;login failed\nbad;x;y\n"
        path = self.write("custom.csv", text)
        mapping = {"timestamp": 0, "user": 1, "summary": 2}
        s = self.run_file(path, csv_mapping=mapping, csv_time_format="%Y-%m-%d %H:%M:%S", csv_os="Linux")
        self.assertEqual((s.imported, s.skipped), (2, 1))
        users = sorted(r.username for r in self.imported(s.job_id))
        self.assertEqual(users, ["alice", "bob"])
        self.assertTrue(all(r.os_source == "Linux" for r in self.imported(s.job_id)))


class CancelAndReimportTests(ImportTestCase):
    def test_cancel_removes_rows(self) -> None:
        path = self.write("big.log", "\n".join(brute_force_lines(3000, None)) + "\n")
        calls = {"n": 0}

        def cancelled() -> bool:
            calls["n"] += 1
            return calls["n"] > 2
        s = self.run_file(path, cancelled=cancelled)
        self.assertEqual(s.status, "cancelled")
        self.assertEqual(self.imported(), [])
        self.assertEqual(self.db.get_import_job(s.job_id)["status"], "cancelled")
        self.assertFalse(self.alerts())

    def test_reimport_detected_by_sha(self) -> None:
        path = self.write("auth.log", "\n".join(brute_force_lines()) + "\n")
        self.assertEqual(oi.prepare_import(self.db, path, self.th).previous, [])
        s = self.run_file(path)
        # same bytes under another name: still recognised
        copy_path = self.tmp / "renamed.txt"
        shutil.copy(path, copy_path)
        prev = oi.prepare_import(self.db, str(copy_path), self.th).previous
        self.assertEqual([p["id"] for p in prev], [s.job_id])
        # a different file is not
        other = self.write("other.log", "\n".join(brute_force_lines(4)) + "\n")
        self.assertEqual(oi.prepare_import(self.db, other, self.th).previous, [])

    def test_progress_reports_both_phases(self) -> None:
        path = self.write("auth.log", "\n".join(brute_force_lines(50, None)) + "\n")
        seen: list[oi.ImportProgress] = []
        self.run_file(path, progress=seen.append)
        phases = {p.phase for p in seen}
        self.assertEqual(phases, {"reading", "detecting"})
        self.assertEqual(seen[-1].percent, 100)


@unittest.skipUnless(sys.platform == "win32" and shutil.which("wevtutil"), "needs Windows wevtutil")
class EvtxImportTests(ImportTestCase):
    def test_exported_application_log(self) -> None:
        out = self.tmp / "app.evtx"
        q = "/q:*[System[TimeCreated[timediff(@SystemTime) <= 1209600000]]]"
        res = subprocess.run(["wevtutil", "epl", "Application", str(out), q], capture_output=True, timeout=120)
        if res.returncode != 0 or not out.is_file():
            self.skipTest("wevtutil export failed: " + res.stderr.decode(errors="replace")[:200])
        try:
            import win32evtlog  # noqa: F401
        except ImportError:
            self.skipTest("pywin32 missing")
        self.assertEqual(oi.detect_format(out), "evtx")
        s = self.run_file(str(out), detections=False)
        if s.processed == 0:
            self.skipTest("no Application events in the last 14 days")
        self.assertEqual(s.status, "done")
        self.assertGreater(s.imported, 0)
        rows = self.imported(s.job_id)
        self.assertTrue(all(r.os_source == "Windows" and r.channel == "Application" for r in rows))


# ---------------------------------------------------------------------------------- chain separation
class ChainSeparationTests(ImportTestCase):
    def test_historical_and_live_timelines_are_separate(self) -> None:
        now = time.time()
        for origin, tactic in (("live", "credential-access"), ("import", "execution")):
            a = SecurityAlert(rule_id=f"R_{origin}", rule_ref="test", severity="HIGH", category="x", title="t", summary="s",
                              source="Windows", host="PC9", created_at=now - 10, origin=origin,
                              mitre=[MitreTag(tactic, "T1110", True)])
            self.ctl.create_alert(a, [], "n")
        live = self.db.host_tactics_since("PC9", now - 3600)
        hist = self.db.host_tactics_since("PC9", now - 3600, historical=True, until=now)
        self.assertNotIn("execution", str(live))
        self.assertNotIn("credential-access", str(hist))


# ---------------------------------------------------------------------------------- event schema
class EventSchemaTests(unittest.TestCase):
    def test_timestamps(self) -> None:
        t = parse_timestamp("2026-12-01T10:00:05Z")
        self.assertEqual(parse_timestamp(t), t)
        self.assertEqual(parse_timestamp(t * 1000), t)
        self.assertEqual(parse_timestamp("2026-12-01T12:00:05+02:00"), t)
        self.assertEqual(parse_timestamp(f"/Date({int(t * 1000)})/"), t)
        self.assertEqual(parse_timestamp({"SystemTime": "2026-12-01T10:00:05.000Z"}), t)
        for bad in ("yesterday", None, "", [1]):
            with self.assertRaises(SchemaError):
                parse_timestamp(bad)

    def test_normalized(self) -> None:
        ev = event_from_object({"timestamp": 1767261600, "os_source": "Linux", "summary": "x", "user": "u",
                                "src_ip": "1.2.3.4", "pid": "42", "severity": "warning"})
        self.assertEqual((ev.os_source, ev.username, ev.source_ip, ev.pid), ("Linux", "u", "1.2.3.4", 42))
        self.assertEqual(ev.ingest_source, "remote_agent")
        self.assertEqual(ev.severity, "WARNING")

    def test_syslog_raw(self) -> None:
        ev = event_from_object({"timestamp": "2026-12-28T10:00:00Z", "os_source": "Linux",
                                "raw": brute_force_lines(1, None)[0]}, ingest_source="offline_import")
        self.assertEqual(ev.source_ip, "203.0.113.9")
        self.assertEqual(ev.ingest_source, "offline_import")

    def test_rejections(self) -> None:
        for obj, field in (([1], "object"), ({"os_source": "Linux", "summary": "x"}, "timestamp"),
                           ({"timestamp": 1, "os_source": "Mac", "summary": "x"}, "os_source"),
                           ({"timestamp": 1, "os_source": "Linux"}, "summary"),
                           ({"EventID": "abc", "SystemTime": "2026-12-01T10:00:00Z"}, "EventID"),
                           ({"timestamp": 1, "source": "nope", "summary": "x"}, "source")):
            with self.subTest(field=field):
                with self.assertRaises(SchemaError) as cm:
                    event_from_object(obj)
                self.assertIn(field, str(cm.exception))


class IngestFilterTests(ImportTestCase):
    def test_query_and_row_filter(self) -> None:
        path = self.write("auth.log", "\n".join(brute_force_lines()) + "\n")
        self.run_file(path, detections=False)
        live = LogEvent(ts=time.time(), severity="INFO", os_source="Linux", category="c", summary="live row",
                        raw="r")
        self.db.insert_logs([live])
        all_rows = self.db.search_logs(LogQuery(page_size=100)).rows
        self.assertEqual(len(all_rows), 9)
        local = self.db.search_logs(LogQuery(ingest_source="local_os", page_size=100)).rows
        self.assertEqual([r.summary for r in local], ["live row"])
        self.assertEqual(self.db.search_logs(LogQuery(ingest_source="remote_agent", page_size=100)).rows, [])
        d = local[0].to_dict()
        self.assertTrue(row_matches(d, None, None, None, None, "local_os"))
        self.assertFalse(row_matches(d, None, None, None, None, "offline_import"))
        self.assertTrue(row_matches(d, None, None, None, None, None))


class LocalScanGuardTests(unittest.TestCase):
    def test_only_local_events_may_trigger_scans(self) -> None:
        from src.engines.detection_engine import _local
        mk = lambda src: LogEvent(ts=1.0, severity="INFO", os_source="Windows", category="c", summary="s",
                                  raw="r", ingest_source=src)
        self.assertTrue(_local([mk("local_os")]))
        self.assertFalse(_local([mk("remote_agent")]))
        self.assertFalse(_local([mk("local_os"), mk("offline_import")]))


if __name__ == "__main__":
    unittest.main()
