"""Pass 2 — ingestion pipeline, collectors, log search and escalation (plan §5.8).

GUI-free: only a QCoreApplication exists (signals are emitted but no widgets are created).
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from PySide6.QtCore import QCoreApplication

from src.core.alert_controller import MANUAL_ESCALATION_RULE, AlertIncidentController, escalation_category
from src.core.config_loader import ConfigRulesLoader
from src.core.database import Database
from src.core.event_bus import bus
from src.core.models import LogEvent, LogQuery
from src.engines.collectors import (
    ACTIVE, DEGRADED, RECONNECTING, UNAVAILABLE, BaseCollector, SyslogFileCollector, WindowsChannelCollector, expand_watch_paths,
)
from src.engines.parsers import RawRecord
from src.engines.pipeline import LogPipelineManager, close_parser_logs

_APP = QCoreApplication.instance() or QCoreApplication([])

FIXTURES = Path(__file__).parent / "fixtures"
WIN_4625 = (
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
    "<Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><Level>0</Level>"
    "<TimeCreated SystemTime='{ts}'/><EventRecordID>{rid}</EventRecordID><Channel>Security</Channel>"
    "<Computer>LAB-PC-0{h}</Computer><Security/></System><EventData>"
    "<Data Name='TargetUserName'>user{u}</Data><Data Name='IpAddress'>10.1.{a}.{b}</Data>"
    "<Data Name='Status'>0xc000006d</Data><Data Name='SubStatus'>0xc000006a</Data>"
    "<Data Name='LogonType'>3</Data></EventData></Event>"
)


def wait_until(pred, timeout: float = 10.0, interval: float = 0.02) -> bool:
    """Poll ``pred`` while pumping the Qt event loop (cross-thread signals are queued)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        _APP.processEvents()
        if pred():
            return True
        time.sleep(interval)
    _APP.processEvents()
    return pred()


class PipelineTestCase(unittest.TestCase):
    collectors: list[BaseCollector]

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cerberus_pipe_"))
        self.db = Database(self.tmp / "siem_logs.db")
        self.db.migrate()
        self.config = ConfigRulesLoader(self.db, self.tmp / "thresholds.yaml", self.tmp / "rules",
                                        self.tmp / "hashes", emit=False)
        self.config.load_thresholds()
        self.parser_log = self.tmp / "parser_errors.log"
        self.managers: list[LogPipelineManager] = []

    def tearDown(self) -> None:
        for m in self.managers:
            m.stop(timeout=5)
            try:
                bus().thresholds_changed.disconnect(m._on_thresholds_changed)
            except (RuntimeError, TypeError):
                pass
        close_parser_logs()
        self.db.close_all()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def manager(self, factory=None) -> LogPipelineManager:
        m = LogPipelineManager(self.db, self.config, collector_factory=factory or (lambda _m: []),
                               parser_error_path=self.parser_log)
        self.managers.append(m)
        return m


# ---------------------------------------------------------------------------------- burst / backpressure
class BurstTests(PipelineTestCase):
    def test_burst_60k_records_exactly_once(self) -> None:
        """US-SCA-01 / ASR-02: 60,000 records at ≥1,000 ev/s → exactly 60,000 rows, no exceptions."""
        mgr = self.manager()
        mgr.start()
        total = 60_000
        t0 = time.perf_counter()
        for i in range(total):
            if i % 2 == 0:
                rec = RawRecord(kind="windows", payload=WIN_4625.format(
                    ts=f"2026-12-03T00:{(i // 60) % 60:02d}:{i % 60:02d}.{i % 1000:03d}Z", rid=i, h=i % 5 + 1,
                    u=i % 37, a=i % 200, b=i % 250))
            else:
                rec = RawRecord(kind="linux", payload=(
                    f"Dec  3 00:{(i // 60) % 60:02d}:{i % 60:02d} ubuntu-node-0{i % 2 + 1} sshd[{1000 + i % 9000}]: "
                    f"Failed password for invalid user u{i % 53} from 10.2.{i % 200}.{i % 250} port 22 ssh2"))
            mgr.submit_raw(rec)
        submit_s = time.perf_counter() - t0
        self.assertTrue(mgr.wait_idle(timeout=60), "pipeline did not drain")
        elapsed = time.perf_counter() - t0
        rate_in = total / submit_s
        self.assertGreaterEqual(rate_in, 1000, f"submission rate {rate_in:.0f} ev/s")
        self.assertEqual(self.db.count_logs(), total)
        stats = mgr.stats()
        self.assertEqual(stats["inserted"], total)
        self.assertEqual(stats["parse_errors"], 0)
        self.assertEqual(stats["insert_failures"], 0)
        ids = self.db.connect().execute("SELECT count(DISTINCT id), min(id), max(id) FROM logs").fetchone()
        self.assertEqual(tuple(ids), (total, 1, total))
        print(f"\n  burst: {total:,} records submitted at {rate_in:,.0f} ev/s, "
              f"persisted in {elapsed:.2f}s ({total / elapsed:,.0f} ev/s end-to-end), "
              f"queue high-water {stats['high_water']:,}", file=sys.stderr)

    def test_backpressure_blocks_instead_of_dropping(self) -> None:
        self.config._thresholds["pipeline"]["queue_max"] = 50   # tiny queue
        self.config._thresholds["pipeline"]["batch_size"] = 10
        mgr = self.manager()
        stop_consumer = threading.Event()
        original = mgr.consumer._process

        def slow(batch):
            if not stop_consumer.is_set():
                time.sleep(0.05)
            original(batch)
        mgr.consumer._process = slow  # type: ignore[method-assign]
        mgr.start()
        produced = 0
        for i in range(400):  # far more than the queue can hold
            self.assertTrue(mgr.sink(RawRecord(kind="linux", payload=(
                f"Dec  3 00:00:{i % 60:02d} h sshd[1]: Accepted password for a{i} from 10.0.0.1 port 1"))))
            produced += 1
        stop_consumer.set()
        self.assertTrue(mgr.wait_idle(timeout=30))
        self.assertLessEqual(mgr.high_water, 50)
        self.assertEqual(self.db.count_logs(), produced)

    def test_malformed_records_logged_and_pipeline_continues(self) -> None:
        """US-REL-03: malformed input → logs/parser_errors.log, ingestion keeps going."""
        mgr = self.manager()
        mgr.start()
        good = "Dec  3 00:57:10 ubuntu-node-01 CRON[4120]: (root) CMD (/usr/local/bin/healthcheck.sh)"
        recs = [RawRecord(kind="linux", payload=good),
                RawRecord(kind="linux", payload="%%% not syslog at all %%%", channel="auth.log"),
                RawRecord(kind="windows", payload="<Event><unterminated>", channel="Security"),
                RawRecord(kind="file", payload={"oops": True}),
                RawRecord(kind="unknown-kind", payload="x"),
                RawRecord(kind="linux", payload=good)]
        for r in recs:
            mgr.submit_raw(r)
        self.assertTrue(mgr.wait_idle(10))
        self.assertEqual(self.db.count_logs(), 2)
        self.assertEqual(mgr.stats()["parse_errors"], 4)
        close_parser_logs()
        text = self.parser_log.read_text(encoding="utf-8")
        self.assertEqual(len(text.strip().splitlines()), 4)
        self.assertIn("linux/auth.log", text)
        self.assertIn("not syslog at all", text)
        self.assertIn("RFC3164", text)

    def test_logs_ingested_signal_payload(self) -> None:
        received: list[list[dict[str, Any]]] = []
        bus().logs_ingested.connect(received.append)
        try:
            mgr = self.manager()
            mgr.start()
            mgr.submit_raw(RawRecord(kind="file", payload={"event": "created", "path": "C:\\Temp\\a.exe", "size": 10}))
            self.assertTrue(mgr.wait_idle(10))
            self.assertTrue(wait_until(lambda: bool(received), 5))
        finally:
            bus().logs_ingested.disconnect(received.append)
        row = received[0][0]
        self.assertEqual(row["category"], "File System")
        self.assertEqual(row["file_path"], "C:\\Temp\\a.exe")
        self.assertIsInstance(row["id"], int)
        self.assertNotIn("raw", row)


# ---------------------------------------------------------------------------------- supervision / recovery
class _TickCollector(BaseCollector):
    """Emits one syslog line per poll; used to test supervision without OS sources."""
    collector_id = "test"

    def __init__(self, sink, on_status, db) -> None:
        super().__init__("Test Stream", sink, on_status, db, poll_interval=0.02, reconnect_max=5.0)
        self.n = 0

    def _open(self) -> str:
        return "ticking"

    def _poll(self) -> None:
        self.n += 1
        self._emit(RawRecord(kind="linux", payload=(
            f"Dec  3 00:00:00 h sshd[1]: Accepted password for t{self.n} from 10.0.0.1 port 1")))
        self._stop.wait(self.poll_interval)


class RecoveryTests(PipelineTestCase):
    def test_killed_collector_reconnects_within_5s_and_audits(self) -> None:
        """US-AVA-02: crash → Reconnecting → Active ≤ 5 s + audit entry."""
        transitions: list[tuple[str, str, float]] = []
        holder: dict[str, BaseCollector] = {}

        def factory(m: LogPipelineManager) -> list[BaseCollector]:
            def on_status(name: str, state: str, detail: str) -> None:
                transitions.append((name, state, time.monotonic()))
                m._on_status(name, state, detail)
            c = _TickCollector(m.sink, on_status, m.db)
            holder["c"] = c
            return [c]

        mgr = self.manager(factory)
        mgr.start()
        c = holder["c"]
        self.assertTrue(wait_until(lambda: c.state == ACTIVE and c.n > 3, 5))
        before = self.db.count_logs() if mgr.wait_idle(5) else 0
        t_kill = time.monotonic()
        c.inject_fault()
        self.assertTrue(wait_until(lambda: any(s == RECONNECTING for _, s, _t in transitions), 5))
        self.assertTrue(wait_until(lambda: c.state == ACTIVE and c.recoveries == 1, 5.5))
        recovered_at = next(t for _n, s, t in reversed(transitions) if s == ACTIVE)
        self.assertLessEqual(recovered_at - t_kill, 5.0)
        audits = [a for a in self.db.list_audit() if a.action == "COLLECTOR_RECONNECT"]
        self.assertEqual(len(audits), 1)
        self.assertIn("Test Stream collector reconnected", audits[0].details)
        self.assertTrue(wait_until(lambda: self.db.count_logs() > before, 5))  # keeps streaming
        self.assertEqual(mgr.status()["Test Stream"][0], ACTIVE)
        print(f"\n  recovery: Reconnecting → Active in {recovered_at - t_kill:.2f}s", file=sys.stderr)

    def test_pause_resume_and_manual_reconnect_are_audited(self) -> None:
        holder: dict[str, BaseCollector] = {}

        def factory(m):
            holder["c"] = _TickCollector(m.sink, m._on_status, m.db)
            return [holder["c"]]
        mgr = self.manager(factory)
        mgr.start()
        c = holder["c"]
        self.assertTrue(wait_until(lambda: c.state == ACTIVE, 5))
        mgr.pause_collectors(actor="tester")
        self.assertTrue(wait_until(lambda: c.state == "Paused", 5))
        n_paused = c.n
        time.sleep(0.2)
        self.assertEqual(c.n, n_paused)
        mgr.resume_collectors(actor="tester")
        self.assertTrue(wait_until(lambda: c.state == ACTIVE and c.n > n_paused, 5))
        mgr.reconnect(actor="tester")
        self.assertTrue(wait_until(lambda: c.state == ACTIVE and c.n > n_paused + 5, 5))
        actions = [a.action for a in reversed(self.db.list_audit())]
        self.assertEqual(actions, ["COLLECTOR_PAUSE", "COLLECTOR_RESUME", "COLLECTOR_RECONNECT"])
        self.assertTrue(self.db.verify_audit_chain())


# ---------------------------------------------------------------------------------- syslog tail + cursors
class SyslogTailTests(PipelineTestCase):
    LINE = "Dec  3 00:00:{s:02d} ubuntu-node-01 sshd[{pid}]: Failed password for u{n} from 10.9.0.{h} port 22 ssh2\n"

    def write_lines(self, path: Path, start: int, count: int, mode: str = "a") -> None:
        with open(path, mode, encoding="utf-8", newline="\n") as fh:
            for n in range(start, start + count):
                fh.write(self.LINE.format(s=n % 60, pid=1000 + n, n=n, h=n % 250))

    def tail_manager(self, path: Path) -> tuple[LogPipelineManager, dict[str, Any]]:
        holder: dict[str, Any] = {}

        def factory(m):
            holder["c"] = SyslogFileCollector(path, m.sink, m._on_status, m.db, poll_interval=0.05)
            return [holder["c"]]
        mgr = self.manager(factory)
        mgr.start()
        self.assertTrue(wait_until(lambda: holder["c"].state == ACTIVE, 5))
        return mgr, holder

    def usernames(self) -> list[str]:
        return [r[0] for r in self.db.connect().execute("SELECT username FROM logs ORDER BY id")]

    def test_tail_resume_without_duplicates_or_gaps(self) -> None:
        log_file = self.tmp / "auth.log"
        self.write_lines(log_file, 0, 20, "w")           # history before first start: not backfilled
        mgr, h = self.tail_manager(log_file)
        self.write_lines(log_file, 20, 100)
        self.assertTrue(wait_until(lambda: self.db.count_logs() == 100, 10), self.db.count_logs())
        mgr.stop()
        self.write_lines(log_file, 120, 50)               # written while Cerberus is down
        cursor = self.db.get_collector_cursor("linux", str(log_file))
        self.assertTrue(cursor and cursor.endswith(f":{sum(len(self.LINE.format(s=n % 60, pid=1000 + n, n=n, h=n % 250)) for n in range(120))}"))
        mgr2, h2 = self.tail_manager(log_file)            # restart: resume from collector_state
        self.write_lines(log_file, 170, 30)
        self.assertTrue(wait_until(lambda: self.db.count_logs() == 180, 10), self.db.count_logs())
        time.sleep(0.3)
        names = self.usernames()
        self.assertEqual(names, [f"u{n}" for n in range(20, 200)])  # exact order, no dupes, no gaps

    def test_partial_lines_and_rotation(self) -> None:
        log_file = self.tmp / "syslog"
        log_file.write_text("", encoding="utf-8")
        mgr, h = self.tail_manager(log_file)
        with open(log_file, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(self.LINE.format(s=1, pid=1, n=1, h=1)[:30])   # half a line
            fh.flush()
            time.sleep(0.3)
            self.assertEqual(self.db.count_logs(), 0)
            fh.write(self.LINE.format(s=1, pid=1, n=1, h=1)[30:])
        self.assertTrue(wait_until(lambda: self.db.count_logs() == 1, 5))
        # logrotate "copytruncate": the file shrinks below the read offset → reopen from 0
        with open(log_file, "w", encoding="utf-8"):
            pass
        time.sleep(0.3)  # let the tailer notice the truncation
        self.write_lines(log_file, 2, 3)
        self.assertTrue(wait_until(lambda: self.db.count_logs() == 4, 10), self.db.count_logs())
        if os.name == "posix":  # logrotate "create": rename + new inode (open files can't be renamed on Windows)
            os.replace(log_file, self.tmp / "syslog.1")
            self.write_lines(log_file, 5, 2, "w")
            self.assertTrue(wait_until(lambda: self.db.count_logs() == 6, 10), self.db.count_logs())
        n = self.db.count_logs()
        self.assertEqual(self.usernames(), [f"u{i}" for i in range(1, n + 1)])
        self.assertEqual(h["c"].recoveries, 0)  # rotation is handled in-loop, not as a failure

    def test_missing_file_is_unavailable(self) -> None:
        statuses: list[tuple[str, str]] = []
        c = SyslogFileCollector(self.tmp / "nope.log", lambda r: True, lambda n, s, d: statuses.append((s, d)))
        c.start()
        self.assertTrue(wait_until(lambda: not c.alive, 5))
        self.assertEqual(statuses[-1][0], "Unavailable")


# ---------------------------------------------------------------------------------- temp folder watcher
class TempWatcherTests(PipelineTestCase):
    def test_risky_file_drop_becomes_file_system_row(self) -> None:
        drop = self.tmp / "Downloads"
        drop.mkdir()
        th = self.config.thresholds
        th["temp_drops"]["watch_paths"] = [str(drop), str(self.tmp / "does-not-exist")]
        from src.engines.collectors import TempFolderWatcher
        holder: dict[str, Any] = {}

        def factory(m):
            holder["c"] = TempFolderWatcher(th, m.sink, m._on_status, m.db, poll_interval=0.05)
            return [holder["c"]]
        mgr = self.manager(factory)
        mgr.start()
        self.assertTrue(wait_until(lambda: holder["c"].state == ACTIVE, 5))
        (drop / "notes.txt").write_text("benign", encoding="utf-8")        # not a risky extension
        (drop / "cerb_test.exe").write_bytes(b"MZ" + b"\0" * 64)
        self.assertTrue(wait_until(lambda: self.db.count_logs() >= 1, 5))
        time.sleep(0.3)
        rows = self.db.connect().execute("SELECT category, file_path, event_id FROM logs").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["category"], "File System")
        self.assertTrue(rows[0]["file_path"].endswith("cerb_test.exe"))
        self.assertEqual(expand_watch_paths([str(drop), str(self.tmp / "nope"), "%NOT_A_VAR%"]), [str(drop)])


# ---------------------------------------------------------------------------------- Windows live collector
@unittest.skipUnless(sys.platform == "win32", "Windows Event Log only")
class WindowsCollectorTests(PipelineTestCase):
    def test_application_event_reaches_db_quickly(self) -> None:
        import win32evtlog
        import win32evtlogutil
        holder: dict[str, Any] = {}

        def factory(m):
            holder["c"] = WindowsChannelCollector("Application", m.sink, m._on_status, m.db, poll_interval=0.25)
            return [holder["c"]]
        mgr = self.manager(factory)
        mgr.start()
        self.assertTrue(wait_until(lambda: holder["c"].state == ACTIVE, 5))
        mgr.wait_idle(10)
        marker = f"cerberus-test-{os.getpid()}-{time.time_ns()}"
        try:
            win32evtlogutil.ReportEvent("CerberusSIEMTest", 1000, eventType=win32evtlog.EVENTLOG_WARNING_TYPE,
                                        strings=[marker])
        except Exception as exc:  # pragma: no cover - locked-down hosts
            self.skipTest(f"cannot write to the Application log: {exc}")
        t0 = time.perf_counter()

        def found() -> bool:
            row = self.db.connect().execute(
                "SELECT id FROM logs WHERE raw LIKE ?", (f"%{marker}%",)).fetchone()
            return row is not None
        self.assertTrue(wait_until(found, 5, 0.01), "event did not arrive")
        latency = time.perf_counter() - t0
        row = self.db.connect().execute("SELECT * FROM logs WHERE raw LIKE ?", (f"%{marker}%",)).fetchone()
        self.assertEqual((row["channel"], row["severity"], row["os_source"]), ("Application", "WARNING", "Windows"))
        self.assertLess(latency, 2.0)
        cursor = self.db.get_collector_cursor("windows", "Application")
        self.assertIsNotNone(cursor)
        print(f"\n  windows: Application event → SQLite in {latency * 1000:.0f} ms", file=sys.stderr)

    def test_resumed_collector_still_receives_live_events(self) -> None:
        """Regression: resuming a modern channel (PowerShell, Security) from a stored cursor read the
        backlog, then never saw new events. Classic logs (Application) were not affected."""
        import subprocess
        channel = "Microsoft-Windows-PowerShell/Operational"

        def rows() -> int:
            return self.db.connect().execute(
                "SELECT COUNT(*) FROM logs WHERE channel = ?", (channel,)).fetchone()[0]

        def run_once(label: str) -> None:
            holder: dict[str, Any] = {}

            def factory(m):
                holder["c"] = WindowsChannelCollector(channel, m.sink, m._on_status, m.db, poll_interval=0.25)
                return [holder["c"]]
            mgr = self.manager(factory)
            mgr.start()
            try:
                self.assertTrue(wait_until(lambda: holder["c"].state in (ACTIVE, DEGRADED, UNAVAILABLE), 5))
                if holder["c"].state != ACTIVE:
                    self.skipTest(f"{channel} not readable: {holder['c'].detail}")
                time.sleep(1.0)
                mgr.wait_idle(10)
                before = rows()
                # Starting Windows PowerShell always logs engine-start events (40961/40962) here.
                subprocess.run(["powershell.exe", "-NoProfile", "-Command", "exit 0"],
                               capture_output=True, timeout=60)
                self.assertTrue(wait_until(lambda: rows() > before, 10, 0.05),
                                f"{label}: no new {channel} events were collected")
            finally:
                mgr.stop()

        run_once("first run")
        self.assertIsNotNone(self.db.get_collector_cursor("windows", channel))
        run_once("after restart")   # resumes from the stored cursor

    def test_missing_channel_is_unavailable_and_security_degraded_without_admin(self) -> None:
        import ctypes
        states: dict[str, str] = {}
        cols = [WindowsChannelCollector(ch, lambda r: True, lambda n, s, d: states.__setitem__(n, s), None)
                for ch in ("Microsoft-Windows-Cerberus-DoesNotExist/Operational", "Security")]
        for c in cols:
            c.start()
        try:
            self.assertTrue(wait_until(lambda: len(states) == 2, 5))
            self.assertEqual(states[cols[0].name], "Unavailable")
            expected = "Active" if ctypes.windll.shell32.IsUserAnAdmin() else "Degraded"
            self.assertEqual(states[cols[1].name], expected)
        finally:
            for c in cols:
                c.stop()


# ---------------------------------------------------------------------------------- search (FR-13)
class SearchTests(PipelineTestCase):
    def setUp(self) -> None:
        super().setUp()
        now = time.time()
        events = []
        for i in range(500):
            events.append(LogEvent(
                ts=now - i * 10, severity=("INFO", "WARNING", "HIGH", "CRITICAL")[i % 4],
                os_source="Windows" if i % 3 else "Linux", category="Authentication",
                summary=f"Failed login for user{i % 7} from 192.168.1.{i % 50}",
                raw="{}", source_ip=f"192.168.1.{i % 50}", username=f"user{i % 7}",
                process="sshd" if i % 3 == 0 else "lsass.exe", file_path=None, host=f"LAB-PC-0{i % 5}"))
        self.db.insert_logs(events)
        self.now = now

    def test_keyword_trigram_and_filters(self) -> None:
        page = self.db.search_logs(LogQuery(keyword="192.168.1.45", page_size=100), with_total=True)
        self.assertEqual(page.total, 10)
        self.assertTrue(all("192.168.1.45" in e.summary for e in page.rows))
        page = self.db.search_logs(LogQuery(keyword="USER3", severity="HIGH", os_source="Windows"), with_total=True)
        self.assertTrue(page.rows and all(e.username == "user3" and e.severity == "HIGH" and e.os_source == "Windows"
                                          for e in page.rows))
        short = self.db.search_logs(LogQuery(keyword="c-", page_size=500), with_total=True)   # <3 chars → LIKE
        self.assertEqual(short.total, 500)  # every host "LAB-PC-0x"
        quoted = self.db.search_logs(LogQuery(keyword='a"b'), with_total=True)
        self.assertEqual(quoted.total, 0)

    def test_time_window_and_sorting(self) -> None:
        page = self.db.search_logs(LogQuery(ts_from=self.now - 95, page_size=100), with_total=True)
        self.assertEqual(page.total, 10)
        asc = self.db.search_logs(LogQuery(sort_desc=False, page_size=3))
        self.assertLess(asc.rows[0].ts, asc.rows[1].ts)
        desc = self.db.search_logs(LogQuery(page_size=3))
        self.assertGreater(desc.rows[0].ts, desc.rows[1].ts)

    def test_keyset_paging_matches_offset_paging(self) -> None:
        for desc in (True, False):
            after = None
            seen: list[int] = []
            for page_index in range(6):
                q = LogQuery(page_size=100, after=after, sort_desc=desc)
                page = self.db.search_logs(q)
                offset_page = self.db.search_logs(LogQuery(page_size=100, page_index=page_index, sort_desc=desc))
                self.assertEqual([e.id for e in page.rows], [e.id for e in offset_page.rows])
                seen.extend(e.id for e in page.rows)
                if not page.rows:
                    break
                last = page.rows[-1]
                after = (last.ts, last.id)
            self.assertEqual(len(seen), 500)
            self.assertEqual(len(set(seen)), 500)

    def test_get_logs_and_rule_match(self) -> None:
        ids = [r[0] for r in self.db.connect().execute("SELECT id FROM logs ORDER BY id LIMIT 3")]
        self.assertEqual(self.db.set_rule_match(ids, "Brute-Force (>5/1m)", "CRITICAL"), 3)
        got = self.db.get_logs(ids)
        self.assertEqual({e.rule_match for e in got}, {"Brute-Force (>5/1m)"})
        self.assertEqual({e.severity for e in got}, {"CRITICAL"})
        self.assertGreaterEqual(got[0].ts, got[-1].ts)


# ---------------------------------------------------------------------------------- escalation (FR-17)
class EscalationTests(PipelineTestCase):
    def test_escalate_log_creates_open_alert_with_link_and_note(self) -> None:
        ev = LogEvent(ts=time.time(), severity="HIGH", os_source="Windows", category="Auth Failure",
                      summary="Failed login for Administrator from 192.168.1.45", raw='{"EventID": 4625}',
                      host="LAB-PC-04", source_ip="192.168.1.45", username="Administrator",
                      event_id="4625", event_label="Failed Logon")
        (log_id,) = self.db.insert_logs([ev])
        created: list[dict] = []
        counts: list[int] = []
        bus().alert_created.connect(created.append)
        bus().open_alert_count.connect(counts.append)
        try:
            ctrl = AlertIncidentController(self.db)
            alert_id, was_created = ctrl.escalate_log(log_id)
            again, again_created = ctrl.escalate_log(log_id)
        finally:
            bus().alert_created.disconnect(created.append)
            bus().open_alert_count.disconnect(counts.append)
        self.assertTrue(was_created)
        self.assertEqual((again, again_created), (alert_id, False))  # no duplicate escalation
        self.assertEqual(alert_id, 1000)
        alert = self.db.get_alert(alert_id)
        self.assertEqual((alert.status, alert.severity, alert.category, alert.rule_id, alert.rule_ref),
                         ("Open", "HIGH", "Auth Anomaly", MANUAL_ESCALATION_RULE, "FR-17"))
        self.assertEqual(alert.display_id, "ALT-1000")
        self.assertIn('"EventID": 4625', alert.evidence_json)
        links = self.db.connect().execute("SELECT log_id FROM alert_log_links WHERE alert_id=?", (alert_id,)).fetchall()
        self.assertEqual([r[0] for r in links], [log_id])
        notes = self.db.list_notes(alert_id)
        self.assertEqual(len(notes), 1)
        self.assertEqual(notes[0].author_role, "System Auto-Log")
        self.assertEqual(notes[0].body, f"Alert ALT-1000 escalated by analyst from log #{log_id} (Log Explorer).")
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0]["display_id"], "ALT-1000")
        self.assertEqual(counts, [1])
        with self.assertRaises(LookupError):
            AlertIncidentController(self.db).escalate_log(999_999)

    def test_category_mapping(self) -> None:
        def ev(cat: str, process: str | None = None) -> LogEvent:
            return LogEvent(ts=0, severity="INFO", os_source="Windows", category=cat, summary="s", raw="",
                            process=process)
        self.assertEqual(escalation_category(ev("Authentication")), "Auth Anomaly")
        self.assertEqual(escalation_category(ev("Process Execution", "powershell -enc SQBFAFgAIAAoAE4AZQB3AC0A")),
                         "Encoded Command")
        self.assertEqual(escalation_category(ev("Process Execution", "notepad.exe")), "Manual / Other")
        self.assertEqual(escalation_category(ev("File System")), "Temp Executable")
        self.assertEqual(escalation_category(ev("Firewall")), "Manual / Other")


if __name__ == "__main__":
    unittest.main()
