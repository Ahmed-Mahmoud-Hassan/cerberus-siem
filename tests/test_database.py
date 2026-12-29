"""Pass 1 — SQLite repository tests (schema, WAL, FTS5, audit chain, seeding, concurrency)."""
from __future__ import annotations

import shutil
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path

from src.core.database import MIGRATIONS, Database, GuiThreadAccessError
from src.core.models import LogEvent, RuleFileInfo, SecurityAlert
from src.core.seed import FIRST_SEED_ALERT_ID, seed_database, seed_if_empty


def make_log(i: int = 0, **overrides) -> LogEvent:
    base = dict(ts=time.time() - i, severity="INFO", os_source="Windows", category="Authentication",
                summary=f"Successful logon for user{i} from 10.0.0.{i % 250}", raw="{}",
                host="LAB-PC-01", source_ip=f"10.0.0.{i % 250}", username=f"user{i}")
    base.update(overrides)
    return LogEvent(**base)


def make_alert(**overrides) -> SecurityAlert:
    base = dict(severity="HIGH", category="Brute-Force Login", rule_id="BRUTE_FORCE_01", rule_ref="FR-05",
                title="Password Brute-Force Attempt Detected", summary="5 failed logins", source="Windows")
    base.update(overrides)
    return SecurityAlert(**base)


class DatabaseTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cerberus_db_"))
        self.db = Database(self.tmp / "siem_logs.db")
        self.db.migrate()

    def tearDown(self) -> None:
        self.db.close_all()
        shutil.rmtree(self.tmp, ignore_errors=True)


class SchemaTests(DatabaseTestCase):
    def test_pragmas(self) -> None:
        conn = self.db.connect()
        self.assertEqual(self.db.journal_mode(), "wal")
        self.assertEqual(conn.execute("PRAGMA synchronous").fetchone()[0], 1)  # NORMAL
        self.assertEqual(conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)
        self.assertEqual(conn.execute("PRAGMA auto_vacuum").fetchone()[0], 2)  # INCREMENTAL
        self.assertEqual(self.db.schema_version(), len(MIGRATIONS))
        self.assertEqual(self.db.quick_check(), "ok")

    def test_schema_objects_exist(self) -> None:
        names = {r[0] for r in self.db.connect().execute("SELECT name FROM sqlite_master")}
        for expected in ("logs", "logs_fts", "alerts", "alert_log_links", "incident_notes", "scan_results",
                         "malicious_hashes", "yara_rule_files", "collector_state", "audit_log",
                         "ix_logs_ts", "ix_logs_sev_ts", "ix_logs_src_ts", "ix_logs_ip", "ix_logs_user",
                         "ix_logs_category_ts", "ix_alerts_status_created", "logs_fts_ai", "logs_fts_ad",
                         "logs_fts_au", "audit_no_update", "audit_no_delete"):
            self.assertIn(expected, names)

    def test_migrate_is_idempotent(self) -> None:
        self.assertEqual(self.db.migrate(), len(MIGRATIONS))
        self.assertEqual(self.db.migrate(), len(MIGRATIONS))

    def test_check_constraints(self) -> None:
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.insert_logs([make_log(severity="BOGUS")])
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.insert_alert(make_alert(status="Closed"))


class LogTests(DatabaseTestCase):
    def test_insert_logs_returns_sequential_ids(self) -> None:
        ids = self.db.insert_logs([make_log(i) for i in range(10)])
        self.assertEqual(len(ids), 10)
        self.assertEqual(ids, sorted(ids))
        self.assertEqual(self.db.count_logs(), 10)
        self.assertEqual(self.db.get_log(ids[3]).username, "user3")

    def test_fts_trigram_substring_search_and_sync(self) -> None:
        ids = self.db.insert_logs([make_log(1, summary="Failed login for Administrator from 192.168.1.45",
                                            source_ip="192.168.1.45"),
                                   make_log(2, file_path="C:\\Temp\\payload_dropper.exe")])
        conn = self.db.connect()

        def hits(term: str) -> list[int]:
            return [r[0] for r in conn.execute("SELECT rowid FROM logs_fts WHERE logs_fts MATCH ?", (f'"{term}"',))]

        self.assertEqual(hits("168.1.45"), [ids[0]])
        self.assertEqual(hits("payload_drop"), [ids[1]])
        with self.db.transaction() as c:
            c.execute("UPDATE logs SET summary = 'renamed event' WHERE id = ?", (ids[0],))
        self.assertEqual(hits("Administrator"), [])
        self.assertEqual(hits("renamed"), [ids[0]])
        with self.db.transaction() as c:
            c.execute("DELETE FROM logs WHERE id = ?", (ids[1],))
        self.assertEqual(hits("payload_drop"), [])

    def test_concurrent_writers(self) -> None:
        errors: list[BaseException] = []

        def worker(offset: int) -> None:
            try:
                for chunk in range(5):
                    self.db.insert_logs([make_log(offset + chunk * 100 + i) for i in range(100)])
            except BaseException as exc:  # pragma: no cover - reported below
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(n * 1000,)) for n in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(self.db.count_logs(), 2000)


class AlertTests(DatabaseTestCase):
    def test_alert_ids_start_at_1000_and_display_prefix(self) -> None:
        a = make_alert()
        self.assertEqual(self.db.insert_alert(a), 1000)
        self.assertEqual(a.display_id, "ALT-1000")
        b = make_alert(status="In Progress")
        self.db.insert_alert(b)
        self.assertEqual(b.display_id, "INC-1001")
        self.assertEqual(self.db.count_open_alerts(), 1)

    def test_notes_cascade_on_delete(self) -> None:
        aid = self.db.insert_alert(make_alert())
        self.db.add_note(aid, "Tier 1 Analyst", "checked host")
        self.db.link_logs(aid, self.db.insert_logs([make_log(1)]))
        self.assertEqual(len(self.db.list_notes(aid)), 1)
        with self.db.transaction() as c:
            c.execute("DELETE FROM alerts WHERE id = ?", (aid,))
        conn = self.db.connect()
        self.assertEqual(conn.execute("SELECT count(*) FROM incident_notes").fetchone()[0], 0)
        self.assertEqual(conn.execute("SELECT count(*) FROM alert_log_links").fetchone()[0], 0)


class AuditTests(DatabaseTestCase):
    def test_append_only_and_chain(self) -> None:
        received: list[dict] = []
        self.db.audit_listeners.append(received.append)
        e1 = self.db.append_audit("THRESHOLD_UPDATE", "Threshold updated (Brute-Force: 5 → 6)", "admin")
        e2 = self.db.append_audit("RULE_IMPORT", "Imported custom_dropper.yar (9 active rules)", "admin")
        self.assertEqual(e2.prev_hash, e1.entry_hash)
        self.assertEqual(len(received), 2)
        self.assertTrue(self.db.verify_audit_chain())
        self.assertEqual([e.details for e in self.db.list_audit()][0], e2.details)
        with self.assertRaisesRegex(sqlite3.DatabaseError, "append-only"):
            with self.db.transaction() as c:
                c.execute("UPDATE audit_log SET details = 'tampered'")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "append-only"):
            with self.db.transaction() as c:
                c.execute("DELETE FROM audit_log")

    def test_chain_detects_tampering(self) -> None:
        self.db.append_audit("A", "first", "admin")
        self.db.append_audit("B", "second", "admin")
        with self.db.transaction() as c:  # simulate an attacker bypassing the triggers
            c.execute("DROP TRIGGER audit_no_update")
            c.execute("UPDATE audit_log SET details = 'forged' WHERE action = 'A'")
        self.assertFalse(self.db.verify_audit_chain())


class LookupTableTests(DatabaseTestCase):
    def test_hash_upsert_dedup_and_lookup(self) -> None:
        sha = "a" * 64
        self.assertEqual(self.db.upsert_hashes([(sha, "x"), ("B" * 64, None)], "list.txt"), 2)
        self.assertEqual(self.db.upsert_hashes([(sha, "dup")], "list2.txt"), 0)
        self.assertEqual(self.db.count_hashes(), 2)
        self.assertIsNotNone(self.db.lookup_hash(sha.upper()))
        self.assertIsNotNone(self.db.lookup_hash("b" * 64))
        self.assertIsNone(self.db.lookup_hash("c" * 64))

    def test_rule_file_upsert_preserves_import_time(self) -> None:
        self.db.upsert_rule_file(RuleFileInfo("a.yar", "/r/a.yar", 3, "Valid", 1.0, imported_at=100.0))
        self.db.upsert_rule_file(RuleFileInfo("a.yar", "/r/a.yar", 4, "Valid", 2.0))
        self.db.upsert_rule_file(RuleFileInfo("b.yar", "/r/b.yar", 2, "Invalid", 2.0, error="line 3"))
        files = {f.file_name: f for f in self.db.list_rule_files()}
        self.assertEqual(files["a.yar"].imported_at, 100.0)
        self.assertEqual(files["a.yar"].rule_count, 4)
        self.assertEqual(self.db.sum_active_rules(), 4)
        self.assertEqual(self.db.prune_rule_files(["a.yar"]), 1)
        self.assertEqual([f.file_name for f in self.db.list_rule_files()], ["a.yar"])

    def test_collector_cursor_roundtrip(self) -> None:
        self.assertIsNone(self.db.get_collector_cursor("windows", "Security"))
        self.db.set_collector_cursor("windows", "Security", "1200")
        self.db.set_collector_cursor("windows", "Security", "1300")
        self.assertEqual(self.db.get_collector_cursor("windows", "Security"), "1300")


class GuardTests(DatabaseTestCase):
    def test_thread_guard_blocks_forbidden_thread(self) -> None:
        forbidden = threading.get_ident()
        self.db.set_thread_guard(lambda: threading.get_ident() == forbidden)
        with self.assertRaises(GuiThreadAccessError):
            self.db.count_logs()
        result: list[int] = []
        t = threading.Thread(target=lambda: result.append(self.db.count_logs()))
        t.start()
        t.join()
        self.assertEqual(result, [0])


class SeedTests(DatabaseTestCase):
    def test_seed_once_with_expected_lifecycle(self) -> None:
        stats = seed_if_empty(self.db)
        self.assertIsNotNone(stats)
        self.assertIsNone(seed_if_empty(self.db), "second run must not re-seed")
        self.assertGreater(stats["logs"], 5000)
        self.assertEqual(stats["alerts"], 37)
        self.assertEqual(self.db.count_alerts_by_status(), {"Open": 5, "In Progress": 8, "Resolved": 24})
        conn = self.db.connect()
        lo, hi = conn.execute("SELECT min(id), max(id) FROM alerts").fetchone()
        self.assertEqual((lo, hi), (FIRST_SEED_ALERT_ID, FIRST_SEED_ALERT_ID + 36))
        self.assertEqual(conn.execute("SELECT count(*) FROM logs WHERE origin != 'seed'").fetchone()[0], 0)
        # every brute-force alert has correlated log evidence; every alert has an auto-log note
        orphan = conn.execute("""SELECT count(*) FROM alerts a WHERE a.category = 'Brute-Force Login'
                                 AND NOT EXISTS (SELECT 1 FROM alert_log_links l WHERE l.alert_id = a.id)""").fetchone()[0]
        self.assertEqual(orphan, 0)
        no_notes = conn.execute("""SELECT count(*) FROM alerts a WHERE NOT EXISTS
                                   (SELECT 1 FROM incident_notes n WHERE n.alert_id = a.id)""").fetchone()[0]
        self.assertEqual(no_notes, 0)
        critical_active = conn.execute("""SELECT count(*) FROM alerts WHERE severity = 'CRITICAL'
                                          AND status IN ('Open','In Progress')""").fetchone()[0]
        # 3 CRITICAL by rule + the root brute force (HIGH 80 + privileged target 10 = 90 → CRITICAL)
        self.assertEqual(critical_active, 4)
        self.assertTrue(self.db.verify_audit_chain())

    def test_seed_is_deterministic(self) -> None:
        now = 1_765_000_000.0
        seed_database(self.db, now=now, background_recent=150, background_older=50)
        first = self.db.connect().execute("SELECT summary FROM logs ORDER BY id LIMIT 50").fetchall()
        other = Database(self.tmp / "other.db")
        other.migrate()
        seed_database(other, now=now, background_recent=150, background_older=50)
        second = other.connect().execute("SELECT summary FROM logs ORDER BY id LIMIT 50").fetchall()
        other.close_all()
        self.assertEqual([tuple(r) for r in first], [tuple(r) for r in second])


if __name__ == "__main__":
    unittest.main()
