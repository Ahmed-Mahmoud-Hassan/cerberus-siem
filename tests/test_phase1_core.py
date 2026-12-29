"""Phase 1 — schema v2 migration & backfill, foreign keys across threads, normalized event
schema (FR-06), MITRE catalogue, and severity scoring (each modifier, bands, escalation)."""
from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from src.core import mitre
from src.core.database import _MIGRATION_V1, MIGRATIONS, Database
from src.core.models import AlertFilter, LogEvent, MitreTag, SecurityAlert
from src.engines.parsers import RawRecord, _hex_or_int, _int_or_none, _path_from_cmd, parse_record
from src.engines.scoring import BAND_FLOOR, Scorer, apply_escalation, band, breakdown_of
from tests.attack_fixtures import load_events, load_fixture

NORMALIZED_KEYS = {"timestamp", "ingest_source", "source", "event_id", "severity", "src_ip", "dst_ip", "pid",
                   "user", "file_path", "command_line", "raw"}


def make_alert(**kw) -> SecurityAlert:
    base = dict(severity="HIGH", category="Brute-Force Login", rule_id="BRUTE_FORCE_01", rule_ref="FR-05",
                title="t", summary="s", source="Windows", host="LAB-PC-04", source_ip="10.0.0.5", username="j.doe")
    base.update(kw)
    return SecurityAlert(**base)


class _TmpDb(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cerberus_p1_"))
        self.path = self.tmp / "siem_logs.db"

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)


class MigrationTests(_TmpDb):
    def _make_v1(self) -> None:
        conn = sqlite3.connect(self.path)
        conn.executescript(f"BEGIN;\n{_MIGRATION_V1}\nPRAGMA user_version = 1;\nCOMMIT;")
        rows = [("CRITICAL", "BRUTE_FORCE_01"), ("HIGH", "ENCODED_PS_01"), ("MEDIUM", "TEMP_EXEC_01"),
                ("HIGH", "YARA_WIN32_TROJAN"), ("CRITICAL", "HASH_MATCH_01"), ("LOW", "AUTH_ANOMALY_01"),
                ("MEDIUM", "MANUAL")]
        for sev, rid in rows:
            conn.execute("INSERT INTO alerts(created_at, updated_at, severity, category, rule_id, rule_ref, title, "
                         "summary, source) VALUES (1, 1, ?, 'c', ?, 'FR-05', 't', 's (FR-05)', 'Windows')", (sev, rid))
        conn.execute("INSERT INTO logs(ts, ingested_at, severity, os_source, category, summary, raw) "
                     "VALUES (1, 1, 'INFO', 'Windows', 'System', 's', '{}')")
        conn.commit()
        conn.close()

    def test_v1_to_v2_backfill_backup_and_integrity(self) -> None:
        self._make_v1()
        db = Database(self.path)
        try:
            self.assertEqual(db.migrate(), len(MIGRATIONS))
            self.assertTrue(Path(f"{self.path}.v1.bak").exists(), "backup must be written before migrating")
            bak = sqlite3.connect(f"{self.path}.v1.bak")
            self.assertEqual(bak.execute("PRAGMA user_version").fetchone()[0], 1)
            bak.close()
            conn = db.connect()
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            scores = dict(conn.execute("SELECT rule_id, severity_score FROM alerts").fetchall())
            self.assertEqual(scores, {"BRUTE_FORCE_01": 95, "ENCODED_PS_01": 80, "TEMP_EXEC_01": 55,
                                      "YARA_WIN32_TROJAN": 80, "HASH_MATCH_01": 95, "AUTH_ANOMALY_01": 30,
                                      "MANUAL": 55})
            tags = {}
            for rid, tid, tac, prim in conn.execute(
                    "SELECT a.rule_id, m.technique_id, m.tactic, m.is_primary FROM alert_mitre m "
                    "JOIN alerts a ON a.id = m.alert_id"):
                tags.setdefault(rid, set()).add((tid, tac, prim))
            self.assertEqual(tags, {
                "BRUTE_FORCE_01": {("T1110.001", "credential-access", 1)},
                "ENCODED_PS_01": {("T1059.001", "execution", 1), ("T1027", "defense-evasion", 0)},
                "TEMP_EXEC_01": {("T1105", "command-and-control", 1), ("T1204.002", "execution", 0)},
                "YARA_WIN32_TROJAN": {("T1204.002", "execution", 1)},
                "HASH_MATCH_01": {("T1204.002", "execution", 1)},
                "AUTH_ANOMALY_01": {("T1110", "credential-access", 1)},
            })                                                       # MANUAL stays untagged
            log = db.get_log(1)
            self.assertEqual((log.ingest_source, log.dst_ip, log.pid, log.command_line), ("local_os", None, None, None))
            self.assertEqual(db.get_alert(1000).mitre, [MitreTag("credential-access", "T1110.001", True)])
            # every backfilled score agrees with its severity band
            for a in db.query_alerts(AlertFilter()):
                self.assertEqual(band(a.severity_score), a.severity)
        finally:
            db.close_all()

    def test_rerun_is_a_no_op(self) -> None:
        self._make_v1()
        db = Database(self.path)
        try:
            db.migrate()
            Path(f"{self.path}.v1.bak").unlink()
            before = db.connect().execute("SELECT count(*) FROM alert_mitre").fetchone()[0]
            self.assertEqual(db.migrate(), len(MIGRATIONS))
            self.assertFalse(Path(f"{self.path}.v1.bak").exists(), "no backup when nothing to migrate")
            self.assertEqual(db.connect().execute("SELECT count(*) FROM alert_mitre").fetchone()[0], before)
        finally:
            db.close_all()

    def test_fresh_database_gets_no_backup(self) -> None:
        db = Database(self.path)
        try:
            self.assertEqual(db.migrate(), len(MIGRATIONS))
            self.assertEqual(list(self.tmp.glob("*.bak")), [])
        finally:
            db.close_all()


class ForeignKeyTests(_TmpDb):
    def test_cascade_on_two_threads(self) -> None:
        db = Database(self.path)
        db.migrate()
        try:
            alert = make_alert(mitre=[MitreTag("credential-access", "T1110.001", True)])
            aid = db.insert_alert(alert)
            seen: dict[str, int] = {}

            def worker(name: str) -> None:
                seen[name] = int(db.connect().execute("PRAGMA foreign_keys").fetchone()[0])
                if name == "deleter":
                    db.delete_alert(aid)
            for name in ("reader", "deleter"):
                t = threading.Thread(target=worker, args=(name,))
                t.start()
                t.join()
            self.assertEqual(seen, {"reader": 1, "deleter": 1})
            self.assertEqual(db.connect().execute("SELECT count(*) FROM alert_mitre WHERE alert_id = ?",
                                                  (aid,)).fetchone()[0], 0)
        finally:
            db.close_all()


class NormalizedSchemaTests(unittest.TestCase):
    def test_windows_process_event(self) -> None:
        (ev,) = load_events(load_fixture("SIGMA_RUNKEY_REG_01", "positive"))
        d = ev.to_normalized_dict()
        self.assertEqual(set(d), NORMALIZED_KEYS)
        self.assertEqual((d["source"], d["ingest_source"], d["event_id"], d["pid"]),
                         ("windows_event", "local_os", "4688", 0x1F4C))
        self.assertEqual(d["file_path"], "C:\\Windows\\System32\\reg.exe")
        self.assertTrue(d["command_line"].startswith("reg add HKCU"))
        self.assertIsNone(d["src_ip"])                     # 'Local' becomes null
        self.assertIsNone(d["dst_ip"])
        self.assertTrue(d["timestamp"].endswith("Z"))
        json.loads(ev.to_normalized_json())

    def test_logon_and_sysmon_fields(self) -> None:
        events = load_events(load_fixture("BRUTE_FORCE_01", "positive"))
        d = events[0].to_normalized_dict()
        self.assertEqual((d["src_ip"], d["user"], d["pid"]), ("10.0.0.50", "j.doe", 0x2A4))
        (sysmon,) = load_events(load_fixture("SIGMA_OFFICE_SHELL_01", "positive"))
        self.assertEqual((sysmon.pid, sysmon.file_path, sysmon.command_line),
                         (4242, "C:\\Windows\\System32\\cmd.exe", "cmd.exe /c whoami"))
        net = parse_record(RawRecord(kind="windows", payload=(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            "<Provider Name='Microsoft-Windows-Sysmon'/><EventID>3</EventID><Level>4</Level>"
            "<TimeCreated SystemTime='2027-01-15T08:00:00.0000000Z'/><Channel>Microsoft-Windows-Sysmon/Operational"
            "</Channel><Computer>LAB-PC-04</Computer></System><EventData><Data Name='ProcessId'>812</Data>"
            "<Data Name='Image'>C:\\Tools\\x.exe</Data><Data Name='SourceIp'>10.0.0.4</Data>"
            "<Data Name='DestinationIp'>203.0.113.9</Data><Data Name='DestinationPort'>443</Data>"
            "</EventData></Event>")))
        self.assertEqual((net.event_id, net.dst_ip, net.pid, net.to_normalized_dict()["dst_ip"]),
                         ("SYSMON-3", "203.0.113.9", 812, "203.0.113.9"))

    def test_linux_and_file_events(self) -> None:
        (cron,) = load_events(load_fixture("SIGMA_CRONTAB_01", "positive"))
        d = cron.to_normalized_dict()
        self.assertEqual((d["source"], d["pid"], d["user"], d["event_id"]), ("linux_syslog", 4242, "deploy", "crontab"))
        sudo = parse_record(RawRecord(kind="linux", payload=(
            "Jan 15 08:00:00 ubuntu-node-01 sudo[991]:   bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; "
            "COMMAND=/usr/bin/id")))
        self.assertEqual((sudo.pid, sudo.command_line), (991, "/usr/bin/id"))
        ufw = parse_record(RawRecord(kind="linux", payload=(
            "Jan 15 08:00:00 ubuntu-node-01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.7 DST=10.0.4.2 "
            "PROTO=TCP SPT=5555 DPT=22")))
        self.assertEqual((ufw.source_ip, ufw.dst_ip, ufw.pid), ("198.51.100.7", "10.0.4.2", None))
        (f,) = load_events(load_fixture("TEMP_EXEC_01", "positive"))
        fd = f.to_normalized_dict()
        self.assertEqual((fd["source"], fd["file_path"], fd["pid"], fd["command_line"]),
                         ("file_monitor", "C:\\Temp\\setup_fixture.exe", None, None))

    def test_missing_and_malformed_values_never_raise(self) -> None:
        for bad in (None, "", "zz", "0xZZ", "-", "12abc", " "):
            self.assertIsNone(_hex_or_int(bad), bad)
            self.assertIsNone(_int_or_none(bad), bad)
        self.assertEqual(_hex_or_int("0x1F4C"), 0x1F4C)
        for bad in (None, "", '"', '""', "   "):
            self.assertIsNone(_path_from_cmd(bad), repr(bad))
        self.assertEqual(_path_from_cmd('"C:\\Program Files\\a b\\x.exe" -k'), "C:\\Program Files\\a b\\x.exe")
        ev = parse_record(RawRecord(kind="windows", payload={
            "EventID": "4688", "SystemTime": "2027-01-15T08:00:00Z", "Channel": "Security", "Computer": "H",
            "EventData": {"NewProcessId": "not-hex", "CommandLine": "", "NewProcessName": None}}))
        d = ev.to_normalized_dict()
        self.assertEqual((d["pid"], d["command_line"], d["file_path"]), (None, None, None))
        broken = LogEvent(ts=float("nan"), severity="INFO", os_source="Windows", category="x", summary="s", raw="")
        self.assertIsNone(broken.to_normalized_dict()["timestamp"])


class CatalogueTests(unittest.TestCase):
    def test_catalogue_loads_and_resolves(self) -> None:
        cat = mitre.catalogue()
        for tid in ("T1110", "T1110.001", "T1110.003", "T1059", "T1059.001", "T1059.003", "T1027", "T1053",
                    "T1053.003", "T1053.005", "T1547", "T1547.001", "T1078", "T1078.003", "T1105", "T1204.002"):
            self.assertIn(tid, cat.techniques)
        self.assertEqual(mitre.name("T1110.003"), "Brute Force: Password Spraying")
        self.assertEqual(mitre.tactics("T1078")[0], "defense-evasion")
        self.assertEqual(mitre.tactic_name("command-and-control"), "Command and Control")
        self.assertEqual(mitre.name("T9999"), "T9999")             # unknown → bare id, no error
        self.assertEqual(mitre.tags_for_rule_id("YARA_FOO"), [MitreTag("execution", "T1204.002", True)])


class ScoringTests(unittest.TestCase):
    def test_bands(self) -> None:
        for score, sev in ((100, "CRITICAL"), (90, "CRITICAL"), (89, "HIGH"), (70, "HIGH"), (69, "MEDIUM"),
                           (45, "MEDIUM"), (44, "LOW"), (0, "LOW")):
            self.assertEqual(band(score), sev, score)

    def test_base_scores_by_rule_severity(self) -> None:
        for sev, base in (("CRITICAL", 95), ("HIGH", 80), ("MEDIUM", 55), ("LOW", 30)):
            res = Scorer().score(make_alert(severity=sev))
            self.assertEqual((res.score, res.severity), (base, sev))

    def test_each_modifier(self) -> None:
        s = Scorer()
        self.assertEqual(s.score(make_alert(severity="MEDIUM", username="Administrator")).score, 65)
        self.assertEqual(s.score(make_alert(severity="MEDIUM", username="LAB\\root")).score, 65)
        self.assertEqual(s.score(make_alert(severity="MEDIUM", source_ip="8.8.8.8")).score, 65)
        self.assertEqual(s.score(make_alert(severity="MEDIUM", source_ip="192.168.1.5")).score, 55)
        self.assertEqual(s.score(make_alert(severity="MEDIUM", source_ip="203.0.113.5")).score, 55)  # TEST-NET
        crit = make_alert(severity="MEDIUM", evidence_json=json.dumps({"critical_keywords": ["IEX"]}))
        self.assertEqual(s.score(crit).score, 65)
        chain = Scorer(host_tactics=lambda host, since, exclude: {"execution", "persistence", "credential-access"})
        tagged = make_alert(severity="MEDIUM", mitre=[MitreTag("credential-access", "T1110", True)])
        res = chain.score(tagged)
        self.assertEqual(res.score, 70)                             # 55 + 15, credential-access itself excluded
        self.assertEqual(res.severity, "HIGH")                      # modifiers can raise the band
        one_other = Scorer(host_tactics=lambda *a: {"execution"})
        self.assertEqual(one_other.score(tagged).score, 55)         # needs 2+ other tactics

    def test_cap_rule_floor_and_breakdown(self) -> None:
        maxed = make_alert(severity="CRITICAL", username="admin", source_ip="8.8.8.8",
                           evidence_json=json.dumps({"critical_keywords": ["x"]}))
        res = Scorer().score(maxed)
        self.assertEqual(res.score, 100)
        low_level = make_alert(severity="HIGH", severity_score=10)  # e.g. informational Sigma level on a HIGH alert
        res = Scorer().score(low_level)
        self.assertEqual((res.score, res.severity), (BAND_FLOOR["HIGH"], "HIGH"))  # never below the rule severity
        a = make_alert(username="Administrator")
        Scorer().apply(a)
        self.assertEqual((a.severity, a.severity_score), ("CRITICAL", 90))
        self.assertEqual(breakdown_of(a)[-1], "= 90 (CRITICAL)")
        self.assertTrue(any("privileged target" in ln for ln in breakdown_of(a)))

    def test_weights_from_thresholds(self) -> None:
        s = Scorer({"public_source_ip": 30})
        self.assertEqual(s.score(make_alert(severity="MEDIUM", source_ip="8.8.8.8")).score, 85)

    def test_apply_escalation(self) -> None:
        a = make_alert(severity="HIGH")
        Scorer().apply(a)
        res = apply_escalation(a, "CRITICAL", "7 failed logins reached the critical threshold")
        self.assertEqual((res.score, res.severity), (90, "CRITICAL"))
        self.assertEqual(band(res.score), res.severity)
        self.assertIn("escalation: 7 failed logins reached the critical threshold → 90", res.lines)
        self.assertIsNone(apply_escalation(a, "MEDIUM", "down"))
        self.assertIsNone(apply_escalation(a, "HIGH", "same"))
        hi = make_alert(severity="HIGH", severity_score=85)
        self.assertEqual(apply_escalation(hi, "CRITICAL", "r").score, 90)
        with self.assertRaises(ValueError):
            apply_escalation(a, "SEVERE", "r")


if __name__ == "__main__":
    unittest.main()
