"""Phase 4 — ATT&CK alert filters, incident grouping, AI triage (with a fake Ollama server and the
rule-based fallback), the coverage matrix and the Log Explorer column setting."""
from __future__ import annotations

import csv
import json
import shutil
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from PySide6.QtCore import QCoreApplication

import src.core.database as dbmod
from src.core import mitre
from src.core.alert_controller import AlertIncidentController
from src.core.database import Database
from src.core.event_bus import bus
from src.core.models import AlertFilter, LogEvent, MitreTag, SecurityAlert
from src.core.report_exporter import case_payload, export_alerts, export_case
from src.engines import coverage, slm_triage as st

_APP = QCoreApplication.instance() or QCoreApplication([])


def tag(tid: str, tactic: str, primary: bool = True) -> MitreTag:
    return MitreTag(tactic=tactic, technique_id=tid, primary=primary)


def alert(severity: str = "HIGH", score: int | None = 60, tags: list[MitreTag] | None = None,
          rule_id: str = "BRUTE_FORCE_01", created_at: float = 0.0, **kw) -> SecurityAlert:
    base = dict(severity=severity, category="Brute-Force Login", rule_id=rule_id, rule_ref="FR-05",
                title="Password Brute-Force Attempt Detected", summary="5 failed logins", source="Windows",
                host="LAB-PC-04", source_ip="10.0.0.14", username="j.doe", severity_score=score,
                created_at=created_at, mitre=tags if tags is not None else [tag("T1110.001", "credential-access")])
    base.update(kw)
    return SecurityAlert(**base)


class DbCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cerberus_p4_"))
        self.db = Database(self.tmp / "siem_logs.db")
        self.db.migrate(backup=False)

    def tearDown(self) -> None:
        self.db.close_all()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def add(self, *args, **kw) -> int:
        return self.db.insert_alert(alert(*args, **kw))


# ---------------------------------------------------------------------------------- filters
class MitreFilterTests(DbCase):
    def setUp(self) -> None:
        super().setUp()
        self.guess = self.add(tags=[tag("T1110.001", "credential-access")])
        self.spray = self.add(tags=[tag("T1110.003", "credential-access")])
        self.parent = self.add(tags=[tag("T1110", "credential-access")])
        self.ps = self.add(rule_id="ENCODED_PS_01", tags=[tag("T1059.001", "execution"),
                                                          tag("T1027", "defense-evasion", False)])
        self.none = self.add(tags=[])

    def ids(self, **kw) -> set[int]:
        return {a.id for a in self.db.query_alerts(AlertFilter(status=None, **kw))}

    def test_tactic_filter(self) -> None:
        self.assertEqual(self.ids(tactic="credential-access"), {self.guess, self.spray, self.parent})
        self.assertEqual(self.ids(tactic="defense-evasion"), {self.ps})

    def test_parent_technique_matches_sub_techniques(self) -> None:
        self.assertEqual(self.ids(technique="T1110"), {self.guess, self.spray, self.parent})
        self.assertEqual(self.ids(technique="T1110.003"), {self.spray})

    def test_tactic_and_technique_must_match_the_same_tag(self) -> None:
        self.assertEqual(self.ids(tactic="execution", technique="T1059"), {self.ps})
        self.assertEqual(self.ids(tactic="execution", technique="T1027"), set())   # T1027 is defense evasion

    def test_like_wildcards_in_input_are_not_patterns(self) -> None:
        self.assertEqual(self.ids(technique="T%"), set())
        self.assertEqual(self.ids(technique="' OR 1=1 --"), set())

    def test_mitre_in_use_and_coverage_counts(self) -> None:
        in_use = {(t, tid): n for t, tid, n in self.db.mitre_in_use()}
        self.assertEqual(in_use[("credential-access", "T1110.001")], 1)
        counts = self.db.coverage_counts()
        self.assertEqual(counts[("credential-access", "T1110")], 3)       # parent rolls up its subs
        self.assertEqual(counts[("credential-access", "T1110.003")], 1)
        self.assertEqual(counts[("defense-evasion", "T1027")], 1)
        self.assertEqual(self.db.tagged_alert_count(), 4)


# ---------------------------------------------------------------------------------- migration
class MigrationV5Tests(unittest.TestCase):
    def test_upgrade_from_v4_keeps_alerts_and_backs_up(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="cerberus_v5_"))
        saved = dbmod.MIGRATIONS[:]
        try:
            db = Database(tmp / "siem_logs.db")
            dbmod.MIGRATIONS[:] = saved[:4]
            self.assertEqual(db.migrate(backup=False), 4)
            aid = db.insert_alert(alert())
            dbmod.MIGRATIONS[:] = saved
            self.assertEqual(db.migrate(), 5)
            self.assertTrue((tmp / "siem_logs.db.v4.bak").exists())
            self.assertIsNotNone(db.get_alert(aid))
            cols = {r[1] for r in db._conn().execute("PRAGMA table_info(incident_alerts)")}
            self.assertEqual(cols, {"incident_id", "alert_id", "linked_at", "linked_by"})
            db.close_all()
        finally:
            dbmod.MIGRATIONS[:] = saved
            shutil.rmtree(tmp, ignore_errors=True)

    def test_constraints(self) -> None:
        import sqlite3
        tmp = Path(tempfile.mkdtemp(prefix="cerberus_v5c_"))
        try:
            db = Database(tmp / "x.db")
            db.migrate(backup=False)
            a, b = db.insert_alert(alert()), db.insert_alert(alert())
            conn = db._conn()
            with self.assertRaises(sqlite3.IntegrityError):              # an alert can't be its own case
                conn.execute("INSERT INTO incident_alerts VALUES (?, ?, 0, NULL)", (a, a))
            conn.execute("INSERT INTO incident_alerts VALUES (?, ?, 0, NULL)", (a, b))
            with self.assertRaises(sqlite3.IntegrityError):              # one case per alert
                conn.execute("INSERT INTO incident_alerts VALUES (?, ?, 0, NULL)", (a, b))
            db.close_all()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------------- grouping
class GroupingTests(DbCase):
    def setUp(self) -> None:
        super().setUp()
        self.ctl = AlertIncidentController(self.db)
        self.changed: list[int] = []
        self._fn = lambda cid: self.changed.append(cid)
        bus().incident_changed.connect(self._fn)

    def tearDown(self) -> None:
        bus().incident_changed.disconnect(self._fn)
        super().tearDown()

    def test_default_primary_is_highest_score(self) -> None:
        low = self.add("LOW", 20, created_at=100)
        crit = self.add("CRITICAL", 95, created_at=300)
        high = self.add("HIGH", 70, created_at=200)
        cid = self.ctl.group_alerts([low, crit, high])
        self.assertEqual(cid, crit)
        self.assertEqual(sorted(self.db.case_member_ids(cid)), sorted([low, high]))
        self.assertEqual([a.id for a in self.db.case_alerts(cid)][0], crit)
        self.assertEqual(self.db.get_alert(low).incident_id, crit)
        self.assertEqual(self.db.get_alert(crit).linked_count, 2)
        self.assertEqual(self.changed, [crit])
        self.assertEqual(len([e for e in self.db.list_audit(50) if e.action == "INCIDENT_GROUP"]), 1)

    def test_case_takes_most_active_status_and_status_propagates(self) -> None:
        a, b = self.add(score=90), self.add(score=10)
        self.ctl.set_status(b, "In Progress")
        cid = self.ctl.group_alerts([a, b])
        self.assertEqual({self.db.get_alert(x).status for x in (a, b)}, {"In Progress"})
        self.ctl.set_status(cid, "Resolved")
        self.assertEqual({self.db.get_alert(x).status for x in (a, b)}, {"Resolved"})
        notes = [n.body for n in self.db.list_notes(b)]
        self.assertTrue(any(f"case #{cid}" in n for n in notes))

    def test_status_change_on_a_member_applies_to_the_case(self) -> None:
        a, b, c = self.add(score=90), self.add(score=50), self.add(score=10)
        cid = self.ctl.group_alerts([a, b, c])
        self.ctl.set_status(c, "In Progress")
        self.assertEqual({self.db.get_alert(x).status for x in (cid, b, c)}, {"In Progress"})

    def test_attach_to_existing_and_merge_cases(self) -> None:
        a, b, c, d = (self.add(score=s) for s in (90, 80, 70, 60))
        case1 = self.ctl.group_alerts([a, b])
        case2 = self.ctl.group_alerts([c, d])
        self.assertEqual((case1, case2), (a, c))
        self.ctl.group_alerts([c], case_id=case1)          # attaching a case moves its members too
        self.assertEqual(sorted(self.db.case_member_ids(case1)), sorted([b, c, d]))
        self.assertEqual(self.db.case_member_ids(case2), [])
        self.assertEqual(self.db.case_id_of(d), case1)
        # attaching via a member id resolves to its case
        e = self.add(score=5)
        self.ctl.group_alerts([e], case_id=d)
        self.assertEqual(self.db.case_id_of(e), case1)

    def test_refusals(self) -> None:
        a, b = self.add(), self.add()
        with self.assertRaises(ValueError):
            self.ctl.group_alerts([a])                                     # one alert, no target
        with self.assertRaises(LookupError):
            self.ctl.group_alerts([a, 999_999])
        self.ctl.set_status(b, "Resolved")
        with self.assertRaises(ValueError):
            self.ctl.group_alerts([a], case_id=b)                          # resolved target
        cid = self.ctl.group_alerts([a, b])
        with self.assertRaises(ValueError):
            self.ctl.group_alerts([cid], case_id=cid)                      # already in the case

    def test_unlink_and_delete_primary(self) -> None:
        a, b, c = self.add(score=90), self.add(score=50), self.add(score=10)
        cid = self.ctl.group_alerts([a, b, c])
        self.assertEqual(self.ctl.unlink_alert(b), cid)
        self.assertEqual(self.db.case_id_of(b), b)
        with self.assertRaises(ValueError):
            self.ctl.unlink_alert(b)
        self.db.delete_alert(cid)                          # members become standalone alerts
        self.assertIsNotNone(self.db.get_alert(c))
        self.assertEqual(self.db.case_id_of(c), c)
        self.assertEqual(self.db._conn().execute("SELECT count(*) FROM incident_alerts").fetchone()[0], 0)

    def test_open_cases_excludes_resolved_and_members(self) -> None:
        a, b, c = self.add(score=90), self.add(score=50), self.add(score=10)
        self.ctl.group_alerts([a, b])
        self.ctl.set_status(c, "Resolved")
        self.assertEqual([x.id for x in self.db.open_cases()], [a])

    def test_grouping_is_audited(self) -> None:
        a, b = self.add(score=90), self.add(score=50)
        self.ctl.group_alerts([a, b], actor="tester")
        self.ctl.unlink_alert(b, actor="tester")
        actions = [r[0] for r in self.db._conn().execute("SELECT action FROM audit_log ORDER BY id")]
        self.assertIn("INCIDENT_GROUP", actions)
        self.assertIn("INCIDENT_UNLINK", actions)


# ---------------------------------------------------------------------------------- exports
class ExportTests(DbCase):
    def test_csv_has_mitre_fields(self) -> None:
        a = self.db.get_alert(self.add(tags=[tag("T1110.001", "credential-access"),
                                             tag("T1078", "initial-access", False)]))
        out = export_alerts([a], "all", self.tmp / "a.csv", "csv")
        with open(out, encoding="utf-8-sig", newline="") as fh:
            row = next(csv.DictReader(fh))
        self.assertIn("T1110.001", row["mitre_primary"])
        self.assertIn("credential-access", row["mitre_tactics"].lower().replace(" ", "-"))
        self.assertEqual(row["origin"], "live")

    def test_case_exports_list_linked_alerts(self) -> None:
        ctl = AlertIncidentController(self.db)
        a, b = self.add(score=90), self.add(score=20, title="Second alert")
        cid = ctl.group_alerts([a, b])
        case = self.db.get_alert(cid)
        linked = [x for x in self.db.case_alerts(cid) if x.id != cid]
        payload = case_payload(case, [], [], None, linked=linked)
        self.assertEqual([x["id"] for x in payload["linked_alerts"]], [b])
        pdf = export_case(case, [], [], None, self.tmp / "case.pdf", "pdf", linked=linked)
        self.assertGreater(Path(pdf).stat().st_size, 1000)
        js = json.loads(Path(export_case(case, [], [], None, self.tmp / "case.json", "json",
                                         linked=linked)).read_text(encoding="utf-8"))
        self.assertEqual(js["linked_alerts"][0]["title"], "Second alert")

    def test_alerts_pdf_with_mitre_renders(self) -> None:
        alerts = [self.db.get_alert(self.add()), self.db.get_alert(self.add(tags=[]))]
        out = export_alerts(alerts, "Tactic: Credential Access", self.tmp / "a.pdf", "pdf")
        self.assertGreater(Path(out).stat().st_size, 1000)


# ---------------------------------------------------------------------------------- AI triage
class _FakeOllama(BaseHTTPRequestHandler):
    reply: dict = {}
    status = 200
    tags = {"models": [{"name": "llama3.2:3b"}]}
    prompts: list[dict] = []

    def log_message(self, *a) -> None:  # quiet
        pass

    def _send(self, code: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        self._send(200, type(self).tags) if self.path == "/api/tags" else self._send(404, {"error": "no"})

    def do_POST(self) -> None:
        n = int(self.headers.get("Content-Length") or 0)
        type(self).prompts.append(json.loads(self.rfile.read(n)))
        self._send(type(self).status, type(self).reply)


class TriageTests(DbCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeOllama)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        super().setUp()
        _FakeOllama.status, _FakeOllama.prompts = 200, []
        _FakeOllama.reply = {"response": json.dumps({
            "summary": "Brute force against j.doe.", "likely_impact": "Account takeover.",
            "recommended_remediation": ["1. Lock the account", "- Block 10.0.0.14"]})}
        _FakeOllama.tags = {"models": [{"name": "llama3.2:3b"}]}
        self.aid = self.add(evidence_json=json.dumps({"attempts": 5}))
        self.cfg = st.TriageConfig(endpoint=f"http://127.0.0.1:{self.port}/api/generate", timeout_s=5)

    def test_model_success(self) -> None:
        res = st.triage(self.db, self.aid, self.cfg)
        self.assertEqual(res.source, st.SOURCE_SLM)
        self.assertEqual(res.summary, "Brute force against j.doe.")
        self.assertEqual(res.remediation, ["Lock the account", "Block 10.0.0.14"])
        body = _FakeOllama.prompts[-1]
        self.assertEqual((body["model"], body["stream"], body["format"]), ("llama3.2:3b", False, "json"))
        self.assertIn("BRUTE_FORCE_01", body["prompt"])
        note = res.as_note()
        self.assertIn("Local SLM (llama3.2:3b)", note)
        self.assertIn("1. Lock the account", note)

    def test_fallback_when_disabled(self) -> None:
        self.cfg.enabled = False
        res = st.triage(self.db, self.aid, self.cfg)
        self.assertEqual(res.source, st.SOURCE_FALLBACK)
        self.assertIn("turned off", res.reason)
        self.assertTrue(res.remediation)
        self.assertEqual(_FakeOllama.prompts, [])

    def test_fallback_on_bad_reply_and_http_error(self) -> None:
        _FakeOllama.reply = {"response": "not json at all"}
        res = st.triage(self.db, self.aid, self.cfg)
        self.assertEqual(res.source, st.SOURCE_FALLBACK)
        _FakeOllama.status, _FakeOllama.reply = 404, {"error": "model not found"}
        res = st.triage(self.db, self.aid, self.cfg)
        self.assertEqual(res.source, st.SOURCE_FALLBACK)
        self.assertIn("HTTP 404", res.reason)

    def test_fallback_when_unreachable(self) -> None:
        import socket
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()                                  # nothing listens there now
        cfg = st.TriageConfig(endpoint=f"http://127.0.0.1:{port}/api/generate", timeout_s=5)
        res = st.triage(self.db, self.aid, cfg)
        self.assertEqual(res.source, st.SOURCE_FALLBACK)
        self.assertIn("no model server answered", res.reason)
        self.assertNotIn("WinError", res.reason)
        self.assertFalse(st.test_connection(cfg)["ok"])

    def test_remote_endpoint_needs_opt_in_and_is_audited(self) -> None:
        cfg = st.TriageConfig(endpoint="http://10.1.2.3:11434/api/generate", timeout_s=5)
        res = st.triage(self.db, self.aid, cfg)
        self.assertEqual(res.source, st.SOURCE_FALLBACK)
        self.assertIn("not on this machine", res.reason)
        self.assertFalse(st.test_connection(cfg)["ok"])
        self.assertFalse(st.is_local(cfg.endpoint))
        self.assertTrue(st.is_local("http://localhost:1/x") and st.is_local("http://[::1]:1/x"))
        # opted in: the call is attempted (it fails here) and the transfer is audited
        orig = st.ask_model
        st.ask_model = lambda c, p: json.dumps({"summary": "A summary from the remote model.", "likely_impact": "i",
                                                "recommended_remediation": ["r"]})
        try:
            cfg.allow_remote = True
            res = st.triage(self.db, self.aid, cfg, actor="tester")
        finally:
            st.ask_model = orig
        self.assertEqual(res.source, st.SOURCE_REMOTE)
        actions = [r[0] for r in self.db._conn().execute("SELECT action FROM audit_log")]
        self.assertIn("AI_TRIAGE_REMOTE", actions)

    def test_test_connection(self) -> None:
        self.assertTrue(st.test_connection(self.cfg)["ok"])
        _FakeOllama.tags = {"models": [{"name": "mistral:7b"}]}
        r = st.test_connection(self.cfg)
        self.assertFalse(r["ok"])
        self.assertIn("ollama pull", r["message"])

    def test_case_triage_covers_linked_alerts(self) -> None:
        other = self.add(rule_id="ENCODED_PS_01", score=10, host="LAB-PC-09",
                         tags=[tag("T1059.001", "execution")])
        AlertIncidentController(self.db).group_alerts([self.aid, other])
        st.triage(self.db, other, self.cfg)
        prompt = _FakeOllama.prompts[-1]["prompt"]
        self.assertIn("ENCODED_PS_01", prompt)
        self.assertIn("BRUTE_FORCE_01", prompt)
        res = st.rule_based(st.collect_case(self.db, other))
        self.assertIn("2 alert", res.summary)

    def test_prompt_caps(self) -> None:
        ids = self.db.insert_logs([LogEvent(ts=time.time() + i, severity="WARNING", os_source="Windows",
                                            category="Auth Failure", summary=f"fail {i}", raw="x" * 5000,
                                            channel="Security", event_id="4625", host="h")
                                   for i in range(60)])
        self.db.link_logs(self.aid, ids)
        case = st.collect_case(self.db, self.aid)
        self.assertEqual(len(case["events"]), 60)
        prompt = st.build_prompt(case)
        self.assertLessEqual(len(prompt), st.MAX_PROMPT_CHARS)
        self.assertNotIn("x" * (st.MAX_RAW_CHARS + 1), prompt)

    def test_parse_reply_variants(self) -> None:
        s, i, r = st.parse_reply('```json\n{"Summary": "Brute force on one account", "impact": "b", '
                                  '"remediation": "1. x\\n2. y"}\n```')
        self.assertEqual((s, i, r), ("Brute force on one account", "b", ["x", "y"]))
        with self.assertRaises(ValueError):                    # a too-short summary is unusable
            st.parse_reply('{"summary": "a", "impact": "b", "remediation": ["x"]}')
        with self.assertRaises(ValueError):
            st.parse_reply("{}")
        with self.assertRaises(ValueError):
            st.parse_reply("[1, 2]")

    def test_config_roundtrip_and_validation(self) -> None:
        cfg = st.TriageConfig(model="phi3:mini", timeout_s=30)
        st.save_config(self.db, cfg, actor="tester")
        self.assertEqual(st.load_config(self.db).model, "phi3:mini")
        with self.assertRaises(ValueError):
            st.save_config(self.db, st.TriageConfig(endpoint="ftp://x/y"))
        with self.assertRaises(ValueError):
            st.save_config(self.db, st.TriageConfig(model=""))
        self.assertEqual(st.TriageConfig.from_json('{"timeout_s": 99999}').timeout_s, 600)
        self.assertEqual(st.TriageConfig.from_json("garbage").model, st.DEFAULT_MODEL)

    def test_rule_based_for_each_builtin_rule(self) -> None:
        for rid in ("BRUTE_FORCE_01", "PASSWORD_SPRAY_01", "VALID_ACCOUNT_SEQ_01", "PRIV_LOGON_NEW_SRC_01",
                    "ENCODED_PS_01", "TEMP_EXEC_01", "SOMETHING_ELSE"):
            aid = self.add(rule_id=rid)
            res = st.rule_based(st.collect_case(self.db, aid))
            self.assertTrue(res.summary and res.impact and res.remediation, rid)
            self.assertEqual(res.source, st.SOURCE_FALLBACK)


# ---------------------------------------------------------------------------------- coverage
class CoverageTests(unittest.TestCase):
    def rule(self, rid: str, state: str, tid: str, tactic: str, requires: list[str] | None = None) -> dict:
        return {"rule_id": rid, "key": rid, "kind": "sigma", "state": state, "requires": requires or [],
                "mitre": [{"technique_id": tid, "tactic": tactic, "primary": True}]}

    def test_states_rollup_and_alert_counts(self) -> None:
        rules = [self.rule("A", "Active", "T1059.001", "execution"),
                 self.rule("B", "Blind", "T1110.003", "credential-access", ["security_log"]),
                 self.rule("C", "Disabled", "T1105", "command-and-control"),
                 {"key": "file:x", "kind": "file", "state": "Invalid", "mitre": []}]
        m = coverage.build_matrix(rules, {("credential-access", "T1110"): 7}, {"security_log": False})
        tiles = {(t.tactic, t.technique_id): t for ts in m.tiles.values() for t in ts}
        self.assertEqual(tiles[("execution", "T1059.001")].state, "active")
        self.assertEqual(tiles[("execution", "T1059")].state, "active")             # parent rolls up
        self.assertEqual(tiles[("credential-access", "T1110.003")].state, "blind")
        self.assertIn("Security log", tiles[("credential-access", "T1110.003")].needs)
        self.assertEqual(tiles[("command-and-control", "T1105")].state, "disabled")
        self.assertEqual(tiles[("credential-access", "T1110")].alerts, 7)
        self.assertEqual(tiles[("credential-access", "T1110.001")].state, "none")   # catalogue, no rule
        # every catalogue technique appears under each of its tactics
        for tid, tech in mitre.catalogue().techniques.items():
            for tac in tech.tactics:
                self.assertIn((tac, tid), tiles)
        # tactics keep catalogue order; a sub-technique follows its parent
        order = [t for t, _ in m.tactics]
        self.assertEqual(order, [t for t in mitre.catalogue().tactics if t in order])
        cred = [t.technique_id for t in m.tiles["credential-access"]]
        self.assertLess(cred.index("T1110"), cred.index("T1110.001"))
        self.assertEqual(sum(m.counts().values()), len(tiles))

    def test_unknown_technique_from_sigma_gets_a_tile(self) -> None:
        m = coverage.build_matrix([self.rule("X", "Active", "T1595.002", "reconnaissance")], {}, {})
        self.assertIn("reconnaissance", m.tiles)
        ids = [t.technique_id for t in m.tiles["reconnaissance"]]
        self.assertEqual(ids, ["T1595", "T1595.002"])

    def test_telemetry_rows(self) -> None:
        rows = coverage.telemetry_rows({"security_log": False, "file_monitor": True},
                                       {"Security log": 3})
        by = {r["flag"]: r for r in rows}
        self.assertEqual(by["file_monitor"]["state"], "active")
        if "security_log" in by:                             # Windows-only source
            self.assertEqual(by["security_log"]["state"], "idle")
            self.assertTrue(by["security_log"]["hint"])
            self.assertEqual(by["security_log"]["blind_rules"], 3)
        self.assertEqual(coverage.blind_needs([self.rule("B", "Blind", "T1110", "credential-access",
                                                         ["security_log"])], {}), {"Security log": 1})


if __name__ == "__main__":
    unittest.main()
