"""Phase 1 — ATT&CK detections end to end: fixtures → parsers → engine → controller → DB.

Every Phase 1 rule has a positive and a benign fixture (tests/fixtures/attacks/<rule_id>/).
Also covers the score↔severity invariant (escalation and across all stored alerts).
"""
from __future__ import annotations

import copy
import shutil
import tempfile
import unittest
from pathlib import Path

from PySide6.QtCore import QCoreApplication

from src.core.alert_controller import AlertIncidentController
from src.core.config_loader import DEFAULT_THRESHOLDS
from src.core.database import Database
from src.core.models import AlertFilter, LogEvent
from src.engines.detection_engine import DetectionCoordinator, DetectionEngine
from src.engines.scoring import Scorer, band, breakdown_of
from tests.attack_fixtures import all_rule_ids, load_events, load_fixture

_APP = QCoreApplication.instance() or QCoreApplication([])

EXPECTED_RULES = {
    "BRUTE_FORCE_01", "PASSWORD_SPRAY_01", "VALID_ACCOUNT_SEQ_01", "PRIV_LOGON_NEW_SRC_01", "ENCODED_PS_01",
    "SIGMA_PS_CRADLE_01", "SIGMA_OFFICE_SHELL_01", "SIGMA_SCHTASK_4698_01", "SIGMA_SCHTASKS_CREATE_01",
    "SIGMA_CRONTAB_01", "SIGMA_RUNKEY_REG_01", "SIGMA_RUNKEY_PS_01", "SIGMA_STARTUP_FILE_01", "TEMP_EXEC_01",
    "SIGMA_DOWNLOAD_CMD_01", "SIGMA_PS_DOWNLOAD_01",
}


def thresholds() -> dict:
    return copy.deepcopy(DEFAULT_THRESHOLDS)


class FixtureTests(unittest.TestCase):
    """Pure engine: alert / no alert, ATT&CK tags and severity band per fixture."""

    def test_every_phase1_rule_has_both_fixtures(self) -> None:
        ids = set(all_rule_ids())
        self.assertEqual(ids, EXPECTED_RULES)
        engine_ids = {r["rule_id"] for r in DetectionEngine(thresholds()).active_rules()}
        self.assertTrue(EXPECTED_RULES <= engine_ids, EXPECTED_RULES - engine_ids)

    def test_positive_and_benign_fixtures(self) -> None:
        for rule_id in sorted(EXPECTED_RULES):
            for kind in ("positive", "benign"):
                with self.subTest(rule=rule_id, fixture=kind):
                    fx = load_fixture(rule_id, kind)
                    events = load_events(fx)
                    self.assertEqual(len(events), len(fx["events"]), "every fixture event must parse")
                    out = DetectionEngine(thresholds()).evaluate(events)
                    mine = [p for p in out.alerts if p.alert.rule_id == rule_id]
                    exp = fx["expect"]
                    self.assertEqual(len(mine), exp["count"])
                    if kind == "benign":
                        # benign fixtures may legitimately contain *other* rules' triggers (sequence rule)
                        continue
                    alert = mine[0].alert
                    techs = {t.technique_id for t in alert.mitre}
                    self.assertEqual(techs, set(exp["techniques"]))
                    self.assertEqual(sum(t.primary for t in alert.mitre), 1, "exactly one primary tag")
                    res = Scorer().score(alert)
                    self.assertEqual(res.severity, exp["severity"])
                    self.assertEqual(band(res.score), res.severity)
                    self.assertNotIn("FR-", alert.summary)
                    self.assertTrue(mine[0].events, "alert must link its evidence events")

    def test_benign_fixtures_raise_nothing_except_known_preconditions(self) -> None:
        allowed = {"VALID_ACCOUNT_SEQ_01": {"BRUTE_FORCE_01"}}     # its benign case still contains a brute force
        for rule_id in sorted(EXPECTED_RULES):
            with self.subTest(rule=rule_id):
                out = DetectionEngine(thresholds()).evaluate(load_events(load_fixture(rule_id, "benign")))
                self.assertEqual({p.alert.rule_id for p in out.alerts} - allowed.get(rule_id, set()), set())


class PipelineScoringTests(unittest.TestCase):
    """Controller + DB: tags and scores are persisted; escalation keeps score and severity in sync."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cerberus_mitre_"))
        self.db = Database(self.tmp / "t.db")
        self.db.migrate()
        self.ctrl = AlertIncidentController(self.db)
        self.coord = DetectionCoordinator(DetectionEngine(thresholds()), self.db, self.ctrl)

    def tearDown(self) -> None:
        self.db.close_all()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_batch(self, events: list[LogEvent]) -> None:
        out = self.coord.before_insert(events)
        self.db.insert_logs(events)
        self.coord.after_insert(out)

    def assert_invariant(self) -> None:
        alerts = self.db.query_alerts(AlertFilter(limit=10_000))
        self.assertTrue(alerts)
        for a in alerts:
            with self.subTest(alert=a.id, rule=a.rule_id):
                self.assertIsNotNone(a.severity_score)
                self.assertEqual(band(a.severity_score), a.severity)

    def test_brute_force_escalation_keeps_score_in_sync(self) -> None:
        fx = load_fixture("BRUTE_FORCE_01", "positive")
        events = load_events(fx)
        self.run_batch(events)                                   # 5 failures → HIGH 80
        (a,) = self.db.query_alerts(AlertFilter())
        self.assertEqual((a.severity, a.severity_score), ("HIGH", 80))
        self.assertEqual([t.technique_id for t in a.mitre], ["T1110.001"])
        more = load_events({"events": [dict(e, t=e["t"] + 21) for e in fx["events"][:2]]})
        for i, ev in enumerate(more):                             # distinct records, same attack key
            ev.summary += f" #{i}"
        self.run_batch(more)                                     # 7 failures → CRITICAL via apply_escalation
        a = self.db.get_alert(a.id)
        self.assertEqual(a.severity, "CRITICAL")
        self.assertEqual(a.severity_score, 90)
        self.assertEqual(band(a.severity_score), a.severity)
        lines = breakdown_of(a)
        self.assertTrue(any(ln.startswith("escalation:") and "critical threshold" in ln for ln in lines), lines)
        self.assertEqual(lines[-1], "= 90 (CRITICAL)")
        self.assertEqual(len(self.db.linked_log_ids(a.id)), 7)

    def test_escalation_never_lowers(self) -> None:
        self.run_batch(load_events(load_fixture("BRUTE_FORCE_01", "positive")))
        (a,) = self.db.query_alerts(AlertFilter())
        self.assertFalse(self.ctrl.escalate_alert(a.id, "MEDIUM", None, "downgrade attempt"))
        self.assertFalse(self.ctrl.escalate_alert(a.id, "HIGH", None, "same level"))
        self.assertEqual(self.db.get_alert(a.id).severity_score, 80)

    def test_invariant_across_all_alerts_after_full_detection_suite(self) -> None:
        for rule_id in sorted(EXPECTED_RULES):
            for kind in ("positive", "benign"):
                self.run_batch(load_events(load_fixture(rule_id, kind)))
        alerts = self.db.query_alerts(AlertFilter(limit=10_000))
        fired = {a.rule_id for a in alerts}
        self.assertTrue(EXPECTED_RULES <= fired, EXPECTED_RULES - fired)
        self.assert_invariant()
        for a in alerts:
            self.assertTrue(a.mitre, f"{a.rule_id} alert has no ATT&CK tag")
            self.assertTrue(breakdown_of(a), f"{a.rule_id} alert has no score breakdown")

    def test_attack_chain_modifier_from_stored_alerts(self) -> None:
        # Execution + persistence alerts on the same host, then a third tactic → +15 attack chain.
        for rule_id in ("SIGMA_OFFICE_SHELL_01", "SIGMA_RUNKEY_REG_01"):
            self.run_batch(load_events(load_fixture(rule_id, "positive")))
        self.run_batch(load_events(load_fixture("SIGMA_DOWNLOAD_CMD_01", "positive")))
        dl = next(a for a in self.db.query_alerts(AlertFilter()) if a.rule_id == "SIGMA_DOWNLOAD_CMD_01")
        self.assertEqual(dl.severity_score, 95)                  # high 80 + chain 15
        self.assertEqual(dl.severity, "CRITICAL")
        self.assertTrue(any("attack chain" in ln for ln in breakdown_of(dl)))
        self.assert_invariant()


if __name__ == "__main__":
    unittest.main()
