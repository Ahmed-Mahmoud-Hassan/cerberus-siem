"""Alert severity scoring (0–100) and the score↔severity invariant.

``severity_score`` = base (the rule's level) + context modifiers, capped at 100. The
severity is the score's band, but never lower than the rule's own severity:

    ≥ 90 CRITICAL · ≥ 70 HIGH · ≥ 45 MEDIUM · otherwise LOW

Invariant: ``band(alert.severity_score) == alert.severity`` for every alert. Initial
scores come from :func:`score_alert`; every later severity change goes through
:func:`apply_escalation`, and the database writes severity, score and breakdown in one
UPDATE (``Database.update_alert_escalation``). Escalation only goes up.

Pure Python, Qt-free; the only I/O is the optional ``host_tactics`` lookup callable.
"""
from __future__ import annotations

import ipaddress
import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from src.core.models import SEVERITY_RANK, SecurityAlert

LEVEL_BASE: dict[str, int] = {"critical": 95, "high": 80, "medium": 55, "low": 30, "informational": 10}
SEVERITY_BASE: dict[str, int] = {"CRITICAL": 95, "HIGH": 80, "MEDIUM": 55, "LOW": 30}
BAND_FLOOR: dict[str, int] = {"CRITICAL": 90, "HIGH": 70, "MEDIUM": 45, "LOW": 0}
BREAKDOWN_KEY = "score_breakdown"

DEFAULT_WEIGHTS: dict[str, Any] = {
    "privileged_target": 10, "public_source_ip": 10, "attack_chain": 15, "critical_keyword": 10,
    "chain_window_seconds": 3600,
    "privileged_users": ["administrator", "admin", "root", "domain admins", "enterprise admins"],
}


def band(score: int | None) -> str:
    s = int(score or 0)
    if s >= 90:
        return "CRITICAL"
    if s >= 70:
        return "HIGH"
    if s >= 45:
        return "MEDIUM"
    return "LOW"


def _max_severity(a: str, b: str) -> str:
    return a if SEVERITY_RANK.get(a, 0) >= SEVERITY_RANK.get(b, 0) else b


def is_public_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        return ipaddress.ip_address(value.strip().strip("[]")).is_global
    except ValueError:
        return False


def load_evidence(evidence_json: str | None) -> dict[str, Any]:
    try:
        ev = json.loads(evidence_json or "{}")
    except (TypeError, ValueError):
        return {"evidence": evidence_json}
    return ev if isinstance(ev, dict) else {"evidence": ev}


def breakdown_of(alert: SecurityAlert) -> list[str]:
    bd = load_evidence(alert.evidence_json).get(BREAKDOWN_KEY)
    if isinstance(bd, dict) and isinstance(bd.get("lines"), list):
        return [str(x) for x in bd["lines"]]
    return []


@dataclass(slots=True)
class ScoreResult:
    score: int
    severity: str
    lines: list[str] = field(default_factory=list)

    def evidence_with_breakdown(self, evidence_json: str | None) -> str:
        ev = load_evidence(evidence_json)
        ev[BREAKDOWN_KEY] = {"score": self.score, "severity": self.severity, "lines": list(self.lines)}
        return json.dumps(ev, indent=2, ensure_ascii=False, default=str)


class Scorer:
    """Computes initial scores. ``host_tactics(host, since, exclude_id)`` → set of tactics."""

    def __init__(self, weights: dict[str, Any] | None = None,
                 host_tactics: Callable[[str | None, float, int | None], set[str]] | None = None) -> None:
        self.weights: dict[str, Any] = dict(DEFAULT_WEIGHTS)
        self.configure(weights or {})
        self.host_tactics = host_tactics

    def configure(self, weights: dict[str, Any]) -> None:
        merged = dict(DEFAULT_WEIGHTS)
        merged.update({k: v for k, v in (weights or {}).items() if k in DEFAULT_WEIGHTS})
        merged["privileged_users"] = {str(u).lower() for u in merged.get("privileged_users", [])}
        self.weights = merged

    def score(self, alert: SecurityAlert, now: float | None = None) -> ScoreResult:
        """Score a not-yet-persisted alert. ``alert.severity_score``, when the rule set it, is the base
        (e.g. a Sigma ``informational`` rule = 10); otherwise the base comes from the rule's severity."""
        w = self.weights
        rule_sev = alert.severity if alert.severity in SEVERITY_BASE else "LOW"
        if alert.severity_score is not None:
            base = int(alert.severity_score)
            lines = [f"base: rule level → {base}"]
        else:
            base = SEVERITY_BASE[rule_sev]
            lines = [f"base: {rule_sev.lower()} rule → {base}"]
        total = base
        user = (alert.username or "").strip().lower()
        if user and (user in w["privileged_users"] or user.split("\\")[-1] in w["privileged_users"]):
            total += int(w["privileged_target"])
            lines.append(f"+{w['privileged_target']} privileged target account ({alert.username})")
        if is_public_ip(alert.source_ip):
            total += int(w["public_source_ip"])
            lines.append(f"+{w['public_source_ip']} public source IP ({alert.source_ip})")
        evidence = load_evidence(alert.evidence_json)
        if evidence.get("critical_keywords"):
            total += int(w["critical_keyword"])
            lines.append(f"+{w['critical_keyword']} critical keyword(s): "
                         + ", ".join(map(str, evidence["critical_keywords"])))
        if self.host_tactics is not None and alert.host and alert.mitre:
            mine = {t.tactic for t in alert.mitre}
            try:
                if alert.origin == "import":      # historical timeline: the window ends at the alert itself
                    at = alert.created_at or time.time()
                    others = self.host_tactics(alert.host, at - int(w["chain_window_seconds"]), alert.id,
                                               historical=True, until=at) - mine
                else:
                    since = (now or time.time()) - int(w["chain_window_seconds"])
                    others = self.host_tactics(alert.host, since, alert.id) - mine
            except Exception:  # scoring must never block alert creation
                others = set()
            if len(others) >= 2:
                total += int(w["attack_chain"])
                lines.append(f"+{w['attack_chain']} attack chain: {alert.host} already has alerts in "
                             f"{len(others)} other tactics ({', '.join(sorted(others))})")
        total = max(0, min(100, total))
        severity = _max_severity(band(total), rule_sev)
        if total < BAND_FLOOR[severity]:          # rule severity wins over a low score: keep the invariant
            lines.append(f"raised to the {severity} floor ({BAND_FLOOR[severity]}) by the rule's own severity")
            total = BAND_FLOOR[severity]
        lines.append(f"= {total} ({severity})")
        return ScoreResult(total, severity, lines)

    def apply(self, alert: SecurityAlert, now: float | None = None) -> ScoreResult:
        """Score in place: sets severity, severity_score and the breakdown in evidence_json."""
        res = self.score(alert, now)
        alert.severity = res.severity
        alert.severity_score = res.score
        alert.evidence_json = res.evidence_with_breakdown(alert.evidence_json)
        return res


def apply_escalation(alert: SecurityAlert, new_severity: str, reason: str) -> ScoreResult | None:
    """The single path for raising an existing alert's severity.

    Returns the new (score, severity, breakdown) or ``None`` when ``new_severity`` is not
    higher than the current one (escalation only goes up). The score is raised to at least
    the new band's floor and never decreases. Does not mutate ``alert``; persist the result
    with ``Database.update_alert_escalation``.
    """
    if new_severity not in BAND_FLOOR:
        raise ValueError(f"Invalid severity {new_severity!r}")
    current = alert.severity if alert.severity in BAND_FLOOR else "LOW"
    if SEVERITY_RANK.get(new_severity, 0) <= SEVERITY_RANK.get(current, 0):
        return None
    old_score = int(alert.severity_score if alert.severity_score is not None else SEVERITY_BASE[current])
    score = max(old_score, BAND_FLOOR[new_severity])
    if band(score) != new_severity:   # old score already above this band (should not happen) → clamp up
        score = max(score, BAND_FLOOR[new_severity])
        new_severity = band(score)
    lines = breakdown_of(alert) or [f"base: {current.lower()} → {old_score}"]
    lines = [ln for ln in lines if not ln.startswith("= ")]
    lines.append(f"escalation: {reason} → {score}")
    lines.append(f"= {score} ({new_severity})")
    return ScoreResult(score, new_severity, lines)
