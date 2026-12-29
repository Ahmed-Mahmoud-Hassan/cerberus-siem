"""Real-time detection rules (plan §7.1, FR-05/06/07, US-REL-01, ASR-03).

``DetectionEngine.evaluate(events)`` runs inside the pipeline consumer *before* a batch
is written: it stamps ``rule_match`` on triggering events (so they are stored annotated)
and returns the alerts / escalations / evidence links / auto-scan requests to apply once
the rows have ids. ``DetectionCoordinator`` performs that second phase.

The engine is pure Python and Qt-free; all windows are event-time based, so replaying
the same events always yields the same alerts (deterministic, unit-testable).
"""
from __future__ import annotations

import base64
import binascii
import fnmatch
import hashlib
import json
import logging
import os
import re
import threading
import time
from abc import ABC, abstractmethod
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.core import paths
from src.core.models import SEVERITY_RANK, LogEvent, MitreTag, SecurityAlert
from src.engines import sigma_rules as sigma
from src.engines.scoring import LEVEL_BASE

log = logging.getLogger(__name__)

_LOG_SEV_RANK = {"INFO": 1, "WARNING": 2, "HIGH": 3, "CRITICAL": 4}


# ---------------------------------------------------------------------------------- outputs
@dataclass(eq=False)
class PendingAlert:
    """An alert the engine wants created. ``alert_id`` is filled in by the coordinator."""
    alert: SecurityAlert
    events: list[LogEvent]
    note: str
    cooldown_s: float = 0.0
    alert_id: int | None = None


@dataclass
class Escalation:
    target: PendingAlert
    severity: str
    summary: str
    note: str


@dataclass
class EvidenceLink:
    target: PendingAlert
    events: list[LogEvent]


@dataclass
class DetectionOutput:
    alerts: list[PendingAlert] = field(default_factory=list)
    escalations: list[Escalation] = field(default_factory=list)
    links: list[EvidenceLink] = field(default_factory=list)
    scan_requests: list[tuple[PendingAlert, str]] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(self.alerts or self.escalations or self.links or self.scan_requests)

    def extend(self, other: DetectionOutput) -> None:
        self.alerts += other.alerts
        self.escalations += other.escalations
        self.links += other.links
        self.scan_requests += other.scan_requests


# ---------------------------------------------------------------------------------- helpers
def _annotate(ev: LogEvent, label: str, severity: str | None = None) -> None:
    ev.rule_match = label
    if severity and _LOG_SEV_RANK.get(severity, 0) > _LOG_SEV_RANK.get(ev.severity, 0):
        ev.severity = severity


def _raw_dict(ev: LogEvent) -> dict[str, Any]:
    try:
        d = json.loads(ev.raw)
        return d if isinstance(d, dict) else {}
    except (TypeError, ValueError):
        return {}


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts))


def window_label(seconds: int) -> str:
    return f"{seconds // 60}m" if seconds % 60 == 0 else f"{seconds}s"


class _LRU(OrderedDict):
    """Bounded memory for dedup keys (value = last-seen event time)."""

    def __init__(self, cap: int = 20_000) -> None:
        super().__init__()
        self.cap = cap

    def touch(self, key: Any, value: Any) -> None:
        self[key] = value
        self.move_to_end(key)
        while len(self) > self.cap:
            self.popitem(last=False)


DispatchKey = tuple[str | None, str | None, str | None]   # (os_source, channel, event_id); None = any
ANY: DispatchKey = (None, None, None)


# ---------------------------------------------------------------------------------- rules
class DetectionRule(ABC):
    rule_id: str = ""
    rule_ref: str = ""          # requirement traceability (stored, never shown in the UI)
    name: str = ""
    kind: str = "python"
    # ATT&CK tags as (technique, tactic, primary); first primary is the one the UI shows.
    mitre_spec: tuple[tuple[str, str, bool], ...] = ()
    requires: tuple[str, ...] = ()   # telemetry flags (src/engines/telemetry.py); "a|b" = either

    def __init__(self, thresholds: dict[str, Any]) -> None:
        self.configure(thresholds)

    @property
    def mitre(self) -> list[MitreTag]:
        return [MitreTag(tactic=tac, technique_id=tid, primary=p) for tid, tac, p in self.mitre_spec]

    def dispatch_keys(self) -> list[DispatchKey]:
        """Which events this rule can match; the engine skips the rule for all others."""
        return [ANY]

    @abstractmethod
    def configure(self, thresholds: dict[str, Any]) -> None: ...

    @abstractmethod
    def evaluate(self, ev: LogEvent, out: DetectionOutput) -> None: ...

    @property
    def enabled(self) -> bool:
        return True


@dataclass(eq=False)
class _Fired:
    ts: float
    pending: PendingAlert
    severity: str


class BruteForceRule(DetectionRule):
    """FR-05: ≥ failed_logins failures for one (host, ip, user) within window_seconds."""

    rule_id, rule_ref, name = "BRUTE_FORCE_01", "FR-05", "Password Brute-Force"
    mitre_spec = (("T1110.001", "credential-access", True),)
    requires = ("security_log|linux_syslog",)

    def __init__(self, thresholds: dict[str, Any]) -> None:
        self.windows: dict[tuple[str, str, str], deque[LogEvent]] = {}
        self.fired: dict[tuple[str, str, str], _Fired] = {}
        super().__init__(thresholds)

    def configure(self, thresholds: dict[str, Any]) -> None:
        c = thresholds.get("brute_force", {})
        self.failed_logins = int(c.get("failed_logins", 5))
        self.window = int(c.get("window_seconds", 60))
        self.critical_count = int(c.get("critical_count", 7))
        self.cooldown = int(c.get("cooldown_seconds", 300))
        self.event_ids = {str(e) for e in c.get("windows_event_ids", [4625, 4771, 4776])}
        self.patterns = [p.lower() for p in c.get("linux_patterns", [])]

    @property
    def label(self) -> str:
        return f"Brute-Force (>{self.failed_logins}/{window_label(self.window)})"

    def is_failed_auth(self, ev: LogEvent) -> bool:
        if ev.os_source == "Windows":
            return ev.category == "Auth Failure" and str(ev.event_id) in self.event_ids
        if ev.os_source == "Linux" and ev.category == "Authentication":
            raw = (ev.raw or "").lower()
            return any(p in raw for p in self.patterns)
        return False

    @staticmethod
    def key(ev: LogEvent) -> tuple[str, str, str]:
        return ((ev.host or "-").upper(), ev.source_ip or "-", (ev.username or "-").lower())

    def prime(self, ev: LogEvent) -> None:
        """Warm the window with already-stored failures (after a restart) without alerting."""
        if self.is_failed_auth(ev):
            self.windows.setdefault(self.key(ev), deque()).append(ev)

    def evaluate(self, ev: LogEvent, out: DetectionOutput) -> None:
        if not self.is_failed_auth(ev):
            return
        key = self.key(ev)
        dq = self.windows.setdefault(key, deque())
        dq.append(ev)
        while dq and ev.ts - dq[0].ts > self.window:   # event-time sliding window
            dq.popleft()
        n = len(dq)
        fired = self.fired.get(key)
        if fired is not None and ev.ts - fired.ts < self.cooldown:
            self._extend(fired, ev, dq, out)
            return
        if n < self.failed_logins:
            return
        severity = "CRITICAL" if n >= self.critical_count else "HIGH"
        _annotate(ev, self.label, "CRITICAL" if severity == "CRITICAL" else None)
        ev.summary = self._suffixed(ev.summary, n)
        pending = PendingAlert(alert=self._alert(ev, list(dq), severity), events=list(dq),
                               note=self._note(ev, list(dq)), cooldown_s=self.cooldown)
        self.fired[key] = _Fired(ev.ts, pending, severity)
        out.alerts.append(pending)

    def _extend(self, fired: _Fired, ev: LogEvent, dq: deque[LogEvent], out: DetectionOutput) -> None:
        """Inside the cooldown: link the new failure; escalate once critical_count is reached."""
        pending = fired.pending
        _annotate(ev, self.label)
        if pending.alert_id is None and pending in out.alerts:
            pending.events.append(ev)       # same batch: still being built
        else:
            out.links.append(EvidenceLink(pending, [ev]))
        n = len(dq)
        if n >= self.critical_count and fired.severity != "CRITICAL":
            fired.severity = "CRITICAL"
            _annotate(ev, self.label, "CRITICAL")
            ev.summary = self._suffixed(ev.summary, n)
            summary = self._summary(ev, list(dq))
            note = (f"Escalated to CRITICAL by Detection Engine: {n} failed login attempts within "
                    f"{self._span(list(dq))}s reached the critical threshold ({self.critical_count}).")
            if pending.alert_id is None and pending in out.alerts:
                pending.alert.severity = "CRITICAL"
                pending.alert.summary = summary
                pending.note += f" {note}"
            else:
                out.escalations.append(Escalation(pending, "CRITICAL", summary, note))

    def _suffixed(self, summary: str, n: int) -> str:
        """'Failed login for X from Y' → '… (7 attempts in 60s)' (screenshot 2A)."""
        base = re.sub(r"\s*\(\d+ attempts in \d+s\)$", "", summary or "")
        return f"{base} ({n} attempts in {self.window}s)"

    def _span(self, events: list[LogEvent]) -> int:
        return max(1, int(round(events[-1].ts - events[0].ts))) if len(events) > 1 else 1

    def _summary(self, ev: LogEvent, events: list[LogEvent]) -> str:
        eid = f"Event ID {ev.event_id}" if ev.os_source == "Windows" else f"{ev.event_id or 'sshd'}"
        return (f"{len(events)} failed login attempts ({eid}) for user '{ev.username or 'unknown'}' within "
                f"{self._span(events)} seconds (configured threshold: {self.failed_logins} attempts in "
                f"{self.window}s).")

    def _alert(self, ev: LogEvent, events: list[LogEvent], severity: str) -> SecurityAlert:
        raw = _raw_dict(ev)
        evidence = {
            "rule_matched": self.rule_id, "attempts": len(events), "window_seconds": self.window,
            "threshold": self.failed_logins, "host": ev.host, "source_ip": ev.source_ip,
            "target_user": ev.username, "first_seen": _iso(events[0].ts), "last_seen": _iso(ev.ts),
            "event_id": ev.event_id, "trigger_event": raw or ev.raw,
        }
        return SecurityAlert(
            severity=severity, category="Brute-Force Login", rule_id=self.rule_id, rule_ref=self.rule_ref,
            title="Password Brute-Force Attempt Detected", summary=self._summary(ev, events),
            source=ev.os_source, host=ev.host, source_ip=ev.source_ip if ev.source_ip != "Local" else None,
            username=ev.username, created_at=time.time(),
            evidence_json=json.dumps(evidence, indent=2, ensure_ascii=False, default=str),
            dedup_key="BF|" + "|".join(self.key(ev)), mitre=self.mitre,
        )

    def _note(self, ev: LogEvent, events: list[LogEvent]) -> str:
        return (f"Alert {{display_id}} raised by Detection Engine: {self.rule_id} — "
                f"{len(events)} failed logins for '{ev.username or 'unknown'}' from {ev.source_ip or 'unknown'} "
                f"on {ev.host or 'unknown host'} within {self._span(events)}s "
                f"(threshold {self.failed_logins}/{self.window}s).")


_B64_CHARS = r"A-Za-z0-9+/="


class EncodedPowerShellRule(DetectionRule):
    """FR-06: PowerShell launched with -EncodedCommand (or an abbreviation) + base64 payload."""

    rule_id, rule_ref, name = "ENCODED_PS_01", "FR-06", "Encoded PowerShell"
    label = "Encoded PowerShell"
    mitre_spec = (("T1059.001", "execution", True), ("T1027", "defense-evasion", False))

    def __init__(self, thresholds: dict[str, Any]) -> None:
        self.seen = _LRU()
        super().__init__(thresholds)

    def configure(self, thresholds: dict[str, Any]) -> None:
        c = thresholds.get("encoded_command", {})
        self._enabled = bool(c.get("enabled", True))
        self.min_len = int(c.get("min_b64_length", 16))
        self.keywords = [k for k in c.get("critical_keywords", [])]
        self.regex = re.compile(
            r"(?i)\b(powershell|pwsh)(\.exe)?\b.*?\s[-/](e|ec|en|enc|enco|encod|encode|encoded|encodedc|"
            r"encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[\"']?"
            rf"([{_B64_CHARS}]{{{self.min_len},}})")

    @property
    def enabled(self) -> bool:
        return self._enabled

    @staticmethod
    def decode(b64: str) -> str:
        data = b64.strip().rstrip("=")
        try:
            raw = base64.b64decode(data + "=" * (-len(data) % 4), validate=False)
        except (binascii.Error, ValueError):
            return ""
        if len(raw) >= 2 and raw[1::2].count(0) >= len(raw[1::2]) * 0.6:
            text = raw.decode("utf-16-le", "replace")
        else:
            text = raw.decode("utf-8", "replace")
        return "".join(ch if ch.isprintable() or ch in "\r\n\t" else "?" for ch in text)

    def _candidates(self, ev: LogEvent) -> list[str]:
        if ev.os_source == "Windows" and ev.category != "Process Execution":
            return []
        texts = [t for t in (ev.process, ev.summary) if t]
        raw = _raw_dict(ev)
        for k in ("CommandLine", "ScriptBlockText"):
            if raw.get(k):
                texts.append(str(raw[k]))
        if ev.os_source == "Linux" and ev.raw:
            texts.append(ev.raw)
        return texts

    def evaluate(self, ev: LogEvent, out: DetectionOutput) -> None:
        if not self._enabled:
            return
        for text in self._candidates(ev):
            m = self.regex.search(text)
            if not m:
                continue
            b64 = m.group(4)
            digest = hashlib.sha1(b64.encode()).hexdigest()
            dedup = ("ENC", (ev.host or "-").upper(), digest)
            if dedup in self.seen:
                _annotate(ev, self.label)
                return
            self.seen.touch(dedup, ev.ts)
            decoded = self.decode(b64)
            hay = f"{decoded}\n{text}".lower()
            hits = [k for k in self.keywords if k.lower() in hay]
            severity = "CRITICAL" if hits else "HIGH"
            _annotate(ev, self.label, "CRITICAL" if hits else "WARNING")
            cmd = text.strip()
            short = cmd if len(cmd) <= 60 else cmd[:57] + "..."
            evidence = {"rule_matched": self.rule_id, "event_id": ev.event_id, "timestamp": _iso(ev.ts),
                        "host": ev.host, "user": ev.username, "command_line": cmd, "encoded_payload": b64,
                        "decoded_command": decoded, "critical_keywords": hits}
            alert = SecurityAlert(
                severity=severity, category="Encoded Command", rule_id=self.rule_id, rule_ref=self.rule_ref,
                title="Encoded PowerShell Command Executed", summary=short,
                source=ev.os_source, host=ev.host, username=ev.username, created_at=time.time(),
                evidence_json=json.dumps(evidence, indent=2, ensure_ascii=False, default=str),
                dedup_key=f"ENC|{dedup[1]}|{digest}", mitre=self.mitre,
            )
            why = f"critical keywords: {', '.join(hits)}" if hits else "no critical keywords in decoded payload"
            out.alerts.append(PendingAlert(alert, [ev], (
                f"Alert {{display_id}} raised by Detection Engine: {self.rule_id} — encoded "
                f"PowerShell on {ev.host or 'unknown host'} ({why}). Decoded: {decoded[:300]}")))
            return


_TEMPISH = {"temp", "tmp", "downloads"}


class SuspiciousTempDropRule(DetectionRule):
    """FR-07: risky executable/script created in a temp or download folder."""

    rule_id, rule_ref, name = "TEMP_EXEC_01", "FR-07", "Suspicious Temp Drop"
    label = "Temp Folder Executable"
    mitre_spec = (("T1105", "command-and-control", True), ("T1204.002", "execution", False))
    requires = ("file_monitor|sysmon",)

    def __init__(self, thresholds: dict[str, Any]) -> None:
        self.seen = _LRU()
        super().__init__(thresholds)

    def configure(self, thresholds: dict[str, Any]) -> None:
        c = thresholds.get("temp_drops", {})
        self._enabled = bool(c.get("enabled", True))
        self.extensions = tuple(e.lower() for e in c.get("risky_extensions", []))
        self.auto_scan = bool(c.get("auto_scan", True))
        # Known-benign file names (fnmatch on the base name), e.g. PowerShell's execution-policy probe.
        self.exclude = [p.lower() for p in c.get("exclude_names", [])]
        self.cooldown = int(thresholds.get("brute_force", {}).get("cooldown_seconds", 300))
        from src.engines.collectors import expand_watch_paths  # Qt-free helper
        self.roots = [os.path.normcase(os.path.abspath(p)) for p in expand_watch_paths(list(c.get("watch_paths", [])))]

    @property
    def enabled(self) -> bool:
        return self._enabled

    def in_watch_area(self, path: str) -> bool:
        norm = os.path.normcase(path)
        if any(norm.startswith(r.rstrip("\\/") + os.sep) or norm.startswith(r.rstrip("\\/") + "/")
               for r in self.roots):
            return True
        parts = re.split(r"[\\/]+", path.lower())[:-1]   # remote hosts: any Temp/tmp/Downloads folder
        return any(p in _TEMPISH for p in parts)

    def evaluate(self, ev: LogEvent, out: DetectionOutput) -> None:
        if not self._enabled or ev.category != "File System" or not ev.file_path:
            return
        path = ev.file_path
        if not path.lower().endswith(self.extensions) or not self.in_watch_area(path):
            return
        base = re.split(r"[\\/]", path)[-1].lower()
        if any(fnmatch.fnmatchcase(base, pat) for pat in self.exclude):
            return
        _annotate(ev, self.label)
        key = ((ev.host or "-").upper(), os.path.normcase(path))
        last = self.seen.get(key)
        if last is not None and ev.ts - last < self.cooldown:
            return
        self.seen.touch(key, ev.ts)
        evidence = {"rule_matched": self.rule_id, "event_id": ev.event_id, "timestamp": _iso(ev.ts),
                    "host": ev.host, "user": ev.username, "file_path": path, "process": ev.process,
                    "auto_scan": self.auto_scan}
        alert = SecurityAlert(
            severity="MEDIUM", category="Temp Executable", rule_id=self.rule_id, rule_ref=self.rule_ref,
            title="Executable Dropped in Temp Folder", summary=f"{path} created", source=ev.os_source,
            host=ev.host, username=ev.username, file_path=path, created_at=time.time(),
            evidence_json=json.dumps(evidence, indent=2, ensure_ascii=False, default=str),
            dedup_key=f"TEMP|{key[0]}|{key[1]}", mitre=self.mitre,
        )
        pending = PendingAlert(alert, [ev], (
            f"Alert {{display_id}} raised by Detection Engine: {self.rule_id} — {path} created "
            f"on {ev.host or 'unknown host'}" + (" (queued for isolated raw-byte auto-scan)." if self.auto_scan
                                                  else ".")), cooldown_s=self.cooldown)
        out.alerts.append(pending)
        if self.auto_scan:
            out.scan_requests.append((pending, path))


# ---------------------------------------------------------------------------------- ATT&CK rules (Phase 1)
class PasswordSprayingRule(DetectionRule):
    """T1110.003: ≥ distinct_users different usernames failing from one source within window_seconds."""

    rule_id, rule_ref, name = "PASSWORD_SPRAY_01", "FR-08", "Password Spraying"
    label = "Password Spraying"
    mitre_spec = (("T1110.003", "credential-access", True),)
    requires = ("security_log|linux_syslog",)

    def __init__(self, thresholds: dict[str, Any]) -> None:
        self.windows: dict[tuple[str, str], deque[LogEvent]] = {}
        self.fired: dict[tuple[str, str], _Fired] = {}
        self._bf: BruteForceRule | None = None
        super().__init__(thresholds)

    def configure(self, thresholds: dict[str, Any]) -> None:
        c = thresholds.get("password_spraying", {})
        self._enabled = bool(c.get("enabled", True))
        self.distinct = int(c.get("distinct_users", 5))
        self.window = int(c.get("window_seconds", 600))
        self.cooldown = int(c.get("cooldown_seconds", 600))
        self._bf = BruteForceRule(thresholds)      # shares the failed-auth definition

    @property
    def enabled(self) -> bool:
        return self._enabled

    @staticmethod
    def key(ev: LogEvent) -> tuple[str, str]:
        return ((ev.host or "-").upper(), ev.source_ip or "-")

    def prime(self, ev: LogEvent) -> None:
        if self._bf is not None and self._bf.is_failed_auth(ev) and ev.username:
            self.windows.setdefault(self.key(ev), deque()).append(ev)

    def evaluate(self, ev: LogEvent, out: DetectionOutput) -> None:
        if not self._enabled or self._bf is None or not ev.username or not self._bf.is_failed_auth(ev):
            return
        key = self.key(ev)
        dq = self.windows.setdefault(key, deque())
        dq.append(ev)
        while dq and ev.ts - dq[0].ts > self.window:
            dq.popleft()
        users = {(e.username or "").lower() for e in dq}
        fired = self.fired.get(key)
        if fired is not None and ev.ts - fired.ts < self.cooldown:
            _annotate(ev, self.label)
            if fired.pending.alert_id is None and fired.pending in out.alerts:
                fired.pending.events.append(ev)
            else:
                out.links.append(EvidenceLink(fired.pending, [ev]))
            return
        if len(users) < self.distinct:
            return
        events = list(dq)
        _annotate(ev, self.label, "HIGH")
        span = max(1, int(round(events[-1].ts - events[0].ts)))
        shown = sorted(users)
        evidence = {"rule_matched": self.rule_id, "source_ip": ev.source_ip, "host": ev.host,
                    "distinct_users": len(users), "usernames": shown[:50], "attempts": len(events),
                    "window_seconds": self.window, "first_seen": _iso(events[0].ts), "last_seen": _iso(ev.ts),
                    "trigger_event": _raw_dict(ev) or ev.raw}
        who = ev.source_ip if ev.source_ip not in (None, "Local", "-") else "a local source"
        alert = SecurityAlert(
            severity="HIGH", category="Brute-Force Login", rule_id=self.rule_id, rule_ref=self.rule_ref,
            title="Password Spraying Detected",
            summary=(f"{len(users)} different accounts failed to log on from {who} within {span} seconds "
                     f"(threshold: {self.distinct} accounts in {window_label(self.window)})."),
            source=ev.os_source, host=ev.host, source_ip=ev.source_ip if ev.source_ip not in ("Local", "-") else None,
            created_at=time.time(), evidence_json=json.dumps(evidence, indent=2, ensure_ascii=False, default=str),
            dedup_key="SPRAY|" + "|".join(key), mitre=self.mitre)
        pending = PendingAlert(alert, events, (
            f"Alert {{display_id}} raised by Detection Engine: {self.rule_id} — failed logons for {len(users)} "
            f"accounts ({', '.join(shown[:8])}{'…' if len(shown) > 8 else ''}) from {who} on "
            f"{ev.host or 'unknown host'}."), cooldown_s=self.cooldown)
        self.fired[key] = _Fired(ev.ts, pending, "HIGH")
        out.alerts.append(pending)


_LOCAL_IPS = {None, "", "-", "Local"}
_SERVICE_ACCOUNTS = {"system", "local service", "network service", "anonymous logon"}


def _is_service_account(user: str | None) -> bool:
    u = (user or "").lower()
    return (not u or u.endswith("$") or u in _SERVICE_ACCOUNTS or u.startswith(("dwm-", "umfd-")))


def _is_logon_success(ev: LogEvent) -> bool:
    if ev.os_source == "Windows":
        return ev.event_id == "4624"
    return ev.os_source == "Linux" and ev.event_label == "Accepted Login"


class ValidAccountAfterAttackRule(DetectionRule):
    """T1078: a successful logon from a source that just triggered brute-force or spraying."""

    rule_id, rule_ref, name = "VALID_ACCOUNT_SEQ_01", "FR-08", "Logon After Password Attack"
    label = "Logon After Password Attack"
    mitre_spec = (("T1078", "initial-access", True), ("T1110", "credential-access", False))
    requires = ("security_log|linux_syslog",)
    attack_rules = (BruteForceRule.rule_id, PasswordSprayingRule.rule_id)

    def __init__(self, thresholds: dict[str, Any]) -> None:
        self.attacks: dict[tuple[str, str], tuple[float, str, PendingAlert]] = {}
        self.seen = _LRU()
        super().__init__(thresholds)

    def configure(self, thresholds: dict[str, Any]) -> None:
        c = thresholds.get("valid_accounts", {})
        self._enabled = bool(c.get("enabled", True))
        self.window = int(c.get("sequence_window_seconds", 600))

    @property
    def enabled(self) -> bool:
        return self._enabled

    def note_attack(self, pending: PendingAlert, ev: LogEvent) -> None:
        """Called by the engine when a brute-force / spraying alert fires."""
        if ev.source_ip in _LOCAL_IPS:
            return
        self.attacks[((ev.host or "-").upper(), ev.source_ip)] = (ev.ts, pending.alert.rule_id, pending)

    def evaluate(self, ev: LogEvent, out: DetectionOutput) -> None:
        if not self._enabled or not self.attacks or ev.source_ip in _LOCAL_IPS or not _is_logon_success(ev):
            return
        key = ((ev.host or "-").upper(), ev.source_ip)
        hit = self.attacks.get(key)
        if hit is None:
            return
        attack_ts, attack_rule, attack_pending = hit
        if not 0 <= ev.ts - attack_ts <= self.window:
            if ev.ts - attack_ts > self.window:
                self.attacks.pop(key, None)
            return
        dedup = (key, (ev.username or "-").lower())
        last = self.seen.get(dedup)
        if last is not None and ev.ts - last < self.window:
            _annotate(ev, self.label)
            return
        self.seen.touch(dedup, ev.ts)
        _annotate(ev, self.label, "HIGH")
        delay = int(round(ev.ts - attack_ts))
        evidence = {"rule_matched": self.rule_id, "host": ev.host, "source_ip": ev.source_ip, "user": ev.username,
                    "logon_event_id": ev.event_id, "logon_time": _iso(ev.ts), "preceding_rule": attack_rule,
                    "preceding_alert_id": attack_pending.alert_id, "seconds_after_attack": delay,
                    "trigger_event": _raw_dict(ev) or ev.raw}
        alert = SecurityAlert(
            severity="HIGH", category="Initial Access", rule_id=self.rule_id, rule_ref=self.rule_ref,
            title="Successful Logon After Password Attack",
            summary=(f"'{ev.username or 'unknown'}' logged on from {ev.source_ip} {delay}s after a "
                     f"{'password-spraying' if attack_rule == PasswordSprayingRule.rule_id else 'brute-force'} "
                     f"alert from the same source."),
            source=ev.os_source, host=ev.host, source_ip=ev.source_ip, username=ev.username,
            created_at=time.time(), evidence_json=json.dumps(evidence, indent=2, ensure_ascii=False, default=str),
            dedup_key=f"SEQ|{key[0]}|{key[1]}|{dedup[1]}", mitre=self.mitre)
        ref = f" (follows alert #{attack_pending.alert_id})" if attack_pending.alert_id else ""
        out.alerts.append(PendingAlert(alert, [ev], (
            f"Alert {{display_id}} raised by Detection Engine: {self.rule_id} — '{ev.username or 'unknown'}' "
            f"logged on successfully from {ev.source_ip} {delay}s after a password attack from it{ref}. "
            f"Treat the account as compromised until the owner confirms the logon."), cooldown_s=self.window))


class PrivilegedLogonBaselineRule(DetectionRule):
    """T1078: privileged account (4672) logging on remotely (type 3/10) from a source not in the baseline.

    The first ``baseline_learning_hours`` per host only learn. Baseline rows live in the
    ``logon_baseline`` table when a store is attached (else in memory).
    """

    rule_id, rule_ref, name = "PRIV_LOGON_NEW_SRC_01", "FR-08", "Privileged Logon From New Source"
    label = "Privileged Logon From New Source"
    mitre_spec = (("T1078", "initial-access", True), ("T1078", "privilege-escalation", False))
    requires = ("security_log",)
    REMOTE_TYPES = {"3", "10"}

    def __init__(self, thresholds: dict[str, Any]) -> None:
        self.store: Any = None
        self.logons: _LRU = _LRU(5000)        # TargetLogonId → 4624 event
        self.privileged: _LRU = _LRU(5000)    # SubjectLogonId → 4672 time
        self.known: _LRU = _LRU(50_000)       # baseline keys confirmed this session → last touch time
        self._mem_first: dict[str, float] = {}
        self._mem_rows: set[tuple[str, str, str, str]] = set()
        super().__init__(thresholds)

    def configure(self, thresholds: dict[str, Any]) -> None:
        c = thresholds.get("valid_accounts", {})
        self._enabled = bool(c.get("enabled", True))
        self.learning_s = int(c.get("baseline_learning_hours", 24)) * 3600

    @property
    def enabled(self) -> bool:
        return self._enabled

    def dispatch_keys(self) -> list[DispatchKey]:
        return [("Windows", "Security", "4624"), ("Windows", "Security", "4672")]

    # baseline storage ------------------------------------------------------------
    def _seen(self, k: tuple[str, str, str, str]) -> bool:
        if k in self.known:
            return True
        if self.store is not None:
            return bool(self.store.baseline_seen(*k))
        return k in self._mem_rows

    def _first_seen(self, host: str) -> float | None:
        if self.store is not None:
            return self.store.baseline_first_seen_for_host(host)
        return self._mem_first.get(host)

    def _touch(self, k: tuple[str, str, str, str], ts: float) -> None:
        last = self.known.get(k)
        if last is not None and ts - last < 3600:
            return                              # at most one write per key per hour
        self.known.touch(k, ts)
        if self.store is not None:
            self.store.baseline_touch(*k, ts=ts)
        else:
            self._mem_rows.add(k)
            self._mem_first.setdefault(k[0], ts)

    # evaluation -----------------------------------------------------------------
    def evaluate(self, ev: LogEvent, out: DetectionOutput) -> None:
        if not self._enabled or ev.os_source != "Windows" or ev.event_id not in ("4624", "4672"):
            return
        raw = _raw_dict(ev)
        if ev.event_id == "4624":
            if str(raw.get("LogonType", "")) not in self.REMOTE_TYPES or ev.source_ip in _LOCAL_IPS \
                    or _is_service_account(ev.username):
                return
            lid = str(raw.get("TargetLogonId") or "")
            if not lid:
                return
            if lid in self.privileged:
                self._privileged_logon(ev, raw, out)
            else:
                self.logons.touch(lid, ev)
            return
        lid = str(raw.get("SubjectLogonId") or "")
        if not lid:
            return
        logon = self.logons.pop(lid, None)
        if logon is not None:
            self._privileged_logon(logon, _raw_dict(logon), out)
        else:
            self.privileged.touch(lid, ev.ts)

    def _privileged_logon(self, ev: LogEvent, raw: dict[str, Any], out: DetectionOutput) -> None:
        host = (ev.host or "-").upper()
        lt = str(raw.get("LogonType", "?"))
        k = (host, (ev.username or "-").lower(), str(ev.source_ip), lt)
        if self._seen(k):
            self._touch(k, ev.ts)
            return
        first = self._first_seen(host)
        learning = first is None or ev.ts - first < self.learning_s
        self._touch(k, ev.ts)
        if learning:
            return
        _annotate(ev, self.label, "WARNING")
        kind = "RDP" if lt == "10" else "network"
        evidence = {"rule_matched": self.rule_id, "host": ev.host, "user": ev.username, "source_ip": ev.source_ip,
                    "logon_type": lt, "logon_id": raw.get("TargetLogonId"), "baseline_since": _iso(first or ev.ts),
                    "trigger_event": raw or ev.raw}
        alert = SecurityAlert(
            severity="MEDIUM", category="Initial Access", rule_id=self.rule_id, rule_ref=self.rule_ref,
            title="Privileged Logon From New Source",
            summary=(f"Privileged account '{ev.username or 'unknown'}' logged on ({kind}, type {lt}) from "
                     f"{ev.source_ip}, a source not seen for this account on {ev.host or 'this host'} before."),
            source="Windows", host=ev.host, source_ip=ev.source_ip, username=ev.username, created_at=time.time(),
            evidence_json=json.dumps(evidence, indent=2, ensure_ascii=False, default=str),
            dedup_key=f"PRIVSRC|{'|'.join(k)}", mitre=self.mitre)
        out.alerts.append(PendingAlert(alert, [ev], (
            f"Alert {{display_id}} raised by Detection Engine: {self.rule_id} — first privileged {kind} logon by "
            f"'{ev.username or 'unknown'}' from {ev.source_ip} since the baseline started. Confirm it with the "
            f"account owner."), cooldown_s=3600))


class SigmaRule(DetectionRule):
    """One compiled Sigma rule, using the same alert / dedup / cooldown machinery as the Python rules."""

    kind = "sigma"

    def __init__(self, rule: sigma.SigmaRuleDef, thresholds: dict[str, Any] | None = None) -> None:
        self.rule = rule
        self.rule_id = rule.rule_id
        self.rule_ref = "FR-08"
        self.name = rule.title
        self.requires = tuple(rule.requires)
        self.seen = _LRU()
        super().__init__(thresholds or {})

    @property
    def mitre(self) -> list[MitreTag]:
        return [MitreTag(t.tactic, t.technique_id, t.primary) for t in self.rule.mitre]

    def configure(self, thresholds: dict[str, Any]) -> None:
        self._enabled = bool(thresholds.get("sigma", {}).get("enabled", True))

    @property
    def enabled(self) -> bool:
        return self._enabled

    def dispatch_keys(self) -> list[DispatchKey]:
        return list(self.rule.dispatch)

    def evaluate(self, ev: LogEvent, out: DetectionOutput) -> None:
        self.evaluate_view(ev, sigma.EventView(ev), out)

    def evaluate_view(self, ev: LogEvent, view: sigma.EventView, out: DetectionOutput) -> None:
        r = self.rule
        if not self._enabled or not r.matches(view):
            return
        level = r.level
        if r.raise_level is not None and r.raise_level[0](view) and \
                sigma.LEVELS.index(r.raise_level[1]) > sigma.LEVELS.index(level):
            level = r.raise_level[1]
        severity = sigma.LEVEL_SEVERITY[level]
        _annotate(ev, r.title, {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "WARNING"}.get(severity))
        dedup = sigma.render_template(r.dedup_key, view, r)
        last = self.seen.get(dedup)
        if last is not None and r.cooldown_seconds and ev.ts - last < r.cooldown_seconds:
            return
        self.seen.touch(dedup, ev.ts)
        evidence = {
            "rule_matched": r.rule_id, "sigma_id": r.sigma_id, "sigma_title": r.title, "level": level,
            "event_id": ev.event_id, "channel": ev.channel, "timestamp": _iso(ev.ts), "host": ev.host,
            "user": ev.username, "command_line": ev.command_line, "file_path": ev.file_path,
            "guidance": {"what": r.guidance_what, "steps": r.guidance_steps},
            "matched_event": view.raw or ev.raw,
        }
        ip = ev.source_ip if ev.source_ip not in _LOCAL_IPS else None
        alert = SecurityAlert(
            severity=severity, category=r.category, rule_id=r.rule_id, rule_ref=self.rule_ref, title=r.alert_title,
            summary=sigma.render_template(r.summary_template, view, r), source=ev.os_source, host=ev.host,
            source_ip=ip, username=ev.username, file_path=ev.file_path, created_at=time.time(),
            evidence_json=json.dumps(evidence, indent=2, ensure_ascii=False, default=str),
            dedup_key=f"SIGMA|{dedup}", mitre=self.mitre, severity_score=LEVEL_BASE[level])
        out.alerts.append(PendingAlert(alert, [ev], (
            f"Alert {{display_id}} raised by Detection Engine: {r.rule_id} (Sigma: {r.title}) on "
            f"{ev.host or 'unknown host'}."), cooldown_s=float(r.cooldown_seconds)))


# ---------------------------------------------------------------------------------- engine
ERROR_LIMIT, ERROR_WINDOW_S = 100, 600.0


class DetectionEngine:
    """Thread-safe rule runner; thresholds hot-reload without losing window state (FR-21).

    Rules are indexed by ``(os_source, channel, event_id)`` so each event is only checked by
    the rules that can match it. A rule that raises ``ERROR_LIMIT`` times within
    ``ERROR_WINDOW_S`` seconds is disabled for the rest of the session; ingestion continues.
    """

    def __init__(self, thresholds: dict[str, Any],
                 sigma_dirs: list[tuple[Any, bool]] | None = None) -> None:
        self._lock = threading.RLock()
        self.thresholds = thresholds
        self.python_rules: list[DetectionRule] = [
            BruteForceRule(thresholds), EncodedPowerShellRule(thresholds), SuspiciousTempDropRule(thresholds),
            PasswordSprayingRule(thresholds), ValidAccountAfterAttackRule(thresholds),
            PrivilegedLogonBaselineRule(thresholds),
        ]
        self.sigma_dirs = sigma_dirs if sigma_dirs is not None else [
            (paths.BUILTIN_SIGMA_DIR, True), (paths.CUSTOM_SIGMA_DIR, False)]
        self.sigma_errors: list[str] = []
        self.rules: list[DetectionRule] = list(self.python_rules)
        self.errors: dict[str, deque[float]] = {}
        self.disabled: dict[str, str] = {}
        self.evaluated = 0
        self._index: dict[DispatchKey, list[DetectionRule]] = {}
        self._cand_cache: dict[tuple[str | None, str | None, str | None], list[DetectionRule]] = {}
        self._indexed: tuple[int, int] = (0, 0)
        self.load_sigma()

    # ------------------------------------------------------------------ rule set
    def load_sigma(self) -> list[str]:
        """(Re)load Sigma rules from disk. Invalid files are reported, never raised."""
        report = sigma.load_rule_dirs([(Path(p), b)
                                       for p, b in self.sigma_dirs])
        with self._lock:
            self.sigma_errors = report.errors
            py_ids = {r.rule_id for r in self.python_rules}
            sig = [SigmaRule(d, self.thresholds) for d in report.rules if d.rule_id not in py_ids]
            self.rules = [*self.python_rules, *sig]
            self._rebuild_index()
        for e in report.errors:
            log.warning("Sigma rule rejected: %s", e)
        return report.errors

    def _rebuild_index(self) -> None:
        idx: dict[DispatchKey, list[DetectionRule]] = {}
        for r in self.rules:
            for k in r.dispatch_keys():
                idx.setdefault(k, []).append(r)
        self._index = idx
        self._cand_cache = {}
        self._indexed = (id(self.rules), len(self.rules))

    def _candidates(self, ev: LogEvent) -> list[DetectionRule]:
        if self._indexed != (id(self.rules), len(self.rules)):   # rules list edited directly (tests, plugins)
            self._rebuild_index()
        key = (ev.os_source, ev.channel, ev.event_id)
        cached = self._cand_cache.get(key)
        if cached is not None:
            return cached
        idx = self._index
        found: set[int] = set()
        for k in ((ev.os_source, ev.channel, ev.event_id), (ev.os_source, ev.channel, None),
                  (ev.os_source, None, ev.event_id), (ev.os_source, None, None), ANY):
            for r in idx.get(k, ()):
                found.add(id(r))
        cands = [r for r in self.rules if id(r) in found]
        if len(self._cand_cache) > 4096:
            self._cand_cache.clear()
        self._cand_cache[key] = cands
        return cands

    def attach_store(self, store: Any) -> None:
        """Give rules that keep history (logon baseline) access to the database."""
        for r in self.python_rules:
            if isinstance(r, PrivilegedLogonBaselineRule):
                r.store = store

    def update_thresholds(self, thresholds: dict[str, Any]) -> None:
        with self._lock:
            self.thresholds = thresholds
            for r in self.rules:
                r.configure(thresholds)

    def rule(self, rule_id: str) -> DetectionRule:
        return next(r for r in self.rules if r.rule_id == rule_id)

    def active_rules(self) -> list[dict[str, Any]]:
        out = []
        for r in self.rules:
            row = {"rule_id": r.rule_id, "rule_ref": r.rule_ref, "name": r.name, "kind": r.kind,
                   "enabled": r.enabled and r.rule_id not in self.disabled,
                   "requires": list(r.requires),
                   "mitre": [{"technique_id": t.technique_id, "tactic": t.tactic, "primary": t.primary}
                             for t in r.mitre]}
            if isinstance(r, SigmaRule):
                row.update(level=r.rule.level, inferred=list(r.rule.inferred), path=r.rule.path,
                           builtin=r.rule.builtin, untagged=not r.rule.mitre)
            if r.rule_id in self.disabled:
                row["disabled_reason"] = self.disabled[r.rule_id]
            out.append(row)
        return out

    def prime(self, events: list[LogEvent]) -> None:
        with self._lock:
            bf = self.rule(BruteForceRule.rule_id)
            spray = self.rule(PasswordSprayingRule.rule_id)
            for ev in sorted(events, key=lambda e: e.ts):
                bf.prime(ev)  # type: ignore[attr-defined]
                spray.prime(ev)  # type: ignore[attr-defined]

    def _record_error(self, rule: DetectionRule) -> None:
        now = time.monotonic()
        dq = self.errors.setdefault(rule.rule_id, deque())
        dq.append(now)
        while dq and now - dq[0] > ERROR_WINDOW_S:
            dq.popleft()
        if len(dq) >= ERROR_LIMIT and rule.rule_id not in self.disabled:
            self.disabled[rule.rule_id] = f"{len(dq)} errors within {int(ERROR_WINDOW_S // 60)} minutes"
            log.error("Detection rule %s disabled after %d errors in %ds", rule.rule_id, len(dq),
                      int(ERROR_WINDOW_S))

    def evaluate(self, events: list[LogEvent]) -> DetectionOutput:
        """Every event is evaluated by every rule that can match it (no sampling, US-REL-01),
        in event-time order."""
        out = DetectionOutput()
        with self._lock:
            seq = next((r for r in self.python_rules if isinstance(r, ValidAccountAfterAttackRule)), None)
            disabled = self.disabled
            for ev in sorted(events, key=lambda e: e.ts):
                self.evaluated += 1
                view: sigma.EventView | None = None
                n_before = len(out.alerts)
                for rule in self._candidates(ev):
                    if rule.rule_id in disabled:
                        continue
                    try:
                        if isinstance(rule, SigmaRule):
                            if not rule.enabled:
                                continue
                            if view is None:
                                view = sigma.EventView(ev)
                            rule.evaluate_view(ev, view, out)
                        else:
                            rule.evaluate(ev, out)
                    except Exception:  # a buggy rule must never stop ingestion
                        log.exception("Detection rule %s failed", rule.rule_id)
                        self._record_error(rule)
                if seq is not None and len(out.alerts) > n_before:
                    for p in out.alerts[n_before:]:
                        if p.alert.rule_id in ValidAccountAfterAttackRule.attack_rules:
                            seq.note_attack(p, ev)
        return out


# ---------------------------------------------------------------------------------- phase 2
class DetectionCoordinator:
    """Pipeline hook: evaluate before the insert, commit alerts after it (rows then have ids)."""

    def __init__(self, engine: DetectionEngine, db: Any, controller: Any, scanner: Any = None) -> None:
        self.engine = engine
        engine.attach_store(db)
        self.db = db
        self.controller = controller
        self.scanner = scanner
        self.alerts_created = 0

    def warm_up(self) -> None:
        bf = self.engine.rule(BruteForceRule.rule_id)
        try:
            spray = self.engine.rule(PasswordSprayingRule.rule_id)
            span = max(bf.window, getattr(spray, "window", 0))  # type: ignore[attr-defined]
            events = self.db.recent_failed_auth(time.time() - span - 5)
            self.engine.prime(events)
        except Exception:
            log.exception("detection warm-up failed")

    def before_insert(self, events: list[LogEvent]) -> DetectionOutput:
        return self.engine.evaluate(events)

    def after_insert(self, out: DetectionOutput) -> None:
        if not out:
            return
        for p in out.alerts:
            try:
                self._commit(p)
            except Exception:
                log.exception("Could not create %s alert", p.alert.rule_id)
        for link in out.links:
            if link.target.alert_id is None:
                continue
            try:
                self.db.link_logs(link.target.alert_id, [e.id for e in link.events if e.id is not None])
            except Exception:
                log.exception("Could not link evidence")
        for esc in out.escalations:
            if esc.target.alert_id is None:
                continue
            try:
                self.controller.escalate_alert(esc.target.alert_id, esc.severity, esc.summary, esc.note)
            except Exception:
                log.exception("Could not escalate alert %s", esc.target.alert_id)
        if self.scanner is not None:
            for p, path in out.scan_requests:
                if os.path.isfile(path):
                    try:
                        self.scanner.scan_files([path], context={"temp_alert_id": p.alert_id})
                    except Exception:
                        log.exception("Auto-scan request failed for %s", path)

    def _commit(self, p: PendingAlert) -> None:
        ids = [e.id for e in p.events if e.id is not None]
        existing = self.db.find_active_alert_by_dedup([p.alert.dedup_key]) if p.alert.dedup_key else None
        if existing is not None and existing.id is not None and p.cooldown_s and \
                time.time() - existing.created_at < p.cooldown_s:
            # e.g. after a restart the same attack continues: extend the open alert, no duplicate
            p.alert_id = existing.id
            self.db.link_logs(existing.id, ids)
            if SEVERITY_RANK.get(p.alert.severity, 0) > SEVERITY_RANK.get(existing.severity, 0):
                self.controller.escalate_alert(existing.id, p.alert.severity, p.alert.summary,
                                               f"Escalated to {p.alert.severity} by Detection Engine.")
            return
        p.alert_id = self.controller.create_alert(p.alert, ids, auto_note=p.note)
        self.alerts_created += 1
