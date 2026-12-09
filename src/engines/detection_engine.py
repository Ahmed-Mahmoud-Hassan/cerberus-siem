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
from typing import Any

from src.core.models import SEVERITY_RANK, LogEvent, SecurityAlert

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


# ---------------------------------------------------------------------------------- rules
class DetectionRule(ABC):
    rule_id: str = ""
    rule_ref: str = ""
    name: str = ""

    def __init__(self, thresholds: dict[str, Any]) -> None:
        self.configure(thresholds)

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
            dedup_key="BF|" + "|".join(self.key(ev)),
        )

    def _note(self, ev: LogEvent, events: list[LogEvent]) -> str:
        return (f"Alert {{display_id}} raised by Detection Engine: {self.rule_id} ({self.rule_ref}) — "
                f"{len(events)} failed logins for '{ev.username or 'unknown'}' from {ev.source_ip or 'unknown'} "
                f"on {ev.host or 'unknown host'} within {self._span(events)}s "
                f"(threshold {self.failed_logins}/{self.window}s).")


_B64_CHARS = r"A-Za-z0-9+/="


class EncodedPowerShellRule(DetectionRule):
    """FR-06: PowerShell launched with -EncodedCommand (or an abbreviation) + base64 payload."""

    rule_id, rule_ref, name = "ENCODED_PS_01", "FR-06", "Encoded PowerShell"
    label = "Encoded PowerShell (FR-06)"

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
                title="Encoded PowerShell Command Executed", summary=f"{short} ({self.rule_ref})",
                source=ev.os_source, host=ev.host, username=ev.username, created_at=time.time(),
                evidence_json=json.dumps(evidence, indent=2, ensure_ascii=False, default=str),
                dedup_key=f"ENC|{dedup[1]}|{digest}",
            )
            why = f"critical keywords: {', '.join(hits)}" if hits else "no critical keywords in decoded payload"
            out.alerts.append(PendingAlert(alert, [ev], (
                f"Alert {{display_id}} raised by Detection Engine: {self.rule_id} ({self.rule_ref}) — encoded "
                f"PowerShell on {ev.host or 'unknown host'} ({why}). Decoded: {decoded[:300]}")))
            return


_TEMPISH = {"temp", "tmp", "downloads"}


class SuspiciousTempDropRule(DetectionRule):
    """FR-07: risky executable/script created in a temp or download folder."""

    rule_id, rule_ref, name = "TEMP_EXEC_01", "FR-07", "Suspicious Temp Drop"
    label = "Temp Folder Executable (FR-07)"

    def __init__(self, thresholds: dict[str, Any]) -> None:
        self.seen = _LRU()
        super().__init__(thresholds)

    def configure(self, thresholds: dict[str, Any]) -> None:
        c = thresholds.get("temp_drops", {})
        self._enabled = bool(c.get("enabled", True))
        self.extensions = tuple(e.lower() for e in c.get("risky_extensions", []))
        self.auto_scan = bool(c.get("auto_scan", True))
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
            dedup_key=f"TEMP|{key[0]}|{key[1]}",
        )
        pending = PendingAlert(alert, [ev], (
            f"Alert {{display_id}} raised by Detection Engine: {self.rule_id} ({self.rule_ref}) — {path} created "
            f"on {ev.host or 'unknown host'}" + (" (queued for isolated raw-byte auto-scan)." if self.auto_scan
                                                  else ".")), cooldown_s=self.cooldown)
        out.alerts.append(pending)
        if self.auto_scan:
            out.scan_requests.append((pending, path))


# ---------------------------------------------------------------------------------- engine
class DetectionEngine:
    """Thread-safe rule runner; thresholds hot-reload without losing window state (FR-21)."""

    def __init__(self, thresholds: dict[str, Any]) -> None:
        self._lock = threading.RLock()
        self.rules: list[DetectionRule] = [BruteForceRule(thresholds), EncodedPowerShellRule(thresholds),
                                           SuspiciousTempDropRule(thresholds)]
        self.evaluated = 0

    def update_thresholds(self, thresholds: dict[str, Any]) -> None:
        with self._lock:
            for r in self.rules:
                r.configure(thresholds)

    def rule(self, rule_id: str) -> DetectionRule:
        return next(r for r in self.rules if r.rule_id == rule_id)

    def active_rules(self) -> list[dict[str, Any]]:
        return [{"rule_id": r.rule_id, "rule_ref": r.rule_ref, "name": r.name, "enabled": r.enabled}
                for r in self.rules]

    def prime(self, events: list[LogEvent]) -> None:
        with self._lock:
            bf = self.rule(BruteForceRule.rule_id)
            for ev in sorted(events, key=lambda e: e.ts):
                bf.prime(ev)  # type: ignore[attr-defined]

    def evaluate(self, events: list[LogEvent]) -> DetectionOutput:
        """Every event is evaluated by every rule (no sampling, US-REL-01), in event-time order."""
        out = DetectionOutput()
        with self._lock:
            for ev in sorted(events, key=lambda e: e.ts):
                self.evaluated += 1
                for rule in self.rules:
                    try:
                        rule.evaluate(ev, out)
                    except Exception:  # a buggy rule must never stop ingestion
                        log.exception("Detection rule %s failed", rule.rule_id)
        return out


# ---------------------------------------------------------------------------------- phase 2
class DetectionCoordinator:
    """Pipeline hook: evaluate before the insert, commit alerts after it (rows then have ids)."""

    def __init__(self, engine: DetectionEngine, db: Any, controller: Any, scanner: Any = None) -> None:
        self.engine = engine
        self.db = db
        self.controller = controller
        self.scanner = scanner
        self.alerts_created = 0

    def warm_up(self) -> None:
        bf = self.engine.rule(BruteForceRule.rule_id)
        try:
            events = self.db.recent_failed_auth(time.time() - bf.window - 5)  # type: ignore[attr-defined]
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
