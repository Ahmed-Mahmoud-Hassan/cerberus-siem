"""Plain data containers shared by engines, repository and UI (Report §9.4 Data Models).

Everything here is Qt-free so it can be unit-tested headless and passed across
threads as plain dictionaries via ``to_dict()``.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any


class LogSeverity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    WARNING = "WARNING"
    INFO = "INFO"


class Severity(StrEnum):
    """Alert severity."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


SEVERITY_RANK: dict[str, int] = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "WARNING": 2, "LOW": 1, "INFO": 1}


class AlertStatus(StrEnum):
    OPEN = "Open"
    IN_PROGRESS = "In Progress"
    RESOLVED = "Resolved"


class Verdict(StrEnum):
    MALICIOUS = "MALICIOUS"
    SUSPICIOUS = "SUSPICIOUS"
    CLEAN = "CLEAN"
    ERROR = "ERROR"


class NoteRole(StrEnum):
    ANALYST = "Tier 1 Analyst"
    SYSTEM = "System Auto-Log"


ALERT_CATEGORIES: tuple[str, ...] = (
    "Brute-Force Login",
    "Encoded Command",
    "Temp Executable",
    "Malware (YARA)",
    "Malware (Hash)",
    "Malware (Defender)",
    "Auth Anomaly",
    "Credential Access",
    "Persistence",
    "Execution",
    "Initial Access",
    "Command and Control",
    "Defense Evasion",
    "Privilege Escalation",
    "Lateral Movement",
    "Discovery",
    "Impact",
    "Custom Detection",
    "Manual / Other",
)

ALERT_SOURCES: tuple[str, ...] = ("Windows", "Linux", "File Scanner", "Manual")

# Dashboard "Alerts by Category" grouping (plan §0.4)
DASHBOARD_CATEGORY_GROUPS: dict[str, tuple[str, ...]] = {
    "Password Brute-Force": ("Brute-Force Login", "Auth Anomaly"),
    "Encoded Commands": ("Encoded Command",),
    "Suspicious Temp Downloads": ("Temp Executable",),
    "YARA / Hash Malware Hits": ("Malware (YARA)", "Malware (Hash)", "Malware (Defender)"),
    "Other ATT&CK Detections": ("Credential Access", "Persistence", "Execution", "Initial Access",
                                "Command and Control", "Defense Evasion", "Privilege Escalation",
                                "Lateral Movement", "Discovery", "Impact", "Custom Detection"),
}

INGEST_SOURCES: tuple[str, ...] = ("local_os", "offline_import", "remote_agent")

# Normalized "source" values (FR-06 schema) by os_source / channel.
_NORMALIZED_SOURCE = {"Windows": "windows_event", "Linux": "linux_syslog"}


_REQ_CODE_RE = re.compile(r"\s*\((?:FR|NFR|ASR|US(?:-[A-Z]+)?)-\d+[A-Za-z]?\)")


def strip_requirement_codes(text: str | None) -> str:
    """Display helper: drop requirement codes such as ``(FR-06)`` that older rows still carry."""
    if not text:
        return text or ""
    return _REQ_CODE_RE.sub("", text)


class _Serializable:
    def to_dict(self) -> dict[str, Any]:
        return asdict(self)  # type: ignore[arg-type]


@dataclass(slots=True)
class LogEvent(_Serializable):
    ts: float
    severity: str
    os_source: str
    category: str
    summary: str
    raw: str
    channel: str | None = None
    event_id: str | None = None
    event_label: str | None = None
    host: str | None = None
    host_os: str | None = None
    source_ip: str | None = None
    username: str | None = None
    process: str | None = None
    file_path: str | None = None
    rule_match: str | None = None
    origin: str = "live"
    ingested_at: float | None = None
    ingest_source: str = "local_os"
    dst_ip: str | None = None
    pid: int | None = None
    command_line: str | None = None
    id: int | None = None
    import_job: int | None = None          # import_jobs.id for offline-imported rows

    def raw_json(self) -> Any:
        try:
            return json.loads(self.raw)
        except (TypeError, ValueError):
            return self.raw

    def to_normalized_dict(self) -> dict[str, Any]:
        """The normalized event schema (FR-06). Missing fields are ``None``; never raises."""
        if self.channel == "watchdog":
            source = "file_monitor"
        else:
            source = _NORMALIZED_SOURCE.get(self.os_source, "windows_event")
        try:
            ts_iso = datetime.fromtimestamp(float(self.ts), tz=timezone.utc).isoformat().replace("+00:00", "Z")
        except (TypeError, ValueError, OverflowError, OSError):
            ts_iso = None
        ip = self.source_ip if self.source_ip and self.source_ip not in ("Local", "-") else None
        return {
            "timestamp": ts_iso,
            "ingest_source": self.ingest_source or "local_os",
            "source": source,
            "event_id": self.event_id,
            "severity": self.severity,
            "src_ip": ip,
            "dst_ip": self.dst_ip or None,
            "pid": self.pid,
            "user": self.username or None,
            "file_path": self.file_path or None,
            "command_line": self.command_line or None,
            "raw": self.raw,
        }

    def to_normalized_json(self) -> str:
        return json.dumps(self.to_normalized_dict(), ensure_ascii=False)


@dataclass(slots=True)
class MitreTag(_Serializable):
    """One ATT&CK technique on an alert, under one tactic (FR-12)."""
    tactic: str          # 'credential-access', 'execution', …
    technique_id: str    # 'T1110.001'
    primary: bool = False


@dataclass(slots=True)
class SecurityAlert(_Serializable):
    severity: str
    category: str
    rule_id: str
    rule_ref: str
    title: str
    summary: str
    source: str
    created_at: float = 0.0
    updated_at: float = 0.0
    host: str | None = None
    source_ip: str | None = None
    username: str | None = None
    file_path: str | None = None
    status: str = AlertStatus.OPEN.value
    assignee: str | None = None
    resolved_at: float | None = None
    evidence_json: str = "{}"
    scan_id: int | None = None
    dedup_key: str | None = None
    origin: str = "live"
    severity_score: int | None = None
    id: int | None = None
    mitre: list[MitreTag] = field(default_factory=list)
    # Incident grouping (not alert columns; filled by queries): the case this alert is linked under,
    # and, on a case's primary alert, how many other alerts are linked to it.
    incident_id: int | None = None
    linked_count: int = 0

    @property
    def display_id(self) -> str:
        return format_alert_id(self.id, self.status)

    @property
    def primary_mitre(self) -> MitreTag | None:
        for t in self.mitre:
            if t.primary:
                return t
        return self.mitre[0] if self.mitre else None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["display_id"] = self.display_id
        return d


def format_alert_id(alert_id: int | None, status: str) -> str:
    """``ALT-####`` while Open, ``INC-####`` once tracked (plan §0.4)."""
    if alert_id is None:
        return "ALT-NEW"
    prefix = "ALT" if status == AlertStatus.OPEN.value else "INC"
    return f"{prefix}-{alert_id}"


@dataclass(slots=True)
class Note(_Serializable):
    alert_id: int
    author_role: str
    body: str
    created_at: float = 0.0
    id: int | None = None


@dataclass(slots=True)
class YaraMatch(_Serializable):
    rule: str
    namespace: str
    severity: str
    offset: int
    length: int
    strings: list[str] = field(default_factory=list)
    author: str | None = None
    description: str | None = None
    preview_hex: str = ""
    preview_ascii: str = ""


@dataclass(slots=True)
class ScanResult(_Serializable):
    batch_id: str
    file_path: str
    file_name: str
    file_size: int
    file_type: str
    sha256: str
    verdict: str
    duration_ms: int
    scanned_at: float = 0.0
    hash_match_id: int | None = None
    yara_matches: list[YaraMatch] = field(default_factory=list)
    error: str | None = None
    alert_id: int | None = None
    id: int | None = None


@dataclass(slots=True)
class AuditEntry(_Serializable):
    ts: float
    action: str
    actor: str
    details: str
    prev_hash: str
    entry_hash: str
    id: int | None = None


@dataclass(slots=True)
class RuleFileInfo(_Serializable):
    file_name: str
    path: str
    rule_count: int
    status: str
    last_compiled_at: float
    error: str | None = None
    imported_at: float | None = None
    id: int | None = None


@dataclass(slots=True)
class LogQuery(_Serializable):
    keyword: str = ""
    severity: str | None = None
    os_source: str | None = None
    ts_from: float | None = None
    ts_to: float | None = None
    sort_desc: bool = True
    page_size: int = 50
    after: tuple[float, int] | None = None
    page_index: int = 0
    log_ids: tuple[int, ...] | None = None   # restrict to these rows (alert evidence pivot)
    ingest_source: str | None = None         # 'local_os' | 'offline_import' | 'remote_agent'


@dataclass(slots=True)
class LogPage(_Serializable):
    rows: list[LogEvent]
    total: int
    elapsed_s: float


@dataclass(slots=True)
class AlertFilter(_Serializable):
    status: str | None = None
    keyword: str = ""
    category: str | None = None
    source: str | None = None
    severity: str | None = None
    ts_from: float | None = None
    ts_to: float | None = None
    limit: int = 500
    tactic: str | None = None          # ATT&CK tactic slug, e.g. 'credential-access' (via alert_mitre)
    technique: str | None = None       # 'T1110' also matches its sub-techniques ('T1110.001')


@dataclass(slots=True)
class Kpis(_Serializable):
    total_logs: int = 0
    logs_last_hour: int = 0
    open_alerts: int = 0
    in_progress_alerts: int = 0
    critical_active: int = 0
    latest_critical_title: str | None = None


@dataclass(slots=True)
class TrendSeries(_Serializable):
    bucket_starts: list[float] = field(default_factory=list)
    logs: list[int] = field(default_factory=list)
    alerts: list[int] = field(default_factory=list)
    alerts_by_category: list[dict[str, int]] = field(default_factory=list)
