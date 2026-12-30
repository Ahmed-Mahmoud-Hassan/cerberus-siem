"""One JSON event object → ``LogEvent`` (FR-03 remote agents, FR-04 JSON import).

Accepted shapes, checked in this order:

1. **Windows-style**: an ``EventID`` plus a time (``SystemTime`` / ``TimeCreated`` / ``Timestamp``);
   event fields under ``EventData`` or flat next to the system fields (the format of the raw
   payload Cerberus itself stores). Parsed by ``WindowsLogParser``, so every rule works on it.
2. **Normalized** (the FR-06 schema, ``LogEvent.to_normalized_dict()``): ``timestamp`` and a
   ``source`` (``windows_event`` / ``linux_syslog`` / ``file_monitor``) or ``os_source``
   (``Windows`` / ``Linux``). When ``raw`` still holds the original record (a Windows payload or
   a syslog line) that record is re-parsed; otherwise the normalized fields are stored as given.

Anything else raises :class:`SchemaError` with the field at fault, so the listener can answer
HTTP 400 and the importer can count the record as skipped.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

from src.core.models import LogEvent
from src.engines.parsers import (
    FileEventParser, LinuxLogParser, ParseError, RawRecord, WindowsLogParser, _apply_sysmon_display,
)

MAX_TEXT = 8192            # per text field
MAX_RAW = 65536            # stored raw payload

OS_SOURCES = ("Windows", "Linux")
SOURCE_OS = {"windows_event": "Windows", "linux_syslog": "Linux", "file_monitor": None}
SEVERITY_WORDS = {
    "critical": "CRITICAL", "crit": "CRITICAL", "emergency": "CRITICAL", "alert": "CRITICAL",
    "high": "HIGH", "error": "HIGH", "err": "HIGH",
    "warning": "WARNING", "warn": "WARNING", "medium": "WARNING",
    "info": "INFO", "information": "INFO", "informational": "INFO", "notice": "INFO", "low": "INFO",
    "debug": "INFO", "verbose": "INFO",
}
_WIN_SYSTEM = {"EventID", "SystemTime", "TimeCreated", "Timestamp", "Channel", "Provider", "ProviderName",
               "Computer", "Host", "Level", "EventRecordID", "RecordId", "Task", "UserID", "Message", "EventData",
               "Keywords", "Opcode", "Version", "Execution", "Security", "Correlation"}

_WIN = WindowsLogParser()
_FILE = FileEventParser()


class SchemaError(ParseError):
    """The object is not a valid event; the message names the field."""


# ---------------------------------------------------------------------------------- timestamps
_DATE_ONLY = re.compile(r"^\d{4}-\d\d-\d\d$")


def parse_timestamp(value: Any, field: str = "timestamp") -> float:
    """Epoch seconds (or milliseconds), ISO-8601 with or without offset (naive = local time),
    Windows ``2026-12-09T10:10:29.6149306Z``, or ``/Date(1700000000000)/`` (PowerShell JSON)."""
    if isinstance(value, bool) or value is None:
        raise SchemaError(f"{field}: missing")
    if isinstance(value, (int, float)):
        ts = float(value)
        return ts / 1000.0 if ts > 1e12 else ts
    if isinstance(value, dict) and "SystemTime" in value:          # {"SystemTime": "..."} (XML → JSON)
        return parse_timestamp(value["SystemTime"], field)
    if not isinstance(value, str) or not value.strip():
        raise SchemaError(f"{field}: expected a time string or epoch number")
    text = value.strip()
    m = re.fullmatch(r"/Date\((-?\d+)\)/", text)
    if m:
        return int(m.group(1)) / 1000.0
    if re.fullmatch(r"-?\d+(\.\d+)?", text):
        return parse_timestamp(float(text), field)
    iso = text.replace(" ", "T", 1) if re.match(r"^\d{4}-\d\d-\d\d \d", text) else text
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:[.,](\d+))?(Z|[+-]\d\d:?\d\d)?", iso)
    if m:
        base = datetime.fromisoformat(m.group(1))
        tz = m.group(3)
        if tz:
            off = "+00:00" if tz == "Z" else (tz if ":" in tz else tz[:3] + ":" + tz[3:])
            base = datetime.fromisoformat(m.group(1) + off)
        frac = float("0." + m.group(2)) if m.group(2) else 0.0
        return base.timestamp() + frac                 # naive → local time
    if _DATE_ONLY.match(text):
        return datetime.fromisoformat(text).timestamp()
    raise SchemaError(f"{field}: unrecognised time {text[:40]!r}")


def iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def normalize_severity(value: Any, default: str = "INFO") -> str:
    if value is None or value == "":
        return default
    if isinstance(value, (int, float)) and not isinstance(value, bool):   # Windows Level 1..5 / syslog 0..7
        return {1: "CRITICAL", 2: "HIGH", 3: "WARNING"}.get(int(value), "INFO")
    text = str(value).strip()
    if text.isdigit():
        return normalize_severity(int(text), default)
    sev = SEVERITY_WORDS.get(text.lower()) or (text.upper() if text.upper() in ("CRITICAL", "HIGH", "WARNING",
                                                                            "INFO") else None)
    if sev is None:
        raise SchemaError(f"severity: unknown value {text[:20]!r}")
    return sev


# ---------------------------------------------------------------------------------- helpers
def _text(obj: dict[str, Any], *keys: str, limit: int = MAX_TEXT) -> str | None:
    for k in keys:
        if k in obj and obj[k] is not None:
            v = obj[k]
            if isinstance(v, (dict, list)):
                raise SchemaError(f"{k}: expected text, got {type(v).__name__}")
            text = str(v).strip()
            if text and text != "-":
                return text[:limit]
    return None


def _int(obj: dict[str, Any], key: str) -> int | None:
    v = obj.get(key)
    if v is None or v == "":
        return None
    try:
        return int(str(v), 0) if isinstance(v, str) else int(v)
    except (TypeError, ValueError):
        raise SchemaError(f"{key}: expected a whole number") from None


def _as_dict(raw: Any) -> dict[str, Any] | None:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.lstrip().startswith("{"):
        try:
            d = json.loads(raw)
        except ValueError:
            return None
        return d if isinstance(d, dict) else None
    return None


def _is_windows_shape(d: dict[str, Any]) -> bool:
    return "EventID" in d and any(k in d for k in ("SystemTime", "TimeCreated", "Timestamp"))


# ---------------------------------------------------------------------------------- shapes
def _from_windows(d: dict[str, Any], host_os: str | None, default_host: str | None = None) -> LogEvent | None:
    ts = parse_timestamp(d.get("SystemTime") or d.get("TimeCreated") or d.get("Timestamp"), "SystemTime")
    event_id = d.get("EventID")
    if isinstance(event_id, dict):                       # {"#text": "4625"} style XML → JSON
        event_id = event_id.get("#text") or event_id.get("value")
    if not str(event_id or "").strip().isdigit():
        raise SchemaError(f"EventID: expected a number, got {str(event_id)[:20]!r}")
    data = d.get("EventData")
    if data is None:
        data = {k: v for k, v in d.items() if k not in _WIN_SYSTEM}
    if not isinstance(data, dict):
        raise SchemaError("EventData: expected an object of field → value")
    payload = {
        "EventID": str(int(str(event_id).strip())), "SystemTime": iso_utc(ts),
        "Channel": _text(d, "Channel"), "Provider": _text(d, "Provider", "ProviderName"),
        "Computer": _text(d, "Computer", "Host"), "Level": str(d.get("Level") or "4"),
        "EventRecordID": _text(d, "EventRecordID", "RecordId"), "Task": _text(d, "Task"),
        "UserID": _text(d, "UserID"), "EventData": {str(k): v for k, v in data.items()},
    }
    if isinstance(payload["Provider"], str) and payload["Provider"].startswith("{"):
        payload["Provider"] = None
    rec = RawRecord(kind="windows", payload=payload, host_os=host_os, host=default_host,
                    meta={"message": _text(d, "Message")} if d.get("Message") else {})
    ev = _WIN.parse(rec)
    if ev is not None:
        _apply_sysmon_display(ev)
    return ev


def _from_syslog(line: str, host: str | None) -> LogEvent | None:
    ev = LinuxLogParser().parse(RawRecord(kind="linux", payload=line, host_os="Linux"))
    if ev is not None and host and not ev.host:
        ev.host = host
    return ev


def _from_normalized(obj: dict[str, Any], os_source: str, ts: float) -> LogEvent:
    severity = normalize_severity(obj.get("severity"))
    summary = _text(obj, "summary", "message", "msg", limit=1000)
    raw = obj.get("raw")
    if summary is None and isinstance(raw, str) and raw.strip():
        summary = raw.strip()[:160]
    if summary is None:
        raise SchemaError("summary/message: an event needs a message (or a raw record)")
    stored = json.dumps(obj, ensure_ascii=False, default=str)
    if len(stored) > MAX_RAW:
        raise SchemaError(f"event too large ({len(stored):,} bytes; limit {MAX_RAW:,})")
    return LogEvent(
        ts=ts, severity=severity, os_source=os_source,
        category=_text(obj, "category", limit=60) or "Remote Event",
        summary=summary, raw=stored, channel=_text(obj, "channel", limit=120),
        event_id=_text(obj, "event_id", limit=40), event_label=_text(obj, "event_label", limit=80),
        host=_text(obj, "host", "hostname", "computer", limit=255), host_os=_text(obj, "host_os", limit=80),
        source_ip=_text(obj, "src_ip", "source_ip", limit=64), dst_ip=_text(obj, "dst_ip", limit=64),
        username=_text(obj, "user", "username", limit=255), process=_text(obj, "process", limit=1024),
        pid=_int(obj, "pid"), file_path=_text(obj, "file_path", limit=1024),
        command_line=_text(obj, "command_line", limit=MAX_TEXT),
    )


def event_from_object(obj: Any, ingest_source: str = "remote_agent", default_host: str | None = None,
                      host_os: str | None = None) -> LogEvent | None:
    """Validate and convert one event. ``None`` means "valid but nothing to store" (e.g. a record
    the Windows parser deliberately skips)."""
    if not isinstance(obj, dict):
        raise SchemaError(f"event must be a JSON object, got {type(obj).__name__}")
    if _is_windows_shape(obj):
        ev = _from_windows(obj, host_os, default_host)
    else:
        if "timestamp" not in obj:
            raise SchemaError("timestamp: missing (or send a Windows-style event with EventID + SystemTime)")
        ts = parse_timestamp(obj["timestamp"])
        source = obj.get("source")
        os_source = obj.get("os_source")
        if source is not None and source not in SOURCE_OS:
            raise SchemaError(f"source: must be one of {', '.join(SOURCE_OS)}")
        if os_source is None and source is not None:
            os_source = SOURCE_OS[source]
        raw = obj.get("raw")
        raw_dict = _as_dict(raw)
        if source == "file_monitor":
            p = raw_dict or {}
            path = p.get("TargetFilename") or obj.get("file_path")
            if not path:
                raise SchemaError("file_path: a file_monitor event needs the file path")
            ev = _FILE.parse(RawRecord(kind="file", payload={
                "path": path, "event": p.get("Event", "created"), "size": p.get("SizeBytes"), "ts": ts,
                "user": p.get("User") or obj.get("user"), "watch_root": p.get("WatchRoot"),
                "src_path": p.get("SourceFilename")}, host=_text(obj, "host") or default_host, host_os=host_os))
            if os_source in OS_SOURCES:
                ev.os_source = os_source
        elif raw_dict is not None and _is_windows_shape(raw_dict):
            ev = _from_windows(raw_dict, host_os, _text(obj, "host") or default_host)
        elif os_source == "Linux" and isinstance(raw, str) and raw.strip():
            try:
                ev = _from_syslog(raw, _text(obj, "host") or default_host)
            except ParseError:
                ev = _from_normalized(obj, "Linux", ts)
        else:
            if os_source not in OS_SOURCES:
                raise SchemaError("os_source: must be 'Windows' or 'Linux' (or source windows_event / "
                                  "linux_syslog)")
            ev = _from_normalized(obj, os_source, ts)
    if ev is None:
        return None
    if ev.os_source not in OS_SOURCES:
        raise SchemaError("os_source: must be 'Windows' or 'Linux'")
    if not ev.host and default_host:
        ev.host = default_host
    ev.ingest_source = ingest_source
    return ev
