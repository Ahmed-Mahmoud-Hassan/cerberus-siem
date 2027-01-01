"""Log normalization — Strategy pattern (plan §5.1, Report §10.6).

Each parser turns one ``RawRecord`` into a normalized ``LogEvent`` (or ``None`` when
the record is intentionally skipped) and raises ``ParseError`` on malformed input.
Adding a format = one ``BaseLogParser`` subclass + one ``PARSERS`` entry (US-MOD-01).

Qt-free and side-effect free so it can be unit-tested headless.
"""
from __future__ import annotations

import html
import json
import os
import re
import socket
import sys
import time
import xml.etree.ElementTree as ET
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import PurePath
from typing import Any

from src.core.models import LogEvent


class ParseError(ValueError):
    """Malformed input; the pipeline logs it to logs/parser_errors.log and continues (US-REL-03)."""


@dataclass(slots=True)
class RawRecord:
    """One unparsed record travelling through the ingestion queue.

    kind:     parser registry key ('windows' | 'linux' | 'file')
    payload:  rendered event XML or pre-extracted dict (windows), a syslog line (linux),
              a dict ``{event, path, size, ...}`` (file)
    cursor:   (collector, channel, cursor) persisted in the same transaction as the row (ASR-08)
    """
    kind: str
    payload: Any
    channel: str | None = None
    host: str | None = None
    host_os: str | None = None
    received_at: float = field(default_factory=time.time)
    cursor: tuple[str, str, str] | None = None
    meta: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------------- helpers
_LOCAL_HOST = socket.gethostname() or "localhost"


def local_hostname() -> str:
    return _LOCAL_HOST


def _clip(text: str, n: int = 160) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[: n - 3] + "..."


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _blank(v: Any) -> bool:
    return v is None or str(v).strip() in ("", "-", "%%1793", "NULL SID")


def _val(d: dict[str, Any], *keys: str) -> str | None:
    for k in keys:
        v = d.get(k)
        if not _blank(v):
            return str(v).strip()
    return None


def _int_or_none(v: Any) -> int | None:
    """Decimal integer field → int; anything else → None (never raises)."""
    if v is None:
        return None
    try:
        text = str(v).strip()
        return int(text) if text.isdigit() else None
    except (TypeError, ValueError):
        return None


def _hex_or_int(v: Any) -> int | None:
    """Security-log process ids are hex (``0x1a2c``); Sysmon's are decimal. Never raises."""
    if v is None:
        return None
    text = str(v).strip().lower()
    try:
        if text.startswith("0x"):
            return int(text, 16)
        return int(text) if text.isdigit() else None
    except ValueError:
        return None


_EXE_IN_CMD = re.compile(r"^(.+?\.(?:exe|com|bat|cmd|ps1|vbs|js|scr|dll|sys|msi|hta))(?:\s|$)", re.I)


def _path_from_cmd(cmd: Any) -> str | None:
    """Executable path at the start of a command line (``"C:\\a b\\x.exe" -k`` → ``C:\\a b\\x.exe``)."""
    if cmd is None:
        return None
    text = str(cmd).strip()
    if not text:
        return None
    if text[0] == '"':
        end = text.find('"', 1)
        return text[1:end].strip() or None if end > 1 else None
    m = _EXE_IN_CMD.match(text)
    if m:
        return m.group(1)
    return text.split()[0]


def parse_windows_time(value: str) -> float:
    """``2026-12-09T10:10:29.6149306Z`` (7 fractional digits) → epoch seconds."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:?\d\d)?$", value.strip())
    if not m:
        raise ParseError(f"bad SystemTime {value!r}")
    base = datetime.fromisoformat(m.group(1) + (m.group(3) or "Z").replace("Z", "+00:00"))
    frac = float("0." + m.group(2)) if m.group(2) else 0.0
    return base.timestamp() + frac


# ---------------------------------------------------------------------------------- base
class BaseLogParser(ABC):
    source: str = ""

    @abstractmethod
    def parse(self, raw: RawRecord) -> LogEvent | None:
        """Return a normalized event, ``None`` to skip, or raise ``ParseError``."""


# ---------------------------------------------------------------------------------- Windows
_EVT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_LEVEL_SEVERITY = {"1": "CRITICAL", "2": "HIGH", "3": "WARNING", "4": "INFO", "0": "INFO", "5": "INFO"}
_LOGON_FAILURE_IDS = {"4625", "4771", "4776"}
# 4776 / 4771 carry a status code; 0x0 means success.
_SUCCESS_STATUS = {"0x0", "0x00000000", "0"}


@dataclass(slots=True)
class _WinEvent:
    event_id: str
    provider: str
    channel: str
    computer: str
    level: str
    ts: float
    record_id: str | None
    task: str | None
    user_sid: str | None
    data: dict[str, Any]
    message: str | None

    def provider_key(self) -> str:
        """Event ids collide across providers (Sysmon, and System-log ids such as 104), so those
        handlers are keyed by provider; every other handler is keyed "*"."""
        return _PROVIDER_KEYS.get(self.provider, "*")


_PROVIDER_KEYS = {"Microsoft-Windows-Sysmon": "sysmon", "Microsoft-Windows-Eventlog": "eventlog",
                  "Microsoft-Windows-Windows Defender": "defender"}


_FAST_SYSTEM = {
    "EventID": re.compile(r"<EventID(?:\s[^>]*)?>(\d+)</EventID>"),
    "Provider": re.compile(r"<Provider\s[^>]*?Name=['\"]([^'\"]*)['\"]"),
    "Channel": re.compile(r"<Channel>([^<]*)</Channel>"),
    "Computer": re.compile(r"<Computer>([^<]*)</Computer>"),
    "Level": re.compile(r"<Level>(\d+)</Level>"),
    "Task": re.compile(r"<Task>(\d+)</Task>"),
    "EventRecordID": re.compile(r"<EventRecordID>(\d+)</EventRecordID>"),
    "SystemTime": re.compile(r"<TimeCreated\s[^>]*?SystemTime=['\"]([^'\"]+)['\"]"),
    "UserID": re.compile(r"<Security\s[^>]*?UserID=['\"]([^'\"]+)['\"]"),
}
_FAST_EVENTDATA = re.compile(r"<EventData>(.*?)</EventData>", re.S)
_FAST_DATA = re.compile(r"<Data Name=['\"]([^'\"]+)['\"]\s*(?:/>|>(.*?)</Data>)", re.S)
_FAST_ANY_DATA = re.compile(r"<Data[\s>/]")


def _fast_windows_xml(xml_text: str) -> dict[str, Any] | None:
    """Regex fast path for the regular EvtRender shape (≈5× faster than building an XML tree).
    Returns None when the event needs the full parser (UserData, unnamed Data, entities…)."""
    if "<UserData>" in xml_text or "<System>" not in xml_text or not xml_text.rstrip().endswith("</Event>"):
        return None
    out: dict[str, Any] = {}
    for key, rx in _FAST_SYSTEM.items():
        m = rx.search(xml_text)
        out[key] = m.group(1) if m else None
    if out["EventID"] is None or out["SystemTime"] is None:
        return None
    data: dict[str, Any] = {}
    ed = _FAST_EVENTDATA.search(xml_text)
    if ed:
        body = ed.group(1)
        named = _FAST_DATA.findall(body)
        if len(named) != len(_FAST_ANY_DATA.findall(body)):
            return None  # unnamed <Data> elements → full parser keeps their order
        for name, value in named:
            if "<" in value:
                return None
            data[name] = html.unescape(value).strip() if "&" in value else value.strip()
    for key in ("Provider", "Channel", "Computer"):
        if out[key] and "&" in out[key]:
            out[key] = html.unescape(out[key])
    out["EventData"] = data
    return out


def windows_xml_to_dict(xml_text: str) -> dict[str, Any]:
    """Flatten rendered event XML (EvtRenderEventXml) into System + EventData/UserData fields."""
    fast = _fast_windows_xml(xml_text)
    if fast is not None:
        return fast
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ParseError(f"invalid event XML: {exc}") from exc
    system = root.find(f"{_EVT_NS}System")
    if system is None:
        raise ParseError("event XML has no <System> element")

    def text(tag: str) -> str | None:
        el = system.find(f"{_EVT_NS}{tag}")
        return el.text if el is not None and el.text is not None else None

    provider_el = system.find(f"{_EVT_NS}Provider")
    time_el = system.find(f"{_EVT_NS}TimeCreated")
    sec_el = system.find(f"{_EVT_NS}Security")
    out: dict[str, Any] = {
        "EventID": text("EventID"),
        "Provider": provider_el.get("Name") if provider_el is not None else None,
        "Channel": text("Channel"),
        "Computer": text("Computer"),
        "Level": text("Level"),
        "Task": text("Task"),
        "EventRecordID": text("EventRecordID"),
        "SystemTime": time_el.get("SystemTime") if time_el is not None else None,
        "UserID": sec_el.get("UserID") if sec_el is not None else None,
    }
    data: dict[str, Any] = {}
    event_data = root.find(f"{_EVT_NS}EventData")
    if event_data is not None:
        unnamed = 0
        for el in event_data.findall(f"{_EVT_NS}Data"):
            name = el.get("Name")
            if not name:
                if el.text is None:
                    continue
                name = f"Data{unnamed}"
                unnamed += 1
            data[name] = (el.text or "").strip()
    user_data = root.find(f"{_EVT_NS}UserData")
    if user_data is not None:
        for container in user_data:
            for el in container:
                data[el.tag.split("}")[-1]] = (el.text or "").strip()
    out["EventData"] = data
    return out


class WindowsLogParser(BaseLogParser):
    """Rendered Windows event (XML string or pre-extracted dict) → LogEvent (plan §5.1)."""

    source = "Windows"

    def parse(self, raw: RawRecord) -> LogEvent | None:
        payload = raw.payload
        if isinstance(payload, (bytes, str)):
            text = payload.decode("utf-8", "replace") if isinstance(payload, bytes) else payload
            if not text.strip():
                return None
            d = windows_xml_to_dict(text)
        elif isinstance(payload, dict):
            d = payload
        else:
            raise ParseError(f"unsupported Windows payload type {type(payload).__name__}")

        event_id = _val(d, "EventID")
        if event_id is None or not str(event_id).strip().isdigit():
            raise ParseError(f"missing/invalid EventID: {d.get('EventID')!r}")
        if not d.get("SystemTime"):
            raise ParseError("missing TimeCreated/SystemTime")
        ev = _WinEvent(
            event_id=str(int(event_id)), provider=d.get("Provider") or "Unknown",
            channel=d.get("Channel") or raw.channel or "Unknown",
            computer=d.get("Computer") or raw.host or local_hostname(),
            level=str(d.get("Level") or "4"), ts=parse_windows_time(str(d["SystemTime"])),
            record_id=d.get("EventRecordID"), task=d.get("Task"), user_sid=d.get("UserID"),
            data=dict(d.get("EventData") or {}), message=raw.meta.get("message") or d.get("Message"),
        )
        handler = _WIN_HANDLERS.get((ev.provider_key(), ev.event_id)) or _WIN_HANDLERS.get(("*", ev.event_id))
        fields = handler(ev) if handler else _win_generic(ev)
        if fields is None:
            return None
        payload_json = {"Timestamp": _iso(ev.ts), "Host": ev.computer, "Channel": ev.channel,
                        "Provider": ev.provider, "EventID": int(ev.event_id), "EventRecordID": ev.record_id,
                        "Level": ev.level}
        if ev.task not in (None, "0"):
            payload_json["Task"] = ev.task
        payload_json.update(ev.data)
        if ev.message and not handler:
            payload_json["Message"] = ev.message.strip()
        return LogEvent(
            ts=ev.ts, os_source="Windows", channel=ev.channel, event_id=ev.event_id,
            host=ev.computer.split(".")[0].upper() if ev.computer else None,
            host_os=raw.host_os, raw=json.dumps(payload_json, indent=2, ensure_ascii=False, default=str),
            **fields,
        )


def _win_user(ev: _WinEvent, *keys: str) -> str | None:
    user = _val(ev.data, *keys)
    return user.split("\\")[-1] if user else None


def _win_logon_success(ev: _WinEvent) -> dict[str, Any]:
    user = _win_user(ev, "TargetUserName")
    ip = _val(ev.data, "IpAddress") or "Local"
    lt = _val(ev.data, "LogonType") or "?"
    proc_path = _val(ev.data, "ProcessName")
    return dict(severity="INFO", category="Authentication", event_label="Successful Logon",
                source_ip=ip, username=user, process=proc_path or "winlogon.exe",
                pid=_hex_or_int(_val(ev.data, "ProcessId")), file_path=proc_path,
                summary=f"Successful logon for {user or 'unknown'} from {ip} (LogonType {lt})")


def _win_explicit_logon(ev: _WinEvent) -> dict[str, Any]:
    user = _win_user(ev, "TargetUserName")
    actor = _win_user(ev, "SubjectUserName")
    ip = _val(ev.data, "IpAddress") or "Local"
    target = _val(ev.data, "TargetServerName")
    proc_path = _val(ev.data, "ProcessName")
    return dict(severity="INFO", category="Authentication", event_label="Explicit Credential Logon",
                source_ip=ip, username=user, process=proc_path, file_path=proc_path,
                pid=_hex_or_int(_val(ev.data, "ProcessId")),
                summary=f"Explicit credentials for {user or 'unknown'} used by {actor or 'unknown'}"
                        + (f" to {target}" if target else ""))


def _win_special_privileges(ev: _WinEvent) -> dict[str, Any]:
    user = _win_user(ev, "SubjectUserName")
    return dict(severity="INFO", category="Authentication", event_label="Special Privileges Assigned",
                username=user, source_ip="Local",
                summary=f"Special privileges assigned to new logon for {user or 'unknown'}")


def _win_task_created(ev: _WinEvent) -> dict[str, Any]:
    task = _val(ev.data, "TaskName") or "unknown"
    user = _win_user(ev, "SubjectUserName")
    content = _val(ev.data, "TaskContent") or ""
    cmd = re.search(r"<Command>(.*?)</Command>", content, re.S)
    args = re.search(r"<Arguments>(.*?)</Arguments>", content, re.S)
    command = html.unescape(cmd.group(1).strip()) if cmd else None
    full = " ".join(x for x in (command, html.unescape(args.group(1).strip()) if args else None) if x) or None
    return dict(severity="WARNING", category="System", event_label="Scheduled Task Created",
                username=user, process=command, command_line=full, file_path=_path_from_cmd(command),
                summary=f"Scheduled task created: {task}" + (f" ({_clip(full, 80)})" if full else ""))


def _win_logon_failure(ev: _WinEvent) -> dict[str, Any]:
    data = ev.data
    status = (_val(data, "Status", "FailureCode") or "").lower()
    user = _win_user(ev, "TargetUserName")
    ip = _val(data, "IpAddress", "Workstation") or "Local"
    if ev.event_id in ("4776", "4771") and status in _SUCCESS_STATUS:
        return dict(severity="INFO", category="Authentication", event_label="Credential Validation",
                    source_ip=ip, username=user, process=_val(data, "PackageName") or "lsass.exe",
                    summary=f"Credential validation succeeded for {user or 'unknown'}")
    label = {"4625": "Failed Logon", "4771": "Kerberos Pre-Auth Failed", "4776": "NTLM Validation Failed"}[ev.event_id]
    sub = _val(data, "SubStatus")
    process = _val(data, "ProcessName", "LogonProcessName", "PackageName") or "lsass.exe"
    summary = f"Failed login for {user or 'unknown'} from {ip}"
    if sub:
        summary += f" (SubStatus {sub})"
    return dict(severity="HIGH", category="Auth Failure", event_label=label, source_ip=ip, username=user,
                process=process, pid=_hex_or_int(_val(data, "ProcessId")), file_path=_val(data, "ProcessName"),
                summary=summary)


def _win_process(ev: _WinEvent) -> dict[str, Any]:
    cmd_line = _val(ev.data, "CommandLine")
    image = _val(ev.data, "NewProcessName", "Image")
    cmd = cmd_line or image or "unknown"
    user = _val(ev.data, "SubjectUserName", "User")
    pid = _hex_or_int(_val(ev.data, "NewProcessId")) if ev.event_id == "4688" else \
        _int_or_none(_val(ev.data, "ProcessId"))
    return dict(severity="INFO", category="Process Execution", event_label="Process Creation",
                username=user.split("\\")[-1] if user else None, process=cmd, source_ip="Local",
                pid=pid, command_line=cmd_line, file_path=image, summary=_clip(cmd, 140))


def _sysmon_network(ev: _WinEvent) -> dict[str, Any]:
    image = _val(ev.data, "Image")
    user = _val(ev.data, "User")
    src, dst = _val(ev.data, "SourceIp"), _val(ev.data, "DestinationIp")
    port = _val(ev.data, "DestinationPort")
    name = PurePath(image).name if image else "unknown"
    return dict(severity="INFO", category="Network Connection", event_label="Network Connection",
                process=name, file_path=image, pid=_int_or_none(_val(ev.data, "ProcessId")),
                username=user.split("\\")[-1] if user else None, source_ip=src or "Local", dst_ip=dst,
                summary=f"{name} connected to {dst or '?'}" + (f":{port}" if port else ""))


def _sysmon_process_access(ev: _WinEvent) -> dict[str, Any]:
    src, target = _val(ev.data, "SourceImage"), _val(ev.data, "TargetImage")
    access = _val(ev.data, "GrantedAccess") or "?"
    user = _val(ev.data, "SourceUser")
    src_name = PurePath(src).name if src else "unknown"
    target_name = PurePath(target).name if target else "unknown"
    return dict(severity="INFO", category="Process Access", event_label="Process Access",
                process=src_name, file_path=src, pid=_int_or_none(_val(ev.data, "SourceProcessId")),
                username=user.split("\\")[-1] if user else None, source_ip="Local",
                summary=f"{src_name} opened {target_name} (access {access})")


def _sysmon_registry_set(ev: _WinEvent) -> dict[str, Any]:
    key = _val(ev.data, "TargetObject") or "unknown key"
    details = _val(ev.data, "Details") or ""
    image = _val(ev.data, "Image")
    user = _val(ev.data, "User")
    return dict(severity="INFO", category="Registry", event_label="Registry Value Set",
                process=PurePath(image).name if image else None, file_path=image, source_ip="Local",
                pid=_int_or_none(_val(ev.data, "ProcessId")),
                username=user.split("\\")[-1] if user else None,
                summary=_clip(f"Set {key} = {details}", 160))


def _defender_path(raw: str | None) -> str | None:
    """Defender 'Path': 'file:_C:\\x\\a.exe; process:_pid:1,ProcessStart:2' → 'C:\\x\\a.exe'
    (the first file / container entry; the inner file of an archive keeps the archive path)."""
    if not raw:
        return None
    for part in raw.split(";"):
        part = part.strip()
        m = re.match(r"(?:containerfile|file|webfile):_(.+)", part, re.I)
        if m:
            path = m.group(1).split("->")[0].split("|")[0].strip()
            return path or None
    return None


def _defender_detection(ev: _WinEvent) -> dict[str, Any]:
    threat = _val(ev.data, "Threat Name") or "unknown threat"
    path = _defender_path(_val(ev.data, "Path"))
    user = _val(ev.data, "Detection User")
    action = _val(ev.data, "Action Name")
    proc = _val(ev.data, "Process Name")
    label = "Defender Malware Detected" if ev.event_id == "1116" else "Defender Action Taken"
    what = f"Microsoft Defender detected {threat}" + (f" in {path}" if path else "")
    if ev.event_id == "1117" and action:
        what += f" (action: {action})"
    return dict(severity="HIGH", category="Malware", event_label=label, file_path=path,
                process=PurePath(proc).name if proc and proc.lower() != "unknown" else None,
                username=user.split("\\")[-1] if user else None, source_ip="Local", summary=_clip(what, 200))


def _defender_rtp_off(ev: _WinEvent) -> dict[str, Any]:
    return dict(severity="HIGH", category="Security Audit", event_label="Defender Real-time Protection Disabled",
                source_ip="Local", summary="Microsoft Defender real-time protection was turned off")


def _defender_config(ev: _WinEvent) -> dict[str, Any]:
    new, old = _val(ev.data, "New Value"), _val(ev.data, "Old Value")
    change = f"{new}" if new else f"removed {old or 'a setting'}"
    return dict(severity="INFO", category="Security Audit", event_label="Defender Configuration Changed",
                source_ip="Local", summary=_clip(f"Defender setting changed: {change}", 200))


def _win_scriptblock(ev: _WinEvent) -> dict[str, Any] | None:
    script = _val(ev.data, "ScriptBlockText")
    if script is None:
        return None
    sev = _LEVEL_SEVERITY.get(ev.level, "INFO")
    return dict(severity="WARNING" if sev in ("WARNING", "HIGH", "CRITICAL") else "INFO",
                category="Process Execution", event_label="Script Block Logging",
                process="powershell.exe", source_ip="Local", file_path=_val(ev.data, "Path"),
                summary=f"ScriptBlock executed: {_clip(script, 100)}")


def _sysmon_file_create(ev: _WinEvent) -> dict[str, Any]:
    path = _val(ev.data, "TargetFilename") or "unknown"
    image = _val(ev.data, "Image")
    user = _val(ev.data, "User")
    return dict(severity="INFO", category="File System", event_label="FileCreate",
                file_path=path, process=PurePath(image).name if image else None, source_ip="Local",
                pid=_int_or_none(_val(ev.data, "ProcessId")),
                username=user.split("\\")[-1] if user else None, summary=f"Created {path}")


def _win_service_state(ev: _WinEvent) -> dict[str, Any]:
    svc, state = _val(ev.data, "param1") or "unknown", _val(ev.data, "param2") or "unknown"
    return dict(severity="INFO", category="System", event_label="Service State Change",
                process="services.exe", summary=f"The {svc} service entered the {state} state.")


def _win_service_installed(ev: _WinEvent) -> dict[str, Any]:
    svc = _val(ev.data, "ServiceName") or "unknown"
    image = _val(ev.data, "ImagePath", "ImageFile")
    return dict(severity="WARNING", category="System", event_label="Service Installed",
                process=image, command_line=image, file_path=_path_from_cmd(image),
                summary=f"New service installed: {svc} ({image or 'no image path'})")


def _win_share(ev: _WinEvent) -> dict[str, Any]:
    ip = _val(ev.data, "IpAddress") or "Local"
    share = _val(ev.data, "ShareName") or "?"
    return dict(severity="WARNING", category="Network Share", event_label="Network Share Access",
                source_ip=ip, username=_val(ev.data, "SubjectUserName"), process="System",
                summary=f"SMB session to {share} from {ip}")


def _win_log_cleared(ev: _WinEvent) -> dict[str, Any]:
    user = _val(ev.data, "SubjectUserName")
    if ev.event_id == "104":   # System log, provider Eventlog: any other log was cleared
        log = _val(ev.data, "Channel") or "an event"
        return dict(severity="CRITICAL", category="System", event_label="Event Log Cleared",
                    username=user, summary=f"The {log} log was cleared by {user or 'unknown'}")
    return dict(severity="CRITICAL", category="System", event_label="Audit Log Cleared",
                username=user, summary=f"The security audit log was cleared by {user or 'unknown'}")


# 4719 carries message-table codes: audit category and the change made
_AUDIT_CATEGORIES = {
    "%%8272": "System", "%%8273": "Logon/Logoff", "%%8274": "Object Access", "%%8275": "Privilege Use",
    "%%8276": "Detailed Tracking", "%%8277": "Policy Change", "%%8278": "Account Management",
    "%%8279": "DS Access", "%%8280": "Account Logon",
}
_AUDIT_CHANGES = {"%%8448": "Success removed", "%%8449": "Success added",
                  "%%8450": "Failure removed", "%%8451": "Failure added"}


def _win_audit_policy(ev: _WinEvent) -> dict[str, Any]:
    user = _val(ev.data, "SubjectUserName")
    cat = _val(ev.data, "CategoryId") or ""
    cat_name = _AUDIT_CATEGORIES.get(cat, cat or "unknown category")
    raw_changes = _val(ev.data, "AuditPolicyChanges") or ""
    changes = [_AUDIT_CHANGES.get(c.strip(), c.strip()) for c in raw_changes.split(",") if c.strip()]
    removed = any("removed" in c.lower() for c in changes)
    return dict(severity="HIGH" if removed else "WARNING", category="Security Audit",
                event_label="Audit Policy Changed", username=user,
                summary=f"Audit policy changed for {cat_name}: {', '.join(changes) or 'no detail'}"
                        + (f" (by {user})" if user else ""))


def _win_account_change(ev: _WinEvent) -> dict[str, Any]:
    labels = {"4720": "User Account Created", "4732": "Member Added to Local Group",
              "4728": "Member Added to Global Group", "4740": "User Account Locked Out"}
    actor = _val(ev.data, "SubjectUserName")
    label = labels[ev.event_id]
    if ev.event_id in ("4728", "4732"):
        # TargetUserName is the group here; the member is a DN (often "-" for local accounts) or a SID
        group = _val(ev.data, "TargetUserName") or "unknown group"
        sid = _val(ev.data, "MemberSid")
        member = _member_name(_val(ev.data, "MemberName")) or _sid_name(sid, ev.computer) or sid
        return dict(severity="HIGH", category="Account Management", event_label=label, username=member,
                    summary=f"{label}: {member or 'unknown'} added to {group}" + (f" (by {actor})" if actor else ""))
    target = _val(ev.data, "TargetUserName")
    if ev.event_id == "4720" and target:
        _remember_sid(_val(ev.data, "TargetSid"), target)
    return dict(severity="HIGH" if ev.event_id == "4740" else "WARNING",
                category="Account Management", event_label=label, username=target,
                summary=f"{label}: {target or 'unknown'}" + (f" (by {actor})" if actor else ""))


# Local group members are logged by SID only (MemberName "-"). Names come from account-creation
# events seen earlier (4720 carries both) or, for this machine's own events, a local SID lookup.
_SID_NAMES: dict[str, str | None] = {}
_SID_CACHE_MAX = 4096


def _remember_sid(sid: str | None, name: str) -> None:
    if sid and sid.upper().startswith("S-1-"):
        if len(_SID_NAMES) >= _SID_CACHE_MAX:
            _SID_NAMES.clear()
        _SID_NAMES[sid.upper()] = name


def _sid_name(sid: str | None, computer: str | None) -> str | None:
    if not sid or not sid.upper().startswith("S-1-"):
        return None
    key = sid.upper()
    if key in _SID_NAMES:
        return _SID_NAMES[key]
    name = None
    local = (computer or "").split(".")[0].upper() == local_hostname().split(".")[0].upper()
    if local and sys.platform == "win32":
        try:
            import win32security  # type: ignore[import-not-found]
            name = win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid(sid))[0] or None
        except Exception:      # deleted account, domain unreachable, no pywin32
            name = None
        if len(_SID_NAMES) >= _SID_CACHE_MAX:
            _SID_NAMES.clear()
        _SID_NAMES[key] = name
    return name


def _member_name(dn: str | None) -> str | None:
    """'CN=Jane Doe,OU=Staff,DC=corp,DC=local' → 'Jane Doe'; '-' → None."""
    if not dn or dn.strip() == "-":
        return None
    m = re.match(r"\s*CN=((?:\\,|[^,])+)", dn, re.I)
    return m.group(1).replace("\\,", ",") if m else dn


def _win_generic(ev: _WinEvent) -> dict[str, Any]:
    sev = _LEVEL_SEVERITY.get(ev.level, "INFO")
    if ev.message:
        summary = _clip(ev.message, 160)
    else:
        values = [f"{v}" for v in ev.data.values() if v and len(str(v)) < 80][:3]
        summary = _clip(f"{ev.provider} event {ev.event_id}" + (f": {', '.join(values)}" if values else ""))
    channel = ev.channel
    category = ("Process Execution" if "PowerShell" in channel else
                "Security Audit" if channel == "Security" else
                "Application" if channel == "Application" else "System")
    return dict(severity=sev, category=category, event_label=ev.provider.replace("Microsoft-Windows-", ""),
                summary=summary or f"{ev.provider} event {ev.event_id}")


_WIN_HANDLERS: dict[tuple[str, str], Any] = {
    ("*", "4624"): _win_logon_success,
    ("*", "4648"): _win_explicit_logon,
    ("*", "4672"): _win_special_privileges,
    ("*", "4698"): _win_task_created,
    ("*", "4625"): _win_logon_failure,
    ("*", "4771"): _win_logon_failure,
    ("*", "4776"): _win_logon_failure,
    ("*", "4688"): _win_process,
    ("*", "4104"): _win_scriptblock,
    ("*", "7036"): _win_service_state,
    ("*", "7045"): _win_service_installed,
    ("*", "5140"): _win_share,
    ("*", "1102"): _win_log_cleared,
    ("eventlog", "104"): _win_log_cleared,
    ("*", "4719"): _win_audit_policy,
    ("*", "4720"): _win_account_change,
    ("*", "4728"): _win_account_change,
    ("*", "4732"): _win_account_change,
    ("*", "4740"): _win_account_change,
    ("sysmon", "1"): _win_process,
    ("sysmon", "3"): _sysmon_network,
    ("sysmon", "11"): _sysmon_file_create,
    ("sysmon", "10"): _sysmon_process_access,
    ("sysmon", "13"): _sysmon_registry_set,
    ("defender", "1116"): _defender_detection,
    ("defender", "1117"): _defender_detection,
    ("defender", "5001"): _defender_rtp_off,
    ("defender", "5007"): _defender_config,
}
# Event ids rendered with a dedicated handler: the collector skips the (slow)
# EvtFormatMessage call for these.
WINDOWS_MAPPED_IDS: frozenset[str] = frozenset(eid for (_p, eid) in _WIN_HANDLERS if _p == "*")


# ---------------------------------------------------------------------------------- Linux syslog
_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}
_RFC3164 = re.compile(
    r"^(?:<\d{1,3}>)?(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d\d:\d\d:\d\d)\s+"
    r"(?P<host>\S+)\s+(?P<prog>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$")
_ISO_SYSLOG = re.compile(
    r"^(?:<\d{1,3}>)?(?P<iso>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+"
    r"(?P<host>\S+)\s+(?P<prog>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$")
_RFC5424 = re.compile(
    r"^<\d{1,3}>1\s+(?P<iso>\S+)\s+(?P<host>\S+)\s+(?P<prog>\S+)\s+(?P<pid>\S+)\s+\S+\s+"
    r"(?:-|\[.*?\])\s?(?P<msg>.*)$")


def _parse_iso(value: str) -> float:
    v = value.replace("Z", "+00:00")
    if re.search(r"[+-]\d{4}$", v):
        v = v[:-2] + ":" + v[-2:]
    try:
        dt = datetime.fromisoformat(v)
    except ValueError as exc:
        raise ParseError(f"bad ISO timestamp {value!r}") from exc
    return dt.timestamp()  # naive values are local time


def _parse_3164_time(mon: str, day: str, hms: str, now: float) -> float:
    if mon not in _MONTHS:
        raise ParseError(f"bad month {mon!r}")
    year = datetime.fromtimestamp(now).year
    h, m, s = (int(x) for x in hms.split(":"))
    try:
        dt = datetime(year, _MONTHS[mon], int(day), h, m, s)
    except ValueError as exc:
        raise ParseError(f"bad syslog date: {exc}") from exc
    ts = dt.timestamp()
    if ts > now + 86400:  # December line read in January
        ts = dt.replace(year=year - 1).timestamp()
    return ts


_LinuxRule = tuple[re.Pattern[str], Any]


def _ssh_failed(m: re.Match[str], prog: str) -> dict[str, Any]:
    invalid, user, ip = m.group("invalid"), m.group("user"), m.group("ip")
    who = f"invalid user {user}" if invalid else user
    return dict(severity="HIGH", category="Authentication", event_label="Failed Password",
                username=user, source_ip=ip, process="sshd",
                summary=f"Failed SSH {m.group('method')} for {who} from {ip}")


def _ssh_invalid(m: re.Match[str], prog: str) -> dict[str, Any]:
    return dict(severity="WARNING", category="Authentication", event_label="Invalid User",
                username=m.group("user"), source_ip=m.group("ip"), process="sshd",
                summary=f"SSH connection attempt for invalid user {m.group('user')} from {m.group('ip')}")


def _ssh_accepted(m: re.Match[str], prog: str) -> dict[str, Any]:
    return dict(severity="INFO", category="Authentication", event_label="Accepted Login",
                username=m.group("user"), source_ip=m.group("ip"), process="sshd",
                summary=f"Accepted SSH {m.group('method')} for {m.group('user')} from {m.group('ip')}")


def _pam_failure(m: re.Match[str], prog: str) -> dict[str, Any]:
    svc = m.group("svc")
    msg = m.string
    user = (re.search(r"\buser=(\S+)", msg) or re.search(r"\blogname=(\S+)", msg))
    rhost = re.search(r"\brhost=(\S+)", msg)
    name = user.group(1) if user else None
    return dict(severity="WARNING", category="Authentication", event_label="Authentication Failure",
                username=name, source_ip=rhost.group(1) if rhost else None, process=svc,
                summary=f"{svc} authentication failure for {name or 'unknown'}"
                        + (f" from {rhost.group(1)}" if rhost else ""))


def _sudo_incorrect(m: re.Match[str], prog: str) -> dict[str, Any]:
    return dict(severity="WARNING", category="Authentication", event_label="Sudo Failure",
                username=m.group("user"), process="sudo",
                summary=f"sudo: {m.group('n')} incorrect password attempt(s) by {m.group('user')}")


def _sudo_command(m: re.Match[str], prog: str) -> dict[str, Any]:
    cmd = m.group("cmd").strip()
    return dict(severity="INFO", category="Authentication", event_label="Sudo Command",
                username=m.group("user"), process=f"sudo {cmd}", command_line=cmd,
                summary=f"sudo session opened for {m.group('user')} (COMMAND={cmd})")


def _session_opened(m: re.Match[str], prog: str) -> dict[str, Any]:
    return dict(severity="INFO", category="Authentication", event_label="Session Opened",
                username=m.group("user"), process=prog,
                summary=f"{m.group('svc')} session opened for user {m.group('user')}")


def _cron(m: re.Match[str], prog: str) -> dict[str, Any]:
    return dict(severity="INFO", category="System", event_label="Cron Job", username=m.group("user"),
                process=m.group("cmd"), command_line=m.group("cmd"),
                summary=None)  # summary = raw CRON line (mono in the table)


def _crontab_change(m: re.Match[str], prog: str) -> dict[str, Any]:
    action = m.group("action")
    return dict(severity="WARNING" if action in ("REPLACE", "BEGIN EDIT") else "INFO", category="System",
                event_label=f"Crontab {action.title()}", username=m.group("user"), process="crontab",
                summary=f"crontab {action} for {m.group('target')} by {m.group('user')}")


def _ufw(m: re.Match[str], prog: str) -> dict[str, Any]:
    action = m.group("action")
    msg = m.string
    field_vals = {k: v for k, v in re.findall(r"\b(IN|SRC|DST|DPT|SPT|PROTO)=(\S*)", msg)}
    parts = [f"UFW {action}"] + [f"{k}={field_vals[k]}" for k in ("IN", "SRC", "DPT", "PROTO") if field_vals.get(k)]
    return dict(severity="WARNING" if action == "BLOCK" else "INFO", category="Firewall",
                event_label=f"UFW {action}", source_ip=field_vals.get("SRC"), process="kernel",
                dst_ip=field_vals.get("DST") or None, summary=" ".join(parts))


def _new_user(m: re.Match[str], prog: str) -> dict[str, Any]:
    return dict(severity="WARNING", category="Account Management", event_label="User Created",
                username=m.group("user"), process=prog, summary=f"New local user created: {m.group('user')}")


_LINUX_RULES: list[tuple[str | None, re.Pattern[str], Any]] = [
    ("sshd", re.compile(r"Failed (?P<method>password|publickey) for (?P<invalid>invalid user )?(?P<user>\S+) "
                        r"from (?P<ip>\S+)"), _ssh_failed),
    ("sshd", re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>\S+)"), _ssh_invalid),
    ("sshd", re.compile(r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
                        r"from (?P<ip>\S+)"), _ssh_accepted),
    ("sudo", re.compile(r"^\s*(?P<user>\S+) : (?P<n>\d+) incorrect password attempts?"), _sudo_incorrect),
    ("sudo", re.compile(r"^\s*(?P<user>\S+) : .*?COMMAND=(?P<cmd>.+)$"), _sudo_command),
    (None, re.compile(r"pam_unix\((?P<svc>[\w-]+):auth\): authentication failure"), _pam_failure),
    (None, re.compile(r"pam_unix\((?P<svc>[\w-]+):session\): session opened for user (?P<user>[^\s(]+)"),
     _session_opened),
    ("CRON", re.compile(r"^\((?P<user>[^)]+)\) CMD \((?P<cmd>.*)\)\s*$"), _cron),
    ("crontab", re.compile(r"^\((?P<user>[^)]+)\) (?P<action>REPLACE|BEGIN EDIT|END EDIT|LIST|DELETE) "
                           r"\((?P<target>[^)]+)\)"), _crontab_change),
    (None, re.compile(r"\[UFW (?P<action>ALLOW|BLOCK|AUDIT|LIMIT BLOCK)\]"), _ufw),
    (None, re.compile(r"new user: name=(?P<user>[^,\s]+)"), _new_user),
]
_GENERIC_HIGH = re.compile(r"\b(panic|segfault|out of memory|oom-kill|killed process)\b", re.I)
_GENERIC_WARN = re.compile(r"\b(error|failed|failure|denied|refused)\b", re.I)
_AUTH_PROGRAMS = {"sshd", "sudo", "su", "login", "passwd", "useradd", "usermod", "groupadd", "systemd-logind"}


class LinuxLogParser(BaseLogParser):
    """Syslog line (RFC3164, ISO-8601 rsyslog, or RFC5424) → LogEvent via a regex table (plan §5.1)."""

    source = "Linux"

    def __init__(self, now: Any = time.time) -> None:
        self._now = now

    def parse(self, raw: RawRecord) -> LogEvent | None:
        line = raw.payload
        if isinstance(line, bytes):
            line = line.decode("utf-8", "replace")
        if not isinstance(line, str):
            raise ParseError(f"unsupported Linux payload type {type(line).__name__}")
        line = line.rstrip("\r\n")
        if not line.strip():
            return None
        m = _RFC5424.match(line) or _ISO_SYSLOG.match(line)
        if m:
            ts = _parse_iso(m.group("iso"))
        else:
            m = _RFC3164.match(line)
            if not m:
                raise ParseError("line does not match RFC3164/RFC5424 syslog formats")
            ts = _parse_3164_time(m.group("mon"), m.group("day"), m.group("time"), self._now())
        host, prog, pid, msg = m.group("host"), m.group("prog"), m.group("pid"), m.group("msg")
        if pid in (None, "-"):
            pid = None
        prog_key = prog.split("/")[-1]

        fields: dict[str, Any] | None = None
        for want, pattern, handler in _LINUX_RULES:
            if want is not None and prog_key != want:
                continue
            hit = pattern.search(msg)
            if hit:
                fields = handler(hit, prog_key)
                break
        if fields is None:
            sev = "HIGH" if _GENERIC_HIGH.search(msg) else "WARNING" if _GENERIC_WARN.search(msg) else "INFO"
            category = "Authentication" if prog_key in _AUTH_PROGRAMS else "System"
            fields = dict(severity=sev, category=category, event_label=prog_key, process=prog_key,
                          summary=_clip(msg, 160) or prog_key)
        if fields.get("summary") is None:
            fields["summary"] = _clip(f"{prog_key}[{pid}]: {msg}" if pid else f"{prog_key}: {msg}", 160)
        channel = raw.channel or ("auth.log" if fields["category"] == "Authentication" else "syslog")
        fields.setdefault("pid", _int_or_none(pid))
        return LogEvent(ts=ts, os_source="Linux", channel=channel, event_id=prog_key, host=host,
                        host_os=raw.host_os or "Linux", raw=line, **fields)


# ---------------------------------------------------------------------------------- file events
class FileEventParser(BaseLogParser):
    """watchdog FileCreated/FileMoved → 'File System' LogEvent (SYSMON-11-like, plan §5.1)."""

    def __init__(self, os_source: str | None = None) -> None:
        self.os_source = os_source or ("Windows" if os.name == "nt" else "Linux")
        self.source = self.os_source

    def parse(self, raw: RawRecord) -> LogEvent | None:
        p = raw.payload
        if not isinstance(p, dict) or not p.get("path"):
            raise ParseError("file event payload must be a dict with 'path'")
        path = str(p["path"])
        event = str(p.get("event", "created"))
        size = p.get("size")
        size_txt = _human_size(size) if isinstance(size, int) and size >= 0 else None
        verb = {"created": "Created", "moved": "Renamed to", "modified": "Modified"}.get(event, event.capitalize())
        summary = f"{verb} {path}" + (f" ({size_txt})" if size_txt else "")
        ts = float(p.get("ts") or raw.received_at)
        payload = {"Timestamp": _iso(ts), "Host": raw.host or local_hostname(), "Source": "watchdog",
                   "Event": event, "TargetFilename": path, "SizeBytes": size,
                   "WatchRoot": p.get("watch_root"), "User": p.get("user")}
        if p.get("src_path"):
            payload["SourceFilename"] = p["src_path"]
        return LogEvent(
            ts=ts, severity="INFO", os_source=self.os_source, channel="watchdog",
            event_id="FILE-11" if event != "moved" else "FILE-RENAME",
            event_label="FileCreate" if event != "moved" else "FileRename",
            category="File System", host=raw.host or local_hostname(), host_os=raw.host_os,
            source_ip="Local", username=p.get("user"), process=p.get("process"), file_path=path,
            summary=summary, raw=json.dumps(payload, indent=2, ensure_ascii=False),
        )


def _human_size(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 ** 2:
        return f"{n / 1024:.1f} KB"
    if n < 1024 ** 3:
        return f"{n / 1024 ** 2:.1f} MB"
    return f"{n / 1024 ** 3:.2f} GB"


class PreparsedEventParser(BaseLogParser):
    """Events validated before they were queued (remote agents): the payload already is a LogEvent."""

    def parse(self, raw: RawRecord) -> LogEvent | None:
        if not isinstance(raw.payload, LogEvent):
            raise ParseError("'event' records must carry a LogEvent")
        return raw.payload


# ---------------------------------------------------------------------------------- registry
PARSERS: dict[str, BaseLogParser] = {
    "windows": WindowsLogParser(),
    "linux": LinuxLogParser(),
    "file": FileEventParser(),
    "event": PreparsedEventParser(),
}


def parse_record(rec: RawRecord) -> LogEvent | None:
    parser = PARSERS.get(rec.kind)
    if parser is None:
        raise ParseError(f"no parser registered for kind {rec.kind!r}")
    event = parser.parse(rec)
    if event is not None and event.os_source == "Windows" and rec.kind == "windows":
        _apply_sysmon_display(event)
    return event


def _apply_sysmon_display(event: LogEvent) -> None:
    """Sysmon rows display as ``SYSMON-<n>`` (matches the seeded data and screenshot 2C)."""
    if event.channel and "Sysmon" in event.channel:
        event.event_id = f"SYSMON-{event.event_id}"
