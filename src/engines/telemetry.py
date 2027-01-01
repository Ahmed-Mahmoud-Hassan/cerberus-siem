"""Telemetry availability flags: which data sources detections can actually see.

A rule declares the telemetry it needs (``requires``, e.g. ``security_log`` or
``cmdline_auditing|sysmon``). A rule whose needs are not met is *blind*: it is still
loaded and would fire if the data appeared, but on this machine it cannot.

Flags
-----
* ``security_log``       the Security channel can be read (needs Administrator).
* ``sysmon``             the Sysmon Operational channel exists and can be read.
* ``cmdline_auditing``   4688 events carry the command line (policy value
                         ``ProcessCreationIncludeCmdLine_Enabled = 1``) *and* the Security log is readable.
* ``scriptblock_logging`` ``True`` when the ScriptBlockLogging policy is on; ``"partial"`` otherwise,
                         because PowerShell still auto-logs suspicious script blocks.
* ``linux_syslog``       a configured Linux log file exists (Linux hosts).
* ``file_monitor``       at least one watched folder exists (file watcher).
* ``defender_log``       the Microsoft Defender Operational channel can be read *and* is in
                         ``collectors.windows_channels`` (it needs no admin rights).

All checks are read-only, need no admin rights and never raise. Run off the GUI thread.
"""
from __future__ import annotations

import logging
import os
import sys
from collections.abc import Iterable
from typing import Any

log = logging.getLogger(__name__)

FLAG_LABELS = {
    "security_log": "Security log", "sysmon": "Sysmon", "cmdline_auditing": "command-line auditing",
    "scriptblock_logging": "script block logging", "linux_syslog": "Linux syslog", "file_monitor": "file watcher",
    "defender_log": "Defender log",
}


# How an analyst turns each source on (Settings → Collection & Remote Agent).
FLAG_HOWTO = {
    "security_log": "Run Cerberus as Administrator: Windows only lets administrators read the Security log.",
    "sysmon": "Install Sysinternals Sysmon with a configuration file (sysmon64 -accepteula -i config.xml).",
    "cmdline_auditing": "Enable 'Audit Process Creation' and 'Include command line in process creation events' "
                        "in Group Policy, then run Cerberus as Administrator.",
    "scriptblock_logging": "Enable 'Turn on PowerShell Script Block Logging' in Group Policy "
                           "(Administrative Templates → Windows Components → Windows PowerShell).",
    "linux_syslog": "Make /var/log/auth.log (or /var/log/secure) readable by the account running Cerberus.",
    "file_monitor": "Add at least one existing folder under Temp Folder Watch Paths.",
    "defender_log": "Add 'Microsoft-Windows-Windows Defender/Operational' to collectors → windows_channels in "
                    "config/thresholds.yaml and restart Cerberus (Microsoft Defender must be the active antivirus).",
}
DEFENDER_CHANNEL = "Microsoft-Windows-Windows Defender/Operational"
PARTIAL_NOTE = {
    "scriptblock_logging": "Only suspicious script blocks are logged by default; enable full logging in "
                           "Group Policy to see every script.",
}


def flag_applies(flag: str) -> bool:
    """False for the other platform's sources (Linux syslog on Windows, Windows logs on Linux)."""
    return flag not in _OTHER_PLATFORM


def _can_read_channel(channel: str) -> bool:
    try:
        import win32evtlog  # type: ignore[import-not-found]
        h = win32evtlog.EvtQuery(channel, win32evtlog.EvtQueryReverseDirection, "*")
        try:
            win32evtlog.EvtNext(h, 1, 200)
        finally:
            del h
        return True
    except Exception:
        return False


def _reg_dword(path: str, name: str) -> int | None:
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as k:
            value, _typ = winreg.QueryValueEx(k, name)
            return int(value)
    except (OSError, ValueError, TypeError, ImportError):
        return None


def detect_flags(thresholds: dict[str, Any] | None = None) -> dict[str, Any]:
    th = thresholds or {}
    flags: dict[str, Any] = {k: False for k in FLAG_LABELS}
    if sys.platform == "win32":
        flags["security_log"] = _can_read_channel("Security")
        flags["sysmon"] = _can_read_channel("Microsoft-Windows-Sysmon/Operational")
        cmd = _reg_dword(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
                         "ProcessCreationIncludeCmdLine_Enabled")
        flags["cmdline_auditing"] = bool(cmd == 1 and flags["security_log"])
        sbl = _reg_dword(r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
                         "EnableScriptBlockLogging")
        flags["scriptblock_logging"] = True if sbl == 1 else "partial"
        collected = th.get("collectors", {}).get("windows_channels") or []
        flags["defender_log"] = bool(DEFENDER_CHANNEL in collected and _can_read_channel(DEFENDER_CHANNEL))
    else:
        files = th.get("collectors", {}).get("linux_files", [])
        flags["linux_syslog"] = any(os.access(p, os.R_OK) for p in files)
    try:
        from src.engines.collectors import expand_watch_paths
        watch = list(th.get("temp_drops", {}).get("watch_paths", [])) + \
            list(th.get("persistence", {}).get("watch_paths", []))
        flags["file_monitor"] = bool(expand_watch_paths(watch))
    except Exception:  # pragma: no cover
        log.exception("file watcher check failed")
    return flags


def requirement_met(req: str, flags: dict[str, Any]) -> bool:
    """``"a|b"`` is met when either flag is truthy (``"partial"`` counts as available)."""
    return any(bool(flags.get(f)) for f in req.split("|"))


def missing_requirements(requires: Iterable[str], flags: dict[str, Any]) -> list[str]:
    return [r for r in requires if not requirement_met(r, flags)]


_OTHER_PLATFORM = {"linux_syslog"} if sys.platform == "win32" else {"security_log", "sysmon", "cmdline_auditing",
                                                                   "scriptblock_logging", "defender_log"}


def describe_requirement(req: str) -> str:
    """'security_log|linux_syslog' → 'Security log' on Windows (the other platform's source can't apply)."""
    flags = req.split("|")
    shown = [f for f in flags if f not in _OTHER_PLATFORM] or flags
    return " or ".join(FLAG_LABELS.get(f, f) for f in shown)


def coverage_summary(rules: list[dict[str, Any]], flags: dict[str, Any]) -> dict[str, Any]:
    """``rules``: ``DetectionEngine.active_rules()`` rows. Returns counts and the missing telemetry."""
    active, blind, needs = 0, 0, {}
    for r in rules:
        if not r.get("enabled", True):
            continue
        miss = missing_requirements(r.get("requires", []), flags)
        if miss:
            blind += 1
            for m in miss:
                label = describe_requirement(m)
                needs[label] = needs.get(label, 0) + 1
        else:
            active += 1
    return {"active": active, "blind": blind, "needs": needs, "flags": flags}


def coverage_text(summary: dict[str, Any]) -> str:
    text = f"Detections: {summary['active']} active · {summary['blind']} blind"
    if summary["needs"]:
        text += " (needs " + " / ".join(sorted(summary["needs"])) + ")"
    return text
