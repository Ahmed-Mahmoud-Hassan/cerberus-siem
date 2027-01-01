"""Sigma rule loader and evaluator (FR-08), with an optional ``cerberus:`` extension block.

Supported Sigma subset
----------------------
* Keys: ``title``, ``id``, ``status``, ``description``, ``level``, ``tags``, ``logsource``
  (``product`` / ``service`` / ``category``), ``falsepositives``, ``detection``.
* Selections: a map (every field must match), a list of maps (any map), or a list of
  strings / ``keywords`` (substring anywhere in the raw event).
* Value modifiers: ``contains``, ``startswith``, ``endswith``, ``all``, ``re`` (+ ``i`` / ``m`` /
  ``s``), ``cased``, ``windash``, ``exists``, ``cidr``, ``base64``, ``base64offset``, ``wide`` /
  ``utf16le`` / ``utf16be`` / ``utf16``, ``gt`` / ``gte`` / ``lt`` / ``lte``; plain values are
  case-insensitive exact matches with ``*`` / ``?`` globs; ``null`` matches a missing or empty field.
* Conditions: ``and``, ``or``, ``not``, parentheses, ``1 of x*``, ``all of x*``,
  ``1 of them``, ``all of them``. Aggregations (``| count()``) are rejected as unsupported.
* Correlation rules (Sigma v2): ``event_count`` and ``value_count`` with ``rules``, ``group-by``,
  ``timespan`` and a ``gt`` / ``gte`` condition. Other correlation types are unsupported.

A file is loaded as a unit: if any document in it is rejected, none of its rules load, so a
rule never runs half-translated. Rejections are *invalid* (broken rule) or *unsupported*
(valid Sigma that uses a feature Cerberus does not evaluate), with the file and line.

``cerberus:`` block (all optional; defaults are inferred, see ``SigmaRuleDef.inferred``)
-----------------------------------------------------------------------------------------
``rule_id``, ``title`` (alert title), ``category``, ``requires`` (telemetry flags, ``a|b``
means either), ``dedup: {key, cooldown_seconds}``, ``summary`` template,
``guidance: {what, steps}``, ``raise_level: {condition, level}``, ``link_same_file`` (true: a new
alert gets a note on every open alert for the same file and host, e.g. Defender detections).

Field resolution: raw event field → Sigma alias → normalized key (``LogEvent`` attribute).
"""
from __future__ import annotations

import base64
import fnmatch
import hashlib
import ipaddress
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from src.core import mitre
from src.core.models import LogEvent, MitreTag

LEVELS = ("informational", "low", "medium", "high", "critical")
LEVEL_SEVERITY = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "informational": "LOW"}
KNOWN_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "cased", "windash", "i", "m", "s",
                   "exists", "cidr", "base64", "base64offset", "wide", "utf16le", "utf16be", "utf16",
                   "gt", "gte", "lt", "lte"}
# Valid Sigma modifiers that Cerberus does not evaluate → the rule is "unsupported", not "invalid".
UNSUPPORTED_MODIFIERS = {"expand": "placeholder expansion (%name%) needs a pipeline configuration",
                         "fieldref": "field-to-field comparison",
                         "minute": "timestamp-part matching", "hour": "timestamp-part matching",
                         "day": "timestamp-part matching", "week": "timestamp-part matching",
                         "month": "timestamp-part matching", "year": "timestamp-part matching"}
CORRELATION_TYPES = ("event_count", "value_count")
UNSUPPORTED_CORRELATIONS = ("temporal", "temporal_ordered", "value_sum", "value_avg", "value_percentile",
                            "value_median")
TELEMETRY_FLAGS = ("security_log", "sysmon", "cmdline_auditing", "scriptblock_logging", "linux_syslog",
                   "file_monitor", "defender_log")

# tactic → alert category (first tactic tag wins)
TACTIC_CATEGORY = {
    "credential-access": "Credential Access", "persistence": "Persistence", "execution": "Execution",
    "initial-access": "Initial Access", "command-and-control": "Command and Control",
    "defense-evasion": "Defense Evasion", "privilege-escalation": "Privilege Escalation",
    "lateral-movement": "Lateral Movement", "discovery": "Discovery", "impact": "Impact",
}

SECURITY = "Security"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"
DEFENDER = "Microsoft-Windows-Windows Defender/Operational"

# logsource → dispatch keys (os_source, channel, event_id); None = any
_CATEGORY_DISPATCH: dict[str, list[tuple[str | None, str | None, str | None]]] = {
    "process_creation": [("Windows", SECURITY, "4688"), ("Windows", SYSMON, "SYSMON-1")],
    "ps_script": [("Windows", POWERSHELL, "4104")],
    "file_event": [("Windows", "watchdog", None), ("Linux", "watchdog", None), ("Windows", SYSMON, "SYSMON-11")],
    "network_connection": [("Windows", SYSMON, "SYSMON-3")],
    "process_access": [("Windows", SYSMON, "SYSMON-10")],
    "registry_set": [("Windows", SYSMON, "SYSMON-13")],
    "registry_event": [("Windows", SYSMON, "SYSMON-13")],     # only value-set (13) is parsed
}
_SERVICE_CHANNEL = {
    "security": SECURITY, "system": "System", "application": "Application", "sysmon": SYSMON,
    "powershell": POWERSHELL, "windefend": DEFENDER,
}
_LINUX_SERVICE_PROGRAMS = {
    "cron": ("crontab", "CRON", "cron"), "sshd": ("sshd",), "sudo": ("sudo",), "auth": None, "syslog": None,
}

# Sigma field name → alternatives tried in the raw event (Security-log names, our file events)
FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "Image": ("NewProcessName",),
    "NewProcessName": ("Image",),
    "ParentImage": ("ParentProcessName",),
    "ParentProcessName": ("ParentImage",),
    "User": ("SubjectUserName", "TargetUserName"),
    "SubjectUserName": ("User",),
    "ProcessId": ("NewProcessId",),
    "TargetFilename": ("TargetFilename",),
    "SourceIp": ("IpAddress",),
    "IpAddress": ("SourceIp",),
    "Provider_Name": ("Provider",),
    # Defender Operational names its fields with spaces; Sigma rules write them without
    "NewValue": ("New Value",), "OldValue": ("Old Value",), "ThreatName": ("Threat Name",),
    "SeverityName": ("Severity Name",), "ActionName": ("Action Name",), "DetectionUser": ("Detection User",),
}
# Sigma / normalized field → LogEvent attribute
NORMALIZED_FIELDS: dict[str, str] = {
    "CommandLine": "command_line", "command_line": "command_line",
    "Image": "file_path", "TargetFilename": "file_path", "file_path": "file_path",
    "User": "username", "user": "username", "username": "username",
    "SourceIp": "source_ip", "src_ip": "source_ip", "source_ip": "source_ip",
    "DestinationIp": "dst_ip", "dst_ip": "dst_ip",
    "ProcessId": "pid", "pid": "pid",
    "Computer": "host", "host": "host", "event_id": "event_id", "channel": "channel",
    "process": "process", "summary": "summary", "severity": "severity", "ingest_source": "ingest_source",
}


class SigmaError(ValueError):
    """An invalid rule. The message names the rule file and the problem; ``line`` is 1-based."""

    state = "invalid"

    def __init__(self, message: str, line: int | None = None) -> None:
        super().__init__(message)
        self.line = line


class SigmaUnsupported(SigmaError):
    """Valid Sigma that uses a feature Cerberus does not evaluate (aggregation, a modifier, a log source)."""

    state = "unsupported"


# ---------------------------------------------------------------------------------- event view
class EventView:
    """Field lookup over one event: raw fields → aliases → normalized attributes."""

    __slots__ = ("ev", "raw", "_lower")

    def __init__(self, ev: LogEvent) -> None:
        self.ev = ev
        raw: dict[str, Any] = {}
        text = ev.raw or ""
        if text[:1] == "{":
            try:
                d = json.loads(text)
                if isinstance(d, dict):
                    raw = d
            except ValueError:
                pass
        self.raw = raw
        self._lower: dict[str, str] | None = None

    def get(self, name: str) -> Any:
        raw = self.raw
        if name in raw and raw[name] not in (None, ""):
            return raw[name]
        for alt in FIELD_ALIASES.get(name, ()):
            if alt in raw and raw[alt] not in (None, ""):
                return raw[alt]
        if name == "EventID":
            eid = self.ev.event_id or ""
            return eid.rsplit("-", 1)[-1] if eid.startswith(("SYSMON-", "FILE-")) else eid
        attr = NORMALIZED_FIELDS.get(name)
        if attr is not None:
            v = getattr(self.ev, attr, None)
            if v not in (None, "", "Local"):
                return v
        if raw:
            if self._lower is None:
                self._lower = {k.lower(): k for k in raw}
            k = self._lower.get(name.lower())
            if k is not None and raw[k] not in (None, ""):
                return raw[k]
        return None

    def text(self) -> str:
        return self.ev.raw or ""


# ---------------------------------------------------------------------------------- value matchers
Matcher = Callable[[EventView], bool]


_WILD = object()   # '*' wildcard token
_ONE = object()    # '?' wildcard token


def _tokens(value: str) -> list[Any]:
    """Sigma value → literal chars and wildcard tokens. ``\\*`` / ``\\?`` / ``\\\\`` are escapes;
    any other backslash is literal (so ``'C:\\Temp\\'`` keeps its trailing backslash)."""
    out: list[Any] = []
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(value[i + 1])
            i += 2
            continue
        out.append(_WILD if ch == "*" else _ONE if ch == "?" else ch)
        i += 1
    return out


def _token_regex(tokens: list[Any], cased: bool) -> re.Pattern[str]:
    parts = [".*" if t is _WILD else "." if t is _ONE else re.escape(t) for t in tokens]
    return re.compile("^" + "".join(parts) + "$", (0 if cased else re.IGNORECASE) | re.DOTALL)


_DASHES = ("-", "/", "\u2013", "\u2014", "\u2015")


def _windash(value: str) -> list[str]:
    """Windows accepts '-', '/' and Unicode dashes for switches: one variant per dash style for
    every dash that starts a word."""
    if not re.search(r"(^|\s)-", value):
        return [value]
    return [re.sub(r"(^|\s)-", lambda m, c=c: m.group(1) + c, value) for c in _DASHES]


_ENCODINGS = {"wide": "utf-16-le", "utf16le": "utf-16-le", "utf16be": "utf-16-be", "utf16": "utf-16"}


def _b64_variants(data: bytes, offset: bool) -> list[str]:
    """``base64`` → the encoding itself; ``base64offset`` → the three variants that appear inside a
    longer encoded string, whatever the value's byte offset (same algorithm as pySigma)."""
    if not offset:
        return [base64.b64encode(data).decode("ascii")]
    starts, ends = (0, 2, 3), (None, -3, -2)
    return [base64.b64encode(b" " * i + data).decode("ascii")[starts[i]:ends[(len(data) + i) % 3]]
            for i in range(3)]


def _numeric_test(values: list[Any], op: str, where: str) -> Callable[[Any], bool]:
    nums = []
    for v in values:
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise SigmaError(f"{where}: '{op}' needs a number, got {v!r}")
        nums.append(float(v))
    cmp = {"gt": lambda a, b: a > b, "gte": lambda a, b: a >= b,
           "lt": lambda a, b: a < b, "lte": lambda a, b: a <= b}[op]

    def check(value: Any) -> bool:
        text = str(value).strip()
        try:
            x = float(text)
        except ValueError:
            try:
                x = float(int(text, 0))          # hex values such as 0x1F4 in Windows events
            except ValueError:
                return False
        return any(cmp(x, n) for n in nums)

    return check


def _cidr_test(values: list[Any], where: str) -> Callable[[Any], bool]:
    nets = []
    for v in values:
        try:
            nets.append(ipaddress.ip_network(str(v).strip(), strict=False))
        except ValueError as exc:
            raise SigmaError(f"{where}: bad network {v!r} for 'cidr': {exc}") from exc

    def check(value: Any) -> bool:
        try:
            ip = ipaddress.ip_address(str(value).strip().strip("[]").split("%")[0])
        except ValueError:
            return False
        return any(ip.version == n.version and ip in n for n in nets)

    return check


def _compile_value_test(values: list[Any], modifiers: list[str], where: str) -> Callable[[Any], bool]:
    for m in modifiers:
        if m in UNSUPPORTED_MODIFIERS:
            raise SigmaUnsupported(f"{where}: modifier '{m}' is not supported ({UNSUPPORTED_MODIFIERS[m]})")
    unknown = [m for m in modifiers if m not in KNOWN_MODIFIERS]
    if unknown:
        raise SigmaError(f"{where}: unknown modifier(s) {', '.join(unknown)}")
    if "exists" in modifiers:
        if len(values) != 1 or not isinstance(values[0], bool) or len(modifiers) != 1:
            raise SigmaError(f"{where}: 'exists' takes a single true/false value and no other modifier")
        want = values[0]
        return lambda value: (value not in (None, "")) == want
    numeric = [m for m in modifiers if m in ("gt", "gte", "lt", "lte")]
    if numeric:
        if len(modifiers) != 1:
            raise SigmaError(f"{where}: '{numeric[0]}' cannot be combined with other modifiers")
        return _numeric_test(values, numeric[0], where)
    if "cidr" in modifiers:
        if len(modifiers) != 1:
            raise SigmaError(f"{where}: 'cidr' cannot be combined with other modifiers")
        return _cidr_test(values, where)
    encodings = [m for m in modifiers if m in _ENCODINGS]
    b64 = [m for m in modifiers if m in ("base64", "base64offset")]
    if len(encodings) > 1 or len(b64) > 1:
        raise SigmaError(f"{where}: conflicting encoding modifiers {', '.join(encodings + b64)}")
    if encodings and not b64:
        raise SigmaUnsupported(f"{where}: '{encodings[0]}' without base64 matches raw UTF-16 bytes, "
                               "which decoded event text never contains")
    # Each original value becomes a group of alternatives (windash / base64offset variants): a group
    # matches if any alternative does; 'all' then requires every group, otherwise any group.
    groups: list[list[Any]] = [[v] for v in values]
    if b64:
        if "re" in modifiers or "windash" in modifiers:
            raise SigmaError(f"{where}: '{b64[0]}' cannot be combined with 're' or 'windash'")
        if b64[0] == "base64offset" and "contains" not in modifiers:
            raise SigmaError(f"{where}: 'base64offset' must be followed by 'contains'")
        enc = _ENCODINGS[encodings[0]] if encodings else "utf-8"
        groups = []
        for v in values:
            if v is None:
                raise SigmaError(f"{where}: '{b64[0]}' cannot encode null")
            # base64 text is case-sensitive; escape anything the glob tokenizer would read as a wildcard
            groups.append([x.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")
                           for x in _b64_variants(str(v).encode(enc), b64[0] == "base64offset")])
        modifiers = [m for m in modifiers if m not in _ENCODINGS and m not in ("base64", "base64offset")]
        modifiers.append("cased")
    want_all = "all" in modifiers
    cased = "cased" in modifiers
    if "re" in modifiers:
        flags = 0
        if "i" in modifiers:
            flags |= re.IGNORECASE
        if "m" in modifiers:
            flags |= re.MULTILINE
        if "s" in modifiers:
            flags |= re.DOTALL
        test_groups: list[list[Callable[[str], bool] | None]] = []
        for v in values:
            try:
                pat = re.compile(str(v), flags)
            except re.error as exc:
                raise SigmaError(f"{where}: bad regular expression {v!r}: {exc}") from exc
            test_groups.append([lambda s, p=pat: p.search(s) is not None])
    else:
        raw_groups: list[list[Any]] = []
        for group in groups:
            raw_groups.append([variant for v in group for variant in
                               (_windash(str(v)) if "windash" in modifiers and v is not None else [v])])
        if not want_all and len(raw_groups) > 1:
            raw_groups = [[a for g in raw_groups for a in g]]      # any value matches: one group
        test_groups = [_compile_alternatives(g, modifiers, cased) for g in raw_groups]

    def group_hit(alts: list[Callable[[str], bool] | None], value: Any) -> bool:
        for t in alts:
            if t is None:                       # 'null': field absent or empty
                if value in (None, ""):
                    return True
            elif value not in (None, "") and t(str(value)):
                return True
        return False

    def check(value: Any) -> bool:
        if want_all:
            return bool(test_groups) and all(group_hit(g, value) for g in test_groups)
        return any(group_hit(g, value) for g in test_groups)

    return check


# One-entry cache: the rules for an event test the same long text (a script block, a command
# line) one after another, so it is lowercased once. Swapped as one tuple, so it is thread-safe.
_LOWER: tuple[str, str] = ("", "")


def _lower(s: str) -> str:
    global _LOWER
    cached = _LOWER
    if cached[0] is s:
        return cached[1]
    low = s.lower()
    _LOWER = (s, low)
    return low


def _literal_of(v: Any, modifiers: list[str], cased: bool) -> tuple[str, str] | None:
    """(kind, literal) when ``v`` has no wildcard: kind is contains / startswith / endswith / exact."""
    toks = _tokens(str(v))
    if any(t is _WILD or t is _ONE for t in toks):
        return None
    kind = next((m for m in ("contains", "startswith", "endswith") if m in modifiers), "exact")
    lit = "".join(toks)
    return kind, (lit if cased else lit.lower())


def _compile_alternatives(variants: list[Any], modifiers: list[str],
                          cased: bool) -> list[Callable[[str], bool] | None]:
    """One OR-group of values → tests. Plain literals of one kind are tested in a single call
    (a set for exact values, a tuple for prefixes / suffixes, one loop for substrings); values
    with wildcards keep their own test; None stands for Sigma 'null'."""
    by_kind: dict[str, list[str]] = {}
    out: list[Callable[[str], bool] | None] = []
    for v in variants:
        if v is None:
            out.append(None)
            continue
        spec = _literal_of(v, modifiers, cased)
        if spec is None:
            out.append(_string_test(v, modifiers, cased))
        else:
            by_kind.setdefault(spec[0], []).append(spec[1])
    norm: Callable[[str], str] = (lambda x: x) if cased else _lower
    for kind, lits in by_kind.items():
        if kind == "exact":
            values = frozenset(lits)
            out.append(lambda s, vs=values: norm(s) in vs)
        elif kind == "startswith":
            out.append(lambda s, t=tuple(lits): norm(s).startswith(t))
        elif kind == "endswith":
            out.append(lambda s, t=tuple(lits): norm(s).endswith(t))
        else:
            needles = tuple(lits)

            def has_any(s: str, t: tuple[str, ...] = needles) -> bool:
                low = norm(s)
                for n in t:
                    if n in low:
                        return True
                return False
            out.append(has_any)
    return out


def _string_test(v: Any, modifiers: list[str], cased: bool) -> Callable[[str], bool]:
    toks = _tokens(str(v))
    if "contains" in modifiers:
        toks = [_WILD, *toks, _WILD]
    elif "startswith" in modifiers:
        toks = [*toks, _WILD]
    elif "endswith" in modifiers:
        toks = [_WILD, *toks]
    inner = toks[1:-1] if "contains" in modifiers else toks[:-1] if "startswith" in modifiers else \
        toks[1:] if "endswith" in modifiers else None
    if inner is not None and not any(t is _WILD or t is _ONE for t in inner):
        # plain literal: substring / prefix / suffix test, much faster than an anchored .* regex on long text
        lit = "".join(inner)
        if not cased:
            lit = lit.lower()
        op = (str.__contains__ if "contains" in modifiers else
              str.startswith if "startswith" in modifiers else str.endswith)
        if cased:
            return lambda s: op(s, lit)
        return lambda s: op(_lower(s), lit)
    if any(t is _WILD or t is _ONE for t in toks):
        rx = _token_regex(toks, cased)
        return lambda s: rx.match(s) is not None
    if cased:
        t = "".join(toks)
        return lambda s: s == t
    low = "".join(toks).lower()
    return lambda s: s.lower() == low


def _compile_map(sel: dict[str, Any], where: str) -> Matcher:
    parts: list[tuple[str | None, Callable[[Any], bool]]] = []
    for key, raw_values in sel.items():
        key = str(key)
        name, *mods = key.split("|")
        values = raw_values if isinstance(raw_values, list) else [raw_values]
        if not values:
            raise SigmaError(f"{where}: field {name!r} has an empty value list")
        for v in values:
            if isinstance(v, (dict, list)):
                raise SigmaError(f"{where}: field {name!r} has a nested value")
        test = _compile_value_test(values, mods, f"{where}.{key}")
        parts.append((name or None, test))

    def match(view: EventView) -> bool:
        for name, test in parts:
            value = view.text() if name is None else view.get(name)
            if not test(value):
                return False
        return True

    return match


def _compile_keywords(words: list[Any], where: str, modifiers: list[str] | None = None) -> Matcher:
    test = _compile_value_test([w for w in words], ["contains", *(modifiers or [])], where)
    return lambda view: test(view.text())


def compile_selection(sel: Any, where: str) -> Matcher:
    if isinstance(sel, dict):
        return _compile_map(sel, where)
    if isinstance(sel, list) and sel:
        if all(isinstance(x, dict) for x in sel):
            maps = [_compile_map(m, f"{where}[{i}]") for i, m in enumerate(sel)]
            return lambda view: any(m(view) for m in maps)
        if all(not isinstance(x, (dict, list)) for x in sel):
            return _compile_keywords(sel, where)
    raise SigmaError(f"{where}: a selection must be a map, a list of maps or a list of strings")


# ---------------------------------------------------------------------------------- condition parser
_TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z_][\w*]*|\*|\|)")


def _tokenize(cond: str, where: str) -> list[str]:
    pos, out = 0, []
    cond = cond.strip()
    while pos < len(cond):
        m = _TOKEN_RE.match(cond, pos)
        if not m:
            raise SigmaError(f"{where}: cannot parse condition near {cond[pos:pos + 20]!r}")
        out.append(m.group(1))
        pos = m.end()
        while pos < len(cond) and cond[pos].isspace():
            pos += 1
    if "|" in out:
        raise SigmaUnsupported(f"{where}: aggregation conditions ('| count()' …) are not supported; "
                               "use a correlation rule instead")
    return out


class _CondParser:
    """Recursive descent: or → and → not → atom."""

    def __init__(self, tokens: list[str], selections: dict[str, Matcher], where: str) -> None:
        self.t = tokens
        self.i = 0
        self.sel = selections
        self.where = where
        self.refs: set[str] = set()

    def peek(self) -> str | None:
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self) -> str:
        tok = self.peek()
        if tok is None:
            raise SigmaError(f"{self.where}: condition ends unexpectedly")
        self.i += 1
        return tok

    def parse(self) -> Matcher:
        node = self.parse_or()
        if self.peek() is not None:
            raise SigmaError(f"{self.where}: unexpected {self.peek()!r} in condition")
        return node

    def parse_or(self) -> Matcher:
        left = self.parse_and()
        while self.peek() == "or":
            self.take()
            right = self.parse_and()
            left = (lambda a, b: lambda v: a(v) or b(v))(left, right)
        return left

    def parse_and(self) -> Matcher:
        left = self.parse_not()
        while self.peek() == "and":
            self.take()
            right = self.parse_not()
            left = (lambda a, b: lambda v: a(v) and b(v))(left, right)
        return left

    def parse_not(self) -> Matcher:
        if self.peek() == "not":
            self.take()
            inner = self.parse_not()
            return lambda v: not inner(v)
        return self.parse_atom()

    def parse_atom(self) -> Matcher:
        tok = self.take()
        if tok == "(":
            node = self.parse_or()
            if self.take() != ")":
                raise SigmaError(f"{self.where}: missing ')' in condition")
            return node
        if tok in ("and", "or", ")", "of"):
            raise SigmaError(f"{self.where}: unexpected {tok!r} in condition")
        if tok not in self.sel:
            raise SigmaError(f"{self.where}: condition references unknown selection {tok!r}")
        self.refs.add(tok)
        return self.sel[tok]


def compile_condition(cond: str, selections: dict[str, Matcher], where: str) -> tuple[Matcher, set[str]]:
    # '1 of x*' / 'all of x*' are rewritten into synthetic selections before parsing.
    text = cond.strip()
    if not text:
        raise SigmaError(f"{where}: empty condition")
    if "|" in text:
        raise SigmaUnsupported(f"{where}: aggregation conditions ('| count()' …) are not supported; "
                               "use a correlation rule instead")
    synth: dict[str, Matcher] = dict(selections)
    counter = [0]
    refs_from_of: set[str] = set()

    def of_repl(m: re.Match[str]) -> str:
        quant, pattern = m.group(1), m.group(2)
        if pattern == "them":
            names = [n for n in selections]
        else:
            names = [n for n in selections if fnmatch.fnmatchcase(n, pattern)]
        if not names:
            raise SigmaError(f"{where}: '{quant} of {pattern}' matches no selection")
        refs_from_of.update(names)
        matchers = [selections[n] for n in names]
        counter[0] += 1
        key = f"_of{counter[0]}"
        if quant == "all":
            synth[key] = lambda v, ms=matchers: all(mm(v) for mm in ms)
        else:
            synth[key] = lambda v, ms=matchers: any(mm(v) for mm in ms)
        return f" {key} "

    text = re.sub(r"\b(1|all|any)\s+of\s+([\w*]+)", of_repl, text)
    tokens = _tokenize(text, where)
    if any(t in ("of",) for t in tokens):
        raise SigmaUnsupported(f"{where}: only '1 of' and 'all of' quantifiers are supported")
    parser = _CondParser(tokens, synth, where)
    matcher = parser.parse()
    refs = {r for r in parser.refs if not r.startswith("_of")} | refs_from_of
    return matcher, refs


# ---------------------------------------------------------------------------------- rule definition
@dataclass(slots=True)
class SigmaRuleDef:
    path: str
    sigma_id: str
    title: str
    description: str
    level: str
    status: str
    logsource: dict[str, str]
    tags: list[str]
    mitre: list[MitreTag]
    unknown_techniques: list[str]
    falsepositives: list[str]
    rule_id: str
    alert_title: str
    category: str
    requires: list[str]
    dedup_key: str
    cooldown_seconds: int
    summary_template: str
    guidance_what: str
    guidance_steps: list[str]
    dispatch: list[tuple[str | None, str | None, str | None]]
    matcher: Matcher
    raise_level: tuple[Matcher, str] | None = None
    link_same_file: bool = False   # cerberus.link_same_file: note the alert on open alerts for the same file
    inferred: list[str] = field(default_factory=list)   # which settings were defaulted (for the inspector)
    builtin: bool = False
    name: str = ""                 # Sigma 'name': how correlation rules refer to this rule
    generate: bool = True          # False when only a loaded correlation uses it (Sigma 'generate')
    line: int = 1                  # first line of this rule's document in its file

    @property
    def severity(self) -> str:
        return LEVEL_SEVERITY[self.level]

    def matches(self, view: EventView) -> bool:
        return self.matcher(view)


@dataclass(slots=True)
class SigmaCorrelationDef:
    """A Sigma v2 correlation rule (``event_count`` / ``value_count``) over base rules."""
    path: str
    sigma_id: str
    title: str
    description: str
    level: str
    status: str
    tags: list[str]
    mitre: list[MitreTag]
    unknown_techniques: list[str]
    falsepositives: list[str]
    rule_id: str
    alert_title: str
    category: str
    requires: list[str]
    dedup_key: str
    cooldown_seconds: int
    summary_template: str
    guidance_what: str
    guidance_steps: list[str]
    type: str
    rule_refs: list[str]
    group_by: list[str]
    timespan_s: int
    op: str                        # 'gt' / 'gte'
    threshold: int
    value_field: str | None
    generate: bool
    inferred: list[str] = field(default_factory=list)
    builtin: bool = False
    name: str = ""
    line: int = 1
    base_rule_ids: list[str] = field(default_factory=list)   # filled in when references are resolved
    requires_explicit: bool = False
    refs_line: int | None = None   # line of correlation.rules (for reference errors)

    @property
    def severity(self) -> str:
        return LEVEL_SEVERITY[self.level]

    def threshold_met(self, n: int) -> bool:
        return n > self.threshold if self.op == "gt" else n >= self.threshold


def _infer_requires(logsource: dict[str, str]) -> list[str]:
    product, service, category = (logsource.get(k, "") for k in ("product", "service", "category"))
    if product == "linux":
        return ["linux_syslog"]
    if service == "security":
        return ["security_log"]
    if service == "sysmon":
        return ["sysmon"]
    if service == "windefend":
        return ["defender_log"]
    if category in ("process_access", "registry_set", "registry_event"):
        return ["sysmon"]
    if category == "process_creation":
        return ["cmdline_auditing|sysmon"]
    if category == "network_connection":
        return ["sysmon"]
    if category == "ps_script":
        return ["scriptblock_logging"]
    if category == "file_event":
        return ["file_monitor|sysmon"]
    return []


def _dispatch_for(logsource: dict[str, str], where: str) -> list[tuple[str | None, str | None, str | None]]:
    product, service, category = (logsource.get(k, "") for k in ("product", "service", "category"))
    if product == "linux":
        progs = _LINUX_SERVICE_PROGRAMS.get(service, None) if service else None
        if progs:
            return [("Linux", None, p) for p in progs]
        if category == "file_event":
            return [("Linux", "watchdog", None)]
        return [("Linux", None, None)]
    if category:
        if category not in _CATEGORY_DISPATCH:
            raise SigmaUnsupported(f"{where}: logsource.category: {category!r} events are not collected "
                                   f"(supported: {', '.join(sorted(_CATEGORY_DISPATCH))})")
        return list(_CATEGORY_DISPATCH[category])
    if service:
        if service not in _SERVICE_CHANNEL:
            raise SigmaUnsupported(f"{where}: logsource.service: {service!r} is not collected "
                                   f"(supported: {', '.join(sorted(_SERVICE_CHANNEL))})")
        return [("Windows", _SERVICE_CHANNEL[service], None)]
    if product in ("windows", ""):
        return [("Windows", None, None)]
    raise SigmaUnsupported(f"{where}: logsource.product: {product!r} is not supported (windows or linux)")


def _narrow_by_event_id(dispatch: list[tuple[str | None, str | None, str | None]], detection: dict[str, Any],
                        condition: str) -> list[tuple[str | None, str | None, str | None]]:
    """A top-level AND term naming a selection with ``EventID`` → index the rule by those event ids."""
    terms, depth, cur = [], 0, []
    for tok in re.findall(r"\(|\)|[^\s()]+", condition or ""):
        depth += tok == "("
        depth -= tok == ")"
        if depth == 0 and tok == "or":
            return dispatch                      # top-level OR: no single required selection
        if depth == 0 and tok == "and":
            terms.append(cur)
            cur = []
        else:
            cur.append(tok)
    terms.append(cur)
    names = [t[0] for t in terms if len(t) == 1]
    ids: set[str] | None = None
    programs: set[str] | None = None        # Linux: event_id is the syslog program name
    for n in names:
        sel = detection.get(n)
        if not isinstance(sel, dict):
            continue
        if ids is None and "EventID" in sel:
            vals = sel["EventID"] if isinstance(sel["EventID"], list) else [sel["EventID"]]
            if all(isinstance(v, int) or str(v).isdigit() for v in vals):
                ids = {str(v) for v in vals}
        if programs is None and "event_id" in sel:
            vals = sel["event_id"] if isinstance(sel["event_id"], list) else [sel["event_id"]]
            if vals and all(isinstance(v, str) and re.fullmatch(r"[\w.-]+", v) for v in vals):
                programs = set(vals)
    if not ids and not programs:
        return dispatch
    out = []
    for os_src, ch, eid in dispatch:
        if eid is None and ch is not None and ids:
            out.extend((os_src, ch, i) for i in sorted(ids))
        elif eid is None and ch is None and os_src == "Linux" and programs:
            out.extend((os_src, None, prog) for prog in sorted(programs))
        else:
            out.append((os_src, ch, eid))
    return out


def _as_str_list(v: Any) -> list[str]:
    if v is None:
        return []
    if isinstance(v, list):
        return [str(x) for x in v]
    return [str(v)]


def parse_rule(doc: Any, path: str, builtin: bool = False) -> SigmaRuleDef:
    """Validate one parsed Sigma document. Raises :class:`SigmaError` naming ``path``."""
    name = Path(path).name
    if not isinstance(doc, dict):
        raise SigmaError(f"{name}: a Sigma rule must be a YAML mapping")
    for req in ("title", "logsource", "detection"):
        if req not in doc:
            raise SigmaError(f"{name}: missing required key '{req}'")
    title = str(doc["title"]).strip()
    level = str(doc.get("level", "medium")).strip().lower()
    if level not in LEVELS:
        raise SigmaError(f"{name}: unknown level {level!r} (use {', '.join(LEVELS)})")
    logsource = doc["logsource"]
    if not isinstance(logsource, dict):
        raise SigmaError(f"{name}: logsource must be a mapping")
    logsource = {str(k): str(v).lower() for k, v in logsource.items()}
    detection = doc["detection"]
    if not isinstance(detection, dict) or "condition" not in detection:
        raise SigmaError(f"{name}: detection needs selections and a 'condition'")
    condition = detection["condition"]
    if isinstance(condition, list):
        if len(condition) != 1:
            raise SigmaUnsupported(f"{name}: condition: a list of several conditions is not supported")
        condition = condition[0]
    condition = str(condition)
    selections = {}
    for key, sel in detection.items():
        if key in ("condition", "timeframe"):
            continue
        selections[str(key)] = compile_selection(sel, f"{name}: detection.{key}")
    if not selections:
        raise SigmaError(f"{name}: detection has no selections")
    matcher, _refs = compile_condition(condition, selections, f"{name}: condition")

    meta = _common_meta(doc, name, title)
    c = _cerberus_block(doc, name, meta, _infer_requires(logsource),
                        default_summary=f"{title} on {{host}}" + "{by_user}")
    raise_level = None
    rl = c["ext"].get("raise_level")
    if rl:
        if not isinstance(rl, dict) or "condition" not in rl or "level" not in rl:
            raise SigmaError(f"{name}: cerberus.raise_level needs 'condition' and 'level'")
        rl_level = str(rl["level"]).lower()
        if rl_level not in LEVELS:
            raise SigmaError(f"{name}: cerberus.raise_level.level {rl_level!r} is not a Sigma level")
        rl_matcher, _ = compile_condition(str(rl["condition"]), selections, f"{name}: cerberus.raise_level")
        raise_level = (rl_matcher, rl_level)
    link_same_file = c["ext"].get("link_same_file", False)
    if not isinstance(link_same_file, bool):
        raise SigmaError(f"{name}: cerberus.link_same_file must be true or false")

    dispatch = _narrow_by_event_id(_dispatch_for(logsource, name), detection, condition)
    return SigmaRuleDef(
        path=str(path), sigma_id=meta["sigma_id"], title=title, description=meta["description"], level=level,
        status=meta["status"], logsource=logsource, tags=meta["tags"], mitre=meta["mitre"],
        unknown_techniques=meta["unknown"], falsepositives=meta["falsepositives"], rule_id=c["rule_id"],
        alert_title=c["alert_title"], category=c["category"], requires=c["requires"],
        dedup_key=c["dedup_key"], cooldown_seconds=c["cooldown"], summary_template=c["summary"],
        guidance_what=c["what"], guidance_steps=c["steps"], dispatch=dispatch, matcher=matcher,
        raise_level=raise_level, inferred=c["inferred"], builtin=builtin, name=str(doc.get("name") or "").strip(),
        link_same_file=link_same_file,
    )


def _common_meta(doc: dict[str, Any], name: str, title: str) -> dict[str, Any]:
    sigma_id = str(doc.get("id") or "").strip()
    if not sigma_id:
        sigma_id = hashlib.sha1(f"{title}|{name}".encode()).hexdigest()[:32]
    tags = _as_str_list(doc.get("tags"))
    for t in tags:
        low = t.strip().lower()
        if re.match(r"attack\.t\d", low) and not re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", low):
            raise SigmaError(f"{name}: malformed ATT&CK technique tag {t!r} (expected attack.tNNNN or attack.tNNNN.NNN)")
    tech_tags, unknown = mitre.tags_from_sigma(tags)
    return {"sigma_id": sigma_id, "tags": tags, "mitre": tech_tags, "unknown": unknown,
            "falsepositives": _as_str_list(doc.get("falsepositives")),
            "description": str(doc.get("description") or "").strip(),
            "status": str(doc.get("status") or "experimental"), "title": title}


def _cerberus_block(doc: dict[str, Any], name: str, meta: dict[str, Any], default_requires: list[str],
                    default_summary: str, default_dedup: str = "{rule_id}|{host}|{user}") -> dict[str, Any]:
    """The optional ``cerberus:`` block, with inferred defaults recorded in ``inferred``."""
    title, tags, tech_tags = meta["title"], meta["tags"], meta["mitre"]
    description, falsepositives, sigma_id = meta["description"], meta["falsepositives"], meta["sigma_id"]
    ext = doc.get("cerberus") or {}
    if not isinstance(ext, dict):
        raise SigmaError(f"{name}: 'cerberus' must be a mapping")
    inferred: list[str] = []

    rule_id = str(ext.get("rule_id") or "").strip()
    if not rule_id:
        rule_id = "SIGMA_" + re.sub(r"[^0-9A-Za-z]", "", sigma_id)[:8].upper()
        inferred.append("rule_id")
    category = ext.get("category")
    if not category:
        tactic_tags = [t[len("attack."):].replace("_", "-") for t in (x.lower() for x in tags)
                       if t.startswith("attack.") and not re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]
        category = next((TACTIC_CATEGORY[t] for t in tactic_tags if t in TACTIC_CATEGORY), None)
        if category is None and tech_tags:
            category = TACTIC_CATEGORY.get(tech_tags[0].tactic)
        category = category or "Custom Detection"
        inferred.append("category")
    if "requires" in ext:
        requires = _as_str_list(ext.get("requires"))
    else:
        requires = list(default_requires)
        inferred.append("requires")
    for r in requires:
        for flag in r.split("|"):
            if flag not in TELEMETRY_FLAGS:
                raise SigmaError(f"{name}: unknown telemetry flag {flag!r} in cerberus.requires")
    dedup = ext.get("dedup") or {}
    if not isinstance(dedup, dict):
        raise SigmaError(f"{name}: cerberus.dedup must be a mapping")
    dedup_key = str(dedup.get("key") or default_dedup)
    cooldown = dedup.get("cooldown_seconds", 300)
    if not isinstance(cooldown, int) or cooldown < 0:
        raise SigmaError(f"{name}: cerberus.dedup.cooldown_seconds must be a whole number ≥ 0")
    if "dedup" not in ext:
        inferred.append("dedup")
    summary = ext.get("summary")
    if not summary:
        summary = default_summary
        inferred.append("summary")
    guidance = ext.get("guidance") or {}
    if not isinstance(guidance, dict):
        raise SigmaError(f"{name}: cerberus.guidance must be a mapping")
    what = str(guidance.get("what") or description or title)
    steps = _as_str_list(guidance.get("steps"))
    if not steps and falsepositives:
        steps = [f"Check whether this is expected: {fp}" for fp in falsepositives]
    if "guidance" not in ext:
        inferred.append("guidance")
    return {"ext": ext, "inferred": inferred, "rule_id": rule_id, "category": str(category),
            "requires": requires, "dedup_key": dedup_key, "cooldown": int(cooldown), "summary": str(summary),
            "what": what, "steps": steps, "alert_title": str(ext.get("title") or title),
            "requires_explicit": "requires" in ext}


_TIMESPAN_RE = re.compile(r"^\s*(\d+)\s*([smhd])\s*$")


def _parse_timespan(value: Any, where: str) -> int:
    m = _TIMESPAN_RE.match(str(value))
    if not m:
        raise SigmaError(f"{where}: timespan {value!r} must look like 30s, 10m, 1h or 1d")
    seconds = int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    if not 1 <= seconds <= 7 * 86400:
        raise SigmaUnsupported(f"{where}: timespan {value!r} is outside the supported 1 s – 7 d range")
    return seconds


def parse_correlation(doc: dict[str, Any], path: str, builtin: bool = False) -> SigmaCorrelationDef:
    """Validate one Sigma correlation document. Raises :class:`SigmaError` naming ``path``."""
    name = Path(path).name
    if "title" not in doc:
        raise SigmaError(f"{name}: missing required key 'title'")
    if "detection" in doc:
        raise SigmaError(f"{name}: a rule cannot have both 'detection' and 'correlation'")
    title = str(doc["title"]).strip()
    level = str(doc.get("level", "medium")).strip().lower()
    if level not in LEVELS:
        raise SigmaError(f"{name}: unknown level {level!r} (use {', '.join(LEVELS)})")
    corr = doc["correlation"]
    if not isinstance(corr, dict):
        raise SigmaError(f"{name}: correlation must be a mapping")
    ctype = str(corr.get("type") or "").strip()
    if ctype in UNSUPPORTED_CORRELATIONS:
        raise SigmaUnsupported(f"{name}: correlation.type: '{ctype}' correlations are not supported "
                               f"(supported: {', '.join(CORRELATION_TYPES)})")
    if ctype not in CORRELATION_TYPES:
        raise SigmaError(f"{name}: correlation.type: unknown correlation type {ctype!r}")
    if corr.get("aliases"):
        raise SigmaUnsupported(f"{name}: correlation.aliases: field aliases across rules are not supported")
    refs = _as_str_list(corr.get("rules"))
    if not refs:
        raise SigmaError(f"{name}: correlation.rules: list at least one base rule (by name or id)")
    group_by = _as_str_list(corr.get("group-by"))
    if "timespan" not in corr:
        raise SigmaError(f"{name}: correlation.timespan: missing (for example 10m)")
    timespan = _parse_timespan(corr["timespan"], f"{name}: correlation.timespan")
    cond = corr.get("condition")
    if not isinstance(cond, dict):
        raise SigmaError(f"{name}: correlation.condition: expected a mapping such as {{gte: 5}}")
    ops = [k for k in cond if k in ("gt", "gte", "lt", "lte", "eq", "neq")]
    if len(ops) != 1:
        raise SigmaError(f"{name}: correlation.condition: give exactly one of gt, gte, lt, lte, eq, neq")
    op = ops[0]
    if op not in ("gt", "gte"):
        raise SigmaUnsupported(f"{name}: correlation.condition: '{op}' is not supported on a live stream "
                               "(only gt / gte, which can fire as soon as the threshold is reached)")
    threshold = cond[op]
    if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 1:
        raise SigmaError(f"{name}: correlation.condition.{op}: expected a whole number ≥ 1")
    value_field = cond.get("field")
    if ctype == "value_count":
        if not value_field:
            raise SigmaError(f"{name}: correlation.condition.field: value_count needs the field to count")
        value_field = str(value_field)
    elif value_field:
        raise SigmaError(f"{name}: correlation.condition.field: only value_count takes a field")
    extra = [k for k in cond if k not in (op, "field")]
    if extra:
        raise SigmaError(f"{name}: correlation.condition: unexpected key(s) {', '.join(map(str, extra))}")
    generate = corr.get("generate", doc.get("generate", False))
    if not isinstance(generate, bool):
        raise SigmaError(f"{name}: correlation.generate must be true or false")

    meta = _common_meta(doc, name, title)
    what = f"{threshold if op == 'gte' else threshold + 1}+ " + (
        f"distinct {value_field} values" if ctype == "value_count" else "matching events")
    c = _cerberus_block(doc, name, meta, [], default_summary=f"{title}: {{count}} {what.split(' ', 1)[1]}"
                        f"{{for_group}} within {{window}}", default_dedup="{rule_id}|{group}")
    return SigmaCorrelationDef(
        path=str(path), sigma_id=meta["sigma_id"], title=title, description=meta["description"], level=level,
        status=meta["status"], tags=meta["tags"], mitre=meta["mitre"], unknown_techniques=meta["unknown"],
        falsepositives=meta["falsepositives"], rule_id=c["rule_id"], alert_title=c["alert_title"],
        category=c["category"], requires=c["requires"], dedup_key=c["dedup_key"], cooldown_seconds=c["cooldown"],
        summary_template=c["summary"], guidance_what=c["what"], guidance_steps=c["steps"], type=ctype,
        rule_refs=refs, group_by=group_by, timespan_s=timespan, op=op, threshold=int(threshold),
        value_field=value_field, generate=generate, inferred=c["inferred"], builtin=builtin,
        name=str(doc.get("name") or "").strip(), requires_explicit=c["requires_explicit"],
    )


AnyRuleDef = SigmaRuleDef | SigmaCorrelationDef


def _line_maps(text: str) -> list[dict[tuple[str, ...], int]]:
    """Per YAML document: key path → 1-based line, used to point errors at a line."""
    maps: list[dict[tuple[str, ...], int]] = []

    def walk(node: Any, prefix: tuple[str, ...], out: dict[tuple[str, ...], int]) -> None:
        if isinstance(node, yaml.MappingNode):
            for k, v in node.value:
                key = prefix + (str(k.value),)
                out.setdefault(key, k.start_mark.line + 1)
                walk(v, key, out)
        elif isinstance(node, yaml.SequenceNode):
            for i, v in enumerate(node.value):
                key = prefix + (str(i),)
                out.setdefault(key, v.start_mark.line + 1)
                walk(v, key, out)

    try:
        for node in yaml.compose_all(text):
            if node is None:
                continue
            m: dict[tuple[str, ...], int] = {(): node.start_mark.line + 1}
            walk(node, (), m)
            maps.append(m)
    except yaml.YAMLError:
        pass
    return maps


def _guess_line(message: str, lmap: dict[tuple[str, ...], int]) -> int | None:
    """'file.yml: detection.sel[0].CommandLine|re: bad …' → the line of the deepest key named."""
    m = re.match(r"^[^:]+:\s*([\w.\[\]|\-*]+):", message)
    if not m:
        return None
    parts: list[str] = []
    for seg in m.group(1).split("."):
        for name, idx in re.findall(r"([^\[\]]+)|\[(\d+)\]", seg):
            parts.append(name or idx)
    for prefix in ((), ("detection",)):
        path = prefix + tuple(parts)
        while path:
            if path in lmap:
                return lmap[path]
            path = path[:-1]
    return None


def load_rule_text(text: str, path: str, builtin: bool = False) -> list[AnyRuleDef]:
    """One file may hold several YAML documents (each a rule or a correlation). All or nothing:
    the first rejected document raises, and none of the file's rules load."""
    fname = Path(path).name
    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
        problem = getattr(exc, "problem", None) or str(exc).splitlines()[0]
        raise SigmaError(f"{fname}: invalid YAML: {problem}",
                         line=mark.line + 1 if mark is not None else None) from exc
    maps = _line_maps(text)
    out: list[AnyRuleDef] = []
    real = [(i, d) for i, d in enumerate(docs) if d is not None]
    if not real:
        raise SigmaError(f"{fname}: file is empty", line=1)
    # Sigma "collections": a document holding only 'action: global' etc. is not supported
    for n, (i, d) in enumerate(real):
        lmap = maps[n] if n < len(maps) else {}
        try:
            if isinstance(d, dict) and "action" in d:
                raise SigmaUnsupported(f"{fname}: action: rule collections ('action: {d.get('action')}') are "
                                       "not supported; split them into one rule per document")
            if isinstance(d, dict) and "correlation" in d:
                rule: AnyRuleDef = parse_correlation(d, path, builtin)
            else:
                rule = parse_rule(d, path, builtin)
        except SigmaError as exc:
            if exc.line is None:
                exc.line = _guess_line(str(exc), lmap) or lmap.get(())
            raise
        rule.line = lmap.get((), 1)
        if isinstance(rule, SigmaCorrelationDef):
            rule.refs_line = lmap.get(("correlation", "rules"), rule.line)
        out.append(rule)
    return out


@dataclass(slots=True)
class FileEntry:
    """One loaded rule, or one rejected file (``rule_id`` None)."""
    path: str
    builtin: bool
    state: str                     # loaded / invalid / unsupported
    rule_id: str | None = None
    title: str | None = None
    error: str | None = None
    line: int | None = None


@dataclass(slots=True)
class LoadReport:
    rules: list[SigmaRuleDef] = field(default_factory=list)
    correlations: list[SigmaCorrelationDef] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    entries: list[FileEntry] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        out = {"loaded": 0, "invalid": 0, "unsupported": 0}
        for e in self.entries:
            out[e.state] = out.get(e.state, 0) + 1
        return out


def _rule_files(d: Path) -> list[Path]:
    return sorted((p for p in d.rglob("*") if p.suffix.lower() in (".yml", ".yaml") and p.is_file()),
                  key=lambda p: str(p.relative_to(d)).lower())


def _reject(report: LoadReport, path: Path, builtin: bool, exc: SigmaError | str, line: int | None = None,
            state: str = "invalid") -> None:
    msg = str(exc)
    if isinstance(exc, SigmaError):
        state, line = exc.state, exc.line
    where = f" (line {line})" if line else ""
    report.errors.append(f"{msg}{where}")
    report.entries.append(FileEntry(str(path), builtin, state, error=msg, line=line))


def _disambiguate_inferred_ids(parsed: list[tuple[Path, bool, list[AnyRuleDef]]]) -> None:
    """Derived ids use the first 8 characters of the Sigma id, and public rule sets reuse id prefixes
    (e.g. ``7e9cf7b6-e827-11ed-…`` twice). Where different Sigma ids share a derived id, each gets a
    short hash of its full id appended, so the result never depends on load order."""
    owners: dict[str, set[str]] = {}
    for _p, _b, rules in parsed:
        for r in rules:
            if "rule_id" in r.inferred and r.sigma_id:
                owners.setdefault(r.rule_id, set()).add(r.sigma_id.lower())
    for _p, _b, rules in parsed:
        for r in rules:
            if "rule_id" in r.inferred and len(owners.get(r.rule_id, ())) > 1:
                r.rule_id = f"{r.rule_id}_{hashlib.sha1(r.sigma_id.lower().encode()).hexdigest()[:4].upper()}"


def load_rule_dirs(dirs: list[tuple[Path, bool]]) -> LoadReport:
    """Load every ``*.yml`` / ``*.yaml`` under the given (dir, builtin) pairs, recursively. Bad files are
    reported, never raised; duplicate rule ids keep the first (built-in dirs are listed first).
    Correlations are resolved against every loaded base rule; a correlation whose references
    don't resolve rejects its whole file."""
    report = LoadReport()
    seen: set[str] = set()
    parsed: list[tuple[Path, bool, list[AnyRuleDef]]] = []
    for d, builtin in dirs:
        if not d.is_dir():
            continue
        for p in _rule_files(d):
            try:
                parsed.append((p, builtin, load_rule_text(p.read_text(encoding="utf-8"), str(p), builtin)))
            except (OSError, UnicodeDecodeError) as exc:
                _reject(report, p, builtin, f"{p.name}: cannot read file: {exc}")
            except SigmaError as exc:
                _reject(report, p, builtin, exc)
    _disambiguate_inferred_ids(parsed)
    per_file: list[tuple[Path, bool, list[AnyRuleDef]]] = []
    for p, builtin, rules in parsed:
        dup = next((r.rule_id for r in rules if r.rule_id in seen), None)
        if dup is None:
            ids = [r.rule_id for r in rules]
            dup = next((i for i in ids if ids.count(i) > 1), None)
        if dup is not None:
            _reject(report, p, builtin, f"{p.name}: rule_id {dup} is already used by another rule "
                                        "(set a different cerberus.rule_id)", line=1)
            continue
        seen.update(r.rule_id for r in rules)
        per_file.append((p, builtin, rules))

    # resolve correlation references (by Sigma name, id or rule_id), file by file
    bases = {}
    for _p, _b, rules in per_file:
        for r in rules:
            if isinstance(r, SigmaRuleDef):
                for key in {r.name, r.sigma_id, r.rule_id} - {""}:
                    bases.setdefault(key, r)
    corr_keys = {key for _p, _b, rules in per_file for r in rules if isinstance(r, SigmaCorrelationDef)
                 for key in {r.name, r.sigma_id, r.rule_id} - {""}}
    accepted: list[tuple[Path, bool, list[AnyRuleDef]]] = []
    for p, builtin, rules in per_file:
        problem: SigmaError | None = None
        for r in rules:
            if not isinstance(r, SigmaCorrelationDef):
                continue
            resolved = []
            for ref in r.rule_refs:
                if ref in corr_keys:
                    problem = SigmaUnsupported(f"{p.name}: correlation.rules: '{ref}' is a correlation; "
                                               "chained correlations are not supported", line=r.refs_line or r.line)
                    break
                base = bases.get(ref)
                if base is None:
                    problem = SigmaError(f"{p.name}: correlation.rules: no loaded rule named or with id "
                                         f"'{ref}'", line=r.refs_line or r.line)
                    break
                resolved.append(base)
            if problem:
                break
            r.base_rule_ids = [b.rule_id for b in resolved]
            if not r.requires_explicit:
                req: list[str] = []
                for b in resolved:
                    req.extend(x for x in b.requires if x not in req)
                r.requires = req
        if problem is not None:
            _reject(report, p, builtin, problem)
            continue
        accepted.append((p, builtin, rules))

    loaded_corrs = [r for _p, _b, rules in accepted for r in rules if isinstance(r, SigmaCorrelationDef)]
    referenced = {bid: [] for c in loaded_corrs for bid in c.base_rule_ids}
    for c in loaded_corrs:
        for bid in c.base_rule_ids:
            referenced[bid].append(c)
    for p, builtin, rules in accepted:
        for r in rules:
            if isinstance(r, SigmaRuleDef):
                users = referenced.get(r.rule_id)
                if users:   # a building block alerts on its own only if a correlation asks for it
                    r.generate = any(c.generate for c in users)
                report.rules.append(r)
            else:
                report.correlations.append(r)
            report.entries.append(FileEntry(str(p), builtin, "loaded", r.rule_id, r.title, line=r.line))
    return report


class _SafeFields(dict):
    def __missing__(self, key: str) -> str:
        return "unknown"


def render_template(template: str, view: EventView, rule: AnyRuleDef, extra: dict[str, Any] | None = None) -> str:
    ev = view.ev
    user = ev.username
    fields = _SafeFields(**(extra or {}))
    fields.update(
        rule_id=rule.rule_id, title=rule.title, host=ev.host or "unknown host", user=user or "unknown",
        by_user=f" by {user}" if user else "", src_ip=ev.source_ip if ev.source_ip not in (None, "Local") else "local",
        command_line=_clip(ev.command_line or ev.process or "", 120), file_path=ev.file_path or "unknown",
        process=ev.process or "unknown", event_id=ev.event_id or "?",
    )
    for k in re.findall(r"\{(\w+)\}", template):
        if k not in fields:
            v = view.get(k)
            if v is not None:
                fields[k] = _clip(str(v), 120)
    try:
        return template.format_map(fields)
    except (ValueError, IndexError, AttributeError):
        return template


def _clip(text: str, n: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[: n - 3] + "..."
