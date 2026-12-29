"""Sigma rule loader and evaluator (FR-08), with an optional ``cerberus:`` extension block.

Supported Sigma subset
----------------------
* Keys: ``title``, ``id``, ``status``, ``description``, ``level``, ``tags``, ``logsource``
  (``product`` / ``service`` / ``category``), ``falsepositives``, ``detection``.
* Selections: a map (every field must match), a list of maps (any map), or a list of
  strings / ``keywords`` (substring anywhere in the raw event).
* Value modifiers: ``contains``, ``startswith``, ``endswith``, ``all``, ``re``, ``cased``,
  ``windash``; plain values are case-insensitive exact matches with ``*`` / ``?`` globs;
  ``null`` matches a missing or empty field.
* Conditions: ``and``, ``or``, ``not``, parentheses, ``1 of x*``, ``all of x*``,
  ``1 of them``, ``all of them``. Aggregations (``| count()``) are rejected.

``cerberus:`` block (all optional; defaults are inferred, see ``SigmaRuleDef.inferred``)
-----------------------------------------------------------------------------------------
``rule_id``, ``title`` (alert title), ``category``, ``requires`` (telemetry flags, ``a|b``
means either), ``dedup: {key, cooldown_seconds}``, ``summary`` template,
``guidance: {what, steps}``, ``raise_level: {condition, level}``.

Field resolution: raw event field → Sigma alias → normalized key (``LogEvent`` attribute).
"""
from __future__ import annotations

import fnmatch
import hashlib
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
KNOWN_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "cased", "windash", "i", "m", "s"}
TELEMETRY_FLAGS = ("security_log", "sysmon", "cmdline_auditing", "scriptblock_logging", "linux_syslog",
                   "file_monitor")

# tactic → alert category (first tactic tag wins)
TACTIC_CATEGORY = {
    "credential-access": "Credential Access", "persistence": "Persistence", "execution": "Execution",
    "initial-access": "Initial Access", "command-and-control": "Command and Control",
}

SECURITY = "Security"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"

# logsource → dispatch keys (os_source, channel, event_id); None = any
_CATEGORY_DISPATCH: dict[str, list[tuple[str | None, str | None, str | None]]] = {
    "process_creation": [("Windows", SECURITY, "4688"), ("Windows", SYSMON, "SYSMON-1")],
    "ps_script": [("Windows", POWERSHELL, "4104")],
    "file_event": [("Windows", "watchdog", None), ("Linux", "watchdog", None), ("Windows", SYSMON, "SYSMON-11")],
    "network_connection": [("Windows", SYSMON, "SYSMON-3")],
}
_SERVICE_CHANNEL = {
    "security": SECURITY, "system": "System", "application": "Application", "sysmon": SYSMON,
    "powershell": POWERSHELL,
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
    """An invalid rule. The message names the rule file and the problem."""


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


def _compile_value_test(values: list[Any], modifiers: list[str], where: str) -> Callable[[Any], bool]:
    unknown = [m for m in modifiers if m not in KNOWN_MODIFIERS]
    if unknown:
        raise SigmaError(f"{where}: unsupported modifier(s) {', '.join(unknown)}")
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
        pats = []
        for v in values:
            try:
                pats.append(re.compile(str(v), flags))
            except re.error as exc:
                raise SigmaError(f"{where}: bad regular expression {v!r}: {exc}") from exc
        tests = [lambda s, p=p: p.search(s) is not None for p in pats]
    else:
        expanded: list[Any] = []
        for v in values:
            expanded.extend(_windash(str(v)) if "windash" in modifiers and v is not None else [v])
        tests = []
        for v in expanded:
            if v is None:
                tests.append(None)
                continue
            toks = _tokens(str(v))
            if "contains" in modifiers:
                toks = [_WILD, *toks, _WILD]
            elif "startswith" in modifiers:
                toks = [*toks, _WILD]
            elif "endswith" in modifiers:
                toks = [_WILD, *toks]
            if any(t is _WILD or t is _ONE for t in toks):
                rx = _token_regex(toks, cased)
                tests.append(lambda s, rx=rx: rx.match(s) is not None)
            elif cased:
                tests.append(lambda s, t="".join(toks): s == t)
            else:
                low = "".join(toks).lower()
                tests.append(lambda s, low=low: s.lower() == low)

    def check(value: Any) -> bool:
        results = []
        for t in tests:
            if t is None:                       # 'null': field absent or empty
                results.append(value in (None, ""))
            else:
                results.append(value not in (None, "") and t(str(value)))
            if want_all and not results[-1]:
                return False
            if not want_all and results[-1]:
                return True
        return want_all and bool(results)

    return check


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
        raise SigmaError(f"{where}: aggregation conditions ('| count()' …) are not supported")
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
        raise SigmaError(f"{where}: aggregation conditions ('| count()' …) are not supported")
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
        raise SigmaError(f"{where}: only '1 of' and 'all of' quantifiers are supported")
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
    inferred: list[str] = field(default_factory=list)   # which settings were defaulted (for the inspector)
    builtin: bool = False

    @property
    def severity(self) -> str:
        return LEVEL_SEVERITY[self.level]

    def matches(self, view: EventView) -> bool:
        return self.matcher(view)


def _infer_requires(logsource: dict[str, str]) -> list[str]:
    product, service, category = (logsource.get(k, "") for k in ("product", "service", "category"))
    if product == "linux":
        return ["linux_syslog"]
    if service == "security":
        return ["security_log"]
    if service == "sysmon":
        return ["sysmon"]
    if category == "process_creation":
        return ["cmdline_auditing|sysmon"]
    if category == "network_connection":
        return ["sysmon"]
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
            raise SigmaError(f"{where}: unsupported logsource category {category!r}")
        return list(_CATEGORY_DISPATCH[category])
    if service:
        if service not in _SERVICE_CHANNEL:
            raise SigmaError(f"{where}: unsupported logsource service {service!r}")
        return [("Windows", _SERVICE_CHANNEL[service], None)]
    if product in ("windows", ""):
        return [("Windows", None, None)]
    raise SigmaError(f"{where}: unsupported logsource product {product!r}")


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
    for n in names:
        sel = detection.get(n)
        if isinstance(sel, dict) and "EventID" in sel:
            vals = sel["EventID"] if isinstance(sel["EventID"], list) else [sel["EventID"]]
            if all(isinstance(v, int) or str(v).isdigit() for v in vals):
                ids = {str(v) for v in vals}
                break
    if not ids:
        return dispatch
    out = []
    for os_src, ch, eid in dispatch:
        if eid is None and ch is not None:
            out.extend((os_src, ch, i) for i in sorted(ids))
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
            raise SigmaError(f"{name}: only one condition is supported")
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

    sigma_id = str(doc.get("id") or "").strip()
    if not sigma_id:
        sigma_id = hashlib.sha1(f"{title}|{name}".encode()).hexdigest()[:32]
    tags = _as_str_list(doc.get("tags"))
    for t in tags:
        low = t.strip().lower()
        if re.match(r"attack\.t\d", low) and not re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", low):
            raise SigmaError(f"{name}: malformed ATT&CK technique tag {t!r} (expected attack.tNNNN or attack.tNNNN.NNN)")
    tech_tags, unknown = mitre.tags_from_sigma(tags)
    falsepositives = _as_str_list(doc.get("falsepositives"))
    description = str(doc.get("description") or "").strip()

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
        requires = _infer_requires(logsource)
        inferred.append("requires")
    for r in requires:
        for flag in r.split("|"):
            if flag not in TELEMETRY_FLAGS:
                raise SigmaError(f"{name}: unknown telemetry flag {flag!r} in cerberus.requires")
    dedup = ext.get("dedup") or {}
    if not isinstance(dedup, dict):
        raise SigmaError(f"{name}: cerberus.dedup must be a mapping")
    dedup_key = str(dedup.get("key") or "{rule_id}|{host}|{user}")
    cooldown = dedup.get("cooldown_seconds", 300)
    if not isinstance(cooldown, int) or cooldown < 0:
        raise SigmaError(f"{name}: cerberus.dedup.cooldown_seconds must be a whole number ≥ 0")
    if "dedup" not in ext:
        inferred.append("dedup")
    summary = ext.get("summary")
    if not summary:
        summary = f"{title} on {{host}}" + "{by_user}"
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
    raise_level = None
    rl = ext.get("raise_level")
    if rl:
        if not isinstance(rl, dict) or "condition" not in rl or "level" not in rl:
            raise SigmaError(f"{name}: cerberus.raise_level needs 'condition' and 'level'")
        rl_level = str(rl["level"]).lower()
        if rl_level not in LEVELS:
            raise SigmaError(f"{name}: cerberus.raise_level.level {rl_level!r} is not a Sigma level")
        rl_matcher, _ = compile_condition(str(rl["condition"]), selections, f"{name}: cerberus.raise_level")
        raise_level = (rl_matcher, rl_level)

    dispatch = _narrow_by_event_id(_dispatch_for(logsource, name), detection, condition)
    return SigmaRuleDef(
        path=str(path), sigma_id=sigma_id, title=title, description=description, level=level,
        status=str(doc.get("status") or "experimental"), logsource=logsource, tags=tags, mitre=tech_tags,
        unknown_techniques=unknown, falsepositives=falsepositives, rule_id=rule_id,
        alert_title=str(ext.get("title") or title), category=str(category), requires=requires,
        dedup_key=dedup_key, cooldown_seconds=int(cooldown), summary_template=str(summary),
        guidance_what=what, guidance_steps=steps, dispatch=dispatch, matcher=matcher, raise_level=raise_level,
        inferred=inferred, builtin=builtin,
    )


def load_rule_text(text: str, path: str, builtin: bool = False) -> list[SigmaRuleDef]:
    """One file may hold several YAML documents (each a rule)."""
    try:
        docs = [d for d in yaml.safe_load_all(text) if d is not None]
    except yaml.YAMLError as exc:
        raise SigmaError(f"{Path(path).name}: invalid YAML: {exc}") from exc
    if not docs:
        raise SigmaError(f"{Path(path).name}: file is empty")
    return [parse_rule(d, path, builtin) for d in docs]


@dataclass(slots=True)
class LoadReport:
    rules: list[SigmaRuleDef] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def load_rule_dirs(dirs: list[tuple[Path, bool]]) -> LoadReport:
    """Load every ``*.yml`` / ``*.yaml`` under the given (dir, builtin) pairs. Bad files are reported,
    never raised; duplicate rule ids keep the first (built-in dirs are listed first)."""
    report = LoadReport()
    seen: set[str] = set()
    for d, builtin in dirs:
        if not d.is_dir():
            continue
        for p in sorted([*d.glob("*.yml"), *d.glob("*.yaml")]):
            try:
                rules = load_rule_text(p.read_text(encoding="utf-8"), str(p), builtin)
            except (OSError, UnicodeDecodeError) as exc:
                report.errors.append(f"{p.name}: {exc}")
                continue
            except SigmaError as exc:
                report.errors.append(str(exc))
                continue
            for r in rules:
                if r.rule_id in seen:
                    report.errors.append(f"{p.name}: duplicate rule_id {r.rule_id} (skipped)")
                    continue
                seen.add(r.rule_id)
                report.rules.append(r)
    return report


class _SafeFields(dict):
    def __missing__(self, key: str) -> str:
        return "unknown"


def render_template(template: str, view: EventView, rule: SigmaRuleDef) -> str:
    ev = view.ev
    user = ev.username
    fields = _SafeFields(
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
