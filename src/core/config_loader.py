"""ConfigRulesLoader — thresholds YAML, yara_x rule files and SHA-256 hash lists (plan §4.3).

* Thresholds: validated, atomically written, hot-reloaded (FR-21, US-MOD-03).
* YARA: every file is syntax-validated with ``yara_x.Compiler`` *before* it is
  loaded or imported (US-SEC-05). A broken file never replaces the active rule set.
* Hashes: plain ``sha256 [label]`` lists synced into ``malicious_hashes``.

Thread-safe (RLock). Must be called from worker threads (it touches disk + SQLite).
"""
from __future__ import annotations

import copy
import logging
import os
import re
import shutil
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
import yara_x

from src.core import paths
from src.core.database import Database
from src.core.models import RuleFileInfo

log = logging.getLogger(__name__)

YARA_SUFFIXES = (".yar", ".yara")
HASH_SUFFIXES = (".txt", ".csv")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_RULE_DECL_RE = re.compile(r"^[ \t]*(?:(?:private|global)\s+)*rule\s+([A-Za-z_]\w*)", re.MULTILINE)
_META_PAIR_RE = re.compile(r'^\s*([A-Za-z_]\w*)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|(\S+))\s*$')
_ERR_LOC_RE = re.compile(r"-->\s*[^\n]*?:(\d+):(\d+)")

DEFAULT_THRESHOLDS: dict[str, Any] = {
    "version": 1,
    "app": {"seed_demo_data": True, "engine_version": "2.4", "db_row_cap": 500_000},
    "brute_force": {
        "failed_logins": 5, "window_seconds": 60, "critical_count": 7, "cooldown_seconds": 300,
        "windows_event_ids": [4625, 4771, 4776],
        "linux_patterns": ["Failed password", "authentication failure", "Invalid user"],
    },
    "encoded_command": {
        "enabled": True, "min_b64_length": 16,
        "critical_keywords": ["IEX", "Invoke-Expression", "DownloadString", "Net.WebClient",
                              "FromBase64String", "VirtualAlloc"],
    },
    "temp_drops": {
        "enabled": True,
        "watch_paths": ["C:\\Users\\*\\Downloads", "C:\\Windows\\Temp", "%TEMP%", "/tmp", "/var/tmp"],
        "risky_extensions": [".exe", ".dll", ".scr", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta",
                             ".msi", ".jar", ".xlsm", ".docm"],
        "auto_scan": True,
        # PowerShell writes and deletes __PSScriptPolicyTest_*.ps1 in %TEMP% on every start.
        "exclude_names": ["__PSScriptPolicyTest_*"],
    },
    "password_spraying": {"enabled": True, "distinct_users": 5, "window_seconds": 600, "cooldown_seconds": 600},
    "valid_accounts": {"enabled": True, "sequence_window_seconds": 600, "baseline_learning_hours": 24},
    "persistence": {
        "enabled": True,
        "watch_paths": ["%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
                        "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp"],
    },
    "sigma": {"enabled": True},
    "scoring": {
        "privileged_target": 10, "public_source_ip": 10, "attack_chain": 15, "critical_keyword": 10,
        "chain_window_seconds": 3600,
        "privileged_users": ["administrator", "admin", "root", "domain admins", "enterprise admins"],
    },
    "scanner": {"max_batch_files": 50, "max_file_size_mb": 128, "preview_bytes": 16},
    # Scan on suspicious execution: files named by alerts, and programs started from user-writable folders.
    "auto_scan": {
        "enabled": True, "on_rule_alerts": True, "on_user_writable_exec": True,
        "user_writable_paths": ["C:\\Users\\*\\AppData\\*", "C:\\Users\\*\\Downloads\\*",
                                "C:\\Users\\Public\\*", "C:\\Windows\\Temp\\*", "%TEMP%\\*",
                                "/tmp/*", "/var/tmp/*", "/dev/shm/*", "/home/*/Downloads/*"],
        "removable_drives": True, "dedup_seconds": 60, "max_scans_per_minute": 30,
    },
    # Offline import of .evtx / syslog / CSV / JSON files from Log Explorer.
    "offline_import": {"max_file_mb": 1024},
    "retention": {"disk_cleanup_percent": 80, "target_fill_ratio": 0.90, "manual_purge_batch": 25_000,
                  "check_interval_seconds": 60},
    "pipeline": {"queue_max": 100_000, "batch_size": 500, "flush_interval_ms": 250},
    "collectors": {
        "windows_channels": ["Security", "System", "Application",
                             "Microsoft-Windows-PowerShell/Operational",
                             "Microsoft-Windows-Sysmon/Operational",
                             "Microsoft-Windows-Windows Defender/Operational"],
        "linux_files": ["/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/messages",
                        "/var/log/ufw.log"],
        "poll_interval_ms": 250, "reconnect_max_seconds": 5,
    },
}

# (section, key) -> (type, min, max)
_NUMERIC_LIMITS: dict[tuple[str, str], tuple[type, float, float]] = {
    ("app", "db_row_cap"): (int, 1_000, 10_000_000),
    ("brute_force", "failed_logins"): (int, 1, 100),
    ("brute_force", "window_seconds"): (int, 10, 3600),
    ("brute_force", "critical_count"): (int, 1, 1000),
    ("brute_force", "cooldown_seconds"): (int, 0, 86_400),
    ("encoded_command", "min_b64_length"): (int, 4, 4096),
    ("password_spraying", "distinct_users"): (int, 2, 1000),
    ("password_spraying", "window_seconds"): (int, 30, 86_400),
    ("password_spraying", "cooldown_seconds"): (int, 0, 86_400),
    ("valid_accounts", "sequence_window_seconds"): (int, 30, 86_400),
    ("valid_accounts", "baseline_learning_hours"): (int, 0, 24 * 30),
    ("scoring", "privileged_target"): (int, 0, 50),
    ("scoring", "public_source_ip"): (int, 0, 50),
    ("scoring", "attack_chain"): (int, 0, 50),
    ("scoring", "critical_keyword"): (int, 0, 50),
    ("scoring", "chain_window_seconds"): (int, 60, 86_400),
    ("scanner", "max_batch_files"): (int, 1, 500),
    ("scanner", "max_file_size_mb"): (int, 1, 2048),
    ("scanner", "preview_bytes"): (int, 4, 256),
    ("auto_scan", "dedup_seconds"): (int, 0, 3600),
    ("auto_scan", "max_scans_per_minute"): (int, 1, 600),
    ("offline_import", "max_file_mb"): (int, 1, 16_384),
    ("retention", "disk_cleanup_percent"): (int, 50, 99),
    ("retention", "target_fill_ratio"): (float, 0.5, 0.99),
    ("retention", "manual_purge_batch"): (int, 100, 1_000_000),
    ("retention", "check_interval_seconds"): (int, 5, 86_400),
    ("pipeline", "queue_max"): (int, 1_000, 10_000_000),
    ("pipeline", "batch_size"): (int, 1, 10_000),
    ("pipeline", "flush_interval_ms"): (int, 10, 10_000),
    ("collectors", "poll_interval_ms"): (int, 10, 60_000),
    ("collectors", "reconnect_max_seconds"): (int, 1, 60),
}

# Friendly names (label, unit) for audit entries and the Rule Tuning dialog.
FIELD_LABELS: dict[tuple[str, str], tuple[str, str]] = {
    ("brute_force", "failed_logins"): ("Brute-Force failed logins", ""),
    ("brute_force", "window_seconds"): ("Brute-Force window", "s"),
    ("brute_force", "critical_count"): ("Brute-Force critical at", ""),
    ("brute_force", "cooldown_seconds"): ("Brute-Force cooldown", "s"),
    ("brute_force", "windows_event_ids"): ("Brute-Force Windows event IDs", ""),
    ("brute_force", "linux_patterns"): ("Brute-Force Linux patterns", ""),
    ("password_spraying", "enabled"): ("Password Spraying", ""),
    ("password_spraying", "distinct_users"): ("Password Spraying distinct users", ""),
    ("password_spraying", "window_seconds"): ("Password Spraying window", "s"),
    ("password_spraying", "cooldown_seconds"): ("Password Spraying cooldown", "s"),
    ("valid_accounts", "enabled"): ("Valid Accounts", ""),
    ("valid_accounts", "sequence_window_seconds"): ("Valid Accounts sequence window", "s"),
    ("valid_accounts", "baseline_learning_hours"): ("Valid Accounts baseline learning", " h"),
    ("encoded_command", "enabled"): ("Encoded PowerShell", ""),
    ("encoded_command", "min_b64_length"): ("Encoded PowerShell minimum Base64 length", ""),
    ("encoded_command", "critical_keywords"): ("Encoded PowerShell critical keywords", ""),
    ("sigma", "enabled"): ("Sigma rules", ""),
    ("temp_drops", "enabled"): ("Temp-drop detection", ""),
    ("temp_drops", "auto_scan"): ("Scan dropped files", ""),
    ("temp_drops", "watch_paths"): ("Temp watch paths", ""),
    ("temp_drops", "risky_extensions"): ("Risky extensions", ""),
    ("temp_drops", "exclude_names"): ("Excluded file names", ""),
    ("persistence", "enabled"): ("Startup folder watch", ""),
    ("persistence", "watch_paths"): ("Startup watch paths", ""),
    ("auto_scan", "enabled"): ("Auto-scan", ""),
    ("auto_scan", "on_rule_alerts"): ("Auto-scan on rule alerts", ""),
    ("auto_scan", "on_user_writable_exec"): ("Auto-scan programs from user folders", ""),
    ("auto_scan", "removable_drives"): ("Auto-scan removable drives", ""),
    ("auto_scan", "user_writable_paths"): ("Auto-scan user-writable paths", ""),
    ("auto_scan", "dedup_seconds"): ("Auto-scan dedup window", "s"),
    ("auto_scan", "max_scans_per_minute"): ("Auto-scan limit per minute", ""),
    ("scoring", "privileged_target"): ("Score bonus: privileged target", ""),
    ("scoring", "public_source_ip"): ("Score bonus: public source IP", ""),
    ("scoring", "attack_chain"): ("Score bonus: attack chain", ""),
    ("scoring", "critical_keyword"): ("Score bonus: critical keyword", ""),
    ("scoring", "chain_window_seconds"): ("Attack chain window", "s"),
    ("scoring", "privileged_users"): ("Privileged users", ""),
}


def numeric_limits(section: str, key: str) -> tuple[type, float, float] | None:
    """(type, min, max) the validator enforces for a numeric field, or None if it is not numeric."""
    return _NUMERIC_LIMITS.get((section, key))


def dump_thresholds(cfg: dict[str, Any]) -> str:
    """The exact YAML text :meth:`ConfigRulesLoader.save_thresholds` writes."""
    return yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True)


class ConfigError(ValueError):
    def __init__(self, field_path: str, message: str) -> None:
        super().__init__(f"{field_path}: {message}")
        self.field_path = field_path
        self.message = message


@dataclass(slots=True)
class ValidationResult:
    ok: bool
    name: str
    rule_count: int = 0
    rule_names: list[str] = field(default_factory=list)
    error: str | None = None
    line: int | None = None
    column: int | None = None

    def banner_text(self) -> str:
        if self.ok:
            return f"{self.name} validated & loaded (0 errors)"
        where = f" on line {self.line}" if self.line else ""
        return f"Syntax error{where} of {self.name}"


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def validate_thresholds(cfg: dict[str, Any]) -> dict[str, Any]:
    """Validate (and coerce numeric types of) a full thresholds dict. Raises ConfigError."""
    cfg = copy.deepcopy(cfg)
    for (section, key), (typ, lo, hi) in _NUMERIC_LIMITS.items():
        path = f"{section}.{key}"
        sec = cfg.get(section)
        if not isinstance(sec, dict) or key not in sec:
            raise ConfigError(path, "missing value")
        value = sec[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ConfigError(path, f"expected a number, got {value!r}")
        if typ is int:
            if float(value) != int(value):
                raise ConfigError(path, "expected a whole number")
            value = int(value)
        else:
            value = float(value)
        if not lo <= value <= hi:
            raise ConfigError(path, f"must be between {lo:g} and {hi:g}")
        sec[key] = value

    bf = cfg["brute_force"]
    if bf["critical_count"] < bf["failed_logins"]:
        raise ConfigError("brute_force.critical_count", "must be at least the failed logins")

    def _str_list(section: str, key: str, allow_empty: bool = False) -> list[str]:
        val = cfg.get(section, {}).get(key)
        path = f"{section}.{key}"
        if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() for x in val):
            raise ConfigError(path, "expected a list of non-empty strings")
        if not allow_empty and not val:
            raise ConfigError(path, "must not be empty")
        return [x.strip() for x in val]

    cfg["temp_drops"]["watch_paths"] = _str_list("temp_drops", "watch_paths", allow_empty=True)
    cfg["persistence"]["watch_paths"] = _str_list("persistence", "watch_paths", allow_empty=True)
    cfg["temp_drops"]["exclude_names"] = _str_list("temp_drops", "exclude_names", allow_empty=True)
    cfg["auto_scan"]["user_writable_paths"] = _str_list("auto_scan", "user_writable_paths", allow_empty=True)
    cfg["scoring"]["privileged_users"] = [u.lower() for u in _str_list("scoring", "privileged_users",
                                                                        allow_empty=True)]
    exts = _str_list("temp_drops", "risky_extensions")
    if not all(e.startswith(".") for e in exts):
        raise ConfigError("temp_drops.risky_extensions", "extensions must start with '.'")
    cfg["temp_drops"]["risky_extensions"] = [e.lower() for e in exts]
    _str_list("brute_force", "linux_patterns")
    _str_list("encoded_command", "critical_keywords")
    _str_list("collectors", "windows_channels")
    _str_list("collectors", "linux_files")
    ids = bf.get("windows_event_ids")
    if not isinstance(ids, list) or not all(isinstance(i, int) and not isinstance(i, bool) for i in ids):
        raise ConfigError("brute_force.windows_event_ids", "expected a list of integers")
    if not all(1 <= i <= 65535 for i in ids):
        raise ConfigError("brute_force.windows_event_ids", "event IDs must be between 1 and 65535")
    for section, key in (("app", "seed_demo_data"), ("encoded_command", "enabled"),
                         ("temp_drops", "enabled"), ("temp_drops", "auto_scan"), ("password_spraying", "enabled"),
                         ("valid_accounts", "enabled"), ("persistence", "enabled"), ("sigma", "enabled"),
                         ("auto_scan", "enabled"), ("auto_scan", "on_rule_alerts"),
                         ("auto_scan", "on_user_writable_exec"), ("auto_scan", "removable_drives")):
        if not isinstance(cfg[section].get(key), bool):
            raise ConfigError(f"{section}.{key}", "expected true/false")
    return cfg


def count_rule_declarations(source: str) -> list[str]:
    """Rule identifiers declared in a (validated) YARA source."""
    stripped = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    stripped = re.sub(r"//[^\n]*", "", stripped)
    return _RULE_DECL_RE.findall(stripped)


def parse_rule_meta(source: str, file_name: str) -> dict[str, dict[str, Any]]:
    """Lightweight ``meta:`` extraction used for the Settings inspector index."""
    out: dict[str, dict[str, Any]] = {}
    stripped = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    names = list(_RULE_DECL_RE.finditer(stripped))
    for i, m in enumerate(names):
        body = stripped[m.end(): names[i + 1].start() if i + 1 < len(names) else len(stripped)]
        meta: dict[str, Any] = {"file": file_name}
        meta_block = re.search(r"\bmeta\s*:(.*?)(?:\bstrings\s*:|\bcondition\s*:)", body, re.DOTALL)
        if meta_block:
            for line in meta_block.group(1).splitlines():
                pm = _META_PAIR_RE.match(line)
                if pm:
                    meta[pm.group(1)] = pm.group(2) if pm.group(2) is not None else pm.group(3)
        out[m.group(1)] = meta
    return out


def parse_hash_lines(text: str) -> tuple[list[tuple[str, str | None]], int]:
    """Return ([(sha256, label)], skipped_line_count). Blank and '#' lines are ignored."""
    rows: list[tuple[str, str | None]] = []
    skipped = 0
    for line in text.splitlines():
        line = line.strip().lstrip("\ufeff")
        if not line or line.startswith("#"):
            continue
        parts = re.split(r"[\s,;]+", line, maxsplit=1)
        if _SHA256_RE.match(parts[0]):
            label = parts[1].strip().strip('"') if len(parts) > 1 and parts[1].strip() else None
            rows.append((parts[0].lower(), label))
        else:
            skipped += 1
    return rows, skipped


def validate_yara_source(source: str, name: str) -> ValidationResult:
    """Pre-load syntax validation with yara_x (US-SEC-05)."""
    compiler = yara_x.Compiler()
    try:
        compiler.add_source(source, origin=name)
        compiler.build()
    except yara_x.CompileError as exc:
        line = column = None
        errors = compiler.errors() or []
        if errors:
            line = errors[0].get("line")
            column = errors[0].get("column")
        msg = str(exc)
        if line is None:
            m = _ERR_LOC_RE.search(msg)
            if m:
                line, column = int(m.group(1)), int(m.group(2))
        first = msg.splitlines()[0] if msg else "compile error"
        first = re.sub(r"^error\[\w+\]:\s*", "", first)
        return ValidationResult(ok=False, name=name, error=first, line=line, column=column)
    names = count_rule_declarations(source)
    return ValidationResult(ok=True, name=name, rule_count=len(names), rule_names=names)


def _atomic_write_text(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


class ConfigRulesLoader:
    """Loads and hot-reloads thresholds, YARA rules and hash lists."""

    def __init__(
        self,
        db: Database,
        thresholds_path: Path = paths.THRESHOLDS_PATH,
        rules_dir: Path = paths.RULES_DIR,
        hashes_dir: Path = paths.HASHES_DIR,
        emit: bool = True,
    ) -> None:
        self.db = db
        self.thresholds_path = Path(thresholds_path)
        self.rules_dir = Path(rules_dir)
        self.hashes_dir = Path(hashes_dir)
        self._emit_enabled = emit
        self._lock = threading.RLock()
        self._thresholds: dict[str, Any] = copy.deepcopy(DEFAULT_THRESHOLDS)
        self._rules: yara_x.Rules | None = None
        self._rule_meta: dict[str, dict[str, Any]] = {}
        self._active_rule_count = 0
        self._last_error: str | None = None
        self._invalid_files: list[str] = []

    # ------------------------------------------------------------------ signals
    def _emit(self, signal_name: str, *args: Any) -> None:
        if not self._emit_enabled:
            return
        try:
            from src.core.event_bus import bus  # local import keeps tests Qt-optional
            getattr(bus(), signal_name).emit(*args)
        except Exception:  # pragma: no cover
            log.exception("failed to emit %s", signal_name)

    # ------------------------------------------------------------------ thresholds
    @property
    def thresholds(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._thresholds)

    def load_thresholds(self) -> dict[str, Any]:
        with self._lock:
            if not self.thresholds_path.exists():
                log.warning("thresholds.yaml missing — writing defaults to %s", self.thresholds_path)
                self.thresholds_path.parent.mkdir(parents=True, exist_ok=True)
                _atomic_write_text(self.thresholds_path, yaml.safe_dump(DEFAULT_THRESHOLDS, sort_keys=False))
            raw = yaml.safe_load(self.thresholds_path.read_text(encoding="utf-8")) or {}
            if not isinstance(raw, dict):
                raise ConfigError("<root>", "thresholds.yaml must contain a mapping")
            self._thresholds = validate_thresholds(_deep_merge(DEFAULT_THRESHOLDS, raw))
            return copy.deepcopy(self._thresholds)

    def reload_thresholds(self) -> dict[str, Any]:
        cfg = self.load_thresholds()
        self._emit("thresholds_changed", cfg)
        return cfg

    def save_thresholds(self, new: dict[str, Any], actor: str | None = None) -> dict[str, Any]:
        with self._lock:
            merged = validate_thresholds(_deep_merge(self._thresholds, new))
            changes = self._diff(self._thresholds, merged)
            _atomic_write_text(self.thresholds_path, dump_thresholds(merged))
            self._thresholds = merged
        for text in changes:
            self.db.append_audit("THRESHOLD_UPDATE", text, actor)
        self._emit("thresholds_changed", copy.deepcopy(merged))
        return copy.deepcopy(merged)

    def preview_thresholds(self, new: dict[str, Any]) -> tuple[dict[str, Any], str, list[str]]:
        """What saving ``new`` would do: (validated config, YAML text, audit lines). Raises ConfigError.
        Pure: no disk, no database."""
        with self._lock:
            merged = validate_thresholds(_deep_merge(self._thresholds, new))
            return merged, dump_thresholds(merged), self._diff(self._thresholds, merged)

    @staticmethod
    def _diff(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
        def show(value: Any, unit: str) -> str:
            if isinstance(value, bool):
                return "on" if value else "off"
            return f"{value}{unit}"

        out: list[str] = []
        for section, values in new.items():
            if not isinstance(values, dict):
                continue
            for key, value in values.items():
                before = old.get(section, {}).get(key)
                if before == value:
                    continue
                named = FIELD_LABELS.get((section, key))
                if isinstance(value, list) and isinstance(before, list):
                    added = [x for x in value if x not in before]
                    removed = [x for x in before if x not in value]
                    change = ", ".join([f"+{x}" for x in added] + [f"-{x}" for x in removed]) or "reordered"
                    out.append(f"Threshold updated ({named[0]}: {change})" if named
                               else f"Config updated ({section}.{key}: {change})")
                elif named:
                    label, unit = named
                    out.append(f"Threshold updated ({label}: {show(before, unit)} → {show(value, unit)})")
                else:
                    out.append(f"Config updated ({section}.{key}: {before} → {value})")
        return out

    # ------------------------------------------------------------------ YARA rules
    @property
    def rules(self) -> yara_x.Rules | None:
        with self._lock:
            return self._rules

    @property
    def rule_meta(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._rule_meta)

    def rule_files(self) -> list[Path]:
        if not self.rules_dir.exists():
            return []
        return sorted(p for p in self.rules_dir.iterdir() if p.is_file() and p.suffix.lower() in YARA_SUFFIXES)

    def compile_active_rules(self) -> dict[str, Any]:
        """(Re)compile every rule file. Invalid files are skipped and recorded; the last
        good rule set stays active if the final build fails."""
        with self._lock:
            now = time.time()
            valid: list[tuple[Path, str, ValidationResult]] = []
            invalid: list[str] = []
            for path in self.rule_files():
                try:
                    source = path.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError) as exc:
                    res = ValidationResult(ok=False, name=path.name, error=f"unreadable: {exc}")
                    source = ""
                else:
                    res = validate_yara_source(source, path.name)
                self.db.upsert_rule_file(RuleFileInfo(
                    file_name=path.name, path=str(path), rule_count=res.rule_count,
                    status="Valid" if res.ok else "Invalid",
                    error=None if res.ok else res.banner_text() + (f": {res.error}" if res.error else ""),
                    last_compiled_at=now,
                ))
                if res.ok:
                    valid.append((path, source, res))
                else:
                    invalid.append(path.name)
                    log.warning("YARA file %s invalid: %s (line %s)", path.name, res.error, res.line)
            self.db.prune_rule_files([p.name for p in self.rule_files()])

            compiler = yara_x.Compiler()
            meta: dict[str, dict[str, Any]] = {}
            try:
                for path, source, _ in valid:
                    compiler.new_namespace(path.stem)
                    compiler.add_source(source, origin=path.name)
                    for rule, m in parse_rule_meta(source, path.name).items():
                        meta[f"{path.stem}:{rule}"] = m
                        meta.setdefault(rule, m)
                rules = compiler.build()
            except yara_x.CompileError as exc:  # pragma: no cover - files were pre-validated
                self._last_error = str(exc).splitlines()[0]
                log.error("Combined YARA build failed; keeping previous rules: %s", exc)
            else:
                self._rules = rules
                self._rule_meta = meta
                self._active_rule_count = sum(r.rule_count for _, _, r in valid)
                self._last_error = None
            self._invalid_files = invalid
            summary = self.summary()
        self._emit("rules_reloaded", summary)
        return summary

    def reload_yara_rules(self) -> dict[str, Any]:
        return self.compile_active_rules()

    def import_yara_file(self, src_path: Path | str, actor: str | None = None) -> ValidationResult:
        src = Path(src_path)
        try:
            source = src.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            res = ValidationResult(ok=False, name=src.name, error=f"cannot read file: {exc}")
        else:
            res = validate_yara_source(source, src.name)
        if not res.ok:
            with self._lock:
                active = self._active_rule_count
            self.db.append_audit("RULE_IMPORT_FAILED",
                                 f"Rejected {src.name} ({res.banner_text()}; {active} active rules unchanged)", actor)
            self._emit("rules_reloaded", {**self.summary(), "ok": False,
                                          "error": f"{res.banner_text()} — import aborted ({active} active rules unchanged)"})
            return res
        self.rules_dir.mkdir(parents=True, exist_ok=True)
        dest = self.rules_dir / src.name
        if src.resolve() != dest.resolve():
            shutil.copy2(src, dest)
        self.db.upsert_rule_file(RuleFileInfo(
            file_name=dest.name, path=str(dest), rule_count=res.rule_count, status="Valid",
            last_compiled_at=time.time(), imported_at=time.time(),
        ))
        summary = self.compile_active_rules()
        self.db.append_audit("RULE_IMPORT",
                             f"Imported {dest.name} ({summary['yara_rules']} active rules)", actor)
        return res

    # ------------------------------------------------------------------ hash lists
    def hash_files(self) -> list[Path]:
        if not self.hashes_dir.exists():
            return []
        return sorted(p for p in self.hashes_dir.iterdir() if p.is_file() and p.suffix.lower() in HASH_SUFFIXES)

    def sync_hash_lists(self) -> int:
        """Load every hash list in ``config/hashes`` into SQLite. Returns newly added count."""
        added = 0
        for path in self.hash_files():
            rows, skipped = parse_hash_lines(path.read_text(encoding="utf-8", errors="replace"))
            added += self.db.upsert_hashes(rows, path.name)
            if skipped:
                log.warning("%s: %d invalid hash lines skipped", path.name, skipped)
        return added

    def import_hash_list(self, src_path: Path | str, actor: str | None = None) -> tuple[int, int]:
        src = Path(src_path)
        text = src.read_text(encoding="utf-8", errors="replace")
        rows, skipped = parse_hash_lines(text)
        if rows:
            self.hashes_dir.mkdir(parents=True, exist_ok=True)
            dest = self.hashes_dir / src.name
            if src.resolve() != dest.resolve():
                shutil.copy2(src, dest)
        added = self.db.upsert_hashes(rows, src.name)
        self.db.append_audit("HASH_IMPORT",
                             f"Imported {src.name} ({added} new SHA-256 hashes, {skipped} invalid lines skipped)",
                             actor)
        self._emit("rules_reloaded", self.summary())
        return added, skipped

    # ------------------------------------------------------------------ aggregate
    def reload_all(self, actor: str | None = None) -> dict[str, Any]:
        self.reload_thresholds()
        self.sync_hash_lists()
        summary = self.compile_active_rules()
        self.db.append_audit("RULES_RELOAD",
                             f"Active rules reloaded ({summary['yara_rules']} YARA, {summary['hash_count']} hashes)",
                             actor)
        return summary

    def summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "yara_rules": self._active_rule_count,
                "hash_count": self.db.count_hashes(),
                "files": [f.to_dict() for f in self.db.list_rule_files()],
                "invalid_files": list(self._invalid_files),
                "ok": not self._invalid_files and self._last_error is None,
                "error": self._last_error,
            }
