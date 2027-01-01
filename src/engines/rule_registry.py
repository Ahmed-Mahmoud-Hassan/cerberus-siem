"""Detection rule management (FR-31): inventory, import, enable/disable. Qt-free; runs on workers.

``RuleRegistry.sync`` recomputes every rule's state and writes the ``detection_rules`` table,
so the Rule Inspector only ever reads rows (it never parses rule files on the GUI thread).

States: **Active** (running and its telemetry is available), **Blind** (running, but the data
it needs is not collected here), **Disabled** (switched off by the analyst, by thresholds.yaml,
or automatically after repeated errors), **Invalid** (broken rule file), **Unsupported** (valid
Sigma using a feature Cerberus does not evaluate).

The analyst's on/off switches are stored in ``app_settings['disabled_rules']`` (a JSON list), so
they survive reloads, restarts and a rule file being temporarily broken.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from src.core import paths

log = logging.getLogger(__name__)

DISABLED_KEY = "disabled_rules"
MAX_IMPORT_FILES = 5000
MAX_RULE_FILE_BYTES = 1024 * 1024
STATES = ("Active", "Blind", "Disabled", "Invalid", "Unsupported")
_CONFIG_SWITCH = {
    "ENCODED_PS_01": "encoded_command.enabled", "TEMP_EXEC_01": "temp_drops.enabled",
    "PASSWORD_SPRAY_01": "password_spraying.enabled", "VALID_ACCOUNT_SEQ_01": "valid_accounts.enabled",
    "PRIV_LOGON_NEW_SRC_01": "valid_accounts.enabled",
}


def load_disabled(db: Any) -> set[str]:
    try:
        raw = db.get_setting(DISABLED_KEY)
        return {str(x) for x in json.loads(raw)} if raw else set()
    except Exception:  # noqa: BLE001 - a broken setting must not stop detection
        log.exception("Could not read disabled rule list")
        return set()


@dataclass(slots=True)
class ImportResult:
    copied: int = 0
    replaced: int = 0
    skipped: list[str] = field(default_factory=list)          # not .yml / too large / unreadable
    states: dict[str, int] = field(default_factory=dict)      # loaded / invalid / unsupported
    problems: list[dict[str, Any]] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)

    def text(self) -> str:
        n = self.copied + self.replaced
        parts = [f"{self.states.get('loaded', 0)} loaded"]
        for k in ("invalid", "unsupported"):
            if self.states.get(k):
                parts.append(f"{self.states[k]} {k}")
        msg = f"Imported {n} rule file{'s' if n != 1 else ''}"
        if self.replaced:
            msg += f" ({self.replaced} replaced)"
        msg += ": " + ", ".join(parts)
        if self.skipped:
            msg += f"; {len(self.skipped)} skipped"
        return msg


class RuleRegistry:
    def __init__(self, db: Any, config: Any, engine: Callable[[], Any] | Any = None,
                 custom_dir: Path | None = None) -> None:
        self.db = db
        self.config = config
        self._engine_ref = engine
        self.custom_dir = Path(custom_dir) if custom_dir is not None else paths.CUSTOM_SIGMA_DIR
        self._standalone: Any = None
        self._flags: tuple[float, dict[str, Any]] | None = None

    # ------------------------------------------------------------------ engine / telemetry
    def engine(self) -> Any:
        eng = self._engine_ref() if callable(self._engine_ref) else self._engine_ref
        if eng is not None:
            wait = getattr(eng, "ensure_sigma", None)
            if callable(wait) and not wait(timeout=300):     # the pipeline is still loading the rule files
                raise RuntimeError("Detection rules are still loading; try again in a moment")
            return eng
        if self._standalone is None:            # e.g. the pipeline is disabled: inventory still works
            from src.engines.detection_engine import DetectionEngine
            self._standalone = DetectionEngine(self.config.thresholds)
        return self._standalone

    def flags(self, max_age_s: float = 30.0) -> dict[str, Any]:
        from src.engines import telemetry
        now = time.monotonic()
        if self._flags is None or now - self._flags[0] > max_age_s:
            self._flags = (now, telemetry.detect_flags(self.config.thresholds))
        return self._flags[1]

    # ------------------------------------------------------------------ inventory
    def sync(self, reload: bool = False, fresh_flags: bool = False) -> dict[str, Any]:
        """Recompute every rule's state and store the inventory. Returns the summary."""
        from src.core import mitre
        from src.engines import telemetry
        engine = self.engine()
        if reload:
            engine.load_sigma()
        disabled = load_disabled(self.db)
        engine.set_user_disabled(disabled)
        flags = self.flags(0 if fresh_flags else 30.0)
        report = engine.sigma_report
        rows: list[dict[str, Any]] = []
        now = time.time()
        for r in engine.active_rules():
            rid = r["rule_id"]
            miss = telemetry.missing_requirements(r.get("requires", []), flags)
            if rid in disabled:
                state, detail = "Disabled", "Switched off in the Rule Inspector."
            elif not r.get("config_enabled", True):
                where = _CONFIG_SWITCH.get(rid, "sigma.enabled" if r["kind"] != "python" else "thresholds.yaml")
                state, detail = "Disabled", f"Switched off in thresholds.yaml ({where})."
            elif r.get("disabled_reason"):
                state, detail = "Disabled", f"Stopped automatically after {r['disabled_reason']}."
            elif miss:
                state = "Blind"
                detail = "Not collected on this machine: " + ", ".join(telemetry.describe_requirement(m) for m in miss) + "."
            else:
                state, detail = "Active", ""
            if r.get("kind") == "sigma" and not r.get("generate", True):
                note = "Building block for " + ", ".join(r.get("correlations") or []) + " (no alerts of its own)."
                detail = f"{detail} {note}".strip()
            elif r.get("kind") == "sigma" and r.get("correlations"):
                note = "Also feeds " + ", ".join(r["correlations"]) + "."
                detail = f"{detail} {note}".strip()
            techniques = [{"technique_id": t["technique_id"], "tactic": t["tactic"], "primary": t["primary"],
                           "name": mitre.name(t["technique_id"]) or "",
                           "tactic_name": mitre.tactic_name(t["tactic"]) or t["tactic"]} for t in r.get("mitre", [])]
            info = {k: r[k] for k in ("inferred", "correlation_type", "base_rules", "timespan", "condition",
                                      "group_by", "correlations", "generate") if k in r}
            info["switchable"] = True
            rows.append({
                "key": rid, "rule_id": rid, "kind": r["kind"], "title": r["name"], "state": state,
                "enabled": rid not in disabled, "builtin": bool(r.get("builtin", r["kind"] == "python")),
                "level": r.get("level"), "category": r.get("category"), "path": r.get("path"),
                "line": r.get("line"), "error": None, "detail": detail,
                "mitre_json": json.dumps(techniques), "requires_json": json.dumps(r.get("requires", [])),
                "info_json": json.dumps(info, default=str), "updated_at": now})
        for e in report.entries:
            if e.state == "loaded":
                continue
            rows.append({
                "key": f"file:{e.path}", "rule_id": None, "kind": "file", "title": Path(e.path).name,
                "state": "Invalid" if e.state == "invalid" else "Unsupported", "enabled": False,
                "builtin": e.builtin, "level": None, "category": None, "path": e.path, "line": e.line,
                "error": _strip_file_prefix(e.error or "", e.path), "detail": None, "mitre_json": "[]",
                "requires_json": "[]", "info_json": json.dumps({"switchable": False}), "updated_at": now})
        self.db.replace_detection_rules(rows)
        return self.summary(rows, flags)

    def summary(self, rows: list[dict[str, Any]], flags: dict[str, Any]) -> dict[str, Any]:
        from src.engines import telemetry
        counts = {s: 0 for s in STATES}
        needs: dict[str, int] = {}
        for r in rows:
            counts[r["state"]] += 1
            if r["state"] == "Blind":
                for req in telemetry.missing_requirements(json.loads(r["requires_json"]), flags):
                    label = telemetry.describe_requirement(req)
                    needs[label] = needs.get(label, 0) + 1
        sigma_rows = [r for r in rows if r["kind"] in ("sigma", "correlation")]
        return {"counts": counts, "needs": needs, "flags": flags, "total": len(rows),
                "sigma_loaded": len(sigma_rows), "custom": sum(1 for r in rows if not r["builtin"]),
                "active": counts["Active"], "blind": counts["Blind"]}

    # ------------------------------------------------------------------ switches
    def set_enabled(self, rule_id: str, enabled: bool, actor: str | None = None) -> dict[str, Any]:
        disabled = load_disabled(self.db)
        known = {r["rule_id"] for r in self.engine().active_rules()}
        if rule_id not in known:
            raise LookupError(f"No loaded rule {rule_id}")
        if enabled:
            disabled.discard(rule_id)
        else:
            disabled.add(rule_id)
        self.db.set_setting(DISABLED_KEY, json.dumps(sorted(disabled)))
        self.engine().set_user_disabled(disabled)
        self.db.append_audit("RULE_ENABLE" if enabled else "RULE_DISABLE",
                             f"Detection rule {rule_id} {'enabled' if enabled else 'disabled'}", actor)
        return self.sync()

    # ------------------------------------------------------------------ import / delete
    def import_paths(self, sources: list[str], actor: str | None = None) -> ImportResult:
        """Copy ``.yml`` / ``.yaml`` files (or folders of them, recursively) into the custom rule
        folder, reload, and report each imported file's state. Folders keep their structure under
        ``custom/<folder name>/``; a file with the same name replaces the earlier copy."""
        res = ImportResult()
        dest_root = self.custom_dir
        dest_root.mkdir(parents=True, exist_ok=True)
        plan: list[tuple[Path, Path]] = []
        for raw in sources:
            src = Path(raw)
            if src.is_dir():
                for f in sorted(src.rglob("*")):
                    if f.is_file() and f.suffix.lower() in (".yml", ".yaml"):
                        plan.append((f, dest_root / src.name / f.relative_to(src)))
            elif src.is_file():
                if src.suffix.lower() in (".yml", ".yaml"):
                    plan.append((src, dest_root / src.name))
                else:
                    res.skipped.append(f"{src.name}: not a .yml / .yaml file")
            else:
                res.skipped.append(f"{src.name}: not found")
        if len(plan) > MAX_IMPORT_FILES:
            raise ValueError(f"{len(plan):,} rule files selected; import at most {MAX_IMPORT_FILES:,} at a time")
        imported: list[Path] = []
        root_resolved = dest_root.resolve()
        for src, dest in plan:
            try:
                if src.resolve().is_relative_to(root_resolved):
                    res.skipped.append(f"{src.name}: already in the custom rule folder")
                    continue
                if src.stat().st_size > MAX_RULE_FILE_BYTES:
                    res.skipped.append(f"{src.name}: larger than 1 MB")
                    continue
                existed = dest.exists()
                dest.parent.mkdir(parents=True, exist_ok=True)
                tmp = dest.with_name(dest.name + ".importing")
                shutil.copyfile(src, tmp)
                os.replace(tmp, dest)
                imported.append(dest)
                if existed:
                    res.replaced += 1
                else:
                    res.copied += 1
            except OSError as exc:
                res.skipped.append(f"{src.name}: {exc.strerror or exc}")
        res.summary = self.sync(reload=True)
        wanted = {str(p.resolve()).lower() for p in imported}
        for e in self.engine().sigma_report.entries:
            if str(Path(e.path).resolve()).lower() not in wanted:
                continue
            res.states[e.state] = res.states.get(e.state, 0) + 1
            if e.state != "loaded":
                res.problems.append({"file": Path(e.path).name, "state": e.state, "line": e.line,
                                     "error": _strip_file_prefix(e.error or "", e.path)})
        self.db.append_audit("RULES_IMPORT", res.text() + (f" from {', '.join(Path(s).name for s in sources[:3])}"
                                                           + (" …" if len(sources) > 3 else "")), actor)
        return res

    def delete_custom_file(self, path: str, actor: str | None = None) -> dict[str, Any]:
        """Delete a custom rule file (never a built-in one) and reload."""
        p = Path(path).resolve()
        if not p.is_relative_to(self.custom_dir.resolve()):
            raise PermissionError("Only imported (custom) rule files can be deleted")
        if p.suffix.lower() not in (".yml", ".yaml"):
            raise ValueError("Not a rule file")
        p.unlink(missing_ok=True)
        self.db.append_audit("RULE_FILE_DELETE", f"Deleted custom rule file {p.name}", actor)
        return self.sync(reload=True)

    def reload(self, actor: str | None = None) -> dict[str, Any]:
        summary = self.sync(reload=True, fresh_flags=True)
        return summary


def _strip_file_prefix(message: str, path: str) -> str:
    name = Path(path).name
    return message[len(name) + 2:] if message.startswith(name + ": ") else message


def summary_text(summary: dict[str, Any]) -> str:
    c = summary["counts"]
    parts = [f"{c['Active']} active", f"{c['Blind']} blind"]
    for k in ("Disabled", "Invalid", "Unsupported"):
        if c.get(k):
            parts.append(f"{c[k]} {k.lower()}")
    text = "Detections: " + " · ".join(parts)
    sources = needed_sources(summary.get("needs") or {})
    if sources:
        text += " (needs " + ", ".join(sources) + ")"
    return text


def needed_sources(needs: dict[str, int]) -> list[str]:
    """Each missing source once, most-needed first. ``needs`` keys can name alternatives
    ('command-line auditing or Sysmon'); each alternative counts for that source."""
    counts: dict[str, int] = {}
    for lbl, n in needs.items():
        for source in lbl.split(" or "):
            counts[source] = counts.get(source, 0) + n
    return sorted(counts, key=lambda s: (-counts[s], s.lower()))
