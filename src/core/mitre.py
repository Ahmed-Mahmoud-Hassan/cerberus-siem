"""MITRE ATT&CK catalogue (FR-12): technique names, tactics and analyst hints.

The catalogue is a bundled YAML file (``src/core/data/mitre_techniques.yaml``), loaded
once and cached. Lookups for an unknown technique return ``None`` / the bare ID, so a
Sigma rule tagged with a technique the catalogue doesn't list still works.
"""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from src.core import paths
from src.core.models import MitreTag

TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


class CatalogueError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Technique:
    id: str
    name: str
    tactics: tuple[str, ...]
    description: str = ""
    mitigation: str = ""
    parent: str | None = None


@dataclass(slots=True)
class Catalogue:
    attack_version: str
    tactics: dict[str, str]
    techniques: dict[str, Technique] = field(default_factory=dict)


def load_catalogue(path: Path = paths.MITRE_CATALOGUE_PATH) -> Catalogue:
    """Parse and validate the catalogue file. Raises :class:`CatalogueError` on any problem."""
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise CatalogueError(f"{path}: {exc}") from exc
    if not isinstance(data, dict):
        raise CatalogueError(f"{path}: expected a mapping")
    tactics = data.get("tactics")
    techs = data.get("techniques")
    if not isinstance(tactics, dict) or not isinstance(techs, dict):
        raise CatalogueError(f"{path}: 'tactics' and 'techniques' mappings are required")
    cat = Catalogue(attack_version=str(data.get("attack_version", "?")),
                    tactics={str(k): str(v) for k, v in tactics.items()})
    for tid, body in techs.items():
        tid = str(tid)
        if not TECHNIQUE_RE.match(tid):
            raise CatalogueError(f"{path}: bad technique id {tid!r}")
        if not isinstance(body, dict) or not body.get("name"):
            raise CatalogueError(f"{path}: {tid} needs a name")
        tacs = body.get("tactics") or []
        if not tacs or not all(t in cat.tactics for t in tacs):
            raise CatalogueError(f"{path}: {tid} has unknown or missing tactics {tacs!r}")
        cat.techniques[tid] = Technique(
            id=tid, name=str(body["name"]), tactics=tuple(tacs),
            description=str(body.get("description", "")), mitigation=str(body.get("mitigation", "")),
            parent=body.get("parent"))
    for t in cat.techniques.values():
        if t.parent and t.parent not in cat.techniques:
            raise CatalogueError(f"{path}: {t.id} parent {t.parent} is not listed")
    return cat


_cache: Catalogue | None = None
_lock = threading.Lock()


def catalogue() -> Catalogue:
    global _cache
    with _lock:
        if _cache is None:
            _cache = load_catalogue()
        return _cache


def technique(tid: str) -> Technique | None:
    return catalogue().techniques.get(tid.upper() if tid else tid)


def name(tid: str) -> str:
    """'Password Spraying' or, for a sub-technique, 'Brute Force: Password Spraying'."""
    t = technique(tid)
    if t is None:
        return tid
    if t.parent:
        p = technique(t.parent)
        if p is not None:
            return f"{p.name}: {t.name}"
    return t.name


def tactics(tid: str) -> tuple[str, ...]:
    t = technique(tid)
    return t.tactics if t else ()


def tactic_name(tactic: str) -> str:
    return catalogue().tactics.get(tactic, tactic.replace("-", " ").title())


def tag(tid: str, tactic: str | None = None, primary: bool = False) -> MitreTag:
    """Build a tag; the tactic defaults to the technique's first catalogue tactic."""
    if tactic is None:
        tacs = tactics(tid)
        tactic = tacs[0] if tacs else "unknown"
    return MitreTag(tactic=tactic, technique_id=tid, primary=primary)


# Tags for alerts whose rule predates per-rule tags (backfill, scans, escalations).
_RULE_TAGS: dict[str, tuple[tuple[str, str, bool], ...]] = {
    "BRUTE_FORCE_01": (("T1110.001", "credential-access", True),),
    "AUTH_ANOMALY_01": (("T1110", "credential-access", True),),
    "ENCODED_PS_01": (("T1059.001", "execution", True), ("T1027", "defense-evasion", False)),
    "TEMP_EXEC_01": (("T1105", "command-and-control", True), ("T1204.002", "execution", False)),
    "HASH_MATCH_01": (("T1204.002", "execution", True),),
}


def tags_for_rule_id(rule_id: str) -> list[MitreTag]:
    if rule_id.startswith("YARA_"):
        spec = (("T1204.002", "execution", True),)
    else:
        spec = _RULE_TAGS.get(rule_id, ())
    return [MitreTag(tactic=tac, technique_id=tid, primary=p) for tid, tac, p in spec]


def tags_from_sigma(tag_strings: list[str]) -> tuple[list[MitreTag], list[str]]:
    """Sigma ``tags`` → MitreTags. Returns (tags, unknown technique IDs).

    Tactic tags (``attack.persistence``) pick which of a technique's tactics apply; with
    none, each technique gets its first catalogue tactic. The first technique is primary.
    """
    tech_ids: list[str] = []
    tactic_tags: list[str] = []
    for raw in tag_strings or []:
        t = str(raw).strip().lower()
        if not t.startswith("attack."):
            continue
        body = t[len("attack."):]
        if re.fullmatch(r"t\d{4}(?:\.\d{3})?", body):
            tech_ids.append(body.upper())
        else:
            tactic_tags.append(body.replace("_", "-"))
    out: list[MitreTag] = []
    unknown: list[str] = []
    for i, tid in enumerate(tech_ids):
        known = tactics(tid)
        if not known:
            unknown.append(tid)
        chosen = [tc for tc in tactic_tags if tc in known] or ([tactic_tags[0]] if not known and tactic_tags
                                                                 else list(known[:1]) or ["unknown"])
        for j, tc in enumerate(chosen):
            out.append(MitreTag(tactic=tc, technique_id=tid, primary=(i == 0 and j == 0)))
    return out, unknown
