"""Threat coverage: which ATT&CK techniques the loaded rules can detect on this machine.

Pure functions over the rule inventory (``Database.list_detection_rules``), the alert counts
(``Database.coverage_counts``) and the ATT&CK catalogue, so the page logic is testable without Qt.

A tile is one (tactic, technique) pair. Its state comes from the rules tagged with it; a parent
technique also counts the rules and alerts of its sub-techniques, the same way the Alerts filter does:

* ``active``   at least one Active rule can fire.
* ``blind``    rules exist but none is Active and at least one is Blind (telemetry missing).
* ``disabled`` rules exist but all are switched off.
* ``none``     no loaded rule covers it (only alerts from imports or removed rules).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from src.core import mitre

TILE_STATES = ("active", "blind", "disabled", "none")


@dataclass(slots=True)
class Tile:
    tactic: str
    technique_id: str
    name: str
    parent: str | None = None
    alerts: int = 0
    active: list[str] = field(default_factory=list)      # rule ids
    blind: list[str] = field(default_factory=list)
    disabled: list[str] = field(default_factory=list)
    needs: list[str] = field(default_factory=list)       # missing telemetry labels of the blind rules

    @property
    def state(self) -> str:
        if self.active:
            return "active"
        if self.blind:
            return "blind"
        if self.disabled:
            return "disabled"
        return "none"

    @property
    def rule_count(self) -> int:
        return len(self.active) + len(self.blind) + len(self.disabled)


@dataclass(slots=True)
class Matrix:
    tactics: list[tuple[str, str]]                     # (tactic key, display name) in catalogue order
    tiles: dict[str, list[Tile]]                        # tactic → tiles (parents before their subs)
    empty_tactics: list[str]                            # display names of tactics with no tiles

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in TILE_STATES}
        for tiles in self.tiles.values():
            for t in tiles:
                out[t.state] += 1
        return out


def _parent(tid: str) -> str | None:
    return tid.split(".", 1)[0] if "." in tid else None


def build_matrix(rules: list[dict[str, Any]], alert_counts: dict[tuple[str, str], int],
                 flags: dict[str, Any] | None = None) -> Matrix:
    from src.engines import telemetry
    cat = mitre.catalogue()
    tiles: dict[tuple[str, str], Tile] = {}

    def tile(tactic: str, tid: str) -> Tile:
        key = (tactic, tid)
        if key not in tiles:
            tech = mitre.technique(tid)          # a sub-technique shows its own name under its parent
            tiles[key] = Tile(tactic, tid, tech.name if tech else tid, _parent(tid))
        return tiles[key]

    for tid, tech in cat.techniques.items():
        for tactic in tech.tactics:
            tile(tactic, tid)
    for r in rules:
        if r.get("kind") == "file" or r.get("state") in ("Invalid", "Unsupported"):
            continue
        rid = r.get("rule_id") or r.get("key") or "?"
        missing = [telemetry.describe_requirement(m)
                   for m in telemetry.missing_requirements(r.get("requires") or [], flags or {})]
        for tag in r.get("mitre") or []:
            tid, tactic = tag.get("technique_id"), tag.get("tactic")
            if not tid or not tactic:
                continue
            targets = [tile(tactic, tid)]
            if _parent(tid):
                targets.append(tile(tactic, _parent(tid)))
            for t in targets:
                bucket = {"Active": t.active, "Blind": t.blind}.get(r.get("state"), t.disabled)
                if rid not in bucket:
                    bucket.append(rid)
                if r.get("state") == "Blind":
                    t.needs.extend(m for m in missing if m not in t.needs)
    for (tactic, tid), n in alert_counts.items():
        tile(tactic, tid).alerts = n
        if _parent(tid):
            tile(tactic, _parent(tid))          # make sure the parent tile exists for an orphan sub-technique

    order = list(cat.tactics)
    order += sorted({t for t, _ in tiles} - set(order))
    by_tactic: dict[str, list[Tile]] = {}
    for tactic in order:
        rows = [t for (tac, _), t in tiles.items() if tac == tactic]
        rows.sort(key=lambda t: (t.parent or t.technique_id, t.parent is not None, t.technique_id))
        if rows:
            by_tactic[tactic] = rows
    names = [(t, mitre.tactic_name(t)) for t in order if t in by_tactic]
    empty = [mitre.tactic_name(t) for t in order if t not in by_tactic]
    return Matrix(names, by_tactic, empty)


def telemetry_rows(flags: dict[str, Any], needs: dict[str, int] | None = None) -> list[dict[str, Any]]:
    """One row per telemetry source that applies on this platform: state, how-to and blind rule count."""
    from src.engines import telemetry
    needs = needs or {}
    out = []
    for flag, name in telemetry.FLAG_LABELS.items():
        if not telemetry.flag_applies(flag):
            continue
        value = flags.get(flag)
        if value is True:
            state, text, hint = "active", "Collected", ""
        elif value == "partial":
            state, text, hint = "degraded", "Partial", telemetry.PARTIAL_NOTE.get(flag, "")
        else:
            state, text, hint = "idle", "Not collected", telemetry.FLAG_HOWTO.get(flag, "")
        blind = sum(n for lbl, n in needs.items() if name.lower() in lbl.lower())
        out.append({"flag": flag, "name": name[:1].upper() + name[1:], "state": state, "text": text,
                    "hint": hint, "blind_rules": blind if value is not True else 0})
    return out


def blind_needs(rules: list[dict[str, Any]], flags: dict[str, Any]) -> dict[str, int]:
    """Missing-telemetry label → number of Blind rules that need it (like the registry summary)."""
    from src.engines import telemetry
    needs: dict[str, int] = {}
    for r in rules:
        if r.get("state") != "Blind":
            continue
        for req in telemetry.missing_requirements(r.get("requires") or [], flags):
            label = telemetry.describe_requirement(req)
            needs[label] = needs.get(label, 0) + 1
    return needs
