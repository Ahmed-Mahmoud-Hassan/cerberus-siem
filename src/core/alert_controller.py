"""AlertIncidentController — the only writer of alerts/notes (plan §5.4; extended in Pass 3/4).

All methods are synchronous repository work: views call them through ``run_db`` so
they never execute on the GUI thread. Successful writes are broadcast on the EventBus
(alert_created / note_added / open_alert_count) so every screen updates immediately.
"""
from __future__ import annotations

import json
import logging
import re
import socket
import time
from collections.abc import Iterable

from PySide6.QtCore import QObject

from src.core.database import Database
from src.core.event_bus import bus
from src.core.models import SEVERITY_RANK, AlertStatus, LogEvent, Note, NoteRole, ScanResult, SecurityAlert, Severity

log = logging.getLogger(__name__)

MANUAL_ESCALATION_RULE = "MANUAL_ESCALATION"

_LOG_TO_ALERT_SEVERITY = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
_ENCODED_RE = re.compile(r"(?i)(?:^|\s)-e(?:nc(?:odedcommand)?|c)?\s+[A-Za-z0-9+/=]{16,}")


def escalation_category(event: LogEvent) -> str:
    """Log category → alert category (plan §5.4)."""
    cat = event.category
    if cat in ("Auth Failure", "Authentication"):
        return "Auth Anomaly"
    if cat == "Process Execution":
        text = " ".join(filter(None, (event.process, event.summary)))
        return "Encoded Command" if _ENCODED_RE.search(text) else "Manual / Other"
    if cat == "File System":
        return "Temp Executable"
    return "Manual / Other"


class AlertIncidentController(QObject):
    def __init__(self, db: Database, parent: QObject | None = None,
                 scoring_weights: dict | None = None) -> None:
        super().__init__(parent)
        self.db = db
        from src.engines.scoring import Scorer   # engines → core at construction time is fine
        self.scorer = Scorer(scoring_weights, host_tactics=db.host_tactics_since)

    def configure_scoring(self, thresholds: dict) -> None:
        """Hot-reload of ``thresholds.yaml → scoring:``."""
        self.scorer.configure(thresholds.get("scoring", {}))

    # ------------------------------------------------------------------ create
    def prepare_alert(self, alert: SecurityAlert) -> None:
        """ATT&CK tags (from the rule, else by rule id) and the severity score, before persisting (FR-12).
        Manual incidents stay untagged; every alert is scored."""
        from src.core import mitre
        if not alert.mitre and alert.rule_id not in ("MANUAL", MANUAL_ESCALATION_RULE):
            alert.mitre = mitre.tags_for_rule_id(alert.rule_id)
        self.scorer.apply(alert)

    def create_alert(self, alert: SecurityAlert, log_ids: Iterable[int] = (),
                     auto_note: str | None = None) -> int:
        """Tag + score, commit the alert (+ evidence links + System Auto-Log note) and broadcast it."""
        self.prepare_alert(alert)
        alert_id, note = self.db.create_alert_bundle(alert, log_ids, auto_note, NoteRole.SYSTEM.value)
        b = bus()
        b.alert_created.emit(alert.to_dict())
        if note is not None:
            b.note_added.emit(alert_id, note.to_dict())
        b.open_alert_count.emit(self.db.count_open_alerts())
        log.info("Alert %s created (%s / %s)", alert.display_id, alert.severity, alert.category)
        return alert_id

    # ------------------------------------------------------------------ Log Explorer escalation (FR-17)
    def escalate_log(self, log_id: int) -> tuple[int, bool]:
        """Create an Open alert from one log row. Returns ``(alert_id, created)``;
        an existing active escalation of the same log is reused instead of duplicated."""
        existing = self.db.find_alert_for_log(log_id, MANUAL_ESCALATION_RULE)
        if existing is not None and existing.id is not None:
            return existing.id, False
        event = self.db.get_log(log_id)
        if event is None:
            raise LookupError(f"Log #{log_id} no longer exists (purged by retention?)")
        alert = build_escalation_alert(event)
        alert_id = self.create_alert(
            alert, [log_id],
            auto_note=f"Alert {{display_id}} escalated by analyst from log #{log_id} (Log Explorer).")
        return alert_id, True

    # ------------------------------------------------------------------ File Scanner (Pass 3, FR-10/11)
    def create_from_scan(self, scan: ScanResult) -> int:
        """Alert for a MALICIOUS scan. A repeat scan of a SHA-256 whose alert is still
        active re-links to that alert instead of creating a duplicate."""
        if scan.id is None:
            raise ValueError("scan result must be persisted before alerting")
        existing = self.db.find_active_alert_by_dedup(scan_dedup_keys(scan.sha256))
        if existing is not None and existing.id is not None:
            self.db.attach_scan_alert(scan.id, existing.id)
            scan.alert_id = existing.id
            return existing.id
        alert = build_scan_alert(scan)
        if scan.hash_match_id is not None:
            why = f"SHA-256 match: Threat DB #{scan.hash_match_id}"
            if scan.yara_matches:
                why += "; YARA match: " + ", ".join(m.rule for m in scan.yara_matches)
        else:
            why = "YARA match: " + ", ".join(m.rule for m in scan.yara_matches)
        alert_id = self.create_alert(alert, (), auto_note=(
            f"Alert {{display_id}} generated by File Scanner ({why}; Status: Open)."))
        self.db.attach_scan_alert(scan.id, alert_id)
        scan.alert_id = alert_id
        return alert_id

    def apply_auto_scan(self, alert_id: int, result, file_path: str, first_link: bool = True,
                        reused: bool = False) -> bool:
        """Scan-on-suspicious-execution result → the alert that triggered it (FR-17).

        Links the scan (``alerts.scan_id``), writes a System note, and escalates the alert to
        CRITICAL through ``scoring.apply_escalation`` when the file is MALICIOUS, so score and
        severity stay in sync. ``result`` is an ``auto_scan.CachedResult``; ``reused`` means an
        unchanged file's earlier result. Returns True when the alert was escalated."""
        current = self.db.get_alert(alert_id)
        if current is None:
            return False
        if result.scan_id is not None:
            if first_link and not reused:
                self.db.attach_scan_alert(result.scan_id, alert_id)
            else:
                self.db.set_alert_scan(alert_id, result.scan_id)
        sigs = ", ".join(result.signatures)
        scan_ref = f"scan #{result.scan_id}" if result.scan_id is not None else "scan"
        how = "earlier result reused, file unchanged" if reused else scan_ref
        if result.error:
            self.add_system_note(alert_id, f"Isolated auto-scan of {file_path} failed: {result.error} ({scan_ref}).")
        elif result.verdict == "MALICIOUS" and self.escalate_alert(
                alert_id, Severity.CRITICAL.value, None,
                f"Escalated to CRITICAL by isolated auto-scan: {file_path} is MALICIOUS"
                + (f" ({sigs})" if sigs else "") + f" ({how}).",
                reason="isolated scan found MALICIOUS file" + (f" ({sigs})" if sigs else "")):
            return True
        else:
            self.add_system_note(alert_id, f"Isolated auto-scan of {file_path}: {result.verdict}"
                                 + (f" ({sigs})" if sigs else "") + f" ({how}).")
        bus().alert_updated.emit(alert_id, current.status, current.status)
        return False

    def link_same_file(self, alert_id: int) -> list[int]:
        """A new alert from a rule with ``cerberus: link_same_file`` (Microsoft Defender detections):
        tie it to every open alert on the same file and host with a System note on both sides.
        Returns the ids of the alerts it was linked to."""
        new = self.db.get_alert(alert_id)
        if new is None or not new.file_path:
            return []
        others = self.db.find_active_alerts_by_file(new.file_path, new.host, exclude_id=alert_id)
        for other in others:
            self.add_system_note(other.id, f"Related alert {new.display_id} ({new.title}) was raised for "
                                           f"the same file {new.file_path}: {new.summary}")
            bus().alert_updated.emit(other.id, other.status, other.status)
        if others:
            self.add_system_note(alert_id, "Same file as open alert(s) " + ", ".join(
                f"{o.display_id} ({o.title})" for o in others) + ".")
        return [o.id for o in others if o.id is not None]

    def create_incident_from_scan(self, scan_id: int) -> int:
        """Analyst 'Create Incident' on a SUSPICIOUS (or other) result: MEDIUM, Open."""
        scan = self.db.get_scan_result(scan_id)
        if scan is None:
            raise LookupError(f"Scan #{scan_id} no longer exists")
        if scan.alert_id is not None:
            current = self.db.get_alert(scan.alert_id)
            if current is not None and current.status != AlertStatus.RESOLVED.value:
                return scan.alert_id
        existing = self.db.find_active_alert_by_dedup(scan_dedup_keys(scan.sha256))
        if existing is not None and existing.id is not None:
            self.db.attach_scan_alert(scan_id, existing.id)
            return existing.id
        alert = build_scan_alert(scan, manual=True)
        rules = ", ".join(m.rule for m in scan.yara_matches) or "no signature"
        alert_id = self.create_alert(alert, (), auto_note=(
            f"Alert {{display_id}} created by analyst from File Scanner result #{scan_id} "
            f"({scan.verdict}; {rules}; Status: Open)."))
        self.db.attach_scan_alert(scan_id, alert_id)
        return alert_id

    # ------------------------------------------------------------------ lifecycle (Pass 4, FR-14/18/19)
    def create_manual_incident(self, title: str, severity: str, category: str, source: str,
                               notes: str = "") -> int:
        """Analyst-logged incident (4C): status In Progress, assigned to the Tier 1 Analyst."""
        title = (title or "").strip()
        if not title:
            raise ValueError("Incident title is required")
        if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            raise ValueError(f"Invalid severity {severity!r}")
        now = time.time()
        body = (notes or "").strip()
        alert = SecurityAlert(
            severity=severity, category=category, rule_id="MANUAL", rule_ref="FR-17", title=title,
            summary=(body.splitlines()[0][:200] if body else title), source=source,
            status=AlertStatus.IN_PROGRESS.value, assignee=NoteRole.ANALYST.value, created_at=now, updated_at=now,
            evidence_json=json.dumps({"logged_by": "Tier 1 Analyst", "title": title, "severity": severity,
                                      "category": category, "source": source, "initial_notes": body},
                                     indent=2, ensure_ascii=False),
        )
        alert_id = self.create_alert(alert, (), auto_note=(
            "Manual incident {display_id} logged by analyst (Status: In Progress)."))
        if body:
            self.add_note(alert_id, body[:5000])
        self.db.append_audit("INCIDENT_CREATE", f"Manual incident INC-{alert_id} logged ({severity}, {category})")
        return alert_id

    def set_status(self, alert_id: int, new_status: str) -> tuple[str, str]:
        """Status workflow with the System Auto-Log texts of 5A/5D (+ audit, bus). On a grouped case
        the change applies to every alert of the case; returns (old, new) of ``alert_id``."""
        if new_status not in (s.value for s in AlertStatus):
            raise ValueError(f"Invalid status {new_status!r}")
        if self.db.get_alert(alert_id) is None:
            raise LookupError(f"Alert #{alert_id} does not exist")
        case_id = self.db.case_id_of(alert_id)
        group = [case_id, *self.db.case_member_ids(case_id)]
        result = (new_status, new_status)
        for aid in group:
            via = None if len(group) == 1 else case_id
            res = self._set_one(aid, new_status, via)
            if aid == alert_id:
                result = res
        return result

    def _set_one(self, alert_id: int, new_status: str, case_id: int | None = None) -> tuple[str, str]:
        current = self.db.get_alert(alert_id)
        if current is None:
            raise LookupError(f"Alert #{alert_id} does not exist")
        old = current.status
        if old == new_status:
            return old, new_status
        if new_status == AlertStatus.IN_PROGRESS.value and old == AlertStatus.OPEN.value:
            body = f"Alert promoted to Tracked Incident (Status: {old} → {new_status})."
        elif new_status == AlertStatus.RESOLVED.value:
            body = f"Incident resolved by analyst (Status: {old} → {new_status})."
        else:
            body = f"Incident reopened (Status: {old} → {new_status})."
        if case_id is not None and case_id != alert_id:
            body += f" Applied from case #{case_id}."
        assignee = NoteRole.ANALYST.value if new_status == AlertStatus.IN_PROGRESS.value else None
        old, new, note = self.db.update_alert_status(alert_id, new_status, assignee,
                                                     (NoteRole.SYSTEM.value, body))
        self.db.append_audit("STATUS_CHANGE", f"Alert #{alert_id} status {old} → {new}")
        b = bus()
        b.alert_updated.emit(alert_id, old, new)
        if note is not None:
            b.note_added.emit(alert_id, note.to_dict())
        b.open_alert_count.emit(self.db.count_open_alerts())
        return old, new

    # ------------------------------------------------------------------ incident grouping (FR-27)
    def group_alerts(self, alert_ids: Iterable[int], case_id: int | None = None, actor: str = "analyst") -> int:
        """Group alerts into one case. Without ``case_id`` the case is the selected alert with the
        highest severity score (ties: higher severity, then the earliest); with it, the alerts are
        attached to that existing case. Every alert of the case then shares the case's status."""
        ids = list(dict.fromkeys(int(a) for a in alert_ids))
        alerts = []
        for aid in ids:
            a = self.db.get_alert(aid)
            if a is None:
                raise LookupError(f"Alert #{aid} does not exist")
            alerts.append(a)
        if case_id is None:
            if len(ids) < 2:
                raise ValueError("Select at least two alerts to group into an incident.")
            roots = {self.db.case_id_of(a) for a in ids}
            pool = [self.db.get_alert(r) for r in roots]
            best = min((a for a in pool if a is not None), key=lambda a: (
                -(a.severity_score if a.severity_score is not None else -1), -SEVERITY_RANK.get(a.severity, 0),
                a.created_at, a.id or 0))
            case_id = int(best.id)  # type: ignore[arg-type]
            statuses = {a.status for a in alerts} | {best.status}
            target = next(s for s in (AlertStatus.IN_PROGRESS.value, AlertStatus.OPEN.value,
                                      AlertStatus.RESOLVED.value) if s in statuses)
        else:
            case_id = self.db.case_id_of(int(case_id))
            case = self.db.get_alert(case_id)
            if case is None:
                raise LookupError(f"Alert #{case_id} does not exist")
            if case.status == AlertStatus.RESOLVED.value:
                raise ValueError(f"Case #{case_id} is resolved; reopen it before adding alerts.")
            target = case.status
        others = [a for a in ids if a != case_id]
        if not others:
            raise ValueError("Those alerts are already in this case.")
        moved = self.db.link_alerts(case_id, others, actor)
        group = [case_id, *self.db.case_member_ids(case_id)]
        for aid in group:
            self._set_one(aid, target, case_id if aid != case_id else None)
        for aid in moved:
            self.add_system_note(aid, f"Linked to case #{case_id} by analyst; status now follows the case.")
        if moved:
            listed = ", ".join(f"#{a}" for a in moved)
            self.add_system_note(case_id, f"Alert(s) {listed} grouped into this case by analyst "
                                          f"({len(group)} alerts in the case).")
            self.db.append_audit("INCIDENT_GROUP", f"Case #{case_id}: linked {listed} ({len(group)} alerts)", actor)
        b = bus()
        for aid in group:
            a = self.db.get_alert(aid)
            if a is not None:
                b.alert_updated.emit(aid, a.status, a.status)
        b.incident_changed.emit(case_id)
        return case_id

    def unlink_alert(self, alert_id: int, actor: str = "analyst") -> int:
        """Take an alert out of its case; it keeps its current status. Returns the case id."""
        case_id = self.db.unlink_alert(alert_id)
        if case_id is None:
            raise ValueError(f"Alert #{alert_id} is not linked to a case.")
        self.add_system_note(alert_id, f"Unlinked from case #{case_id} by analyst.")
        self.add_system_note(case_id, f"Alert #{alert_id} unlinked from this case by analyst.")
        self.db.append_audit("INCIDENT_UNLINK", f"Case #{case_id}: unlinked #{alert_id}", actor)
        b = bus()
        for aid in (case_id, alert_id):
            a = self.db.get_alert(aid)
            if a is not None:
                b.alert_updated.emit(aid, a.status, a.status)
        b.incident_changed.emit(case_id)
        return case_id

    def add_note(self, alert_id: int, body: str) -> Note:
        """Tier 1 Analyst note: stripped, non-empty, ≤ 5,000 chars; committed immediately (US-REL-04)."""
        text = (body or "").strip()
        if not text:
            raise ValueError("Note is empty")
        if len(text) > 5000:
            raise ValueError("Note exceeds 5,000 characters")
        if self.db.get_alert(alert_id) is None:
            raise LookupError(f"Alert #{alert_id} does not exist")
        note = self.db.add_note(alert_id, NoteRole.ANALYST.value, text)
        bus().note_added.emit(alert_id, note.to_dict())
        return note

    def add_system_note(self, alert_id: int, body: str) -> Note:
        note = self.db.add_note(alert_id, NoteRole.SYSTEM.value, body)
        bus().note_added.emit(alert_id, note.to_dict())
        return note

    def escalate_alert(self, alert_id: int, severity: str, summary: str | None, note: str,
                       reason: str | None = None) -> bool:
        """Detection-driven severity raise (brute force reaching critical_count); never on resolved cases.

        Severity, score and score breakdown change together (``scoring.apply_escalation``), so
        ``band(severity_score) == severity`` always holds. Returns True when the alert changed."""
        from src.engines.scoring import apply_escalation
        current = self.db.get_alert(alert_id)
        if current is None or current.status == AlertStatus.RESOLVED.value:
            return False
        if SEVERITY_RANK.get(severity, 0) <= SEVERITY_RANK.get(current.severity, 0):
            return False
        res = apply_escalation(current, severity, reason or _short_reason(note))
        if res is None:
            return False
        self.db.update_alert_escalation(alert_id, res.severity, res.score,
                                        res.evidence_with_breakdown(current.evidence_json), summary)
        self.add_system_note(alert_id, note)
        bus().alert_updated.emit(alert_id, current.status, current.status)
        return True

    def delete_alert(self, alert_id: int) -> int:
        """Delete a case (notes + evidence links cascade), audited (US-SEC-04)."""
        current = self.db.get_alert(alert_id)
        if current is None:
            raise LookupError(f"Alert #{alert_id} does not exist")
        n_notes = self.db.delete_alert(alert_id)
        self.db.append_audit("INCIDENT_DELETE", f"Deleted {current.display_id} '{current.title}' "
                                                f"({current.severity}, {n_notes} notes)")
        b = bus()
        b.alert_deleted.emit(alert_id)
        b.open_alert_count.emit(self.db.count_open_alerts())
        return n_notes


def _short_reason(note: str) -> str:
    text = re.sub(r"^Escalated to \w+ by Detection Engine:\s*", "", note or "").strip()
    return (text[:157] + "...") if len(text) > 160 else (text or "detection escalation")


def scan_dedup_keys(sha256: str) -> list[str]:
    return [f"YARA|{sha256}", f"HASH|{sha256}", f"SCAN|{sha256}"]


def scan_evidence(scan: ScanResult, host: str | None) -> dict:
    return {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(scan.scanned_at or time.time())),
        "host": host, "source": "File Scanner", "file_path": scan.file_path, "file_size_bytes": scan.file_size,
        "file_type": scan.file_type, "sha256": scan.sha256, "verdict": scan.verdict,
        "hash_match_id": scan.hash_match_id, "scan_id": scan.id, "batch_id": scan.batch_id,
        "yara_matches": [{"rule": m.rule, "severity": m.severity, "offset": f"0x{m.offset:04X}",
                          "strings": m.strings} for m in scan.yara_matches],
    }


def build_scan_alert(scan: ScanResult, manual: bool = False) -> SecurityAlert:
    from src.engines.malware_scanner import max_severity  # engines → core is fine at call time
    host = socket.gethostname() or None
    first = scan.yara_matches[0].rule if scan.yara_matches else None
    if manual:
        severity, category = Severity.MEDIUM.value, "Malware (YARA)" if first else "Manual / Other"
        rule_id, rule_ref, dedup = "SCAN_MANUAL_INCIDENT", "FR-12", f"SCAN|{scan.sha256}"
        title = f"Suspicious File Flagged ({first or scan.file_name})"
    elif scan.hash_match_id is not None:
        severity, category = Severity.CRITICAL.value, "Malware (Hash)"
        rule_id, rule_ref, dedup = "HASH_MATCH_01", "FR-11", f"HASH|{scan.sha256}"
        title = f"Known Malicious Hash Detected ({scan.file_name})"
    else:
        severity, category = max_severity(scan), "Malware (YARA)"
        rule_id, rule_ref, dedup = f"YARA_{(first or 'MATCH').upper()}"[:40], "FR-10", f"YARA|{scan.sha256}"
        title = f"Malware Signature Detected ({first})"
    sigs = ", ".join(m.rule for m in scan.yara_matches)
    if sigs:   # '<rule> matched in raw scan of <file>' (4A)
        summary = f"{sigs} matched in raw scan of {scan.file_name}"
        if scan.hash_match_id is not None:
            summary += f" (+ SHA-256 Threat DB #{scan.hash_match_id})"
    elif scan.hash_match_id is not None:
        summary = f"SHA-256 of {scan.file_name} matched Threat DB #{scan.hash_match_id}"
    else:
        summary = f"{scan.verdict} raw-byte scan of {scan.file_name}"
    return SecurityAlert(
        severity=severity, category=category, rule_id=rule_id, rule_ref=rule_ref, title=title, summary=summary,
        source="File Scanner", host=host, file_path=scan.file_path, status=AlertStatus.OPEN.value,
        evidence_json=json.dumps(scan_evidence(scan, host), indent=2, ensure_ascii=False),
        scan_id=scan.id, dedup_key=dedup,
    )


def build_escalation_alert(event: LogEvent) -> SecurityAlert:
    label = event.event_label or event.category
    where = f" on {event.host}" if event.host else ""
    evidence: object
    try:
        evidence = json.loads(event.raw)
    except (TypeError, ValueError):
        evidence = {"raw": event.raw}
    if isinstance(evidence, dict):
        evidence = {**evidence, "_log_id": event.id, "_event_id": event.event_id}
    ip = event.source_ip if event.source_ip and event.source_ip != "Local" else None
    return SecurityAlert(
        severity=_LOG_TO_ALERT_SEVERITY.get(event.severity, "LOW"),
        category=escalation_category(event),
        rule_id=MANUAL_ESCALATION_RULE,
        rule_ref="FR-17",
        title=f"Escalated: {label}{where}",
        summary=event.summary,
        source=event.os_source if event.os_source in ("Windows", "Linux") else "Manual",
        host=event.host, source_ip=ip, username=event.username, file_path=event.file_path,
        status=AlertStatus.OPEN.value,
        evidence_json=json.dumps(evidence, indent=2, ensure_ascii=False, default=str),
        dedup_key=f"escalation:{event.id}",
    )
