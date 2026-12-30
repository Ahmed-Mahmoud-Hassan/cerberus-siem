"""Process-wide signal hub (plan §3.1).

Engines emit from worker threads; Qt queues delivery to GUI-thread receivers
automatically. Payloads are plain ``dict`` / ``list`` / scalars (typed ``object``
so PySide passes the Python object through without QVariant conversion).
"""
from __future__ import annotations

from PySide6.QtCore import QObject, Signal


class EventBus(QObject):
    # ingestion (Pass 2)
    logs_ingested = Signal(object)                 # list[dict] newly committed log rows
    ingest_rate = Signal(float)                    # events / second (every 500 ms)
    collector_status = Signal(str, str, str)       # name, state, detail

    # alerts & incidents (Pass 2/4)
    alert_created = Signal(object)                 # alert dict
    alert_updated = Signal(int, str, str)          # id, old_status, new_status
    alert_deleted = Signal(int)                    # id
    incident_changed = Signal(int)                 # case id whose linked alerts changed (FR-27)
    note_added = Signal(int, object)               # alert_id, note dict
    open_alert_count = Signal(int)                 # sidebar badge (SystemMonitorWorker)

    # scanner (Pass 3)
    scan_progress = Signal(str, int, int, str)     # batch_id, index, total, file_name
    scan_file_done = Signal(object)                # ScanResult dict
    scan_batch_done = Signal(str, int, float, bool)  # batch_id, count, total_s, cancelled

    # config & rules (Pass 1/5)
    rules_reloaded = Signal(object)                # {yara_rules, hash_count, files, ok, error}
    detection_rules_changed = Signal(object)       # RuleRegistry summary {counts, needs, flags, …}
    logs_imported = Signal(object)                 # offline import summary dict (FR-04)
    thresholds_changed = Signal(object)            # thresholds dict
    audit_appended = Signal(object)                # audit entry dict

    # telemetry (Pass 1)
    db_stats = Signal(int, int, float)             # rows, cap, disk_used_pct
    system_stats = Signal(float, int, float)       # cpu_pct, rss_bytes, host_ram_pct

    # retention (Pass 5)
    cleanup_done = Signal(int, str)                # purged rows, reason


_BUS: EventBus | None = None


def bus() -> EventBus:
    """Return the singleton bus (created on first use, in the calling thread)."""
    global _BUS
    if _BUS is None:
        _BUS = EventBus()
    return _BUS
