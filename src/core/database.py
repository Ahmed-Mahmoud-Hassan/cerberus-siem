"""SQLite repository for Cerberus SIEM (``siem_logs.db``).

* WAL journal + ``synchronous=NORMAL`` (CLAUDE.md), short explicit transactions (ASR-08).
* One connection per thread (``threading.local``); all writes serialized by a
  process-wide lock and ``BEGIN IMMEDIATE``.
* Schema evolves via ``PRAGMA user_version`` migrations (US-MOD-05).
* Qt-free: safe to unit-test headless. Must never be called from the GUI thread —
  an optional thread guard enforces this when ``CERBERUS_DEBUG=1``.
"""
from __future__ import annotations

import getpass
import hashlib
import json
import logging
import re
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from src.core import paths
from src.core.models import (
    AlertFilter, AuditEntry, Kpis, LogEvent, LogPage, LogQuery, MitreTag, Note, RuleFileInfo, ScanResult,
    SecurityAlert,
    TrendSeries, YaraMatch,
)

log = logging.getLogger(__name__)

GENESIS_HASH = "0" * 64

# --------------------------------------------------------------------------------------
# Migrations — append new entries, never edit applied ones.
# --------------------------------------------------------------------------------------
_MIGRATION_V1 = """
CREATE TABLE logs (
  id           INTEGER PRIMARY KEY,
  ts           REAL    NOT NULL,
  ingested_at  REAL    NOT NULL,
  severity     TEXT    NOT NULL CHECK (severity IN ('CRITICAL','HIGH','WARNING','INFO')),
  os_source    TEXT    NOT NULL CHECK (os_source IN ('Windows','Linux')),
  channel      TEXT,
  event_id     TEXT,
  event_label  TEXT,
  category     TEXT    NOT NULL,
  host         TEXT,
  host_os      TEXT,
  source_ip    TEXT,
  username     TEXT,
  process      TEXT,
  file_path    TEXT,
  summary      TEXT    NOT NULL,
  raw          TEXT    NOT NULL,
  rule_match   TEXT,
  origin       TEXT    NOT NULL DEFAULT 'live'
);
CREATE INDEX ix_logs_ts           ON logs(ts DESC, id DESC);
CREATE INDEX ix_logs_sev_ts       ON logs(severity, ts DESC);
CREATE INDEX ix_logs_src_ts       ON logs(os_source, ts DESC);
CREATE INDEX ix_logs_ip           ON logs(source_ip);
CREATE INDEX ix_logs_user         ON logs(username);
CREATE INDEX ix_logs_category_ts  ON logs(category, ts DESC);

CREATE VIRTUAL TABLE logs_fts USING fts5(
  summary, source_ip, username, process, file_path, host,
  content='logs', content_rowid='id', tokenize='trigram'
);
CREATE TRIGGER logs_fts_ai AFTER INSERT ON logs BEGIN
  INSERT INTO logs_fts(rowid, summary, source_ip, username, process, file_path, host)
  VALUES (new.id, new.summary, new.source_ip, new.username, new.process, new.file_path, new.host);
END;
CREATE TRIGGER logs_fts_ad AFTER DELETE ON logs BEGIN
  INSERT INTO logs_fts(logs_fts, rowid, summary, source_ip, username, process, file_path, host)
  VALUES ('delete', old.id, old.summary, old.source_ip, old.username, old.process, old.file_path, old.host);
END;
CREATE TRIGGER logs_fts_au AFTER UPDATE OF summary, source_ip, username, process, file_path, host ON logs BEGIN
  INSERT INTO logs_fts(logs_fts, rowid, summary, source_ip, username, process, file_path, host)
  VALUES ('delete', old.id, old.summary, old.source_ip, old.username, old.process, old.file_path, old.host);
  INSERT INTO logs_fts(rowid, summary, source_ip, username, process, file_path, host)
  VALUES (new.id, new.summary, new.source_ip, new.username, new.process, new.file_path, new.host);
END;

CREATE TABLE alerts (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at    REAL NOT NULL,
  updated_at    REAL NOT NULL,
  severity      TEXT NOT NULL CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW')),
  category      TEXT NOT NULL,
  rule_id       TEXT NOT NULL,
  rule_ref      TEXT NOT NULL,
  title         TEXT NOT NULL,
  summary       TEXT NOT NULL,
  source        TEXT NOT NULL CHECK (source IN ('Windows','Linux','File Scanner','Manual')),
  host          TEXT,
  source_ip     TEXT,
  username      TEXT,
  file_path     TEXT,
  status        TEXT NOT NULL DEFAULT 'Open' CHECK (status IN ('Open','In Progress','Resolved')),
  assignee      TEXT,
  resolved_at   REAL,
  evidence_json TEXT NOT NULL DEFAULT '{}',
  scan_id       INTEGER REFERENCES scan_results(id) ON DELETE SET NULL,
  dedup_key     TEXT,
  origin        TEXT NOT NULL DEFAULT 'live'
);
CREATE INDEX ix_alerts_status_created ON alerts(status, created_at DESC);
CREATE INDEX ix_alerts_sev            ON alerts(severity, created_at DESC);
CREATE INDEX ix_alerts_cat            ON alerts(category, created_at DESC);
CREATE INDEX ix_alerts_src            ON alerts(source);
CREATE INDEX ix_alerts_dedup          ON alerts(dedup_key, created_at DESC);
INSERT INTO sqlite_sequence(name, seq) VALUES ('alerts', 999);

CREATE TABLE alert_log_links (
  alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  log_id   INTEGER NOT NULL,
  PRIMARY KEY (alert_id, log_id)
);
CREATE INDEX ix_links_log ON alert_log_links(log_id);

CREATE TABLE incident_notes (
  id          INTEGER PRIMARY KEY,
  alert_id    INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  created_at  REAL NOT NULL,
  author_role TEXT NOT NULL CHECK (author_role IN ('Tier 1 Analyst','System Auto-Log')),
  body        TEXT NOT NULL
);
CREATE INDEX ix_notes_alert ON incident_notes(alert_id, created_at DESC);

CREATE TABLE scan_results (
  id            INTEGER PRIMARY KEY,
  batch_id      TEXT NOT NULL,
  scanned_at    REAL NOT NULL,
  file_path     TEXT NOT NULL,
  file_name     TEXT NOT NULL,
  file_size     INTEGER NOT NULL,
  file_type     TEXT NOT NULL,
  sha256        TEXT NOT NULL,
  verdict       TEXT NOT NULL CHECK (verdict IN ('MALICIOUS','SUSPICIOUS','CLEAN','ERROR')),
  hash_match_id INTEGER REFERENCES malicious_hashes(id),
  yara_matches  TEXT NOT NULL DEFAULT '[]',
  duration_ms   INTEGER NOT NULL,
  error         TEXT,
  alert_id      INTEGER REFERENCES alerts(id) ON DELETE SET NULL
);
CREATE INDEX ix_scan_sha  ON scan_results(sha256);
CREATE INDEX ix_scan_time ON scan_results(scanned_at DESC);

CREATE TABLE malicious_hashes (
  id          INTEGER PRIMARY KEY,
  sha256      TEXT NOT NULL UNIQUE CHECK (length(sha256) = 64),
  label       TEXT,
  source_file TEXT NOT NULL,
  imported_at REAL NOT NULL
);

CREATE TABLE yara_rule_files (
  id               INTEGER PRIMARY KEY,
  file_name        TEXT NOT NULL UNIQUE,
  path             TEXT NOT NULL,
  rule_count       INTEGER NOT NULL,
  status           TEXT NOT NULL CHECK (status IN ('Valid','Invalid')),
  error            TEXT,
  last_compiled_at REAL NOT NULL,
  imported_at      REAL
);

CREATE TABLE collector_state (
  collector  TEXT NOT NULL,
  channel    TEXT NOT NULL,
  cursor     TEXT NOT NULL,
  updated_at REAL NOT NULL,
  PRIMARY KEY (collector, channel)
);

CREATE TABLE audit_log (
  id         INTEGER PRIMARY KEY,
  ts         REAL NOT NULL,
  action     TEXT NOT NULL,
  actor      TEXT NOT NULL,
  details    TEXT NOT NULL,
  prev_hash  TEXT NOT NULL,
  entry_hash TEXT NOT NULL
);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""

_MIGRATION_V2 = """
-- FR-06: normalized fields as real columns (constant defaults: no table rewrite)
ALTER TABLE logs ADD COLUMN ingest_source TEXT NOT NULL DEFAULT 'local_os'
  CHECK (ingest_source IN ('local_os','offline_import','remote_agent'));
ALTER TABLE logs ADD COLUMN dst_ip       TEXT;
ALTER TABLE logs ADD COLUMN pid          INTEGER;
ALTER TABLE logs ADD COLUMN command_line TEXT;

-- FR-12 / scoring
ALTER TABLE alerts ADD COLUMN severity_score INTEGER;

CREATE TABLE alert_mitre (
  alert_id     INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  tactic       TEXT    NOT NULL,
  technique_id TEXT    NOT NULL,
  is_primary   INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (alert_id, tactic, technique_id)
);
CREATE INDEX ix_alert_mitre_tech   ON alert_mitre(technique_id);
CREATE INDEX ix_alert_mitre_tactic ON alert_mitre(tactic);

CREATE TABLE logon_baseline (
  host TEXT NOT NULL, username TEXT NOT NULL, source_ip TEXT NOT NULL, logon_type TEXT NOT NULL,
  first_seen REAL NOT NULL, last_seen REAL NOT NULL, count INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (host, username, source_ip, logon_type)
);

CREATE TABLE app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);

-- Backfill: scores from severity, ATT&CK tags from the rule that raised each alert.
UPDATE alerts SET severity_score = CASE severity
  WHEN 'CRITICAL' THEN 95 WHEN 'HIGH' THEN 80 WHEN 'MEDIUM' THEN 55 ELSE 30 END;
INSERT OR IGNORE INTO alert_mitre(alert_id, tactic, technique_id, is_primary)
  SELECT id, 'credential-access', 'T1110.001', 1 FROM alerts WHERE rule_id = 'BRUTE_FORCE_01';
INSERT OR IGNORE INTO alert_mitre(alert_id, tactic, technique_id, is_primary)
  SELECT id, 'credential-access', 'T1110', 1 FROM alerts WHERE rule_id = 'AUTH_ANOMALY_01';
INSERT OR IGNORE INTO alert_mitre(alert_id, tactic, technique_id, is_primary)
  SELECT id, 'execution', 'T1059.001', 1 FROM alerts WHERE rule_id = 'ENCODED_PS_01';
INSERT OR IGNORE INTO alert_mitre(alert_id, tactic, technique_id, is_primary)
  SELECT id, 'defense-evasion', 'T1027', 0 FROM alerts WHERE rule_id = 'ENCODED_PS_01';
INSERT OR IGNORE INTO alert_mitre(alert_id, tactic, technique_id, is_primary)
  SELECT id, 'command-and-control', 'T1105', 1 FROM alerts WHERE rule_id = 'TEMP_EXEC_01';
INSERT OR IGNORE INTO alert_mitre(alert_id, tactic, technique_id, is_primary)
  SELECT id, 'execution', 'T1204.002', 0 FROM alerts WHERE rule_id = 'TEMP_EXEC_01';
INSERT OR IGNORE INTO alert_mitre(alert_id, tactic, technique_id, is_primary)
  SELECT id, 'execution', 'T1204.002', 1 FROM alerts
  WHERE rule_id = 'HASH_MATCH_01' OR substr(rule_id, 1, 5) = 'YARA_';
"""

_MIGRATION_V3 = """
-- FR-31: detection rule inventory (Python + Sigma + correlations + rejected files), written by
-- RuleRegistry.sync on a worker thread so the Rule Inspector never parses rule files itself.
-- 'enabled' is the analyst's switch and survives reloads; 'state' is recomputed on every sync.
CREATE TABLE detection_rules (
  key           TEXT PRIMARY KEY,          -- rule_id, or 'file:<path>' for a rejected file
  rule_id       TEXT,
  kind          TEXT NOT NULL CHECK (kind IN ('python','sigma','correlation','file')),
  title         TEXT NOT NULL,
  state         TEXT NOT NULL CHECK (state IN ('Active','Blind','Disabled','Invalid','Unsupported')),
  enabled       INTEGER NOT NULL DEFAULT 1,
  builtin       INTEGER NOT NULL DEFAULT 1,
  level         TEXT,
  category      TEXT,
  path          TEXT,
  line          INTEGER,
  error         TEXT,
  detail        TEXT,                      -- why Blind / Disabled, building-block notes
  mitre_json    TEXT NOT NULL DEFAULT '[]',
  requires_json TEXT NOT NULL DEFAULT '[]',
  info_json     TEXT NOT NULL DEFAULT '{}',
  updated_at    REAL NOT NULL
);
CREATE INDEX ix_detection_rules_state ON detection_rules(state);
"""

_MIGRATION_V4 = """
-- FR-04 offline import: one row per imported file; imported log rows point back at their job,
-- so detection can replay them in time order and a cancelled import can be removed cleanly.
CREATE TABLE import_jobs (
  id           INTEGER PRIMARY KEY,
  started_at   REAL NOT NULL,
  finished_at  REAL,
  path         TEXT NOT NULL,
  file_name    TEXT NOT NULL,
  sha256       TEXT NOT NULL,
  size         INTEGER NOT NULL,
  format       TEXT NOT NULL CHECK (format IN ('evtx','syslog','csv','json')),
  status       TEXT NOT NULL CHECK (status IN ('running','done','cancelled','failed')),
  detections   INTEGER NOT NULL DEFAULT 1,
  processed    INTEGER NOT NULL DEFAULT 0,
  imported     INTEGER NOT NULL DEFAULT 0,
  skipped      INTEGER NOT NULL DEFAULT 0,
  alerts       INTEGER NOT NULL DEFAULT 0,
  first_ts     REAL,
  last_ts      REAL,
  error        TEXT,
  actor        TEXT NOT NULL
);
CREATE INDEX ix_import_jobs_sha ON import_jobs(sha256);
ALTER TABLE logs ADD COLUMN import_job INTEGER;
CREATE INDEX ix_logs_import_job ON logs(import_job, ts, id) WHERE import_job IS NOT NULL;
-- Log Explorer 'Ingest' filter (Live / Imported / Remote)
CREATE INDEX ix_logs_ingest_ts ON logs(ingest_source, ts DESC);
"""

_MIGRATION_V5 = """
-- FR-27 incident grouping: a case is its primary alert; other alerts link to it (one case each).
-- Deleting the case's primary alert unlinks its members (they become standalone alerts again).
CREATE TABLE incident_alerts (
  incident_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  alert_id    INTEGER NOT NULL UNIQUE REFERENCES alerts(id) ON DELETE CASCADE,
  linked_at   REAL    NOT NULL,
  linked_by   TEXT,
  CHECK (incident_id != alert_id)
);
CREATE INDEX ix_incident_alerts_incident ON incident_alerts(incident_id);
"""

MIGRATIONS: list[str] = [_MIGRATION_V1, _MIGRATION_V2, _MIGRATION_V3, _MIGRATION_V4, _MIGRATION_V5]


_LOG_COLUMNS = (
    "ts", "ingested_at", "severity", "os_source", "channel", "event_id", "event_label",
    "category", "host", "host_os", "source_ip", "username", "process", "file_path",
    "summary", "raw", "rule_match", "origin", "ingest_source", "dst_ip", "pid", "command_line", "import_job",
)
_ALERT_COLUMNS = (
    "created_at", "updated_at", "severity", "category", "rule_id", "rule_ref", "title",
    "summary", "source", "host", "source_ip", "username", "file_path", "status", "assignee",
    "resolved_at", "evidence_json", "scan_id", "dedup_key", "origin", "severity_score",
)


def audit_hash(prev_hash: str, ts: float, action: str, actor: str, details: str) -> str:
    payload = f"{prev_hash}|{ts:.6f}|{action}|{actor}|{details}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _current_actor() -> str:
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover - platform specific
        return "unknown"


class GuiThreadAccessError(RuntimeError):
    """Raised (debug mode) when the repository is used from the GUI thread."""


class Database:
    """Thread-safe SQLite repository. See module docstring."""

    def __init__(self, path: Path | str = paths.DB_PATH) -> None:
        self.path = Path(path)
        self._local = threading.local()
        self._write_lock = threading.RLock()
        self._conns: list[sqlite3.Connection] = []
        self._conns_lock = threading.Lock()
        self._thread_guard: Callable[[], bool] | None = None
        self.audit_listeners: list[Callable[[dict[str, Any]], None]] = []

    # ------------------------------------------------------------------ connections
    def set_thread_guard(self, is_forbidden_thread: Callable[[], bool] | None) -> None:
        """Install a predicate that returns True on threads that must not touch the DB."""
        self._thread_guard = is_forbidden_thread

    def _conn(self) -> sqlite3.Connection:
        if self._thread_guard is not None and self._thread_guard():
            raise GuiThreadAccessError("Database accessed from the GUI thread (CLAUDE.md rule 2)")
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._open()
            self._local.conn = conn
        return conn

    def connect(self) -> sqlite3.Connection:
        return self._conn()

    def _open(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(self.path), timeout=5.0, isolation_level=None, check_same_thread=False
        )
        conn.row_factory = sqlite3.Row
        # auto_vacuum only takes effect before the first table is created.
        conn.execute("PRAGMA auto_vacuum = INCREMENTAL")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA temp_store = MEMORY")
        conn.execute("PRAGMA cache_size = -16000")
        # Fewer, larger checkpoints during ingestion bursts; WAL truncated back to ≤64 MB afterwards.
        conn.execute("PRAGMA wal_autocheckpoint = 4000")
        conn.execute("PRAGMA journal_size_limit = 67108864")
        with self._conns_lock:
            self._conns.append(conn)
        return conn

    def close_all(self) -> None:
        with self._conns_lock:
            conns, self._conns = self._conns, []
        for c in conns:
            try:
                c.close()
            except sqlite3.Error:  # pragma: no cover
                pass
        self._local = threading.local()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        conn = self._conn()
        with self._write_lock:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            else:
                conn.execute("COMMIT")

    # ------------------------------------------------------------------ schema
    def schema_version(self) -> int:
        return int(self._conn().execute("PRAGMA user_version").fetchone()[0])

    def migrate(self, backup: bool = True) -> int:
        conn = self._conn()
        with self._write_lock:
            current = self.schema_version()
            if backup and 0 < current < len(MIGRATIONS):
                self._backup_before_migration(current)
            for version, script in enumerate(MIGRATIONS[current:], start=current + 1):
                log.info("Applying database migration v%d", version)
                try:
                    conn.executescript(
                        f"BEGIN IMMEDIATE;\n{script}\nPRAGMA user_version = {version};\nCOMMIT;"
                    )
                except sqlite3.Error:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                    raise
            # FTS5 tuning (persistent, idempotent): merge segments less eagerly while ingesting.
            conn.execute("INSERT INTO logs_fts(logs_fts, rank) VALUES('automerge', 16)")
        return self.schema_version()

    def _backup_before_migration(self, version: int) -> Path | None:
        """Copy the live DB to ``<db>.v<N>.bak`` with the SQLite backup API before upgrading it."""
        dest = Path(f"{self.path}.v{version}.bak")
        try:
            target = sqlite3.connect(str(dest))
            try:
                self._conn().backup(target)
            finally:
                target.close()
            log.info("Database backed up to %s before migrating from v%d", dest, version)
            return dest
        except sqlite3.Error:
            log.exception("pre-migration backup failed; continuing with the migration")
            return None

    def quick_check(self) -> str:
        return str(self._conn().execute("PRAGMA quick_check").fetchone()[0])

    def journal_mode(self) -> str:
        return str(self._conn().execute("PRAGMA journal_mode").fetchone()[0])

    # ------------------------------------------------------------------ stats
    def is_empty(self) -> bool:
        conn = self._conn()
        has_logs = conn.execute("SELECT EXISTS(SELECT 1 FROM logs)").fetchone()[0]
        has_alerts = conn.execute("SELECT EXISTS(SELECT 1 FROM alerts)").fetchone()[0]
        return not has_logs and not has_alerts

    def count_logs(self) -> int:
        return int(self._conn().execute("SELECT count(*) FROM logs").fetchone()[0])

    def count_open_alerts(self) -> int:
        return int(
            self._conn().execute("SELECT count(*) FROM alerts WHERE status = 'Open'").fetchone()[0]
        )

    def count_alerts_by_status(self) -> dict[str, int]:
        rows = self._conn().execute("SELECT status, count(*) FROM alerts GROUP BY status").fetchall()
        counts = {"Open": 0, "In Progress": 0, "Resolved": 0}
        counts.update({r[0]: r[1] for r in rows})
        return counts

    def db_file_size(self) -> int:
        total = 0
        for suffix in ("", "-wal"):
            p = Path(str(self.path) + suffix)
            if p.exists():
                total += p.stat().st_size
        return total

    # ------------------------------------------------------------------ logs
    def insert_logs(self, events: list[LogEvent],
                    cursors: dict[tuple[str, str], str] | None = None) -> list[int]:
        """Insert a batch in one transaction; ``cursors`` ({(collector, channel): cursor}) are
        persisted in the *same* transaction so a crash never loses or duplicates rows (ASR-08)."""
        if not events and not cursors:
            return []
        now = time.time()
        sql = f"INSERT INTO logs ({', '.join(_LOG_COLUMNS)}) VALUES ({', '.join('?' * len(_LOG_COLUMNS))})"
        ids: list[int] = []
        for ev in events:
            if ev.ingested_at is None:
                ev.ingested_at = now
        rows = [tuple(getattr(ev, c) for c in _LOG_COLUMNS) for ev in events]
        with self.transaction() as conn:
            if rows:
                first = conn.execute(sql, rows[0]).lastrowid
                if len(rows) > 1:
                    conn.executemany(sql, rows[1:])
                last = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
                if last - int(first) + 1 == len(rows):
                    ids = list(range(int(first), last + 1))  # rowids are consecutive under the write lock
                else:  # pragma: no cover - only if the rowid space ever wraps
                    raise sqlite3.IntegrityError("non-consecutive rowids in batch insert")
                for ev, lid in zip(events, ids):
                    ev.id = lid
            if cursors:
                conn.executemany(
                    """
                    INSERT INTO collector_state(collector, channel, cursor, updated_at) VALUES (?, ?, ?, ?)
                    ON CONFLICT(collector, channel) DO UPDATE SET cursor = excluded.cursor,
                                                                  updated_at = excluded.updated_at
                    """,
                    [(col, ch, cur_val, now) for (col, ch), cur_val in cursors.items()],
                )
        return ids

    def get_log(self, log_id: int) -> LogEvent | None:
        row = self._conn().execute("SELECT * FROM logs WHERE id = ?", (log_id,)).fetchone()
        return _row_to_log(row) if row else None

    def get_logs(self, ids: Iterable[int]) -> list[LogEvent]:
        id_list = [int(i) for i in ids]
        out: list[LogEvent] = []
        for start in range(0, len(id_list), 500):
            chunk = id_list[start:start + 500]
            marks = ",".join("?" * len(chunk))
            rows = self._conn().execute(f"SELECT * FROM logs WHERE id IN ({marks})", chunk).fetchall()
            out.extend(_row_to_log(r) for r in rows)
        out.sort(key=lambda e: (e.ts, e.id or 0), reverse=True)
        return out

    # ------------------------------------------------------------------ offline import jobs (FR-04)
    _IMPORT_FIELDS = ("finished_at", "status", "processed", "imported", "skipped", "alerts", "first_ts",
                      "last_ts", "error", "detections")

    def create_import_job(self, path: str, file_name: str, sha256: str, size: int, fmt: str,
                          detections: bool, actor: str) -> int:
        with self.transaction() as conn:
            return int(conn.execute(
                "INSERT INTO import_jobs(started_at, path, file_name, sha256, size, format, status, detections, "
                "actor) VALUES (?, ?, ?, ?, ?, ?, 'running', ?, ?)",
                (time.time(), path, file_name, sha256, int(size), fmt, int(bool(detections)), actor)).lastrowid)

    def update_import_job(self, job_id: int, **fields: Any) -> None:
        bad = set(fields) - set(self._IMPORT_FIELDS)
        if bad:
            raise ValueError(f"unknown import_jobs field(s): {sorted(bad)}")
        if not fields:
            return
        cols = ", ".join(f"{k} = ?" for k in fields)
        with self.transaction() as conn:
            conn.execute(f"UPDATE import_jobs SET {cols} WHERE id = ?", [*fields.values(), job_id])

    def get_import_job(self, job_id: int) -> dict[str, Any] | None:
        row = self._conn().execute("SELECT * FROM import_jobs WHERE id = ?", (job_id,)).fetchone()
        return dict(row) if row else None

    def find_imports_by_sha(self, sha256: str) -> list[dict[str, Any]]:
        """Earlier completed imports of the same file content (re-import asks first)."""
        rows = self._conn().execute(
            "SELECT * FROM import_jobs WHERE sha256 = ? AND status = 'done' ORDER BY id DESC", (sha256,)).fetchall()
        return [dict(r) for r in rows]

    def import_logs_page(self, job_id: int, after: tuple[float, int] | None, limit: int = 500) -> list[LogEvent]:
        """Rows of one import in time order (detection replay), keyset-paged on (ts, id)."""
        if after is None:
            rows = self._conn().execute(
                "SELECT * FROM logs WHERE import_job = ? ORDER BY ts, id LIMIT ?", (job_id, limit)).fetchall()
        else:
            rows = self._conn().execute(
                "SELECT * FROM logs WHERE import_job = ? AND (ts, id) > (?, ?) ORDER BY ts, id LIMIT ?",
                (job_id, after[0], after[1], limit)).fetchall()
        return [_row_to_log(r) for r in rows]

    def update_rule_matches(self, events: Iterable[LogEvent]) -> int:
        rows = [(e.rule_match, e.severity, e.id) for e in events if e.id is not None and e.rule_match]
        if not rows:
            return 0
        with self.transaction() as conn:
            conn.executemany("UPDATE logs SET rule_match = ?, severity = ? WHERE id = ?", rows)
        return len(rows)

    def delete_import_logs(self, job_id: int, chunk: int = 5000) -> int:
        """Remove the rows of an unfinished import (cancel / failure while reading)."""
        total = 0
        while True:
            with self.transaction() as conn:
                n = conn.execute(
                    "DELETE FROM logs WHERE id IN (SELECT id FROM logs WHERE import_job = ? LIMIT ?)",
                    (job_id, chunk)).rowcount
            total += n
            if n < chunk:
                return total

    def set_rule_match(self, log_ids: Iterable[int], label: str, severity: str | None = None) -> int:
        """Detection back-annotation: tag rows with the rule that matched (optionally raising severity)."""
        ids = [int(i) for i in log_ids]
        if not ids:
            return 0
        changed = 0
        with self.transaction() as conn:
            for start in range(0, len(ids), 500):
                chunk = ids[start:start + 500]
                marks = ",".join("?" * len(chunk))
                if severity:
                    cur = conn.execute(f"UPDATE logs SET rule_match = ?, severity = ? WHERE id IN ({marks})",
                                       [label, severity, *chunk])
                else:
                    cur = conn.execute(f"UPDATE logs SET rule_match = ? WHERE id IN ({marks})", [label, *chunk])
                changed += cur.rowcount
        return changed

    # ------------------------------------------------------------------ log search (FR-13, US-PERF-02)
    @staticmethod
    def _log_where(q: LogQuery) -> tuple[list[str], list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if q.severity:
            clauses.append("severity = ?")
            params.append(q.severity)
        if q.os_source:
            clauses.append("os_source = ?")
            params.append(q.os_source)
        if q.ingest_source:
            clauses.append("ingest_source = ?")
            params.append(q.ingest_source)
        if q.ts_from is not None:
            clauses.append("ts >= ?")
            params.append(q.ts_from)
        if q.ts_to is not None:
            clauses.append("ts <= ?")
            params.append(q.ts_to)
        if q.log_ids is not None:
            ids = [int(i) for i in q.log_ids][:5000]
            clauses.append(f"id IN ({','.join('?' * len(ids))})" if ids else "0")
            params.extend(ids)
        kw = (q.keyword or "").strip()
        if kw:
            if len(kw) >= 3:
                # trigram FTS5: substring match on summary / IP / user / process / path / host
                clauses.append("id IN (SELECT rowid FROM logs_fts WHERE logs_fts MATCH ?)")
                params.append('"' + kw.replace('"', '""') + '"')
            else:
                like = "%" + kw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
                cols = ("summary", "source_ip", "username", "process", "file_path", "host")
                clauses.append("(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in cols) + ")")
                params.extend([like] * len(cols))
        return clauses, params

    def search_logs(self, q: LogQuery, with_total: bool = False) -> LogPage:
        """One page of logs, newest first by default.

        Paging is keyset-based when ``q.after`` = (ts, id) of the previous page's last row
        (fast on deep pages), otherwise ``OFFSET page_index * page_size``.
        """
        t0 = time.perf_counter()
        clauses, params = self._log_where(q)
        order = "DESC" if q.sort_desc else "ASC"
        page_params = list(params)
        page_clauses = list(clauses)
        offset = 0
        if q.after is not None:
            page_clauses.append(f"(ts, id) {'<' if q.sort_desc else '>'} (?, ?)")
            page_params.extend([q.after[0], q.after[1]])
        else:
            offset = max(0, q.page_index) * q.page_size
        where = f"WHERE {' AND '.join(page_clauses)}" if page_clauses else ""
        rows = self._conn().execute(
            f"SELECT * FROM logs {where} ORDER BY ts {order}, id {order} LIMIT ? OFFSET ?",
            [*page_params, q.page_size, offset],
        ).fetchall()
        events = [_row_to_log(r) for r in rows]
        total = self.count_logs_matching(q) if with_total else -1
        return LogPage(rows=events, total=total, elapsed_s=time.perf_counter() - t0)

    def count_logs_matching(self, q: LogQuery) -> int:
        clauses, params = self._log_where(q)
        if not clauses:
            return self.count_logs()
        return int(self._conn().execute(
            f"SELECT count(*) FROM logs WHERE {' AND '.join(clauses)}", params).fetchone()[0])

    def link_logs(self, alert_id: int, log_ids: Iterable[int]) -> None:
        ids = list(log_ids)
        if not ids:
            return
        with self.transaction() as conn:
            conn.executemany(
                "INSERT OR IGNORE INTO alert_log_links(alert_id, log_id) VALUES (?, ?)",
                [(alert_id, lid) for lid in ids],
            )

    # ------------------------------------------------------------------ alerts & notes
    def insert_alert(self, alert: SecurityAlert) -> int:
        now = time.time()
        if not alert.created_at:
            alert.created_at = now
        if not alert.updated_at:
            alert.updated_at = alert.created_at
        sql = (
            f"INSERT INTO alerts ({', '.join(_ALERT_COLUMNS)}) "
            f"VALUES ({', '.join('?' * len(_ALERT_COLUMNS))})"
        )
        with self.transaction() as conn:
            cur = conn.execute(sql, tuple(getattr(alert, c) for c in _ALERT_COLUMNS))
            alert.id = int(cur.lastrowid)
            _write_mitre(conn, alert.id, alert.mitre)
        return alert.id

    def create_alert_bundle(self, alert: SecurityAlert, log_ids: Iterable[int] = (),
                            note_template: str | None = None,
                            note_role: str = "System Auto-Log") -> tuple[int, Note | None]:
        """Insert an alert, its evidence links and an optional auto-note atomically.

        ``note_template`` may contain ``{display_id}`` / ``{alert_id}``.
        """
        now = time.time()
        if not alert.created_at:
            alert.created_at = now
        if not alert.updated_at:
            alert.updated_at = alert.created_at
        sql = (
            f"INSERT INTO alerts ({', '.join(_ALERT_COLUMNS)}) "
            f"VALUES ({', '.join('?' * len(_ALERT_COLUMNS))})"
        )
        note: Note | None = None
        with self.transaction() as conn:
            cur = conn.execute(sql, tuple(getattr(alert, c) for c in _ALERT_COLUMNS))
            alert.id = int(cur.lastrowid)
            _write_mitre(conn, alert.id, alert.mitre)
            links = [(alert.id, int(lid)) for lid in log_ids]
            if links:
                conn.executemany("INSERT OR IGNORE INTO alert_log_links(alert_id, log_id) VALUES (?, ?)", links)
            if note_template:
                body = note_template.format(display_id=alert.display_id, alert_id=alert.id)
                note = Note(alert_id=alert.id, author_role=note_role, body=body, created_at=alert.created_at)
                ncur = conn.execute(
                    "INSERT INTO incident_notes(alert_id, created_at, author_role, body) VALUES (?, ?, ?, ?)",
                    (note.alert_id, note.created_at, note.author_role, note.body),
                )
                note.id = int(ncur.lastrowid)
        return alert.id, note

    def find_alert_for_log(self, log_id: int, rule_id: str, active_only: bool = True) -> SecurityAlert | None:
        """An existing alert of ``rule_id`` linked to ``log_id`` (prevents duplicate escalations)."""
        status_clause = "AND a.status != 'Resolved'" if active_only else ""
        row = self._conn().execute(
            f"""SELECT a.* FROM alerts a JOIN alert_log_links l ON l.alert_id = a.id
                WHERE l.log_id = ? AND a.rule_id = ? {status_clause}
                ORDER BY a.id DESC LIMIT 1""",
            (log_id, rule_id),
        ).fetchone()
        return _row_to_alert(row) if row else None

    # ------------------------------------------------------------------ alert queue (Pass 4, FR-14/18/19)
    @staticmethod
    def _alert_where(f: AlertFilter, with_status: bool = True) -> tuple[list[str], list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if with_status and f.status:
            clauses.append("status = ?")
            params.append(f.status)
        for col, val in (("category", f.category), ("source", f.source), ("severity", f.severity)):
            if val:
                clauses.append(f"{col} = ?")
                params.append(val)
        if f.ts_from is not None:
            clauses.append("created_at >= ?")
            params.append(f.ts_from)
        if f.ts_to is not None:
            clauses.append("created_at <= ?")
            params.append(f.ts_to)
        if f.tactic or f.technique:
            sub = ["m.alert_id = alerts.id"]
            if f.tactic:
                sub.append("m.tactic = ?")
                params.append(f.tactic)
            if f.technique:
                tech = f.technique.strip().upper()
                if "." in tech:
                    sub.append("m.technique_id = ?")
                    params.append(tech)
                else:                         # a parent technique also matches its sub-techniques
                    # no LIKE: a '%' or '_' typed into the filter must not act as a wildcard
                    sub.append("(m.technique_id = ? OR (instr(m.technique_id, '.') > 0 AND "
                               "substr(m.technique_id, 1, instr(m.technique_id, '.') - 1) = ?))")
                    params.extend([tech, tech])
            clauses.append(f"EXISTS (SELECT 1 FROM alert_mitre m WHERE {' AND '.join(sub)})")
        kw = (f.keyword or "").strip()
        if kw:
            parts = ["title LIKE ? ESCAPE '\\'", "rule_id LIKE ? ESCAPE '\\'", "host LIKE ? ESCAPE '\\'",
                     "source_ip LIKE ? ESCAPE '\\'", "summary LIKE ? ESCAPE '\\'", "username LIKE ? ESCAPE '\\'",
                     "file_path LIKE ? ESCAPE '\\'", "category LIKE ? ESCAPE '\\'"]
            like = "%" + kw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            sub_params: list[Any] = [like] * len(parts)
            m = re.fullmatch(r"(?i)(?:#|alt-|inc-)?(\d{1,9})", kw)
            if m:  # ALT-1042 / INC-1042 / #1042 / 1042
                parts.insert(0, "id = ?")
                sub_params.insert(0, int(m.group(1)))
            clauses.append("(" + " OR ".join(parts) + ")")
            params.extend(sub_params)
        return clauses, params

    def query_alerts(self, f: AlertFilter) -> list[SecurityAlert]:
        clauses, params = self._alert_where(f)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._conn().execute(
            f"SELECT * FROM alerts {where} ORDER BY created_at DESC, id DESC LIMIT ?", [*params, f.limit]
        ).fetchall()
        return self._attach_incidents(self._attach_mitre([_row_to_alert(r) for r in rows]))

    def mitre_in_use(self) -> list[tuple[str, str, int]]:
        """(tactic, technique_id, alert count) for every ATT&CK tag on an alert (filter options)."""
        return [(r[0], r[1], int(r[2])) for r in self._conn().execute(
            "SELECT tactic, technique_id, count(DISTINCT alert_id) FROM alert_mitre GROUP BY tactic, technique_id")]

    def coverage_counts(self) -> dict[tuple[str, str], int]:
        """Alerts per (tactic, technique) for the coverage grid, counted like the Alerts filter: a
        parent technique's count includes its sub-techniques (each alert once)."""
        conn = self._conn()
        out = {(r[0], r[1]): int(r[2]) for r in conn.execute(
            "SELECT tactic, technique_id, count(DISTINCT alert_id) FROM alert_mitre "
            "WHERE instr(technique_id, '.') > 0 GROUP BY tactic, technique_id")}
        for tactic, parent, n in conn.execute(
                "SELECT tactic, CASE WHEN instr(technique_id, '.') > 0 "
                "THEN substr(technique_id, 1, instr(technique_id, '.') - 1) ELSE technique_id END AS p, "
                "count(DISTINCT alert_id) FROM alert_mitre GROUP BY tactic, p"):
            out[(tactic, parent)] = int(n)
        return out

    def tagged_alert_count(self) -> int:
        """Alerts carrying at least one ATT&CK tag."""
        return int(self._conn().execute("SELECT count(DISTINCT alert_id) FROM alert_mitre").fetchone()[0])

    def alert_status_counts(self, f: AlertFilter) -> dict[str, int]:
        """Lifecycle tab badges: counts per status under the *non-status* filters."""
        clauses, params = self._alert_where(f, with_status=False)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        counts = {"Open": 0, "In Progress": 0, "Resolved": 0}
        for status, n in self._conn().execute(f"SELECT status, count(*) FROM alerts {where} GROUP BY status",
                                              params):
            counts[status] = n
        return counts

    def update_alert_status(self, alert_id: int, status: str, assignee: str | None = None,
                            note: tuple[str, str] | None = None) -> tuple[str, str, Note | None]:
        """Change status (+ optional auto-note) atomically. Returns (old, new, note)."""
        now = time.time()
        with self.transaction() as conn:
            row = conn.execute("SELECT status, assignee FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if row is None:
                raise LookupError(f"Alert #{alert_id} does not exist")
            old = row["status"]
            resolved_at = now if status == "Resolved" else None
            conn.execute(
                "UPDATE alerts SET status = ?, updated_at = ?, resolved_at = ?, assignee = COALESCE(?, assignee) "
                "WHERE id = ?", (status, now, resolved_at, assignee, alert_id))
            created: Note | None = None
            if note is not None:
                role, body = note
                cur = conn.execute(
                    "INSERT INTO incident_notes(alert_id, created_at, author_role, body) VALUES (?, ?, ?, ?)",
                    (alert_id, now, role, body))
                created = Note(alert_id=alert_id, author_role=role, body=body, created_at=now,
                               id=int(cur.lastrowid))
        return old, status, created

    def update_alert_escalation(self, alert_id: int, severity: str, severity_score: int, evidence_json: str,
                                summary: str | None = None) -> None:
        """Severity, score and score breakdown change together, in one UPDATE (score↔severity invariant).

        There is deliberately no method that changes severity alone; build the values with
        ``src.engines.scoring.apply_escalation``.
        """
        with self.transaction() as conn:
            cur = conn.execute(
                "UPDATE alerts SET severity = ?, severity_score = ?, evidence_json = ?, "
                "summary = COALESCE(?, summary), updated_at = ? WHERE id = ?",
                (severity, int(severity_score), evidence_json, summary, time.time(), alert_id))
            if cur.rowcount == 0:
                raise LookupError(f"Alert #{alert_id} does not exist")

    # ------------------------------------------------------------------ ATT&CK tags (FR-12)
    def set_alert_mitre(self, alert_id: int, tags: Iterable[MitreTag]) -> None:
        with self.transaction() as conn:
            conn.execute("DELETE FROM alert_mitre WHERE alert_id = ?", (alert_id,))
            _write_mitre(conn, alert_id, list(tags))

    def get_alert_mitre(self, alert_id: int) -> list[MitreTag]:
        rows = self._conn().execute(
            "SELECT tactic, technique_id, is_primary FROM alert_mitre WHERE alert_id = ? "
            "ORDER BY is_primary DESC, technique_id", (alert_id,)).fetchall()
        return [MitreTag(tactic=r[0], technique_id=r[1], primary=bool(r[2])) for r in rows]

    def _attach_incidents(self, alerts: list[SecurityAlert]) -> list[SecurityAlert]:
        by_id = {a.id: a for a in alerts if a.id is not None}
        ids = list(by_id)
        for start in range(0, len(ids), 500):
            chunk = ids[start:start + 500]
            marks = ",".join("?" * len(chunk))
            conn = self._conn()
            for aid, case in conn.execute(
                    f"SELECT alert_id, incident_id FROM incident_alerts WHERE alert_id IN ({marks})", chunk):
                by_id[aid].incident_id = int(case)
            for case, n in conn.execute(
                    f"SELECT incident_id, count(*) FROM incident_alerts WHERE incident_id IN ({marks}) "
                    "GROUP BY incident_id", chunk):
                by_id[case].linked_count = int(n)
        return alerts

    # ------------------------------------------------------------------ incident grouping (FR-27)
    def case_id_of(self, alert_id: int) -> int:
        """The case an alert belongs to: its own id unless it is linked under another alert."""
        row = self._conn().execute("SELECT incident_id FROM incident_alerts WHERE alert_id = ?",
                                   (alert_id,)).fetchone()
        return int(row[0]) if row else int(alert_id)

    def case_member_ids(self, case_id: int) -> list[int]:
        return [int(r[0]) for r in self._conn().execute(
            "SELECT alert_id FROM incident_alerts WHERE incident_id = ? ORDER BY linked_at, alert_id", (case_id,))]

    def case_alerts(self, case_id: int) -> list[SecurityAlert]:
        """The case's primary alert first, then the linked alerts (oldest link first)."""
        out = []
        for aid in [case_id, *self.case_member_ids(case_id)]:
            a = self.get_alert(aid)
            if a is not None:
                out.append(a)
        return self._attach_incidents(out)

    def link_alerts(self, case_id: int, alert_ids: list[int], actor: str | None = None) -> list[int]:
        """Link alerts under ``case_id`` in one transaction. A linked alert that was itself a case brings
        its own members along (cases never nest). Returns the ids newly under the case."""
        now = time.time()
        moved: list[int] = []
        with self.transaction() as conn:
            if conn.execute("SELECT 1 FROM alerts WHERE id = ?", (case_id,)).fetchone() is None:
                raise LookupError(f"Alert #{case_id} does not exist")
            conn.execute("DELETE FROM incident_alerts WHERE alert_id = ?", (case_id,))   # the case is a root
            for aid in dict.fromkeys(int(a) for a in alert_ids):
                if aid == case_id:
                    continue
                if conn.execute("SELECT 1 FROM alerts WHERE id = ?", (aid,)).fetchone() is None:
                    raise LookupError(f"Alert #{aid} does not exist")
                # an alert that was a case brings its members along
                members = [int(r[0]) for r in conn.execute(
                    "SELECT alert_id FROM incident_alerts WHERE incident_id = ?", (aid,))]
                conn.execute("UPDATE incident_alerts SET incident_id = ?, linked_at = ?, linked_by = ? "
                             "WHERE incident_id = ?", (case_id, now, actor, aid))
                moved.extend(members)
                prev = conn.execute("SELECT incident_id FROM incident_alerts WHERE alert_id = ?",
                                    (aid,)).fetchone()
                conn.execute("INSERT INTO incident_alerts(incident_id, alert_id, linked_at, linked_by) "
                             "VALUES (?, ?, ?, ?) ON CONFLICT(alert_id) DO UPDATE SET "
                             "incident_id = excluded.incident_id, linked_at = excluded.linked_at, "
                             "linked_by = excluded.linked_by", (case_id, aid, now, actor))
                if prev is None or int(prev[0]) != case_id:
                    moved.append(aid)
        return list(dict.fromkeys(moved))

    def unlink_alert(self, alert_id: int) -> int | None:
        """Remove an alert from its case. Returns the case id, or None if it was not linked."""
        with self.transaction() as conn:
            row = conn.execute("SELECT incident_id FROM incident_alerts WHERE alert_id = ?", (alert_id,)).fetchone()
            if row is None:
                return None
            conn.execute("DELETE FROM incident_alerts WHERE alert_id = ?", (alert_id,))
            return int(row[0])

    def open_cases(self, limit: int = 300) -> list[SecurityAlert]:
        """Alerts that can receive linked alerts: not resolved and not themselves linked under a case."""
        rows = self._conn().execute(
            "SELECT * FROM alerts a WHERE a.status != 'Resolved' AND NOT EXISTS "
            "(SELECT 1 FROM incident_alerts i WHERE i.alert_id = a.id) ORDER BY a.created_at DESC LIMIT ?",
            (limit,)).fetchall()
        return self._attach_incidents(self._attach_mitre([_row_to_alert(r) for r in rows]))

    def _attach_mitre(self, alerts: list[SecurityAlert]) -> list[SecurityAlert]:
        by_id = {a.id: a for a in alerts if a.id is not None}
        ids = list(by_id)
        for start in range(0, len(ids), 500):
            chunk = ids[start:start + 500]
            marks = ",".join("?" * len(chunk))
            for r in self._conn().execute(
                    f"SELECT alert_id, tactic, technique_id, is_primary FROM alert_mitre "
                    f"WHERE alert_id IN ({marks}) ORDER BY is_primary DESC, technique_id", chunk):
                by_id[r[0]].mitre.append(MitreTag(tactic=r[1], technique_id=r[2], primary=bool(r[3])))
        return alerts

    def alerts_by_technique(self, since: float | None = None) -> dict[str, int]:
        """Alert counts per ATT&CK technique (optionally since a timestamp)."""
        sql = ("SELECT m.technique_id, count(DISTINCT m.alert_id) FROM alert_mitre m "
               "JOIN alerts a ON a.id = m.alert_id")
        params: list[Any] = []
        if since is not None:
            sql += " WHERE a.created_at >= ?"
            params.append(since)
        sql += " GROUP BY m.technique_id"
        return {r[0]: int(r[1]) for r in self._conn().execute(sql, params)}

    def host_tactics_since(self, host: str | None, since: float, exclude_alert_id: int | None = None,
                           historical: bool = False, until: float | None = None) -> set[str]:
        """Distinct ATT&CK tactics already alerted on a host since ``since`` (attack-chain scoring).

        Live and historical (offline-import) alerts are separate timelines: an import of old logs
        never chains with today's alerts, and the other way round."""
        if not host:
            return set()
        sql = ("SELECT DISTINCT m.tactic FROM alert_mitre m JOIN alerts a ON a.id = m.alert_id "
               "WHERE a.host = ? AND a.created_at >= ? AND a.id != ? AND "
               + ("a.origin = 'import'" if historical else "a.origin != 'import'"))
        params: list[Any] = [host, since, exclude_alert_id if exclude_alert_id is not None else -1]
        if until is not None:
            sql += " AND a.created_at <= ?"
            params.append(until)
        return {r[0] for r in self._conn().execute(sql, params).fetchall()}

    def recent_alerts_for_ip(self, rule_ids: Iterable[str], source_ip: str, since: float) -> list[SecurityAlert]:
        ids = list(rule_ids)
        if not ids or not source_ip:
            return []
        marks = ",".join("?" * len(ids))
        rows = self._conn().execute(
            f"SELECT * FROM alerts WHERE rule_id IN ({marks}) AND source_ip = ? AND created_at >= ? "
            "ORDER BY created_at DESC LIMIT 20", [*ids, source_ip, since]).fetchall()
        return [_row_to_alert(r) for r in rows]

    # ------------------------------------------------------------------ logon baseline (T1078)
    def baseline_seen(self, host: str, username: str, source_ip: str, logon_type: str) -> bool:
        row = self._conn().execute(
            "SELECT 1 FROM logon_baseline WHERE host = ? AND username = ? AND source_ip = ? AND logon_type = ?",
            (host, username, source_ip, logon_type)).fetchone()
        return row is not None

    def baseline_first_seen_for_host(self, host: str) -> float | None:
        row = self._conn().execute("SELECT min(first_seen) FROM logon_baseline WHERE host = ?", (host,)).fetchone()
        return float(row[0]) if row and row[0] is not None else None

    def baseline_touch(self, host: str, username: str, source_ip: str, logon_type: str,
                       ts: float | None = None) -> None:
        ts = ts if ts is not None else time.time()
        with self.transaction() as conn:
            conn.execute(
                """INSERT INTO logon_baseline(host, username, source_ip, logon_type, first_seen, last_seen, count)
                   VALUES (?, ?, ?, ?, ?, ?, 1)
                   ON CONFLICT(host, username, source_ip, logon_type) DO UPDATE SET
                     last_seen = max(last_seen, excluded.last_seen), count = count + 1""",
                (host, username, source_ip, logon_type, ts, ts))

    # ------------------------------------------------------------------ app settings
    def get_setting(self, key: str, default: str | None = None) -> str | None:
        row = self._conn().execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
        return row[0] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self.transaction() as conn:
            conn.execute("INSERT INTO app_settings(key, value) VALUES (?, ?) "
                         "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))

    # ------------------------------------------------------------------ detection rule inventory (FR-31)
    _RULE_COLS = ("key", "rule_id", "kind", "title", "state", "enabled", "builtin", "level", "category", "path",
                  "line", "error", "detail", "mitre_json", "requires_json", "info_json", "updated_at")

    def replace_detection_rules(self, rows: list[dict[str, Any]]) -> None:
        """Replace the inventory in one transaction. Each row's ``enabled`` is taken as given
        (callers keep the analyst's switch via :meth:`rule_switches`)."""
        now = time.time()
        cols = self._RULE_COLS
        with self.transaction() as conn:
            conn.execute("DELETE FROM detection_rules")
            conn.executemany(
                f"INSERT INTO detection_rules({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                [tuple(int(r.get(c, 1)) if c in ("enabled", "builtin") else
                       (r.get(c) if c != "updated_at" else r.get(c, now)) for c in cols) for r in rows])

    def list_detection_rules(self) -> list[dict[str, Any]]:
        out = []
        for r in self._conn().execute("SELECT * FROM detection_rules ORDER BY kind = 'file', builtin DESC, "
                                      "rule_id IS NULL, rule_id, path"):
            d = dict(r)
            for k in ("mitre_json", "requires_json", "info_json"):
                try:
                    d[k[:-5]] = json.loads(d.pop(k) or ("{}" if k == "info_json" else "[]"))
                except ValueError:
                    d[k[:-5]] = {} if k == "info_json" else []
            d["enabled"], d["builtin"] = bool(d["enabled"]), bool(d["builtin"])
            out.append(d)
        return out

    def rule_switches(self) -> dict[str, bool]:
        """rule_id → analyst's enabled switch, for every rule seen before."""
        return {r[0]: bool(r[1]) for r in self._conn().execute(
            "SELECT rule_id, enabled FROM detection_rules WHERE rule_id IS NOT NULL")}

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> bool:
        with self.transaction() as conn:
            cur = conn.execute("UPDATE detection_rules SET enabled = ?, updated_at = ? WHERE rule_id = ?",
                               (int(enabled), time.time(), rule_id))
            return cur.rowcount > 0

    def delete_alert(self, alert_id: int) -> int:
        """Delete an alert; notes and evidence links cascade. Returns the number of notes removed."""
        with self.transaction() as conn:
            n = conn.execute("SELECT count(*) FROM incident_notes WHERE alert_id = ?", (alert_id,)).fetchone()[0]
            cur = conn.execute("DELETE FROM alerts WHERE id = ?", (alert_id,))
            if cur.rowcount == 0:
                raise LookupError(f"Alert #{alert_id} does not exist")
        return int(n)

    def linked_log_ids(self, alert_id: int) -> list[int]:
        return [r[0] for r in self._conn().execute(
            "SELECT log_id FROM alert_log_links WHERE alert_id = ? ORDER BY log_id", (alert_id,))]

    def correlated_logs(self, alert_id: int) -> tuple[list[LogEvent], list[int]]:
        """Evidence rows (newest first) and the ids of linked logs already purged by retention."""
        ids = self.linked_log_ids(alert_id)
        found = self.get_logs(ids)
        present = {e.id for e in found}
        return found, [i for i in ids if i not in present]

    def recent_failed_auth(self, since_ts: float, limit: int = 5000) -> list[LogEvent]:
        """Brute-force evidence backfill / detection warm-up after a restart."""
        rows = self._conn().execute(
            "SELECT * FROM logs WHERE ts >= ? AND category IN ('Auth Failure', 'Authentication') "
            "ORDER BY ts ASC LIMIT ?", (since_ts, limit)).fetchall()
        return [_row_to_log(r) for r in rows]

    def recent_active_alerts(self, limit: int = 5) -> list[SecurityAlert]:
        rows = self._conn().execute(
            "SELECT * FROM alerts WHERE status != 'Resolved' ORDER BY created_at DESC, id DESC LIMIT ?",
            (limit,)).fetchall()
        return self._attach_mitre([_row_to_alert(r) for r in rows])

    # ------------------------------------------------------------------ dashboard (Pass 5, FR-15/16)
    def kpis(self, now: float | None = None) -> Kpis:
        now = now or time.time()
        conn = self._conn()
        total = self.count_logs()
        last_hr = int(conn.execute("SELECT count(*) FROM logs WHERE ts >= ?", (now - 3600,)).fetchone()[0])
        counts = self.count_alerts_by_status()
        crit = int(conn.execute(
            "SELECT count(*) FROM alerts WHERE severity = 'CRITICAL' AND status != 'Resolved'").fetchone()[0])
        row = conn.execute("SELECT title FROM alerts WHERE severity = 'CRITICAL' AND status != 'Resolved' "
                           "ORDER BY created_at DESC, id DESC LIMIT 1").fetchone()
        return Kpis(total_logs=total, logs_last_hour=last_hr, open_alerts=counts["Open"],
                    in_progress_alerts=counts["In Progress"], critical_active=crit,
                    latest_critical_title=row[0] if row else None)

    def trend_buckets(self, range_s: int, bucket_s: int, now: float | None = None) -> TrendSeries:
        """Log and alert counts per bucket for the dashboard chart (alerts also split by category)."""
        now = now or time.time()
        n = max(1, int(range_s // bucket_s))
        end = (int(now) // bucket_s + 1) * bucket_s          # align buckets to wall-clock boundaries
        start = end - n * bucket_s
        conn = self._conn()
        logs = [0] * n
        for b, c in conn.execute("SELECT CAST((ts - ?) / ? AS INTEGER) AS b, count(*) FROM logs "
                                 "WHERE ts >= ? AND ts < ? GROUP BY b", (start, bucket_s, start, end)):
            if 0 <= b < n:
                logs[b] = int(c)
        alerts = [0] * n
        by_cat: list[dict[str, int]] = [{} for _ in range(n)]
        for b, cat, c in conn.execute(
                "SELECT CAST((created_at - ?) / ? AS INTEGER) AS b, category, count(*) FROM alerts "
                "WHERE created_at >= ? AND created_at < ? GROUP BY b, category", (start, bucket_s, start, end)):
            if 0 <= b < n:
                alerts[b] += int(c)
                by_cat[b][cat] = int(c)
        return TrendSeries(bucket_starts=[float(start + i * bucket_s) for i in range(n)], logs=logs, alerts=alerts,
                           alerts_by_category=by_cat)

    def alerts_by_category(self, range_s: int | None, now: float | None = None) -> dict[str, int]:
        now = now or time.time()
        if range_s:
            rows = self._conn().execute("SELECT category, count(*) FROM alerts WHERE created_at >= ? "
                                        "GROUP BY category", (now - range_s,)).fetchall()
        else:
            rows = self._conn().execute("SELECT category, count(*) FROM alerts GROUP BY category").fetchall()
        return {r[0]: int(r[1]) for r in rows}

    def recent_alerts(self, limit: int = 10, severity: str | None = None) -> list[SecurityAlert]:
        if severity:
            rows = self._conn().execute("SELECT * FROM alerts WHERE severity = ? ORDER BY created_at DESC, id DESC "
                                        "LIMIT ?", (severity, limit)).fetchall()
        else:
            rows = self._conn().execute("SELECT * FROM alerts ORDER BY created_at DESC, id DESC LIMIT ?",
                                        (limit,)).fetchall()
        return self._attach_mitre([_row_to_alert(r) for r in rows])

    # ------------------------------------------------------------------ retention (Pass 5, ASR-06)
    def count_logs_by_severity(self) -> dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "WARNING": 0, "INFO": 0}
        for sev, n in self._conn().execute("SELECT severity, count(*) FROM logs GROUP BY severity"):
            counts[sev] = int(n)
        return counts

    def count_purgeable(self, severities: Iterable[str] = ("INFO",)) -> int:
        """Logs that retention may delete: given severities and not linked to any alert as evidence."""
        sev = list(severities)
        marks = ",".join("?" * len(sev))
        return int(self._conn().execute(
            f"SELECT count(*) FROM logs WHERE severity IN ({marks}) "
            "AND NOT EXISTS (SELECT 1 FROM alert_log_links l WHERE l.log_id = logs.id)", sev).fetchone()[0])

    def purge_oldest_logs(self, n: int, severities: Iterable[str] = ("INFO",), chunk: int = 5000) -> int:
        """Delete up to ``n`` of the oldest purgeable logs (never alert evidence), then reclaim pages.

        Alerts, notes, scan results and the audit log are never touched. Short chunked
        transactions keep the ingestion pipeline's writes flowing meanwhile.
        """
        sev = list(severities)
        marks = ",".join("?" * len(sev))
        removed = 0
        while removed < n:
            take = min(chunk, n - removed)
            with self.transaction() as conn:
                cur = conn.execute(
                    f"DELETE FROM logs WHERE id IN (SELECT id FROM logs WHERE severity IN ({marks}) "
                    "AND NOT EXISTS (SELECT 1 FROM alert_log_links l WHERE l.log_id = logs.id) "
                    "ORDER BY ts ASC, id ASC LIMIT ?)", [*sev, take])
                got = cur.rowcount
            removed += got
            if got < take:
                break
        if removed:
            self.incremental_vacuum()
        return removed

    def incremental_vacuum(self) -> None:
        with self._write_lock:
            self._conn().execute("PRAGMA incremental_vacuum")

    def find_active_alert_by_dedup(self, keys: Iterable[str]) -> SecurityAlert | None:
        """Most recent non-Resolved alert carrying one of ``keys`` as dedup_key."""
        key_list = list(keys)
        if not key_list:
            return None
        marks = ",".join("?" * len(key_list))
        row = self._conn().execute(
            f"SELECT * FROM alerts WHERE dedup_key IN ({marks}) AND status != 'Resolved' "
            f"ORDER BY id DESC LIMIT 1", key_list).fetchone()
        return _row_to_alert(row) if row else None

    # ------------------------------------------------------------------ scan results (Pass 3, FR-09..12)
    def insert_scan_result(self, r: ScanResult) -> int:
        if not r.scanned_at:
            r.scanned_at = time.time()
        with self.transaction() as conn:
            cur = conn.execute(
                """INSERT INTO scan_results(batch_id, scanned_at, file_path, file_name, file_size, file_type,
                       sha256, verdict, hash_match_id, yara_matches, duration_ms, error, alert_id)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (r.batch_id, r.scanned_at, r.file_path, r.file_name, r.file_size, r.file_type, r.sha256,
                 r.verdict, r.hash_match_id, json.dumps([m.to_dict() for m in r.yara_matches], ensure_ascii=False),
                 r.duration_ms, r.error, r.alert_id),
            )
            r.id = int(cur.lastrowid)
        return r.id

    def get_scan_result(self, scan_id: int) -> ScanResult | None:
        row = self._conn().execute("SELECT * FROM scan_results WHERE id = ?", (scan_id,)).fetchone()
        return _row_to_scan(row) if row else None

    def get_scan_results(self, ids: Iterable[int]) -> list[ScanResult]:
        id_list = [int(i) for i in ids]
        out: list[ScanResult] = []
        for start in range(0, len(id_list), 500):
            chunk = id_list[start:start + 500]
            marks = ",".join("?" * len(chunk))
            out.extend(_row_to_scan(r) for r in self._conn().execute(
                f"SELECT * FROM scan_results WHERE id IN ({marks})", chunk))
        order = {sid: i for i, sid in enumerate(id_list)}
        out.sort(key=lambda s: order.get(s.id or 0, 0))
        return out

    def latest_scan_for_path(self, path: str) -> ScanResult | None:
        row = self._conn().execute(
            "SELECT * FROM scan_results WHERE file_path = ? ORDER BY scanned_at DESC, id DESC LIMIT 1", (path,)
        ).fetchone()
        return _row_to_scan(row) if row else None

    def attach_scan_alert(self, scan_id: int, alert_id: int) -> None:
        with self.transaction() as conn:
            conn.execute("UPDATE scan_results SET alert_id = ? WHERE id = ?", (alert_id, scan_id))
            conn.execute("UPDATE alerts SET scan_id = COALESCE(scan_id, ?) WHERE id = ?", (scan_id, alert_id))

    def set_alert_scan(self, alert_id: int, scan_id: int) -> None:
        """Link an alert to a scan without re-pointing the scan's own alert."""
        with self.transaction() as conn:
            conn.execute("UPDATE alerts SET scan_id = COALESCE(scan_id, ?) WHERE id = ?", (scan_id, alert_id))

    def get_alert(self, alert_id: int) -> SecurityAlert | None:
        row = self._conn().execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return None
        alert = _row_to_alert(row)
        alert.mitre = self.get_alert_mitre(alert.id)
        self._attach_incidents([alert])
        return alert

    def add_note(self, alert_id: int, author_role: str, body: str, created_at: float | None = None) -> Note:
        note = Note(alert_id=alert_id, author_role=author_role, body=body,
                    created_at=created_at if created_at is not None else time.time())
        with self.transaction() as conn:
            cur = conn.execute(
                "INSERT INTO incident_notes(alert_id, created_at, author_role, body) VALUES (?, ?, ?, ?)",
                (note.alert_id, note.created_at, note.author_role, note.body),
            )
            note.id = int(cur.lastrowid)
        return note

    def list_notes(self, alert_id: int) -> list[Note]:
        rows = self._conn().execute(
            "SELECT * FROM incident_notes WHERE alert_id = ? ORDER BY created_at DESC, id DESC",
            (alert_id,),
        ).fetchall()
        return [Note(alert_id=r["alert_id"], author_role=r["author_role"], body=r["body"],
                     created_at=r["created_at"], id=r["id"]) for r in rows]

    # ------------------------------------------------------------------ audit log (US-SEC-04)
    def append_audit(self, action: str, details: str, actor: str | None = None) -> AuditEntry:
        actor = actor or _current_actor()
        with self.transaction() as conn:
            row = conn.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev = row[0] if row else GENESIS_HASH
            ts = time.time()
            entry = AuditEntry(ts=ts, action=action, actor=actor, details=details, prev_hash=prev,
                               entry_hash=audit_hash(prev, ts, action, actor, details))
            cur = conn.execute(
                "INSERT INTO audit_log(ts, action, actor, details, prev_hash, entry_hash) VALUES (?,?,?,?,?,?)",
                (entry.ts, entry.action, entry.actor, entry.details, entry.prev_hash, entry.entry_hash),
            )
            entry.id = int(cur.lastrowid)
        for listener in list(self.audit_listeners):
            try:
                listener(entry.to_dict())
            except Exception:  # pragma: no cover - listener bugs must not break auditing
                log.exception("audit listener failed")
        return entry

    def list_audit(self, limit: int = 200) -> list[AuditEntry]:
        rows = self._conn().execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [_row_to_audit(r) for r in rows]

    def verify_audit_chain(self) -> bool:
        prev = GENESIS_HASH
        for r in self._conn().execute("SELECT * FROM audit_log ORDER BY id ASC"):
            if r["prev_hash"] != prev:
                return False
            expected = audit_hash(r["prev_hash"], r["ts"], r["action"], r["actor"], r["details"])
            if r["entry_hash"] != expected:
                return False
            prev = r["entry_hash"]
        return True

    # ------------------------------------------------------------------ hash list (FR-11)
    def upsert_hashes(self, rows: Iterable[tuple[str, str | None]], source_file: str) -> int:
        now = time.time()
        data = [(sha.lower(), label, source_file, now) for sha, label in rows]
        if not data:
            return 0
        with self.transaction() as conn:
            before = conn.total_changes
            conn.executemany(
                "INSERT OR IGNORE INTO malicious_hashes(sha256, label, source_file, imported_at) VALUES (?,?,?,?)",
                data,
            )
            return conn.total_changes - before

    def count_hashes(self) -> int:
        return int(self._conn().execute("SELECT count(*) FROM malicious_hashes").fetchone()[0])

    def lookup_hash(self, sha256: str) -> int | None:
        row = self._conn().execute(
            "SELECT id FROM malicious_hashes WHERE sha256 = ?", (sha256.lower(),)
        ).fetchone()
        return int(row[0]) if row else None

    # ------------------------------------------------------------------ YARA rule files (FR-22)
    def upsert_rule_file(self, info: RuleFileInfo) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO yara_rule_files(file_name, path, rule_count, status, error, last_compiled_at, imported_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(file_name) DO UPDATE SET
                  path = excluded.path,
                  rule_count = excluded.rule_count,
                  status = excluded.status,
                  error = excluded.error,
                  last_compiled_at = excluded.last_compiled_at,
                  imported_at = COALESCE(excluded.imported_at, yara_rule_files.imported_at)
                """,
                (info.file_name, info.path, info.rule_count, info.status, info.error,
                 info.last_compiled_at, info.imported_at),
            )

    def prune_rule_files(self, keep_names: Iterable[str]) -> int:
        keep = list(keep_names)
        with self.transaction() as conn:
            if keep:
                marks = ",".join("?" * len(keep))
                cur = conn.execute(f"DELETE FROM yara_rule_files WHERE file_name NOT IN ({marks})", keep)
            else:
                cur = conn.execute("DELETE FROM yara_rule_files")
            return cur.rowcount

    def list_rule_files(self) -> list[RuleFileInfo]:
        rows = self._conn().execute("SELECT * FROM yara_rule_files ORDER BY file_name").fetchall()
        return [
            RuleFileInfo(file_name=r["file_name"], path=r["path"], rule_count=r["rule_count"],
                         status=r["status"], last_compiled_at=r["last_compiled_at"], error=r["error"],
                         imported_at=r["imported_at"], id=r["id"])
            for r in rows
        ]

    def sum_active_rules(self) -> int:
        row = self._conn().execute(
            "SELECT COALESCE(SUM(rule_count), 0) FROM yara_rule_files WHERE status = 'Valid'"
        ).fetchone()
        return int(row[0])

    # ------------------------------------------------------------------ collector cursors (ASR-08)
    def get_collector_cursor(self, collector: str, channel: str) -> str | None:
        row = self._conn().execute(
            "SELECT cursor FROM collector_state WHERE collector = ? AND channel = ?", (collector, channel)
        ).fetchone()
        return row[0] if row else None

    def set_collector_cursor(self, collector: str, channel: str, cursor: str) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO collector_state(collector, channel, cursor, updated_at) VALUES (?, ?, ?, ?)
                ON CONFLICT(collector, channel) DO UPDATE SET cursor = excluded.cursor, updated_at = excluded.updated_at
                """,
                (collector, channel, cursor, time.time()),
            )


# ---------------------------------------------------------------------- row mappers
def _row_to_log(r: sqlite3.Row) -> LogEvent:
    return LogEvent(
        id=r["id"], ts=r["ts"], ingested_at=r["ingested_at"], severity=r["severity"],
        os_source=r["os_source"], channel=r["channel"], event_id=r["event_id"],
        event_label=r["event_label"], category=r["category"], host=r["host"], host_os=r["host_os"],
        source_ip=r["source_ip"], username=r["username"], process=r["process"],
        file_path=r["file_path"], summary=r["summary"], raw=r["raw"], rule_match=r["rule_match"],
        origin=r["origin"], ingest_source=r["ingest_source"], dst_ip=r["dst_ip"], pid=r["pid"],
        command_line=r["command_line"], import_job=r["import_job"],
    )


def _row_to_alert(r: sqlite3.Row) -> SecurityAlert:
    return SecurityAlert(**{k: r[k] for k in ("id", *_ALERT_COLUMNS)})


def _write_mitre(conn: sqlite3.Connection, alert_id: int, tags: list[MitreTag]) -> None:
    if tags:
        conn.executemany(
            "INSERT OR IGNORE INTO alert_mitre(alert_id, tactic, technique_id, is_primary) VALUES (?, ?, ?, ?)",
            [(alert_id, t.tactic, t.technique_id, 1 if t.primary else 0) for t in tags])


def _row_to_scan(r: sqlite3.Row) -> ScanResult:
    try:
        matches = [YaraMatch(**m) for m in json.loads(r["yara_matches"] or "[]")]
    except (TypeError, ValueError):
        matches = []
    return ScanResult(
        id=r["id"], batch_id=r["batch_id"], scanned_at=r["scanned_at"], file_path=r["file_path"],
        file_name=r["file_name"], file_size=r["file_size"], file_type=r["file_type"], sha256=r["sha256"],
        verdict=r["verdict"], hash_match_id=r["hash_match_id"], yara_matches=matches,
        duration_ms=r["duration_ms"], error=r["error"], alert_id=r["alert_id"],
    )


def _row_to_audit(r: sqlite3.Row) -> AuditEntry:
    return AuditEntry(id=r["id"], ts=r["ts"], action=r["action"], actor=r["actor"],
                      details=r["details"], prev_hash=r["prev_hash"], entry_hash=r["entry_hash"])
