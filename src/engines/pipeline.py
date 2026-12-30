"""Asynchronous, burst-tolerant ingestion pipeline (plan §5.3, Report §9.4 / ASR-01/02).

    collectors (producer threads) ──put──▶ queue.Queue(maxsize=queue_max) ──▶ PipelineConsumer
                                                                          parse → detection hook
                                                                          → db.insert_logs (batch)
                                                                          → bus().logs_ingested

* Backpressure: producers block on a full queue; nothing is dropped silently.
* Exactly-once across restarts: collector cursors are committed in the same
  transaction as the rows they produced.
* Malformed records go to ``logs/parser_errors.log`` and the pipeline keeps going (US-REL-03).
* The detection hook is ``None`` in Pass 2; Pass 4 plugs ``DetectionEngine`` in here.
"""
from __future__ import annotations

import logging
import queue
import sqlite3
import threading
import time
from collections import deque
from collections.abc import Callable
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Protocol

from PySide6.QtCore import QObject

from src.core import paths
from src.core.config_loader import ConfigRulesLoader
from src.core.database import Database
from src.core.event_bus import bus
from src.core.models import LogEvent
from src.engines.collectors import BaseCollector, build_default_collectors
from src.engines.parsers import ParseError, RawRecord, parse_record

log = logging.getLogger(__name__)


class DetectionHook(Protocol):  # implemented by DetectionCoordinator (Pass 4)
    def before_insert(self, events: list[LogEvent]) -> Any: ...      # evaluate + annotate rows (ASR-03)
    def after_insert(self, pending: Any) -> None: ...                # commit alerts once rows have ids


# ---------------------------------------------------------------------------------- parser error log
_PARSER_LOGGERS: dict[str, logging.Logger] = {}


def parser_error_logger(path: Path) -> logging.Logger:
    key = str(path)
    lg = _PARSER_LOGGERS.get(key)
    if lg is None:
        path.parent.mkdir(parents=True, exist_ok=True)
        lg = logging.getLogger(f"cerberus.parser_errors.{len(_PARSER_LOGGERS)}")
        lg.propagate = False
        lg.setLevel(logging.INFO)
        handler = RotatingFileHandler(path, maxBytes=2_000_000, backupCount=3, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(message)s"))
        lg.addHandler(handler)
        _PARSER_LOGGERS[key] = lg
    return lg


def close_parser_logs() -> None:
    for lg in _PARSER_LOGGERS.values():
        for h in list(lg.handlers):
            h.close()
            lg.removeHandler(h)
    _PARSER_LOGGERS.clear()


# ---------------------------------------------------------------------------------- consumer
class PipelineConsumer:
    """Drains the queue in batches on its own thread (``PipelineConsumer`` thread)."""

    def __init__(self, db: Database, q: queue.Queue[RawRecord], batch_size: int, flush_interval: float,
                 detection: DetectionHook | None, parser_log: logging.Logger,
                 emit_rows: Callable[[list[dict[str, Any]]], None],
                 emit_rate: Callable[[float], None]) -> None:
        self.db = db
        self.q = q
        self.batch_size = max(1, batch_size)
        self.flush_interval = max(0.01, flush_interval)
        self.detection = detection
        self._parser_log = parser_log
        self._emit_rows = emit_rows
        self._emit_rate = emit_rate
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._arrivals: deque[tuple[float, int]] = deque()
        self._latencies: deque[float] = deque(maxlen=2000)
        self._last_rate_emit = 0.0
        self.processed = 0
        self.inserted = 0
        self.parse_errors = 0
        self.insert_failures = 0
        self.lock = threading.Lock()

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="PipelineConsumer", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 10.0) -> None:
        """Drain whatever is queued, then exit."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)

    @property
    def alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _loop(self) -> None:
        warm = getattr(self.detection, "warm_up", None)
        if callable(warm):  # refill detection windows from stored failures before new events (restart)
            try:
                warm()
            except Exception:
                log.exception("detection warm-up failed")
        while True:
            try:
                first = self.q.get(timeout=self.flush_interval)
            except queue.Empty:
                self._maybe_emit_rate(force_zero_check=True)
                if self._stop.is_set():
                    break
                continue
            batch = [first]
            # Adaptive batching: during a burst take bigger transactions (cheaper per row).
            limit = self.batch_size * 4 if self.q.qsize() > self.batch_size * 4 else self.batch_size
            while len(batch) < limit:
                try:
                    batch.append(self.q.get_nowait())
                except queue.Empty:
                    break
            try:
                self._process(batch)
            except Exception:  # never let one bad batch kill ingestion
                log.exception("pipeline batch failed")
            finally:
                for _ in batch:
                    self.q.task_done()
            self._maybe_emit_rate()

    # -- batch -----------------------------------------------------------------------------
    def _process(self, batch: list[RawRecord]) -> None:
        events: list[LogEvent] = []
        received: list[float] = []
        cursors: dict[tuple[str, str], str] = {}
        for rec in batch:
            if rec.cursor:
                cursors[(rec.cursor[0], rec.cursor[1])] = rec.cursor[2]
            try:
                ev = parse_record(rec)
            except ParseError as exc:
                self._log_parse_error(rec, str(exc))
                continue
            except Exception as exc:  # parser bug: log the record, keep going
                self._log_parse_error(rec, f"{type(exc).__name__}: {exc}")
                continue
            if ev is not None:
                ev.origin = "live"
                if rec.meta.get("ingest_source"):
                    ev.ingest_source = rec.meta["ingest_source"]
                events.append(ev)
                received.append(rec.received_at)

        pending = None
        if events and self.detection is not None:
            try:
                pending = self.detection.before_insert(events)   # rule_match stamped before storage
            except Exception:
                log.exception("detection (evaluate) failed")
        self._insert(events, cursors)
        if pending is not None:
            try:
                self.detection.after_insert(pending)              # alerts committed immediately (US-REL-04)
            except Exception:
                log.exception("detection (commit) failed")
        now = time.time()
        with self.lock:
            self.processed += len(batch)
            self.inserted += len(events)
            self._arrivals.append((time.monotonic(), len(batch)))
            for r in received:
                self._latencies.append(max(0.0, now - r))
        if events:
            self._emit_rows([_row_payload(e) for e in events])

    def _insert(self, events: list[LogEvent], cursors: dict[tuple[str, str], str]) -> None:
        if not events and not cursors:
            return
        delay = 0.05
        for attempt in range(1, 9):
            try:
                self.db.insert_logs(events, cursors)
                return
            except sqlite3.OperationalError as exc:  # e.g. database is locked by a long reader/writer
                log.warning("insert_logs attempt %d failed: %s", attempt, exc)
                time.sleep(delay)
                delay = min(delay * 2, 2.0)
        self.insert_failures += len(events)
        log.error("Dropping batch of %d events after repeated insert failures", len(events))

    def _log_parse_error(self, rec: RawRecord, error: str) -> None:
        self.parse_errors += 1
        stamp = datetime.now().isoformat(timespec="milliseconds")
        self._parser_log.info("%s | %s/%s | %s | %s", stamp, rec.kind, rec.channel or "-",
                              repr(rec.payload)[:2000], error)

    # -- telemetry ---------------------------------------------------------------------------
    def rate(self, window: float = 2.0) -> float:
        now = time.monotonic()
        with self.lock:
            while self._arrivals and now - self._arrivals[0][0] > window:
                self._arrivals.popleft()
            n = sum(c for _, c in self._arrivals)
        return n / window

    def latency_p95_ms(self) -> float:
        with self.lock:
            data = sorted(self._latencies)
        if not data:
            return 0.0
        return data[min(len(data) - 1, int(len(data) * 0.95))] * 1000.0

    def _maybe_emit_rate(self, force_zero_check: bool = False) -> None:
        now = time.monotonic()
        if now - self._last_rate_emit >= 0.5:
            self._last_rate_emit = now
            try:
                self._emit_rate(self.rate())
            except Exception:  # pragma: no cover
                log.debug("rate emit failed", exc_info=True)


def _row_payload(ev: LogEvent) -> dict[str, Any]:
    """Light row dict for live-tail consumers (raw payload is fetched on demand)."""
    return {
        "id": ev.id, "ts": ev.ts, "severity": ev.severity, "os_source": ev.os_source,
        "category": ev.category, "summary": ev.summary, "channel": ev.channel, "event_id": ev.event_id,
        "event_label": ev.event_label, "host": ev.host, "source_ip": ev.source_ip,
        "username": ev.username, "process": ev.process, "file_path": ev.file_path,
        "rule_match": ev.rule_match, "ingest_source": ev.ingest_source,
    }


# ---------------------------------------------------------------------------------- manager
class LogPipelineManager(QObject):
    """Owns collectors + consumer and starts/stops them together (Report §9.4 composition)."""

    def __init__(self, db: Database, config: ConfigRulesLoader, detection: DetectionHook | None = None,
                 scanner: Any = None,
                 collector_factory: Callable[["LogPipelineManager"], list[BaseCollector]] | None = None,
                 parser_error_path: Path | None = None, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.db = db
        self.config = config
        self.detection = detection
        self.scanner = scanner  # Pass 3: auto-scan of temp drops
        cfg = config.thresholds.get("pipeline", {})
        self.queue_max = int(cfg.get("queue_max", 100_000))
        self.q: queue.Queue[RawRecord] = queue.Queue(maxsize=self.queue_max)
        self._collector_factory = collector_factory
        self.collectors: list[BaseCollector] = []
        self.high_water = 0
        self._hw_warned = 0.0
        self._accepting = threading.Event()
        self._lock = threading.Lock()
        self.status_map: dict[str, tuple[str, str]] = {}
        self.consumer = PipelineConsumer(
            db, self.q, int(cfg.get("batch_size", 500)), int(cfg.get("flush_interval_ms", 250)) / 1000.0,
            detection, parser_error_logger(parser_error_path or paths.PARSER_ERROR_LOG_PATH),
            emit_rows=lambda rows: bus().logs_ingested.emit(rows),
            emit_rate=lambda r: bus().ingest_rate.emit(float(r)),
        )
        self.started = False
        bus().thresholds_changed.connect(self._on_thresholds_changed)

    # -- lifecycle ---------------------------------------------------------------------------
    def start(self) -> None:
        with self._lock:
            if self.started:
                return
            self.started = True
            self._accepting.set()
            self.consumer.start()
            factory = self._collector_factory or (lambda mgr: build_default_collectors(
                mgr.config.thresholds, mgr.sink, mgr._on_status, mgr.db))
            self.collectors = factory(self)
            for c in self.collectors:
                c.start()
        log.info("Ingestion pipeline started with %d collector(s): %s", len(self.collectors),
                 ", ".join(c.name for c in self.collectors) or "none")

    def stop(self, timeout: float = 10.0) -> None:
        with self._lock:
            if not self.started:
                return
            self.started = False
        self._accepting.clear()
        for c in self.collectors:
            c.stop(timeout=3.0)
        self.consumer.stop(timeout)
        log.info("Ingestion pipeline stopped (processed=%d inserted=%d parse_errors=%d)",
                 self.consumer.processed, self.consumer.inserted, self.consumer.parse_errors)

    # -- producer side -------------------------------------------------------------------------
    def sink(self, rec: RawRecord) -> bool:
        """Blocking put used by collectors: applies backpressure, never drops (ASR-02)."""
        while self._accepting.is_set():
            try:
                self.q.put(rec, timeout=0.5)
            except queue.Full:
                self._note_high_water(force=True)
                continue
            self._note_high_water()
            return True
        return False

    def submit_raw(self, rec: RawRecord, timeout: float | None = None) -> None:
        """Enqueue one record (tests and the mock generator). Blocks while the queue is full."""
        self.q.put(rec, timeout=timeout)
        self._note_high_water()

    def offer_many(self, recs: list[RawRecord], timeout: float = 1.0) -> bool:
        """All-or-nothing enqueue for the remote listener: refuses (returns False) when the pipeline is
        stopped or the queue cannot take the whole batch, so the agent can retry later (HTTP 503)."""
        if not self._accepting.is_set():
            return False
        if self.q.maxsize > 0 and self.q.maxsize - self.q.qsize() < len(recs):
            self._note_high_water(force=True)
            return False
        deadline = time.monotonic() + timeout
        for rec in recs:              # the capacity check above makes a wait here rare and short
            self.q.put(rec, timeout=max(0.05, deadline - time.monotonic()))
        self._note_high_water()
        return True

    def _note_high_water(self, force: bool = False) -> None:
        size = self.q.qsize()
        if size > self.high_water:
            self.high_water = size
        if (force or size >= 0.8 * self.queue_max) and time.monotonic() - self._hw_warned > 10:
            self._hw_warned = time.monotonic()
            log.warning("Ingestion queue high-water mark: %d / %d (producers throttled)", size, self.queue_max)

    def wait_idle(self, timeout: float = 30.0) -> bool:
        """Block until every queued record has been processed (tests)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.q.unfinished_tasks == 0:
                return True
            time.sleep(0.02)
        return False

    # -- collector control (TopBar pill, plan §5.7) ------------------------------------------
    def pause_collectors(self, actor: str | None = None) -> None:
        for c in self.collectors:
            c.pause()
        self.db.append_audit("COLLECTOR_PAUSE", "Log collection paused", actor)

    def resume_collectors(self, actor: str | None = None) -> None:
        for c in self.collectors:
            c.resume()
        self.db.append_audit("COLLECTOR_RESUME", "Log collection resumed", actor)

    def reconnect(self, actor: str | None = None) -> None:
        for c in self.collectors:
            if c.alive:
                c.reconnect()
            elif c.state not in ("Unavailable",):
                c.start()
        self.db.append_audit("COLLECTOR_RECONNECT",
                             f"Collectors reconnected by analyst ({len(self.collectors)} sources)", actor)

    def _on_status(self, name: str, state: str, detail: str) -> None:
        self.status_map[name] = (state, detail)
        bus().collector_status.emit(name, state, detail)

    def status(self) -> dict[str, tuple[str, str]]:
        return dict(self.status_map)

    def stats(self) -> dict[str, Any]:
        c = self.consumer
        return {"queued": self.q.qsize(), "processed": c.processed, "inserted": c.inserted,
                "parse_errors": c.parse_errors, "insert_failures": c.insert_failures,
                "rate": c.rate(), "latency_p95_ms": c.latency_p95_ms(), "high_water": self.high_water}

    def _on_thresholds_changed(self, thresholds: dict[str, Any]) -> None:
        engine = getattr(self.detection, "engine", None)
        if engine is not None:
            engine.update_thresholds(thresholds)   # hot reload; window state is kept (FR-21)
        for c in self.collectors:
            reconf = getattr(c, "reconfigure", None)
            if callable(reconf):
                reconf(thresholds)
