"""Background execution helpers (plan §3.3).

``run_db(fn, *args, on_result=..., on_error=..., owner=...)`` runs ``fn`` on the
global QThreadPool. Results come back through a GUI-thread ``_Relay`` QObject, so
callbacks *always* execute on the GUI thread (queued connection) and are dropped
automatically if ``owner`` has been destroyed.

``SystemMonitorWorker`` samples psutil + SQLite stats on its own QThread.
"""
from __future__ import annotations

import logging
import os
import threading
import traceback
from collections.abc import Callable
from typing import Any

import psutil
from PySide6.QtCore import QObject, QRunnable, QThread, QThreadPool, QTimer, Signal, Slot

from src.core.config_loader import ConfigRulesLoader
from src.core.database import Database
from src.core.event_bus import bus

log = logging.getLogger(__name__)

_ACTIVE: dict[int, "_Relay"] = {}
_ACTIVE_LOCK = threading.Lock()


class DbTaskSignals(QObject):
    result = Signal(object)
    error = Signal(str)
    finished = Signal()


class _Relay(QObject):
    """Lives on the GUI thread; receives worker signals via queued connections."""

    def __init__(self, key: int, signals: "DbTaskSignals", on_result: Callable[[Any], None] | None,
                 on_error: Callable[[str], None] | None, owner: QObject | None) -> None:
        super().__init__(owner)
        self._key = key
        self._signals = signals  # keep the emitter alive until delivery
        self._on_result = on_result
        self._on_error = on_error
        self.destroyed.connect(lambda *_: _release(key))

    @Slot(object)
    def deliver(self, value: Any) -> None:
        if self._on_result is not None:
            self._on_result(value)

    @Slot(str)
    def fail(self, message: str) -> None:
        if self._on_error is not None:
            self._on_error(message)
        else:
            log.error("Background task failed: %s", message)

    @Slot()
    def done(self) -> None:
        _release(self._key)
        self.deleteLater()


def _release(key: int) -> None:
    with _ACTIVE_LOCK:
        _ACTIVE.pop(key, None)


class DbTask(QRunnable):
    def __init__(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        super().__init__()
        self.fn, self.args, self.kwargs = fn, args, kwargs
        self.signals = DbTaskSignals()
        self.setAutoDelete(True)  # the pool owns the runnable

    def run(self) -> None:
        try:
            value = self.fn(*self.args, **self.kwargs)
        except Exception as exc:  # report, never crash the pool thread
            log.exception("Background task %s failed", getattr(self.fn, "__qualname__", self.fn))
            self.signals.error.emit(f"{type(exc).__name__}: {exc}\n{traceback.format_exc(limit=3)}")
        else:
            self.signals.result.emit(value)
        finally:
            self.signals.finished.emit()


def run_db(fn: Callable[..., Any], *args: Any, on_result: Callable[[Any], None] | None = None,
           on_error: Callable[[str], None] | None = None, owner: QObject | None = None,
           pool: QThreadPool | None = None, **kwargs: Any) -> DbTask:
    """Run ``fn(*args, **kwargs)`` off the GUI thread. Must be called from the GUI thread."""
    task = DbTask(fn, *args, **kwargs)
    key = id(task)
    relay = _Relay(key, task.signals, on_result, on_error, owner)
    task.signals.result.connect(relay.deliver)
    task.signals.error.connect(relay.fail)
    task.signals.finished.connect(relay.done)
    with _ACTIVE_LOCK:
        _ACTIVE[key] = relay
    (pool or QThreadPool.globalInstance()).start(task)
    return task


def active_task_count() -> int:
    with _ACTIVE_LOCK:
        return len(_ACTIVE)


class SystemMonitorWorker(QObject):
    """Samples host CPU, process RSS, host RAM %, DB rows and open alerts (conflict C6)."""

    def __init__(self, db: Database, config: ConfigRulesLoader, interval_ms: int = 1000) -> None:
        super().__init__()
        self._db = db
        self._config = config
        self._interval = interval_ms
        self._timer: QTimer | None = None
        self._proc = psutil.Process(os.getpid())
        self._tick_no = 0

    @Slot()
    def start(self) -> None:
        psutil.cpu_percent(interval=None)  # prime the counter
        self._timer = QTimer(self)
        self._timer.setInterval(self._interval)
        self._timer.timeout.connect(self._tick)
        self._timer.start()
        self._tick()

    @Slot()
    def stop(self) -> None:
        if self._timer is not None:
            self._timer.stop()

    @Slot()
    def _tick(self) -> None:
        b = bus()
        try:
            b.system_stats.emit(float(psutil.cpu_percent(interval=None)),
                                int(self._proc.memory_info().rss),
                                float(psutil.virtual_memory().percent))
            if self._tick_no % 2 == 0:
                cap = int(self._config.thresholds["app"]["db_row_cap"])
                disk = float(psutil.disk_usage(str(self._db.path.parent)).percent)
                b.db_stats.emit(self._db.count_logs(), cap, disk)
                b.open_alert_count.emit(self._db.count_open_alerts())
        except Exception:
            log.exception("system monitor tick failed")
        self._tick_no += 1


class MonitorThread:
    """Owns the SystemMonitorWorker QThread lifecycle."""

    def __init__(self, db: Database, config: ConfigRulesLoader) -> None:
        self.thread = QThread()
        self.thread.setObjectName("SystemMonitor")
        self.worker = SystemMonitorWorker(db, config)
        self.worker.moveToThread(self.thread)
        self.thread.started.connect(self.worker.start)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        if self.thread.isRunning():
            from PySide6.QtCore import QMetaObject, Qt
            QMetaObject.invokeMethod(self.worker, "stop", Qt.ConnectionType.BlockingQueuedConnection)
            self.thread.quit()
            self.thread.wait(3000)
