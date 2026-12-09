"""Log retention (plan §8.1, ASR-06, US-SCA-04).

* **auto-cap**: more than ``app.db_row_cap`` rows → purge the oldest INFO logs (then
  WARNING if still needed) down to ``target_fill_ratio × cap``.
* **auto-disk**: disk usage ≥ ``retention.disk_cleanup_percent`` (and the database is ≥ 1 % of the
  volume, so purging can actually help) → purge in batches of
  ``manual_purge_batch`` until below the threshold or nothing purgeable remains.
* **manual**: ``run_manual(n)`` behind Settings → "Run Manual Cleanup Now" (6E).

Never touches alerts, notes, scan results, the audit log, or logs linked to an alert as
evidence. Every purge is audited and announced with ``bus().cleanup_done``. Runs on its
own thread; the check is a plain method so it is unit-testable without timers.
"""
from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from typing import Any

import psutil

from src.core.config_loader import ConfigRulesLoader
from src.core.database import Database
from src.core.event_bus import bus

log = logging.getLogger(__name__)

PURGE_ORDER: tuple[tuple[str, ...], ...] = (("INFO",), ("WARNING",))
MAX_DISK_ROUNDS = 40
# Disk-pressure purges only run when the database is a meaningful share of the volume (≥ 1 %);
# otherwise deleting logs cannot relieve the disk and would just destroy evidence.
MIN_DB_SHARE_FOR_DISK_PURGE = 0.01


class RetentionManager:
    def __init__(self, db: Database, config: ConfigRulesLoader,
                 disk_percent: Callable[[], float] | None = None,
                 disk_total: Callable[[], int] | None = None) -> None:
        self.db = db
        self.config = config
        self._disk_percent = disk_percent or (lambda: float(psutil.disk_usage(str(db.path.parent)).percent))
        self._disk_total = disk_total or (lambda: int(psutil.disk_usage(str(db.path.parent)).total))
        self._disk_warned = -1e9
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()     # one purge at a time (auto vs. manual)
        self.last_run: dict[str, Any] = {}

    # ------------------------------------------------------------------ config
    def _cfg(self) -> tuple[int, dict[str, Any]]:
        th = self.config.thresholds
        return int(th.get("app", {}).get("db_row_cap", 500_000)), dict(th.get("retention", {}))

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="RetentionWorker", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout)

    def trigger(self) -> None:
        """Run a check now (e.g. right after the row cap changed)."""
        self._wake.set()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.check_once()
            except Exception:
                log.exception("retention check failed")
            _cap, cfg = self._cfg()
            self._wake.wait(max(5, int(cfg.get("check_interval_seconds", 60))))
            self._wake.clear()

    # ------------------------------------------------------------------ policy
    def check_once(self) -> tuple[int, str | None]:
        """One retention pass. Returns (rows purged, reason or None)."""
        cap, cfg = self._cfg()
        with self._lock:
            total = self.db.count_logs()
            if total > cap:
                target = int(cap * float(cfg.get("target_fill_ratio", 0.9)))
                purged = self._purge(total - target)
                self._announce(purged, "auto-cap",
                               f"Auto-cleanup (row cap): purged {purged:,} oldest logs "
                               f"({total:,} → {total - purged:,} rows, cap {cap:,})")
                return purged, "auto-cap"
            threshold = float(cfg.get("disk_cleanup_percent", 80))
            disk = self._disk_percent()
            if disk >= threshold and not self._db_is_meaningful_share():
                # The volume is full because of *other* data: purging this small database cannot bring usage
                # under the threshold and would only destroy evidence. Warn (rate-limited) and keep the logs.
                if time.monotonic() - self._disk_warned > 3600:
                    self._disk_warned = time.monotonic()
                    log.warning("Disk usage %.0f%% ≥ %.0f%% but %s is only %.2f%% of the volume — not purging logs; "
                                "free space elsewhere on the drive.", disk, threshold, self.db.path.name,
                                self._db_share() * 100)
                self.last_run = {"purged": 0, "reason": "auto-disk-skipped", "disk_percent": disk}
                return 0, None
            if disk >= threshold:
                batch = int(cfg.get("manual_purge_batch", 25_000))
                purged = 0
                for _ in range(MAX_DISK_ROUNDS):
                    got = self._purge(batch)
                    purged += got
                    if got == 0 or self._disk_percent() < threshold:
                        break
                self._announce(purged, "auto-disk",
                               f"Auto-cleanup (disk {disk:.0f}% ≥ {threshold:.0f}%): purged {purged:,} oldest logs")
                return purged, "auto-disk"
        return 0, None

    def _db_share(self) -> float:
        """Fraction of the volume occupied by the database (main file + WAL)."""
        try:
            total = float(self._disk_total())
            return self.db.db_file_size() / total if total else 0.0
        except Exception:
            return 0.0

    def _db_is_meaningful_share(self) -> bool:
        return self._db_share() >= MIN_DB_SHARE_FOR_DISK_PURGE

    def _purge(self, n: int) -> int:
        removed = 0
        for severities in PURGE_ORDER:      # INFO first, then WARNING only if still needed
            if removed >= n:
                break
            removed += self.db.purge_oldest_logs(n - removed, severities)
        return removed

    # ------------------------------------------------------------------ manual (6E)
    def purgeable_count(self, severities: tuple[str, ...] = ("INFO",)) -> int:
        return self.db.count_purgeable(severities)

    def manual_batch(self) -> int:
        """What the confirmation modal promises: min(manual_purge_batch, purgeable INFO rows)."""
        _cap, cfg = self._cfg()
        return min(int(cfg.get("manual_purge_batch", 25_000)), self.purgeable_count())

    def run_manual(self, n: int | None = None, actor: str | None = None) -> int:
        with self._lock:
            want = self.manual_batch() if n is None else int(n)
            purged = self.db.purge_oldest_logs(want, ("INFO",)) if want > 0 else 0
            self._announce(purged, "manual", f"Manual cleanup: purged {purged:,} oldest INFO logs", actor,
                           always=True)
            return purged

    def _announce(self, purged: int, reason: str, details: str, actor: str | None = None,
                  always: bool = False) -> None:
        self.last_run = {"purged": purged, "reason": reason}
        if not purged and not always:
            return
        log.info(details)
        action = "MANUAL_CLEANUP" if reason == "manual" else "AUTO_CLEANUP"
        try:
            self.db.append_audit(action, details, actor if reason == "manual" else "system")
        except Exception:
            log.exception("retention audit failed")
        bus().cleanup_done.emit(int(purged), reason)
