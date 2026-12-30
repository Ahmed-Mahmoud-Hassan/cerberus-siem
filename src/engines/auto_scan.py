"""Scan-on-suspicious-execution policy (FR-17). Qt-free, so it is unit-tested headless.

Two triggers feed :meth:`AutoScanPolicy.request`:

* ``rule_alert``: any detection alert whose event names a local file (``file_path``);
* ``user_writable_exec``: a process started from a user-writable folder (Temp, Downloads,
  AppData, Public, removable drives), configurable in ``thresholds.yaml → auto_scan``.

Guards, in order:

1. the file must exist (paths from other machines or deleted files are counted, not scanned);
2. **dedup**: the same path requested again within ``dedup_seconds`` joins the scan already
   queued or reuses its result;
3. **per-version cache**: path + size + mtime already scanned → the cached verdict is reused,
   so unchanged binaries are never rescanned;
4. **rate limit**: at most ``max_scans_per_minute`` new scans; the excess is counted and
   reported on the alert that asked.

The scanner calls :meth:`complete` with each result, which fills the cache and hands back
every alert waiting on that file.
"""
from __future__ import annotations

import fnmatch
import os
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any

DEFAULTS: dict[str, Any] = {
    "enabled": True,
    "on_rule_alerts": True,
    "on_user_writable_exec": True,
    "user_writable_paths": [
        "C:\\Users\\*\\AppData\\*", "C:\\Users\\*\\Downloads\\*", "C:\\Users\\Public\\*",
        "C:\\Windows\\Temp\\*", "%TEMP%\\*", "/tmp/*", "/var/tmp/*", "/dev/shm/*", "/home/*/Downloads/*",
    ],
    "removable_drives": True,
    "dedup_seconds": 60,
    "max_scans_per_minute": 30,
}

# Event categories whose file_path is the logon process, not a file the event is about.
SKIP_CATEGORIES = frozenset({"Authentication", "Auth Failure", "Account Management"})

SCAN, JOINED, CACHED, RATE_LIMITED, MISSING, DISABLED = (
    "scan", "joined", "cached", "rate_limited", "missing", "disabled")


@dataclass(slots=True)
class CachedResult:
    scan_id: int | None
    verdict: str
    sha256: str
    signatures: list[str]
    error: str | None
    scanned_at: float


@dataclass(slots=True)
class Decision:
    action: str                         # one of SCAN / JOINED / CACHED / RATE_LIMITED / MISSING / DISABLED
    path: str
    key: str = ""                       # normalized path (dedup key)
    version: tuple[int, int] | None = None
    cached: CachedResult | None = None


@dataclass(slots=True)
class _Pending:
    origins: list[int] = field(default_factory=list)
    version: tuple[int, int] | None = None
    requested_at: float = 0.0


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _removable_roots() -> list[str]:
    try:
        import psutil
        return [os.path.normcase(p.mountpoint) for p in psutil.disk_partitions(all=False)
                if "removable" in (p.opts or "").lower()]
    except Exception:  # noqa: BLE001 - best effort
        return []


class AutoScanPolicy:
    """Thread-safe: the pipeline consumer requests, the scanner thread completes."""

    CACHE_CAP = 4096
    REMOVABLE_REFRESH_S = 60.0

    def __init__(self, thresholds: dict[str, Any] | None = None, clock: Any = time.time) -> None:
        self._lock = threading.Lock()
        self._clock = clock
        self._pending: dict[str, _Pending] = {}
        self._recent: OrderedDict[str, tuple[float, CachedResult]] = OrderedDict()   # key → (when, result)
        self._cache: OrderedDict[tuple[str, int, int], CachedResult] = OrderedDict()
        self._scans: deque[float] = deque()
        self._removable: list[str] = []
        self._removable_at = -1e18
        self.stats: dict[str, int] = {k: 0 for k in ("requested", SCAN, JOINED, CACHED, RATE_LIMITED, MISSING,
                                                     DISABLED, "completed", "errors")}
        self.configure(thresholds or {})

    # ------------------------------------------------------------------ config
    def configure(self, thresholds: dict[str, Any]) -> None:
        c = {**DEFAULTS, **(thresholds.get("auto_scan") or {})}
        with self._lock:
            self.enabled = bool(c["enabled"])
            self.on_rule_alerts = bool(c["on_rule_alerts"])
            self.on_exec = bool(c["on_user_writable_exec"])
            self.removable = bool(c["removable_drives"])
            self.dedup_s = float(c["dedup_seconds"])
            self.max_per_minute = int(c["max_scans_per_minute"])
            pats = []
            for pat in c["user_writable_paths"]:
                expanded = os.path.expanduser(os.path.expandvars(str(pat)))
                if "%" in expanded or "$" in expanded:
                    continue                        # unresolved variable on this OS
                pats.append(os.path.normcase(expanded))
            self.patterns = pats

    def trigger_enabled(self, trigger: str) -> bool:
        if not self.enabled:
            return False
        return self.on_rule_alerts if trigger == "rule_alert" else self.on_exec

    # ------------------------------------------------------------------ path classification
    def is_user_writable(self, path: str) -> bool:
        if not path:
            return False
        norm = os.path.normcase(path)
        if any(fnmatch.fnmatchcase(norm, pat) for pat in self.patterns):
            return True
        if self.removable:
            now = self._clock()
            if now - self._removable_at > self.REMOVABLE_REFRESH_S:
                self._removable = _removable_roots()
                self._removable_at = now
            return any(norm.startswith(root) for root in self._removable if root)
        return False

    @staticmethod
    def eligible_event(ev: Any) -> bool:
        """Only events from this machine (paths from other hosts would name the wrong file) whose
        file_path is the subject of the event."""
        if ev is None:
            return True
        if getattr(ev, "ingest_source", "local_os") != "local_os":
            return False
        return getattr(ev, "category", None) not in SKIP_CATEGORIES

    # ------------------------------------------------------------------ request / complete
    def request(self, path: str, origin_alert_id: int | None, trigger: str = "rule_alert") -> Decision:
        with self._lock:
            self.stats["requested"] += 1
            if not self.trigger_enabled(trigger):
                self.stats[DISABLED] += 1
                return Decision(DISABLED, path)
            try:
                st = os.stat(path)
                exists = os.path.isfile(path)
            except OSError:
                exists = False
            if not exists:
                self.stats[MISSING] += 1
                return Decision(MISSING, path)
            key = _norm(path)
            version = (int(st.st_size), int(st.st_mtime_ns))
            now = self._clock()
            # 2. dedup window: join the queued scan, or reuse a result from the last dedup_seconds
            pend = self._pending.get(key)
            if pend is not None and now - pend.requested_at < max(self.dedup_s, 600.0):
                if origin_alert_id is not None and origin_alert_id not in pend.origins:
                    pend.origins.append(origin_alert_id)
                self.stats[JOINED] += 1
                return Decision(JOINED, path, key, version)
            recent = self._recent.get(key)
            if recent is not None and now - recent[0] < self.dedup_s:
                self.stats[CACHED] += 1
                return Decision(CACHED, path, key, version, recent[1])
            # 3. unchanged file version already scanned
            cached = self._cache.get((key, *version))
            if cached is not None:
                self._cache.move_to_end((key, *version))
                self.stats[CACHED] += 1
                return Decision(CACHED, path, key, version, cached)
            # 4. rate limit
            while self._scans and now - self._scans[0] >= 60.0:
                self._scans.popleft()
            if len(self._scans) >= self.max_per_minute:
                self.stats[RATE_LIMITED] += 1
                return Decision(RATE_LIMITED, path, key, version)
            self._scans.append(now)
            self._pending[key] = _Pending([origin_alert_id] if origin_alert_id is not None else [], version, now)
            self.stats[SCAN] += 1
            return Decision(SCAN, path, key, version)

    def complete(self, path: str, result: CachedResult, version: tuple[int, int] | None = None) -> list[int]:
        """Record a finished scan; returns the alert ids that were waiting on it."""
        key = _norm(path)
        with self._lock:
            pend = self._pending.pop(key, None)
            self.stats["completed"] += 1
            if result.error:
                self.stats["errors"] += 1
            else:                                     # errors (locked / missing) may succeed later
                ver = version or (pend.version if pend else None)
                if ver is not None:
                    self._cache[(key, *ver)] = result
                    self._cache.move_to_end((key, *ver))
                    while len(self._cache) > self.CACHE_CAP:
                        self._cache.popitem(last=False)
                self._recent[key] = (self._clock(), result)
                self._recent.move_to_end(key)
                while len(self._recent) > self.CACHE_CAP:
                    self._recent.popitem(last=False)
            return list(pend.origins) if pend else []

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return dict(self.stats)
