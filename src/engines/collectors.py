"""OS log collectors — producers feeding the ingestion queue (plan §5.2).

* ``WindowsChannelCollector`` — one thread per Event Log channel, pull-model
  ``EvtSubscribe`` (signal event) with an ``EventRecordID`` XPath cursor.
* ``SyslogFileCollector`` — tails one syslog file (rotation-aware, cursor ``inode:offset``).
* ``TempFolderWatcher`` — watchdog observer over the configured temp/download folders.

Every collector runs a supervised loop (``BaseCollector``): on an unexpected error it
reports ``Reconnecting``, retries with 0.5 → 1 → 2 → 4 → 5 s backoff (capped at
``reconnect_max_seconds``, US-AVA-02) and writes an audit entry once it recovers.
``sink`` is a blocking queue put, so a full queue applies backpressure instead of
silently dropping logs (ASR-02).

Qt-free: status changes go through a plain callback the pipeline bridges to the EventBus.
"""
from __future__ import annotations

import getpass
import glob
import logging
import os
import platform
import re
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from src.core.database import Database
from src.engines.parsers import WINDOWS_MAPPED_IDS, RawRecord, local_hostname

log = logging.getLogger(__name__)

Sink = Callable[[RawRecord], bool]                   # returns False when the pipeline is stopping
StatusCallback = Callable[[str, str, str], None]     # name, state, detail

ACTIVE, DEGRADED, RECONNECTING, PAUSED, STOPPED, UNAVAILABLE = (
    "Active", "Degraded", "Reconnecting", "Paused", "Stopped", "Unavailable")


class CollectorDegraded(Exception):
    """Source reachable only partially / not permitted (e.g. Security log without admin, C8)."""


class CollectorUnavailable(Exception):
    """Source does not exist on this machine (e.g. Sysmon not installed) — skipped quietly."""


class _ReconnectRequested(Exception):
    pass


class _InjectedFault(RuntimeError):
    pass


def local_os_label() -> str:
    if sys.platform == "win32":
        try:
            build = sys.getwindowsversion().build
            return "Windows 11" if build >= 22000 else f"Windows {platform.release()}"
        except Exception:  # pragma: no cover
            return "Windows"
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return platform.system() or "Linux"


# ---------------------------------------------------------------------------------- base
class BaseCollector:
    """Supervised producer thread. Subclasses implement ``_open`` / ``_poll`` / ``_close``."""

    collector_id = "base"

    def __init__(self, name: str, sink: Sink, on_status: StatusCallback, db: Database | None = None,
                 poll_interval: float = 0.25, reconnect_max: float = 5.0,
                 degraded_retry: float = 60.0) -> None:
        self.name = name
        self._sink = sink
        self._on_status = on_status
        self.db = db
        self.poll_interval = poll_interval
        self.reconnect_max = reconnect_max
        self.degraded_retry = degraded_retry
        self.state = STOPPED
        self.detail = ""
        self._stop = threading.Event()
        self._paused = threading.Event()
        self._reconnect = threading.Event()
        self._fault = threading.Event()
        self._thread: threading.Thread | None = None
        self.recoveries = 0

    # -- control -------------------------------------------------------------------------
    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name=f"collector:{self.name}", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 3.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)

    def pause(self) -> None:
        self._paused.set()

    def resume(self) -> None:
        self._paused.clear()

    def reconnect(self) -> None:
        self._reconnect.set()

    def inject_fault(self) -> None:
        """Test hook: make the running loop crash once (simulates a killed reader)."""
        self._fault.set()

    @property
    def alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def stopping(self) -> bool:
        return self._stop.is_set()

    # -- subclass API ----------------------------------------------------------------------
    def _open(self) -> str:
        """Acquire the source; return the steady-state detail text."""
        raise NotImplementedError

    def _poll(self) -> None:
        """Read what is available, push to the sink, and wait ≤ poll_interval."""
        raise NotImplementedError

    def _close(self) -> None:
        """Release handles (must be idempotent)."""

    # -- supervision -----------------------------------------------------------------------
    def _set_state(self, state: str, detail: str = "") -> None:
        if (state, detail) == (self.state, self.detail):
            return
        self.state, self.detail = state, detail
        try:
            self._on_status(self.name, state, detail)
        except Exception:  # pragma: no cover
            log.exception("collector status callback failed")

    def _emit(self, rec: RawRecord) -> bool:
        return self._sink(rec)

    def _audit(self, action: str, details: str) -> None:
        if self.db is None:
            return
        try:
            self.db.append_audit(action, details, actor="system")
        except Exception:  # pragma: no cover
            log.exception("audit write failed")

    def _run(self) -> None:
        backoff = 0.5
        failures = 0
        while not self._stop.is_set():
            try:
                steady_detail = self._open()
                if failures:
                    self.recoveries += 1
                    log.info("%s recovered after %d failure(s)", self.name, failures)
                    self._audit("COLLECTOR_RECONNECT",
                                f"{self.name} collector reconnected (after {failures} failure"
                                f"{'s' if failures != 1 else ''})")
                failures, backoff = 0, 0.5
                self._set_state(ACTIVE, steady_detail)
                while not self._stop.is_set():
                    if self._reconnect.is_set():
                        self._reconnect.clear()
                        raise _ReconnectRequested()
                    if self._fault.is_set():
                        self._fault.clear()
                        raise _InjectedFault("collector thread killed (test hook)")
                    if self._paused.is_set():
                        self._set_state(PAUSED, "Collection paused by analyst")
                        self._stop.wait(self.poll_interval)
                        continue
                    if self.state == PAUSED:
                        self._set_state(ACTIVE, steady_detail)
                    self._poll()
            except _ReconnectRequested:
                self._safe_close()
                self._set_state(RECONNECTING, "Reconnect requested")
                continue  # manual reconnects are audited by the pipeline manager
            except CollectorUnavailable as exc:
                self._safe_close()
                log.info("%s unavailable: %s", self.name, exc)
                self._set_state(UNAVAILABLE, str(exc))
                return
            except CollectorDegraded as exc:
                self._safe_close()
                (log.debug if self.state == DEGRADED else log.warning)("%s degraded: %s", self.name, exc)
                self._set_state(DEGRADED, str(exc))
                self._stop.wait(self.degraded_retry)
                continue
            except Exception as exc:
                self._safe_close()
                failures += 1
                if not isinstance(exc, _InjectedFault):
                    log.warning("%s failed (%s); reconnecting in %.1fs", self.name, exc, backoff)
                else:
                    log.info("%s: %s", self.name, exc)
                self._set_state(RECONNECTING, f"{type(exc).__name__}: {exc}"[:200])
                self._stop.wait(backoff)
                backoff = min(backoff * 2, self.reconnect_max)
                continue
            finally:
                if self._stop.is_set():
                    self._safe_close()
        self._set_state(STOPPED, "")

    def _safe_close(self) -> None:
        try:
            self._close()
        except Exception:  # pragma: no cover
            log.debug("%s close failed", self.name, exc_info=True)


# ---------------------------------------------------------------------------------- Windows
_RECORD_ID_RE = re.compile(r"<EventRecordID>(\d+)</EventRecordID>")
_EVENT_ID_RE = re.compile(r"<EventID[^>]*>(\d+)</EventID>")
_PROVIDER_RE = re.compile(r"<Provider Name=['\"]([^'\"]+)['\"]")
_FIRST_RUN_LOOKBACK_MS = 15 * 60 * 1000  # first run: "now minus 15 min", no full backfill

_CHANNEL_SHORT = {
    "Microsoft-Windows-PowerShell/Operational": "PowerShell",
    "Microsoft-Windows-Sysmon/Operational": "Sysmon",
    "Microsoft-Windows-Windows Defender/Operational": "Defender",
}


def _xml_attr(value: str) -> str:
    return value.replace("&", "&amp;").replace("'", "&apos;").replace("<", "&lt;")


def windows_channel_label(channel: str) -> str:
    return f"Windows · {_CHANNEL_SHORT.get(channel, channel)}"


class WindowsChannelCollector(BaseCollector):
    collector_id = "windows"

    def __init__(self, channel: str, sink: Sink, on_status: StatusCallback, db: Database | None = None,
                 **kw: Any) -> None:
        super().__init__(windows_channel_label(channel), sink, on_status, db, **kw)
        self.channel = channel
        self.host_os = local_os_label()
        self._sub: Any = None
        self._signal: Any = None
        self._last_record: int | None = None   # in-memory high-water (records already queued)
        self._publishers: dict[str, Any] = {}

    def _open(self) -> str:
        import pywintypes
        import win32event
        import win32evtlog

        cursor = self.db.get_collector_cursor(self.collector_id, self.channel) if self.db else None
        last = max(int(cursor) if cursor else 0, self._last_record or 0)
        self._signal = win32event.CreateEvent(None, True, True, None)  # manual reset, start signalled
        try:
            if last:
                # Resume with a bookmark. An "EventRecordID > N" XPath filter on a live subscription
                # delivers the backlog but then never signals new events, so collection silently stops.
                # If the bookmarked record has been overwritten, Windows starts at the oldest record.
                bookmark = win32evtlog.EvtCreateBookmark(
                    f"<BookmarkList><Bookmark Channel='{_xml_attr(self.channel)}' RecordId='{last}' "
                    f"IsCurrent='true'/></BookmarkList>")
                self._sub = win32evtlog.EvtSubscribe(
                    self.channel, win32evtlog.EvtSubscribeStartAfterBookmark,
                    SignalEvent=self._signal, Bookmark=bookmark)
            else:
                query = f"*[System[TimeCreated[timediff(@SystemTime) <= {_FIRST_RUN_LOOKBACK_MS}]]]"
                self._sub = win32evtlog.EvtSubscribe(
                    self.channel, win32evtlog.EvtSubscribeStartAtOldestRecord,
                    SignalEvent=self._signal, Query=query)
        except pywintypes.error as exc:
            if exc.winerror == 5:
                raise CollectorDegraded(
                    f"Access denied to the {self.channel} log — Run as Administrator for Security log") from exc
            if exc.winerror in (15007, 15002, 2):
                raise CollectorUnavailable(f"Channel {self.channel} is not installed on this machine") from exc
            raise
        return f"Subscribed to {self.channel}" + (f" (resuming after record {last})" if last else "")

    def _close(self) -> None:
        self._sub = None   # pywin32 closes EVT_HANDLEs on garbage collection
        if self._signal is not None:
            try:
                import win32api
                win32api.CloseHandle(self._signal)
            except Exception:  # pragma: no cover
                pass
            self._signal = None

    def _format_message(self, handle: Any, provider: str | None) -> str | None:
        if not provider:
            return None
        import pywintypes
        import win32evtlog
        meta = self._publishers.get(provider, False)
        if meta is False:
            try:
                meta = win32evtlog.EvtOpenPublisherMetadata(provider)
            except pywintypes.error:
                meta = None
            self._publishers[provider] = meta
        if meta is None:
            return None
        try:
            msg = win32evtlog.EvtFormatMessage(meta, handle, win32evtlog.EvtFormatMessageEvent)
        except pywintypes.error:
            return None
        return msg[:2000] if msg else None

    def _poll(self) -> None:
        import win32event
        import win32evtlog

        rc = win32event.WaitForSingleObject(self._signal, int(self.poll_interval * 1000))
        if rc != win32event.WAIT_OBJECT_0:
            return
        win32event.ResetEvent(self._signal)  # reset first, then drain: nothing slips through
        while not self._stop.is_set():
            handles = win32evtlog.EvtNext(self._sub, 64, 0, 0)
            if not handles:
                return
            for h in handles:
                xml = win32evtlog.EvtRender(h, win32evtlog.EvtRenderEventXml)
                rid_m = _RECORD_ID_RE.search(xml)
                rid = int(rid_m.group(1)) if rid_m else None
                meta: dict[str, Any] = {}
                eid_m = _EVENT_ID_RE.search(xml)
                if eid_m and eid_m.group(1) not in WINDOWS_MAPPED_IDS:
                    prov_m = _PROVIDER_RE.search(xml)
                    msg = self._format_message(h, prov_m.group(1) if prov_m else None)
                    if msg:
                        meta["message"] = msg
                rec = RawRecord(kind="windows", payload=xml, channel=self.channel, host=local_hostname(),
                                host_os=self.host_os, meta=meta,
                                cursor=(self.collector_id, self.channel, str(rid)) if rid else None)
                if not self._emit(rec):
                    return
                if rid:
                    self._last_record = rid
            if self._paused.is_set() or self._reconnect.is_set():
                win32event.SetEvent(self._signal)  # come back for the rest
                return


# ---------------------------------------------------------------------------------- Linux syslog tail
class SyslogFileCollector(BaseCollector):
    """Tails one text log. Works on any OS (unit-tested on Windows with temp files)."""

    collector_id = "linux"

    def __init__(self, path: str | os.PathLike[str], sink: Sink, on_status: StatusCallback,
                 db: Database | None = None, start_at_end: bool = True, **kw: Any) -> None:
        self.path = str(path)
        super().__init__(f"Linux · {Path(self.path).name}", sink, on_status, db, **kw)
        self.start_at_end = start_at_end
        self.host_os = local_os_label() if sys.platform.startswith("linux") else "Linux"
        self._fh: Any = None
        self._ino: int | None = None
        self._offset = 0
        self._buf = b""
        self._mem_cursor: tuple[int, int] | None = None

    def _open(self) -> str:
        try:
            st = os.stat(self.path)
            fh = open(self.path, "rb")  # noqa: SIM115 - closed in _close
        except PermissionError as exc:
            raise CollectorDegraded(f"Permission denied reading {self.path} (add the user to the adm group)") from exc
        except FileNotFoundError as exc:
            raise CollectorUnavailable(f"{self.path} does not exist") from exc
        self._fh, self._ino, self._buf = fh, int(st.st_ino), b""
        cursor = self._mem_cursor
        if cursor is None and self.db is not None:
            stored = self.db.get_collector_cursor(self.collector_id, self.path)
            if stored and ":" in stored:
                ino, off = stored.split(":", 1)
                cursor = (int(ino), int(off))
        if cursor is not None and cursor[0] == self._ino and cursor[1] <= st.st_size:
            self._offset = cursor[1]
        elif cursor is not None:
            self._offset = 0          # rotated/truncated since the cursor was written
        else:
            self._offset = st.st_size if self.start_at_end else 0
        fh.seek(self._offset)
        return f"Tailing {self.path}"

    def _close(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            finally:
                self._fh = None

    def _poll(self) -> None:
        chunk = self._fh.read(65536)
        if chunk:
            self._buf += chunk
            *lines, self._buf = self._buf.split(b"\n")
            for line in lines:
                self._offset += len(line) + 1
                self._mem_cursor = (self._ino, self._offset)
                rec = RawRecord(kind="linux", payload=line.decode("utf-8", "replace"),
                                channel=Path(self.path).name, host_os=self.host_os,
                                cursor=(self.collector_id, self.path, f"{self._ino}:{self._offset}"))
                if not self._emit(rec):
                    return
            return
        # EOF — detect rotation (new inode) or truncation, then wait.
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            self._stop.wait(self.poll_interval)   # between rename and re-create
            return
        if int(st.st_ino) != self._ino or st.st_size < self._offset:
            log.info("%s rotated; reopening from start", self.path)
            self._close()
            self._mem_cursor = (int(st.st_ino), 0)
            self._open()
            return
        self._stop.wait(self.poll_interval)


# ---------------------------------------------------------------------------------- temp folder watcher
def expand_watch_paths(patterns: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for pat in patterns:
        expanded = os.path.expanduser(os.path.expandvars(pat))
        if "%" in expanded or "$" in expanded:
            continue  # unresolved variable on this OS
        candidates = glob.glob(expanded) if any(ch in expanded for ch in "*?[") else [expanded]
        for c in candidates:
            if not os.path.isdir(c):
                continue
            key = os.path.normcase(os.path.realpath(c))
            if key not in seen:
                seen.add(key)
                out.append(c)
    return out


class TempFolderWatcher(BaseCollector):
    """watchdog observer → 'file' RawRecords for risky extensions in temp/download folders."""

    collector_id = "watchdog"

    def __init__(self, thresholds: dict[str, Any], sink: Sink, on_status: StatusCallback,
                 db: Database | None = None, **kw: Any) -> None:
        super().__init__("Temp Folder Watcher", sink, on_status, db, **kw)
        self._cfg_lock = threading.Lock()
        self._patterns: list[str] = []
        self._extensions: tuple[str, ...] = ()
        self.configure(thresholds)
        self._observer: Any = None
        self.watched: list[str] = []
        self._user = _safe_user()
        self._host_os = local_os_label()

    def configure(self, thresholds: dict[str, Any]) -> None:
        td = thresholds.get("temp_drops", {})
        pc = thresholds.get("persistence", {})
        with self._cfg_lock:
            self._patterns = list(td.get("watch_paths", [])) if td.get("enabled", True) else []
            self._extensions = tuple(e.lower() for e in td.get("risky_extensions", []))
            # Startup folders (T1547.001): every new file matters, not only risky extensions.
            self._persist_patterns = list(pc.get("watch_paths", [])) if pc.get("enabled", True) else []
            self._persist_roots: set[str] = set()

    def reconfigure(self, thresholds: dict[str, Any]) -> None:
        """Hot-reload on thresholds_changed: restart the observer with the new paths.

        A watcher that stopped as unavailable (no folder existed, or watching was off) has no
        thread left to reconnect, so it is started again with the new settings."""
        self.configure(thresholds)
        if self.alive:
            self.reconnect()
        elif self._thread is not None and self.state == UNAVAILABLE and not self.stopping:
            self.start()

    def _open(self) -> str:
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer

        watcher = self

        class _Handler(FileSystemEventHandler):
            def on_created(self, event: Any) -> None:
                if not event.is_directory:
                    watcher._on_file(event.src_path, "created")

            def on_moved(self, event: Any) -> None:
                if not event.is_directory:
                    watcher._on_file(event.dest_path, "moved", src=event.src_path)

        with self._cfg_lock:
            patterns = list(self._patterns)
            persist_patterns = list(self._persist_patterns)
            persist = expand_watch_paths(persist_patterns)
            self._persist_roots = {os.path.normcase(os.path.abspath(p)) for p in persist}
        if not patterns and not persist_patterns:
            raise CollectorUnavailable("Temp-drop and Startup folder watching are turned off")
        paths = expand_watch_paths(patterns + persist_patterns)
        if not paths:
            raise CollectorUnavailable("No configured temp/download or Startup folders exist on this machine")
        observer = Observer()
        handler = _Handler()
        watched, failed = [], []
        for p in paths:
            try:
                observer.schedule(handler, p, recursive=False)
                watched.append(p)
            except OSError as exc:
                failed.append(f"{p}: {exc.strerror or exc}")
        if not watched:
            raise CollectorDegraded("; ".join(failed))
        observer.start()
        self._observer, self.watched = observer, watched
        detail = f"Watching {len(watched)} folder(s): " + ", ".join(watched)
        if failed:
            detail += " — skipped " + "; ".join(failed)
        return detail

    def _close(self) -> None:
        if self._observer is not None:
            obs, self._observer = self._observer, None
            obs.stop()
            obs.join(2.0)

    def _poll(self) -> None:
        if self._observer is not None and not self._observer.is_alive():
            raise RuntimeError("watchdog observer stopped unexpectedly")
        self._stop.wait(self.poll_interval)

    def _on_file(self, path: str, event: str, src: str | None = None) -> None:
        if self._paused.is_set() or self._stop.is_set():
            return
        with self._cfg_lock:
            exts = self._extensions
            persist_roots = self._persist_roots
        in_startup = os.path.normcase(os.path.abspath(os.path.dirname(path))) in persist_roots
        if exts and not in_startup and not path.lower().endswith(exts):
            return
        try:
            size: int | None = os.path.getsize(path)
        except OSError:
            size = None
        root = os.path.dirname(path)
        payload = {"event": event, "path": path, "size": size, "watch_root": root, "user": self._user,
                   "ts": time.time()}
        if src:
            payload["src_path"] = src
        self._emit(RawRecord(kind="file", payload=payload, channel="watchdog", host=local_hostname(),
                             host_os=self._host_os))


def _safe_user() -> str | None:
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover
        return None


# ---------------------------------------------------------------------------------- factory
def build_default_collectors(thresholds: dict[str, Any], sink: Sink, on_status: StatusCallback,
                             db: Database | None) -> list[BaseCollector]:
    """Collectors for the current platform, from ``thresholds.yaml`` (collectors / temp_drops)."""
    ccfg = thresholds.get("collectors", {})
    kw = dict(poll_interval=max(0.05, ccfg.get("poll_interval_ms", 250) / 1000.0),
              reconnect_max=float(ccfg.get("reconnect_max_seconds", 5)))
    out: list[BaseCollector] = []
    if sys.platform == "win32":
        for ch in ccfg.get("windows_channels", []):
            out.append(WindowsChannelCollector(ch, sink, on_status, db, **kw))
    elif sys.platform.startswith("linux"):
        for path in ccfg.get("linux_files", []):
            if os.path.exists(path):
                out.append(SyslogFileCollector(path, sink, on_status, db, **kw))
    # Always built, so turning temp-drop or Startup watching on later works without a restart.
    out.append(TempFolderWatcher(thresholds, sink, on_status, db, **kw))
    return out
