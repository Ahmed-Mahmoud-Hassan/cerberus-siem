"""Offline log import (FR-04): ``.evtx``, syslog ``.log`` (also ``.gz``), ``.csv`` and ``.json`` / JSONL.

Two passes, both on a worker thread (:class:`ImportJob`):

1. **Read**: the file is streamed record by record, parsed with the same parsers as live
   collection and stored with ``ingest_source='offline_import'`` and ``import_job=<id>``.
   Bad records are counted and sampled, never fatal. Cancelling here removes the partial rows.
2. **Detect** (optional, on by default): the job's rows are replayed *in time order* through a
   separate ``DetectionEngine`` in historical mode (decision 11), so old events never enter the
   live sliding windows and files exported newest-first (Event Viewer CSV) still work.

``prepare_import`` (hash, format, earlier imports of the same content, CSV preview) runs first
so the UI can ask before re-importing a file.
"""
from __future__ import annotations

import codecs
import csv
import gzip
import hashlib
import io
import json
import logging
import os
import re
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from PySide6.QtCore import QThread, Signal

from src.core.models import LogEvent
from src.engines.event_schema import SchemaError, event_from_object, normalize_severity
from src.engines.parsers import LinuxLogParser, ParseError, RawRecord, parse_record

log = logging.getLogger(__name__)

FORMATS = {".evtx": "evtx", ".log": "syslog", ".txt": "syslog", ".syslog": "syslog", ".csv": "csv",
           ".json": "json", ".jsonl": "json", ".ndjson": "json"}
FORMAT_LABELS = {"evtx": "Windows event log (.evtx)", "syslog": "Syslog text", "csv": "CSV", "json": "JSON"}
DEFAULT_MAX_MB = 1024
BATCH = 1000
ERROR_SAMPLES = 20
MAX_LINE = 1 << 20

# CSV target fields (mapping step). Required: timestamp + summary.
CSV_FIELDS: list[tuple[str, str, bool]] = [
    ("timestamp", "Timestamp", True), ("summary", "Message", True), ("severity", "Severity / Level", False),
    ("event_id", "Event ID", False), ("host", "Host / Computer", False), ("channel", "Log / Channel", False),
    ("provider", "Source / Provider", False), ("category", "Category", False), ("user", "User", False),
    ("src_ip", "Source IP", False), ("dst_ip", "Destination IP", False), ("process", "Process", False),
    ("pid", "PID", False), ("file_path", "File Path", False), ("command_line", "Command Line", False),
]
_CSV_ALIASES: dict[str, tuple[str, ...]] = {
    "timestamp": ("date and time", "timestamp", "time", "datetime", "date", "timecreated", "time created",
                  "systemtime", "@timestamp", "eventtime", "event time", "ts"),
    "summary": ("message", "summary", "msg", "description", "details", "text", ""),
    "severity": ("level", "severity", "leveldisplayname", "priority"),
    "event_id": ("event id", "eventid", "event_id", "id", "event code", "eventcode"),
    "host": ("computer", "host", "hostname", "machinename", "machine name", "computername"),
    "channel": ("log", "logname", "log name", "channel", "facility"),
    "provider": ("source", "providername", "provider", "provider name", "program", "application"),
    "category": ("task category", "category", "taskdisplayname", "task"),
    "user": ("user", "username", "user name", "account", "targetusername", "account name"),
    "src_ip": ("source ip", "src_ip", "ipaddress", "ip address", "client ip", "source_ip", "src"),
    "dst_ip": ("destination ip", "dst_ip", "dest_ip", "dst"),
    "process": ("process", "processname", "process name", "image", "exe"),
    "pid": ("pid", "process id", "processid"),
    "file_path": ("file path", "file_path", "path", "targetfilename", "filename"),
    "command_line": ("command line", "commandline", "command_line", "cmdline"),
}
# Date formats tried on a CSV's timestamp column, in order; the first that parses every sample wins.
_CSV_TIME_FORMATS = (
    None,                                   # ISO-8601 / epoch via event_schema.parse_timestamp
    "%m/%d/%Y %I:%M:%S %p", "%d/%m/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S",
    "%d.%m.%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%m/%d/%Y %H:%M", "%d/%m/%Y %H:%M",
    "%b %d %Y %H:%M:%S", "%d %b %Y %H:%M:%S", "%Y-%m-%d %H:%M:%S",
)


class ImportError_(RuntimeError):
    """The file cannot be imported at all (format, size, unreadable)."""


# ---------------------------------------------------------------------------------- preparation
@dataclass(slots=True)
class Prepared:
    path: str
    file_name: str
    size: int
    sha256: str
    fmt: str | None
    previous: list[dict[str, Any]] = field(default_factory=list)   # earlier completed imports, same SHA-256
    csv_headers: list[str] = field(default_factory=list)
    csv_preview: list[list[str]] = field(default_factory=list)
    csv_mapping: dict[str, int] = field(default_factory=dict)       # auto-detected target → column index
    csv_time_format: str | None = None
    csv_os: str = "Windows"
    error: str | None = None


def _sniff_text(path: Path) -> str | None:
    opener = gzip.open if path.suffix.lower() == ".gz" else open
    try:
        with opener(path, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return None
    if head.startswith(b"ElfFile\x00"):
        return "evtx"
    text = _decode_head(head).lstrip("\ufeff \r\n\t")
    if text.startswith(("{", "[")):
        return "json"
    first = text.splitlines()[0] if text else ""
    if re.match(r"^(?:<\d+>)?(?:\d?\s?\d{4}-\d\d-\d\dT|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d )", first):
        return "syslog"
    if first.count(",") >= 2:
        return "csv"
    return None


def _decode_head(head: bytes) -> str:
    if head.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return head.decode("utf-16", "replace")
    return head.decode("utf-8", "replace")


def detect_format(path: str | os.PathLike[str]) -> str | None:
    p = Path(path)
    name = p.name.lower()
    suffix = p.suffix.lower()
    if suffix == ".gz":
        inner = Path(name[:-3]).suffix.lower()
        return "syslog" if inner in ("", ".log", ".txt") or re.search(r"\.\d+$", name[:-3]) else FORMATS.get(inner)
    if suffix in FORMATS:
        return FORMATS[suffix]
    return _sniff_text(p)          # auth.log.1, secure, messages, …


def file_sha256(path: str | os.PathLike[str], cancelled: Callable[[], bool] | None = None) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
            if cancelled is not None and cancelled():
                raise InterruptedError("cancelled")
    return h.hexdigest()


def max_file_bytes(thresholds: dict[str, Any] | None) -> int:
    mb = (thresholds or {}).get("offline_import", {}).get("max_file_mb", DEFAULT_MAX_MB)
    return int(mb) * 1024 * 1024


def prepare_import(db: Any, path: str, thresholds: dict[str, Any] | None = None) -> Prepared:
    """Worker-thread step before the dialog: size check, hash, format, earlier imports, CSV preview."""
    p = Path(path)
    try:
        size = p.stat().st_size
    except OSError as exc:
        raise ImportError_(f"Cannot read {p.name}: {exc.strerror or exc}") from exc
    if not p.is_file():
        raise ImportError_(f"{p.name} is not a file")
    limit = max_file_bytes(thresholds)
    if size > limit:
        raise ImportError_(f"{p.name} is {size / 1048576:,.0f} MB; the import limit is {limit // 1048576:,} MB "
                           "(offline_import.max_file_mb in thresholds.yaml)")
    fmt = detect_format(p)
    prep = Prepared(path=str(p), file_name=p.name, size=size, sha256=file_sha256(p), fmt=fmt)
    if fmt is None:
        prep.error = (f"{p.name}: unrecognised format. Supported: .evtx, syslog text (.log), .csv, "
                      ".json / .jsonl")
    prep.previous = db.find_imports_by_sha(prep.sha256)
    if fmt == "csv":
        try:
            headers, rows = csv_preview(p)
        except (OSError, csv.Error, UnicodeError) as exc:
            prep.error = f"{p.name}: cannot read as CSV ({exc})"
        else:
            prep.csv_headers, prep.csv_preview = headers, rows
            prep.csv_mapping = auto_map(headers)
            ts_col = prep.csv_mapping.get("timestamp")
            if ts_col is not None:
                prep.csv_time_format = detect_time_format([r[ts_col] for r in rows if ts_col < len(r)])
            joined = " ".join(h.lower() for h in headers)
            prep.csv_os = "Linux" if any(w in joined for w in ("facility", "syslog", "program")) else "Windows"
    return prep


# ---------------------------------------------------------------------------------- CSV helpers
def _open_text(path: Path) -> io.TextIOWrapper:
    with open(path, "rb") as fh:
        head = fh.read(4)
    if head.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        enc = "utf-16"
    elif head.startswith(codecs.BOM_UTF8):
        enc = "utf-8-sig"
    else:
        enc = "utf-8"
    return open(path, encoding=enc, errors="replace", newline="")


def _csv_dialect(sample: str) -> type[csv.Dialect] | csv.Dialect:
    try:
        return csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        return csv.excel


def csv_preview(path: Path, n: int = 6) -> tuple[list[str], list[list[str]]]:
    with _open_text(path) as fh:
        sample = fh.read(16384)
        fh.seek(0)
        reader = csv.reader(fh, _csv_dialect(sample))
        headers = next(reader, [])
        rows = []
        for row in reader:
            if any(c.strip() for c in row):
                rows.append(row)
            if len(rows) >= n:
                break
    return [h.strip() for h in headers], rows


def auto_map(headers: list[str]) -> dict[str, int]:
    norm = [h.strip().lower().replace("_", " ") if h else "" for h in headers]
    mapping: dict[str, int] = {}
    used: set[int] = set()
    for target, aliases in _CSV_ALIASES.items():
        for alias in aliases:
            a = alias.replace("_", " ")
            idx = next((i for i, h in enumerate(norm) if h == a and i not in used), None)
            if idx is not None:
                mapping[target] = idx
                used.add(idx)
                break
    # Event Viewer CSV: the message is the last, unnamed column
    if "summary" not in mapping and headers and not headers[-1].strip():
        mapping["summary"] = len(headers) - 1
    return mapping


def _strptime(value: str, fmt: str | None) -> float:
    from src.engines.event_schema import parse_timestamp
    if fmt is None:
        return parse_timestamp(value)
    return datetime.strptime(value.strip(), fmt).timestamp()      # naive → local time


def detect_time_format(samples: list[str]) -> str | None:
    vals = [s for s in samples if s and s.strip()]
    for fmt in _CSV_TIME_FORMATS:
        try:
            for v in vals:
                _strptime(v, fmt)
        except (ValueError, ParseError):
            continue
        return fmt
    return None


# ---------------------------------------------------------------------------------- readers
Item = tuple[LogEvent | None, str | None]     # (event, None) | (None, error) | (None, None) = skip silently


class _Reader:
    total: int = 0                # records (evtx) or bytes (text) for the percentage

    def position(self) -> int:
        return 0

    def items(self) -> Iterator[Item]:
        raise NotImplementedError


class EvtxReader(_Reader):
    def __init__(self, path: Path) -> None:
        self.path = str(path)
        self._done = 0
        self._publishers: dict[str, Any] = {}
        try:
            import win32evtlog
            h = win32evtlog.EvtOpenLog(self.path, win32evtlog.EvtOpenFilePath, None)
            self.total = int(win32evtlog.EvtGetLogInfo(h, win32evtlog.EvtLogNumberOfLogRecords)[0])
        except ImportError as exc:
            raise ImportError_(".evtx files can only be read on Windows (pywin32)") from exc
        except Exception as exc:  # noqa: BLE001 - pywintypes.error
            raise ImportError_(f"Cannot open {Path(self.path).name} as an event log: {exc}") from exc

    def position(self) -> int:
        return self._done

    def _message(self, handle: Any, provider: str | None) -> str | None:
        if not provider:
            return None
        import win32evtlog
        meta = self._publishers.get(provider, False)
        if meta is False:
            try:
                meta = win32evtlog.EvtOpenPublisherMetadata(provider)
            except Exception:  # noqa: BLE001 - publisher not installed on this machine
                meta = None
            self._publishers[provider] = meta
        if meta is None:
            return None
        try:
            msg = win32evtlog.EvtFormatMessage(meta, handle, win32evtlog.EvtFormatMessageEvent)
        except Exception:  # noqa: BLE001
            return None
        return msg[:2000] if msg else None

    def items(self) -> Iterator[Item]:
        import win32evtlog
        from src.engines.collectors import _EVENT_ID_RE, _PROVIDER_RE, WINDOWS_MAPPED_IDS
        q = win32evtlog.EvtQuery(self.path, win32evtlog.EvtQueryFilePath | win32evtlog.EvtQueryForwardDirection, "*")
        while True:
            handles = win32evtlog.EvtNext(q, 256)
            if not handles:
                return
            for h in handles:
                self._done += 1
                try:
                    xml = win32evtlog.EvtRender(h, win32evtlog.EvtRenderEventXml)
                    meta: dict[str, Any] = {}
                    eid = _EVENT_ID_RE.search(xml)
                    if eid and eid.group(1) not in WINDOWS_MAPPED_IDS:
                        prov = _PROVIDER_RE.search(xml)
                        msg = self._message(h, prov.group(1) if prov else None)
                        if msg:
                            meta["message"] = msg
                    yield parse_record(RawRecord(kind="windows", payload=xml, meta=meta)), None
                except ParseError as exc:
                    yield None, str(exc)
                except Exception as exc:  # noqa: BLE001 - one bad record never stops the file
                    yield None, f"{type(exc).__name__}: {exc}"


class _TextReader(_Reader):
    def __init__(self, path: Path) -> None:
        self.path = path
        self.total = max(1, path.stat().st_size)
        self._raw = open(path, "rb")
        self._fh: Any = gzip.GzipFile(fileobj=self._raw) if path.suffix.lower() == ".gz" else self._raw

    def position(self) -> int:
        try:
            return self._raw.tell()
        except (OSError, ValueError):
            return 0

    def close(self) -> None:
        for f in (self._fh, self._raw):
            try:
                f.close()
            except Exception:  # noqa: BLE001
                pass

    def lines(self) -> Iterator[str]:
        first = True
        for raw in self._fh:
            if len(raw) > MAX_LINE:
                raw = raw[:MAX_LINE]
            text = raw.decode("utf-8", "replace")
            if first:
                text = text.lstrip("\ufeff")
                first = False
            yield text


class SyslogReader(_TextReader):
    def __init__(self, path: Path) -> None:
        super().__init__(path)
        mtime = path.stat().st_mtime
        self.parser = LinuxLogParser(now=lambda: mtime)       # year-less RFC3164 dates end at the file's mtime

    def items(self) -> Iterator[Item]:
        try:
            for line in self.lines():
                if not line.strip():
                    continue
                try:
                    yield self.parser.parse(RawRecord(kind="linux", payload=line, host_os="Linux")), None
                except ParseError as exc:
                    yield None, str(exc)
        finally:
            self.close()


class JsonReader(_TextReader):
    """JSON array (streamed), JSON Lines, a single object, or ``{"events": [...]}``."""

    CHUNK = 1 << 20

    def items(self) -> Iterator[Item]:
        try:
            text = codecs.getincrementaldecoder("utf-8")("replace")
            buf = ""
            while not buf.strip():
                chunk = self._fh.read(self.CHUNK)
                if not chunk:
                    return
                buf += text.decode(chunk)
            buf = buf.lstrip("\ufeff \r\n\t")
            if buf.startswith("["):
                yield from self._array(buf[1:], text)
            else:
                yield from self._lines_or_object(buf, text)
        finally:
            self.close()

    @staticmethod
    def _convert(obj: Any) -> Item:
        try:
            return event_from_object(obj, ingest_source="offline_import"), None
        except SchemaError as exc:
            return None, str(exc)
        except ParseError as exc:
            return None, str(exc)

    def _array(self, buf: str, text: Any) -> Iterator[Item]:
        dec = json.JSONDecoder()
        eof = False
        while True:
            buf = buf.lstrip(" \r\n\t,")
            if buf.startswith("]"):
                return
            try:
                obj, end = dec.raw_decode(buf)
            except ValueError as exc:
                if eof:
                    if buf.strip():
                        yield None, f"malformed JSON near: {buf[:60]!r} ({exc.msg})"
                    return
                chunk = self._fh.read(self.CHUNK)
                if not chunk:
                    eof = True
                    buf += text.decode(b"", final=True)
                else:
                    buf += text.decode(chunk)
                if len(buf) > 64 * self.CHUNK:
                    yield None, "a single JSON value is larger than 64 MB"
                    return
                continue
            buf = buf[end:]
            yield self._convert(obj)

    def _lines_or_object(self, buf: str, text: Any) -> Iterator[Item]:
        rest = buf + text.decode(self._fh.read(), final=True)
        stripped = rest.strip()
        try:                                     # one object (possibly pretty-printed over many lines)
            whole = json.loads(stripped)
        except ValueError:
            whole = None
        if isinstance(whole, dict):
            events = whole.get("events") if isinstance(whole.get("events"), list) else [whole]
            for obj in events:
                yield self._convert(obj)
            return
        for n, line in enumerate(stripped.splitlines(), 1):   # JSON Lines
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError as exc:
                yield None, f"line {n}: malformed JSON ({exc.msg})"
                continue
            yield self._convert(obj)


class CsvReader(_Reader):
    def __init__(self, path: Path, mapping: dict[str, int], time_format: str | None, os_source: str) -> None:
        for target, label_, required in CSV_FIELDS:
            if required and target not in mapping:
                raise ImportError_(f"CSV mapping: choose the {label_} column")
        self.path = path
        self.total = max(1, path.stat().st_size)
        self.mapping = mapping
        self.time_format = time_format
        self.os_source = os_source if os_source in ("Windows", "Linux") else "Windows"
        self._chars = 0

    def position(self) -> int:
        return min(self.total, self._chars)            # characters ≈ bytes; good enough for a progress bar

    def _counted(self, fh: Any) -> Iterator[str]:
        for line in fh:
            self._chars += len(line)
            yield line

    def items(self) -> Iterator[Item]:
        with _open_text(self.path) as fh:
            sample = fh.read(16384)
            fh.seek(0)
            reader = csv.reader(self._counted(fh), _csv_dialect(sample))
            headers = next(reader, [])
            for row in reader:
                if not any(c.strip() for c in row):
                    continue
                try:
                    yield self._row(headers, row), None
                except (SchemaError, ParseError, ValueError) as exc:
                    yield None, f"line {reader.line_num}: {exc}"

    def _row(self, headers: list[str], row: list[str]) -> LogEvent:
        def col(target: str) -> str | None:
            i = self.mapping.get(target)
            if i is None or i >= len(row):
                return None
            v = row[i].strip()
            return None if not v or v.lower() in _CSV_EMPTY else v
        stamp = col("timestamp")
        if stamp is None:
            raise SchemaError("timestamp: empty")
        try:
            ts = _strptime(stamp, self.time_format)
        except (ValueError, ParseError):
            raise SchemaError(f"timestamp: {stamp[:30]!r} does not match the chosen date format") from None
        try:
            sev = normalize_severity(col("severity"))
        except SchemaError:
            sev = "INFO"
        provider, channel = col("provider"), col("channel")
        obj: dict[str, Any] = {
            "timestamp": ts, "os_source": self.os_source, "severity": sev, "summary": col("summary"),
            "event_id": col("event_id"), "host": col("host"), "channel": channel or provider,
            "category": col("category") or (f"{provider} Event" if provider else "Imported Event"),
            "user": col("user"), "src_ip": col("src_ip"), "dst_ip": col("dst_ip"), "process": col("process"),
            "pid": col("pid"), "file_path": col("file_path"), "command_line": col("command_line"),
            "raw": {(h or f"column {i + 1}"): (row[i] if i < len(row) else "") for i, h in enumerate(headers)},
        }
        if obj["pid"] is not None and not str(obj["pid"]).lstrip("-").isdigit():
            obj["pid"] = None
        if (obj["category"] or "").lower().startswith("("):        # Event Viewer "(12288)" task numbers
            obj["category"] = f"{provider} Event" if provider else "Imported Event"
        ev = event_from_object({k: v for k, v in obj.items() if v is not None}, ingest_source="offline_import")
        if ev is None:
            raise SchemaError("empty event")
        if provider and not ev.event_label:
            ev.event_label = provider[:80]
        return ev


_CSV_EMPTY = {"none", "n/a", "na", "null", "-", "—"}      # placeholders exports write for "no value"


def open_reader(path: str, fmt: str, csv_mapping: dict[str, int] | None = None,
                csv_time_format: str | None = None, csv_os: str = "Windows") -> _Reader:
    p = Path(path)
    if fmt == "evtx":
        return EvtxReader(p)
    if fmt == "syslog":
        return SyslogReader(p)
    if fmt == "json":
        return JsonReader(p)
    if fmt == "csv":
        return CsvReader(p, csv_mapping or {}, csv_time_format, csv_os)
    raise ImportError_(f"unsupported format {fmt!r}")


# ---------------------------------------------------------------------------------- the job
@dataclass(slots=True)
class ImportOptions:
    path: str
    fmt: str
    sha256: str
    size: int
    detections: bool = True
    csv_mapping: dict[str, int] | None = None
    csv_time_format: str | None = None
    csv_os: str = "Windows"
    actor: str = "analyst"


@dataclass(slots=True)
class ImportProgress:
    phase: str                 # 'reading' | 'detecting'
    processed: int
    imported: int
    skipped: int
    percent: int
    alerts: int = 0


@dataclass(slots=True)
class ImportSummary:
    job_id: int | None
    status: str                # done | cancelled | failed
    file_name: str
    fmt: str
    processed: int = 0
    imported: int = 0
    skipped: int = 0
    alerts: int = 0
    first_ts: float | None = None
    last_ts: float | None = None
    detections: bool = True
    detections_complete: bool = True
    error: str | None = None
    samples: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    elapsed_s: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def run_import(db: Any, thresholds: dict[str, Any], controller: Any, opts: ImportOptions,
               progress: Callable[[ImportProgress], None] | None = None,
               cancelled: Callable[[], bool] | None = None) -> ImportSummary:
    """Qt-free import (unit-tested directly; :class:`ImportJob` runs it on a QThread)."""
    t0 = time.monotonic()
    is_cancelled = cancelled or (lambda: False)
    report = progress or (lambda _p: None)
    name = Path(opts.path).name
    summary = ImportSummary(job_id=None, status="failed", file_name=name, fmt=opts.fmt, detections=opts.detections)
    try:
        reader = open_reader(opts.path, opts.fmt, opts.csv_mapping, opts.csv_time_format, opts.csv_os)
    except ImportError_ as exc:
        summary.error = str(exc)
        return summary
    except OSError as exc:
        summary.error = f"Cannot open {name}: {exc.strerror or exc}"
        return summary
    job = db.create_import_job(opts.path, name, opts.sha256, opts.size, opts.fmt, opts.detections, opts.actor)
    summary.job_id = job
    batch: list[LogEvent] = []
    last_emit = 0.0
    now = time.time()

    def flush() -> None:
        if not batch:
            return
        for ev in batch:
            ev.ingest_source = "offline_import"
            ev.origin = "import"
            ev.import_job = job
            ev.ingested_at = now
        db.insert_logs(batch)
        summary.imported += len(batch)
        first, last = min(e.ts for e in batch), max(e.ts for e in batch)
        summary.first_ts = first if summary.first_ts is None else min(summary.first_ts, first)
        summary.last_ts = last if summary.last_ts is None else max(summary.last_ts, last)
        batch.clear()

    # ---- pass 1: read + store
    read_error: str | None = None
    try:
        for ev, err in reader.items():
            summary.processed += 1
            if err is not None:
                summary.skipped += 1
                if len(summary.samples) < ERROR_SAMPLES:
                    summary.samples.append(f"record {summary.processed}: {err}"[:300])
            elif ev is not None:
                batch.append(ev)
                if len(batch) >= BATCH:
                    flush()
            if summary.processed % 200 == 0:
                if is_cancelled():
                    break
                t = time.monotonic()
                if t - last_emit > 0.2:
                    last_emit = t
                    pct = int(100 * reader.position() / reader.total) if reader.total else 0
                    report(ImportProgress("reading", summary.processed, summary.imported + len(batch),
                                          summary.skipped, min(99, pct)))
        if not is_cancelled():
            flush()
    except Exception as exc:  # noqa: BLE001 - corrupt file tail, I/O error: keep what was read
        log.exception("Offline import of %s stopped while reading", name)
        read_error = f"{type(exc).__name__}: {exc}"
        try:
            flush()
        except Exception:  # noqa: BLE001
            log.exception("could not store the last batch")

    if is_cancelled():
        removed = db.delete_import_logs(job)
        summary.status, summary.imported = "cancelled", 0
        summary.notes.append(f"Import cancelled while reading; the {removed:,} row(s) already stored were removed.")
        return _finish(db, summary, t0, opts)
    if read_error and summary.imported == 0:
        db.delete_import_logs(job)
        summary.error = f"Could not read {name}: {read_error}"
        return _finish(db, summary, t0, opts)
    if read_error:
        summary.notes.append(f"Reading stopped early ({read_error}); the {summary.imported:,} events read before "
                             "that were kept.")
    report(ImportProgress("reading", summary.processed, summary.imported, summary.skipped, 100))
    summary.status = "done"

    # ---- pass 2: detections, in time order, separate engine (historical alerts)
    if opts.detections and summary.imported:
        summary.detections_complete = _detect(db, thresholds, controller, job, name, summary, report, is_cancelled)
        if not summary.detections_complete:
            summary.notes.append("Detections were stopped early; the logs are imported, alerts may be incomplete.")
    if opts.fmt == "csv" and summary.imported:
        summary.notes.append("CSV rows carry no event fields (e.g. logon type, target user), so field-based rules "
                             "can only use the mapped columns.")
    cap = int(thresholds.get("app", {}).get("db_row_cap", 500_000))
    try:
        total = db.count_logs()
    except Exception:  # noqa: BLE001
        total = 0
    if total > cap:
        summary.notes.append(f"The database now holds {total:,} rows, above its {cap:,} row cap: retention will "
                             "purge the oldest INFO rows first, which includes old imported events.")
    return _finish(db, summary, t0, opts)


def _detect(db: Any, thresholds: dict[str, Any], controller: Any, job: int, name: str, summary: ImportSummary,
            report: Callable[[ImportProgress], None], is_cancelled: Callable[[], bool]) -> bool:
    from src.engines.detection_engine import DetectionCoordinator, DetectionEngine
    from src.engines.rule_registry import load_disabled
    engine = DetectionEngine(thresholds)
    engine.set_user_disabled(load_disabled(db))
    coord = DetectionCoordinator(engine, db, controller, historical=name)
    after: tuple[float, int] | None = None
    done = 0
    last_emit = 0.0
    while True:
        if is_cancelled():
            summary.alerts = coord.alerts_created
            return False
        rows = db.import_logs_page(job, after, 500)
        if not rows:
            break
        after = (rows[-1].ts, int(rows[-1].id or 0))
        out = coord.before_insert(rows)
        db.update_rule_matches(rows)
        coord.after_insert(out)
        done += len(rows)
        summary.alerts = coord.alerts_created
        t = time.monotonic()
        if t - last_emit > 0.2:
            last_emit = t
            report(ImportProgress("detecting", done, summary.imported, summary.skipped,
                                  min(99, int(100 * done / max(1, summary.imported))), summary.alerts))
    report(ImportProgress("detecting", done, summary.imported, summary.skipped, 100, summary.alerts))
    return True


def _finish(db: Any, summary: ImportSummary, t0: float, opts: ImportOptions) -> ImportSummary:
    summary.elapsed_s = time.monotonic() - t0
    if summary.job_id is not None:
        db.update_import_job(summary.job_id, finished_at=time.time(), status=summary.status,
                             processed=summary.processed, imported=summary.imported, skipped=summary.skipped,
                             alerts=summary.alerts, first_ts=summary.first_ts, last_ts=summary.last_ts,
                             error=summary.error or (summary.notes[0] if summary.notes and summary.status == "done"
                                                     and not summary.detections_complete else None))
    detail = (f"{summary.file_name} ({FORMAT_LABELS.get(summary.fmt, summary.fmt)}, SHA-256 {opts.sha256[:12]}…): "
              f"{summary.status}, {summary.imported:,} imported, {summary.skipped:,} skipped, "
              f"{summary.alerts} historical alert(s)" + (f"; {summary.error}" if summary.error else ""))
    try:
        db.append_audit("LOG_IMPORT", detail, opts.actor)
    except Exception:  # noqa: BLE001
        log.exception("could not audit the import")
    log.info("Offline import: %s", detail)
    return summary


class ImportJob(QThread):
    """Runs :func:`run_import` off the GUI thread. Signals carry plain dicts."""

    progressed = Signal(object)      # ImportProgress as dict
    completed = Signal(object)       # ImportSummary as dict

    def __init__(self, db: Any, thresholds: dict[str, Any], controller: Any, opts: ImportOptions,
                 parent: Any = None) -> None:
        super().__init__(parent)
        self.setObjectName("OfflineImport")
        self._db, self._th, self._ctl, self.opts = db, thresholds, controller, opts
        self._cancel = threading.Event()

    def cancel(self) -> None:
        self._cancel.set()

    def run(self) -> None:  # noqa: D401 - QThread entry point
        try:
            res = run_import(self._db, self._th, self._ctl, self.opts,
                             progress=lambda p: self.progressed.emit(asdict(p)), cancelled=self._cancel.is_set)
        except Exception as exc:  # noqa: BLE001 - never die silently
            log.exception("Offline import crashed")
            res = ImportSummary(job_id=None, status="failed", file_name=Path(self.opts.path).name,
                                fmt=self.opts.fmt, error=f"{type(exc).__name__}: {exc}")
        self.completed.emit(res.to_dict())
