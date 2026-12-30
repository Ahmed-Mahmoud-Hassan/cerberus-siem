#!/usr/bin/env python3
"""Cerberus reference agent: forwards Linux syslog lines and Windows event-log records to a
Cerberus SIEM remote listener over HTTPS.

Standalone on purpose: Python 3.9+ standard library only (pywin32 is needed only for
``--windows``), and nothing is imported from the Cerberus source tree, so this one file can be
copied to any machine. See README_agent.md next to it.

Examples
    # Linux: follow auth.log and syslog
    python3 cerberus_agent.py --url https://10.0.0.5:8443/api/v1/logs --token-file /etc/cerberus.token \\
        --cafile listener.crt --syslog /var/log/auth.log --syslog /var/log/syslog

    # Windows: forward the Security and System channels (pywin32 installed)
    py cerberus_agent.py --url https://10.0.0.5:8443/api/v1/logs --token-file C:\\cerberus\\token.txt ^
        --cafile listener.crt --windows Security --windows System

    # Check the connection and the token with one synthetic event
    python3 cerberus_agent.py --url ... --token-file ... --cafile listener.crt --self-test
"""
from __future__ import annotations

import argparse
import collections
import datetime as _dt
import json
import logging
import os
import platform
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any, Deque, Dict, Iterator, List, Optional, Tuple

__version__ = "1.0"
log = logging.getLogger("cerberus-agent")

MAX_BATCH = 500             # the listener accepts up to 1000 events per request
MAX_BODY = 900 * 1024       # stay under the listener's 1 MiB request limit
MAX_BUFFER = 20_000         # events kept in memory while the listener is unreachable
MAX_MESSAGE = 4000
HOST = socket.gethostname()


# ---------------------------------------------------------------------------------- sending
class Sender:
    """Posts batches; keeps undelivered events in a bounded buffer and backs off on failure."""

    def __init__(self, url: str, token: str, cafile: Optional[str], timeout: float = 15.0) -> None:
        if not url.lower().startswith("https://"):
            raise SystemExit("--url must start with https:// (the listener only speaks TLS)")
        self.url, self.token, self.timeout = url, token, timeout
        self.ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.buffer: Deque[Dict[str, Any]] = collections.deque()
        self.dropped = self.sent = self.rejected = 0
        self._backoff = 0.0
        self._next_try = 0.0

    def add(self, events: List[Dict[str, Any]]) -> None:
        self.buffer.extend(events)
        over = len(self.buffer) - MAX_BUFFER
        if over > 0:
            for _ in range(over):
                self.buffer.popleft()
            self.dropped += over
            log.warning("buffer full: dropped the %d oldest events (listener unreachable?)", over)

    def _post(self, body: bytes) -> Tuple[int, Dict[str, Any]]:
        req = urllib.request.Request(self.url, data=body, method="POST", headers={
            "Authorization": f"Bearer {self.token}", "Content-Type": "application/json",
            "User-Agent": f"cerberus-agent/{__version__}"})
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout) as resp:
                return resp.status, _json(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, _json(exc.read())

    def _take(self) -> List[Dict[str, Any]]:
        batch: List[Dict[str, Any]] = []
        size = 2
        for ev in self.buffer:
            n = len(json.dumps(ev, ensure_ascii=False).encode("utf-8")) + 1
            if batch and (len(batch) >= MAX_BATCH or size + n > MAX_BODY):
                break
            batch.append(ev)
            size += n
        return batch

    def flush(self) -> bool:
        """Send what is buffered. Returns False while backing off after a failure."""
        while self.buffer:
            if time.monotonic() < self._next_try:
                return False
            batch = self._take()
            body = json.dumps(batch, ensure_ascii=False).encode("utf-8")
            try:
                status, reply = self._post(body)
            except (urllib.error.URLError, OSError, ssl.SSLError) as exc:
                self._fail(f"cannot reach listener: {getattr(exc, 'reason', exc)}")
                return False
            if status == 202:
                for _ in batch:
                    self.buffer.popleft()
                self.sent += reply.get("accepted", len(batch))
                self._backoff = 0.0
                continue
            if status == 400 and isinstance(reply.get("index"), int) and 0 <= reply["index"] < len(batch):
                bad = reply["index"]          # all-or-nothing: drop the offending event, resend the rest
                log.warning("listener rejected an event: %s — dropped: %s", reply.get("error"),
                            json.dumps(batch[bad])[:300])
                del self.buffer[bad]
                self.rejected += 1
                continue
            if status == 401:
                raise SystemExit("listener refused the token (HTTP 401): check --token / --token-file")
            if status in (400, 413):
                log.error("listener rejected the batch (HTTP %d): %s — dropping %d events", status,
                          reply.get("error"), len(batch))
                for _ in batch:
                    self.buffer.popleft()
                self.rejected += len(batch)
                continue
            self._fail(f"listener answered HTTP {status}: {reply.get('error', '')}")
            return False
        return True

    def _fail(self, why: str) -> None:
        self._backoff = min(60.0, max(2.0, self._backoff * 2))
        self._next_try = time.monotonic() + self._backoff
        log.warning("%s; retrying in %.0fs (%d buffered)", why, self._backoff, len(self.buffer))

    def health(self) -> Tuple[int, Dict[str, Any]]:
        url = self.url.rsplit("/", 1)[0] + "/health"
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {self.token}",
                                                   "User-Agent": f"cerberus-agent/{__version__}"})
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout) as resp:
                return resp.status, _json(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, _json(exc.read())


def _json(data: bytes) -> Dict[str, Any]:
    try:
        v = json.loads(data or b"{}")
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


# ---------------------------------------------------------------------------------- syslog
class SyslogTail:
    """Follows a text log file; survives rotation (inode / size shrink) and remembers its offset."""

    def __init__(self, path: str, from_start: bool, state: Dict[str, Any]) -> None:
        self.path, self.state = path, state
        self._fh = None
        self._ino: Optional[int] = None
        saved = state.get(path)
        self._offset: Optional[int] = None if saved is None else int(saved.get("offset", 0))
        self._saved_ino = None if saved is None else saved.get("ino")
        self._from_start = from_start

    def _open(self) -> bool:
        try:
            fh = open(self.path, "rb")
        except OSError:
            return False
        st = os.fstat(fh.fileno())
        self._fh, self._ino = fh, st.st_ino
        if self._offset is not None and self._saved_ino in (None, st.st_ino) and self._offset <= st.st_size:
            fh.seek(self._offset)
        elif not self._from_start and self._offset is None:
            fh.seek(0, os.SEEK_END)
        self._offset = fh.tell()
        return True

    def read(self) -> Iterator[Dict[str, Any]]:
        if self._fh is None and not self._open():
            return
        assert self._fh is not None
        try:
            st = os.stat(self.path)
            if st.st_ino != self._ino or st.st_size < (self._offset or 0):      # rotated or truncated
                self._fh.close()
                self._fh, self._offset, self._saved_ino = None, 0, None
                if not self._open():
                    return
        except OSError:
            return
        while True:
            line = self._fh.readline()
            if not line or not line.endswith(b"\n"):
                if line:
                    self._fh.seek(-len(line), os.SEEK_CUR)     # partial line: wait for the rest
                break
            self._offset = self._fh.tell()
            text = line.decode("utf-8", "replace").rstrip("\r\n")
            if text.strip():
                yield {"timestamp": _now_iso(), "os_source": "Linux", "source": "linux_syslog", "host": HOST,
                       "channel": self.path, "raw": text}
        self.state[self.path] = {"offset": self._offset, "ino": self._ino}


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


# ---------------------------------------------------------------------------------- Windows
_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


class WindowsChannel:
    """Reads new records from one event-log channel by EventRecordID (needs pywin32)."""

    def __init__(self, channel: str, from_start: bool, state: Dict[str, Any]) -> None:
        try:
            import win32evtlog  # type: ignore[import-not-found]
        except ImportError:
            raise SystemExit("--windows needs pywin32:  py -m pip install pywin32") from None
        self.ev, self.channel, self.state = win32evtlog, channel, state
        key = f"win:{channel}"
        self.key = key
        last = state.get(key, {}).get("record")
        if last is None and not from_start:
            last = self._latest()
        self.last: int = int(last or 0)

    def _latest(self) -> int:
        try:
            h = self.ev.EvtQuery(self.channel, self.ev.EvtQueryReverseDirection, "*")
            got = self.ev.EvtNext(h, 1)
            if got:
                return int(_record_id(self.ev.EvtRender(got[0], self.ev.EvtRenderEventXml)) or 0)
        except Exception as exc:  # noqa: BLE001
            raise SystemExit(f"cannot open channel {self.channel!r}: {exc} (Security needs an admin prompt)")
        return 0

    def read(self) -> Iterator[Dict[str, Any]]:
        q = f"*[System[EventRecordID > {self.last}]]"
        try:
            h = self.ev.EvtQuery(self.channel, self.ev.EvtQueryForwardDirection, q)
        except Exception as exc:  # noqa: BLE001
            log.warning("%s: query failed: %s", self.channel, exc)
            return
        while True:
            batch = self.ev.EvtNext(h, 100)
            if not batch:
                break
            for evh in batch:
                xml = self.ev.EvtRender(evh, self.ev.EvtRenderEventXml)
                d = windows_xml_to_dict(xml)
                if d is None:
                    continue
                d["Message"] = _format_message(self.ev, evh, d.get("Provider"))
                rid = int(d.get("EventRecordID") or 0)
                if rid > self.last:
                    self.last = rid
                yield d
        self.state[self.key] = {"record": self.last}


def _record_id(xml: str) -> Optional[str]:
    try:
        node = ET.fromstring(xml).find(f"{_NS}System/{_NS}EventRecordID")
    except ET.ParseError:
        return None
    return node.text if node is not None else None


def windows_xml_to_dict(xml: str) -> Optional[Dict[str, Any]]:
    """Rendered event XML → the Windows-style object the listener accepts."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    sysn = root.find(f"{_NS}System")
    if sysn is None:
        return None

    def txt(tag: str) -> Optional[str]:
        n = sysn.find(f"{_NS}{tag}")
        return n.text if n is not None else None

    prov = sysn.find(f"{_NS}Provider")
    tc = sysn.find(f"{_NS}TimeCreated")
    sec = sysn.find(f"{_NS}Security")
    data: Dict[str, Any] = {}
    for i, n in enumerate(root.iter(f"{_NS}Data")):
        data[n.get("Name") or f"Data{i}"] = n.text or ""
    return {
        "EventID": txt("EventID"), "SystemTime": tc.get("SystemTime") if tc is not None else None,
        "Channel": txt("Channel"), "Provider": prov.get("Name") if prov is not None else None,
        "Computer": txt("Computer"), "Level": txt("Level"), "EventRecordID": txt("EventRecordID"),
        "Task": txt("Task"), "UserID": sec.get("UserID") if sec is not None else None, "EventData": data,
    }


def _format_message(ev: Any, evh: Any, provider: Optional[str]) -> Optional[str]:
    if not provider:
        return None
    try:
        meta = ev.EvtOpenPublisherMetadata(provider)
        msg = ev.EvtFormatMessage(meta, evh, ev.EvtFormatMessageEvent)
    except Exception:  # noqa: BLE001 - no message table for this provider
        return None
    return " ".join(str(msg).split())[:MAX_MESSAGE] or None


# ---------------------------------------------------------------------------------- main
def _token(args: argparse.Namespace) -> str:
    if args.token_file:
        with open(args.token_file, encoding="utf-8") as fh:
            tok = fh.read().strip()
    else:
        tok = (args.token or os.environ.get("CERBERUS_AGENT_TOKEN") or "").strip()
    if not tok:
        raise SystemExit("no token: use --token-file, --token or the CERBERUS_AGENT_TOKEN variable")
    return tok


def _load_state(path: Optional[str]) -> Dict[str, Any]:
    if not path or not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            v = json.load(fh)
        return v if isinstance(v, dict) else {}
    except (OSError, ValueError):
        log.warning("state file %s unreadable; starting fresh", path)
        return {}


def _save_state(path: Optional[str], state: Dict[str, Any]) -> None:
    if not path:
        return
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh)
    os.replace(tmp, path)


def self_test(sender: Sender) -> int:
    status, reply = sender.health()
    print(f"health: HTTP {status} {reply}")
    if status != 200:
        return 1
    os_source = "Windows" if platform.system() == "Windows" else "Linux"
    sender.add([{"timestamp": _now_iso(), "os_source": os_source, "host": HOST, "severity": "INFO",
                 "category": "Agent Self-Test", "summary": f"cerberus-agent {__version__} self-test from {HOST}"}])
    ok = sender.flush()
    print("self-test event: " + ("accepted" if ok and sender.sent else "NOT delivered"))
    return 0 if ok and sender.sent else 1


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Forward syslog / Windows event logs to a Cerberus SIEM listener.")
    p.add_argument("--url", required=True, help="listener endpoint, e.g. https://10.0.0.5:8443/api/v1/logs")
    p.add_argument("--token", help="agent token (prefer --token-file or CERBERUS_AGENT_TOKEN)")
    p.add_argument("--token-file", help="file containing the agent token")
    p.add_argument("--cafile", help="certificate to trust (the listener's .crt when it is self-signed)")
    p.add_argument("--syslog", action="append", default=[], metavar="PATH", help="text log file to follow")
    p.add_argument("--windows", action="append", default=[], metavar="CHANNEL",
                   help="Windows event-log channel to forward (needs pywin32)")
    p.add_argument("--from-start", action="store_true", help="send existing content, not only new records")
    p.add_argument("--state", help="JSON file that remembers file offsets / record ids between runs")
    p.add_argument("--interval", type=float, default=2.0, help="seconds between reads (default 2)")
    p.add_argument("--once", action="store_true", help="read and send once, then exit")
    p.add_argument("--self-test", action="store_true", help="check the token and send one test event")
    p.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")

    sender = Sender(args.url, _token(args), args.cafile)
    if args.self_test:
        return self_test(sender)
    if not args.syslog and not args.windows:
        p.error("nothing to forward: give --syslog PATH and/or --windows CHANNEL")
    state = _load_state(args.state)
    sources: List[Any] = [SyslogTail(path, args.from_start, state) for path in args.syslog]
    sources += [WindowsChannel(ch, args.from_start, state) for ch in args.windows]
    log.info("forwarding %d source(s) to %s", len(sources), args.url)
    try:
        while True:
            for src in sources:
                chunk: List[Dict[str, Any]] = []
                for ev in src.read():
                    chunk.append(ev)
                    if len(chunk) >= MAX_BATCH:
                        sender.add(chunk)
                        chunk = []
                        sender.flush()
                sender.add(chunk)
            delivered = sender.flush()
            if delivered:
                _save_state(args.state, state)
            if args.once:
                if not delivered:
                    log.error("could not deliver %d events", len(sender.buffer))
                    return 1
                log.info("sent %d events (%d rejected)", sender.sent, sender.rejected)
                return 0
            time.sleep(args.interval)
    except KeyboardInterrupt:
        log.info("stopping: sent %d, rejected %d, dropped %d, %d still buffered", sender.sent, sender.rejected,
                 sender.dropped, len(sender.buffer))
        return 0


if __name__ == "__main__":
    sys.exit(main())
