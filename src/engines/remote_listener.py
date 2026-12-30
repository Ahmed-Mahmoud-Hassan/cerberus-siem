"""Remote log listener: an HTTPS endpoint that accepts events from remote agents.

``POST /api/v1/logs`` takes one event object, a JSON array of events, or ``{"events": [...]}``.
Every request needs ``Authorization: Bearer <token>``. A request is all-or-nothing: one invalid
event rejects the whole request with HTTP 400 and the index of the offending event, so an agent
can fix it and resend without creating duplicates.

Responses
  202 {"accepted": n, "ignored": m}   queued for the pipeline (``ignored`` = valid records the
                                       parser deliberately skips)
  400 {"error": ..., "index": i}       malformed JSON or a schema violation
  401                                  missing or wrong token
  404 / 405                            unknown path or method
  411 / 413                            no Content-Length / body or event count over the limit
  503                                  pipeline stopped or queue full: retry later (Retry-After)

Safety defaults: off, bound to ``127.0.0.1:8443``, TLS 1.2+ always (no plain HTTP mode), the
token is stored only as a SHA-256 hash, request size and event count are capped, sockets time
out, and the server banner carries no version. Validation runs in the request thread; accepted
events go to the pipeline queue as pre-parsed records with ``ingest_source='remote_agent'``.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import threading
import time
from dataclasses import asdict, dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from src.engines.event_schema import SchemaError, event_from_object
from src.engines.parsers import ParseError, RawRecord

log = logging.getLogger(__name__)

SETTINGS_KEY = "remote_listener"
API_PATH = "/api/v1/logs"
HEALTH_PATH = "/api/v1/health"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8443
MAX_BODY_BYTES = 1024 * 1024          # 1 MiB per request
MAX_EVENTS = 1000                     # events per request
SOCKET_TIMEOUT_S = 10.0
OS_SOURCES = ("Windows", "Linux")

Submit = Callable[[list[RawRecord]], bool]


# ---------------------------------------------------------------------------------- settings
@dataclass(slots=True)
class ListenerConfig:
    enabled: bool = False
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    cert_path: str = ""
    key_path: str = ""
    token_sha256: str = ""
    token_hint: str = ""              # last 4 characters, shown masked in Settings
    token_created: float | None = None

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def from_json(cls, text: str | None) -> "ListenerConfig":
        cfg = cls()
        if not text:
            return cfg
        try:
            data = json.loads(text)
        except ValueError:
            log.warning("remote_listener settings are not valid JSON — using defaults")
            return cfg
        for k in cfg.__slots__:  # type: ignore[attr-defined]
            if k in data:
                setattr(cfg, k, data[k])
        cfg.enabled, cfg.port = bool(cfg.enabled), int(cfg.port or DEFAULT_PORT)
        return cfg


def load_config(db: Any) -> ListenerConfig:
    return ListenerConfig.from_json(db.get_setting(SETTINGS_KEY))


def save_config(db: Any, cfg: ListenerConfig, actor: str, change: str) -> ListenerConfig:
    """Persist the settings and write an audit entry describing the change (never the token)."""
    db.set_setting(SETTINGS_KEY, cfg.to_json())
    db.append_audit("REMOTE_LISTENER", change, actor)
    return cfg


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_token() -> tuple[str, str, str]:
    """A fresh token: (token, sha256, hint). The caller shows ``token`` once and stores the hash."""
    tok = secrets.token_urlsafe(32)
    return tok, hash_token(tok), tok[-4:]


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_bind(host: str, port: int) -> str | None:
    """Error message for an unusable bind address, else None."""
    if not 1 <= int(port) <= 65535:
        return "Port must be between 1 and 65535."
    if host == "localhost":
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return "Bind address must be an IP address (e.g. 127.0.0.1, 0.0.0.0 or this machine's LAN address)."
    return None


# ---------------------------------------------------------------------------------- TLS
def build_ssl_context(cert_path: str, key_path: str) -> ssl.SSLContext:
    """Server context, TLS 1.2 minimum. Raises ValueError with a readable reason."""
    if not cert_path or not key_path:
        raise ValueError("Choose a certificate file and its private key before starting the listener.")
    for label_, p in (("Certificate", cert_path), ("Private key", key_path)):
        if not Path(p).is_file():
            raise ValueError(f"{label_} file not found: {p}")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.load_cert_chain(cert_path, key_path)
    except (ssl.SSLError, OSError) as exc:
        raise ValueError(f"The certificate and key could not be loaded: {exc}") from exc
    return ctx


def self_signed_available() -> str | None:
    """How a self-signed certificate can be made here: 'cryptography', 'openssl' or None."""
    try:
        import cryptography  # noqa: F401
        return "cryptography"
    except ImportError:
        pass
    return "openssl" if find_openssl() else None


def find_openssl() -> str | None:
    """The openssl command: on PATH, else the copy that ships with Git for Windows (Git Bash has it on
    its PATH, a normal Windows session does not)."""
    found = shutil.which("openssl")
    if found:
        return found
    if os.name == "nt":
        roots = [os.environ.get(v) for v in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)", "LOCALAPPDATA")]
        for root in filter(None, roots):
            for sub in (("Git", "mingw64", "bin"), ("Git", "usr", "bin"), ("Programs", "Git", "mingw64", "bin"),
                        ("Programs", "Git", "usr", "bin")):
                exe = Path(root, *sub, "openssl.exe")
                if exe.is_file():
                    return str(exe)
    return None


def openssl_command(cert: str, key: str, cn: str = "cerberus-listener") -> str:
    return (f'openssl req -x509 -newkey rsa:2048 -sha256 -days 825 -nodes -keyout "{key}" -out "{cert}" '
            f'-subj "/CN={cn}" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"')


def generate_self_signed(folder: str | Path, hosts: list[str] | None = None) -> tuple[str, str]:
    """Write ``listener.crt`` / ``listener.key`` into ``folder``. Uses ``cryptography`` if it is
    installed, else the ``openssl`` command; raises RuntimeError when neither is available."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    cert, key = folder / "listener.crt", folder / "listener.key"
    hosts = [h for h in (hosts or []) if h] or ["127.0.0.1"]
    how = self_signed_available()
    if how == "cryptography":
        _self_signed_cryptography(cert, key, hosts)
    elif how == "openssl":
        san = ",".join(["DNS:localhost"] + [f"IP:{h}" if _is_ip(h) else f"DNS:{h}" for h in hosts])
        cmd = [find_openssl() or "openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-days", "825", "-nodes",
               "-keyout", str(key), "-out", str(cert), "-subj", "/CN=cerberus-listener",
               "-addext", f"subjectAltName={san}"]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
        if res.returncode != 0 or not cert.is_file():
            raise RuntimeError("openssl failed: " + (res.stderr.strip().splitlines() or ["unknown error"])[-1])
    else:
        raise RuntimeError("Neither the Python 'cryptography' package nor the openssl command is available.")
    return str(cert), str(key)


def _is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _self_signed_cryptography(cert: Path, key: Path, hosts: list[str]) -> None:
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    pk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cerberus-listener")])
    sans: list[x509.GeneralName] = [x509.DNSName("localhost")]
    for h in hosts:
        sans.append(x509.IPAddress(ipaddress.ip_address(h)) if _is_ip(h) else x509.DNSName(h))
    now = dt.datetime.now(dt.timezone.utc)
    crt = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(pk.public_key())
           .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
           .not_valid_after(now + dt.timedelta(days=825))
           .add_extension(x509.SubjectAlternativeName(sans), critical=False).sign(pk, hashes.SHA256()))
    key.write_bytes(pk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                     serialization.NoEncryption()))
    cert.write_bytes(crt.public_bytes(serialization.Encoding.PEM))


# ---------------------------------------------------------------------------------- counters
@dataclass(slots=True)
class ListenerStats:
    requests: int = 0
    received: int = 0            # events accepted into the queue
    ignored: int = 0
    rejected: int = 0            # requests refused for bad input (400 / 411 / 413)
    unauthorized: int = 0        # 401
    busy: int = 0                # 503
    last_client: str | None = None
    last_at: float | None = None
    last_error: str | None = None
    clients: dict[str, int] = field(default_factory=dict)


class _Counters:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._s = ListenerStats()

    def bump(self, **kw: Any) -> None:
        with self._lock:
            for k, v in kw.items():
                if k in ("last_client", "last_at", "last_error"):
                    setattr(self._s, k, v)
                else:
                    setattr(self._s, k, getattr(self._s, k) + v)

    def client(self, ip: str, n: int) -> None:
        with self._lock:
            self._s.clients[ip] = self._s.clients.get(ip, 0) + n

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            d = asdict(self._s)
        return d


# ---------------------------------------------------------------------------------- HTTP
class _Reject(Exception):
    def __init__(self, status: int, error: str, index: int | None = None, kind: str = "rejected") -> None:
        super().__init__(error)
        self.status, self.error, self.index, self.kind = status, error, index, kind


def parse_body(body: bytes, client_host: str | None = None,
               max_events: int = MAX_EVENTS) -> tuple[list[Any], int]:
    """Validate a request body. Returns (events, ignored) or raises _Reject(400/413)."""
    try:
        data = json.loads(body.decode("utf-8-sig"))
    except UnicodeDecodeError:
        raise _Reject(400, "body must be UTF-8 JSON") from None
    except ValueError as exc:
        raise _Reject(400, f"malformed JSON: {exc}") from None
    if isinstance(data, dict) and isinstance(data.get("events"), list):
        data = data["events"]
    items = data if isinstance(data, list) else [data]
    if not items:
        raise _Reject(400, "no events in request")
    if len(items) > max_events:
        raise _Reject(413, f"too many events in one request ({len(items)} > {max_events})")
    out: list[Any] = []
    ignored = 0
    for i, obj in enumerate(items):
        try:
            ev = event_from_object(obj, ingest_source="remote_agent", default_host=client_host)
        except (SchemaError, ParseError) as exc:
            raise _Reject(400, str(exc), i) from None
        except Exception as exc:  # noqa: BLE001 - a bad event must never crash the listener
            raise _Reject(400, f"event could not be read: {type(exc).__name__}", i) from None
        if ev is None:
            ignored += 1
            continue
        if ev.os_source not in OS_SOURCES:
            raise _Reject(400, f"os_source: must be Windows or Linux, got {ev.os_source!r}", i)
        ev.ingest_source = "remote_agent"
        out.append(ev)
    return out, ignored


class _Handler(BaseHTTPRequestHandler):
    server_version = "Cerberus"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = SOCKET_TIMEOUT_S
    listener: "RemoteListener"          # set on the subclass made per listener

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: D401 - route to logging
        log.debug("remote %s: " + fmt, self.client_address[0], *args)

    def _send(self, status: int, payload: dict[str, Any] | None = None,
              headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload or {}).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        if status >= 400:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)

    def _drain(self, size: int) -> None:
        """Read (and discard) a bounded amount of an oversized body so the client can read the 413
        instead of seeing a reset; past the bound the connection is simply closed."""
        left = min(size, 4 * self.listener.max_body)
        try:
            while left > 0:
                chunk = self.rfile.read(min(65536, left))
                if not chunk:
                    break
                left -= len(chunk)
        except OSError:
            pass

    def _authorized(self) -> bool:
        auth = self.headers.get("Authorization", "")
        scheme, _, tok = auth.partition(" ")
        want = self.listener.token_sha256
        if not want or scheme.lower() != "bearer" or not tok.strip():
            return False
        return hmac.compare_digest(hash_token(tok.strip()), want)

    def _common(self) -> bool:
        L = self.listener
        L.counters.bump(requests=1, last_client=self.client_address[0], last_at=time.time())
        if not self._authorized():
            L.counters.bump(unauthorized=1)
            self._send(401, {"error": "missing or invalid bearer token"}, {"WWW-Authenticate": "Bearer"})
            return False
        return True

    def do_GET(self) -> None:  # noqa: N802
        if self.path.split("?", 1)[0] != HEALTH_PATH:
            self._send(404, {"error": "not found"})
            return
        if self._common():
            self._send(200, {"status": "ok", "accepting": self.listener.accepting()})

    def do_POST(self) -> None:  # noqa: N802
        L = self.listener
        if self.path.split("?", 1)[0] != API_PATH:
            self._send(404, {"error": "not found"})
            return
        if not self._common():
            return
        try:
            n = self.headers.get("Content-Length")
            if n is None or not n.strip().isdigit():
                raise _Reject(411, "Content-Length is required")
            size = int(n)
            if size > L.max_body:
                self._drain(size)
                raise _Reject(413, f"request body over {L.max_body:,} bytes")
            body = self.rfile.read(size)
            if len(body) != size:
                raise _Reject(400, "request body ended early")
            events, ignored = parse_body(body, self.client_address[0], L.max_events)
        except _Reject as rej:
            L.counters.bump(rejected=1, last_error=rej.error)
            payload: dict[str, Any] = {"error": rej.error}
            if rej.index is not None:
                payload["index"] = rej.index
            self._send(rej.status, payload)
            return
        except (TimeoutError, socket.timeout, ConnectionError):
            return
        now = time.time()
        recs = [RawRecord(kind="event", payload=ev, channel=ev.channel, host=ev.host, host_os=ev.os_source,
                          received_at=now, meta={"ingest_source": "remote_agent"}) for ev in events]
        if recs and not L.submit(recs):
            L.counters.bump(busy=1, last_error="pipeline busy")
            self._send(503, {"error": "pipeline busy or stopped; retry later"}, {"Retry-After": "5"})
            return
        L.counters.bump(received=len(recs), ignored=ignored)
        L.counters.client(self.client_address[0], len(recs))
        self._send(202, {"accepted": len(recs), "ignored": ignored})

    def do_PUT(self) -> None:  # noqa: N802
        self._send(405, {"error": "method not allowed"}, {"Allow": "POST"})

    do_DELETE = do_PATCH = do_PUT


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False          # never share the port with another process
    request_queue_size = 32

    def __init__(self, addr: tuple[str, int], handler: type, ctx: ssl.SSLContext) -> None:
        self._ctx = ctx
        super().__init__(addr, handler)

    def get_request(self) -> tuple[socket.socket, Any]:
        sock, addr = super().get_request()
        sock.settimeout(SOCKET_TIMEOUT_S)
        # Handshake lazily in the request thread so one slow client cannot stall accept().
        return self._ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def handle_error(self, request: Any, client_address: Any) -> None:
        log.debug("remote listener: connection from %s failed", client_address[0], exc_info=True)


class RemoteListener:
    """Owns the HTTPS server thread. ``submit`` receives a list of RawRecords and returns False to
    make the request fail with 503 (all-or-nothing)."""

    def __init__(self, submit: Submit, token_sha256: str, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT,
                 ssl_context: ssl.SSLContext | None = None, max_body: int = MAX_BODY_BYTES,
                 max_events: int = MAX_EVENTS, accepting: Callable[[], bool] | None = None) -> None:
        if ssl_context is None:
            raise ValueError("A TLS certificate is required: the listener never runs plain HTTP.")
        if not token_sha256:
            raise ValueError("Generate an agent token before starting the listener.")
        self.submit, self.token_sha256 = submit, token_sha256
        self.host, self.port, self.max_body, self.max_events = host, int(port), max_body, max_events
        self.accepting = accepting or (lambda: True)
        self.counters = _Counters()
        self._ctx = ssl_context
        self._server: _Server | None = None
        self._thread: threading.Thread | None = None
        self.started_at: float | None = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def address(self) -> tuple[str, int]:
        if self._server is not None:
            return self._server.server_address[:2]  # type: ignore[return-value]
        return self.host, self.port

    def start(self) -> None:
        """Bind and serve on a daemon thread. Raises OSError if the port cannot be bound."""
        if self.running:
            return
        handler = type("CerberusHandler", (_Handler,), {"listener": self})
        self._server = _Server((self.host, self.port), handler, self._ctx)
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.5},
                                        name="RemoteListener", daemon=True)
        self._thread.start()
        self.started_at = time.time()
        log.info("Remote listener on https://%s:%d%s", *self.address, API_PATH)

    def stop(self) -> None:
        srv, th = self._server, self._thread
        self._server = self._thread = None
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        if th is not None:
            th.join(timeout=3)
        if srv is not None:
            log.info("Remote listener stopped")

    def snapshot(self) -> dict[str, Any]:
        d = self.counters.snapshot()
        host, port = self.address
        d.update(running=self.running, host=host, port=port, started_at=self.started_at)
        return d


def start_from_config(cfg: ListenerConfig, submit: Submit, accepting: Callable[[], bool] | None = None
                      ) -> RemoteListener:
    """Build and start a listener from saved settings. Raises ValueError / OSError with a reason."""
    err = validate_bind(cfg.host, cfg.port)
    if err:
        raise ValueError(err)
    ctx = build_ssl_context(cfg.cert_path, cfg.key_path)
    listener = RemoteListener(submit, cfg.token_sha256, cfg.host, cfg.port, ctx, accepting=accepting)
    listener.start()
    return listener


# ---------------------------------------------------------------------------------- service
class ListenerService:
    """Settings-facing wrapper: persists the configuration, starts / stops the listener and keeps the
    last start error. All methods are thread-safe and meant to run on a worker (they touch the DB)."""

    def __init__(self, db: Any, submit: Submit, accepting: Callable[[], bool] | None = None) -> None:
        self.db, self._submit, self._accepting = db, submit, accepting
        self._lock = threading.RLock()
        self.listener: RemoteListener | None = None
        self.error: str | None = None

    # -- state
    def status(self) -> dict[str, Any]:
        with self._lock:
            cfg = load_config(self.db)
            snap = self.listener.snapshot() if self.listener else {}
            return {
                "enabled": cfg.enabled, "host": cfg.host, "port": cfg.port, "cert_path": cfg.cert_path,
                "key_path": cfg.key_path, "has_token": bool(cfg.token_sha256), "token_hint": cfg.token_hint,
                "token_created": cfg.token_created, "running": bool(self.listener and self.listener.running),
                "error": self.error, "stats": snap, "loopback": is_loopback(cfg.host),
                "self_signed": self_signed_available(),
            }

    # -- actions
    def start(self, actor: str) -> dict[str, Any]:
        with self._lock:
            cfg = load_config(self.db)
            self._stop_locked()
            try:
                self.listener = start_from_config(cfg, self._submit, self._accepting)
            except (ValueError, OSError) as exc:
                self.error = _bind_message(exc, cfg)
                raise RuntimeError(self.error) from None
            self.error = None
            if not cfg.enabled:
                cfg.enabled = True
                save_config(self.db, cfg, actor, f"Remote listener enabled on {cfg.host}:{cfg.port}")
            return self.status()

    def stop(self, actor: str) -> dict[str, Any]:
        with self._lock:
            self._stop_locked()
            cfg = load_config(self.db)
            if cfg.enabled:
                cfg.enabled = False
                save_config(self.db, cfg, actor, "Remote listener disabled")
            self.error = None
            return self.status()

    def autostart(self) -> dict[str, Any]:
        """At app start: run the listener if it was left enabled. Failures are kept, not raised."""
        with self._lock:
            cfg = load_config(self.db)
            if cfg.enabled and not (self.listener and self.listener.running):
                try:
                    self.listener = start_from_config(cfg, self._submit, self._accepting)
                    self.error = None
                except (ValueError, OSError) as exc:
                    self.error = _bind_message(exc, cfg)
                    log.warning("Remote listener did not start: %s", self.error)
            return self.status()

    def update(self, actor: str, host: str, port: int, cert_path: str, key_path: str) -> dict[str, Any]:
        """Save bind address and certificate paths; restarts the listener if it is running."""
        host, port = host.strip(), int(port)
        err = validate_bind(host, port)
        if err:
            raise RuntimeError(err)
        with self._lock:
            cfg = load_config(self.db)
            changes = [f"{k} {old!r} → {new!r}" for k, old, new in (
                ("bind", f"{cfg.host}:{cfg.port}", f"{host}:{port}"), ("cert", cfg.cert_path, cert_path),
                ("key", cfg.key_path, key_path)) if old != new]
            if not changes:
                return self.status()
            cfg.host, cfg.port, cfg.cert_path, cfg.key_path = host, port, cert_path.strip(), key_path.strip()
            save_config(self.db, cfg, actor, "Remote listener settings: " + "; ".join(changes))
            if self.listener is not None:
                return self.start(actor)
            return self.status()

    def regenerate_token(self, actor: str) -> tuple[str, dict[str, Any]]:
        """New token; the old one stops working at once. Returns (token, status): show the token once."""
        with self._lock:
            tok, digest, hint = new_token()
            cfg = load_config(self.db)
            had = bool(cfg.token_sha256)
            cfg.token_sha256, cfg.token_hint, cfg.token_created = digest, hint, time.time()
            save_config(self.db, cfg, actor, ("Agent token regenerated" if had else "Agent token created")
                        + f" (ends …{hint})")
            if self.listener is not None:
                self.listener.token_sha256 = digest
            return tok, self.status()

    def make_certificate(self, actor: str, folder: str) -> dict[str, Any]:
        with self._lock:
            cfg = load_config(self.db)
            hosts = ["127.0.0.1"] + ([cfg.host] if cfg.host not in ("127.0.0.1", "0.0.0.0", "localhost") else [])
            cert, key = generate_self_signed(folder, hosts)
        return self.update(actor, cfg.host, cfg.port, cert, key)

    def shutdown(self) -> None:
        with self._lock:
            self._stop_locked()

    def _stop_locked(self) -> None:
        if self.listener is not None:
            try:
                self.listener.stop()
            finally:
                self.listener = None


def _bind_message(exc: Exception, cfg: ListenerConfig) -> str:
    if isinstance(exc, OSError) and not isinstance(exc, (FileNotFoundError,)):
        win = getattr(exc, "winerror", None)
        if win == 10048 or exc.errno in (48, 98):
            return f"Port {cfg.port} is already in use on {cfg.host}. Choose another port."
        if win == 10049 or exc.errno in (49, 99):
            return f"{cfg.host} is not an address of this machine."
        if win == 10013 or exc.errno == 13:
            return f"Not allowed to listen on {cfg.host}:{cfg.port} (permission denied)."
        return f"Could not listen on {cfg.host}:{cfg.port}: {exc.strerror or exc}"
    return str(exc)
