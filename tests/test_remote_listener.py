"""Phase 3: remote listener (validation, auth, limits, TLS, service) and the standalone agent.

The TLS tests need a certificate: made at runtime with the ``cryptography`` package or the
openssl command, and skipped when neither exists.
"""
from __future__ import annotations

import ast
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import warnings
from pathlib import Path

from PySide6.QtCore import QCoreApplication

from src.core.config_loader import ConfigRulesLoader
from src.core.database import Database
from src.core.event_bus import bus
from src.core.models import LogQuery
from src.engines import remote_listener as R
from src.engines.pipeline import LogPipelineManager, close_parser_logs

_APP = QCoreApplication.instance() or QCoreApplication([])
ROOT = Path(__file__).resolve().parent.parent
AGENT = ROOT / "tools" / "cerberus_agent.py"

SYSLOG = "Dec 30 10:00:00 web01 sshd[1]: Failed password for root from 10.0.0.5 port 22 ssh2"
WIN = {"EventID": 4625, "SystemTime": "2026-12-30T10:00:01Z", "Channel": "Security", "Computer": "WS7",
       "EventData": {"TargetUserName": "bob", "IpAddress": "10.0.0.9", "LogonType": "3"}}


def wait_until(pred, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        _APP.processEvents()
        if pred():
            return True
        time.sleep(0.02)
    return pred()


# ---------------------------------------------------------------------------------- pure logic
class BodyValidationTests(unittest.TestCase):
    def test_shapes(self) -> None:
        one, ig = R.parse_body(json.dumps({"timestamp": 1767088800, "os_source": "Linux", "raw": SYSLOG}).encode())
        self.assertEqual((len(one), ig), (1, 0))
        self.assertEqual(one[0].ingest_source, "remote_agent")
        arr, _ = R.parse_body(json.dumps([WIN, WIN]).encode())
        self.assertEqual([e.os_source for e in arr], ["Windows", "Windows"])
        wrapped, _ = R.parse_body(json.dumps({"events": [WIN]}).encode())
        self.assertEqual(len(wrapped), 1)

    def test_client_address_is_the_fallback_host(self) -> None:
        evs, _ = R.parse_body(json.dumps({"timestamp": 1, "os_source": "Windows", "summary": "x"}).encode(),
                              client_host="10.9.9.9")
        self.assertEqual(evs[0].host, "10.9.9.9")

    def test_rejections_carry_status_and_index(self) -> None:
        cases = [
            (b"{bad", 400, None), (b"\xff\xfe", 400, None), (b"[]", 400, None),
            (json.dumps([WIN, {"x": 1}]).encode(), 400, 1),
            (json.dumps([{"timestamp": 1, "os_source": "Mac", "summary": "x"}]).encode(), 400, 0),
            (json.dumps([WIN] * 5).encode(), 413, None),
        ]
        for body, status, index in cases:
            with self.subTest(body=body[:30]):
                with self.assertRaises(R._Reject) as cm:
                    R.parse_body(body, max_events=4)
                self.assertEqual((cm.exception.status, cm.exception.index), (status, index))

    def test_token_and_bind_helpers(self) -> None:
        tok, digest, hint = R.new_token()
        self.assertGreaterEqual(len(tok), 40)
        self.assertEqual(R.hash_token(tok), digest)
        self.assertEqual(hint, tok[-4:])
        self.assertNotIn(tok, json.dumps({"d": digest}))
        self.assertTrue(R.is_loopback("127.0.0.1") and R.is_loopback("localhost") and R.is_loopback("::1"))
        self.assertFalse(R.is_loopback("0.0.0.0") or R.is_loopback("192.168.1.10"))
        self.assertIsNone(R.validate_bind("0.0.0.0", 8443))
        self.assertIsNotNone(R.validate_bind("my-host", 8443))
        self.assertIsNotNone(R.validate_bind("127.0.0.1", 0))

    def test_defaults_are_off_and_local(self) -> None:
        cfg = R.ListenerConfig.from_json(None)
        self.assertEqual((cfg.enabled, cfg.host, cfg.port), (False, "127.0.0.1", 8443))
        back = R.ListenerConfig.from_json(R.ListenerConfig(enabled=True, port=9000).to_json())
        self.assertEqual((back.enabled, back.port), (True, 9000))

    def test_no_plain_http(self) -> None:
        with self.assertRaises(ValueError):
            R.RemoteListener(lambda r: True, "x" * 64, ssl_context=None)
        with self.assertRaises(ValueError):
            R.build_ssl_context("", "")


# ---------------------------------------------------------------------------------- TLS server
def make_cert(folder: Path) -> tuple[str, str] | None:
    if R.self_signed_available() is None:
        return None
    try:
        return R.generate_self_signed(folder)
    except RuntimeError:
        return None


class _TlsCase(unittest.TestCase):
    certs: tuple[str, str] | None = None
    tmpdir: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = Path(tempfile.mkdtemp(prefix="cerberus_tls_"))
        cls.certs = make_cert(cls.tmpdir)
        if cls.certs is None:
            raise unittest.SkipTest("no way to make a test certificate (cryptography / openssl)")

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def client_ctx(self) -> ssl.SSLContext:
        assert self.certs
        return ssl.create_default_context(cafile=self.certs[0])

    def request(self, port: int, body: bytes | None = None, token: str | None = None, path: str = "/api/v1/logs",
                method: str | None = None) -> tuple[int, dict]:
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(f"https://127.0.0.1:{port}{path}", data=body, headers=headers,
                                     method=method or ("POST" if body is not None else "GET"))
        try:
            with urllib.request.urlopen(req, context=self.client_ctx(), timeout=10) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read() or b"{}")


class ListenerHttpTests(_TlsCase):
    def setUp(self) -> None:
        self.got: list = []
        self.accept = True
        self.tok, digest, _ = R.new_token()
        assert self.certs
        self.L = R.RemoteListener(self.submit, digest, "127.0.0.1", 0, R.build_ssl_context(*self.certs))
        self.L.start()
        self.port = self.L.address[1]

    def tearDown(self) -> None:
        self.L.stop()

    def submit(self, recs) -> bool:
        if not self.accept:
            return False
        self.got.extend(recs)
        return True

    def post(self, obj, token: str | None = "default") -> tuple[int, dict]:
        body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        return self.request(self.port, body, self.tok if token == "default" else token)

    def test_accepts_and_queues_preparsed_events(self) -> None:
        self.assertEqual(self.post([{"timestamp": "2026-12-30T10:00:00Z", "os_source": "Linux", "raw": SYSLOG},
                                    WIN]), (202, {"accepted": 2, "ignored": 0}))
        self.assertEqual([r.kind for r in self.got], ["event", "event"])
        self.assertTrue(all(r.meta == {"ingest_source": "remote_agent"} for r in self.got))
        self.assertEqual({r.payload.host for r in self.got}, {"web01", "WS7"})
        snap = self.L.snapshot()
        self.assertEqual((snap["received"], snap["running"]), (2, True))

    def test_auth(self) -> None:
        self.assertEqual(self.post([WIN], token=None)[0], 401)
        self.assertEqual(self.post([WIN], token="wrong")[0], 401)
        self.assertEqual(self.request(self.port, None, None, "/api/v1/health")[0], 401)
        self.assertEqual(self.request(self.port, None, self.tok, "/api/v1/health"),
                         (200, {"status": "ok", "accepting": True}))
        self.assertEqual(self.got, [])
        self.assertEqual(self.L.snapshot()["unauthorized"], 3)

    def test_all_or_nothing_400(self) -> None:
        status, reply = self.post([WIN, {"timestamp": 1, "os_source": "Solaris", "summary": "x"}])
        self.assertEqual((status, reply["index"]), (400, 1))
        self.assertEqual(self.got, [], "a bad event rejects the whole request")
        self.assertEqual(self.post(b"not json")[0], 400)
        self.assertEqual(self.L.snapshot()["rejected"], 2)

    def test_limits_and_routes(self) -> None:
        self.assertEqual(self.post(b"x" * (R.MAX_BODY_BYTES + 1))[0], 413)
        self.assertEqual(self.post([WIN] * (R.MAX_EVENTS + 1))[0], 413)
        self.assertEqual(self.request(self.port, b"[]", self.tok, "/other")[0], 404)
        self.assertEqual(self.request(self.port, b"[]", self.tok, method="PUT")[0], 405)

    def test_busy_pipeline_503(self) -> None:
        self.accept = False
        self.assertEqual(self.post([WIN])[0], 503)
        self.assertEqual(self.L.snapshot()["busy"], 1)

    def test_tls_only_and_minimum_version(self) -> None:
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        with self.assertRaises((http.client.HTTPException, ConnectionError, OSError)):
            conn.request("POST", "/api/v1/logs", body=b"[]")
            conn.getresponse().read()
        ctx = self.client_ctx()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.maximum_version = ssl.TLSVersion.TLSv1_1
            ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        req = urllib.request.Request(f"https://127.0.0.1:{self.port}/api/v1/health")
        with self.assertRaises((urllib.error.URLError, ssl.SSLError, OSError)):
            urllib.request.urlopen(req, context=ctx, timeout=5)

    def test_server_banner_has_no_version(self) -> None:
        req = urllib.request.Request(f"https://127.0.0.1:{self.port}/api/v1/health",
                                     headers={"Authorization": f"Bearer {self.tok}"})
        with urllib.request.urlopen(req, context=self.client_ctx(), timeout=5) as r:
            self.assertEqual(r.headers["Server"].strip(), "Cerberus")


# ---------------------------------------------------------------------------------- end to end
class PipelineEndToEndTests(_TlsCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cerberus_remote_"))
        self.db = Database(self.tmp / "siem_logs.db")
        self.db.migrate()
        self.config = ConfigRulesLoader(self.db, self.tmp / "thresholds.yaml", self.tmp / "rules",
                                        self.tmp / "hashes", emit=False)
        self.config.load_thresholds()
        self.pipe = LogPipelineManager(self.db, self.config, collector_factory=lambda _m: [],
                                       parser_error_path=self.tmp / "parser_errors.log")
        self.pipe.start()
        self.svc = R.ListenerService(self.db, self.pipe.offer_many)

    def tearDown(self) -> None:
        self.svc.shutdown()
        self.pipe.stop(timeout=5)
        try:
            bus().thresholds_changed.disconnect(self.pipe._on_thresholds_changed)
        except (RuntimeError, TypeError):
            pass
        close_parser_logs()
        self.db.close_all()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def remote_rows(self):
        return self.db.search_logs(LogQuery(ingest_source="remote_agent", page_size=500)).rows

    def configure(self) -> str:
        assert self.certs
        tok, _st = self.svc.regenerate_token("tester")
        self.svc.update("tester", "127.0.0.1", free_port(), *self.certs)
        st = self.svc.start("tester")
        self.assertTrue(st["running"], st.get("error"))
        return tok

    def test_service_lifecycle_is_audited(self) -> None:
        st = self.svc.status()
        self.assertEqual((st["enabled"], st["running"], st["has_token"]), (False, False, False))
        with self.assertRaises(RuntimeError):            # no certificate yet
            self.svc.start("tester")
        tok = self.configure()
        st = self.svc.status()
        self.assertEqual((st["enabled"], st["token_hint"]), (True, tok[-4:]))
        self.assertNotIn(tok, self.db.get_setting(R.SETTINGS_KEY) or "")
        self.svc.stop("tester")
        self.assertFalse(self.svc.status()["enabled"])
        actions = [e.details for e in self.db.list_audit(50) if e.action == "REMOTE_LISTENER"]
        self.assertTrue(any("token" in a.lower() for a in actions))
        self.assertTrue(any("enabled" in a for a in actions) and any("disabled" in a for a in actions))
        self.assertFalse(any(tok in a for a in actions), "the token is never written to the audit log")

    def test_autostart_failure_is_kept_not_raised(self) -> None:
        cfg = R.ListenerConfig(enabled=True, cert_path=str(self.tmp / "missing.crt"),
                               key_path=str(self.tmp / "missing.key"), token_sha256="ab" * 32)
        self.db.set_setting(R.SETTINGS_KEY, cfg.to_json())
        st = self.svc.autostart()
        self.assertFalse(st["running"])
        self.assertIn("not found", st["error"])

    def test_regenerate_invalidates_old_token(self) -> None:
        old = self.configure()
        port = self.svc.status()["stats"]["port"]
        new, _ = self.svc.regenerate_token("tester")
        body = json.dumps([WIN]).encode()
        self.assertEqual(self.request(port, body, old)[0], 401)
        self.assertEqual(self.request(port, body, new)[0], 202)

    def test_events_are_stored_as_remote(self) -> None:
        tok = self.configure()
        port = self.svc.status()["stats"]["port"]
        status, _ = self.request(port, json.dumps(
            [{"timestamp": "2026-12-30T10:00:00Z", "os_source": "Linux", "raw": SYSLOG}, WIN]).encode(), tok)
        self.assertEqual(status, 202)
        self.assertTrue(wait_until(lambda: len(self.remote_rows()) == 2))
        rows = self.remote_rows()
        self.assertEqual({r.os_source for r in rows}, {"Linux", "Windows"})
        self.assertTrue(all(r.origin == "live" for r in rows))

    def test_agent_forwards_a_syslog_file(self) -> None:
        tok = self.configure()
        port = self.svc.status()["stats"]["port"]
        log = self.tmp / "auth.log"
        log.write_text("\n".join(SYSLOG.replace("[1]", f"[{i}]") for i in range(5)) + "\n", encoding="utf-8")
        tok_file = self.tmp / "token.txt"
        tok_file.write_text(tok, encoding="utf-8")
        state = self.tmp / "state.json"
        assert self.certs
        cmd = [sys.executable, "-I", str(AGENT), "--url", f"https://127.0.0.1:{port}/api/v1/logs",
               "--token-file", str(tok_file), "--cafile", self.certs[0]]
        res = subprocess.run(cmd + ["--self-test"], capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        res = subprocess.run(cmd + ["--syslog", str(log), "--from-start", "--once", "--state", str(state)],
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(wait_until(lambda: len(self.remote_rows()) == 6))   # 5 lines + the self-test event
        # a second run with the state file sends only what is new
        with log.open("a", encoding="utf-8") as fh:
            fh.write(SYSLOG.replace("[1]", "[99]") + "\n")
        res = subprocess.run(cmd + ["--syslog", str(log), "--once", "--state", str(state)],
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(wait_until(lambda: len(self.remote_rows()) == 7))
        # a wrong token stops the agent with an error
        tok_file.write_text("wrong", encoding="utf-8")
        res = subprocess.run(cmd + ["--self-test"], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(res.returncode, 0)


def free_port() -> int:
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---------------------------------------------------------------------------------- packaging
class AgentPackagingTests(unittest.TestCase):
    def test_agent_is_standalone(self) -> None:
        tree = ast.parse(AGENT.read_text(encoding="utf-8"))
        mods = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                mods.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods.add(node.module.split(".")[0])
        self.assertNotIn("src", mods)
        allowed_third_party = {"win32evtlog"}
        stdlib = set(sys.stdlib_module_names)
        self.assertEqual(mods - stdlib - allowed_third_party - {"__future__"}, set())

    def test_spec_does_not_bundle_tools_or_local_config(self) -> None:
        spec = (ROOT / "packaging" / "cerberus.spec").read_text(encoding="utf-8")
        datas = spec.split("datas=[", 1)[1].split("],", 1)[0]
        code = "\n".join(line.split("#", 1)[0] for line in datas.splitlines())
        self.assertNotIn('"tools"', code)
        self.assertNotIn('(str(ROOT / "config"), ', code, "config/ must be bundled file by file")
        self.assertNotIn("sigma_rules", code.replace('"src" / "core" / "data"', ""))


if __name__ == "__main__":
    unittest.main()
