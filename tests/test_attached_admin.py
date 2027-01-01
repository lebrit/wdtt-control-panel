"""Attached-mode tests use an ephemeral HTTPS loopback fixture, no real VPS."""
from contextlib import closing
import hashlib
import io
import json
import os
import shutil
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit
from wsgiref.util import setup_testing_defaults

from wdtt_panel import app
from wdtt_panel.attached_admin import AttachedAdmin, AttachedError, NativeAdminClient
from wdtt_panel.security import create_session, hash_password

TOKEN = "SYNTHETIC-admin-token-0123456789"
PASS = "SYNTHETIC-PASS-one"
PASS2 = "SYNTHETIC-PASS-two"
DIAG = "SYNTHETIC-diag-shared"
HASH = "SYNTHETIC-VK-hash"
DEVICE = "SYNTHETIC-device-private"
PANEL_SECRET = "test-only-panel-session-secret"


def entry(password=PASS, label="Demo"):
    return {
        "password": password, "label": label, "vk_hash": HASH,
        "ports": "56000,56001,9000", "max_devices": 1,
        "device_ids": [DEVICE], "expires_at": 2000000000,
        "is_deactivated": False, "down_bytes": 100, "up_bytes": 200,
        "active_devices": 1, "diag_key": DIAG, "raw_port": 56003,
        "direct_port": 0, "unknown_secret": "NEVER-PASS-THROUGH",
    }


class NativeHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def _respond(self, code, payload):
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if code == 302:
            self.send_header("Location", "/admin/passwords")
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    def _handle(self):
        state = self.server.state
        form = {
            k: v[-1] for k, v in parse_qs(
                self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode(),
                keep_blank_values=True,
            ).items()
        }
        state["requests"].append((self.command, self.path, form, self.headers.get("Authorization")))
        if state.get("delay"):
            time.sleep(state["delay"])
        if self.headers.get("Authorization") != "Bearer " + TOKEN:
            return self._respond(401, {"error": TOKEN})
        if state.get("override"):
            return self._respond(*state["override"])
        records = state["records"]
        if self.path == "/admin/passwords":
            if self.command == "GET":
                return self._respond(200, {"passwords": list(records.values())})
            if len(records) >= 10:
                return self._respond(409, {"error": "password limit reached"})
            password = PASS2
            suffix = 2
            while password in records:
                password = f"{PASS2}-{suffix}"
                suffix += 1
            row = entry(password, form.get("label", "New"))
            row.update(
                device_ids=[], vk_hash=form.get("vk_hash", ""),
                max_devices=int(form.get("max_devices", 1)),
                ports=form.get("ports", ""), active_devices=0, down_bytes=0, up_bytes=0,
                expires_at=int(time.time()) + int(form.get("days", 30)) * 86400,
            )
            if state.get("stock_create_null"): row["device_ids"] = None
            records[password] = row
            return self._respond(200, row)
        password = form.get("password")
        if password not in records:
            return self._respond(404, {"error": password})
        row = records[password]
        if self.path.endswith("/update"):
            for name in ("label", "vk_hash"):
                if name in form:
                    row[name] = form[name]
            if "max_devices" in form:
                row["max_devices"] = int(form["max_devices"])
            if "days" in form:
                row["expires_at"] = int(time.time()) + int(form["days"]) * 86400
        elif self.path.endswith("/deactivate"):
            row["is_deactivated"] = True
        elif self.path.endswith("/activate"):
            row["is_deactivated"] = False
        elif self.path.endswith("/unbind-device"):
            mode = state.get("unbind_receipt")
            if mode != "not_removed":
                row["device_ids"].remove(form["device_id"])
                row["active_devices"] = 0
            if mode in {"missing", "not_removed", "missing_readback", "ack_only"}:
                receipt = {"success": True} if mode == "ack_only" else {key: value for key, value in row.items() if key != "device_ids"}
                if mode == "missing_readback": row.pop("device_ids", None)
                return self._respond(200, receipt)
            if mode == "duplicate":
                return self._respond(200, {**row, "device_ids": ["duplicate", "duplicate"]})
        elif self.path.endswith("/delete"):
            del records[password]
            return self._respond(200, {"success": True})
        else:
            return self._respond(404, {"error": "not found"})
        return self._respond(200, row)

    do_GET = do_POST = _handle


class AttachedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        openssl = shutil.which("openssl")
        if not openssl and os.name == "nt":
            candidate = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git" / "usr" / "bin" / "openssl.exe"
            if candidate.is_file():
                openssl = str(candidate)
        if not openssl:
            raise unittest.SkipTest("OpenSSL unavailable to generate a disposable HTTPS test certificate")
        cls.cert_temp = tempfile.TemporaryDirectory()
        path = Path(cls.cert_temp.name)
        cls.cert = path / "test-cert.pem"
        cls.key = path / "test-key.pem"
        conf = path / "openssl.cnf"
        conf.write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="ascii")
        subprocess.run(
            [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-keyout", str(cls.key), "-out", str(cls.cert), "-subj", "/CN=127.0.0.1",
             "-config", str(conf), "-addext", "subjectAltName=IP:127.0.0.1",
             "-addext", "basicConstraints=critical,CA:TRUE"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
        )
        cls.pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cls.cert.read_text(encoding="ascii"))).hexdigest()

    @classmethod
    def tearDownClass(cls):
        cls.cert_temp.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.token_file = self.root / "token"
        self.token_file.write_text(TOKEN + "\n", encoding="ascii")
        if os.name == "posix":
            self.token_file.chmod(0o600)
        self.native = ThreadingHTTPServer(("127.0.0.1", 0), NativeHandler)
        self.native.daemon_threads = False
        self.native.state = {"records": {PASS: entry(label="Demo " + PASS)}, "requests": []}
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.cert, self.key)
        self.native.socket = context.wrap_socket(self.native.socket, server_side=True)
        self.thread = threading.Thread(target=self.native.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()
        self.attached_config = {
            "url": f"https://127.0.0.1:{self.native.server_port}",
            "token_file": str(self.token_file),
            "cert_sha256": self.pin,
            "peer": "vpn.example.test:56000",
            "raw_port": 56003,
            "timeout": 3,
        }
        self.config = self.root / "panel.json"
        self.state = self.root / "panel.db"
        self.config.write_text(json.dumps({
            "username": "admin", "password_hash": hash_password("Panel-password-12345"),
            "session_secret": PANEL_SECRET, "base_path": "/private/",
            "public_host": "panel.example.test", "mode": "attached",
            "attached_admin": self.attached_config,
        }), encoding="utf-8")
        self.patches = [
            mock.patch.object(app, "CONFIG_FILE", self.config),
            mock.patch.object(app, "STATE_DB", self.state),
            mock.patch.object(app.Panel, "admin", side_effect=AssertionError("legacy root helper called")),
        ]
        for patch in self.patches:
            patch.start()
        self.panel = app.Panel()
        self.session, self.csrf = create_session("admin", PANEL_SECRET)

    def tearDown(self):
        for patch in reversed(self.patches):
            patch.stop()
        self.native.shutdown()
        self.native.server_close()
        self.thread.join(timeout=3)
        self.temp.cleanup()

    def request(self, route, method="GET", payload=None, *, auth="cookie", csrf=True, raw=None):
        path = route if route.startswith("/") else "/private/api/" + route
        body = raw if raw is not None else (json.dumps(payload).encode() if payload is not None else b"")
        environ = {}
        setup_testing_defaults(environ)
        environ.update(PATH_INFO=path, REQUEST_METHOD=method, CONTENT_LENGTH=str(len(body)),
                       CONTENT_TYPE="application/json", REMOTE_ADDR="127.0.0.1",
                       HTTP_COOKIE="wdtt_session=" + self.session if auth == "cookie" else "",
                       HTTP_X_CSRF_TOKEN=self.csrf if csrf else "",
                       HTTP_AUTHORIZATION="Bearer " + self.session if auth == "bearer" else "")
        environ["wsgi.input"] = io.BytesIO(body)
        captured = {}
        def start(status, headers):
            captured["status"] = int(status.split()[0])
            captured["headers"] = dict(headers)
        response = b"".join(self.panel(environ, start))
        if "application/json" in captured["headers"].get("Content-Type", ""):
            response = json.loads(response)
        return captured, response

    def result(self, route, method="GET", payload=None, **kwargs):
        headers, body = self.request(route, method, payload, **kwargs)
        self.assertEqual(headers["status"], 200, body)
        self.assertTrue(body["ok"], body)
        self.assertEqual(headers["headers"]["Cache-Control"], "no-store")
        return body["result"]

    def list_row(self):
        return self.result("attached/users")["users"][0]

    def assert_no_secrets(self, body):
        serialized = json.dumps(body)
        for secret in (PASS, PASS2, TOKEN, DIAG, HASH, DEVICE, "NEVER-PASS-THROUGH"):
            self.assertNotIn(secret, serialized)

    def test_authenticated_list_and_overview_use_real_tls_and_redact(self):
        public = self.result("/private/api/v1/info", auth="none")
        self.assertEqual(public["mode"], "attached")
        self.assert_no_secrets(public)
        status, _ = self.request("/private/api/v1/attached/users", auth="none")
        self.assertEqual(status["status"], 401)
        self.assertEqual(self.native.state["requests"], [])
        row = self.list_row()
        self.assert_no_secrets(row)
        self.assertRegex(row["id"], "^[0-9a-f]{64}$")
        self.assertRegex(row["device_ids"][0], "^[0-9a-f]{64}$")
        self.assertIsNone(row["vk_hash"])
        self.assertTrue(row["vk_hash_present"])
        self.assertIsNone(row["ports"])
        self.assertTrue(row["legacy_ports_present"])
        self.assertEqual(row["raw_port"], 56003)
        self.assertIsNone(row["direct_port"])
        self.assertEqual(row["down_bytes"], 100)
        self.assertEqual(row["max_devices"], 1)
        overview = self.result("/private/api/v1/overview", auth="bearer")
        self.assertEqual(overview["deployment"]["mode"], "attached")
        self.assertTrue(overview["admin_api_reachable"])
        self.assertFalse(overview["metrics_available"])
        self.assertEqual(overview["generated_password_limit"], 10)
        self.assertEqual((overview["users"], overview["devices"], overview["active_devices"]), (1, 1, 1))
        for key in ("host_metrics", "stats", "tunnel_health", "quota"):
            self.assertIsNone(overview[key])
        self.assert_no_secrets(overview)
        with closing(sqlite3.connect(self.state)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM user_traffic_state").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM metrics").fetchone()[0], 0)

    def test_list_builds_one_sensitive_snapshot_with_original_redaction_order(self):
        records = [entry("fixture-prefix", "fixture-prefix-long synthetic-device-B"),
                   entry("fixture-prefix-long", "fixture-prefix-long fixture-prefix synthetic-device-A")]
        records[0]["device_ids"] = ["synthetic-device-A"]
        records[1]["device_ids"] = ["synthetic-device-B"]
        adapter = self.panel.attached
        def reference(record):
            text = record["label"]
            for source in [record, *records]:
                for secret in [source["password"],source["diag_key"],source["vk_hash"],*source["device_ids"]]:
                    if secret:
                        text = text.replace(secret, "[redacted]")
            return text[:64] or "WDTT"
        with mock.patch.object(adapter,"_records",return_value=records),              mock.patch.object(adapter,"_snapshot_secrets",wraps=adapter._snapshot_secrets) as snapshot:
            views = adapter.list_users()["users"]
            snapshot.assert_called_once_with(records)
        self.assertEqual({row["id"]:row["label"] for row in views},
                         {adapter._user_id(record["password"]):reference(record) for record in records})

    def test_profile_only_deliberate_authenticated_post(self):
        row = self.list_row()
        for auth, csrf, expected in (("bearer", True, 200), ("cookie", False, 403), ("none", True, 401)):
            status, body = self.request("/private/api/v1/attached/users/profile" if auth != "cookie" else "attached/users/profile",
                                        "POST", {"id": row["id"]}, auth=auth, csrf=csrf)
            self.assertEqual(status["status"], expected)
            if expected != 200:
                self.assert_no_secrets(body)
        profile = self.result("attached/users/profile", "POST", {"id": row["id"]})
        query = parse_qs(urlsplit(profile["qwdtt_url"]).query)
        self.assertEqual(query["pass"], [PASS])
        self.assertEqual(query["hashes"], [HASH])
        self.assertEqual(query["raw"], ["56003"])
        self.assertNotIn("dk", query)
        self.assertEqual(profile["rawPort"], 56003)
        self.assertNotIn(DIAG, json.dumps(profile))
        self.assertNotIn(TOKEN, json.dumps(profile))
        status, _ = self.request("attached/users/profile")
        self.assertEqual(status["status"], 405)

    def test_all_native_mutations_use_opaque_ids(self):
        created = self.result("attached/users/create", "POST", {"label": "New", "days": 7, "max_devices": 12, "ports": "56000,56001,9000"})
        self.assertEqual(created["max_devices"], 12)
        self.assert_no_secrets(created)
        original = next(row for row in self.result("attached/users")["users"] if row["label"].startswith("Demo"))
        uid = original["id"]
        changed = self.result("attached/users/update", "POST", {"id": uid, "label": "Changed", "max_devices": 20, "vk_hash": ""})
        self.assertEqual(changed["label"], "Changed")
        self.assertEqual(changed["max_devices"], 20)
        self.assertFalse(changed["vk_hash_present"])
        self.assertTrue(self.result("attached/users/deactivate", "POST", {"id": uid})["is_deactivated"])
        self.assertFalse(self.result("attached/users/activate", "POST", {"id": uid})["is_deactivated"])
        after = self.result("attached/users/unbind-device", "POST", {"id": uid, "device_id": original["device_ids"][0]})
        self.assertEqual(after["device_ids"], [])
        self.assertTrue(self.result("attached/users/delete", "POST", {"id": uid})["deleted"])
        self.assertNotIn(PASS, self.native.state["records"])
        posts = [row for row in self.native.state["requests"] if row[0] == "POST"]
        self.assertEqual([row[1] for row in posts], [
            "/admin/passwords", "/admin/passwords/update", "/admin/passwords/deactivate",
            "/admin/passwords/activate", "/admin/passwords/unbind-device", "/admin/passwords/delete",
        ])
        self.assertEqual(posts[-2][2]["device_id"], DEVICE)
        self.assertTrue(all(row[3] == "Bearer " + TOKEN for row in posts))
        with closing(sqlite3.connect(self.state)) as db:
            self.assert_no_secrets(db.execute("SELECT action,detail FROM audit").fetchall())


    def test_unbind_missing_receipt_verified_by_exact_readback_no_repeat(self):
        for mode in ("missing", "ack_only"):
            with self.subTest(mode=mode):
                self.native.state["records"] = {PASS: entry()}
                self.native.state["requests"].clear()
                first = self.list_row()
                self.native.state["unbind_receipt"] = mode
                result = self.result("attached/users/unbind-device", "POST", {"id": first["id"], "device_id": first["device_ids"][0]})
                self.assertEqual(result["device_ids"], [])
                self.assertEqual([x[0] for x in self.native.state["requests"]][-3:], ["GET", "POST", "GET"])
                self.assertEqual(sum(row[0] == "POST" for row in self.native.state["requests"]), 1)

    def test_unbind_unknown_readback_and_duplicates_never_replay(self):
        for mode in ("not_removed", "missing_readback", "duplicate"):
            with self.subTest(mode=mode):
                self.native.state["records"] = {PASS: entry()}
                self.native.state["requests"].clear()
                first = self.list_row()
                self.native.state["unbind_receipt"] = mode
                response, body = self.request("attached/users/unbind-device", "POST", {"id": first["id"], "device_id": first["device_ids"][0]})
                self.assertEqual(response["status"], 502)
                self.assertEqual(body["code"], "native_outcome_unknown")
                self.assertEqual(sum(row[0] == "POST" for row in self.native.state["requests"]), 1)
                self.assert_no_secrets(body)

    def test_unknown_or_duplicate_raw_device_list_rejected_before_mutation(self):
        first = self.list_row()
        for values in ("absent", None, [DEVICE, DEVICE]):
            row = self.native.state["records"][PASS]
            if values == "absent": row.pop("device_ids", None)
            else: row["device_ids"] = values  # null conflicts with active_devices=1
            self.native.state["requests"].clear()
            response, body = self.request("attached/users/unbind-device", "POST", {"id": first["id"], "device_id": first["device_ids"][0]})
            self.assertEqual(response["status"], 502)
            self.assertEqual(body["code"], "invalid_native_response")
            self.assertFalse(any(row[0] == "POST" for row in self.native.state["requests"]))

    def test_stock_explicit_null_create_and_unbound_list_compatible(self):
        self.native.state["stock_create_null"] = True
        created = self.result("attached/users/create", "POST", {"label":"Stock nil", "days":7, "max_devices":1})
        self.assertEqual(created["device_ids"], [])
        self.native.state["records"][PASS]["device_ids"] = None
        self.native.state["records"][PASS]["active_devices"] = 0
        rows = self.result("attached/users")["users"]
        self.assertEqual([row["device_ids"] for row in rows], [[], []])
        # Stock targeted unbind of the last device returns an explicit empty slice.
        self.native.state["records"][PASS]["device_ids"] = [DEVICE]
        self.native.state["records"][PASS]["active_devices"] = 1
        original = next(row for row in self.result("attached/users")["users"] if row["label"].startswith("Demo"))
        result = self.result("attached/users/unbind-device", "POST", {"id":original["id"],"device_id":original["device_ids"][0]})
        self.assertEqual(result["device_ids"], [])

    def test_stock_null_with_conflicting_or_missing_bound_evidence_fails_closed(self):
        for evidence in ({"active_devices":1}, {"active_devices":None}, {"active_devices":0,"device_id":DEVICE}, {"active_devices":0,"device_count":1}, {"active_devices":0,"device_count":False}):
            self.native.state["records"] = {PASS:{**entry(),"device_ids":None,**evidence}}
            response, body = self.request("attached/users")
            self.assertEqual(response["status"],502)
            self.assertEqual(body["code"],"invalid_native_response")
            self.assert_no_secrets(body)

    def test_validate_entire_update_before_any_native_call(self):
        uid = self.list_row()["id"]
        before = len(self.native.state["requests"])
        invalid_payloads = [
            {"id": uid, "label": "Would be partial", "days": 0},
            {"id": uid, "max_devices": True},
            {"id": uid, "label": "Should not apply", "max_devices": 65536},
            {"id": uid, "ports": "56000,56001,9000"},
            {"id": uid, "password": PASS}, {"id": uid},
            {"id": "not-an-id", "label": "No"},
            {"id": uid, "vk_hash": "in valid!"},
        ]
        for payload in invalid_payloads:
            with self.subTest(payload=tuple(payload)):
                status, body = self.request("attached/users/update", "POST", payload)
                self.assertEqual(status["status"], 400)
                self.assert_no_secrets(body)
        status, _ = self.request("attached/users/update", "POST", raw=b'{"id":"x","id":"y"}')
        self.assertEqual(status["status"], 400)
        self.assertEqual(len(self.native.state["requests"]), before)
        self.assertTrue(self.native.state["records"][PASS]["label"].startswith("Demo"))

    def test_legacy_and_public_routes_fail_closed_in_attached_mode(self):
        reads = ["users", "qwdtt/subscription", "logs", "backups", "history", "audit", "telegram",
                 "panel/version", "xray", "warp", "cascade", "certificate/export", "vk-hashes"]
        posts = ["users/create", "users/create-auto", "users/bulk", "users/update", "users/delete",
                 "users/unbind", "users/reset-traffic", "users/adjust-plan", "service", "cleanup/apply",
                 "backups/restore", "panel/update", "certificate/renew", "telegram/save", "xray/install",
                 "xray/save", "xray/route-plan", "warp/restart", "cascade/restart", "vk-hashes/import"]
        for prefix, auth in (("/private/api/", "cookie"), ("/private/api/v1/", "bearer")):
            for route in reads:
                status, body = self.request(prefix + route, auth=auth)
                self.assertEqual(status["status"], 409, (prefix, route, body))
                self.assertEqual(body["code"], "unsupported_attached")
            for route in posts:
                status, body = self.request(prefix + route, "POST", {}, auth=auth)
                self.assertEqual(status["status"], 409, (prefix, route, body))
        status, body = self.request("/client/" + "a" * 64 + "/subscription.json", auth="none")
        self.assertEqual(status["status"], 404)
        self.assertEqual(self.native.state["requests"], [])
        self.assertFalse(self.panel._legacy_admin("users.list", {})["ok"])

    def test_tls_pin_mismatch_never_sends_bearer_and_ca_validation(self):
        config = {**self.attached_config, "cert_sha256": "0" * 64}
        wrong = NativeAdminClient(config)
        with self.assertRaises(AttachedError) as err:
            wrong.request("list")
        self.assertEqual(err.exception.code, "native_tls_pin_mismatch")
        self.assertEqual(self.native.state["requests"], [])
        config.pop("cert_sha256")
        untrusted = NativeAdminClient(config)
        with self.assertRaises(AttachedError) as err:
            untrusted.request("list")
        self.assertEqual(err.exception.code, "native_tls_failed")
        self.assertEqual(self.native.state["requests"], [])
        config["ca_file"] = str(self.cert)
        self.assertIn("passwords", NativeAdminClient(config).request("list"))
        self.assertEqual(len(self.native.state["requests"]), 1)

    def test_redirect_and_native_errors_are_not_retried_or_reflected(self):
        client = NativeAdminClient(self.attached_config)
        self.native.state["override"] = (302, {"error": TOKEN + PASS})
        with self.assertRaises(AttachedError) as err:
            client.request("list")
        self.assertEqual(err.exception.code, "native_http_error")
        self.assertEqual(len(self.native.state["requests"]), 1)
        self.assert_no_secrets(str(err.exception))
        self.native.state["override"] = (400, {"error": TOKEN + PASS + DIAG})
        status, body = self.request("attached/users/create", "POST", {"label": "Demo"})
        self.assertEqual(status["status"], 400)
        self.assert_no_secrets(body)
        self.assertEqual(len(self.native.state["requests"]), 2)
        self.native.state["override"] = (200, {"passwords": [entry(label=TOKEN)]})
        status, body = self.request("attached/users")
        self.assertEqual(status["status"], 502)
        self.assert_no_secrets(body)
        overview = self.result("attached/overview")
        self.assertFalse(overview["admin_api_reachable"])
        self.assertIsNone(overview["users"])
        self.assertIsNone(overview["active_devices"])
        self.assert_no_secrets(overview)

    def test_external_port_mapping_never_assumes_native_listener_is_public(self):
        no_mapping = {k: v for k, v in self.attached_config.items() if k != "raw_port"}
        adapter = AttachedAdmin(no_mapping, PANEL_SECRET)
        row = adapter.list_users()["users"][0]
        self.assertTrue(row["native_raw_supported"])
        self.assertIsNone(row["raw_port"])
        profile = adapter.dispatch("users/profile", "POST", {"id": row["id"]})
        self.assertIsNone(profile["rawPort"])
        self.assertNotIn("raw", parse_qs(urlsplit(profile["qwdtt_url"]).query))
        mapped = AttachedAdmin({**self.attached_config, "raw_port": 65003, "direct_port": 65002}, PANEL_SECRET)
        row = mapped.list_users()["users"][0]
        profile = mapped.dispatch("users/profile", "POST", {"id": row["id"]})
        self.assertEqual(profile["rawPort"], 65003)
        self.assertIsNone(profile["directPort"])  # native direct listener disabled
        self.assertEqual(parse_qs(urlsplit(profile["qwdtt_url"]).query)["raw"], ["65003"])

    def test_multiple_creates_return_distinct_opaque_ids(self):
        before = self.result("attached/users")["users"]
        created = [self.result("attached/users/create", "POST", {"label": f"Demo batch {i}", "days": 7, "max_devices": 2}) for i in (1, 2)]
        ids = [row["id"] for row in created]
        self.assertEqual(len(set(ids)), 2)
        self.assertEqual(len(self.result("attached/users")["users"]), len(before) + 2)
        for uid in ids:
            self.result("attached/users/delete", "POST", {"id": uid})
        self.assertEqual(self.result("attached/users")["users"], before)

    def test_invalid_config_and_real_panel_login(self):
        for config in (
            {**self.attached_config, "url": "http://127.0.0.1"},
            {**self.attached_config, "url": "https://user:pass@127.0.0.1"},
            {**self.attached_config, "url": "https://127.0.0.1/admin/passwords"},
            {**self.attached_config, "token_file": "relative"},
            {**self.attached_config, "token": TOKEN},
            {**self.attached_config, "cert_sha256": "broken"},
        ):
            with self.assertRaises(AttachedError):
                NativeAdminClient(config)
        status, body = self.request("/private/api/v1/auth/login", "POST",
                                    {"username": "admin", "password": "Panel-password-12345"}, auth="none")
        self.assertEqual(status["status"], 200)
        self.session = body["result"]["token"]
        self.assert_no_secrets(self.result("/private/api/v1/attached/users", auth="bearer"))


    def test_timeout_after_mutation_request_is_ambiguous_and_not_retried(self):
        client = NativeAdminClient({**self.attached_config, "timeout": 1})
        self.native.state["delay"] = 1.4
        with self.assertRaises(AttachedError) as err:
            client.request("create", {"label": "Synthetic timeout"})
        self.assertEqual(err.exception.code, "native_outcome_unknown")
        self.assertEqual(len(self.native.state["requests"]), 1)
        self.assert_no_secrets(str(err.exception))

    def test_sidecar_plan_is_preview_only_and_no_native_calls(self):
        cap = self.result("attached/capabilities")
        self.assertTrue(cap["capabilities"]["routing"]["preview"])
        self.assertFalse(cap["capabilities"]["routing"]["apply"])
        plan = {"mode":"standalone","version":1,"listen_port":17890,"default":"direct","egress":[],
                "rules":[{"egress":"block","domains":["example.org"],"geoip":["private"],"geosite":["ru-blocked"]}]}
        status, body = self.request("attached/sidecar/preview", "POST", plan)
        self.assertEqual(status["status"], 200)
        self.assertFalse(body["result"]["mutates_host"])
        self.assertFalse(body["result"]["apply_available"])
        self.assertIn("geosite:ru-blocked", json.dumps(body))
        status, _ = self.request("attached/sidecar/apply", "POST", plan)
        self.assertEqual(status["status"], 404)
        self.assertEqual(self.native.state["requests"], [])

    def test_sidecar_exact_attached_body_limit_and_numeric_type(self):
        def domain(length, index):
            suffix = f".i{index:03d}.test"
            remaining = length - len(suffix)
            parts = []
            while remaining > 63:
                parts.append("a" * 62)
                remaining -= 63
            return ".".join(parts + ["a" * remaining]) + suffix
        for size in (16384,16385):
            domains = [domain(250, index) for index in range(64)]
            plan = {"version":1,"mode":"standalone","listen_port":17890,"default":"direct","egress":[],
                    "rules":[{"egress":"direct","domains":domains}]}
            compact = lambda: json.dumps(plan,separators=(",",":")).encode("utf-8")
            domains.append(domain(size-len(compact())-3, 64))
            raw = compact()
            self.assertEqual(len(raw),size)
            headers, result = self.request("attached/sidecar/preview","POST",raw=raw)
            self.assertEqual(headers["status"],200 if size==16384 else 400)
            if size == 16384:
                self.assertFalse(result["result"]["apply_available"])
        plan = b'{"version":1,"mode":"standalone","listen_port":17890,"default":"direct","egress":[],"rules":[]}'
        for token in (b"17890.0",b"1.789e4"):
            headers, _ = self.request("attached/sidecar/preview","POST",raw=plan.replace(b"17890",token))
            self.assertEqual(headers["status"],400)
        self.assertEqual(self.native.state["requests"], [])

    def assert_config_rejected_before_wsgi(self, raw, message):
        self.config.write_text(raw, encoding="utf-8")
        with mock.patch.object(app.Panel, "init_state") as init_state, \
                mock.patch.object(app.Panel, "admin", return_value={"ok": True, "result": {}}) as helper:
            with self.assertRaisesRegex(RuntimeError, message):
                # On the vulnerable version startup succeeds and this real
                # authenticated WSGI request reaches the legacy root helper.
                self.panel = app.Panel()
                self.request("cascade/save", "POST", {})
            init_state.assert_not_called()
            helper.assert_not_called()
        self.assertEqual(self.native.state["requests"], [])

    def managed_without_attached_config(self):
        config = json.loads(self.config.read_text(encoding="utf-8"))
        config.pop("mode")
        config.pop("attached_admin")
        config["managed_controller"] = {"enabled": True}
        return config

    def test_managed_controller_without_mode_rejected_before_wsgi(self):
        config = self.managed_without_attached_config()
        self.assert_config_rejected_before_wsgi(json.dumps(config), "managed_controller requires explicit attached")

    def test_managed_controller_legacy_mode_rejected_before_wsgi(self):
        config = self.managed_without_attached_config()
        config["mode"] = "legacy"
        for managed in ({"enabled": True}, {"enabled": False}, None):
            with self.subTest(managed=managed):
                config["managed_controller"] = managed
                self.assert_config_rejected_before_wsgi(json.dumps(config), "managed_controller requires explicit attached")

    def test_duplicate_deployment_mode_rejected_before_wsgi(self):
        config = self.managed_without_attached_config()
        raw = json.dumps(config)[:-1] + ', "mode": "attached", "mode": "legacy"}'
        self.assert_config_rejected_before_wsgi(raw, "Duplicate key in panel configuration")

    def test_duplicate_nested_config_key_rejected_before_wsgi(self):
        raw = self.config.read_text(encoding="utf-8")[:-1] + ', "managed_controller": {"enabled": true, "enabled": false}}'
        self.assert_config_rejected_before_wsgi(raw, "Duplicate key in panel configuration")

    def test_managed_attached_without_valid_native_config_rejected_before_wsgi(self):
        config = self.managed_without_attached_config()
        config["mode"] = "attached"
        for attached in (None, {}, {"url": "http://127.0.0.1"}):
            with self.subTest(attached=attached):
                if attached is not None:
                    config["attached_admin"] = attached
                self.assert_config_rejected_before_wsgi(json.dumps(config), "Invalid attached-admin configuration")

    def test_managed_attached_blocks_legacy_while_plain_standalone_keeps_it(self):
        config = json.loads(self.config.read_text(encoding="utf-8"))
        config["managed_controller"] = {"enabled": True}
        self.config.write_text(json.dumps(config), encoding="utf-8")
        self.panel = app.Panel()
        self.assertEqual(self.result("/private/api/v1/info", auth="none")["mode"], "attached")
        with mock.patch.object(app.Panel, "admin", return_value={"ok": True, "result": {}}) as helper:
            for prefix, auth in (("/private/api/", "cookie"), ("/private/api/v1/", "bearer")):
                status, body = self.request(prefix + "cascade/save", "POST", {}, auth=auth)
                self.assertEqual(status["status"], 409)
                self.assertEqual(body["code"], "unsupported_attached")
            helper.assert_not_called()
            for section in ("mode", "attached_admin", "managed_controller"):
                config.pop(section)
            self.config.write_text(json.dumps(config), encoding="utf-8")
            self.panel = app.Panel()
            status, body = self.request("cascade/save", "POST", {})
            self.assertEqual(status["status"], 200)
            self.assertTrue(body["ok"])
            helper.assert_called_once_with("cascade.save", {})
        self.assertEqual(self.native.state["requests"], [])

    def test_attached_routes_are_opt_in(self):
        config = json.loads(self.config.read_text(encoding="utf-8"))
        config.pop("mode")
        # A misconfigured attached installation must not silently enable root helper routes.
        for mode in (None, "legacy"):
            broken = dict(config)
            if mode:
                broken["mode"] = mode
            self.config.write_text(json.dumps(broken), encoding="utf-8")
            with mock.patch.object(app.Panel, "init_state") as init_state:
                with self.assertRaisesRegex(RuntimeError, "explicit attached deployment mode"):
                    app.Panel()
                init_state.assert_not_called()
        config.pop("attached_admin")
        self.config.write_text(json.dumps(config), encoding="utf-8")
        self.panel = app.Panel()
        status, body = self.request("attached/capabilities")
        self.assertEqual(status["status"], 409)
        self.assertEqual(body["code"], "not_attached")
        self.assertEqual(self.native.state["requests"], [])
