import io
import json
import sys
import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from wsgiref.util import setup_testing_defaults

from wdtt_panel import app
from wdtt_panel.security import csrf_token, hash_password, read_session


class RateLimiterTests(unittest.TestCase):
    def test_bounded_keys_failures_and_saturated_unknown_fail_closed(self):
        rate = app.RateLimiter()
        now = [1000.0]
        with mock.patch.object(app.time, "monotonic", side_effect=lambda: now[0]), mock.patch.object(rate, "MAX_KEYS", 4):
            for i in range(1000):
                self.assertTrue(rate.allowed("empty-" + str(i)))
            self.assertEqual(rate.failures, {})
            for _ in range(100):
                rate.fail("blocked")
            self.assertFalse(rate.allowed("blocked"))
            self.assertEqual(len(rate.failures[rate._key("blocked")]), rate.MAX_FAILURES)
            for i in range(3):
                rate.fail("held-" + str(i))
            for i in range(1000):
                key = "unknown-" + str(i)
                self.assertFalse(rate.allowed(key))
                rate.fail(key)
            self.assertEqual(len(rate.failures), 4)
            self.assertTrue(all(isinstance(key, bytes) and len(key) == 32 for key in rate.failures))
            self.assertFalse(rate.allowed("blocked"))
            self.assertTrue(rate.allowed("held-0"))
            rate.clear("held-0")
            self.assertTrue(rate.allowed("new"))
            rate.fail("new")
            self.assertEqual(len(rate.failures), 4)
            # Unrelated stale keys expire without another request to each key.
            now[0] += rate.WINDOW_SECS
            self.assertTrue(rate.allowed("fresh"))
            self.assertEqual(rate.failures, {})

    def test_partial_window_keeps_latest_failures(self):
        rate = app.RateLimiter()
        now = [0.0]
        with mock.patch.object(app.time, "monotonic", side_effect=lambda: now[0]):
            for i in range(10):
                now[0] = float(i)
                rate.fail("key")
            self.assertEqual(rate.failures[rate._key("key")], list(map(float, range(2, 10))))
            now[0] = 901.0
            self.assertFalse(rate.allowed("key"))
            now[0] = 902.0
            self.assertTrue(rate.allowed("key"))


class AppSmokeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.config = root / "config.json"
        self.state = root / "panel.db"
        self.config.write_text(
            json.dumps(
                {
                    "username": "admin",
                    "password_hash": hash_password("Panel-password-12345"),
                    "session_secret": "test-session-secret",
                    "base_path": "/private-panel-path/",
                    "public_host": "panel.example.com",
                    "https_port": 8443,
                    "listen_host": "127.0.0.1",
                    "listen_port": 8787,
                    "certificate_path": "",
                }
            ),
            encoding="utf-8",
        )
        fake_admin = Path(__file__).with_name("fake_admin.py")
        self.patchers = [
            mock.patch.object(app, "CONFIG_FILE", self.config),
            mock.patch.object(app, "STATE_DB", self.state),
            mock.patch.object(app, "ADMIN_COMMAND", [sys.executable, str(fake_admin)]),
        ]
        for patcher in self.patchers:
            patcher.start()
        self.panel = app.Panel()

    def tearDown(self):
        for patcher in reversed(self.patchers):
            patcher.stop()
        self.temp.cleanup()

    def request(self, path, method="GET", body=b"", cookie="", csrf="", auth=""):
        environ = {}
        setup_testing_defaults(environ)
        environ.update(
            {
                "PATH_INFO": path,
                "REQUEST_METHOD": method,
                "CONTENT_LENGTH": str(len(body)),
                "CONTENT_TYPE": "application/x-www-form-urlencoded",
                "wsgi.input": io.BytesIO(body),
                "REMOTE_ADDR": "127.0.0.1",
                "HTTP_COOKIE": cookie,
                "HTTP_X_CSRF_TOKEN": csrf,
                "HTTP_AUTHORIZATION": auth,
            }
        )
        captured = {}

        def start_response(status, headers):
            captured["status"] = status
            captured["headers"] = dict(headers)

        response = b"".join(self.panel(environ, start_response))
        return captured, response

    def test_audit_retention_preserves_existing_by_default_and_opt_in_only(self):
        with closing(sqlite3.connect(self.state)) as db:
            schema = db.execute("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name").fetchall()
            db.executemany("INSERT INTO audit(created_at,username,remote_addr,action,status,detail) VALUES(?,?,?,?,?,?)",
                           [(i,"synthetic","127.0.0.1","fixture","ok","") for i in range(205)])
            db.execute("INSERT INTO vk_hash_library(value,created_at) VALUES (?,?)", ("fixture", 1))
            db.commit()
        self.panel.audit({"REMOTE_ADDR":"127.0.0.1"}, "fixture", "ok")
        with closing(sqlite3.connect(self.state)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM audit").fetchone()[0], 206)
        self.assertEqual(len(self.panel.audit_rows()["items"]), 200)
        config = json.loads(self.config.read_text(encoding="utf-8"))
        config["audit_retention"] = {"mode":"keep_latest", "max_rows":200}
        self.config.write_text(json.dumps(config), encoding="utf-8")
        opted_in = app.Panel()
        with closing(sqlite3.connect(self.state)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM audit").fetchone()[0], 206)
        opted_in.audit({"REMOTE_ADDR":"127.0.0.1"}, "fixture", "ok")
        with closing(sqlite3.connect(self.state)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*),MIN(id),MAX(id) FROM audit").fetchone(), (200, 8, 207))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM vk_hash_library").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name").fetchall(), schema)
        # Removing the optional config stops future pruning; no default deletion.
        del config["audit_retention"]
        self.config.write_text(json.dumps(config), encoding="utf-8")
        app.Panel().audit({"REMOTE_ADDR":"127.0.0.1"}, "fixture", "ok")
        with closing(sqlite3.connect(self.state)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM audit").fetchone()[0], 201)

    def test_audit_retention_rejects_bad_config_before_state(self):
        config = json.loads(self.config.read_text(encoding="utf-8"))
        for invalid in (None, {}, {"mode":"keep_latest","max_rows":True}, {"mode":"keep_latest","max_rows":199},
                        {"mode":"keep_latest","max_rows":100001}, {"mode":"keep_latest","max_rows":200.0},
                        {"mode":"other","max_rows":200}, {"mode":"keep_latest","max_rows":200,"extra":True}):
            config["audit_retention"] = invalid
            self.config.write_text(json.dumps(config), encoding="utf-8")
            with mock.patch.object(app.Panel,"init_state") as initialized:
                with self.assertRaisesRegex(RuntimeError,"Invalid audit_retention"):
                    app.Panel()
                initialized.assert_not_called()

    def test_api_v1_password_login_and_bearer_requests(self):
        headers, body = self.request("/private-panel-path/api/v1/info")
        self.assertTrue(headers["status"].startswith("200"))
        parsed = json.loads(body)
        self.assertEqual(parsed["result"]["api_version"], 1)
        self.assertEqual(parsed["result"]["auth"]["type"], "password")

        headers, body = self.request("/private-panel-path/api/v1/overview")
        self.assertTrue(headers["status"].startswith("401"))
        self.assertFalse(json.loads(body)["ok"])

        payload = json.dumps({"password": "Panel-password-12345"}).encode()
        headers, body = self.request("/private-panel-path/api/v1/auth/login", "POST", payload)
        self.assertTrue(headers["status"].startswith("200"))
        token = json.loads(body)["result"]["token"]

        headers, body = self.request("/private-panel-path/api/v1/overview", auth=f"Bearer {token}")
        self.assertTrue(headers["status"].startswith("200"))
        self.assertTrue(json.loads(body)["ok"])

        headers, body = self.request("/private-panel-path/api/v1/qwdtt/subscription", auth=f"Bearer {token}")
        self.assertTrue(headers["status"].startswith("200"))
        subscription = json.loads(body)["result"]
        self.assertEqual(subscription["subscriptionName"], "WDTT panel.example.com")
        self.assertEqual(subscription["profiles"][0]["peer"], "panel.example.com:56000")
        self.assertEqual(subscription["profiles"][0]["workers"], 16)

        payload = json.dumps({"label": "Mobile client"}).encode()
        headers, body = self.request(
            "/private-panel-path/api/v1/users/create",
            "POST",
            payload,
            auth=f"Bearer {token}",
        )
        self.assertTrue(headers["status"].startswith("200"))
        self.assertEqual(json.loads(body)["result"]["label"], "Mobile client")

        payload = json.dumps(
            {
                "password": "DemoUserA123",
                "operation_id": "app-adjust-test-0001",
                "expiration_mode": "adjust_days",
                "days_delta": 7,
                "traffic_mode": "subtract",
                "traffic_gib": 5,
            }
        ).encode()
        headers, body = self.request(
            "/private-panel-path/api/v1/users/adjust-plan",
            "POST",
            payload,
            auth=f"Bearer {token}",
        )
        self.assertTrue(headers["status"].startswith("200"))
        self.assertTrue(json.loads(body)["ok"])

        payload = json.dumps({"keep_days": 14, "targets": ["service_logs", "package_cache"]}).encode()
        headers, body = self.request(
            "/private-panel-path/api/v1/cleanup/preview",
            "POST",
            payload,
            auth=f"Bearer {token}",
        )
        self.assertTrue(headers["status"].startswith("200"))
        self.assertEqual(json.loads(body)["result"]["estimated_freed_bytes"], 1024)

    def test_personal_page_and_subscription_do_not_expose_admin_path(self):
        token = self.panel.personal_token("DemoUserA123")
        headers, body = self.request(f"/client/{token}/")
        self.assertTrue(headers["status"].startswith("200"))
        self.assertEqual(headers["headers"]["X-Robots-Tag"], "noindex, nofollow, noarchive")
        self.assertIn("Действует до".encode(), body)
        self.assertNotIn(b"private-panel-path", body)

        headers, body = self.request(f"/client/{token}/subscription.json")
        self.assertTrue(headers["status"].startswith("200"))
        subscription = json.loads(body)
        self.assertEqual(subscription["profiles"][0]["password"], "DemoUserA123")
        self.assertGreater(subscription["trafficLimitMb"], subscription["trafficUsedMb"])

        headers, _ = self.request("/client/" + "0" * 64 + "/")
        self.assertTrue(headers["status"].startswith("404"))

    def test_user_statistics_accumulate_daily_and_total_traffic(self):
        first = {
            "users": [{"password": "TrafficUser123", "down_bytes": 100, "up_bytes": 50, "connected": False}],
            "admins": [],
        }
        with mock.patch.object(app.time, "time", return_value=1_800_000_000):
            enriched = self.panel.enrich_user_statistics(first)
        self.assertEqual(enriched["users"][0]["traffic_total_bytes"], 150)
        self.assertEqual(enriched["users"][0]["traffic_today_bytes"], 0)
        self.assertEqual(enriched["users"][0]["connection_state"], "offline")

        second = {
            "users": [
                {
                    "password": "TrafficUser123",
                    "down_bytes": 140,
                    "up_bytes": 70,
                    "connected": False,
                    "last_upload_at": 1_800_000_003,
                }
            ],
            "admins": [],
        }
        with mock.patch.object(app.time, "time", return_value=1_800_000_010):
            enriched = self.panel.enrich_user_statistics(second)
        self.assertEqual(enriched["users"][0]["traffic_today_bytes"], 60)
        self.assertEqual(enriched["users"][0]["traffic_total_bytes"], 210)
        self.assertTrue(enriched["users"][0]["recently_active"])
        self.assertEqual(enriched["users"][0]["connection_state"], "active")

        reset_counter = {
            "users": [{"password": "TrafficUser123", "down_bytes": 5, "up_bytes": 1, "connected": False}],
            "admins": [],
        }
        with mock.patch.object(app.time, "time", return_value=1_800_000_020):
            enriched = self.panel.enrich_user_statistics(reset_counter)
        self.assertEqual(enriched["users"][0]["traffic_today_bytes"], 66)
        self.assertEqual(enriched["users"][0]["traffic_total_bytes"], 216)

    def test_login_page_and_authenticated_overview(self):
        headers, body = self.request("/private-panel-path/")
        self.assertTrue(headers["status"].startswith("200"))
        self.assertIn(b"WDTT Control", body)
        self.assertIn(b'href="https://github.com/lebrit/wdtt-control-panel-android/releases" target="_blank" rel="noopener noreferrer"', body)

        form = b"username=admin&password=Panel-password-12345"
        headers, _ = self.request("/private-panel-path/login", "POST", form)
        self.assertTrue(headers["status"].startswith("303"))
        cookie = headers["headers"]["Set-Cookie"].split(";", 1)[0]
        headers, page = self.request("/private-panel-path/", cookie=cookie)
        self.assertTrue(headers["status"].startswith("200"))
        self.assertIn(b'href="https://github.com/lebrit/wdtt-control-panel-android/releases" target="_blank" rel="noopener noreferrer"', page)

        headers, body = self.request("/private-panel-path/api/overview", cookie=cookie)
        self.assertTrue(headers["status"].startswith("200"))
        parsed = json.loads(body)
        self.assertTrue(parsed["ok"])

        headers, body = self.request("/private-panel-path/api/xray", cookie=cookie)
        self.assertTrue(headers["status"].startswith("200"))
        self.assertEqual(json.loads(body)["result"]["settings"]["mode"], "managed")
        headers, body = self.request("/private-panel-path/api/warp", cookie=cookie)
        self.assertTrue(headers["status"].startswith("200"))
        self.assertFalse(json.loads(body)["result"]["profile_exists"])
        headers, body = self.request("/private-panel-path/api/cascade", cookie=cookie)
        self.assertTrue(headers["status"].startswith("200"))
        self.assertFalse(json.loads(body)["result"]["settings"]["enabled"])
        headers, body = self.request("/private-panel-path/api/logs", cookie=cookie)
        self.assertTrue(headers["status"].startswith("200"))
        self.assertEqual(json.loads(body)["result"]["source"], "wdtt")
        self.assertEqual(parsed["result"]["stats"]["active"], 2)

    def test_vk_hash_library_is_managed_without_calling_root_helper(self):
        form = b"username=admin&password=Panel-password-12345"
        headers, _ = self.request("/private-panel-path/login", "POST", form)
        cookie = headers["headers"]["Set-Cookie"].split(";", 1)[0]
        token = cookie.split("=", 1)[1]
        session = read_session(token, "test-session-secret")
        csrf = csrf_token(session["n"], "test-session-secret")

        payload = json.dumps({"hashes": "https://vk.com/call/join/hash_one, hash_two"}).encode()
        headers, body = self.request("/private-panel-path/api/vk-hashes", "POST", payload, cookie, csrf)
        self.assertTrue(headers["status"].startswith("200"))
        self.assertEqual(json.loads(body)["result"]["hashes"], ["hash_one", "hash_two"])

        headers, body = self.request("/private-panel-path/api/vk-hashes", cookie=cookie)
        self.assertTrue(headers["status"].startswith("200"))
        self.assertEqual(json.loads(body)["result"]["hashes"], ["hash_one", "hash_two"])

        payload = json.dumps({"hash": "hash_one"}).encode()
        headers, body = self.request("/private-panel-path/api/vk-hashes/delete", "POST", payload, cookie, csrf)
        self.assertTrue(headers["status"].startswith("200"))
        self.assertEqual(json.loads(body)["result"]["hashes"], ["hash_two"])

        headers, body = self.request("/private-panel-path/api/vk-hashes/export", cookie=cookie)
        self.assertTrue(headers["status"].startswith("200"))
        exported = json.loads(body)["result"]
        self.assertEqual(exported["count"], 1)
        self.assertIn("wdtt-panel-vk-hash-library-v1", exported["content"])

        payload = json.dumps({"content": '{"format":"wdtt-panel-vk-hash-library-v1","hashes":["hash_two","hash_three"]}'}).encode()
        headers, body = self.request("/private-panel-path/api/vk-hashes/import", "POST", payload, cookie, csrf)
        self.assertTrue(headers["status"].startswith("200"))
        imported = json.loads(body)["result"]
        self.assertEqual(imported["imported"], 1)
        self.assertEqual(imported["hashes"], ["hash_two", "hash_three"])

        payload = json.dumps(
            {"count": 2, "vk_hash": "manual_one, manual_two", "ports": "56000,56001,9000"}
        ).encode()
        headers, _ = self.request("/private-panel-path/api/users/create-bulk", "POST", payload, cookie, csrf)
        self.assertTrue(headers["status"].startswith("200"))
        headers, body = self.request("/private-panel-path/api/vk-hashes", cookie=cookie)
        self.assertEqual(json.loads(body)["result"]["hashes"], ["hash_two", "hash_three", "manual_one", "manual_two"])

        payload = json.dumps({"label": "Авто клиент"}).encode()
        with mock.patch.object(app.secrets, "choice", return_value="manual_two"):
            headers, body = self.request("/private-panel-path/api/users/create-auto", "POST", payload, cookie, csrf)
        self.assertTrue(headers["status"].startswith("200"))
        created = json.loads(body)["result"]
        self.assertEqual(created["label"], "Авто клиент")
        self.assertEqual(created["vk_hash"], "manual_two")
        self.assertEqual(created["password"], "AutoDemoUser123")

    def test_route_plan_is_authenticated_pure_preview(self):
        headers, _ = self.request("/private-panel-path/login", "POST",
                                  b"username=admin&password=Panel-password-12345")
        cookie = headers["headers"]["Set-Cookie"].split(";", 1)[0]
        session = read_session(cookie.split("=", 1)[1], "test-session-secret")
        csrf = csrf_token(session["n"], "test-session-secret")
        payload = json.dumps({"version": 1, "mode": "standalone", "listen_port": 17890,
                              "default": "direct", "egress": [], "rules": []}).encode()
        endpoint = "/private-panel-path/api/xray/route-plan"
        with mock.patch.object(app.Panel, "admin", side_effect=AssertionError("root helper called")), \
             mock.patch.object(app.Panel, "_legacy_admin", side_effect=AssertionError("root helper called")):
            headers, _ = self.request(endpoint, "POST", payload, cookie=cookie)
            self.assertTrue(headers["status"].startswith("403"))
            headers, _ = self.request(endpoint, "GET", cookie=cookie)
            self.assertTrue(headers["status"].startswith("405"))
            headers, body = self.request(endpoint, "POST", payload, cookie=cookie, csrf=csrf)
            self.assertTrue(headers["status"].startswith("200"))
            result = json.loads(body)["result"]
            self.assertFalse(result["mutates_host"])
            self.assertEqual(result["xray_preview"]["inbounds"][0]["listen"], "127.0.0.1")
            self.assertEqual(result["normalized"]["mode"], "standalone")
            for bad in (b'{"mode":"attached"}', b'{"a":1,"a":2}', b"x" * (256 * 1024 + 1)):
                headers, _ = self.request(endpoint, "POST", bad, cookie=cookie, csrf=csrf)
                self.assertTrue(headers["status"].startswith("400"))
        headers, page = self.request("/private-panel-path/", cookie=cookie)
        self.assertIn(b'id="managed-plan-preview"', page)
        self.assertIn(b'id="managed-plan-result"', page)

    def test_telegram_settings_routes_call_root_helper(self):
        form = b"username=admin&password=Panel-password-12345"
        headers, _ = self.request("/private-panel-path/login", "POST", form)
        cookie = headers["headers"]["Set-Cookie"].split(";", 1)[0]
        token = cookie.split("=", 1)[1]
        session = read_session(token, "test-session-secret")
        csrf = csrf_token(session["n"], "test-session-secret")

        headers, body = self.request("/private-panel-path/api/telegram", cookie=cookie)
        self.assertTrue(headers["status"].startswith("200"))
        self.assertTrue(json.loads(body)["result"]["enabled"])

        payload = json.dumps({"enabled": True, "admin_id": "123456789", "bot_token": "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ_test"}).encode()
        headers, body = self.request("/private-panel-path/api/telegram/save", "POST", payload, cookie, csrf)
        self.assertTrue(headers["status"].startswith("200"))
        self.assertEqual(json.loads(body)["result"]["admin_id"], "123456789")

        headers, body = self.request("/private-panel-path/api/telegram/test", "POST", b"{}", cookie, csrf)
        self.assertTrue(headers["status"].startswith("200"))
        self.assertTrue(json.loads(body)["result"]["sent"])


if __name__ == "__main__":
    unittest.main()
