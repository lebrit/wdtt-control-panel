from __future__ import annotations

import copy
import io
import os
import json
import tempfile
import time
import unittest
from http.cookies import SimpleCookie
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode
from wsgiref.util import setup_testing_defaults

from wdtt_panel import app, security, telemetry as tm
from wdtt_panel.attached_admin import AttachedError, NativeAdminClient

PASSWORD = "QA-panel-login-telemetry"
PRIVATE_LABEL = "PrivateTestRoute"
SECRET = "QA_NATIVE_PASSWORD_NEVER_FORWARD"


class TelemetryApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=Path.home() if os.name=='posix' else None)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = self.root / "panel.json"
        self.state = self.root / "panel.db"
        self.snapshot = self.root / "telemetry.json"
        token = self.root / "native.token"
        token.write_text("QA_native_auth_token_only_3433921", encoding="ascii")
        token.chmod(0o600)
        self.cfg = {"username":"qa","password_hash":security.hash_password(PASSWORD),
                    "session_secret":"QA-static-session-secret-telemetry","base_path":"/qa/",
                    "public_host":"panel.example.invalid","mode":"attached",
                    "attached_admin":{"url":"https://127.0.0.1:49199","token_file":str(token),
                                      "cert_sha256":"a"*64,"peer":"vpn.example.invalid:56781"}}
        self.configured = {"enabled":True,"snapshot_path":str(self.snapshot),"host_metrics":True,
            "max_age_seconds":60,"disk_label":"Test volume",
            "egresses":[{"id":"eg","name":"Test Exit","kind":"direct","probe_scope":"egress"}],
            "routes":[{"id":"route","name":PRIVATE_LABEL,"egress_order":["eg"]}]}
        if os.name == "posix": self.configured["expected_uid"]=os.getuid()
        self.now=int(time.time())
        self.data={"schema_version":1,"generated_at":self.now,
            "host":{"source":"local_agent","scope":"host","observed_at":self.now,"cpu_percent":25.0,
                    "memory":{"total_bytes":10000,"used_bytes":2500},
                    "disk":{"total_bytes":100000,"used_bytes":5000},"disk_label":"Test volume"},
            "egresses":[{"id":"eg","source":"supervised_probe","probe_scope":"egress",
                         "observed_at":self.now,"health":"up","latency_ms":34.5}],
            "routes":[{"id":"route","source":"supervised_selector","observed_at":self.now,
                       "selected_egress_id":"eg","reason_code":"normal"}]}
        self.native_rows=[{"password":SECRET,"label":"QA User","max_devices":1,"device_ids":[],
                           "expires_at":self.now+10000,"is_deactivated":False,"active_devices":0}]

        self.patches=[mock.patch.object(app,"CONFIG_FILE",self.config),
                      mock.patch.object(app,"STATE_DB",self.state),
                      mock.patch.object(app.Panel,"admin",side_effect=AssertionError("legacy helper forbidden")),
                      mock.patch.object(NativeAdminClient,"request",autospec=True,
                        side_effect=lambda _self,op,form=None: {"passwords":copy.deepcopy(self.native_rows)}
                        if op=="list" and not form else self.fail("unexpected native mutation"))]
        self.mocks=[p.start() for p in self.patches]
        for patch in self.patches: self.addCleanup(patch.stop)

    def panel(self, *, enabled=True, config=None, data=None):
        cfg=copy.deepcopy(self.cfg)
        if enabled:
            cfg["telemetry"]=copy.deepcopy(self.configured if config is None else config)
        self.config.write_text(json.dumps(cfg),encoding="utf-8")
        self.snapshot.write_text(json.dumps(self.data if data is None else data),encoding="utf-8")
        self.snapshot.chmod(0o640)
        return app.Panel()

    def request(self,panel,route,method="GET",payload=None,auth="",cookie="",csrf="",query="",form=False):
        data=b"" if payload is None else (urlencode(payload) if form else json.dumps(payload)).encode()
        env={}; setup_testing_defaults(env)
        env.update({"REQUEST_METHOD":method,"PATH_INFO":"/qa/"+route,"CONTENT_LENGTH":str(len(data)),
                    "CONTENT_TYPE":"application/x-www-form-urlencoded" if form else "application/json",
                    "wsgi.input":io.BytesIO(data),"REMOTE_ADDR":"127.0.0.1","QUERY_STRING":query,
                    "HTTP_AUTHORIZATION":"Bearer "+auth if auth else "","HTTP_COOKIE":cookie,
                    "HTTP_X_CSRF_TOKEN":csrf,"wsgi.url_scheme":"https"})
        captured={}
        def response(status,headers):
            captured.update(status=int(status.split()[0]),headers=dict(headers))
        body=b"".join(panel(env,response))
        try: result=json.loads(body)
        except (ValueError,UnicodeError): result=None
        return captured["status"],captured["headers"],body,result

    def auth(self,panel):
        response=self.request(panel,"api/v1/auth/login","POST",{"username":"qa","password":PASSWORD})
        self.assertEqual(response[0],200)
        return response[3]["result"]["token"]

    def web_auth(self,panel):
        response=self.request(panel,"login","POST",{"username":"qa","password":PASSWORD},form=True)
        self.assertIn(response[0],(302,303))
        token=SimpleCookie(response[1]["Set-Cookie"])["wdtt_session"].value
        state=security.read_session(token,self.cfg["session_secret"])
        return {"cookie":"wdtt_session="+token,
                "csrf":security.csrf_token(state["n"],self.cfg["session_secret"])}

    def result(self,response):
        self.assertEqual(response[0],200,response[0])
        self.assertEqual(response[1].get("Cache-Control"),"no-store")
        self.assertTrue(response[3]["ok"])
        self.assertNotIn(SECRET.encode(),response[2])
        self.assertNotIn(str(self.snapshot).encode(),response[2])
        self.assertNotIn(self.snapshot.name.encode(),response[2])
        self.assertNotIn(b"127.0.0.1:49199",response[2])
        return response[3]["result"]

    def test_auth_required_and_public_info_no_snapshot_read(self):
        panel=self.panel()
        with mock.patch.object(tm,"read_local_snapshot",side_effect=AssertionError("public read")):
            info=self.result(self.request(panel,"api/v1/info"))
            self.assertIn("attached.telemetry",info["capabilities"])
            self.assertNotIn(PRIVATE_LABEL,json.dumps(info))
            self.assertFalse(info["deployment"]["capabilities"]["metrics"]["host"])
            self.assertNotIn("telemetry",info["deployment"])
            self.assertEqual(self.request(panel,"api/v1/attached/telemetry")[0],401)
            self.assertNotIn(PRIVATE_LABEL.encode(),self.request(panel,"api/attached/telemetry")[2])
            self.auth(panel)  # login response also contains no telemetry values
        self.assertEqual(self.mocks[3].call_count,0)

    def test_stock_without_opt_in_unchanged(self):
        panel=self.panel(enabled=False)
        token=self.auth(panel)
        with mock.patch.object(tm,"read_local_snapshot",side_effect=AssertionError("disabled read")):
            cap=self.result(self.request(panel,"api/v1/attached/capabilities",auth=token))
            self.assertNotIn("telemetry",cap)
            self.assertFalse(cap["metrics_available"])
            overview=self.result(self.request(panel,"api/v1/overview",auth=token))
            self.assertNotIn("telemetry",overview)
            self.assertIsNone(overview["host_metrics"])
            self.assertIsNone(overview["tunnel_health"])
            self.assertEqual(self.result(self.request(panel,"api/v1/attached/telemetry",auth=token))["snapshot_state"],"disabled")

    def test_authenticated_dual_api_observed_metrics_no_tunnel_claim(self):
        panel=self.panel(); token=self.auth(panel); web=self.web_auth(panel)
        for prefix,credentials in (("api/v1/",{"auth":token}),("api/",web)):
            view=self.result(self.request(panel,prefix+"attached/telemetry",**credentials))
            self.assertEqual(view["host"]["cpu_percent"],25.0)
            self.assertEqual(view["egresses"][0]["latency_ms"],34.5)
            self.assertEqual(view["routes"][0]["fallback_state"],"primary")
            self.assertFalse(view["system_actions"])
            cap=self.result(self.request(panel,prefix+"attached/capabilities",**credentials))
            self.assertTrue(cap["capabilities"]["metrics"]["host"])
            self.assertTrue(cap["metrics_available"])
            self.assertFalse(cap["capabilities"]["metrics"]["route_health"])
            self.assertFalse(cap["capabilities"]["metrics"]["relay_health"])
            self.assertEqual(cap["telemetry"]["capabilities"]["egress_health"]["state"],"known")
            overview=self.result(self.request(panel,prefix+"attached/overview",**credentials))
            self.assertEqual(overview["telemetry"]["host"],view["host"])
            self.assertEqual(overview["telemetry"]["valid_until"],view["valid_until"])
            self.assertEqual(overview["host_metrics"],view["host"])
            self.assertIsNone(overview["tunnel_health"])
            self.assertIsNone(overview["stats"])
        self.assertEqual(self.mocks[2].call_count,0)

    def test_post_denied_and_query_cannot_choose_input(self):
        panel=self.panel(); token=self.auth(panel)
        before=self.snapshot.read_bytes(); native_before=self.mocks[3].call_count
        response=self.request(panel,"api/v1/attached/telemetry","POST",{"url":"http://x"},auth=token)
        self.assertEqual(response[0],405)
        with mock.patch.object(tm,"read_local_snapshot",wraps=tm.read_local_snapshot) as read:
            result=self.result(self.request(panel,"api/v1/attached/telemetry",auth=token,
                query="snapshot_path=/etc/passwd&url=https%3A%2F%2Fexample.invalid"))
            self.assertEqual(result["snapshot_state"],"fresh")
            read.assert_called_once_with(self.snapshot,self.configured.get("expected_uid"))
        self.assertEqual(self.snapshot.read_bytes(),before)
        self.assertEqual(self.mocks[3].call_count,native_before)

    def test_stale_agent_scope_and_invalid_never_legacy_host(self):
        for data,expected in (({**self.data,"generated_at":self.now-1000,
            "host":{**self.data["host"],"observed_at":self.now-1000},
            "egresses":[],"routes":[]},"stale"),
            ({**self.data,"host":{**self.data["host"],"scope":"agent_environment"}},"fresh"),
            ({**self.data,"schema_version":99},"invalid")):
            panel=self.panel(data=data); token=self.auth(panel)
            result=self.result(self.request(panel,"api/v1/attached/overview",auth=token))
            self.assertEqual(result["telemetry"]["snapshot_state"],expected)
            self.assertFalse(result["metrics_available"])
            self.assertFalse(result["capabilities"]["metrics"]["host"])
            self.assertIsNone(result["host_metrics"])
            self.assertIsNone(result["tunnel_health"])

    def test_native_unavailable_still_independent_observation(self):
        panel=self.panel(); token=self.auth(panel)
        self.mocks[3].side_effect=AttachedError(502,"native_auth_failed","Unavailable")
        result=self.result(self.request(panel,"api/v1/attached/overview",auth=token))
        self.assertFalse(result["admin_api_reachable"])
        self.assertEqual(result["admin_api_error_code"],"native_auth_failed")
        self.assertEqual(result["telemetry"]["host"]["cpu_percent"],25.0)
        count=self.mocks[3].call_count
        view=self.result(self.request(panel,"api/v1/attached/telemetry",auth=token))
        self.assertEqual(view["snapshot_state"],"fresh")
        self.assertEqual(self.mocks[3].call_count,count)

    def test_malformed_opt_in_no_raw_url_return(self):
        config={**self.configured,"snapshot_path":"https://secret.example.invalid/internal"}
        panel=self.panel(config=config); token=self.auth(panel)
        with mock.patch.object(tm,"read_local_snapshot",side_effect=AssertionError("invalid input read")):
            response=self.request(panel,"api/v1/attached/telemetry",auth=token)
        result=self.result(response)
        self.assertEqual(result["snapshot_state"],"invalid")
        self.assertNotIn(b"secret.example.invalid",response[2])

if __name__=="__main__":
    unittest.main()
