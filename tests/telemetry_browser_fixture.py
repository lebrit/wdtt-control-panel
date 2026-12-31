"""Loopback WSGI browser fixture; no production/native network or mutations."""
import copy
import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest import mock
from wsgiref.simple_server import make_server, WSGIRequestHandler

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from wdtt_panel import app, security  # noqa: E402
from wdtt_panel.attached_admin import AttachedError, NativeAdminClient  # noqa: E402


class Quiet(WSGIRequestHandler):
    def log_message(self, *_args):
        pass


def run(stock=False):
    with tempfile.TemporaryDirectory(prefix="wdtt-telemetry-browser-",dir=Path.home() if os.name=="posix" else None) as raw:
        root=Path(raw); token=root/"native.token"; snapshot=root/"snapshot.json"
        token.write_text("QA_BROWSER_NATIVE_AUTH_ONLY_9d2c",encoding="ascii")
        token.chmod(0o600)
        cfg={"mode":"attached","username":"qa","password_hash":security.hash_password("Browser-telemetry-qa-password"),
             "session_secret":"QA-browser-session-only","base_path":"/qa/", "public_host":"panel.example.invalid",
             "https_port":8443,"attached_admin":{"url":"https://127.0.0.1:49199","token_file":str(token),
                                                 "cert_sha256":"a"*64,"peer":"vpn.example.invalid:56781"}}
        if not stock:
            cfg["telemetry"]={"enabled":True,"host_metrics":True,"snapshot_path":str(snapshot),"max_age_seconds":60,"disk_label":"Test volume",
                "egresses":[{"id":"main","name":"Fixture main","kind":"hysteria2","probe_scope":"egress"},
                            {"id":"backup","name":"Fixture backup","kind":"wireguard","probe_scope":"egress"},
                            {"id":"connector","name":"Fixture connector","kind":"warp","probe_scope":"connector"}],
                "routes":[{"id":"route","name":"Fixture selector","egress_order":["main","backup"]}]}
            if os.name=="posix": cfg["telemetry"]["expected_uid"]=os.getuid()
        file=root/"panel.json"; file.write_text(json.dumps(cfg),encoding="utf-8")
        state={"native_down":False,"native_reads":0}
        def publish(mode="fresh"):
            now=int(time.time())-(120 if mode=="stale" else 0)
            observed=now-(55 if mode=="near-expiry" else 0)
            data={"schema_version":1,"generated_at":now,
                  "host":{"source":"local_agent","scope":"host","observed_at":observed,"cpu_percent":25,
                          "memory":{"total_bytes":10000,"used_bytes":5000},
                          "disk":{"total_bytes":100000,"used_bytes":75000},"disk_label":"Test volume"},
                  "egresses":[{"id":"main","source":"supervised_probe","probe_scope":"egress","observed_at":observed,
                               "health":"down","reason_code":"timeout"},
                              {"id":"backup","source":"supervised_probe","probe_scope":"egress","observed_at":observed,
                               "health":"up","latency_ms":34.5},
                              {"id":"connector","source":"supervised_probe","probe_scope":"connector","observed_at":observed,
                               "health":"unknown","reason_code":"not_checked"}],
                  "routes":[{"id":"route","source":"supervised_selector","observed_at":observed,
                             "selected_egress_id":"backup","reason_code":"health_failover"}]}
            pending=root/"pending.json"; pending.write_text(json.dumps(data),encoding="utf-8")
            pending.chmod(0o640); pending.replace(snapshot)
        publish()
        rows=[{"password":"QA_BROWSER_PROFILE_SECRET_NEVER_IN_TELEMETRY","label":"Browser QA User",
               "device_ids":[],"max_devices":1,"is_deactivated":False,"expires_at":int(time.time())+60000,
               "active_devices":0,"up_bytes":10,"down_bytes":20}]
        def native(_self,operation,form=None):
            if operation!="list" or form: raise AssertionError("Native mutation blocked")
            state["native_reads"]+=1
            if state["native_down"]: raise AttachedError(502,"native_auth_failed","Fixture auth error")
            return {"passwords":copy.deepcopy(rows)}
        def forbidden(*_args,**_kwargs): raise AssertionError("Legacy helper blocked")
        with mock.patch.object(app,"CONFIG_FILE",file),mock.patch.object(app,"STATE_DB",root/"panel.db"), \
             mock.patch.object(app.Panel,"admin",side_effect=forbidden), \
             mock.patch.object(NativeAdminClient,"request",autospec=True,side_effect=native):
            panel=app.Panel()
            with make_server("127.0.0.1",0,panel,handler_class=Quiet) as server:
                print(json.dumps({"port":server.server_port}),flush=True)
                def command():
                    for line in sys.stdin:
                        cmd=line.strip()
                        if cmd=="stop": break
                        if cmd in ("fresh","stale","near-expiry"): publish(cmd)
                        elif cmd=="native-down": state["native_down"]=True
                        else: continue
                        print(json.dumps({"ack":cmd,"native_reads":state["native_reads"]}),flush=True)
                    server.shutdown()
                threading.Thread(target=command,daemon=True).start()
                server.serve_forever(poll_interval=0.1)


if __name__=="__main__":
    run(stock="--stock" in sys.argv)
