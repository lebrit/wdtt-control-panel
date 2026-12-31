"""Integrated synthetic qWDTT HTTPS-native + telemetry fixture, no real server."""
import importlib.util
import json
import os
import sys
import threading
import time
from pathlib import Path
from wsgiref.simple_server import make_server, WSGIRequestHandler

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
spec = importlib.util.spec_from_file_location("attached_fixture", root / "tests" / "test_attached_admin.py")
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
from wdtt_panel import app


class Quiet(WSGIRequestHandler):
    def log_message(self, *_args):
        pass


def run():
    case_type = fixture.AttachedTests
    case_type.setUpClass()
    case = case_type()
    try:
        case.setUp()
        try:
            rows = {}
            for i, (name, down, up, bound) in enumerate((
                ("Demo Android", 15 << 30, 3 << 30, True),
                ("Demo laptop", 7 << 30, 2 << 30, True),
                ("Demo reserve", 2 << 30, 1 << 30, False),
            )):
                password = f"SYNTHETIC-DEMO-{i}-ONLY"
                row = fixture.entry(password, name)
                row.update(down_bytes=down, up_bytes=up, active_devices=int(bound),
                           device_ids=[f"SYNTHETIC-DEVICE-{i}"] if bound else [],
                           vk_hash="", max_devices=2)
                rows[password] = row
            case.native.state["records"] = rows
            snapshot = case.root / "telemetry-fixture.json"
            now = int(time.time())
            data = {
                "schema_version": 1, "generated_at": now,
                "host": {"source": "local_agent", "scope": "host", "observed_at": now,
                         "cpu_percent": 25, "memory": {"total_bytes": 10000, "used_bytes": 5000},
                         "disk": {"total_bytes": 100000, "used_bytes": 75000}, "disk_label": "Demo volume"},
                "egresses": [{"id": "edge", "source": "supervised_probe", "probe_scope": "egress",
                              "observed_at": now, "health": "up", "latency_ms": 35}],
                "routes": [{"id": "route", "source": "supervised_selector", "observed_at": now,
                            "selected_egress_id": "edge", "reason_code": "normal"}],
            }
            snapshot.write_text(json.dumps(data), encoding="utf-8")
            snapshot.chmod(0o640)
            config = json.loads(case.config.read_text(encoding="utf-8"))
            config["telemetry"] = {
                "enabled": True, "host_metrics": True, "snapshot_path": str(snapshot), "disk_label": "Demo volume",
                "max_age_seconds": 300,
                "egresses": [{"id": "edge", "name": "Demo output", "kind": "direct", "probe_scope": "egress"}],
                "routes": [{"id": "route", "name": "Demo selector", "egress_order": ["edge"]}],
            }
            if os.name == "posix":
                config["telemetry"]["expected_uid"] = os.geteuid()
            case.config.write_text(json.dumps(config), encoding="utf-8")
            panel = app.Panel()
            with make_server("127.0.0.1", 0, panel, handler_class=Quiet) as server:
                print(json.dumps({"port": server.server_port}), flush=True)

                def stop():
                    for line in sys.stdin:
                        if line.strip() == "stop":
                            break
                        if line.strip() == "counts":
                            native = case.native.state
                            ops = [r[1].rsplit("/", 1)[-1] for r in native["requests"] if r[0] == "POST"]
                            print(json.dumps({"ack": "counts", "operations": ops, "users": len(native["records"])}), flush=True)
                    server.shutdown()

                threading.Thread(target=stop, daemon=True).start()
                server.serve_forever(poll_interval=0.1)
        finally:
            case.tearDown()
    finally:
        case_type.tearDownClass()


if __name__ == "__main__":
    run()
