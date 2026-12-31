"""Actual local WSGI browser fixture for the legacy route-plan preview."""
import importlib.util
import json
import sys
import threading
from pathlib import Path
from unittest import mock
from wsgiref.simple_server import make_server, WSGIRequestHandler

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
spec = importlib.util.spec_from_file_location("legacy_fixture", root / "tests" / "test_app.py")
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


class Quiet(WSGIRequestHandler):
    def log_message(self, *_args):
        pass


def run():
    case = fixture.AppSmokeTests()
    case.setUp()
    try:
        # Fail immediately if the pure preview ever invokes a legacy helper.
        # Ordinary legacy GETs still use the existing synthetic fake_admin fixture.
        original_admin = case.panel.admin
        original_legacy_admin = case.panel._legacy_admin
        in_preview = threading.local()

        def guarded(method):
            def call(*args, **kwargs):
                if getattr(in_preview, "active", False):
                    raise AssertionError("Preview attempted a legacy helper")
                if args and args[0] in {"xray.route_preview", "xray.save", "xray.geofiles.settings"}:
                    action, payload = args
                    if action == "xray.route_preview":
                        return {"ok": True, "result": {"scope": "dedicated", "requires_restart": True,
                                "confirm": "fixture-confirm", "expected_state": "fixture-state", "before": [],
                                "after": payload.get("friendly_rules", []), "rollback": payload.get("rollback", False)}}
                    if action == "xray.save":
                        assert payload.get("route_edit") is True and payload.get("confirm") == "fixture-confirm"
                        assert payload.get("expected_state") == "fixture-state"
                    else:
                        assert payload == {"source": "community", "auto_update": True, "interval": "1d"}
                    return {"ok": True, "result": {"fixture": True}}
                return method(*args, **kwargs)
            return call

        def wsgi(environ, start_response):
            in_preview.active = environ.get("PATH_INFO", "").endswith("/api/xray/route-plan")
            try:
                return case.panel(environ, start_response)
            finally:
                in_preview.active = False

        with mock.patch.object(case.panel, "admin", side_effect=guarded(original_admin)), \
             mock.patch.object(case.panel, "_legacy_admin", side_effect=guarded(original_legacy_admin)):
            with make_server("127.0.0.1", 0, wsgi, handler_class=Quiet) as server:
                print(json.dumps({"port": server.server_port}), flush=True)

                def stop():
                    for line in sys.stdin:
                        if line.strip() == "stop":
                            break
                    server.shutdown()

                threading.Thread(target=stop, daemon=True).start()
                server.serve_forever(poll_interval=0.1)
    finally:
        case.tearDown()


if __name__ == "__main__":
    run()
