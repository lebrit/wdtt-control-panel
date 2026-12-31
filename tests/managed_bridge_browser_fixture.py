"""Real local panel WSGI, synthetic controller contract; never opens a Unix socket or host helper."""
import json
import sys
import threading
from pathlib import Path
from unittest import mock
from wsgiref.simple_server import make_server, WSGIRequestHandler

root = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root))
sys.path.insert(0,str(root/"tests"))
import test_attached_admin as native
from test_managed_bridge import MockController, configured_controller
from wdtt_panel import app


class Quiet(WSGIRequestHandler):
    def log_message(self,*args):
        pass


def run():
    native.AttachedTests.setUpClass()
    case=native.AttachedTests()
    try:
        case.setUp()
        try:
            controller=MockController()
            panel=case.panel
            panel.config["managed_controller"]={"enabled":True}
            panel.managed_controller=configured_controller()
            panel.managed_controller._exchange=mock.Mock(side_effect=controller.exchange)
            with make_server("127.0.0.1",0,panel,handler_class=Quiet) as server:
                print(json.dumps({"port":server.server_port}),flush=True)
                def command():
                    for line in sys.stdin:
                        cmd=line.strip()
                        if cmd=="stop":break
                        if cmd=="verified":controller.verified=True
                        elif cmd=="unverified":controller.verified=False
                        elif cmd=="fail":controller.failure="outcome_unknown"
                        elif cmd=="recover":controller.failure=None
                        elif cmd=="external-change":controller.rev+=1
                        elif cmd=="wrong-preview":controller.wrong_preview=True
                        elif cmd=="correct-preview":controller.wrong_preview=False
                        elif cmd=="contradictory":controller.cap_override={"apply":True,"rollback":True,"handoff_verified":True,"reason_code":"health_gate_failed"}
                        elif cmd=="clear-contradiction":controller.cap_override=None
                        if cmd in {"counts","verified","unverified","fail","recover","external-change","wrong-preview","correct-preview","contradictory","clear-contradiction"}:
                            print(json.dumps({"ack":cmd,"revision":controller.rev,
                                "mutations":[[op,payload] for op,payload in controller.requests if op in ("apply","rollback")],
                                "native_mutations":sum(1 for r in case.native.state["requests"] if r[0]=="POST")}),flush=True)
                    server.shutdown()
                threading.Thread(target=command,daemon=True).start()
                server.serve_forever(poll_interval=0.1)
        finally:
            case.tearDown()
    finally:
        native.AttachedTests.tearDownClass()


if __name__=="__main__":
    run()
