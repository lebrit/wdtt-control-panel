"""Narrow web bridge: protocol, authorization, exact receives, and fail-closed gates."""
import json
import struct
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from wdtt_panel import app, managed_bridge as bridge
import test_attached_admin as native_fixture


PLAN_A = {"default": "direct", "rules": []}
PLAN_B = {"default": "block", "rules": [{"egress":"direct","domains":["example.org"],"cidrs":[]}]}
INVENTORY = [{"name":"direct","kind":"direct"},{"name":"block","kind":"block"},{"name":"fixture","kind":"socks"}]


class MockController:
    """Synthetic controller contract. No daemon, sockets, processes or host writes."""
    def __init__(self):
        self.verified = False
        self.current = PLAN_A
        self.previous = None
        self.rev = 1
        self.requests = []
        self.failure = None
        self.wrong_preview = False
        self.cap_override = None

    def state(self):
        return {"revision":self.rev,"state_hash":f"{self.rev:064x}","plan":self.current,"connectors":INVENTORY}

    def preview(self, value):
        value = bridge.plan(value)
        return {"revision":self.rev,"state_hash":f"{self.rev:064x}",
                "candidate_hash":("b" if value == PLAN_B else "a")*64,"plan":value,
                "diff":{"before":self.current,"after":value},"changes":self.current != value}

    def exchange(self, op, payload):
        self.requests.append((op,payload))
        if op in ("capabilities","status"):
            cap={"provided":True,"apply":self.verified,"preview":True,
                 "rollback":self.verified and self.previous is not None,"scope":"qwdtt-owned-tcp",
                 "health_scope":"local_listener","handoff_verified":self.verified,
                 "reason_code":"ready" if self.verified else "handoff_unverified"}
            return {**cap,**(self.cap_override or {})}
        if op == "current": return self.state()
        if op == "preview": return self.preview(self.current if self.wrong_preview else payload["plan"])
        if op == "rollback_preview":
            if self.previous is None: raise bridge.ControllerBridgeError("no_previous")
            return self.preview(self.previous)
        if op in ("apply","rollback"):
            if not self.verified: raise AssertionError("unverified mutation sent")
            if self.failure:
                raise bridge.ControllerBridgeError(self.failure)
            expected=self.preview(payload["plan"])
            if payload["revision"] != expected["revision"] or payload["state_hash"] != expected["state_hash"]:
                raise bridge.ControllerBridgeError("stale_state")
            if payload["candidate_hash"] != expected["candidate_hash"]:
                raise bridge.ControllerBridgeError("candidate_mismatch")
            if op=="rollback" and payload["plan"]!=self.previous:
                raise bridge.ControllerBridgeError("candidate_mismatch")
            if payload["approve"] is not True: raise AssertionError("missing approval")
            if expected["changes"]:
                self.previous,self.current=self.current,expected["plan"]
                self.rev+=1
            return self.state()
        raise AssertionError("unexpected operation")


def payload(preview):
    return {k:preview[k] for k in ("plan","revision","state_hash","candidate_hash")} | {"approve":True}


def configured_controller():
    with mock.patch.object(bridge,"trusted_root_path",return_value=True):
        return bridge.ManagedControllerBridge({"enabled":True},Path("/fixture/config.json"))


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.bridge=configured_controller()
        self.mock=MockController()
        self.bridge._exchange=mock.Mock(side_effect=self.mock.exchange)

    def test_config_deny_and_no_arbitrary_socket(self):
        for config in (None, {}, {"enabled":1}, {"enabled":True,"socket":"/arbitrary"}, {"enabled":True,"handoff_verified":True}):
            self.assertFalse(bridge.ManagedControllerBridge(config,Path("/x")).configured)
        with mock.patch.object(bridge,"trusted_root_path",return_value=False):
            self.assertFalse(bridge.ManagedControllerBridge({"enabled":True},Path("/x")).configured)
        with mock.patch.object(bridge,"trusted_root_path",return_value=True):
            self.assertTrue(bridge.ManagedControllerBridge({"enabled":True},Path("/x")).configured)

    def test_handoff_gate_and_preview_only(self):
        cap=self.bridge.dispatch("capabilities","GET",{})
        self.assertTrue(cap["preview"])
        self.assertFalse(cap["apply"])
        review=self.bridge.dispatch("preview","POST",{"plan":PLAN_B})
        self.assertEqual(review["diff"]["after"],PLAN_B)
        for op in ("apply","rollback"):
            with self.assertRaisesRegex(bridge.ControllerBridgeError,"handoff_unverified"):
                self.bridge.dispatch(op,"POST",payload(review))
        self.assertFalse(any(op in bridge.MUTATIONS for op,_ in self.mock.requests))
        # Even a root-owner-ready capability cannot imply verified handoff.
        c=self.mock.exchange("capabilities",{})
        c.update(apply=True,rollback=True,reason_code="ready")
        self.assertFalse(bridge.cap_result(c)["apply"])

    def test_contradictory_capability_reason_and_wrong_preview_fail_closed(self):
        self.mock.verified=True
        good=self.mock.exchange("capabilities",{})
        good.update(rollback=True)
        for reason in ("handoff_unverified","controller_unavailable","health_gate_failed","rollback_failed"):
            inconsistent={**good,"reason_code":reason}
            cap=bridge.cap_result(inconsistent)
            self.assertFalse(cap["apply"])
            self.assertFalse(cap["rollback"])
            self.assertFalse(cap["handoff_verified"])
            self.assertEqual(cap["preview"],reason=="handoff_unverified")
            self.bridge._exchange.side_effect=lambda op,body,cap=inconsistent: cap if op=="capabilities" else self.fail("unexpected controller operation")
            with self.assertRaises(bridge.ControllerBridgeError):
                self.bridge.dispatch("apply","POST",payload(self.mock.preview(PLAN_B)))
        actual=self.mock.exchange
        self.bridge._exchange.side_effect=lambda op,body: self.mock.preview(PLAN_A) if op=="preview" else actual(op,body)
        with self.assertRaisesRegex(bridge.ControllerBridgeError,"controller_unavailable"):
            self.bridge.dispatch("preview","POST",{"plan":PLAN_B})
        self.assertEqual(self.bridge._exchange.call_args_list[-1].args[0],"preview")

    def test_contradictory_proof_without_preview_or_apply_is_not_authority(self):
        self.mock.verified=True
        good=self.mock.exchange("capabilities",{})
        for item in ({**good,"preview":False}, {**good,"apply":False}):
            c=bridge.cap_result(item)
            self.assertFalse(c["handoff_verified"])
            self.assertFalse(c["apply"])
            self.assertFalse(c["rollback"])
        self.assertGreaterEqual(bridge.MUTATION_TIMEOUT,60)
        self.assertLess(bridge.MUTATION_TIMEOUT,90)

    def test_verified_synthetic_exact_receipt_and_no_replay(self):
        self.mock.verified=True
        review=self.bridge.dispatch("preview","POST",{"plan":PLAN_B})
        self.assertEqual(self.bridge.dispatch("apply","POST",payload(review))["revision"],2)
        with self.assertRaisesRegex(bridge.ControllerBridgeError,"stale_state"):
            self.bridge.dispatch("apply","POST",payload(review))
        previous=self.bridge.dispatch("rollback-preview","GET",{})
        self.assertEqual(previous["plan"],PLAN_A)
        self.assertEqual(self.bridge.dispatch("rollback","POST",payload(previous))["plan"],PLAN_A)
        self.assertEqual(self.mock.rev,3)

    def test_invalid_operation_input_and_malformed_receipt(self):
        for route,method,body in (
            ("apply","GET",{}),("unknown","POST",{}),("preview","POST",{"plan":PLAN_A,"socket":"bad"}),
            ("preview","POST",{"plan":{"default":"direct","rules":[],"listen_port":12345}}),
            ("current","GET",{"operation":"apply"}),("preview","POST",{"plan":{"default":"direct","rules":[{"egress":"direct","domains":["http://bad.example"]}]}}),
        ):
            with self.assertRaises(bridge.ControllerBridgeError):
                self.bridge.dispatch(route,method,body)
        self.assertEqual(self.mock.requests,[])
        self.mock.verified=True
        review=self.bridge.dispatch("preview","POST",{"plan":PLAN_B})
        real=self.mock.exchange
        self.bridge._exchange.side_effect=lambda op,body: {**self.mock.state(),"plan":PLAN_A} if op=="apply" else real(op,body)
        with self.assertRaisesRegex(bridge.ControllerBridgeError,"outcome_unknown"):
            self.bridge.dispatch("apply","POST",payload(review))
        self.assertEqual(self.bridge._exchange.call_args_list[-1].args[0],"apply")

    @unittest.skipUnless(os.name=="posix" and hasattr(socket,"SO_PEERCRED") and os.geteuid()==0,
                         "Linux root peer socket fixture")
    def test_real_unix_socket_peer_and_frame(self):
        client=configured_controller()
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/"control.sock"
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
                listener.bind(str(target));listener.listen(1)
                info=target.stat();received=[]
                def worker():
                    with listener.accept()[0] as peer:
                        peer.settimeout(3)
                        data=bytearray()
                        while not data.endswith(b"\n"):
                            chunk=peer.recv(8192)
                            if not chunk:break
                            data.extend(chunk)
                        received.append(json.loads(data))
                        response={"ok":True,"result":self.mock.exchange("capabilities",{})}
                        peer.sendall(json.dumps(response).encode()+b"\n")
                t=threading.Thread(target=worker,daemon=True);t.start()
                try:
                    with mock.patch.object(bridge,"SOCKET_PATH",target),mock.patch.object(bridge,"trusted_socket",return_value=(info.st_dev,info.st_ino)):
                        self.assertTrue(client._exchange("capabilities",{})["provided"])
                finally:
                    t.join(3)
                self.assertEqual(received,[{"version":1,"operation":"capabilities"}])

    def test_protocol_peer_and_framing(self):
        client=configured_controller()
        fake=mock.MagicMock()
        fake.__enter__.return_value=fake
        fake.getsockopt.return_value=struct.pack("3i",42,0,100)
        frame=json.dumps({"ok":True,"result":self.mock.exchange("capabilities",{})}).encode()+b"\n"
        fake.recv.side_effect=[frame[:17],frame[17:]]
        with mock.patch.object(bridge,"trusted_socket",return_value=(1,2)),mock.patch.object(bridge.socket,"socket",return_value=fake),mock.patch.object(bridge.socket,"SO_PEERCRED",17,create=True),mock.patch.object(bridge.socket,"AF_UNIX",1,create=True):
            self.assertTrue(client._exchange("capabilities",{})["provided"])
            self.assertEqual(json.loads(fake.sendall.call_args.args[0]),{"version":1,"operation":"capabilities"})
            fake.reset_mock()
            fake.getsockopt.return_value=struct.pack("3i",42,1001,100)
            with self.assertRaisesRegex(bridge.ControllerBridgeError,"controller_unavailable"):
                client._exchange("capabilities",{})
            fake.sendall.assert_not_called()
            fake.getsockopt.return_value=struct.pack("3i",42,0,100)
            fake.recv.side_effect=[b'{"ok":true,"ok":true,"result":{}}\n']
            with self.assertRaisesRegex(bridge.ControllerBridgeError,"controller_unavailable"):
                client._exchange("capabilities",{})
            fake.recv.side_effect=TimeoutError()
            with self.assertRaisesRegex(bridge.ControllerBridgeError,"outcome_unknown"):
                client._exchange("apply",{})


class ManagedHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        native_fixture.AttachedTests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        native_fixture.AttachedTests.tearDownClass()

    def setUp(self):
        self.case=native_fixture.AttachedTests()
        self.case.setUp()
        self.controller=MockController()
        self.case.panel.config["managed_controller"]={"enabled":True}
        self.case.panel.managed_controller=configured_controller()
        self.case.panel.managed_controller._exchange=mock.Mock(side_effect=self.controller.exchange)

    def tearDown(self):
        self.case.tearDown()

    def test_auth_csrf_no_public_socket_and_safe_receipts(self):
        request=self.case.request
        status,_=request("attached/managed/current",auth="none")
        self.assertEqual(status["status"],401)
        status,_=request("attached/managed/preview","POST",{"plan":PLAN_A},csrf=False)
        self.assertEqual(status["status"],403)
        status,body=request("/private/api/v1/info",auth="none")
        self.assertEqual(status["status"],200)
        self.assertNotIn("managed_controller",json.dumps(body))
        self.assertEqual(self.controller.requests,[])
        hint=self.case.result("attached/overview")["deployment"]["capabilities"]["managed_controller"]
        self.assertTrue(hint["configured"])
        self.assertEqual(self.controller.requests,[])
        review=self.case.result("attached/managed/preview","POST",{"plan":PLAN_B})
        status,body=request("attached/managed/apply","POST",payload(review))
        self.assertEqual(status["status"],403)
        self.assertEqual(body["code"],"handoff_unverified")
        self.assertFalse(any(op in bridge.MUTATIONS for op,_ in self.controller.requests))
        for raw in (b'{"plan":{},"plan":{}}',b'{"plan":{"default":NaN,"rules":[]}}'):
            status,body=request("attached/managed/preview","POST",raw=raw)
            self.assertEqual(status["status"],400)
        self.controller.verified=True
        review=self.case.result("attached/managed/preview","POST",{"plan":PLAN_B})
        receipt=self.case.result("attached/managed/apply","POST",payload(review))
        self.assertEqual(receipt["revision"],2)
        self.assertEqual(receipt["plan"],PLAN_B)
        self.assertFalse(any(r[0]=="POST" for r in self.case.native.state["requests"]))


if __name__=="__main__":
    unittest.main()
