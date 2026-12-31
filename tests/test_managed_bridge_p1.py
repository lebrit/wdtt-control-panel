"""Exercise actual P0/P1 controller dispatch through the web bridge.

The controller uses disposable state & a synthetic runner/receipt; no real
network namespaces, user traffic, proof signer, provisioning or Xray process.
"""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from wdtt_panel import managed_bridge as b, managed_handoff as h
from wdtt_panel.managed_controller import Controller, ControllerError, Store
from test_managed_controller import A, B, FakeRunner, policy, request, POSIX
from test_managed_handoff import plan_policy, Runner, Clock, Observer, ReceiptMock, manifest


def approved(preview):
    return {key: preview[key] for key in ("plan", "revision", "state_hash", "candidate_hash")} | {"approve": True}


@unittest.skipUnless(POSIX, "Linux disposable POSIX controller store")
class IntegratedBridgeP1(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        os.chmod(self.root, 0o750)
        self.store = Store(self.root, owner_uid=os.getuid(), runner_gid=os.getgid())
        self.runner = None
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(self.store.close)
        with patch.object(b, "trusted_root_path", return_value=True):
            self.bridge = b.ManagedControllerBridge({"enabled": True}, Path("/fixture/config.json"))

    def use(self, policy_obj, runner, gate=None):
        self.runner = runner
        self.addCleanup(runner.stop)
        controller = Controller(self.store, policy_obj, runner, gate=gate)
        controller.initialize()
        controller.recover_startup()
        runner.events.clear()
        def exchange(op, payload):
            try:
                return controller.dispatch(request(op, **payload), owner=False)
            except ControllerError as exc:
                raise b.ControllerBridgeError(exc.code) from None
        self.bridge._exchange = Mock(side_effect=exchange)
        return controller

    def review(self, plan=B):
        state = self.bridge.dispatch("current", "GET", {})
        preview = self.bridge.dispatch("preview", "POST", {"plan":plan})
        self.assertEqual(preview["plan"],b.plan(plan))
        self.assertEqual(preview["diff"]["before"],state["plan"])
        self.assertEqual(preview["diff"]["after"],preview["plan"])
        self.assertEqual(preview["state_hash"],state["state_hash"])
        self.assertEqual(preview["revision"],state["revision"])
        return preview

    def test_no_manifest_p0_web_preview_only(self):
        controller = self.use(policy(), FakeRunner())
        cap = self.bridge.dispatch("capabilities", "GET", {})
        self.assertEqual(cap, self.bridge.dispatch("status", "GET", {}))
        self.assertTrue(cap["preview"])
        self.assertFalse(cap["handoff_verified"] or cap["apply"] or cap["rollback"])
        review = self.review()
        before = (self.root/"runtime.json").read_bytes()
        with self.assertRaisesRegex(b.ControllerBridgeError,"handoff_unverified"):
            self.bridge.dispatch("apply","POST",approved(review))
        self.assertFalse(any(c.args[0] in b.MUTATIONS for c in self.bridge._exchange.call_args_list))
        self.assertEqual(before,(self.root/"runtime.json").read_bytes())
        self.assertEqual(self.runner.events,[])
        self.assertTrue(controller.dispatch(request("capabilities"),owner=True)["apply"])

    def test_p1_gate_attested_apply_then_expiry_blocks_web(self):
        runner=Runner();clock=Clock();observer=Observer();transport=ReceiptMock(clock,observer)
        gate=h.HandoffGate(manifest(),observer,transport,runner.identity,clock=clock)
        controller=self.use(plan_policy(),runner,gate)
        self.assertFalse(self.bridge.dispatch("status","GET",{})["apply"])
        review=self.review()
        self.assertNotIn(h.PROBE_CONNECTOR,[x["name"] for x in self.bridge.dispatch("current","GET",{})["connectors"]])
        with self.assertRaisesRegex(b.ControllerBridgeError,"handoff_unverified"):
            self.bridge.dispatch("apply","POST",approved(review))
        with self.assertRaises(b.ControllerBridgeError):
            self.bridge.dispatch("attest","POST",{})
        self.assertTrue(controller.dispatch(request("attest"),owner=True)["handoff_verified"])
        self.assertTrue(self.bridge.dispatch("capabilities","GET",{})["apply"])
        result=self.bridge.dispatch("apply","POST",approved(review))
        self.assertEqual(result["revision"],2);self.assertEqual(result["plan"],review["plan"])
        self.assertEqual([x["revision"] for x in transport.seen],[1,2])
        rollback=self.bridge.dispatch("rollback-preview","GET",{})
        self.assertEqual(rollback["plan"],A)
        clock.now+=h.LEASE_SECONDS+1
        self.assertFalse(self.bridge.dispatch("status","GET",{})["apply"])
        with self.assertRaisesRegex(b.ControllerBridgeError,"handoff_unverified"):
            self.bridge.dispatch("rollback","POST",approved(rollback))
        self.assertEqual(self.bridge.dispatch("current","GET",{})["revision"],2)
        self.assertEqual(sum(c.args[0] in b.MUTATIONS for c in self.bridge._exchange.call_args_list),1)
