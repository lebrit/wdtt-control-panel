from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wdtt_panel import managed_setup as m


def example():
    return {
        "version": 1, "mode": "standalone", "listen_port": 17890, "default": "direct",
        "egress": [{"name": "edge-a", "kind": "socks", "port": 1080},
                   {"name": "cloud", "kind": "warp", "port": 40000}],
        "rules": [{"egress": "edge-a", "domains": ["example.org"], "cidrs": ["203.0.113.0/24"]},
                  {"egress": "cloud", "domains": ["example.net"]}]
    }


class ManagedSetup(unittest.TestCase):
    def test_compiler_loopback_ordered_and_no_global_config(self):
        plan = m.normalize(example())
        c = m.compile_config(plan)
        inbound = c["inbounds"][0]
        self.assertEqual(inbound["listen"], "127.0.0.1")
        self.assertFalse(inbound["settings"]["udp"])
        self.assertEqual(c["outbounds"][0]["tag"], "direct")
        for entry in c["outbounds"][2:]:
            self.assertEqual(entry["settings"]["servers"][0]["address"], "127.0.0.1")
        self.assertEqual([x["outboundTag"] for x in c["routing"]["rules"]],
                         ["edge-a", "edge-a", "cloud", "direct"])
        self.assertNotIn("sockopt", json.dumps(c))
        fragment = m.legacy_fragment(plan)
        self.assertTrue(all(x["inboundTag"] == ["wdtt-gateway-in"] for x in fragment["routing_rules"]))
        self.assertFalse(any("network" in x for x in fragment["routing_rules"]))

    def test_reject_mutations_and_invalid_inputs(self):
        mutations = [
            ("mode", "attached"), ("listen_port", True), ("listen_port", 443),
            ("default", "unspecified"), ("version", True), ("mode", "legacy"),
            ("extra", "shell command"), ("default", 1),
            ("egress", [{"name": "direct", "kind": "http", "port": 18000}]),
            ("egress", [{"name": "inbound", "kind": "http", "port": 18000}]),
            ("egress", [{"name": "a", "kind": "socks", "port": 17890}]),
            ("egress", [{"name": "a", "kind": "socks", "port": 1080, "host": "0.0.0.0"}]),
            ("egress", [{"name": "a", "kind": "wireguard", "port": 1080}]),
            ("rules", [{"egress": "missing", "domains": ["example.org"]}]),
            ("rules", [{"egress": "direct", "domains": ["regexp:.*"]}]),
            ("rules", [{"egress": "direct", "cidrs": ["0.0.0.0/0"]}]),
            ("rules", [{"egress": "direct", "domains": ["example.org", "EXAMPLE.ORG."]}]),
            ("rules", [{"egress": "direct", "domains": ["1.2.3.4"]}]),
            ("rules", [{"egress": "direct"}])
        ]
        for k, v in mutations:
            with self.subTest(key=k, value=v):
                p = example(); p[k] = v
                with self.assertRaises(m.PlanError):
                    m.normalize(p)

    def test_hash_cas_rollback_disable(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            plan = m.normalize(example())
            empty = {"active": None, "previous": None}
            with self.assertRaises(m.PlanError):
                m.confirmed_state_change(root, "apply", "wrong", plan, m.plan_hash(empty))
            self.assertEqual(m.checked_state(root), empty)
            a = m.confirmed_state_change(root, "apply", m.plan_hash(plan), plan, m.plan_hash(empty))
            self.assertEqual(a["active"], plan)
            new = copy.deepcopy(plan); new["default"] = "block"
            with self.assertRaises(m.PlanError):
                m.confirmed_state_change(root, "apply", m.plan_hash(new), new, m.plan_hash(empty))
            b = m.confirmed_state_change(root, "apply", m.plan_hash(new), new, m.plan_hash(a))
            self.assertEqual(b["previous"], plan)
            c = m.confirmed_state_change(root, "rollback", m.plan_hash(plan), expected=m.plan_hash(b))
            self.assertEqual(c["active"], plan)
            dd = m.confirmed_state_change(root, "disable", m.plan_hash(None), expected=m.plan_hash(c))
            self.assertIsNone(dd["active"])
            self.assertEqual(dd["previous"], plan)
            self.assertEqual(m.checked_state(root), dd)
            self.assertFalse((root / ".lock").exists())

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_private_permissions_and_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            nested = m.secure_dir(root / "first" / "second", create=True)
            self.assertEqual(nested.stat().st_mode & 0o777, 0o700)
            self.assertEqual(nested.parent.stat().st_mode & 0o777, 0o700)
            dangling = root / "dangling"
            dangling.symlink_to(root / "missing", target_is_directory=True)
            with self.assertRaises(m.PlanError):
                m.secure_dir(dangling / "child", create=True)
            self.assertFalse((root / "missing").exists())
            root.chmod(0o755)
            with self.assertRaises(m.PlanError):
                m.secure_dir(root)
            root.chmod(0o700)
            target = root / "outside"; target.write_text("{}")
            (root / "state.json").symlink_to(target)
            with self.assertRaises(m.PlanError):
                m.checked_state(root)

    def test_duplicate_keys_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "p.json"
            path.write_text('{"mode":"standalone","mode":"attached"}', encoding="utf-8")
            with self.assertRaises(m.PlanError):
                m.read_json(path)

    def test_bad_ancestor_rejected_without_creating_child(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            actual = root / "actual"
            actual.mkdir()
            alias = root / "alias"
            if os.name == "nt":
                result = subprocess.run(["cmd.exe", "/c", "mklink", "/J", str(alias), str(actual)],
                                        capture_output=True, timeout=10)
                if result.returncode:
                    self.skipTest("Junction creation unavailable")
            else:
                alias.symlink_to(actual, target_is_directory=True)
            try:
                with self.assertRaises(m.PlanError):
                    m.secure_dir(alias / "child" / "nested", create=True)
                self.assertFalse((actual / "child").exists())
            finally:
                if os.name == "nt":
                    alias.rmdir()
                else:
                    alias.unlink()
            with self.assertRaises(m.PlanError):
                m.secure_dir(root / "actual" / ".." / "other", create=True)
            self.assertFalse((root / "other").exists())

    def test_probe_warp_requires_documented_proxy_mode_and_trace(self):
        with patch.object(m, "run_command") as runner:
            runner.return_value = subprocess.CompletedProcess([], 0, "Service mode: WarpWithDnsOverHttps", "")
            with self.assertRaises(m.PlanError):
                m.probe_proxy(40000, "warp", True)
            self.assertEqual(runner.call_count, 1)
            runner.side_effect = [
                subprocess.CompletedProcess([], 0, "Service mode: WarpProxy on port 40000", ""),
                subprocess.CompletedProcess([], 0, "ip=203.0.113.9\nwarp=on\n", "")
            ]
            self.assertTrue(m.probe_proxy(40000, "warp", True)["ok"])
            args = runner.call_args.args[0]
            self.assertIn("socks5h://127.0.0.1:40000", args)
            self.assertIn(m.TRACE, args)
            self.assertNotIn("connect", args)
            runner.side_effect = [
                subprocess.CompletedProcess([], 0, "WarpProxy on port 40000", ""),
                subprocess.CompletedProcess([], 0, "ip=203.0.113.9\nwarp=off\n", "")
            ]
            self.assertFalse(m.probe_proxy(40000, "warp", True)["ok"])

    def test_cli_wizard_end_to_end_and_read_only_plan(self):
        def cli(root, *args, data=None, ok=True):
            result = subprocess.run([sys.executable, "-m", "wdtt_panel.managed_setup",
                                     "--state-dir", str(root), *args], input=data, text=True,
                                    capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 0 if ok else 2, result.stderr)
            return json.loads(result.stdout) if ok else result.stderr
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            wizard = cli(root, "wizard", data="\nY\nlocal\nsocks\n1080\nn\ny\nlocal\nexample.org\n\nn\nblock\n")
            self.assertEqual(wizard["default"], "block")
            path = Path(tmp) / "manifest.json"
            path.write_text(json.dumps(wizard), encoding="utf-8")
            review = cli(root, "plan", str(path))
            self.assertFalse(root.exists())
            self.assertEqual(review["target"]["default"], "block")
            args = ["apply", str(path), "--confirm", review["target"]["hash"],
                    "--expected-state", review["review"]["state_hash"]]
            status = cli(root, *args)
            self.assertTrue((root / "state.json").is_file())
            self.assertFalse(status["runtime_verified"])
            cli(root, *args, ok=False)
            status = cli(root, "status")
            disabled = cli(root, "disable", "--confirm", status["disable_hash"],
                           "--expected-state", status["state_hash"])
            self.assertIsNone(disabled["active"])
            back = cli(root, "rollback", "--confirm", disabled["previous"]["hash"],
                       "--expected-state", disabled["state_hash"])
            self.assertEqual(back["active"]["hash"], review["target"]["hash"])


if __name__ == "__main__":
    unittest.main()
