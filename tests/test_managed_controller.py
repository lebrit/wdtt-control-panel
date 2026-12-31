import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from wdtt_panel.managed_controller import (
    Controller, ControllerError, Policy, Store, XrayRunner, decode, serve_connection,
)

A = {"default": "direct", "rules": []}
B = {"default": "edge-a", "rules": [{"egress":"block","domains":["example.test"]}]}
C = {"default": "block", "rules": []}
POSIX = os.name == "posix" and hasattr(socket, "SO_PEERCRED")


def policy(port=17890):
    return Policy({"version":1,"listen_port":port,
                   "egress":[{"name":"edge-a","kind":"socks","port":1081}],
                   "geoip":["ru"],"geosite":["ru"],"initial_plan":A,
                   "xray_sha256":"a"*64})


def request(op, **extra):
    return {"version":1,"operation":op,**extra}


def confirmed(preview, **extra):
    data = {x:preview[x] for x in ("plan","candidate_hash","state_hash","revision")}
    return {**data,"approve":True,**extra}


class PolicyTests(unittest.TestCase):
    def test_strict_rules_only(self):
        p = policy()
        for bad in ({"default":"other","rules":[]}, {**A,"listen_port":1234},
                    {"default":"direct","rules":[{"egress":"direct","domains":["https://bad"]}]},
                    {"default":"direct","rules":[{"egress":"direct","geoip":["not_allowed"]}]},
                    {"default":"direct","rules":[{"egress":"direct","cidrs":["0.0.0.0/0"]}]},
                    {"default":"direct","rules":[{"egress":"direct","foo":"bar"}]},
                    {"default":"direct","rules":[{"egress":"edge-a","domains":["example.test","example.test"]}]}):
            with self.subTest(bad=bad), self.assertRaises(ControllerError):
                p.plan(bad)
        self.assertEqual(p.plan(B)["rules"][0]["domains"],["example.test"])
        compiled=p.compile(B)
        self.assertEqual(compiled["inbounds"][0]["listen"],"127.0.0.1")
        self.assertFalse(compiled["inbounds"][0]["settings"]["udp"])
        self.assertNotIn("port",json.dumps(p.connectors()))
        self.assertEqual(compiled["routing"]["rules"][-1]["outboundTag"],"edge-a")

    def test_duplicate_json_rejected(self):
        with self.assertRaises(ControllerError):
            decode(b'{"operation":"current","operation":"apply"}',100)
        with self.assertRaises(ControllerError):
            decode(b'{"x":NaN}',100)


class FakeRunner:
    def __init__(self):
        self.events=[]
        self.live=False
        self.fail_validate=False
        self.fail_attempts=0

    def validate(self, path):
        self.events.append(("validate",Path(path).name))
        return not self.fail_validate

    def start(self,path):
        self.events.append(("start",Path(path).name))
        if self.fail_attempts:
            self.fail_attempts-=1
            self.live=False
            return False
        self.live=True
        return True

    def healthy(self):
        return self.live

    def stop(self):
        self.live=False


@unittest.skipUnless(POSIX, "Linux POSIX test")
class Transactions(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=Path(self.tmp.name)
        os.chmod(self.path,0o750)
        self.store=Store(self.path,owner_uid=os.getuid(),runner_gid=os.getgid())
        self.policy=policy()
        self.runner=FakeRunner()
        self.controller=Controller(self.store,self.policy,self.runner)
        self.controller.initialize()
        self.controller.recover_startup()
        self.runner.events.clear()

    def tearDown(self):
        self.runner.stop()
        self.store.close()
        self.tmp.cleanup()

    def call(self,op,owner=True,**extra):
        return self.controller.dispatch(request(op,**extra),owner=owner)

    def error(self, code, op, **extra):
        with self.assertRaises(ControllerError) as err:
            self.call(op,**extra)
        self.assertEqual(err.exception.code,code)

    def test_pure_preview_and_panel_deny(self):
        before=(self.path/"runtime.json").read_bytes()
        p=self.call("preview",plan=B,owner=False)
        self.assertTrue(p["changes"])
        self.assertEqual(p["diff"]["before"],A)
        self.assertEqual(self.runner.events,[])
        self.assertEqual(before,(self.path/"runtime.json").read_bytes())
        cap=self.call("capabilities",owner=False)
        self.assertTrue(cap["preview"])
        self.assertFalse(cap["apply"])
        self.assertFalse(cap["handoff_verified"])
        self.error("handoff_unverified","apply",owner=False,**confirmed(p))
        self.assertEqual(self.runner.events,[])

    def test_cas_apply_rollback(self):
        p=self.call("preview",plan=B)
        self.error("approval_required","apply",**confirmed(p,approve=False))
        self.error("candidate_mismatch","apply",**confirmed(p,candidate_hash="b"*64))
        self.error("stale_state","apply",**confirmed(p,revision=2))
        self.error("stale_state","apply",**confirmed(p,state_hash="c"*64))
        self.assertEqual(self.runner.events,[])
        r=self.call("apply",**confirmed(p))
        self.assertEqual(r["revision"],2)
        self.assertEqual(r["plan"]["default"],"edge-a")
        self.error("stale_state","apply",**confirmed(p))
        rp=self.call("rollback_preview")
        self.assertEqual(rp["plan"],A)
        rr=self.call("rollback",**confirmed(rp))
        self.assertEqual(rr["revision"],3)
        self.assertEqual(rr["plan"],A)
        self.assertFalse((self.path/"journal.json").exists())
        self.assertFalse((self.path/"candidate.json").exists())
        self.assertEqual(stat.S_IMODE((self.path/"state.json").stat().st_mode),0o600)
        self.assertEqual(stat.S_IMODE((self.path/"runtime.json").stat().st_mode),0o640)

    def test_noop_no_runner_calls(self):
        p=self.call("preview",plan=A)
        self.assertFalse(p["changes"])
        self.assertEqual(self.call("apply",**confirmed(p))["revision"],1)
        self.assertEqual(self.runner.events,[])

    def test_validate_rejected_no_runtime_write(self):
        p=self.call("preview",plan=B)
        self.runner.fail_validate=True
        self.error("invalid_plan","apply",**confirmed(p))
        self.assertEqual(self.call("current")["plan"],A)
        self.assertEqual(self.runner.events,[("validate","candidate.json")])

    def test_failed_health_rolls_back(self):
        p=self.call("preview",plan=B)
        self.runner.fail_attempts=1
        self.error("health_gate_failed","apply",**confirmed(p))
        self.assertEqual(self.call("current")["revision"],1)
        self.assertEqual(self.call("current")["plan"],A)
        self.assertTrue(self.runner.live)
        self.assertFalse((self.path/"journal.json").exists())
        self.assertEqual(self.runner.events,[("validate","candidate.json"),("start","runtime.json"),
                                              ("validate","runtime.json"),("start","runtime.json")])

    def test_failed_rollback_retains_journal_fault(self):
        p=self.call("preview",plan=B)
        self.runner.fail_attempts=2
        self.error("rollback_failed","apply",**confirmed(p))
        self.assertTrue((self.path/"journal.json").exists())
        self.assertFalse(self.call("capabilities")["apply"])
        self.assertEqual(self.call("capabilities")["reason_code"],"rollback_failed")
        new=Controller(self.store,self.policy,self.runner)
        new.recover_startup()
        self.assertEqual(new.dispatch(request("current"),owner=True)["plan"],A)

    def test_prepared_and_committed_crash(self):
        old=self.store.read("state.json")
        new=self.controller.make_state(2,B,A)
        j={"version":1,"phase":"prepared","previous":old,"proposed":new}
        self.store.write("journal.json",j)
        self.store.write("runtime.json",self.policy.compile(B))
        self.store.write("state.json",new)
        self.controller.recover_startup()
        self.assertEqual(self.call("current")["revision"],1)
        j["phase"]="committed"
        self.store.write("journal.json",j)
        self.store.write("runtime.json",self.policy.compile(B))
        self.store.write("state.json",new)
        self.controller.recover_startup()
        self.assertEqual(self.call("current")["revision"],2)

    def test_transaction_read_lock_and_stale_runtime(self):
        with self.store.lock():
            self.error("busy","current")
        self.store.write("runtime.json",self.policy.compile(B))
        self.error("controller_unavailable","current")
        self.assertFalse(self.call("capabilities")["apply"])

    def test_no_write_when_journal_persist_failed(self):
        p=self.call("preview",plan=B)
        original=self.store.write
        def fail(name,data):
            if name=="journal.json":
                raise OSError("fsync failure")
            return original(name,data)
        with patch.object(self.store,"write",side_effect=fail):
            with self.assertRaises(OSError):
                self.call("apply",**confirmed(p))
        self.assertEqual(self.call("current")["revision"],1)
        self.assertNotIn(("start","runtime.json"),self.runner.events)

    def test_file_ownership_mode_and_symlink(self):
        p=self.path/"state.json"
        os.chmod(p,0o666)
        self.error("controller_unavailable","current")
        os.chmod(p,0o600)
        before=p.read_bytes()
        target=self.path/"different.json"
        p.rename(target)
        p.symlink_to(target)
        with self.assertRaises(OSError):
            self.call("current")
        self.assertEqual(target.read_bytes(),before)

    def test_actual_peer_credentials(self):
        # Linux peer UID from the kernel: local root is deliberately allowed,
        # ordinary peer can never impersonate a different configured UID.
        a,b=socket.socketpair()
        with a,b:
            import struct
            _,uid,_=struct.unpack("3i",a.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            self.assertEqual(uid,os.getuid())
            if uid!=0:
                t=threading.Thread(target=serve_connection,args=(a,self.controller,uid+1))
                t.start()
                t.join(3)
                self.assertFalse(t.is_alive())
                a.close()
                self.assertEqual(b.recv(65536),b"")
            else:
                # A child not matching the root owner or panel UID is
                # forbidden by SO_PEERCRED even where it can connect.
                with tempfile.TemporaryDirectory() as td:
                    os.chmod(td,0o755)
                    path=Path(td)/"test.sock"
                    with socket.socket(socket.AF_UNIX) as server:
                        server.bind(str(path));os.chmod(path,0o666);server.listen()
                        cmd=[sys.executable,"-B","-c",
                             "import socket,sys;s=socket.socket(socket.AF_UNIX);s.connect(sys.argv[1]);s.sendall(b'{\\\"version\\\":1,\\\"operation\\\":\\\"current\\\"}\\n');\ntry: print(s.recv(4096))\nexcept OSError: print(b'')",
                             str(path)]
                        child=subprocess.Popen(cmd,user=65534,group=65534,extra_groups=[],
                                               stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                        try:
                            server.settimeout(3)
                            conn,_=server.accept()
                            with conn:
                                serve_connection(conn,self.controller,12345)
                            out,err=child.communicate(timeout=3)
                            self.assertEqual(child.returncode,0,err.decode())
                            self.assertEqual(out.strip(),b"b''")
                        finally:
                            if child.poll() is None: child.kill();child.wait()

    def test_socket_protocol(self):
        a,b=socket.socketpair()
        with a,b:
            t=threading.Thread(target=serve_connection,args=(a,self.controller,os.getuid()))
            t.start()
            b.sendall(b'{"version":1,"operation":"current"}\n')
            raw=b.recv(65536)
            t.join(3)
            self.assertFalse(t.is_alive())
            self.assertTrue(json.loads(raw)["ok"])
    def test_real_durability_journal_before_runner(self):
        p=self.call("preview",plan=B)
        start=self.runner.start
        def observe(path):
            j=json.loads((self.path/"journal.json").read_bytes())
            self.assertEqual(j["phase"],"prepared")
            self.assertEqual(j["previous"]["revision"],1)
            self.assertEqual(j["proposed"]["revision"],2)
            return start(path)
        with patch.object(self.runner,"start",side_effect=observe):
            self.call("apply",**confirmed(p))


# Synthetic executable, not Xray and no destination request. Real process,
# descriptor-owned IPv4 localhost listener and SOCKS greeting only.
FAKE_BINARY = """#!/usr/bin/python3
import json, socket, sys
p=sys.argv[sys.argv.index('-config')+1]
c=json.load(open(p))
if '-test' in sys.argv:
    sys.exit(0)
if c['routing']['rules'][-1]['outboundTag']=='block':
    sys.exit(20)
with socket.socket() as s:
    s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    s.bind(('127.0.0.1',c['inbounds'][0]['port']))
    s.listen(8)
    while True:
        a,_=s.accept()
        with a:
            a.settimeout(1)
            try:
                if a.recv(3)==b'\\x05\\x01\\x00':
                    a.sendall(b'\\x05\\x00')
            except OSError:
                pass
"""


@unittest.skipUnless(POSIX, "Linux POSIX test")
class RealProcess(unittest.TestCase):
    def test_owned_listener_apply_real_process_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)
            os.chmod(p,0o750)
            with socket.socket() as bind:
                bind.bind(("127.0.0.1",0))
                port=bind.getsockname()[1]
            fake=p/"synthetic-xray"
            fake.write_text(FAKE_BINARY)
            os.chmod(fake,0o700)
            pol=policy(port)
            store=Store(p,owner_uid=os.getuid(),runner_gid=os.getgid())
            runner=XrayRunner(fake,port)
            c=Controller(store,pol,runner)
            try:
                c.initialize()
                c.recover_startup()
                self.assertTrue(runner.healthy())
                pid=runner.process.pid
                preview=c.dispatch(request("preview",plan=B),owner=True)
                result=c.dispatch(request("apply",**confirmed(preview)),owner=True)
                self.assertEqual(result["revision"],2)
                self.assertNotEqual(pid,runner.process.pid)
                self.assertTrue(runner.healthy())
                bad=c.dispatch(request("preview",plan=C),owner=True)
                with self.assertRaises(ControllerError) as ex:
                    c.dispatch(request("apply",**confirmed(bad)),owner=True)
                self.assertEqual(ex.exception.code,"health_gate_failed")
                self.assertTrue(runner.healthy())
                self.assertEqual(c.dispatch(request("current"),owner=True),result)
                # Same port, other process listener does not prove health.
                runner.stop()
                with socket.socket() as imposter:
                    imposter.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                    imposter.bind(("127.0.0.1",port))
                    imposter.listen()
                    self.assertFalse(runner.healthy())
            finally:
                runner.stop()
                store.close()


if __name__=="__main__":
    unittest.main()