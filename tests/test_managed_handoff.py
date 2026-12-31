import hashlib
import http.server
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from wdtt_panel import managed_handoff as h
from wdtt_panel.managed_controller import Controller, ControllerError, Policy, Store
from test_managed_controller import FakeRunner, A, B, C, request, confirmed

POSIX = os.name == "posix" and hasattr(socket, "SO_PEERCRED")
BOOT = "12345678-1234-1234-1234-123456789abc"
KEY = bytes(range(32))
def veth(name,index,peer,nsid):
    return {"ifname":name,"ifindex":index,"link_index":peer,"link_netnsid":nsid,"linkinfo":{"info_kind":"veth"}}

def nsid(n,target):
    return [{"nsid":n,"name":h.NAMESPACES[target].name}]

BASE_RULES=[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"}]
STEERING={"nft":{"nftables":[]},"routes4":[],"routes6":[],"rules4":[],"rules6":[],
          "links":[veth(h.PROBE_PEER_LINK,10,11,1),veth(h.CONTROLLER_PEER_LINK,20,21,2)],
          "peers":{h.PROBE_PEER_LINK:nsid(1,"probe"),h.CONTROLLER_PEER_LINK:nsid(2,"controller")}}
PROBE={"nft":{"nftables":[]},"links":[{"ifname":"lo","link_type":"loopback"},
                  veth(h.PROBE_LINK,11,10,0),
                  {"ifname":h.PROBE_TUN,"linkinfo":{"info_kind":"tun","info_data":{"type":"tun"}}}],
       "routes4":[{"dst":h.PROBE_PEER_NET,"dev":h.PROBE_LINK},{"dst":"192.0.2.250","dev":h.PROBE_TUN}],
       "routes6":[],"rules4":BASE_RULES,"rules6":[],"peers":{h.PROBE_LINK:nsid(0,"ingress")}}
CONTROLLER={"nft":{"nftables":[]},"links":[{"ifname":"lo","link_type":"loopback"},veth(h.CONTROLLER_LINK,21,20,0)],
            "routes4":[],"routes6":[],"rules4":BASE_RULES,"rules6":[],
            "peers":{h.CONTROLLER_LINK:nsid(0,"ingress")}}


def manifest_data():
    m={"version":1,"enabled":True,"deployment_id":"synthetic-lab","boot_id":BOOT,
       "namespaces":{n:[4,i] for i,n in enumerate(h.NAMESPACES,10)},
       "roles":{n:{"pid":100+i,"start_ticks":1000+i,"exe_sha256":"a"*64}
                for i,n in enumerate(h.ROLES)},
       "steering_sha256":h.sha(STEERING),"probe_network_sha256":h.sha(PROBE),
       "controller_network_sha256":h.sha(CONTROLLER),
       "configs":{"bridge":"b"*64,"relay":"c"*64},
       "key_sha256":hashlib.sha256(KEY).hexdigest()}
    return m,{"version":1,"key":KEY.hex()}


def manifest():return h.Manifest(*manifest_data())


def plan_policy():
    return Policy({"version":1,"listen_port":17890,
                   "egress":[{"name":"edge-a","kind":"socks","port":1081},
                             {"name":h.PROBE_CONNECTOR,"kind":"socks","port":1082}],
                   "geoip":[],"geosite":[],"initial_plan":A,"xray_sha256":"a"*64},
                  handoff_id="synthetic-lab")


def state(rev=1):
    return {"revision":rev,"plan":A,"policy_hash":"x"}


class Clock:
    def __init__(self):self.now=1000.0
    def __call__(self):return self.now


class Observer:
    def __init__(self):
        self.data={"identity_hash":"d"*64,"proof_pid":os.getpid(),"boot_id":BOOT}
    def observe(self):return dict(self.data)


class ReceiptMock:
    def __init__(self,clock,observer):
        self.clock=clock;self.observer=observer;self.mode="valid";self.seen=[];self.last=None
        self.fail_revisions=set()
    def request(self,challenge,pid,deadline):
        self.seen.append(dict(challenge))
        reply={"version":1,"challenge":challenge.copy(),"marker":h.MARKER,
               "mac":h.receipt_mac(KEY,challenge)}
        if self.mode=="forged" or challenge["revision"] in self.fail_revisions:
            reply["mac"]="f"*64
        if self.mode=="extra":reply["unexpected"]=True
        if self.mode=="wrong_generation":
            reply["challenge"]["revision"]+=1
        if self.mode=="wrong_type":
            reply["challenge"]["revision"]=True
        if self.mode=="late":
            self.clock.now=deadline+1
        if self.mode=="drift":
            self.observer.data["identity_hash"]="e"*64
        if self.mode=="replay" and self.last is not None:
            return self.last
        if self.mode=="error":
            raise RuntimeError("unavailable")
        self.last=reply
        return reply


class GateTests(unittest.TestCase):
    def setUp(self):
        self.clock=Clock();self.observer=Observer();self.transport=ReceiptMock(self.clock,self.observer)
        self.runner={"pid":123,"start_ticks":456}
        self.gate=h.HandoffGate(manifest(),self.observer,self.transport,lambda:dict(self.runner),clock=self.clock)

    def test_explicit_manifest_and_reserved_policy(self):
        m,k=manifest_data()
        for bad in ({**m,"enabled":False},{**m,"version":True},{**m,"boot_id":"bad"},
                    {**m,"roles":{}},{**m,"key_sha256":"f"*64},
                    {**m,"namespaces":{x:[4,1] for x in h.NAMESPACES}}):
            with self.subTest(bad=bad),self.assertRaises(h.HandoffError):h.Manifest(bad,k)
        p=plan_policy()
        self.assertNotIn(h.PROBE_CONNECTOR,[e["name"] for e in p.connectors()])
        for bad in ({"default":h.PROBE_CONNECTOR,"rules":[]},
                    {"default":"direct","rules":[{"egress":h.PROBE_CONNECTOR,"cidrs":["203.0.113.0/24"]}]}):
            with self.assertRaises(ControllerError):p.plan(bad)
        rule=p.compile(A)["routing"]["rules"][0]
        self.assertEqual(rule["ip"],[h.PROBE_ADDRESS]);self.assertEqual(rule["port"],str(h.PROBE_PORT))
        self.assertEqual(rule["outboundTag"],h.PROBE_CONNECTOR)

    def test_no_proof_then_valid_and_expiry(self):
        self.assertFalse(self.gate.check(state()))
        self.assertTrue(self.gate.prove(state()))
        self.assertTrue(self.gate.check(state()))
        self.clock.now+=h.LEASE_SECONDS
        self.assertFalse(self.gate.check(state()))
        self.assertIsNone(self.gate.lease)

    def test_forgery_wrong_generation_and_type_late(self):
        for mode in ("forged","wrong_generation","wrong_type","extra","late","error"):
            self.transport.mode=mode
            with self.subTest(mode=mode):
                self.assertFalse(self.gate.prove(state()))
                self.assertFalse(self.gate.check(state()))

    def test_replay_different_instance_and_generation(self):
        self.assertTrue(self.gate.prove(state()))
        self.transport.mode="replay"
        self.assertFalse(self.gate.prove(state()))
        self.assertFalse(self.gate.prove(state(2)))
        self.assertFalse(self.gate.check(state()))
        fresh=h.HandoffGate(manifest(),self.observer,self.transport,lambda:self.runner,clock=self.clock)
        self.assertFalse(fresh.prove(state()))
        self.assertFalse(fresh.check(state()))
        self.assertNotEqual(fresh.instance_id,self.gate.instance_id)

    def test_identity_process_boot_and_state_drift(self):
        for drift in ("runtime","runner","boot","generation","state"):
            self.observer.data={"identity_hash":"d"*64,"proof_pid":os.getpid(),"boot_id":BOOT}
            self.runner={"pid":123,"start_ticks":456}
            self.assertTrue(self.gate.prove(state()))
            candidate=state()
            if drift=="runtime":self.observer.data["identity_hash"]="f"*64
            if drift=="runner":self.runner["start_ticks"]+=1
            if drift=="boot":self.observer.data["boot_id"]="different"
            if drift=="generation":candidate=state(2)
            if drift=="state":candidate={**state(),"plan":B}
            with self.subTest(drift=drift):self.assertFalse(self.gate.check(candidate))

    def test_identity_change_during_proof(self):
        self.transport.mode="drift"
        self.assertFalse(self.gate.prove(state()))
        self.assertIsNone(self.gate.lease)

    def test_same_nonce_rejected_and_clock_regression(self):
        g=h.HandoffGate(manifest(),self.observer,self.transport,lambda:self.runner,
                        clock=self.clock,nonce=lambda:"a"*64)
        self.assertTrue(g.prove(state()))
        self.assertFalse(g.prove(state()))
        self.assertTrue(self.gate.prove(state()))
        self.clock.now-=1
        self.assertFalse(self.gate.check(state()))

    def test_probe_network_no_alternate_path(self):
        self.assertEqual(h.checked_probe_network(PROBE),PROBE)
        for field,row in (("links",{"ifname":"eth0"}),("routes4",{"dst":"default","dev":h.PROBE_LINK}),
                          ("routes4",{"dst":"192.0.2.250","dev":"lo"}),("routes4",{"dst":"192.0.2.250","type":"local","dev":"lo"}),("routes6",{"dst":"default","dev":h.PROBE_LINK}),
                          ("rules4",{"priority":1,"table":"arbitrary"})):
            bad=json.loads(json.dumps(PROBE));bad[field].append(row)
            with self.subTest(field=field,row=row),self.assertRaises(h.HandoffError):h.checked_probe_network(bad)
    def test_normalize_only_nft_counter_values(self):
        fixture={"nftables":[{"rule":{"chain":"managed","expr":[{"counter":{"packets":1,"bytes":2}},{"accept":None}]}},
                             {"rule":{"chain":"managed","expr":[{"match":{"left":"bytes","right":4}}]}}]}
        changed=json.loads(json.dumps(fixture));changed["nftables"][0]["rule"]["expr"][0]["counter"]={"packets":100,"bytes":200}
        self.assertEqual(h.normalize_nft(fixture),h.normalize_nft(changed))
        changed["nftables"][1]["rule"]["expr"][0]["match"]["right"]=5
        self.assertNotEqual(h.normalize_nft(fixture),h.normalize_nft(changed))


class PeerSchemaTests(unittest.TestCase):
    def test_wrong_peer_uid_denies_before_request(self):
        import stat,struct
        from types import SimpleNamespace
        from unittest.mock import MagicMock
        before=SimpleNamespace(st_uid=0,st_mode=stat.S_IFSOCK|0o600)
        conn=MagicMock();conn.__enter__.return_value=conn
        conn.getsockopt.return_value=struct.pack("3i",123,456,0)
        tr=h.UnixProofTransport(Path("/test/proof.sock"),validate_parent=lambda _:None,socket_factory=lambda *_:conn)
        with patch.object(Path,"lstat",return_value=before), \
             patch.object(h.socket,"AF_UNIX",1,create=True), \
             patch.object(h.socket,"SO_PEERCRED",17,create=True):
            with self.assertRaises(h.HandoffError):
                tr.request({"version":1},123,time.monotonic()+1)
            conn.sendall.assert_not_called()

class RuntimeTests(unittest.TestCase):
    def test_fixed_live_identity_queries_and_steering_drift(self):
        m,k=manifest_data();mf=h.Manifest(m,k)
        store=unittest.mock.Mock()
        store.read.side_effect=lambda n: {"handoff.json":m,"handoff-key.json":k}[n]
        runtime=h.RuntimeIdentity(store,mf)
        def ns(path):
            for name,p in h.NAMESPACES.items():
                if path==p:return m["namespaces"][name]
            if path==Path("/proc/1/ns/net"):return [4,999]
            if path==Path("/proc/self/ns/net"):return m["namespaces"]["controller"]
            for name,v in m["roles"].items():
                if str(path)==str(Path("/proc")/str(v["pid"])/"ns/net"):
                    return m["namespaces"][h.ROLES[name][1]]
            raise AssertionError(path)
        # Platform-specific Path rendering on Windows uses backslashes.
        def cfg_hash(path):return m["configs"][next(n for n,v in h.CONFIGS.items() if v==path)]
        def start(pid):return next(v["start_ticks"] for v in m["roles"].values() if v["pid"]==pid)
        calls=[]
        snapshots={"ingress":STEERING,"probe":PROBE,"controller":CONTROLLER}
        overrides={}
        def query(argv,deadline):
            calls.append(argv)
            role=next(n for n,v in h.NAMESPACES.items() if v.name==argv[3])
            base=snapshots[role]
            if argv[-1]=="ruleset":field="nft"
            elif "list-id" in argv:
                field="peers"
                n=int(argv[-1])
                target=next(rows for rows in base["peers"].values() if rows[0]["nsid"]==n)
                return overrides.get((role,field),target)
            elif "link" in argv:field="links"
            elif "route" in argv:field="routes6" if "-6" in argv else "routes4"
            elif "rule" in argv:field="rules6" if "-6" in argv else "rules4"
            else:raise AssertionError(argv)
            return overrides.get((role,field),base[field])
        with patch.object(h,"boot_id",return_value=BOOT),patch.object(h,"trusted_root_path"), \
             patch.object(h,"ns_identity",side_effect=ns),patch.object(h,"process_start",side_effect=start), \
             patch.object(h,"process_cgroup",return_value=True),patch.object(runtime,"exe_hash",return_value="a"*64), \
             patch.object(h,"fixed_file_hash",side_effect=cfg_hash),patch.object(Path,"read_text",side_effect=FileNotFoundError), \
             patch.object(h,"bounded_query",side_effect=query):
            result=runtime.observe()
            self.assertTrue(h.hex64(result["identity_hash"]))
            self.assertEqual(result["proof_pid"],m["roles"]["proof"]["pid"])
            self.assertEqual(len(calls),22)
            for cmd in calls:
                self.assertEqual(cmd[:3],[str(h.IP),"netns","exec"])
                self.assertIn(cmd[3],tuple(v.name for v in h.NAMESPACES.values()))
            with patch.object(h,"fixed_file_hash",return_value="f"*64):
                with self.assertRaises(h.HandoffError):runtime.observe()
            with patch.object(h,"process_start",return_value=1):
                with self.assertRaises(h.HandoffError):runtime.observe()
            with patch.object(h,"bounded_query",return_value={"changed":True}):
                with self.assertRaises(h.HandoffError):runtime.observe()
            # Each previously omitted proof-critical table independently
            # invalidates exact manifest, including both IP families.
            for role,field,value in (
                ("probe","nft",{"nftables":[{"rule":{"chain":"shortcut"}}]}),
                ("controller","nft",{"nftables":[{"rule":{"chain":"shortcut"}}]}),
                ("controller","routes4",[{"dst":"default","dev":h.CONTROLLER_LINK}]),
                ("controller","routes6",[{"dst":"default","dev":h.CONTROLLER_LINK}]),
                ("controller","rules4",[]),("controller","rules6",BASE_RULES),
                ("controller","links",CONTROLLER["links"]+[{"ifname":"foreign"}]),
                ("controller","peers",[{"nsid":0,"name":"foreign"}]),
                ("ingress","routes6",[{"dst":"default","dev":"foreign"}]),
                ("ingress","rules6",BASE_RULES),
                ("probe","peers",[{"nsid":0,"name":"foreign"}]),
                ("ingress","links",[]),
            ):
                with self.subTest(role=role,field=field):
                    overrides[(role,field)]=value
                    with self.assertRaises(h.HandoffError):runtime.observe()
                    overrides.clear()
            for role in ("ingress","relay","proof"):
                pid=m["roles"][role]["pid"]
                for family in ("ip_tables_names","ip6_tables_names"):
                    def read_legacy(path, *args, **kwargs):
                        if path==Path("/proc")/str(pid)/"net"/family:return "filter"
                        raise FileNotFoundError
                    with self.subTest(role=role,family=family),patch.object(Path,"read_text",read_legacy):
                        with self.assertRaises(h.HandoffError):runtime.observe()


class Runner(FakeRunner):
    def __init__(self):
        super().__init__();self.start_ticks=1000
    def start(self,path):
        self.start_ticks+=1
        return super().start(path)
    def identity(self):
        return {"pid":222,"start_ticks":self.start_ticks}


@unittest.skipUnless(POSIX,"Linux POSIX tests")
class TransactionProofTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.path=Path(self.tmp.name);os.chmod(self.path,0o750)
        self.store=Store(self.path,owner_uid=os.getuid(),runner_gid=os.getgid())
        self.policy=plan_policy();self.runner=Runner();self.clock=Clock();self.observer=Observer()
        self.transport=ReceiptMock(self.clock,self.observer)
        self.gate=h.HandoffGate(manifest(),self.observer,self.transport,self.runner.identity,clock=self.clock)
        self.controller=Controller(self.store,self.policy,self.runner,gate=self.gate)
        self.controller.initialize();self.controller.recover_startup();self.runner.events.clear()

    def tearDown(self):
        self.runner.stop();self.store.close();self.tmp.cleanup()

    def call(self,op,owner=False,**kw):
        return self.controller.dispatch(request(op,**kw),owner=owner)

    def error(self,code,op,**kw):
        with self.assertRaises(ControllerError) as err:self.call(op,**kw)
        self.assertEqual(err.exception.code,code)

    def attested(self):return self.call("attest",owner=True)

    def test_p0_mismatch_refused_and_owner_attest(self):
        with self.assertRaises(ControllerError):Controller(self.store,self.policy,self.runner)
        self.assertFalse(self.call("capabilities")["apply"])
        p=self.call("preview",plan=B)
        self.error("handoff_unverified","apply",owner=True,**confirmed(p))
        self.error("handoff_unverified","attest")
        self.assertTrue(self.attested()["handoff_verified"])
        self.assertTrue(self.call("capabilities")["apply"])

    def test_unavailable_proof_keeps_reads_available(self):
        self.transport.mode="error"
        self.error("handoff_unverified","attest",owner=True)
        self.assertTrue(self.call("status")["preview"])
        self.assertFalse(self.call("status")["apply"])
        self.assertEqual(self.call("current")["revision"],1)
        self.assertTrue(self.call("preview",plan=B)["changes"])

    def test_proof_before_and_after_cas(self):
        self.attested()
        p=self.call("preview",plan=B)
        r=self.call("apply",**confirmed(p))
        self.assertEqual(r["revision"],2)
        self.assertEqual([x["revision"] for x in self.transport.seen],[1,2])
        self.assertTrue(self.call("capabilities")["handoff_verified"])
        self.error("stale_state","apply",**confirmed(p))
        rb=self.call("rollback_preview")
        self.assertEqual(self.call("rollback",**confirmed(rb))["revision"],3)
        self.assertEqual([x["revision"] for x in self.transport.seen],[1,2,3])

    def test_durable_prepare_expiry_veto_no_runtime_write(self):
        self.attested();p=self.call("preview",plan=B)
        before=(self.path/"runtime.json").read_bytes()
        original=self.store.write;writes=[]
        def delayed(name,data):
            writes.append(name)
            original(name,data)   # actual file+directory fsync first
            if name=="journal.json" and data["phase"]=="prepared":
                self.clock.now+=h.LEASE_SECONDS+1
        with patch.object(self.store,"write",side_effect=delayed):
            self.error("handoff_unverified","apply",**confirmed(p))
        self.assertEqual(writes,["candidate.json","journal.json"])
        self.assertEqual(self.call("current")["revision"],1)
        self.assertEqual((self.path/"runtime.json").read_bytes(),before)
        self.assertNotIn(("start","runtime.json"),self.runner.events)
        self.assertFalse((self.path/"journal.json").exists())
        self.assertFalse(self.call("capabilities")["apply"])

    def test_durable_prepare_identity_drift_veto_no_runtime_write(self):
        self.attested();p=self.call("preview",plan=B)
        before=(self.path/"runtime.json").read_bytes()
        original=self.store.write;writes=[]
        def changed(name,data):
            writes.append(name);original(name,data)
            if name=="journal.json":self.observer.data["identity_hash"]="f"*64
        with patch.object(self.store,"write",side_effect=changed):
            self.error("handoff_unverified","apply",**confirmed(p))
        self.assertEqual(writes,["candidate.json","journal.json"])
        self.assertEqual(self.call("current")["revision"],1)
        self.assertEqual((self.path/"runtime.json").read_bytes(),before)
        self.assertNotIn(("start","runtime.json"),self.runner.events)
        self.assertFalse((self.path/"journal.json").exists())

    def test_durable_prepare_ambiguous_owned_drift_retain_journal(self):
        self.attested();p=self.call("preview",plan=B)
        original=self.store.write
        def changed(name,data):
            original(name,data)
            if name=="journal.json":
                # Simulate concurrent uncooperative owner disk edit;
                # controller must not remove prepared backup or restart.
                original("runtime.json",self.policy.compile(C))
        with patch.object(self.store,"write",side_effect=changed):
            self.error("controller_unavailable","apply",**confirmed(p))
        self.assertTrue((self.path/"journal.json").exists())
        self.assertEqual(self.store.read("state.json")["revision"],1)
        self.assertEqual(self.store.read("runtime.json"),self.policy.compile(C))
        self.assertNotIn(("start","runtime.json"),self.runner.events)
        self.assertFalse(self.call("capabilities")["apply"])

    def test_candidate_proof_failure_rolls_back_reproof(self):
        self.attested()
        p=self.call("preview",plan=B);self.transport.fail_revisions={2}
        self.error("health_gate_failed","apply",**confirmed(p))
        self.assertEqual(self.call("current")["revision"],1)
        self.assertEqual(self.call("current")["plan"],A)
        self.assertEqual([x["revision"] for x in self.transport.seen],[1,2,1])
        self.assertTrue(self.call("capabilities")["handoff_verified"])

    def test_failed_rollback_receipt_disables_all_mutation(self):
        self.attested()
        p=self.call("preview",plan=B);self.transport.fail_revisions={1,2}
        self.error("health_gate_failed","apply",**confirmed(p))
        self.assertEqual(self.call("current")["revision"],1)
        self.assertFalse(self.call("capabilities")["apply"])
        self.error("handoff_unverified","apply",owner=True,**confirmed(p))

    def test_failed_local_rollback_disables_gate(self):
        self.attested();p=self.call("preview",plan=B)
        self.runner.fail_attempts=2
        self.error("rollback_failed","apply",**confirmed(p))
        cap=self.call("capabilities")
        self.assertFalse(cap["handoff_verified"])
        self.assertFalse(cap["apply"])
        self.assertIsNone(self.gate.lease)

    def test_drift_between_preview_and_apply_and_validation(self):
        self.attested();p=self.call("preview",plan=B)
        self.observer.data["identity_hash"]="f"*64
        self.error("handoff_unverified","apply",**confirmed(p))
        self.assertEqual(self.runner.events,[])
        self.attested()
        validate=self.runner.validate
        def drift(path):
            okay=validate(path)
            self.observer.data["identity_hash"]="e"*64
            return okay
        with patch.object(self.runner,"validate",side_effect=drift):
            self.error("handoff_unverified","apply",**confirmed(p))
        self.assertNotIn(("start","runtime.json"),self.runner.events)
        self.assertFalse((self.path/"journal.json").exists())

    def test_unhealthy_or_startup_invalidates(self):
        self.attested();self.runner.live=False
        self.assertFalse(self.call("capabilities")["handoff_verified"])
        self.runner.live=True
        self.assertFalse(self.call("capabilities")["handoff_verified"])
        self.attested();self.controller.recover_startup()
        self.assertFalse(self.call("capabilities")["handoff_verified"])


@unittest.skipUnless(POSIX,"Linux kernel socketpair fixture")
class KernelProofSocketPair(unittest.TestCase):
    # Cloud may deny pathname AF_UNIX socket creation. This uses a real
    # kernel-connected pair for SO_PEERCRED and bytes; only path metadata
    # and connect() are synthetic. No attempt to change the restriction.
    class Connected:
        def __init__(self,sock):self.sock=sock
        def __enter__(self):return self
        def __exit__(self,*_):self.sock.close()
        def connect(self,_):pass
        def __getattr__(self,name):return getattr(self.sock,name)

    def transport(self,sock):
        import stat
        from types import SimpleNamespace
        info=SimpleNamespace(st_uid=os.getuid(),st_mode=stat.S_IFSOCK|0o600,st_dev=1,st_ino=2)
        tr=h.UnixProofTransport(Path("/synthetic/proof.sock"),owner_uid=os.getuid(),
                                validate_parent=lambda _:None,socket_factory=lambda *_:self.Connected(sock))
        return tr,info

    def test_kernel_peer_and_actual_local_http_receipt(self):
        class Target(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path!="/"+self.server.challenge["nonce"]:
                    self.send_error(404);return
                self.server.seen=True
                data=h.receipt_mac(KEY,self.server.challenge).encode()
                self.send_response(200);self.send_header("Content-Length",str(len(data)));self.end_headers();self.wfile.write(data)
            def log_message(self,*_):pass
        a,b=socket.socketpair()
        with a,b,http.server.HTTPServer(("127.0.0.1",0),Target) as target:
            errors=[]
            def supervisor():
                try:
                    a.settimeout(3);raw=b""
                    while not raw.endswith(b"\n"):
                        part=a.recv(1024)
                        if not part:raise EOFError
                        raw+=part
                    ch=json.loads(raw);target.challenge=ch;target.seen=False
                    target.timeout=3
                    t=threading.Thread(target=target.handle_request);t.start()
                    with socket.create_connection(("127.0.0.1",target.server_port),timeout=2) as client:
                        client.sendall(("GET /"+ch["nonce"]+" HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n").encode())
                        reply=b""
                        while True:
                            chunk=client.recv(4096)
                            if not chunk:break
                            reply+=chunk
                    t.join(3)
                    assert target.seen
                    mac=reply.split(b"\r\n\r\n",1)[1].decode()
                    a.sendall(h.canonical({"version":1,"challenge":ch,"marker":h.MARKER,"mac":mac})+b"\n")
                except Exception as e:errors.append(e)
            t=threading.Thread(target=supervisor);t.start()
            tr,info=self.transport(b)
            g=h.HandoffGate(manifest(),Observer(),tr,lambda:{"pid":1,"start_ticks":1})
            with patch.object(Path,"lstat",return_value=info):
                self.assertTrue(g.prove(state()))
            t.join(5);self.assertFalse(t.is_alive());self.assertEqual(errors,[])
            self.assertTrue(g.check(state()))
        # Wrong kernel peer PID means no challenge bytes sent.
        a,b=socket.socketpair()
        with a,b:
            tr,info=self.transport(b);o=Observer();o.data["proof_pid"]=os.getpid()+1
            g=h.HandoffGate(manifest(),o,tr,lambda:{"pid":1,"start_ticks":1})
            with patch.object(Path,"lstat",return_value=info):self.assertFalse(g.prove(state()))
            self.assertEqual(a.recv(1024),b"")

    def test_kernel_socketpair_oversize_receipt(self):
        a,b=socket.socketpair()
        with a,b:
            def supervisor():
                try:
                    a.settimeout(3);a.recv(4096);a.sendall(b"x"*(h.MAX_FRAME+1)+b"\n")
                except OSError:pass
            t=threading.Thread(target=supervisor);t.start()
            tr,info=self.transport(b);g=h.HandoffGate(manifest(),Observer(),tr,lambda:{"pid":1,"start_ticks":1})
            with patch.object(Path,"lstat",return_value=info):self.assertFalse(g.prove(state()))
            t.join(4);self.assertFalse(t.is_alive())

@unittest.skipUnless(POSIX,"Linux POSIX socket fixture")
class LiveProofSocket(unittest.TestCase):
    def test_actual_kernel_peer_and_local_receipt_fixture(self):
        # This is explicitly localhost synthetic, NOT qWDTT or production.
        class Target(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path!="/"+self.server.challenge["nonce"]:
                    self.send_error(404);return
                self.server.seen=True
                data=h.receipt_mac(KEY,self.server.challenge).encode()
                self.send_response(200);self.send_header("Content-Length",str(len(data)));self.end_headers();self.wfile.write(data)
            def log_message(self,*_):pass
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"proof.sock"
            try:server_socket=socket.socket(socket.AF_UNIX)
            except PermissionError:self.skipTest("pathname AF_UNIX restricted by test environment")
            with server_socket as server, http.server.HTTPServer(("127.0.0.1",0),Target) as target:
                server.bind(str(path));os.chmod(path,0o600);server.listen()
                def supervisor():
                    conn,_=server.accept()
                    with conn:
                        raw=b""
                        while not raw.endswith(b"\n"):raw+=conn.recv(1024)
                        ch=json.loads(raw);target.challenge=ch;target.seen=False
                        t=threading.Thread(target=target.handle_request);t.start()
                        with socket.create_connection(("127.0.0.1",target.server_port),timeout=2) as client:
                            client.sendall(("GET /"+ch["nonce"]+" HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n").encode())
                            reply=b""
                            while True:
                                b=client.recv(4096)
                                if not b:break
                                reply+=b
                        t.join(3)
                        assert target.seen
                        receipt=reply.split(b"\r\n\r\n",1)[1].decode()
                        conn.sendall(h.canonical({"version":1,"challenge":ch,"marker":h.MARKER,"mac":receipt})+b"\n")
                t=threading.Thread(target=supervisor);t.start()
                tr=h.UnixProofTransport(path,owner_uid=os.getuid(),validate_parent=lambda _:None)
                o=Observer();g=h.HandoffGate(manifest(),o,tr,lambda:{"pid":1,"start_ticks":1})
                self.assertTrue(g.prove(state()))
                t.join(3);self.assertFalse(t.is_alive())
                self.assertTrue(g.check(state()))
                # Actual kernel peer PID mismatch, no proof request accepted.
                t=threading.Thread(target=lambda:server.accept()[0].close());t.start()
                o.data["proof_pid"]=os.getpid()+1
                self.assertFalse(g.prove(state()))
                t.join(3);self.assertFalse(t.is_alive())
                os.chmod(path,0o666)
                self.assertFalse(g.prove(state()))

    def test_socket_symlink_and_oversize_receipt(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"proof.sock"
            try:server_socket=socket.socket(socket.AF_UNIX)
            except PermissionError:self.skipTest("pathname AF_UNIX restricted by test environment")
            with server_socket as server:
                server.bind(str(path));os.chmod(path,0o600);server.listen()
                link=Path(td)/"link";link.symlink_to(path)
                o=Observer();runner=lambda:{"pid":1,"start_ticks":1}
                g=h.HandoffGate(manifest(),o,h.UnixProofTransport(link,owner_uid=os.getuid(),validate_parent=lambda _:None),runner)
                self.assertFalse(g.prove(state()))
                def oversize():
                    conn,_=server.accept()
                    with conn:
                        conn.recv(4096)
                        conn.sendall(b"x"*(h.MAX_FRAME+1)+b"\n")
                t=threading.Thread(target=oversize);t.start()
                g=h.HandoffGate(manifest(),o,h.UnixProofTransport(path,owner_uid=os.getuid(),validate_parent=lambda _:None),runner)
                self.assertFalse(g.prove(state()))
                t.join(3);self.assertFalse(t.is_alive())


if __name__=="__main__":unittest.main()