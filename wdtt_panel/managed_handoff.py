"""P1 explicit managed handoff attestation gate, not a provisioner.

Root-only deployment manifest + measured identities + separate root proof
supervisor. No source address, credential, command or endpoint from panel.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import stat
import struct
import subprocess
import time
import uuid

from .managed_setup import canonical

VERSION = 1
SCOPE = "qwdtt-owned-tcp"
TARGET = "reserved-local-probe"
MARKER = "raw-tcp-receipt"
PROBE_ADDRESS = "192.0.2.250/32"
PROBE_PORT = 18080
PROBE_CONNECTOR = "managed-proof"
PROBE_LINK = "qwdproof0"
PROBE_TUN = "qwdprooftun0"
PROBE_PEER_LINK = "qwdproofpeer0"
CONTROLLER_LINK = "qwdctrl0"
CONTROLLER_PEER_LINK = "qwdctrlpeer0"
PROBE_PEER_NET = "198.18.11.0/30"
PROOF_SOCKET = Path("/run/qwdtt-managed-proof/proof.sock")
IP = Path("/usr/sbin/ip")
NFT = Path("/usr/sbin/nft")
NAMESPACES = {
    "ingress": Path("/run/netns/qwdtt-managed-ingress"),
    "controller": Path("/run/netns/qwdtt-managed-controller"),
    "probe": Path("/run/netns/qwdtt-managed-probe-client"),
}
ROLES = {
    "ingress": ("qwdtt-server.service", "ingress"),
    "bridge": ("qwdtt-managed-bridge.service", "ingress"),
    "relay": ("qwdtt-managed-relay.service", "controller"),
    "proof": ("qwdtt-managed-proof.service", "probe"),
}
CONFIGS = {
    "bridge": Path("/var/lib/qwdtt-managed-handoff/bridge.json"),
    "relay": Path("/var/lib/qwdtt-managed-handoff/relay.json"),
}
MAX_FRAME = 4096
MAX_QUERY = 128 * 1024
MAX_CONFIG = 256 * 1024
PROOF_SECONDS = 8
LEASE_SECONDS = 300
HEX = re.compile(r"[a-f0-9]{64}\Z")
ID = re.compile(r"[A-Za-z0-9_-]{1,48}\Z")


class HandoffError(Exception):
    """Fixed local failure; never expose private identity or key data."""


def fail():
    raise HandoffError("handoff_unverified")


def exact(obj, fields):
    if not isinstance(obj, dict) or set(obj) != set(fields):
        fail()
    return obj


def sha(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def hex64(value):
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def posint(value):
    return type(value) is int and 0 < value <= 2**63-1


def boot_id():
    return str(uuid.UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))


def ns_identity(path):
    s = path.stat()
    return [s.st_dev, s.st_ino]


def parse_json(raw, limit):
    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                fail()
            result[k] = v
        return result
    if not raw or len(raw)>limit:
        fail()
    try:
        return json.loads(raw, object_pairs_hook=pairs,
                          parse_constant=lambda _: fail())
    except (ValueError, UnicodeError, RecursionError):
        fail()


class Manifest:
    """Root-owned active handoff manifest; no request fields may supply this."""
    def __init__(self, value, key_data):
        exact(value, ("version","enabled","deployment_id","boot_id","namespaces",
                      "roles","steering_sha256","probe_network_sha256","controller_network_sha256","configs","key_sha256"))
        exact(key_data, ("version","key"))
        if (type(value["version"]) is not int or value["version"] != VERSION or
                value["enabled"] is not True or not isinstance(value["deployment_id"],str) or
                not ID.fullmatch(value["deployment_id"]) or
                type(key_data["version"]) is not int or key_data["version"] != VERSION or
                not hex64(key_data["key"]) or not hex64(value["key_sha256"]) or
                not hex64(value["steering_sha256"]) or not hex64(value["probe_network_sha256"]) or
                not hex64(value["controller_network_sha256"])):
            fail()
        try:
            if str(uuid.UUID(value["boot_id"])) != value["boot_id"]:
                fail()
        except (ValueError, AttributeError, TypeError):
            fail()
        key=bytes.fromhex(key_data["key"])
        if not hmac.compare_digest(hashlib.sha256(key).hexdigest(),value["key_sha256"]):
            fail()
        exact(value["namespaces"], NAMESPACES)
        ids=[]
        for item in value["namespaces"].values():
            if not isinstance(item,list) or len(item)!=2 or not all(posint(x) for x in item):
                fail()
            ids.append(tuple(item))
        if len(set(ids))!=len(ids):
            fail()
        exact(value["roles"], ROLES)
        pids=set()
        for item in value["roles"].values():
            exact(item, ("pid","start_ticks","exe_sha256"))
            if not posint(item["pid"]) or not posint(item["start_ticks"]) or not hex64(item["exe_sha256"]):
                fail()
            pids.add(item["pid"])
        if len(pids)!=len(ROLES):
            fail()
        exact(value["configs"], CONFIGS)
        if not all(hex64(x) for x in value["configs"].values()):
            fail()
        self.value=json.loads(canonical(value))
        self.key=key
        self.manifest_hash=sha(self.value)
        self.key_hash=sha(key_data)
        self.deployment_id=value["deployment_id"]


def process_start(pid):
    # proc comm may contain spaces/parentheses. Field 22 is starttime.
    raw=(Path("/proc")/str(pid)/"stat").read_text()
    fields=raw[raw.rfind(")")+2:].split()
    if len(fields)<20:
        fail()
    start=int(fields[19])
    if not posint(start):
        fail()
    return start


def process_cgroup(pid, unit):
    paths=[]
    for line in (Path("/proc")/str(pid)/"cgroup").read_text().splitlines():
        _,controllers,path=line.split(":",2)
        if controllers in ("","name=systemd"):
            paths.append(path)
    return bool(paths) and all(x.startswith("/") and Path(x).name==unit for x in paths)


def trusted_root_path(path, *, leaf_dir=False):
    if not path.is_absolute():
        fail()
    p=Path("/")
    for i,part in enumerate(path.parts[1:]):
        if part in (".",".."):
            fail()
        p/=part
        s=p.lstat()
        leaf=i==len(path.parts)-2
        if (s.st_uid!=0 or s.st_mode&0o022 or
                not (stat.S_ISDIR(s.st_mode) if not leaf or leaf_dir else stat.S_ISREG(s.st_mode))):
            fail()


def stable_meta(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def fixed_file_hash(path):
    trusted_root_path(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        if s.st_uid!=0 or s.st_mode&0o022 or not stat.S_ISREG(s.st_mode) or s.st_size>MAX_CONFIG:
            fail()
        data=f.read(MAX_CONFIG+1)
        if len(data)>MAX_CONFIG or stable_meta(os.fstat(f.fileno()))!=stable_meta(s):
            fail()
    return hashlib.sha256(data).hexdigest()


def bounded_query(argv, deadline):
    """Only callers below supply fixed system query argv; never API data."""
    p=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL,close_fds=True,
                       env={"PATH":"/usr/bin:/usr/sbin:/bin","LANG":"C"})
    data=bytearray()
    try:
        while True:
            left=deadline-time.monotonic()
            if left<=0 or not select.select([p.stdout],[],[],left)[0]:
                fail()
            chunk=os.read(p.stdout.fileno(),min(4096,MAX_QUERY+1-len(data)))
            if not chunk:break
            data.extend(chunk)
            if len(data)>MAX_QUERY:fail()
        if p.wait(timeout=max(0.01,deadline-time.monotonic())):
            fail()
        return parse_json(bytes(data),MAX_QUERY)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait(timeout=1)
        p.stdout.close()


def normalize_nft(value):
    """Preserve rules/order/conditions; remove only packet+byte counters."""
    if isinstance(value,list):
        return [normalize_nft(x) for x in value]
    if isinstance(value,dict):
        result={}
        for k,v in value.items():
            if k=="counter" and isinstance(v,dict):
                result[k]={a:normalize_nft(b) for a,b in v.items() if a not in ("packets","bytes")}
            else:
                result[k]=normalize_nft(v)
        return result
    return value


def veth_identity(row, name):
    if (not isinstance(row,dict) or row.get("ifname")!=name or
            row.get("linkinfo",{}).get("info_kind")!="veth" or
            not posint(row.get("ifindex")) or not posint(row.get("link_index")) or
            type(row.get("link_netnsid")) is not int or row["link_netnsid"]<0):
        fail()
    return row


NET_FIELDS = ("nft","links","routes4","routes6","rules4","rules6","peers")
PEER_LINKS = {
    "ingress": {PROBE_PEER_LINK:"probe", CONTROLLER_PEER_LINK:"controller"},
    "probe": {PROBE_LINK:"ingress"},
    "controller": {CONTROLLER_LINK:"ingress"},
}


def checked_snapshot(value, role):
    exact(value, NET_FIELDS)
    if not isinstance(value["nft"],dict) or set(value["nft"])!={"nftables"} or not isinstance(value["nft"]["nftables"],list):
        fail()
    if not all(isinstance(row,dict) for row in value["nft"]["nftables"]):
        fail()
    for field in ("links","routes4","routes6","rules4","rules6"):
        rows=value[field]
        if not isinstance(rows,list) or not all(isinstance(row,dict) for row in rows):fail()
    names=[row.get("ifname") for row in value["links"]]
    if not all(isinstance(n,str) and n for n in names) or len(set(names))!=len(names):fail()
    exact(value["peers"],PEER_LINKS[role])
    for link,target in PEER_LINKS[role].items():
        row=next((x for x in value["links"] if x.get("ifname")==link),None)
        veth_identity(row,link)
        observation=value["peers"][link]
        # Targeted kernel RTM_GETNSID mapping links peer ifindex to the exact
        # named namespace, not just two coincidentally matching ifindices.
        if (not isinstance(observation,list) or len(observation)!=1 or not isinstance(observation[0],dict) or
                type(observation[0].get("nsid")) is not int or
                observation[0]!={"nsid":row["link_netnsid"],"name":NAMESPACES[target].name}):
            fail()
    return value


def namespace_snapshot(role, deadline):
    if role not in NAMESPACES:
        fail()
    prefix=[str(IP),"netns","exec",NAMESPACES[role].name]
    value={
        "nft":normalize_nft(bounded_query(prefix+[str(NFT),"-j","list","ruleset"],deadline)),
        "links":bounded_query(prefix+[str(IP),"-j","-d","link","show"],deadline),
        "routes4":bounded_query(prefix+[str(IP),"-j","route","show","table","all"],deadline),
        "routes6":bounded_query(prefix+[str(IP),"-6","-j","route","show","table","all"],deadline),
        "rules4":bounded_query(prefix+[str(IP),"-j","rule","show"],deadline),
        "rules6":bounded_query(prefix+[str(IP),"-6","-j","rule","show"],deadline),
        "peers":{},
    }
    if not isinstance(value["links"],list):fail()
    for link in PEER_LINKS[role]:
        rows=[x for x in value["links"] if isinstance(x,dict) and x.get("ifname")==link]
        if len(rows)!=1:fail()
        row=veth_identity(rows[0],link)
        # nsid comes from live kernel metadata, is strictly nonnegative int,
        # and is only a targeted read of one known expected namespace peer.
        if row["link_netnsid"]>2**31-1:fail()
        value["peers"][link]=bounded_query(prefix+[str(IP),"-j","netns","list-id","nsid",str(row["link_netnsid"])],deadline)
    return checked_snapshot(value,role)


def check_standard_rules(value):
    standard={0:"local",32766:"main",32767:"default"}
    for family,rows in ((4,value["rules4"]),(6,value["rules6"])):
        seen=set()
        for r in rows:
            if (not isinstance(r,dict) or set(r)-{"priority","src","table","protocol"} or
                    r.get("src","all")!="all" or type(r.get("priority")) is not int or r["priority"] not in standard or standard.get(r["priority"])!=r.get("table") or
                    r.get("priority") in seen):fail()
            seen.add(r["priority"])
        if (family==4 or value["routes6"]) and not {0,32766}<=seen:fail()


def checked_controller_network(value):
    checked_snapshot(value,"controller")
    links={r["ifname"]:r for r in value["links"]}
    if set(links)!={"lo",CONTROLLER_LINK} or links["lo"].get("link_type")!="loopback":
        fail()
    veth_identity(links[CONTROLLER_LINK],CONTROLLER_LINK)
    # Narrow dedicated controller namespace only. A route may be local or
    # use the reviewed veth but no alternative interface or opaque nexthop.
    for field in ("routes4","routes6"):
        for r in value[field]:
            if (not isinstance(r,dict) or r.get("dev") not in ("lo",CONTROLLER_LINK) or
                    set(r)&{"multipath","nexthops","nhid","encap","via","newdst"} or
                    r.get("type","unicast") not in ("unicast","local","broadcast","multicast")):
                fail()
            if r.get("gateway") is not None and r.get("dev")!=CONTROLLER_LINK:
                fail()
            if r.get("type")=="local":
                try:
                    network=ipaddress.ip_network(r["dst"],strict=True)
                except (KeyError,ValueError,TypeError):
                    fail()
                if network.version==4 and ipaddress.IPv4Address(PROBE_ADDRESS.split("/")[0]) in network:
                    fail()
    check_standard_rules(value)
    return value


def reject_legacy(pid):
    proc=Path("/proc")/str(pid)/"net"
    for name in ("ip_tables_names","ip6_tables_names"):
        try:
            if (proc/name).read_text().strip():fail()
        except FileNotFoundError:
            pass


def checked_probe_network(value):
    """Narrow controlled RAW client shape; reject ambiguous extra paths."""
    checked_snapshot(value,"probe")
    names=[row.get("ifname") for row in value["links"] if isinstance(row,dict)]
    if (len(names)!=len(value["links"]) or not all(isinstance(n,str) for n in names)
            or sorted(names)!=sorted(("lo",PROBE_LINK,PROBE_TUN))):fail()
    links={r["ifname"]:r for r in value["links"]}
    veth_identity(links[PROBE_LINK],PROBE_LINK)
    t=links[PROBE_TUN].get("linkinfo",{})
    if (links["lo"].get("link_type")!="loopback" or t.get("info_kind")!="tun" or
            t.get("info_data",{}).get("type")!="tun"):
        fail()
    expected={(PROBE_PEER_NET,PROBE_LINK),(PROBE_ADDRESS,PROBE_TUN)}
    actual=set()
    for r in value["routes4"]:
        if not isinstance(r,dict):fail()
        dst,dev=r.get("dst","default"),r.get("dev")
        try: normalized=str(ipaddress.ip_network(dst,strict=True))
        except (ValueError,TypeError):fail()
        if r.get("type") in ("local","broadcast"):
            # Never accept a local route for the canary (direct receipt bypass).
            net=ipaddress.ip_network(normalized)
            allowed=(dev=="lo" and net.subnet_of(ipaddress.ip_network("127.0.0.0/8")) or
                     dev==PROBE_LINK and net.subnet_of(ipaddress.ip_network(PROBE_PEER_NET)) or
                     dev==PROBE_TUN and net.subnet_of(ipaddress.ip_network("10.70.0.0/16")))
            if not allowed or r.get("table","local")!="local":fail()
            continue
        if (set(r)-{"dst","dev","type","table","protocol","scope","prefsrc","metric","flags"} or
                (normalized,dev) not in expected or r.get("table","main")!="main" or
                r.get("scope","link")!="link" or r.get("type","unicast")!="unicast"):
            fail()
        actual.add((normalized,dev))
    if actual!=expected:fail()
    for r in value["routes6"]:
        if not isinstance(r,dict):fail()
        dst,dev=r.get("dst","default"),r.get("dev")
        try:addr=ipaddress.ip_network(dst,strict=True).network_address
        except (ValueError,TypeError):fail()
        if (r.get("type") in ("local","broadcast") and dev in ("lo",PROBE_LINK,PROBE_TUN)
                and (addr.is_loopback or addr.is_link_local)):
            continue
        if (dst=="fe80::/64" and dev in (PROBE_LINK,PROBE_TUN) and r.get("gateway") is None and
                not set(r)-{"dst","dev","type","table","protocol","scope","prefsrc","metric","flags","pref"}):
            continue
        fail()
    check_standard_rules(value)
    return value

class RuntimeIdentity:
    """Production observer of exactly three proof-critical named namespaces."""
    def __init__(self, store, manifest):
        self.store,self.manifest=store,manifest
        self.exe_cache={}

    def exe_hash(self,pid):
        path=Path("/proc")/str(pid)/"exe"
        fd=os.open(path,os.O_RDONLY)
        with os.fdopen(fd,"rb") as f:
            s=os.fstat(f.fileno())
            if (s.st_uid!=0 or s.st_mode&0o022 or not stat.S_ISREG(s.st_mode)
                    or not 0<s.st_size<=128*1024*1024):
                fail()
            meta=(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
            if meta not in self.exe_cache:
                h=hashlib.sha256()
                for b in iter(lambda:f.read(1024*1024),b""):h.update(b)
                self.exe_cache={k:v for k,v in self.exe_cache.items() if k[:2]!=meta[:2]}
                self.exe_cache[meta]=h.hexdigest()
            if stable_meta(os.fstat(f.fileno()))!=stable_meta(s):fail()
            return self.exe_cache[meta]

    def observe(self):
        m=self.manifest.value
        if (sha(self.store.read("handoff.json"))!=self.manifest.manifest_hash or
                sha(self.store.read("handoff-key.json"))!=self.manifest.key_hash or
                boot_id()!=m["boot_id"]):
            fail()
        actual={}
        for name,path in NAMESPACES.items():
            trusted_root_path(path)
            ident=ns_identity(path)
            if ident!=m["namespaces"][name] or ident==ns_identity(Path("/proc/1/ns/net")):
                fail()
            actual[name]=ident
        if ns_identity(Path("/proc/self/ns/net"))!=actual["controller"]:
            fail()
        role_ids={}
        for name,(unit,ns) in ROLES.items():
            expected=m["roles"][name];pid=expected["pid"]
            if (process_start(pid)!=expected["start_ticks"] or not process_cgroup(pid,unit) or
                    ns_identity(Path("/proc")/str(pid)/"ns/net")!=actual[ns] or
                    self.exe_hash(pid)!=expected["exe_sha256"] or process_start(pid)!=expected["start_ticks"]):
                fail()
            role_ids[name]=expected
        # Legacy tables are invisible to nft JSON; refuse them in ALL
        # proof-critical namespaces, not merely ingress.
        ns_roles={"ingress":"ingress","controller":"relay","probe":"proof"}
        for role in ns_roles.values():reject_legacy(role_ids[role]["pid"])
        configs={k:fixed_file_hash(v) for k,v in CONFIGS.items()}
        if configs!=m["configs"]:
            fail()
        trusted_root_path(IP);trusted_root_path(NFT)
        deadline=time.monotonic()+2
        # Full nft / IPv4+IPv6 routes / rules / links and targeted peer
        # namespace IDs in every proof-critical namespace. No host query.
        steering=namespace_snapshot("ingress",deadline)
        probe=checked_probe_network(namespace_snapshot("probe",deadline))
        controller=checked_controller_network(namespace_snapshot("controller",deadline))
        ingress_links={r["ifname"]:r for r in steering["links"]}
        for peer,local,network in ((PROBE_PEER_LINK,PROBE_LINK,probe),
                                   (CONTROLLER_PEER_LINK,CONTROLLER_LINK,controller)):
            peer_row=veth_identity(ingress_links.get(peer),peer)
            local_row=next(r for r in network["links"] if r["ifname"]==local)
            if (peer_row["ifindex"]!=local_row["link_index"] or local_row["ifindex"]!=peer_row["link_index"]):fail()
        for role in ns_roles.values():reject_legacy(role_ids[role]["pid"])
        if (sha(steering)!=m["steering_sha256"] or sha(probe)!=m["probe_network_sha256"] or
                sha(controller)!=m["controller_network_sha256"] or
                any(ns_identity(path)!=actual[name] for name,path in NAMESPACES.items()) or
                any(process_start(expected["pid"])!=expected["start_ticks"] for expected in role_ids.values())):
            fail()
        # Verify process namespace/cgroup again after the network queries,
        # not just start time; no role may move across a proof boundary.
        for name,(unit,ns) in ROLES.items():
            pid=role_ids[name]["pid"]
            if (not process_cgroup(pid,unit) or ns_identity(Path("/proc")/str(pid)/"ns/net")!=actual[ns] or
                    self.exe_hash(pid)!=role_ids[name]["exe_sha256"]):
                fail()
        if (sha(self.store.read("handoff.json"))!=self.manifest.manifest_hash or
                sha(self.store.read("handoff-key.json"))!=self.manifest.key_hash or boot_id()!=m["boot_id"] or
                {k:fixed_file_hash(v) for k,v in CONFIGS.items()}!=configs):
            fail()
        identity=sha({"manifest":self.manifest.manifest_hash,"namespaces":actual,
                      "roles":role_ids,"configs":configs,"steering":m["steering_sha256"],
                      "probe":m["probe_network_sha256"],"controller":m["controller_network_sha256"]})
        return {"identity_hash":identity,"proof_pid":role_ids["proof"]["pid"],"boot_id":m["boot_id"]}


class UnixProofTransport:
    """Root supervisor socket. Constructor overrides exist only for tests."""
    def __init__(self, path=PROOF_SOCKET, *, owner_uid=0, validate_parent=None, socket_factory=None):
        self.path=Path(path)
        self.owner_uid=owner_uid
        self.validate_parent=validate_parent
        self.socket_factory=socket.socket if socket_factory is None else socket_factory

    def request(self,challenge,proof_pid,deadline):
        if self.validate_parent is None:
            trusted_root_path(self.path.parent,leaf_dir=True)
            if stat.S_IMODE(self.path.parent.stat().st_mode)!=0o700:
                fail()
        else:
            self.validate_parent(self.path.parent)
        before=self.path.lstat()
        if (before.st_uid!=self.owner_uid or not stat.S_ISSOCK(before.st_mode)
                or stat.S_IMODE(before.st_mode)!=0o600):
            fail()
        with self.socket_factory(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
            conn.settimeout(max(0.01,deadline-time.monotonic()))
            conn.connect(str(self.path))
            pid,uid,_=struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            if uid!=self.owner_uid or pid!=proof_pid or not os.path.samestat(before,self.path.lstat()):
                fail()
            raw=canonical(challenge)
            if len(raw)>MAX_FRAME:fail()
            left=deadline-time.monotonic()
            if left<=0:fail()
            conn.settimeout(left)
            conn.sendall(raw+b"\n")
            response=bytearray()
            while len(response)<=MAX_FRAME:
                left=deadline-time.monotonic()
                if left<=0:fail()
                conn.settimeout(left)
                chunk=conn.recv(min(1024,MAX_FRAME+1-len(response)))
                if not chunk:break
                response.extend(chunk)
                if b"\n" in response:break
            if (not response.endswith(b"\n") or response.count(b"\n")!=1 or
                    not os.path.samestat(before,self.path.lstat())):
                fail()
            return parse_json(bytes(response[:-1]),MAX_FRAME)


def receipt_mac(key,challenge):
    # The *separate* receipt signer must only issue this after its actual
    # nonce request through the managed path. A root proof daemon and signer
    # are trusted provisioning prerequisites, not simulated in production.
    return hmac.new(key,canonical({"challenge":challenge,"marker":MARKER}),
                    hashlib.sha256).hexdigest()


class HandoffGate:
    """In-memory one-time proof lease bound to this daemon, boot and generation."""
    def __init__(self, manifest, observer, transport, runner_identity, *,
                 clock=time.monotonic, nonce=lambda:secrets.token_hex(32)):
        self.manifest=manifest
        self.observer=observer
        self.transport=transport
        self.runner_identity=runner_identity
        self.clock=clock
        self.nonce=nonce
        self.instance_id=secrets.token_hex(16)
        self.lease=None
        self.last_nonce=None

    def invalidate(self):
        self.lease=None

    def identity(self):
        measured=self.observer.observe()
        exact(measured,("identity_hash","proof_pid","boot_id"))
        if (not hex64(measured["identity_hash"]) or not posint(measured["proof_pid"]) or
                measured["boot_id"]!=self.manifest.value["boot_id"]):
            fail()
        runner=self.runner_identity()
        if (not isinstance(runner,dict) or set(runner)!={"pid","start_ticks"} or
                not all(posint(x) for x in runner.values())):
            fail()
        return {"identity_hash":sha({"runtime":measured["identity_hash"],"runner":runner}),
                "proof_pid":measured["proof_pid"],"boot_id":measured["boot_id"]}

    def check(self,state):
        if self.lease is None:
            return False
        try:
            now=self.clock()
            if (not self.lease["issued"]<=now<self.lease["expires"] or
                    self.lease["revision"]!=state["revision"] or
                    self.lease["state_hash"]!=sha(state) or
                    self.lease["identity"]!=self.identity()):
                fail()
            # a slow identity read cannot extend freshness beyond deadline
            if not self.lease["issued"]<=self.clock()<self.lease["expires"]:
                fail()
            return True
        except Exception:  # trust boundary: any observer/transport failure disables authority
            self.invalidate()
            return False

    def prove(self,state):
        self.invalidate()
        try:
            started=self.clock()
            measured=self.identity()
            nonce=self.nonce()
            if not hex64(nonce) or nonce==self.last_nonce:
                fail()
            self.last_nonce=nonce
            challenge={"version":VERSION,"nonce":nonce,"boot_id":measured["boot_id"],
                       "instance_id":self.instance_id,"deployment_id":self.manifest.deployment_id,
                       "revision":state["revision"],"state_hash":sha(state),
                       "identity_hash":measured["identity_hash"],"scope":SCOPE,"target":TARGET}
            deadline=started+PROOF_SECONDS
            if self.clock()>=deadline:fail()
            reply=self.transport.request(challenge,measured["proof_pid"],deadline)
            exact(reply,("version","challenge","marker","mac"))
            if (type(reply["version"]) is not int or reply["version"]!=VERSION or
                    canonical(reply["challenge"])!=canonical(challenge) or reply["marker"]!=MARKER or
                    not hex64(reply["mac"]) or
                    not hmac.compare_digest(reply["mac"],receipt_mac(self.manifest.key,challenge))):
                fail()
            after=self.identity()
            now=self.clock()
            if after!=measured or not started<=now<deadline:fail()
            self.lease={"issued":now,"expires":now+LEASE_SECONDS,"revision":state["revision"],
                        "state_hash":sha(state),"identity":measured}
            return True
        except Exception:  # trust boundary: any observer/transport failure disables authority
            self.invalidate()
            return False