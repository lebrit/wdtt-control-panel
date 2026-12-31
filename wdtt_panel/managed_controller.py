"""Opt-in qWDTT-owned route controller foundation. Linux only; no host setup."""
from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import stat
import struct
import subprocess
import time

from .managed_setup import canonical, compile_config, normalize, PlanError
from . import managed_handoff as handoff

VERSION = 1
MAX_REQUEST = 256 * 1024
MAX_DISK = 2 * 1024 * 1024
MAX_PLAN = 64 * 1024
ROOT = Path("/var/lib/qwdtt-managed-controller")
RUN = Path("/run/qwdtt-managed-controller")
BINARY = Path("/opt/qwdtt-managed-controller/bin/xray")
NETNS = Path("/run/netns/qwdtt-managed-controller")
SYSTEMCTL = Path("/usr/bin/systemctl")
UNIT = "qwdtt-managed-controller.service"
HEX = re.compile(r"[a-f0-9]{64}\Z")
LABEL = re.compile(r"[A-Za-z0-9_-]{1,32}\Z")
MUTATIONS = {"apply", "rollback"}


class ControllerError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def exact(value, fields):
    if not isinstance(value, dict) or set(value) != set(fields):
        raise ControllerError("invalid_request")
    return value


def decode(raw, limit):
    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                raise ValueError("duplicate key")
            result[k] = v
        return result

    if not raw or len(raw) > limit:
        raise ControllerError("invalid_request")
    try:
        return json.loads(raw, object_pairs_hook=pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, UnicodeError, RecursionError):
        raise ControllerError("invalid_request") from None


def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def validate_hash(value):
    return isinstance(value, str) and HEX.fullmatch(value) is not None


class Policy:
    """Immutable owner-provisioned inventory; request cannot change endpoints."""
    def __init__(self, raw, *, handoff_id=None):
        self.handoff_id = handoff_id
        exact(raw, ("version", "listen_port", "egress", "geoip", "geosite",
                    "initial_plan", "xray_sha256"))
        if type(raw["version"]) is not int or raw["version"] != VERSION:
            raise ControllerError("invalid_policy")
        if not validate_hash(raw["xray_sha256"]):
            raise ControllerError("invalid_policy")
        self.binary_hash = raw["xray_sha256"]
        self.listen_port = raw["listen_port"]
        self.egress = raw["egress"]
        self.geo = {}
        for name in ("geosite", "geoip"):
            v = raw[name]
            if (not isinstance(v, list) or len(v) > 256 or
                    not all(isinstance(x, str) and LABEL.fullmatch(x) for x in v) or
                    len(v) != len(set(v))):
                raise ControllerError("invalid_policy")
            self.geo[name] = frozenset(v)
        self.initial = self.plan(raw["initial_plan"])
        if self.handoff_id is not None:
            reserved = [e for e in self.egress if e["name"] == handoff.PROBE_CONNECTOR]
            if len(reserved) != 1 or reserved[0]["kind"] != "socks":
                raise ControllerError("invalid_policy")
        self.policy_hash = digest(raw) if self.handoff_id is None else digest(
            {"policy": raw, "handoff_deployment": self.handoff_id, "probe_version": handoff.VERSION})

    def plan(self, editable):
        exact(editable, ("default", "rules"))
        try:
            full = normalize({"version": VERSION, "mode": "standalone",
                              "listen_port": self.listen_port, "egress": self.egress,
                              **editable})
        except (PlanError, TypeError, ValueError, RecursionError):
            raise ControllerError("invalid_plan") from None
        for rule in full["rules"]:
            for name in self.geo:
                if not set(rule.get(name, ())) <= self.geo[name]:
                    raise ControllerError("invalid_plan")
        # No raw connector data in panel response.
        if self.handoff_id is not None and (full["default"] == handoff.PROBE_CONNECTOR or
                any(r["egress"] == handoff.PROBE_CONNECTOR for r in full["rules"])):
            raise ControllerError("invalid_plan")
        result = {"default": full["default"], "rules": full["rules"]}
        if len(canonical(result)) > MAX_PLAN:
            raise ControllerError("invalid_plan")
        return result

    def compile(self, editable):
        plan = self.plan(editable)
        compiled = compile_config(normalize({"version": VERSION, "mode": "standalone",
                                        "listen_port": self.listen_port,
                                        "egress": self.egress, **plan}))
        if self.handoff_id is not None:
            # Reserved local proof target cannot be removed or redirected by
            # any editable plan. Never send this challenge to external egress.
            compiled["routing"]["rules"].insert(0, {
                "type":"field","ip":[handoff.PROBE_ADDRESS],"port":str(handoff.PROBE_PORT),
                "network":"tcp","outboundTag":handoff.PROBE_CONNECTOR})
        return compiled

    def connectors(self):
        return [{"name": "direct", "kind": "direct"},
                {"name": "block", "kind": "block"}] + [
            {"name": x["name"], "kind": x["kind"]} for x in self.egress
            if self.handoff_id is None or x["name"] != handoff.PROBE_CONNECTOR]


def trusted_path(path, leaf_is_dir=True):
    """Fixed operator paths: no symlinks, non-root or writable ancestors."""
    if not path.is_absolute():
        raise ControllerError("controller_unavailable")
    current = Path("/")
    for i, part in enumerate(path.parts[1:]):
        if part in (".", ".."):
            raise ControllerError("controller_unavailable")
        current /= part
        s = current.lstat()
        leaf = i == len(path.parts) - 2
        if (s.st_uid != 0 or s.st_mode & 0o022 or
                not (stat.S_ISDIR(s.st_mode) if not leaf or leaf_is_dir
                     else stat.S_ISREG(s.st_mode))):
            raise ControllerError("controller_unavailable")


def trusted_binary(path):
    trusted_path(path, leaf_is_dir=False)
    if path.lstat().st_mode & (stat.S_ISUID | stat.S_ISGID):
        raise ControllerError("controller_unavailable")
    try:
        # Even an empty capability attribute is unexpected. Never execute it.
        os.getxattr(path, "security.capability", follow_symlinks=False)
    except OSError as exc:
        # ENODATA: absent. ENOTSUP: filesystem cannot carry this attribute.
        if exc.errno not in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
            raise ControllerError("controller_unavailable") from None
    else:
        raise ControllerError("controller_unavailable")


def kernel_no_new_privileges():
    try:
        fields = [line.partition(":")[2].strip() for line in
                  Path("/proc/self/status").read_text().splitlines()
                  if line.startswith("NoNewPrivs:")]
        return fields == ["1"]
    except OSError:
        return False


def unit_properties():
    """Fixed, read-only systemd query, exactly one named unit, bounded output."""
    trusted_binary(SYSTEMCTL)
    args = [str(SYSTEMCTL), "show", "--no-pager", "--property=Id",
            "--property=MainPID", "--property=ControlPID",
            "--property=KillMode", "--property=NoNewPrivileges", UNIT]
    p = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, close_fds=True,
                         env={"PATH": "/usr/bin:/bin", "LANG": "C"})
    stop = time.monotonic() + 3
    data = bytearray()
    try:
        while True:
            remaining = stop - time.monotonic()
            if remaining <= 0 or not select.select([p.stdout], [], [], remaining)[0]:
                raise ControllerError("controller_unavailable")
            chunk = os.read(p.stdout.fileno(), min(1024, 4097-len(data)))
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > 4096:
                raise ControllerError("controller_unavailable")
        if p.wait(timeout=max(0.01, stop-time.monotonic())) != 0:
            raise ControllerError("controller_unavailable")
        props = {}
        for line in data.decode("ascii").splitlines():
            key, sep, value = line.partition("=")
            if not sep or key in props:
                raise ControllerError("controller_unavailable")
            props[key] = value
        exact(props, ("Id", "MainPID", "ControlPID", "KillMode", "NoNewPrivileges"))
        return props
    finally:
        if p.poll() is None:
            p.kill()
            p.wait(timeout=1)
        p.stdout.close()


def verify_supervisor(operation):
    # A caller cannot turn on NNP by a JSON flag. Check actual kernel state;
    # exec preserves this irreversible bit in the dedicated child.
    if not kernel_no_new_privileges():
        raise ControllerError("controller_unavailable")
    # Require the fixed service membership, not just a spoofable env variable.
    cgroups = []
    for line in Path("/proc/self/cgroup").read_text().splitlines():
        _, controllers, path = line.split(":", 2)
        if controllers in ("", "name=systemd"):
            cgroups.append(path)
    if not cgroups or any(not x.startswith("/") or Path(x).name != UNIT for x in cgroups):
        raise ControllerError("controller_unavailable")
    props = unit_properties()
    pid = str(os.getpid())
    valid_pid = props["MainPID"] == pid or (operation == "initialize" and props["ControlPID"] == pid)
    if (props["Id"] != UNIT or props["KillMode"] != "control-group" or
            props["NoNewPrivileges"] != "yes" or not valid_pid):
        raise ControllerError("controller_unavailable")


def verify_accounts(runner, panel, runner_group, panel_group, runner_groups, accounts, groups):
    # A shared or privileged GID would let another local role read the
    # runner's config or inherit unrelated permissions. No extra groups.
    if (runner.pw_name != "qwdtt-managed-runner" or panel.pw_name != "qwdtt-panel" or
            runner_group.gr_name != "qwdtt-managed-runner" or panel_group.gr_name != "qwdtt-panel" or
            type(runner.pw_uid) is not int or type(panel.pw_uid) is not int or
            runner.pw_uid <= 0 or panel.pw_uid <= 0 or runner.pw_uid == panel.pw_uid or
            runner.pw_gid <= 0 or runner.pw_gid != runner_group.gr_gid or
            panel_group.gr_gid <= 0 or runner.pw_gid == panel_group.gr_gid or
            panel.pw_gid != panel_group.gr_gid or set(runner_groups) != {runner.pw_gid} or
            set(runner_group.gr_mem) - {runner.pw_name} or
            any(a.pw_name != runner.pw_name and (a.pw_gid == runner.pw_gid or a.pw_uid == runner.pw_uid) for a in accounts) or
            any(g.gr_name != runner_group.gr_name and g.gr_gid == runner_group.gr_gid for g in groups)):
        raise ControllerError("controller_unavailable")


class Store:
    """Owned directory, descriptor-relative names and durable atomic writes.

    A test may instantiate a Store under a temporary directory with its UID;
    production entrypoint verifies every fixed path and enforces root ownership.
    """
    MODES = {"policy.json": 0o600, "state.json": 0o600,
             "journal.json": 0o600, "runtime.json": 0o640,
             "candidate.json": 0o640, "controller.lock": 0o600,
             "daemon.lock": 0o600, "handoff.json": 0o600, "handoff-key.json": 0o600}

    def __init__(self, path, *, owner_uid, runner_gid):
        if os.name != "posix":
            raise ControllerError("controller_unavailable")
        self.path = Path(path)
        self.owner_uid = owner_uid
        self.runner_gid = runner_gid
        self.fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        s = os.fstat(self.fd)
        if s.st_uid != owner_uid or stat.S_IMODE(s.st_mode) != 0o750 or s.st_gid != runner_gid:
            self.close()
            raise ControllerError("controller_unavailable")

    def close(self):
        os.close(self.fd)

    def _checked(self, name, fd):
        s = os.fstat(fd)
        expected_gid = self.runner_gid if self.MODES[name] == 0o640 else None
        if (s.st_uid != self.owner_uid or not stat.S_ISREG(s.st_mode) or
                s.st_nlink != 1 or stat.S_IMODE(s.st_mode) != self.MODES[name] or
                (expected_gid is not None and s.st_gid != expected_gid)):
            raise ControllerError("controller_unavailable")

    def read(self, name, missing=False):
        if name not in self.MODES:
            raise ControllerError("controller_unavailable")
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.fd)
        except FileNotFoundError:
            if missing:
                return None
            raise ControllerError("controller_unavailable") from None
        with os.fdopen(fd, "rb") as stream:
            self._checked(name, stream.fileno())
            raw = stream.read(MAX_DISK + 1)
        value = decode(raw, MAX_DISK)
        if not isinstance(value, dict):
            raise ControllerError("controller_unavailable")
        return value

    def write(self, name, value):
        if name not in self.MODES or name.endswith(".lock"):
            raise ControllerError("controller_unavailable")
        mode = self.MODES[name]
        data = canonical(value)
        if len(data) > MAX_DISK:
            raise ControllerError("invalid_plan")
        # Do not silently overwrite an untrusted leaf.
        try:
            existing = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.fd)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            try:
                self._checked(name, existing)
            finally:
                os.close(existing)
        temp = ".pending-" + secrets.token_hex(16)
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=self.fd)
        try:
            with os.fdopen(fd, "wb") as stream:
                if mode == 0o640 and os.fstat(stream.fileno()).st_gid != self.runner_gid:
                    os.fchown(stream.fileno(), -1, self.runner_gid)
                os.fchmod(stream.fileno(), mode)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, name, src_dir_fd=self.fd, dst_dir_fd=self.fd)
            os.fsync(self.fd)
        finally:
            try:
                os.unlink(temp, dir_fd=self.fd)
            except FileNotFoundError:
                pass

    def remove(self, name):
        if name not in ("journal.json", "candidate.json"):
            raise ControllerError("controller_unavailable")
        if self.read(name, missing=True) is not None:
            os.unlink(name, dir_fd=self.fd)
            os.fsync(self.fd)

    @contextlib.contextmanager
    def lock(self, name="controller.lock"):
        import fcntl
        if name not in ("controller.lock", "daemon.lock"):
            raise ControllerError("controller_unavailable")
        fd = os.open(name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
                     0o600, dir_fd=self.fd)
        try:
            self._checked(name, fd)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ControllerError("busy") from None
            yield
        finally:
            os.close(fd)


class Controller:
    """Transaction logic around an exclusively owned runner."""
    def __init__(self, store, policy, runner, gate=None):
        if (policy.handoff_id is None) != (gate is None) or (gate is not None and gate.manifest.deployment_id != policy.handoff_id):
            raise ControllerError("controller_unavailable")
        self.store, self.policy, self.runner = store, policy, runner
        self.gate = gate
        self.fault = None

    def make_state(self, revision, plan, previous):
        return {"version": VERSION, "policy_hash": self.policy.policy_hash,
                "revision": revision, "plan": self.policy.plan(plan),
                "previous": None if previous is None else self.policy.plan(previous)}

    def checked_state(self, s):
        exact(s, ("version", "policy_hash", "revision", "plan", "previous"))
        if (type(s["version"]) is not int or s["version"] != VERSION or
                s["policy_hash"] != self.policy.policy_hash or
                type(s["revision"]) is not int or not 1 <= s["revision"] <= 2**53-1):
            raise ControllerError("controller_unavailable")
        if self.make_state(s["revision"], s["plan"], s["previous"]) != s:
            raise ControllerError("controller_unavailable")
        return s

    def _current(self):
        s = self.checked_state(self.store.read("state.json"))
        if self.store.read("runtime.json") != self.policy.compile(s["plan"]):
            raise ControllerError("controller_unavailable")
        if self.store.read("journal.json", missing=True) is not None:
            raise ControllerError("controller_unavailable")
        return s

    def initialize(self):
        """Explicit owner-only first setup. No implicit empty state migration."""
        with self.store.lock():
            for n in ("state.json", "runtime.json", "journal.json", "candidate.json"):
                if self.store.read(n, missing=True) is not None:
                    raise ControllerError("controller_unavailable")
            s = self.make_state(1, self.policy.initial, None)
            self.store.write("candidate.json", self.policy.compile(s["plan"]))
            try:
                if not self.runner.validate(self.store.path / "candidate.json"):
                    raise ControllerError("invalid_plan")
                # If interrupted, startup refuses partial creation, never
                # starts a guessed configuration. Explicit owner repair only.
                self.store.write("runtime.json", self.policy.compile(s["plan"]))
                self.store.write("state.json", s)
            finally:
                self.store.remove("candidate.json")

    def recover_startup(self):
        """Journal is write-ahead previous state, never a request-selected path."""
        if self.gate is not None:
            self.gate.invalidate()
        with self.store.lock():
            j = self.store.read("journal.json", missing=True)
            if j is not None:
                exact(j, ("version", "phase", "previous", "proposed"))
                if (type(j["version"]) is not int or j["version"] != VERSION or
                        j["phase"] not in ("prepared", "committed")):
                    raise ControllerError("controller_unavailable")
                old = self.checked_state(j["previous"])
                proposed = self.checked_state(j["proposed"])
                if proposed["revision"] != old["revision"] + 1 or proposed["previous"] != old["plan"]:
                    raise ControllerError("controller_unavailable")
                # Once the commit record is durable, recover the committed
                # generation. Never roll back merely because cleanup was
                # interrupted after the durable commit.
                if j["phase"] == "committed":
                    if (self.store.read("state.json") != proposed or
                            self.store.read("runtime.json") != self.policy.compile(proposed["plan"])):
                        raise ControllerError("controller_unavailable")
                    if not self.runner.validate(self.store.path / "runtime.json") or not self.runner.start(self.store.path / "runtime.json"):
                        raise ControllerError("health_gate_failed")
                    self.store.remove("journal.json")
                    self.store.remove("candidate.json")
                    return
                # Only rollback an interrupted transaction we can identify.
                disk_state = self.store.read("state.json")
                if disk_state not in (old, proposed):
                    raise ControllerError("controller_unavailable")
                disk_config = self.store.read("runtime.json")
                if disk_config not in (self.policy.compile(old["plan"]),
                                       self.policy.compile(proposed["plan"])):
                    raise ControllerError("controller_unavailable")
                self.store.write("runtime.json", self.policy.compile(old["plan"]))
                self.store.write("state.json", old)
                # Retain journal until restored runtime is ready.
                if not self.runner.validate(self.store.path / "runtime.json") or not self.runner.start(self.store.path / "runtime.json"):
                    self.fault = "rollback_failed"
                    raise ControllerError("rollback_failed")
                self.store.remove("journal.json")
                self.store.remove("candidate.json")
                return
            s = self._current()
            self.store.remove("candidate.json")  # stale pre-journal candidate
            if (not self.runner.validate(self.store.path / "runtime.json") or
                    not self.runner.start(self.store.path / "runtime.json")):
                self.fault = "health_gate_failed"
                raise ControllerError("health_gate_failed")

    def current(self, s):
        return {"revision": s["revision"], "state_hash": digest(s), "plan": s["plan"],
                "connectors": self.policy.connectors()}

    def capabilities(self, owner=False):
        ready = False
        reason = self.fault or "controller_unavailable"
        if not self.fault:
            try:
                s = self._current()
                ready = self.runner.healthy()
                if not ready and self.gate is not None:
                    self.gate.invalidate()
                verified = bool(ready and self.gate is not None and self.gate.check(s))
                allowed = bool(ready and (verified if self.gate is not None else owner))
                if ready:
                    reason = "ready" if allowed else "handoff_unverified"
                return {"provided": True, "apply": allowed, "preview": True,
                        "rollback": allowed and s["previous"] is not None,
                        "scope": "qwdtt-owned-tcp", "health_scope": "local_listener",
                        "handoff_verified": verified, "reason_code": reason}
            except (OSError, ControllerError):
                if self.gate is not None:
                    self.gate.invalidate()
        return {"provided": True, "apply": False, "preview": False, "rollback": False,
                "scope": "qwdtt-owned-tcp", "health_scope": "local_listener",
                "handoff_verified": False, "reason_code": reason}

    def preview(self, s, plan):
        p = self.policy.plan(plan)
        return {"revision": s["revision"], "state_hash": digest(s),
                "candidate_hash": digest({"policy_hash": self.policy.policy_hash, "plan": p}),
                "plan": p, "diff": {"before": s["plan"], "after": p},
                "changes": p != s["plan"]}

    def _prepared_exact(self, state, journal):
        """CAS guard while prepared journal exists but runtime is untouched."""
        try:
            return (canonical(self.checked_state(self.store.read("state.json"))) == canonical(state) and
                    canonical(self.store.read("runtime.json")) == canonical(self.policy.compile(state["plan"])) and
                    canonical(self.store.read("journal.json")) == canonical(journal))
        except (ControllerError, OSError, ValueError, TypeError):
            return False

    def _veto_prepared(self, state, journal):
        # Never roll back/restart merely because authority expired before
        # the first active mutation. Only remove our exact prepared record
        # if old state and runtime are still exactly the owned generation.
        self.gate.invalidate()
        if not self._prepared_exact(state, journal):
            self.fault = "controller_unavailable"
            raise ControllerError("controller_unavailable")
        self.store.remove("journal.json")
        raise ControllerError("handoff_unverified")
    def apply(self, s, request, rollback=False):
        if self.fault or not self.runner.healthy():
            if self.gate is not None:
                self.gate.invalidate()
            raise ControllerError("controller_unavailable")
        if self.gate is not None and not self.gate.check(s):
            raise ControllerError("handoff_unverified")
        if request["approve"] is not True:
            raise ControllerError("approval_required")
        if (type(request["revision"]) is not int or not validate_hash(request["state_hash"])
                or request["revision"] != s["revision"] or request["state_hash"] != digest(s)):
            raise ControllerError("stale_state")
        p = self.preview(s, request["plan"])
        if (not validate_hash(request["candidate_hash"]) or
                request["candidate_hash"] != p["candidate_hash"]):
            raise ControllerError("candidate_mismatch")
        if rollback and (s["previous"] is None or s["previous"] != p["plan"]):
            raise ControllerError("candidate_mismatch")
        if not p["changes"]:
            return self.current(s)
        new = self.make_state(s["revision"] + 1, p["plan"], s["plan"])
        candidate = self.store.path / "candidate.json"
        runtime = self.store.path / "runtime.json"
        self.store.write("candidate.json", self.policy.compile(p["plan"]))
        try:
            if not self.runner.validate(candidate):
                raise ControllerError("invalid_plan")
            if self._current() != s:
                raise ControllerError("stale_state")
            if self.gate is not None and not self.gate.check(s):
                raise ControllerError("handoff_unverified")
            # Write-ahead backup is durable before active bytes or process change.
            journal = {"version": VERSION, "phase": "prepared", "previous": s, "proposed": new}
            self.store.write("journal.json", journal)
            if self.gate is not None:
                # Journal fsync may stall or permit runtime identity drift.
                # Check CAS after durable prepare, then refresh live authority
                # as the final check immediately before first active write.
                if not self._prepared_exact(s, journal):
                    self.gate.invalidate()
                    self.fault = "controller_unavailable"
                    raise ControllerError("controller_unavailable")
                if not self.runner.healthy() or not self.gate.check(s):
                    self._veto_prepared(s, journal)
            try:
                if self.gate is not None:
                    self.gate.invalidate()
                self.store.write("runtime.json", self.policy.compile(p["plan"]))
                if not self.runner.start(runtime):
                    raise ControllerError("health_gate_failed")
                if self.gate is not None and not self.gate.prove(new):
                    raise ControllerError("health_gate_failed")
                self.store.write("state.json", new)
                journal["phase"] = "committed"
                self.store.write("journal.json", journal)
            except (ControllerError, OSError):
                try:
                    if self.gate is not None:
                        self.gate.invalidate()
                    journal["phase"] = "prepared"
                    self.store.write("journal.json", journal)
                    self.store.write("runtime.json", self.policy.compile(s["plan"]))
                    self.store.write("state.json", s)
                    if not self.runner.validate(runtime) or not self.runner.start(runtime):
                        raise ControllerError("rollback_failed")
                    if self.gate is not None:
                        # Restore local runtime even if proof is temporarily
                        # unavailable; authority remains disabled on failure.
                        self.gate.prove(s)
                    self.store.remove("journal.json")
                except (ControllerError, OSError):
                    if self.gate is not None:
                        self.gate.invalidate()
                    self.fault = "rollback_failed"
                    self.runner.stop()
                    raise ControllerError("rollback_failed") from None
                raise ControllerError("health_gate_failed") from None
            self.store.remove("journal.json")
            return self.current(new)
        finally:
            self.store.remove("candidate.json")

    def dispatch(self, request, *, owner=False):
        if not isinstance(request, dict) or type(request.get("version")) is not int or request["version"] != VERSION:
            raise ControllerError("invalid_request")
        op = request.get("operation")
        base = ("version", "operation")
        if op in ("capabilities", "status", "current", "rollback_preview", "attest"):
            exact(request, base)
        elif op == "preview":
            exact(request, base + ("plan",))
        elif isinstance(op, str) and op in MUTATIONS:
            exact(request, base + ("plan", "revision", "state_hash", "candidate_hash", "approve"))
        else:
            raise ControllerError("invalid_request")
        with self.store.lock():
            if op == "capabilities":
                return self.capabilities(owner=owner)
            if op == "status":
                return self.capabilities(owner=owner)
            s = self._current()
            if op == "attest":
                if not owner or self.gate is None or not self.runner.healthy() or not self.gate.prove(s):
                    raise ControllerError("handoff_unverified")
                return self.capabilities(owner=True)
            if op == "current":
                return self.current(s)
            if op == "preview":
                return self.preview(s, request["plan"])
            if op == "rollback_preview":
                if s["previous"] is None:
                    raise ControllerError("no_previous")
                return self.preview(s, s["previous"])
            # No manifest: same P0 owner-only local mode. Enabled handoff:
            # both owner and panel must hold a fresh real proof lease.
            if self.gate is None and not owner:
                raise ControllerError("handoff_unverified")
            return self.apply(s, request, rollback=op == "rollback")


class XrayRunner:
    """Fixed locally owned process. No systemctl, shell, HTTP or external probes."""
    def __init__(self, executable, port, *, uid=None, gid=None):
        self.executable, self.port, self.uid, self.gid = Path(executable), port, uid, gid
        self.process = None

    def _spawn(self, config, test=False):
        argv = [str(self.executable), "run"]
        if test:
            argv.append("-test")
        argv += ["-config", str(config)]
        options = {}
        if self.uid is not None:
            if self.uid <= 0 or self.gid is None or self.gid <= 0 or not kernel_no_new_privileges():
                raise ControllerError("controller_unavailable")
            options.update(user=self.uid, group=self.gid, extra_groups=[])
        return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, close_fds=True,
                                start_new_session=True, cwd=str(config.parent),
                                env={"PATH": "/usr/bin:/bin", "LANG": "C",
                                     "XRAY_LOCATION_ASSET": str(self.executable.parent)},
                                **options)

    @staticmethod
    def _stop(proc):
        if proc is None or proc.poll() is not None:
            return
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=2)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=2)

    def validate(self, config):
        p = None
        try:
            p = self._spawn(config, test=True)
            return p.wait(timeout=6) == 0
        except (OSError, subprocess.TimeoutExpired):
            return False
        finally:
            self._stop(p)

    def stop(self):
        self._stop(self.process)
        self.process = None

    def identity(self):
        p = self.process
        if p is None or p.poll() is not None:
            raise ControllerError("controller_unavailable")
        return {"pid": p.pid, "start_ticks": handoff.process_start(p.pid)}

    def _owns_listener(self):
        p = self.process
        if p is None or p.poll() is not None:
            return False
        # The listener must be this process's socket, not an unrelated service
        # that happened to bind the same loopback port.
        proc = Path("/proc") / str(p.pid)
        try:
            inodes = set()
            for fd in (proc / "fd").iterdir():
                try:
                    target = os.readlink(fd)
                except FileNotFoundError:
                    continue
                if target.startswith("socket:[") and target.endswith("]"):
                    inodes.add(target[8:-1])
            target_address = "0100007F:" + format(self.port, "04X")
            with (proc / "net/tcp").open() as f:
                next(f)
                return any(len(row) > 9 and row[1] == target_address and row[3] == "0A"
                           and row[9] in inodes for row in (line.split() for line in f))
        except (OSError, StopIteration):
            return False

    def healthy(self):
        if not self._owns_listener():
            return False
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=0.5) as conn:
                # Readiness only: SOCKS no-auth negotiation, no destination.
                conn.sendall(b"\x05\x01\x00")
                response = b""
                while len(response) < 2:
                    b = conn.recv(2-len(response))
                    if not b:
                        return False
                    response += b
                return response == b"\x05\x00" and self._owns_listener()
        except OSError:
            return False

    def start(self, config):
        try:
            self.stop()
            self.process = self._spawn(config)
            deadline = time.monotonic() + 5
            while self.process.poll() is None and time.monotonic() < deadline:
                if self.healthy():
                    return True
                time.sleep(0.1)
        except OSError:
            pass
        self.stop()
        return False


def serve_connection(conn, controller, peer_uid):
    """One bounded JSON request per connection. Linux peer credentials only."""
    conn.settimeout(2)
    try:
        _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid not in (0, peer_uid):
            return
        raw = bytearray()
        deadline = time.monotonic() + 2
        while len(raw) <= MAX_REQUEST:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ControllerError("invalid_request")
            conn.settimeout(remaining)
            chunk = conn.recv(min(8192, MAX_REQUEST + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
            if b"\n" in raw:
                break
        if not raw.endswith(b"\n") or raw.count(b"\n") != 1:
            raise ControllerError("invalid_request")
        req = decode(bytes(raw[:-1]), MAX_REQUEST)
        result = {"ok": True, "result": controller.dispatch(req, owner=(uid == 0))}
    except ControllerError as e:
        result = {"ok": False, "error": e.code}
    except (OSError, ValueError, RecursionError):
        result = {"ok": False, "error": "controller_unavailable"}
    try:
        conn.settimeout(2)
        response = canonical(result)
        if len(response) <= MAX_REQUEST:
            conn.sendall(response + b"\n")
    except OSError:
        pass


def start_server(controller, socket_path, peer_uid, peer_gid):
    """Only production entrypoint decides the fixed absolute socket path."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    owned = None
    try:
        if socket_path.exists() or socket_path.is_symlink():
            raise ControllerError("controller_unavailable")
        s.bind(str(socket_path))
        owned = socket_path.lstat()
        os.chown(socket_path, 0, peer_gid)
        os.chmod(socket_path, 0o660)
        s.listen(8)
        while True:
            conn, _ = s.accept()
            with conn:
                serve_connection(conn, controller, peer_uid)
    finally:
        s.close()
        # Remove only the inode we created. On kill -9, the operator-owned
        # RuntimeDirectory cleanup handles any stale socket.
        if owned is not None:
            try:
                current = socket_path.lstat()
                if stat.S_ISSOCK(current.st_mode) and os.path.samestat(owned, current):
                    socket_path.unlink()
            except FileNotFoundError:
                pass
        controller.runner.stop()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("initialize", "serve"))
    args = parser.parse_args(argv)
    if os.name != "posix" or os.geteuid() != 0 or not hasattr(socket, "SO_PEERCRED"):
        raise SystemExit("controller_unavailable")
    import grp
    import pwd
    try:
        verify_supervisor(args.operation)
        # Never instantiate in the host or an arbitrary namespace. Owner
        # provisions/reviews the dedicated handoff separately.
        if (not os.path.samestat(NETNS.stat(), Path("/proc/self/ns/net").stat())
                or os.path.samestat(Path("/proc/self/ns/net").stat(), Path("/proc/1/ns/net").stat())):
            raise ControllerError("controller_unavailable")
        trusted_path(ROOT)
        trusted_path(NETNS, leaf_is_dir=False)
        trusted_binary(BINARY)
        runner = pwd.getpwnam("qwdtt-managed-runner")
        panel = pwd.getpwnam("qwdtt-panel")
        panel_group = grp.getgrnam("qwdtt-panel")
        runner_group = grp.getgrnam("qwdtt-managed-runner")
        verify_accounts(runner, panel, runner_group, panel_group,
                        os.getgrouplist(runner.pw_name, runner.pw_gid), pwd.getpwall(), grp.getgrall())
        store = Store(ROOT, owner_uid=0, runner_gid=runner.pw_gid)
        try:
            with store.lock("daemon.lock"):
                m = store.read("handoff.json", missing=True)
                key = store.read("handoff-key.json", missing=True)
                if (m is None) != (key is None):
                    raise ControllerError("controller_unavailable")
                manifest = None if m is None else handoff.Manifest(m, key)
                policy = Policy(store.read("policy.json"),
                                handoff_id=None if manifest is None else manifest.deployment_id)
                with BINARY.open("rb") as stream:
                    checksummer = hashlib.sha256()
                    for block in iter(lambda: stream.read(1024 * 1024), b""):
                        checksummer.update(block)
                    checksum = checksummer.hexdigest()
                if checksum != policy.binary_hash:
                    raise ControllerError("controller_unavailable")
                proc = XrayRunner(BINARY, policy.listen_port, uid=runner.pw_uid, gid=runner.pw_gid)
                gate = None if manifest is None else handoff.HandoffGate(
                    manifest, handoff.RuntimeIdentity(store, manifest),
                    handoff.UnixProofTransport(), proc.identity)
                controller = Controller(store, policy, proc, gate=gate)
                if args.operation == "initialize":
                    controller.initialize()
                else:
                    trusted_path(RUN)
                    s = RUN.stat()
                    if stat.S_IMODE(s.st_mode) != 0o750 or s.st_gid != panel_group.gr_gid:
                        raise ControllerError("controller_unavailable")
                    controller.recover_startup()
                    prior_term = signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
                    try:
                        start_server(controller, RUN / "control.sock", panel.pw_uid, panel_group.gr_gid)
                    except KeyboardInterrupt:
                        pass
                    finally:
                        signal.signal(signal.SIGTERM, prior_term)
                        proc.stop()
        finally:
            store.close()
    except (ControllerError, handoff.HandoffError, OSError, KeyError, ValueError, AttributeError, subprocess.TimeoutExpired):
        # No paths, subprocess output, credentials or user traffic in logs.
        raise SystemExit("controller_unavailable") from None


if __name__ == "__main__":
    main()