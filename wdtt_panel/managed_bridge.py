"""Narrow authenticated web bridge to an owner-provisioned local controller.

No network targets, socket path, policy, listener, commands or credentials are
accepted from an HTTP caller. The root-owned daemon is the authority for plans
and revisions; the web bridge additionally refuses mutation without proven handoff.
"""
from __future__ import annotations

import json
import os
import re
import socket
import stat
import struct
import time
from pathlib import Path
from typing import Any

from .managed_setup import LABEL, PlanError, normalize

SOCKET_PATH = Path("/run/qwdtt-managed-controller/control.sock")
MAX_BYTES = 256 * 1024
MAX_PLAN = 64 * 1024
# P1 proof plus candidate/rollback health checks can consume about 60s.
# Keep a finite budget; lost mutation response always remains uncertain.
MUTATION_TIMEOUT = 75.0
READ_TIMEOUT = 5.0
HASH = re.compile(r"[0-9a-f]{64}\Z")
MAX_REVISION = (1 << 53) - 1
ROUTES = {
    "capabilities": ("GET", "capabilities"), "status": ("GET", "status"),
    "current": ("GET", "current"), "preview": ("POST", "preview"),
    "apply": ("POST", "apply"), "rollback-preview": ("GET", "rollback_preview"),
    "rollback": ("POST", "rollback"),
}
MUTATIONS = {"apply", "rollback"}
REASONS = {"ready", "handoff_unverified", "controller_unavailable", "health_gate_failed", "rollback_failed"}
REMOTE_ERRORS = {
    "invalid_request": 400, "invalid_plan": 400, "invalid_policy": 503,
    "controller_unavailable": 503, "stale_state": 409, "candidate_mismatch": 409,
    "approval_required": 400, "health_gate_failed": 409, "rollback_failed": 503,
    "busy": 409, "no_previous": 409, "handoff_unverified": 403,
}
LOCAL_ERRORS = {"controller_not_configured": 503, "controller_config_invalid": 503,
                "controller_platform_unsupported": 503, "outcome_unknown": 502,
                "method_not_allowed": 405, "managed_route_not_found": 404}
CAP_KEYS = {"provided", "apply", "preview", "rollback", "scope", "health_scope", "handoff_verified", "reason_code"}


class ControllerBridgeError(RuntimeError):
    def __init__(self, code: str):
        self.code = code if code in REMOTE_ERRORS or code in LOCAL_ERRORS else "controller_unavailable"
        self.status = REMOTE_ERRORS.get(self.code, LOCAL_ERRORS.get(self.code, 503))
        super().__init__(self.code)


def exact(obj: Any, keys: set[str]) -> dict[str, Any]:
    if not isinstance(obj, dict) or set(obj) != keys:
        raise ValueError("Invalid fields")
    return obj


def decode(raw: bytes) -> dict[str, Any]:
    if not raw or len(raw) >= MAX_BYTES:
        raise ValueError("Invalid request size")

    def unique(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise ValueError("Duplicate key")
            out[key] = value
        return out

    def invalid_constant(_):
        raise ValueError("Invalid JSON number")

    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid_constant)
    if not isinstance(data, dict):
        raise ValueError("Expected object")
    return data


def revision(value: Any) -> int:
    if type(value) is not int or not 1 <= value <= MAX_REVISION:
        raise ValueError("Invalid revision")
    return value


def hash_value(value: Any) -> str:
    if not isinstance(value, str) or not HASH.fullmatch(value):
        raise ValueError("Invalid hash")
    return value


def named(value: Any) -> str:
    if not isinstance(value, str) or not LABEL.fullmatch(value):
        raise ValueError("Invalid name")
    return value


def plan(value: Any, connectors=None, *, normalized=False) -> dict[str, Any]:
    body = exact(value, {"default", "rules"})
    rules = body["rules"]
    if not isinstance(rules, list) or len(rules) > 64:
        raise ValueError("Invalid rules")
    if connectors is None:
        # A local syntax/shape check only. The daemon owns the real inventory.
        names = {named(body["default"])}
        for rule in rules:
            if not isinstance(rule, dict):
                raise ValueError("Invalid rule")
            names.add(named(rule.get("egress")))
        uses = [{"name": n, "kind": "socks"} for n in sorted(names - {"direct", "block"})]
    else:
        uses = [row for row in connectors if row["name"] not in {"direct", "block"}]
    dummy = [{"name": row["name"], "kind": row["kind"], "port": 18000+i}
             for i, row in enumerate(uses)]
    result = normalize({"version": 1, "mode": "standalone", "listen_port": 17890, "egress": dummy, **body})
    safe = {"default": result["default"], "rules": result["rules"]}
    if len(json.dumps(safe,ensure_ascii=False,separators=(",", ":")).encode("utf-8")) > MAX_PLAN:
        raise ValueError("Plan too large")
    if normalized and safe != body:
        raise ValueError("Noncanonical plan receipt")
    return safe


def connector_list(value: Any) -> list[dict[str, str]]:
    if not isinstance(value, list) or not 2 <= len(value) <= 18:
        raise ValueError("Invalid inventory")
    rows = []
    for item in value:
        exact(item, {"name", "kind"})
        name, kind = named(item["name"]), item["kind"]
        if name in {"direct", "block"}:
            if kind != name:
                raise ValueError("Invalid local connector")
        elif kind not in {"socks", "http", "warp"}:
            raise ValueError("Invalid connector type")
        rows.append({"name": name, "kind": kind})
    names = {row["name"] for row in rows}
    if len(names) != len(rows) or not {"direct", "block"} <= names:
        raise ValueError("Invalid inventory")
    return rows


def current_result(value: Any) -> dict[str, Any]:
    obj = exact(value, {"revision", "state_hash", "plan", "connectors"})
    inventory = connector_list(obj["connectors"])
    return {"revision": revision(obj["revision"]), "state_hash": hash_value(obj["state_hash"]),
            "plan": plan(obj["plan"], inventory, normalized=True), "connectors": inventory}


def preview_result(value: Any) -> dict[str, Any]:
    obj = exact(value, {"revision", "state_hash", "candidate_hash", "plan", "diff", "changes"})
    updated = plan(obj["plan"], normalized=True)
    diff = exact(obj["diff"], {"before", "after"})
    before, after = plan(diff["before"], normalized=True), plan(diff["after"], normalized=True)
    if updated != after or type(obj["changes"]) is not bool or obj["changes"] != (before != after):
        raise ValueError("Invalid preview receipt")
    return {"revision": revision(obj["revision"]), "state_hash": hash_value(obj["state_hash"]),
            "candidate_hash": hash_value(obj["candidate_hash"]), "plan": updated,
            "diff": {"before": before, "after": after}, "changes": obj["changes"]}


def unavailable(reason: str) -> dict[str, Any]:
    return {"provided": False, "apply": False, "preview": False, "rollback": False,
            "scope": "qwdtt-owned-tcp", "health_scope": "local_listener", "handoff_verified": False,
            "reason_code": reason}


def cap_result(value: Any) -> dict[str, Any]:
    obj = exact(value, CAP_KEYS)
    if (any(type(obj[k]) is not bool for k in ("provided", "apply", "preview", "rollback", "handoff_verified"))
            or obj["scope"] != "qwdtt-owned-tcp" or obj["health_scope"] != "local_listener"
            or obj["reason_code"] not in REASONS
            or (not obj["provided"] and (obj["preview"] or obj["apply"] or obj["rollback"] or obj["handoff_verified"]))):
        raise ValueError("Invalid capabilities")
    safe = dict(obj)
    # Native P0 is not a verified traffic handoff. Never turn a configuration
    # switch or root-owner readiness into web mutation permission.
    known_preview = obj["reason_code"] in {"ready", "handoff_unverified"}
    safe["preview"] = bool(obj["provided"] and obj["preview"] and known_preview)
    # Contradictory readiness bits never authorize a mutation or claim verified handoff.
    safe["handoff_verified"] = bool(safe["preview"] and obj["apply"] and obj["handoff_verified"] and obj["reason_code"] == "ready")
    safe["apply"] = bool(safe["preview"] and obj["apply"] and safe["handoff_verified"])
    safe["rollback"] = bool(safe["apply"] and obj["rollback"])
    if obj["provided"] and obj["preview"] and not safe["handoff_verified"] and obj["reason_code"] == "ready":
        safe["reason_code"] = "handoff_unverified"
    return safe


def trusted_root_path(path: Path, *, leaf_file=False) -> bool:
    """Require a real absolute root-owned ancestry; no writable group/world or links."""
    if os.name != "posix" or not path.is_absolute():
        return False
    try:
        for index, entry in enumerate((path, *path.parents)):
            info = entry.lstat()
            required = stat.S_ISREG if index == 0 and leaf_file else stat.S_ISDIR
            if info.st_uid != 0 or info.st_mode & 0o022 or not required(info.st_mode):
                return False
        return True
    except OSError:
        return False


def trusted_socket() -> tuple[int, int]:
    if os.name != "posix" or not hasattr(socket, "SO_PEERCRED"):
        raise ControllerBridgeError("controller_platform_unsupported")
    try:
        import grp
        expected_gid = grp.getgrnam("qwdtt-panel").gr_gid
        if not trusted_root_path(SOCKET_PATH.parent):
            raise OSError()
        parent_info = SOCKET_PATH.parent.lstat()
        info = SOCKET_PATH.lstat()
        if (parent_info.st_gid != expected_gid or stat.S_IMODE(parent_info.st_mode) != 0o750 or
                not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0 or info.st_gid != expected_gid or
                stat.S_IMODE(info.st_mode) != 0o660):
            raise OSError()
        return info.st_dev, info.st_ino
    except (OSError, KeyError) as exc:
        raise ControllerBridgeError("controller_unavailable") from None


class ManagedControllerBridge:
    def __init__(self, config: Any, config_path: Path):
        self.reason = "controller_not_configured"
        if config is not None:
            self.reason = "controller_config_invalid"
            if config == {"enabled": True} and type(config.get("enabled")) is bool and trusted_root_path(config_path, leaf_file=True):
                self.reason = None

    @property
    def configured(self) -> bool:
        return self.reason is None

    def hint(self) -> dict[str, Any]:
        return {"configured": self.configured, "reason_code": self.reason or "controller_unavailable"}

    def _exchange(self, op: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.configured:
            raise ControllerBridgeError(self.reason or "controller_unavailable")
        try:
            frame = json.dumps({"version": 1, "operation": op, **payload},
                               ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8") + b"\n"
            if len(frame) > MAX_BYTES:
                raise ValueError()
        except (ValueError, TypeError, RecursionError):
            raise ControllerBridgeError("invalid_request") from None
        timeout = MUTATION_TIMEOUT if op in MUTATIONS else READ_TIMEOUT
        deadline = time.monotonic() + timeout
        sent = False
        try:
            identity = trusted_socket()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(min(2.0, timeout))
                conn.connect(str(SOCKET_PATH))
                pid, uid, _gid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                if uid != 0 or pid <= 0 or trusted_socket() != identity:
                    raise OSError()
                conn.settimeout(min(2.0, max(0.001, deadline-time.monotonic())))
                sent = True
                conn.sendall(frame)
                raw = bytearray()
                while len(raw) <= MAX_BYTES:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise TimeoutError()
                    conn.settimeout(left)
                    chunk = conn.recv(min(8192, MAX_BYTES + 1 - len(raw)))
                    if not chunk:
                        break
                    raw.extend(chunk)
                    if b"\n" in raw:
                        break
                if len(raw) > MAX_BYTES or not raw.endswith(b"\n") or raw.count(b"\n") != 1:
                    raise ValueError()
                response = decode(bytes(raw[:-1]))
                if response.get("ok") is False:
                    exact(response, {"ok", "error"})
                    if not isinstance(response["error"],str) or response["error"] not in REMOTE_ERRORS:
                        raise ValueError()
                    raise ControllerBridgeError(response["error"])
                exact(response, {"ok", "result"})
                if response["ok"] is not True or not isinstance(response["result"], dict):
                    raise ValueError()
                return response["result"]
        except ControllerBridgeError:
            raise
        except (OSError, ValueError, TypeError, UnicodeError, RecursionError, struct.error):
            # A transmitted mutation may have succeeded despite a broken response.
            raise ControllerBridgeError("outcome_unknown" if sent and op in MUTATIONS else "controller_unavailable") from None

    def capabilities(self, op="capabilities") -> dict[str, Any]:
        if not self.configured:
            return unavailable(self.reason or "controller_unavailable")
        try:
            return cap_result(self._exchange(op, {}))
        except ControllerBridgeError as error:
            reason = error.code if error.code in REASONS or error.code in LOCAL_ERRORS else "controller_unavailable"
            return unavailable(reason)
        except (ValueError, TypeError, RecursionError):
            return unavailable("controller_unavailable")

    def dispatch(self, route: str, method: str, payload: dict[str, Any]) -> dict[str, Any]:
        spec = ROUTES.get(route)
        if spec is None:
            raise ControllerBridgeError("managed_route_not_found")
        expected, op = spec
        if method != expected:
            raise ControllerBridgeError("method_not_allowed")
        try:
            if op in {"capabilities", "status", "current", "rollback_preview"}:
                exact(payload, set())
            elif op == "preview":
                exact(payload, {"plan"})
                payload = {"plan": plan(payload["plan"])}
            else:
                exact(payload, {"plan", "revision", "state_hash", "candidate_hash", "approve"})
                if payload["approve"] is not True:
                    raise ControllerBridgeError("approval_required")
                payload = {"plan": plan(payload["plan"]), "revision": revision(payload["revision"]),
                           "state_hash": hash_value(payload["state_hash"]),
                           "candidate_hash": hash_value(payload["candidate_hash"]), "approve": True}
        except (ValueError, TypeError, RecursionError, PlanError):
            raise ControllerBridgeError("invalid_request") from None

        if op in {"capabilities", "status"}:
            return self.capabilities(op)
        cap = self.capabilities()
        if not cap["provided"] or not cap["preview"]:
            raise ControllerBridgeError(cap["reason_code"] if cap["reason_code"] in REMOTE_ERRORS or cap["reason_code"] in LOCAL_ERRORS else "controller_unavailable")
        if op in MUTATIONS and not (cap["handoff_verified"] and cap["apply"] and (op != "rollback" or cap["rollback"])):
            raise ControllerBridgeError("handoff_unverified")
        result = self._exchange(op, payload)
        try:
            if op in {"preview", "rollback_preview"}:
                safe_preview = preview_result(result)
                if op == "preview" and safe_preview["plan"] != payload["plan"]:
                    raise ValueError("Preview does not match submitted normalized plan")
                return safe_preview
            safe = current_result(result)
            if op in MUTATIONS:
                if (safe["plan"] != payload["plan"] or safe["revision"] not in {payload["revision"], payload["revision"] + 1}
                        or (safe["state_hash"] == payload["state_hash"]) != (safe["revision"] == payload["revision"])):
                    raise ValueError("Invalid mutation receipt")
            return safe
        except (ValueError, TypeError, RecursionError, PlanError):
            raise ControllerBridgeError("outcome_unknown" if op in MUTATIONS else "controller_unavailable") from None
