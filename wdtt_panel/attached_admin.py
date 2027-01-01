"""Opt-in client for an existing qWDTT v1.5.1 HTTPS admin API.

No local root helper, subprocess, service management, database access or deployment.
Native GET may expire entries and save its database. Native secrets are kept in
process memory only; never raw-passthrough or persist them.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import math
import os
import re
import ssl
import stat
import time
from itertools import chain
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlencode, urlsplit

from .core import normalize_hashes, normalize_user_label, validate_ports, ValidationError
from .telemetry import TelemetryView, read_telemetry

MAX_RESPONSE = 1024 * 1024
MAX_INPUT = 16 * 1024
PASSWORD_LIMIT = 10
LIMIT_SOURCE = "stock v1.5.1"
HEX64 = re.compile(r"[0-9a-f]{64}")
TOKEN_RE = re.compile(r"[A-Za-z0-9._~+/=-]{16,4096}")
MAX_INT = (1 << 63) - 1
from .managed_setup import normalize as normalize_sidecar, compile_config as compile_sidecar, plan_hash as sidecar_hash, PlanError as SidecarError
ROUTES = {
    "capabilities": "GET", "overview": "GET", "users": "GET", "telemetry": "GET",
    "sidecar/preview": "POST",
    "users/create": "POST", "users/update": "POST",
    "users/deactivate": "POST", "users/activate": "POST",
    "users/delete": "POST", "users/unbind-device": "POST", "users/profile": "POST",
}


class AttachedError(RuntimeError):
    """Fixed, public-safe message. Never wrap raw exceptions or response bodies."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


def invalid(message: str = "Invalid attached-mode request") -> AttachedError:
    return AttachedError(400, "invalid_input", message)


def config_error() -> AttachedError:
    return AttachedError(500, "attached_config_invalid", "Invalid attached-admin configuration")


def bad_response() -> AttachedError:
    return AttachedError(502, "invalid_native_response", "Invalid native admin response; refresh before retrying")


def _int(value: Any, minimum: int, maximum: int, field: str) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise invalid(f"{field} must be an integer between {minimum} and {maximum}")
    return value


def _native_int(value: Any, minimum: int = 0, maximum: int = MAX_INT) -> int | None:
    if type(value) is int and minimum <= value <= maximum:
        return value
    return None


def _required_int(value: Any, minimum: int = 0) -> int:
    parsed = _native_int(value, minimum)
    if parsed is None:
        raise bad_response()
    return parsed


def _text(value: Any, field: str, size: int) -> str:
    if not isinstance(value, str) or len(value) > size or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise invalid(f"Invalid {field}")
    return value


def _fields(payload: Any, allowed: set[str], required: set[str] = frozenset()) -> dict[str, Any]:
    if not isinstance(payload, dict) or set(payload) - allowed or not required <= payload.keys():
        raise invalid()
    return payload


def _opaque(value: Any, name: str = "id") -> str:
    if not isinstance(value, str) or not HEX64.fullmatch(value):
        raise invalid(f"Invalid {name}")
    return value


def _validated_form(payload: dict[str, Any], *, create: bool) -> dict[str, Any]:
    """Validate all inputs before ANY native call (including GET).
    Upstream updates may mutate an earlier field before detecting a later bad field.
    """
    fields = {"label", "vk_hash", "days", "max_devices"}
    if create:
        fields.add("ports")
        _fields(payload, fields)
    else:
        _fields(payload, fields | {"id"}, {"id"})
        _opaque(payload["id"])
    form: dict[str, Any] = {}
    if "label" in payload:
        try:
            form["label"] = normalize_user_label(_text(payload["label"], "label", 64))
        except ValidationError:
            raise invalid("Invalid label") from None
    if "vk_hash" in payload:
        hashes = _text(payload["vk_hash"], "vk_hash", 4096).strip()
        try:
            form["vk_hash"] = normalize_hashes(hashes) if hashes else ""
        except ValidationError:
            raise invalid("Invalid vk_hash") from None
    if "days" in payload:
        form["days"] = _int(payload["days"], 1, 365, "days")
    if "max_devices" in payload:
        # Positive integer, not stock generated-password cap. The adapter bounds
        # input as a guard against accidental enormous device counts.
        form["max_devices"] = _int(payload["max_devices"], 1, 65535, "max_devices")
    if "ports" in payload:
        try:
            form["ports"] = validate_ports(_text(payload["ports"], "ports", 32))
        except ValidationError:
            raise invalid("Invalid ports") from None
    if not create and not form:
        raise invalid("No update fields supplied")
    return form


def _host_port(value: Any, *, https: bool) -> tuple[str, int, str]:
    if not isinstance(value, str) or not value or len(value) > 512 or any(ord(c) <= 32 or ord(c) == 127 for c in value):
        raise config_error()
    try:
        split = urlsplit(value if https else "//" + value)
        if (https and split.scheme != "https") or (not https and split.scheme) or not split.hostname:
            raise config_error()
        if split.username is not None or split.password is not None or split.query or split.fragment:
            raise config_error()
        if split.path not in (("", "/") if https else ("",)):
            raise config_error()
        host = split.hostname
        # Reject malformed authority names, percent escapes and backslashes.
        import ipaddress
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", host) or ".." in host:
                raise config_error() from None
        port = split.port
        if port is None:
            port = 443 if https else 56000
        if not 1 <= port <= 65535:
            raise config_error()
        authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        return host, port, authority
    except (ValueError, UnicodeError):
        raise config_error() from None


def _private_file(value: Any) -> Path:
    if not isinstance(value, str) or not value:
        raise config_error()
    path = Path(value)
    if not path.is_absolute():
        raise config_error()
    return path


class NativeAdminClient:
    """Fixed endpoints and direct TLS, no redirects/proxies/insecure fallback."""

    def __init__(self, config: dict[str, Any]) -> None:
        allowed = {"url", "token_file", "cert_sha256", "ca_file", "timeout", "peer", "raw_port", "direct_port"}
        if not isinstance(config, dict) or set(config) - allowed:
            raise config_error()
        self.host, self.port, _ = _host_port(config.get("url"), https=True)
        self.token_file = _private_file(config.get("token_file"))
        # Never accept a raw token in panel JSON, URL, frontend, command line
        # or request payload. Read a private token file only when needed.
        self.pin = config.get("cert_sha256")
        if self.pin is not None:
            if not isinstance(self.pin, str) or not HEX64.fullmatch(self.pin.lower()):
                raise config_error()
            self.pin = self.pin.lower()
        ca = config.get("ca_file")
        ca_file = _private_file(ca) if ca is not None else None
        raw_timeout = config.get("timeout", 5)
        if type(raw_timeout) not in (int, float) or not math.isfinite(raw_timeout) or not 1 <= raw_timeout <= 20:
            raise config_error()
        self.timeout = float(raw_timeout)
        try:
            if self.pin and ca_file is None:
                # Exact certificate pin is the trust anchor for a self-signed
                # native admin server. Check before *any* HTTP token is sent.
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            else:
                context = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            self.context = context
        except (OSError, ssl.SSLError, ValueError):
            raise config_error() from None

    def _token(self) -> str:
        # FD check prevents FIFO/device reads. POSIX rejects other access and
        # any group write/execute; root:panel-group 0640 may be intentional.
        # Windows ACL privacy remains an operator requirement.
        try:
            flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
            fd = os.open(self.token_file, flags)
            with os.fdopen(fd, "rb") as file:
                info = os.fstat(file.fileno())
                if not stat.S_ISREG(info.st_mode):
                    raise config_error()
                if os.name == "posix" and info.st_mode & 0o037:
                    raise config_error()
                token = file.read(4097).decode("ascii").strip()
            if not TOKEN_RE.fullmatch(token):
                raise config_error()
            return token
        except (OSError, UnicodeError):
            raise config_error() from None

    def request(self, operation: str, form: dict[str, Any] | None = None) -> dict[str, Any]:
        endpoints = {
            "list": ("GET", "/admin/passwords"),
            "create": ("POST", "/admin/passwords"),
            "update": ("POST", "/admin/passwords/update"),
            "deactivate": ("POST", "/admin/passwords/deactivate"),
            "activate": ("POST", "/admin/passwords/activate"),
            "delete": ("POST", "/admin/passwords/delete"),
            "unbind-device": ("POST", "/admin/passwords/unbind-device"),
        }
        if operation not in endpoints:
            raise invalid("Unsupported native operation")
        method, path = endpoints[operation]
        token = self._token()
        connection = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self.context)
        sent = False
        try:
            started = time.monotonic()
            connection.connect()
            if self.pin:
                peer = connection.sock.getpeercert(binary_form=True) if connection.sock else None
                if not peer or not hmac.compare_digest(hashlib.sha256(peer).hexdigest(), self.pin):
                    raise AttachedError(502, "native_tls_pin_mismatch", "Native TLS certificate pin mismatch")
            headers = {"Authorization": "Bearer " + token, "Accept": "application/json", "Cache-Control": "no-store"}
            body = None
            if method == "POST":
                body = urlencode(form or {}).encode("ascii")
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            # Do not retry POST: a timeout after transmission is ambiguous.
            sent = True
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            status = response.status
            if status != 200:
                safe = {
                    400: (400, "native_rejected", "Native admin rejected the request; refresh before retrying"),
                    401: (502, "native_auth_failed", "Native admin authentication failed"),
                    403: (502, "native_auth_failed", "Native admin authorization failed"),
                    404: (404, "native_not_found", "Native user or operation was not found"),
                    409: (409, "native_conflict", "Native admin conflict or generated-password limit reached"),
                    429: (503, "native_rate_limited", "Native admin rate limited the request"),
                }.get(status, (502, "native_http_error", "Native admin request failed; refresh before retrying"))
                raise AttachedError(*safe)
            if response.length is not None and response.length > MAX_RESPONSE:
                raise bad_response()
            raw = bytearray()
            while True:
                left = MAX_RESPONSE + 1 - len(raw)
                if left <= 0 or time.monotonic() - started > self.timeout:
                    raise bad_response()
                chunk = response.read1(min(left, 65536))
                if not chunk:
                    break
                raw.extend(chunk)
                if len(raw) > MAX_RESPONSE:
                    raise bad_response()
            try:
                def unique_object(pairs):
                    result = {}
                    for key, value in pairs:
                        if key in result: raise ValueError("Duplicate response key")
                        result[key] = value
                    return result
                result = json.loads(raw, object_pairs_hook=unique_object)
                # The native API should never return its admin token. Fail closed
                # if a malformed upstream echoes it in a field.
                if not isinstance(result, dict) or token in json.dumps(result, ensure_ascii=False):
                    raise bad_response()
            except (ValueError, UnicodeError, RecursionError):
                raise bad_response() from None
            return result
        except ssl.SSLCertVerificationError:
            raise AttachedError(502, "native_tls_failed", "Native TLS certificate verification failed") from None
        except (ssl.SSLError, OSError, http.client.HTTPException, ValueError):
            if sent and method == "POST":
                raise AttachedError(502, "native_outcome_unknown", "Native operation outcome unknown; refresh before retrying") from None
            raise AttachedError(502, "native_unavailable", "Native admin API unavailable") from None
        finally:
            connection.close()


class AttachedAdmin:
    def __init__(self, config: dict[str, Any], session_secret: str,
                 telemetry_config: dict[str, Any] | None = None) -> None:
        self.native = NativeAdminClient(config)
        # Separate operator-owned configuration. No request parameter or
        # native qWDTT response may set the telemetry source.
        self.telemetry_config = telemetry_config if isinstance(telemetry_config, dict) and telemetry_config.get("enabled") is True else None
        _, dtls_port, self.peer = _host_port(config.get("peer"), https=False)
        self.external_ports: dict[str, int | None] = {}
        for field in ("raw_port", "direct_port"):
            value = config.get(field)
            if value is not None and _native_int(value, 1, 65535) is None:
                raise config_error()
            self.external_ports[field] = value
        exported = [dtls_port] + [v for v in self.external_ports.values() if v is not None]
        if len(set(exported)) != len(exported):
            raise config_error()
        if not isinstance(session_secret, str) or not session_secret:
            raise config_error()
        self._id_key = session_secret.encode("utf-8")

    @property
    def telemetry_enabled(self) -> bool:
        return self.telemetry_config is not None

    def telemetry_view(self) -> TelemetryView:
        # Never pass HTTP payloads here. Missing/invalid/stale local
        # observations are returned as unknown by the adapter.
        return read_telemetry(self.telemetry_config)

    @staticmethod
    def _confirmed_host(view: TelemetryView | None) -> bool:
        # The historical host field must not mislabel a container/agent
        # environment as the physical server.
        return bool(view and view["snapshot_state"] == "fresh" and
                    view["host"]["scope"] == "host" and view["host"]["state"] in ("known", "partial"))

    def capabilities(self, *, telemetry: TelemetryView | None = None) -> dict[str, Any]:
        # Public info calls without telemetry: do not read or disclose an
        # optional private snapshot before panel authentication.
        result = {
            "mode": "attached",
            "capabilities": {
                "users": {"list": True, "create": True, "update": True, "activate": True,
                          "deactivate": True, "delete": True, "unbind_device": True, "export_profile": True},
                "metrics": {"host": False, "route_health": False, "relay_health": False,
                            "traffic_counters": True, "quotas": False, "speed": False},
                "system_actions": False,
                "routing": {"preview": True, "apply": False, "geo_update": False, "warp_setup": False,
                            "managed_sidecar_provisioned": False},
            },
            "metrics_available": False,
            "generated_password_limit": PASSWORD_LIMIT,
            "limit_source": LIMIT_SOURCE,
            "native_get_may_cleanup_expired": True,
        }
        if telemetry is not None:
            available = self._confirmed_host(telemetry)
            result["capabilities"]["metrics"]["host"] = available
            result["metrics_available"] = available
            result["telemetry"] = {
                "enabled": True, "schema_version": telemetry["schema_version"],
                "snapshot_state": telemetry["snapshot_state"],
                "generated_at": telemetry["generated_at"], "evaluated_at": telemetry["evaluated_at"],
                "valid_until": telemetry["valid_until"], "capabilities": telemetry["capabilities"],
            }
            # Do NOT infer native tunnel/relay health from local connector
            # or egress observations. Those live only in the new contract.
        return result

    def _user_id(self, password: str) -> str:
        return hmac.new(self._id_key, b"wdtt-attached-user-v1\0" + password.encode(), hashlib.sha256).hexdigest()

    def _device_id(self, password: str, device_id: str) -> str:
        return hmac.new(self._id_key, b"wdtt-attached-device-v1\0" + password.encode() + b"\0" + device_id.encode(),
                        hashlib.sha256).hexdigest()

    @staticmethod
    def _secret(value: Any) -> str:
        if (not isinstance(value, str) or not 1 <= len(value) <= 256
                or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value)):
            raise bad_response()
        return value

    @staticmethod
    def _device_ids(entry: dict[str, Any]) -> list[str]:
        # Stock qWDTT v1.5.1 serializes its nil []string as an explicit null
        # (create/unbind-all). Absent is unknown, never a successful empty set.
        if "device_ids" not in entry:
            raise bad_response()
        values = entry["device_ids"]
        if values is None:
            bound_count = entry.get("device_count")
            if (_native_int(entry.get("active_devices")) != 0 or entry.get("device_id") not in (None, "")
                    or (bound_count is not None and _native_int(bound_count) != 0)):
                raise bad_response()
            return []
        # Duplicate raw IDs are malformed, not something to normalize away.
        if not isinstance(values, list) or not all(isinstance(v, str) and 1 <= len(v) <= 4096 for v in values):
            raise bad_response()
        if len(set(values)) != len(values):
            raise bad_response()
        return values

    @staticmethod
    def _safe_label(value: Any, secrets: Iterable[str]) -> str:
        label = value if isinstance(value, str) else ""
        for secret in secrets:
            if secret:
                label = label.replace(secret, "[redacted]")
        label = "".join(c for c in label if ord(c) >= 32 and ord(c) != 127).strip()
        return label[:64] or "WDTT"

    @staticmethod
    def _record_secrets(record: dict[str, Any], ids: list[str]) -> Iterable[str]:
        for field in ("password", "diag_key", "vk_hash"):
            value = record.get(field)
            if isinstance(value, str) and value:
                yield value
        yield from ids

    def _snapshot_secrets(self, records: list[dict[str, Any]]) -> tuple[str, ...]:
        return tuple(chain.from_iterable(self._record_secrets(record, self._device_ids(record)) for record in records))

    def _view(self, entry: dict[str, Any], others: list[dict[str, Any]] | None = None, *,
              shared_secrets: tuple[str, ...] | None = None) -> dict[str, Any]:
        if not isinstance(entry, dict):
            raise bad_response()
        password = self._secret(entry.get("password"))
        ids = self._device_ids(entry)
        # Legacy per-password port tuple can contain internal/unpublished ports.
        # It is metadata only; never expose or reuse it as a client mapping.
        legacy_ports_present = bool(entry.get("ports")) if isinstance(entry.get("ports"), str) else False
        if type(entry.get("is_deactivated")) is not bool:
            raise bad_response()
        if shared_secrets is None:
            shared_secrets = self._snapshot_secrets(others or [])
        # Retain exact old replacement order (entry first, then native list order).
        secrets = chain(self._record_secrets(entry, ids), shared_secrets)
        return {
            "id": self._user_id(password),
            "label": self._safe_label(entry.get("label"), secrets),
            "vk_hash": None,
            "vk_hash_present": bool(entry.get("vk_hash")) if isinstance(entry.get("vk_hash"), str) else False,
            "ports": None,
            "legacy_ports_present": legacy_ports_present,
            "max_devices": _required_int(entry.get("max_devices"), 1),
            "device_ids": [self._device_id(password, device) for device in ids],
            "expires_at": _required_int(entry.get("expires_at")),
            "is_deactivated": entry["is_deactivated"],
            "down_bytes": _native_int(entry.get("down_bytes")),
            "up_bytes": _native_int(entry.get("up_bytes")),
            "active_devices": _native_int(entry.get("active_devices")),
            # Native ports describe listeners, not public forwarding. Export only
            # an operator-configured external mapping for a native supported mode.
            "raw_port": self.external_ports["raw_port"] if _native_int(entry.get("raw_port"), 1, 65535) else None,
            "direct_port": self.external_ports["direct_port"] if _native_int(entry.get("direct_port"), 1, 65535) else None,
            "native_raw_supported": _native_int(entry.get("raw_port"), 1, 65535) is not None,
            "native_direct_supported": _native_int(entry.get("direct_port"), 1, 65535) is not None,

        }

    def _records(self) -> list[dict[str, Any]]:
        # Native GET may clean expired entries and save DB; there is no raw
        # passthrough, persistent cache or panel-side traffic accumulation.
        entries = self.native.request("list").get("passwords")
        if not isinstance(entries, list) or len(entries) > 1024 or not all(isinstance(r, dict) for r in entries):
            raise bad_response()
        passwords = [self._secret(r.get("password")) for r in entries]
        if len(set(passwords)) != len(passwords):
            raise bad_response()
        for entry in entries:
            self._device_ids(entry)
        return entries

    def list_users(self) -> dict[str, Any]:
        records = self._records()
        shared_secrets = self._snapshot_secrets(records)
        views = [self._view(entry, shared_secrets=shared_secrets) for entry in records]
        views.sort(key=lambda row: (row["label"].casefold(), row["id"]))
        return {"mode": "attached", "users": views, "password_limit": PASSWORD_LIMIT, "limit_source": LIMIT_SOURCE}

    def overview(self) -> dict[str, Any]:
        telemetry = self.telemetry_view() if self.telemetry_enabled else None
        cap = self.capabilities(telemetry=telemetry)
        result = {**cap, "deployment": {k: cap[k] for k in ("mode", "capabilities", "metrics_available")},
                  "admin_api_reachable": False, "users": None, "devices": None, "active_devices": None,
                  "stats": None, "host_metrics": None, "tunnel_health": None, "quota": None}
        if telemetry is not None:
            result["deployment"]["telemetry"] = cap["telemetry"]
            result["telemetry"] = telemetry
            if self._confirmed_host(telemetry):
                result["host_metrics"] = telemetry["host"]
        try:
            users = self.list_users()["users"]
        except AttachedError as exc:
            result["admin_api_error_code"] = exc.code
            return result
        active = [row["active_devices"] for row in users]
        result.update(admin_api_reachable=True, users=len(users),
                      devices=sum(len(row["device_ids"]) for row in users),
                      active_devices=sum(active) if all(v is not None for v in active) else None)
        return result

    def _find(self, opaque_id: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        records = self._records()
        for row in records:
            if hmac.compare_digest(self._user_id(self._secret(row.get("password"))), opaque_id):
                return row, records
        raise AttachedError(404, "user_not_found", "Attached user not found")

    def _profile(self, entry: dict[str, Any], records: list[dict[str, Any]]) -> dict[str, Any]:
        row = self._view(entry, records)
        password = self._secret(entry.get("password"))
        hashes = entry.get("vk_hash")
        if not isinstance(hashes, str):
            hashes = ""
        if len(hashes) > 4096 or any(ord(c) < 32 or ord(c) == 127 for c in hashes):
            raise bad_response()
        if any(isinstance(record.get("diag_key"), str) and record["diag_key"] and record["diag_key"] in hashes
               for record in records):
            raise bad_response()
        form: dict[str, Any] = {"name": row["label"], "peer": self.peer, "hashes": hashes,
                               "workers": 9, "port": 9000, "pass": password}
        if row["raw_port"]:
            form["raw"] = row["raw_port"]
        if row["direct_port"]:
            form["direct"] = row["direct_port"]
        # The optional native diag_key is shared across users. NEVER export it.
        return {"id": row["id"], "name": row["label"], "qwdtt_url": "qwdtt://config?" + urlencode(form),
                "peer": self.peer, "rawPort": row["raw_port"], "directPort": row["direct_port"],
                "workersPerHash": 9, "listenPort": 9000, "expires_at": row["expires_at"]}

    def dispatch(self, route: str, method: str, payload: dict[str, Any]) -> dict[str, Any]:
        expected = ROUTES.get(route)
        if expected is None:
            raise AttachedError(404, "attached_route_not_found", "Attached API endpoint not found")
        if expected != method:
            raise AttachedError(405, "method_not_allowed", f"Use {expected}")
        if route == "capabilities":
            return self.capabilities(telemetry=self.telemetry_view() if self.telemetry_enabled else None)
        if route == "telemetry":
            return self.telemetry_view()
        if route == "sidecar/preview":
            try:
                plan = normalize_sidecar(payload)
                return {"normalized": plan, "config": compile_sidecar(plan), "hash": sidecar_hash(plan),
                        "mutates_host": False, "apply_available": False,
                        "note": "Owner-provisioned dedicated controller and validated local egress/GeoFiles required"}
            except (SidecarError, ValueError, RecursionError, TypeError) as exc:
                raise AttachedError(400, "invalid_sidecar_plan", "Invalid isolated routing plan") from exc
        if route == "overview":
            return self.overview()
        if route == "users":
            return self.list_users()
        action = route.removeprefix("users/")
        if action == "create":
            form = _validated_form(payload, create=True)
            return self._view(self.native.request("create", form))
        if action == "update":
            form = _validated_form(payload, create=False)
        elif action == "unbind-device":
            _fields(payload, {"id", "device_id"}, {"id", "device_id"})
            _opaque(payload["device_id"], "device_id")
            form = {}
        else:
            _fields(payload, {"id"}, {"id"})
            form = {}
        uid = _opaque(payload["id"])
        entry, records = self._find(uid)
        password = self._secret(entry.get("password"))
        if action == "profile":
            return self._profile(entry, records)
        form["password"] = password
        if action == "unbind-device":
            target = next((device for device in self._device_ids(entry)
                           if hmac.compare_digest(self._device_id(password, device), payload["device_id"])), None)
            if target is None:
                raise AttachedError(404, "device_not_found", "Attached device not found")
            form["device_id"] = target
            expected_devices = set(self._device_ids(entry)) - {target}
        response = self.native.request(action, form)
        if action == "delete":
            if response.get("success") is not True:
                raise bad_response()
            return {"id": uid, "deleted": True}
        if action == "unbind-device":
            # Never repeat the write. A receipt without authoritative IDs may
            # be verified with one read-only list; any discrepancy is unknown.
            try:
                if response.get("password") is not None and not hmac.compare_digest(self._secret(response["password"]), password):
                    raise bad_response()
                if "device_ids" not in response:
                    response, records = self._find(uid)
                if (not hmac.compare_digest(self._secret(response.get("password")), password)
                        or set(self._device_ids(response)) != expected_devices):
                    raise bad_response()
                return self._view(response, records)
            except AttachedError:
                raise AttachedError(502, "native_outcome_unknown", "Native device unbind not confirmed; refresh before retrying") from None
        if not hmac.compare_digest(self._secret(response.get("password")), password):
            raise bad_response()
        return self._view(response, records)
