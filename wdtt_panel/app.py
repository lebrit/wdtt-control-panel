from __future__ import annotations

import hashlib
import hmac
import json
import mimetypes
import os
import secrets
import socket
import sqlite3
import subprocess
import threading
import time
from contextlib import closing
from datetime import datetime, timezone
from http import cookies
from pathlib import Path
from socketserver import ThreadingMixIn
from typing import Any, Iterable
from urllib.parse import parse_qs, quote
from wsgiref.simple_server import WSGIServer, make_server

from .attached_admin import AttachedAdmin, AttachedError, MAX_INPUT as ATTACHED_MAX_INPUT, ROUTES as ATTACHED_ROUTES
from .core import ValidationError, normalize_hash, normalize_user_label, traffic_quota
from .managed_setup import MAX_INPUT as MANAGED_MAX_INPUT, PlanError as ManagedPlanError, preview_plan
from .managed_bridge import ManagedControllerBridge, ControllerBridgeError, MAX_BYTES as CONTROLLER_MAX_INPUT, decode as decode_controller_json
from .security import create_session, read_session, verify_csrf, verify_password


PACKAGE_DIR = Path(__file__).resolve().parent
CONFIG_FILE = Path(os.environ.get("WDTT_PANEL_CONFIG", "/etc/wdtt-panel/config.json"))
STATE_DB = Path(os.environ.get("WDTT_PANEL_STATE", "/var/lib/wdtt-panel/panel.db"))
ADMIN_COMMAND = os.environ.get("WDTT_PANEL_ADMIN", "").split()
ADMIN_SOCKET = os.environ.get("WDTT_PANEL_ADMIN_SOCKET", "/run/wdtt-panel-admin.sock")
MAX_BODY = 180 * 1024 * 1024


class ThreadingServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


class RateLimiter:
    WINDOW_SECS = 900
    MAX_FAILURES = 8
    MAX_KEYS = 4096
    SWEEP_SECS = 60

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.failures: dict[bytes, list[float]] = {}
        self.next_sweep = 0.0

    @staticmethod
    def _key(key: str) -> bytes:
        # Forwarded address strings must not be retained at arbitrary sizes.
        return hashlib.sha256(key.encode("utf-8", "surrogatepass")).digest()

    def _recent(self, key: bytes, now: float) -> list[float]:
        recent = [stamp for stamp in self.failures.get(key, ()) if stamp > now - self.WINDOW_SECS]
        if recent:
            self.failures[key] = recent
        else:
            self.failures.pop(key, None)
        return recent

    def _sweep(self, now: float) -> None:
        if now >= self.next_sweep:
            for key in list(self.failures):
                self._recent(key, now)
            self.next_sweep = now + self.SWEEP_SECS

    def allowed(self, key: str) -> bool:
        digest = self._key(key)
        with self.lock:
            now = time.monotonic()
            self._sweep(now)
            recent = self._recent(digest, now)
            # Never evict active failures to admit a new key: saturation fails closed.
            return len(recent) < self.MAX_FAILURES and (bool(recent) or len(self.failures) < self.MAX_KEYS)

    def fail(self, key: str) -> None:
        digest = self._key(key)
        with self.lock:
            now = time.monotonic()
            self._sweep(now)
            recent = self._recent(digest, now)
            if recent or len(self.failures) < self.MAX_KEYS:
                self.failures[digest] = (recent + [now])[-self.MAX_FAILURES:]

    def clear(self, key: str) -> None:
        with self.lock:
            self.failures.pop(self._key(key), None)


class Panel:
    def __init__(self) -> None:
        self.config = self.load_config()
        self.audit_retention_rows = None
        if "audit_retention" in self.config:
            retention = self.config["audit_retention"]
            if (not isinstance(retention, dict) or set(retention) != {"mode", "max_rows"}
                    or retention["mode"] != "keep_latest" or type(retention["max_rows"]) is not int
                    or not 200 <= retention["max_rows"] <= 100_000):
                raise RuntimeError("Invalid audit_retention: explicit keep_latest mode and max_rows 200..100000 required")
            self.audit_retention_rows = retention["max_rows"]
        self.mode = self.config.get("mode", "legacy")
        if self.mode not in ("legacy", "attached"):
            raise RuntimeError("Unknown panel deployment mode")
        if self.mode != "attached":
            for section in ("attached_admin", "managed_controller"):
                if section in self.config:
                    raise RuntimeError(f"{section} requires explicit attached deployment mode")
        self.attached = (
            AttachedAdmin(self.config.get("attached_admin"), self.config["session_secret"],
                          telemetry_config=self.config.get("telemetry"))
            if self.mode == "attached" else None
        )
        # Separate from both the stock native API and the legacy root helper.
        self.managed_controller = ManagedControllerBridge(self.config.get("managed_controller"), CONFIG_FILE) if self.attached is not None else None
        self.base = "/" + str(self.config["base_path"]).strip("/") + "/"
        self.rate_limiter = RateLimiter()
        self.init_state()

    @staticmethod
    def load_config() -> dict[str, Any]:
        def unique_object(pairs):
            data = {}
            for key, value in pairs:
                if key in data:
                    raise RuntimeError("Duplicate key in panel configuration")
                data[key] = value
            return data

        data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
        if not isinstance(data, dict):
            raise RuntimeError("Panel configuration must be a JSON object")
        required = {"username", "password_hash", "session_secret", "base_path", "public_host"}
        missing = required - data.keys()
        if missing:
            raise RuntimeError(f"В конфигурации панели отсутствует: {', '.join(sorted(missing))}")
        return data

    def init_state(self) -> None:
        STATE_DB.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(STATE_DB)) as db:
            db.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS audit (
                    id INTEGER PRIMARY KEY,
                    created_at INTEGER NOT NULL,
                    username TEXT NOT NULL,
                    remote_addr TEXT NOT NULL,
                    action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    detail TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS metrics (
                    captured_at INTEGER PRIMARY KEY,
                    active INTEGER NOT NULL,
                    total INTEGER NOT NULL,
                    up_gb REAL NOT NULL,
                    down_gb REAL NOT NULL,
                    users INTEGER NOT NULL,
                    devices INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS vk_hash_library (
                    value TEXT PRIMARY KEY,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS user_traffic_state (
                    user_key TEXT PRIMARY KEY,
                    password TEXT NOT NULL,
                    role TEXT NOT NULL,
                    down_bytes INTEGER NOT NULL DEFAULT 0,
                    up_bytes INTEGER NOT NULL DEFAULT 0,
                    total_down_bytes INTEGER NOT NULL DEFAULT 0,
                    total_up_bytes INTEGER NOT NULL DEFAULT 0,
                    today_key TEXT NOT NULL DEFAULT '',
                    today_down_bytes INTEGER NOT NULL DEFAULT 0,
                    today_up_bytes INTEGER NOT NULL DEFAULT 0,
                    last_seen_at INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL
                );
                """
            )
            db.commit()

    def audit(self, environ: dict[str, Any], action: str, status: str, detail: str = "") -> None:
        remote = self.remote_addr(environ)
        if self.attached is not None:
            # Do not persist arbitrary (potentially secret-bearing) forwarded
            # header text in the attached-mode audit log.
            import ipaddress
            try:
                remote = str(ipaddress.ip_address(remote))
            except ValueError:
                remote = "unknown"
        username = str(environ.get("wdtt.user") or self.config["username"])
        with closing(sqlite3.connect(STATE_DB)) as db:
            db.execute(
                "INSERT INTO audit(created_at, username, remote_addr, action, status, detail) VALUES(?,?,?,?,?,?)",
                (int(time.time()), username, remote, action, status, detail[:1000]),
            )
            if self.audit_retention_rows is not None:
                # Explicit owner opt-in only: trim oldest audit rows in the same
                # transaction, never at startup or in another table.
                db.execute("DELETE FROM audit WHERE id < (SELECT id FROM audit ORDER BY id DESC LIMIT 1 OFFSET ?)",
                           (self.audit_retention_rows - 1,))
            db.commit()

    @staticmethod
    def remote_addr(environ: dict[str, Any]) -> str:
        forwarded = str(environ.get("HTTP_X_FORWARDED_FOR") or "").split(",", 1)[0].strip()
        return forwarded or str(environ.get("REMOTE_ADDR") or "unknown")

    def __call__(self, environ: dict[str, Any], start_response: Any) -> Iterable[bytes]:
        path = str(environ.get("PATH_INFO") or "/")
        if path.startswith("/client/"):
            if self.attached is not None:
                # Legacy public subscription routes disclose credentials and use
                # the local root helper. They do not exist in attached mode.
                return self.response(start_response, "404 Not Found", b"Not found", "text/plain")
            return self.client_route(environ, start_response, path[8:])
        if path == self.base.rstrip("/"):
            return self.redirect(start_response, self.base)
        if not path.startswith(self.base):
            return self.response(start_response, "404 Not Found", b"Not found", "text/plain")

        relative = path[len(self.base) :]
        if relative.startswith("static/"):
            return self.static(start_response, relative[7:])

        if relative == "api/v1/info" and environ["REQUEST_METHOD"] == "GET":
            return self.json_response(start_response, 200, {"ok": True, "result": self.api_v1_info_payload()})
        if relative == "api/v1/auth/login" and environ["REQUEST_METHOD"] == "POST":
            return self.api_v1_login(environ, start_response)
        if relative.startswith("api/v1/"):
            session = self.bearer_session(environ)
            if session is None:
                return self.json_response(start_response, 401, {"ok": False, "error": "Требуется bearer-токен"})
            environ["wdtt.user"] = session.get("u")
            return self.api_v1(environ, start_response, relative[7:], session)

        session = self.session(environ)
        if relative == "login" and environ["REQUEST_METHOD"] == "POST":
            return self.login(environ, start_response)
        if session is None:
            if relative.startswith("api/attached/managed/"):
                return self.json_response(start_response, 401, {"ok": False, "code": "unauthorized"})
            return self.login_page(start_response)
        environ["wdtt.user"] = session.get("u")

        if relative == "logout" and environ["REQUEST_METHOD"] == "POST":
            if not self.valid_csrf(environ, session):
                return self.json_response(start_response, 403, {"error": "CSRF-проверка не пройдена"})
            self.audit(environ, "logout", "ok")
            return self.redirect(start_response, self.base, clear_cookie=True)
        if relative == "" and environ["REQUEST_METHOD"] == "GET":
            return self.index_page(start_response, session)
        if relative.startswith("api/"):
            return self.api(environ, start_response, relative[4:], session)
        return self.response(start_response, "404 Not Found", b"Not found", "text/plain")

    def session(self, environ: dict[str, Any]) -> dict[str, Any] | None:
        jar = cookies.SimpleCookie(environ.get("HTTP_COOKIE", ""))
        item = jar.get("wdtt_session")
        if item is None:
            return None
        return read_session(item.value, str(self.config["session_secret"]))

    def bearer_session(self, environ: dict[str, Any]) -> dict[str, Any] | None:
        header = str(environ.get("HTTP_AUTHORIZATION") or "").strip()
        if not header.lower().startswith("bearer "):
            return None
        token = header[7:].strip()
        if not token:
            return None
        return read_session(token, str(self.config["session_secret"]))

    def login(self, environ: dict[str, Any], start_response: Any) -> Iterable[bytes]:
        remote = self.remote_addr(environ)
        if not self.rate_limiter.allowed(remote):
            self.audit(environ, "login", "blocked", "rate-limit")
            return self.login_page(start_response, "Слишком много попыток. Повторите позже.", 429)
        form = parse_qs(self.read_body(environ).decode("utf-8", "replace"))
        username = form.get("username", [""])[0]
        password = form.get("password", [""])[0]
        expected_user = str(self.config["username"])
        user_ok = hmac.compare_digest(username, expected_user)
        password_ok = verify_password(password, str(self.config["password_hash"]))
        if not (user_ok and password_ok):
            self.rate_limiter.fail(remote)
            self.audit(environ, "login", "failed")
            return self.login_page(start_response, "Неверный логин или пароль", 401)
        self.rate_limiter.clear(remote)
        token, _ = create_session(expected_user, str(self.config["session_secret"]))
        self.audit(environ, "login", "ok")
        secure = (
            f"wdtt_session={token}; Path={self.base}; HttpOnly; Secure; "
            "SameSite=Strict; Max-Age=43200"
        )
        return self.redirect(start_response, self.base, set_cookie=secure)

    def api_v1_info_payload(self) -> dict[str, Any]:
        result = {
            "name": "WDTT Control Panel",
            "api_version": 1,
            "panel_version": str(self.config.get("version") or "0.0.0"),
            "base_path": self.base,
            "public_host": str(self.config.get("public_host") or ""),
            "https_port": int(self.config.get("https_port") or 443),
            "auth": {"type": "password", "username_optional": True},
            "capabilities": [
                "overview",
                "users",
                "users.create",
                "users.update",
                "users.delete",
                "users.unbind",
                "users.reset_traffic",
                "users.bulk_action",
                "service",
                "logs",
                "cleanup",
                "backups",
                "panel.version",
                "telegram",
                "telegram.save",
                "telegram.test",
                "vk_hashes",
                "vk_hashes.import",
                "vk_hashes.export",
            ],
        }
        if self.attached is not None:
            result["mode"] = "attached"
            result["deployment"] = self.attached.capabilities()
            result["capabilities"] = [
                "overview", "attached.capabilities", "attached.overview", "attached.users",
                "attached.users.create", "attached.users.update", "attached.users.activate",
                "attached.users.deactivate", "attached.users.delete", "attached.users.unbind-device",
                "attached.users.profile",
            ]
            if self.attached.telemetry_enabled:
                # Endpoint availability only: no private data/public labels.
                result["capabilities"].append("attached.telemetry")
        return result

    def api_v1_login(self, environ: dict[str, Any], start_response: Any) -> Iterable[bytes]:
        remote = self.remote_addr(environ)
        if not self.rate_limiter.allowed(remote):
            self.audit(environ, "api.v1.login", "blocked", "rate-limit")
            return self.json_response(start_response, 429, {"ok": False, "error": "Слишком много попыток. Повторите позже."})
        payload = self.read_json(environ)
        username = str(payload.get("username") or "").strip()
        password = str(payload.get("password") or "")
        expected_user = str(self.config["username"])
        user_ok = not username or hmac.compare_digest(username, expected_user)
        password_ok = verify_password(password, str(self.config["password_hash"]))
        if not (user_ok and password_ok):
            self.rate_limiter.fail(remote)
            self.audit(environ, "api.v1.login", "failed")
            return self.json_response(start_response, 401, {"ok": False, "error": "Неверный пароль"})
        self.rate_limiter.clear(remote)
        token, _ = create_session(expected_user, str(self.config["session_secret"]))
        environ["wdtt.user"] = expected_user
        self.audit(environ, "api.v1.login", "ok")
        return self.json_response(
            start_response,
            200,
            {
                "ok": True,
                "result": {
                    "token": token,
                    "token_type": "Bearer",
                    "expires_in": 43200,
                    "username": expected_user,
                    "server": self.api_v1_info_payload(),
                },
            },
        )

    def valid_csrf(self, environ: dict[str, Any], session: dict[str, Any]) -> bool:
        value = str(environ.get("HTTP_X_CSRF_TOKEN") or "")
        return verify_csrf(value, session, str(self.config["session_secret"]))

    def api(
        self,
        environ: dict[str, Any],
        start_response: Any,
        route: str,
        session: dict[str, Any],
        require_csrf: bool = True,
    ) -> Iterable[bytes]:
        method = environ["REQUEST_METHOD"]
        if method not in {"GET", "POST"}:
            return self.json_response(start_response, 405, {"error": "Метод не поддерживается"})
        if method == "POST" and require_csrf and not self.valid_csrf(environ, session):
            return self.json_response(start_response, 403, {"error": "CSRF-проверка не пройдена"})
        # Gate before any legacy route, parsing, helper invocation or metrics
        # persistence. api_v1 delegates here after its existing bearer auth.
        if self.attached is not None:
            if route.startswith("attached/managed/"):
                return self.managed_controller_api(environ, start_response, route[len("attached/managed/"):], method)
            return self.attached_api(environ, start_response, route, method)
        if route == "attached" or route.startswith("attached/"):
            return self.json_response(start_response, 409, {
                "ok": False, "code": "not_attached", "error": "Panel is not in attached mode",
            })
        if route == "xray/route-plan":
            # Pure planning only: no helper, filesystem, network or host actions.
            if method != "POST":
                return self.json_response(start_response, 405, {"ok": False, "error": "Use POST"})
            try:
                length = int(environ.get("CONTENT_LENGTH") or "0")
                if not 0 < length <= MANAGED_MAX_INPUT:
                    raise ManagedPlanError("JSON plan is empty or too large")
                raw = environ["wsgi.input"].read(length)
                if len(raw) != length:
                    raise ManagedPlanError("Incomplete JSON body")
                result = preview_plan(raw)
            except (ManagedPlanError, ValueError, RecursionError):
                return self.json_response(start_response, 400, {"ok": False, "error": "Invalid standalone route plan"})
            return self.json_response(start_response, 200, {"ok": True, "result": result})
        payload = self.read_json(environ) if method == "POST" else {}
        if route == "vk-hashes":
            if method == "GET":
                return self.json_response(start_response, 200, {"ok": True, "result": self.list_vk_hashes()})
            try:
                result = self.add_vk_hashes(payload)
            except ValidationError as exc:
                self.audit(environ, "vk-hashes.add", "error", str(exc))
                return self.json_response(start_response, 400, {"ok": False, "error": str(exc)})
            self.audit(environ, "vk-hashes.add", "ok")
            return self.json_response(start_response, 200, {"ok": True, "result": result})
        if route == "vk-hashes/delete":
            if method != "POST":
                return self.json_response(start_response, 405, {"error": "Требуется POST"})
            try:
                result = self.delete_vk_hash(payload)
            except ValidationError as exc:
                self.audit(environ, "vk-hashes.delete", "error", str(exc))
                return self.json_response(start_response, 400, {"ok": False, "error": str(exc)})
            self.audit(environ, "vk-hashes.delete", "ok")
            return self.json_response(start_response, 200, {"ok": True, "result": result})
        if route == "vk-hashes/export":
            if method != "GET":
                return self.json_response(start_response, 405, {"error": "Требуется GET"})
            self.audit(environ, "vk-hashes.export", "ok")
            return self.json_response(start_response, 200, {"ok": True, "result": self.export_vk_hashes()})
        if route == "vk-hashes/import":
            if method != "POST":
                return self.json_response(start_response, 405, {"error": "Требуется POST"})
            try:
                result = self.import_vk_hashes(payload)
            except ValidationError as exc:
                self.audit(environ, "vk-hashes.import", "error", str(exc))
                return self.json_response(start_response, 400, {"ok": False, "error": str(exc)})
            self.audit(environ, "vk-hashes.import", "ok")
            return self.json_response(start_response, 200, {"ok": True, "result": result})
        if route == "users/create-auto":
            if method != "POST":
                return self.json_response(start_response, 405, {"error": "Требуется POST"})
            try:
                result = self.create_auto_user(payload)
            except ValidationError as exc:
                self.audit(environ, "users.create_auto", "error", str(exc))
                return self.json_response(start_response, 400, {"ok": False, "error": str(exc)})
            self.audit(environ, "users.create_auto", "ok" if result.get("ok") else "error", str(result.get("error") or ""))
            return self.json_response(start_response, 200 if result.get("ok") else 400, result)
        if route == "qwdtt/subscription":
            if method != "GET":
                return self.json_response(start_response, 405, {"error": "Требуется GET"})
            return self.json_response(start_response, 200, {"ok": True, "result": self.qwdtt_subscription()})
        mapping = {
            "overview": "overview",
            "users": "users.list",
            "users/create": "users.create",
            "users/create-bulk": "users.create_bulk",
            "users/update": "users.update",
            "users/delete": "users.delete",
            "users/unbind": "users.unbind",
            "users/reset-traffic": "users.reset_traffic",
            "users/renew": "users.renew",
            "users/add-traffic": "users.add_traffic",
            "users/adjust-plan": "users.adjust_plan",
            "users/bulk-action": "users.bulk_action",
            "service": "service.action",
            "logs": "logs",
            "cleanup/preview": "cleanup.preview",
            "cleanup/apply": "cleanup.apply",
            "cleanup/settings": "cleanup.settings",
            "backups": "backups.list",
            "backups/create": "backups.create",
            "backups/delete": "backups.delete",
            "backups/restore": "backups.restore",
            "backups/export": "backups.export",
            "backups/import": "backups.import",
            "backups/schedule": "backups.schedule",
            "panel/version": "panel.version",
            "panel/update": "panel.update",
            "certificate/export": "certificate.export",
            "certificate/renew": "certificate.renew",
            "telegram": "telegram.status",
            "telegram/save": "telegram.save",
            "telegram/test": "telegram.test",
            "xray": "xray.status",
            "xray/save": "xray.save",
            "xray/routes/preview": "xray.route_preview",
            "xray/vless": "xray.vless.list",
            "xray/vless/create": "xray.vless.create",
            "xray/vless/delete": "xray.vless.delete",
            "xray/install": "xray.install",
            "xray/geofiles/refresh": "xray.geofiles.refresh",
            "xray/geofiles/settings": "xray.geofiles.settings",
            "xray/geofiles/refresh-all": "xray.geofiles.refresh_auto",
            "warp": "warp.status",
            "warp/install": "warp.install",
            "warp/create": "warp.create",
            "warp/recreate": "warp.create",
            "warp/restart": "warp.restart",
            "warp/ping": "warp.ping",
            "cascade": "cascade.status",
            "cascade/save": "cascade.save",
            "cascade/restart": "cascade.restart",
        }
        if route == "history" and method == "GET":
            return self.json_response(start_response, 200, self.history())
        if route == "audit" and method == "GET":
            return self.json_response(start_response, 200, self.audit_rows())
        action = mapping.get(route)
        if action is None:
            return self.json_response(start_response, 404, {"error": "API endpoint не найден"})
        if method == "GET" and action not in {"overview", "users.list", "logs", "cleanup.settings", "backups.list", "backups.export", "backups.schedule", "panel.version", "certificate.export", "telegram.status", "xray.status", "xray.vless.list", "warp.status", "cascade.status"}:
            return self.json_response(start_response, 405, {"error": "Требуется POST"})
        if method == "POST" and action in {"overview", "users.list", "backups.list"}:
            return self.json_response(start_response, 405, {"error": "Требуется GET"})
        if action == "overview":
            payload["certificate_path"] = str(self.config.get("certificate_path") or "")
            payload["tls_mode"] = str(self.config.get("tls_mode") or "unknown")
            payload["public_host"] = str(self.config.get("public_host") or "")
            payload["https_port"] = int(self.config.get("https_port") or 443)
        if action == "logs":
            query = parse_qs(str(environ.get("QUERY_STRING") or ""))
            payload["limit"] = query.get("limit", [300])[0]
            payload["source"] = query.get("source", ["wdtt"])[0]
        if action == "panel.version":
            payload["current_version"] = str(self.config.get("version") or "0.0.0")
        if action == "backups.export":
            query = parse_qs(str(environ.get("QUERY_STRING") or ""))
            payload["name"] = query.get("name", [""])[0]
        if action == "certificate.export":
            payload["certificate_path"] = str(self.config.get("certificate_path") or "")
        if action.startswith("xray.vless."):
            for key in ("public_host", "certificate_path", "tls_mode", "https_port"):
                payload[key] = self.config.get(key)
        if route == "xray/geofiles/refresh-all":
            payload["force"] = True
        result = self._legacy_admin(action, payload)
        status = 200 if result.get("ok") else 400
        if result.get("ok") and action == "overview":
            self.record_metrics(result.get("result") or {})
        if result.get("ok") and action == "users.list":
            result["result"] = self.enrich_user_statistics(result.get("result") or {})
            self.add_personal_urls(result["result"])
        if result.get("ok") and action in {"users.create", "users.create_bulk", "users.update"}:
            raw_hashes = str(payload.get("vk_hash") or "").strip()
            if raw_hashes:
                try:
                    self.add_vk_hashes({"hashes": raw_hashes})
                except ValidationError:
                    # A successful WDTT change should not be rolled back because the optional library is full.
                    pass
        if method == "POST":
            self.audit(environ, action, "ok" if result.get("ok") else "error", str(result.get("error") or ""))
        return self.json_response(start_response, status, result)

    def managed_controller_api(self, environ, start_response, route, method):
        # The existing authenticated API/CSRF gate runs before this narrow handler.
        try:
            payload = {}
            if method == "POST":
                try:
                    size = int(environ.get("CONTENT_LENGTH") or "0")
                    if not 0 < size < CONTROLLER_MAX_INPUT:
                        raise ValueError()
                    raw = environ["wsgi.input"].read(size)
                    if len(raw) != size:
                        raise ValueError()
                    payload = decode_controller_json(raw)
                except (ValueError, UnicodeError, RecursionError):
                    raise ControllerBridgeError("invalid_request") from None
            elif environ.get("CONTENT_LENGTH") not in (None, "", "0", 0):
                raise ControllerBridgeError("invalid_request")
            result = self.managed_controller.dispatch(route, method, payload)
        except ControllerBridgeError as error:
            if method == "POST" and route in {"preview", "apply", "rollback"}:
                self.audit(environ, "attached.managed."+route, "error", error.code)
            return self.json_response(start_response, error.status, {"ok": False, "code": error.code, "error": error.code})
        if method == "POST":
            self.audit(environ, "attached.managed."+route, "ok")
        return self.json_response(start_response, 200, {"ok": True, "result": result})

    def attached_api(
        self, environ: dict[str, Any], start_response: Any, route: str, method: str,
    ) -> Iterable[bytes]:
        if route == "overview":
            target = "overview"
        elif route.startswith("attached/"):
            target = route[9:]
        else:
            return self.json_response(start_response, 409, {
                "ok": False, "code": "unsupported_attached",
                "error": "This legacy operation is unavailable in attached mode",
            })
        try:
            if target not in ATTACHED_ROUTES:
                raise AttachedError(404, "attached_route_not_found", "Attached API endpoint not found")
            if ATTACHED_ROUTES[target] != method:
                raise AttachedError(405, "method_not_allowed", f"Use {ATTACHED_ROUTES[target]}")
            payload: dict[str, Any] = {}
            if method == "POST":
                try:
                    length = int(environ.get("CONTENT_LENGTH") or "0")
                    if not 0 <= length <= ATTACHED_MAX_INPUT:
                        raise ValueError()
                    body = environ["wsgi.input"].read(length)
                    if len(body) != length:
                        raise ValueError()
                    def unique_object(pairs):
                        obj = {}
                        for key, value in pairs:
                            if key in obj:
                                raise ValueError()
                            obj[key] = value
                        return obj
                    payload = json.loads(body or b"{}", object_pairs_hook=unique_object)
                    if not isinstance(payload, dict):
                        raise ValueError()
                except (ValueError, UnicodeError, RecursionError):
                    raise AttachedError(400, "invalid_input", "Invalid attached-mode JSON") from None
            result = self.attached.dispatch(target, method, payload)
            # Authenticated clients can discover local bridge configuration without
            # contacting the socket in native overview polling or public info.
            if target in {"capabilities", "overview"} and "managed_controller" in self.config:
                result["capabilities"]["managed_controller"] = self.managed_controller.hint()
        except AttachedError as exc:
            if method == "POST" and target in ATTACHED_ROUTES:
                self.audit(environ, "attached." + target, "error", exc.code)
            return self.json_response(start_response, exc.status, {
                "ok": False, "code": exc.code, "error": str(exc),
            })
        if method == "POST":
            self.audit(environ, "attached." + target, "ok")
        return self.json_response(start_response, 200, {"ok": True, "result": result})

    def api_v1(
        self,
        environ: dict[str, Any],
        start_response: Any,
        route: str,
        session: dict[str, Any],
    ) -> Iterable[bytes]:
        route = route.strip("/")
        if route == "info" and environ["REQUEST_METHOD"] == "GET":
            return self.json_response(start_response, 200, {"ok": True, "result": self.api_v1_info_payload()})
        if route == "auth/session" and environ["REQUEST_METHOD"] == "GET":
            return self.json_response(
                start_response,
                200,
                {"ok": True, "result": {"username": session.get("u"), "server": self.api_v1_info_payload()}},
            )
        if route == "auth/logout" and environ["REQUEST_METHOD"] == "POST":
            self.audit(environ, "api.v1.logout", "ok")
            return self.json_response(start_response, 200, {"ok": True, "result": {"logged_out": True}})
        legacy_route = {
            "version": "panel/version",
            "users/bulk": "users/create-bulk",
            "users/auto": "users/create-auto",
        }.get(route, route)
        return self.api(environ, start_response, legacy_route, session, require_csrf=False)

    def _legacy_admin(self, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        # Defence in depth for future handlers accidentally bypassing api().
        if self.attached is not None:
            return {"ok": False, "error": "Root helper is disabled in attached mode"}
        return self.admin(action, payload)

    @staticmethod
    def admin(action: str, payload: dict[str, Any]) -> dict[str, Any]:
        request = json.dumps({"action": action, "payload": payload}, ensure_ascii=False)
        timeout = 240 if action.startswith(("xray.", "warp.", "cascade.", "cleanup.")) else 60
        try:
            if ADMIN_COMMAND:
                completed = subprocess.run(ADMIN_COMMAND, input=request, text=True, capture_output=True, timeout=timeout)
                output, error = completed.stdout, completed.stderr.strip()
            else:
                # A systemd socket starts the helper outside the web process's sandbox.
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                    connection.settimeout(timeout)
                    connection.connect(ADMIN_SOCKET)
                    connection.sendall(request.encode("utf-8"))
                    connection.shutdown(socket.SHUT_WR)
                    chunks = []
                    size = 0
                    while chunk := connection.recv(64 * 1024):
                        size += len(chunk)
                        if size > MAX_BODY:
                            raise OSError("Root-helper вернул слишком большой ответ")
                        chunks.append(chunk)
                    output, error = b"".join(chunks).decode("utf-8"), ""
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"ok": False, "error": f"Root-helper недоступен: {exc}"}
        try:
            response = json.loads(output)
            if isinstance(response, dict):
                return response
        except json.JSONDecodeError:
            pass
        error = error or output.strip() or "Root-helper вернул неверный ответ"
        return {"ok": False, "error": error}

    def record_metrics(self, overview: dict[str, Any]) -> None:
        stats = overview.get("stats") or {}
        captured = int(time.time() // 10 * 10)
        try:
            values = (
                captured,
                int(stats.get("active") or 0),
                int(stats.get("total") or 0),
                float(stats.get("up_gb") or 0),
                float(stats.get("down_gb") or 0),
                int(overview.get("users") or 0),
                int(overview.get("devices") or 0),
            )
        except (TypeError, ValueError):
            return
        with closing(sqlite3.connect(STATE_DB)) as db:
            db.execute("INSERT OR REPLACE INTO metrics VALUES(?,?,?,?,?,?,?)", values)
            db.execute("DELETE FROM metrics WHERE captured_at < ?", (int(time.time()) - 7 * 86400,))
            db.commit()

    @staticmethod
    def _int_value(value: Any) -> int:
        try:
            return max(0, int(value or 0))
        except (TypeError, ValueError):
            return 0

    def enrich_user_statistics(self, root: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(root, dict):
            return root
        entries: list[dict[str, Any]] = []
        for role, key in (("user", "users"), ("admin", "admins")):
            values = root.get(key)
            if isinstance(values, list):
                for item in values:
                    if isinstance(item, dict):
                        item.setdefault("role", role)
                        entries.append(item)
        if not entries:
            return root

        now = int(time.time())
        today_key = datetime.fromtimestamp(now).strftime("%Y-%m-%d")
        with closing(sqlite3.connect(STATE_DB)) as db:
            for item in entries:
                password = str(item.get("password") or "")
                role = str(item.get("role") or "user")
                if not password:
                    continue
                user_key = f"{role}:{password}"
                down = self._int_value(item.get("down_bytes"))
                up = self._int_value(item.get("up_bytes"))
                activity_at = max(
                    self._int_value(item.get("last_handshake")),
                    self._int_value(item.get("last_upload_at")),
                    self._int_value(item.get("last_download_at")),
                )
                row = db.execute(
                    "SELECT down_bytes, up_bytes, total_down_bytes, total_up_bytes, today_key, "
                    "today_down_bytes, today_up_bytes, last_seen_at FROM user_traffic_state WHERE user_key = ?",
                    (user_key,),
                ).fetchone()
                if row is None:
                    total_down, total_up = down, up
                    today_down, today_up = 0, 0
                    last_seen_at = activity_at
                else:
                    previous_down, previous_up, total_down, total_up, previous_day, today_down, today_up, last_seen_at = row
                    delta_down = down - int(previous_down or 0) if down >= int(previous_down or 0) else down
                    delta_up = up - int(previous_up or 0) if up >= int(previous_up or 0) else up
                    total_down = max(int(total_down or 0) + delta_down, down)
                    total_up = max(int(total_up or 0) + delta_up, up)
                    if previous_day == today_key:
                        today_down = int(today_down or 0) + delta_down
                        today_up = int(today_up or 0) + delta_up
                    else:
                        today_down, today_up = delta_down, delta_up
                    if delta_down or delta_up:
                        last_seen_at = now
                    last_seen_at = max(int(last_seen_at or 0), activity_at)
                strict_connected = bool(item.get("connected"))
                recently_active = strict_connected or (last_seen_at > 0 and now - last_seen_at <= 300)
                connection_state = "online" if strict_connected else "active" if recently_active else "offline"
                item.update(
                    {
                        "strict_connected": strict_connected,
                        "recently_active": recently_active,
                        "connection_state": connection_state,
                        "last_seen_at": last_seen_at,
                        "traffic_current_down_bytes": down,
                        "traffic_current_up_bytes": up,
                        "traffic_current_bytes": down + up,
                        "traffic_total_down_bytes": total_down,
                        "traffic_total_up_bytes": total_up,
                        "traffic_total_bytes": total_down + total_up,
                        "traffic_today_down_bytes": today_down,
                        "traffic_today_up_bytes": today_up,
                        "traffic_today_bytes": today_down + today_up,
                    }
                )
                db.execute(
                    "INSERT INTO user_traffic_state(user_key, password, role, down_bytes, up_bytes, "
                    "total_down_bytes, total_up_bytes, today_key, today_down_bytes, today_up_bytes, "
                    "last_seen_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(user_key) DO UPDATE SET password=excluded.password, role=excluded.role, "
                    "down_bytes=excluded.down_bytes, up_bytes=excluded.up_bytes, "
                    "total_down_bytes=excluded.total_down_bytes, total_up_bytes=excluded.total_up_bytes, "
                    "today_key=excluded.today_key, today_down_bytes=excluded.today_down_bytes, "
                    "today_up_bytes=excluded.today_up_bytes, last_seen_at=excluded.last_seen_at, "
                    "updated_at=excluded.updated_at",
                    (
                        user_key,
                        password,
                        role,
                        down,
                        up,
                        total_down,
                        total_up,
                        today_key,
                        today_down,
                        today_up,
                        last_seen_at,
                        now,
                    ),
                )
            db.execute("DELETE FROM user_traffic_state WHERE updated_at < ?", (now - 90 * 86400,))
            db.commit()
        return root

    def personal_token(self, password: str) -> str:
        secret = str(self.config["session_secret"]).encode()
        message = b"wdtt-client-v1\0" + password.encode()
        return hmac.new(secret, message, "sha256").hexdigest()

    def personal_url(self, password: str) -> str:
        host = str(self.config.get("public_host") or "")
        port = int(self.config.get("https_port") or 443)
        authority = host if port == 443 else f"{host}:{port}"
        return f"https://{authority}/client/{self.personal_token(password)}/"

    def add_personal_urls(self, root: dict[str, Any]) -> None:
        if not isinstance(root, dict):
            return
        for user in root.get("users") or []:
            if isinstance(user, dict) and user.get("password"):
                user["personal_url"] = self.personal_url(str(user["password"]))

    def personal_user(self, token: str) -> dict[str, Any] | None:
        if len(token) != 64 or any(char not in "0123456789abcdef" for char in token):
            return None
        result = self._legacy_admin("users.list", {})
        root = result.get("result") if result.get("ok") else {}
        if not isinstance(root, dict):
            return None
        self.enrich_user_statistics(root)
        for user in root.get("users") or []:
            if not isinstance(user, dict) or not user.get("password"):
                continue
            expected = self.personal_token(str(user["password"]))
            if hmac.compare_digest(token, expected):
                return user
        return None

    def client_route(self, environ: dict[str, Any], start_response: Any, relative: str) -> Iterable[bytes]:
        if environ.get("REQUEST_METHOD") != "GET":
            return self.response(start_response, "405 Method Not Allowed", b"Method not allowed", "text/plain")
        if relative == "client.css":
            return self.response(
                start_response,
                "200 OK",
                (PACKAGE_DIR / "static" / "client.css").read_bytes(),
                "text/css; charset=utf-8",
                cache=True,
            )
        parts = [part for part in relative.split("/") if part]
        if len(parts) not in {1, 2} or (len(parts) == 2 and parts[1] != "subscription.json"):
            return self.response(start_response, "404 Not Found", b"Not found", "text/plain")
        remote = self.remote_addr(environ)
        if not self.rate_limiter.allowed(f"client:{remote}"):
            return self.response(start_response, "429 Too Many Requests", b"Too many requests", "text/plain")
        user = self.personal_user(parts[0])
        if user is None:
            self.rate_limiter.fail(f"client:{remote}")
            return self.response(start_response, "404 Not Found", b"Not found", "text/plain")
        self.rate_limiter.clear(f"client:{remote}")
        if len(parts) == 2:
            return self.json_response(start_response, 200, self.personal_subscription(user))
        return self.personal_page(start_response, user, parts[0])

    def personal_page(self, start_response: Any, user: dict[str, Any], token: str) -> Iterable[bytes]:
        html = (PACKAGE_DIR / "templates" / "client.html").read_text(encoding="utf-8")
        quota = traffic_quota(user)
        expires_at = int(user.get("expires_at") or 0)
        expires = datetime.fromtimestamp(expires_at).strftime("%d.%m.%Y") if expires_at else "Без срока"
        total = int(quota["traffic_limit_bytes"] or 0)
        remaining = int(quota["traffic_remaining_bytes"] or 0)
        percent = 0 if not total else min(100, round((total - remaining) * 100 / total))
        subscription_url = f"/client/{quote(token)}/subscription.json"
        replacements = {
            "{{LABEL}}": escape_html(str(user.get("label") or "Пользователь WDTT")),
            "{{EXPIRES}}": escape_html(expires),
            "{{STATUS}}": "Лимит исчерпан" if quota["quota_exhausted"] else "Доступ активен",
            "{{USED}}": escape_html(self.format_gib(int(quota["traffic_quota_used_bytes"]))),
            "{{REMAINING}}": "Без лимита" if quota["traffic_unlimited"] else escape_html(self.format_gib(remaining)),
            "{{LIMIT}}": "Без лимита" if quota["traffic_unlimited"] else escape_html(self.format_gib(total)),
            "{{PERCENT}}": str(percent),
            "{{SUBSCRIPTION_URL}}": escape_html(subscription_url),
        }
        for source, target in replacements.items():
            html = html.replace(source, target)
        return self.response(
            start_response,
            "200 OK",
            html.encode(),
            "text/html; charset=utf-8",
            extra_headers=[("X-Robots-Tag", "noindex, nofollow, noarchive")],
        )

    @staticmethod
    def format_gib(value: int) -> str:
        return f"{value / 1024 / 1024 / 1024:.2f} ГиБ"

    def personal_subscription(self, user: dict[str, Any]) -> dict[str, Any]:
        quota = traffic_quota(user)
        used = int(quota["traffic_quota_used_bytes"])
        limit = int(quota["traffic_limit_bytes"])
        host = str(self.config.get("public_host") or "WDTT")
        return {
            "subscriptionName": str(user.get("label") or f"WDTT {host}"),
            "description": "Персональная подписка WDTT",
            "trafficUsedMb": round(used / 1024 / 1024, 2),
            "trafficLimitMb": round(limit / 1024 / 1024, 2) if not quota["traffic_unlimited"] else 0,
            "updatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "version": 1,
            "profiles": [self.qwdtt_profile(user)],
        }

    @staticmethod
    def list_vk_hashes() -> dict[str, Any]:
        with closing(sqlite3.connect(STATE_DB)) as db:
            rows = db.execute("SELECT value FROM vk_hash_library ORDER BY created_at, rowid").fetchall()
        return {"hashes": [row[0] for row in rows]}

    @staticmethod
    def add_vk_hashes(payload: dict[str, Any]) -> dict[str, Any]:
        raw = str(payload.get("hashes") or "")
        values = [normalize_hash(item) for item in raw.replace(",", " ").split()]
        values = list(dict.fromkeys(values))
        if not values:
            raise ValidationError("Укажите хотя бы один VK-хеш")
        if len(values) > 100:
            raise ValidationError("За один раз можно добавить не более 100 VK-хешей")
        with closing(sqlite3.connect(STATE_DB)) as db:
            existing = db.execute("SELECT COUNT(*) FROM vk_hash_library").fetchone()[0]
            new_values = [
                value for value in values
                if db.execute("SELECT 1 FROM vk_hash_library WHERE value = ?", (value,)).fetchone() is None
            ]
            if existing + len(new_values) > 500:
                raise ValidationError("В библиотеке может быть не более 500 VK-хешей")
            now = int(time.time())
            db.executemany(
                "INSERT OR IGNORE INTO vk_hash_library(value, created_at) VALUES(?, ?)",
                [(value, now) for value in values],
            )
            db.commit()
        return Panel.list_vk_hashes()

    @staticmethod
    def delete_vk_hash(payload: dict[str, Any]) -> dict[str, Any]:
        value = normalize_hash(str(payload.get("hash") or ""))
        with closing(sqlite3.connect(STATE_DB)) as db:
            db.execute("DELETE FROM vk_hash_library WHERE value = ?", (value,))
            db.commit()
        return Panel.list_vk_hashes()

    @staticmethod
    def export_vk_hashes() -> dict[str, Any]:
        hashes = Panel.list_vk_hashes().get("hashes") or []
        created = int(time.time())
        content = json.dumps(
            {
                "format": "wdtt-panel-vk-hash-library-v1",
                "created_at": created,
                "hashes": hashes,
            },
            ensure_ascii=False,
            indent=2,
        ) + "\n"
        return {"name": f"wdtt-vk-hashes-{created}.json", "content": content, "count": len(hashes)}

    @staticmethod
    def parse_vk_hash_import(content: str) -> list[str]:
        if not content or len(content.encode("utf-8")) > 1024 * 1024:
            raise ValidationError("Файл библиотеки VK-хешей пустой или больше 1 МБ")
        raw_values: list[Any]
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            raw = parsed.get("hashes") or parsed.get("vk_hashes") or parsed.get("values")
            raw_values = raw if isinstance(raw, list) else [raw]
        elif isinstance(parsed, list):
            raw_values = parsed
        else:
            raw_values = [content]
        values: list[str] = []
        for item in raw_values:
            if item is None:
                continue
            for part in str(item).replace(",", " ").split():
                values.append(normalize_hash(part))
        values = list(dict.fromkeys(values))
        if not values:
            raise ValidationError("В файле нет VK-хешей")
        if len(values) > 500:
            raise ValidationError("В библиотеке может быть не больше 500 VK-хешей")
        return values

    @staticmethod
    def import_vk_hashes(payload: dict[str, Any]) -> dict[str, Any]:
        values = Panel.parse_vk_hash_import(str(payload.get("content") or ""))
        with closing(sqlite3.connect(STATE_DB)) as db:
            existing = db.execute("SELECT COUNT(*) FROM vk_hash_library").fetchone()[0]
            new_values = [
                value for value in values
                if db.execute("SELECT 1 FROM vk_hash_library WHERE value = ?", (value,)).fetchone() is None
            ]
            if existing + len(new_values) > 500:
                raise ValidationError("В библиотеке может быть не больше 500 VK-хешей")
            now = int(time.time())
            db.executemany(
                "INSERT OR IGNORE INTO vk_hash_library(value, created_at) VALUES(?, ?)",
                [(value, now) for value in values],
            )
            db.commit()
        result = Panel.list_vk_hashes()
        result["imported"] = len(new_values)
        return result

    def create_auto_user(self, payload: dict[str, Any]) -> dict[str, Any]:
        label = normalize_user_label(str(payload.get("label") or ""))
        if not label:
            raise ValidationError("Укажите метку пользователя")
        hashes = self.list_vk_hashes().get("hashes") or []
        if not hashes:
            raise ValidationError("Библиотека VK-хешей пуста")
        return self._legacy_admin(
            "users.create",
            {
                "label": label,
                "vk_hash": secrets.choice(hashes),
                "months": 1,
                "ports": "56000,56001,9000",
            },
        )

    def qwdtt_subscription(self) -> dict[str, Any]:
        users_result = self._legacy_admin("users.list", {})
        root = users_result.get("result") if users_result.get("ok") else {}
        users = root.get("users") if isinstance(root, dict) else []
        users = [user for user in users if isinstance(user, dict) and user.get("password")]
        used_bytes = sum(int(user.get("down_bytes") or 0) + int(user.get("up_bytes") or 0) for user in users)
        host = str(self.config.get("public_host") or "WDTT")
        return {
            "subscriptionName": f"WDTT {host}",
            "description": f"WDTT Control Panel {self.config.get('version') or '0.0.0'}",
            "trafficUsedMb": round(used_bytes / 1024 / 1024, 2),
            "updatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "version": 1,
            "profiles": [self.qwdtt_profile(user) for user in users],
        }

    def qwdtt_profile(self, user: dict[str, Any]) -> dict[str, Any]:
        ports = [item.strip() for item in str(user.get("ports") or "56000,56001,9000").split(",")]
        dtls_port = ports[0] if len(ports) > 0 and ports[0] else "56000"
        local_port = ports[2] if len(ports) > 2 and ports[2] else "9000"
        host = str(self.config.get("public_host") or "")
        peer = f"{host}:{dtls_port}" if host else f":{dtls_port}"
        quota = traffic_quota(user)
        return {
            "name": str(user.get("label") or user.get("password") or "WDTT"),
            "peer": peer,
            "hashes": str(user.get("vk_hash") or ""),
            "workers": 16,
            "port": int(local_port) if local_port.isdigit() else 9000,
            "password": str(user.get("password") or ""),
            "expiresAt": int(user.get("expires_at") or 0),
            "trafficUsedMb": round(int(quota["traffic_quota_used_bytes"]) / 1024 / 1024, 2),
            "trafficLimitMb": round(int(quota["traffic_limit_bytes"]) / 1024 / 1024, 2) if not quota["traffic_unlimited"] else 0,
            "trafficRemainingMb": round(int(quota["traffic_remaining_bytes"]) / 1024 / 1024, 2) if not quota["traffic_unlimited"] else 0,
            "quotaExhausted": bool(quota["quota_exhausted"]),
        }

    @staticmethod
    def history() -> dict[str, Any]:
        cutoff = int(time.time()) - 24 * 3600
        with closing(sqlite3.connect(STATE_DB)) as db:
            rows = db.execute(
                "SELECT captured_at, active, total, up_gb, down_gb, users, devices "
                "FROM metrics WHERE captured_at >= ? ORDER BY captured_at",
                (cutoff,),
            ).fetchall()
        return {"points": [list(row) for row in rows]}

    @staticmethod
    def audit_rows() -> dict[str, Any]:
        with closing(sqlite3.connect(STATE_DB)) as db:
            rows = db.execute(
                "SELECT created_at, username, remote_addr, action, status, detail "
                "FROM audit ORDER BY id DESC LIMIT 200"
            ).fetchall()
        return {"items": [list(row) for row in rows]}

    def read_body(self, environ: dict[str, Any]) -> bytes:
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            length = 0
        if length > MAX_BODY:
            raise ValueError("Запрос слишком большой")
        return environ["wsgi.input"].read(length)

    def read_json(self, environ: dict[str, Any]) -> dict[str, Any]:
        try:
            body = self.read_body(environ)
            data = json.loads(body or b"{}")
            return data if isinstance(data, dict) else {}
        except (ValueError, json.JSONDecodeError):
            return {}

    def login_page(self, start_response: Any, error: str = "", status: int = 200) -> Iterable[bytes]:
        html = (PACKAGE_DIR / "templates" / "login.html").read_text(encoding="utf-8")
        html = html.replace("{{BASE}}", self.base).replace("{{ERROR}}", escape_html(error))
        return self.response(
            start_response,
            f"{status} {'OK' if status == 200 else 'Unauthorized'}",
            html.encode(),
            "text/html; charset=utf-8",
        )

    def index_page(self, start_response: Any, session: dict[str, Any]) -> Iterable[bytes]:
        html = (PACKAGE_DIR / "templates" / "index.html").read_text(encoding="utf-8")
        from .security import csrf_token

        csrf = csrf_token(str(session["n"]), str(self.config["session_secret"]))
        replacements = {
            "{{BASE}}": self.base,
            "{{CSRF}}": csrf,
            "{{MODE}}": self.mode,
            "{{USER}}": escape_html(str(session.get("u") or "")),
            "{{PUBLIC_HOST}}": escape_html(str(self.config["public_host"])),
            "{{HTTPS_PORT}}": str(self.config.get("https_port") or 443),
            "{{VERSION}}": escape_html(str(self.config.get("version") or "0.0.0")),
        }
        for source, target in replacements.items():
            html = html.replace(source, target)
        return self.response(start_response, "200 OK", html.encode(), "text/html; charset=utf-8")

    def static(self, start_response: Any, name: str) -> Iterable[bytes]:
        if name not in {"app.css", "app.js"}:
            return self.response(start_response, "404 Not Found", b"Not found", "text/plain")
        path = PACKAGE_DIR / "static" / name
        content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        return self.response(start_response, "200 OK", path.read_bytes(), content_type, cache=True)

    @staticmethod
    def response(
        start_response: Any,
        status: str,
        body: bytes,
        content_type: str,
        cache: bool = False,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> Iterable[bytes]:
        headers = [
            ("Content-Type", content_type),
            ("Content-Length", str(len(body))),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
            ("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"),
            ("Cache-Control", "public, max-age=3600" if cache else "no-store"),
        ]
        if extra_headers:
            headers.extend(extra_headers)
        start_response(status, headers)
        return [body]

    @classmethod
    def json_response(cls, start_response: Any, status: int, data: dict[str, Any]) -> Iterable[bytes]:
        body = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()
        labels = {200: "OK", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 409: "Conflict", 429: "Too Many Requests", 500: "Internal Server Error", 502: "Bad Gateway", 503: "Service Unavailable"}
        return cls.response(start_response, f"{status} {labels.get(status, 'Error')}", body, "application/json; charset=utf-8")

    def redirect(
        self,
        start_response: Any,
        location: str,
        set_cookie: str = "",
        clear_cookie: bool = False,
    ) -> Iterable[bytes]:
        headers = [("Location", location)]
        if set_cookie:
            headers.append(("Set-Cookie", set_cookie))
        if clear_cookie:
            headers.append(("Set-Cookie", f"wdtt_session=; Path={self.base}; Max-Age=0; HttpOnly; Secure; SameSite=Strict"))
        return self.response(start_response, "303 See Other", b"", "text/plain", extra_headers=headers)


def escape_html(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def main() -> None:
    panel = Panel()
    host = str(panel.config.get("listen_host") or "127.0.0.1")
    port = int(panel.config.get("listen_port") or 8787)
    with make_server(host, port, panel, server_class=ThreadingServer) as server:
        print(f"WDTT Panel listening on {host}:{port}{panel.base}", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
