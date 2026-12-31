"""Read-only local telemetry adapter for optional host/egress observations.

No network, shell, root helper, configuration mutation or arbitrary user URLs.
A separately supervised producer writes the small, versioned JSON snapshot.
Configuration below is operator-owned; never pass HTTP request data as config.
"""
from __future__ import annotations

import json
import math
import os
import re
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Mapping, TypedDict

SCHEMA_VERSION = 1
MAX_SNAPSHOT_BYTES = 128 * 1024
MAX_EGRESS = 64
MAX_ROUTES = 64
MAX_LATENCY_MS = 60_000
MAX_BYTES = 2**63 - 1
MAX_TIME = 253402300799  # year 9999, bounded integers only
FUTURE_SKEW = 5
EGRESS_KINDS = frozenset({"direct", "vless", "hysteria2", "wireguard", "warp",
                         "shadowsocks", "socks", "http", "custom"})
SCOPES = frozenset({"host", "agent_environment"})
PROBE_SCOPES = frozenset({"connector", "egress"})
PROBE_STATES = frozenset({"up", "down", "unknown"})
PROBE_REASONS = frozenset({"timeout", "transport_error", "tls_error", "auth_error",
                           "probe_failed", "not_checked", "unknown"})
SELECTOR_REASONS = frozenset({"normal", "health_failover", "manual",
                              "no_healthy_egress", "unknown"})
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,47}\Z")
State = Literal["known", "partial", "unknown", "stale"]
SnapshotState = Literal["fresh", "stale", "disabled", "unavailable", "invalid"]
ProbeState = Literal["up", "down", "unknown"]
FallbackState = Literal["primary", "fallback", "no_egress", "unknown"]


class TelemetryError(ValueError):
    """Fixed internal validation code. Raw payload/path never included."""


class Capability(TypedDict):
    supported: bool
    state: State


class ResourcePair(TypedDict):
    total_bytes: int
    used_bytes: int


class HostView(TypedDict):
    state: State
    observed_at: int | None
    source: Literal["local_agent"] | None
    scope: Literal["host", "agent_environment"] | None
    cpu_percent: float | None
    memory: ResourcePair | None
    disk: ResourcePair | None
    disk_label: str | None


class EgressView(TypedDict):
    id: str
    name: str
    kind: str
    probe_scope: Literal["connector", "egress"]
    state: State
    health: ProbeState
    observed_at: int | None
    latency_ms: float | None
    reason_code: str | None
    source: Literal["supervised_probe"] | None


class RouteView(TypedDict):
    id: str
    name: str
    egress_order: list[str]
    state: State
    selected_egress_id: str | None
    fallback_state: FallbackState
    observed_at: int | None
    reason_code: str | None
    source: Literal["supervised_selector"] | None


class TelemetryView(TypedDict):
    schema_version: int
    mode: Literal["read_only"]
    snapshot_state: SnapshotState
    generated_at: int | None
    capabilities: dict[str, Capability]
    host: HostView
    egresses: list[EgressView]
    routes: list[RouteView]
    system_actions: Literal[False]


@dataclass(frozen=True)
class EgressSpec:
    id: str
    name: str
    kind: str
    probe_scope: Literal["connector", "egress"]


@dataclass(frozen=True)
class RouteSpec:
    id: str
    name: str
    egress_order: tuple[str, ...]


def fail(code: str = "invalid_telemetry") -> None:
    raise TelemetryError(code)


def obj(value: Any, keys: set[str], required: set[str] = frozenset()) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) - keys or not required <= set(value):
        fail()
    return value


def int_range(value: Any, lo: int, hi: int) -> int:
    if type(value) is not int or not lo <= value <= hi:
        fail()
    return value


def number(value: Any, lo: float, hi: float) -> float:
    if type(value) not in (int, float) or not lo <= value <= hi or not math.isfinite(value):
        fail()
    return round(float(value), 2)


def choice(value: Any, options: frozenset[str]) -> str:
    if not isinstance(value, str) or value not in options:
        fail()
    return value


def identifier(value: Any) -> str:
    if not isinstance(value, str) or ID_RE.fullmatch(value) is None:
        fail()
    return value


def safe_label(value: Any) -> str:
    # Operator labels, not hostnames, URL fragments, profile credentials or
    # upstream free-form errors; permit normal localized human-readable names.
    if not isinstance(value, str) or not 1 <= len(value) <= 64:
        fail()
    if not all(c.isalnum() or c in " -_.()" for c in value) or not value.strip():
        fail()
    return value.strip()


def path_value(value: Any) -> Path:
    if not isinstance(value, str) or len(value) > 1024 or "\x00" in value:
        fail("invalid_config")
    path = Path(value)
    if not path.is_absolute():
        fail("invalid_config")
    return path


def rows(value: Any, limit: int) -> list:
    if not isinstance(value, list) or len(value) > limit:
        fail()
    return value


@dataclass(frozen=True)
class TelemetryConfig:
    enabled: bool = False
    snapshot_path: Path | None = None
    expected_uid: int | None = None
    max_age_seconds: int = 120
    host_metrics: bool = False
    egresses: tuple[EgressSpec, ...] = ()
    routes: tuple[RouteSpec, ...] = ()

    @classmethod
    def from_mapping(cls, config: Mapping[str, Any] | None) -> TelemetryConfig:
        if config is None:
            return cls()
        data = obj(config, {"enabled", "snapshot_path", "expected_uid", "max_age_seconds",
                            "host_metrics", "egresses", "routes"})
        enabled = data.get("enabled", False)
        host = data.get("host_metrics", False)
        if type(enabled) is not bool or type(host) is not bool:
            fail("invalid_config")
        # Disabled really means no file access, and no operator metadata needed.
        if not enabled:
            return cls()
        path = path_value(data.get("snapshot_path"))
        uid = data.get("expected_uid")
        if uid is not None:
            uid = int_range(uid, 0, 2**32-1)
        max_age = int_range(data.get("max_age_seconds", 120), 5, 3600)
        egresses: list[EgressSpec] = []
        ids: set[str] = set()
        for row in rows(data.get("egresses", []), MAX_EGRESS):
            entry = obj(row, {"id", "name", "kind", "probe_scope"},
                        {"id", "name", "kind", "probe_scope"})
            id_ = identifier(entry["id"])
            if id_ in ids:
                fail("invalid_config")
            ids.add(id_)
            egresses.append(EgressSpec(id_, safe_label(entry["name"]),
                choice(entry["kind"], EGRESS_KINDS), choice(entry["probe_scope"], PROBE_SCOPES)))
        routes: list[RouteSpec] = []
        route_ids: set[str] = set()
        for row in rows(data.get("routes", []), MAX_ROUTES):
            entry = obj(row, {"id", "name", "egress_order"}, {"id", "name", "egress_order"})
            id_ = identifier(entry["id"])
            if id_ in route_ids:
                fail("invalid_config")
            route_ids.add(id_)
            order = tuple(identifier(item) for item in rows(entry["egress_order"], MAX_EGRESS))
            if not order or len(order) != len(set(order)) or not set(order) <= ids:
                fail("invalid_config")
            routes.append(RouteSpec(id_, safe_label(entry["name"]), order))
        return cls(True, path, uid, max_age, host, tuple(egresses), tuple(routes))


def strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            fail()
        result[key] = value
    return result


def decode_snapshot(raw: bytes) -> dict[str, Any]:
    if not raw or len(raw) > MAX_SNAPSHOT_BYTES:
        fail()
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=strict_pairs,
                          parse_constant=lambda _value: fail())
        return obj(data, {"schema_version", "generated_at", "host", "egresses", "routes"},
                   {"schema_version", "generated_at"})
    except (UnicodeError, ValueError, RecursionError, OverflowError):
        fail()
    raise AssertionError("unreachable")


def _regular_stat(info: os.stat_result, expected_uid: int | None) -> None:
    if not stat.S_ISREG(info.st_mode):
        fail("unavailable")
    if os.name == "posix":
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            fail("unavailable")
        if expected_uid is not None and info.st_uid != expected_uid:
            fail("unavailable")


def _read_local_bytes(path: Path, expected_uid: int | None = None) -> bytes:
    """Bounded local regular-file read. No URL/redirect, FIFO or symlink."""
    try:
        before = path.lstat()
        _regular_stat(before, expected_uid)
        if getattr(before, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
            fail("unavailable")
        if not 0 < before.st_size <= MAX_SNAPSHOT_BYTES:
            fail()
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            _regular_stat(info, expected_uid)
            # Atomic producer replace racing this reader: a retry next poll,
            # never follow a changed path or return mismatched observations.
            if (info.st_ino, info.st_dev) != (before.st_ino, before.st_dev):
                fail("unavailable")
            if not 0 < info.st_size <= MAX_SNAPSHOT_BYTES:
                fail()
            raw = stream.read(MAX_SNAPSHOT_BYTES + 1)
        return raw
    except OSError:
        fail("unavailable")
    raise AssertionError("unreachable")


def read_local_snapshot(path: Path, expected_uid: int | None = None) -> dict[str, Any]:
    return decode_snapshot(_read_local_bytes(path, expected_uid))


def _stamp(value: Any, now: int) -> int:
    stamp = int_range(value, 1, MAX_TIME)
    if stamp > now + FUTURE_SKEW:
        fail()
    return stamp


def _fresh(stamp: int, generated: int, now: int, max_age: int) -> bool:
    # Per-observation timestamp must not be newer than the bundle.
    if stamp > generated + FUTURE_SKEW:
        fail()
    return now - stamp <= max_age and now - generated <= max_age


def empty_host(state: State = "unknown", observed_at: int | None = None) -> HostView:
    return {"state": state, "observed_at": observed_at, "source": None, "scope": None,
            "cpu_percent": None, "memory": None, "disk": None, "disk_label": None}


def empty_egress(spec: EgressSpec, state: State = "unknown", observed_at: int | None = None) -> EgressView:
    return {"id": spec.id, "name": spec.name, "kind": spec.kind, "probe_scope": spec.probe_scope,
            "state": state, "health": "unknown", "observed_at": observed_at, "latency_ms": None,
            "reason_code": None, "source": None}


def empty_route(spec: RouteSpec, state: State = "unknown", observed_at: int | None = None) -> RouteView:
    return {"id": spec.id, "name": spec.name, "egress_order": list(spec.egress_order),
            "state": state, "selected_egress_id": None, "fallback_state": "unknown",
            "observed_at": observed_at, "reason_code": None, "source": None}


def _resource(value: Any) -> ResourcePair | None:
    if value is None:
        return None
    data = obj(value, {"total_bytes", "used_bytes"}, {"total_bytes", "used_bytes"})
    total = int_range(data["total_bytes"], 1, MAX_BYTES)
    used = int_range(data["used_bytes"], 0, total)
    return {"total_bytes": total, "used_bytes": used}


def _host(data: Any, generated: int, now: int, config: TelemetryConfig) -> HostView:
    if data is not None and not config.host_metrics:
        fail()
    if data is None:
        return empty_host()
    row = obj(data, {"source", "scope", "observed_at", "cpu_percent", "memory", "disk", "disk_label"},
              {"source", "scope", "observed_at"})
    if row["source"] != "local_agent":
        fail()
    scope = choice(row["scope"], SCOPES)
    stamp = _stamp(row["observed_at"], now)
    cpu = None if row.get("cpu_percent") is None else number(row["cpu_percent"], 0, 100)
    memory = _resource(row.get("memory"))
    disk = _resource(row.get("disk"))
    disk_label = None if row.get("disk_label") is None else safe_label(row["disk_label"])
    if disk is None and disk_label is not None:
        fail()
    if not _fresh(stamp, generated, now, config.max_age_seconds):
        return empty_host("stale", stamp)
    known = sum(v is not None for v in (cpu, memory, disk))
    return {"state": "known" if known == 3 else "partial" if known else "unknown",
            "observed_at": stamp, "source": "local_agent", "scope": scope,
            "cpu_percent": cpu, "memory": memory, "disk": disk, "disk_label": disk_label}


def _egress(data: Any, spec: EgressSpec, generated: int, now: int, config: TelemetryConfig) -> EgressView:
    row = obj(data, {"id", "source", "probe_scope", "observed_at", "health", "latency_ms", "reason_code"},
              {"id", "source", "probe_scope", "observed_at", "health"})
    if row["id"] != spec.id or row["source"] != "supervised_probe" or row["probe_scope"] != spec.probe_scope:
        fail()
    stamp = _stamp(row["observed_at"], now)
    health = choice(row["health"], PROBE_STATES)
    latency = None if row.get("latency_ms") is None else number(row["latency_ms"], 0, MAX_LATENCY_MS)
    reason = None if row.get("reason_code") is None else choice(row["reason_code"], PROBE_REASONS)
    if health != "up" and latency is not None:
        fail()
    if health == "up" and reason is not None:
        fail()
    if not _fresh(stamp, generated, now, config.max_age_seconds):
        return empty_egress(spec, "stale", stamp)
    return {"id": spec.id, "name": spec.name, "kind": spec.kind, "probe_scope": spec.probe_scope,
            "state": "known" if health != "unknown" else "unknown", "health": health,
            "observed_at": stamp, "latency_ms": latency, "reason_code": reason, "source": "supervised_probe"}


def _route(data: Any, spec: RouteSpec, generated: int, now: int, config: TelemetryConfig) -> RouteView:
    row = obj(data, {"id", "source", "observed_at", "selected_egress_id", "reason_code"},
              {"id", "source", "observed_at", "selected_egress_id"})
    if row["id"] != spec.id or row["source"] != "supervised_selector":
        fail()
    stamp = _stamp(row["observed_at"], now)
    selected = row["selected_egress_id"]
    reason = None if row.get("reason_code") is None else choice(row["reason_code"], SELECTOR_REASONS)
    if selected is not None:
        selected = identifier(selected)
        if selected not in spec.egress_order or reason == "no_healthy_egress":
            fail()
    if not _fresh(stamp, generated, now, config.max_age_seconds):
        return empty_route(spec, "stale", stamp)
    fallback: FallbackState
    if selected is None:
        fallback = "no_egress" if reason == "no_healthy_egress" else "unknown"
    else:
        fallback = "primary" if selected == spec.egress_order[0] else "fallback"
    return {"id": spec.id, "name": spec.name, "egress_order": list(spec.egress_order),
            "state": "unknown" if fallback == "unknown" else "known",
            "selected_egress_id": selected, "fallback_state": fallback, "observed_at": stamp,
            "reason_code": reason, "source": "supervised_selector"}


def _indexed(data: Any, allowed: set[str], limit: int) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for entry in rows(data, limit):
        if not isinstance(entry, dict):
            fail()
        id_ = identifier(entry.get("id"))
        if id_ not in allowed or id_ in result:
            fail()
        result[id_] = entry
    return result


def _combined(states: list[State]) -> State:
    if not states:
        return "unknown"
    if all(state == "known" for state in states):
        return "known"
    if any(state in ("known", "partial") for state in states):
        return "partial"
    if any(state == "stale" for state in states):
        return "stale"
    return "unknown"


def _capabilities(config: TelemetryConfig, host: HostView, egresses: list[EgressView],
                  routes: list[RouteView]) -> dict[str, Capability]:
    connector = [e for e in egresses if e["probe_scope"] == "connector"]
    egress = [e for e in egresses if e["probe_scope"] == "egress"]
    return {
        "host_metrics": {"supported": config.enabled and config.host_metrics, "state": host["state"]},
        "connector_health": {"supported": config.enabled and bool(connector),
                             "state": _combined([e["state"] for e in connector])},
        "egress_health": {"supported": config.enabled and bool(egress),
                          "state": _combined([e["state"] for e in egress])},
        "route_selection": {"supported": config.enabled and bool(routes),
                            "state": _combined([r["state"] for r in routes])},
    }


def _assemble(config: TelemetryConfig, snapshot_state: SnapshotState, generated_at: int | None,
              host: HostView, egresses: list[EgressView], routes: list[RouteView]) -> TelemetryView:
    return {"schema_version": SCHEMA_VERSION, "mode": "read_only", "snapshot_state": snapshot_state,
            "generated_at": generated_at, "capabilities": _capabilities(config, host, egresses, routes),
            "host": host, "egresses": egresses, "routes": routes, "system_actions": False}


def unavailable(config: TelemetryConfig, state: SnapshotState = "unavailable") -> TelemetryView:
    return _assemble(config, state, None, empty_host(),
                     [empty_egress(s) for s in config.egresses], [empty_route(s) for s in config.routes])


def render_snapshot(config: TelemetryConfig, data: dict[str, Any], now: int) -> TelemetryView:
    """Validate a producer bundle, then render exclusively typed known fields."""
    root = obj(data, {"schema_version", "generated_at", "host", "egresses", "routes"},
               {"schema_version", "generated_at"})
    if type(root["schema_version"]) is not int or root["schema_version"] != SCHEMA_VERSION:
        fail()
    generated = _stamp(root["generated_at"], now)
    host = _host(root.get("host"), generated, now, config)
    egress_data = _indexed(root.get("egresses", []), {s.id for s in config.egresses}, MAX_EGRESS)
    route_data = _indexed(root.get("routes", []), {s.id for s in config.routes}, MAX_ROUTES)
    egresses = [_egress(egress_data[s.id], s, generated, now, config) if s.id in egress_data else empty_egress(s)
                for s in config.egresses]
    routes = [_route(route_data[s.id], s, generated, now, config) if s.id in route_data else empty_route(s)
              for s in config.routes]
    state: SnapshotState = "fresh" if now - generated <= config.max_age_seconds else "stale"
    return _assemble(config, state, generated, host, egresses, routes)


class TelemetryAdapter:
    """Only operator config and the configured local snapshot; no I/O on init."""
    def __init__(self, config: TelemetryConfig) -> None:
        self.config = config

    def snapshot(self, *, now: int | None = None) -> TelemetryView:
        if not self.config.enabled:
            return unavailable(self.config, "disabled")
        if self.config.snapshot_path is None:
            return unavailable(self.config, "invalid")
        clock = int(time.time()) if now is None else now
        try:
            int_range(clock, 1, MAX_TIME)
            data = read_local_snapshot(self.config.snapshot_path, self.config.expected_uid)
            return render_snapshot(self.config, data, clock)
        except TelemetryError as exc:
            return unavailable(self.config, "unavailable" if str(exc) == "unavailable" else "invalid")
        except (ValueError, TypeError, RecursionError, OverflowError):
            return unavailable(self.config, "invalid")


def read_telemetry(config: Mapping[str, Any] | None = None, *, now: int | None = None) -> TelemetryView:
    """API boundary: pass only static operator config, never request JSON."""
    try:
        typed = TelemetryConfig.from_mapping(config)
    except (TelemetryError, TypeError, ValueError):
        return unavailable(TelemetryConfig(), "invalid")
    return TelemetryAdapter(typed).snapshot(now=now)
