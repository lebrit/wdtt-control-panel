"""Optional unprivileged snapshot producer, independent of the Web process.

Samples actual local resources. Consumes only supervisor-published route state,
never probes arbitrary URLs, queries user DNS, invokes commands or changes routes.
A connector status is NOT automatically an end-to-end egress health result.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import tempfile
import time
from pathlib import Path
from typing import Any, Mapping

from .telemetry import (
    MAX_BYTES, MAX_SNAPSHOT_BYTES, SCHEMA_VERSION, TelemetryConfig, TelemetryError,
    _read_local_bytes, _secure_parent_fd, choice, fail, int_range, number, obj, path_value, read_local_snapshot,
    render_snapshot, safe_label, strict_pairs, SCOPES,
)

PROC_STAT = Path("/proc/stat")
PROC_MEMINFO = Path("/proc/meminfo")


def parse_cpu(text: str) -> tuple[int, int] | None:
    """Linux aggregate /proc/stat (exclude guest fields already in user/nice)."""
    try:
        values = next(line.split()[1:9] for line in text.splitlines() if line.startswith("cpu "))
        if len(values) < 4:
            return None
        ticks = [int(value) for value in values]
        if any(value < 0 for value in ticks):
            return None
        idle = ticks[3] + (ticks[4] if len(ticks) > 4 else 0)
        return sum(ticks), idle
    except (StopIteration, ValueError, IndexError):
        return None


def cpu_percent(first: tuple[int, int] | None, second: tuple[int, int] | None) -> float | None:
    if first is None or second is None:
        return None
    elapsed = second[0] - first[0]
    idle = second[1] - first[1]
    if elapsed <= 0 or idle < 0 or idle > elapsed:
        return None
    return round(100 * (elapsed - idle) / elapsed, 2)


def parse_memory(text: str) -> dict[str, int] | None:
    # MemAvailable estimates reclaimable memory; MemFree alone would overstate
    # use. If the kernel doesn't supply MemAvailable, don't invent a metric.
    values: dict[str, int] = {}
    for line in text.splitlines():
        key, sep, remainder = line.partition(":")
        if not sep or key not in {"MemTotal", "MemAvailable"}:
            continue
        parts = remainder.split()
        if len(parts) != 2 or parts[1] != "kB":
            return None
        try:
            values[key] = int(parts[0]) * 1024
        except ValueError:
            return None
    total, available = values.get("MemTotal"), values.get("MemAvailable")
    if total is None or available is None or not 1 <= total <= MAX_BYTES or not 0 <= available <= total:
        return None
    return {"total_bytes": total, "used_bytes": total - available}


def _proc_text(path: Path) -> str:
    """Fixed kernel proc paths only. Bounded even on unusual hosts."""
    try:
        with path.open("r", encoding="ascii", errors="strict") as stream:
            return stream.read(1024 * 1024)
    except (OSError, UnicodeError):
        return ""


def _disk(path: Path | None) -> dict[str, int] | None:
    if path is None:
        return None
    try:
        usage = shutil.disk_usage(path)
        if not 1 <= usage.total <= MAX_BYTES or not 0 <= usage.used <= usage.total:
            return None
        return {"total_bytes": usage.total, "used_bytes": usage.used}
    except (OSError, ValueError):
        return None


def _producer_guard(fixture: bool = False) -> None:
    # Production producer deliberately supports POSIX only. Its file writes
    # and disk counters do not implement Windows native no-reparse handles.
    # A private keyword allows local synthetic unit fixtures, never the CLI.
    if os.name != "posix" and not fixture:
        fail("unsupported_producer_platform")


def collect_host(*, scope: str = "agent_environment", disk_path: Path | None = None,
                 disk_label: str | None = None, interval: float = 0.2,
                 _fixture: bool = False) -> dict[str, Any]:
    """CPU from actual delta, RAM and disk from platform counters only."""
    _producer_guard(_fixture)
    scope = choice(scope, SCOPES)
    delay = number(interval, 0.05, 1)
    if disk_label is not None:
        disk_label = safe_label(disk_label)
    if disk_path is not None and not disk_path.is_absolute():
        fail("invalid_config")
    first = parse_cpu(_proc_text(PROC_STAT))
    if first is not None:
        time.sleep(delay)
        second = parse_cpu(_proc_text(PROC_STAT))
    else:
        second = None
    memory = parse_memory(_proc_text(PROC_MEMINFO))
    disk = _disk(disk_path)
    return {"source": "local_agent", "scope": scope, "observed_at": int(time.time()),
            "cpu_percent": cpu_percent(first, second), "memory": memory, "disk": disk,
            "disk_label": disk_label if disk is not None else None}


def _route_status(config: TelemetryConfig, path: Path | None, expected_uid: int | None,
                  now: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Trusted, read-only status export of independent probes/selector.

    No self-generated health observations. A stale/invalid export is ignored
    rather than replayed with a new collection timestamp.
    """
    if path is None:
        return [], []
    try:
        data = read_local_snapshot(path, expected_uid)
        if "host" in data:
            fail()
        # Validate producer generation and individual records against the
        # configured allowlist, source and probe scope before accepting them.
        validated = render_snapshot(config, data, now)
        if validated["snapshot_state"] != "fresh":
            return [], []
        # At this point raw fields are strictly limited to IDs, enum codes,
        # bounded numbers. Preserve original probe timestamps, never reset them.
        return list(data.get("egresses", [])), list(data.get("routes", []))
    except (TelemetryError, OSError, TypeError, ValueError, OverflowError):
        return [], []


def collect_snapshot(config: TelemetryConfig, *, scope: str = "agent_environment",
                     disk_path: Path | None = None, disk_label: str | None = None,
                     interval: float = 0.2, route_status_path: Path | None = None,
                     route_status_uid: int | None = None, _fixture: bool = False) -> dict[str, Any]:
    _producer_guard(_fixture)
    if not config.enabled or config.snapshot_path is None:
        fail("disabled")
    if route_status_path is not None:
        # Lexical comparison only; never resolve/follow a path before the
        # adapter's descriptor-relative local trust checks.
        if (not route_status_path.is_absolute() or route_status_path == config.snapshot_path
                or (os.name == "posix" and route_status_uid is None)):
            fail("invalid_config")
    if disk_label is not None and safe_label(disk_label) != config.disk_label:
        fail("invalid_config")
    host = collect_host(scope=scope, disk_path=disk_path, disk_label=config.disk_label,
                        interval=interval, _fixture=_fixture) if config.host_metrics else None
    now = int(time.time())
    egresses, routes = _route_status(config, route_status_path, route_status_uid, now)
    data = {"schema_version": SCHEMA_VERSION, "generated_at": now,
            "host": host, "egresses": egresses, "routes": routes}
    # Validate exactly the same schema the consumer sees. No partial write.
    render_snapshot(config, data, now)
    return data


def write_snapshot(config: TelemetryConfig, data: dict[str, Any], *, _fixture: bool = False) -> None:
    """Atomic replacement of only the explicitly configured snapshot file."""
    _producer_guard(_fixture)
    path = config.snapshot_path
    if not config.enabled or path is None:
        fail("disabled")
    if os.name == "posix" and config.expected_uid is not None and os.getuid() != config.expected_uid:
        fail("unavailable")
    now = int(time.time())
    render_snapshot(config, data, now)
    raw = json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_SNAPSHOT_BYTES:
        fail()
    parent = path.parent
    try:
        if os.name == "posix":
            fd = _secure_parent_fd(path, config.expected_uid)
            os.close(fd)
        # Directory creation/permissions are a deployment concern, not a Web or
        # agent side effect. Reject existing symlink target or non-regular file.
        if parent.is_symlink() or not parent.is_dir():
            fail("unavailable")
        try:
            target = path.lstat()
        except FileNotFoundError:
            target = None
        if target is not None and (not stat.S_ISREG(target.st_mode)
                                   or getattr(target, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
            fail("unavailable")
        pending: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(mode="wb", prefix=".telemetry-", dir=parent, delete=False) as stream:
                pending = Path(stream.name)
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            if os.name == "posix":
                pending.chmod(0o640)
            os.replace(pending, path)
        finally:
            if pending is not None:
                pending.unlink(missing_ok=True)
    except OSError:
        fail("unavailable")


def run_once(settings: Mapping[str, Any], *, _fixture: bool = False) -> dict[str, Any]:
    _producer_guard(_fixture)
    data = obj(settings, {"telemetry", "scope", "disk_path", "disk_label", "cpu_sample_seconds",
                         "route_status_path", "route_status_uid"}, {"telemetry"})
    config = TelemetryConfig.from_mapping(data["telemetry"])
    scope = choice(data.get("scope", "agent_environment"), SCOPES)
    disk_path = None if data.get("disk_path") is None else path_value(data["disk_path"])
    disk_label = None if data.get("disk_label") is None else safe_label(data["disk_label"])
    interval = number(data.get("cpu_sample_seconds", 0.2), 0.05, 1)
    status_path = None if data.get("route_status_path") is None else path_value(data["route_status_path"])
    status_uid = data.get("route_status_uid")
    if status_uid is not None:
        status_uid = int_range(status_uid, 0, 2**32-1)
    bundle = collect_snapshot(config, scope=scope, disk_path=disk_path, disk_label=disk_label,
                              interval=interval, route_status_path=status_path, route_status_uid=status_uid,
                              _fixture=_fixture)
    write_snapshot(config, bundle, _fixture=_fixture)
    return bundle


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True, help="Operator-owned local JSON settings file")
    parser.add_argument("--config-owner-uid", type=int, default=0,
                        help="Trusted POSIX owner of protected config file (default root)")
    args = parser.parse_args()
    if os.name != "posix":
        print('{"written":false,"error":"unsupported_producer_platform"}')
        return 2
    try:
        if not args.config.is_absolute():
            fail("invalid_config")
        uid = int_range(args.config_owner_uid, 0, 2**32-1) if os.name == "posix" else None
        raw = _read_local_bytes(args.config, uid)
        settings = json.loads(raw.decode("utf-8"), object_pairs_hook=strict_pairs,
                              parse_constant=lambda _value: fail())
        bundle = run_once(settings)
        # No raw metrics, secrets, file paths or URLs in service logs.
        print(json.dumps({"written": True, "generated_at": bundle["generated_at"],
                          "egress_observations": len(bundle["egresses"]),
                          "route_observations": len(bundle["routes"])}))
        return 0
    except (TelemetryError, OSError, ValueError, TypeError, RecursionError, OverflowError):
        print('{"written":false,"error":"telemetry_unavailable_or_invalid"}')
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
