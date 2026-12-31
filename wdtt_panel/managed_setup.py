"""Opt-in local egress planner. Never modifies host networking or panel files."""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

MAX_INPUT = 256 * 1024
MAX_STATE = 2 * 1024 * 1024
LOCAL = "127.0.0.1"
TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
LABEL = re.compile(r"[A-Za-z0-9_-]{1,32}\Z")
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z", re.ASCII)


class PlanError(ValueError):
    pass


def strict_object(value, allowed, required=()):
    if not isinstance(value, dict) or set(value) - set(allowed) or set(required) - set(value):
        raise PlanError("Unexpected or missing fields")
    return value


def port(value):
    if type(value) is not int or not 1024 <= value <= 65535:
        raise PlanError("Ports must be integers 1024..65535")
    return value


def label(value):
    if not isinstance(value, str) or not LABEL.fullmatch(value):
        raise PlanError("Use 1..32 ASCII letters, digits, _ or - for route names")
    return value


def domain(value):
    if not isinstance(value, str) or len(value) > 253:
        raise PlanError("Invalid domain")
    # Only ordinary domain suffix matches. No regexp, geosite or free-form Xray objects.
    result = value.lower().rstrip(".")
    if len(result) > 253 or not DOMAIN.fullmatch(result):
        raise PlanError("Use a domain such as example.org (IDNs in ASCII/punycode)")
    try:
        ipaddress.ip_address(result)
    except ValueError:
        return result
    raise PlanError("Use cidrs for an IP address")


def network(value):
    if not isinstance(value, str) or "%" in value or "/" not in value:
        raise PlanError("Use a valid CIDR")
    try:
        result = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise PlanError("Use a valid CIDR") from exc
    if result.prefixlen == 0:
        raise PlanError("Catch-all routes belong in default")
    return str(result)


def sequence(value, limit, field):
    if not isinstance(value, list) or len(value) > limit:
        raise PlanError(f"Invalid {field} list")
    return value


def normalize(raw: dict[str, Any]) -> dict[str, Any]:
    raw = strict_object(raw, {"version", "mode", "listen_port", "default", "egress", "rules"},
                        {"version", "mode", "listen_port", "default", "egress", "rules"})
    if type(raw["version"]) is not int or raw["version"] != 1 or raw["mode"] != "standalone":
        raise PlanError("Managed routes require explicit standalone mode, schema version 1")
    listen = port(raw["listen_port"])
    names = {"direct", "block"}
    ports = {listen}
    outputs = []
    for item in sequence(raw["egress"], 16, "egress"):
        item = strict_object(item, {"name", "kind", "port"}, {"name", "kind", "port"})
        name, kind, number = label(item["name"]), item["kind"], port(item["port"])
        if name in names or name == "inbound" or number in ports:
            raise PlanError("Duplicate/reserved route name or port")
        if kind not in ("socks", "http", "warp"):
            raise PlanError("Egress kind must be socks, http or warp")
        # No public unauthenticated proxy or arbitrary network destinations.
        names.add(name)
        ports.add(number)
        outputs.append({"name": name, "kind": kind, "port": number})
    default = label(raw["default"])
    if default not in names:
        raise PlanError("Unknown default egress")
    rules = []
    seen = set()
    for item in sequence(raw["rules"], 64, "rules"):
        item = strict_object(item, {"egress", "domains", "cidrs", "geosite", "geoip"}, {"egress"})
        target = label(item["egress"])
        if target not in names:
            raise PlanError("Unknown rule egress")
        domains = [domain(x) for x in sequence(item.get("domains", []), 128, "domains")]
        cidrs = [network(x) for x in sequence(item.get("cidrs", []), 128, "cidrs")]
        geo = {}
        for field in ("geosite", "geoip"):
            if field in item:
                geo[field] = [label(x) for x in sequence(item[field], 128, field)]
        if not domains and not cidrs and not any(geo.values()):
            raise PlanError("A rule needs a domain, CIDR or Geo category")
        # Exact duplicate selectors likely mean a mistaken priority. Overlapping suffixes
        # and CIDRs are intentionally first-match, and are shown in the plan.
        for value in [*(("domain", x) for x in domains), *(("cidr", x) for x in cidrs), *((key, x) for key, values in geo.items() for x in values)]:
            if value in seen:
                raise PlanError("Duplicate selector; check rule priority")
            seen.add(value)
        rules.append({"egress": target, "domains": domains, "cidrs": cidrs, **geo})
    return {"version": 1, "mode": "standalone", "listen_port": listen, "default": default,
            "egress": outputs, "rules": rules}


def compile_config(plan):
    """Xray loopback SOCKS ingress, TCP only; no TPROXY, firewall or system routes."""
    outbounds = [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}]
    for e in plan["egress"]:
        proto = "socks" if e["kind"] == "warp" else e["kind"]
        outbounds.append({"tag": e["name"], "protocol": proto,
                          "settings": {"servers": [{"address": LOCAL, "port": e["port"]}]}})
    rules = []
    for r in plan["rules"]:
        domains = ["domain:" + d for d in r["domains"]] + ["geosite:" + x for x in r.get("geosite", [])]
        ips = r["cidrs"] + ["geoip:" + x for x in r.get("geoip", [])]
        if domains:
            rules.append({"type": "field", "domain": domains, "outboundTag": r["egress"]})
        if ips:
            rules.append({"type": "field", "ip": ips, "outboundTag": r["egress"]})
    rules.append({"type": "field", "network": "tcp", "outboundTag": plan["default"]})
    # Xray's implicit default is its first outbound; order defensively even though
    # every accepted inbound TCP connection hits the explicit catch-all.
    outbounds.sort(key=lambda x: x["tag"] != plan["default"])
    return {"log": {"loglevel": "warning"}, "inbounds": [
        {"tag": "wdtt-local", "listen": LOCAL, "port": plan["listen_port"], "protocol": "socks",
         "settings": {"auth": "noauth", "udp": False}}
    ], "outbounds": outbounds, "routing": {"domainStrategy": "AsIs", "rules": rules}}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def plan_hash(plan):
    return hashlib.sha256(canonical(plan)).hexdigest()


def read_json(path: Path, limit=MAX_INPUT):
    try:
        with path.open("rb") as file:
            data = file.read(limit + 1)
        if len(data) > limit:
            raise PlanError("JSON file too large")
        def object_pairs(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise PlanError("Duplicate JSON key")
                obj[key] = value
            return obj
        return json.loads(data, object_pairs_hook=object_pairs)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PlanError("Cannot read valid JSON") from exc


def _canonical_directory_path(root):
    # Check every existing prefix: even a dangling link or a Windows junction
    # must fail before any directory is created.
    try:
        if any(part.is_symlink() or part.resolve() != part for part in (root, *root.parents)):
            raise PlanError("Use a real private state directory, not a symlink")
    except (OSError, RuntimeError) as exc:
        raise PlanError("Use a real private state directory, not a symlink") from exc


def _mkdir_private(root):
    if os.name == "posix":
        # Open each component relative to its verified parent. Never follow a
        # symlink inserted between preflight and mkdir. Intermediate directories
        # are private too; this is intentionally owner-run only.
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open(root.anchor, flags)
        try:
            for name in root.parts[1:]:
                try:
                    child = os.open(name, flags, dir_fd=fd)
                except FileNotFoundError:
                    try:
                        os.mkdir(name, mode=0o700, dir_fd=fd)
                    except FileExistsError:
                        pass
                    child = os.open(name, flags, dir_fd=fd)
                os.close(fd)
                fd = child
        except OSError as exc:
            raise PlanError("Cannot create a real private state directory") from exc
        finally:
            os.close(fd)
    else:
        # Windows is plan/test-only. Revalidate each component immediately
        # before and after creating it instead of recursively following junctions.
        for part in reversed((root, *root.parents)):
            _canonical_directory_path(part)
            if not part.exists():
                part.mkdir(mode=0o700, exist_ok=True)
            _canonical_directory_path(part)


def secure_dir(root, create=False):
    # Refuse noncanonical paths before writing. Recheck after creation; owner-only
    # state is required on Linux.
    root = Path(root).expanduser().absolute()
    _canonical_directory_path(root)
    if create and not root.exists():
        _mkdir_private(root)
    _canonical_directory_path(root)
    if not root.is_dir():
        raise PlanError("Use a real private state directory, not a symlink")
    s = root.stat()
    if os.name == "posix" and (s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) & 0o077):
        raise PlanError("State directory must be owner-only (0700)")
    return root


def checked_state(root):
    path = root / "state.json"
    if not path.exists() and not path.is_symlink():
        return {"active": None, "previous": None}
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or (os.name == "posix" and
            (s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) & 0o077)):
        raise PlanError("State must be a private regular file (0600)")
    data = strict_object(read_json(path, MAX_STATE), {"active", "previous"}, {"active", "previous"})
    return {k: normalize(v) if v is not None else None for k, v in data.items()}


def atomic_state(root, state):
    fd, filename = tempfile.mkstemp(prefix=".state-", dir=root)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(canonical(state))
            file.flush()
            os.fsync(file.fileno())
        os.replace(filename, root / "state.json")
        if os.name == "posix":
            directory = os.open(root, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        if os.path.exists(filename):
            os.unlink(filename)


def confirmed_state_change(root, action, confirm, proposed=None, expected=None):
    """Only writes own state. Lock prevents races and applies CAS against reviewed state."""
    root = secure_dir(root, create=True)
    lock = root / ".lock"
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise PlanError("State busy; if the writer crashed, check before removing .lock") from exc
    try:
        os.close(fd)
        old = checked_state(root)
        if expected != plan_hash(old):
            raise PlanError("State changed after review; plan again")
        target = proposed if action == "apply" else old["previous"] if action == "rollback" else None
        if plan_hash(target) != confirm:
            raise PlanError("Confirmation hash must match target plan")
        if old["active"] == target:
            return old
        new = {"active": target, "previous": old["active"]}
        atomic_state(root, new)
        return new
    finally:
        lock.unlink()


def describe(plan):
    return None if plan is None else {
        "hash": plan_hash(plan), "listen": f"{LOCAL}:{plan['listen_port']}",
        "default": plan["default"], "egress": plan["egress"], "ordered_rules": plan["rules"]}


def load_state(path):
    if not Path(path).expanduser().exists():
        return {"active": None, "previous": None}
    return checked_state(secure_dir(path))


def state_report(state):
    return {"state_hash": plan_hash(state), "active": describe(state["active"]),
            "previous": describe(state["previous"]), "disable_hash": plan_hash(None),
            "runtime_verified": False, "runtime_note": "Saved plan is not a running route."}


def run_command(argv, timeout=10):
    # A fixed executable + fixed arguments; never shell or user-provided executable.
    executable = shutil.which(argv[0])
    if not executable:
        raise PlanError(f"{argv[0]} not found")
    try:
        return subprocess.run([executable, *argv[1:]], shell=False, timeout=timeout,
                              check=False, capture_output=True, text=True, errors="replace")
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PlanError(f"{argv[0]} unavailable or timed out") from exc


def warp_local_mode(expected_port):
    result = run_command(["warp-cli", "settings"])
    if result.returncode:
        return False
    # Cloudflare's documented WarpProxy on port N status. Unknown output fails closed.
    lines = result.stdout.splitlines()
    return any(re.fullmatch(r"\s*(?:(?:Service )?mode:\s*)?WarpProxy on port\s+" + str(expected_port) + r"\s*",
                            line, re.IGNORECASE) for line in lines)


def probe_proxy(port_number, kind, require_warp=False):
    if require_warp and not warp_local_mode(port_number):
        raise PlanError("WARP client local proxy mode/port not verified; no tunnel change")
    scheme = "http" if kind == "http" else "socks5h"
    result = run_command(["curl", "--disable", "--noproxy", "", "--proxy",
                          f"{scheme}://{LOCAL}:{port_number}", "--silent", "--show-error",
                          "--fail", "--proto", "=https", "--max-time", "8",
                          "--max-filesize", "4096", TRACE], timeout=10)
    if result.returncode or len(result.stdout) > 4096:
        return {"ok": False, "warp": None, "ip": None}
    fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    try:
        ip = str(ipaddress.ip_address(fields.get("ip", "")))
    except ValueError:
        ip = None
    warp = fields.get("warp") if fields.get("warp") in ("on", "plus", "off") else None
    return {"ok": bool(ip) and (not require_warp or warp in ("on", "plus")),
            "warp": warp, "ip": ip, "country_guaranteed": False}


def run_egress(root, plan):
    if not sys.platform.startswith("linux") or os.geteuid() == 0:
        raise PlanError("Run the isolated instance as a regular Linux user, not root")
    for e in plan["egress"]:
        if e["kind"] == "warp" and not probe_proxy(e["port"], e["kind"], True)["ok"]:
            raise PlanError("WARP proxy not verified")
    executable = shutil.which("xray")
    if not executable:
        raise PlanError("Install Xray independently on the standalone host first")
    with tempfile.NamedTemporaryFile(mode="wb", prefix="xray-", suffix=".json", dir=root) as file:
        file.write(canonical(compile_config(plan)))
        file.flush()
        checked = run_command(["xray", "run", "-test", "-c", file.name], timeout=30)
        if checked.returncode:
            raise PlanError("Xray rejected the generated configuration")
        # Foreground process only, no system service or restart. Ctrl+C stops it.
        return subprocess.call([executable, "run", "-c", file.name], shell=False)


def init_plan():
    return {"version": 1, "mode": "standalone", "listen_port": 17890, "default": "direct",
            "egress": [], "rules": []}



def wizard():
    """Simple interactive authoring; only prints JSON and never changes state."""
    print("Standalone loopback-only plan (no installation or network changes).", file=sys.stderr)
    print("Run 'modes' for a new server or attached installation path.", file=sys.stderr)
    def ask(prompt, default=""):
        print(f"{prompt} [{default}]: ", end="", file=sys.stderr, flush=True)
        return input().strip() or default
    def number(prompt, default):
        try:
            return int(ask(prompt, str(default)))
        except ValueError as exc:
            raise PlanError("Enter a numeric port") from exc
    p = init_plan()
    p["listen_port"] = number("Local SOCKS listen port", p["listen_port"])
    while ask("Add a local proxy egress? (y/n)", "n").lower() == "y":
        name = ask("Egress name", "proxy")
        kind = ask("Type (socks/http/warp)", "socks")
        e = {"name": name, "kind": kind, "port": number("Proxy port", 40000 if kind == "warp" else 1080)}
        p["egress"].append(e)
        if len(p["egress"]) > 16:
            raise PlanError("Too many egresses")
    names = ", ".join(["direct", "block", *(e["name"] for e in p["egress"])])
    while ask("Add a route rule? (y/n)", "n").lower() == "y":
        target = ask(f"Egress ({names})", "direct")
        domains = [d.strip() for d in ask("Domain suffixes (comma-separated, blank for none)").split(",") if d.strip()]
        cidrs = [d.strip() for d in ask("CIDRs (comma-separated, blank for none)").split(",") if d.strip()]
        p["rules"].append({"egress": target, "domains": domains, "cidrs": cidrs})
        if len(p["rules"]) > 64:
            raise PlanError("Too many rules")
    p["default"] = ask(f"Default egress ({names})", "direct")
    return normalize(p)


def legacy_fragment(plan):
    """For deliberate import into standalone legacy Managed UI only; never applies."""
    config = compile_config(plan)
    rules = config["routing"]["rules"][:-1]
    # Do not silently route unrelated inbounds; the existing gateway is opt-in.
    for rule in rules:
        rule["inboundTag"] = ["wdtt-gateway-in"]
    return {
        "outbounds": [x for x in config["outbounds"] if x["tag"] not in ("direct", "block")],
        "routing_rules": rules,
        "note": "MERGE into existing Managed settings only on your dedicated WDTT host. "
                "Do not replace existing settings. No default/catch-all is exported; choose explicitly in the UI. "
                "The wdtt-gateway-in tag must already be enabled and verified by the operator."
    }


def preview_plan(raw: bytes):
    if not raw or len(raw) > MAX_INPUT:
        raise PlanError("JSON plan is empty or too large")
    def object_pairs(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise PlanError("Duplicate JSON key")
            obj[key] = value
        return obj
    try:
        plan = normalize(json.loads(raw, object_pairs_hook=object_pairs))
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise PlanError("Invalid JSON plan") from exc
    return {"target": describe(plan), "normalized": plan, "xray_preview": compile_config(plan),
            "legacy_fragment": legacy_fragment(plan), "mutates_host": False,
            "note": "Dry run; no root helper or runtime checks. Review and merge manually."}

def selected(plan, name):
    if name == "inbound":
        return {"port": plan["listen_port"], "kind": "socks"}
    for e in plan["egress"]:
        if e["name"] == name:
            return e
    raise PlanError("Choose a configured egress or inbound")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", default=str(Path.home() / ".wdtt-managed-egress"))
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("modes", help="Choose the installation mode")
    sub.add_parser("init", help="Print a safe starter JSON; redirect into a new file")
    sub.add_parser("wizard", help="Interactive authoring; prints a plan JSON")
    p = sub.add_parser("legacy-fragment"); p.add_argument("file", type=Path)
    p = sub.add_parser("plan"); p.add_argument("file", type=Path)
    p = sub.add_parser("apply"); p.add_argument("file", type=Path)
    p.add_argument("--confirm", required=True); p.add_argument("--expected-state", required=True)
    for action in ("rollback", "disable"):
        p = sub.add_parser(action); p.add_argument("--confirm", required=True)
        p.add_argument("--expected-state", required=True)
    sub.add_parser("status")
    p = sub.add_parser("probe"); p.add_argument("egress")
    sub.add_parser("run", help="Run reviewed plan in foreground on loopback only")
    args = parser.parse_args(argv)
    try:
        if args.action == "modes":
            result = {"legacy": "New standalone VPS: existing bootstrap.sh/install.sh, full panel",
                      "attached": "Already configured native qWDTT API: docs/ATTACHED_ADMIN.md, no host changes",
                      "standalone_managed": "Optional owner-run loopback egress planner, docs/MANAGED_SETUP.md"}
        elif args.action == "init":
            result = init_plan()
        elif args.action == "wizard":
            result = wizard()
        elif args.action == "legacy-fragment":
            result = legacy_fragment(normalize(read_json(args.file)))
        elif args.action in ("plan", "apply"):
            plan = normalize(read_json(args.file))
            if args.action == "plan":
                state = load_state(args.state_dir)
                result = {"review": state_report(state), "target": describe(plan),
                          "xray_preview": compile_config(plan),
                          "note": "Dry run; no installation or host network changes. First matching rule wins."}
            else:
                result = state_report(confirmed_state_change(args.state_dir, "apply", args.confirm,
                                                            plan, args.expected_state))
        elif args.action in ("rollback", "disable"):
            result = state_report(confirmed_state_change(args.state_dir, args.action, args.confirm,
                                                        expected=args.expected_state))
        else:
            state = load_state(args.state_dir)
            plan = state["active"]
            if args.action == "status":
                result = {**state_report(state), "xray_installed": bool(shutil.which("xray")),
                          "warp_cli_installed": bool(shutil.which("warp-cli"))}
            elif plan is None:
                raise PlanError("No saved active plan")
            elif args.action == "probe":
                e = selected(plan, args.egress)
                result = probe_proxy(e["port"], e["kind"], e["kind"] == "warp")
            else:
                return run_egress(secure_dir(args.state_dir), plan)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    except (PlanError, OSError, EOFError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
