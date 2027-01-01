# Attached admin mode (qWDTT native v1.5.1)

This is an opt-in **panel-only** mode for an **already configured, reachable HTTPS
native admin API**. It is not a deployment mechanism. Do not run `bootstrap.sh`,
`install.sh`, `update.sh`, or the Android deploy wizard on a shared working
host to enable this mode. This implementation installs nothing, starts/stops
nothing on the VPS, changes no 3x-ui/Xray/WireGuard/firewall/sysctl/nginx files,
and never uses the legacy root helper.

This is a candidate for 0.14.0, not a stable installer release. The package version remains 0.13.0 until release packaging is prepared separately. The attached mode does not install or activate the native API.
The authenticated HTML identifies the deployment mode before the UI starts. An ambiguous
capability error (including HTTP 409) does not activate the legacy UI. The attached
dashboard pauses polling after failure and requires a manual refresh before another
write with an unknown outcome. Browser forms omit legacy ports.

The attached users view sorts by name, received/sent/total bytes, device count,
active-device count, expiry and access status, with unknown values last in
both directions. The stock API exposes neither last-online history nor a
manual device-bind operation: a device binds when its issued profile first
connects. Bulk controls keep selection limited to visible rows, explicitly
confirm each batch, and call only the existing per-user routes sequentially
(up to 100 operations; bulk creation up to 10 users and remaining reported
password capacity). They stop at the first error, report the confirmed count,
and require a manual list refresh before further changes; no automatic replay.
Every successful write must also confirm the intended opaque ID and action state
(or a distinct new ID on creation); requested expiry is checked against the
request interval with bounded clock skew (up to five minutes), and requested
VK hash presence is checked without exposing its value. A malformed receipt
is an unknown outcome. A malformed or missing current attached capability
declaration never reuses previous rights; the view pauses instead.
Management observations expire after 120 seconds from the beginning of the
last fully successful overview + users refresh. Monotonic time is the anchor;
wall-clock jumps can shorten but not extend this lifetime. Expiry disables
or removes mutation controls and stops a batch before its next write. A
long-open form cannot send a stale write: close it, manually refresh and
reconcile before preparing a new operation. Local read-only telemetry has
its own observation-specific deadlines and does not restore management rights.


## Configuration

Existing `mode` omitted (or `"legacy"`) retains 0.13.0 behavior and endpoints.
Explicit `"attached"` activates the independent adapter; malformed/unknown
configuration fails closed rather than reverting to legacy. Example addition
to the existing panel JSON (all ordinary panel authentication/base-path
settings remain required):

```json
{
  "mode": "attached",
  "attached_admin": {
    "url": "https://127.0.0.1:12345",
    "token_file": "/private/panel/native-admin.token",
    "cert_sha256": "<64 lowercase hex characters, SHA-256 of exact DER certificate>",
    "peer": "vpn.example.test:56000",
    "raw_port": 56003,
    "timeout": 5
  }
}
```

The example admin port is a placeholder for a previously secured HTTPS
endpoint; do not assume port 56002 (it may be used for Direct). It must
be reachable from the panel, not publicly exposed. If native admin is currently
disabled, the panel cannot attach until that is separately configured by the
owner. This work does not enable it. No URL login, query or path is accepted.

Trust the exact pre-verified SHA-256 DER certificate pin, or configure
`ca_file` with an absolute trusted CA PEM path, or omit both to use the OS trust
store (hostname and certificate validation). If pin and CA are both supplied,
both are required. No auto-trust / TOFU / insecure fallback. A mismatched pin
aborts before HTTP authorization headers are sent. TLS 1.2 minimum.
Certificate rotation requires an operator-confirmed trust update.

`token_file` is an absolute private regular file containing the native admin
bearer token (ASCII, at least 16 characters, no internal whitespace). The
panel reads it server-side only; rotate the file without embedding a token
in config JSON, source, argv, URL or the UI. On POSIX allow only owner access
or owner with group-read (e.g. root:panel-group 0640), never other access,
group-write or group-execute. Restrict Windows ACLs similarly. The panel
accepts fixed endpoints only, has an I/O timeout (1–20 seconds), bounded
response size, no redirects and no automatic retries; after ambiguous
mutation failures, inspect the refreshed list before retrying.

`peer` is the explicit externally published DTLS address (host[:port]).
`raw_port` and `direct_port` are optional **trusted external mappings**:
omit either unless actually published. They are exported only if native API
reports that listener supported. They can differ from internal native listener
ports. No actual relay/reachability is inferred from configuration alone.
The optional legacy native per-user port tuple may refer to internal ports;
it is not exported or reused to build profiles.

For a separate local panel instance entry point, set `WDTT_PANEL_CONFIG` and
`WDTT_PANEL_STATE` to an isolated config/database and use
`python -m wdtt_panel.app` with the existing secure HTTPS frontend already
configured separately. Do not use the legacy installer. This is development
documentation, not an instruction to apply any change to a live shared VPS.

## Contract

Cookie route prefix is `/<base>/api/` (existing panel session; valid CSRF header
for every POST). The same explicit attached routes are also available at
`/<base>/api/v1/` through the existing authenticated panel bearer session.
All valid responses are no-store JSON `{"ok":true,"result":...}`. Errors are
safe fixed messages with `{"ok":false,"error":"...","code":"..."}`; native
response errors/credentials are never reflected.

| Method and route (after prefix) | Body / result |
| --- | --- |
| GET `attached/capabilities` | mode, capabilities, metrics availability, reference password limit; no network call |
| GET `attached/overview` or `overview` | same fields plus deployment object, native API readiness and generated user/bound slot/active-device counts |
| GET `attached/users` | sanitized generated profile rows only |
| POST `attached/users/create` | `{label?,vk_hash?,days?,max_devices?,ports?}`; generated opaque user row |
| POST `attached/users/update` | `{id,label?,vk_hash?,days?,max_devices?}`; at least one update field; normalized row |
| POST `attached/users/activate`, `deactivate` | `{id}`; normalized row |
| POST `attached/users/delete` | `{id}`; `{id,deleted:true}` |
| POST `attached/users/unbind-device` | `{id,device_id}`; opaque IDs; normalized row |
| POST `attached/users/profile` | `{id}`; one deliberately requested private client profile |

Capabilities result:
```json
{
  "mode": "attached",
  "capabilities": {
    "users": {"list": true, "create": true, "update": true, "activate": true,
      "deactivate": true, "delete": true, "unbind_device": true, "export_profile": true},
    "metrics": {"host": false, "route_health": false, "relay_health": false,
      "traffic_counters": true, "quotas": false, "speed": false},
    "system_actions": false
  },
  "metrics_available": false,
  "generated_password_limit": 10,
  "limit_source": "stock v1.5.1",
  "native_get_may_cleanup_expired": true
}
```

Overview adds `deployment:{mode,capabilities,metrics_available:false}`,
`admin_api_reachable`, optional safe `admin_api_error_code`, and `users`,
`devices`, and `active_devices` (aggregate of native counters/slots, not host
users or a tunnel-health probe). On native failure these counts are null.
`stats`, `host_metrics`, `tunnel_health`, and `quota` are always null.
No quota, speed, route country, machine resources, current VPN health,
historical traffic or total capacity is invented. Native byte counters can
be null, and no panel-side accumulating traffic database is written.

List result `{mode,users:[...],password_limit:10,limit_source:"stock v1.5.1"}`.
Rows contain:
- `id`, `label`, `vk_hash:null`, `vk_hash_present:boolean`,
  `ports:null`, `legacy_ports_present:boolean`
- `max_devices:int`, `device_ids:[opaque IDs]`, `expires_at:int`,
  `is_deactivated:boolean`
- `down_bytes:int|null`, `up_bytes:int|null`, `active_devices:int|null`
- `raw_port:int|null`, `direct_port:int|null` (public configured mappings),
  `native_raw_supported:boolean`, `native_direct_supported:boolean`.

IDs are HMACs of native values under the private panel session secret, not
native passwords/device identifiers; rotating that secret invalidates IDs.
UI display of labels must use ordinary HTML escaping/text content. Native
passwords, shared diagnostic key, VK hashes, and raw device IDs are never
listed or saved by the panel. Actions look up the opaque ID in a fresh
authorized native list; there is no secret cache.

Profile export result is `{id,name,qwdtt_url,peer,rawPort,directPort,workersPerHash:9,
listenPort:9000,expires_at}`. The qWDTT URL contains the selected generated
account's connection password and configured VK hashes if any; treat it as
private, never log or share publicly. No `dk` or other shared diagnostic
secret is exported, even on this deliberate per-user export. Raw/direct
parameters are omitted unless mapped externally and supported natively.

Native days are strictly 1–365, not unlimited: create omission defaults to
30 upstream; update omission leaves expiration unchanged; explicit update
resets expiry from now (not extends the previous expiry). `max_devices` is
positive up to adapter safety bound 65535, independent of upstream generated
password limit. Stock v1.5.1 limits generated passwords to 10 (source constant,
not separately verified server capacity), and API conflicts are respected.
Optional ports on creation are validated legacy DTLS,WG,TUN metadata; they
are never used to publish client ports. Native update does not support ports,
password replacement, unlimited expiry or quotas. All fields are fully
validated before native GET/POST (native update can partially mutate an entry
before rejecting a later invalid field), unknown fields are rejected, and
`vk_hash:""` explicitly clears hash whereas omission leaves it unchanged.

Every other legacy API route is blocked with 409 in attached mode, including
all local service/system operations, backups, logs, certificate actions,
Xray/WARP/cascade, traffic/quota controls, old Android aliases and all-profile
subscription exports. Legacy public `/client/*` returns 404. The public
`api/v1/info` advertises only the attached capability set, not any server
secret or token configuration. Old Android consumers remain unchanged in
legacy mode; attached mode requires an aware client and does not masquerade
as the legacy full capability backend. No installation/service action exists
in attached mode. GET native list itself can remove expired native entries
and save its DB; it is **not strictly read-only** despite the absence of local
panel changes. Native mutations occur only on intentional authenticated POSTs.

## Verification

Run the independent mock TLS/WSGI tests with
`python -m unittest discover -s tests -p test_attached_admin.py -v`.
Tests create a disposable self-signed loopback cert using OpenSSL and never
contact a real VPS. The test private key and mock secrets are generated in a
temporary test directory; no key is committed. Both pin and CA validation,
no auth header on pin mismatch, login/CSRF/bearer, mutation semantics, redaction,
no legacy root helper, and explicit external port export are covered.
No real native server or phone connection was tested by this backend task.

## Local panel audit retention and login memory

The rate limiter retains at most 4096 fixed-length failed-address buckets, with at most eight timestamps each over a 15-minute monotonic window. Empty checks allocate no bucket; expired entries are swept periodically. At capacity, unknown keys fail closed rather than evicting active failed-attempt histories. Existing trusted reverse-proxy assumptions and the login endpoints are unchanged.

By default all existing and new audit records are retained; startup does not delete history. The 200-row API view is only a display limit. On a dedicated or attached panel whose owner explicitly chooses to keep a bounded logical audit history, first back up the panel database and then add this optional **local config** section:

```json
"audit_retention": {"mode":"keep_latest", "max_rows":10000}
```

The limit is an integer 200–100000. At the next successful local audit insert, the same SQLite transaction retains only the latest configured rows (including existing history); this is deliberate oldest-row rotation, not an archive, and cannot restore removed events. Other tables and schema are unchanged. Remove the entire section to preserve all subsequent rows. SQLite is not vacuumed automatically, so disk space already allocated may not shrink. Without explicit opt-in the audit table remains unbounded; administrators who require archival should back it up separately. No production config is changed by this source update.
