# Managed controller P0 (isolated foundation, not an installer)

This separate opt-in Linux daemon owns **only** its own loopback TCP Xray process. It is not deployed by bootstrap/install/update/uninstall, not integrated into the web application in this commit, and **does not carry qWDTT traffic yet**. No 3x-ui/shared Xray, nginx, host routes, DNS, firewall, sysctl, WARP, public ports, or existing service configuration is modified. No external health probe, user logs or user network destinations are collected. A missing controller is unavailable, not a synthetic healthy one.

## Authority and scope

The production entrypoint requires root and an operator-provisioned, dedicated network namespace, exactly /run/netns/qwdtt-managed-controller. Its namespace inode must match the running process and differ from PID 1's namespace. The daemon does not create, enter or configure namespaces or set up handoff. Its Xray sidecar is its own child process, not a systemctl target; it starts under the dedicated unprivileged qwdtt-managed-runner account, with no inherited supplementary groups or environment secrets. Binary path is fixed /opt/qwdtt-managed-controller/bin/xray, SHA-256 pinned by owner policy, with trusted root-owned non-writable ancestors. Both pinned Xray and the fixed systemctl executable must lack setuid/setgid and any file capability xattr; ambiguous metadata is refused. Operator owns and verifies any required GeoIP/GeoSite assets in the same private binary directory. No download code. It never uses an arbitrary path, shell or service name from requests.

Root:runner-group 0750 state directory /var/lib/qwdtt-managed-controller contains owner policy/state/journal (0600) and runtime/candidate JSON (0640, runner group). Descriptor-relative file operations reject symlinks, non-regular files, wrong owner/mode, hardlinks, oversized JSON; atomic replacements sync file and directory. Exclusive daemon lock prevents another daemon; operation lock is nonblocking, so concurrent mutation returns busy rather than racing. Root operator must use the same cooperative locking model; no protection against malicious host root.

The only API is a fixed Unix-domain socket /run/qwdtt-managed-controller/control.sock, root:qwdtt-panel 0660 under an operator-provisioned root:qwdtt-panel 0750 directory. Linux SO_PEERCRED allows exact qwdtt-panel UID or root; group membership alone is not sufficient. No TCP admin listener. The runner must have a distinct non-root dedicated primary UID/GID, no supplementary NSS groups, no shared/aliased UID/GID or group members, and must not be a member of the panel group. P0 accepts *root local owner* apply/rollback transactions for this owned sidecar only. **Panel peer apply and rollback are unconditionally refused (handoff_unverified)**, including if local listener is healthy. This is a hardcoded P0 restriction: no configuration or request can flip it. A future release needs independently verified qWDTT-specific traffic handoff and security review before widening API authority. Web/UI must also require true handoff_verified and exact capability, not merely a running socket.

## Owner policy and initial provisioning contract

No installer/service is supplied in this release. Do not follow these as production steps before a separate integration review. On a new dedicated test host, an owner would provision:

- root-owned private fixed binary and reviewed assets (no shared host binary replacement), exact hash from trusted publisher;
- two distinct dedicated qwdtt-managed-runner and qwdtt-panel accounts, no credentials/group sharing;
- above fixed root-owned directories and a dedicated netns with own restricted connectors and explicit isolated network policy; no host route changes by the daemon;
- owner policy.json (0600) manually populated with reviewed inventory. Example **synthetic** schema:

    {
      "version": 1,
      "listen_port": 17890,
      "egress": [{"name": "edge-a", "kind": "socks", "port": 1081}],
      "geoip": [],
      "geosite": [],
      "initial_plan": {"default":"direct","rules":[]},
      "xray_sha256": "<exact reviewed 64 lowercase hex digest>"
    }

The inventory is immutable while serving. All SOCKS/HTTP/WARP connector addresses are fixed 127.0.0.1 in the dedicated namespace. The inventory is owner-provisioned, not probed, installed or edited by the web panel; WARP registration/setup is not implemented. Direct/block built-ins are available only in the dedicated namespace. No credentials in policy. Traffic handoff, connector namespace placement and restrictions (including what direct may reach) belong to separate review.

Owner-only initialization in that namespace must be supervised by the fixed qwdtt-managed-controller.service unit (its own MainPID or the initialization ControlPID), never an unsupervised shell invocation. The unit would invoke:
    python3 -m wdtt_panel.managed_controller initialize

This validates the first compiled candidate with the pinned binary run -test and creates only its own state/runtime. It refuses to overwrite an existing or partial installation. Serving must be the fixed unit MainPID and would invoke:
    python3 -m wdtt_panel.managed_controller serve

The fixed isolated service unit must set the exact NetworkNamespacePath, manage the protected RuntimeDirectory, set NoNewPrivileges=yes and KillMode=control-group, limit starts and resources, and protect unrelated private paths. Before opening state, the daemon checks actual kernel NoNewPrivs=1, fixed cgroup membership and trusted read-only systemctl show of that exact unit (Id, PID, KillMode, NoNewPrivileges; max 3 seconds, 4 KiB). It refuses absent/wrong metadata; child launch rechecks actual NoNewPrivs. No systemctl mutation. Do not start it directly in an unsupervised process. Do not install such a unit now or adapt existing qWDTT/3x-ui units. The daemon requires its own child/process visibility for listener ownership; if Linux security policy prevents that, fail closed, do not broaden privileges blindly.

Readiness is **local listener only**: child PID alive, /proc child socket inode owns exact IPv4 loopback listener, SOCKS no-auth greeting accepted. No SOCKS destination is sent. No health claim of actual routing, country, latency, qWDTT/UDP traffic or external connector availability. The separate lab only proves synthetic localhost route selection, not deployment. Root owner capability may be ready for local sidecar transactions but handoff_verified always false.

## Exact socket contract v1

One UTF-8 compact JSON object followed by a single newline per connection, response also one newline. Request max256 KiB, normalized plan max64 KiB, bounded read deadline 2s; local read/preview timeout 3–5s, owner transactions allow up to 35s (no automatic retry, check status after uncertainty). Runtime validation timeout6s; process termination and startup bounded; listener handshake loop bounded. No arbitrary request fields accepted.

All requests contain version:1 and operation string:

| operation | additional fields | result |
|---|---|---|
| capabilities / status | none | below capability |
| current | none | revision, state_hash, plan, connectors |
| preview | plan | revision, state_hash, candidate_hash, plan, diff:{before,after}, changes |
| rollback_preview | none | same as preview for previous generation, or no_previous |
| apply / rollback | plan, revision, state_hash, candidate_hash, approve:true | same as current, only local root peer eligible |

Envelope success {"ok":true,"result":{...}}; failure {"ok":false,"error":"fixed_code"}. Unauthorized peer receives no response. Invalid/unknown request, IO failure or missing socket is unavailable. Result current revision is safe integer, hashes 64 lowercase hex. Plan is only {"default":"direct","rules":[{"egress":"edge-a","domains":["example.test"],"cidrs":[]}]}. Names are allowlisted existing connectors plus direct/block. Unknown fields, duplicate selectors, invalid ordinary domains/CIDRs, Geo categories not explicitly owner allowlisted rejected. At most64 rules, at most128 per selector type per rule, first-match order, TCP AsIs behavior from managed_setup. Connector summaries contain only name and kind, no local endpoint ports, policy paths, credentials, command or raw config. Preview is pure (no Xray command, config writes or actual apply). Preview hashes normalized candidate and owner policy, current hash covers state/revision/previous. Apply compares both and requires literal true approval; no-op does not restart or increment revision. Rollback revalidates exact previous candidate and increments revision.

Capability fields:
- provided (true only from responding controller), apply, preview, rollback
- scope: qwdtt-owned-tcp, health_scope: local_listener, handoff_verified: false
- reason_code: ready (root owner only), handoff_unverified (healthy panel peer), controller_unavailable, health_gate_failed, rollback_failed

Error codes: invalid_request, invalid_plan, invalid_policy, controller_unavailable, stale_state, candidate_mismatch, approval_required, health_gate_failed, rollback_failed, busy, no_previous, handoff_unverified. Client must fail closed on malformed/unknown response. Never treat a local socket receipt, operator config value, or a stale capability as verified handoff. Route development is incomplete without that separate proof.

## Transaction, backup and recovery

1. Confirm exact revision/state and candidate hashes; validate new compiled candidate using only pinned Xray binary run -test under dedicated UID.
2. Persist/fsync private prepared journal with previous and proposed state before replacing runtime. All runtime/config writes are atomic file replacement with directory fsync. Journal is private last-good backup during transaction. No request-derived path or shell.
3. Restart only the owned child; confirm exact child listener and greeting. Persist new state then committed journal; success only after durable commit. Previous plan is retained for explicit CAS rollback. A healthy local listener is not external health.
4. On candidate health or IO error, revert prior bytes/state and validate/restart previous child once. Failed restoration retains journal, exposes rollback_failed and stops own child; no automatic retry.
5. On startup, prepared journal recovers previous generation only if both on-disk state/config belong to recorded versions; committed journal restores committed generation only if exact bytes/state coherent. Reject unknown drift. Crash before initial complete state requires explicit operator action. Journal cleanup after durable commit is conservative; if response uncertain, refresh, never auto-retry.

Rollback/uninstall of this *future* controller is limited to its own daemon, child, state and socket after root confirms no traffic handoff depends on it. Keep prior state, policy and verified backup private; stop only that daemon and its child. Do not touch other services or routes. No deployment/uninstall script here.

## Test evidence and limits

    python3 -B -m unittest discover -s tests -p test_managed_controller.py -v

Windows: 6 pure tests pass, 16 POSIX tests skip. Dot cloud Linux UID1000: all 22 pass, real POSIX flock, strict mode/symlink, atomic file+directory fsync and journal recovery; actual SO_PEERCRED accepted same UID and denied mismatched allowlist UID. The synthetic executable is **not Xray**; it proves actual owned process change, exact local listener health, failed-start rollback and foreign-listener rejection only. Hardening tests include actual file mode checks, simulated capability metadata, kernel/supervisor/account refusal paths, and an actual bounded pipe with a synthetic subprocess instead of systemctl. Cloud lacks CAP_NET_ADMIN/CAP_SYS_ADMIN; no root production entrypoint or actual systemd unit/netns was tested.

Separate real Xray lab performed on the same unprivileged cloud, outside the production controller entrypoint: [official release v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) Linux amd64 ZIP SHA256 b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 and its .dgst SHA256 3f691231a7faed9c1c8491dbb4ebee1b4b5cf88410234ad9d885e459f861615d matched publisher [asset digests](https://github.com/XTLS/Xray-core/releases/expanded_assets/v26.11.9); extracted binary SHA256 e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d, version 26.11.9 commit676eaf6 Linux/amd64. Two independent localhost SOCKS fixture connectors mapped only synthetic domains/IP to two separate localhost HTTP targets. Actual requests distinguished default, domain, CIDR and block rules; CAS changed observed target markers, stale CAS denied, invalid Geosite rejected by real Xray -test, explicit rollback restored markers, and controlled injected candidate health failure restored prior real Xray marker routing. This proves local TCP routing of the compiled config and controller transaction, not actual qWDTT/TURN traffic, real external egress, country, UDP or handoff. No external traffic other than official artifact download. Binary and temporary lab removed. No live server access/push/deploy. P0 panel mutation remains disabled.