# Optional authenticated managed-controller bridge (source candidate)

The attached panel continues to use the stock native qWDTT API. The new bridge is **not** an installer, a routing handoff, or permission to operate a host. Existing standalone and attached features remain separate.

In an already owner-provisioned deployment, a root-owned, non-symlink panel configuration under root-owned non-writable ancestry can opt in using only:

```json
{"managed_controller":{"enabled":true}}
```

This does not create or start a daemon and does not permit mutations. The bridge only contacts the fixed Linux Unix socket described in the controller contract, requiring root peer credentials, root-owned ancestry, the expected socket owner/group/mode and a stable inode. No endpoint, path, command, port or connector is accepted from a browser. Other platforms or unreachable controllers report unavailable.

Authenticated browser endpoints under `api/attached/managed/`:
- GET capabilities, status, current, rollback-preview
- POST preview (plan only), apply, rollback (same preview plan, revision, state hash, candidate hash, explicit approval)
- POST browser sessions require the existing CSRF check; bearer API requires authenticated bearer session.

The P0 controller cannot prove live qWDTT traffic handoff. **Apply and rollback are disabled and denied server-side** when `handoff_verified` is false, even if an owner reports local readiness. Preview and previous-plan inspection do not alter the host. A future controller with independently verified owned handoff can expose the same exact contract. UI-confirmed preview and fresh capability checks are required; the controller remains the revision authority. Unknown or ambiguous mutation results require manual refresh; there is no automatic retry.

Browser tests exercise a synthetic verified controller and the actual local WSGI API, not a production handoff. Local listener status is not a confirmation of real tunnel health.
