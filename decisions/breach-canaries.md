- C-breach-canaries [security] Breach canaries are default-off behind `SCRO_PROXY_BREACH_CANARIES=on`, alert by default, and enforce only via passkey opt-in — rolls out safely with zero disk or hot-path cost when off, and prevents false-positive blocks, oracle leaks, or approval push starvation when on.

Default-off rollout gate: `SCRO_PROXY_BREACH_CANARIES=on|off` (default `off`).
When `off`, `scro-proxy` skips opening `internal/canaries` (creating zero
`canary-meta.key`, `canaries.json`, or `security-incidents.json` files), leaves
canary interfaces untyped `nil`, returns `404 breach_canaries_disabled` on
`/v1/canaries`, canary actions, and `/v1/forwarder/canary-*`, returns
`200 {"events":[]}` on `GET /v1/canary-events`, and hides all canary UI in the
Vault page.

Calibrated CONNECT anomaly signals (`anomaly.key_proof` and `anomaly.source_cidr`)
fire only after a current bearer token authenticates and always remain alert-only.
Signature verification runs before checking subsession `ExpiresAt` so expired valid
proofs count as diagnostics instead of incidents.

State lives outside `devices.json` in `security-incidents.json` and `canaries.json`
sealed with `canary-meta.key` (32 bytes, mode `0600`, usable while locked). Gate
consumes `GET /v1/canary-events` through an isolated queue (`0053_canary_alerts.ts`,
max `6` sends per 60 s vault-wide and `2` per 10 min per machine) so floods cannot
starve approvals or R21 device notices.

Opt-in first-party decoys (`scrofw_s_…`, `scro_…`, `scro-…`) reuse real samplers
with zero `_c_` marker, store only disjoint HMAC-SHA256 digests, activate via 2-phase
`prepared -> active -> retired` receipts through dropped-privilege `user-home.ts`,
and expose zero `scro doctor` oracle. Response policies (`alert`, `block_session`,
`block_machine`, `lock_vault`) are mirrored in `canaries.json` and checked by
`verification/tla/CanaryResponse.tla`.
