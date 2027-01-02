# scro security measures

scro separates where credentials are stored, where requests are classified, and
where human approval is signed. This page maps each security layer to its
canonical technical docs in this repository.

For what counts as a vulnerability versus an accepted risk, read the
[threat model](../../THREAT_MODEL.md),
[What scro cannot protect](../../gate/README.md#what-scro-cannot-protect), and
[SECURITY.md](../../SECURITY.md).

## Trust boundaries at a glance

```text
Agent machine                      scro VM (no agent root)                  Approver device
─────────────                      ───────────────────────                  ───────────────
agent process                      scro-ingress-fence (host, 0600 key)      phone / own laptop
  │ scro-* placeholders              ├─▶ vault origin (proxy :8081) ◀───── passkey (WebAuthn)
  │ scrofw_… (loopback only)         └─▶ UI origin    (gate  :3000) ◀───── no WebAuthn
  ▼                                          ▲
token forwarder (_scro / scro)               │ seam secret + signed identity
  │ scro_… + P-256 key proof                 ▼
  └── TLS 1.3 CONNECT (:8080) ───▶ proxy process ── authorize ──▶ gate process
                                     │ encrypted vault (ciphertext at rest)
                                     └── credential attached ──▶ upstream provider APIs
```

- **Agent machine:** holds placeholders (`scro-*`) and, under the default
  token-forwarder setup, a loopback-only secret (`scrofw_…`). It holds no
  upstream credentials and no passkeys.
- **scro VM (or dedicated OS user in laptop mode):** runs the proxy process (vault + `CONNECT` proxy), the gate
  process (classifiers + policy + approvals + SQLite), and, in the host-kit
  deployment, `scro-ingress-fence` and Caddy on `:443`. In single-machine
  [laptop deployment](../../gate/docs/deploy/laptop.md), both processes share
  `scro`/`_scro` over private `0600` Unix sockets while agents run under
  `--confinement=whole-agent`.
- **Approver device:** your phone or your own laptop. Every WebAuthn tap runs
  on the vault origin, never on the UI origin.

## Security layers

Each row summarizes a defense layer and links directly to the canonical doc
that stays the source of truth.

| Layer | Focus | Authoritative repo docs | Status |
|---|---|---|---|
| **Two-wall machine identity & Silicon binding** | OS-user isolation (`_scro`/`scro`), `key_tier` (`secure_enclave`, `tpm2`, `forwarder`), per-CONNECT `Scro-Key-Proof` over TLS 1.3 RFC 8446 §7.5 EKM (`EXPORTER-scro-connect-v1`), 1-tap 8-digit `machine_offer` enrollment, zero IP CIDRs on key-bound tokens, monotonic `scro session` groups, group grants/blocks, and explicit non-attestation note (`key_tier` proves key control, not vendor attestation). | [`docs/design/hardware-machine-identity.md`](../design/hardware-machine-identity.md), [`docs/design/token-forwarder.md`](../design/token-forwarder.md), [`proxy/PRODUCT.md`](../../proxy/PRODUCT.md) | Built |
| **Vault encryption & unlock windows** | Random vault key wrapped by passkey WebAuthn PRF output, ciphertext-only `state.json` at rest, record MAC and state MAC checks, timed in-memory unlock windows, `vault.lock` / `SIGUSR1`, ephemeral HPKE seal key for `scro key add`/`replace` and `scro key import` intake, Google roots and Azure roots held off-machine with memory-only access tokens, and `mcp_oauth` rotated tokens isolated in `oauth_sessions.json`. | [`proxy/PRODUCT.md`](../../proxy/PRODUCT.md), [`proxy/docs/ARCHITECTURE.md`](../../proxy/docs/ARCHITECTURE.md), [`proxy/docs/formats.md`](../../proxy/docs/formats.md), [`proxy/docs/intake.md`](../../proxy/docs/intake.md) | Built |
| **Request-level gates & read-through lookups** | HTTP/REST/GraphQL/git/SigV4/MCP/LLM classification (not command-line parsing), allow/ask/deny rules and locked actions, `request_hash` and `body_hmac` verification, re-check before attach, read-through lookup facts before asking, fetch budgets, mint guard on IAM/STS/SSM/GCP/Azure (`refAzureMintGuard`), network guard SSRF checks, response scrub backstop, 600 s lifetime cap, SIP call check, E2B sandbox-create check, opt-in `llm` gate (default off on direct LLM presets), and `mcp` leaf-trimming and `inputSchema` SHA-256 pinning. | [`gate/docs/ARCHITECTURE.md`](../../gate/docs/ARCHITECTURE.md), [`proxy/docs/ARCHITECTURE.md`](../../proxy/docs/ARCHITECTURE.md), [`docs/design/llm-gate.md`](../design/llm-gate.md), [`proxy/docs/seam.md`](../../proxy/docs/seam.md) | Built (`llm` gate opt-in) |
| **Out-of-band WebAuthn passkeys, known-device confirmation & admission fence** | Separate vault origin vs UI origin (`Permissions-Policy` disables WebAuthn on UI origin), `unlocks` vs `approves only` passkey kinds, WebAuthn `BE`/`BS` (`backup_eligible`) flag verification, number-matched known-device confirmation, explicit `GET /v1/wrapped-vault-keys` carve-out, host-owned `scro-ingress-fence` with per-role `0600` admission keys, `nftables` ingress table, external `fence.json` witness, and push notification survival protections (Sign out everywhere keeps push; removed passkeys keep security notices for 24 h; 7-day lapse warning). | [`docs/design/devices-and-notifications.md`](../design/devices-and-notifications.md), [`gate/deploy/admission-fence/README.md`](../../gate/deploy/admission-fence/README.md), [`proxy/docs/vault-relay.md`](../../proxy/docs/vault-relay.md), [`proxy/docs/seam.md`](../../proxy/docs/seam.md) | Built |
| **Tamper-resistant policy, upgrade & recovery model** | Passkey-signed policy versions, effective proposal diffs, double-confirm on loosening changes, 1-hour standing denies, agent proposals cannot self-apply, 24-hour security delay and 7-day finish window on passkey add/remove and recovery-role changes, cancel-while-locked, restart check for pending approvals, ordered restarts with graceful drain, `scro-host upgrade --rollback` refusing across migrations and state versions, and no-recovery-code rule. Clearly separates built controls from planned recovery work. | [`gate/docs/ARCHITECTURE.md`](../../gate/docs/ARCHITECTURE.md), [`docs/design/recovery.md`](../design/recovery.md), [`docs/design/upgrade-robustness.md`](../design/upgrade-robustness.md), [`proxy/docs/deploy.md`](../../proxy/docs/deploy.md) | Built; parts of `recovery.md` planned |
| **Audit logs, formal verification & opt-in hardening** | Hash-chained `audit.jsonl` with offline assertion replay (`scro-proxy audit verify`), `state_seq` and audit record count rollback witness on `/v1/vault-state`, append-only gate audit log with passkey signatures, passkey-signed frozen-snapshot `audit export` with permanent exclusions, `scro doctor` bypass checks, default-off breach canaries (`SCRO_PROXY_BREACH_CANARIES=on`, alert-only anomalies + opt-in decoys + isolated push budget), opt-in confinement (`--confinement=sandbox` and `--confinement=whole-agent`, default `none`: macOS Seatbelt / Linux `bwrap` namespaces), and TLA+ models under `verification/tla/`. | [`proxy/docs/ARCHITECTURE.md`](../../proxy/docs/ARCHITECTURE.md), [`gate/docs/ARCHITECTURE.md`](../../gate/docs/ARCHITECTURE.md), [`docs/design/devices-and-notifications.md`](../design/devices-and-notifications.md), [`docs/design/token-forwarder.md`](../design/token-forwarder.md), [`verification/README.md`](../../verification/README.md) | Built; canaries and confinement default off |

## Built today vs. planned

Do not treat planned design items as active defenses:

- **Built and on by default** (where deployed per the host-kit / forwarder
  guides): two-wall token forwarder with `Scro-Key-Proof`, encrypted vault and
  unlock windows, HTTP/API gates, WebAuthn vault-origin ceremonies,
  `backup_eligible` checks, 24-hour security delay on passkey add/remove and
  recovery-role changes, cancel-while-locked, push-subscription protections,
  `state_seq` and audit-count rollback witness, restart check, `audit.jsonl`
  verification, frozen-snapshot `audit export`, SSH logins with vaulted keys
  (`SCRO_PROXY_SSH_BROKER`, default `on`; nothing to sign until the person stores
  an SSH key), and R21 known-device
  confirmation with `scro-ingress-fence`.
- **Built, opt-in / default off:** the shared `llm` gate (direct LLM presets
  stay ungated by default), breach canaries (`SCRO_PROXY_BREACH_CANARIES=on`,
  default `off`), named PostgreSQL (`SCRO_PROXY_PG_BROKER=on`, default `off`),
  the SSH refusal in every blind tunnel (`SCRO_PROXY_BLOCK_BLIND_SSH=on`, default
  `off`), the SSH lifeline outside a whole-agent sandbox
  (`scro setup ssh --lifeline`),
  confinement (`--confinement=sandbox` and `--confinement=whole-agent`, default
  `none`), and `SCRO_PROXY_PASSKEY_OFFERS=on` (for non-release/test workflows).
- **Planned, not built:** `scro-proxy lockdown`, `scro-proxy suspend`, recovery
  contacts, elevated recovery-passkey override authority (the enrollment role
  exists with the 24-hour delay, while enrolled passkeys use ordinary authority
  today), `vault.rotate` / offboarding, multi-person RBAC, and sending weekly
  telemetry. scro sends no telemetry today: counting is built, off by default,
  and no build holds an address to send to.

## Keeping this summary accurate

Canonical wire formats, refusal tables, and state-machine invariants live in
`proxy/docs/`, `gate/docs/`, `docs/design/`, and `verification/tla/`. When a
security boundary changes, update its canonical doc and this summary in the
same pull request.
