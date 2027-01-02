# Threat model

This document defines scro's assets, trust boundaries, in-scope attacker
profiles, concrete vulnerabilities, and explicitly accepted risks. Use it
alongside [SECURITY.md](SECURITY.md),
[Security measures](docs/security/README.md), and
[What scro cannot protect](gate/README.md#what-scro-cannot-protect) before
submitting a vulnerability report.

scro supports the **latest release only**. Security fixes ship in new
releases; see [CHANGELOG.md](CHANGELOG.md).

## Assets

| Asset | Where it lives | Security property |
|---|---|---|
| Upstream credentials, Google roots, and Azure roots | Encrypted inside `state.json` in the proxy process; plaintext in RAM only while the vault is unlocked and a request is matched/attached | Never stored plaintext on disk; never returned to the agent machine or gate process |
| SSH private keys | Encrypted like every credential; plaintext in proxy process RAM only while it signs one approved login | Never leaves the proxy process; each signature rests on a passkey assertion the proxy process verified |
| Vault key | Derived/unwrapped on the approver device from WebAuthn PRF; held in proxy process RAM only during an open unlock window | Never written to disk in plaintext; zeroed when the window ends or the process stops |
| Machine tokens (`scro_…`) and enrolled P-256 machine keys | Token forwarder store (`0700` dir, `0600` files) under `_scro`/`scro` (or `env` file in non-forwarder fallback); hardware keys live in Secure Enclave or TPM 2.0 when available | Authorizes allowlisted proxy calls only; key-bound tokens require a per-`CONNECT` `Scro-Key-Proof` |
| Forwarder secrets (`scrofw_…`) and session secrets (`scrofw_s_…`) | Agent env file (`0600`) or forwarder RAM | Loopback-only credentials for the local token forwarder; session secrets may only narrow parent scope |
| Policy versions, approvals, grants, and audit records | Gate SQLite database, proxy `audit.jsonl`, `state.json` MACs | Loosening policy or approving risky actions requires a fresh passkey signature from the vault origin |
| Known-device keys, read cookies, and `admission.key` / `fence.json` | Browser IndexedDB / paired app; host-owned `/etc/scro-fence` (`0600` per role) and `/var/lib/scro-fence/fence.json` | Prevents unconfirmed synced-passkey sign-in and stale-backup rollback when R21 host fencing is active |
| Seam secret (`SCRO_PROXY_SEAM_SECRET` / `SCRO_GATE_SEAM_SECRET`) | Proxy and gate process memory on the scro VM. Each process loads the secret at startup from its environment or the regular `0600` file named by `SCRO_PROXY_SEAM_SECRET_FILE` or `SCRO_GATE_SEAM_SECRET_FILE` | Authenticates internal `/v1/authorize`, `/v1/fetch`, relay calls, and agent identity HMACs |

## Trust boundaries

```text
[1. Agent OS user]  ──HTTPS_PROXY (scrofw_…)──▶  [2. Token forwarder (_scro/scro)]
                                                        │ TLS 1.3 CONNECT + scro_… + Scro-Key-Proof
                                                        ▼
[3. External network / Caddy :443] ──▶ [4. scro-ingress-fence (host, 0600 key)]
                                         ├─▶ [5. Proxy process / vault origin :8081]
                                         └─▶ [6. Gate process  / UI origin    :3000]
                                                        │
[7. Approver device] ── WebAuthn on vault origin only ──┘
                                                        │
[8. Proxy process] ── credential attached ──▶ [9. Upstream APIs]
[6. Gate process]  ── Web Push / APNs relay / ntfy ──▶ [7. Approver device]
```

- **Agent machine vs. scro VM:** No agent holds root, admin, or Docker access
  on the scro VM. All agent-originated traffic arrives over the proxy listener
  (`:8080`).
- **Agent OS user vs. token forwarder:** On macOS (`_scro`) and Linux (`scro`),
  reading the machine token or software key requires escalating past the OS-user
  boundary. Setup refuses `root`, `NOPASSWD` sudo, and root-equivalent groups
  (`docker`, `lxd`, `incus`, `libvirt`, `disk`).
- **Vault origin vs. UI origin:** WebAuthn runs exclusively on the vault
  origin (`proxy`); the UI origin (`gate`) disables WebAuthn via
  `Permissions-Policy` and holds no passkeys or secrets.
- **Host fence vs. container volumes:** `scro-ingress-fence` and its external
  witness `fence.json` live outside Docker Compose app volumes and enforce
  per-request attested forwarding over `0600` per-role admission keys.
- **Push transport:** Notification channels (Web Push, APNs via the push relay,
  ntfy) are delivery mechanisms only and carry zero approval authority.

## Attacker profiles in scope

1. **Compromised or prompt-injected agent process on the agent machine.**
   Runs as the agent's normal OS user (no root, no passwordless sudo). Can read
   placeholders, `scrofw_…`, its own env file, and anything else readable by
   that OS user; can craft arbitrary HTTP/GraphQL/git/MCP/LLM requests through
   `HTTPS_PROXY` or directly manipulate `scro` CLI and MCP calls.
2. **Off-machine replay from stolen disk or backup.**
   Attacker obtains a full disk copy, transcript, or backup containing `scro_…`
   and the forwarder's sealed `.key` file for an enrolled key-bound token and
   attempts to authenticate from another host (even with `source_cidrs: []`).
3. **Rogue or untrusted browser/device with a synced passkey.**
   Attacker possesses a synced passkey (for example, via a compromised sync
   account or stolen device passcode) on a new browser profile or installation
   and tries to sign in, read protected views, or complete privileged actions
   without confirmation from an already known device.
4. **Network MITM or tampered request between preview and execution.**
   Attacker modifies headers, URL, method, body, target, or approval intent
   between what the approval page displays and what the proxy forwards upstream,
   or replays an earlier passkey assertion for a different action or grant.
5. **Stale backup restore or state rollback.**
   Attacker (or faulty restore) rolls back `state.json`, `audit.jsonl`, or the
   gate database relative to the external witness `fence.json` or the gate's
   monotonically tracked `state_seq` and audit record count.

## In-scope vulnerabilities

Reports demonstrating any of the following on the latest release are in scope:

- **Credential or vault-key disclosure.** An agent process, unauthenticated
  caller, or log/error/response path exposes a vaulted plaintext credential,
  Google root, Azure root, `mcp_oauth` refresh/access token,
  `seal_key` private half, seam secret, admission key, or vault key without host
  root access on the scro VM.
- **Policy, allowlist, or gate bypass.** A request reaches an upstream host or
  executes an action that violates the credential's allow/deny rules, locked
  actions, signed policy version, `request_hash`, or re-check before attach.
  This includes:
  - bypassing the mint guard on IAM, STS, SSM, GCP, or Azure
    (`refAzureMintGuard`) credential-returning responses;
  - bypassing the network guard SSRF checks (blind tunnels or `mcp_oauth`
    metadata/token fetches reaching non-public or self addresses);
  - bypassing the 600 s lifetime cap, SIP call check, E2B sandbox-create check,
    `llm` gate validation (when opted in), or `mcp` strict parsing, leaf
    trimming, or `inputSchema` SHA-256 pinning;
  - causing the proxy to follow an unchecked redirect or inject credentials
    based on a spoofed `Host` header.
- **SSH signature without its approval.** The proxy process signs an SSH login
  with no passkey assertion over that login's nonce and no grant it verified,
  for a server other than the one whose host key signed the session (unless the
  key was imported with `--legacy-target`), or after a
  lock or a block. This holds even when the gate process or its database is
  corrupt.
- **Machine-identity or session-attenuation bypass.**
  - An enrolled key-bound machine token (`key_tier` present) authenticates to
    the proxy listener without a valid `Scro-Key-Proof` bound to that exact
    connection's TLS 1.3 RFC 8446 §7.5 EKM.
  - A forwarder session or subsession widens its `allowed_credential_ids`,
    extends `expires_at`, drops `ancestor_suffixes` to escape a parent/group
    block, escapes a Darwin lease port binding, or reaches `/v1/intake/*` or
    non-GET `/v1/credential-*` on the agent host.
- **Passkey, ceremony, or security-delay bypass.**
  - Loosening policy, minting/changing tokens, storing/editing credentials,
    lifting a block or freeze, or approving an audit export without a valid
    passkey that unlocks (`approves_only` bypass).
  - Replaying a passkey assertion across intents, challenges, origins, RP IDs,
    or sign counts, or weakening a grant beyond what the passkey signed.
  - Bypassing the 24-hour security delay on passkey add/remove or recovery-role
    changes, bypassing `backup_eligible` (`BE`/`BS`) checks, or letting a
    pending/unconfirmed device complete a protected read or privileged finish
    (outside the documented `GET /v1/wrapped-vault-keys` carve-out below).
  - Bypassing `scro-ingress-fence` or resuming stale pre-forget/pre-reset
    trust/sessions when R21 host fencing is deployed with its external witness.
- **Audit and export integrity breaks.**
  - Tampering with `audit.jsonl` or forging a record/assertion that
    `scro-proxy audit verify` still accepts.
  - Reading permanently excluded gate audit kinds (`session.*`, `push.*`,
    `recovery.*`, `passkey.*`, `vault.*`, `audit_export.*`), collecting
    another machine's or session's export, overriding signed export scope, or
    replaying a collected/expired export.
  - Suppressing the rollback alert when `state_seq` or the vault audit record
    count decreases while the gate witness is intact.
- **Opt-in defense bypasses (when explicitly enabled).**
  - On `SCRO_PROXY_BREACH_CANARIES=on`: a decoy token authorizes upstream
    traffic, fails to isolate alert rate budgets, or exposes a `scro doctor`
    enumeration oracle.
  - On `--confinement=sandbox`: a confined command reads `~/.config/scro` env
    secrets or bypasses its Seatbelt lease-port restriction on macOS (within the
    documented non-hostile-tenant boundary).
- **Cross-origin / UI-session escalation.** Calling WebAuthn or approving a
  request from a UI-origin session cookie alone, or hijacking a `#signin=`
  hand-off code across browsers.

## Accepted risks and out of scope

The following are **explicitly accepted risks or design boundaries**, not
vulnerabilities:

1. **The agent acts as your identity upstream.** Providers see agent-originated
   pushes, comments, reviews, and API calls as yours.
2. **Unlisted bots and chatops commands.** Mentioning a bot or AI agent asks
   only when your policy names it; unlisted bots are plain comments and go
   through.
3. **CI executes what allowed pushes bring.** An allowed feature-branch push
   can run code in CI with repository Actions secrets and `GITHUB_TOKEN`.
   scro gates the push, not CI execution.
4. **Allowed means allowed.** Within allowed rules, an agent can read every
   repository or resource the credential reaches and perform high-volume
   allowed actions.
5. **Custodian / root access on the scro VM while the vault is unlocked.**
   Attaching plaintext credentials requires holding the vault key and decrypted
   secrets in proxy RAM during an open window. At rest, the disk holds
   ciphertext only.
6. **`GET /v1/wrapped-vault-keys` outside known-device enforcement.** This
   endpoint can return a browser passkey's wrapped vault key. Unwrapping it
   requires the authenticator's WebAuthn PRF output.
7. **Credentials or transports on the agent machine that bypass scro.** Real
   tokens, SSH key files and other SSH agents, browser cookies, git credential helpers,
   instance roles, or unmanaged remote MCP servers left on the machine bypass
   scro completely. `scro doctor` flags readable bypasses; it cannot inspect
   every keychain, helper, or connector.
8. **Careless human approvals and broad grants.** An approval or signed grant
   (`Stop asking` or a timed grant) authorizes matching requests for its full
   scope, duration, and use count.
9. **Public ntfy topic eavesdropping or spoofing.** Anyone who knows an ntfy
   topic can read it and post fake "all clear" messages. Use Web Push, APNs, a
   long random topic, or an ntfy server requiring `SCRO_GATE_NTFY_TOKEN`.
10. **Software-key fallback and direct bearer-token setups.** Hosts without
    Secure Enclave or TPM 2.0 fall back to Wall 1 with an OS-isolated `0600`
    software key (`key_tier: "forwarder"`). Direct `scro setup env --connect`
    installs store a bearer token in the agent user's env file, readable by
    other processes of that same OS user.
11. **Same-user local requests allowed by policy.** While the vault is unlocked
    and policy permits a request, an agent running on the live enrolled machine
    can make that request. Session groups are cooperative within one OS user,
    and Linux `--confinement=sandbox` (`bwrap`) runs in shared-loopback mode
    (not hostile-tenant isolation across processes sharing one OS login).
12. **Root or passwordless-sudo escalation on the agent machine.** Local root
    can read the forwarder token store, loopback HTTP traffic (`scrofw_…`), and
    software keys. (Hardware-bound keys still resist off-machine extraction.)
13. **Non-attested `key_tier` metadata.** `key_tier` (`secure_enclave`, `tpm2`,
    `forwarder`) records what the client reported at enrollment under the token
    record MAC. Per-`CONNECT` `Scro-Key-Proof` proves possession of the
    enrolled key, not remote hardware vendor attestation.
14. **Direct LLM presets ungated by default, and own-login pass-through.**
    Direct LLM presets (`openai`, `anthropic`, `gemini`, `openrouter`, and
    other direct LLM presets) stay ungated unless opted into `gate: "llm"`.
    Own logins (such as a browser login beside a vaulted key) pass through on
    ungated credentialed hosts even while the vault is locked.
15. **Streaming scrub limits and encoded S3 reads.** Response scrubbing is a
    backstop behind allow/deny rules. It inspects one response or WebSocket
    message at a time (a secret split across two responses/frames is not
    caught), and `2xx` S3 `GetObject` responses carrying `Content-Encoding` are
    relayed unscrubbed so stored objects stay intact.
16. **Device passcode fallback and social engineering.** WebAuthn's UV bit does
    not distinguish biometrics from a device passcode, so scro assumes a thief
    with a phone's passcode can use its passkey. Enable platform protections
    (Stolen Device Protection set to Always / Android Identity Check) and keep
    a separate off-phone passkey and notification device.
17. **Optional, default-off, or non-release flags.** Issues that depend on
    enabling default-off or test-only flags (`SCRO_PROXY_BREACH_CANARIES=on`,
    `SCRO_PROXY_PG_BROKER=on`, `SCRO_PROXY_PASSKEY_OFFERS=on`, the `scrodemo`
    build tag, `--agent-user` on the scro VM, or disabling TLS / admission
    fencing in manual Compose) are evaluated against the documented guarantees
    of that specific mode. Named PostgreSQL guarantees cover only brokered calls
    on `pg.scro.agent`.
18. **What one SSH approval gives.** An approved login is a full SSH connection:
    scro sees no command in it, and the command on the approval page is what the
    machine reports. A lock or a block ends the logins that wait for a signature.
    An open connection outlives both, unless the lifeline carries it: an opt-in
    (`scro setup ssh --lifeline`) that leaves out a host with a `ProxyCommand` of
    its own, and that a process of the agents' OS user can turn off. A login signed with a key imported with
    `--legacy-target` may name no host key, so its signature works on any server
    that takes that key.
19. **Planned controls not yet shipped.** Missing protections that are
    explicitly documented as planned (such as `scro-proxy lockdown`,
    `scro-proxy suspend`, recovery contacts, active recovery-passkey override
    beyond enrollment, multi-person RBAC, or `vault.rotate`) are roadmap items,
    not vulnerabilities.
20. **Unsupported deployment topologies.** Deployments listed in
    [`gate/docs/deploy/unsupported.md`](gate/docs/deploy/unsupported.md)
    (Cloudflare Workers/Containers, third-party TLS-terminating proxies or
    tunnels in front of the vault or proxy host, scale-to-zero, multiple gate
    instances, or running gate/proxy on an unconfined machine agents work on;
    supported single-machine hosting uses a dedicated OS user and whole-agent
    confinement — see [`gate/docs/deploy/laptop.md`](gate/docs/deploy/laptop.md)).
21. **Older unsupported releases and pure availability issues.** Reports on
    releases older than the latest release, or denial-of-service / brute-force
    traffic directed at an already exposed port without a boundary bypass.

## Reporting a vulnerability

Report in-scope vulnerabilities through
[GitHub's private reporting form](https://github.com/dsfaccini/scro/security/advisories/new).
Keep vulnerability details inside the private report until a fix ships.

Include the release version, affected component (`proxy`, `gate`, `cli`,
`forwarder`, or `scro-ingress-fence`), exact reproduction steps, and which
trust boundary or in-scope invariant above was broken.
