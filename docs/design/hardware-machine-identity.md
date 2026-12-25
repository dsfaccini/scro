# Hardware-bound machine identity and local session groups

Status: built (C-hardware-machine-identity). Terms are in `GLOSSARY.md`.

How a machine binds its machine token to a non-exportable hardware key (or an
OS-isolated software key when hardware is absent), proves possession on every
TLS 1.3 `CONNECT` tunnel, enrolls with one passkey tap, and mints narrowed
local session identities and session groups for agents running on the machine.

## 1. Key custody tiers

`scro setup forwarder --enroll` chooses the strongest custody tier available on
the host and records it in the token record (`key_tier`, covered by the record
MAC) and on the vault page:

| `key_tier` | Platform | Key storage and signing |
|---|---|---|
| `secure_enclave` | macOS (Apple Silicon / T2) | Non-exportable Secure Enclave P-256 signing key via CryptoKit (`gate/apps/cli/native/scro-se/scro_se.swift`, bundled as `libscro_se.dylib` beside the root-owned CLI binary). Sealed `dataRepresentation` is stored in the forwarder token store; zero entitlements, zero Touch ID prompts. |
| `tpm2` | Linux with `/dev/tpmrm0` | Non-exportable TPM 2.0 P-256 signing key (`OBJ_FIXED_TPM \| OBJ_FIXED_PARENT \| OBJ_SENSITIVE_DATA_ORIGIN \| OBJ_USER_WITH_AUTH \| OBJ_SIGN_ENCRYPT`, omitting `OBJ_RESTRICTED` so it signs arbitrary SHA-256 digests) sealed under the Owner hierarchy SRK (`OBJ_RESTRICTED \| OBJ_DECRYPT`) (`gate/apps/cli/src/forwarder/tpm2.ts`). Each multi-command operation (`CreatePrimary -> Create -> FlushContext` and `CreatePrimary -> Load -> Sign -> FlushContext`) holds one serialized `/dev/tpmrm0` file descriptor open so the kernel resource manager keeps transient handles alive across the sequence. The systemd unit adds `SupplementaryGroups=tss` and `DeviceAllow=/dev/tpmrm0 rw` only when `/dev/tpmrm0` and group `tss` exist. |
| `forwarder` | Linux or macOS without hardware | PKCS#8 P-256 software key in the forwarder's root-protected store under OS user `_scro` / `scro`, with core dumps disabled (`prctl(PR_SET_DUMPABLE, 0)` on Linux). |

Hardware-bound and forwarder-bound tokens require no IP source CIDRs
(`source_cidrs: []` is allowed, `bind_first_use` is refused). Bearer tokens
without a machine key (`key_tier` absent) remain supported for environments
that cannot install the token forwarder.

## 2. Per-CONNECT proof (`Scro-Key-Proof`)

On every upstream TLS 1.3 `CONNECT`, the forwarder exports 32 bytes of RFC 8446
§7.5 keying material with label `EXPORTER-scro-connect-v1` and empty context,
then signs a canonical NUL-delimited message under domain
`"scro/v1/connect-key\x00"` (`proxy/internal/proxy/keyproof.go`
`KeyProofMessage`, `gate/apps/cli/src/forwarder/keys.ts` `keyProofMessage`):

```
"scro/v1/connect-key\x00"
  ‖ raw_32_byte_ekm
  ‖ token_id ‖ 0x00
  ‖ lowercase(agent_id) ‖ 0x00
  ‖ target ‖ 0x00                // "host:port" (or "*" for H2 mux)
  ‖ instance_suffix ‖ 0x00       // "" or "g_<group>[/m_<member>]"
  ‖ cred_scope ‖ 0x00            // "*" or "set:<sorted,csv>" ("set:" = empty set)
  ‖ expires_at_decimal ‖ 0x00    // Unix seconds, or "0" when unset
  ‖ sanitized_display_hint
  [‖ 0x00 ‖ comma_joined(ancestor_suffixes)]  // present only when non-empty
```

- `cred_scope` (`KeyProofCredScope`) is `"*"` for the machine token's full
  credential set or `"set:<sorted,comma-separated-ids>"` (with `"set:"` alone
  denoting the empty set, never widened back to `"*"`).
- `ancestor_suffixes` carries up to 4 distinct originating `instance_suffix`
  values when an isolated child session is spawned from a parent session, so
  the proxy checks active blocks against both the child and its ancestors while
  keeping parent group grants isolated from the child.
- The forwarder sends `Scro-Key-Proof: v1.<base64url(64-byte-sig)>` when no
  session claims are attached, or
  `Scro-Key-Proof: v1.<base64url(64-byte-sig)>.<base64url(claimsJSON)>` when
  carrying `instance_suffix`, `ancestor_suffixes`, `allowed_credential_ids`,
  `expires_at`, or `display_hint`.
- The proxy listener verifies the ECDSA P-256 signature against the token's
  MAC-protected `public_key` and the connection's own TLS 1.3 EKM. Missing or
  invalid proofs fail closed with `407`
  (`scro: machine token requires its enrolled machine key`).
- The proxy listener accepts HTTP/1.1 by default (ALPN `["http/1.1", "h2"]`,
  preserving compatibility with standard `HTTPS_PROXY` clients such as Go
  `net/http`) and also supports HTTP/2 `CONNECT` streams when a client offers
  `h2` alone, verifying each stream's `Scro-Key-Proof` against the outer TLS
  1.3 connection's EKM. The current forwarder dials upstream with
  `ALPNProtocols: ["http/1.1"]`.

## 3. One-tap machine enrollment (`machine_offer`)

`sudo scro setup forwarder --enroll --user NAME (--vault URL | --proxy HOST:PORT --ca-sha256 HEX) [--agent ID] [--replace TOKEN_ID]`:

1. Runs local root/sudo/group preflight checks, checks the forwarder's OS user
   and `NAME`'s `~/.config/scro` files (C-enroll-preflight) and, on macOS,
   stages the root-owned `libscro_se.dylib` helper before creating key material
   or opening any remote offer. Without `--agent`, `--replace` takes the
   machine name of the stored record with that token id.
2. Requests a fresh challenge from `GET /v1/machine-offers/challenge` on the
   vault listener — or, when `--proxy HOST:PORT --ca-sha256 HEX` is used on
   machines (such as Tailnet `tag:agent` hosts) that cannot reach `:443`, over
   the proxy listener (`:8080`) via `CONNECT scro.agent:443` with
   `Proxy-Authorization: Basic enroll:offer` pinned to the proxy CA (strictly
   limited to the three `/v1/machine-offers/*` routes, bounded and rate-limited).
3. Generates the 32-byte machine token secret locally (sending only its
   `secret_sha256`, never the secret itself), generates the P-256 machine key
   on the strongest available tier, and signs a proof of possession
   (`MachineOfferPossessMessage`) over `machineOfferPossessDomain`, the
   challenge, lowercased `agent_id`, `key_tier`, `secret_sha256`,
   `status_key_sha256`, and `replace_token_id` (empty when not replacing).
4. Opens the offer with `POST /v1/machine-offers` (bounded in-memory table,
   max 32 global and 2 per IP with oldest-same-IP eviction, 10-minute TTL,
   optional `replace_token_id`). Both sides derive an 8-digit confirmation code
   from `offer_id`, `public_key` (SPKI), `secret_sha256`, and `replace_token_id`.
   The proxy surfaces waiting offers on `/v1/notices` (kind `machine_offer`,
   code-first: `{kind, id, code, key_tier, expires_at}` with no `agent_id`)
   and on the vault page.
5. Prints the 8-digit code (plus `#machine-offer=<id>` URL and QR code when
   `--vault` is supplied).
6. The person verifies the 8-digit code and proposed machine name on the vault
   page, selects the credentials and lifetime, and signs `token.mint` (carrying
   `offer`, `public_key`, `key_tier`, and `secret_sha256`), or `token.replace`
   (adding `revokes` matching `replace_token_id` for the same machine), with
   one passkey tap. For a replacement, the form starts from the old token
   and shows its machine name (C-replacement-prefill).
7. The CLI polls `POST /v1/machine-offers/status` with its status key; once
   admitted, the endpoint returns metadata only
   (`{state, token_id, agent_id, expires_at, ca_sha256, proxy_host, proxy_port}`
   — no secret crosses the wire). The CLI assembles
   `scro_<token_id>_<base64url(secret)>` locally, installs/updates the
   forwarder service and store, and writes `NAME`'s env file with a loopback
   forwarder secret.

## 4. Forwarder-minted sessions and monotonic attenuation

The forwarder keeps an in-memory `SessionRegistry`
(`gate/apps/cli/src/forwarder/sessions.ts`), preserving systemd
`ProtectSystem=strict`. All local sessions invalidate automatically on
forwarder restart or whenever the parent token record's generation changes.

- **Control routes:** Loopback requests carrying `X-Scro-Forwarder-Control: 1`
  reach `/_scro/v1/sessions` (init, fork, spawn, list, end) authenticated by
  the calling user's forwarder secret (`scrofw_...`) or an active session
  secret (`scrofw_s_...`). On Linux, the forwarder also verifies the loopback
  peer's UID against `/proc/net/tcp` and `/proc/net/tcp6`. Normal non-CONNECT
  requests without the control header still get `405 Method Not Allowed`.
- **Instance identities & block non-escape:** A root group session carries
  `fw:<token_id>:g_<group>`; forked children from a root or group-root session
  carry `fw:<token_id>:g_<group>/m_<member>` under the same group; forking from
  a member-scoped session retains its `m_<member>` so a blocked member cannot
  mint a sibling ID to escape its block. Isolated spawned sessions get a fresh
  group `fw:<token_id>:g_<new_group>` and carry up to 4 signed
  `ancestor_suffixes` so blocking an ancestor group or member still blocks the
  isolated child while keeping parent grants isolated from the child.
- **Monotonic attenuation:** Forking or spawning can only intersect
  `allowed_credential_ids` (including down to the empty set via `--no-credentials`)
  and shorten `expires_at` (`--ttl`). An empty credential set reaches no
  credentialed host (`set:`).
- **Session restrictions on agent host:** Every forwarder session request (any
  `Scro-Key-Proof` carrying an `instance_suffix` or explicit
  `allowed_credential_ids`, including a root `scro session init` group session)
  is refused `403 subsession_forbidden` on `/v1/intake/*` and non-GET
  `/v1/credential-*` on the agent host so an agent session cannot mutate the
  parent machine token's credentials or upload to an intake.
- **CLI surface:** `scro session {init,fork,spawn,list,end}`,
  `scro run {--session,--isolated,--only,--no-credentials,--ttl,--confinement}`,
  and `scro forwarder confinement {status,check,set}`. Both nested `scro run`
  and env-file wrapper commands (`withEnvFileLoaded`, such as
  `scro key release`) preserve an inherited `scrofw_s_...` session proxy URL
  instead of widening back to the base env file, and `scro run --agent <other>`
  is refused inside a scoped session. With `--confinement=sandbox`
  (C-local-confinement), `scro run` uses Darwin Seatbelt with per-port
  data-only session leases (`lease: true`) or Linux `bwrap` namespaces with
  shared loopback, refusing `--confinement=none` and scope-changing flags
  inside an active sandbox.

## 5. Group grants and explicit group blocks

- **Group grants:** When an approval originates from any verified `instance_id`
  — a forwarder session group (`fw:<token_id>:g_<group>` or
  `fw:<token_id>:g_<group>/m_<member>`) or a cloud-job run
  (`jwt:<trust_id>:<key>`) — the approval page and vault relay render model
  (`grant.group`, `grant.chosen.audience`) let the person scope a grant to
  `"group"` (setting `groupId` to the group or run prefix in the signed grant
  scope and `grants.group_id`) or `"machine"`. Requests from a different group
  or run, or from an unscoped session, never match a group grant.
- **Explicit group blocks and rapid block+lift tombstones:** Blocking
  `fw:<token_id>:g_<group>/*` stops every member in that group (and any
  isolated child carrying that group in `ancestor_suffixes`) at the proxy
  (`blocks.List.Until`) and gate (`agent-blocks.ts`) and revokes only that
  group's grants. Blocking one member (`fw:<token_id>:g_<group>/m_<member>`) or
  one cloud-job run stops that member/run (and its isolated children) while
  leaving sibling grants intact. Blocking the whole machine (`instance_id: ""`)
  stops all groups and revokes all grants for that machine. Lifted blocks keep
  their start episode in `recent_blocks` on `/v1/vault-state` for 2 hours so
  a rapid block-and-lift between polls still revokes pre-block grants without
  touching grants created after the lift.

## 6. Verification

`verification/tla/ScopeAuthority.tla` models callers
`{"g1_m1", "g1_m2", "g2_m1", "g_child"}`, machine revocation, asynchronous
`StartBlock`, `LiftBlock` (with `recent_blocks` tombstones), and
`GateSyncBlocks`, whole-machine, group (`fw:<tok>:g_<g>/*`) and member blocks,
grants scoped to `{"g1", "machine"}`, and monotonic credential attenuation
(`*` vs `set:` including empty set), checking:

- `NoCrossGroupGrant` — a `g1` grant never authorizes a request from `g2_m1` or
  isolated child `g_child`.
- `NoBlockedOrRevokedAllow` — no request is allowed while its machine, group,
  member, or signed ancestor is blocked or its token is revoked.
- `NoEmptySubsetAllow` — a session narrowed to `set:` (empty credential set)
  never reaches any credential.
- `GroupBlockRevokesGroupGrant` — once the gate syncs `/v1/vault-state`, a
  group or whole-machine block episode revokes the `g1` grant even if the block
  was lifted before the poll ran.
- Reachability witnesses (`NoMemberBlockPreservesSibling`,
  `NoRapidBlockLiftRevokes`, `NoAncestorBlockStopsChild`,
  `NoChildIsolatedFromParentGrant`) confirm sibling preservation on member
  blocks, rapid block+lift revocation, ancestor block enforcement on isolated
  children, and parent-grant isolation for isolated children.
