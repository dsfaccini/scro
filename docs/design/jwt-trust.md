# Cloud jobs: one inbound JWT record, and two-tier agent attribution

**Status: built (C550 to C555, C563, C-vault-sub-tabs-and-icons, C-token-lasts-ttl, C-unverified-jwt-one-answer), amending `gate/docs/design/github-actions.md` §3 (C116) and `docs/design/ephemeral-agents.md` §4.6 and §8 Phase 4 (C541).** Terms are in `../../GLOSSARY.md`. Paths are repo-relative.

## Summary

One passkey-signed **cloud job** (`jwt_trust`) replaces the GitHub-Actions-only `RS256` `oidc_trust` planned in C116 §3 and unifies inbound workload identity across OIDC/WIF issuers (GitHub Actions, GitLab CI, Fly Machines, Kubernetes) and issuers of Anthropic's Workload Authorization Grant (WAG) (Claude Managed Agents, Claude Tag, custom WAG providers):

1. **One `jwt_trust` record and exchange.** Stored in `state.json` (introduced in version 3) under a record MAC (`scro/v1/jwt-trust`) and state MAC, written by `jwt_trust.put` and removed by `jwt_trust.remove` (both require an `unlocks` passkey). `POST /v1/oidc/exchange` on the agent host accepts both `oidc:<jwt>` and `jwt:<jwt>`, verifies `RS256`, `ES256`, or `EdDSA` with stdlib crypto against cached JWKS, enforces `aud` = vault origin, mandatory pinning of an exact claim or a `sub_prefix` on every trust (a tenant or partition claim on shared issuers), optional `typ` (`oauth-wag+jwt`) and optional single-use `jti` replay cache, and mints an in-memory **ephemeral token** (never written to `state.json`).
2. **G3 enforcement on policy signing and early lifts.** `policy.finish` in `gate/apps/web/src/server/vault/policy.ts`, and `unfreeze.finish` in `lifts.ts`, require `signer.kind === "unlocks"`, lifting the C116 §3 caveat against adding approves-only teammate passkeys.
3. **Two-tier agent attribution.** `agent_id` stays the **fleet id** (`fleet_id`), keeping policy rules, rate limits, pending caps, notification coalescing, and fleet grants unchanged. The seam carries two optional fields: proxy-verified immutable **`instance_id`** (for a cloud job, the trust id with one run where the issuer names runs, else with `sub`) for audit/History attribution, the approvals an instance sees and joins, and the block of one run, and sanitized untrusted **`display_hint`** (WAG `nickname`, `sandbox_name`, or local session label), boxed as display-only text and never matched by policy rules.
4. **Local per-tab/session attribution.** `scro run --label <name>` and `SCRO_SESSION_LABEL` pass an untrusted session label through `HTTPS_PROXY` (`<agent_id>+<label>`) without minting separate passkey tokens.

## 1. Unified `jwt_trust` record

A `JWTTrust` record in `state.json` (`jwt_trusts`, omitted when empty so existing state MACs stay valid):

| Field | Rule |
|---|---|
| `id` | `^[a-z0-9][a-z0-9._-]{0,63}$`, unique among stored trusts |
| `label` | Optional display label, 0–100 UTF-8 characters, no control characters |
| `issuer` | Exact `https://` URL with host, no query, no fragment, no trailing slash (except root) |
| `jwks_uri` | Optional `https://` URL override on the issuer's host; when empty, discovered from `{issuer}/.well-known/openid-configuration` |
| `profile` | Preset/profile tag: `oidc`, `wag`, `github-actions`, or `claude-tag` |
| `algorithms` | Non-empty subset of `RS256`, `ES256`, `EdDSA` (defaults: `ES256` for `wag`/`claude-tag`, `RS256` for `github-actions`, all three for `oidc`) |
| `require_typ` | Optional exact case-insensitive JWT `typ` header requirement (e.g. `oauth-wag+jwt` for Managed Agents WAG) |
| `require_jti` | Boolean: when `true`, `jti` must be present and single-use in the in-memory replay cache until `exp + 60s` (fails closed with `503 jti_cache_full` when the trust holds 4096 entries or the cache 65536). Vault presets default `true` for GitHub Actions and Managed Agents WAG, and `false` for Claude Tag (where gateways reuse a token for ~5 minutes) and Custom OIDC |
| `claims` | Optional map of JWT claim name to expected exact value or `*`-glob pattern (exact only on mandatory partition claims) |
| `sub_prefix` | Optional required literal prefix on `sub` (no wildcards) |
| `agent_id` | The machine name, in lowercase, of the fleet (`^[a-z0-9][a-z0-9._-]{0,63}$`) that every ephemeral token minted under this trust carries. `jwt_trust.put` refuses a machine name a machine token from `token.mint` carries, and `token.mint` refuses one a trust carries (`409 agent_id_conflict`): workloads under a trust would otherwise share that machine's grants and its block |
| `credentials` | Stored credential ids this trust may use (unique, may be empty); `credential.delete` removes deleted ids, recomputes the trust MAC, and revokes active ephemeral tokens for that trust |
| `ttl_s` | Required ephemeral token lifetime in seconds, from 60 s up to `SCRO_PROXY_MAX_TOKEN_TTL` (vault presets default to 900 s; the vault dialog caps input at 3600 s). It runs from the exchange, and the JWT's `exp` does not shorten it (C-token-lasts-ttl); an exchange may ask for less, from 60 s |
| `control_sub` | Optional reserved subject for setup-time connection verification: returns `200 OK` without minting a token |

### Mandatory pinning

Every trust `jwt_trust.put` stores, and every new trust `POST /v1/jwt-trusts/check` checks before it is stored, pins at least one exact claim (no `*`) or a non-empty `sub_prefix`. Most issuers serve many tenants that pick their own audience, such as Buildkite's `https://agent.buildkite.com`, so a trust that pins nothing accepts every tenant's tokens. `state.json` `Validate()` does not check this rule, so a state file written before it still opens.

Trusting a multi-tenant issuer's `iss` alone enables cross-tenant confused-deputy access. Both `jwt_trust.put` and `state.json` `Validate()` reject a trust for a known shared issuer unless it pins an exact, non-wildcard partition:

| Shared issuer | Required pinning |
|---|---|
| `https://identity.anthropic.com/agents` (Claude Tag) | Exact non-wildcard `claims.tenant` or non-wildcard `sub_prefix` naming an org segment that ends at a slash (`/org/<id>/`), so `/org/org_1` cannot match `/org/org_12/…` |
| `https://token.actions.githubusercontent.com` (GitHub Actions) | Exact numeric `claims.repository_owner_id` and `claims.repository_id` |
| `https://gitlab.com` (GitLab CI) | Exact non-wildcard `claims.namespace_id` or `claims.project_id` |

A Claude Managed Agents grant comes from a per-customer issuer, `https://identity.anthropic.com/issuers/iss_<id>`, which the customer gives the relying party ([accept-workload-authorization-grants](https://platform.claude.com/docs/en/managed-agents/accept-workload-authorization-grants.md)); its `tenant` claim repeats that id. So the Managed Agents preset leaves the issuer empty for the person to paste the customer issuer, and pins `tenant`.

### Record MAC and state versioning

- Cloud jobs were introduced in version 3 of `state.json`. See `proxy/docs/formats.md`, "State MAC", for the current version.
- Record MAC domain: `"scro/v1/jwt-trust"`, covering the canonical trust JSON without `mac`, `created_at`, and `updated_at`.
- State MAC includes `"jwt_trusts": [mac, ...]` only when `len(state.JWTTrusts) > 0`, so deployments with no trusts keep their existing state MAC unchanged.
- The gate's migration 0040 adds the instance columns and `instance_blocks`, where the gate process keeps its copy of the blocks of one run. From this build on, a gate refuses to start on a database that holds a migration newer than its own (`gate/apps/web/src/server/db/sqlite.ts`). A gate built before 0040 cannot refuse: rolled back alone, it ignores `instance_id`.
- There is no rollback past this build. A proxy built before it refuses `stateVersion` 3, and `scro-host upgrade --rollback` refuses a tree that adds a gate migration or raises `stateVersion` (`gate/docs/deploy/vm.md`, "Operate"). Fix forward.
- `jwt_trust.put` and `jwt_trust.remove` both require an unlocked vault and a passkey with kind `"unlocks"`. Replacing or removing a trust immediately ends all live in-memory ephemeral tokens minted under that trust id.

## 2. Exchange flow and JWKS verification

### `POST /v1/oidc/exchange`

1. The workload opens `CONNECT <agent_host>:443` on the proxy listener with `Proxy-Authorization: Basic base64(<user>:oidc:<jwt>)` or `Basic base64(<user>:jwt:<jwt>)`.
2. **Pre-parse defenses:** the proxy enforces a `Proxy-Authorization` header cap (24 KiB) and a raw JWT cap (16 KiB). Any `CONNECT` host other than the agent host is refused with `407`. For the agent host, a per-source-IP rate limit (30 a minute, burst 10; IPv6 bucketed by `/64`) runs before parsing the JWT or reading vault state. Its table holds 4096 addresses and evicts the least recently used one when full, so filling it from many addresses cannot lock out a new one.
   - Behind an L4 proxy that hides client addresses, such as Fly's default, every client shares one bucket, and any client, with a valid JWT or not, can spend it for all. scro accepts this risk (C554); passing client addresses through PROXY protocol stays deferred (proxy D50). The per-trust limit in step 8 bounds something else: how many tokens one trust's workloads mint.
3. Inside the terminated TLS tunnel, only `POST /v1/oidc/exchange` is accepted (body cap 16 KiB, optional JSON `{"ttl_s", "trust_id", "display_hint"}`). Any other path or method is refused `403`. One 10 s read deadline covers the request head and body, and the connection closes when it passes, since nothing is verified until the body arrives.
4. **Vault locked:** returns `503` (`vault_locked`) before reading trusts, because a locked vault cannot verify record MACs.
5. **Signature first:** the proxy strictly validates base64url segments and decodes header/payload JSON with duplicate-key rejection (rejecting any `crit` header), inspecting `alg`, `typ`, `kid`, and `iss` only to select candidate stored trusts whose record MACs verify against the unlocked vault and whose `issuer` matches `iss`. It never fetches JWKS for an issuer no stored trust names, and verifies signatures per candidate `jwks_uri` so two trusts sharing an issuer cannot cross-sign.
   - `jwks_uri` must be `https://` on the issuer's host (and discovery checks `openid-configuration` `issuer == iss`). Outbound JWKS fetches use the network guard (public unicast addresses only, refusing loopback/private/interface/self/gate-process addresses), no redirects, singleflight deduplication, and bounded response size (256 KiB) and timeout (10 s).
   - Unknown `kid` triggers a JWKS refetch at most once every 5 minutes per issuer (anti-amplification).
   - A JWT that did not verify gets one answer, `401` `invalid_token` "JWT did not verify", whatever the reason; the request log has the reason (C-unverified-jwt-one-answer). The refusals after the signature name their reason, which a workload needs.
   - Stdlib crypto only: `RS256` (RSA 2048–8192 bits), `ES256` (P-256 raw 64-byte `R||S`), `EdDSA` (Ed25519). `alg: none` and any `crit` header are rejected.
6. **Claims verification:**
   - `iss` exact match; `aud` contains the deployment's vault origin (`SCRO_PROXY_VAULT_ORIGIN`).
   - `exp` required (`now <= exp + 60s`, and `exp - now <= 24h`); optional `nbf` (`now + 60s >= nbf`) and `iat` (`iat <= now + 60s`).
   - `typ` matches `require_typ` when set (`oauth-wag+jwt` for WAG profile).
   - `sub` required, non-empty, <= 512 chars; matches `sub_prefix` when set.
   - Every entry in `trust.claims` matches the JWT payload (decoded with exact numeric precision so 64-bit numeric IDs never collide).
   - If `trust.require_jti` is true, `jti` must be non-empty and unseen in the in-memory replay cache `(trust_id, jti)` until `exp + 60s`. The cache holds at most 4096 entries per trust and 65536 in all, and fails closed with `503 jti_cache_full`, so one trust with long-lived JWTs cannot fill it for the others. Verification reserves the `jti`; a refused or failed mint releases it, so a retry of the same JWT is not refused as a replay.
   - The cache lives in memory, so after a proxy restart a captured `require_jti` JWT can be exchanged once more within its lifetime (at most 24 h, step 6). A caller that needs single use across restarts issues short-lived JWTs.
7. **Setup-time connection check:** if `trust.control_sub` is non-empty and `claims.sub == trust.control_sub` (after signature, issuer, audience, expiry, and tenant/claim checks pass), the proxy returns `200 OK` with `{"ok": true, "control": true, "trust_id": ..., "agent_id": ...}` and **mints no token**. A foreign-tenant JWT whose signature verifies for the issuer but fails tenant/claim/sub pinning returns `403` (`trust_refused`); invalid signature, bad `aud`, expired token, unknown issuer, or replayed `jti` returns `401`. `POST /v1/jwt-trusts/check` on the vault listener runs the same checks in an isolated temporary verifier (requiring an unlocked vault and read cookie) so setup checks never pollute live JWKS or `jti` caches.
8. **Mint and audit:** before minting, the proxy re-verifies that the vault did not lock and the trust MAC/revision did not change during JWKS I/O, applies a per-trust limit (60 a minute, burst 20; `429 rate_limited`) and a cap on live tokens (2000 per trust, 10000 in all; `503 capacity_exceeded`), refuses a JWT past its `exp`, then mints a bounded in-memory ephemeral token (`scro_<id>_<secret>`) that lasts the trust's `ttl_s`, or the shorter one the body asked for (one under 60 s is ignored), so a workload that runs longer exchanges a fresh JWT, appends a `jwt_trust.exchange` record (trust id, issuer, sub, instance id, machine name, token id, ttl, peer address; never the JWT or secret) to `audit.jsonl`, and returns `200 OK` with `{token, token_id, agent_id, instance_id, display_hint, trust_id, expires_at, setup_lines}`. Refused exchanges go to the request log only. Ephemeral tokens cannot call onboarding routes of machine tokens from `token.mint` (`/v1/intake/*`, `POST /v1/credential-offers*`, `POST /v1/credential-requests*`, `POST /v1/credential-releases`).
9. **Post-step revoke:** an ephemeral token may revoke itself immediately via `DELETE /v1/oidc/exchange` on the agent host.

### Ephemeral token lifecycle and invariant

Ephemeral tokens live in proxy memory only and never reach `state.json`. An ephemeral token is a bearer token: unlike a machine token's first-use binding (C159), it is bound to no source address, so whoever holds it may use it until it ends. Every ephemeral token ends immediately on:

- vault lock (via `Vault.OnClose`);
- proxy restart;
- removal or replacement of its `jwt_trust`, or deletion of a credential the trust lists;
- expiry; or
- self-revocation (`DELETE /v1/oidc/exchange`).

No wait, unlock or renewal brings an ephemeral token back, so the proxy process's refusals and WebSocket close reasons tell its workload to exchange a new JWT (C563). A refused exchange names what to try next, such as a new JWT, an unlock, or the person checking the cloud jobs.

Four bounds preserve the fresh-assertion invariant (`proxy/AGENTS.md`): authority is a subset of a passkey-signed `jwt_trust`; every mint appends `jwt_trust.exchange` to `audit.jsonl`; removing or replacing the trust ends its tokens; no ephemeral token is written to `state.json`.

## 3. Two-tier agent attribution

| Tier | Wire field | Trust level | Role |
|---|---|---|---|
| Fleet | `agent_id` | Proxy-verified (machine token or `jwt_trust.agent_id`) | Policy rules, rate limits, held/pending caps, notification coalescing, fleet grants, the block of every run |
| Instance | `instance_id` (optional) | Proxy-verified, immutable (`jwt:<trust_id>:<key>`, below) | Audit/History attribution, the approvals an instance joins, spends, lists and withdraws, and the block of one run (below) |
| Display hint | `display_hint` (optional) | Untrusted, sanitized (<= 80 runes, no control/invisible chars) | Display-only label on approvals and History (WAG `nickname`, `sandbox_name`, or local session label); boxed as untrusted text, never matched by policy, grants, or blocks. `GET /api/audit` returns it apart from each record's text (`displayHint` beside `text`), so it never enters a sentence scro writes |

### Canonical `instance_id` format

For a cloud job, an instance is one run where the issuer has a claim that names one, and the JWT's `sub` otherwise (`instanceKey` in `proxy/internal/jwttrust/verify.go`). The key is scoped by `trust_id`, so two trusts sharing an issuer or two issuers using the same value never collide:

| Trust | Key | Why |
|---|---|---|
| Profile `github-actions`, or issuer `https://token.actions.githubusercontent.com` | `run:<run_id>` | GitHub's default `sub` names a repo and a ref or event, such as `repo:ORG/REPO:pull_request` for every pull request job, so it is a class of jobs the workflow picks. `run_id` names one workflow run, and a re-run keeps it while `run_attempt` counts up ([GitHub OIDC reference](https://docs.github.com/en/actions/reference/security/oidc)). So a re-run is the same instance: within the approval's lifetime it spends the approval its first attempt opened (C196), and a block of the run covers it |
| Issuer `https://gitlab.com` | `pipeline:<pipeline_id>` | The default `sub` is `project_path:…:ref_type:…:ref:…`; `pipeline_id` is always present, names one pipeline and survives a job retry ([GitLab ID tokens](https://docs.gitlab.com/ci/secrets/id_token_authentication/)). A self-managed GitLab issuer keys on `sub` |
| Claude Managed Agents, Claude Tag, and any other issuer | `sub` | A Managed Agents grant's `sub` names one agent, built from `tenant` and `agent_id`, and the grant carries no session, run or sandbox claim ([accept-workload-authorization-grants](https://platform.claude.com/docs/en/managed-agents/accept-workload-authorization-grants.md)). A Claude Tag token's `sub` names one agent in one organization, an agent belongs to one Slack channel, and no claim names a conversation or run ([token reference](https://claude.com/docs/claude-tag/admins/federated-access/token-reference.md)). A custom OIDC issuer's run claims are unknown to scro |

A run id is 1 to 20 digits, sent as a string or a number. An exchange refuses a JWT under a GitHub Actions or gitlab.com trust that lacks its run claim (`401 invalid_token`), before its `jti` is spent. The key becomes the instance id:

- `jwt:<trust_id>:<key>` when the key matches `^[A-Za-z0-9._:/@-]{1,128}$` and does not start with `h$`.
- `jwt:<trust_id>:h$<first 32 lowercase hex chars of SHA-256(key)>` otherwise.

So a block of one run on a GitHub Actions or gitlab.com trust stops that run and its re-runs. A hostile workflow starts a new run, a new instance, each time: the block of every run stops all of them, and the vault page's block dialog says so.

### Block of every run or of one

The proxy process keeps the blocks and refuses the requests (`proxy/docs/ARCHITECTURE.md`, "Blocks"; C-machine-block).

- A block of every run stops every instance under `agent_id`.
- A block of one run, keyed on `(agent_id, instance_id)`, stops only that one instance for 1 hour. The gate process denies that instance's pending approvals, ends its unconsumed approved approvals with the end reason `instance-block` (History says it ended when you blocked this agent instance), and leaves sibling instances' approvals and fleet grants intact. A block of an instance id under one agent never replaces or holds back a block of the same instance id under another agent, and a block under a machine name the instance does not run under affects nothing.
- The block icon on the cloud job's card on the vault page starts either, and lifts it early with a passkey that unlocks. It offers every connected run, runs that signed in within the last hour (`RecentRunWindow`, up to 64 per trust in proxy memory, retained across vault lock and cleared on trust change/removal or proxy restart), runs already blocked, and the run carried in an approval's `#machine=<agent>[&instance=<instance_id>][&return=<return_path>]` link (preselected even after its ephemeral token ended), naming each run by its instance key (such as `run:<run_id>`, `pipeline:<pipeline_id>`, or `sub`) alongside its display hint when available.

### What is per instance and what is per fleet

An instance id enters the request fingerprint (`requestFingerprint` in `gate/packages/core/src/approval.ts`), so what matches on the fingerprint is per instance. A request joins only a pending approval its own instance opened, and a join by an intent that reads the same also requires the same instance id. A retry spends only its own instance's approve-once approval, and `can --request` matches the same approvals `/v1/authorize` does.

The agent API matches an approval on (machine name, instance id). The proxy sends the instance id as `X-Scro-Instance-Id` under the agent signature (`proxy/docs/formats.md`, "Agent signature"), so an instance lists, reads, waits on and withdraws only its own approvals, and a call without an instance id sees only approvals without one. A block of the run denies its pending approvals and ends its unused approved ones; `can` answers deny for it, and `whoami` reports it as `instanceBlock`.

Everything else stays per fleet, keyed on the machine name:

- A standing deny (`standingDenyKey`) denies the same request from every instance.
- A timed grant can be scoped either to **this run** (`"This run"`, via `GrantScope.groupId`, settling only that run's matching pending approvals) or to **every instance** (`"All of <machine name>"`, settling every instance's matching pending approvals).
- The pending-approval and held-approval caps, the agent API rate limits and the block of every run count or stop all instances together.

### Seam contract impact

`POST /v1/authorize` adds two optional fields (`instance_id`, `display_hint`). Neither enters `request_hash`, so existing `request_hash` vectors remain unchanged.

The agent API's signature adds `X-Scro-Instance-Id` for an ephemeral token's call, signed under the label `scro/v1/agent-instance` (`proxy/docs/formats.md`, "Agent signature"). A gate built before it refuses such a call (`401`), so instances never fall back to sharing the agent's approvals. A machine token's call keeps the `egress-broker/v3/agent` message.

## 4. Local per-tab/session attribution

Developers running multiple local sessions under one OS user (such as several Claude Code tabs on a laptop) can attach an untrusted session label without minting separate passkey tokens:

- CLI flag: `scro run --label <name> -- <command...>`
- Environment variable: `SCRO_SESSION_LABEL=<name>` (`--label` takes precedence over `SCRO_SESSION_LABEL`).
- Label syntax: `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` (safe in URL userinfo and shell without escaping).
- Transport: `scro run` exports `SCRO_SESSION_LABEL` into the child process and rewrites `HTTPS_PROXY` (and `https_proxy` if set) from `https://<agent>:<token>@<host>:<port>` to `https://<agent>+<label>:<token>@<host>:<port>`. Because `agent_id` never contains `+`, the proxy splits `Proxy-Authorization` username on `+`, authenticates `<agent>` against the machine token, and forwards sanitized `<label>` as `display_hint`.
- Approvals and History display it as `<agent_id>` paired with a boxed untrusted `display_hint` (e.g. `macbook` beside boxed `ios-app-24`).
- The token forwarder (`docs/design/token-forwarder.md` §4.2): `scro run` adds `+<label>` the same way when the env file holds a forwarder line. `scro forwarder` checks the forwarder secret against `<agent>` and sends `<agent>+<label>` with the machine token on its upstream `CONNECT`.

## 5. G3: `unlocks` passkey required for policy signing and early lifts

`gate/apps/web/src/server/vault/policy.ts` `finish` enforces `signer.kind === "unlocks"` after `verifiedSigner` verifies the assertion against the proxy's passkey list. An `approves only` passkey can still sign in and approve requests, and is refused with `403 unlocks_required` when signing a policy version. This closes the C116 §3 caveat that previously discouraged adding approves-only teammate passkeys.

`unfreeze.finish` in `gate/apps/web/src/server/vault/lifts.ts` makes the same check through `verifiedUnlocker` in `verify.ts`, and the proxy process's `block.lift` through `checkSignerKind` (`403 approves_only`): lifting a block or a freeze early widens access, so a passkey that approves only is refused, as C275 refuses it for widening vault changes. The vault page offers only passkeys that unlock for these three taps.

The canary box keeps its offered passkey, which approves only (`proxy/docs/design/ui-merge.md` §8). The canary runner signs a policy version itself only with a passkey that unlocks; with the canary box's, it prints the vault page link for each of its two policy versions and waits for the person's tap (`gate/agent_docs/canary.md`, "The runner's passkey"). A key file on the canary box that unlocks would control the whole vault, so a canary run costs two taps.
