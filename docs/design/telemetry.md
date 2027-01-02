# Telemetry

Status: Built and dark. Telemetry is off by default, and no build of scro
sends a report, whatever the setting: the code holds no endpoint address
(C-telemetry-dark-default). What §4.3 and §4.5 say of the endpoint is planned.

What scro's telemetry counts, what a report would send and how to turn it
on and off. Terms are in `GLOSSARY.md`.

**While dark:**

- `SCRO_GATE_TELEMETRY` unset is `off`: scro counts nothing, reads no
  counters, makes no install id and makes no telemetry request.
- `local` counts, and writes each week's report to the telemetry log (§4.7),
  so you can read what a report holds. It never sends one.
- `ask` and `on` follow §4.6 and §4.9, and also only write the log.
- Sending starts only with a release that adds the endpoint's address to the
  code, after a lawyer's reading (§4.9). No setting adds one.

Labels: **sourced** means read from the linked page on 2026-11-26.
**Unverified** means nobody checked it. **Estimate** means nobody measured
it.

## Decided (2026-11-26)

The owner's decisions, which this design keeps:

- Telemetry is planned to be on by default outside the EU. Until a release
  sends, it is off by default everywhere (C-telemetry-dark-default).
- An install in the EU is asked once and sends nothing until a person
  answers yes (Q2, §4.9).
- Everyone can turn it off with one setting.
- The docs give it one brief line, the privacy policy one line. Setup
  shows one line, with no prompt and no extra tap (Q5, 2026-11-27, §4.10);
  onboarding has no other callout.
- Preset names go out from the public preset list, and `custom` for the
  rest (Q1).

## Summary

- **One report a week**, planned to go from the gate process only to one
  endpoint the operator runs. It carries the install id, the week and the counter list of
  §2: buckets, versions, flags and values from closed lists in code. Never a
  token, a credential, a request, a name of a repo, owner, host or person, a
  path, an address or a passkey identifier.
- **Counted from records scro already keeps.** Most counters are queries over
  the gate's SQLite and audit log and a new seam read of the proxy process's
  counts. Counters that need new counting code are marked **New count** in §2.
- **Closed at both ends.** The gate builds the report through a closed
  schema; the endpoint refuses any member the schema lacks. The list is
  published and the code is in the public repo.
- **Logged first.** Each report is written to the telemetry log in
  the gate's data volume before it is sent. `scro-host telemetry` shows it.
- **One setting per deployment.** `SCRO_GATE_TELEMETRY`, `off` by default.
  Turning it off deletes the install id.
- **One line at setup**, once a release sends. "scro sends weekly usage counts", with a link to
  the counter list and how to turn it off, at the end of `scro-host
  install`. No prompt and no tap (§4.10).
- **The EU is asked first.** An install placed in the EU by its browser's
  time zone sends nothing until a person answers yes (§4.9).
- **The endpoint keeps no address.** No code reads it and no log keeps it.
- **Fail silent.** A send runs on its own, gives up after four tries a week,
  and never touches a request, a hold or a ceremony.

## 1. Rules

The design follows from these. §4 says how each holds.

- **Only the counter list leaves.** Every value is a type of §2.1. The gate
  process never holds a secret (`GLOSSARY.md`, "gate process"), and the
  counter read gives it counts and names from closed lists only (§4.1).
- **Never sent:** a token, a machine token, a credential or secret, a
  request or its body, a repo name, an owner name, a host name, a path, an IP
  address, a person's name, a passkey identifier (`gate/AGENTS.md`, "Security
  invariants"). §2.7 lists every candidate
  refused.
- **Buckets, not counts.** Every count and duration goes out as a bucket. A
  point in time goes out as the week only.
- **One sender.** The gate process sends. The proxy process, the CLI, the
  vault page and the gate app's pages send nothing.
- **Log before send.** A report that is not in the telemetry log is not sent.
- **Fail silent.** A failed send never changes what scro does.
- **Decides nothing.** No bill, plan cap, abuse rule or support answer reads
  telemetry. Turning it off costs nothing.

## 2. The counter list

The report carries the install id (§3), the week and the schema version
(§4.3), and the counters below. Zero entries of a map are left out, and a
counter with no source this week is absent.

`gate/packages/core/src/telemetry/` holds the closed lists and the report's
schema. A test (`gate/apps/web/src/server/telemetry/report.test.ts`) fails
when a counter is in the schema or in the tables below and not in both.

### 2.1 Types

| Type | Values | Why it is safe |
|---|---|---|
| bucket | `0`, else the largest power of two at most the count, capped at `65536`: 37 goes out as `32` | Hides the exact number: 2 and 3 look alike, as do 32 to 63 |
| window | `15m`, `1h`, `4h`, `12h`, `24h`, `3d`, `7d`, `longer`: the shortest at least the duration. The vault page's quick choices (`WINDOW_CHOICES` in `proxy/internal/admin/assets/app.js`) and the default cap of 168 h (`proxy/docs/deploy.md`) | A picked chip, not a time |
| wait | `30s`, `90s`, `10m`, `1h`, `longer`: from an approval's creation to its end. `90s` is GitHub's hold (`GLOSSARY.md`, "hold") | A duration bucket, no time of day |
| hours | `15m`, `1h`, `4h`, `8h`, `24h`, `other`: a stored grant's minutes when they are one of the approval page's default chips (C192, C-grant-duration-choices), else `other`, such as a typed time or a duration only the policy offers (C-policy-grant-durations) | As window |
| flag | `true`, `false` | One bit of configuration |
| version | `v<X.Y.Z>`, a release tag (`GLOSSARY.md`, "release"), or `dev` | Public release names only |
| enum | One value of a closed list in code, named in the counter's row | Product vocabulary, the same for everyone |
| map | Keys of one enum, or versions; values of one type above | As its keys and values |

### 2.2 Install

| Counter | Type | Source | Why it is safe |
|---|---|---|---|
| `version` | version | `scroVersion` (`gate/apps/web/src/lib/version.ts`), cut to its tag; `dev` when it names no tag. One version covers both processes (C201) | A release name. Never the commit: a fork's own commit names that fork |
| `ahead` | flag | `scroVersion` names commits after its tag | Says "patched", not which patch |
| `arch` | enum `x64`, `arm64`, `other` | Node's `process.arch` in the gate process (`gate/apps/web/Dockerfile` runs Node) | Two common values |
| `deployment` | enum `host-kit`, `compose`, `fly`, `railway`, `laptop`, `other` | `SCRO_GATE_DEPLOYMENT`: the host kit passes `host-kit`, `compose.yml` defaults to `compose`, `gate/deploy/fly/deploy.sh`'s gate configuration sets `fly`, `railway.md`'s gate service variables set `railway`, `sudo scro setup laptop` sets `laptop` | A packaging name |
| `network` | enum `public`, `tailnet`, `unknown` | `SCRO_HOST_NETWORK`, which `compose.yml` passes to the gate process | The network model's name |
| `proxy_mount_wait` | flag | Proxy configuration: `SCRO_PROXY_DATA_DIR_WAIT_TIMEOUT` is positive | One bit; no mount path or timeout |
| `proxy_seam_secret_file` | flag | Proxy configuration: `SCRO_PROXY_SEAM_SECRET_FILE` is set | One bit; no secret, file path or contents |
| `proxy_body_preview_overrides` | map `default`, `github`, `aws`, `azure`, `gcp`, `googleworkspace`, `cloudflare`, `railway`, `fly`, `hetzner`, `slack`, `ssbroker`, `polar`, `mcp`, `llm`, `route` → flag | **New count** from proxy configuration: `SCRO_PROXY_BODY_PREVIEW_LIMIT` (`default`) or `SCRO_PROXY_GATE_{ID}_BODY_PREVIEW_LIMIT` (gate id) is configured away from its built-in default (C-configurable-body-preview-cap) | Closed key list (`default` plus gate registry ids) and booleans only; no byte size or payload content |
| `gate_seam_secret_file` | flag | Gate configuration: `SCRO_GATE_SEAM_SECRET_FILE` is set | One bit; no secret, file path or contents |
| `gate_uds_seam` | flag | Gate configuration: `SCRO_GATE_SEAM_SOCKET` is set | One bit; no socket path |
| `gate_cookie_free_session` | flag | Gate configuration: `SCRO_GATE_COOKIE_FREE_SESSION` is active (`cookieFreeSession === true`) | One bit; no origin, host or session data |

Not sent: the operating system (Linux in the gate's container image; Linux or
macOS for a native laptop deployment); the host's distribution, which a
container cannot see and the host kit fixes at Ubuntu 24.04; Node's version;
the proxy's build id (§2.7).

### 2.3 Inventory

The state at the latest counter read of the week (§4.1). The proxy members
are absent in a week whose every counter read found the vault locked.

| Counter | Type | Source | Why it is safe |
|---|---|---|---|
| `credentials` | bucket | Counter read | A count |
| `credentials_by_gate` | map `github`, `aws`, `azure`, `gcp`, `googleworkspace`, `cloudflare`, `railway`, `fly`, `hetzner`, `slack`, `ssbroker`, `polar`, `mcp`, `llm`, `ssh`, `none` → bucket | Counter read: each credential's `gate` member (`proxy/internal/store/records.go`) | Gate ids from the gate registry |
| `credentials_skipping_gate` | map gate id → bucket | Counter read: credentials with no `gate` member whose allow rules name a host of a preset with that gate (`gateRules.gatedHost`, `proxy/internal/admin/actions.go`), but `aws`, `gcp` and `googleworkspace`, whose hosts take no such credential: keys stored before their preset gained the gate, which the vault page asks the person to replace (C315, C358). Tells how many upgrades still skip a gate | Gate ids from the gate registry |
| `credentials_by_preset` | map preset name or `custom` → bucket | Counter read. The credential record holds no preset member, so the proxy takes the built-in preset (`presets.All()`, `proxy/internal/presets/presets.go`, including `cloudflare-r2`, `fishaudio`, `scaleway`, `meta`, `google-search-console`, `npm`, `pypi`, `testpypi`, and `crates-io`) whose name prefixes the credential id (an id is the preset's name, `-` and a random suffix, C149; the longest match wins, so `zai-coding-plan` beats `zai`); for an older id, the one preset whose hosts all its allow and ask rules name; else `custom` | Names from the public, fixed preset list; never a host. Reveals which vendors an install uses; decided (Q1) |
| `credential_field_placements` | map `header`, `basic`, `query` → bucket | Counter read: credentials with fields that have at least one placement of that kind (`Credential.Fields` and `Injection.Place`, `proxy/internal/store/records.go`). Tells whether people store keys with several values, and whether query placements are used (C-multifield-custom-credentials) | Three fixed words. Never a field's name or value, a header, a parameter or a host |
| `google_workspace_access` | map `gmail.readonly`, `gmail.modify`, `gmail.send`, `drive.readonly`, `drive.file`, `drive`, `calendar.readonly`, `calendar.events` → bucket | Counter read: credentials whose `google_grant` holds the scope (`proxy/internal/store/records.go`). Tells which products people connect and how widely | The closed list of scopes `scro key add google-workspace` offers; any other scope is left out. Never the account, its domain or the client id |
| `tokens` | bucket | Counter read: machine tokens | A count |
| `tokens_by_key_tier` | map `secure_enclave`, `tpm2`, `forwarder`, `bearer` → bucket | Counter read: each machine token's `key_tier`, or `bearer` when unbound (`proxy/internal/store/records.go`) | Closed custody enum; never a public key, machine name or token id |
| `tokens_wide` | bucket | Counter read: tokens whose source CIDRs reach past one machine, wider than `/32` or `/64` (C159). A token with no source CIDRs counts too, unless it binds to the first address that uses it | A count, never a CIDR |
| `tokens_with_alerts` | bucket | Counter read: tokens with an expiry alert (C179) | A count |
| `jwt_trusts` | bucket | Counter read: configured cloud jobs (`proxy/internal/store/jwt_trust.go`) | A count; never an issuer, tenant claim or machine name |
| `jwt_trusts_by_profile` | map `oidc`, `wag`, `github-actions`, `claude-tag` → bucket | Counter read: each cloud job's `profile` (`proxy/internal/store/jwt_trust.go`) | Closed profile enum; never an issuer URL or tenant claim |
| `passkeys` | map `unlocks`, `approves only` → bucket | Counter read: passkey kinds (`GLOSSARY.md`, "passkey kind") | Never a credential id, a name or an AAGUID |
| `push_devices` | bucket | Gate: live Web Push subscriptions, the rows of `push_subscriptions` with an endpoint | Never an endpoint, which is a capability URL |
| `apns_devices` | bucket | Gate: live APNs device registrations in `push_subscriptions`, with an unexpired relay token | A count, with no device key or relay token |
| `ntfy` | flag | `SCRO_GATE_NTFY_URL` is set | Never the URL: its topic is its secret |
| `ntfy_token` | flag | `SCRO_GATE_NTFY_TOKEN` is set | Never the token |
| `policy_versions` | map gate id → bucket | Gate: `policy_versions` | A count |
| `rules` | map gate id → bucket | Gate: rules of the policy in force | Never a pattern |
| `listed_owners` | bucket | Gate: the GitHub policy's listed owners | Never a name |
| `chatops_word_repos` | bucket | Gate: repo entries across `chatops[].wordRepos` in the GitHub policy in force (C-chatops-word-repos) | A count only; never a command or a repo name |
| `grant_durations_set` | map gate id → flag | Gate: the policy in force sets `grantDurations` (C-policy-grant-durations) | One bit per gate; never the durations |
| `grants_active` | map grant width → bucket | Gate: grants not expired, used up or revoked; widths of `GLOSSARY.md`, "grant width" | A count per width |
| `frozen_branches` | bucket | Gate: `frozen_branches` now | Never a branch |
| `machines_with_canaries` | bucket | **New count** in the proxy process: distinct enrolled machines with at least one `active` decoy in `canaries.json` (available while locked), served by the counter read | A count only; never a machine name, decoy id, path or HMAC tag |

### 2.4 Activity in the week

| Counter | Type | Source | Why it is safe |
|---|---|---|---|
| `agents` | bucket | Gate: distinct machine names in the week's `decision` records | A count, never an id |
| `decisions` | map gate id → map action → map `allow`, `deny` → bucket | Gate audit log: each `decision` record's `actionNames`, each action once a record, and `decision` (`gate/apps/web/src/server/authorize/authorize.ts`) | Action names of the action table (`gate/docs/actions.md`) and the generic gate's `route.call`; never an AWS `operation` or a target |
| `approvals` | map gate id → map action → map `asked`, `approved`, `denied`, `expired`, `settled`, `withdrawn` → bucket | Gate: `approvals` rows created or ended in the week, by `status` and the actions of `intent` (`db/migrations/0037_withdrawn.ts`). The generic gate counts under `route`, with its one action `route.call` (C486) | As `decisions`; never a host, a URL or a resource id |
| `longer_word_approvals` | map `asked`, `approved`, `denied`, `expired`, `settled`, `withdrawn` → bucket | Gate: GitHub `approvals` rows created or ended in the week whose `intent` has a fact named `longer-word`, a chatops command the text carries only inside a longer word (C445), by `status`. Tells how often an `anywhere` command in a path or URL costs the person a tap, and how they decide it | A count per status; never the command, the word or the text |
| `approval_reach` | map gate id → map `once`, `group`, `grant`, `stop_asking` → bucket | Gate: approved approvals by what they made: no grant, a grant, or, under `stop_asking`, a policy version the person signed that let the waiting request through, from "Stop asking" (C192) or another policy change, per gate, since every gate offers them (C386), except the generic gate `route`, which has no policy and so offers only `once` and `grant` (C486, C-route-grants). `group` counts each member of an approval group one passkey tap approved, whose `approval.approve` audit record keeps the approval group change (C487), and `once` the other approvals that made no grant. Only `github` has `group`, since an approval group needs one repo | Gate ids from the gate registry; a count per approval option, and of approval group members |
| `approval_wait` | map wait → bucket | Gate: each ended approval's `created_at` to its end | A duration bucket |
| `standing_denies` | bucket | Gate: approvals denied with `denied_until` (`0008_denied_until.ts`) | A count |
| `agent_blocks` | bucket | Gate audit log: `agent.block`, a block of a machine or of every run of a cloud job | A count |
| `group_blocks` | bucket | Gate audit log: `instance.block` whose selector ends in `/*` (`fw:<token_id>:g_<group>/*`), a block of one forwarder session group | A count; never a token id, group id or display hint |
| `instance_blocks` | bucket | Gate audit log: `instance.block`, a block of one run or one session member | A count; never an instance id or display hint |
| `grants_created` | map grant width → bucket | Gate: `grants` rows created in the week | A count per width |
| `group_grants` | bucket | Gate: `grants` rows created in the week with a `group_id`, a grant scoped to one forwarder session group or cloud-job run | A count; never a group id, instance id or machine name |
| `grants_several` | bucket | Gate: `grants` rows created in the week whose `scope` holds a set of names, such as the Workers of `resources` (C-observed-values), a grant bundle's included | A count; never a name or how many a grant holds |
| `grant_hours` | map hours → bucket | Gate: the minutes each created grant stores | A chip, or `other` |
| `grants_revoked` | bucket | Gate audit log: `grant.revoke` | A count |
| `policy_signed` | map gate id → bucket | Gate: policy versions created in the week | A count |
| `store_choices` | map gate id → bucket | **New count** in the gate: policy versions signed from a draft the store choice's page made (`/onboarding/{gate}/{credential id}`, `CloudflareStoreChoice`), which the draft would mark: stores where the person picked "Let agents do what this token allows" and signed it (C365, `docs/design/service-onboarding.md` P6, P9). A pick left unsigned is not counted. Tells how many people want no asks for a key | Gate ids from the gate registry; never a credential id or an account |
| `proposals` | map gate id → map `created`, `signed`, `signed_in_part`, `rejected`, `withdrawn` → bucket | Gate: each gate's `proposals`, so the team sees whether agents propose to a policy other than GitHub's (`scro policy propose --gate`) and how often agents withdraw open proposals | A count per outcome; a gate id is one of scro's own |
| `proposals_by_input` | map `edits`, `policy_json` → bucket | **New count** in the gate: proposals created by input form (`edits` array vs desired `policy` JSON lowered on the server) | Two fixed enum values and a bucket count; never policy content, rules, or edits |
| `aws_mapping_proposals` | map `created`, `signed`, `rejected`, `withdrawn` → bucket | Gate: `proposals` of the gate `aws` whose one edit is `MapCredential`, so the team sees whether agents set up the credential map or the person does by hand (C-aws-initial-map-proposal) | A count per outcome; never a credential id, an account or a machine name |
| `branch_freezes` | map `frozen`, `lifted` → bucket | Gate audit log: `branch.freeze`, and `branch.unfreeze` with a signature | A count |
| `sign_ins` | bucket | Gate audit log: `session.start` | A count |
| `agent_api` | map route → bucket | **New count** in the gate per `/v1/agent/*` route of `gate/apps/web/src/server/agent/api.ts`: `whoami`, `actions`, `policy`, `can`, `proposals.list`, `proposals.create`, `proposals.withdraw`, `approvals.list`, `approval`, `approvals.withdraw`, `grants`, `blocks`, `audit_exports.create`, `audit_exports.get`, `audit_exports.withdraw`, `audit_exports.data`, `unfreeze_requests.create`, `bundles` (every bundle route, requests to remove a template included), and `mcp.authorize` for `POST /v1/agent/mcp/authorize` | Route names; never a query, a body or an id |
| `audit_exports` | map outcome → bucket | Gate: `audit_exports` rows by status (`pending`, `approved`, `denied`, `collected`, `expired`, `withdrawn`) | Closed status enum; never ids, scopes, or reasons |
| `cli_versions` | map version → bucket, at most 8 keys | **New count** in the gate of the `user-agent: scro-cli/<version>` the CLI sends (`gate/apps/cli/src/client.ts`). Unverified: whether the agent host forwards `user-agent` (`proxy/docs/seam.md` §3 names only the headers it adds) | A release name; any other value counts as `other` |
| `vault_changes` | map change name → bucket | Counter read: vault audit log records in the week, by change (`proxy/docs/formats.md`), such as `vault.unlock`, `token.mint`, `credential.put_many`, `jwt_trust.put`, `jwt_trust.remove` and `jwt_trust.exchange`. It also counts `token.release_credentials`, which a proxy process wrote before a release needed the person's tap, and `block.start`, the record of a block the person starts with no passkey tap | Change names; never a member of a record |
| `recovery_roles` | map `started`, `activated`, `cancelled`, `revoked` → bucket | **New count** in the proxy process after each committed recovery role transition. Counts role setup and how often people complete its wait | Counts by fixed outcome |
| `unlock_windows` | map window → bucket | Counter read: each `vault.unlock`'s `duration_s` | A chip |
| `credential_requests` | map `plain`, `secret_page`, `named`, `change`, `names`, `rules`, `release`, `custom`, `delete` → bucket | **New count** in the proxy process: credential requests opened (`POST /v1/credential-requests` that answered `201`), by kind. `names` counts a names request (`scro key names`), `rules` a rules request (`scro key rules propose`, C-key-rules-propose), `change` a change request that adds a credential (`scro key request <id>…`, C486), `release` one that only takes credentials off (`scro key release`, C-key-release-approval), `custom` a request for a key of a service with no preset (`scro key request custom`), and `delete` a request to delete a stored credential (`scro key delete`, C-removal-requests). Of the requests for a preset's key, `secret_page` counts one whose ask carried secret page params, such as Cloudflare's permission groups (C313), and `named` one that named its placeholder names (`scro key request --env`); a request with both counts under each, and `plain` counts one with neither. In memory since its start, served by the counter read | A count per kind; never a preset's params, a permission group, a placeholder name, a rule pattern, a host, a credential id or a URL |
| `batch_offers` | map `stored`, `rejected`, `closed` → bucket | **New count** in the proxy process: batch offers (`scro key add-batch`, C-batch-key-add) by how they ended; `closed` counts one that a lock or its 10 min ended. In memory since its start, served by the counter read. Tells whether people store several keys with one tap or give up on the screen | Closed outcome enum; never a preset, label, host, machine name, placeholder name or offer id |
| `machine_offers` | map `accepted`, `dismissed` → bucket | **New count** in the proxy process: machine offers resolved on the vault page, in memory since its start, served by the counter read | Closed outcome enum; never a machine name, public key or offer id |
| `read_taps` | bucket | **New count** in the proxy process: `vault.read` actions that applied, in memory since its start, served by the counter read. A read tap writes no vault audit record (`proxy/docs/ARCHITECTURE.md`, "Admin API"), so `vault_changes` misses it (C302) | A count |
| `locks` | map `passkey`, `local`, `window`, `error`, `start`, `upgrade`, `setup` → bucket | Gate: each lock its minute vault state read saw, by `locked_by` (`proxy/docs/seam.md` §7). `start` counts proxy restarts, and `upgrade` those of a planned upgrade. A lock less than a minute after its unlock goes uncounted | The seam's own enum |
| `text_sizes` | map `small`, `default`, `large`, `larger` → bucket | **New count** in the gate of the week's signed-in sessions by the `scro-text-size` cookie their requests carried (the last value seen in the week for a session that changed it; after a restart of the gate process a session counts again; any other value counts as `default`, C506) | Closed picker enum |
| `carried_sockets` | map preset name or `custom` → bucket | **New count** in the proxy process: carried sockets opened, a `101` sent to the client (`proxy/docs/design/websocket.md` §4), by the credential's preset, named as `credentials_by_preset` names it. In memory since its start, served by the counter read. Tells which providers' sockets people carry, and whether socket routes beyond the presets' are worth adding | Names from the public, fixed preset list; never a host, a path, a route or a credential id |
| `own_login_requests` | map preset name or `custom` → bucket | **New count** in the proxy process: requests that carried an own login upstream (`proxy/docs/ARCHITECTURE.md`, "Request path" step 4, C557), by the first preset in the preset list that names the host, else `custom`, named as `credentials_by_preset` names presets. In memory since its start, served by the counter read. Tells how many requests carry a login scro does not hold, such as Claude Code's browser login, the evidence for holding such logins in the vault | Names from the public, fixed preset list; never a host, a path, a header or a value |
| `public_github_release_redirects` | bucket | **New count** in the proxy process: validated anonymous HTTPS 302/307 redirects served on `github.com/<OWNER>/<REPO>/releases/download/<TAG>/<ASSET>` to `release-assets.githubusercontent.com` (C-public-github-release-assets), in memory since its start, served by the counter read | A count only; never an owner, repo, tag, asset, URL or query string |
| `mcp_oauth_enrollments` | bucket | **New count** in the proxy process: completed two-leg MCP OAuth 2.1 enrollments committed through `credential.add`, in memory since its start, served by the counter read | A count only; never a host, client id, token endpoint or credential id |
| `mcp_oauth_refreshes` | bucket | **New count** in the proxy process: upstream MCP OAuth 2.1 refresh exchanges persisted to `oauth_sessions.json`, in memory since its start, served by the counter read | A count only; never a host, client id, token or credential id |
| `mcp_stdio_authorizes` | bucket | **New count** in the gate process: `scro mcp wrap` stdio decisions recorded in `decision` audit rows (`gate = "mcp"`, `data.displayHint` starting with `"stdio:"`), via `POST /v1/authorize` from proxy `serveAgentMcpAuthorize` or direct `POST /v1/agent/mcp/authorize` | A count only; never a server name, tool name, argument or agent id |
| `google_search_console_tokens` | map `webmasters.readonly`, `webmasters`, `authorized_user` → bucket | **New count** in the proxy process: Google Search Console access-token exchanges for `google-search-console` credentials, by scope mode (`webmasters.readonly` for service-account read queries, `webmasters` for passkey-approved service-account writes, or `authorized_user` for OAuth refresh roots), in memory since its start, served by the counter read | Closed three-value scope-mode enum and bucket count only; never a site URL, sitemap feedpath, account email, client id or credential id |
| `security_incidents_total` | map kind → bucket | **New count** in the proxy process: redacted security incidents recorded in the week by event kind (`anomaly.key_proof`, `anomaly.source_cidr`, `canary.forwarder_token`, `canary.proxy_token`, `canary.placeholder`), served by the counter read | Closed kind enum and bucket count only; never an id, IP, path or token |

Per action, not per action category: the first segment (`pr`, `git`) would
hide the signal these counters exist for, which `ask` defaults people
approve nearly always (`pr.merge` against `pr.create`). Action names are a
fixed public list, so per action reveals no more than per category.

### 2.5 Errors

| Counter | Type | Source | Why it is safe |
|---|---|---|---|
| `deny_reasons` | map gate id → map reason → bucket | Gate: the `reason` code of each deny `decision` record, such as `policy`, `unreviewable`, `credential`, `expired`, `abandoned`, `denied-by-person`, `malformed`, `internal`, `waiting`, `account-mismatch`. The schema lists every code the gate sets; any other counts as `other` | A code. Never `deny_reason`, the text the person wrote to the agent (`0019_deny_reason.ts`) |
| `ceremony_refusals` | map code → bucket | Gate: refusals by `vaultErrorCodes` key (`gate/apps/web/src/server/vault/http.ts`) | A code, never the message |
| `proxy_refusals` | map kind → bucket | **New count** in the proxy process, in memory since its start, served by the counter read. A closed list of refusal kinds, such as `vault_locked`, `token_unknown`, `token_expired`, `token_address`, `key_proof`, `tunnel_rate_limit`, `no_rule`, `aws_protocol`, and the kinds of the WebSocket handshake, the lifetime cap, the SIP call check, the E2B sandbox-create check, the R2 S3 upload checks and the anonymous public GitHub release check, such as `socket_route`, `socket_host`, `socket_limit`, `socket_changed`, `lifetime_cap`, `sip_call`, `e2b_sandbox_create`, `cloudflare_r2_credential`, `cloudflare_r2_digest`, `cloudflare_r2_body_too_large`, `github_release_body` and `github_release_redirect` (`proxy/docs/design/websocket.md` §7, C-e2b-preset, C-r2-s3-uploads, C-public-github-release-assets, C-blind-tunnel-connect-limit) | A kind, never the text |
| `seam_failures` | map `passkeys`, `vault_state`, `credentials`, `token_expiries`, `counters` → bucket | **New count** in the gate: failed seam reads, per read. A locked vault's answer to the credential read is no failure | Names of fixed reads |
| `push_relay_failures` | map `unregistered`, `expired`, `rate_limited`, `unreachable`, `other` → bucket | Gate: failed APNs sends by `RelayOutcome` (`gate/apps/web/src/server/notify/push-relay.ts`). `expired` includes sends skipped because the relay token expired | A closed list of outcomes |

### 2.6 Added when built

Each joins the list with its feature: `persons` (C116),
the approval outcome `restart` (`docs/design/upgrade-robustness.md` §3.1),
and lockdowns (`docs/design/recovery.md` §6.4).

No counter is emitted while `SCRO_PROXY_PG_BROKER` is `off`; enabling it by
default must add each counter's name, §2.1 type, source, and safety proof.

### 2.7 Never sent

| Candidate | Why not |
|---|---|
| The commit, the proxy's build id | A fork's commit or a local build's hash is unique to it |
| Exact counts | Buckets only |
| A time of day, a timezone, a locale | The week only |
| Repo, owner, branch, label, chatops text, rule patterns, policy JSON | `gate/AGENTS.md`, "Security invariants" |
| Machine names, instance ids, display hints, token labels, credential ids, display labels, folders, placeholders, placeholder names | Chosen by the person or derived from what they chose or from a workload identity; a placeholder name such as `ACME_INTERNAL_KEY` names internals |
| Host params, AWS account ids, regions | Name buckets, accounts and where the infrastructure is |
| Source CIDRs, agent addr, viewer addr | Addresses |
| Passkey credential ids, names, AAGUIDs | A passkey identifier; an AAGUID names the passkey provider and adds little |
| Push endpoints, the ntfy URL | Capability URLs |
| Approval ids, fingerprints, request hashes, body HMACs | Ids of one request |
| `deny_reason`, error messages, stack traces | Free text |
| `agent_user` (C127) | Needs a third deployment variable for one rare deviation |
| CLI commands that never reach scro (`scro doctor`, `scro run`, `scro cloudflare token-url`, `scro setup gateway`) | The CLI sends nothing (§7) |
| Loopback gateway and bearer-token forwarder requests | Neither adds a marker header; key-bound forwarder enrollment is counted only via `tokens_by_key_tier` and `machine_offers` above, never per request |
| Local command and whole-agent confinement (`--confinement=sandbox`, `--confinement=whole-agent`) | Adds zero upstream marker headers and zero telemetry counters |
| Page views, clicks | No page sends anything (§7) |

### 2.8 An example report

```json
{
  "schema": 1,
  "install_id": "3f9c2a7e5b1d4c608e2f1a9b7c3d5e01",
  "week": "2026-W48",
  "version": "v0.4.0",
  "ahead": false,
  "arch": "arm64",
  "deployment": "host-kit",
  "network": "tailnet",
  "credentials": 8,
  "credentials_by_gate": { "github": 2, "aws": 1, "hetzner": 1, "none": 4 },
  "credentials_by_preset": { "github": 2, "aws": 1, "anthropic": 1, "openai": 1, "hetzner-cloud": 1, "tailscale": 1, "custom": 2 },
  "tokens": 8,
  "tokens_wide": 1,
  "passkeys": { "unlocks": 2, "approves only": 1 },
  "push_devices": 2,
  "ntfy": false,
  "ntfy_token": false,
  "agents": 4,
  "decisions": { "github": { "read": { "allow": 2048 }, "git.push": { "allow": 64, "deny": 2 }, "pr.merge": { "allow": 4 } } },
  "approvals": { "github": { "pr.merge": { "asked": 4, "approved": 4 } } },
  "approval_reach": { "github": { "once": 2, "grant": 2 } },
  "approval_wait": { "90s": 2, "10m": 2 },
  "unlock_windows": { "24h": 4 },
  "locks": { "window": 4, "start": 1 },
  "deny_reasons": { "github": { "policy": 2 } }
}
```

Estimate: 1 to 6 KB a week, by how many actions an install uses.

## 3. Identity

- **The install id** is 16 random bytes in lowercase hex, made by the gate
  process from its random source and derived from nothing: not the host, nor the
  seam secret. A hash of either would be a pseudonym
  that anyone who knows the input can test.
- **It lives** in the gate's SQLite, with the weekly slot (§4.2) and the
  answer to the telemetry question (§4.9).
- **A new one** comes each time telemetry goes from off to on, by the
  variable or a **Send**, and with `scro-host reset`, which deletes every volume
  (`gate/docs/deploy/README.md`, "The custody transfer"). `rotate` keeps the
  gate database and so the id. Turning telemetry off deletes the id at once.
- **It never rotates on its own.** Go's and Homebrew's reports carry no
  identifier at all ([Go][go-telemetry], [Homebrew][brew]). scro carries one
  for two questions that need the same install across weeks: how long
  installs stay on a release, and whether an install still runs after some
  weeks. A rotation on a timer would cut both series; the id links only
  counters.

## 4. Mechanics

### 4.1 Who sends, and what it reads

The gate process sends. It never holds a secret, so a bug in its telemetry
can leak at most what the gate knows, and the closed schema stops that. The
proxy process, which holds the vault key, makes no telemetry connection: it
answers one seam read on its fetch listener, which only private peers
with the seam secret reach (`GLOSSARY.md`, "private peer";
`proxy/docs/seam.md` §4).

**The counter read** (`proxy/docs/seam.md`, "Counter read"), in short:

```
GET {fetch listener}/v1/counters?since=2026-11-23T00:00:00Z&until=2026-11-30T00:00:00Z
Authorization: Bearer {seam secret}
→ 200 {
  "inventory": {"credentials_by_preset": {"github": 2, "custom": 2}, "credentials_by_gate": {"github": 2, "none": 2},
                "tokens": 9, "tokens_wide": 1, "tokens_with_alerts": 4, "passkeys": {"unlocks": 2, "approves only": 1}},
  "vault_changes": {"vault.unlock": 4, "vault.extend": 1, "token.mint": 2},
  "unlock_windows": {"24h": 4},
  "refusals": {"vault_locked": 40},
  "carried_sockets": {"openai": 3},
  "own_login_requests": {"anthropic": 120},
  "started_at": "2026-11-20T08:00:00Z"
}
```

- Exact counts; the gate makes the buckets. Keys come from closed lists in
  proxy code: preset names, gate ids, passkey kinds, cloud job profiles,
  change names plus `token.release_credentials`, `block.start`, `security.start` and `jwt_trust.exchange`,
  refusal kinds, window chips. No id, label, host, CIDR or record member.
- `inventory` is `null` while the vault is locked and before the first
  unlock, as the credential read answers only while unlocked
  (`proxy/docs/seam.md` §8): its counts come from records whose MACs the
  unlock verified.
- `vault_changes` and `unlock_windows` count vault audit log records in
  `[since, until)`. They answer while locked.
- The other counts, such as `refusals` and `read_taps`, run since `started_at`. The gate takes
  the difference from its previous read with the same `started_at`, and the
  whole count when the proxy process started again. An install's first read
  only sets where to count from.
- Auth, methods and fail-closed handling follow the passkey read
  (`proxy/docs/seam.md` §4). The read spends no fetch budget, writes no
  vault audit record, and holds no lock that the request path waits on while
  it scans the audit log.
- The gate reads it once an hour while telemetry is on, never while it is
  off, and keeps the latest answer of the week in its SQLite.

The other sources are the gate's own tables and audit log (§2), its minute
vault state read (`gate/apps/web/src/server/proxy-vault-state.ts`), and
in-memory counts, which the gate adds to the week's row every hour and at
stop: `agent_api`, `cli_versions`, `ceremony_refusals`, `locks`,
`proposals_by_input`, `push_relay_failures`, `seam_failures`,
`store_choices` and `text_sizes`
(`gate/apps/web/src/server/telemetry/usage.ts`). The authorize path gains one
thing: a `decision` record also names its actions, `actionNames`, since its
`actions` may hold display text. A record without `actionNames` is not
counted in `decisions`.

### 4.2 When

- **Once a week.** The report counts the previous ISO week, Monday 00:00 to
  Monday 00:00 UTC. Go uploads "approximately once a week"
  ([Go][go-telemetry], sourced).
- **The slot.** A random time in the week, drawn once with the install id.
  The report goes out at the slot of the week after the one it counts. The
  slot depends on no data, so the send time carries nothing, and installs do
  not all send at once.
- **After a restart** past the slot, the gate makes the previous week's report
  at once, if it counted that week and has not logged it. Older missed weeks
  are dropped.
- **Never while off**, and never a last report when turned off.
- **Never from a test.** A gate process whose origin is `localhost`
  (`WebConfig` in `gate/apps/web/src/server/config.ts`) never sends, which
  covers `run-local.sh` and `WebConfig`'s default origin. Unit tests swap
  `OutboundFetch`. A fresh install sends its first report in its second
  week, so a CI run that starts scro ends long before.

### 4.3 Format and endpoint

- `POST https://telemetry.<scro domain>/v1/report`, `Content-Type:
  application/json`. The address is to be a constant in the gate's source, not
  a setting. Today the source holds none (`TelemetryEndpoint` in
  `gate/apps/web/src/server/telemetry/service.ts`), so nothing sends. Tests
  provide an address with a fake `OutboundFetch`.
- The body is canonical JSON: `schema` (1), `install_id`, `week` (ISO
  `YYYY-Www`) and the counters of §2. Members sort, so the length depends on
  the counters alone. At most 32 KiB.
- **Closed at both ends.** The gate builds the report with an Effect Schema
  whose every key is a literal; a report that fails it is not sent, and the
  log says `refused`. The endpoint is to validate against the same schema,
  from the same public package, and answer `400` to any member it lacks, so a
  counter added in code but not in the list is stored nowhere.
- **Answers.** `204` stored; `400` refused; `413` too large. The gate reads
  the status only and discards the body: the endpoint has no channel back
  into a scro VM.
- **Storage.** One row per `install_id`, `week` and `schema`; a repeat
  replaces it, so a retry never counts twice. No arrival time is stored. How
  long rows stay: owner question Q3.

### 4.4 Retries and failure

- Each try times out after 5 s, as a notification does
  (`sendTimeoutMillis` in `notifier.ts`).
- A failed try (no connection, a timeout, `429` or `5xx`) is tried again
  after 1 h, 6 h and 24 h. After the fourth the week is dropped and logged
  `failed`. A `400` or `413` is not tried again.
- The send runs in its own fiber, started after the server listens. No
  request, hold, ceremony or poll waits on it, and a stop abandons it.
- Every error is caught and logged once, with the status code alone.
- A report that cannot be built, or whose log line cannot be written, is not
  sent.
- Nothing queues: a week that fails is gone.

### 4.5 The endpoint keeps no address

**How.** The Worker reads the body and two headers, `Content-Type` and
`Content-Length`, and nothing else.

- It never reads `CF-Connecting-IP` or `X-Forwarded-For`. Cloudflare puts
  the client address in both for an origin ([headers][cf-headers],
  sourced); whether a Worker's request carries them is unverified, so it
  reads neither.
- It never reads `request.cf`, which holds the ASN, country, city, latitude
  and longitude derived from the address ([Request][cf-request], sourced).
- Its `observability` setting is off. New Workers have it on by default, and
  each invocation log holds "the Request, Response, and related metadata"
  ([Workers Logs][cf-logs], sourced).
- No Logpush job covers the telemetry host.
- Cloudflare's edge still sees the address, as the operator's processor.
  Nothing the operator keeps holds it.

**What it means under GDPR.** Not legal advice.

- An IP address is personal data. GDPR Recital 30 names "internet protocol
  addresses" among the identifiers that, "combined with unique identifiers
  and other information received by the servers, may be used to create
  profiles of the natural persons and identify them" ([Recital 30][r30]). A
  dynamic IP address is personal data for a site operator with legal means
  to identify its user through the ISP ([Breyer, C-582/14][breyer]).
- So receiving a report is processing personal data, however briefly. The
  privacy policy line names it, and its lawful basis needs counsel.
- Once the address is dropped, the stored row holds a random id, a week and
  counts. Recital 26 leaves anonymous information outside data protection
  and judges identifiability by "all the means reasonably likely to be
  used" ([Recital 26][r26]). The Court of Justice held that pseudonymised
  data is not personal data "in all cases and for every person" when the
  recipient cannot re-identify the person ([SRB, C-413/23 P][srb], paras 77
  and 86; on Regulation 2018/1725, the EU institutions' twin of the GDPR).
  With no address, no account tie and no arrival time, the operator holds no
  such means for a self-hosted install.
- **A separate rule may need consent.** The ePrivacy Directive's Art. 5(3)
  covers access to information stored on a user's terminal equipment
  "regardless of whether or not it is personal data", including through
  software told to send it to a server ([EDPB Guidelines 2/2023][edpb],
  §§10, 36, 53, 60; adopted 7 October 2024). Whether a self-hosted scro VM
  is a user's terminal equipment, and whether an exemption applies, is a
  legal question. If it is and none applies, on by default in the EU needs
  consent. Decided: EU installs are asked once (§4.9).

### 4.6 The opt-out

While dark, nothing sends (Status). Once a release holds an endpoint,
telemetry sends only while every surface below says on. Each surface alone
turns it off.

| Surface | Who | Off |
|---|---|---|
| `SCRO_GATE_TELEMETRY`, self-hosted | Whoever runs the VM | Unset or `off`. `local` counts and writes the telemetry log, and never sends. `ask` is off until a person answers the telemetry question (§4.9). `on` is on outside the EU. Any other value is off, with a warning at start, so a typo never sends |
| The telemetry question, in the EU | A person in a gate app session | Off until the person taps **Send** (§4.9) |
| A `localhost` origin | — | Never sends (§4.2); it still counts and writes the log |

**The variable, self-hosted.**

- `deploy/.env` may hold `SCRO_GATE_TELEMETRY` as `off`, `local`, `ask` or
  `on`, and `compose.yml` passes it to the gate process, `off` when unset.
- `sudo scro-host install … --telemetry local` writes it. `sudo scro-host
  set-telemetry off|local|ask|on` changes it later and recreates the gate
  container only. When the proxy process has a change waiting that would
  restart it too, the command changes nothing and says so.
  The proxy process does not restart, so the vault stays unlocked;
  held calls end, as at any gate restart (`upgrade-robustness.md` §3.4).
- It joins `HOST_KEYS` in `gate/deploy/host/scro-host`, so `reset` keeps it,
  and `ENV_KEYS`, so `migrate-from` takes it.
- On Fly, `gate/deploy/fly/deploy.sh … --telemetry local` writes it into
  the gate app's `[env]`, and `off` without the flag. The script rewrites that file on every run, so a
  hand edit there would not last; running it again with another value
  changes it.
- On Railway, the gate service's variables (`gate/docs/deploy/railway.md`).
- `gate/docs/deploy/README.md`, "Usage counts", documents it.

**No switch in the gate app.** Decided (Q4, 2026-11-27): the opt-out is a
deployment setting, not something a person meets on a page. The gate app
shows no telemetry setting, page or log; its one telemetry screen is the
telemetry question (§4.9), which only an EU install or `ask` opens. The vault page gets no setting
either: every ceremony there signs an access change.

### 4.7 The telemetry log

- `/data/telemetry.jsonl` in the gate's data volume, one line per week:
  `{"week", "outcome", "status", "body"}`. `status` is the HTTP status or
  `null`; `body` is the report's exact bytes, as a JSON string, or `null` when
  the closed schema refused it.
- `outcome` is `local`, written and not sent, the only one but `refused` while
  telemetry is dark; `refused`; `pending`, before the first try has an answer;
  `sent`; or `failed`.
- The line is written before the first try and updated with the outcome. A
  line still `pending` when the gate process starts becomes `failed`.
- It keeps the latest 52 weeks.
- It survives turning telemetry off, and holds nothing the report does not.

### 4.8 On a hardened scro VM

What install hardens (`gate/docs/deploy/README.md`, "What install hardens")
needs no change.

- **Who would send:** the `gate` container, as the user `node`. The proxy process
  opens no telemetry connection.
- **Where it goes:** TCP 443 to the telemetry host, through Docker's bridge
  and the VM's default route, TLS checked against Node's own CAs. Install's
  firewall drops inbound traffic only, and the gate already sends Web Push
  and ntfy straight out (`OutboundFetch`, `notifier.ts`). In the tailnet
  model `host/tailnet-guard` drops inbound connections only, so the path is
  the same. The agent user's nftables table limits that user only.
- **What a report holds, exactly:**
  - `sudo scro-host telemetry`: the setting, each week's outcome and the
    latest report, which holds the install id.
  - `sudo scro-host compose exec gate cat /data/telemetry.jsonl`: every line.
- A self-hoster who blocks outbound traffic loses nothing: the send fails
  silently.

### 4.9 EU installs: the telemetry question

Decided (Q2, 2026-11-26): an install in the EU sends nothing until a person
answers one question with yes. Everywhere else, on by default stays.

Get a lawyer's reading before the first release that sends anything
(§4.5). The reading also settles whether the EEA states and the UK join the
list and whether the signals below are fair.

**The signal.** No IP address is read: the endpoint drops it (§4.5), and a
scro VM's own address names its data centre, not the person.

| Where | Signal | Read | Weakness |
|---|---|---|---|
| Self-hosted | The time zone of a signed-in browser of the gate app, `Intl.DateTimeFormat().resolvedOptions().timeZone`, "the runtime's default time zone" ([MDN][mdn-tz], sourced) | In the browser. The page sends its own gate process `eu`, `outside` or `unplaced`, never the zone | It is the approver device's zone, not where the VM runs or the person lives: a traveller is placed wrong. A device set to UTC, or a browser that hides its zone, gives no place |

- **A zone is in the EU** when the tz database's `zone.tab` gives it an EU
  member state's country code ([tz][iana-tz]), such as `Europe/Ljubljana`
  (`SI`) or `Europe/Busingen` (`DE`). The list is a constant in the gate's
  source. Unverified: whether a browser reports a zone the tz database
  shares across a border by its EU name.
- **Unplaced** is UTC, an `Etc/` zone, an offset, or a zone `zone.tab`
  lacks, such as the old name `Asia/Calcutta`, which some browsers report.
- **For the lawyer:** `zone.tab` gives some EU outermost regions codes of
  their own, such as `RE` for `Indian/Reunion`, so they count as outside.

**When the signal is unknown:**

- Self-hosted, before any signed-in browser reports, the gate sends
  nothing. A fresh install's first report is due in its second week (§4.2);
  an install no browser has signed in to by then skips the week.
- An unplaced zone counts as the EU: the install is asked.

**Placed one way.** The first `outside` report lets the install send. An
`eu` or `unplaced` report from any signed-in browser, then or later, places
the install in the EU for good: it stops sending and asks, unless a person
has already answered.

**The question.** One question per install, asked once, with telemetry off
until a person answers yes. `SCRO_GATE_TELEMETRY=ask` opens it once more
(below).

- Self-hosted, the gate app's overview page shows it as its last section
  until a person answers. No other page, notification or banner shows it.
- Under the "Text on screen" rules of the root `AGENTS.md`:

| On screen | Behind it |
|---|---|
| **Send weekly usage counts to scro?** | The info hint beside it: "Once a week scro sends counts and its version: never a secret, an address, or the name of a repo, an owner, a host or a person." and a link, **The counter list** |
| Two buttons, **Send** and **Don't send** | — |

- **While telemetry is dark**, the question can already show, and a **Send**
  only starts the counting and the log. It allows no sending: the first build
  that can send asks again. A **Don't send** stands.
- **Send** lets the install send and makes the install id (§3). **Don't
  send** keeps telemetry off. The answer stands across restarts and
  upgrades.
- **Asking again.** `SCRO_GATE_TELEMETRY=ask` opens the question once more,
  so an install that answered **Don't send** can start sending without a
  switch in the gate app. The gate keeps, with each answer, the value the
  variable had when the person tapped. At start, `ask` opens the question
  when the answer on file was given under another value, or there is none.
  An answer given under `ask` stands while the variable stays `ask`, so the
  question is asked once per change to `ask`. Telemetry stays off until the
  tap. `ask` opens the question outside the EU too: it is the self-hoster's
  way to send only after a person's yes.
- Only a tap in a session answers. `SCRO_GATE_TELEMETRY=on` does not: an
  agent may run the install as root (`gate/docs/deploy/README.md`, "Who runs
  what"), and an agent cannot consent. An agent that sets `ask` only opens
  the question. `SCRO_GATE_TELEMETRY=off` still wins over **Send**.
- The place and the answer stay in the gate's SQLite.
  Neither is a counter, and no report says whether its install was asked.

### 4.10 The telemetry line at setup

Not shown while telemetry is dark: nothing is sent, so `scro-host install`
prints no telemetry line. The release that sends adds it.

Decided (Q5, 2026-11-27): setup says once, in one line, that scro sends
weekly usage counts. It asks nothing and takes no tap. The EU question of
§4.9 stays as it is, and the gate app keeps no switch (§4.6).

| Where | The line |
|---|---|
| Self-hosted: the end of `scro-host install`, after its "done" line | `telemetry: scro sends weekly usage counts, unless the install is in the EU, which asks first. The counter list: <published page>. Turn it off: sudo scro-host set-telemetry off.` |

- **Absent where nothing is sent:** install with `--telemetry off` prints
  no line.
- `scro-host install` cannot place the install in the EU (§4.9 places it by
  a browser), so its line names the EU case.
- The line is the only telemetry text setup shows. The
  privacy policy line is in "Before the first release that sends".

## 6. The standing rule

The rule lives in the root `AGENTS.md`, "Telemetry" (C269). It points at §2.

A test fails when the schema and the list differ (§2), so the rule keeps only
the judgment no test can make: whether a feature needs a counter. The list
moves to a published page before the first release that sends, and the rule
points there.

## 7. Rejected alternatives

- **The proxy process as sender.** It holds the vault key; it gets the
  fewest outbound paths.
- **Each process sending its own report.** Two senders, two logs, two
  opt-outs.
- **The CLI sending from machines.** A sender on every machine,
  each with its own opt-out. `agent_api` and `cli_versions` give the signal
  from the gate.
- **Counting on the pages.** A third-party script breaks the vault page's
  self-only CSP (`GLOSSARY.md`, "vault page"), and a beacon adds a call per
  view.
- **Per category approvals.** §2.4.
- **Exact counts, event streams, daily reports.** Events carry times and
  order; daily reports send seven times as often.
- **No install id, as Go and Homebrew.** §3.
- **A timer that rotates the id.** §3.
- **An id derived from the host or the seam secret.** §3.
- **A URL setting for the endpoint.** Tests swap `OutboundFetch`.
- **Oblivious HTTP** ([RFC 9458][ohttp]): a relay that hides the address from
  the endpoint by design. It needs a third-party relay operator; the address
  drop of §4.5 is the first step, and a relay can follow if it is not
  enough.
- **A switch in the gate app.** Decided against (Q4, 2026-11-27): the
  opt-out is a deployment setting (§4.6).
- **A prompt or a tap at setup.** Decided against (2026-11-26, and Q5 on
  2026-11-27): setup shows one line (§4.10), and the EU question is the only
  question.
- **Telemetry for billing, plan caps or abuse.** An opt-out must cost
  nothing.
- **Placing an install by an IP address.** The endpoint drops it, and a
  scro VM's address names its data centre, not the person (§4.9).
- **Asking in `scro-host install`.** An agent may run the install, and an
  agent cannot consent (§4.9).

## 8. Terms

`GLOSSARY.md`, "Telemetry", defines them. One joins it when built: the
**telemetry line**, the one line setup shows, "scro sends weekly usage
counts", with a link to the counter list and how to turn it off (§4.10).

## 9. Owner questions

All decided; none is open.

| | Question | Answer |
|---|---|---|
| Q1 | Preset names in the report | 2026-11-26: names from the public preset list, and `custom` for the rest (§2.3) |
| Q2 | The EU consent rule | 2026-11-26: ask EU installs once; on by default stays everywhere else, from the first release that sends. A lawyer's reading comes before the first release that sends (§4.9) |
| Q3 | How long the endpoint keeps a report | 2026-11-27: 13 months, then weekly totals only. It allows a year-on-year look and bounds what a breach of the endpoint holds |
| Q4 | Where the opt-out lives | `SCRO_GATE_TELEMETRY=off` in the deployment environment (§4.6) |
| Q5 | Telemetry at setup | 2026-11-27: one line, with no prompt and no extra tap, linking the counter list and how to turn it off. The EU question stays; self-hosted keeps no switch in the gate app (§4.10) |

## Before the first release that sends

- A lawyer's reading (§4.9), and the owner's yes.
- A decision in `decisions/` that replaces the dark default
  (C-telemetry-dark-default) and says whether unset stays `off`.
- The endpoint (§4.3, §4.5), and its address in `TelemetryEndpoint.layer`.
- The published counter list, a new docs page, which the telemetry question's
  link opens.
- The telemetry line at the end of `scro-host install` (§4.10).
- `gate/docs/deploy/README.md`, "Usage counts", the root `README.md` and
  `docs/security/README.md`, which say that scro sends no telemetry.
- The privacy policy line: "Each scro install sends a weekly report of the
  published usage counters under a random id we never link to an account;
  we keep no IP address from it, an install in the EU sends only after a
  person says yes, and one setting turns it off."

[go-telemetry]: https://go.dev/doc/telemetry
[brew]: https://docs.brew.sh/Analytics
[cf-headers]: https://developers.cloudflare.com/fundamentals/reference/http-headers/
[cf-request]: https://developers.cloudflare.com/workers/runtime-apis/request/
[cf-logs]: https://developers.cloudflare.com/workers/observability/logs/workers-logs/
[r30]: https://gdpr-info.eu/recitals/no-30/
[r26]: https://gdpr-info.eu/recitals/no-26/
[breyer]: https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:62014CJ0582
[srb]: https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:62023CJ0413
[edpb]: https://www.edpb.europa.eu/our-work-tools/our-documents/guidelines/guidelines-22023-technical-scope-art-53-eprivacy-directive_en
[ohttp]: https://www.rfc-editor.org/rfc/rfc9458
[mdn-tz]: https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Intl/DateTimeFormat/resolvedOptions
[iana-tz]: https://www.iana.org/time-zones
