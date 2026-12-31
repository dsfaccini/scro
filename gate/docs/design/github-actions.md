# GitHub Actions and small teams

**Status: decided by the product owner on 2026-11-11 (section 2). Built:
lock alerts (section 7); the cloud job and the exchange, which replace
section 3's OIDC trust and job token (`../../../docs/design/jwt-trust.md`);
and section 5.2's kind check, ahead of persons.** Written by the gate PM
with the advisor's review. Setup, placeholder secrets and the screens are
`../../../docs/design/github-actions-setup.md` and
`../../../docs/design/github-actions-screens.md` (C194, C195), which revise
sections 3.2, 3.7 and 10. Terms are in
`../../../GLOSSARY.md`; section 9 proposes new ones. Paths are repo-relative.
"Unverified" marks a claim that was not checked. Every size is an estimate,
not a measurement.

## Summary

A GitHub Actions workflow keeps every API key it uses in scro. The runner signs
in to the proxy with the job's GitHub OIDC token and holds no stored secret.
The gates decide each request as they do for any agent, and a publish to PyPI
asks first. A small team shares one deployment: everyone approves, and only
people whose passkeys unlock change the policy.

Five pieces, in build order:

1. Lock alerts (section 7).
2. OIDC sign-in and the `scro` Action (section 3).
3. Publishing: a PyPI gate and an npm preset (section 4).
4. Persons and their first scope (section 5). "Only a passkey that unlocks
   signs the policy" is built ahead of them (section 5.2).
5. Vault key rotation (section 6).

## 1. Who and what

- **Who.** A small team that runs GitHub Actions and self-hosts one scro
  deployment: one proxy VM and each person's phone (`scro.md` §10). Until now
  the first user was a solo developer (`scro.md` §13 item 10). This work adds
  teams.
- **What the runner holds.** Placeholders and, for the length of one job, a job
  token. Never a credential, and never a stored scro secret.
- **What scro does not hold.**
  - `GITHUB_TOKEN` (glossary "workflow token"): GitHub mints it onto the runner
    for each job. The workflow sets `permissions: read-all` or narrower, and
    writes go through a GitHub credential that scro holds.
  - Identities that GitHub issues to providers that trust it directly (section
    3.8).
- **Next to GitHub environments.** An environment with required reviewers
  already puts an approval in front of a job. scro adds three things: the
  approval shows the request itself (for a publish, the file and its digest),
  it is a passkey tap, and it sits beside every other credential's policy.

## 2. The product owner's answers (2026-11-11)

1. Runners sign in with GitHub OIDC only. There is no stored machine token
   path for Actions. OIDC is scro's preferred path wherever it reaches parity
   with an alternative.
2. PyPI publishing goes through a gate: an upload asks.
3. npm gets a preset built around npm's staged publishing. npm's own approval
   is the human step.
4. The audience is small teams. More than one person approves.
5. Only a passkey that unlocks signs a policy version or a proposal. Leave room
   for scoped permissions per person later ("proper IAM").
6. Vault key rotation is built now, so a team can have several people who
   unlock.
7. Lock alerts are built now (`proxy/docs/design/unattended.md` §6 phase 1,
   deferred by C55).

## 3. OIDC sign-in

**Amended by `../../../docs/design/jwt-trust.md`.**
The GitHub-Actions-only `RS256` `oidc_trust` design below is replaced by the
unified inbound `jwt_trust` (`jwt_trust.put` / `jwt_trust.remove`, `RS256` /
`ES256` / `EdDSA`, standard OIDC/WIF and Anthropic's Workload Authorization
Grant (WAG), mandatory pinning of an exact claim or a `sub` prefix on every trust and of tenant
claims on shared issuers, optional `jti` replay cache,
`oidc:<jwt>` and `jwt:<jwt>` at `POST /v1/oidc/exchange`, and two-tier
`(fleet_id, instance_id)` + `display_hint` attribution). G3 (`signer.kind ===
"unlocks"` in `policy.finish`) is also enforced there, lifting the teammate
passkey caveat below. The GitHub-specific Action, job claims, and PyPI/npm
pieces in sections 3.5, 3.7, 3.8, and 4 remain as specified.

**Limit until phase 4 (lifted by G3 in `jwt-trust.md` §5).** Any passkey on the
list could sign a policy version until G3 enforced `signer.kind === "unlocks"`.

### 3.1 Flow

1. The workflow job sets `permissions: id-token: write` and runs the `scro`
   Action (section 3.7).
2. The Action requests an OIDC token with `aud` set to the deployment's vault
   origin, through `ACTIONS_ID_TOKEN_REQUEST_URL` and
   `ACTIONS_ID_TOKEN_REQUEST_TOKEN` ([GitHub OIDC reference]).
3. The Action opens a `CONNECT` to the proxy listener with proxy password
   `oidc:<jwt>`. That password is accepted for one route only: the **exchange**,
   `POST /v1/oidc/exchange` on the agent host, beside `/v1/intake/` (C6, C25).
   The proxy listener speaks TLS by default (`proxy/docs/ARCHITECTURE.md` "Proxy
   listener transport"), so the JWT never crosses the network in clear text.
4. The proxy verifies the JWT (section 3.3) and matches it against the OIDC
   trusts (section 3.2). On a match it mints a job token and returns it, along
   with the setup lines: the placeholders for the trust's credentials.
5. The Action exports `HTTPS_PROXY` with the job token, the CA variables and the
   placeholders. A post step revokes the job token.

Why an exchange, and not the JWT on every `CONNECT`: `HTTPS_PROXY` cannot change
during a job, and the JWT lives 5 minutes (`exp − iat` was 300 s on a real job
in December 2026; GitHub's docs state no lifetime). The built exchange's
ephemeral token lasts the trust's `ttl_s` (C-token-lasts-ttl). How the Action carries a job
longer than that is open, to settle before the Action is built.

### 3.2 OIDC trust

A record in `state.json` under a record MAC, written by the passkey-signed
change `oidc_trust.put` and removed by `oidc_trust.remove`. Its fields:

| Field | Rule |
|---|---|
| `id`, `label` | as a token's |
| `issuer` | exact. `https://token.actions.githubusercontent.com`; GHES and GHE.com issuers are listed in [GitHub OIDC reference] |
| `repository_id`, `repository_owner_id` | required. Numeric ids, never names or `sub`, so a renamed or recreated repo does not match |
| `workflows` | required. `workflow_ref` patterns, `owner/repo/.github/workflows/x.yml@refs/…`. Without one, any workflow file on a matching ref would get the token. An optional `job_workflow_ref` pattern adds a reusable workflow: GitHub documents that claim only for jobs that use one ([GitHub OIDC reference]); PyPI's verifier shows it in every job (`github-actions-setup.md` §6) |
| `refs`, `environments` | patterns; at least one of the two is required. With neither, anyone who can push a branch could edit the workflow file on it and get the trust's credentials |
| `events` | required allowlist of `event_name`, with no wildcard. The vault page warns on `pull_request_target` and `workflow_run`: both run with write access on events a fork can trigger ([pull_request_target]). Both very likely can mint OIDC tokens (`github-actions-setup.md` §6) |
| `runner_environment` | `github-hosted`, `self-hosted` or both |
| `agent_id` | the machine name a job token carries |
| `credentials` | as a token's |
| `ttl_s` | a job token's lifetime. Default 1 h, at most 6 h for `github-hosted`, whose jobs stop at 6 h, and 5 days for `self-hosted` ([limits]). Built: `docs/design/jwt-trust.md` §1 |

Caps stay per machine name. Approvals are per instance, and a block stops every run or one (C551).
`oidc_trust.put` on a stored trust ends the job tokens minted under it, as
removal does.

### 3.3 Checks at the exchange

The exchange is input from the internet that has not authenticated yet.

- **Before parsing:** a size limit on the body and the password, and a rate
  limit per source address. A rate limit per trust comes only after the
  signature verifies, since finding the trust reads state.
- **Signature first.** RS256 only, with the `kid` looked up in the cached
  JWKS. Nothing reads state before the signature verifies.
- **Claims:**
  - `iss` matches a trust exactly.
  - `aud` is the vault origin.
  - `exp`, `nbf` and `iat` are checked, with 60 s of skew.
  - A `jti` is accepted once, and remembered until its `exp` plus the skew.
    PyPI does the same ([warehouse oidc views]). The set lives in memory. A
    restart empties it, but a restart also locks the vault.
- **JWKS:**
  - The proxy fetches it itself, from the issuer's
    `/.well-known/openid-configuration`, over system roots.
  - It fetches only for issuers some trust names, never for an issuer taken
    from a token it has not verified.
  - `jwks_uri` must be `https` on the issuer's host. No redirects, and limits
    on size and time.
  - It pins the issuer and host, never the keys, since GitHub rotates them.
  - An unknown `kid` refetches at most once every 5 minutes, so forged `kid`s
    cannot turn the proxy into a fetch amplifier.
  - Stdlib crypto only, so the dependency guard holds.
  - This is the proxy process's first outbound call of its own. Today it makes
    none (`proxy/internal/fetch`, `internal/gate` and the upstream paths all act
    for an agent or a gate).
- **Vault locked:** `503` with the reason `vault locked`, before any trust is
  read, since a locked vault cannot verify record MACs. The Action fails the
  step at once and names the cause. This is why lock alerts ship first
  (section 7).
- Every job token minted appends a vault audit record with the trust id,
  `repository`, `run_id`, `run_attempt`, `sha` and `job_workflow_ref`.
- A refused exchange goes to the request log only, under the rate limit.
  Writing every refusal from the internet into the hash-chained audit log
  would let anyone grow it.

### 3.4 Job token

- `scro_…` in the machine token format (`proxy/internal/store` `ParseToken`).
- Held in proxy memory only: no `state.json` record, no record MAC. A restart,
  a lock, the trust's removal, the post step's revoke or its `ttl_s` ends it.
- Its authority is a subset of its trust's: the trust's machine name and
  credentials, no source CIDRs (GitHub-hosted runners use 8,350 ranges, per
  `gh api meta` on 2026-11-11), and an expiry no later than `ttl_s`.

**The exception, stated as a rule.** "Every admin mutation needs a fresh
assertion" (`proxy/AGENTS.md`) holds. A job token is not a mutation. It is
authentication under a signed trust, and these four bounds keep it so:

1. Its authority is a subset of a trust's.
2. Every mint is audited.
3. Removing or replacing the trust ends its tokens.
4. It never reaches `state.json`.

### 3.5 Job claims on the authorize call

- The authorize call gains `job`, present only for a job token:
  `{issuer, repository, repository_id, ref, sha, event_name, environment,
  job_workflow_ref, run_id, run_attempt, actor}`.
- These are verified claims, tagged by issuer and kept apart from anything the
  agent reports about itself. This is a seam change (`proxy/docs/seam.md` §1;
  the proxy PM owns it).
- The seam's authentication is what tells the gate the proxy verified the
  claims.
- The request hash covers the stable claims, so an approval binds to the job
  it was shown for. Stable means every member but `run_attempt` and `actor`,
  so a re-run of the same `run_id` still matches its approval. The audit keeps
  both.
- A request without `job` hashes exactly as today, so the existing vectors
  hold.
- **Policy conditions.** Rules get `job.ref`, `job.event`, `job.environment` and
  `job.workflow`. The `job.` prefix keeps them apart from the GitHub gate's
  existing `ref` condition on `workflow.dispatch`. Examples: "`pypi.upload`
  only with `job.ref` `refs/tags/v*`", "`git.push` deny with `job.event`
  `pull_request`".
- **Grants.** An approval of a job token's request grants for that `run_id`
  only, plus the artifact digest where there is one. A publish approved for
  one run never covers the next commit. A publish grant is used once per
  digest, and it expires.
- **Approval page.** It shows `repository`, `ref`, `sha`, `job_workflow_ref`
  and `actor`, so a person can see when they are approving their own push.

### 3.6 Exposure

- The VM deploy already publishes the proxy listener on 8080
  (`gate/deploy/compose.yml`, `gate/docs/deploy/vm.md` §1), so GitHub-hosted
  runners reach it as they are.
- What is new is a route that anyone can reach before authenticating: the
  exchange (section 3.3).
- A self-hosted runner on a private network or tunnel can keep the listener
  private (`SCRO_PROXY_PROXY_TLS`, `proxy/docs/ARCHITECTURE.md`).

### 3.7 The `scro` Action

- A JavaScript action in the public repo `dsfaccini/scro-action` (C195),
  which installs the published `scro` CLI and runs `scro ci`. `github-actions-setup.md` §4.3
  has the variables it writes, its `NO_PROXY` and its CA files.
- Inputs: the proxy host and port, and the proxy CA. Both are public;
  `scro ci init` keeps them in the secrets `SCRO_PROXY` and `SCRO_CA`
  (`github-actions-setup.md` §4.1).
- What it does:
  - Writes the CA and exports `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
    `NODE_EXTRA_CA_CERTS`, `NODE_USE_ENV_PROXY=1` and `GIT_SSL_CAINFO`, as
    the setup lines do, and
    `AWS_CA_BUNDLE` for a trust with an AWS credential, as the preset
    `aws`'s setup lines do.
  - Exports `HTTPS_PROXY`, and puts GitHub's own Actions hosts (cache,
    artifacts, the OIDC endpoint) in `NO_PROXY`.
  - Masks the job token with `::add-mask::`.
  - Revokes the job token in its post step.
- Bandwidth: everything not in `NO_PROXY` crosses the VM, package downloads
  included. Unmeasured.

### 3.8 What OIDC does not protect

- **A job, not a step.** `id-token: write` applies to every step of the job
  ([workflow syntax: permissions]). A compromised step can get the job token,
  or mint its own JWT, and act as the job until the token ends. The gates
  still decide each request it makes.
- **Providers that trust GitHub directly.** A PyPI or npm trusted publisher, or
  an AWS role that trusts GitHub's OIDC, accepts a JWT from any step in the job
  and never sees scro.
  - The boundary: scro gates the credentials it holds, not the identities
    GitHub issues.
  - The mitigation, in the setup docs: configure no trusted publisher for a
    repo that scro gates, and no AWS role whose trust policy matches its
    `sub`.
- **Credentials with no gate.** Any step of a matching job can use an LLM key,
  or any other credential without a gate, freely. The trust's `credentials`
  list is the only bound.
- **Fork pull requests** get no OIDC token ([PyPI security model]), so they get
  no job token.

## 4. Publishing

The limit at the top of section 3 is now lifted by G3 (`../../../docs/design/jwt-trust.md` §5): `policy.finish` requires a passkey that unlocks (`signer.kind === "unlocks"`), so a passkey that approves only can no longer sign away the upload's ask.

### 4.1 PyPI gate

A gate module `pypi` for `upload.pypi.org`, beside `github` and `aws`
(`packages/core/src/gate-module.ts`).

| Action | What | Default |
|---|---|---|
| `pypi.upload` | `POST /legacy/` with `:action=file_upload` | ask; targets project, version, filename, `sha256_digest` |
| anything else on the upload host | | deny |

- An API token can only upload. Tokens, collaborators and yanks are web-only
  ([warehouse security policy]), so the gate locks nothing.
- PyPI's trusted publishing exchange, `pypi.org/_/oidc/mint-token`, is outside
  the preset's hosts and gets no credential.
- **Reading the body.** The gate sees the first 64 KiB. The metadata fields,
  `sha256_digest` among them, are assumed to come before `content`
  (unverified: capture twine, `uv publish` and `pypa/gh-action-pypi-publish`).
  When the gate cannot read them, the upload still asks, and the approval page
  says "could not read". It never allows silently.
- **Approve ahead.** A hold lasts at most the gate's `holdMillis` (90 s on
  GitHub), and a CI publish should not wait on a phone that long.
  1. `scro ci approve-ahead dist/*` opens one pending approval for the run,
     listing every file with its digest. A wheel matrix then costs one tap,
     not dozens.
  2. The call goes through the proxy under the job token, so the approval
     carries the verified job claims, never ones the runner reports itself.
  3. It polls up to a time limit the Action sets.
  4. Once approved, each upload passes under a grant scoped to that `run_id`
     and its digest.
- **Binding the upload to the approval:**
  - The gate takes the project and version from the filename, and requires the
    body's `name` and `version` to equal them. A mismatch asks afresh.
  - A grant matches only when the gate read `sha256_digest` from the body. A
    missing field, or "could not read", never matches one.
  - The upload's retry digest comes from project, version, filename and
    `sha256_digest`, never the multipart boundary.
  - The gate never sees the file's content. The binding rests on PyPI
    refusing an upload whose content does not match `sha256_digest`, which
    warehouse does ("The digest supplied does not match a digest calculated
    from the uploaded file", `warehouse/forklift/legacy.py`).
- **Caps.** Pending approvals are capped per run and per trust, so a
  compromised step cannot flood every phone.
- An agent may already open pending approvals (`gate/AGENTS.md`, "Security
  invariants").
- **Rejected:** a hold of minutes. It ties up a proxy connection, and the
  upload clients' timeouts are unverified.

### 4.2 npm preset

The preset `npm` is built (C-package-registry-presets): it asks where the
table below denies publish, unpublish, dist-tags, visibility,
maintainer writes and trusted publishers, and allows staging as the table does. The rest of this section is
the plan as written before it.

- npm ends publishing directly with a granular token in January 2027
  ([npm access tokens]).
- npm's staged publishing asks a person to approve each staged version on
  npmjs.com with 2FA ([npm staged publishing]).
- So npm gets a preset, not a gate:

| Route on `registry.npmjs.org` | Rule |
|---|---|
| reads | allow |
| `POST /-/stage/package/*` (stage a version) | allow |
| `PUT /<package>` (publish and deprecate), `DELETE /<package>/-rev/*` (unpublish) | deny |
| `/-/npm/v1/tokens*` (token create, list, delete) | deny |
| `/-/package/*/dist-tags/*`, `/-/package/*/access`, `/-/team/*`, `/-/package/*/trust*` | deny |
| maintainer changes (`PUT /<package>/-rev/*`) | deny |

- The person seals a stage-only token, which `npm publish` refuses with
  `E_STAGE_REQUIRED` ([npm access tokens]).
- Approvals made on npmjs.com are not in scro's audit. The vault page says so on
  the npm preset.
- Unverified: whether stage-only tokens keep staging after January 2027. npm's
  page lists staging and states no end date. If staging comes to need npm's
  own OIDC, scro holds nothing for npm and the preset retires.

## 5. Persons

### 5.1 The person record

- A record in `state.json` under a record MAC: `id`, `name`, and the passkeys
  it owns. Each passkey belongs to exactly one person. Names are for display
  only; the id crosses the seam.
- Why a record, not a name on each passkey: one person carries a phone, a
  laptop and a hardware key. Notifications, sign-out and offboarding act on the
  person.
- Room for scoped permissions: the record gets an optional `scopes` member
  later. While it is absent, the rules of section 5.2 apply. An absent member
  leaves the canonical record unchanged (`proxy/docs/formats.md` "Record
  MAC"), so adding it later breaks no stored MAC.
- Migration: the existing passkeys become one person, named at the next unlock.
  The migration grants no scope.
- A scope is never a default. Each grant is its own change, signed by a
  passkey that unlocks, and audited. Otherwise every existing deployment would
  keep the rule before section 5.2's check, and that check would protect
  nothing. The
  canary needs no scope: its runner signs a policy version only with a
  passkey that unlocks (section 5.2).
- Adding a teammate: the vault page signs `person.add` and runs `passkey.add`.
  The teammate's phone creates the passkey over the hybrid transport (QR).
  Unverified: PRF on a hybrid `create()`, which a passkey that unlocks needs.

### 5.2 Who may do what

| Change | Who signs it |
|---|---|
| `vault.unlock`, `vault.extend`, `vault.rotate`, `passkey.add`, `passkey.remove`, `person.*` | a passkey that unlocks (C2, C16) |
| a policy version, a proposal's edits | a passkey that unlocks. Built (G3): `policy.finish` refuses a passkey that approves only with `403 unlocks_required` |
| the early lift of a block or a frozen branch | a passkey that unlocks. Built: the proxy process answers `403 approves_only` to `block.lift`, and `unfreezeFinish` (`apps/web/src/server/vault/lifts.ts`) `403 unlocks_required`, as C275 does for changes that widen access |
| `jwt_trust.put`, `jwt_trust.remove` | a passkey that unlocks. Built: the proxy process answers `403 approves_only` |
| an approval | any passkey |
| a deny, a grant revoke (session actions) | any signed-in person |
| a block | anyone whose browser can read the vault: it takes no passkey (C-machine-block) |

- The passkey read carries `kind`, and the gate checks it in
  `verifiedUnlocker` (`apps/web/src/server/vault/verify.ts`). When the passkey
  read fails or lacks `kind`, the gate refuses the signature. It fails
  closed. Persons add `person_id` to the read.
- **Without this**, a teammate whose passkey only approves could rewrite
  "`pypi.upload` ask" to `allow`, or lift a block or a freeze early.
- **The canary.** The canary box's runner passkey comes from an offer and
  approves only (C24). The runner signs the canary's setup and canary policy
  versions only when its passkey unlocks; otherwise it prints a vault page
  link for each and the person signs it there
  (`gate/scripts/canary/src/main.ts`, `gate/agent_docs/canary.md`). So the
  kind check needs no scope and is built before persons.
- One approval is enough. No quorum.

### 5.3 What changes per person

- **Approvals, the gate audit log and the vault audit log** name the person
  next to the passkey. Today an approval stores only `signed_by`, the credential
  id (`approvals/store.ts` `ApprovalSignature`).
- **Notifications** go to each person's own devices and to the ntfy topic. Every
  ask still goes to everyone. Lock alerts go only to people with a passkey that
  unlocks.
- **"Sign out everywhere"** ends one person's sessions and subscriptions.
  Today `Sessions.endAll` deletes everyone's (`apps/web/src/server/sessions.ts`).
  Stopping notifications to a device takes that device's own person, or a
  passkey that unlocks.
- **Copy.** "The person" becomes the person's name where one person acted
  ("pending approval", in `authorize/flow.ts`, and "the person blocked your
  requests", in `proxy/internal/proxy/refusal.go`).
- **Still shared:** one vault, one window, one policy per gate, one queue. A
  deny's standing deny, a block and a vault lock apply to everyone, and
  the activity page says who did it.

## 6. Vault key rotation

### 6.1 Why

- A person whose passkey unlocks has held the vault key. Removing the passkey
  does not take the key back.
- No route returns a credential ciphertext (`proxy/docs/ARCHITECTURE.md` "Admin
  API"). So the old key opens credentials only alongside a copy of
  `state.json`: from the VM, its disk or a backup.
- Rotation makes a copy taken afterward useless to the old key. It cannot
  protect a copy taken before.
- `vault.rotate` was deferred to after v1 (proxy D42).

### 6.2 The change

`vault.rotate` is signed by a passkey that unlocks, on an unlocked vault, from
the vault page:

1. The page generates a new vault key, as at setup (proxy D4). It wraps the new
   key under its own passkey's KEK and builds the new vault check.
2. It sends the new key to the proxy over the vault listener's TLS, as an unlock
   does.
3. The proxy checks the new key against the new vault check. Then, still
   holding the old key, it:
   - re-encrypts every credential ciphertext;
   - recomputes every record MAC and the state MAC under the new key;
   - writes `state.json` once, atomically. That one write holds the
     re-encrypted credentials, the rotating passkey's new wrapped key and the
     new vault check. Two writes would leave a vault nobody can open if the
     process crashed between them, and the vault has no recovery path (proxy
     D124);
   - drops the old key from memory.
4. Every other passkey that unlocks loses its wrapped vault key and becomes one
   that approves only. Each one unlocks again only after a `passkey.add` from a
   page that holds the new key.
5. Afterward exactly one passkey unlocks. The page says so and offers
   `passkey.add` for a second one at once, since losing that one passkey loses
   the vault.
6. Every person is notified. One person who unlocks can take unlocking away
   from all the others.
7. The audit record names the rotating passkey and the passkeys that lost their
   wrapped key. `audit verify` learns the kind.

**Offboarding is one signed change.** The vault page signs one change that
removes the person, with their passkeys, and then rotates. Rotating alone
would leave the departing person an approver.

**Rejected for now:** wrapping the vault key to a public key that each unlocking
passkey's PRF output derives, so a rotation could re-wrap for everyone without
their taps. It changes the vault crypto, the vectors and every passkey record,
for an event a small team meets at offboarding. Revisit it if teams rotate
often.

### 6.3 What rotation covers

From `proxy/docs/formats.md`:

| Keyed by or derived from the vault key | Covered |
|---|---|
| credential ciphertexts, the vault check, wrapped vault keys | yes, re-made |
| record MACs (credentials, tokens, passkeys, persons, OIDC trusts) and the state MAC, under the record MAC key | yes, recomputed |
| `ca.key` | not keyed by the vault key ("Nothing in it decrypts a credential without the vault key", `proxy/docs/ARCHITECTURE.md`) |
| the agent signature key | derives from the seam secret, not the vault key |
| challenge nonces | a random server key per process |
| intake keys | the page's one-time HPKE keys |
| `audit.jsonl` | a hash chain over assertions, not keyed |

### 6.4 What rotation does not do

- It does not rotate the provider credentials. Rotate them at each provider
  too when the departing person could have reached a copy of `state.json`.
- It does not reach old backups. The deploy docs say to delete backups taken
  before the rotation.

## 7. Lock alerts

Built (C117). As in `proxy/docs/design/unattended.md` §3.1 and §6 phase 1,
with these changes:

- The vault state read (`proxy/docs/seam.md` §7) started with only the vault
  state, since when, the lock reason (`locked_by`) and the window's end (later
  extended with `upgrade_version`, `build`, `started_at`, `state_seq`,
  `audit_records`, `vault_id` and `security_changes`, C484).
- The gate process polls it every 60 s. Alerts fire on a transition, then
  repeat slowly, not every minute:
  - the window has 1 h left: once per window end, so an extend re-arms it;
  - locked by the window's end, a proxy process start or a failed write: at
    the first poll that sees the lock, the gate's first poll after its own
    start included, then every 6 h while that lock holds;
  - locked with a passkey, or from the VM with `scro-proxy lock`: once;
  - locked by `vault.setup`, or uninitialized: no alert.
- A failed poll is its own alert, "scro cannot reach the proxy process",
  apart from "the vault locked": after 3 failed polls in a row, then every
  6 h while polls keep failing. A poll that succeeds resets the count
  silently.
- An alert names the state, the reason in plain words and the time only,
  never an agent, token, credential or passkey: anyone who knows the ntfy
  topic's name can read it. Its link is the vault origin, else the UI origin.
  ntfy opens it. The service worker opens a UI origin page, or the vault page
  when the link's origin is the `vaultUrl` that the UI origin's own
  `GET /api/session` names. A push payload alone never picks a cross-origin
  page (`gate/apps/web/public/sw.js`).
- The alerts' memory lives in the gate process. A gate restart may repeat
  one alert.
- Alerts go to people with a passkey that unlocks (section 5.3). Until persons
  exist (phase 4), they go to every device, as approvals do.
- Expiry alerts, before a machine token expires, take the same channels,
  link rule and in-process memory, from the token expiry read
  (`proxy/docs/seam.md` §9, C179). Unlike a lock alert, each names the token's
  label and machine name, as an approval notice names the agent, and links to
  that token's Renew.
- Left out of this phase: reloading the vault TLS certificate without a
  restart, and counting restarts and the hours agents sat stalled.
- Limit: when the whole VM is down, nothing alerts. An outside heartbeat is
  later work, and an outside monitor on `GET /v1/status` covers it today.

## 8. What this supersedes

| Today | Change | Entry |
|---|---|---|
| proxy D42: `vault.rotate` deferred | built (section 6) | append "(partly superseded by C-<name>)" |
| C55: lock alerts stay phase 1's plan | built now, to people who unlock | a file in `decisions/` |
| gate `verifyAssertion`: any passkey signs a policy | only a passkey that unlocks (section 5.2) | C552 |
| `scro.md` §13 item 10: the first user is a solo developer | small teams too | a file in `decisions/` |
| `proxy/PRODUCT.md` "Machine token": short-lived, bound to a hardware key | ephemeral tokens: in memory, bounded by a cloud job | `PRODUCT.md` edit |
| `proxy/PRODUCT.md` "Vault": "An OIDC token does not unlock the vault" | unchanged; OIDC authenticates a job and unlocks nothing | — |
| glossary "person": the human who owns the vault | a person on the deployment's list | `GLOSSARY.md` |

## 9. Proposed terms

To add to `GLOSSARY.md` before each phase:

| Term | Meaning |
|---|---|
| Cloud job | Added to `GLOSSARY.md` (built; profile `github-actions` for Actions). Not a provider's "trusted publisher", which trusts GitHub directly. |
| exchange | `POST /v1/oidc/exchange` on the agent host: a verified OIDC token in, an ephemeral token out (built; `GLOSSARY.md` "cloud job"). |
| ephemeral token | Added to `GLOSSARY.md` (built). Not the workflow token. |
| job claims | The verified OIDC claims an ephemeral token carries on the authorize call (`job`). |
| person | One human on the deployment's list, owning one or more passkeys. |
| vault key rotation | `vault.rotate`: a new vault key, every credential re-encrypted under it, every other passkey that unlocks reduced to one that approves only. |
| lock alert, vault state read | as `proxy/docs/design/unattended.md` §7 |
| approve ahead | Opening a pending approval for a request before sending it, so a CI job does not wait on a hold. |

## 10. Phases

| Phase | What | Size (estimate) |
|---|---|---|
| 1 | Lock alerts (section 7). Built (C117) | 1.5–2 weeks |
| 2 | Cloud jobs, the exchange and ephemeral tokens are built (`docs/design/jwt-trust.md`); job claims on the seam, `job.*` conditions, grants per run and the `scro` Action (section 3) are not; a spar review before their build | 3–4 weeks |
| 3 | The PyPI gate with approve ahead; the npm preset (section 4) | 2 weeks |
| 4 | Persons: record, seam, per-person notifications and sign-out, copy (section 5); the kind check of section 5.2 is built | 2–3 weeks |
| 5 | Vault key rotation (section 6), with a test that crashes the proxy at each step of a rotation and then unlocks; a spar review before the build | 2 weeks |

`github-actions-setup.md` §7 revises these phases: the workflow-file push
rule first, and `scro ci init` with the ahead record in phase 2.

To verify before the phase that needs it (`github-actions-setup.md` §6
settled the longest self-hosted job, 5 days, and `job_workflow_ref` in jobs
that use no reusable workflow):

- whether `pull_request_target` runs can mint OIDC tokens, from GitHub
  itself;
- the multipart field order of twine, `uv publish` and `gh-action-pypi-publish`;
- npm staging after January 2027;
- PRF on a hybrid `create()`.

Each phase updates the context it touches: `GLOSSARY.md`, `decisions/` (a
file per decision), `proxy/docs/seam.md`, `proxy/docs/formats.md` and its
vectors, both `ARCHITECTURE.md`, `proxy/PRODUCT.md`, `proxy/AGENTS.md`
"Security invariants" (the job token rule of section 3.4), `gate/docs/actions.md`
for the PyPI actions, `gate/docs/getting-started.md`, `proxy/docs/deploy.md`,
and the agent skill `gate/skills/scro/SKILL.md`.

[GitHub OIDC reference]: https://docs.github.com/en/actions/reference/security/oidc
[limits]: https://docs.github.com/en/actions/reference/limits
[pull_request_target]: https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target
[workflow syntax: permissions]: https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions
[PyPI security model]: https://docs.pypi.org/trusted-publishers/security-model/
[warehouse oidc views]: https://github.com/pypi/warehouse/blob/main/warehouse/oidc/views.py
[warehouse security policy]: https://github.com/pypi/warehouse/blob/main/warehouse/utils/security_policy.py
[npm access tokens]: https://docs.npmjs.com/about-access-tokens
[npm staged publishing]: https://docs.npmjs.com/staged-publishing
