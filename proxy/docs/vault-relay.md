# Vault relay contract

**Status: contract for phase 4 step 2. Built: the proxy half (C19) and the gate half (C21).** The gate PM owns this
file and the proxy PM signs off each change, as for `seam.md`, which links
here. The designs are `gate/docs/design/vault-page-rendering.md` (gate side,
its §7 holds the agreed answers) and `proxy/docs/design/ui-merge.md` (proxy
side, §2 the relay, §3 the hand-offs, §4 the proxy's checks). Terms are in
`../../GLOSSARY.md`.

This file fixes, for every gate ceremony the vault page runs through the
relay, the JSON the vault page and the gate process exchange, the render
model the page draws from, and the test vectors both sides run.

## 1. The relay calls

The vault page calls `POST /v1/relay/{name}` on the vault listener. The proxy
process forwards it to `{SCRO_PROXY_GATE_URL}/v1/vault/{name}` with the seam
secret and `X-Scro-Vault-Origin`, forwards the bodies unchanged, and relays the status
and the JSON body (`ui-merge.md` §2). The vault listener checks the vault read cookie before forwarding a ceremony,
exempting sign-in, passkey-only scoped approval deny
(`approval.deny_scoped.*`), and (when `enforced` mode is active) `.finish`
ceremonies that authenticate with `X-Scro-Device-Proof` instead of the read
cookie. The sign-in ceremony can establish the cookie.
Ordinary approval ceremonies require the verified passkey list, including when
a direct TLS peer in the configured private approval range omits the cookie.
After a successful finish (other than `approval.deny_scoped.finish`, which sets
no read cookie), the proxy process verifies the assertion against the listed
key that will set the read cookie (`ARCHITECTURE.md`, "Admin API"). The fixed
name list:

| `{name}` | Ceremony | Hand-off from the UI origin |
|---|---|---|
| `approval.begin`, `approval.finish` | approve once or with a grant | `#approval=<approval id>` |
| `approvals.begin`, `approvals.finish` | approve an approval group or same-agent batch, each once (C487) | `#approvals=<approval id>,<approval id>[,…][&mode=group\|batch]` |
| `approval.deny_scoped.begin`, `approval.deny_scoped.finish` | passkey-only scoped approval deny without known-device proof | `#approval=<approval id>` |
| `policy.begin`, `policy.finish` | policy version: first, re-sign, next | `#policy=<draft id>[&return=<return path>]` |
| `unfreeze.begin`, `unfreeze.finish` | frozen-branch lift | `#unfreeze=<pr repo>/<pr>/<frozen at>[&return=<return path>]`, e.g. `#unfreeze=octo/hello/12/1793533320000&return=/approvals` |
| `notice-recovery.begin`, `notice-recovery.finish` | signed iOS notice signing-key recovery | `#notice-recovery=<recovery id>` |
| `audit_export.begin`, `audit_export.finish` | passkey-approved one-off frozen-snapshot audit export | `#audit-export=<export id>` |
| `bundle_template.begin`, `bundle_template.finish` | sign a new or updated grant bundle template | `#bundle-template=<proposal id>[&return=<return path>]` |
| `bundle_activate.begin`, `bundle_activate.finish` | activate a signed grant bundle template | `#bundle-activate=<activation id>[&return=<return path>]` |
| `bundle_remove.begin`, `bundle_remove.finish` | remove a grant bundle template an agent asked to remove | `#bundle-remove=<removal id>[&return=<return path>]` |
| `signin.begin`, `signin.finish` | UI sign-in | `#signin=<sign-in nonce>` |
| `settings.skip_approval_done` | save whether approval signings skip the confirmation screen for the authenticated passkey's principal (proxy sets `X-Scro-Vault-Principal`; absent defaults to `"owner"`; invalid returns `400 bad_request`) | — |

`&return=` names the UI origin page that sent the person, where the page's
Back to scro goes after the tap: `/` or segments of letters, digits, `_` and
`-`, on `SCRO_PROXY_UI_ORIGIN` only; any other value refuses the hand-off. An
approval takes none: it goes back to `/approvals/<approval id>/next`, an
approval group's to its first member's, where the gate app goes on to the next request or the approvals list, as the person's
setting says (C217), and a sign-in to `/signin` (C181).

Every ceremony takes two calls:

- **begin** names the object from the hand-off. The gate checks it, issues the
  nonce, and answers the render model, which holds the canonical change and
  the nonce (section 5). Begin changes no state but a pending ceremony.
- **finish** carries the ceremony id and the assertion. The gate rebuilds the
  challenge from what it stored at begin, verifies the assertion and applies
  the change.

Between them the page validates the model, runs its own checks, shows the
change, computes the digest and builds the assertion options itself: the
challenge is its digest, `rpId` the vault host, `allowCredentials` the proxy
process's passkey list, `userVerification` `required`. Nothing in the model
is WebAuthn options.

### Rules for every call

- Request and response bodies are strict JSON objects with exactly the keys
  listed. A missing or unknown key, or a wrong type, gets `400`.
- The gate takes at most 64 KiB of request body, its API's body limit
  (`gate/apps/web/src/server/http.ts` `maxBodyBytes`); a larger one gets `400`.
  The relay holds the same bound and answers `413` before it forwards
  (`ui-merge.md` §2).
- The gate needs `X-Scro-Vault-Origin`. It is the origin every assertion's
  `clientDataJSON.origin` must equal, and its host is the RP ID whose
  SHA-256 the assertion's `authenticatorData` must start with. Without it, or
  when it differs from the origin of the gate's own `SCRO_GATE_VAULT_URL`, the
  call gets `400`.
- A pending ceremony is bound to its object and its nonce, never to a session:
  the relay carries none. It lives 5 min (`ceremonyTtlMillis`), a policy
  ceremony 30 min (`policyCeremonyTtlMillis`), and is taken once: every
  finish consumes it, so a failed finish needs a new begin.
- A begin response is the model, at most 256 KiB, and its ceremony id (plus
  `export_meta` for `audit_export.begin`); an
  `approvals.begin` response holds a model per member, at most 960 KiB in
  all. A finish response is at most 4 KiB. All sit under the relay's 1 MiB.
- `approval.finish` and `approvals.finish` may wait up to 15 s for the held
  requests (`outcomeWaitMillis`) before they answer. The relay's timeout must exceed it.

### Errors

Every error is `{"error": <code>, "message": <text>}`. `message` is at most
500 UTF-16 code units, for the person, and the page shows it as text. The
relay's own refusals (`404`, `413`, `502`, `503`) use the same shape
(`ui-merge.md` §2).

| Status | `error` | When |
|---|---|---|
| 400 | `bad_request` | the body breaks section 1's rules, a field breaks its bound, `X-Scro-Vault-Origin` is missing, an `approvals.begin` answer would pass 960 KiB (section 3) |
| 401 | `unauthorized` | the bearer is not the seam secret |
| 401 | `read_tap_needed` | the vault listener requires a read tap |
| 403 | `assertion_refused` | the assertion fails a check: type, challenge, origin, RP ID hash, UP, UV, a credential not on the proxy process's list, a sign count that went down |
| 403 | `unlocks_required` | `policy.finish`, `unfreeze.finish`, `audit_export.finish` or `bundle_template.finish` signed by a passkey whose kind is `approves only` instead of `unlocks`; the vault page offers only passkeys that unlock for these |
| 404 | `not_found` | the gate serves no such name, or the object id names nothing: for `signin.begin`, a sign-in nonce that is unknown, used or older than 5 min |
| 409 | `not_pending` | the approval was decided, consumed or expired; or an `approvals.finish` stopped partway because a member was decided or changed (section 3) |
| 409 | `intent_version` | the approval's intent is not version 3 (section 4) |
| 409 | `not_one_group` | the approvals of an `approvals.begin` are not all one approval group (section 3) |
| 409 | `intent_changed` | since begin, the approval moved to another request, or its intent moved in more than `/request/bodyHmac`; or the intent names its body by `/request/bodySha256` (section 3); the page begins again instead of showing `message` |
| 409 | `grant_refused` | the grant fails the re-check against the policy in force |
| 409 | `stale_policy` | the draft's base is no longer the version in force |
| 409 | `standing_deny` | the version would allow a request the person denied for an hour, and that deny still stands (C273) |
| 409 | `stale_proposal` | a newer version is in force than the proposal's base, or the proposal's evidence no longer holds (section 3, `policy.finish`) |
| 409 | `closed_proposal` | the proposal was applied or rejected |
| 409 | `loosening_unconfirmed` | the version or bundle template needs the review confirm and `confirm_loosening` is false |
| 409 | `high_impact_unconfirmed` | the bundle template or activation contains high-impact member action(s) and `confirm_high_impact` is false |
| 409 | `stale_bundle` | the bundle template changed since the proposal was opened |
| 409 | `template_stale` | the signed bundle template was removed/replaced or a member's loophole warning or high-impact flag drifted since signing |
| 409 | `policy_floor_failed` | a bundle member violates a current policy floor (`locked`, `grantCap = none`, limit over cap/maxLimit, missing exclusion, standing deny policy mode), or an AWS member matches no single key pair the machine holds (C-aws-initial-map-proposal) |
| 409 | `policy_changed` | a served gate's policy changed between `bundle_activate.begin` and `bundle_activate.finish` |
| 409 | `already_allowed` | every member of the bundle activation is already allowed by standing policy |
| 409 | `not_frozen` | the freeze ended or changed |
| 410 | `ceremony_gone` | the ceremony id is unknown, used or older than 5 min, or the gate cannot read the ceremony, as one another version of scro began |
| 503 | `passkeys_unavailable` | the vault has yet to verify its passkeys or the gate cannot read `GET /v1/passkeys`. Before the first unlock since a start the page shows its unlock step (C178) |
| 500 | `internal` | anything else |

**Fail closed.** The page treats any status but `200`, a body that is not
JSON, a body with other keys, and a begin response whose model fails section
5 as a refusal: it shows no tap, and from the body it shows only `message`, as
text. `read_tap_needed` shows vault sign-in on the same hand-off URL.
A finish refused with `passkeys_unavailable` before the first unlock
shows the unlock step (C178), and `intent_changed` begins again (section 3).
A begin that fails creates no ceremony. A finish that fails applies
nothing, but for an `approvals.finish` that stops partway (section 3).

## 2. Shared fields

| Field | Type and bound |
|---|---|
| `ceremony_id` | base64url of 16 random bytes: `^[A-Za-z0-9_-]{21}[AQgw]$` |
| `approval_id` | `^apr_[A-Za-z0-9_-]{16}$` (`approvals/store.ts`) |
| `approval_ids` | 2 to 10 `approval_id`s, none twice |
| `draft_id` | base64url of 16 random bytes, as `ceremony_id` |
| `pr_repo` | `^[a-z0-9_.-]+/[a-z0-9_.-]+$` (`RepoName`) |
| `pr`, `frozen_at` | safe integers ≥ 1 |
| `nonce` | the sign-in nonce: base64url of 16 random bytes, as `ceremony_id` |
| `code` | the sign-in code: base64url of 16 random bytes, as `ceremony_id` |
| `confirm_loosening` | boolean |
| `grant` | a signed text (section 5.3) of at most 4 KiB, or `null` |
| `assertion` | the WebAuthn JSON of `AuthenticationResponseJSON` (`gate/apps/web/src/lib/webauthn-json.ts`): `id`, `rawId`, `type` `"public-key"`, `response` with `clientDataJSON`, `authenticatorData`, `signature` and optional `userHandle`, `clientExtensionResults` `{}`, optional `authenticatorAttachment`. At most 16 KiB of JSON |

## 3. Ceremonies

### Approval, once or with a grant

**`approval.begin`** `{"approval_id": "apr_…", "supports_choice_cap"?: boolean, "client_capabilities"?: string[]}` →
`200 {"ceremony_id": "…", "model": <render model, ceremony "approval">}`.

The gate checks that the approval exists (`404`), is pending (`409
not_pending`) and holds a version 3 intent (`409 intent_version`). It draws a
32-byte nonce and stores the ceremony with the approval id, the nonce, the
intent text it serves and the approval's fingerprint. The
model carries the canonical intent as `signed.change`, the nonce, the
approval's latest `request_id`, and the grant offer: the choices the policy
in force allows for the one `ask` action (`offeredGrantWidths`,
`grantCapFor`), or `null` when it allows none. `client_capabilities` accepts
at most 32 strings matching `^[a-z0-9_]{1,64}$`; unknown capability names are
ignored for forward compatibility, while malformed or oversized arrays are
rejected with `400 bad_request`. Legacy `supports_choice_cap: true` maps
strictly to `choice_cap_v1` (never `teardown_v1`). When `choice_cap_v1` is
absent, the gate omits `anyResource`, every per-choice `cap` member, and
`chosen.uses`, and lowers `offer.cap` to the elementwise minimum of kept
choices' effective caps (`choice.cap ?? offer.cap`) so legacy clients cannot
build a grant that widens any choice past its server-side cap (`approval.finish`
still enforces tighter server-side width caps unconditionally). When
`teardown_v1` is absent, the gate omits `teardown`. With
`grant_durations_v1`, the grant offer carries `durations`, the
`grantDurations` of the policy in force, when that policy sets them; without
it, the gate omits the member, since an older page refuses a member it does
not know (C-policy-grant-durations). When the request comes from a session
group or a run, the grant offer carries `group`, which only a client with
`grant_group_v1` gets: any other gets `grant: null` and an unsigned `info`
context line, and approves the request once. A stored pick whose width
was omitted (or whose limits exceed the lowered legacy `offer.cap`) drops to
`chosen: null` (or `grant: null` if no other choice remains), and when a
stored pick's width was omitted, the gate prepends an unsigned `info` context
line explaining the approve-once fallback so it is never truncated out. Clients discover supported capabilities
from `capabilities: ["choice_cap_v1", "teardown_v1", "grant_durations_v1",
"grant_group_v1"]` (and legacy `choice_cap_v1: true`) on `GET /api/health`; the vault page sends
`supports_choice_cap: true` and `client_capabilities: ["choice_cap_v1",
"teardown_v1", "grant_durations_v1", "grant_group_v1"]`, falling back on
`400 bad_request` to `supports_choice_cap: true` alone and then to the bare body during rolling upgrades.

The page, before the tap:

1. Reads `GET /v1/requests/{request_id}` on the proxy process; a missing
   record refuses the tap. It checks the record against the signed bytes:
   `gate` = the model's `gate`, `agent_id` = `/agentId`, `method` =
   `/request/method`, `url` = `/request/sentUrl` byte for byte,
   `body_hmac` = `/request/bodyHmac` (`formats.md`, "Body HMAC"), so an
   intent from before C86 with `/request/bodySha256` alone refuses,
   `body_truncated` = `/request/bodyTruncated`, and `/credential/id` is one of
   `credential_ids`. When the intent carries `/instanceId`, it must equal the
   record's `instance_id` (and when a group grant is offered, `grant.group.id`
   must equal the group prefix of `/instanceId`). When the record's `signing`
   is not null or the intent carries `/request/signing`, the two are equal, all
   three members (`docs/design/aws-proxy.md` §12): an AWS intent carries the
   call's `signing`. Any mismatch refuses the tap. The review names the machine
   from the matching record.
2. Offers the offer's `chosen` grant when the offer holds its width and its
   minutes (and optional `uses`) fit the active choice's effective cap
   (`choice.cap ?? offer.cap`), else approves once; it offers no other width, since
   the gate's lines under the sentence name that grant alone (gate C287,
   C-loophole-warnings-policy-only). When `grant.group` is present, the person may
   keep the chosen audience (`"group"` or `"machine"`, defaulting to `"group"`
   when `chosen.audience` is omitted); `"group"` adds `"groupId": grant.group.id`
   to the signed grant scope so the grant covers only that session group. The
   target, actions, duration and use limit appear before the tap. The time
   in the sentence is a `<select>` of the offer's `durations`, or 15 min, 1 h,
   4 h, 8 h and 24 h when it has none, under the active choice's minute cap,
   that cap itself and the chosen minutes, which the approval page may have
   typed. "another time…" types one: beside the offer's `durations`, when the
   cap is over 1 min; beside the defaults, when the cap exceeds the largest of
   15 min, 1 h and 4 h at or below it. The use count in the sentence
   preselects `chosen.uses` (falling back to `#approval=…&uses=N` clamped to
   the choice's use cap, else the choice's use cap) and, when the choice's use
   cap exceeds 1, is an inline `<select>` up to that cap, with "another count…"
   to type a whole number when the listed steps leave numbers under that cap. The button names the pick:
   "Allow until 18:40 with passkey", with the day when the end is not today.
3. Builds the grant: `null` to approve once; otherwise the chosen choice's
   `scope`, parsed, with `limit: {minutes, uses}` added (and `groupId` added
   when `grant.group` is present and the audience is `"group"`), as RFC 8785
   text.
4. Computes the gate D50 digest over `signed.change`, the grant (the 4 bytes
   `null` to approve once) and the nonce decoded from base64url
   (`gate/packages/core/src/intent.ts` `challengeMessage`).

**`approval.finish`** `{"ceremony_id": "…", "grant": "<text>" | null,
"assertion": {…}}` → `200 {"ok": true}` (or `200 {"ok": true, "auto_return": true, "skip_approval_done": true}`
when the signer's principal enabled `skip_approval_done`, in which case the vault page skips its
done screen and returns immediately to `/approvals/<id>/next`).

The gate takes the ceremony (`410`) and checks the approval is still pending
(`409 not_pending`). A non-null `grant` must be a signed text that decodes as
the gate module's grant scope and equals what `grantScopeFor` builds for it
from the policy in force now (`approvals/handlers.ts` `checkGrantScope`);
otherwise `409 grant_refused`. A policy that changed since begin is the one
that counts. The gate recomputes the D50 challenge from the intent text begin
served, the grant and the nonce, and verifies the assertion against it
(`403`). A retry of the same request that joins the approval in between
keeps its fingerprint and moves its `request_id` and `/request/bodyHmac`
(C21). The gate approves begin's text only while the approval is pending,
keeps begin's fingerprint, and its text differs from begin's in
`/request/bodyHmac` alone, else `409 intent_changed` (C34,
C-tap-covers-shown-request). On `intent_changed` the page begins the ceremony
again and says above it that the agent changed the request. An intent that
names its body by `/request/bodySha256`, from before the body HMAC, never
approves: begin refuses it with `409 intent_version`, and finish with
`409 intent_changed` (C86). It stores and
audits begin's text with the signature, and answers once the held request has
its answer or after 15 s.

### Approval group, each once

One tap approves an approval group (C487): 2 to 10 pending approvals of one
gate whose intents name the same agent, ask for the same one action and name
the same one repo (`gate/packages/core/src/approval-group.ts`
`approvalGroupKey`). Each member is approved once; the group offers no grant.

**`approvals.begin`** `{"approval_ids": ["apr_…", …]}` →
`200 {"ceremony_id": "…", "members": [{"approval_id": "apr_…", "model": <render model, ceremony "approval">}, …]}`.

The ids are 2 to 10, none twice (`400`). The gate checks each as
`approval.begin` does (`404`, `409 not_pending`, `409 intent_version`), then
that all share the group key (`409 not_one_group`). Each member's model is the
one `approval.begin` would answer under a policy that offers no grant, with
its own nonce and `grant` `null`, in the order of the ids. An answer that
would pass 960 KiB of UTF-8 is refused (`400`): the person approves each on
its own. The gate stores one ceremony with each member's id,
nonce, intent text and fingerprint.

The page, before the tap:

1. Takes the members in the hand-off's order, each id once, each model valid
   and of ceremony `approval` with `grant` `null`, and checks that all share
   the group key; any other answer refuses the tap.
2. Checks each member's request record as step 1 of the approval does.
3. Computes each member's D50 digest with the grant `null`, then the
   approval group challenge: SHA-256 of the approval group change, the RFC 8785 text
   `{"approvals":[{"digest":"<D50, base64url>","id":"apr_…"},…],"kind":"approval.group"}`
   with the members in order (vector: `testdata/approval_group.json`).
4. Lists every member with its own lines before the one button.

**`approvals.finish`** `{"ceremony_id": "…", "confirm_high_impact"?: <bool>, "assertion": {…}}` →
`200 {"ok": true}` (or `200 {"ok": true, "auto_return": true, "skip_approval_done": true}`
or `200 {"ok": true, "skip_approval_done": true}` as below).

The gate takes the ceremony (`410`) and checks, before it approves any
member, that each is still pending (`409 not_pending`), still on its
credential, keeps begin's fingerprint, and differs from begin's text in
`/request/bodyHmac` at most (`409 intent_changed`). It rebuilds each D50 digest from what begin stored,
verifies the one assertion over the approval group challenge (`403`), then
approves each member once as `approval.finish` does, keeping the approval
group change in each approval's audit record. When the signer's principal
enabled `skip_approval_done`, `approvals.finish` returns
`{"ok": true, "auto_return": true, "skip_approval_done": true}` for low-impact
homogeneous approvals (so the vault page returns immediately to
`/approvals/<first id>/next`), and `{"ok": true, "skip_approval_done": true}`
for heterogeneous or high-impact groups or batches (where `auto_return` stays omitted). A member decided or changed
between those checks and its own approval stops the rest (`409 not_pending`), and the
message says how many members were approved before it.

For generalized same-agent batches (`#approvals=<ids>&mode=batch`, or heterogeneous
approval sets without `mode: "group"`), `approvals.begin` returns
`{"ceremony_id": "…", "batch_kind": "approval.batch", "heterogeneous": <bool>, "has_high_impact": <bool>, "auto_return_allowed": <bool>, "members": [{"approval_id": "apr_…", "gate": "<gate id>", "high_impact": <bool>, "model": <render model>}, …]}`
with high-impact members pinned first. The vault page verifies that the returned
`approval_id` set is an exact permutation of the hand-off IDs, validates every
member's model and proxy request record, signs the canonical `approval.batch`
change (`{"approvals":[…],"kind":"approval.batch"}`), renders zero agent-written
text, requires an explicit checkbox sending `confirm_high_impact: true`
(`409 high_impact_unconfirmed`) whenever `has_high_impact` is true, and respects
`auto_return_allowed: false` on heterogeneous or high-impact batches. Explicit
`mode: "group"` refuses heterogeneous sets (`409 not_one_group`). The batch
commits atomically inside one SQLite transaction. The page offers
Back to scro beside Start again. It answers once every held request has its answer,
or after 15 s.

### Policy version: first, re-sign, next

The UI origin stores the person's draft and hands off its id. A draft is a
base version, a policy, and either no proposal or a proposal id with the
indexes of the accepted edits. The re-sign after migration (rendering §7.10)
is a draft of the policy in force over its own version; it needs no form of
its own.

**`policy.begin`** `{"draft_id": "…"}` →
`200 {"ceremony_id": "…", "model": <render model, ceremony "policy.version">}`.

The gate checks the draft exists (`404`), its base is the version in force
(`409 stale_policy`, or `stale_proposal` for a proposal), and its proposal is
open (`409 closed_proposal`). It draws a 16-byte nonce and builds the gate
D75 change, exactly as `server/policy/sign.ts` `policyChange` does:

```
{"base": <n> | null, "kind": "policy.version", "nonce": "<22 chars>", "policy": {…}, "proposal": null}
{"base": <n> | null, "edits": [<int>, …], "kind": "policy.version", "nonce": "…", "policy": {…}, "proposal": "<proposal id>"}
```

Every gate but GitHub's adds `"gate": "<gate id>"` (C74), so a signature
never reads as another gate's version.

A proposal that a gate accepts only on what it read elsewhere adds
`"evidence": {…}`, today an AWS credential's first account
(C-aws-initial-map-proposal). The view shows it as `/evidence`, and a
"What this changes" context line in tone `danger` states each effect.

The model's `context` ends with an "Also lets through, waiting now" line for
each waiting approval of any agent the version allows, with a count line past
the 32 (C191), then an "Ends, because …" line for each yes the version ends (C246). The model's `summary` is the effective diff against `reviewBaseline`. Its
`base` is `null` for the first version; otherwise the version in force: its
number, its stored canonical change and its stored assertion, or `null` as
the assertion when a gate passkey signed it before phase 4.

The page, before the tap:

1. When `base.assertion` is not null, posts `{"challenge": base64url(SHA-256(base.change)),
   "assertion": base.assertion}` to the proxy process's `POST /v1/verify-assertion`
   (`ui-merge.md` §4). Only `verified: true` makes the base verified.
2. Shows the version, base verification and effective changes before the
   confirmation. Policy details hold the exact signed policy and the edits
   computed against a verified base. The whole signed policy opens ahead
   of confirmation when the base is missing or unverified or the comparison
   is incomplete.
3. Requires the loosening confirm when `summary.loosens` or
   `summary.too_large` is true, or the base is null or unverified.
4. Computes the digest `SHA-256(signed.change)`.

**`policy.finish`** `{"ceremony_id": "…", "confirm_loosening": true | false,
"assertion": {…}}` → `200 {"ok": true, "version": <n>}`.

The gate takes the ceremony (`410`). It refuses `confirm_loosening: false`
with `409 loosening_unconfirmed` when the change loosens against its baseline
or is too large to compare, as today (gate D76, D258). The page's wider rule
in step 3 is the page's own. The confirm rides finish, not begin: the page learns
whether to ask only from the model that begin returns, and it builds the
assertion options itself, so the gate can no longer withhold them. The check
stays on the server, as gate D76 requires. The gate then verifies the assertion over `SHA-256(change)` (`403`), requires `signer.kind === "unlocks"` (`403 unlocks_required`), gathers a signed `evidence` again and refuses any difference (`409 stale_proposal`), and stores the version in one transaction that rechecks the base (`409 stale_policy` or `stale_proposal`), applies the proposal (`finishPolicySignature`) and settles the waiting approvals the version allows.

### Frozen-branch lift

**`unfreeze.begin`** `{"pr_repo": "octo/hello", "pr": 12, "frozen_at": 1793533320000}` →
`200 {"ceremony_id": "…", "model": <render model, ceremony "branch.unfreeze">}`.

The gate finds the freeze of that PR made at `frozen_at` (`409 not_frozen`)
and builds the change `unfreezeOptions` builds:

```
{"branch": "fix/release", "frozenAt": 1793533320000, "kind": "branch.unfreeze", "nonce": "<22 chars>", "pr": 12, "prRepo": "octo/hello", "repo": "octo/hello"}
```

The head SHA, the cause and the agent are unsigned context. The page computes
`SHA-256(signed.change)`.

**`unfreeze.finish`** `{"ceremony_id": "…", "assertion": {…}}` →
`200 {"ok": true}`. The gate takes the ceremony (`410`), verifies (`403`),
requires `signer.kind === "unlocks"` (`403 unlocks_required`) and lifts that
freeze (`409 not_frozen`).

### Audit export

**`audit_export.begin`** `{"export_id": "exp_…", "scope"?: {agents, gates, kinds, since, until, includeDenyReasons}}` →
`200 {"ceremony_id": "…", "model": <render model, ceremony "audit.export">, "export_meta": {…}}`.

The gate checks that the export exists (`404`) and is pending (`409 not_pending`),
reads the provisional `snapshotAuditId` (`MAX(audit.id)`) and `snapshotAt`
gate-side (never client- or agent-supplied), validates the closed `kinds` enum
(`decisions`, `approvals`, `grants`, `blocks`, `policy`; `session.*`, `push.*`,
`recovery.*`, `passkey.*`, `vault.*`, and `audit_export.*` are permanently excluded), and returns the render
model with narrowest safe defaults (`agents: [requestingAgentId]`,
`includeDenyReasons: false`) when `scope` is omitted. When the person changes a
scope control on the vault page, the page calls `audit_export.begin` again with
the updated `scope` before invoking WebAuthn.

**`audit_export.finish`** `{"ceremony_id": "…", "assertion": {…}}` →
`200 {"ok": true, "export_id": "exp_…"}`.

The gate takes the ceremony (`410`), re-checks the closed `kinds` enum, verifies
the assertion over `SHA-256(change)` (`403`), requires `signer.kind === "unlocks"`
(`403 unlocks_required`), and commits `approved_scope`, `snapshot_audit_id`,
`snapshot_at`, `status = 'approved'`, and the 15-minute collection deadline
through `linearizeRelayFinish`. A failed finish writes no snapshot.

### Grant bundles

**`bundle_template.begin`** `{"proposal_id": "bdp_…"}` →
`200 {"ceremony_id": "…", "model": <render model, ceremony "bundle.template">}`.

The gate validates the proposal's members against each served gate's current
policy floors (`locked`, `grantCap !== "none"`, `fitsCap`, exclusions, not
denied), checks `baseVersion` matches the active template version, builds the
canonical `bundle.template` signed change (at most 64 KiB, with `loophole`
warnings embedded where defined), and stores a 30-minute pending ceremony.

**`bundle_template.finish`** `{"ceremony_id": "…", "confirm_loosening": <bool>, "confirm_high_impact": <bool>, "confirm_escalation"?: <bool>, "assertion": {…}}` →
`200 {"ok": true, "name": "…", "version": <int>, "template_digest": "<hex64>"}`.

Requires a passkey whose kind is `unlocks` (`403 unlocks_required`), verifies
`confirm_loosening` when creating or loosening, verifies `confirm_high_impact`
when any member is high-impact, verifies `confirm_escalation` when replacing
pending approvals with widened or added scope (`409 escalation_unconfirmed`),
and commits through `linearizeRelayFinish`. When replacing pending approvals,
the canonical sorted `replacesApprovalIds` array is bound inside the signed
change and shown in Vault Web (omitted for non-replacing bundles).

**`bundle_activate.begin`** `{"activation_id": "bda_…"}` →
`200 {"ceremony_id": "…", "model": <render model, ceremony "bundle.activate">}`.

Loads the member definitions strictly from the stored signed template bytes
(never from the activation row), verifies `templateVersion` and
`templateDigest` still match the active template (`409 template_stale`),
re-validates every policy floor and recomputes `loophole` / `highImpact` drift
(`409 template_stale` / `409 policy_floor_failed` / `409 standing_deny`),
computes `mint` vs `already_allowed` dispositions (`409 already_allowed` when
none mint), and returns the render model bound to `templateDigest`.

**`bundle_activate.finish`** `{"ceremony_id": "…", "confirm_high_impact": <bool>, "confirm_escalation"?: <bool>, "assertion": {…}}` →
`200 {"ok": true, "activation_id": "bda_…", "grant_ids": […], "already_allowed_count": <int>}`.

Accepts any listed passkey (`verifiedSigner`), enforces `confirm_high_impact`
and `confirm_escalation` (`409 escalation_unconfirmed`) server-side, binds
sorted `replacesApprovalIds` inside the signed change when non-empty,
re-verifies each gate's `policySha256` and template digest inside
`validatePrepareInTx` (`409 policy_changed` / `409 template_stale`), and
atomically commits minted grants, same-`(agentId, groupId)` replacements,
withdrawn replaced approvals, and waiting settlements through
`linearizeRelayFinish`. No bundle ceremony honors `skip_approval_done` /
`auto_return`.

**`bundle_remove.begin`** `{"removal_id": "bdr_…"}` →
`200 {"ceremony_id": "…", "model": <render model, ceremony "bundle.remove">}`.

Checks that the request still waits (`409 not_pending`) and that the template
version it names is still in force (`409 template_stale`). The context lines
name the active bundles the removal ends and the machines that lose the
template.

**`bundle_remove.finish`** `{"ceremony_id": "…", "assertion": {…}}` →
`200 {"ok": true, "name": "…", "version": <int>, "ended": <int>}`.

Accepts any listed passkey (`verifiedSigner`), since a removal only narrows,
and through `linearizeRelayFinish` removes that template version, ends the
bundles active from it and settles the request in one transaction. `ended`
counts those bundles.

### UI sign-in

The UI origin starts a sign-in with a session-free call of its own to the
gate process, which draws a sign-in nonce, stores it for 5 min, and binds it
to a random cookie it sets on the UI origin. The UI origin then hands off
`#signin=<nonce>`. The nonce alone signs nobody in: the code it leads to is
taken only with that browser's cookie.

**`signin.begin`** `{"nonce": "…"}` →
`200 {"ceremony_id": "…", "model": <render model, ceremony "ui.session">}`.

The gate checks the sign-in nonce is pending (`404`). It draws a 16-byte
challenge nonce, stores the ceremony with the sign-in nonce, and builds the
change, with `origin` the origin of its own `SCRO_GATE_ORIGIN`, the UI origin:

```
{"kind": "ui.session", "nonce": "<22 chars>", "origin": "https://scro.example"}
```

The challenge nonce is `signed.nonce`; the sign-in nonce is not in the model.
The page, before the tap, checks `/origin` equals its own
`SCRO_PROXY_UI_ORIGIN` byte for byte and refuses the tap otherwise, shows
"Sign in to scro at" with `/origin`, and computes `SHA-256(signed.change)`.

**`signin.finish`** `{"ceremony_id": "…", "assertion": {…}}` →
`200 {"code": "…"}`.

The gate takes the ceremony (`410`), verifies the assertion (`403`), and mints
the sign-in code: single use, valid 60 s, bound to the sign-in nonce, which it
consumes. The page then navigates to `{SCRO_PROXY_UI_ORIGIN}/signin#code=<code>`.
The UI origin posts the code with its cookie; the gate takes both, checks they
name the same sign-in, and sets a session cookie on the UI origin only. A
session reads and narrows access and approves nothing.

An enforced start hands off `#signin=<nonce>&ceremony=<id>&mac=<mac>&expires=<unix seconds>`
instead. The finish body then also carries `gate_ceremony_mac`, `expires_at_s`
(from the fragment), `ui_device_id` and `ui_bind_nonce_hash` (from the ceremony
change). The proxy verifies the MAC over `{ceremony_id, expires_at_s,
gate_origin, ui_bind_nonce_hash, ui_device_id, v: 1, vault_origin}` before it
relays, so the fragment's expiry is MAC-bound transport, not a bare claim. An
unbound browser installation refuses `ui_key_bind_required` there, the page
redirects through `/signin/bind` for the vault-rooted bind, and the retry —
a fresh start whose bind hash is the proxy-issued nonce's — binds on commit.

## 4. Intent version 3

Version 3 is version 2 (`gate/packages/core/src/intent-schema.ts`) with
`version` 3, `request.sentUrl` (the authorize call's `url` exactly as the proxy
process sent it, `seam.md` §1, `https://{host}{request-target}` as sent
upstream, a non-empty string), and optional `instanceId` (present when the
authorize call carried a proxy-verified `instance_id`).
`request.url` stays the classifier's canonical URL. The canonical form is RFC
8785 of the whole intent, as for version 2, and the D50 challenge does not
change. From the vectors:

```
{"actions":[{"action":"review.approve","mode":"ask","targets":{"pr":12,"repo":"octo/hello"}}],"agentId":"laptop-claude","agentText":[{"key":"pr:octo/hello#12:title","label":"PR #12 title","text":"Fix the release workflow"}],"credential":{"id":"github-octo","owner":"octo"},"facts":[{"code":true,"key":"pr:octo/hello#12:head","label":"PR #12 head commit","value":"9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a291807"}],"request":{"bodyHmac":"7e34c2d1a4e51c529849ca281bbc6fd8121720d9c8a17137eb573fc093eb46c0","bodyTruncated":false,"method":"POST","sentUrl":"https://api.github.com/repos/octo/hello/pulls/12/reviews","url":"https://api.github.com/repos/octo/hello/pulls/12/reviews"},"version":3}
```

The page compares `sentUrl` with the request record's `url` byte for byte,
which replaces the case-folded path check of rendering §2. Since C86 the gate
names the body by `request.bodyHmac`, the body HMAC (`formats.md`, "Body
HMAC"), where earlier version 3 intents carry `request.bodySha256`; the
version stays 3, and the page refuses an intent without `request.bodyHmac`. Every new approval
carries a version 3 intent. Stored version 1 and 2 intents still decode on
the UI origin, and the vault page refuses them (`409 intent_version`). At the
phase 4 deploy the gate expires every pending approval whose intent is not
version 3, so the agent's retry opens a version 3 one instead of joining it.

## 5. The render model, version 1

One JSON object per begin. The gate's Effect Schema validator checks it before
the gate sends it; the page's hand-written validator checks it on arrival.
Both must give every vector in `testdata/render-model.json` its verdict.

### 5.1 Words

- **Length** of a string: UTF-16 code units (`String.prototype.length`).
  **Size**: UTF-8 bytes.
- **Text**: a string of length 1 to the field's bound. Markup is allowed: the
  page writes every string with `textContent`, so `<b>` shows as `<b>`.
- Every string in the model, keys included, is well-formed UTF-16: no lone
  surrogate.
- **Safe integer**: a JSON number that is an integer with |n| ≤ 2⁵³ − 1.
- **Signed text**: a string holding RFC 8785 JSON whose root is an object,
  and that:
  - is canonical: `canonicalJson(JSON.parse(t)) === t` (`intent.ts`
    `parseCanonicalJson`), which also rules out duplicate keys and whitespace;
  - holds only safe integers as numbers, like `canonicalize` in
    `proxy/internal/admin/assets/vault.js`;
  - nests at most 32 deep, with the root at depth 0;
  - holds no string longer than 65 536;
  - fits its size bound.
- **Leaf**: a JSON value that is `null`, a boolean, a number, a string, `[]`
  or `{}`.
- **Pointer**: an RFC 6901 JSON Pointer, at most 1024 long, starting with `/`.
  A `~` must be followed by `0` or `1`. An array token is `0` or
  `[1-9][0-9]*` and below the array's length. An object token names an own
  member. The empty pointer is never valid.
- **Document order**: depth first, object members in RFC 8785 key order, array
  elements by index.
- **reveal(s)**: `s` with each code point matching `/\p{Cf}|(?![\t\n])\p{Cc}/u`
  replaced by `⟨U+XXXX⟩`, upper-case hex of at least 4 digits
  (`intent-schema.ts` `revealInvisible`).

### 5.2 Members

A model has exactly the members of its ceremony.

| Member | Ceremonies | Type and bound |
|---|---|---|
| `v` | all | `1`. Any other value refuses the model, whatever else it holds. |
| `gate` | all | a gate id, `^[a-z][a-z0-9]{0,31}$`; `null` for `ui.session`, `notice.recover`, `audit.export`, `bundle.template`, `bundle.activate` and `bundle.remove`, which the core owns |
| `ceremony` | all | `"approval"`, `"policy.version"`, `"branch.unfreeze"`, `"ui.session"`, `"notice.recover"`, `"audit.export"`, `"bundle.template"`, `"bundle.activate"` or `"bundle.remove"` |
| `signed` | all | `{"change": <signed text>, "nonce": <string>}` |
| `view` | all | 1 to 16 sections, 1 to 1024 items in all |
| `context` | all | 0 to 32 context lines |
| `request_id` | approval | `^req_[A-Za-z0-9_-]{22}$` |
| `grant` | approval | a grant offer or `null` |
| `summary` | policy.version | a policy summary |
| `summary` | bundle.template | `{"loosens": <bool>, "high_impact": <bool>, "added_count": <int>, "removed_count": <int>, "changed_count": <int>, "requires_escalation_confirm"?: <bool>}` |
| `base` | policy.version, bundle.template | a base change object or `null` |
| `high_impact` | bundle.activate | boolean |
| `requires_escalation_confirm` | bundle.activate | optional boolean |

- `signed.change` bound: approval 192 KiB; policy.version, bundle.template and
  bundle.activate 64 KiB; branch.unfreeze, ui.session, notice.recover and
  bundle.remove 4 KiB;
  audit.export 8 KiB.
- `signed.nonce`: approval `^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$`, base64url
  of 32 bytes; otherwise `^[A-Za-z0-9_-]{21}[AQgw]$`, of 16 bytes.
- **Section**: `{"title": <text ≤ 80>, "items": [<item>, …]}`, at least one item.
- **Item**: `{"ref": <pointer>, "label": <text ≤ 200>, "style": <style>}`.
- **Context line**: `{"label": <text ≤ 200>, "text": <text ≤ 500>, "tone": <tone>}`.
- **Tone**: `"info"`, `"warning"` or `"danger"`.
- **Grant offer**: `{"action": <text ≤ 200>, "cap": {"minutes": <safe integer ≥ 1>, "uses": <safe integer ≥ 1>}, "choices": [<choice>, …], "chosen": {"width": <key>, "minutes": <safe integer ≥ 1>, "uses"?: <safe integer ≥ 1>, "audience"?: "group" | "machine"} | null, "group"?: {"id": <group or run id>, "label": <text ≤ 200>}, "durations"?: [<minutes>, …]}`, 1 to 8 choices.
  `chosen` is the choice the person picked on the gate's approval page, a
  width of the offer with minutes (and optional `uses`) within that choice's
  effective cap (`choice.cap ?? offer.cap`), and optional `audience`
  (`"group"` is valid only when `group` is present, while `"machine"` is
  accepted with or without `group`), which the page preselects; `null` for
  approve once. The gate stores it from the signed-in session only, so a link
  an agent writes carries none (C192). `group` is offered when the approval's
  verified `/instanceId` names a forwarder session group
  (`fw:<token_id>:g_<group>` or `fw:<token_id>:g_<group>/m_<member>`, whose
  `id` is `fw:<token_id>:g_<group>`) or a cloud-job run
  (`jwt:<trust_id>:<key>`, whose `id` is that run id). `durations` holds the
  times the signed policy offers, 1 to 8 whole minutes from 1 to 1440. They
  may be over a cap: the page leaves out those, and the cap alone bounds a
  grant.
- **Choice**: `{"width": <key>, "label": <text ≤ 200>, "tone": <tone>, "scope": <signed text ≤ 4 KiB>, "view": [<item>, …], "cap"?: {"minutes": <safe integer ≥ 1>, "uses": <safe integer ≥ 1>}}`,
  1 to 64 items. `width` matches `^[A-Za-z][A-Za-z0-9]{0,31}$` and is
  distinct within the offer; the gate module names its widths. When `cap` is
  present, its `minutes` and `uses` must each be at most the offer's `cap`,
  and the choice's effective cap is `choice.cap ?? offer.cap`.
- **Policy summary**: `{"loosens": <boolean>, "too_large": <boolean>,
  "baseline": "in_force" | "adopted_defaults", "loosening": [<text ≤ 500>, …],
  "loosening_omitted": <safe integer ≥ 0>, "tightening_count": <safe integer ≥ 0>}`,
  at most 200 loosening lines. Past 200 the gate counts the rest in
  `loosening_omitted`, and the page says how many it leaves out.
- **Policy base**: `{"version": <safe integer ≥ 1>, "change": <signed text ≤ 64 KiB>,
  "assertion": <object of at most 16 KiB of JSON> | null}`. The page passes
  the assertion to the proxy process unread.
- The whole model is at most 256 KiB, measured as the UTF-8 size of
  `JSON.stringify(model)`, which is the form the gate sends.

### 5.3 Styles

| Style | `ref` names | The page shows |
|---|---|---|
| `plain` | a leaf | the value |
| `code` | a leaf | the value in monospace |
| `agent` | a string leaf | the value, pre-wrapped, in a box saying it is text scro did not check |
| `time` | an integer leaf from 0 to 8.64 × 10¹⁵ | `new Date(n).toISOString()`, e.g. `2026-11-01T13:00:00.000Z` |
| `document` | any value | the value as indented canonical JSON |

An item **covers** the leaf it names. A `document` item covers every leaf
under the value it names.

### 5.4 Validity

A model is valid when it meets 5.2 and every rule below. Anything else
refuses it.

- **Bindings:**
  - approval: `/version` of `signed.change` is `3`, `/agentId` and
    `/request/sentUrl` are strings, and `/actions` is an array.
  - other ceremonies: `/kind` is the ceremony and `/nonce` equals
    `signed.nonce`.
  - ui.session: `/origin` is a string.
  - audit.export: `/version` is `1`, `/exportId` matches `^exp_[A-Za-z0-9_-]{22}$`,
    `/requestingAgentId` is a non-empty string, `/requestingInstanceId` is `null`
    or a non-empty string, `/agents` is `"all"` or a non-empty array of
    non-empty strings, `/gates` is `"all"` or a non-empty array of non-empty
    strings, `/kinds` is a non-empty subset of
    `["decisions", "approvals", "grants", "blocks", "policy"]`, `/since` is
    `null` or a non-negative safe integer, `/until` and `/snapshotAuditId` are
    non-negative safe integers, and `/includeDenyReasons` is a boolean.
  - policy.version: `/base` is `null` exactly when `base` is null, and
    otherwise equals `base.version`. `base.change` has `/kind`
    `"policy.version"`, and its own `/base` is `null` with `base.version` 1,
    or `base.version` − 1.
  - policy.version: `signed.change` and `base.change` each belong to the
    model's `gate`. For `"github"` neither has a `/gate` member (gate D75);
    for any other gate, `/gate` equals `gate`. Each gate numbers its versions
    from 1, so this keeps one gate's version from passing as another's base.
- **Pointers:** each `view` item's `ref` resolves in the parsed `signed.change`
  to what its style names. Each choice item's `ref` resolves the same way in
  the choice's parsed `scope` with `"limit": {"minutes": 1, "uses": 1}` added.
- **Grant offer:** the intent has exactly one action whose `mode` is `"ask"`,
  and its `action` equals the offer's `action`. Each choice's `scope` has no
  `limit` member, its `agentId` equals the intent's `/agentId`, its `action`
  equals the offer's `action`, and if it carries `groupId`, that string must
  equal `groupOf(/instanceId)`. When a choice carries `cap`, `choice.cap.minutes`
  is at most `offer.cap.minutes` and `choice.cap.uses` is at most
  `offer.cap.uses`. When `chosen` is non-null, `chosen.minutes` is at most the
  chosen choice's effective cap `minutes` (`choice.cap ?? offer.cap`), and
  optional `chosen.uses` is at most its effective cap `uses`. When
  `grant.group` is present, `grant.group.id` must equal `groupOf(/instanceId)`;
  `chosen.audience === "group"` is valid only when `grant.group` is present.
  When `durations` is present, each is larger than the one before.
- **Reserved titles:** no section title or choice label, trimmed and
  lower-cased, equals `also signed` or `from the gate, not signed`: those are
  the page's own boxes.

Each invalid vector breaks exactly one rule and names it in `reason`:
`size`, `version`, `shape`, `bound`, `canonical`, `binding`, `pointer`,
`grant` or `reserved`. A validator must give the verdict. A validator that
reports a reason must report that one.

### 5.5 Rendering

The page renders signed rows in this order:

1. For each `view` section in order, each item in order: a row of the
   section title, the item label, and the value at its `ref`.
2. Under **"Also signed"**: each leaf of the change that no `view` item
   covers, in document order, labelled with its pointer, in monospace. The
   gate orders and labels. It cannot hide a leaf.
3. With a grant: the chosen choice's items, titled with its label, over the
   built grant, then its own "Also signed" leaves.

The value of a row:

- a string leaf: reveal(value);
- another leaf: reveal of its RFC 8785 text, e.g. `12`, `false`, `null`, `{}`;
- `time`: as in 5.3;
- `document`: reveal(pretty(value)), where pretty of a leaf is its RFC 8785
  text, and of a non-empty array or object at indent `i` is `[` or `{`, a
  newline, each element or `"key": value` member at indent `i` plus two
  spaces, joined by `,` and a newline, then a newline, indent `i`, and `]` or
  `}`. Members go in RFC 8785 key order.

The page shows a `code` value with a line break allowed after each `/` and
`-`; the text stays the value. A `code` value of more than 20 characters that
equals the value of the row just above it, in the same section and not under
"Also signed", shows as "same as" and that row's label, such as the URL scro
classified after an equal URL as sent. The row and its label stay, so every
leaf is still on the page. Inside **Everything the passkey signs**, negative
`/request/bodyTruncated` and `/bodyTruncated` (`false`), matching body HMAC/SHA
rows, and duplicate destination URLs equal to `/request/sentUrl` (keeping their
`"same as …"` text) group under a collapsed **Technical details** disclosure so
the main signed sections stay concise while every signed leaf remains present.

The approval review leads with the verified source, action and target.
Material changes, warnings, what the review leaves unseen and the reach
of the chosen tap appear before the action. The full head commit, exact
signed rows, built grant and record details (including the signed `instanceId`
matched against the proxy request record's `instance_id` when present) are
available under **Everything the passkey signs**. In a group, the shared facts
appear once, and each request keeps its own summary and Details. A failed
record check refuses the tap.

Gate text, meaning titles, labels, context lines and summary lines, shows
through reveal too. A box titled **"From the gate, not signed"** holds
`context` and, for a policy version, `summary`. Details gives the signed
action ids and target values beside the gate's labels.

## 6. Vectors

`testdata/render-model.json` holds the cases. The gate's present tests and
the vault page's tests read it in place.

```
{"description": "…", "cases": [
  {"name": "…", "note": "…", "verdict": "valid", "model": {…},
   "grant_choice": null | {"width": "exact", "limit": {"minutes": 30, "uses": 5}},
   "grant": null | "<the signed grant text the page builds>",
   "challenge": "<base64url digest the page computes>",
   "rows": [{"doc": "change" | "grant", "section": "…", "label": "…", "ref": "/…", "style": "…", "value": "…"}]},
  {"name": "…", "note": "…", "verdict": "invalid", "reason": "pointer", "model": {…}},
  {"name": "oversize", "note": "…", "verdict": "invalid", "reason": "size", "model": {…},
   "pad": [{"at": "/view/0/items", "copies": 1021, "element": {…}}, …], "expanded_bytes": 273547}
]}
```

- **Padding.** A case with `pad` is stored small and validated expanded. For
  each entry in order, the suite appends `copies` deep copies of `element` to
  the array that the RFC 6901 pointer `at` names in `model`. It then
  validates the expanded model. `expanded_bytes` is the UTF-8 size of
  `JSON.stringify` of the expanded model, which a suite may assert. Every
  field of the expanded model is in bounds, and only the whole-model bound
  refuses it.

- A suite runs its validator on each `model` and compares the verdict. For a
  valid case it renders the rows and compares them. For a grant case it
  builds `grant` from `grant_choice` byte for byte. It compares its digest
  with `challenge`.
- The base assertions in the policy cases have the right shape only, and do
  not verify.
- `gate/apps/web/scripts/render-model-vectors.ts` writes the file from the
  gate's own canonical functions: `buildIntent`, `canonicalChange`,
  `grantScopeOf`, `challengeDigest`, `policyDiff` and `changeLines`. Run
  `bun apps/web/scripts/render-model-vectors.ts` in `gate/` after a change to a
  canonical form, the model or a bound, and never edit the file by hand. The
  script holds a reference validator and renderer for this section, and stops
  when a valid case fails or an invalid case fails for another reason.
- The gate's `vault/render-model.test.ts` fails when the file differs from
  what the script writes. Both gate workflows list the file in their `paths`
  (root `AGENTS.md`, "CI"), and proxy CI runs on every change under `proxy/`.
