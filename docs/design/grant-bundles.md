# Grant bundles

**Status: Stage 1 design sign-off passed (in Stage 2 implementation).**
Tracking issue: `https://github.com/dsfaccini/scro/issues/68`.
Decision: `decisions/grant-bundles.md` (C-grant-bundles).
Terms: `GLOSSARY.md`. Wire/relay contract to update in Stage 2:
`proxy/docs/vault-relay.md` §1, §3, §5 and `proxy/docs/testdata/render-model.json`.

A **grant bundle** lets a person approve a recurring multi-action workflow (for
example, deploying a Cloudflare Worker across `worker.deploy`,
`worker.settings_write`, and `worker.route_write`, or shipping a release across
GitHub `tag.push` and a Cloudflare deploy) with one passkey tap on the vault
page. In v1, agents propose named **bundle templates** through the CLI; the
person reviews and passkey-signs each template once, and later runs trigger
1-tap **bundle activation** that mints bounded timed grants for all member
actions together. One-click **End** on the Now page revokes all remaining live
member grants of an active bundle at once.

---

## 1. Why existing primitives are not enough

| Primitive | Scope today | Gap for multi-step workflows |
|---|---|---|
| Timed grant (`grants` table) | One action on one gate | Multi-action workflows still prompt once per action |
| Approval group (C487) | 2–10 already-pending approvals of one gate, same agent, same single action, same repo | Cannot combine distinct actions or gates |
| `Stop asking` / policy version | Permanent rule for every matching future request | Too wide for an occasional deploy or release |

Grant bundles fill the gap between a single-action timed grant and a permanent
policy change, without weakening any policy floor or hiding member scopes behind
an opaque name.

---

## 2. Locked v1 scope and explicit non-goals

### In scope (v1)

1. **Saved signed templates + 1-tap activation:**
   - `scro bundle propose` builds a bundle proposal from explicit member specs
     and/or inspection of the calling agent's own approvals (and an optional
     previously collected `scro audit export` JSONL file).
   - The person reviews and passkey-signs the template once (`bundle.template`
     ceremony, requiring a passkey that **unlocks**).
   - Subsequent runs call `scro bundle request <name>` to request activation;
     one passkey tap (`bundle.activate` ceremony) mints timed grants for all
     eligible members in a single atomic transaction.
   - One-click **End** on Now (or `scro bundle revoke` for the agent's own
     active bundle) revokes all remaining live member grants together.
2. **Cross-gate from day 1:** each member entry is `{ gate, scope }` validated
   by its own `GateModule` and `grantScopeJson` codec.
3. **Strict policy floors:** every member enforces `locked actions`, `grantCap`
   (including `grantCap = "none"`, never silently bypassed), `high-impact`
   confirmation, `standing deny`, and `exclusions` (`forced`, `sensitive`,
   `fork`, `tagRun`), re-validated at propose, template sign, activation begin,
   activation finish, and match time.
4. **Full vault-page transparency:** both ceremonies render every signed
   member action, target, duration/uses cap, exclusion, high-impact flag, and
   loophole warning directly from the canonical signed payload — zero opaque
   bundle names hiding scopes, and zero truncation of members.
5. **Now UI + minimal CLI surface:** waiting cards for template sign and
   activation, active bundle card with member list and one-click **End**,
   read-only saved templates list with **Remove**, and CLI commands `propose`,
   `list`, `show`, `request`, `revoke`, and `delete`.

### Explicit non-goals (v1)

- **No UI bundle builder or template editor.** Templates are proposed through
  the CLI only.
- **No pattern-nudge recommendations.** scro does not analyze approval history
  to suggest bundles automatically in v1.
- **No generic `route` gate members.** `route` has `hasPolicy: false`, so no
  signed policy sets a floor a template could be checked against. Its grants
  come only from an approval (C-route-grants).
- **No Hetzner `namePrefix` paired-delete members.** `namePrefix` requires a
  single-request `create_approval_id` in `hetzner_grant_servers`
  (`gate/apps/web/src/server/db/migrations/0049_hetzner_tracked_servers.ts`).
  Hetzner members in v1 are limited to `width: "server"` (exact server name;
  for `server.create`, body-HMAC-pinned as required by `HetznerGrantScope`).
- **No `teardown` members.** A teardown grant deletes what one approved create
  makes, and a bundle has no such create (C-tracked-create-teardown).
- **No silent skipping of ungrantable actions.** An `ask` or `deny` action with
  `grantCap = "none"` is always a hard refusal.
- **No partial bundle activation on policy-floor failure.** If any member fails
  a floor check at activation, the whole activation refuses (fail closed).
- **No auto-clamping of requested limits above policy `grantCap`.** Requested
  or default limits exceeding the current `grantCap` fail closed with
  `409 policy_floor_failed`.
- **No permanent policy mutation.** A bundle never alters `policy_versions`.
- **No agent deletion of signed templates.** Only the person removes one: from
  `/bundles`, or by signing an agent's request to remove it (§9.4).

---

## 3. Codebase grounding and constraints

Exact existing contracts this design builds on (verified at `d4756175`):

| Surface | Existing code / contract | Impact |
|---|---|---|
| Gate registry | `gate/apps/web/src/server/gates.ts` (`servedGates`, `gates`), `gate-registry.ts` (`Gates`) | 16 served gates: `github`, `aws`, `gcp`, `googleworkspace`, `azure`, `cloudflare`, `railway`, `fly`, `hetzner`, `slack`, `ssbroker`, `polar`, `llm`, `mcp`, `pg`, `route`. Cross-gate validation looks up each member's `ServedGate` by `gateIdPattern` (`^[a-z][a-z0-9]{0,31}$`). |
| Gate module interface | `gate/packages/core/src/gate-module.ts` (`GateModule`, `GateTypes`) | Each module owns `rules.meta(action)`, `defaultPolicy`, `coveringGrants`, `present`, `standingDenyKey`. |
| Policy evaluator & caps | `gate/packages/core/src/policy.ts` (`evaluateActionWorkWith`, `grantCapForWith`, `grantCapCeiling`, `ActionMeta.locked`, `ActionMeta.loophole`, `ActionMeta.widthCaps`) | Locked actions are always `deny`. `grantCapForWith` returns `"none"` for locked actions and built-in `"none"` actions (e.g. GitHub `account.activity`, which has `defaultMode: "allow"` and `grantCap: "none"`). |
| Grant bounds & spending | `gate/packages/core/src/grant.ts` (`GrantLimit`, `GrantCap`, `fitsCap`, `groupOf`, `grantGroupMatches`, `grantGroupContains`, `grantExpiresAt`, `grantStatus`) | Bundle activations mint real rows in `grants`, so `flow.ts` (`spendGrants`), `grant-store.ts` (`use`), and `groupOf(instance_id)` work unchanged at match time. |
| Grant widths per gate | `github`: `exact`, `anyCommit`, `anyPr`, `anyWorkflow`, `anyRef`, `wholeRepo`; `aws`: `exact`, `keyPrefix`; `cloudflare`: `exact`, `anyOperation`, `recordPrefix`, `anyInZone`, `anyResource`, `modelFamily`, `anyModel`, `teardown` (excluded); `fly`: `exact`, `anyOperation`, `wholeApp`, `teardown` (excluded); `gcp`: `exact`; `googleworkspace`: `exact`, `anyAttachments`, `internalDomain`, `internalDomainAnyAttachments`, `anyRole`; `azure`: `exact`, `anyOfType`, `anyInGroup`; `hetzner`: `server`, `namePrefix` (excluded in v1), `teardown` (excluded); `mcp`: `tool`, `uri`, `uriPrefix`, `prompt`; `railway`: `exact`, `anyOperation`, `teardown` (excluded); `slack`: `thread`, `conversation`, `conversationPostEdit`, `anyPublic`, `anyPublicPostEdit`, `conversationBroadcast`, `conversationPostEditBroadcast`, `method`; `ssbroker`: `host`; `polar`: `customer`, `anyCustomer`, `product`, `benefit`, `item`, `action`; `route`: `exact`, `rulePattern` (excluded). | Each member's `scope` validates against its own gate's codec minus `agentId`/`groupId`/`limit`. |
| GitHub exclusions & high-impact | `gate/packages/core/src/github/actions.ts` (`exclusionKeys = ["forced", "sensitive", "fork", "tagRun"]`, `highImpactActions`, `highImpactPushBranches`, `isHighImpact`); `gate/packages/core/src/github/grant.ts` (`grantExclusions`, `highImpactPush`, `onlyThePerson`, `grantLoophole`) | Fixed exclusions (`forced`, `fork`, `tagRun`) are mandatory. Optional `sensitive` defaults to `false`; dropping it requires explicit opt-in and sets `highImpact: true`. |
| High-impact across other gates | `ServedGate.policyPages.agentGuide.highImpact(action)` | Evaluated for every member across all gates. |
| Standing deny | `gate/apps/web/src/server/approvals/standing-denies.ts` (`standingDeniesAgainst`), `replace.ts` (`staysDenied`) | Checked per member gate on both template signing and activation. |
| Policy-change grant ends | `gate/apps/web/src/server/approvals/policy-ends.ts` (`policyEnds`, `endForPolicy`) | Currently calls `approvals.find(yes.approvalId)` and skips when none exists. Must be extended to evaluate bundle-minted grants directly against their stored signed member scope when `bundle_activation_id IS NOT NULL`! |
| `grants` schema & FK | `0004_approvals.ts`, `0027_settled.ts`, `0037_withdrawn.ts`, `0046_grant_group_id.ts`, `0047_audit_history_indexes.ts`, `0049_hetzner_tracked_servers.ts` | `grants.approval_id` is `TEXT NOT NULL REFERENCES approvals (id)` and `hetzner_grant_servers.grant_id` references `grants (id)` with `PRAGMA foreign_keys = ON` (`sqlite.ts`). Migration `0052_grant_bundles.ts` must handle both FKs atomically (see §8). |
| Vault relay & linearize | `proxy/internal/admin/relay.go` (`RelayNames`, `MaxRelayBodyBytes = 64 KiB`, `RelayDeadline = 40 s`); `gate/apps/web/src/server/vault/calls.ts`; `gate/apps/web/src/server/fence.ts` (`linearizeRelayFinish`) | Register 4 new relay names: `bundle_template.begin`, `bundle_template.finish`, `bundle_activate.begin`, `bundle_activate.finish`. Both `.finish` handlers commit through `linearizeRelayFinish`. |
| Render model bounds | `gate/packages/core/src/render-model.ts` (`renderBounds.model = 256 KiB`, `sections = 16`, `items = 1024`, `context = 32`, `leafString = 65_536`, `depth = 32`); `proxy/internal/admin/assets/render-model.js` | Capping `maxBundleMembers = 12` keeps `1` summary section + `<= 12` member sections = `<= 13` sections, strictly within the existing `renderBounds.sections = 16` without raising any shared bound. |
| Agent API & audit access | `gate/apps/web/src/server/agent/api.ts`, `approvals.ts`, `audit-exports.ts`, `signature.ts` (`X-Scro-Agent-Credentials`, `X-Scro-Instance-Id`) | Agents do **not** have ambient `scro audit` access (`C-audit-export`). `scro bundle propose --from-logs` reads `GET /v1/agent/approvals` (exact `(agent_id, instance_id)` scoped) and optionally a user-supplied `--audit-file <path>` collected from `scro audit export --out <path>`. |
| Loophole warnings | `decisions/loophole-warnings-policy-only.md` (`C-loophole-warnings-policy-only`) | Bundle ceremonies deliberately carry and render loophole warnings from the signed payload (see `decisions/grant-bundles.md`). Single-request approval screens and live single-grant Now rows remain unchanged. |

---

## 4. Data model

All new core schemas live in `gate/packages/core/src/bundle/` (exported from
`@scro/core`, naming no service) and use Effect Schema with strict excess
property rejection.

### 4.1 Identifiers and bounds

| Field | Pattern / Bound | Notes |
|---|---|---|
| `name` | `^[a-z0-9][a-z0-9_-]{0,47}$` | Lowercase bundle name, unique per live template |
| `proposalId` | `^bdp_[A-Za-z0-9_-]{22}$` | `bdp_` + base64url of 16 random bytes |
| `activationId` | `^bda_[A-Za-z0-9_-]{22}$` | `bda_` + base64url of 16 random bytes |
| `memberKey` | `^m(0\|[1-9][0-9]*)$` | Deterministic index after canonical sorting (`m0`..`m11`) |
| `description` | `1..200` UTF-16 code units | Optional short summary (never replaces member rendering); cannot match reserved titles `"also signed"` or `"from the gate, not signed"` |
| `maxBundleMembers` | `12` (`1..12` members per bundle) | Fits `1 + 12 = 13 <= renderBounds.sections (16)` and keeps 64 KiB change bound comfortable |
| `maxPendingProposalsPerAgent` | `10` | Mirrors `auditExportPendingCap = 5` / `pendingApprovalsCap = 15` |
| `maxPendingActivationsPerAgent` | `5` | Prevents notification/queue spam |
| `proposalTtlMs` | `24 * 60 * 60_000` (24 h) | Pending bundle template proposals expire if unsigned |
| `activationTtlMs` | `60 * 60_000` (1 h) | Pending activation requests expire if undecided (matches approval deadline) |
| `allowedAgents` | Non-empty sorted unique lowercase agent ids (`1..32`) | Defaults to `[proposingAgentId]` at propose time; `"any"` is not allowed in v1 (see §11 Q3) |
| `maxMemberScopeBytes` | `4096` | Same bound as `renderBounds.grantScope` |

### 4.2 Member definition (`BundleTemplateMember`)

Each member in a signed template is strictly typed:

```ts
interface BundleLoophole {
  /** Bounded to <= 512 UTF-16 code units. */
  readonly risk: string
  /** Bounded to <= 512 UTF-16 code units. */
  readonly narrower?: string
}

interface BundleTemplateMember {
  /** Deterministic positional key after canonical sorting ("m0".."m11"). */
  readonly memberKey: string
  /** Gate id matching gateIdPattern; must be registered with hasPolicy !== false. */
  readonly gate: string
  /** Action name in the gate's action table (must match scope.action). */
  readonly action: string
  /**
   * Canonical RFC 8785 object representing the gate's GrantScope WITHOUT
   * `agentId`, `groupId`, or `limit`, validated by the gate's own schema and
   * v1 bundle rules (e.g. no Hetzner `namePrefix`).
   */
  readonly scope: Record<string, unknown>
  /** Default duration and uses requested on activation when caller omits overrides. */
  readonly defaultLimit: { readonly minutes: number; readonly uses: number }
  /** Maximum duration and uses allowed by this signed template (<= cap at sign time). */
  readonly maxLimit: { readonly minutes: number; readonly uses: number }
  /** True when the gate marks this action/scope high-impact (or optional sensitive excluded dropped). */
  readonly highImpact: boolean
  /**
   * Gate's loophole warning (ActionMeta.loophole, or grantLoophole for GitHub
   * workflow.rerun) captured into the signed bytes. Omitted when none applies.
   */
  readonly loophole?: BundleLoophole
}
```

**Canonical member ordering:** Members are sorted ascending by the tuple
`(gate, action, canonicalJson(scope))` before assigning `memberKey = "m0"`,
`"m1"`, etc. Duplicate members (equal `(gate, action, canonicalJson(scope))`)
are rejected with `400 bad_request`.

**Per-member scope validation invariants (pure + gate-module driven):**

1. `gate` exists in `Gates` and has `hasPolicy !== false` (rejects `route`).
2. `scope.action === member.action` and `action` is in `gate.module.rules.actionNames`.
3. Constructing a synthetic full scope `{ ...scope, agentId: "validation", limit: maxLimit }`
   decodes strictly through `gate.pages.grantScopeJson` (with excess property checks).
4. Gate-specific v1 restrictions:
   - every gate: `scope.width` is never `"teardown"`.
   - `cloudflare`: `targets.resource` may be `worker/<prefix>*` at the width
     `anyOperation`, on the actions whose grant may name several Workers but
     `worker.delete`, with `targets.account` set. Beside
     that and the wildcards of the widths `recordPrefix`, `anyInZone`,
     `anyResource` and `modelFamily`, a
     resource that ends in `*` is refused, as is a `*` in `account`, `zoneId`
     or `zone`. `object` and `key` are exact names, `*` included. The policy check
     takes the strictest answer for the Workers the prefix covers, and for the
     targets a `recordPrefix` or `anyInZone` member covers, so a `deny`
     rule for one of them refuses the member (C-cloudflare-worker-prefix-grants,
     C-cloudflare-zone-widths). On `security.write`, `zone.settings_write` and
     `dns.settings_write`, an `anyOperation` member that names `account` and
     `zone` and leaves `resource` out covers what `anyInZone` covers, in
     every zone of that name in the account unless it names `zoneId`, under
     that width's cap and the same policy check, and the vault page says so in
     a "Wide reach" line. On any other action, a member that leaves out a
     resource its requests name covers none of them
     (C-cloudflare-zone-settings-width).
   - `hetzner`: `scope.width` must equal `"server"` (never `"namePrefix"`).
   - `github`: `scope.targets` must include all fixed exclusions required by
     `grantExclusions` (`forced: false` for `git.push`, `fork: false` for
     `pr.merge`/`pr.auto_merge`, `tagRun: false` for `workflow.rerun`).
     `sensitive: false` is required by default for high-impact `git.push`,
     `pr.merge`, and `pr.auto_merge`; omitting it requires explicit
     `--allow-sensitive` and forces `highImpact: true`.
   - `github` ask labels: reject any member widening an ask label beyond `exact`
     (matching `github/grant.ts` invariants).
5. `defaultLimit.minutes <= maxLimit.minutes` and
   `defaultLimit.uses <= maxLimit.uses`, both safe integers `>= 1`.
6. Both `defaultLimit` and `maxLimit` satisfy `fitsCap(limit, currentCap)` where
   `currentCap` is computed by the gate's cap function (`grantCapForWith`,
   accounting for `widthCaps` when the scope carries a width such as GitHub
   `anyWorkflow`).
7. `loophole.risk` and `loophole.narrower` (when present) are each bounded to
   `<= 512` UTF-16 code units, and the serialized canonical `bundle.template`
   change is checked at **propose time** against the `64 KiB` change bound with
   a clear refusal before creating a proposal.

### 4.3 Activation member resolution (`BundleActivationMember`)

When an agent calls `scro bundle request <name>`, the gate constructs the
activation's canonical member list from the signed template:

```ts
interface BundleActivationMember {
  readonly memberKey: string
  readonly gate: string
  readonly action: string
  /** Exact full grant scope (including agentId, optional groupId, and limit), or null when disposition is "already_allowed". */
  readonly scope: Record<string, unknown> | null
  /** Requested bounded limit (<= template maxLimit AND <= current policy grantCap). */
  readonly limit: { readonly minutes: number; readonly uses: number }
  /** "mint" creates a grant row; "already_allowed" skips minting because standing policy already allows this member. */
  readonly disposition: "mint" | "already_allowed"
  /** Recomputed from the gate's current code/policy; must match template. */
  readonly highImpact: boolean
  /** Recomputed from the gate's current code/policy; omitted when none applies. */
  readonly loophole?: BundleLoophole
}
```

If **every** member has `disposition: "already_allowed"`, activation refuses
with `409 already_allowed` (no empty activation or pointless passkey tap).

---

## 5. Canonical signing, tamper resistance, and relay contract

### 5.1 Relay ceremonies

Register in `proxy/internal/admin/relay.go` (`RelayNames`),
`gate/apps/web/src/server/vault/calls.ts`, and `proxy/docs/vault-relay.md` §1:

| Relay names | Ceremony | Hand-off fragment | Required passkey kind |
|---|---|---|---|
| `bundle_template.begin`, `bundle_template.finish` | Sign new or updated bundle template | `#bundle-template=<proposal_id>[&return=<return path>]` | `unlocks` (`verifiedUnlocker`, `403 unlocks_required`) |
| `bundle_activate.begin`, `bundle_activate.finish` | Activate a signed template (1-tap multi-grant) | `#bundle-activate=<activation_id>[&return=<return path>]` | `unlocks` or `approves only` (`verifiedSigner`) — open Q2 in §11 |
| `bundle_remove.begin`, `bundle_remove.finish` | Remove a template an agent asked to remove (§9.4) | `#bundle-remove=<removal_id>[&return=<return path>]` | `unlocks` or `approves only` (`verifiedSigner`): it only narrows |

Relay transport rules match `proxy/docs/vault-relay.md` §1:
- `POST /v1/relay/{name}` forwards to `{SCRO_PROXY_GATE_URL}/v1/vault/{name}`
  with the seam secret and `X-Scro-Vault-Origin`.
- Read cookie required on each `.begin` call; read cookie (or
  `X-Scro-Device-Proof` in enforced mode) on each `.finish` call. No
  bundle ceremony receives the `allowPrivatePeer` cookie exemption.
- `MaxRelayBodyBytes = 64 KiB`, `RelayDeadline = 40 s`.
- Pending ceremony TTL: `30 min` for `bundle_template` (matching
  `policyCeremonyTtlMillis`), `5 min` for `bundle_activate` and
  `bundle_remove` (matching `ceremonyTtlMillis`). Single-use: every `.finish` consumes the ceremony.
- Strict JSON objects with exact keys; unknown/missing keys return `400`.
- Each `.finish` handler commits through `linearizeRelayFinish` with
  `targetScope`:
  - `bundle_template:<name>`
  - `bundle_activate:<activation_id>`
  - `bundle_remove:<removal_id>`

### 5.2 Canonical signed payloads

Both payloads are RFC 8785 canonical JSON, integers only, depth `<= 32`,
strings `<= 65_536` UTF-16 code units, UTF-8 size `<= 64 KiB`, with a 16-byte
base64url `nonce`. Challenge digest is `SHA-256(utf8(signed.change))` (matching
`policy.version`, `branch.unfreeze`, `audit.export`).

#### `bundle.template`

```json
{
  "allowedAgents": ["buildbox"],
  "baseVersion": null,
  "description": "Deploy site Worker and update routes",
  "highImpact": false,
  "kind": "bundle.template",
  "members": [
    {
      "action": "worker.deploy",
      "defaultLimit": { "minutes": 15, "uses": 5 },
      "gate": "cloudflare",
      "highImpact": false,
      "loophole": {
        "narrower": "Scope the rule to one Worker by name, or to deploys whose code can read no secret: when secretBindings is false.",
        "risk": "The code can read every secret binding and every bound store, and its answers leave Cloudflare without scro."
      },
      "maxLimit": { "minutes": 15, "uses": 5 },
      "memberKey": "m0",
      "scope": {
        "action": "worker.deploy",
        "targets": { "account": "acct_123", "resource": "site" },
        "width": "anyOperation"
      }
    }
  ],
  "name": "publish-site",
  "nonce": "AAAAAAAAAAAAAAAAAAAAAA",
  "proposalId": "bdp_AAAAAAAAAAAAAAAAAAAAAA",
  "version": 1
}
```

Notes:
- When replacing an existing template, `baseVersion` is the current template's
  signed `version` (safe integer `>= 1`), and `version` is `baseVersion + 1`.
  For a new template, `baseVersion` is `null` and `version` is `1`.
- `highImpact` is `true` iff any member has `highImpact: true`.
- `bundle_template.finish` recomputes `templateDigest = sha256Hex(changeJson)`
  and stores it on `grant_bundle_templates`.
- When replacing an existing template (`baseVersion !== null`), the render
  model's `base` carries `{ version, change, assertion }` (exact shape of
  `PolicyBase` in `render-model.ts`). The vault page verifies `base.assertion`
  against `SHA-256(base.change)` via `POST /v1/verify-assertion` on the proxy
  process before marking the prior template verified.

#### `bundle.activate`

```json
{
  "activationId": "bda_AAAAAAAAAAAAAAAAAAAAAA",
  "agentId": "buildbox",
  "description": "Deploy site Worker and update routes",
  "groupId": null,
  "highImpact": false,
  "kind": "bundle.activate",
  "members": [
    {
      "action": "worker.deploy",
      "disposition": "mint",
      "gate": "cloudflare",
      "highImpact": false,
      "limit": { "minutes": 15, "uses": 5 },
      "loophole": {
        "narrower": "Scope the rule to one Worker by name, or to deploys whose code can read no secret: when secretBindings is false.",
        "risk": "The code can read every secret binding and every bound store, and its answers leave Cloudflare without scro."
      },
      "memberKey": "m0",
      "scope": {
        "action": "worker.deploy",
        "agentId": "buildbox",
        "limit": { "minutes": 15, "uses": 5 },
        "targets": { "account": "acct_123", "resource": "site" },
        "width": "anyOperation"
      }
    }
  ],
  "nonce": "BBBBBBBBBBBBBBBBBBBBBB",
  "templateDigest": "<64 lowercase hex SHA-256 of signed bundle.template change>",
  "templateName": "publish-site",
  "templateVersion": 1,
  "version": 1
}
```

Notes:
- `groupId` is `null` for a machine-wide activation, or `groupOf(instance_id)`
  when the requesting caller has a verified `instance_id` and chose group scope.
  When non-null, every minted member's `scope.groupId` equals `groupId`.
- `templateDigest` cryptographically binds the activation to the exact signed
  template bytes the person approved earlier.
- Inside `bundle_activate.finish`, the gate reads a coherent
  `(version, policy, policySha256)` snapshot for **every** distinct gate in the
  bundle inside one SQLite transaction (`validatePrepareInTx` in
  `linearizeRelayFinish`), re-verifies every policy floor, confirms
  `templateDigest` and `templateVersion` still match the live template, verifies
  `policySha256` per gate did not change since `begin` (or pre-commit check),
  verifies the WebAuthn assertion over `SHA-256(signed.change)`, and atomically:
  1. Inserts one `grants` row per `"mint"` member with
     `approval_id = NULL`, `bundle_activation_id = activationId`,
     `group_id = groupId`, `expires_at = decidedAt + limit.minutes * 60_000`.
  2. Ends any overlapping/contained existing grants or unused approved approvals
     of the same agent (`reason: "replaced"`, `in-force-now` §4.2, C243).
  3. Settles any waiting pending approvals covered by the newly minted grants
     (`settleWaiting`, `approval.settle` audit rows) and wakes held calls after
     commit.
  4. Marks `grant_bundle_activations.status = 'active'` with the assertion,
     `signed_by`, `signer_key`, `nonce`, and `decided_at`.
  5. Writes `bundle.activate` and per-member `grant.create` audit rows.

### 5.3 Tamper resistance against compromised agent or gate

- **Name squatting / silent scope injection:** An agent cannot add an extra
  action (such as `secret.write`) under an existing familiar bundle name.
  Creating a proposal with an existing name requires `baseVersion` matching the
  current signed template version; signing requires an `unlocks` passkey tap
  that displays the verified-base member diff (`Added`, `Removed`, `Changed`)
  and every member's signed fields.
- **Hidden loophole / high-impact downgrade:** Both `loophole` and `highImpact`
  are inside the canonical signed bytes of BOTH ceremonies, and
  `bundle_activate.begin`/`.finish` recompute them from the live `GateModule`
  and reject any mismatch with `409 template_stale` (forcing template re-sign).
- **Cross-template replay:** `templateDigest` and `proposalId`/`activationId`
  are bound inside the signed payload, and `handoffMismatch` in
  `proxy/internal/admin/assets/render-model.js` checks that the signed change
  names the exact object from the URL fragment.
- **Concurrent policy tightening:** `validatePrepareInTx` inside
  `linearizeRelayFinish` re-reads each involved gate's policy row and re-runs
  every floor check atomically before commit; any drift aborts the entire
  activation with `409 policy_changed` or `409 policy_floor_failed`.
- **Cross-gate confusion:** Every member carries its explicit `gate` id and is
  decoded and evaluated only against that gate's `ServedGate`.
- **Signed-bytes authority:** Activation members are read strictly from the
  stored signed template bytes, never re-derived from agent input.
- **No auto-skip (`skip_approval_done`):** Neither `bundle.template` nor
  `bundle.activate` honors `skip_approval_done` / `auto_return`; both keep
  their confirmation screen after tapping.
- **Replacement isolation:** Ending overlapping grants or unused approved
  approvals on activation scopes strictly to the same `(agentId, groupId)`.
- **`already_allowed` parity:** Determined using the exact same
  `evaluateActionWorkWith` semantics as match time.
- **No `allowPrivatePeer` exemption:** Neither `bundle_template.*` nor
  `bundle_activate.*` joins the relay `allowPrivatePeer` exemption list.

---

## 6. Policy floor enforcement matrix

Every floor is enforced at all applicable lifecycle stages:

| Floor | Propose (`POST /v1/agent/bundles/proposals`) | Template sign (`begin` / `finish`) | Activate (`begin` / `finish`) | Match time (`flow.ts`) |
|---|---|---|---|---|
| `locked actions` | **Reject** (`400`/`409`) | **Reject** (`409 policy_floor_failed`) | **Reject** (`409 policy_floor_failed`) | `evaluateActionWorkWith` → `deny` |
| `grantCap = "none"` | Log-scan `allow`: **skip + report**; explicit spec or `ask`/`deny`: **reject** naming `(gate, action)` | **Reject** (`409 policy_floor_failed`) | **Reject** (`409 policy_floor_failed`) | `fitsCap` → `false` |
| `grantCap` limit exceeded | **Reject** naming `(gate, action, cap)` | **Reject** (`409 policy_floor_failed`) | **Reject** (`409 policy_floor_failed`, no silent clamp) | `fitsCap` → `false` |
| `high-impact` action / scope | Mark `highImpact: true`, warn caller | Render red + require checkbox + `confirm_high_impact: true` (`409 high_impact_unconfirmed`) | Render red + require checkbox + `confirm_high_impact: true` (`409 high_impact_unconfirmed`) | Normal grant/policy check |
| `standing deny` (1 h `denied_until`) | Warn caller (does not clear deny) | **Reject** (`409 standing_deny`, per C273) | **Reject** (`409 standing_deny`, person must tap `Ask me again` first) | `findDenied` checked before `spendGrants` |
| Standing policy `deny` rule | **Reject** naming `(gate, action, reason)` | **Reject** (`409 policy_floor_failed`) | **Reject** (`409 policy_floor_failed`) | `evaluateWith` → `deny` before grants |
| Standing policy `allow` rule | Log-scan: **skip + report**; explicit spec: allow with notice if `grantCap !== "none"` | Permitted (annotated) | Mark `disposition: "already_allowed"`, do not mint redundant grant; refuse `409 already_allowed` if all members are already allowed | `evaluateWith` → `allow` |
| `exclusions` (`forced`, `sensitive`, `fork`, `tagRun`) | Fixed always set `false`; `sensitive: false` unless `--allow-sensitive` (sets `highImpact: true`) | Schema + `grantExclusions` check | Schema + `grantExclusions` check | `grantCovers`: unknown fact ≠ `false` → keeps asking |

### Example: `grantCap = "none"` action vs Cloudflare `assets.upload`

Cloudflare `assets.upload` carries a timed cap of `15 min, 5 uses`
(`C-cloudflare-assets-upload-grant-cap`), matching `worker.settings_write`,
`worker.route_write`, and `pages.deploy` (and `worker.deploy`'s 15-minute
duration cap), so a Worker
or Pages deploy bundle can include `assets.upload` (scoped to `account` and
`resource` `worker/<name>`, `worker/<namespace>/<name>`, or `project/<name>`)
when a policy tightens it to `ask`.

For an action that still has `defaultMode: "allow"` and `grantCap: "none"`
(such as GitHub `account.activity`):
- If a user runs `scro bundle propose <name> --from-logs` over a history
  containing that action in `allow` mode:
  - It is **not** added to `members`.
  - The CLI reports it explicitly in `skipped` and prints on stderr:
    `skipped: <gate> <action> — grantCap is none (currently allowed by policy; no grant needed)`.
- If the person had tightened it to `ask` or `deny`, `collectMembersFromLogs`
  emits `<gate> <action> cannot be bundled: grantCap is none` in
  `violations[].message`, and `propose` fails closed with exit code `3`
  (prefixing stderr lines with `refused: <gate> <action> — `). If the caller
  explicitly passed `--member` for it, `validateTemplateMember` rejects it with
  `<gate> <action> cannot be bundled: grantCap is none.`, printed on stderr
  with the `refused: ` prefix.

### Note on GitHub `~DEFAULT_BRANCH` rules (`evaluateScopeMode`)

When `evaluateScopeMode` evaluates a GitHub grant scope without a resolved
`defaultBranch` and encounters `Indeterminate` on `defaultBranch` (such as
`pr.retarget` against `when: { base: "~DEFAULT_BRANCH" }`), it evaluates both
possibilities (target matches `defaultBranch` and target does not) without
external I/O and returns `strictestMode`. This keeps `ask` rules as `ask`
instead of collapsing them to `deny`, while real `~DEFAULT_BRANCH: deny` rules
and missing non-`defaultBranch` targets (such as `wholeRepo: true` without
`base`) stay `deny`.

### Note on policy changes after activation (`policy-ends.ts`)

When a policy version changes on gate `G`:
- `policyEnds(gate, { policy, now })` inspects **every** live grant on gate `G`.
- For single-approval grants (`approval_id IS NOT NULL`), behavior is unchanged.
- For bundle-minted grants (`bundle_activation_id IS NOT NULL`), `policyEnds`
  constructs a synthetic evaluation check from the grant's stored signed
  `scope` (evaluating `evaluateWith` and `fitsCap(scope.limit, grantCapForWith(...))`):
  - If the new policy evaluates the member scope to `allow`: ends the grant with
    reason `"policy"`.
  - If the new policy evaluates the member scope to `deny` or lowers `grantCap`
    below `scope.limit`: ends the grant with reason `"forbidden"`.
  - Otherwise: the grant stays live.
- The `policy.begin` vault page ceremony lists affected bundle-minted grants
  under `"Ends, because …"` naming the bundle name and member action.

---

## 7. Exact vault-page ceremony render model

`bundle.template` and `bundle.activate` (and `bundle.remove`, §9.4) extend `RenderModel` (`v: 1`) in
`gate/packages/core/src/render-model.ts` and
`proxy/internal/admin/assets/render-model.js`:

- `ceremony`: `"bundle.template"` | `"bundle.activate"` | `"bundle.remove"`
- `gate`: `null` (cross-gate, owned by core)
- `signed`: `{ change: <RFC 8785 string <= 64 KiB>, nonce: <16-byte base64url> }`
- `view`: `1..16` sections, `1..1024` items total, **every member rendered in full**:
  - **Section 0 (`"Bundle template"` or `"Activate bundle"`):**
    - `/kind` (`code`), `/name` or `/templateName` (`plain`),
      `/version` or `/templateVersion` (`plain`),
      `/baseVersion` (template) or `/templateDigest` (activate, `code`),
      `/proposalId` or `/activationId` (`code`),
      `/allowedAgents` (`document`, template) or `/agentId` (`code`, activate),
      `/groupId` (`code`, activate when non-null),
      `/description` (`plain`),
      `/highImpact` (`plain`).
  - **Sections 1..N (one section per member, `N <= 12`, total `<= 13 <= 16`):**
    - Title: `Member <i>: <gate> <action>` (bounded to `80` chars via `boundText`).
    - Items (JSON Pointers into `/members/<i>/...`, **never** truncated):
      - `gate` (`code`), `action` (`code`), `scope` (`document` — shows exact targets, width, operationId, and exclusions directly from the signed bytes)
      - Template: `defaultLimit` (`document`), `maxLimit` (`document`)
      - Activate: `disposition` (`plain`), `limit` (`document`)
      - `highImpact` (`plain`)
      - When present: `loophole/risk` (`plain`) and `loophole/narrower` (`plain`) — rendered in a highlighted warning/danger callout directly inside the member card!
- `context`: `0..32` unsigned context lines (`"From the gate, not signed"`),
  carrying:
  - For `bundle.activate`: `"Replaces: …"` lines for overlapping grants/unused
    approvals, `"Also lets through, waiting now: …"` for pending approvals that
    will settle, and untrusted `displayHint` if present.
  - For `bundle.template`: member diff summary lines when replacing a verified
    base (the page also computes the exact canonical member diff itself when
    `base.assertion` verifies!).
- Extra top-level fields:
  - `bundle.template`: `base: PolicyBase | null` (verified via
    `POST /v1/verify-assertion` when non-null), `summary: { loosens, high_impact, added_count, removed_count, changed_count }`
  - `bundle.activate`: `high_impact: boolean`
- **Coverage invariant:** Any leaf in `signed.change` not covered by `view`
  renders under `"Also signed"` by the existing vault-page renderer.
- **No truncation:** Every member's action, targets, limits, exclusions,
  high-impact flag, and loophole warning renders expanded on first view; no
  `"show N more"` fold hides a member or warning.
- **Design-system layout (390 px):** Member rows are hairline-separated inside
  `.signed-box` (no nested bordered boxes; `overflow-wrap: anywhere` on targets
  and IDs). High-impact notices use soft-tinted inline callouts
  (`var(--danger-soft)` / `var(--danger-fg)`, no heavy colored card edge). The
  passkey key icon appears only on `#ceremony-approve`. Checkboxes keep
  `min-height: max(44px, var(--control))` with zero horizontal overflow at
  `390px`.
- **Loophole warning rendering:**
  - `bundle.template`: renders full inline `loophole.risk` + `loophole.narrower`.
  - `bundle.activate`: keeps full `loophole` inside canonical signed bytes and
    `Everything the passkey signs ▾`, and renders a concise 1-line `⚠ <risk>`
    inline on affected member rows (omitting `narrower` inline during 1-tap
    activation).
- **Button label & `already_allowed`:** `bundle.activate` counts only `"mint"`
  members with exact singular/plural (`Activate 1 grant with passkey` vs
  `Activate N grants with passkey`). `"already_allowed"` rows display quietly
  as `already allowed by policy · no grant minted`.
- **Confirmation gates:**
  - `bundle.template`:
    - `confirm_loosening` required when `base === null`, `base.assertion` is
      null or fails verification, or `summary.loosens` is true (any member added,
      any limit raised, any agent added).
    - `confirm_high_impact` required when `/highImpact === true`.
  - `bundle.activate`:
    - `confirm_high_impact` required when `/highImpact === true`.
    - Both flags are checked **server-side** on `.finish` (`409 loosening_unconfirmed`,
      `409 high_impact_unconfirmed`).

### Relay request/response shapes

- **`bundle_template.begin`** `{"proposal_id": "bdp_…"}` →
  `200 {"ceremony_id": "…", "model": <BundleTemplateModel>}`
- **`bundle_template.finish`** `{"ceremony_id": "…", "confirm_loosening": bool, "confirm_high_impact": bool, "assertion": {…}}` →
  `200 {"ok": true, "name": "…", "version": <int>, "template_digest": "<hex64>"}`
- **`bundle_activate.begin`** `{"activation_id": "bda_…"}` →
  `200 {"ceremony_id": "…", "model": <BundleActivateModel>}`
- **`bundle_activate.finish`** `{"ceremony_id": "…", "confirm_high_impact": bool, "assertion": {…}}` →
  `200 {"ok": true, "activation_id": "…", "grant_ids": ["gr_…", …], "already_allowed_count": <int>}`
- **`bundle_remove.begin`** `{"removal_id": "bdr_…"}` →
  `200 {"ceremony_id": "…", "model": <BundleRemoveModel>}`
- **`bundle_remove.finish`** `{"ceremony_id": "…", "assertion": {…}}` →
  `200 {"ok": true, "name": "…", "version": <int>, "ended": <int>}`

### Relay error codes

Reuse existing `proxy/docs/vault-relay.md` §1 errors (`400 bad_request`,
`401 unauthorized`, `401 read_tap_needed`, `403 assertion_refused`,
`403 unlocks_required`, `404 not_found`, `409 not_pending`,
`409 standing_deny`, `409 loosening_unconfirmed`, `410 ceremony_gone`,
`503 passkeys_unavailable`, `500 internal`), plus:

| Status | `error` | When |
|---|---|---|
| `409` | `stale_bundle` | Template `baseVersion` no longer matches current live template version |
| `409` | `template_stale` | Live template digest/version or computed `loophole`/`highImpact` changed since propose/begin |
| `409` | `policy_floor_failed` | Any member violates `locked`, `grantCap = "none"`, cap limit, standing `deny`, exclusion rule, or v1 gate restriction |
| `409` | `policy_floor_failed` (`unbound_scope`) | An AWS member's scope cannot be bound to one key pair: the machine holds no mapped credential in the scope's account, or more than one, or the credential read failed (C-aws-initial-map-proposal). |
| `409` | `policy_changed` | One of the bundle's gate policies changed between pre-check and atomic commit |
| `409` | `high_impact_unconfirmed` | `highImpact` is `true` and `confirm_high_impact` is `false` |
| `409` | `already_allowed` | Every member is already allowed by standing policy; nothing to mint |

### Vault-page wireframes (390 px phone width)

`bundle.template` (`#bundle-template=bdp_…`):

```
┌──────────────────────────────────────┐
│ Sign bundle template: publish-site   │
│ New template (v1) · for buildbox     │
│ 3 members · cloudflare, github       │
│                                      │
│ 1. cloudflare · worker.deploy        │
│    account: acct_123 · worker: site  │
│    any operation · 15 min · 5 uses   │
│    ⚠ Code can read every secret      │
│      binding outside scro.           │
│                                      │
│ 2. cloudflare · worker.settings_write│
│    account: acct_123 · worker: site  │
│    any operation · 15 min · 5 uses   │
│    ⚠ Changing settings can expose    │
│      secret bindings or logs.        │
│                                      │
│ 3. github · tag.push                 │
│    repo: acme/site · forced: false   │
│    15 min · 5 uses                   │
│    ■ Only you can make this change   │
│                                      │
│ [ ] I confirm high-impact member (1) │
│ [ ] I reviewed this new template     │
│                                      │
│ [  Sign template with passkey  ]     │
│ Everything the passkey signs ▾       │
└──────────────────────────────────────┘
```

`bundle.activate` (`#bundle-activate=bda_…`):

```
┌──────────────────────────────────────┐
│ Activate bundle: publish-site (v1)   │
│ buildbox · until 18:40               │
│ 3 members · cloudflare, github       │
│                                      │
│ 1. cloudflare · worker.deploy        │
│    account: acct_123 · worker: site  │
│    mint · 15 min · 5 uses            │
│    ⚠ Code can read every secret      │
│      binding outside scro.           │
│                                      │
│ 2. cloudflare · worker.settings_write│
│    account: acct_123 · worker: site  │
│    mint · 15 min · 5 uses            │
│    ⚠ Changing settings can expose    │
│      secret bindings or logs.        │
│                                      │
│ 3. github · tag.push                 │
│    repo: acme/site · forced: false   │
│    mint · 15 min · 5 uses            │
│    ■ Only you can make this change   │
│                                      │
│ From the gate, not signed ▾          │
│ [ ] I confirm high-impact member (1) │
│                                      │
│ [ Activate 3 grants with passkey ]   │
│ Everything the passkey signs ▾       │
└──────────────────────────────────────┘
```

---

## 8. Storage schema and migration plan

One new migration: `gate/apps/web/src/server/db/migrations/0052_grant_bundles.ts`. Removal requests
have a table of their own, added by `0060_grant_bundle_removals.ts` (§9.4).

### 8.1 New additive `STRICT` tables

1. **`grant_bundle_templates`** (one row per template version; latest unremoved
   row per `name` is live):
   - `name TEXT NOT NULL`
   - `version INTEGER NOT NULL CHECK (version >= 1)`
   - `PRIMARY KEY (name, version)`
   - `base_version INTEGER`
   - `template_digest TEXT NOT NULL` (SHA-256 hex of `change`)
   - `description TEXT`
   - `allowed_agents TEXT NOT NULL` (canonical JSON array of lowercase agent ids)
   - `members TEXT NOT NULL` (canonical JSON array of `BundleTemplateMember`)
   - `high_impact INTEGER NOT NULL CHECK (high_impact IN (0, 1))`
   - `status TEXT NOT NULL CHECK (status IN ('active', 'superseded', 'removed'))`
   - `change TEXT NOT NULL` (exact canonical signed JSON)
   - `signed_by TEXT NOT NULL`, `signer_key TEXT NOT NULL`, `nonce TEXT NOT NULL`, `signature TEXT NOT NULL`
   - `created_at INTEGER NOT NULL`, `removed_at INTEGER`, `removed_by TEXT`
   - Partial unique index: `CREATE UNIQUE INDEX grant_bundle_templates_active_name ON grant_bundle_templates (name) WHERE status = 'active'`

2. **`grant_bundle_proposals`** (pending/decided template proposals):
   - `id TEXT PRIMARY KEY` (`bdp_…`)
   - `name TEXT NOT NULL`
   - `base_version INTEGER`
   - `agent_id TEXT NOT NULL`, `instance_id TEXT`, `display_hint TEXT`
   - `description TEXT`
   - `allowed_agents TEXT NOT NULL`
   - `members TEXT NOT NULL`
   - `high_impact INTEGER NOT NULL CHECK (high_impact IN (0, 1))`
   - `status TEXT NOT NULL CHECK (status IN ('pending', 'signed', 'rejected', 'expired', 'withdrawn'))`
   - `created_at INTEGER NOT NULL`, `deadline INTEGER NOT NULL`, `decided_at INTEGER`
   - `result_version INTEGER`, `result_digest TEXT`
   - Index: `(agent_id, status)`, `(name, status)`

3. **`grant_bundle_activations`** (pending/active/ended activations):
   - `id TEXT PRIMARY KEY` (`bda_…`)
   - `template_name TEXT NOT NULL`, `template_version INTEGER NOT NULL`, `template_digest TEXT NOT NULL`
   - `agent_id TEXT NOT NULL`, `instance_id TEXT`, `group_id TEXT`, `display_hint TEXT`
   - `members TEXT NOT NULL` (canonical JSON array of `BundleActivationMember`)
   - `high_impact INTEGER NOT NULL CHECK (high_impact IN (0, 1))`
   - `status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'denied', 'expired', 'withdrawn', 'ended'))`
   - `created_at INTEGER NOT NULL`, `deadline INTEGER NOT NULL`, `decided_at INTEGER`
   - `ended_at INTEGER`, `end_reason TEXT`
   - `signed_by TEXT`, `signer_key TEXT`, `nonce TEXT`, `signature TEXT`
   - `FOREIGN KEY (template_name, template_version) REFERENCES grant_bundle_templates (name, version)`
   - Indexes: `(agent_id, status)`, `(status, created_at)`

### 8.2 `grants` table rebuild (single source of truth)

Because `grants.approval_id` is currently `TEXT NOT NULL REFERENCES approvals (id)`
and `hetzner_grant_servers.grant_id` references `grants (id)` with
`PRAGMA foreign_keys = ON` (`gate/apps/web/src/server/db/sqlite.ts`),
`0052_grant_bundles.ts` must:

1. `PRAGMA foreign_keys` is a no-op inside an active SQLite transaction, so
   migration `0052_grant_bundles.ts` runs `PRAGMA foreign_keys = OFF` **before**
   starting the rebuild transaction (`BEGIN IMMEDIATE`), rebuilds `grants`,
   runs `PRAGMA foreign_key_check` (failing if any row is returned), commits,
   and restores `PRAGMA foreign_keys = ON`.
   (Note: `hetzner_grant_servers.grant_id` references `grants (id)`.)
2. Create `grants_next` with:
   - `approval_id TEXT REFERENCES approvals (id)` (nullable)
   - `bundle_activation_id TEXT REFERENCES grant_bundle_activations (id)` (nullable)
   - `CHECK ((approval_id IS NOT NULL) <> (bundle_activation_id IS NOT NULL))`
   - All existing columns unchanged (`id`, `agent_id`, `scope`, `created_at`,
     `expires_at`, `uses`, `used`, `revoked_at`, `gate`, `revoke_reason`,
     `group_id`).
3. Copy all existing rows (`bundle_activation_id = NULL`).
4. Drop `grants`, rename `grants_next` → `grants`.
5. Recreate `grants_agent_expiry`, `grants_agent_group_expiry`,
   `grants_gate_ended`, plus new `grants_bundle_activation` index on
   `(bundle_activation_id) WHERE bundle_activation_id IS NOT NULL`.
6. Run `PRAGMA foreign_key_check` and fail the migration if any violation exists;
   re-enable `PRAGMA foreign_keys = ON`.

### 8.3 `EndReason` extension

Add `"agent"` (agent self-revoked its own active bundle via `scro bundle revoke`)
to `EndReason` in `gate/apps/web/src/lib/now-api.ts` (and History wording:
`"Ended by agent"`). Person clicking **End** on Now uses existing `"person"`.

### 8.4 Block, start-over, and upgrade behavior

- **Machine block (`agent_blocks`):** `revokeAgent` already revokes every live
  grant of that machine (`reason: "block"`). Also mark any `active`
  `grant_bundle_activations` of that machine `ended` (`end_reason: "block"`)
  and deny any `pending` proposals/activations of that machine.
- **Session-group block (`fw:<tok>:g_<group>/*`):** `revokeGroup` revokes all
  live member grants with that `group_id` (`reason: "instance-block"`). Mark
  matching `active` activations `ended` (`end_reason: "instance-block"`).
- **Start-over (`endForStartOverInTx`):** Revoke all live grants, mark all
  `grant_bundle_templates` removed (`removed_by = 'start-over'`), and expire
  pending proposals/activations so nothing signed by lost passkeys survives.
- **Planned upgrade:** Existing `0043_end_stored_authority.ts` pattern applies
  only when semantics change; `0052` is purely additive for existing grants.

---

## 9. Now page UI states, saved templates, and revocation semantics

Follows `docs/design/in-force-now.md` and `AGENTS.md` ("Text on screen",
"Moving between views"): fewest words, no intro paragraphs, in-place refresh,
optimistic update on **End**.

### 9.1 `Now → Waiting`

These `WaitingItem` kinds, and `bundle_remove` (§9.4), are in `gate/apps/web/src/lib/waiting-api.ts`:
- `bundle_template` (`waitingId.bundleTemplate(proposalId)`):
  - Standard two-line `QueueItem` hierarchy: title
    `Sign bundle template: publish-site`; meta line
    `buildbox · 3 members · cloudflare, github · asked <ago>`. `Review ›`
    opens `#bundle-template=<proposalId>&return=/approvals` (no key icon on the
    hand-off button).
  - Notified under existing `proposal` notice kind (reuses mute settings).
- `bundle_activate` (`waitingId.bundleActivate(activationId)`):
  - Standard two-line `QueueItem` hierarchy: title
    `Activate bundle: publish-site`; meta line
    `buildbox · 3 members · cloudflare, github · asked <ago>` (plus boxed
    untrusted `displayHint` if present). `Review ›` opens
    `#bundle-activate=<activationId>&return=/approvals` (no key icon on the
    hand-off button).
  - Notified under existing `approval` notice kind (reuses mute settings).

### 9.2 `Now → Allowed`

Extend `NowReply` in `gate/apps/web/src/lib/now-api.ts` so `allowed` holds a
union `NowYes | NowBundle`:
- Bundle-minted member grants are **grouped** into their `NowBundle` card and
  are **not** emitted as standalone duplicate `NowYes` rows (preserving
  `in-force-now` R1/R2).
- `NowBundle` carries: `kind: "bundle"`, `activationId`, `templateName`,
  `templateVersion`, `agentId`, optional `groupId`, `until` (max live member
  expiry), `members` (each with `gate`, `action`, `reach`, `until`, `used`,
  `uses`, `status: "active" | "ended" | "already_allowed"`, `endedReason?`,
  `onHold`).
- While at least one member grant is live, the bundle card appears on
  `Now → Allowed`. When all member grants end, it disappears from Now and
  shows under `History → Ended`.
- **One-click `End`** calls `POST /api/bundles/revoke` `{ activationId }`
  (session-only, no passkey, no confirm, no undo — matches R4 and Q11):
  - Atomically revokes **all remaining live member grants** of `activationId`
    with `revoke_reason = "person"` and sets
    `grant_bundle_activations.status = 'ended', end_reason = 'person'`.
  - Audit rows: `bundle.revoke` + per-member `grant.revoke`.
- A `NowBundle` card aligns with `endFlow` in
  `gate/apps/web/src/ui-flows/end.ts` (`Idle` → `Ending` → `Ended` | `Failed`,
  `data-flow="bundle-end"`). Primary line stays compact:
  `<agent> · <name>`, frameless `bundle` badge, `N active · until HH:MM`,
  `onHold` badge if any member is held, `[ End ]` (`>= 44px`), dropping
  `(bundle v1)` jargon from the primary title; full per-member breakdown sits
  inside `Details ▾`.

Phone-width (`390px`) wireframe for `Now → Allowed`:

```
┌──────────────────────────────────────┐
│ buildbox · publish-site (bundle v1)  │
│ · Deploy Worker site (0/5) · 18:15   │
│ · Worker settings site (0/5) · 18:15 │
│ · Push tags acme/site (1/5) · 18:15  │
│ until 18:15                  [ End ] │
│ Details ▾                            │
└──────────────────────────────────────┘
```

### 9.3 Saved templates list (read-only, no builder)

A minimal read-only `/bundles` page linked from the menu (`Nav.tsx`):
- Lists active signed templates: name, version, allowed agents, gates, member
  summary, signed-at time, passkey name, and **Remove** button.
- Clicking **Remove** shows an inline confirmation row (`Remove template?` or
  `Remove template and end N active bundle(s)?` with `[Remove]` `[Cancel]`).
  Confirming calls `POST /api/bundles/templates/remove` `{ name, version }`
  (session-only, no passkey since removing narrows access). Marks that
  `(name, version)` template `removed` and ends active bundle activations
  minted from that `(name, version)` (`reason: "person"`). Older versions'
  activations remain unaffected.
- Zero creation, editing, or builder controls on this page.

### 9.4 Requests to remove a template

An agent that finished with a one-off template asks the person to remove it
(C-removal-requests). `grant_bundle_removals` (migration `0060`) holds each
request: `bdr_…`, the exact template version and digest, the asking agent and
instance, a reason of 1 to 200 characters on one line, and a status:

- `pending` → `removed`, `rejected`, `withdrawn` or `expired`. A request waits
  24 h.
- A machine asks only about a template it may use, and has at most 5 requests
  waiting. The same ask again within its 24 h returns the request, waiting,
  rejected or done, so an agent that stopped waiting reads the answer. Another
  reason withdraws the waiting request and opens a new one.
- A new version of the template, its removal from `/bundles`, a start-over and
  a block of the machine each end the requests they cover.

`Now → Waiting` shows it as `bundle_remove`: `Asks to remove bundle template:
publish-site`, how many active bundles it ends, and **Review**, which opens
`#bundle-remove=<removal_id>&return=/approvals`. Details holds the reason,
marked untrusted. **Keep template**, always in view under the row's text, calls
`POST /api/bundles/removals/reject` `{ removalId }` (session-only: it changes
nothing). A request sends no push notice.

The vault page shows the template's name, version, reason, the machines that
lose it and the active bundles it ends. The passkey signs `bundle.remove`
(`removalId`, `templateName`, `templateVersion`, `templateDigest`, `agentId`,
`reason`, `nonce`). The commit removes that version exactly as **Remove** on
`/bundles` does, or refuses with `409 template_stale` when the version changed.

---

## 10. CLI surface and agent API

### 10.1 Agent API endpoints (`gate/apps/web/src/server/agent/api.ts`)

All endpoints sit under `/v1/agent/bundles` and require verified agent
signatures (`AgentSignatures.verify`) and rate limits (`AgentRateLimits`):

| Method & Path | Purpose | Isolation |
|---|---|---|
| `POST /v1/agent/bundles/proposals` | Create a template proposal (`name`, `baseVersion?`, `members`, `description?`, `allowedAgents?`, `allowSensitive?`) | Bound to `(agent_id, instance_id)`; rejects invalid/floor-violating members |
| `GET /v1/agent/bundles/proposals/{id}[?wait=N]` | Read/wait on one proposal | Exact `(agent_id, instance_id)` match; else `404` |
| `POST /v1/agent/bundles/proposals/{id}/withdraw` | Withdraw a pending proposal | Exact `(agent_id, instance_id)` match; else `404` |
| `GET /v1/agent/bundles` | List templates allowed for calling agent, pending proposals/activations, active activations, and removal requests | Filtered to `allowedAgents` / exact `(agent_id, instance_id)` |
| `GET /v1/agent/bundles/{nameOrId}` | Show template by name, proposal by `bdp_…`, or activation by `bda_…` | Same isolation |
| `POST /v1/agent/bundles/{name}/requests` | Request 1-tap activation (`audience?`, `minutes?`, `uses?`, `memberLimits?`) | Caller must be in `allowedAgents`; runs full floor re-validation |
| `GET /v1/agent/bundles/activations/{id}[?wait=N]` | Read/wait on one activation | Exact `(agent_id, instance_id)` match; else `404` |
| `POST /v1/agent/bundles/activations/{id}/withdraw` | Withdraw a pending activation | Exact `(agent_id, instance_id)` match; else `404` |
| `POST /v1/agent/bundles/{name}/removals` | Ask the person to remove the template (`reason`, `displayHint?`); `201`, or `200` with the request the same ask opened before | Caller must be in `allowedAgents`; else `404` |
| `GET /v1/agent/bundles/removals/{id}` | Read one removal request | Exact `(agent_id, instance_id)` match; else `404` |
| `POST /v1/agent/bundles/removals/{id}/withdraw` | Withdraw a pending removal request | Exact `(agent_id, instance_id)` match; else `404` |
| `POST /v1/agent/bundles/activations/{id}/revoke` | Self-revoke an active bundle activation (all remaining live member grants, `reason: "agent"`) | Exact `(agent_id, instance_id)` match; else `404` |

### 10.2 CLI commands (`scro bundle …`)

Follows `gate/apps/cli/src/cli.ts` conventions (`escapeTerminal`, `--json`,
`waitExitCodes`, `waitTimeoutFlag`):

| Command | Key flags | Behavior |
|---|---|---|
| `scro bundle propose <name>` | `--from-logs`, `--audit-file <path>`, `--since <dur\|ISO\|ms>`, `--until <dur\|ISO\|ms>`, `--gate <id>`, `--member <spec>...`, `--file <path>`, `--minutes <n>`, `--uses <n>`, `--allow-sensitive`, `--replace`, `--description <text>`, `--wait`, `--timeout <dur>`, `--json` | Inspects calling agent's own approvals (`GET /v1/agent/approvals`) and/or `--audit-file` (JSONL from `scro audit export`) plus explicit `--member` specs. Reports every skipped `grantCap = "none"` `allow` action clearly. Hard-fails on any `ask`/`deny` action lacking a grant cap, locked action, or invalid scope. Prints `bdp_…` and vault/UI review link. |
| `scro bundle propose withdraw <proposal-id>` | `--json` | Withdraws a pending proposal. |
| `scro bundle list` | `--templates`, `--active`, `--pending`, `--json` | Lists saved templates visible to this agent, pending proposals/activations, active bundles, and removal requests. |
| `scro bundle show <name\|bdp_…\|bda_…>` | `--json` | Displays full member breakdown, limits, exclusions, loophole warnings, and per-member status/uses. |
| `scro bundle request <name>` | `--audience <group\|machine>`, `--minutes <n>`, `--uses <n>`, `--member-limit <m0=15:5>...`, `--wait`, `--timeout <dur>`, `--json` | Requests 1-tap activation of a signed template. Prints `bda_…` and approval URL; with `--wait`, blocks until decided or timeout. |
| `scro bundle revoke <bda_…\|name>` | `--json` | Self-revokes the calling agent's active bundle activation (all remaining live member grants together). |
| `scro bundle delete <name>` | `--reason <why>`, `--wait`, `--timeout <dur>`, `--json` | Asks the person to remove a template nothing needs any more. Prints `bdr_…` and the review link; with `--wait`, blocks until decided or timeout. |
| `scro bundle delete withdraw <bdr_…>` | `--json` | Withdraws a pending removal request. |

### 10.3 Exit codes

Consistent with `gate/apps/cli/src/cli.ts` (`waitExitCodes`, `canExitCodes`):

| Code | Meaning |
|---|---|
| `0` | Success (proposal created/signed, activation active, revoked, listed, shown) |
| `1` | Usage, schema, network, or generic client error |
| `2` | Still pending when `--wait` timeout elapsed |
| `3` | Refused: policy floor failure (`grantCap = "none"`, locked, standing deny, limit exceeded), denied, expired, or withdrawn |
| `4` | Restart interrupted the wait (retry command) |

### 10.4 JSON output notes

- `scro bundle propose --json` emits `{ proposal: { id, name, baseVersion, status, highImpact, members, url }, skipped: [{ gate, action, reason }] }` — `skipped` explicitly lists every logged `grantCap = "none"` `allow` action (such as GitHub `account.activity`).
- On failure due to policy floors, stderr names each offending `(gate, action, reason)` and `--json` emits `{ error, violations: [{ gate, action, code, message }] }`.

---

## 11. Resolved Stage 1 decisions

All Stage 1 open questions are resolved:

1. **Q1 — Read-only template list placement:** Dedicated `/bundles` route in the
   hamburger menu (`Nav.tsx`, alongside `History`, `Passkeys`, `Settings`).
   Read-only list with inline confirmation on **Remove** (`Remove template?` /
   `Remove template and end N active bundle(s)?` with `[Remove]` `[Cancel]`).
2. **Q2 — `bundle.activate` passkey kind:** `verifiedSigner` (any passkey);
   `unlocks` required only at `bundle.template` sign. `templateDigest` +
   `version` stay bound in signed bytes, `loophole`/`highImpact` are recomputed
   at activate (`409 template_stale` on drift), `confirm_high_impact` is
   server-enforced (`409`), and activation never exceeds template `maxLimit` or
   current policy `grantCap`.
3. **Q3 — `allowedAgents` on `bundle.template`:** Explicit lowercase machine
   names only — no `"all"` / `"any"` wildcard in v1.
4. **Q4 — Template removal effect on active grants:** Fail-closed — removing a
   saved `(name, version)` template immediately ends active activations minted
   from that `(name, version)` with `reason: "person"`. Session-only removal
   (no passkey). Older versions' activations remain unaffected.
5. **Q5 — Member count bound:** `maxBundleMembers = 12` approved
   (`1 + 12 = 13 <= renderBounds.sections = 16`, no shared-bound raise).

---

## 12. Test, formal verification, and telemetry plan (Stage 2)

### Formal verification assessment

Per `AGENTS.md` ("Testing"), multi-grant activation interacts with concurrent
`policy.finish`, `block`, `revoke`, and `bundle_template` replacement. In
Stage 2, check whether the existing `verification/` TLA+ spec covers
multi-row `linearizeRelayFinish` + `grants` revocation, and document the
properties checked (or why direct SQLite transactional tests cover them):
- **Atomicity:** either all `"mint"` member grants become live together or none do.
- **No policy-floor bypass:** no grant is committed after a concurrent policy
  tightening (`policySha256` re-check inside `validatePrepareInTx`).
- **Exact-once ceremony:** a `bundle_template` or `bundle_activate` ceremony
  cannot commit twice.
- **Total revocation:** `End`, `scro bundle revoke`, or a machine/group block
  leaves zero live member grants for that activation.

### Verification layers

1. **Unit, schema & vector tests (`bun run check` in `gate/`, `make check` in `proxy/`):**
   - Core bundle schema validation across all 8 policy-bearing gates, rejecting
     `route`, Hetzner `namePrefix`, duplicate members, missing fixed GitHub
     exclusions, `locked`, `grantCap = "none"` (including GitHub
     `account.activity`), and limit overrides above `grantCap`.
   - Render-model vectors added to `proxy/docs/testdata/render-model.json` via
     `gate/apps/web/scripts/render-model-vectors.ts` (valid + every invalid
     reason), validated identically by TypeScript and
     `proxy/internal/admin/assets/render-model.js`.
   - Migration `0052_grant_bundles.ts` test verifying pre-existing `grants` AND
     `hetzner_grant_servers` rows survive the FK-safe rebuild with zero
     `PRAGMA foreign_key_check` errors.
   - `policy-ends.ts` test verifying a tightening or loosening policy version
     properly ends bundle-minted grants (which have `approval_id = NULL`).
   - `collectMembersFromLogs` unit test over logs containing a
     `grantCap = "none"` `allow` action (GitHub `account.activity`) verifying
     explicit skip reporting and `no_grant_cap` refusal when set to `ask`.
   - Standing deny + `high-impact` + `loosening` confirmation enforcement tests
     (server-side refusals when checkboxes are false).
   - Tamper tests: name squatting without `baseVersion`, `loophole`/`highImpact`
     drift between template and current `GateModule`, `handoffMismatch`, and
     concurrent policy change between `begin` and `finish`.
2. **Browser checks (`bun run browser` in `gate/`, `make browser` in `proxy/`):**
   - Phone-width (`390px`) layout and axe checks on `bundle.template` and
     `bundle.activate` vault-page ceremonies, `Now → Waiting` cards,
     `Now → Allowed` active bundle card, and `/bundles`.
3. **Autonomous rehearsal / cross-process e2e (`bun run rehearse`, `bun run e2e`):**
   - End-to-end cross-gate bundle (GitHub + Cloudflare): `scro bundle propose` →
     vault page template sign (passkey that unlocks) → `scro bundle request` →
     1-tap activation → both gates allow matching calls without asking →
     one-click **End** on Now → next calls ask again on both gates.

### Planned telemetry counters (Stage 2, `docs/design/telemetry.md` §2)

No secrets, paths, bundle names, repo names, hosts, ids, or free text:
- `bundle_proposals_created` (count): bundle template proposals created
- `bundle_templates_signed` (count): templates passkey-signed
- `bundle_templates_removed` (count): templates removed by person
- `bundle_activations_signed` (count): activations passkey-signed
- `bundle_activations_ended_early` (count): active bundles ended via Now/CLI/block
- `bundle_floor_refusals` (count): proposals/activations refused by policy floors
