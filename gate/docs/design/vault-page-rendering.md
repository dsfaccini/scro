# What the vault page renders

**Status: the gate side is built (C21) and the proxy side too (C19).** Phase 4, gate side.
The proxy side is `proxy/docs/design/ui-merge.md` (broker PM). Frame: C3 and
`scro.md` §8 option A, §9 and §13 are not reopened. Terms are `GLOSSARY.md`.
Paths start at `gate/`, and `server/`, `components/`, `lib/` and
`routes/` at `gate/apps/web/src/`, unless they start with `proxy/`.

Under C3 the vault page shows what each tap signs. A tap cannot trust a
summary from the UI origin, so what the page renders is the security
boundary. This doc lists every gate ceremony, splits each fact into what the
proxy process can check and what the page must trust from the gate process,
and proposes the render model a gate module hands the page.

## 1. Ceremonies today (proposed fate)

`server/ceremonies.ts` `CeremonyKind` has ten kinds. Every
change below is RFC 8785 JSON (`packages/core/src/intent.ts` `canonicalJson`).

| Ceremony | Code | What the passkey signs | Digest computed by |
|---|---|---|---|
| approve once | `server/approvals/handlers.ts` `signOptions`, `signVerify`; `lib/approval-signing.ts` | `SHA-256(u32be‖intent‖u32be‖null‖nonce)` (gate D50, `intent.ts` `challengeMessage`) | page and server |
| approve with a grant | same | the same with the canonical grant scope (`packages/core/src/github/grant.ts` `GrantScope`) in place of `null` | page and server |
| policy version: draft, onboarding's first version, proposal | `server/policy/sign.ts` `beginPolicySignature`; `lib/client.ts` `signPolicyChange` | `SHA-256({kind:"policy.version", base, policy, proposal, edits?, nonce})` (gate D60, D75) | server only |
| frozen-branch lift | `handlers.ts` `unfreezeOptions`; `lib/client.ts` `liftFreeze` | `SHA-256({kind:"branch.unfreeze", prRepo, pr, repo, branch, frozenAt, nonce})` | server only |
| passkey add | `server/passkeys.ts` (`add-signature`, `add-registration`) | `SHA-256({kind:"passkey.add", name, nonce})`, then a registration | server only |
| passkey remove | `server/passkeys.ts` (`remove`) | `SHA-256({kind:"passkey.remove", passkey, name, nonce})` | server only |
| sign-in | `server/login.ts` | a random challenge, no change | — |
| setup, recover | `server/setup.ts`, `server/recover.ts` | a registration behind the setup or recovery code | — |

"Server only" means today's page passes the gate's WebAuthn options to the
authenticator without looking at the change. On the vault page that ends:
the page receives the canonical change, computes the digest itself and builds
the assertion options from it (section 3).

Phase 4 fate, proposed:

- **Gate-rendered:** approve (once or with a grant), policy version, frozen-branch lift. The rest of this doc covers these three.
- **Proxy-owned:** a block's lift is the proxy's own change (C-machine-block). Passkey add and remove become the proxy's own changes over its one list (C2), which `proxy/internal/admin/assets/app.js` renders already. Setup is the one setup (phase 4). Sign-in is the `ui.session` hand-off of `scro.md` §8; the gate renders none of the others. Sign-in's one signed fact is the UI origin, which the page checks against its own `SCRO_PROXY_UI_ORIGIN`, so it runs through the relay as `signin.begin` and `signin.finish` with a render model of its own (`proxy/docs/vault-relay.md` §3).
- **Recover:** `ui-merge.md` open question 1 proposes dropping it.

Deny and revoke narrow access, so they stay session actions on the UI origin with no tap (gate ARCHITECTURE.md, "Tamper resistance").

## 2. Facts per ceremony: checked or trusted

**Check** means the vault page compares the fact with what the proxy process
holds and refuses the tap on a mismatch. **Own** means the proxy supplies the
fact itself. **Bytes** means the page reads it from the signed bytes, so the
person sees exactly what is signed but the gate authored it. **Trust** means
the gate supplies it outside the signed bytes.

The proxy's request record is the facts table of `scro.md` §8, keyed by
`request_id`. Proposed fields: every member of the authorize call except the
body (`proxy/docs/seam.md` §1: `gate`, `agent_id`, `agent_addr`,
`credential_ids`, `method`, `url`, `headers`, `body_sha256`,
`body_truncated`), plus when it arrived and whether the call is still held.
The `request_id` an approval names is its latest request's, the one whose
fingerprint the approval keeps, so the record shows that request's agent,
method, URL, headers and body (gate D122, D105).

### Approval, once or with a grant

React today: `components/ApprovalView.tsx`, `IntentView.tsx`,
`ApprovalDecision.tsx`, from `handlers.ts` `getApproval`.

| Fact on the React page | Vault page | Source and check |
|---|---|---|
| machine name | yes | bytes `agentId`; **check** = record `agent_id` |
| gate | yes | render model `gate`; **check** = record `gate` |
| method | yes | bytes `request.method`; **check** = record `method` |
| URL | yes | bytes `request.url`, the classifier's canonical URL (owner segments lower-cased, `classify/canonical.ts` `canonicalUrl`); **check**: host and query exact, path equal up to ASCII case (open question 9) |
| body HMAC, body truncated | yes | bytes `request.bodyHmac` (before C86 `request.bodySha256`), `bodyTruncated`; **check** = record `body_hmac` |
| credential | yes | bytes `credential.id`; **check** ∈ record `credential_ids` |
| credential owner | yes | bytes `credential.owner`; **trust**: the signed policy's credential map, which the proxy does not hold |
| actions, operations, modes, targets; the headline action and target | yes | bytes `actions`; **trust**: the classifier and the policy |
| looked-up facts: PR base, head, files, lines, sensitive paths, CI, commits, the freeze warning, the diff URL | yes | bytes `facts`; **trust**: read-through fetch results, whose bodies the proxy does not parse |
| agent text and bot text: titles, patch, commit messages | yes, boxed as not checked | bytes `agentText`; **trust** that it is complete; it is unchecked text anyway |
| same address as the agent (gate D222, D254) | yes | **own**: the proxy compares record `agent_addr` with the vault page's own peer |
| asked at; agent waiting now | yes | **own**: record arrival time and held state |
| `user-agent`, a gate's declared headers (C5) | yes | **own**: record `headers` (for AWS JSON protocols, `x-amz-target` names the operation) |
| grant scope: agent, action, limit | yes | bytes; page **checks** `agentId` = intent's, `action` is an `ask` action of the intent, `limit` integers ≥ 1 |
| grant scope: width, targets | yes | bytes; **trust** that cap and width are allowed; `signVerify` re-checks (`checkGrantScope`) |
| first repo, first agent, changed since the last approval | yes, as unsigned context | **trust** (`store.approvedRepo`, `intentChanges`) |
| the agent's other pending approvals, the block notice, the vault lock link | no, UI origin | — |

### Policy version

React today: `components/ReviewAndSign.tsx`, `lib/policy-view.ts`
`changeLines`, from `/api/policy/review` (`server/policy/handlers.ts`). The
proxy holds no policy and parses no gate call (C3, `scro.md` §3 F), so it
checks nothing here. The split is page-derived versus trusted.

| Fact | Vault page | Source and check |
|---|---|---|
| base version → next version | yes | bytes `base` |
| proposal id, accepted edit indexes | yes | bytes `proposal`, `edits` |
| the whole new policy | on demand | bytes `policy` |
| edits: rules and members added or removed since the base | yes | **page-derived** from bytes `policy` and the base version's canonical change, when the base's assertion verifies (section 5) |
| effective diff: mode changes, grant caps, chatops, merge labels, credential map, loosening first | loosening lines | **trust**: `policyDiff`, `diffLoosens` (`packages/core/src/github/proposal-diff.ts`) |
| too large to compare; compared with adopted defaults | yes | **trust** (`tooLargeToCompare`, `reviewBaseline`) |
| proposal edits with no effect; the agent's reason | no, UI origin | — |

### Frozen-branch lift

| Fact | Vault page | Source and check |
|---|---|---|
| freeze: repo, branch, PR, frozen at | yes | bytes `repo`, `branch`, `prRepo`, `pr`, `frozenAt` |
| freeze: head SHA, cause (auto-merge, command, merge label), agent | yes, as unsigned context | **trust** (`FrozenBranches.tsx`, `handlers.ts` `frozenSummaries`) |

### What the split leaves of the residual risk (`scro.md` §8)

- Caught: an intent for a call the agent never made, another agent, another body, a credential outside the candidates, and a signed item the view hides (section 3, coverage).
- Not caught: false classification, false looked-up facts or a false effective diff from a compromised gate. They are signed as shown, so the audit log proves what was shown, but the gate authored them. The pinned dependency set of §8 answers this, as it answers a gate that answers `allow` without asking.

## 3. The render model (proposed)

One JSON document per ceremony. The page reads it through the relay
(`ui-merge.md` §2) by the object id of the hand-off (§3); it fits under the
relay's 1 MiB response bound. Nothing in it is interpreted: markup in a
string is text. The page writes every string with `textContent`; Trusted
Types already refuses the rest (proxy D71). The exact schema is
`proxy/docs/vault-relay.md` §5; the sketch below is its outline.

```
{ "v": 1, "gate": "github", "ceremony": "approval" | "policy.version" | "branch.unfreeze",
  "request_id": "req_…",                       // approval only
  "signed": { "change": "<canonical text>", "nonce": "<base64url>" },
  "grant":   { "action": "…", "cap": { "minutes": 60, "uses": 20 },                                   // approval only, or null
               "choices": [ { "width": "exact", "label": "…", "tone": "info", "scope": "<canonical text without limit>", "view": [ … ] } ] },
  "view":    [ { "title": "…", "items": [ { "ref": "/facts/2/value", "label": "…", "style": "code" } ] } ],
  "context": [ { "label": "…", "text": "…", "tone": "info" | "warning" | "danger" } ],
  "summary": { "loosens": true, "too_large": false, "loosening": ["…"], "tightening_count": 3 },   // policy only
  "base":    { "version": 4, "change": "<canonical text>", "assertion": { … } } | null }            // policy only
```

**How the page binds it to the signed bytes.**

1. It parses `signed.change` (and each grant choice's `scope`) and refuses text that is not already canonical, reusing `canonicalize` in `proxy/internal/admin/assets/vault.js`. That function takes integers only; every gate form carries integers only (PR numbers, limits, times), which the shared vectors must prove.
2. It computes the digest itself: D50 for an approval, `SHA-256(change)` otherwise. It builds the assertion options from that digest, the vault's RP ID and the proxy's passkey list, never from options the gate sent.
3. Every `view` item is a JSON Pointer (RFC 6901) into the parsed change. The page renders the value at the pointer, never a value the gate sent; a pointer that does not resolve to a string, number or boolean refuses the tap.
4. Coverage: every leaf of the change is shown. A leaf no item names goes under "Also signed", with its pointer as the label. The gate orders and labels; it cannot hide.
5. Action ids and target keys show in monospace beside the gate's label, so a false label sits next to the true id.
6. Identifiers show invisible characters as `⟨U+…⟩`, as `revealInvisible` does (`packages/core/src/intent-schema.ts`).
7. `context` and `summary` sit in boxes titled "From the gate, not signed".
8. For an approval, the page reads the request record for `request_id` (`scro.md` §8) and runs the checks of section 2. The gate process verifies the assertion as today and also checks its origin and RP ID hash against the vault origin.

**Bounds, proposed, unmeasured.** A model over a bound fails the page closed.

| Field | Bound |
|---|---|
| whole model | 256 KiB |
| `signed.change` | approval 192 KiB; policy 64 KiB, the gate API's body limit (`server/http.ts` `maxBodyBytes`); the rest 4 KiB |
| a grant choice's `scope`, the signed grant | 4 KiB |
| a fact value, a label, a title | 4 KiB, 200 chars, 80 chars |
| one agent text | 64 KiB (`intent-facts.ts` `inlinePatchBytes`) |
| sections, items, context lines | 16, 1024, 32 × 500 chars |
| `summary.loosening` | 200 lines × 500 chars; past it, the page says how many it leaves out |
| enums | closed lists; an unknown `v`, `ceremony` or `style` refuses |

One schema, two validators: Effect Schema in the gate process, which checks
before it sends, and a hand-written validator on the page. Both run the same
vectors, as the request hash does (`proxy/docs/testdata/request_hash.json`).

## 4. The approval renderer interface point (C12)

`GateModule` gains one member, `present`. It is pure, returns labels and
order only, and never returns a value the page shows as signed. The generic
core builds the envelope and checks it (`packages/core/src/render-model.ts`,
proposed); the page has one generic renderer, so a new gate adds no proxy
code, and C7's "depends on no gate code" holds.

```ts
interface GatePresenter<T extends GateTypes> {
  /** Sections of refs into the intent, the hero first. */
  readonly approval: (intent: T["intent"]) => ReadonlyArray<ViewSection>
  /** Refs into the grant scope, with a tone for the widest width. */
  readonly grant: (intent: T["intent"], scope: T["grantScope"]) => ViewSection
  /** The effective diff in lines, loosening first. */
  readonly policyChange: (baseline: T["policy"], next: T["policy"]) => PolicySummary
  /** Views for the module's own changes, keyed by `kind`. */
  readonly changes: Readonly<Record<string, (change: object) => ReadonlyArray<ViewSection>>>
}
```

| Member | GitHub module | AWS module (phase 5) |
|---|---|---|
| `approval` | today's order (`ApprovalView.tsx`): hero action and target, glance facts, PR titles and bot text, every fact, actions, other agent text; labels from `IntentView.tsx` `targetLabels` | hero action and resource ARN; account, region, role and `iam.pass_role` targets; looked-up facts such as a role's trust policy |
| `grant` | widths `exact`, `anyPr`, `wholeRepo`; `wholeRepo` tone `danger` | its widths over account, region and ARN prefix |
| `policyChange` | `changeLines` over `policyDiff` | its own effective diff |
| `changes` | `branch.unfreeze` | none |
| request record | the fixed forwarded set | its declared headers (C5): `x-amz-target` is proxy-owned; a Query-protocol `Action=` sits in the body, so it is trust |

An AWS ask answers at once (`scro.md` §5), so its approval names an answered
call; the proxy keeps answered calls for 1 h (§8).

## 5. Signing a policy version

The vault page shows, in order:

1. Version `base` → `base + 1`, and the proposal id and accepted edits when it applies one.
2. "Gives agents more access": the gate's loosening lines, in red, or "too large to compare". From the gate, not signed.
3. The loosening confirm, when `summary.loosens` or `too_large` is true, or the base does not verify. The tap stays off until it is ticked, and `policy.finish` carries the flag, which the gate checks before it applies the version (C15, amending gate D76).
4. The edits, computed on the page: the base's and the new policy's top-level members compared as JSON. Arrays compare as multisets of canonical elements, so each added or removed rule shows as one line of canonical JSON; other members show before and after. Unchanged members show as a count.
5. "Show the whole signed policy": the canonical policy, indented, as text. At most 64 KiB, so the page can always show it.

**The base must be real**, or a gate could hide an edit inside a false base.
The page computes `SHA-256(base.change)` and sends that digest with
`base.assertion` to the proxy's `POST /v1/verify-assertion` (`ui-merge.md`
§4), which checks the assertion with its passkey list
(`proxy/internal/webauthn/verify.go`) against that digest and never parses the
change. A key since removed from the list fails, and the base counts as
unverified. A first version (`base` null) has no base: the page shows step 5
open and requires the confirm. The product owner chose that a first version
always needs the confirm, on the page and in the gate's server check (C17),
because only the gate's unsigned comparison says it adopts just the defaults. A base signed
before phase 4 was signed with a gate passkey the proxy never had (`scro.md`
§9, migration); see open question 10.

The tightening lines, the edits with no effect and the agent's reason stay on
the UI origin's review page, which shows the same change digest, so the
person can tell it is the same change.

## 6. Gate-side changes this implies (proposed)

- `Ceremonies` binds a ceremony to the hand-off's object id, not to the session hash: the relay carries no gate session (`ui-merge.md` §2).
- Policy and lift ceremonies return the canonical change to the page, not only options.
- An approval names its latest `request_id` (§8). `approvals/store.ts` records the one it opened from, and a joining retry does not update it. Any of them has the same facts, but the proxy keeps each record 1 h from its own call, so the store keeps the latest.
- The unsigned context comes from the approval store, as `getApproval` builds it today.

## 7. Answers (2026-11-01)

From the broker PM (`proxy/docs/design/ui-merge.md` §4):

1. Request record: the whole authorize call minus the body, plus arrival time and held state, in memory for 1 h. The page reads `GET /v1/requests/{request_id}`; a missing record refuses the tap.
2. Assertion options: the page builds them from its own digest; the gate supplies only the canonical change and the nonce.
3. Base policy check: `POST /v1/verify-assertion` on the proxy process, over `proxy/internal/webauthn`.
4. Render-model vectors: `proxy/docs/testdata/render-model.json`, read in place by both test suites.
5. Block lift: the page checks the machine name against `GET /v1/tokens`.
6. Links: none on the vault page except the one back to the UI origin.

From the product owner:

7. The grant is picked on the vault page, as part of what is signed. A compromised UI origin cannot preselect a wider grant. Section 3 changes with it: the approval render model carries the grant choices the policy allows, and the page builds the grant into the change it signs.
8. Unsigned context shows on the vault page, in the "From the gate, not signed" box.
9. Intent version 3 adds `request.sentUrl`, and the page checks the URL byte for byte against the request record.
10. A base signed before phase 4 is re-signed once after migration: the person reviews the policy in force on the vault page and signs it again.
