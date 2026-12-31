# scro: one product from canupls and egress-broker

**Status: approved by the product owner on 2026-10-31. Phases 1 to 5 of section 14 are built: the merged repo under one name, the seam (`proxy/docs/design/gates-on-the-seam.md`), the GitHub gate behind the gate interface, the UI merge (`proxy/docs/design/ui-merge.md`) and the AWS gate (`aws-gate.md`, `proxy/docs/design/aws-proxy.md`). The live smoke of phase 5 against real AWS is still to run (`proxy/docs/design/aws-proxy.md` §14). Phase 6 is not built: the LLM presets carry no gate and reach no admin route.**

This doc merges canupls and egress-broker into one product, named cram
then and scro since C147. The product owner's decisions of 2026-10-31
are the frame and are not reopened here. Citations: `canupls D<n>` and
`broker D<n>` are decision numbers in each repo's `DECISIONS.md`. Paths are
repo-relative, and broker paths start with `egress-broker/`. Sections marked
**confirmed by the broker PM** carry the broker PM's corrections.

This doc was written before the rename and keeps the old names and paths
(`egress-broker/` is `proxy/` now, `canupls/` is `gate/`). The rename maps are
`docs/rename.md` (C9) and `docs/rename-scro.md` (C147) at the repo root.

## 1. Product

scro keeps an AI agent's credentials off the machine the agent runs on. The
machine holds placeholders and a machine token. A proxy on a VM the
agent cannot log into holds the credentials, encrypted under a vault key that
the person's passkey unwraps (`egress-broker/PRODUCT.md`). Before it attaches a
credential, the proxy asks the gate for that credential's service. The gate
classifies the request into actions and answers `allow` or `deny`, or it asks
the person to approve with a passkey on their phone. The person sees one
install, one setup, one UI, one passkey list and one glossary. Inside there are
two processes:

| Process | Today | Holds | Never does |
|---|---|---|---|
| proxy process (Go) | egress-broker | vault, broker CA, proxy, admin and fetch listeners | parse a request body (broker D1, D26, D29) |
| gate process (TypeScript) | canupls | gates, policy, approvals, grants, the UI | hold or read a secret |

Neither is rewritten in the other language.

**First user.** A solo developer who self-hosts (section 13). The setup-time
target is set after the team times setup itself; section 10 lists what setup
needs.

### Not in conflict

- LLM inference keys keep preset deny rules and no gate round trip (broker D144).
- Fail closed while a gate is unreachable (broker D113, canupls `AGENTS.md`).
- SigV4 re-signing (broker D138): the gate decides first, then the proxy signs.
- The MVP topology, a VM plus the person's phone, and self-hosting first (`egress-broker/PRODUCT.md`).
- Separate hosts for an org deployment (`docs/reviews/spar-07-system.md`, "Five things", item 4) stay possible, since there are still two processes.

## 2. Vocabulary

These terms are proposed. Neither `GLOSSARY.md` changes until the product owner approves this doc.

| Term today | scro term | Note |
|---|---|---|
| authorizer (canupls `GLOSSARY.md`: "the canupls endpoint"; broker: "an external service") | **gate** | The internal interface: one gate per service, which that service's preset carries. It is no longer a product concept. |
| canupls, egress-broker, broker | **gate process**, **proxy process** | The person sees only scro. |
| gate label (canupls) | **ask label** | Renamed so it does not collide with "gate". Signed policies store `~GATE_LABEL`, so the token stays until a policy version migrates it. |
| action, broker sense ("a JSON description of one admin change") | **change** | "action" keeps the canupls sense: a gate's unit of policy (`pr.merge`, `iam:PassRole`). The broker's "access change" stays as the subset that widens access. The wire names stay: the challenge hashes the canonical `action` (`egress-broker/docs/formats.md`), and `audit verify` re-checks every past assertion over it. |
| credential (canupls: "a GitHub token"; broker: "secret plus allow rules, deny rules, injection and authorizer") | **credential**: one stored secret plus its allowlist, injection and gate | The broker's sense wins. A canupls GitHub token is a credential from the GitHub preset. |
| preset (broker only) | **preset**: a service template that also names its gate | See section 3, item C. |
| agent id | **agent id**, unchanged | The same meaning in both glossaries. Agents that share a token share an id (`egress-broker/docs/ARCHITECTURE.md`, "Agent identity"). |
| agent signature | **agent signature**: HMAC over machine name, agent addr, timestamp, method, path and query, body hash | Both glossaries give this definition (`docs/broker-contract.md` §3, broker D114). |
| draft (canupls: an unsigned policy; broker: unsent form fields in `localStorage`) | **draft** for a policy, **form draft** for the broker sense | |
| signature (canupls: a WebAuthn assertion), assertion (broker) | **assertion** | "agent signature" stays the HMAC. |
| decision (broker: `allow` or `deny`), mode (canupls) | **mode** for a rule's `allow`, `ask` or `deny`; **decision** for what the gate answers the proxy | An `ask` ends as an `allow` or a `deny`. |
| fetch (broker), read-through fetch (canupls) | **read-through fetch** | |
| audit log, two of them | **vault audit log** (hash-chained `audit.jsonl`), **gate audit log** (canupls D30, no chain) | One Audit view shows both. |
| setup code, two of them | **setup code**, one | One first passkey for the whole product. |
| locked action, locked vault | unchanged | Both use "locked". The UI says "vault locked" in full. |

## 3. The process seam — confirmed by the broker PM

Today `docs/broker-contract.md` is a contract between two products, and canupls
owns its wire format. In scro it becomes the internal seam. Proposal: the seam
spec moves to the proxy side, which enforces its bytes. The broker PM owns it,
and the gate PM signs off on every change. Both sides change in the same pair
of commits.

**Stays**

- The `request_hash` binding (`docs/broker-contract.md` §1). The gate returns it with `allow`. The proxy recomputes it over what it is about to send, and a mismatch fails closed with 503 (`egress-broker/internal/authorizer/authorizer.go`).
- Fail closed: a timeout, non-200 or oversized answer → 503 (broker D54, D113).
- The hold and the abort on disconnect (broker D120).
- The read-through fetch bounds: no query string on a `GET` (broker D116), a budget per gate (D117), an audit record per `GET` (D118), strict envelope decoding (D40).
- The agent host and the agent signature (canupls D33, broker D114).
- GitHub's 200-status deny shapes (broker D111). They become the GitHub gate's deny shapes.

**Goes**

- The "external service" framing and per-product naming. One gate process serves every gate.
- `EGRESS_AUTHORIZER_{NAME}_DASHBOARD_URL` (broker D153). There is one UI.
- D80's `no_authorizer: true` path for GitHub hosts. A GitHub preset credential always carries the GitHub gate. D112's refusal becomes unconditional, not "when an authorizer is configured".

**Changes**

- **A. Gate on the call.** `POST /v1/authorize` gains `gate`, the gate id from the credential record, and the gate process routes the call on it. All candidates of a credential group share one gate (broker D106).
- **B. Forwarded set per gate.** Broker D23 and D143 fix one forwarded set and drop every client `x-amz-*` header (`egress-broker/docs/design/sigv4.md` §1 and §4). A gate declares the extra headers it must see, such as `x-amz-target` for AWS. The proxy forwards them, sends them on the call and covers them in the request hash. D143's rule stays: with a gate, upstream gets exactly the headers the gate saw, so a gate's extra header goes both ways or neither. The hash label changes to `egress-broker/v3/request` (or a scro label) when the set becomes per gate.
- **C. Where the gate is chosen.** Today `credential.put` names an authorizer per credential, configured by `EGRESS_AUTHORIZER_{NAME}_URL`, `_SECRET` and `_DASHBOARD_URL` (broker D32, D153), and D80 and D112 force one on GitHub preset hosts (`githubPresetHosts`, `egress-broker/internal/admin/actions.go`). Proposal: the preset names its gate (`egress-broker/internal/presets/presets.go` `Preset` gains `Gate`). The credential record keeps the gate it was stored with, under its record MAC, so a later preset change cannot silently ungate a stored credential. This is broker D160's pattern for `env`.
- **D. Read-through fetch per gate.** Today a fetch `POST` goes only to `/graphql` with an allowlisted query hash, and a `GET` only to configured path globs (broker D26, D29, D40, D116–D118). Each gate declares its own fetch shape: hosts, methods, path globs, and a body allowlist by hash where the body names the operation. The AWS gate needs read calls such as `iam:GetRole`, which are Query-protocol `POST`s with `Action=` in the body. The `/graphql`-only rule does not fit them.
- **E. One gate process, one seam secret.** Today the proxy reads one `EGRESS_AUTHORIZER_{NAME}_URL` and `_SECRET` per authorizer (broker D32). In scro it reads one gate process URL and one secret, on the compose network, as `CANUPLS_AUTHORIZER_SECRET` is today (`deploy/compose.yml`). Gate ids come from presets, not from configuration.
- **F. The vault origin relays the gate's ceremony API.** Under section 8 option A, the plain page on the vault origin also shows approvals and policy diffs, and its CSP stays self-only (broker D71). So the proxy process relays the gate's approval and policy calls on the vault origin to the gate process over the seam. It parses none of them (broker D26). The gate process serves no byte on the vault origin, so it cannot put code on the RP ID.

## 4. The gate interface

### Already generic in canupls

| Piece | Where |
|---|---|
| modes and strictest-wins | `packages/core/src/mode.ts` |
| rules, specificity, evaluation | `packages/core/src/policy.ts` (`Rule`, `specificity`, `evaluate`) |
| locked actions, default modes, grant caps | `packages/core/src/actions.ts` (`ActionMeta`) |
| grants and widths | `packages/core/src/grant.ts` |
| approvals state machine | `packages/core/src/approval.ts` |
| the copy of the proxy process's blocks, standing deny | `apps/web/src/server/approvals/agent-blocks.ts`, `approvals.ts` |
| proposals, rebase, effective diff | `packages/core/src/proposal.ts`, `proposal-diff.ts` |
| intent and challenge | `packages/core/src/intent.ts` |
| fingerprint over `request_hash` | `packages/core/src/authorize-request.ts` |

### GitHub-specific today

- The action taxonomy: `actionNames` in `packages/core/src/actions.ts`.
- `Targets` and `targetKeys` in `packages/core/src/classified-action.ts`.
- `RepoPattern` and the `owner/name` rule scope in `packages/core/src/policy.ts`.
- `Conditions`, `conditionKeys`, `~DEFAULT_BRANCH`, gate labels, merge labels, chatops in `policy.ts` and `actions.ts`.
- `GrantScope.repo` and grant widths (`anyPr`, `wholeRepo`) in `grant.ts`.
- The resolver: `packages/core/src/resolver.ts`.
- The credential map by owner: `credentials.ts` (canupls D182, D185).
- The deny shapes: `apps/web/src/server/authorize/answers.ts` (`ErrorShape` is `rest | graphql | git`).

### Two tiers

- **Preset only**: path allow and deny rules in the proxy, no asks. The broker ships 23 presets today (`egress-broker/internal/presets/presets.go` `All()`).
- **Gate**: actions, asks, grants. A service gets a gate only when its credential can mint credentials, change access, or spend beyond inference. Most of the "20 popular services" goal is presets.

### A service module

| Member | GitHub gate | AWS gate (section 5) |
|---|---|---|
| hosts and injection | the preset's hosts, bearer | a sigv4 host table, sigv4 |
| classifier | REST route table, GraphQL, git pkt-lines | protocol by service: Query, JSON with `X-Amz-Target`, REST |
| scope type | `owner/name` repo pattern | account, region, resource ARN pattern |
| target keys | pr, branch, label, … | role, bucket, key prefix, function, … |
| locked actions | credential and access-grant category, `repo.delete` | actions that mint credentials or grant access (section 5) |
| defaults | the default policy | read `allow` except data reads, write `ask`, unknown `deny` (proposed, section 5) |
| deny shape | GitHub JSON, GraphQL `errors`, git report-status | AWS error body by protocol |
| approval renderer | plain JavaScript on the vault page that renders what a tap signs (section 8) | the same, for AWS actions and targets |
| upkeep | route table follows GitHub's REST and GraphQL changes | classifier follows the AWS service models |
| resolver, optional | GraphQL and REST lookups | `Get*` reads through its fetch shape |
| credential routing, optional | the credential map by owner | by account |

The policy evaluator, grants, approvals and proposals become generic over a
module's action names, target keys and scope. The core keeps the shape. The
module supplies the vocabulary.

### Files that move behind the interface (into a `github` gate module)

`packages/core/src/classify/` (all), `actions.ts` (the action table),
`classified-action.ts` (`Targets`), `resolver.ts`, `credentials.ts`,
`chatops-discovery.ts`, `sensitive-paths.ts`, `workflow-secrets.ts`,
`graphql-read-owners.ts`, `read-through.ts`, `intent-facts.ts`, `recheck.ts`,
`apps/web/src/server/authorize/answers.ts`, `authorize/frozen-branches.ts`,
`apps/web/src/server/read-through/`, `apps/web/src/server/workflow-scan.ts`.
`policy.ts` and `grant.ts` split into a generic core and GitHub parts.

### Built in phase 3 (C12, C13)

Where the built shape differs from the plan above:

- The generic core is `packages/core/src/*.ts` (`@scro/core`); the GitHub
  gate module is `packages/core/src/github/` (`@scro/core/github`), whose
  index re-exports the core bound to GitHub under the old names. A lint rule
  keeps the generic files from importing a gate module.
- The interface is `GateModule` (`packages/core/src/gate-module.ts`): gate
  id, hosts, target keys, `rules` (the action table with locked actions and
  default modes, the rule scope and the conditions, as the evaluator's
  `PolicyRules`), default policy, classifier, deny shape, credential routing,
  grant coverage, the intent, the re-check and standing deny key. The
  resolver is the requirement of the module's effects (`lookups`), which the
  edge provides. Credential routing is not optional: a module with one
  credential returns the only candidate.
- The approval renderer and upkeep are documented interface points only;
  nothing renders on the vault page before phase 4.
- `policy.ts`, `grant.ts`, `approval.ts`, `intent-schema.ts`, `recheck.ts`,
  `proposal.ts` and `agent-words.ts` split into a generic file and a GitHub
  file of the same name. `freeze.ts`, `rule-reach.ts`, `proposal-diff.ts` and
  `agent-api.ts` moved into the GitHub module whole.
- The deny shapes (`answers.ts`), frozen branches, the read-through resolver,
  chatops discovery and the workflow scan are the GitHub module's edge in
  `apps/web/src/server/github/`, since core has no I/O and no Web or Node
  types. `github/gate.ts` there assembles the GitHub `GateModule` and its
  `ServedGate`, which the generic flow `apps/web/src/server/authorize/flow.ts`
  runs.
- `apps/web/src/server/gates.ts` keys the gates by gate id. Until the
  authorize call carries the gate id (phase 2), a call reaches the gate whose
  hosts include its URL's host; no gate is `deny`.
- The policy, approval and grant stores, the agent API and the UI still hold
  the GitHub module's types. They become per gate with the second gate.

## 5. AWS as the second gate — forwarding confirmed by the broker PM

**What reaches a gate today.** The call carries the URL exactly as sent,
query included, and the body preview with its hash (first 64 KiB by default,
1 MiB on `github`, `azure` and `ssbroker`, configurable from 4 KiB to 4 MiB globally or
per gate; C-github-body-preview, C-configurable-body-preview-cap,
`docs/broker-contract.md` §1). So Query-protocol APIs (IAM, STS) already show
their `Action=` to a gate, and so do S3 subresources (`?acl`, `?policy`,
`?tagging`), which are query keys in the URL. Whether a truncated body denies
is the gate's call per action. The GitHub gate denies it. S3 object writes
classify from method, path, query and headers, so a body past the preview cap must not
deny them. The proxy still refuses any single request body over 64 MiB with
`413` (broker D55).

**What the gate needs added.**

- `X-Amz-Target` for JSON-protocol services. It names the operation, and D23 drops it today. It must be forwarded, signed by the proxy and covered by the request hash (section 3 B).
- The S3 headers that change meaning, such as `x-amz-acl`, `x-amz-grant-*` and `x-amz-copy-source`. They are dropped today for the same reason. If they stay dropped, S3 loses those features (inference: not checked per operation).
- S3 signing differs from Bedrock's: no double encoding of the path (`egress-broker/docs/design/sigv4.md` §2, citing `botocore/auth.py`), and `x-amz-content-sha256` (inference from the same section). `sigv4.md` designs the Bedrock signer only. S3 needs its own signer section before phase 5.

**Default deny for unknown hosts.** The sigv4 design maps hosts to region and
service by a fixed table and refuses a `sigv4` injection on any other host, so
the proxy can never sign for STS or IAM (`egress-broker/docs/design/sigv4.md`,
summary item 3 and §3). scro keeps the rule. A host joins the table only
together with a gate that classifies its service. Any other AWS host gets a
blind tunnel with the placeholder signature and fails at AWS.

**Hard cases.**

- **`iam:PassRole`.** No request is called PassRole. AWS checks it when a call passes a role ARN to another service: `ec2:RunInstances` (instance profile), `lambda:CreateFunction`, ECS task roles, CloudFormation `RoleARN`, the Bedrock jobs that take a `roleArn` (`sigv4.md` §3). The gate classifies each such call as its own action plus `iam.pass_role` with the role as target. The list of role-carrying parameters comes from the service models. A parameter the gate cannot place makes the action `ask`. The IAM policy on the stored key stays the backstop (`sigv4.md` §2).
- **Presigned URLs.** The SDK presigns locally with the placeholder key, so the URL fails at AWS. If scro presigned with the real key, the URL would work without the proxy for its lifetime. That makes it a credential, and the allowlist denies every route that returns one (`egress-broker/PRODUCT.md`, "Allowlist"). Proposal: no presigning in the MVP. A request on a sigv4 host that carries query auth (`X-Amz-Signature`) is denied.
- **Credential minting.** `sts:AssumeRole*`, `sts:GetSessionToken`, `iam:CreateAccessKey`, `iam:CreateLoginProfile`, and policy writes that widen a principal are locked actions. This matches `PRODUCT.md` "Allowlist" and the GitHub gate's locked category.

**An ask on an AWS gate does not hold — confirmed by the broker PM.**

- botocore's read timeout is 60 s (`botocore/endpoint.py` `DEFAULT_TIMEOUT`), and the ask hold is 90 s (`docs/broker-contract.md` §1). So every held AWS ask times out and botocore retries.
- Proposal: an ask on an AWS gate answers at once with a refusal in the protocol's error shape whose message names the pending approval and says to retry once it is approved. Its code is not a throttling code, which botocore's standard retry mode retries on its own (`botocore/retries/standard.py`). After approval the approval or a grant covers the agent's retry, as one does after a disconnect today (`docs/broker-contract.md` §1). The broker needs no change for the refusal: it returns a deny's `status`, `content_type` and `body` verbatim (`docs/broker-contract.md` §1), and every AWS protocol carries its error code in the body.
- **The retry does not always match.** The retry fingerprint is `HMAC-SHA-256(retry key, machine name ‖ request_hash)` (canupls D122, C86), and `request_hash` covers the forwarded headers and the body digest.
  - Headers: the proxy drops the client's `x-amz-*` headers (broker D23). The AWS gate's forwarded set (section 3 B) must also leave out `amz-sdk-invocation-id` and `amz-sdk-request`, which change on every attempt.
  - Body: botocore fills every member the service model marks `idempotencyToken` with a fresh UUID on each call (`botocore/handlers.py` `generate_idempotent_uuid`). Asked calls carry one: Bedrock `CreateModelCustomizationJob` and `CreateModelInvocationJob` (`clientRequestToken`), Secrets Manager `CreateSecret` and `PutSecretValue` (`ClientRequestToken`). IAM and STS calls carry none (botocore 1.43.123 service models, read 2026-10-31). So the retry of an asked Bedrock job never rides its approval.
  - Proposal, gate PM to decide: the AWS gate's fingerprint leaves out the `idempotencyToken` members. The proxy's `request_hash` still covers the bytes it sends.
- Not a `read_timeout` through `scro setup`: botocore takes it only from a `Config` in code, not from the environment or `~/.aws/config` (no such entry in `botocore/configprovider.py`), and every other SDK has its own default.

**What RCE on the machine can still do — open for the product owner.**
An attacker's requests look like the agent's own, and every read allowed by default
leaves through the proxy; reads are exfiltration too (broker D113). Proposals:

- AWS data reads (S3 `GetObject`, Secrets Manager reads) are not `allow` by default.
- The approval page shows the agent addr, as canupls stores it today (canupls D222), and the client's `user-agent`, which the call already carries (`docs/broker-contract.md` §1). The agent sets its `user-agent`, so it is a hint only. The proxy holds no other process hint.

## 6. LLM admin APIs

Inference keys stay as they are: preset deny rules, no gate (broker D144). The
presets deny the admin surface today: OpenAI `/v1/organization/**` and
Anthropic `/v1/organizations/**` (`egress-broker/docs/design/credential-sets.md` §2),
project roles, webhook endpoints and OAuth (broker D145), and Mistral's Admin
API and OpenRouter's keys and organization (broker D156). The `.env` import
refuses management keys (broker D164).

A management-key gate is a separate preset on the admin routes only:

- Scope: organization. Targets: project or workspace, member, key, spend limit.
- Locked: key create and rotate (they return a key), member invites and role grants (they grant access, like GitHub collaborator invites).
- `ask`: project create and archive, spend limit changes. `allow`: usage and cost reads.
- D164 stays for the import. The person adds a management key through the gate's own flow. The glossary's "never reaches an agent" stays true: the machine gets a placeholder. The agent now *uses* such a key through the gate, which is new. The product owner confirms this when the phase starts.

## 7. Per-agent identity

**What exists**

- One machine token per machine name (broker `GLOSSARY.md`).
- The policy condition `agent` (`Conditions.agent` in `packages/core/src/policy.ts`).
- Grants per agent (`GrantScope.agentId` in `grant.ts`).
- Blocks, and pending approvals capped per agent (`docs/ARCHITECTURE.md`).

**The gap.** The token sits in `HTTPS_PROXY`, in `~/.config/scro/env` and the
environment. Any process of the same OS user can read it, so one agent can act
as another. Hardware binding is not built (broker D126).

**Recommendation.** Run each agent as its own OS user, container or
devcontainer, with its own token in its own `HTTPS_PROXY`. Setup prints one
set of setup lines per agent, and the docs say that agents under one user share
one identity.

## 8. UI merge — open for the product owner

Today the broker admin page is plain HTML and JavaScript with no build step and
no third-party code, because it holds the vault key (broker D71). canupls is a
React app (TanStack Start). One UI conflicts with D71.

Why it matters with one passkey list:

1. The RP ID is exactly the admin origin host, never a parent domain, because every page on a shared RP ID gets assertions and PRF output (broker D41, spar-02 §3).
2. Wrapped vault keys can be read without an assertion (broker D64), so the PRF output is, in effect, the vault key.
3. So with one passkey list, any code that runs on that RP ID can unwrap the vault with one tap.

| Option | What | Cost |
|---|---|---|
| **A (recommended, broker PM's proposal)** | One RP ID. Every ceremony (unlock, approve, policy sign, passkey add) runs on the plain no-build page. The React UI is served from a separate origin. It shows policies and approvals and drafts changes, never calls WebAuthn, and hands off to the plain page for each tap. | Each tap is a page hop. The plain page must render what each tap signs itself (the approval's facts, the policy diff), since a tap cannot trust a summary from the other origin. canupls's approval and policy-diff rendering is rewritten in plain JavaScript. |
| B | D71 changes. The React UI runs ceremonies on the vault's RP ID. | Every dependency of the React app can unwrap the vault. |

**Can the ceremonies avoid JavaScript?** No, not on the web.

- WebAuthn is a JavaScript API only (`navigator.credentials.create` and `get`). HTML alone cannot start a passkey ceremony.
- The PRF output comes back to JavaScript, and `egress-broker/internal/admin/assets/vault.js` unwraps the vault key with it (broker D71).
- So the minimum is a small amount of first-party JavaScript: no build step, no dependencies, a self-only CSP with no inline code, and Trusted Types. That is today's broker page (D71). Under option A, every ceremony moves to it.

**What option A needs to hold.**

- Only the proxy process serves the vault origin (section 3 F). A gate process that served a page there could unwrap the vault with the person's next tap.
- The UI origin is a sibling DNS name, such as `ui.example.com` beside `vault.example.com`. A sibling cannot claim the vault's RP ID, because an RP ID must be the origin's own host or a parent of it (broker D41).
- The vault origin publishes no `/.well-known/webauthn` related-origins list. That list would let the UI origin use the vault's RP ID.
- Later option, not the MVP: a native iOS or Android app that uses the platform passkey API. It would take web JavaScript out of the ceremonies entirely.

**Residual risk under option A.** The gate process still decides every `allow`
and supplies the facts the plain page shows, so a compromised npm dependency
there can allow gated actions or show false facts. It cannot unwrap the vault,
read a secret, or pass a preset deny rule. Proposals:

- A pinned and audited dependency set for the gate process: a frozen lockfile, a short list of runtime dependencies, a review of each bump.
- The plain page shows the facts the proxy recorded for the call — method, host, path, machine name, agent addr — beside the gate's facts, and refuses the tap on a mismatch (confirmed by the broker PM).
  - The proxy keeps those facts in a bounded in-memory table per authorize call, keyed by its `request_id` (128 random bits, `egress-broker/internal/proxy/agent.go` `randomID`), for the approval's lifetime (1 h, canupls D56). It keeps answered calls too, since an AWS ask does not hold (section 5).
  - The gate's approval names the `request_id` it opened from, the latest one when retries join it (canupls D105). The vault page reads the facts from a proxy route that takes no assertion; the unguessable id keeps them private.
  - This catches a gate that shows the wrong call. It does not stop a compromised gate, which can answer `allow` without asking. The pinned dependency set above answers that.

**Sign-in and push across two origins — confirmed by the broker PM, with the conditions below.**

- Sign-in: the UI origin sends the person to the vault page with a one-time nonce. The person taps a `ui.session` assertion there, which the proxy relays to the gate process (section 3 F). The gate process verifies it with the public keys it reads over the seam and returns a one-time code bound to the nonce. The vault page sends the person back with the code, and the gate process sets a session cookie on the UI origin only.
  - The vault page sends the person back only to the configured UI origin, never to a URL from the request, so the code cannot be redirected.
  - The code rides the URL fragment, so no access log records it. It is single use and lives 60 s.
  - The nonce is bound to a cookie the UI origin set on that browser before sign-in, so a code carried to another browser signs nobody in.
  - The gate checks the assertion's origin and RP ID hash against the vault origin, since the ceremony ran there.
  - The UI session itself approves nothing. Every approval, policy signature and vault change still taps on the vault page.
- Web Push: a subscription belongs to the origin whose service worker made it (canupls D112 sends to each subscription). The service worker and every subscription live on the UI origin. No service worker runs on the vault origin, since it would sit between the proxy and every later page load on the RP ID. The proxy serves only the embedded page assets there (broker D71), so no script exists to register one.
- A push opens the approval on the UI origin, which hands off to the vault page for the tap. The text stays the action and target only (canupls D112).

## 9. Passkeys — confirmed by the broker PM

- One passkey list. This supersedes broker D28 and canupls D32, which keep separate registries.
- The proxy process owns the list: passkey records carry a record MAC under the vault key and the state MAC covers them (broker D48, D76, D82). The gate process reads public keys and kinds over the seam to verify approvals and policy signatures. It keeps the keys of removed passkeys that signed policy versions it must still verify.
- Approvals and policy signatures need no PRF. Vault unlock needs PRF (`egress-broker/PRODUCT.md`, "Vault").
- So the list marks each passkey "unlocks and approves" or "approves only". A passkey without PRF can approve and cannot unlock. It holds no wrapped vault key.
- Only an "unlocks" passkey adds or removes a passkey: `PRODUCT.md` "Vault" requires an assertion from a passkey that wraps the vault key. Adding any passkey needs an unlocked vault, since its record MAC needs the vault key, and a possession assertion by the new passkey (broker D49, D63).
- **Migration.** A passkey is bound to its RP ID, so canupls's passkeys cannot move to the vault's RP ID. Each person registers again on the vault page. Old policy versions keep verifying with the public keys they were signed with.
- PRF support varies by platform. passkeys.dev's device support page (<https://passkeys.dev/device-support/>, read 2026-10-31) has no PRF row. A vendor source, Corbado (<https://www.corbado.com/blog/passkeys-prf-webauthn>, unverified), reports Android support through Google Password Manager, iOS 18 and later, and partial support in Firefox.
- An "unlocks" passkey must return PRF output, as the broker page requires today (`prf_unsupported` in `egress-broker/internal/admin/assets/app.js`).
- **Two "unlocks" passkeys at setup.** There is no recovery path (broker D124), and with one list, losing every passkey also stops policy signing and approvals. Today's page only asks and warns (D124). The product owner kept that (section 13, item 13). The options weighed:
  - Both rules are buildable. The page can make the second passkey a setup step, or the proxy can refuse `credential.put` and `credential.put_many` while fewer than two passkeys hold a wrapped vault key.
  - The second "unlocks" passkey must return PRF and must not sync to the machine (superseded by C153: a passkey may sync between the person's own machines, never onto an agent factory), so a second passkey in the same synced keychain does not count. That leaves a hardware key or a second device. PRF from a hardware key over NFC on a phone is unverified. `passkey.add` costs 4–5 taps (`egress-broker/docs/ARCHITECTURE.md`, "Taps per flow").
  - Broker PM recommendation: the page step, with an explicit skip that names the cost. Losing the phone then means a fresh setup and rotating every key (`egress-broker/docs/deploy.md`, "Lost passkeys"). A proxy rule would block the first seal of a person who owns no second authenticator.
- Before phase 4, the canary flow runs with a real phone. So far only a laptop browser passkey ran it (`egress-broker/STATUS.md`, "Unverified").
- **Approver devices.** C153 supersedes the phone-only decision in section 13. A passkey can live on the person's own devices, including machines where agents work under their oversight. Keep passkeys off agent factories. Approve only passkey prompts you started.
- A ceremony on a machine with RCE can expose two things:
  - The PRF output, which is in effect the vault key (section 8). It does not expire with the window. With the VM's `state.json` it opens every credential at any later time (`egress-broker/docs/ARCHITECTURE.md`, "Vault"; broker D64).
  - The screen. The page computes the challenge from the canonical change, and the OS passkey prompt shows only the site and account, not the change. So the attacker can swap the change the person signs, or raise a routine-looking prompt.
  - Locked actions stay denied whatever is signed.

## 10. Deployment — confirmed by the broker PM

- **Self-hosted on a VM.** Today's `deploy/compose.yml` already runs the two processes plus Caddy. Only the proxy port and Caddy's ports are published. The authorize call, the agent host and the read-through fetch stay on the compose network. scro renames the services.
- **Two DNS names** under option A (section 8): the vault origin and the UI origin, each `https`. The vault origin's TLS ends in the proxy process (broker D42) or in Caddy on the same host, which then sees the unlock body (broker D98). `CANUPLS_BROKER_ADMIN_URL` stays, renamed, because the UI still links to the vault origin for each tap.
- **Cutover.** Renaming breaks deployed setups: the binary, the `EGRESS_` and `CANUPLS_` env prefixes, the agent-visible `egress-broker:` refusal prefix (broker D115), the placeholder value `egress-broker` (broker D163), the CA path `~/.config/egress-broker/` (`egress-broker/README.md`) and `canupls.agent`. The product owner chose one breaking cutover (section 13). It happens before any outside user, so it is a single rename with no compatibility layer: no old names kept, and each test deployment runs setup again. Done in C9; the map is `docs/rename.md` at the repo root. The second rename, cram to scro (C147, `docs/rename-scro.md`), migrates a running deployment instead.
- **What setup needs today**: a VM, two DNS names, TLS for both, the compose file, a phone, and one OS user per agent (section 7). Phase 4 must simplify it toward the section 1 target: one install command on the VM, TLS from Caddy with no manual step, and setup lines that `scro setup` writes. The host kit, `gate/deploy/host/scro-host`, is the install command (`docs/deploy/README.md`).

### Upgrades — confirmed by the broker PM

- The two processes ship from one repo at one version. Each seam call carries the caller's build version in a header, and a mismatch answers 503, the relayed ceremony calls (section 3 F) included. The proxy already denies with 503 on a failed authorize call, and the gate treats a failed fetch as a failed lookup (`docs/broker-contract.md` §1 and §2), so a half-finished upgrade fails closed with no new path.
- The rename leaves the crypto domain labels as they are: `egress-broker/v1/` `kek`, `vault-key`, `credential`, `record-mac`, `state`, `challenge`, `passkey`, `token`, `check`, `nonce` and `agent-key`, and `egress-broker/v2/` `request` and `agent` (`egress-broker/docs/formats.md`). They are constants inside wrapped keys, record MACs, challenges, audit records and the agent signature, and no person sees them. Renaming one needs new test vectors on both sides and a fresh vault, for no visible change.
- Signed GitHub policies must keep verifying across the section 4 split. So the canonical form does not change, or a migration is signed as a new policy version.

## 11. Agent-side CLI

- `HTTPS_PROXY` already routes every CLI through the proxy. `gh`, `git` and `curl` send the token from it with no local process (broker D10). The task brief cited canupls D10, which is about the repo, not the proxy.
- Today the `.env` import runs in the browser on the approver device (broker D155), and the admin page prints setup lines with a `<machine token>` slot (broker D160–D163).
- A `scro` CLI on the machine writes the setup lines into the shell profile and the harness config.
- **The manual path stays.** With no CLI, the person pastes a `.env` into the import on the vault page (broker D155), seals it, and pastes the printed setup lines back on the machine (broker D161). The person deletes the original file by hand. The intake below is the CLI path for every source.
- **Who seals credentials.** The person seals credentials on an approver device, such as their phone or their own computer where they oversee the agents. Agents on that computer may be able to reach the vault origin. Vault changes need the person's passkey, and the person approves only prompts they started. Keep agent factories off the vault origin where the network can enforce it (C153, C499). An agent never registers a passkey, approves from its machine, or asks the person to approve from it (`gate/skills/scro/SKILL.md`).
- **Credential intake.** The CLI moves credentials off the machine from where they normally live: `.env` files, `~/.aws/credentials` and `~/.aws/config` profiles, the `gh` token, and other CLIs' config files. The `.env` import is one source among these.
  1. The approver page opens an intake with a passkey tap (`intake.open`). It makes a one-time HPKE key pair with WebCrypto, whose private key is non-extractable and never leaves the page, and sends the public key. The proxy keeps the intake in memory under a short code, valid 10 minutes, closed after five wrong codes (the setup code's pattern, broker D49). The page shows the code as text: the machine has no camera to read a QR code.
  2. `scro import CODE` on the machine finds the credentials, fetches the public key with the code, encrypts every entry (source, name, value) to it and uploads the ciphertext. An intake takes one upload; a second gets `409`, and the CLI tells the person to cancel the intake on the page.
  3. The page fetches the ciphertext from the admin listener, decrypts it and runs the `.env` import review (broker D155): each credential by name, source, preset and placeholder names, a value's length and none of its characters, and the machine name and agent addr that uploaded it. The person seals the ones they keep with `credential.put_many`'s two taps (read the vault key, sign).
  4. The signed `credential.put_many` action names the intake and, per item, the uploaded entry it seals. On commit the proxy puts that mapping in the intake. The CLI reads it, replaces exactly those entries with placeholders and writes the setup lines. An entry the person did not seal stays on disk and the CLI lists it. If the CLI never reads the result, nothing on disk changes.
  5. A sealed credential the uploading token does not carry yet needs `token.set_credentials` (broker D162), one more tap, which the page offers next.
  6. Rotation is the default next step, not an option: the key sat on the machine, and "until sequester runs, the file on disk is the leak" (`egress-broker/PRODUCT.md`, "Sequester"). The page opens the provider's rotation link (broker D136), and the new key enters from the approver device through the manual import.
- **Upload path — confirmed by the broker PM.**
  - The CLI reaches the agent host through the proxy listener, where every `CONNECT` needs a machine token (`egress-broker/docs/ARCHITECTURE.md`, "Request path", step 1). The proxy process serves the intake on the agent host (`scro.agent`) under `/v1/intake/`, beside the `/v1/agent/` paths it forwards to the gate. It needs a valid machine token and an unlocked vault, as the agent host does (broker D58).
  - The intake routes fetch the public key, take the ciphertext and return the result. The person seals credentials on the vault page. The code travels in the body, never the path, since the request log records paths.
  - The intake lives in proxy memory only, holds at most 64 KiB of ciphertext, and closes when the CLI reads the result, on expiry, cancel or lock, and at restart. The gate process never sees it.
  - Encryption is HPKE base mode (RFC 9180): DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, with `info` naming the intake. Go has `crypto/hpke`. The page builds it from WebCrypto's ECDH, HMAC and AES-GCM, so D71 holds, and `docs/formats.md` gets RFC 9180 test vectors for both sides.
  - A process that learns the code can upload first. The person's own CLI then gets `409`, and the review shows what arrived and from which machine name. Nothing is sealed without the person's taps.
- **Taps.** Three on an unlocked vault: open, read the vault key, sign; plus one when the token needs the new credentials. One tap cannot be reached: every admin mutation needs its own assertion, and `credential.put_many` signs the ciphertext digests, so the vault key is read in an earlier tap (`egress-broker/docs/ARCHITECTURE.md`, "Taps per flow"). Merging the open into the key read would keep the vault key in the page while it waits for the upload.
- **First machine.** The intake rides the proxy listener, so the machine token is on the machine before `scro import`. The person carries the first token to the machine by hand, as today (broker D161).
- **Why this trade-off.** No plaintext credential leaves the machine except encrypted to a key only the approver device holds. A compromised machine cannot add a credential without the person's review. The person runs one command, types one code and taps three times.
- **Original conflict (machine restrictions superseded by C153 and C499).** `egress-broker/PRODUCT.md` "Sequester" then said a person posts each credential "from a device the agent does not run on", no process on the machine uploads credentials, and the agent cannot reach the admin host. The proposal at the time read:
  - "A person seals each new credential from a device the agent does not run on. `scro import` may carry it there, encrypted to a one-time key that device made."
  - "No process on the machine watches for new credentials. `scro import` uploads ciphertext only, and only with a code from the approver page."
  - "The agent is not allowed to reach the admin host" stays, since the intake is on the agent host.
- **The `scro` CLI** is today's canupls CLI (`apps/cli`: TypeScript, one binary from `bun build --compile`, with the MCP server), renamed and extended with `scro setup` and `scro import`. No library ships (section 13).
  - `scro setup` writes each tool's CA trust and env. The AWS SDK ignores `SSL_CERT_FILE` and needs `AWS_CA_BUNDLE` (`egress-broker/docs/design/sigv4.md`). `gh` on macOS honors `SSL_CERT_FILE` only when built with Go 1.27+ (`egress-broker/STATUS.md`).
  - The intake's HPKE is built from WebCrypto, as on the vault page.
  - Distribution is separate from the language: one compiled binary per platform, through a curl installer, Homebrew, or a PyPI wheel that carries the binary so `uv tool install scro` works, as ruff ships.

## 12. Contradictions that need superseding entries

| Today | scro | Entry needed |
|---|---|---|
| broker D28, canupls D32: separate passkey registries | one list | both repos |
| broker D41, D64, D71: exact RP ID, readable wrapped keys, no third-party code | option A of section 8 | broker |
| broker D32, D153, D80, D112: authorizer per credential, configured by name | the preset names the gate, and the record keeps it (section 3 C) | broker |
| broker D23, D143: one forwarded set, client `x-amz-*` dropped | a forwarded set per gate (section 3 B) | broker |
| `egress-broker/PRODUCT.md` "Out of scope": no dashboard beyond the proxy and vault | a merged policy UI | PRODUCT.md |
| `egress-broker/PRODUCT.md` "Sequester": no upload from the machine | `scro import` uploads ciphertext (section 11) | PRODUCT.md |
| `egress-broker/PRODUCT.md` "Out of scope": "a local uploader" | `scro import` on the machine (section 11) | PRODUCT.md |
| broker D27: the agent host serves only `/v1/agent/` paths | the proxy also serves the intake under `/v1/intake/` (section 11) | broker |
| canupls D1: "keeps the broker generic", two products | one product | canupls |

## 13. The product owner's answers (2026-10-31)

1. D71: option A. Every passkey ceremony runs on the plain page; the React UI runs on its own origin and never calls WebAuthn.
2. Repo layout: one repo with both processes.
3. Name: `scro` everywhere (binary, env prefix, agent host, refusal prefix, placeholder value), in one breaking cutover.
4. Order after GitHub: AWS, focused on Bedrock and IAM. The gate PM may add two or three more critical AWS services; section 14 names them.
5. Credential intake: the gate PM picks the best security and UX trade-off across every source, not only `.env` (section 11).
6. Management keys behind the LLM admin gate: decided when that phase starts. D164 stays until then.
7. Approver device: the phone only, from day one. The machine never runs a passkey ceremony (section 9). (superseded by C153: the person's own machines too, never an agent factory)
8. Publish: not yet. The team tests it thoroughly first, and publishing waits until after the merge, as one scro release. No license decision now.
9. Library: none. The `scro` CLI is enough (section 11).
10. First user: solo developers who self-host (sections 1 and 10).
11. AWS data reads (S3 `GetObject`, Secrets Manager and SSM reads): `ask` by default. List and describe reads stay `allow`.
12. Setup time: no target yet. It is set after the team runs and times setup itself.
13. A second unlock passkey: not required. Setup keeps today's ask and warn (broker D124).
14. The AWS gate's retry fingerprint leaves out the SDK's idempotency-token members and the per-attempt SDK headers (section 5).
15. Repo: a new private repo `dsfaccini/scro` with both histories under `gate/` (canupls) and `proxy/` (egress-broker). Both old repos are archived once the new one is green.

## 14. Phased plan, by risk

Sizes are estimates, not measured.

| Phase | What | Size (estimate) |
|---|---|---|
| 1 | Repo merge, name and glossary: one repo at one version, the single rename (section 10), merged `GLOSSARY.md`, superseding entries, `PRODUCT.md` edits | 3–5 days |
| 2 | The seam API: the gate on the call and the record, forwarded sets per gate, fetch shapes per gate, the seam spec moves (broker PM) | 1–2 weeks |
| 3 | The gate interface with the GitHub gate behind it: split `policy.ts` and `grant.ts`, move the files in section 4, canary green | 2–3 weeks |
| 4 | The UI merge: option A, one passkey list, one setup, one setup code; the credential intake (`scro import`, section 11, C6), which needs the vault-page ceremonies and the seam | 2–3 weeks |
| 5 | The AWS gate. First Bedrock and IAM: the Bedrock jobs that pass a `roleArn`, IAM policy and principal writes, PassRole. Then the four the gate PM adds as critical: STS (every minting call locked), Secrets Manager and SSM Parameter Store (secret reads `ask`, since each returns a secret that works without the proxy), and S3 bucket policy, ACL and public access block writes (`ask`, since they can make data public). Also: the SigV4 signer and an S3 signer (`proxy/docs/design/aws-proxy.md` §4 and §5, which take over `sigv4.md`), the AWS approval renderer on the vault page, and the classifier from service models with a way to keep it current | 6–8 weeks |
| 6 | LLM admin: the management-key gate for OpenAI and Anthropic first, then x.ai's management keys | 1–2 weeks |

Each phase updates the CE it touches: both `AGENTS.md`, `GLOSSARY.md`,
`docs/ARCHITECTURE.md`, `docs/broker-contract.md` or its successor, and the
`agent_docs/` guide for the area.
