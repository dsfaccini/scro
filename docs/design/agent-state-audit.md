# Agent state visibility audit

Security ruling for every piece of state shown in the gate app (`gate/apps/web/`)
and the vault page (`proxy/internal/admin/`): what an agent may read through the
agent API (`/v1/agent/*`), the proxy agent host (`scro.agent`), the CLI (`scro`),
and the MCP server (`scro mcp`), and what stays hidden.

Terms follow `GLOSSARY.md`.

## Security principles

Every expose/hide ruling below follows five invariants:

1. **No secrets, ever.** Plaintext credentials, key hints, machine tokens,
   forwarder secrets, wrapped vault keys, PRF salts, setup codes, and capability
   URLs (Web Push endpoints, ntfy URLs, APNs relay tokens) never cross into any
   agent read.
2. **Strict caller scoping.** An agent reads only state that applies to its own
   verified `agentId` and `instanceId` (or `groupOf(instanceId)` for active
   grants). No agent read lists other machines' tokens, credentials, proposals,
   approvals, grants, standing denies, blocks, or frozen branches.
3. **No passkey, device, or session authority.** Passkey lists, approver device
   inventories, browser session cookies/bindings, security-delay changes, and
   decision/approval endpoints stay strictly on the UI origin and vault origin.
4. **No probeable security defenses.** Breach canary manifests, canary response
   policies, and security incidents stay hidden so an agent cannot test whether
   a decoy is planted or monitored (`agent_docs/machine-security.md`).
5. **CLI and MCP parity.** Every core non-secret agent read exposed in the CLI
   is exposed with the same caller-scoping rules in `scro mcp` (`whoami`,
   `policy`, `actions`, `can`, `can_request`, `proposals`, `approvals`,
   `grants`, `blocks`, and passkey-approved `audit_export` tools; grant bundle
   workflow commands remain CLI-only under `scro bundle`).

## Gate app state inventory (`gate/apps/web/`)

| Surface / UI endpoint | State item | Ruling | Agent surface (API / CLI / MCP) | Scoping & security rationale |
|---|---|---|---|---|
| Identity & policy versions (`GET /api/policy`) | Caller `agentId`, gate `origin`, GitHub lookup credential status, and per-gate `policyVersions` across all policy-bearing gates | **expose** | `GET /v1/agent/whoami`, `scro whoami`, MCP `whoami` | Non-secret operational state needed to diagnose refusals and check `baseVersion` across every policy-bearing gate (`github` kept in `policyVersion` for backward compatibility). |
| Policy metadata (`GET /api/policy`) | Policy signer passkey id/name (`signedBy`, `signedByName`), `needsResign`, `suggestions`, `observed`, `credentialRegions` | **hide** | None | Passkey identifiers and owner-only policy-page authoring aids; agents do not need passkey metadata to propose policy edits. |
| Policies & actions (`GET /api/policy[?gate=…]`) | Read-only policy in force (rules, grant caps, GitHub listed owners, gate/merge labels, chatops commands, loophole warnings) and action metadata / edit guides | **expose** | `GET /v1/agent/policy[?gate=…]`, `GET /v1/agent/actions[?gate=…]`, `POST /v1/agent/can`, `scro policy show/actions/check`, MCP `policy`, `actions`, `can`, `can_request` | Read-only rules and loophole warnings let agents plan work and write narrow proposals without guessing. |
| Policy authoring (`GET/POST /api/policy/drafts`, `POST /api/policy/review`) | Unsigned owner policy drafts and browser review diffs | **hide** | None | Owner browser authoring state awaiting a passkey tap on the vault page. |
| Workflow & repo discovery (`GET /api/workflow-scan`, `GET /api/policy/discover`) | Org-wide repo and workflow chatops scan results | **hide** | None | Owner onboarding helper that uses the vaulted read credential across repositories the calling agent may not hold. |
| Policy proposals (`GET /api/proposals`, `GET /api/proposal`) | Caller's own proposals across all gates or filtered by `?gate=…` (state, stale flag, person's reject reason) | **expose** | `GET /v1/agent/proposals[?gate=…]`, `scro policy proposals [--gate]`, MCP `proposals` | Strictly filtered to `(call.agentId, call.instanceId ?? null)`. Lets agents track and withdraw their own open proposals. |
| Policy proposals (`GET /api/proposals`) | Other machines' or other instances' proposals; review, rebase, draft, and reject actions | **hide** | None | Cross-machine/cross-session isolation and person-only decision authority. |
| Approvals (`GET /api/approvals`, `GET /api/approval`) | Caller's own approvals (status, summary, actions, deadline, created grant scope, deny reason, next step) | **expose** | `GET /v1/agent/approvals`, `GET /v1/agent/approvals/{id}`, `scro approval list/wait/withdraw`, MCP `approvals`, `wait_for_approval`, `withdraw_approval` | Strictly filtered to `(call.agentId, call.instanceId ?? null)`; other ids return `404`. |
| Approvals (`GET /api/approval`) | Other machines' or other instances' approvals; review signals (`sameAddressAsAgent`, `firstTime`, `previous`, `askContext`, `repeatOf`, `rememberedPick`) | **hide** | None | Cross-machine isolation and anti-tampering review signals reserved for the person's approval screen. |
| Approval decisions (`POST /api/approvals/{deny,choose,stop-asking,end,ask-again}`) | Decision authority to approve, deny, pick grant width, stop asking, end approved, or lift a standing deny | **hide** | None | Decision authority belongs strictly to the person (session or passkey). |
| Active timed grants (`GET /api/now` → `allowed`) | Active timed grants covering the caller (`id`, `gate`, `action`, `reach`, `groupId?`, `createdAt`, `expiresAt`, `used`, `uses`, `scope`) | **expose** | `GET /v1/agent/grants[?gate=…]`, `scro grant list [--gate]`, MCP `grants` | Strictly filtered to `call.agentId` with `group_id IS NULL` or `group_id = groupOf(call.instanceId)`, restricted to gates held in `X-Scro-Agent-Credentials` (and, for `mcp` and `route`, restricted to grants whose `scope.credential` is held in `X-Scro-Agent-Credentials`, failing closed if missing). Never leaks other machines', other groups', or unheld credentials' grants. |
| Active grants (`GET /api/now`, `POST /api/grants/revoke`) | Other machines' or other session groups' grants; arbitrary grant revocation authority | **hide** | None | Cross-machine/cross-group isolation; revoking another grant is person-only on the Now page (bundle self-revoke applies only to the caller's own bundle activations). |
| Grant bundles (`GET /api/bundles/templates/`) | Templates allowing this agent and the caller's own bundle proposals, activations and removal requests | **expose** | `GET /v1/agent/bundles`, `GET /v1/agent/bundles/{name}`, `GET /v1/agent/bundles/removals/{id}`, `scro bundle list/show` | Scoped to templates permitting `call.agentId` and records owned by `(call.agentId, call.instanceId ?? null)`. |
| Grant bundles (`POST /api/bundles/{activations/deny,proposals/reject,removals/reject,revoke,templates/remove}`) | Other machines' bundle proposals/activations, templates excluding this agent, template approval/removal authority | **hide** | None | Cross-machine isolation and passkey/person-only authority. |
| Active blocks (`GET /api/now` → `blocked`) | Active machine block on `call.agentId` and active instance/group block on `(call.agentId, call.instanceId)` | **expose** | `GET /v1/agent/whoami` (`block`, `instanceBlock`), `GET /v1/agent/blocks`, `scro whoami`, `scro block list`, MCP `whoami`, `blocks` | Strictly caller-scoped; lets a blocked agent detect the block and stop retrying until the person lifts it. |
| Standing denies (`GET /api/now` → `blocked`) | Active 1-hour standing denies opened by `(call.agentId, call.instanceId ?? null)` (`approvalId`, `gate`, `summary`, `until`, `denyReason?`) | **expose** | `GET /v1/agent/blocks`, `scro block list`, MCP `blocks` | Strictly scoped to approvals opened by the exact calling agent and instance; lets the agent avoid retrying denied requests. |
| Frozen branches (`GET /api/now` → `blocked`) | Frozen GitHub head branches triggered by `call.agentId` (`repo`, `branch`, `prRepo`, `pr`, `headSha`, `command?`, `label?`, `frozenAt`, `unfreezeAsked`) | **expose** | `GET /v1/agent/blocks`, `scro block list`, `scro branch list`, MCP `blocks` | Exposed only when `f.agentId.toLowerCase() === call.agentId.toLowerCase()`, the caller's token holds a GitHub credential, and `call.instanceId` is absent or a forwarder session (`fw:`), so `jwt:` cloud-job runs and any future ephemeral instance prefix fail closed (since `frozen_branches` is keyed by machine, not run). Omits `unfreezeAsked.by` to avoid leaking another machine's name. |
| Blocks & freezes (`GET /api/now` → `blocked`) | Other machines' blocks, other instances' blocks/standing denies, other machines' frozen branches, and block-lift/unfreeze authority | **hide** | None | Cross-machine/cross-instance isolation; lifting a block or freeze requires a passkey tap on the vault page. |
| Waiting list (`GET /api/waiting`, `POST /api/waiting/seen`) | Cross-machine waiting items (all agents' approvals, passkey offers, machine offers, credential offers/requests, token expiry alerts, lock alerts, viewed state) | **hide** | None | Global person-facing inbox across all machines and security-delay events. |
| History & audit log (`GET /api/activity`, `GET /api/history/*`, `GET /api/audit`) | Unscoped cross-machine approval history, ended grants, action executions, and raw gate audit log | **hide** | Passkey-approved `scro audit export` / MCP `request_audit_export`, `collect_audit_export`, `withdraw_audit_export` only | Direct reads would cross machine/session boundaries and touch auth/push/recovery logs; one-off exports require an explicit passkey tap and permanently exclude `session.*`, `push.*`, `recovery.*`, `passkey.*`, `vault.*`, and `audit_export.*`. |
| Passkeys & browser sessions (`GET /api/passkeys`, `GET /api/session`, `POST /api/signin/*`, `POST /api/logout*`) | Passkey list (ids, names, kinds, `canSync`), session cookies, `sessionBinding`, sign-in nonces/codes | **hide** | None | Authentication and session material for the person's approver devices. |
| Notifications (`GET /api/push/*`, `/api/push/apns/*`) | Web Push subscriptions/endpoints, VAPID keys, APNs device keys, relay tokens, mute settings, ntfy config | **hide** | None | Capability URLs and push delivery secrets. |
| Person preferences (`GET /api/settings`, `GET /api/remembered-picks`) | `afterDecision`, `skipApprovalDone`, remembered grant picks | **hide** | None | Owner UI preferences; irrelevant to agent execution. |
| Gate onboarding & provider helpers (`GET /api/credentials`, `POST /api/credentials/check`, `GET /api/cloudflare/accounts`, `GET /api/pg/targets`) | Global list of all gated credentials across all tokens, key-check probes, Cloudflare account inventory, UI PostgreSQL target list | **hide** | None | Cross-token vault inventory; a caller sees only its own assigned credentials via proxy `GET /v1/token`. |

## Vault page state inventory (`proxy/internal/admin/`)

| Surface / Vault endpoint | State item | Ruling | Agent surface (API / CLI / MCP) | Scoping & security rationale |
|---|---|---|---|---|
| Calling machine token & assigned credentials (`GET /v1/tokens`, `GET /v1/credentials` vs agent-host `GET /v1/token`) | Calling token metadata (`id`, `agent_id`, `label`, `expires_at`, `bound_at`) and its assigned credentials' non-secret metadata (`id`, `status`, `preset`, `gate`, `group`, `label`, `env`, `placeholder`, `hosts`, `updated_at`, `upstream` status/401 timestamps) | **expose** | Proxy agent-host `GET /v1/token`, merged into `scro whoami`, `scro key list`, MCP `whoami` | Strictly scoped to the authenticated calling token; exposes zero secrets, zero other tokens, and zero unassigned credentials. |
| Other tokens & credentials (`GET /v1/tokens`, `GET /v1/credentials`) | Other machines' tokens, source CIDRs, token secrets, key tiers/public keys, expiry alerts, unassigned credentials, stored secrets, `key_hint` (last 4 / provider key id), and credential folders, allow/ask/deny rules, injections, and OAuth grants | **hide** | None | Secrets, cross-machine topology, network allowlists, and vault-page-only metadata (`GET /v1/token` omits `folder`, rules, injections, and `key_hint` for all credentials). |
| Vault status & crypto metadata (`GET /v1/status`, `GET /v1/wrapped-vault-keys`) | Wrapped vault keys, PRF salts, `setup_needed` state (setup codes and signed-while-locked queues are never returned by reads), passkey list, `state_seq`, `vault_id`, pending security-delay changes, unlock window duration/end | **hide** | Indirect lock/unlock readiness via `scro vault wait` (`503 vault_locked` vs `200`) | Cryptographic material, passkey authority, and security-delay state belong only on the vault page. |
| Public verification artifacts (`GET /v1/ca.pem`, `GET /v1/attestation`, `GET /v1/presets`) | Proxy CA public certificate, confidential-compute attestation evidence, public built-in preset names | **expose** | `scro setup env`, `scro attest`, `scro key presets` | Public, non-secret verification and static preset metadata. |
| Approver devices (`GET /v1/devices`, `POST /v1/devices/*`) | Registered approver devices, claim attempts, device-proof binding state, R21 fence generations | **hide** | None | Approver device identity and anti-tampering authority state. |
| Breach canaries & security incidents (`GET /v1/canaries`) | Enrolled decoy manifests, decoy paths/ids, per-machine canary response policies, redacted security incidents | **hide** | None | Must remain completely unprobeable by agents (`agent_docs/machine-security.md`). |
| Cloud jobs & PostgreSQL targets (`GET /v1/jwt-trusts`, `GET /v1/pg-targets`) | OIDC/JWT trust issuers, tenant claims, profiles, and global PostgreSQL target manifests | **hide** | None | Cross-machine identity configuration and enrollment metadata. |
| Pending offers, requests & intakes (`GET /v1/passkey-offers`, `GET /v1/machine-offers`, `GET /v1/credential-offers`, `GET /v1/credential-requests`, `GET /v1/intakes/{id}`) | Global lists of all waiting offers, requests, and intakes across all machines | **hide** | Caller-held opaque handle polling only (`POST /v1/credential-offers/result`, `/v1/credential-requests/result`, `/v1/intake/result`, `/v1/machine-offers/status`) | Global queues leak other machines' onboarding activity; callers poll only the specific handle they created. |
| Request records & vault audit log (`GET /v1/requests/{id}`, `GET /v1/audit`) | Stored raw request previews for approval review and the hash-chained vault audit log | **hide** | None | Request records are read-cookie-protected for the person's approval review; `audit.jsonl` records every machine's vault events. |
| Blocks (`GET /v1/blocks`, `POST /v1/blocks`) | Global list of all blocked machines/runs and block creation/lift authority | **hide** | Caller-scoped read only via gate `GET /v1/agent/blocks` / `scro block list` / MCP `blocks` | Prevents cross-machine visibility; starting or lifting blocks is person-only. |
| Vault ceremonies & probes (`POST /v1/challenges`, `POST /v1/actions`, `POST /v1/relay/{name}`, `POST /v1/check-key`) | Passkey ceremonies, vault mutations, gate relay, and live provider key checks | **hide** | None | Passkey-gated and read-cookie-gated vault authority. |
