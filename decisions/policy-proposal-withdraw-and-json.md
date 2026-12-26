- C-policy-proposal-withdraw-and-json [gate] Agents withdraw own open proposals via `POST /v1/agent/proposals/{id}/withdraw` under `(agentId, instanceId)` ownership and atomic CAS, and may propose desired policy JSON lowered server-side into typed edits. — Superseded proposals leave the person's queue without leaking foreign proposals or weakening edit invariants.

### Proposal withdrawal (`#161`)
- `proposals` adds `instance_id TEXT` and extends `status` to include `'withdrawn'` (`0055_proposal_withdraw.ts`).
- `POST /v1/agent/proposals/{id}/withdraw` verifies exact `(agentId, instanceId)` equality against the stored proposer and returns `404` without private proposal details to any non-owner.
- State transitions run atomically inside SQLite transactions with `WHERE id = ? AND gate = ? AND status = 'open' RETURNING id`, so concurrent signing, rebasing, rejecting, and withdrawal settle deterministically and never apply withdrawn edits or revive a withdrawn proposal.
- Retrying withdrawal on an already withdrawn proposal owned by the caller is idempotent (`200`); applied and rejected proposals return `409`.
- Withdrawn proposals leave the pending queue and free an agent's open-proposal slot while remaining counted toward hourly creation rate limits, and render as `withdrawn` distinctly from rejection by the person in proposal history and review links.
- Exposed as `scro policy withdraw <id>` in the CLI and `withdraw_proposal` in MCP.

### Desired policy JSON proposals (`#162`)
- `POST /v1/agent/proposals` accepts `{ gate?, reason, baseVersion, policy }` alongside `{ gate?, reason, edits }`, decoding both the outer envelope and the gate's policy schema with `onExcessProperty: "error"`.
- The server verifies `baseVersion` against the gate's current version in force (`409` on stale base), lowers the delta into existing typed edits (`lowerDesiredPolicy` on each gate's `PolicyPages`), refuses changes that no edit represents (including AWS and GitHub credential maps, unsetting GitHub `readCredential`, `payloadVisibility`, `internalDomains`, and `pg` rules/grantCaps), and runs the lowered edits through the existing edit-count limit, `checkProposal`, `applyEdits`, high-impact single-edit rule, standing denies, and passkey signing review.
- Exposed as `scro policy propose --json-file <path|-> [--base-version V]` in the CLI and `policy` + `base_version` parameters on `propose_policy_change` in MCP.
