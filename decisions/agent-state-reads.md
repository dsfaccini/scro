- C-agent-state-reads [agent-api] expose per-gate policyVersions in whoami and caller-scoped grants and blocks reads across /v1/agent/*, CLI and MCP — agents need read-only visibility into active policies, timed grants, standing denies and own frozen branches without exposing secrets, passkey/session state, other machines' records or decision authority.

Details:
- `GET /v1/agent/whoami` returns `policyVersions` across all policy-bearing gates (`Gates` with `hasPolicy`) alongside backward-compatible `policyVersion` for GitHub.
- `GET /v1/agent/grants[?gate=…]` (`scro grant list`, MCP `grants`) returns active timed grants covering `call.agentId` and `groupOf(call.instanceId)` (machine-wide grants plus the caller's own session group / run only), soonest-expiring first.
- `GET /v1/agent/blocks` (`scro block list`, `scro branch list`, MCP `blocks`) returns caller-scoped machine/instance blocks, active standing denies opened by `(call.agentId, call.instanceId ?? null)`, and frozen GitHub branches triggered by `call.agentId` (omitted when the caller holds no GitHub credential or runs as a `jwt:` cloud-job instance, and omitting `unfreezeAsked.by`).
- `GET /v1/agent/proposals[?gate=…]` (`scro policy proposals --gate`, MCP `proposals` with `gate`) filters proposals to one policy-bearing gate.
- Full Gate + Vault UI expose/hide security audit lives in `docs/design/agent-state-audit.md`.
