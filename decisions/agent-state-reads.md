- C-agent-state-reads [agent-api] expose per-gate policyVersions in whoami and caller-scoped grants and blocks reads across /v1/agent/*, CLI and MCP — agents need read-only visibility into active policies, timed grants, standing denies and own frozen branches without exposing secrets, passkey/session state, other machines' records or decision authority.

Details:
- `GET /v1/agent/whoami` returns `policyVersions` across all policy-bearing gates (`Gates` with `hasPolicy`) alongside backward-compatible `policyVersion` for GitHub.
- `GET /v1/agent/grants[?gate=…]` (`scro grant list`, MCP `grants`) returns active timed grants covering `call.agentId` and `groupOf(call.instanceId)` (machine-wide grants plus the caller's own session group / run only), filtered strictly to gates held in `X-Scro-Agent-Credentials` (and for `mcp`, to grants whose `scope.credential` is held, failing closed if missing), soonest-expiring first.
- `GET /v1/agent/blocks` (`scro block list`, `scro branch list`, MCP `blocks`) returns caller-scoped machine/instance blocks, active standing denies opened by `(call.agentId, call.instanceId ?? null)`, and frozen GitHub branches triggered by `call.agentId` (matched case-insensitively, omitted when the caller holds no GitHub credential or carries a non-`fw:` instance id such as `jwt:`, and omitting `unfreezeAsked.by`).
- `GET /v1/agent/proposals[?gate=…]` (`scro policy proposals --gate`, MCP `proposals` with `gate`) filters proposals to one policy-bearing gate.
- Full Gate + Vault UI expose/hide security audit lives in `docs/design/agent-state-audit.md`.
