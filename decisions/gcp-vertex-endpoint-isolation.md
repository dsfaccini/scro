- C-gcp-vertex-endpoint-isolation [gcp] Scope vertex.invoke "any model" Stop asking allow rules with when.model "*" (requiring a named model target in allow mode) and omit anyLocation grants on endpoint-only calls — keeps custom deployed Vertex endpoints isolated from model-wide approvals and drops vacuous cross-location grants on regional numeric endpoint IDs.

Implemented in `gate/packages/core/src/gcp/policy.ts` (`conditionMatches`), `gate/packages/core/src/gcp/policy-diff.ts` (`dimensions`), `gate/packages/core/src/gcp/stop-asking.ts` (`vertexDraftCandidates`, `gcpRuleReach`, `gcpRuleChip`), and `gate/packages/core/src/gcp/grant.ts` (`GcpGrantScope`, `gcpGrantWidthIssue`).

- `conditionMatches` in `allow` mode requires `facts.names[key] !== undefined` (or `facts.unknownNames.includes(key)`) even when `pattern === "*"`; `ask` and `deny` rules continue to fail closed when the target is absent.
- `anyModel` and `anyModelAnyLocation` Stop asking drafts emit `when: { model: "*" }`, so they allow any named Vertex model while leaving custom deployed endpoints asking.
- Unscoped `vertex.invoke` project rules (no `when.model`, `when.endpoint`, or `resource`) are labeled `"any model or endpoint"` rather than `"any model"`.
- Endpoint-only `vertex.invoke` calls (`targets.model === undefined`) keep only `exact` and `exactAnyOp` grant widths because numeric Vertex endpoint IDs are regional.
