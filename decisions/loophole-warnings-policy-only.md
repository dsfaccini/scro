- C-loophole-warnings-policy-only [approvals] Loophole warnings show on policy-change views and grant-bundle ceremonies only, not on single-request approval screens, single timed-grant views, or single-request vault page approval ceremonies — keeps single-request decisions focused on what the request does and reduces alarm fatigue. (partly superseded by C-grant-bundles)

Partly supersedes C36, C278 and C287:
- Vault page approval ceremonies (`approval.begin` via `approvalContext`) no longer emit `grantLoopholeContext` lines.
- Approval decision views drop the `loophole` badge and loophole text on let-through exclusions; `Now → Allowed for now` drops `LoopholeWarnings` from live timed grants.
- Policy-change views keep loophole warnings intact: `PolicyView`, `ProposalEdits`, `AwsPolicyPanel`, `JsonPolicyPanel`, `ReviewAndSign`, `vault/policy.ts` (`policy.begin`), and `scro policy show` (C401).
- Existing signed `loophole:<action>` facts inside non-GitHub intent payloads remain unchanged to preserve canonical intent bytes and `proxy/docs/testdata/render-model.json` vectors.
