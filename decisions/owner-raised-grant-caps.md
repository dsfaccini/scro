- C-owner-raised-grant-caps [policy] Every grant cap records a one-sentence `capReason`. Unless a cap is fixed, the owner may raise a timed action's up to 24 h on the policy page as a loosening change; agent proposals raising above the built-in cap are refused. — Explains caps on screen and lets the owner avoid signing a permanent rule just to exceed 1 h. (partly superseded by C-polar-gate)

- Every action with `grantCap !== "none"` across all seven gates defines `capReason`, exposed in `ApprovalOptions.forAWhile.capReason` and `scro policy actions --json`.
- `grantCapsIssue` allows overrides up to `{minutes: max(builtIn.minutes, 1440), uses: max(builtIn.uses, 250)}` on timed actions, and none above the built-in cap where `fixedCap` is set; locked actions and actions with built-in cap `none` can never be raised.
- `grantCapForWith` accepts an optional width so `workflow.rerun` `anyWorkflow` gets `24 h / 20 uses` while other rerun widths keep `1 h / 20 uses`; lowering below the built-in cap lowers every width.
- `raisedGrantCapIssue` makes every gate's `agentProposalIssue` return `kind: "grant-cap"`, which `createProposal` always refuses with HTTP 400 (owner-only, even as a single edit).
- Policy diffs already mark raised caps as `loosens: !capWithin(after, before)` (revises D54 for owner-signed versions only).
