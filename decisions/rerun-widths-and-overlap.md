- C-rerun-widths-and-overlap [grants] Workflow reruns gain `anyWorkflow` (this open same-repo PR, 24 h / 20 uses) and `anyRef` (same workflow and trigger on any branch, 1 h / 20 uses), keep `tagRun: false`, drop `owner/*` from Stop asking, and new grants end overlapping grants of the same agent. — So End always changes what happens next and rerun grants match the PR or workflow the person meant.

- `ScroWorkflowRun` reads `workflow { name resourcePath }` and `checkSuite.matchingPullRequests(first: 10)` keeping `pr` only when exactly one open PR has its head repository equal to `repo`.
- A fork PR run without a branch still gets no grant (`G2`).
- `workflow.rerun`'s `pr` is a context target on that action only: a PR closing between ask and tap does not fail an approve-once, while a grant that keeps `pr` still requires it.
- `grantOverlaps` replaces `grantContains` in `containedYeses` so two overlapping rerun grants (`anyWorkflow` and `anyRef`) never stay active together; each replaced grant is named in "Replaces: …" before the tap (revising C243).
- `workflow.rerun` Stop asking drops the `owner/*` reach because workflow filenames belong to one repository (`N3`).
