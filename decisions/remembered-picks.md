- C-remembered-picks [approvals] scro remembers the newest signed grant per kind `(agent, action, repo, width, kept targets excluding PR/commit/exclusions)` for 7 days and offers its width, minutes and uses (clamped to the active width's cap) in the approval page's `Last` bar, without ever preselecting a timed grant. — Saves repeat tuning without turning the reflex approve-once tap into a grant.

- Stored in `remembered_picks` (migration `0048_remembered_picks.ts`) at `approval.finish` only when a passkey assertion signed the grant and the grant stays live.
- Exclusions the person let through are never remembered: the kind uses the base width key.
- Option 1 ("This request only") stays picked on every open (revising nothing in C192; `Q4 = No`).
- Expires after 7 days on read; forgotten immediately on End (`person`), a deny covering that remembered width, a whole-machine block, or the person tapping Forget (`POST /api/remembered-picks/forget`, session-only; no agent API route).
- `GET /api/remembered-picks` is session-only for Settings.
