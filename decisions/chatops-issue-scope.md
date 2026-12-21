- C-chatops-issue-scope [classify] On a confirmed non-PR, a PR-only chatops command emits `bot.invoke` (no `command` target, no frozen branch) so `issues` workflows still ask without failing on a missing PR base; a PR's longer-word match keeps asking and freezing with a warning — skipping a freeze breaks D176/spar-08 §2. Partly supersedes gate D191 and gate D243.

Details:
- GitHub Actions `contains()` is a raw, case-insensitive substring test, so default slash commands other than `/gemini` stay `match: "anywhere"` (C187).
- Known non-PRs (REST `issues/create`, `repos/create-commit-comment`, `repos/update-commit-comment`; GraphQL `createIssue`, `updateIssue`, `addDiscussionComment`, `updateDiscussionComment`) skip `resolver.pullRequest`. GraphQL `addComment` checks its memoized `resolver.node` type (`"Issue"`).
- Dual endpoints (REST `issues/update`, `issues/create-comment`; GraphQL `updateIssueComment`) still call `resolver.pullRequest(repo, pr)` to tell an issue from a PR and emit `bot.invoke` only when the lookup fails with `reason === "not-found"` and `detail === "no such pull request"` (missing repo or unavailable lookups fail closed with `unresolved: ["base"]`).
- `PATCH /repos/{owner}/{repo}/issues/comments/{comment_id}` (`issues/update-comment`) has no `pr` target, runs no `pullRequest` lookup, and stays fail closed (`unresolved: ["base"]`).
- New PRs (`POST /pulls`, GraphQL `createPullRequest`/`revertPullRequest`) still emit the PR action and still deny in `freezesFor` because there is no PR number to freeze (D243).
- Leaving `command` unset on the emitted `bot.invoke` ensures rules conditioned on a bot `command` never match free text.
- On a PR, `longerWord` for a freezing `BotCommand` (`botCommandFreezesPr`) still creates a frozen branch (skipping it would let an attacker push after approving a `contains()` match) and both `longerWordFact` and `longerWordNote` state that approving freezes the PR's head branch.
- `gate/DECISIONS.md` D266's comparison to a bot command naming no PR now partly disagrees with this decision on confirmed non-PRs.
