---
name: github-filing
description: "Protocol for filing GitHub issues and opening pull requests on scro: duplicate and sibling-issue search, PR-group batching, label taxonomy selection, and issue cross-linking. Load before running gh issue create or gh pr create, and before implementing a small issue that may batch with sibling open issues. Skip for checking CI, reading PR comments, resolving review threads, or merging an existing PR."
---

# GitHub issue and PR filing protocol

Keep the issue tracker deduplicated, labeled, and cross-linked, and keep pull
requests cohesive instead of fragmented into micro-PRs.

- Issues on `dsfaccini/scro` are public. Replace any setup line, env file,
  token, key, or credential with `<redacted>` before posting.
- Report a security vulnerability privately as `SECURITY.md` says, never in an
  issue.
- External contributors open issues rather than pull requests
  (`CONTRIBUTING.md`).
- Apply any repository-local issue, pull request, label, hierarchy, or citation
  rules from `AGENTS.md` alongside this protocol.

## Pre-flight context

Before filing an issue or opening a pull request, inspect the repository's
current labels, open issues, and open pull requests.

Run the bundled REST-only helper when available:

```sh
.agents/skills/github-filing/gh-preflight --query "<keywords>"
```

Pass `--repo OWNER/REPO` when running outside the target checkout, or
`--label <label>` to narrow open issues by area. When `gh-preflight` cannot
run, run `gh label list --limit 100`, `gh issue list --state all --search "<keywords>"`,
and `gh pr list --state open`.

## Filing an issue

### 1. Deduplicate before creating

- Search open issues, recently closed issues, and open pull requests using
  concrete domain keywords and affected file or subsystem names.
- When an open issue already covers the problem or request, add a comment with
  your new evidence or scope details instead of opening a second issue.
- When a closed issue fixed an earlier form of the problem or left a follow-up,
  open a new issue and link the prior issue (`Regressed since #N` or
  `Follow-up to #N`).

### 2. Scan sibling issues and record batch candidacy

- Check open issues in the same area label or subsystem for work touching the
  same files, schemas, or user surface.
- Include a `## Related & batching` section in the issue body so the next
  contributor or maintainer can group related small fixes into one cohesive
  pull request instead of opening isolated micro-PRs.
- Use this output format:

```markdown
## Related & batching
- Related: #123 (same classifier file), #127 (companion UX copy)
- Batch candidate: Can batch with #123 in one PR (same package and risk tier).
```

- When the issue must land on its own, state why in one clause (for example:
  `Standalone: auth boundary change requiring independent review and rollback`).
- When a sibling open issue already exists and clearly benefits from knowing
  about the new issue, add a one-line cross-reference comment on that sibling
  issue.

### 3. Label from the repository taxonomy

- Pick labels strictly from `gh label list --limit 100` (or `gh-preflight`
  output). Never invent a label or copy an unverified template label.
- Apply every matching axis the repository defines: type (`bug`, `feature`,
  `docs`, `preset`, `ux`, `hardening`), area (`area:*`), and provider
  (`provider:*`).
- Omit `--label` when your account lacks triage or write permission on the
  repository.

### 4. Write a cold-pickup body and link hierarchy

- State the observed problem or goal, grounded in verified behavior or code.
- Cite affected code or docs by filepath and symbol name.
- State a checkable done condition or reproducer so another session can verify
  the fix without guessing.
- When holding repository write access, apply any post-creation hierarchy step
  from `AGENTS.md` (such as linking the new issue as a GitHub Sub-issue under
  its matching pinned epic) immediately after `gh issue create` prints the
  issue number.

## Opening a pull request

This section applies to maintainers opening branches against `main`.

### 1. Batch cohesively before coding or opening

- Before starting work on a small fix or follow-up, check open issues in the
  same area label or subsystem.
- Batch 2 to 4 closely related small issues into one pull request when they
  share the same files or subsystem, carry the same risk and review tier, and
  stay clear to review as one unit.
- Fold trivial follow-ups (1- to 5-line doc fixes, lint-baseline tightenings,
  same-file edge cases) into an active or adjacent pull request in the same
  subsystem rather than opening standalone micro-PRs.
- Keep a change in its own pull request when batching mixes unrelated
  subsystems, crosses review or security tiers, requires different reviewers,
  or complicates rollback.
- Open a standalone small pull request without waiting when it unblocks CI,
  fixes an urgent bug, or has no adjacent work in flight.

### 2. Check open pull requests for overlap

- Inspect `open_prs` from `gh-preflight` (or `gh pr list --state open`) before
  opening to confirm no open pull request already covers the same issue or
  edits the same files concurrently.

### 3. Label the pull request accurately

- Pass `--label` flags from `gh label list` matching the pull request's type,
  area, and provider, mirroring the labels of resolved issues where applicable.

### 4. Link every resolved, partial, and follow-up issue

- Use `Closes #N` or `Fixes #N` for every same-repo issue the pull request fully
  resolves.
- Use `Part of #N` or `Related #N` for partially addressed issues, parent epics,
  or sibling pull requests. Never use a closing keyword on a partial fix.
- File (using the issue protocol above) or link an existing issue for any
  non-trivial follow-up intentionally left out of scope. Cite that issue in
  the pull request body.

### 5. Write a high-signal pull request body

- State what changed and why, derived from the code and task.
- Include an `## Issues` block using this output format:

```markdown
## Issues
- Closes #123, #127
- Part of #28
- Follow-up: #145 (remaining provider parity)
```

- List deliberate scope choices a reviewer could mistake for an oversight, one
  line each.
- State exact verification commands run with pass/fail results, plus any
  repository-required sections from `AGENTS.md` (such as TLA+ rationale or
  design review screenshots).
