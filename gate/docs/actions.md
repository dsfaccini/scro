# Actions

The action taxonomy. `packages/core` mirrors this table; this file is the source
of truth for names, default modes and grant caps. Rule patterns match action
names with `*` per dotted segment (`pr.*`).

**Default mode** is what a fresh policy says. **Grants** is the largest grant an
approval may create: `none` means no timed grant can be created, so every
request needs its own approval unless a signed rule allows it. `—` means the
same as `none`.
**Conditions** are the target attributes a rule can match on; some need a
resolver lookup through the proxy process's read-through fetch.

| Action | What | Default mode | Grants | Conditions |
|---|---|---|---|---|
| `read` | Any GET/HEAD outside the locked category, any GraphQL query | allow | 24 h, 100 uses | repo |
| `pr.create` | Open a pull request | allow | 24 h, 100 uses | repo, base |
| `pr.edit` | Title, body, draft state, reviewers requested, Agent Merge turned off | allow | 24 h, 100 uses | repo, base |
| `pr.retarget` | Change a PR's base branch (D19) | allow; `ask` when the new base is the default branch or `release/*` | 24 h, 100 uses | repo, base |
| `pr.close` / `pr.reopen` | Close or reopen a PR | allow | 24 h, 100 uses | repo |
| `pr.update_branch` | Merge the base into the PR head | allow | 24 h, 100 uses | repo |
| `pr.merge` | Merge a PR (REST or GraphQL, any merge method); a chatops merge command freezes the PR's head branch until the PR closes (spar-08 §2) | ask | 24 h, 100 uses | repo, base, sensitive, fork |
| `pr.auto_merge` | Enable auto-merge or add to merge queue; freezes the PR's head branch until the PR closes, or auto-merge is off and the PR is out of GitHub's merge queue (D176, C225), or, for a bot's queue or Copilot's Agent Merge, until the PR closes (C-bot-start-routes) | ask | 24 h, 100 uses | repo, base, sensitive, fork |
| `review.comment` | Submit a COMMENT review, review comments, replies | allow | 24 h, 100 uses | repo |
| `review.request_changes` | Submit a REQUEST_CHANGES review | allow | 24 h, 100 uses | repo |
| `review.approve` | Submit an APPROVE review; a chatops approve command (`@coderabbitai approve`) freezes the PR's head branch until the PR closes (spar-10 §1c) | ask | 1 h, 20 uses | repo, base |
| `review.dismiss` | Dismiss a review; the gate looks up the review's author and the vaulted account (`~SELF`) (C231, C-comment-delete-conditions) | ask | 24 h, 100 uses | repo, author |
| `review.resolve_thread` | Resolve or unresolve a review thread | allow | 24 h, 100 uses | repo |
| `comment.create` / `comment.edit` | Issue, PR, commit and discussion comments | allow | 24 h, 100 uses | repo |
| `comment.delete` | Delete or minimize a comment; the gate distinguishes permanent deletion (`kind: "delete"`) from `minimizeComment` (`kind: "minimize"`) and looks up the comment's author and the vaulted account (`~SELF`) (C-comment-delete-conditions) | ask | 24 h, 100 uses | repo, author, kind |
| `reaction` | Add or remove a reaction | allow | 24 h, 100 uses | repo |
| `issue.create` / `issue.edit` / `issue.close` | Issues, including reopen | allow | 24 h, 100 uses | repo |
| `issue.delete` | Delete an issue | ask | none | repo |
| `label.add` / `label.remove` | Add or remove a label on an issue or PR | allow; `ask` for gate labels | 24 h, 100 uses | repo, label |
| `label.manage` | Create, rename or delete a repo label | ask | 24 h, 100 uses | repo, label |
| `git.push` | Create or update a branch: git push, `createRef`, `updateRef`, `createCommitOnBranch` | allow; `ask` on the default branch and `release/*` | 24 h, 250 uses | repo, branch, forced, sensitive |
| `git.create_object` | Create a blob, tree, commit or tag object in the git database (REST `git/blobs`, `git/trees`, `git/commits`, `git/tags`), or upload Git LFS objects; moves no ref | allow | 24 h, 100 uses | repo |
| `branch.delete` | Delete a branch | allow; `ask` on the default branch and `release/*` | 24 h, 100 uses | repo, branch |
| `tag.push` | Create or move a tag | ask | none | repo, tag, forced |
| `tag.delete` | Delete a tag | ask | 1 h, 20 uses | repo, tag |
| `release.draft` | Create or edit a draft release, upload assets to a draft | allow | 24 h, 100 uses | repo |
| `release.publish` | Publish a release, edit or upload assets to a published release | ask | none | repo, tag |
| `release.delete` | Delete a release or a release asset | ask | none | repo |
| `advisory.write` | Create or edit a repository security advisory, comment on it, or open its temporary private fork; an update that publishes or names collaborators is also the action below that does that (C223) | allow | 24 h, 100 uses | repo |
| `advisory.publish` | Publish an advisory (`state: published`) or request a CVE for it; neither can be undone | ask | 1 h, 20 uses | repo |
| `advisory.collaborators` | Set the users or teams who collaborate on an advisory (`collaborating_users`, `collaborating_teams`); they get its private fork | ask | none | repo |
| `advisory.report` | Report a vulnerability privately to a repo's maintainers | ask | none | repo |
| `workflow.dispatch` | Trigger a workflow run; the approval page shows the workflow file, every input and the commit the ref points to, and compares a ref other than the default branch with it | ask on the default branch; `deny` on any other ref unless a rule names it (D178) | none | repo, workflow, ref |
| `workflow.rerun` | Rerun a workflow run or its jobs; the gate looks up the run's event, workflow and branch or tag (D123, C230) | ask; `allow` when the run's event is `pull_request` | 1 h, 20 uses | repo, workflow, event, tagRun |
| `workflow.cancel` | Cancel a run | allow | 24 h, 100 uses | repo, workflow |
| `workflow.approve` | Approve a fork PR's workflow run | ask | none | repo, workflow |
| `workflow.manage` | Enable or disable a workflow | ask | none | repo, workflow |
| `status.set` | Create a commit status or check run | ask | none | repo, context |
| `bot.invoke` | Make a bot or AI agent act with its own token and the repo's secrets: mention it in a comment, issue, PR or review (a chatops command), assign it an issue or PR, request its review (spar-07 H5), or start it by a route of its own (C-bot-start-routes) | ask | none | repo, bot, command |
| `deployment.create` | Create a deployment or deployment status | ask | none | repo, environment |
| `environment.approve` | Approve or reject a pending deployment | ask | none | repo, environment |
| `secret.write` | Set or delete an Actions, Dependabot or agent secret, or an org private registry; Codespaces secrets are `codespace.access` | ask | none | repo, secret |
| `variable.write` | Set, rename or delete an Actions or Copilot agent variable; the target is the variable, and the approval page shows its value now, the new value and the hosts it names (D178). GitHub's GraphQL has no variables | ask | none | repo, variable |
| `repo.create` | Create a repository | ask | 15 min, 5 uses; scoped to an explicit `owner/*`, `owner/prefix*`, or `owner/name` (none offered on single-request approvals; use grant bundles) | owner |
| `repo.fork` | Fork a repository | ask | none | owner |
| `gist.write` | Create or edit a gist | ask | none | — |
| `repo.settings` | Repo settings, including visibility, topics, merge options | deny | 15 min, 5 uses; applies only when a policy rule asks instead of denies | repo |
| `repo.protection` | Branch protection, rulesets, required checks | deny | 15 min, 5 uses; applies only when a policy rule asks instead of denies | repo |
| `repo.admin` | Pages, environments config, Actions permissions, other repo admin | deny | none | repo |
| `org.admin` | Org settings, members, teams | deny | none | owner |
| `account.activity` | Stars, watches, notifications | allow | — | — |
| `account.write` | User profile, emails, follows | deny | none | — |
| `credential.write` | Create SSH keys, GPG keys, deploy keys, apps, app installation tokens, runner registration, remove or JIT tokens; reset or scope a token; unsuspend an app installation | **locked deny** | — | — |
| `credential.remove` | Delete an SSH, GPG or deploy key; revoke or delete a token or an app authorization (`credentials/revoke` included); delete or suspend an app installation; check an OAuth token (C34) | ask | none | repo |
| `access.invite` | Invite a collaborator or org member, give a team or user access to a repo | **locked deny** | — | repo |
| `access.remove` | Remove a collaborator, a Copilot Space collaborator or a repo from an app installation; delete, decline or cancel an invitation (C34) | ask | none | repo |
| `workflow.token_permissions` | Set the default permissions of the workflow token (`GITHUB_TOKEN`) for a repo or org (C34) | **locked deny** | — | repo |
| `webhook.write` | Create, edit or delete a repo or org webhook | **locked deny** | — | repo |
| `codespace.access` | Any codespaces route, reads included (a codespace GET returns a token) | **locked deny** | — | — |
| `repo.make_public` | Change a repository's visibility to public | **locked deny** | — | repo |
| `repo.delete` / `repo.transfer` | Delete or transfer a repository | **locked deny** | — | repo |
| `write.other` | Any write the classifier does not name, keyed by operation id: `write.other:{operationId}` (D23) | ask | none | repo |

## Gate labels

Default gate label patterns, matched through the gate's fold (case, accents,
compatibility forms and format characters ignored, D189): `safe-to-test`,
`safe to test`, `ok-to-test`, `lgtm`, `approved`, `automerge`, `auto-merge`,
`ready-to-merge`, `deploy*`, `release*`. The person edits this list per policy.

Merge labels are gate labels a merge bot merges a PR on (Mergify, Kodiak,
Prow, bors): `automerge`, `auto-merge`, `ready-to-merge`, `approved` and
`lgtm` in every policy, and those the person adds to the policy's merge
labels in the editor. Once the gate lets one be added to a PR, by approval,
grant or rule, it freezes the PR's head branch at the head the PR has then,
like an auto-merge (spar-10 §1b): pushes to it, merges into it, and updates or
retargets of the PR are denied until the label is gone from the PR, the PR
merges or closes, or the person unfreezes it with a passkey that unlocks. A merge label
on an issue freezes nothing; on a new issue or PR, which has no number yet, it
is denied. An agent's proposal may add a merge label alongside other edits,
or drop one as its own single-edit proposal (reviewed in red).

## Chatops commands

A comment, issue body or PR body that contains a chatops command, mid-line
and in quoted lines too, compared through the gate's fold and however
whitespace is spelled, is also classified as the action the bot performs (D25,
D136, D189, D191). Each command has a match (C187): `anywhere`, the default,
matches its letters anywhere, inside a longer word too; `word` matches only
where no letter, digit, `-`, `_` or `/` touches the command on either side.
Markdown never hides a `word` command: a backtick, `>` or bracket only ends
the word. The default policy makes `/gemini` `word`, because the Gemini Code
Assist app parses its commands, so a docs link such as
`https://ai.google.dev/gemini-api` asks for nothing; every other default
matches anywhere, since a repo's workflow may test it with `contains()`.
Changing a command from `anywhere` to `word` loosens the policy: the review and
the vault page list it with its effect, and the person confirms the loosening
when signing. A command may also carry an owner-signed `wordRepos` list of
exact `owner/name` repos where it matches only as a whole word and skips
single-line inline backtick code spans, leaving fenced code blocks, unclosed or
backslash-escaped backticks and every other repo untouched
(C-chatops-word-repos). On the policy page, chatops discovery offers adding a
repo to `/deploy`'s `wordRepos` when `/deploy` is in the policy and no
default-branch workflow tests `/deploy` or fails closed as unreadable or
any-text (with a warning that discovery reads the default branch only, so a PR
branch workflow or external GitHub App could still read raw comment text);
agent proposals cannot add or widen `wordRepos`. For a
`bot.invoke` command the default policy matches as a word (`/gemini`, whose bot
parses its own commands), `SetChatopsMatch` to `word` signs as a plain loosening
(C211). For any other command it lets an agent start a workflow that tests the
text with `contains()`, so a proposal making it must carry only that one edit
and shows in red under "Only you can make this change" until confirmed. A signed
policy keeps each command's match until the person signs a change.
Defaults: `/deploy` → `deployment.create`; `/merge`, `bors r+`, `bors r=`,
`bors merge`, `bors retry`, `@dependabot merge`, `@dependabot squash and merge`
→ `pr.merge`; `@mergifyio queue` → `pr.auto_merge`; `/lgtm`, `/approve`,
`@coderabbitai approve` → `review.approve`; `/ok-to-test` →
`workflow.approve`; `bors try` → `workflow.dispatch`. The person edits this
list per policy. A command that dispatches names no ref, so the default
policy denies it (D178).

The AI agents and review bots that act when mentioned are chatops commands
too, each `bot.invoke` (spar-07 H5): `@claude`, `@copilot`, `@codex`,
`@coderabbitai`, `@sourcery-ai`, `@gemini-code-assist`, `/gemini`,
`@devin-ai-integration`, `@cursor`, `@mergifyio`, `@dependabot` and
`@renovate`. A text with a merge or approve command also carries the bare
mention, so `@dependabot merge` is both `pr.merge` and `bot.invoke`.

The approval page shows the whole text each bot reads, above the decision
(persona-02 §1): the comment, issue, PR or review body that carries the
command, with a count of the invisible characters the page cannot show. An
assignment or a review request sends no text, so the page shows the issue or
PR title and body as GitHub has them when the agent asks; when the gate cannot
look them up, it denies instead of asking. A standing deny keys on the bot,
not the text, so the same bot told anything otherwise worded stays denied.

An `anywhere` command that a posted text carries only inside a longer word,
with a letter, digit, `-`, `_` or `/` on its left at every place it appears,
as in a path, a URL or an email address, still asks (C445). The agent's
message then names the command and that word, at most 20 characters on each
side of the command. The approval page, which shows the whole text, says only
that the command is inside a longer word. When the command merges, queues or
approves a PR, approving still freezes the PR's head branch, and both the
approval page and the agent's message say so. Glue on the right alone gets no
such note: it can be the command's argument (`bors r=alice`), a longer login
of the same bot (`@copilot-swe-agent`) or another slash command.

On a confirmed non-PR — a new issue, a GraphQL `updateIssue` or `addComment`
on an issue, a discussion or commit comment, or a dual endpoint (REST
`issues/update`, REST `issues/create-comment`, GraphQL `updateIssueComment`)
whose pull request lookup reports no such pull request — a PR-only command
(`pr.merge`, `pr.auto_merge`, `review.approve`) emits `bot.invoke` with `bot`
set to that command, no `command` target and no frozen branch, so workflows on
issues still ask without failing on a missing PR base. Known non-PRs skip the
pull request lookup; dual endpoints still run it to tell an issue from a PR,
and fail closed when the repo is missing or the lookup fails. REST
`issues/update-comment` has no PR or issue number in its path, runs no pull
request lookup, and stays fail closed. A new PR still emits the PR action and
is denied because it has no PR number to freeze.

A `bot.invoke` names the bot (`bot`, the command that matched: `@coderabbitai`,
`/gemini`; `@login` for an account no command names) and what the request
tells it (`command`): for a text that is nothing but the mention and one to
four plain words on one line, those words, lower-cased (`@coderabbitai review`
is `review`); `assign` or `review request` for an account. Any other text has
no command: a bot reads it as free instructions. A rule may name both, so
`allow bot.invoke` on `acme/web` with `bot: "@coderabbitai"` and
`command: "review"` lets that exact comment through while every other text to
the bot, `@coderabbitai approve` included, still asks (persona-03 §4). A
`command` condition is an exact value, never `*` or a prefix, and never matches
a text without a command. The approval page of such a bot command links to a
draft of that rule, which the person reviews and signs; an agent can also
propose it on its own (one edit per proposal), reviewed in red under "Only
you can make this change".

An account that a request assigns an issue or PR to, or asks for a review,
reads as the text `@login`: assigning `Copilot` or `copilot-swe-agent[bot]`
matches `@copilot`. A GitHub App's account (`…[bot]`) that matches no command,
a GraphQL `botLogins` or `botIds` entry, an assignee id that is not a user's
(`BOT_kgDO…`), and `agent_assignment` (the Copilot coding agent) are
`bot.invoke`. An `agent_assignment` with any content, such as custom
instructions, has no `command`; on an issue the approval page lists the field
as not shown. To make the gate ask before someone else's bot, add its mention
to the list. A user account by GraphQL id is not looked up, so a machine user
the list names is caught by login only.

Some REST routes start a bot by themselves (C-bot-start-routes). Each is a
`bot.invoke`:

| Route | `bot` | `command` |
|---|---|---|
| Request a Copilot code review; also `pr.edit`, as any review request is | `@copilot` | `review request` |
| Enable or change Agent Merge; also `pr.auto_merge` with the same `command` | `@copilot` | `agent merge` |
| Run an automation | `@copilot` | `run automation {id}`; none when the request adds a `context` |
| Start an agent task; also `git.push` to its `head_ref`, when it names one | `@copilot` | none |
| Assign a code scanning or Dependabot alert to a bot; also `write.other`, as any alert update is | the bot | `assign`; none when `agent_assignment` tells the agent more |
| Send code scanning alerts to agentic autofix | `@copilot` | `agentic autofix` |
| Trigger a Dependabot version update, of one entry or a multi-ecosystem group | `@dependabot` | `version update` |

What an automation, autofix or version update works from is on GitHub: the
automation's stored instructions, the alerts, `dependabot.yml`. The approval
page names it and does not show it. The page shows as a bot text what the
request itself tells the bot: a `context`, a task's `prompt` or
`custom_instructions` for an alert. Such free text has no `command`, so a rule
for one command never covers it.

Agent Merge freezes the PR's head branch until the PR closes, and GitHub's
auto-merge state never ends that freeze. The freeze stops the agent's pushes,
not Copilot's own, and the approval page says so. Turning Agent Merge off is
`pr.edit`, and the freeze stays.

## Loophole warnings

A rule that allows one of these actions shows its loophole warning on the
policy page, proposal reviews, and the vault page's policy ceremony (C36,
C-loophole-warnings-policy-only); grants and approval ceremonies omit unsigned
loophole warning lines: each can hand
the repo's secrets or a workflow token to a run or a bot, which then act
outside scro. `actions.ts` holds the risk and the narrower alternative of
each.

A grant shows only what it leaves open (`grantLoophole`, C278). Every rerun
grant keeps out a tag's run, so one that names the workflow and the trigger
shows no warning for a `pull_request` run, and the risk alone for any other
trigger. The vault page shows the warning of the grant chosen on the approval
page, the only grant it offers (C287), and none for approve once.

| Action | Risk | Narrower alternative |
|---|---|---|
| `git.push` | a pushed branch can change a workflow that runs on push | named repos and an agent branch prefix such as `agent/*`; the workflow scan lists the secrets such a push reaches |
| `tag.push` | a pushed tag can trigger release or publish workflows with the repo's secrets | allow only non-release tags with `forced: false` so moving an existing tag or pushing a release tag (`v*`) still asks |
| `workflow.dispatch` | the run gets the secrets and a workflow token | name the repo, the workflow and the ref |
| `workflow.rerun` | the rerun gets them again | name the workflow and the event `pull_request`, else `tagRun: false`, so a tag's run still asks |
| `workflow.approve` | a fork's code runs with a workflow token and the secrets the workflow hands it | name the repo and the workflow |
| `bot.invoke` | the bot acts with its own token and the repo's secrets | name the bot and the exact command |
| `deployment.create` / `environment.approve` | the environment's secrets go to the run | name the repo and an environment that is not a production one |

## High-impact actions

An agent's proposal can carry a high-impact change (revising D177 and C284),
but a proposal holding one may carry only that one edit so it never hides
inside a larger proposal; the proposal review shows it in red under "Only you
can make this change", keeping the sign button disabled until the person
ticks "I reviewed the changes in red and want them". This covers making
`allow` any of: `pr.merge`, `pr.auto_merge`, `review.approve` (an agent's
approving review counts as yours for branch protection), `git.push` on the
default branch or `release/*`, `tag.push`, `tag.delete`, `release.publish`,
`release.delete`, `advisory.publish`, `advisory.collaborators`,
`deployment.create`, `environment.approve`, `secret.write`, `variable.write`,
`workflow.dispatch`, `workflow.rerun` of a run that `pull_request` did not
trigger, `workflow.approve`, `workflow.manage`, `status.set`, `bot.invoke`,
`credential.remove`, `access.remove`, and every locked action (though locked
actions stay `deny` in every policy), as well as making `label.add` or
`label.remove` of an ask label `allow`, dropping an ask label or a merge
label, dropping a chatops command (to remap one, drop it in its own proposal
first, then add the new mapping once signed), or changing a chatops command
other than `/gemini` to `word`. Bundling any of those with another edit, or
sending a proposal past the diff work budget, is refused with 400.
`highImpactActions` in `packages/core/src/github/actions.ts` holds the action
list, and `scro policy actions --json` marks each one `highImpact`.

## Why some defaults are not obvious

- `status.set` is `ask`: a commit status can fake a required check and unblock
  a merge.
- `credential.write` is locked: a new SSH key or token gives the agent access
  that never passes through the proxy process again.
- `workflow.token_permissions` is locked: raising the workflow token's default
  permissions hands every later run more access (C34).
- `credential.remove` and `access.remove` ask: a delete, revoke, suspend or
  cancel hands out nothing, since GitHub permissions hold no deny, but it can
  break whatever used the key, token or access (C34).
- `repo.create`, `repo.fork` and `gist.write` are `ask`: each can publish
  private code.
- `branch.delete` is `allow` off the default branch: `gh pr merge
  --delete-branch` deletes the head branch right after an approved merge.
- `advisory.write` is `allow` in a listed owner's repo: a draft advisory, its
  comments and its private fork stay among the repo's maintainers, the
  advisory's collaborators and its reporter. Publishing it or requesting its
  CVE makes it public for good, so `advisory.publish` asks, and a grant covers
  every advisory of the repo, since the gate keeps no advisory as a target.
  A collaborator gets the private fork, so `advisory.collaborators` asks. An
  update that does several of these is each action, so the strictest decides.
  No GitHub Actions event fires on an advisory, so its text carries no chatops
  command (C223).
- `advisory.report` asks: it sends text to another repo's maintainers.
- `release.draft` is `allow`: `gh release create` uploads assets to a draft,
  then publishes. Only the publish needs the person. The publish pins the
  commit its tag will point to and the draft's assets, and the re-check denies
  it when either changed after the approval (D198).
- `workflow.dispatch` off the default branch is `deny`: the run uses the
  workflow file and every script it calls as that ref has them, with the
  workflow's secrets, and the agent pushes freely to any other branch. A rule
  that names the ref (`ref: release/*`) lets it ask or pass; a rule that names
  only the repo does not. A dispatch pins the commit its ref points to when
  the agent asks, and the re-check denies it when the ref moved before it
  went out (spar-10 §1a), so a push while the person reads, or after a late
  approval, never runs on the approved dispatch.
- A dispatch's inputs are part of what the person approves or denies
  (persona-02 §1): a deny of `dry_run=true` stands for those inputs only, and
  a grant covers the same inputs only. `gh workflow run` names the workflow
  by its id, which the gate looks up for the file name the policy's `workflow`
  condition matches. A `repository_dispatch` names no workflow, so a rule with
  a `workflow` condition denies it wherever the rule's other parts match: a
  rule the gate cannot check denies.

## Rerun, review and comment conditions

A run without a workflow file, as CodeQL default setup's (`event: dynamic`),
names its workflow by the last part of the path GitHub gives it: `codeql` for
`dynamic/github-code-scanning/codeql`. No workflow file has such a name, since
a file ends in `.yml` or `.yaml`, so a rule naming a file never matches it
(C247). A rerun of a job, a check run or a check suite names no run the gate
can look up and denies; `gh run rerun <run-id>` reruns its workflow run.

`tagRun` says whether the run a `workflow.rerun` repeats ran on a tag, as a
tag push's or a release's run does: such a rerun can publish the tagged
commit again (C230). It is an exclusion, like `forced`: a rule names it as
`false` to keep a tag's run out, and asks when the gate cannot tell. The run's
check suite names its branch or tag; for a branch, the gate also looks for a
tag of the same name, and a run on a branch that shares a tag's name counts
as a tag's run. `allow workflow.rerun` on `acme/web` with `tagRun: false`
lets every rerun there through but a tag's. A "Stop asking" rule for a rerun
names `tagRun: false`. An agent can propose a rule that allows a rerun of a
run `pull_request` did not trigger (with `tagRun: false` or without) as a
single-edit proposal, and the proposal review shows it in red under "Only you
can make this change" until the person confirms; "Stop asking" on a rerun's
approval also drafts one. The policy editor's form has no field for an
exclusion.

`author` names who wrote the review a `review.dismiss` dismisses (C231) or the
comment a `comment.delete` deletes or minimizes (C-comment-delete-conditions):
the login, matched ignoring case, with `*` for a prefix, `~BOT` for any GitHub
App's account (`name[bot]`), or `~SELF` for the vaulted GitHub account of the
repository's owner. `allow review.dismiss` with `author: "~BOT"` lets an agent
dismiss a bot's review while a person's still asks; `allow comment.delete` with
`author: "~SELF"` lets an agent act on the vaulted account's own comments while
other people's still ask. A rule naming an author denies a request whose author
the gate could not look up, and a rule naming `~SELF` denies when the gate
could not look up the vaulted account, while rules without an `author`
condition are unaffected (defaulting to `ask`).

`kind` on `comment.delete` distinguishes permanent comment deletion (`"delete"`,
covering REST comment deletes and GraphQL `deleteIssueComment`,
`deletePullRequestReviewComment` and `deleteDiscussionComment`) from reversible
hiding (`"minimize"`, GraphQL `minimizeComment`) (C-comment-delete-conditions).
A policy can combine `kind` and `author`, for example allowing `kind:
"minimize"` (or `kind: "delete"` with `author: "~SELF"`) while keeping
permanent deletion of other people's comments on `ask`.

## Grants beyond the cap

A grant covers the approved target; the same kind of target on any issue or
PR, fork PRs and PRs opened later included; or the whole repo, when the
person widens it (D26). The approval page offers only the widths that cover
more than the narrower one, and the person can revoke a grant on the activity
page. Some grants are narrower than the cap says (D121):

- A gate label's add or remove gets only the grant for this PR, and none on a
  PR whose head branch is in a fork, or that the gate could not look up: a
  wider grant would let the agent put `safe-to-test` or `automerge` on any
  PR, a stranger's fork PR or one it opens later from another account, and
  on a fork's PR every push to the fork would run or merge under the label
  (spar-10 §2).

- `pr.merge`, `pr.auto_merge`, a `git.push` to the default branch or
  `release/*` and `tag.push` never get a whole-repo grant: across the repo,
  only a rule the person signs allows them without asking, and a proposal
  adding one must carry only that one edit, shows in red and waits for explicit
  confirmation before signing (C-github-grant-scoping).
- A merge grant covers this PR's base, any PR into it but one from a fork;
  an auto-merge grant this PR at any head or any PR into its base; a
  default-branch push grant this branch at any commit, never a force push.
  Every newly offered merge, auto-merge and `git.push` grant keeps out
  sensitive paths; older signed grants without `sensitive: false` remain valid
  until they expire (C-sentence-approval-form, C-github-grant-scoping).
- `tag.push`, `workflow.dispatch` and `status.set` have grant cap `none`
  because each pins its commit (`tag` and commit for `tag.push`, `ref` and
  commit for `workflow.dispatch`, commit and `state` for `status.set`), so a
  grant could only let the same change through again. They still offer a "Stop
  asking" rule (C-github-grant-scoping).
- An `advisory.publish` grant covers every advisory of its repo: the gate
  keeps no advisory as a target (C223).
- A `repo.create` grant caps at 15 min and 5 uses, requires `wholeRepo: false`
  with empty `targets`, and scopes strictly to an explicit `owner/*`,
  `owner/prefix*`, or `owner/name` (never `*` and never a glob in the owner);
  prefix and exact scopes fail closed when a request names no valid repo slug.
  Single-request `repo.create` approvals offer no grant, and none of
  `repo.create`, `repo.settings`, or `repo.protection` offers `wholeRepo`
  widening or a "Stop asking" rule. `repo.settings` and `repo.protection` keep
  `deny` by default, cap at 15 min and 5 uses when a policy rule asks instead
  of denies, and require an exact `owner/repo` (C-repo-scaffolding-grant-caps).
- Every `git.push` grant keeps out a force push, and every `workflow.rerun`
  grant a rerun of a tag's run (C230, C251). A grant or rule with an
  exclusion covers only a request whose fact the gate read: a push whose
  ancestry it could not tell, a PR whose files it could not list, or a rerun
  whose run it could not tell from a tag's, asks.
- A request that its grant's exclusions would keep out, or whose fact the
  gate could not read, gets no grant, and the approval page says why
  (C-grants-cover-their-request). The first push of a new branch is one such
  request, and so is a push of commits GitHub does not have yet: the gate
  cannot compare them. Commits pushed to another branch first can be compared.
- A rerun of a run GitHub names no branch for, as a fork PR's run or a run
  without a workflow file, gets no grant (C256): a grant would keep no
  branch, so it would cover the workflow on every branch, and the gate cannot
  tell such a run from a tag's.
- An action a chatops command triggers gets no grant: the bot acts later, on
  whatever it finds then. A label rename (`label.add` with `renamedFrom`) gets
  none either.
