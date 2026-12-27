# Approval scopes

The approval page and the vault page now show one sentence whose words are the
choices, and Deny opens its own screen (C-sentence-approval-form). The drawings
and labels below show the earlier layout.

How the approval page offers every reach of a yes that makes sense, and how
it remembers the one the person picks. Nothing here is built. It awaits the
owner's answers to §10, Q1 to Q8; Q1 would revise C227, Q4 C192, and Q7
C243.

It builds on `docs/design/approval-options.md` (C188 to C192) and
`docs/design/in-force-now.md` (C226, C227, C243, C246, C249). Claims about
today's behavior are about `origin/main` at C249.

## 1. The case

buildbox asked to rerun `pydantic-ai-pr-review.lock.yml`, which GitHub names
"CI Review", in `pydantic/pydantic-ai`: a run that a review started
(`pull_request_review`), on `openai-chat-tools-reasoning-gpt5`, the head
branch of #14887 (approval `apr_UryYiPDXeekITdlO`). A rerun of a run that
`pull_request` did not start asks by default and is high-impact
(`gate/docs/actions.md`). Its grant cap is 1 h and 20 uses.

The owner wanted two yeses: this workflow on any branch, and this PR's runs.
What each offered choice allowed, from a throwaway test of
`offeredGrantWidths`, `grantScopeFor`, `grantCovers` and `stopAskingDrafts`
against `defaultPolicy(["pydantic"])`, run for this design and deleted:

| Offered | What it allowed |
|---|---|
| Only this request | this rerun |
| For a while, "This target" | buildbox, 1 h: CI Review reruns of runs a review started, on that branch (`exact` keeps `workflow`, `event`, `ref`) |
| For a while, "Anything in the repo" | buildbox, 1 h: every rerun in the repo, a tag's run included (G1) |
| Stop asking | every agent, from now on: CI Review reruns of runs a review started, on any branch, a tag's run still asking (`workflow`, `event`, `tagRun: false`); or the same in every pydantic repo |

So "this workflow, on any branch" existed only as a policy change for every
agent, under a sentence that did not say so (G3). "This PR's runs" did not
exist: the gate does not know a rerun's PR. `rerunWorkflow` in
`gate/packages/core/src/github/classify/rest-actions.ts` targets the run's
event, workflow file and branch, and the `workflowRun` query in
`gate/packages/core/src/github/read-through.ts` reads no PR.

The case's labels are C192's. `origin/main` renders C227's ("This request
only", "Requests like this, until 18:40", "Requests like this, from now on",
`gate/apps/web/src/server/github/approval-options.ts`), with the same
choices.

Five gaps, found on the way. §8's steps 1 and 2 fix them:

- **G1. A rerun grant keeps out no tag run.** `grantExclusions` in
  `gate/packages/core/src/github/grant.ts` gives `workflow.rerun` no
  exclusion, so "Anything in the repo" covers the rerun of a tag's run, which
  C230 keeps asking in rules because it can publish again. The test: a
  whole-repo rerun grant covers a rerun of a `ci.yml` push run on tag
  `v1.2.0`. Built (C251).
- **G2. A fork PR's run has no branch.** Its check suite's `branch` is null
  (run 45934201262, a `pull_request` run from `saurlax/pydantic-ai`, read for
  this design), so `ref` is absent and "This target" covers that workflow
  and event on every branch and tag. The test: such an exact grant covers
  `main` and a tag's run. Without a branch, `rerunFacts`
  (`exclusion-facts.ts`) cannot tell a tag's run either. Built (C256).
- **G3. The rule's sentence hides its conditions.** For a rerun, "Stop
  asking" reads "may do workflow.rerun on pydantic/pydantic-ai" (`ruleReach`,
  default case): neither the workflow nor the trigger the rule keeps. Built (C257).
- **G4. Option 2 names nothing.** It reads "Requests like this" for every
  action but pushes and merges (`kindLabel`). Its widths sit under "Change
  what still asks", a fold named for exclusions
  (`gate/apps/web/src/components/ApprovalDecision.tsx`), as "This target"
  and "Anything in the repo" (`widthChip`). Its untrue words are fixed
  (C258): the fold reads "Change what it covers" when it holds widths, and a
  rerun's exact chip "This workflow and branch". The layout waits for Q1.
- **G5. "Replaces" can name a grant the new one does not cover.**
  `containedYeses` (`gate/apps/web/src/server/approvals/replace.ts`, C243)
  ends the grants `grantContains` says the new one contains, and
  `grantContains` compares targets, not pins. By it, an "Any branch" push
  grant (`wholeRepo`, which never covers the default branch) contains a
  "push to main" grant, so signing the first ends the second as replaced.
  The test: `grantContains` true, while the first's `grantCovers` of a push
  to `main` is false. It fails closed, one more ask, but the vault page's
  "Replaces: …" line is untrue. Built (C259).

## 2. The axes

**How long.** Once; until a time, under the action's grant cap (a grant); from
now on (a policy version). The three of C227.

**How wide.** What a yes keeps of the request, for one agent, action and
repo: the exact target, a PR, a workflow, a branch, an event, a label, the
repo, the owner's repos.

**Who** is stated, never chosen (in-force-now §5, rule 3). Until a time is
the asking agent's: a grant names one (`GrantScope.agentId`). From now on is
every agent's. A rule can name an agent (`agent` in `Conditions`,
`gate/packages/core/src/github/policy.ts`), but no draft does, and this
design keeps that.

What each length can hold decides which combinations exist:

- **Once** is the request itself. No width.
- **Until a time** is a grant scope: one repo, the targets of `GrantTargets`,
  and the action's pins (`pinnedGrantTargets`). Never the owner's repos
  (approval-options §9).
- **From now on** is a rule: a repo pattern, `owner/*` included, and the
  action's conditions (the Conditions column of `gate/docs/actions.md`).
  `Conditions` has no PR, commit or run, and a rerun has no branch condition.

A width is noise, and left out, when:

- **N1.** It keeps nothing the next narrower one does not, for this request:
  `offeredGrantWidths`' rule today.
- **N2.** It is a rule on something that ends: a PR, a branch.
- **N3.** It names a repo's own file across the owner's repos: a workflow
  file name means one repo's workflow.
- **N4.** It spans things of unlike risk that no one asked to join, such as
  one trigger across unrelated workflows.

## 3. Scopes per action family

Narrowest first. **New** marks what this design adds.

| Family | Until a time | From now on | Left out |
|---|---|---|---|
| `git.push` to the default branch | this branch at any commit (`anyCommit`); sensitive paths excluded (C-sentence-approval-form, C-github-grant-scoping) | `branch ~DEFAULT_BRANCH`, `forced` and `sensitive` false; this repo or the owner's | a PR: it is its head branch (N1); the repo (D121) |
| `git.push` to `release/*` | that branch (`exact`; `release/*` never gets a whole-repo grant, and sensitive paths stay excluded, C-sentence-approval-form, C-github-grant-scoping) | `branch release/*`, as above | a PR (N1); the repo (C-github-grant-scoping) |
| `git.push` outside the listed owners | that branch; any branch but the default or `release/*` (`forced` and `sensitive` excluded, C-github-grant-scoping) | pushes outside your owners, never forced (C192) | listing the owner: the policy page's |
| `pr.merge` | any PR into this base, not from a fork (`anyPr`) | `base ~DEFAULT_BRANCH` (or `release/*`, or any non-default, non-release base with companion `ask` guards), `fork` and `sensitive` false | this PR: a merge happens once; the repo (D121); by label or author: no such condition |
| `pr.auto_merge` | this PR at any head (`anyCommit`); any PR into this base | as `pr.merge` | the repo (D121) |
| `workflow.rerun` of a run `pull_request` did not start | CI Review on #14887 (`exact`, **with the PR**); **any workflow on #14887** (`anyWorkflow`); **CI Review on any branch** (`anyRef`); any rerun (`wholeRepo`). **Each keeps out a tag's run** | CI Review on any branch: `workflow`, `event`, `tagRun: false`, this repo **only** | the trigger across workflows (N4); the workflow on any trigger (N4: CI Review also runs on `workflow_dispatch` and `workflow_run`); a PR or branch from now on (N2); the owner's repos (N3) |
| `workflow.dispatch`, `tag.push`, `status.set` | none (cap `none`; each pins its commit, D121, D203, D264, C-github-grant-scoping) | `tag.push` (new tag): `forced: false` with `tag v*` or non-`v*` tags plus a `tag v*` `ask` guard (moving a tag keeps the exact tag); `workflow.dispatch` and `status.set`: the narrowest rule | a dispatch of the default branch at any commit: §9 |
| `label.add`, `label.remove` (not an ask label), `label.manage` (not an ask label) | this label on this PR; this label on any issue or PR; any label | `label.add`/`label.remove`: the label rule; `label.manage`: any non-ask label with a `~GATE_LABEL` `ask` guard | any label on this PR (N4) |
| An ask label's add, remove or `label.manage` | this PR, its head in the repo (D265, for add/remove); `label.manage` as above | none | every wider width (D265) |
| `review.approve` | this PR; the repo | the narrowest rule (`release/*` for release bases) | — |
| `review.dismiss` | this PR; the repo | the author rule (`~BOT` for a bot reviewer, C231, C518) | one author until a time: §9 |
| `branch.delete`, `pr.retarget`, `comment.delete`, `tag.delete`, `advisory.publish` | as today (`offeredGrantWidths`) | reusable rule (`release/*` base on `pr.retarget`; `tag v*` or non-`v*` tags with a `tag v*` `ask` guard on `tag.delete`) | — |
| A write on an unlisted owner | none | list the owner (C192) | — |
| Cap `none` (`secret.write`, `release.publish`, …), `bot.invoke`, a request with several asks | none | none, but `bot.invoke`'s exact command rule (D277) | everything: `none` means every request needs its own approval |

Only reruns gain widths. Every other family's set is today's, which N1 to
N4 already trim.

### 3.1 The rerun widths

| Width | Keeps | Covers |
|---|---|---|
| `exact` | workflow, trigger, branch, PR | CI Review reruns of runs a review started on #14887 |
| `anyWorkflow` | the PR | every workflow's runs on #14887's head, any trigger |
| `anyRef` | workflow, trigger | CI Review reruns of runs a review started, on any branch |
| `wholeRepo` | nothing | every rerun in the repo |

All four keep out a tag's run (`tagRun: false`). They form no line:

```
             any rerun (wholeRepo)
            /                     \
any workflow on #14887      CI Review on any branch
     (anyWorkflow)                (anyRef)
            \                     /
             CI Review on #14887 (exact)
```

`anyWorkflow` and `anyRef` overlap at "CI Review on #14887", and neither
contains the other. §6.5 says what that changes.

**The PR** is the open PR whose head the run ran on, which the run's check
suite names: GitHub's `CheckSuite.matchingPullRequests`, "a list of open
pull requests matching the check suite" (schema description). Read for this
design: run 45927084740, the case's, gives #14887. Run 45934201262, from a
fork, gives no branch and no PR. So:

- a fork PR's run gets no grant at all (G2). Without a branch its `tagRun`
  stays unknown, and every rerun grant keeps out a run whose `tagRun` is not
  `false` (G1's fix), so no grant could cover the next one. The person
  approves each, as D265 has them do for an ask label on a fork's PR;
- once #14887 closes, its runs name no PR, and a grant for it covers
  nothing. Now says "until 18:40 or #14887 closes", which keeps the row true
  (in-force-now R2).

## 4. Presenting them

### 4.1 Three layouts

Each is the case's decision block under the request header, which all three
share. Words are counted with `wc -w` from "Allow" to "Other ways to say
no", without symbols and brackets.

| | A. Lengths, then named widths | B. Two rows of chips | C. One radio per combination |
|---|---|---|---|
| What | today's three radios; a pick shows its width chips, named for what they keep, unfolded | a "which" row and a "how long" row; combinations that do not exist are disabled | each meaningful length and width its own radio, four beside "This rerun only", the rest under "More ways to allow" |
| Words on the first screen | 29 (today 24) | 33 | 46 |
| Taps to any combination | 2: radio, chip | 2 | 1, or 2 through the fold |
| A pick that does not exist | none | "This rerun" with "Until", "#14887" with "From now on" | none |
| C227's words | kept; widths leave "Change what still asks" | replaced | replaced |

B, first screen:

```
┌──────────────────────────────────────┐
│ Allow                                │
│ [■This rerun] [CI Review on #14887]  │
│ [Any workflow on #14887]             │
│ [CI Review on any branch] [Any rerun]│
│ [■Once] [Until 18:40] [From now on]  │
│                                      │
│ [ Review and approve ]  [   Deny   ] │
│ Other ways to say no ▾               │
└──────────────────────────────────────┘
```

C, first screen:

```
┌──────────────────────────────────────┐
│ Allow                                │
│ ◉ This rerun only                    │
│ ○ CI Review reruns on #14887, until  │
│   18:40                              │
│ ○ Reruns on #14887, until 18:40      │
│ ○ CI Review reruns on any branch,    │
│   until 18:40                        │
│ ○ CI Review reruns on any branch,    │
│   from now on                        │
│ More ways to allow ▾                 │
│                                      │
│ [ Review and approve ]  [   Deny   ] │
│ Other ways to say no ▾               │
└──────────────────────────────────────┘
```

**Recommended: A.** It keeps the words the owner approved in C227, and the
first screen stays three options. A width shows only once the person asked
for more than this request, and no impossible combination is ever on
screen. C shows every choice at once, at the cost of a first screen half
again as long, which grows with each width. In B the person composes two
rows, and for a rerun 9 of its 15 combinations are disabled.

### 4.2 The screens

Phone, 390 wide. Option 1 is picked on every open (C192, kept). The header
is a sketch; of it, only the run's PR is new.

```
┌──────────────────────────────────────┐
│ ‹ Now                         1 of 2 │
│ buildbox wants to                    │
│ Rerun CI Review                      │
│ pydantic/pydantic-ai #14887          │
│ started by a review · Details ▾      │
│                                      │
│ Allow                                │
│ ◉ This rerun only                    │
│ ○ CI Review reruns on #14887, until  │
│   18:40                              │
│ ○ CI Review reruns on any branch,    │
│   from now on                        │
│                                      │
│ [ Review and approve ]  [   Deny   ] │
│ Other ways to say no ▾               │
└──────────────────────────────────────┘
```

"until 18:40" picked. The chips appear in place, narrowest first; the
option's label follows the chip. A rerun's 1 h cap offers two durations,
15 min and the cap, and Other (`durationsUnder`, C-grant-duration-choices):

```
┌──────────────────────────────────────┐
│ Allow                                │
│ ○ This rerun only                    │
│ ◉ CI Review reruns on #14887, until  │
│   18:40                              │
│   [15 min] [■1 h] [Other]            │
│   [■CI Review on #14887]             │
│   [Any workflow on #14887]           │
│   [CI Review on any branch]          │
│   [Any rerun]                        │
│   Only buildbox, only runs a review  │
│   started. End it any time on Now. ⓘ │
│ ○ CI Review reruns on any branch,    │
│   from now on                        │
│                                      │
│ [ Review: allow until 18:40 ] [Deny] │
│ Other ways to say no ▾               │
└──────────────────────────────────────┘
```

"from now on" picked. A rule cannot name a PR, so this option keeps its own
width, and its label says which (G3's sentence fixed):

```
┌──────────────────────────────────────┐
│ Allow                                │
│ ○ This rerun only                    │
│ ○ CI Review reruns on #14887, until  │
│   18:40                              │
│ ◉ CI Review reruns on any branch,    │
│   from now on                        │
│   Changes your policy: every agent,  │
│   not only buildbox, may rerun CI    │
│   Review runs a review started, on   │
│   any branch of pydantic/pydantic-ai,│
│   until you change it back.          │
│   Only you can make this change. You │
│   read it next, then sign it with    │
│   your passkey.                      │
│                                      │
│ [ Review the policy change ] [ Deny ]│
│ Other ways to say no ▾               │
└──────────────────────────────────────┘
```

The page before C258, for comparison, with its fold open:

```
┌──────────────────────────────────────┐
│ Allow                                │
│ ○ This request only                  │
│ ◉ Requests like this, until 18:40    │
│   Only buildbox. End it any time on  │
│   Now.                               │
│   Change what still asks ▾           │
│   [■This target] [Anything in the    │
│   repo]                              │
│   buildbox may do workflow.rerun in  │
│   pydantic/pydantic-ai: workflow     │
│   pydantic-ai-pr-review.lock.yml on  │
│   ref openai-chat-tools-reasoning-   │
│   gpt5 for runs of                   │
│   pull_request_review.               │
│ ○ Requests like this, from now on    │
│                                      │
│ [ Review: allow until 18:40 ] [Deny] │
│ Other ways to say no ▾               │
└──────────────────────────────────────┘
```

The vault page keeps its layout (C227). Only the sentence changes:

```
┌──────────────────────────────────────┐
│ Allow until 18:40                    │
│ …                                    │
│ This tap also lets buildbox, until   │
│ 18:40: rerun CI Review runs a review │
│ started, on #14887 of                │
│ pydantic/pydantic-ai.     Change ›   │
│                                      │
│ [ Allow until 18:40 with passkey ]   │
│ Everything the passkey signs ›       │
└──────────────────────────────────────┘
```

| Screen | Words |
|---|---|
| Today, first screen | 24 |
| Before C258, "until 18:40" closed / fold open | 37 / 58 |
| Today, "from now on" | 71 |
| A, first screen | 29 |
| A, "until 18:40" | 58 |
| A, "from now on" | 72 |
| A, first screen with a remembered pick (§5.4) | 30 |

A adds five words to the first screen: the two labels now say what they
reach. Option 2 holds as many words as today's with its fold open, but each
word names the reach, where today's sentence spells the grant scope.

### 4.3 Words

- **A label names its reach.** Option 2 reads the picked chip's phrase plus
  ", until 18:40"; option 3 the rule's phrase plus ", from now on". No
  "Requests like this" (G4). Reruns: "CI Review reruns on #14887", "Reruns
  on #14887", "CI Review reruns on any branch", "Any rerun in pydantic-ai".
  Pushes and merges keep theirs ("Pushes to main").
- **A chip names what it keeps.** The workflow by GitHub's name, the PR by
  number, "any branch", "Any rerun". The workflow file, the event and the
  PR's head are under Details and on the vault page's signed rows.
- **The trigger shows twice**: in the header ("started by a review") and in
  the sentence under the pick ("only runs a review started"). A fixed map
  words the usual events: `pull_request_review` "a review", `push` "a push",
  `workflow_dispatch` "by hand", `workflow_run` "another workflow". Any other
  shows the event's name. "Any workflow on #14887" and "Any rerun" keep no
  trigger, and their sentence says so: "Only buildbox, any workflow on
  #14887."
- **"Change what still asks"** keeps only the exclusion the person may let
  through, on pushes and merges. Widths leave it.
- **The hint beside the sentence** holds the rest: the uses (20 reruns),
  that a tag's run still asks, that a PR pick ends when the PR closes, and
  §5.4's line when a remembered pick shaped the option.

## 5. The remembered pick

The obvious choice for a person is the one they made last time for the same
kind of request. Option 2 opens at it. Option 1 stays picked on every open.

### 5.1 What scro remembers

A **kind** is an agent, an action, a repo, a width, and the targets that
width keeps, except a PR or a commit:

| Kind | Its last pick reaches the next ask that |
|---|---|
| buildbox · `workflow.rerun` · pydantic/pydantic-ai · `anyRef` · CI Review, a review | reruns a review-started CI Review run, any branch |
| buildbox · `workflow.rerun` · pydantic/pydantic-ai · `anyWorkflow` | reruns a run of any open same-repo PR |
| buildbox · `git.push` · pydantic/pydantic-ai · `anyCommit` · `main` | pushes to `main` |
| buildbox · `pr.merge` · pydantic/pydantic-ai · `anyPr` · into `main` | merges into `main` |

For each kind, scro remembers the person's newest grant of it: its width,
minutes and uses. When an ask comes, option 2 opens at the newest remembered grant
whose kind the ask has at a width the page offers it, with the minutes and
uses the cap in force allows. With none, it opens as today: the narrowest width and
4 h, or the cap.

Only grants teach. Approving once and "from now on" leave nothing to
remember. An exclusion the person let through is never remembered: the
width comes back with every exclusion kept.

### 5.2 Where it lives

A new table in the gate process's database, `remembered_picks`: the gate,
the machine name, the kind as canonical JSON, the id of the grant, and when it
was signed. One row per kind; a newer grant of the kind replaces it. The
width, minutes and uses come from that grant's signed scope, in `grants`, which
keeps every grant (`gate/apps/web/src/server/db/migrations/0004_approvals.ts`;
no code deletes from it). So a row says nothing the person did not sign.

The transaction that stores a grant at `approval.finish`, which a passkey
assertion signs, writes the row. Only the person's session removes one
(§5.3). The agent API (`gate/apps/web/src/server/agent/`) gets no route to
it. The gate serves one person (`person-settings.ts`), so the table needs no
person column.

### 5.3 How it fades

- **After 7 days.** A row older than 7 days shapes nothing, and goes at the
  next read.
- **At once**, when the person
  - ends the grant before its end (End, `revoke_reason` `person`);
  - denies a request the remembered width would have covered;
  - blocks the machine, which removes all its rows;
  - taps Forget.
- **Unused** while the policy offers no such width: a cap lowered to `none`,
  a width `grantWidthIssue` refuses.

The newest grant wins, so a narrower or shorter pick takes over at once. A
wider one takes over only when the person taps its chip. End, a deny and a
block forget at once; nothing widens the remembered pick but a tap.

### 5.4 What the person sees

- **Option 2's label and chip** start at the remembered pick, nothing else:

```
┌──────────────────────────────────────┐
│ Allow                                │
│ ◉ This rerun only                    │
│ ○ CI Review reruns on any branch,    │
│   until 18:40                     ⓘ  │
│ ○ CI Review reruns on any branch,    │
│   from now on                        │
│                                      │
│ [ Review and approve ]  [   Deny   ] │
│ Other ways to say no ▾               │
└──────────────────────────────────────┘
```

- **Its hint**: "Your last pick for buildbox's CI Review reruns, on 26 Nov.
  scro never starts wider or longer than your last pick. It forgets after 7
  days, or when you end it early, deny one, or block buildbox. Forget"
- **The Settings page** (C506), in its Now section under "After a decision":
  "Remembered picks", one line per row with Forget. Forget and the list need
  the session only: forgetting narrows (in-force-now R4).

```
┌──────────────────────────────────────┐
│ Settings                             │
│ Display                              │
│ Text size              [ Default ▾ ] │
│ On this device                       │
│ Now                                  │
│ After a decision                     │
│          [ Open the next request ▾ ] │
│                                      │
│ Remembered picks                  ⓘ  │
│ buildbox · CI Review on any branch   │
│ of pydantic-ai, 1 h      [ Forget ]  │
│ buildbox · Pushes to main of         │
│ pydantic-ai, 4 h         [ Forget ]  │
└──────────────────────────────────────┘
```

- **The vault page** does not change. Its title, sentence and button name
  the reach (C227).

### 5.5 Preselecting it: designed, not recommended

When the kind's last three grants within 7 days were each the person's own
pick, option 2 would open picked. A pick means the person moved the
selection to it, on the approval page or with the vault page's Change. The
open state takes the narrowest width and the shortest minutes of the three,
with a line under it: "Your pick the last 3 times. Forget". That screen
holds 66 words.

- A grant signed by keeping the preselection counts toward no streak. The
  streak ends 7 days after its newest pick, and the person picks again.
- Approving once over the preselection, or narrowing it, ends the streak at
  once.
- `approvals.chosen` (migration `0028_approval_chosen.ts`) would say whether
  the page had preselected the pick. A signed grant that differs from
  `chosen` counts as picked on the vault page.

It saves one tap per ask, on kinds a grant already keeps quiet for hours.
Its cost: the reflex path, notification, Review, tap, would make a grant
for those kinds, against C192's Q3 ("never remember the last choice, and
never preselect a wider one"). §10 Q4.

### 5.6 How it holds to the rule

A learned default never starts wider or longer than what the person chose
for the same kind before:

1. **Only the person teaches.** A row comes from a grant a passkey signed.
   An agent cannot sign, pick, or call the session routes that store a pick
   (`gate/AGENTS.md`, invariants; approval-options §6.9).
2. **The kind holds the width.** What option 2 opens at is a grant the
   person signed for that kind: the same width, the same kept targets,
   minutes no longer, under the cap in force. The kind comes from the
   classified targets, never the agent's text, so an agent cannot dress
   another request as a remembered kind.
3. **Option 1 stays the reflex.** "This rerun only" is picked on every open
   (C192). §5.5 alone would change that, and only after three picks.
4. **No loophole or rule is learned.** A let-through exclusion and "from
   now on" are never remembered.
5. **It falls fast and rises slow.** Any narrowing act forgets at once;
   only a pick widens it. It fades in 7 days.
6. **The tap still names the reach.** "Allow until 18:40 with passkey"
   never looks like approving once (approval-options §6.9, item 3).

## 6. With the rules in force

### 6.1 Grant caps

Every width stays under its action's cap, and `SetGrantCap` lowers it for
every width (`grantCapFor`, `fitsCap`). A remembered pick longer than a
lowered cap opens at the cap. The rerun cap of 1 h offers 15 min and 1 h.
Whether the PR width may last longer is Q8. That would be a cap per width,
which is new: `grantCapFor` is per action.

### 6.2 High-impact actions

Nothing changes in who may do what. The person may grant a rerun of a run
`pull_request` did not start at any of the four widths, under the cap. Its
"from now on" goes through `PolicyReview` on the approval page first
(C192). A remembered pick works for high-impact actions under the same
rules as the rest.

### 6.3 Agent proposals

The new widths are grants, which only the person signs. A remembered pick is
neither a proposal nor a policy edit.

### 6.4 "Stop asking"

It offers only the widths a rule can name. For a rerun that is the workflow
and trigger on any branch, in this repo only (N3). The draft is today's
(`stopAskingDrafts`), minus the owner reach for a rule that names a
workflow. Its sentence names what the rule keeps (G3). When option 2's
width cannot be a rule, a PR, option 3 keeps its own, and its label says
which.

### 6.5 A yes ends the yeses it contains

`grantContains` (C243) compares target sets, which holds for the new widths,
once it counts the pins (G5): an outer scope contains an inner one only when
it also keeps every target the inner one's requests pin
(`pinnedGrantTargets`). But `anyWorkflow` and `anyRef` overlap without
either containing the other. In-force-now §4.2's "nested or disjoint" and its test
("nests the widths of one agent, action and repo",
`gate/packages/core/src/github/grant.test.ts`) no longer hold for reruns.
With both "Any workflow on #14887" and "CI Review on any branch" in force,
End on one leaves CI Review reruns on #14887 going through.

**Proposed: a new yes ends the same agent's yeses it overlaps**, those with
any request both would cover. They share agent, action and repo, no target
is named by both with different values, and the pins of that request are
kept by both. The vault page names each
before the tap ("Replaces: …"), as for one it contains. It fails closed: one
more ask, at worst. Then one agent never holds two rows that cover the same
request, and End always changes what happens next. Q7.

### 6.6 Settling

A wider width settles more waiting reruns (C191), each listed before the tap
("Also lets through, waiting now: …"). No change.

### 6.7 Policy versions

A version ends each yes it makes pointless or no longer permits, judged on
the request the yes was made for (C246, `pages.policyEnds`). That holds for
the new widths as for the rest. A version that lowers a width's cap below a
remembered pick's minutes leaves the row; option 2 opens at the cap
(§6.1).

### 6.8 Blocks and standing denies

A block ends the agent's grants (C226), and here also its remembered picks.
A later, wider yes leaves a standing deny standing (in-force-now §4.3).

### 6.9 The re-check

The rerun's PR is looked up, like `headRepo`. So it joins the re-check's
context targets (`contextTargets` in
`gate/packages/core/src/github/recheck.ts`): a PR that closes between the
ask and the tap does not fail an approve-once. A grant that keeps the PR
still needs it.

## 7. What the gate needs

| Need | Exists | New | Where |
|---|---|---|---|
| The run's lookup | event, workflow file or, without one, the workflow's path (`workflow { resourcePath }`, C247), branch or tag (`ScroWorkflowRun`) | the open PR whose head the run ran on (`checkSuite.matchingPullRequests`), kept only when its head is in the repo; the workflow's name (`workflow { name }`). The query's hash changes, so the upgrade restarts the proxy process, as C230's did | `gate/packages/core/src/github/read-through.ts`; `WorkflowRunInfo` in `resolver.ts`; `gate/apps/web/src/server/github/read-through/resolver.ts` |
| The rerun's targets | `event`, `workflow`, `ref`, `tagRun` | `pr` | `rerunWorkflow` in `classify/rest-actions.ts` |
| Re-check | `contextTargets` | a rerun's `pr` | `recheck.ts` |
| Widths | `exact`, `anyCommit`, `anyPr`, `wholeRepo` | `anyRef`, `anyWorkflow`, for `workflow.rerun` only, each a signed marker as `anyCommit: true` is, so `widthFor` reads the width instead of guessing it | `GrantWidth`, `GrantScope`, `grantTargetsFor`, `grantWidthIssue`, `widthFor` in `grant.ts` |
| Offering | `offeredGrantWidths` counts kept targets, which assumes a line | compares widths by `grantContains`; refuses `anyPr` for a rerun, which with a PR would mean "any PR, this branch" | `grant.ts` |
| Tag runs | `tagRun` in rules and in `GrantTargets` | fixed in every rerun grant (G1) | `grantExclusions` in `grant.ts` |
| A run without a branch | its exact grant keeps no `ref` | no grant offered, with the reason on the vault page as `noGrantReason` gives one today (G2) | `grantWidthIssue`, `noGrantReason` in `grant.ts` |
| The signed check | `checkedGrant` tries the widths a scope's markers imply | the two markers | `gate/apps/web/src/server/github/grant-offer.ts` |
| Words | `kindLabel`, `onceWords`, `widthChip`, `grantReach`, `ruleReach` | rerun labels, chips and trigger words; the rule's sentence (G3, G4) | `server/github/approval-options.ts`, `lib/grant-words.ts` |
| The page | widths under "Change what still asks" | chips under the pick (§4.2) | `ApprovalDecision.tsx` |
| The vault page | builds the grant from the offer's `scope`, up to 8 choices (`renderBounds.choices`) | a tone for each new width (`widthTones`); render-model vectors with rerun grants | `server/github/present.ts`, `proxy/docs/testdata/render-model.json` |
| Overlap | `grantContains`, which ignores pins (G5) | `grantContains` counts `pinnedGrantTargets`; `grantOverlaps`, used where C243 ends contained yeses; the nesting test becomes contained, disjoint or overlapping | `grant.ts`, `approvals/replace.ts`, `grant.test.ts` |
| "Stop asking" | the rerun rule, repo and owner reaches | no owner reach for a rule that names a workflow | `stop-asking.ts` |
| Remembered picks | `approvals.chosen` (0028), `person_settings` (0030), the Settings page's Now section (C506) | the `remembered_picks` table; its row written at `approval.finish`; removed by End, deny, block and Forget; listed on the Settings page | `server/db/migrations/`, `approvals/`, `person-settings.ts`, `AfterDecisionSetting.tsx`, `routes/settings.tsx` (`NowSettings`) |
| Option 2's start | the first width and duration | the remembered width and minutes, in `ApprovalOptions` | `lib/approval-api.ts`, `ui-flows/approval.ts`, `ApprovalDecision.tsx` |
| Preselecting (§5.5, if Q4) | — | `chosen` says whether the page preselected it; the streak | `approvals/store.ts` |
| A cap per width (if Q8) | `grantCapFor` per action, `SetGrantCap` | a cap for `anyWorkflow` | `policy.ts`, `actions.ts`, `gate/docs/actions.md` |

No new ceremony. The signed grant gains two possible markers; the render
model's shape does not change.

## 8. Build order

Each step ships on its own.

1. **The gaps** (no question needed): every rerun grant keeps out a tag's
   run (G1); a run without a branch gets no grant (G2); the rule's sentence
   names its workflow and trigger (G3); containment counts pins (G5). G1
   ends today's rerun grants at their next use, each at most an hour old, as
   C190 did for `release/*` pushes.
2. **Layout A** (Q1): labels and chips name their reach, and widths leave
   the fold (G4).
3. **The two rerun widths** (Q2), with the PR lookup and the overlap rule
   (Q7).
4. **Remembered picks** (Q3, Q5, Q6).
5. **Preselecting** (Q4), if the owner wants it.
6. **The PR width's cap** (Q8), if the owner wants it.

## 9. Scope decisions

Each deliberate:

- **No new width for pushes, merges or labels.** Their sets are complete
  under N1 to N4.
- **No fork exclusion for reruns.** The lookup cannot tell a fork's run
  apart from the outside: it has no branch and no PR. It gets no grant
  instead (G2).
- **A dispatch of the default branch at any commit** is meaningful, since
  only approved pushes and merges move that branch. **One review author
  until a time** (`review.dismiss`) is meaningful too. No one asked for
  either; both wait.
- **No "until the PR closes" length.** The PR width ends then by itself.
- **Who stays stated**, never chosen (§2).
- **No suggestion to turn repeated grants into a rule.** Approval-options
  §5 rejected a nudge after repeats.
- **The AWS gate's options** wait, as approval-options §7 says.
- **Glossary terms wait for the answers** (§11), as approval-options §9
  did.

## 10. Questions for the owner

Each with the recommendation. Q6 and Q8 ask for a number.

1. **Q1.** Show the widths as chips named for what they keep, under the
   option once picked, and keep "Change what still asks" for the exclusion
   alone (layout A, §4)? **Yes.** It revises C227, which folded the widths
   there.
2. **Q2.** Give reruns two more widths: "Any workflow on #14887", only for
   a PR whose head is in the repo and ending when the PR closes; and "CI
   Review on any branch", which keeps the trigger. And drop "all of
   pydantic" from a rerun's "from now on"? **Yes.**
3. **Q3.** Open option 2 at the person's newest grant of the same kind,
   never wider or longer, while "This request only" stays picked on every
   open? **Yes.**
4. **Q4.** Also preselect option 2 once the person picked the same kind
   three times running (§5.5)? **No, not now.** It saves one tap per ask on
   kinds a grant already keeps quiet, and it makes the reflex tap a grant,
   against C192's Q3. Revisit once the grants show how often the person
   signs the remembered pick unchanged.
5. **Q5.** Count one agent, action, repo, width and the targets that width
   keeps as one kind, the PR and commit left out, so "Any workflow on
   #14887" carries to buildbox's next PR, and a pick for laptop never
   shapes buildbox's asks? **Yes.**
6. **Q6.** How long should scro remember a pick? **7 days** from the grant
   it came from. Name your own number if it differs.
7. **Q7.** A new yes ends the same agent's yeses it overlaps, not only
   those it contains, each named before the tap? **Yes.** It revises C243's
   "contains".
8. **Q8.** May "Any workflow on #14887" outlast the rerun cap of 1 h, since
   it ends when the PR closes? If yes, name the cap. **Yes: 24 h and 20
   uses**, for that width only. The other rerun widths keep 1 h.

## 11. New terms

To add to `GLOSSARY.md` with the build:

| Term | Meaning |
|---|---|
| grant width | Gains `anyRef` (the same workflow and trigger on any branch, for a rerun) and `anyWorkflow` (any run on the same open PR's head, any workflow and trigger, for a rerun). |
| remembered pick | The width, minutes and uses of the person's newest grant of one kind (agent, action, repo, width, and the targets it keeps but a PR or commit), offered for 7 days. Never wider, longer or with more uses than that grant. |
