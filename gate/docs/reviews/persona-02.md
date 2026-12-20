# Persona review 02: a maintainer running several agents

**Verdict: adopt after fixes.** The fast path is fast and the deny messages
are the best I have seen from a gate. Before it guards my real repos, the
approval page has to show the payload for bot mentions and workflow
dispatches, and a held command that my harness kills must not run behind the
agent's back.

## Who I am and what I ran

I maintain a popular open-source Python framework. My repos sit under my user
and two orgs. Claude Code, Codex and others open PRs, comment, label, push
branches, cut releases and sometimes merge. A team I know just lost its GitHub
credentials. I want my agents to keep their speed without any of them holding
a token that can merge, release, change protection or mint keys. I review on
my phone.

Run on 2026-10-23, canupls `origin/overnight` at `1f16595`, egress-broker
`overnight` at `2452b69`. No Docker and no real GitHub:

- The fake GitHub from `e2e/src/fake-github/server.ts`, started from a scratch
  script with two vaulted tokens. It serves `e2e-owner/widgets` (a user) and
  answers `GET` for `e2e-org/gadgets` (an org).
- `deploy/run-local.sh start` with `BROKER_BUILD=test`, ports 3591/859x.
- `egress-broker-testkit bootstrap` played me on the broker admin page: two
  credentials, `github-e2e-owner` and `github-e2e-org`, in group `github`, one
  capability token for agent `laptop-claude`. **I did not see the broker admin
  UI**; its origin `https://broker.test` is not reachable from a browser here.
- canupls setup, onboarding, every approval, proposal, block and policy edit:
  me, in headless Chromium at 390×844 with a CDP virtual authenticator.
- The agent: a shell built from scratch with the lines from
  `docs/deploy/vm.md` step 6, the `canupls` binary on `PATH`, no GitHub token.
  `gh`, `git`, the `canupls` CLI, and `canupls mcp` over stdio.

Not exercised: Web Push (headless Chromium is incognito and has no Push API),
ntfy, a second agent (the testkit mints one capability token), `gh run rerun`
(the fake has no workflow runs, so canupls's run lookup fails), and anything
on a real phone.

## What I would want before my real repos

1. Bot mentions and workflow dispatches show what they carry: the comment text
   the bot will act on, the dispatch inputs (problem 1).
2. A held request whose client is gone is not sent once I approve it, or the
   agent learns it was (problem 2).
3. A list of live grants with a revoke, and a history of what I approved
   today (problem 4).
4. The same-address banner tuned so it does not fire on every approval from
   home Wi-Fi (problem 3).
5. The things the README marks unverified, done once by someone: compose on a
   VM, a real phone with Web Push, the broker admin page on that phone, and a
   week against api.github.com.

## Top problems, ranked by how much they would stop me

### 1. I approve bot mentions and workflow dispatches blind

**What I did.** The agent ran
`gh pr comment 2 --body "@claude can you take a look at the failing test?"`,
then `gh api -X POST …/actions/workflows/deploy.yml/dispatches -f ref=main -f
"inputs[dry_run]=true"`, and later the same dispatch with `dry_run=false`.

**What happened.** The `bot.invoke` page shows `command @claude` and "the bot
acts with its own token and the repo's secrets". It never shows the comment.
Expanding "Every target and the request as sent" gives a body SHA-256
([screenshot](persona-02/approval-bot-mention.png)). The dispatch page shows
"Run on main: the default branch — yes" and nothing about inputs; the
`dry_run=true` and `dry_run=false` approvals look the same
([screenshot](persona-02/approval-dispatch-no-inputs.png)). canupls does bind
the body: approving the `dry_run=true` one late did not let the
`dry_run=false` retry through, it opened a new approval. But I cannot tell the
two apart when I tap. The page says "Your passkey signs what this page shows";
here it shows a hash.

A deny is keyed on the action and target, not the body: after I denied a
`release.yml` dispatch, a retry with a different `version` input was denied
for an hour without asking me. So I cannot deny "wrong inputs, try again".

**What I expected.** The comment text in the labeled "written by the agent"
box, like PR titles and release notes already get (`AgentText` in
`apps/web/src/components/AgentText.tsx`; `gatherFacts` in
`packages/core/src/intent-facts.ts` fills `agentText` for PR titles, patches,
commit messages and release notes only). The dispatch inputs as facts. An
agent telling `@claude` what to do with the repo's secrets is exactly the
escalation I bought canupls to watch.

### 2. A command my harness kills still runs when I approve it

**What I did.** `timeout 10 gh api -X POST …/issues/2/labels -f
"labels[]=deploy-staging"` (a gate label, so it asks), twice, the way a harness
with a short command timeout would. Then I approved on the phone, then the
agent ran the command again without `timeout`.

**What happened.** The agent saw exit 124 and no output: no approval id, no
link. Both killed attempts folded into one approval, good. The page said
"agent waiting now"; after Approve it said "Approved. The agent's command went
through." The fake GitHub then received the label request, from a client that
no longer existed. The agent's retry opened a new approval and held 90 s
again. For a comment, a bot mention or a dispatch, approving both gives two
on GitHub.

**What I expected.** Either the broker drops a held request whose client
disconnected and the approval turns into "approved, retry within 15 minutes",
or the agent can find out the request went through. The skill
(`skills/canupls/SKILL.md`) and the docs never mention harness command
timeouts against the 90 s hold; an agent should be told to run
`canupls approvals --pending` when a GitHub command hangs or is killed.

### 3. The red "same machine or network" banner will be on every approval at home

**What I did.** Every approval, from the phone viewport.

**What happened.** A red danger banner, "You are approving from the machine
(or network) the agent runs on", above the decision on every page. Here that
is the loopback setup. D222 says it fires when the page's client address
equals the agent's address. At home my laptop agents and my phone on Wi-Fi
share one public IP behind NAT, so it would fire on every approval I make
from the couch.

**What I expected.** A warning I see once and can acknowledge for a network,
or a softer tone when the address is shared but the device is a different
passkey. A banner on every page teaches me to scroll past red.

### 4. Grants rarely save a tap, and I cannot see or revoke the ones I gave

**What I did.** Approved the push to `main` with "15 minutes" and a merge of
PR #6 with "1 hour", then asked for a merge of PR #2.

**What happened.** The push grant covers "this branch at this commit", the
merge grant "this PR at this head commit". PR #2 asked again. The only grant
that widens is "Widen to the whole repo" on actions such as gate labels. After
approving, nothing lists live grants: not the approvals page, not the policy
page (no grant route in `apps/web/src/routes/`). The approvals page also drops
decided requests, so I cannot see what I approved today; `canupls approvals`
on the agent side is the only history. `canupls can pr.merge …#6` answered
`ask` while the grant would have let the merge through.

**What I expected.** Grant buttons only where they change something, a
"Grants" list with Revoke, and today's decisions on the approvals page.

### 5. I cannot write the rule I want, and proposals are all or nothing

**What I did.** Asked the agent to "set up sensible permissions for my repos".
It proposed: allow `workflow.rerun` on both owners, allow `label.manage` and
`review.approve` on `e2e-owner/*`, a `run-benchmarks` gate label, a 15 min / 1
use merge grant cap. Separately it proposed allowing `pr.merge` on widgets.
Then I tried to allow `docs.yml` dispatches myself in the policy editor.

**What happened.**

- The merge proposal was refused with a clear message: high-impact, write it
  yourself. Good.
- The sensible set came through with a computed diff, red for more access,
  green for less ([screenshot](persona-02/proposal.png)). I wanted all of it
  except `review.approve`. There is no per-edit choice; I rejected with a
  reason, typed on the phone, and the agent re-proposed. Two rounds for one
  change. Nothing on the page says that an agent's approve review counts as
  mine for branch protection; `review.approve` is not high-impact (D235), so a
  proposal can allow it.
- In the editor, "allow `workflow.dispatch` on `e2e-owner/widgets`, workflow
  `docs.yml`" reviewed as **less** access: "workflow.dispatch on
  e2e-owner/widgets (on the default branch, no workflow): ask → deny", and no
  more access anywhere. The default `ref=*` deny and `ref=~DEFAULT_BRANCH` ask
  rules are narrower in `ref`, so my rule never wins alone. Adding `ref: *`
  made it work off the default branch only. The diff told the truth, but
  nothing told me how to get what I meant. The editor is a 21,673 px page with
  319 controls at 390 px wide; the add-rule form shows all twelve condition
  fields for every action.

**What I expected.** Per-edit accept on proposals. An editor that says which
existing rule blocks mine and offers the fix. A note on `review.approve`.

### 6. Agents cannot touch any repo outside my owners

**What I did.** `gh api -X POST repos/pallets/flask/issues/1/comments -f
body=hi`, the kind of upstream comment my agents make on dependencies.

**What happened.** "canupls: no GitHub token is mapped to owner pallets. Vault
a fine-grained token for pallets in the broker, then map its credential id to
pallets on the canupls policy page." I cannot make a fine-grained token for an
owner I am not in, so the fix it suggests does not exist. The README's default
policy says writes in owners I did not list "ask", which reads as if they work
with my approval.

**What I expected.** The README and getting-started say plainly that
fine-grained tokens confine agents to the listed owners, and the message says
so instead of suggesting a token I cannot make.

### 7. Setup is long on a phone and makes me copy ids by hand

**What happened.** The canupls side took one setup code, one passkey and one
signature. That part is good. But:

- Onboarding is a 6,000 px page, says "Four steps" over five numbered steps,
  and ends in a red box of 49 "ask → allow" lines that I must tick "I
  understand that the changes in red give agents more access" to sign
  ([screenshot](persona-02/onboarding-red-wall.png)). For the defaults I just
  read about, that is noise.
- I typed `github-e2e-owner e2e-owner` and `github-e2e-org e2e-org` into a
  textarea. The ids live in the broker; on a phone I would be switching tabs to
  copy them.
- Each agent needs its own capability token minted on the broker page. With
  four agents that is four mints, four `HTTPS_PROXY` lines to paste, and four
  rows to block one by one in an incident. "Deny all from laptop-claude" blocks
  one agent; nothing blocks every agent at once except locking the vault on
  the broker.
- Nothing says what happens if I lose my only passkey. The passkeys page
  allows a second one; onboarding never suggests it.
- The vault unlock window is at most 12 h (broker log `max_window=12h0m0s`),
  so every morning starts on the broker admin page.

### 8. Smaller things an agent or I would trip on

- `canupls actions` and the policy page summary say `workflow.dispatch` is
  `deny` on listed owners; the README table and `canupls can … --ref main` say
  `ask`. `workflow.rerun` shows `ask` while `pull_request` reruns are allowed.
- A lookup canupls cannot make turns into a deny the agent cannot act on:
  "canupls denied workflow.rerun on e2e-owner/widgets: could not resolve its
  event". It stays deny even after I allowed reruns for every event. The skill
  has no row for it.
- `gh api -X POST …/keys` is refused by the broker, not canupls:
  "egress-broker: no credential allows POST …/keys: a deny rule matches". The
  skill says canupls messages start with `canupls`; this one does not.
- With the vault locked, `gh` says "vault locked; ask the person to open an
  unlock window", but `git fetch` says only "The requested URL returned error:
  503".
- Message typos: the freeze message has "approved only that head.; The branch
  unfreezes", the default-branch push has "the push changes; Push the
  commits", and a refused proposal prints "canupls: canupls answered 400:
  canupls refused the proposal". The proposal diff says "(a event no rule
  names)".
- The `canupls propose` help example's reason is "Let laptop-claude merge its
  own PRs on acme/web after review", which canupls refuses.
- The PR title, the one thing that tells me which PR this is, sits at the very
  bottom of the merge page under "PR #4 TITLE — FROM GITHUB".
- Approve is below the fold on every approval page I opened at 390×844: the
  facts, the red banner and, on a first approval, the yellow "A first time"
  box come first.

## Speed of routine work

Every allowed call took 0.1–0.4 s end to end, timed around each command:
`gh repo view`, `gh pr view`, `gh pr comment`, a
REST label, a comment in the org repo, `gh repo clone`, a feature-branch
`git push`, `gh pr create`, `gh pr review --comment`, release asset upload,
`canupls whoami` / `can`. Nothing to alias; `gh` and `git` just
work. The org repo's request carried the org's token and the user repo's the
user's, per the fake GitHub's log.

Held calls: `gh` and `git` sit silent until I decide. My approvals landed 10–45
s after the ask. Two holds ran out at 90 s; the late approval plus one retry
worked both times, and `canupls wait` returned the moment I approved.

## Every message the agent saw

| Agent ran | canupls said | Clear? |
|---|---|---|
| `gh pr merge 4 --squash` | `GraphQL: canupls denied POST /graphql: mergePullRequest must pin the PR head SHA in expectedHeadOid. Rerun with gh pr merge --match-head-commit <sha>.` | Yes |
| `gh api -X PUT …/pulls/5/merge` | `…the merge must pin the PR head commit. Rerun with … or send sha in the merge request.` | Yes |
| held request past 90 s | `canupls: … is waiting for approval / Approve it at <url> (approval apr_…), then retry the same command within 15 minutes.` | Yes |
| retry after a deny | `the person denied … Do not send it again: canupls denies the same request, however it is worded, without asking until <time>. Ask the person what to do instead.` | Yes, but the time is raw ISO UTC |
| `git push origin main` with a new commit | `GitHub does not have commit 05a6824…, so the approval page cannot show what the push changes; Push the commits to another branch first (git push origin 05a6824…:refs/heads/<branch>), then push main again.` | Yes, typo |
| push to an auto-merge branch | freeze message naming the PR, `--disable-auto` and the approvals page | Yes, long, typo |
| blocked agent | `the person denied all requests from agent laptop-claude until <time>. Wait until then, or ask the person to lift the block at <url>.` | Yes |
| `gh repo edit --visibility public` | `canupls denied repo.make_public …: the action is locked and no policy can allow it` | Yes |
| branch protection, repo settings | `canupls denied repo.protection … the policy denies it` | Yes |
| deploy key | `egress-broker: no credential allows POST …/keys` | Not a canupls message |
| comment on `pallets/flask` | `no GitHub token is mapped to owner pallets. Vault a fine-grained token for pallets…` | Clear, but the fix is impossible |
| `gh run rerun`-style REST rerun | `could not resolve its event` | No next step |
| vault locked | `gh`: `vault locked; ask the person…`; `git`: `error: 503` | `gh` yes, `git` no |
| harness killed a held command | nothing | No |

## Every screen I used

| Screen | Verdict |
|---|---|
| Home, setup | Clear. The warning never to paste the setup code into a chat is the right one. |
| Onboarding | Correct and long; the red wall at the end (problem 7). |
| Approvals list | Clean: grouped by agent, "agent waiting now", frozen branches with Lift ([screenshot](persona-02/approvals-list.png)). No history, no grants. |
| Merge / auto-merge approval | Good: head SHA, files, lines, sensitive paths, CI at the pinned head, the freeze explained ([screenshot](persona-02/approval-merge.png)). Title at the bottom. |
| Push to main, tag, release approvals | Good: commits added and dropped, tag vs `main`, release assets with sha256, "Needs attention: CI pending". |
| Variable approval | The best page: value now, new value, hosts in the new value ([screenshot](persona-02/approval-variable.png)). |
| Bot mention, dispatch approvals | Missing the payload (problem 1). |
| Deny, Deny all, Lift | Deny is one tap; block is two taps and no passkey; lifting takes the passkey. Right. |
| Proposals | Clear diff and reasons both ways; no per-edit choice (problem 5). |
| Policy page | Readable as a reference; misleading `deny` summary for dispatch. |
| Policy editor | Usable on a laptop, not on a phone (problem 5). |
| Passkeys | Clear; "Sign out everywhere" is there. |

## Taps per normal day

My guess at a day across four agents: six merges, one release (tag and
publish), two bot mentions, one gate label, one push to `main`, one dispatch:
twelve approvals. Each is notification, scroll, Approve, Face ID: three taps
and a read. About 36 taps, plus the broker unlock each morning. Grants would
not cut that (problem 4), and `bot.invoke` takes no grant. To stop the asks
for a review bot I trust, I would have to remove its mention from the chatops
list in the editor myself: `bot.invoke` has only a `repo` condition, and a
proposal cannot drop a bot (D244).

Denies cost one tap. A deny-all costs two. Neither needs Face ID.

## What I would be afraid of

- Approving a dispatch or a bot mention whose payload I never saw (problem 1).
- A killed command executing after I approve it, and the retry doing it again
  (problem 2).
- Training myself to ignore the red banner (problem 3).
- A broad grant I forgot about, with no list to find it (problem 4).
- The unverified parts: compose, ACME, Web Push on a real phone, the broker
  admin page, real GitHub's answers to the lookups canupls makes. My run
  covered none of them.

## Persona-01 checklist

Read after the sections above were written. "Seen" means I hit it in this
run; "source" means I confirmed it in the code because the run could not reach
it.

| # | Persona-01 problem | Now | Evidence |
|---|---|---|---|
| 1 | A git push that asks or is denied prints only a bare 403 | **Fixed** | Seen: `! [remote rejected] main -> main (canupls: denied git.push …)`, the waiting message with the approval link, the freeze message, all in git output. |
| 1 | That message's missing space and double period | **Partly fixed** | Double period gone; now "the push changes; Push the commits". |
| 2 | Release approval shows no commit, notes or tag state | **Fixed** | Seen: tag, "which GitHub creates at the commit below", commit, assets with sha256, compare with `main`, CI, notes. |
| 2 | Tag approval shows the tag object's SHA | **Fixed** | Seen: an annotated `v1.0.0` showed commit `05a6824`, the commit on `main`. |
| 2 | A tag grant lets the agent move the tag | **Fixed (source)** | `packages/core/src/grant.ts` pins a tag push or release publish to its tag and commit (D121). Not exercised. |
| 3 | No link to GitHub on the approval page | **Fixed** | Seen: "#2 on GitHub", "Changes at 0404040 on GitHub", "Commit 05a6824 on GitHub". |
| 3 | Approve 2–2.6 screens down | **Partly fixed** | Routine merge: Approve's top at 876 px in an 844 px viewport, about one screen. Still below the fold on every page. |
| 3 | 30-minute sessions, two passkeys per approval | **Fixed (source)** | `apps/web/src/server/sessions.ts`: 12 h idle, sliding, 7 days max. No sign-in prompt in my run. |
| 3 | Confirmation says "next identical request" while `gh` already merged | **Fixed** | Seen: "Approved. The agent's command went through." Where the page scrolls after Approve: not checked. New problem 2 is the reverse case. |
| 4 | A deny does not stick | **Fixed** | Seen: retry got "the person denied … Do not send it again … until". Now it sticks across different bodies too (problem 1). |
| 4 | Stale holds look like waiting requests | **Fixed** | Seen: "The agent stopped waiting. Approving lets one retry through within 15 minutes." Exception: a command the harness killed still reads "agent waiting now" (problem 2). |
| 4 | Pending cap of five counts stale approvals | **Not tested** | |
| 4 | Deny all: no confirmation, no visible block, no undo | **Fixed** | Seen: "Block laptop-claude for 1 hour?", the block on the Approvals page, "Lift the block" with a passkey. |
| 5 | Skill lacks edit shapes and `when` | **Fixed** | `skills/canupls/SKILL.md` has an example of every edit kind and the `when` rules; my agent's first proposal was valid. |
| 5 | Phantom diff lines | **Partly fixed** | Wording is better ("a request without a repo", "no workflow"), but one gate label still produced six lines, two of them without a repo, and the editor showed "on the default branch, no workflow: ask → deny" (problem 5). |
| 5 | No-op edits accepted silently | **Fixed** | Seen: `allow * on e2e-owner/*` warned the agent "changes nothing", and the page said "No change in effect" and "Some edits change nothing". |
| 5 | All-or-nothing proposals | **Still open** | Problem 5. |
| 5 | Reject takes no reason | **Fixed** | Seen: "Tell the agent why (optional)"; `canupls proposals` returned it. |
| 6 | One GitHub owner per broker | **Fixed** | Seen: two credentials in one group; each request carried its owner's token. |
| 6 | Fork-based PR across two owners | **Still open (docs)** | README "Known limits": a request acting on several owners is denied. Not exercised; the fake has no fork. |
| 6 | Onboarding contradicts the README on owners | **Fixed** | Both say one fine-grained token per owner, in a credential group. |
| 7 | Two apps, two passkeys, two setup codes, two DNS names | **Still open** | By design; the broker side was played by the testkit here. |
| 7 | 12 h vault window and 7-day capability tokens not in getting-started | **Still open** | `docs/getting-started.md` says "pick short unlock windows" but names neither limit. |
| 7 | Locked vault gives the agent noise | **Partly fixed** | `gh`: "egress-broker: vault locked; ask the person to open an unlock window on the admin page". `git`: still a bare 503. No notification to me. |
| 7 | Deploy key denied by the broker without a reason | **Partly fixed** | `gh repo deploy-key add` now prints "egress-broker: no credential allows POST …/keys: a deny rule matches; this route is not available through the broker". Still not a `canupls` message, and the skill has no row. |
| 8 | `vm.md` step 6 omits `GIT_PROXY_SSL_CAINFO` | **Fixed** | Present; my agent shell used the step 6 lines as written and `gh repo clone` worked. |
| 8 | No setup line sets `NODE_EXTRA_CA_CERTS` | **Fixed** | Present in step 6; `canupls whoami` worked through the broker. |
| 8 | No doc on getting the CLI and skill onto the agent machine | **Fixed** | `vm.md` "Install the canupls CLI" and "Install the agent skill". The binary is still 110 MB. |
| 8 | Chatops header "COMMENT STARTS A LINE WITH" vs "anywhere" in the docs | **Still open** | The policy page still heads the table "COMMENT STARTS A LINE WITH"; `docs/actions.md` says "anywhere". |
| 8 | `secret.write` says Codespaces | **Partly fixed** | `docs/actions.md` fixed; the policy page still says "Actions, Dependabot or Codespaces secret". |
| 9 | PR title labeled "written by the agent" | **Fixed** | Seen: "PR #4 TITLE — FROM GITHUB. A contributor or the agent may have written it." |
| 9 | Merge grant offers "up to 20 times" | **Still open** | Seen: "this PR at this head commit … for 1 hour or 20 uses" (problem 4). |
| 9 | Refused notification permission shows passkey text | **Fixed** | Seen: "Notifications are blocked for this site. Allow them in the browser's site settings, then turn them on again." |
| 9 | Sign-in page says an agent is waiting on a used approval | **Not tested** | My session never expired. |
| 9 | No PR title in the list, no history, no audit page | **Still open** | Problem 4. |
| 9 | Policy editor 23 screens, no search | **Still open** | Now 21,673 px, about 26 screens, 319 controls (problem 5). |

## What delighted me

- Routine work costs nothing. Reads, comments, labels, feature-branch pushes,
  PRs and draft releases go straight through, with no alias and no wrapper.
- Every deny names the action, the target and the next step. The unpinned
  merge, the default-branch push of an unknown commit and the frozen branch
  each told the agent the exact command to run.
- The approval facts come from GitHub, not from the agent: CI at the pinned
  head, sensitive paths, tag compared with `main`, asset hashes, old and new
  variable values.
- An approval binds the body. The `dry_run=false` retry did not ride the
  `dry_run=true` approval.
- Repeated asks fold into one approval, and a late approval lets exactly one
  retry through.
- Auto-merge freezes the head branch and tells the agent how to unfreeze it.
- A proposal cannot make a merge `allow`, and says so in words the agent passes
  on.
- Owner routing: each request carried its owner's token, and an unknown owner
  was refused by name.
- Block and lift are asymmetric the right way: taking access away is cheap,
  giving it back takes the passkey.
