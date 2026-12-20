# Persona 03: a framework maintainer running several agents

**Verdict: adopt.** Start on a scratch org now. Move real repos once the four
items under "Before my real repos" are done. Nothing I hit blocks adoption.

Checkout: canupls `origin/overnight` at `4fccff5`, egress-broker overnight at
`92968b7`. Stack: `deploy/run-local.sh` with `BROKER_BUILD=test`, the e2e fake
GitHub run standalone, `egress-broker-testkit bootstrap` with two owners
(`e2e-owner`, `e2e-org`) in credential group `github`, credential ids
`github-e2e-owner` and `github-e2e-org`. Agent `laptop-claude` with the vm.md
step 6 lines. The phone was headless Chromium at 390×844 with a CDP virtual
authenticator. The testkit played me on the broker admin page, so that page
is not reviewed here.

## Who I am

I maintain a popular Python framework. Claude Code, Codex and others open PRs,
comment, label, push branches, cut releases, ping review bots and sometimes
merge. A team I know just had GitHub credentials stolen. I want agents at full
speed with no token that can merge, release, change protection or mint keys. My
repos live under my user and two orgs. I review on my phone. My agents' shells
kill commands after 2 minutes.

## What I did

- Read the README, getting-started, vm.md step 6 and the skill.
- Setup on the phone: setup code, passkey, two owners, the two suggested
  credential ids (both Checks passed), the risks box, the first-version review,
  and the signature. Notifications could not be turned on: headless Chromium has
  no push service.
- Agent day: reads, PR comment, labels, reaction, an org-repo comment, clone,
  feature-branch push, PR create, unpinned then pinned merge, auto-merge then a
  push to its branch, an unseen commit to `main` and then the same commit pushed
  after a branch push, tag, draft upload, release publish, rerun, dispatch on a
  feature ref and on `main` with inputs, a 15-minute grant reused twice, a
  dispatch with other inputs (denied, retried, `canupls wait`), a variable, repo
  settings, branch protection, visibility, deploy key, `@claude` with
  `timeout 5`, an unlisted bot mention, MCP `whoami`, `can` and `approvals`,
  three asks at once, a failing-CI merge approved from a signed-out phone, vault
  lock and unlock, deny all and lift, lifting a freeze.
- Policy: the agent proposed six edits for sensible permissions. canupls
  refused the high-impact one. I then signed four of the five that remained. In
  the editor I added `allow workflow.dispatch docs.yml on main` and removed
  `@coderabbitai` from the bot commands.

## Speed of routine work

| Command | Wall time |
|---|---|
| `gh api repos/…`, `gh pr view` | 0.07–0.09 s |
| `gh pr comment` (5 GraphQL calls) | 0.19 s |
| `git clone`, feature-branch push, branch delete | 0.10–0.22 s |
| a grant reused (`workflow.dispatch`) | 0.15–0.31 s |
| a held command, approved while it waits | 11–21 s, all of it my tapping |

Upstream is a fake GitHub on loopback, so these numbers measure the broker and
canupls, not GitHub. Allowed work does not feel any different from running
without canupls. The upstream log showed each owner's own token on every
request.

## Taps

- Setup on canupls: about 10 taps and 2 passkey prompts. The suggested
  credential ids and their Check buttons saved the step I feared most.
- One approval: open, Approve, then the passkey. That is 2 taps and a biometric,
  plus 1 tap for a grant. A deny is 1 tap with no passkey. Deny all is 2 taps.
  Lifting it is 1 tap and a passkey.
- A partial proposal: untick an edit, tick the red-access confirm, then sign.
  That is 3 taps and a passkey.
- An editor rule: about 9 taps, typing `~DEFAULT_BRANCH` and `docs.yml`, and a
  passkey.
- **A normal day with the defaults** (estimate): about 6 merges, a tag and a
  publish, about 8 review-bot pings, 1–2 dispatches, a gate label. That comes to
  about 18 approvals, or about 36 taps and 18 biometrics, plus the morning
  sign-in and the broker unlock. After I removed the bot commands my agents use
  (once, 5 taps), it is about 10 approvals. I can live with that: merges and
  releases are exactly what I want to see.

## Blocks adoption

Nothing. Every command did what the docs say. Every deny named the action, the
target, the reason and the next command. Every approval page showed what I
needed to decide.

## Before my real repos

1. **One real run that I do myself.** The README says canupls was never run
   against api.github.com, under Docker, with ACME, or on a real phone. Its
   design fails closed, so a bug there blocks my agents rather than leaking
   anything. I will still run vm.md on a scratch org, with my phone, before I
   vault a token for my real owners.
2. **A lost-passkey plan.** getting-started, vm.md and ARCHITECTURE do not say
   what to do when the only canupls or broker passkey is lost (I grepped for
   lost, recover and reset). Onboarding does not suggest a second passkey. The
   Passkeys page only says "You cannot remove your only passkey." Without the
   phone, no ask can be approved and the vault cannot be unlocked. I want
   onboarding to ask for a backup passkey, and a recovery paragraph.
3. **`GIT_HTTP_PROXY_AUTHMETHOD=basic` in getting-started.** Step 5 lists the
   variables the setup lines set and leaves this one out. The skill's "keep
   these as they are" also leaves it out. Without it,
   `git ls-remote https://github.com/e2e-owner/widgets.git` hung for 15 s with
   no output until `timeout` killed it. vm.md and the broker's setup lines
   include it. I will put these variables into Codex's and the MCP server's env
   by hand, from the getting-started list.
4. **A target on GraphQL audit rows.** Most `gh` writes are GraphQL. The audit
   log shows `allow POST /graphql (comment.create): the policy` with no repo and
   no PR. After an incident, I could not tell from canupls where a comment went.
   Approval rows do name the target.

## Problems, ranked by how much they would stop me

1. **Every review-bot ping asks, with no grant.** I ran
   `timeout 5 gh pr comment 9 --body "@claude please review…"`. canupls held it,
   and the page offered "No grant: … approve each comment". `bot.invoke` rules
   take only `repo`, so I cannot allow `@coderabbitai review` and keep asking
   for the rest. The only way out was removing `@coderabbitai` from the bot
   commands. After that `@coderabbitai review` went through in 0.09 s, while
   `@coderabbitai approve` still asked. I expected a per-command rule, or for
   onboarding to ask which review bots my agents may ping freely. Today each
   ping costs a tap and holds the agent for up to 90 s.
2. **git hangs silently without `GIT_HTTP_PROXY_AUTHMETHOD`.** See "Before my
   real repos" 3. I expected the getting-started list to be complete, or the
   broker to answer git's anyauth probe with an error instead of a hang.
3. **No lost-passkey story.** See "Before my real repos" 2.
4. **GraphQL audit rows have no target.** See "Before my real repos" 4.
5. **A gate-label approval shows no facts.** I ran
   `gh api -X POST repos/e2e-owner/widgets/issues/2/labels -f "labels[]=safe-to-test"`.
   The page showed the label and a "#2 on GitHub" link, and nothing about the
   PR. `safe-to-test` runs that PR's head with secrets. I expected the merge
   page's facts: head SHA, whether it comes from a fork, files, sensitive paths
   and the title.
6. **"Other owners: ask" is not what happens.** I ran
   `canupls can comment.create someone-else/lib#3`. The headline said
   `deny: … no GitHub token is mapped to owner someone-else`. The line under it
   said `comment.create …: ask (rule 75 …)`. The policy page, `canupls actions`
   ("other owners ask") and onboarding step 4 ("On other owners' repos, the
   writes allowed here ask you first") all promise ask. getting-started is
   right: with fine-grained tokens, these writes are always denied. I expected
   the column to say "denied: no token covers it".
7. **A failed lookup gives no next step.** I ran
   `gh api -X POST repos/e2e-owner/widgets/actions/runs/12345/rerun`. The
   answer was `canupls denied workflow.rerun on e2e-owner/widgets: could not resolve its event`
   (`policyDenyMessage` in `apps/web/src/server/authorize/answers.ts`). The fake
   has no run 12345, so the deny is right. But an agent gets the same words on
   any GitHub hiccup, and the skill's table has no row for them. I expected the
   failed lookup and whether a retry may help.
8. **A killed command leaves the agent with nothing.** `timeout 5 gh pr comment`
   exited 124 with no output. The skill says to run
   `canupls approvals --pending`. Its text output lists the id, state, summary
   and URL. It does not say "approved: send the same request once before
   15:51". Only `--json` carries `message`. I expected the next step on each
   text row, as `canupls wait` prints it.
9. **Before the first policy, the agent's message is misleading.**
   `gh api repos/e2e-owner/widgets` answered "no GitHub token is mapped to
   owner e2e-owner … Name a read credential". I expected "canupls is not set up
   yet: the person signs the first policy at …". Onboarding's header says "every
   write an agent makes asks", but reads were denied. It also says "Three steps"
   above four numbered steps.
10. **Small things an agent or I would trip on:**
    - The MCP tools answer "run canupls wait <approval id>" instead of naming
      `wait_for_approval`.
    - `canupls whoami` does not mention an active block.
    - With `CANUPLS_URL` set, the CLI's 401 tells me to set `HTTPS_PROXY`. vm.md
      correctly says to unset `CANUPLS_URL`.
    - The approval page puts the PR title (boxed as untrusted) at the very
      bottom, below Approve. I recognise a PR by its title. The list does show
      it.
    - A deny cannot carry a reason, such as "fix CI first", to the agent.
    - A dispatch grant covers either exactly these inputs or anything in the
      repo, with nothing in between such as "this workflow, any inputs".
    - Allowing `docs.yml` dispatch made workflow-less dispatches in that repo
      `deny`. The page explains why, but adding an allow should not take
      anything away.
    - The editor needs `~DEFAULT_BRANCH` typed on a phone keyboard.
    - A capability token lasts at most 7 days. Every agent machine then needs a
      re-mint, a pasted line and restarted shells, plus a daily broker unlock on
      a second site with a second passkey.
    - Agents cannot write to repos outside my three owners, such as a fix PR
      upstream in a dependency, because fine-grained tokens cannot cover them.
      The docs say so. I would do those by hand.

## What I would be afraid of

- Losing my phone (above).
- Approval fatigue from bot pings teaching me to tap through without reading.
  After I tune the bot commands, merges, tags and releases are all that asks.
- The broker VM while the vault is unlocked, 12 h a day. That is accepted and
  documented, and the vault is one tap to lock.
- The agent acts as me. That is accepted and documented. I would keep "Require
  approval of the most recent push" on in branch protection.

## Untested here

- Force pushes: a hook on this box blocks them.
- A second agent id: the testkit mints one token only.
- Web Push: no push service in headless Chromium.
- The broker admin page.
- Unfreezing a branch by turning auto-merge off: the fake never clears
  `autoMergeRequest`. Lifting the freeze from the phone worked.
- A rerun on a real run: the fake has none.

## Persona-02 checklist

I read `docs/reviews/persona-02.md` only after writing the sections above.
"Seen" means I hit it in this run. "Source" means I confirmed it in the code
because this run could not reach it.

| Persona-02 problem | Now | Evidence |
|---|---|---|
| §1 Bot-mention page hides the comment | **Fixed** | Seen: "COMMENT A BOT READS — WRITTEN BY THE AGENT: @claude please review the flaky test fix…". |
| §1 Dispatch page hides the inputs | **Fixed** | Seen: "Run on main: input dry_run true / input env staging". The approvals list and `canupls approvals` still show the same summary for two dispatches with different inputs. |
| §1 A deny sticks across different inputs | **Fixed** | Seen: after I denied `env=production`, `env=qa` opened a new approval instead of being denied. |
| §2 A killed command runs when approved | **Fixed** | Seen: `timeout 5 gh pr comment … @claude`, then approved. The page said "The agent stopped waiting". The fake received exactly one `@claude` comment, from the retry. |
| §2 Skill silent on harness timeouts | **Fixed** | The skill's "Let a held command run for 90 seconds" says to use timeouts of at least 100 s and to run `canupls approvals --pending` after a kill. The agent still gets no output at the kill (problem 8). |
| §3 Red same-address banner on every approval at home | **Fixed (source)** | `addressMatch` in `apps/web/src/server/client-address.ts` and `SameAddressNotice` in `apps/web/src/components/IntentView.tsx`: a phone on a shared public IPv4 gets a muted line. Red is kept for a single-host address or a desktop browser. Seen only the loopback case, which is red, correctly. |
| §4 Grants offered where they change nothing | **Fixed** | Seen: merge, auto-merge, push to `main`, tag, publish and bot mention all say "No grant: … pins this commit". Gate labels offer this PR, any PR, or the repo. Dispatches offer these inputs or the repo. |
| §4 No list of live grants, no revoke | **Fixed** | Seen: Activity, "Grants in force", with uses left, end time and Revoke. |
| §4 No history of decisions | **Fixed** | Seen: Activity, "Approvals" (newest first, with outcome) and a filterable audit log. GraphQL rows lack a target (problem 4). |
| §4 `canupls can` ignores grants | **Fixed** | Seen: "allow: grant gr_… covers it; sending the request spends 1 use". |
| §5 All-or-nothing proposals | **Fixed** | Seen: unticked edit 2, "Computed by canupls from edits 1, 3, 4, 5", "Sign 4 of 5 edits". The agent saw "edits 1, 3, 4, 5 only". |
| §5 A proposal can allow `review.approve` | **Fixed** | `canupls actions --json`: `review.approve` `highImpact: true`. The skill lists approving reviews as high-impact. |
| §5 Editor rule that decides nothing, no hint | **Fixed** | Seen: `allow workflow.dispatch … workflow bench.yml` got "This rule does not decide on its own", the two rules that are narrower in `ref`, and the two rules to use instead. There is no one-tap "use these". |
| §5 Editor 21,673 px, 319 controls, every condition field | **Fixed** | Seen: folded, 3,233 px and 20 controls. Rule is added from the action's row. The form shows only that action's conditions (repo, agent, ref, workflow, owner). `~DEFAULT_BRANCH` is still typed. |
| §6 Owner message suggests a token I cannot make | **Partly fixed** | It still says to vault a token for that owner, then adds "Without such a token, this action is not available through canupls for someone-else". |
| §6 README says unlisted owners "ask" | **Partly fixed** | README and getting-started now say such writes are denied. The policy page, `canupls actions`, `canupls can`'s rule line and onboarding step 4 still say "ask" (problem 6). |
| §7 Onboarding step count wrong | **Still open** | Now "Three steps" over four numbered steps. |
| §7 Red wall of 49 lines at onboarding | **Fixed** | Seen: defaults summed by category, "Beyond the defaults: Nothing", signed without a red-confirm tick. |
| §7 Credential ids typed by hand | **Fixed** | Seen: `github-<owner>` prefilled per owner, Check read through the broker ("GitHub knows as e2e-bot"), read credential defaulted to the first. |
| §7 One capability token and one block per agent, no block-all | **Still open** | Seen: "Deny all from laptop-claude" only. Not tested with a second agent. |
| §7 Lost-passkey story | **Still open** | Before my real repos, item 2. |
| §7 Daily broker unlock | **Partly fixed** | By design. getting-started now has "What expires" with all four limits and what renewing costs. |
| §8 Dispatch summary `deny` vs README `ask` | **Fixed** | Seen: `canupls actions` and the policy page say `ask` for `workflow.dispatch`. `workflow.rerun` still summarizes as `ask` with the `pull_request` allow underneath. |
| §8 Failed lookup gives no next step | **Still open** | Seen: "could not resolve its event". Problem 7. |
| §8 Broker deploy-key deny is not a canupls message | **Still open** | Seen: "egress-broker: no credential allows POST …/keys". The skill has no row for `egress-broker:` messages. |
| §8 Locked vault: `git` shows a bare 503 | **Partly fixed** | Seen: still a bare 503. getting-started's "What expires" table now says so. |
| §8 Message typos (`.;`, `changes; Push`, triple `canupls`, "a event") | **Fixed** | Seen: the freeze, the default-branch push and the refused proposal read cleanly. "a event" has no match in `apps/web/src` or `packages/core/src`. |
| §8 `propose --help` reason that canupls refuses | **Fixed** | The help example's reason is now "Let laptop-claude manage the labels on acme/web". |
| §8 PR title at the bottom of the merge page | **Still open** | Seen. The list now shows the title. |
| §8 Approve below the fold | **Partly fixed** | Seen: Approve's top at 894 px on a repeat merge, below a 250 px red loopback banner. With the muted home-network line instead, it would sit near 685 px, above the 844 px fold (estimate). It was 1,002 px on a dispatch with inputs. |
| §8 Deny times in raw ISO UTC | **Still open** | Seen: "until 2026-10-23T16:35:54.845Z". |

From persona-02's persona-01 table, the items it left open:

| Item | Now |
|---|---|
| Chatops header "COMMENT STARTS A LINE WITH" | **Fixed**: "COMMENT CONTAINS, ANYWHERE". |
| `secret.write` mentions Codespaces | **Fixed**: "an Actions, Dependabot or agent secret, or an org private registry". |
| Merge grant "up to 20 times" | **Fixed**: no grant on a merge. |
| No PR title in the list | **Fixed**: "PR title from GitHub" in the list. |
| Vault window and token TTL missing from getting-started | **Fixed**: "What expires". |
| Two apps, two passkeys, two setup codes | **Still open**, by design. |

## What delighted me

- **No speed cost.** Allowed work runs at full speed, with the right token per
  owner.
- **Messages an agent can act on.** Some examples:
  - The unpinned merge names `--match-head-commit`.
  - The unseen commit on `main` prints the exact
    `git push origin <sha>:refs/heads/<branch>`.
  - The frozen branch names `gh pr merge 7 --repo … --disable-auto`.
  - A denied retry says "Do not send it again … until 16:35".
  - A refused high-impact proposal says to hand it to me.
- **Approval pages that lead with facts.** They show files, lines, sensitive
  paths and CI at the pinned head, with "Needs attention" on failing or pending
  CI. Release pages show asset digests. Variable pages show the old and new
  values. Dispatch pages show each input. The freeze is spelled out before I
  approve auto-merge, and untrusted text is boxed.
- **Late approvals work.** After a hold ran out or was killed, approving let the
  same command through once. A deny while `gh` waited returned at once.
- **Partial proposals.** The diff was recomputed for the edits I kept, "Sign 4
  of 5 edits", and the agent then saw "edits 1, 3, 4, 5 only; the person left
  the others out".
- **Deny all.** It took 2 taps, killed the pending ask, and blocked reads too.
  Lifting it took one passkey.
- **Narrow grants by default.** The broader grant is labeled "Gives
  laptop-claude more than this request needs."
- **Phone-sized pages.** Signing out and opening an approval landed me back on
  that approval after signing in.
