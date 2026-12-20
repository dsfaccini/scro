# spar-10: subset signing, grant widths, credentials check, abort, D260

Scope: canupls `origin/overnight` at `4fccff5`, covering D246–D263. Adversary
as before: an agent with code execution on the agent machine and a chat
channel to a tired person; for D260, a stolen session cookie.

Probes: `apps/web/src/server/authorize/spar-10.test.ts` (scratchpad copy:
`<scratchpad>/spar-10.test.ts`).
All three pass at `4fccff5`. A passing probe means its gap is open.

## Answers to the four questions

| Question | Answer |
|---|---|
| Can a subset signature or `adoptedDefaults` sign more than the person saw? | **No.** §4 says why. |
| Does `anyPr` let one tap cover more than the person meant? | **Yes, for gate labels.** That is the only case where `anyPr` widens anything, and gate labels are where widening hurts (§2). |
| Can an agent use `credentials/check` or the abort path? | **`credentials/check`: no.** **Abort: no new hole, but it lets the agent choose when a late approval runs.** That widens §1, which also works without abort. |
| Is D260's 30-day stolen-session window acceptable? | **Yes, with a device list.** Without one the person cannot see or end the thief's endpoint unless they already suspect a theft (§3). |

---

## 1. The re-check pins targets, not the state the approval page showed

The re-check (D196) compares an action's targets. Several approvals show
GitHub state that is not a target. The agent can change that state between the
page and the run, either while the person reads the page or during the 15
minutes after a late approval. With D246 the agent decides when that late
approval is used.

**1a. Workflow dispatch runs whatever the ref holds (probe test 1).**
- A dispatch on `staging` (a rule names it) asks. The page shows `staging`
  at `bbbb…`: its compare with `main`, sensitive paths, CI.
- While the person reads, the agent pushes `eeee…` to `staging`. That push
  is allowed: it is a feature branch.
- The person approves, the re-check passes (targets `repo`, `ref`,
  `workflow`, `inputs` are unchanged), and the dispatch goes out. The run uses
  `eeee…` with the workflow's secrets.

D195 names this residual ("the run uses whatever the ref holds when it
starts"), but it assumed a short window. Holding the call for the person
makes the window as long as the reading.

An exact grant is worse. `workflow.dispatch` has `hour20`: one tap lets
twenty dispatches of `staging` through in an hour, each running whatever the
agent pushed since.

**Fix.**
- Add the ref's head as a target (`sha`, from the `refCommit` lookup the facts
  already make). The re-check then denies 409 when it moved.
- A grant then pins `sha`, so add `workflow.dispatch` to `pinnedGrantTargets`
  as `["ref", "sha"]`. `offeredGrantWidths` already drops widths that pin a
  commit, so the page will offer none.
- Optional: freeze the ref while a dispatch approval on it is pending, with
  the same machinery as D176.
- What stays open: a push between the re-check and GitHub starting the run,
  which is milliseconds.

**1b. A merge-trigger gate label freezes nothing (probe test 2).**
`automerge`, `auto-merge`, `ready-to-merge`, `approved` and `lgtm` are
default gate labels because bots (Mergify, Kodiak, Prow, bors) merge on them.
Approving `label.add automerge` on PR 12 is H1 again:
- the agent then pushes to the head branch (allowed);
- the bot merges whatever the branch holds.

`freezesFor` freezes only on `pr.auto_merge` and on bot commands classified as
merges (D243). It never freezes on a label.

**Fix.** Freeze the PR's head branch, at the head the PR has then, when an
allowed `label.add` adds a gate label to a PR. End the freeze when the label
is removed, when the PR closes or merges, or when the person lifts it with a
passkey. The D243 machinery fits as is.

**1c. A bot's approving review is not pinned to a head.** `@coderabbitai
approve` is `review.approve` through a bot (D244). After the person approves
that comment, the agent can push before the bot reviews. The bot then
approves the new head. Whether a push after the bot's review keeps the
approval depends on the repo's "dismiss stale approvals" setting
**[verify]**. Fix: give bot commands classified as `review.approve` the same
freeze as 1b.

## 2. `anyPr` turns one gate-label tap into "any PR, including ones that do not exist yet" (probe test 3)

**Code.** `grantWidthIssue` allows `anyPr` when the action keeps a `kindKeys`
target and pins no PR or head. Among grantable actions with a PR target, only
`label.add` and `label.remove` keep such a target. For non-gate labels those
are `allow` already. So `anyPr` only ever widens gate labels. The DECISIONS
example says as much: "a gate label grant covers that label on any PR".

**Attack.** The person adds `safe-to-test` to the agent's own PR 12 and picks
"any PR" so as not to tap again. For the next hour, up to 20 times, the agent
can add `safe-to-test` to any PR, including:
- a fork PR from a stranger;
- a fork PR the agent opened from another account.

That PR's code then runs in `pull_request_target` with the repo's secrets.
Keeping that from happening without a look is the whole point of
`safe-to-test`.

The same grant on `automerge` lets the agent queue any PR for a bot merge.

The probe shows a grant made on PR 12 covering PR 99.

**Fix (cheapest first).**
1. Do not offer `anyPr` for a gate label whose effect is to run or merge code.
   That is every default gate label. In practice `anyPr` would then never be
   offered.
2. If the convenience matters, narrow `anyPr` to PRs that share the approved
   PR's head repo (no fork PRs). That needs `headRepo` as a grant target from
   the PR lookup canupls already makes.
3. Change the page's wording. "Any PR" should read "any PR in octo/hello,
   including fork PRs and PRs opened later". That is what the person signs.

## 3. D260: 30 days of notifications after a stolen session

**What a thief gets.** A cookie thief registers its own endpoint. After the
session ends (12 h idle, 7 days at most), the endpoint keeps receiving for up
to 30 days after the session's last request:
- every "approval needed" notice, with the `intentSummary` (action, repo,
  PR or branch);
- the coalesced "agent X has N requests" notices;
- every "passkey added" notice.

The thief cannot approve, deny or read beyond that. D260 says this.

**Why it is not yet acceptable.** The person can end the endpoint only with
"Sign out everywhere", and nothing tells them they need to. D240 left the
session list for later, and subscriptions are not listed anywhere. The
person therefore cannot see a second device getting their notices. For a
private repo, 30 days of "pr.merge acme/secret-thing#41 base main" is a
real leak of names and timing.

**Fix.** List notification devices on the passkeys page: user agent at
registration, last visit, and the session state (live, ended). Give each a
"Stop". That is narrowing, so a session suffices. With the list, 30 days is
fine. Without it, cap the life after the session at 7 days.

## 4. Checked and holding

**Subset signing (D256).**
- The signed change names `edits`, the accepted indexes.
- `finishPolicySignature` → `applyProposal` re-applies exactly those indexes
  to the policy at `base`, and refuses unless the result is byte-equal to the
  signed policy.
- `applyEditSubset` refuses indexes that repeat, are out of range or are out
  of order.
- `acceptedPolicy` runs `agentProposalIssue` on the subset, so leaving out a
  tightening edit cannot make a high-impact action `allow`.
- On the page, `ProposalEdits` disables the checkboxes while a review loads,
  so the shown diff cannot lag the ticked set.
- A stolen session can rebase but not sign. Rebase re-applies the same edits,
  and the stale check stops a sign against an old base.

**`adoptedDefaults` (D258).**
- It is the baseline only when no version is in force and the change is not a
  proposal (`reviewBaseline`).
- Anything beyond the defaults still needs the loosening confirm.
- After version 1 it is never used. Only a writer to the data directory
  could get back to "no version".

**`credentials/check` and `GET /api/credentials` (D258).**
- Both need a session; the agent API cannot reach them.
- `checkCredential` builds a fresh resolver whose only route is the typed id
  (`lookupCredentials` with `readCredential` alone, no fallback). It reads
  `viewer` with a persisted GraphQL POST, which does not draw on the broker's
  GET budget.
- A wrong id, a credential not for canupls and a locked vault answer the same
  `unknown`.
- One usability gap: `ok: <login>` names the token's user, not the owner it
  covers. An org token shows your login, so the check cannot catch a wrong
  owner mapping. Say so next to the result.

**Abort (D246).**
- `consumeApproved` and `spendGrants` check `signal.aborted` after the
  re-check and before they consume or spend.
- The hold races `callAborted`.
- A policy `allow` consumes nothing, so there is nothing to protect.
- The open race D246 names (a close after consume) only burns the approval.
  It never sends a request.

**Banner (D254).** It stays a hint. The agent cannot influence the approver's
user agent or address. The red/quiet split matches what the decision says.

## Fix first

1. §1a: the dispatch ref head as a re-checked, grant-pinned target.
2. §2: no `anyPr` for gate labels, or at least none on fork PRs.
3. §1b and §1c: a freeze on gate-label adds and bot approvals.
4. §3: notification devices listed, each with a Stop.
