# In force now

The approval page and the vault page now show one sentence whose words are the
choices, and Deny opens its own screen (C-sentence-approval-form). The drawings
and labels below show the earlier layout.

How the person sees, and ends, what they have let their agents do beyond the
policy. The owner approved §9's Q1 to Q13 as recommended on 2026-11-26
(C226). §11 is the build order and what each step built.

It questions parts of `docs/design/approval-options.md` (C190 to C192) and
`docs/design/ui-states.md`; §8 says which.

## 1. What goes wrong today

Each row is today's behavior, with where the code says so.

| # | Today | Where |
|---|---|---|
| 1 | One push asked four times. A retry matches its approval by a hash of the request's bytes, and git rebuilds the pack on each push. | issue dsfaccini/scro#8; `callFingerprint` in `gate/packages/core/src/approval.ts`; `githubModule.retryRequest` in `gate/apps/web/src/server/github/gate.ts` |
| 2 | The queue joins a new ask to a waiting one only when the bytes hash the same, so two asks that read the same can wait side by side. | `openApproval` in `gate/apps/web/src/server/authorize/flow.ts` (`findPending(fingerprint)`) |
| 3 | A deny matches "the same request, however it is worded"; an approval does not. Two identities for one request. | `findDenied(fingerprint, denyKey, …)` against `findApproved(fingerprint, …)` in `gate/apps/web/src/server/approvals/store.ts` |
| 4 | What is in force is spread over three pages. Grants: the activity page, and the page of the approval that made each. Agent blocks and frozen branches: the queue and the activity page. | `GrantList` in `gate/apps/web/src/components/Activity.tsx`; `ApprovalDecided` in `ApprovalView.tsx`; `routes/approvals.index.tsx`; `routes/activity.tsx` |
| 5 | An approval the agent has not used yet lets one retry through for 15 min. It shows only as a history line, and nothing ends it. | `approvedTtlMs`, and `next` in `approval.ts` (from `Approved` only `Consume` and `Expire`); `outcomeWords` `approved-unused` in `Activity.tsx`; no route under `gate/apps/web/src/routes/api/approvals/` expires one |
| 6 | An hour-long deny shows only on its own approval's page, and nothing ends it early. | `ApprovalDecided` ("Until …"); `recordDenial` is the only writer of `denied_until` in `approvals/store.ts` |
| 7 | The same act has three names: Revoke, End now, Lift. | `GrantList`; `ApprovalDecided`; `AgentBlockNotice` in `AgentBlock.tsx`, `FrozenBranches.tsx` |
| 8 | The list can show a grant that no longer covers anything: the list checks time, uses and revocation, the cover check also the policy's cap. | `liveRows` in `approvals/grant-store.ts` against `fitsCap` in `grantCovers`, `gate/packages/core/src/github/grant.ts` |
| 9 | Blocking an agent for an hour leaves its grants. When the block lapses, a grant of up to 24 h resumes with no word. | `blockAgent` in `approvals/approvals.ts`; caps in C190 |
| 10 | A new policy version settles waiting approvals and leaves grants alone, so a grant the policy now makes pointless, or dead, stays listed. | `gate/apps/web/src/server/vault/policy.ts` (`waitingLetThrough` with `grants: []`) |
| 11 | A new grant is stored whatever grants exist, so one agent can hold a grant inside a wider one. Ending the narrow one changes nothing. | `create` in `approvals/grant-store.ts` |
| 12 | An approved, unused approval that a new grant also covers stays approved: two things let the same request through. | `next` in `approval.ts` (`Settle` from `Pending` only); approval-options §6.11 |
| 13 | The screen says grant, grants in force, policy version N, settled-style wording ("Let through by a grant or policy version you signed for another request"), "retry", "uses". | `Activity.tsx`; `gate/apps/web/src/lib/approval-status.ts`; `QueueItem.tsx` |

Rows 8 to 12 share one fault: **a row on screen can be untrue**, because
something else overrides it. Then End appears not to work, and the person has
made a bug for themselves without doing anything wrong.

## 2. The model

The person holds two ideas, and no new noun.

1. **The policy** decides every request, always: go ahead, ask me, or never.
2. **Now**: the short list of things the person said that hold until a time.
   Each is a yes or a no, reads as one sentence, has an end, and has one
   button that ends it.

"What may my agents do right now" is the policy plus that list. Nothing else
decides a request.

| What the person said | Sentence on screen | Ends by itself | Inside scro |
|---|---|---|---|
| Yes, this one | buildbox may push 2 commits to main of pydantic-ai, once | when sent, or after 15 min | approval in `Approved` |
| Yes, these, until a time | buildbox may push to main of pydantic-ai | at the time | grant |
| No, and don't ask again | buildbox: push 7151deb to acme/pydantic-ai is denied without asking | after 1 h | standing deny |
| No to everything from a machine | buildbox: every request is denied | after 1 h | block |
| scro holds a branch | Pushes to fix-ci of acme/web are denied while #12 may merge | when #12 merges or closes | frozen branch |
| Yes, these, from now on | not on the list: it is the policy | never | policy version |

### 2.1 Words

On screen:

- **Now** — the page. Sub-tabs **Waiting**, **Allowed**, **Blocked**
  (C509); a screen reader reads each part's heading as **Waiting for you**,
  **Allowed for now**, **Blocked for now**.
- **Policy**; a request is **allowed**, **asks you**, or is **denied**.
- **once**, **until 18:40**, **from now on** — the three lengths of a yes.
- **End**, **Ask me again**, **Unblock**, **Unfreeze** — each row's one
  button, named for what happens next.
- **Block buildbox for 1 h** — in place of "Deny all from buildbox"; now the name of the lock icon on the vault page (C-machine-block).

The yes for a while gets **no noun**. The row is a sentence, the heading is
"Allowed for now", and the option is "until 18:40". A noun would be one more
thing to learn, and no screen below needs one. `grant` stays the glossary's
and the code's word.

Never on screen, each only under **Details**: grant, grant width (`exact`,
`anyCommit`, `anyPr`, `wholeRepo`), exclusion, fingerprint, retry digest,
hold, re-check, intent, settle and settled, standing deny, deny key, consume,
the state names (pending, approved, consumed, expired), cap, uses, policy
version numbers, action ids such as `git.push`, approval and grant ids.

### 2.2 Four rules that keep the list true

- **R1. One list.** Everything in force beyond the policy is on Now, and
  only there. No other page lists it.
- **R2. Every row is true as written.** No row is overridden by another row
  or by the policy without saying so in its own line. §4 is how.
- **R3. One request, one ask.** Two asks that read the same to the person
  are one ask. §4.1.
- **R4. Ending is one tap, and never asks for a passkey unless a request
  could then go through without one.** End and Ask me again need the session
  only. Unblock and Unfreeze need a passkey that unlocks.

## 3. Screens

Phone, 390 wide. Exact words.

### 3.1 Now

Replaces the queue (`/approvals`). First screen:

```
┌──────────────────────────────────────┐
│ Waiting for you                      │
│ buildbox · Push 2 commits to main    │
│ pydantic/pydantic-ai · waiting     › │
│ buildbox · Merge #123                │
│ pydantic/pydantic-ai · waiting     › │
│                                      │
│ Allowed for now                      │
│ buildbox may push to main of         │
│ pydantic/pydantic-ai                 │
│ until 18:40                  [ End ] │
│ buildbox may merge #118 of           │
│ pydantic/pydantic-ai, once           │
│ not sent yet · until 17:25   [ End ] │
│                                      │
│ Blocked for now                      │
│ ci-runner: every request is denied   │
│ until 18:30              [ Unblock ] │
│ buildbox: push 7151deb to            │
│ acme/pydantic-ai is denied           │
│ without asking                       │
│ until 18:10         [ Ask me again ] │
│                                      │
│ Everything else follows your policy ›│
│ Stop every agent: lock the vault ›   │
└──────────────────────────────────────┘
```

- Since C509 the three parts are sub-tabs, Waiting, Allowed and Blocked,
  each with how many rows it holds when it holds any; an empty one still
  opens, and Waiting opens first. The section names below are the screen
  reader's headings.
- **Waiting for you** lists every waiting item since C260, not only the
  requests: proposals, credential offers and requests, unfreeze asks,
  tokens at an expiry alert, the vault's locks and its window's last hour
  (`docs/reviews/waiting-items-audit-2026-11-27.md` §4.6). A freeze an
  agent asked to unfreeze is there, not under Blocked for now; a lock the
  person made is under Blocked for now.
- A section with no rows is one line: "Nothing is waiting for you.",
  "Nothing beyond your policy is allowed.", "Nothing is blocked."
- Rows are grouped by agent when more than one agent has rows.
- **Details** opens by tapping a row's sentence: what still asks ("Still
  asks: force pushes, pushes that change CI, build or dependency files"),
  "3 of 250 pushes used", the action id, the passkey that signed, a link to
  the approval it came from.
- **End** acts at once, with no confirm. The row becomes "Ended. buildbox's
  next push to main asks you." until the page is left. There is no undo:
  undoing would widen. A stray tap costs one later ask.
- **Ask me again** acts at once: "Ended. buildbox's next try asks you."
- **Unblock** and **Unfreeze** open the vault page: Unblock at the machine,
  whose lock icon lifts the block (C-machine-block), Unfreeze at a button that
  says "Unfreeze fix-ci with passkey".
- A row that something holds back says so in place of its end line:
  "on hold: fix-ci is frozen for #12".
- A frozen branch's row: "Pushes to fix-ci of acme/web are denied while #12
  may auto-merge · ends when #12 merges or closes · [ Unfreeze ]".

### 3.2 An ask

```
┌──────────────────────────────────────┐
│ ‹ Now                         1 of 2 │
│ buildbox wants to                    │
│ Push 2 commits to main               │
│ pydantic/pydantic-ai                 │
│ 3 files · no sensitive paths         │
│ Details ▾                            │
│                                      │
│ Allow                                │
│ ◉ This push only                     │
│ ○ Pushes to main, until 18:40        │
│ ○ Pushes to main, from now on        │
│                                      │
│ [ Review and approve ]  [   Deny   ] │
│ Other ways to say no ▾               │
└──────────────────────────────────────┘
```

The three options are one sentence at three lengths. "This push only" is
picked on every open (C192, kept), except a reload of the approval's page,
or a return to it from the vault page, in the same tab, which keeps the
pick made there (C-approval-page-return).

"until 18:40" picked:

```
│ ◉ Pushes to main, until 18:40        │
│   [15 min] [1 h] [■4 h] [8 h] [24 h] │
│   [Other]                            │
│   Only buildbox. Still asks: force   │
│   pushes, and pushes that change CI, │
│   build or dependency files.         │
│   End it any time on Now.            │
│   Change what still asks ▾           │
│                                      │
│ [ Review: allow until 18:40 ] [Deny] │
```

"Change what still asks" holds the one exclusion the person may let through,
unticked (without a loophole badge or warning, which stay on policy changes
only, C-loophole-warnings-policy-only), and the wider reach when the
action has one ("Any branch but main").

"from now on" picked:

```
│ ◉ Pushes to main, from now on        │
│   [■this repo] [all of pydantic]     │
│   Changes your policy: every agent,  │
│   not only buildbox, until you       │
│   change it back. Still asks: force  │
│   pushes, and pushes that change CI, │
│   build or dependency files.         │
│                                      │
│ [ Review the policy change ] [ Deny ]│
```

"Other ways to say no", closed until tapped:

```
│ Deny with a note for buildbox ›      │
│ Deny, and don't ask again for 1 h    │
│ Stop every agent: lock the vault ›   │
```

Blocking the machine is no way to say no to one request (C-machine-block). A
plain link below, "Block buildbox on the vault page", shows the machine
there.

**One line of context above "Allow"**, only when true, so a repeat is never a
surprise:

- "You approved this same push at 17:10. buildbox did not send it within
  15 min."
- "Not covered by "pushes to main, until 18:40": it changes
  `.github/workflows/ci.yml`."
- "Your "pushes to main, until 18:40" ran out: 250 pushes used."
- "buildbox is asking again: you denied this at 17:02."

### 3.3 The vault page

One sentence, one button that says what it signs.

| Picked | Title and button | Sentence above the button |
|---|---|---|
| This push only | Approve this push with passkey | buildbox pushes 2 commits to main of pydantic/pydantic-ai. |
| until 18:40 | Allow until 18:40 with passkey | buildbox may push to main of pydantic/pydantic-ai until 18:40. Still asks: force pushes, sensitive paths. |
| from now on | Change the policy with passkey | Every agent may push to main of pydantic/pydantic-ai. Still asks: force pushes, sensitive paths. |

Under the sentence, only when true, what the tap also does:

- "Also lets through, waiting now: buildbox, merge #123." (built, C191)
- "Replaces: buildbox may push to main until 17:30." (§4.2)
- "Ends, because the policy then decides it: buildbox may push to main until
  18:40." (§4.4)
- "Stays denied until 18:10: buildbox's push 7151deb." (§4.3)

"Everything the passkey signs" stays one tap away, with the version number
and the signed rows.

### 3.4 After the tap, and History

The approval's page shows the outcome and the next ask, as today
(ui-states R5), in these words:

| Outcome | Words |
|---|---|
| approved, sent | Approved. buildbox's push went through. |
| approved, not sent | Approved. buildbox has until 17:25 to send it. **End** |
| allowed until | Approved. buildbox may push to main of pydantic/pydantic-ai until 18:40. **End** |
| let through by another yes | Went through: you allowed pushes to main until 18:40. |
| let through by the policy | Went through: your policy now allows it. |
| denied | Denied. |
| denied, don't ask again | Denied. buildbox's next tries are denied without asking until 18:10. **Ask me again** |
| nobody decided | Expired. Nobody decided within the hour. |
| approved, never sent | Expired. You approved it at 17:10; buildbox did not send it within 15 min. |

Since C506 an approval approved and sent, and a plain deny, show only their
badge ("approved and sent", "denied"); those two rows carry no line.

The activity page becomes **History**: what was asked and how it ended, what
ended and why ("Ended by you", "Ran out at 18:40", "250 pushes used",
"Replaced", "The policy now decides it", "Ended when you blocked buildbox"),
the workflow scan and the audit log. It lists nothing in force (R1).

## 4. Duplicates and overlaps, by construction

### 4.1 One request, one ask

Three parts. The first is C199's fix, built.

1. **A retry matches by what it does, not by its bytes.** Each kind of
   request names the transport noise its fingerprint leaves out
   (`retryRequest`, as the AWS gate does). Dropping noise fails safe: a
   missed piece asks again, and never lets another request ride an approval.
   Every action that asks by default gets an e2e test in which the real `gh`
   or `git` sends it twice and both share a fingerprint (`gate/e2e`).
2. **The queue joins asks that read the same.** A new ask whose intent equals
   a waiting one of the same agent in everything but the body HMAC
   (`sameButBodyHmac`, which `approveApproval` already uses) joins it, as a
   byte-equal retry does today. The person cannot tell the two apart, so they
   are one decision. The approval signs the latest body, and only the request
   with that body uses it, as today. A tap approves only the request its page
   showed: when another request joins after the page began, the gate refuses
   the tap and the page asks for a new one. Result: the queue never holds two rows with the same words.
3. **A repeat says why.** An ask for the same action on the same targets
   (`standingDenyKey`) as an approval the person approved within the hour,
   and which was never used, shows §3.2's first context line and writes an
   `approval.repeat` row to the gate audit log. That row is the signature of
   a fingerprint that still hashes noise: with it, the bug C199 fixes would have
   been found at the second ask.

Not proposed: matching an approval by targets alone. A deny may ignore how a
request is worded; an approval may not, since the body can be the effect (a
comment's text, a file's content).

### 4.2 A yes inside a wider yes

For one agent, action and repo, the reaches a yes can have are nested or
disjoint (approval-options §4: "one point on a line"). The build proves that
with a property test over `grantTargetsFor`.

- **A new yes ends every yes of the same agent that it contains**, a
  not-yet-sent "once" included, in the transaction that stores it. The vault
  page names each before the tap ("Replaces: …").
- It ends a contained one that would have lasted longer too. That fails
  closed: at worst one more ask later.
- A request that an existing yes covers never asks, so a second equal yes
  cannot be made (`spendGrants` in `flow.ts`), and the other waiting asks it
  covers are settled (C191).

So one agent never holds two rows where one is inside the other, and End on
a row always changes what happens next.

### 4.3 A yes and a no

No beats yes, and a yes never erases a no.

- Order today, kept: a block, at the proxy process, then the policy's deny, then a frozen
  branch, then an hour-long deny, then a yes (`decideOnce` and `ask` in
  `flow.ts`).
- An hour-long deny names one request. A wider yes made later leaves it, and
  the vault page says so before the tap ("Stays denied until 18:10: …"). The
  row on Now stays true: it names that one push.
- **Blocking an agent ends what it is allowed for now** (§9 Q6). The block
  lapses by itself after an hour; a yes of up to 24 h must not come back
  with it.
- A frozen branch holds a yes back without ending it; the row says "on hold"
  (§3.1).

### 4.4 A yes and the policy

After every policy version, each yes is checked against the request it was
made for:

- the policy now allows that request: the yes ends, "The policy now decides
  it";
- the policy now denies it, or its time or count no longer fits the policy's
  cap: the yes ends, "The policy no longer permits it".

The vault page names each before the tap. This also covers "from now on"
picked while an "until" is in force for the same kind.

A no wins over the policy too. A version that would allow a request the
person denied for an hour cannot be signed while that deny stands, whether
the person edited it or an agent proposed it. The review lists each such
deny in one line, with Ask me again; once each is lifted, signing works. The
request stays denied until its deny ends or is lifted (C273).

Two drafts cannot both land: a draft names the version it was made from, and
a stale one is refused (`stalePolicy` in
`gate/apps/web/src/server/policy/handlers.ts`). "From now on" is offered only
when the draft allows the request (C192), so the same rule is never added
twice.

### 4.5 Already impossible, kept

- Approving one ask twice, from two devices: the second is refused
  (`ApprovalConflict` in `approveApproval`).
- Blocking an agent twice: one row, the later end (`block` in
  `approvals/agent-blocks.ts`).
- Two hour-long denies of one request: while it stands, the request does not
  ask (`findDenied` in `flow.ts`).

## 5. Wording rules

1. **Say what happens, in the agent's name.** "buildbox may push to main of
   pydantic/pydantic-ai", never "git.push grant, anyCommit".
2. **A clock time, never a span or a count.** "until 18:40"; the chips pick
   it. The count is a runaway bound: under Details, and in the ask that
   follows when it runs out.
3. **One axis per choice.** The three options differ in length of time only.
   Who ("only buildbox", "every agent") and what still asks are stated under
   the picked option, not chosen.
4. **A button names its outcome.** "Ask me again", "Allow until 18:40 with
   passkey", "Change the policy with passkey".
5. **Detail is one tap away, and never needed to choose.** Ids, action
   names, version numbers, counts and signed rows live under Details or
   "Everything the passkey signs".
6. **A line of context appears only when it is true.** No standing
   explanations.

## 6. Passkey

| Act | Passkey | Why |
|---|---|---|
| End a yes, sent or not | no | it narrows (as `revokeGrant` today, D207) |
| Ask me again | no | the request then asks; nothing goes through without a tap |
| Deny, deny for 1 h, block a machine | no | it narrows, as today |
| Unblock, Unfreeze | yes | requests go through again with no further tap, as today |
| Approve, allow until, change the policy | yes | it widens |

The passkey prompt comes only on the vault page, after the person picked an
option and tapped a button that names it (C176, kept). Nothing on Now
prompts for a passkey by itself.

## 7. What changes in the code

A sizing, not a plan.

| Where | Change |
|---|---|
| `gate/apps/web/src/server/` new `now.ts`, `routes/api/now.ts` | one read: waiting asks, yeses (grants and approved-unused approvals), blocks (agent blocks, hour-long denies, frozen branches), each with its sentence, end, button and "on hold" |
| `routes/approvals.index.tsx`, `QueueItem.tsx` | become Now (§3.1); the route path stays `/approvals` so notifications and return paths keep working |
| `routes/activity.tsx`, `Activity.tsx` | History: `GrantList`, block notices and `FrozenBranches` leave; outcome words of §3.4 |
| `Nav.tsx`, `routes/index.tsx` | Now, History; the overview's first link shows "2 waiting · 3 in force" |
| `ApprovalDecision.tsx`, `server/github/approval-options.ts` | option labels and sentences of §3.2; "Other ways to say no"; context lines |
| `lib/approval-status.ts`, `lib/grant-words.ts`, `server/activity.ts` (`auditText`) | words of §3.4; no "grant", "retry", "uses" outside Details |
| `packages/core/src/approval.ts` | `Settle` from `Approved` (§4.2), so a contained "once" ends as replaced |
| `approvals/approvals.ts` | `approveApproval` ends contained grants and approvals; `blockAgent` ends the agent's grants; a route that expires an approved approval; a route that clears `denied_until` |
| `approvals/grant-store.ts` | `revoke` takes a reason (you, replaced, policy, block); `live` drops what the policy no longer permits |
| `vault/policy.ts`, `vault/approval.ts` | the checks of §4.2 and §4.4 before the tap as context lines, and applied at finish |
| `authorize/flow.ts` | `openApproval` joins on the same intent (§4.1.2); the `approval.repeat` audit row |
| `server/github/gate.ts` | `retryRequest` per request kind, with the e2e tests of §4.1.1 |
| `proxy/internal/admin/assets/app.js` | `CEREMONY_TEXT` and the approval button: the words of §3.3 |
| `server/agent/approvals.ts`, `agent/can.ts`, the skill | agent messages say "allowed until 18:40 without asking" for "a grant covers" |
| `GLOSSARY.md` | `grant`, `standing deny`, `settled`, `agent block`: add "Not a word on screen" with the screen's words; `approval option`: the new labels |

No new stored object, no new ceremony, and no change to what is signed.

## 8. What this changes in the approved designs

- **approval-options §6.1, C192**: the question "How far should this
  approval reach?" and the labels "for a while" and "Stop asking for these"
  give way to "Allow" with "this push only", "until 18:40", "from now on".
  "Stop asking" changes grammar between options and hides that it is
  permanent and for every agent.
- **approval-options §6.2, C192**: the plan to list grants on the queue
  "above the pending approvals" with End now, while the activity page keeps
  Revoke, would make two lists. One list (R1), and waiting asks stay first.
- **approval-options §6.3**: "up to 250 pushes" leaves the option's sentence
  for Details.
- **approval-options §6.11**: "An approved approval that a new grant or
  version also covers stays approved" becomes: it ends as replaced (§4.2).
- **approval-options §6.6**: "Stop asking for these" on each grant row is
  dropped from the list. The next ask offers "from now on"; a second button
  per row costs more than it saves.
- **C188**: "Deny, and don't ask me again for 1 h" moves under "Other ways
  to say no", and gains its row and "Ask me again".
- **ui-states §4.2, §4.6**: the queue and activity pages' block and freeze
  views move to Now; the lift flow (`ui-flows/lift.ts`) is unchanged.
- **Kept**: the narrowest option picked on every open, the duration chips
  and caps, exclusions, settling, the choice stored with the session, the
  hand-off, every ceremony.

## 9. Decisions for the owner

Each a yes or no, with the recommendation.

1. **Q1.** One page, Now, holds everything in force beyond the policy
   (waiting, allowed for now, blocked for now); the activity page becomes
   History and lists nothing in force? **Yes.**
2. **Q2.** No noun on screen for a grant: rows are sentences under "Allowed
   for now", and `grant` stays in the glossary and the code? **Yes.**
3. **Q3.** Replace "How far should this approval reach? / for a while / Stop
   asking for these" with "Allow: this push only / pushes to main, until
   18:40 / pushes to main, from now on"? **Yes.** It revises words you
   approved today in C192.
4. **Q4.** List an approved, not-yet-sent request under "Allowed for now",
   with End and no passkey? **Yes.**
5. **Q5.** "Ask me again" ends an hour-long deny early with no passkey,
   since the request then asks? **Yes.**
6. **Q6.** Blocking an agent also ends what it is allowed for now? **Yes.**
   Otherwise a yes of up to 24 h resumes when the hour ends.
7. **Q7.** A new yes ends the same agent's yeses it contains, one that would
   have lasted longer included, named on the vault page before the tap?
   **Yes.**
8. **Q8.** A policy change ends each yes it makes pointless or no longer
   permits, named before the tap? **Yes.**
9. **Q9.** A later, wider yes leaves an hour-long deny standing, and the
   vault page says so? **Yes.** The other way, a yes that silently lifts a
   no, widens more than the person read.
10. **Q10.** The queue joins asks that read the same from one agent, and a
    repeat of an approved, unused request says so and writes an audit row?
    **Yes.**
11. **Q11.** End acts at once, with no confirm and no undo? **Yes.**
12. **Q12.** "Block buildbox for 1 h" and "Unblock" replace "Deny all from
    buildbox" and "Lift the block"; the vault page's buttons drop the
    version number ("Change the policy with passkey")? **Yes.**
13. **Q13.** Counts ("3 of 250 pushes used"), action ids and version numbers
    show only under Details? **Yes.**

## 10. Scope decisions

Each deliberate:

- **The AWS gate** gets the same page and words; its rows come from the same
  read. Its options wait, as approval-options §7 says.
- **Proposals and the policy editor** are untouched. "Policy" keeps its
  name: the owner and the docs use it.
- **The 15 min an approved request has to be sent** stays (`approvedTtlMs`).
  §3.2's context line explains a late one.
- **No "end everything" button.** Block an agent, or lock the vault.
- **No yes for every agent or across repos**: that is the policy
  (approval-options §9, kept).
- **No rename of `grant` in code or wire strings.**

## 11. Build order

Each step ships on its own, in this order. The first three need no new
words on the approval page; the fourth changes words the owner approved in
C192.

1. **Now and History** (Q1, Q2, Q4, Q5, Q11, Q13): `GET /api/now`, the
   Now page at `/approvals` with its three sections, End on a grant and on
   an approved request not sent yet, Ask me again on a standing deny,
   Unblock and Unfreeze through the lift flow; History at `/history` with
   the yeses that ended and why; the overview's "2 waiting · 3 in force".
   Built (C226).
2. **Blocking ends the agent's yeses** (Q6). Built (C226).
3. **One request, one ask** (Q10): retries by what they do (C199,
   built before); the queue joins asks that read the same; a repeat of
   an approved request that never went through says so above the choice and
   writes `approval.repeat`. Built (C226).
4. **The words of the choice** (Q3, Q12): "Allow: this push only / until
   18:40 / from now on", "Other ways to say no", "Block buildbox for 1 h",
   Unblock and Unfreeze, and the vault page's buttons of §3.3. Built
   (C227).
5. **A yes ends the yeses it contains** (Q7), named on the vault page
   before the tap ("Replaces: …"). Built (C243).
6. **A policy version ends the yeses it makes pointless or no longer
   permits** (Q8), and a later yes leaves a standing deny (Q9), each named
   on the vault page before the tap. Built (C246).
7. **The other context lines of §3.2**: "Not covered by …", "… ran out",
   "asking again: you denied this at …". Built (C249).
