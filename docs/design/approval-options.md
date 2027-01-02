# Approval options

The approval page now asks with one sentence whose words are the choices
(C-sentence-approval-form); §6.1 and §6.2 describe it. The other sections are the
first design and use its words, such as "Requests like this, for a while".

The owner approved §12 as recommended (Q1 to Q12, 2026-11-26), with his
additions of that day: a deny covers its request only (C188), "Stop asking
for pushes outside your owners", a draft that edits the rule that decided,
and agents that point the person at "Stop asking". Built in C188 to C192;
where the build differs, `DECISIONS.md` says why. §6.12's table was the
sizing before the build.

## 1. The problem

The owner approves, one at a time, requests for work he does all day (owner
feedback 2026-11-26, item 22). His screenshot held three asks from buildbox:
`pr.edit` on an owner the policy did not list, `git.push` to `main` and
`pr.auto_merge`. His proposal: when approving, offer "approve this type of
action for n hours", n choosable with a default, with stackable scope
modifiers ("this repo only", "this PR only"), and last an option to change
the policy itself.

None of his three examples can get a grant today:

| Ask | Why it asked | Grant today | Code |
|---|---|---|---|
| `pr.edit` on an unlisted owner | allow-by-default writes on an owner the policy does not list ask | none: the action's cap is `—` | `defaultPolicy` rule `ownerListed: false`, `github/policy.ts`; `gate/docs/actions.md` |
| `git.push` to `main` | default-branch pushes ask | none: a default-branch push grant pins its commit, so it could only let the same push through again, and the page offers none (D121, D252) | `pinnedGrantTargets`, `offeredGrantWidths` in `github/grant.ts` |
| `pr.auto_merge` | asks by default | none: it pins its PR and head (D121, D156) | same |

So the only relief is a rule the person writes in the policy editor, which
D121 chose on purpose ("explicit and visible, not a tap under fatigue"). The
owner finds that editor unreadable (item 16) and unguided (item 20). Where a
grant does exist its cap is 1 h (`hour20`, `hour50` in
`github/actions.ts`), and the vault page asks for minutes and uses in two
number fields that start at 30 min and 5 uses (`grantControl` in
`proxy/internal/admin/assets/app.js`).

Items 3, 13, 16 and 19 to 21 of the same feedback bear on the design: no
control whose moment has passed (3), an approval screen that holds too much
(13), policy in sentences (16), owner-to-credential mapping (19), the person
does a task on a guided screen or the agent does it from its shell, never the
person following an agent's chat (20), and prefilled cross-links between the
gate app and the vault page (21).

## 2. What the design must keep

From the code and the decisions in force:

- **Invariants** (`gate/AGENTS.md`): fail closed; locked actions stay `deny`;
  every state change that widens access needs a passkey signature over the
  canonical change; an agent cannot sign or approve; the UI origin never calls
  WebAuthn, every tap runs on the vault page (C3).
- **High-impact rule** (D177, D235, `highImpactActions`, `gate/docs/actions.md`
  "High-impact actions"): making `allow` any of `pr.merge`, `pr.auto_merge`,
  `review.approve`, `git.push` to the default branch or `release/*`,
  `tag.push`, `tag.delete`, `release.publish`, `release.delete`,
  `deployment.create`, `environment.approve`, `secret.write`, `variable.write`,
  `workflow.dispatch`, `workflow.rerun` of a run `pull_request` did not
  trigger, `workflow.approve`, `workflow.manage`, `status.set`, `bot.invoke`,
  `credential.remove`, `access.remove`, or a locked action. A proposal
  carrying one must hold only that one edit, shows it in red and requires
  explicit confirmation before signing (revising D177).
- **Prompt rule** (C176): a passkey button appears only after the person
  chose to act; an optional change is first a plain choice with no passkey
  button; a tap names what it signs before its button.
- **Grants** (D26, D121, D156, D252, D265, `github/grant.ts`): a grant is an
  agent, an action, a repo and the targets its width keeps (`exact`, `anyPr`,
  `wholeRepo`), bounded by minutes and uses under the policy's grant cap. It
  only turns an `ask` into `allow`, never a `deny`. `grantCovers` checks it
  again on every use against the policy in force, and the re-check classifies
  the request again before it goes out. The activity page lists grants in
  force with Revoke, which needs no passkey.
- **The approval ceremony** (`proxy/docs/vault-relay.md` §3): one assertion
  over the intent, the grant text or `null`, and the nonce
  (`challengeMessage`). The gate offers grant choices only when the intent has
  exactly one `ask` action, 1 to 8 choices; the vault page adds the limit the
  person picks; `approval.finish` refuses a grant that `grantScopeFor` would
  not build from the policy in force (`409 grant_refused`).
- **The hold** (`authorize/flow.ts`): a held GitHub call waits up to 90 s for
  its approval to leave `Pending`. A new policy version or a new grant does
  not wake it, and a woken call goes on with the policy, credential and freeze
  check it read before the hold (`holdOn`).
- **Rule conditions** (`policy.ts` `evaluateActionWorkWith`,
  `github/policy.ts` `matchTargetCondition`): a rule whose condition names a
  target the action lacks is `Indeterminate`, which denies the action. The
  AWS gate's `allow` rules answer at most `ask` for a fact that makes a call
  unusual (`matchAtLeast("ask")` for `bypassesGovernance`, `aws/policy.ts`).
- **What the agent reads** (`server/agent/approvals.ts`, `scro can`): `scro
  approvals` already says "A grant also covers … for N min or M uses", and
  `scro can` names `grant` as what decided.

## 3. Research

Each source was opened for this design; numbers in quotes are quoted from it.
Design review §2 (`docs/reviews/design-review-2026-11-26.md`) cites the
habituation and push-fatigue sources behind C176, which hold here too.

**Prompt volume erodes judgment, in agent tools too.**

- Claude Code users "approve 97% of permission prompts", and people "blocked
  about 17% of dangerous commands early in a session, dropping to about 5%
  after 50 or more prior prompts" ([Claude blog, auto mode as
  default](https://claude.com/blog/auto-mode-default-in-claude-code)). Manual
  prompts: "users accept 93% of them anyway" ([Anthropic, auto
  mode](https://www.anthropic.com/engineering/claude-code-auto-mode));
  sandboxing "reduces permission prompts by 84%" ([Anthropic,
  sandboxing](https://www.anthropic.com/engineering/claude-code-sandboxing)).
  → Every routine ask a grant removes makes the asks that remain count.
- Approving every command "dramatically reduces" what agents can do, and
  "Most people choose option 3", taking the risk ([Simon
  Willison](https://simonwillison.net/2025/Sep/30/designing-agentic-loops/)).
  → A gate that asks too often is routed around (`gate/AGENTS.md`, "Locking
  an action").
- Attention to warnings fell over a "five-day" week; polymorphic warnings
  "substantially reduced habituation" ([Vance et al., MISQ
  2018](https://scholarsarchive.byu.edu/facpub/6495)). Habituation to routine
  notices carries over to a rare one by "similarity in look and feel" ([Vance
  et al., SOUPS 2019](https://www.usenix.org/conference/soups2019/presentation/vance)).
  → A wider reach must not look like approving once: its own title, sentence
  and button (§6.9).
- An inhibitive step at the deciding field made habituated people "two to
  three times more likely to make an informed decision" ([Bravo-Lillo et al.,
  SOUPS 2013](https://cups.cs.cmu.edu/soups/2013/proceedings/a6_Bravo-Lillo.pdf)).
  → Keep the vault page's loosening confirm for a policy change.

**Duration and scope.**

- Android's "Only this time"
  ([Android](https://developer.android.com/training/permissions/requesting)),
  iOS's "Allow Once" ([Apple](https://support.apple.com/en-us/102515)) and
  Chrome's "Allow this time", capped at "16 hours", because "users often are
  not ready to make a persistent decision" ([Chrome](https://developer.chrome.com/blog/one-time-permissions)).
  VS Code offers "Allow Once", "In this Session", "Always Allow" and says
  "Prefer one-time or session approval" ([VS
  Code](https://code.visualstudio.com/docs/agents/run/approvals)); Claude Code
  sets how long "don't ask again" lasts by tool ([Claude
  Code](https://code.claude.com/docs/en/permissions)). → One-off first, a
  time-boxed middle with a hard cap, permanent last.
- Ceilings in time-boxed elevation: sudo's `timestamp_timeout` "default is 5"
  minutes ([sudoers](https://www.sudo.ws/docs/man/sudoers.man/)); Azure PIM's
  maximum activation "one to 24 hours" ([Microsoft
  Learn](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings));
  Google Cloud PAM's entitlements "between 30 minutes" and "168 hours", set in
  advance by an admin ([Google
  Cloud](https://docs.cloud.google.com/iam/docs/pam-create-entitlements)). →
  The policy sets the ceiling and a grant acts under it, as scro's caps do; 24
  h is the common ceiling for a person's own elevation.
- Ask-on-first-use "fails to account for context"
  ([Wijesekera et al., IEEE S&P 2017](https://arxiv.org/abs/1703.02090)). →
  Scope by the classified targets (repo, branch, PR), never by a string
  pattern of the request.
- Grant easily reverted actions with audit; keep prompts for the
  irreversible ([Felt et al., HotSec
  2012](https://www.usenix.org/system/files/conference/hotsec12/hotsec12-final19.pdf)).
  → No options for cap-`none` actions such as `release.publish`.

**Defaults and the number of choices.**

- Defaults move choices, "d = 0.68" over "58 studies", partly read as an
  endorsement ([Jachimowicz et al.,
  2019](https://ideas.repec.org/a/cup/bpubpo/v3y2019i02p159-186_00.html));
  order works like a default ([NN/g](https://www.nngroup.com/articles/the-power-of-defaults/)).
  → The narrowest option first and selected; "Stop asking" never selected.
- Choice overload's mean effect is "virtually zero" ([Scheibehenne et al.,
  2010](https://econpapers.repec.org/RePEc:oup:jconrs:v:37:y:2010:i:3:p:409-425));
  the limit comes from the platform: action sheets avoid "more than four
  buttons", and alerts avoid "making any button the default button" ([Apple
  HIG, action sheets](https://developer.apple.com/design/human-interface-guidelines/action-sheets),
  [alerts](https://developer.apple.com/design/human-interface-guidelines/alerts)).
  → Three options; Approve and Deny equal, neither focused.
- People deny less when they know "they can change them later" ([Bonné et
  al., SOUPS 2017](https://static.googleusercontent.com/media/research.google.com/en//pubs/archive/46261.pdf)),
  and "56.76%" of answers about which permissions an app held were wrong
  ([Winterhalter et al., SOUPS
  2026](https://www.usenix.org/system/files/soups2026-winterhalter.pdf)). →
  The sentence says the grant can be ended; grants in force are listed where
  approvals are.

**From approvals to policy.**

- IAM Access Analyzer drafts a policy from "90 days" of activity for a person
  to review ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-generation.html));
  Little Snitch keeps expired temporary rules, which the person "might want to
  turn into permanent rules" ([Little
  Snitch](https://help.obdev.at/littlesnitch5/lsc-suggestions)). People kept
  accepted recommendations: they adopted "78.7%" and "only changed 5.1%"
  ([Liu et al., SOUPS
  2016](https://www.usenix.org/conference/soups2016/technical-sessions/presentation/liu)).
  → Offer "Stop asking" also from a grant, away from a waiting request, and
  never suggest a rule broader than the request behind it.

Not found: a study that compares time-limited and permanent grants offered in
the same dialog.


## 4. Three questions the options answer

Every option the owner asked for answers three questions. Keeping them apart
keeps the screen small:

1. **How far**: this request, requests like it for a while, or requests like
   it until the person changes the policy again.
2. **Where**: the scope. A grant is always one agent and one repo; within the
   repo its width is one point on a line (`exact` ⊂ any commit ⊂ any PR ⊂ whole
   repo), so "this repo only" and "this PR only" are not two switches but one
   choice. A rule has no agent and takes repo patterns, so "every repo of
   pydantic" exists only as a policy change.
3. **Except**: exclusions, the part that does stack. An exclusion keeps out a
   request the gate can see is unusual for its kind: a force push, a change to
   a sensitive path, a PR from a fork.

## 5. Designs compared

| | A. Options on the vault page | B. Choose in the gate app, sign on the vault page | C. Suggest after repeats | D. Work sessions |
|---|---|---|---|---|
| What it is | Extend today's grant control (`grantControl`): more widths, longer caps; "Change the policy" a link at the bottom of the vault page | The gate app's approval page offers three plain choices; the vault page shows the chosen reach as a sentence and one tap named for it; a policy change hands off a prefilled draft | Approvals stay one-off. After the third approval of one kind in a day, scro shows a card: "Let buildbox push to main of pydantic-ai for 8 h?" | The person opens a session before work from the overview, such as "buildbox may push to main and merge in pydantic-ai for 4 h", like sudo or a privileged-access activation |
| Taps per routine kind per day | 1, then 0 while the grant lasts | 1, then 0 | 3, then 0 | 1, then 0 |
| Policy change | leaves the vault page for the gate app's policy page, a second visit | one visit, one tap; settles the waiting request | the card links to the policy page | none: it duplicates policy |
| Reflex risk | the widest choice sits next to the passkey button, under the signed rows (design review F1) | lowest: the default is the narrowest, a wider choice is a deliberate pick, and the button names it | low, but an agent can split work to reach the third repeat | low: decided away from a waiting agent |
| Owner's ask covered | yes, but the policy option is a detour | yes | no: no option until the third ask | partly: it needs planning ahead; asks that come mid-work still come one by one |
| Phone fit | the vault page is a plain page with no build step and every signed row; a menu grows the screen the review measured at 3,662 px | the gate app renders the choice (React, sentences); the vault page keeps one sentence and one button | a card, no menu | a form on the overview |
| Work | vault page, gate grant scope | gate app page, gate grant scope, vault page grant control, a settle step | a counter and a card | a new "session" object beside grants and rules |

**Recommended: B.** It is the owner's proposal placed where each part
belongs: the choice is made on the screen where the person read the request,
and the vault page signs only what was chosen. C's trigger is left out: a
count the agent can raise by splitting work is a nudge toward the wider
option, and the screen holds less without it. D is left for later (§11): a
grant made from the first ask of the day already is a session for one kind.

## 6. The recommended design

### 6.1 The options, in order

The gate app's approval page (`/approvals/apr_…`) is one sentence, "Let
buildbox push to main of pydantic/pydantic-ai just once". Its last words are
the option, narrowest first:

1. **just once**. Selected when the page opens, but for §6.3's exceptions.
2. **until 18:40**: one of §6.3's durations, or a typed time. A grant. How
   many uses it has follows as a word of its own.
3. **from now on**. A policy change. Which machines it covers is a word of its
   own (C-stop-asking-machine-reach).

A word that names what the request reaches, such as its pull request, is a
choice too when the action has a wider width. Picking a width that needs a
grant while the sentence says "just once" also picks a time.

When scro knows other names a target may stand for, such as other Workers of the
account, the target opens a sheet of checkboxes instead of the device's picker (C-observed-values). The request's
own name is ticked and stays so, and `+2` after it counts the ones the person
added. Adding one to a narrower yes, such as "just once", also picks a time and
the wider width that holds several names; the sheet says what that covers, and
unticking the last one goes back to the yes it opened on.

Then Deny and one filled button: "Review and approve", or "Review the policy
change". A word with one choice is plain text, so an action with neither 2 nor
3 shows a sentence with nothing to pick (§6.4).

### 6.2 The phone screens

The gate app, first screen at 390 × 844. `[…▾]` is a word to change:

```
┌──────────────────────────────────────┐
│ Let buildbox merge                   │
│ [pull request 12 ▾] into main of     │
│ octo/hello [just once ▾]             │
│ GitHub. It is waiting now. Asked     │
│ 2 min ago.                           │
│ ⚠ Pull request 12 changes            │
│   .github/workflows/ci.yml, which    │
│   decides what runs in CI.           │
│ Files changed   3                    │
│ Lines           +41 −7               │
│ Open pull request 12 on GitHub       │
│ › Request details                    │
│                                      │
│ [   Deny   ] [ Review and approve ]  │
└──────────────────────────────────────┘
```

"any pull request" and a time picked:

```
│ Let buildbox merge                   │
│ [any pull request ▾] into main of    │
│ octo/hello [until 18:40 ▾] up to     │
│ [20 times ▾]                         │
│ Pull requests that change CI, build  │
│ or dependency files, or come from    │
│ forks, still ask.                    │
```

Deny opens its own screen, whose picker also holds a deny that stands for an
hour, a block of the machine and the vault lock. The last two open the vault
page:

```
│ Don't let buildbox merge pull        │
│ request 12 into main of octo/hello   │
│ [this time ▾]                        │
│ Tell it what to do instead (optional)│
│ [                                  ] │
│                                      │
│ [  Cancel  ] [        Deny         ] │
```

The vault page repeats the sentence from the signed values:

```
┌──────────────────────────────────────┐
│ Let buildbox merge pull request 12   │
│ into main of octo/hello, once        │
│ ⚠ Pull request 12 changes            │
│   .github/workflows/ci.yml, which    │
│   decides what runs in CI.           │
│ Open pull request 12 on GitHub       │
│ ✓ Everything here matches the        │
│   proxy's own record.                │
│ Everything the passkey signs ›       │
│ [ Approve once with passkey ]        │
│ Deny on scro                         │
└──────────────────────────────────────┘
```

With a grant, the sentence ends "until 18:40 up to 20 times", the button reads
"Allow until 18:40 with passkey", and the person can change the time and (when
the choice's use cap exceeds 1) use count there (C-vault-choice-caps-and-uses). The
page offers no other width and no approve once (C287): the lines under the
sentence name that grant alone. After the tap the page shows the outcome and
"Back to scro", which leads to `/approvals/<id>/next` (C217).

### 6.3 Defaults

- **Option 1 is selected on every open.** The page never remembers the last
  choice, per action or per agent, and offers no "don't ask again". Only a
  load of the same approval's page in the same tab, such as a reload or the
  vault page's Back to scro, keeps the pick made there. An open from a
  notification, through a sign-in too, gets the normal opening choice: this
  option, or the grant the gate preselects (C351)
  (C-approval-page-return). The
  reflex path, notification → Review and approve → tap, approves one request.
  A remembered wide choice would make option 2 the reflex.
- **Duration: 4 h**, choices 15 min, 1 h, 4 h, 8 h and 24 h, those under the
  action's grant cap, the cap itself, and "another time…", a typed time up to the cap:
  minutes under a cap of 1 h or less, hours above; one over the cap is
  refused with the cap named. Under a cap shorter than 4 h the default is
  1 h, or the cap when it is shorter still; 15 min is the default only when
  it is the cap (C-grant-duration-choices). A policy may offer other durations
  in place of these; the cap and a typed time stay on offer, and the default is
  then 4 h, else 1 h, else the longest up to 4 h, else the shortest
  (C-policy-grant-durations). A time over the cap is listed and
  cannot be picked. 4 h is a block of work, so
  a kind the person grants costs one or two taps a day.
- **Uses start at the cap,** a runaway bound. The person can lower them in the
  sentence (C-choosable-grant-count).
- **Width: the narrowest that covers more than this request**, first in the
  row; a wider one is a second pick.
- **Exclusions: on, and fixed** (§6.5). A merge that changes CI still asks
  each time, whatever grant the agent holds.
- **Where, for option 3: this repo**, then the owner's repos (`owner/*`).
  No chip for `*`: a rule for every repo also reaches owners the policy does
  not list.

### 6.4 What each action offers

The gate builds every option from the classified action, never from the
agent's text, as it builds the grant offer today (`grantOffer`).

| Ask | Option 2 widths, narrowest first | Option 2 exclusions | Option 3 rule, before where-chips |
|---|---|---|---|
| `git.push` to the default branch | any commit to that branch (new width, §6.5) | `forced` (fixed); `sensitive` (excluded on every newly offered push grant) | `git.push · R · branch ~DEFAULT_BRANCH, forced false, sensitive false · allow` |
| `git.push` to `release/*` | that branch at any commit (`exact`; `release/*` never gets a whole-repo grant, C-github-grant-scoping) | `forced` (fixed); `sensitive` (excluded on every newly offered push grant) | as above with `branch release/*` |
| `pr.merge` | any PR into that base (`anyPr` keeping a known `base`) | `fork` (fixed); `sensitive` (excluded on every newly offered merge grant) | `pr.merge · R · base ~DEFAULT_BRANCH` (or `release/*` for a release base; or any non-default, non-release base with companion `ask` guards for `~DEFAULT_BRANCH` and `release/*`), `fork false, sensitive false · allow` |
| `pr.auto_merge` | that PR at any head; any PR into that base | as `pr.merge` | as `pr.merge` |
| `label.add` and `label.remove` of a label that is not an ask label, `branch.delete`, `pr.retarget`, `review.dismiss`, `comment.delete` | today's widths (`offeredGrantWidths`) | none | reusable rule, below (`release/*` base on `pr.retarget`; `author ~BOT` when dismissing a bot's review) |
| `label.manage` of a label that is not an ask label | today's widths (`offeredGrantWidths`) | none | `label.manage · R · allow` plus companion `ask` guard on `label ~GATE_LABEL` (refused when the label itself is an ask label) |
| An ask label's add or remove | only this PR, on a PR whose head is in the repo (D265) | — | none: an ask label is there to ask on each add; the person drops it from the list in the policy editor |
| `review.approve`, `workflow.rerun` of a run `pull_request` did not trigger, `tag.delete` | today's widths, under today's 1 h cap | — | reusable rule, below (`release/*` base on `review.approve`; `tag v*` or non-`v*` tags with a `tag v*` `ask` guard on `tag.delete`) |
| `tag.push`, `workflow.dispatch`, `status.set` | none (cap `none`; their pins stay, D121, D203, D264, C-github-grant-scoping) | — | `tag.push` (new tag): `forced false`, with `tag v*` for release tags or a companion `tag v*` `ask` guard for non-release tags; moving an existing tag (`forced true`) keeps the exact tag. `workflow.dispatch` and `status.set`: the narrowest rule |
| An allow-by-default write on an unlisted owner, such as `pr.edit` | none (cap `—`) | — | "List pydantic as your owner": `AddOwner`, plus the credential map entry for the credential the request went out with when the map lacks one (item 19). Its sentence says what listing allows: every agent may then write there as on the person's other owners, pushes included |
| `bot.invoke` with an exact command | none (cap `none`) | — | D277's rule, which the page already links as "Always allow …" |
| An action that asks by default with cap `none`: `secret.write`, `variable.write`, `release.publish`, `release.delete`, `deployment.create`, `environment.approve`, `workflow.approve`, `workflow.manage`, `repo.fork`, `gist.write`, `issue.delete`, `credential.remove`, `access.remove`, `write.other`, and `bot.invoke` without a command | none | — | none: no timed grant can be created, and each request needs its own approval unless a signed rule allows it (`gate/docs/actions.md`). The policy page stays open to the person |
| `repo.create`, and `repo.settings` / `repo.protection` when a policy rule asks instead of denies (C-repo-scaffolding-grant-caps) | none for `repo.create` (scoped 15 min, 5 uses grants live in grant bundles); `exact` only (no `wholeRepo`) under 15 min, 5 uses for `repo.settings` and `repo.protection` | — | none: scaffolding stays short-lived rather than creating standing `allow` rules |
| A request with more than one `ask` action | none (the grant offer needs exactly one, vault-relay §5.4) | — | none |

**The narrowest useful rule** names the action, the exact repo, and the
request's reusable conditions (from the Conditions column of
`gate/docs/actions.md`), with the default branch written `~DEFAULT_BRANCH`,
`release/*` for release branches, `v*` for release tags, `~BOT` for a bot's
review dismissal, and the action's exclusions. Where dropping a one-off value
would otherwise widen into a sensitive class (a non-`v*` tag push or delete
covering `v*`, `label.manage` covering `~GATE_LABEL`, or a stacked feature
merge covering `~DEFAULT_BRANCH` or `release/*`), the draft carries companion
`ask` guard rules when the current policy does not already allow them, and the
option's "still ask" line names each guard after verifying it against the
drafted policy. The gate offers option 3 only when the draft, evaluated on
this request, gives `allow`: a narrower `ask` the person wrote, or a tie,
would leave it asking, and then the option is not shown.

On the cloud gates, option 3 follows the same principle (C518): offer a
reusable narrow width before the whole account, and drop one-off resource ids.
AWS drafts a named-resource rule (`{account, region, when}` — such as a
secret, parameter, or Bedrock bucket + model without the output object key)
before the account; Cloudflare drafts `{account, zone}` for zone-scoped
routes and `{account, zone, when: {recordType}}` for DNS records before the
account; Fly drops ephemeral `image/*` rules and offers the app before one
Machine; Google Cloud drops ephemeral `cachedContents/*` narrow rules on
`vertex.cache_write`.

### 6.5 How options compose with conditions, caps and pins

- **Grant scope.** One new width, **any commit**: the approved target without
  its pinned commit, so any push to that branch, or any head of that PR. It
  keeps the branch, or the PR, so D121's ban on whole-repo grants for merges,
  auto-merges and default-branch pushes stands. `anyPr` becomes possible for
  `pr.merge` and `pr.auto_merge` only when it keeps a known `base`: without
  one, `grantTargetsFor` keeps no target and the grant would cover any PR.
  `exact` stays unoffered for pinned actions (D252): it could only let the
  same change through again.
- **Exclusions** are new members of the grant scope and new rule conditions:
  - `forced`: whether a branch ref update drops commits, or whether a `tag.push`
    moves an existing tag. For `git.push`, a REST or GraphQL `force: true`
    counts as forced, and a git push counts as forced unless the comparison of
    its old id with its new id shows none dropped, the comparison's `behindBy`
    (`intent-facts.ts` reads it today against the branch head instead, which a
    concurrent push can move). For `tag.push`, creating a new tag sets
    `forced: false` (`oldId` is zero, REST `POST /git/refs`, GraphQL
    `createRef`, or `updateRefs` with zero `beforeOid`), and moving an existing
    tag sets `forced: true` (non-zero `oldId`, REST `PATCH /git/refs/tags/*`,
    GraphQL `updateRef`, or `updateRefs` with `force: true` or non-zero
    `beforeOid`), read directly from the request without a lookup (C518). An
    any-commit or `release/*` push grant always carries `forced: false`, and
    `grantWidthIssue` refuses one without it, so a `release/*` push grant
    made before stops covering at its next use (it is at most an hour old
    under today's cap). Option 3's push and new-tag rules always name it; the
    `Rule` schema does not require it, so stored policy versions decode as
    before and the policy editor stays as free as today. Item 11's force-push
    deny is then one rule on `forced: true`.
  - `sensitive`: whether the push's comparison or the PR's diff changes a
    sensitive path (`sensitive-paths.ts`).
  - `fork`: whether the PR's head branch is in another repo, which the PR
    lookup reads (`forkFact`). A merge grant or rule for any PR, or any head,
    covers a stranger's fork PR and its later pushes, the reason D265 limits
    ask-label grants to PRs whose head is in the repo.
- **Unknown asks, it never denies and never allows.** An exclusion the gate
  could not read, such as a failed comparison or a diff it read only in part
  ("only the first N files checked"), counts as met. A grant with the
  exclusion does not cover the request. An `allow` rule with it answers at
  most `ask` (`matchAtLeast("ask")`, as `aws/policy.ts` does for
  `bypassesGovernance`), never `Indeterminate`, which would deny the request
  and leave the person no way to approve it once.
- **A grant covers the request it is signed on**
  (C-grants-cover-their-request). A request that an exclusion in the table of
  §6.4 keeps out, or whose fact the gate could not read, gets no option 2,
  and the vault page says why.
- **Lookups.** Today the facts are gathered only when an approval opens, and
  for pushes only on the default branch (`defaultBranchPush` in
  `intent-facts.ts`); a grant is spent with no lookup (`spendGrants`). With
  exclusions, the gate reads the facts an exclusion names whenever a rule or
  grant with that exclusion would otherwise decide the request: on the
  authorize call and in `scro can` (`agent/can.ts`). That is one comparison
  or PR-files read per such request, charged to the fetch budget. AWS grants
  already compare facts this way (`awsFactsCovered`, C83).
- **Caps, per action.** The built-in cap becomes 24 h with five times today's
  uses for the actions the owner meets daily and that option 2 offers in
  §6.4: `git.push` (250), `pr.merge`, `pr.auto_merge`, `label.add`,
  `label.remove`, `label.manage`, `branch.delete`, `pr.retarget`,
  `review.dismiss`, `comment.delete` (100 each); the uses are an estimate of a
  day's work with room. Every other capped action keeps today's 1 h, among
  them `review.approve`, `workflow.rerun`, `tag.push` and `tag.delete`,
  whose whole-repo grants a 24 h cap would stretch. A policy's `SetGrantCap`
  still lowers a cap, and `grantCovers` checks it on every use, so lowering
  it ends longer grants at once.
- **Precedence.** A grant is spent only on an `ask`, so a rule's `deny`, a
  frozen branch, a block or a standing deny still wins. A rule from
  option 3 joins the policy's precedence (a narrower rule beats a broader one,
  ties go to the stricter), which is why the gate evaluates the draft before
  offering it.

### 6.6 "Stop asking" in one tap

The policy change rides today's policy ceremony; the settle step is new.

1. Option 3 and "Review the policy change": the gate app saves a draft, the
   version in force plus the option's edits, and names in it the approval it
   came from.
2. For an action that is not high-impact, the hand-off goes straight to the
   vault page: `#policy=<draft id>`, with the approval page as its return
   path, which C178's rule for return paths takes. For a high-impact action
   it first opens the policy page with the rule drafted and reviewed, D277's
   path for bot commands; the person reads the change there, then hands off.
3. The vault page shows the change as sentences (item 16), the loophole
   warning, and the loosening confirm, then "Sign version 8 with passkey".
   One tap.
4. When `policy.finish` stores the version, the gate **settles** every
   pending approval whose stored intent the new version allows, as `scro can`
   would evaluate it (§6.7).
5. "Back to scro" returns to the approval page: "Settled by policy version 8:
   pushes to main of pydantic-ai no longer ask."

The same draft opens from a grant, away from a waiting request: each grant in
force on the queue, and each that ended in the last day on the activity page,
offers "Stop asking for these", built from the grant's scope as option 3
builds it from the request (§3, Little Snitch).

The approval itself is never signed on this path: the person signed a policy
that allows the request, which lets it through as a rule written in the
editor would. One request, one tap, the same as approving once.

### 6.7 Settling

A new grant or policy version can make other waiting approvals moot. Left
pending, they stay in the queue for up to an hour (`pendingTtlMs`), which is
what the owner's screenshot shows.

- **What settles.** On `approval.finish` with a grant, the same agent's
  pending approvals the grant covers, judged on their stored intents and
  facts. On `policy.finish`, every agent's pending approvals the new version
  allows. Each moves to a new final state, `Settled`, naming the grant or the
  version, with an `approval.settle` row in the gate audit log.
- **The person sees them first.** The ceremony that settles lists them as
  context lines, "Also lets through, waiting now: buildbox, git.push to main
  of pydantic/pydantic-ai", within render model version 1's 32 lines, with a
  count past that.
- **A held call wakes and starts over.** It re-enters `decideCall` from the
  top, the policy in force, the freeze check and the credential included,
  while the proxy process checks a block again before it attaches the
  credential (C-machine-block), instead of going on in `holdOn` with what it read
  before the hold. Then it spends the grant or is allowed by the rule, and
  the re-check runs before it goes out. A call that still asks, because the
  request changed or an exclusion is unknown now, opens a new approval as any
  ask does; the settled one stays settled.
- **An approval no call holds** settles too, and the agent's retry goes
  through by the grant or the rule.

### 6.8 High-impact actions

- **Agents.** An agent cannot pick an option, save a draft or sign. Proposals
  that make a high-impact action `allow` must hold only that one edit, show
  in red and require explicit confirmation before signing (revising D177). The
  options' words are gate text; what the agent wrote appears only in the
  agent-text boxes it has today.
- **The person.** May grant `pr.merge`, `pr.auto_merge` and default-branch
  pushes for up to 24 h, and may sign a rule for them from the approval. This
  revises D121's "a default-branch push grant is pinned to its commit" and
  D252's "those approvals offer no grant": the any-commit grant exists, with
  its exclusions. D121's whole-repo ban holds.
- **D121's reason**, "explicit and visible, not a tap under fatigue", and
  D177's "twenty taps must not become one coached 'always allow'" guard
  against the agent asking until the person widens. Against it: the default
  is the narrowest; a grant is a pick plus a vault page whose title, sentence
  and button name the reach; the `forced` and `fork` exclusions are fixed and
  `sensitive` is on; and option 3 for these actions passes through the policy
  page's review, D277's path, before the vault page's loophole warning and
  loosening confirm.

### 6.9 Against reflexive taps

1. One reflex path, and it approves one request (§6.3).
2. Every wider reach costs one more deliberate pick than approving once, and
   no wider reach is ever preselected.
3. A wider reach does not look like approving once: the vault page's title,
   its sentence and its button name it, "Approve for 4 h with passkey",
   "Sign version 8 with passkey" (§3, Vance et al.).
4. The reach is one sentence above the button, with its end and what still
   asks, before any signed row.
5. At most three choices, five durations and Other, two widths and one
   exclusion to untick: nothing on the first screen the person must parse to approve once.
6. A grant makes the asks that remain rarer and more telling. An ask a grant
   did not cover says why, first: "Your grant for pushes to main does not
   cover this one: it changes `.github/workflows/ci.yml`."
7. Grants in force are listed on the queue with End now, and every approval a
   grant or version settles is listed before the tap (§6.7): nothing widens
   unseen.

**The choice travels with the session, not the link.** The gate app stores
the picked option with the approval through the signed-in session, which no
agent can call, and `approval.begin` gives it to the vault page in the grant
offer as `chosen` (width and minutes), gate text like the offer itself. The
vault page preselects it only when the offer holds it and it fits the cap;
otherwise "Approve once". The hand-off stays `#approval=<id>`: a vault page
link an agent writes, as it may write a mint request (C150), carries no
choice.

### 6.10 What the agent sees

- **Only this request**: as today. The held command completes; a later
  command asks again.
- **For a while**: the held command completes, and covered requests go
  through without a word, as grants do today. `scro approvals` says "A grant
  also covers pushes to main of pydantic/pydantic-ai until 18:40 or 250 uses;
  force pushes and pushes that change sensitive paths still ask." `scro can`
  says `grant`. A request outside the grant asks as usual.
- **Stop asking**: the policy ceremony outlasts the 90 s hold more often than
  not, so the agent usually holds a "waiting" answer and runs `scro wait`.
  `scro wait` exits 0, and `scro approvals` says "settled by policy version 8,
  which allows it: send the same request again." `scro policy` shows the
  rule.
- **Settled approvals read as `approved`.** `AgentApprovalStatus` is a closed
  list that published CLIs decode (`github/agent-api.ts`,
  `apps/cli/src/operations.ts`), so a new status would break `scro approvals`
  on every older CLI. The agent API reports a settled approval as `approved`
  with the settle in its message, whose next step, send the same request
  again, is the same. A `settled` status waits for a CLI release that
  tolerates unknown statuses.
- The skill (`gate/skills/scro/SKILL.md`) gains one line under "When the
  person must approve": when an approval carried a grant, do not ask the
  person again for the steps it covers.

### 6.11 States

The approval lifecycle (`approval.ts`) gains one transition:

```
pending ──approve──▶ approved ──consume──▶ consumed
   │                    │
   ├──deny──▶ denied    └──expire──▶ expired
   ├──expire──▶ expired
   └──settle(grant | version)──▶ settled
```

An approved approval that a new grant also lets through ends as replaced
(in-force-now §4.2), and one whose request a new version allows or denies
ends for the policy (§4.4).

The approval page's own states, for item 23: reading → choosing (option,
duration, width, exclusions) → the vault page → back, as approved once,
approved with a grant, settled, denied, refused by the vault page, or still
pending (the sheet closed without a tap, which shows the page as it was,
every control usable and the choice kept and changeable, while the page
reads the approval for 10 min). A load of the approval's own page in the
same tab, as after a reload or the vault page's Back to scro, keeps the
choice too (C-approval-page-return). Each "back" state with an outcome
shows it and the next pending approval, and none shows a control for the
decision just made.

### 6.12 What changes where

An estimate, for sizing; nothing here is built.

| Where | Change |
|---|---|
| `gate/packages/core/src/github/grant.ts` | width any commit; `anyPr` for merges keeping a known `base`; exclusions in `GrantScope`; `grantWidthIssue` requires `forced: false` on any-commit and `release/*` push grants and `fork: false` on merge grants; `grantCovers` reads exclusion facts |
| `gate/packages/core/src/github/actions.ts`, `policy.ts`, `resolver.ts`, `classify/git.ts` | per-action caps; conditions `forced`, `sensitive`, `fork`, with at-most-`ask` for an `allow` rule when unknown or met; `forced` from the request's old and new ids or `force` flag |
| `gate/packages/core/src/approval.ts` | `Settle` event, `Settled` state |
| `gate/packages/core/src/github/agent-api.ts`, `apps/web/src/server/agent/` | a settled approval reported as `approved` with its message; `can` reads exclusion facts |
| `gate/apps/web/src/server/authorize/flow.ts` | exclusion lookups before a grant or rule decides; a woken hold re-enters `decideCall` |
| `gate/apps/web/src/server/approvals/`, `policy/` | the stored choice; settling on `approval.finish` and `policy.finish`, with context lines and audit rows; drafts name their approval |
| `gate/apps/web/src/components/ApprovalDecision.tsx`, `routes/approvals.*` | the question, the three options, the sentences, the queue's grants in force |
| `proxy/internal/admin/assets/app.js`, `render-model.js` | `chosen` preselects; the reach sentence; a `<select>` in the sentence for the duration; button names; Back to the approval page |
| `proxy/docs/vault-relay.md`, `proxy/docs/testdata/render-model.json` | §3 step 2 (the duration choices), §5.2 the grant offer's `chosen`, §1 the policy hand-off's return path; the vectors |
| `gate/docs/actions.md`, `GLOSSARY.md`, the skill, `DECISIONS.md` | caps, widths, conditions, terms (§10), the agent line |

## 7. AWS, Google Cloud and Cloudflare

The same three options, built after GitHub (§12 Q11) for every other gate
(`docs/design/gate-parity.md` G1 to G3): "This request only"; "Requests like
this, until 18:40" over the gate's grant widths and caps (AWS `exact` and
`keyPrefix`, Google Cloud `exact`, Cloudflare `exact`, `anyOperation`, `recordPrefix` and `anyInZone` (on DNS records, C-cloudflare-zone-widths, and on the security settings with the rulesets, the other settings or the DNS settings of one zone, C-cloudflare-zone-settings-width), `anyResource` (on `d1.query`, `d1.write`, `kv.write` and `r2.object_write`), and on `ai.invoke` model calls `modelFamily` and `anyModel`);
"Requests like this, from now on" over its rule scope, narrowest reusable
reach first: on AWS this resource or named target (`{account, region, when}`),
then the whole account; on Cloudflare this resource or zone (`{account, zone}`,
and `{account, zone, when: {recordType}}` for DNS records), then the whole
account; on Google Cloud this resource (omitting ephemeral `cachedContents/*`
on `vertex.cache_write`), then the whole project (C518). An S3
or Storage object's resource is its bucket. A target the gate could not read
stays out of the rule and the sentence says the rule reaches any. A grant or
a version settles the waiting approvals it lets through, ends the yeses it
makes pointless, and cannot be signed over a deny that stands, as on GitHub.
A Cloudflare deploy's, Worker settings', Worker route's, tail's, D1
export's and R2 upload part's approval opens with its width
picked at the cap (C351, C379, C519, C-r2-s3-uploads), the one exception to §6.3's narrowest pick.
The AWS gate's asks do not hold: its settled approval lets the agent's retry
through.

A create the gate can track also offers `teardown`, as "just once, and delete
it within 1 h" in the time picker: the create goes once, and only the delete of
what it made follows (C-tracked-create-teardown).

## 8. Dependencies

- Design review D1 (the vault page's fold, Approve on the first screen) and
  D6 (verb-named passkey buttons): §6.2 assumes both.
- Owner feedback item 11 (deny force pushes): shares the `forced` condition.
- Item 16 (policy in sentences): option 3's sentence, the policy page's review
  of a high-impact rule and the vault page's loosening lines are the first
  places it lands.

## 9. Scope decisions

Each deliberate:

- **No "every agent" grant and no cross-repo grant.** Grants stay one agent
  and one repo; wider reaches are rules, which name repo patterns and apply
  to every agent. Rules gain no agent condition here.
- **No check-status exclusion on merges.** The merge approval shows the
  checks (`checkFacts`), and branch protection is where a repo requires them.
- **Tags, dispatches and statuses keep their pins** (D203, D264), and
  `review.approve`, `workflow.rerun` and `tag.delete` keep their 1 h cap:
  none is daily work in the feedback.
- **No batch approve.** Settling (§6.7) clears the waiting approvals a grant
  or version covers, which is the screenshot's case. (Partly superseded by
  C487: one tap approves an approval group, the same agent's same asked
  action on the same repo, each once; any other request still taps alone.)
- **No change to which actions ask.** Defaults stay as `gate/docs/actions.md`
  lists them; item 12's questionnaire is the place for that.
- **Glossary terms wait for the decisions** (§10), so a rejected option leaves
  no term behind.

## 10. New terms

To add to `GLOSSARY.md` with the build:

| Term | Meaning |
|---|---|
| approval option | One answer to "How far should this approval reach?": only this request, requests like it for a while (a grant), or stop asking (a policy change). |
| exclusion | A grant scope member and rule condition that keeps out a request the gate can see is unusual for its kind: `forced`, `sensitive`, `fork`. One the gate could not read counts as met: the request asks. |
| any commit | The grant width that keeps the approved target but not its pinned commit: any push to that branch, any head of that PR. |
| settled | An approval's final state when a grant or a policy version the person signed covers its request. Names the grant or the version. |

## 11. Later

- D's work sessions, a bundle of grants started from the overview, once
  grants exist for the daily kinds.
- A setup questionnaire (item 12) that writes the rules option 3 would
  otherwise collect one by one.
- A `settled` status in the agent API, after a CLI release that tolerates
  unknown statuses (§6.10).

## 12. Decisions for the owner

Each a yes or no, with the recommendation.

1. **Q1.** Build design B: three plain choices on the gate app's approval
   page, then one tap on the vault page named for the choice? **Yes.**
2. **Q2.** Let the person grant `git.push` to the default branch,
   `pr.merge` and `pr.auto_merge` for a while, with the any-commit width and
   exclusions, partly superseding D121 and D252? **Yes.** Still no whole-repo
   grant for them, never a fork's PR, and no agent proposal.
3. **Q3.** Select "Only this request" on every open, never remember the last
   choice, and never preselect a wider one? **Yes.**
4. **Q4.** Raise the built-in grant cap to 24 h, with five times today's
   uses, for the ten daily actions of §6.5, and keep 1 h for the rest?
   **Yes.** A policy's grant caps still lower it.
5. **Q5.** Default the duration to 4 h, with 1 h, 4 h, 8 h and 24 h on offer?
   **Yes.** 15 min and a typed time up to the cap were added later
   (C-grant-duration-choices).
6. **Q6.** Add the looked-up conditions `forced`, `sensitive` and `fork`,
   where one the gate could not read makes an `allow` rule ask, and make every
   push grant and option 3 push rule carry `forced: false`? **Yes.** Item 11
   then needs one `deny` rule on `forced: true`.
7. **Q7.** Turn the `sensitive` exclusion on by default, let the person
   untick it with the loophole warning beside it, and keep `forced` and
   `fork` fixed? **Yes.**
8. **Q8.** Settle the pending approvals a new grant or policy version covers,
   list them on the vault page before the tap, and wake their held requests?
   **Yes.** Agents read a settled approval as `approved`.
9. **Q9.** Offer "Stop asking" for high-impact actions too, through the
   policy page's review (D277's path) and the vault page's loosening confirm,
   so the reason of D121 holds by review rather than by the editor alone?
   **Yes.** The person may already write these rules in the editor.
10. **Q10.** Offer nothing beyond "Only this request" for actions that ask by
    default with cap `none`, such as `secret.write` and `release.publish`?
    **Yes.**
11. **Q11.** Build GitHub first, the AWS gate's options after? **Yes.**
12. **Q12.** For an ask on an unlisted owner, offer "List the owner", which
    adds it, maps the request's credential to it, and says that every agent
    may then write there as on the person's other owners? **Yes.**
