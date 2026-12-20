# GitHub Actions screens

**Planned, not built.** The owner decided §10 on 2026-11-26: Q2 (C195), the
rest as recommended (C196), with Q6 and Q7 as setup §4.4 and §5 have them.
Checked at `de3ad0b`, before the approval options were built (C190 to C192);
§5.4 builds on them. It designs the person's screens for the plan of
`gate/docs/design/github-actions.md` (C116; "the plan" below) and for
`github-actions-setup.md` ("setup" below), whose §2 holds the owner's
decisions of 2026-11-26: Actions secrets keep their names and hold
placeholders, `scro ci init` is the entry point, and both of its writes go
through scro. `gate/docs/github-actions-planned.md`, the planned user guide,
takes its screens from here.

Terms are in `GLOSSARY.md`. OIDC trust, exchange, job token, job claims,
person and approve ahead are the plan's proposed terms (§9 there);
`docs/design/jwt-trust.md` built the OIDC trust as the cloud job, under
Cloud jobs and without §4's `secrets` member and overlap check, and the job
token as the ephemeral token; §8 adds the ones this design needs. "New" marks what this design invents; "unverified"
marks a claim not checked this session. "Action" stays the glossary's
classified action; the CI side is GitHub Actions, a workflow, a job or a run.

## 1. Summary

The person meets GitHub Actions on both surfaces; one gate app page, with
a run page under it, is new:

| Surface | Screen | Kind | Device |
|---|---|---|---|
| Vault page | the trust request: a link from `scro ci init`, checked and signed with one tap (§4.1) | new dialog, modeled on the mint request | the computer starts it, either device taps |
| Vault page | OIDC trusts with their running job tokens, Edit, Remove (§4.2) | new sub-tab of the Machines tab | computer; Remove on the phone too |
| Gate app | Overview: real secrets left, jobs waiting, repos that use scro (§5.1) | extends `routes/index.tsx` | phone |
| Gate app | Workflows: each repo's OIDC trusts, secrets and recent runs (§5.2) | **new page** `/workflows`, with the workflow scan moved in | computer |
| Gate app | A run: its job tokens and what each request got (§5.3) | **new** `/workflows/runs/$runId` | both |
| Gate app | A job's approval: the job claims, "for this run", a rule on the job (§5.4) | extends the approval page | phone |
| Gate app + vault page | A publish approved ahead (§5.5) | extends the approval page and the vault page's approval | phone |
| Gate app | After a job's hold ran out: approve, then re-run (§5.6) | new views of the approval page's states | phone, then GitHub |

Every passkey tap stays on the vault page (C3). The setup costs one tap per
OIDC trust; a run costs no tap unless a request asks.

## 2. What exists today

Nothing of the plan's phase 2 is built: no file under `proxy/internal`
mentions OIDC, and `gate/apps/cli/src/cli.ts` has no `ci` command
(`actionsCommand` is `scro actions`, the classified actions). What the
screens build on:

- **The workflow scan.** `gate/packages/core/src/github/workflow-secrets.ts`
  reads a repo's workflow files and reports `Unguarded` (a job on a branch
  push or a pull request that reads secrets with no `environment:`: its
  workflow, job, events and secret names, `GITHUB_TOKEN` left out) and
  `Unread`. `gate/apps/web/src/server/github/workflow-scan.ts` runs it weekly
  or on request (`scanIntervalMillis`), one fetch `GET` every 3 s
  (`fetchSpacingMillis`), over every repo the listed owners' tokens can push
  to. `WorkflowSecrets` (`components/WorkflowSecrets.tsx`) shows it on the
  activity page (`routes/activity.tsx`); the overview shows a count in a
  danger banner, "Secrets reach any branch an agent pushes." (`routes/index.tsx`).
- **The mint request**, the pattern for the trust request:
  `parseLinkFragment` in `proxy/internal/admin/assets/vault.js` (at most 512
  characters, `LINK_FRAGMENT_MAX`; any value that breaks its rule refuses the
  whole link), `openLinked` and `openMintRequest` in `app.js` (the amber note
  "Prefilled from a mint request, which an agent can write", no credential
  ticked), and `ui-states.md` §4.10.
- **Token rows**, the pattern for trust rows: `renderTokens` in `app.js`,
  states derived from the record (`ui-states.md` §4.11).
- **The tap dialog**: `tap()` in `app.js`, with `danger`, "Changes that widen
  access" and the checkbox "I reviewed the changes in red and want them",
  and a button named for its verb (D6, C180).
- **A deleted credential stays named.** `State.Retire`
  (`proxy/internal/store/store.go`) removes the credential and retires its
  id, and leaves every token that names it as it was. A trust would do the
  same.
- **Seam reads** the proxy process serves only while unlocked: the credential
  read and the token expiry read (`proxy/docs/seam.md` §8, §9).
- **The gate audit log** records each `decision` with its machine name
  (`AuditKind` in `gate/apps/web/src/server/audit.ts`); the activity page
  filters it by agent.
- **The approval page** is the flow of `ui-flows/approval.ts`, its views
  `ApprovalDeciding` and `ApprovalDecided` (`components/ApprovalView.tsx`).
  An approved approval the agent stopped waiting for says "Approved. The
  agent's next retry goes through once, within 15 minutes."
  (`lib/approval-status.ts`): `approvedTtlMs` is 15 min, `pendingTtlMs` 1 h
  (`gate/packages/core/src/approval.ts`).
- **The vault page refuses an approval with no request record**
  (`ui-states.md` §4.3, `refused`; C180). A request record exists only for an
  authorize call (glossary).
- **`secret.write`** asks, with grant cap `none`, targets repo and secret
  (`gate/docs/actions.md`), and is high-impact (`approval-options.md` §2).
- **GitHub's secrets lists** are in the route table
  (`classify/rest-routes.gen.ts`: `actions/list-repo-secrets`,
  `actions/list-repo-organization-secrets`), and not in `readThroughPaths`
  (`server/github/read-through/broker-env.ts`).

## 3. What scro can know

Three facts bound every screen:

1. **GitHub never returns a secret's value.** scro tells a placeholder from a
   real value only by who wrote the secret and when. The secrets lists give
   names and, per GitHub's `actions-secret` schema, `created_at` and
   `updated_at` (unverified this session).
2. **A credential without a gate never reaches the gate.** The proxy process
   attaches an OpenAI key with no authorize call, so the gate app can list a
   run's GitHub, AWS and PyPI requests, never its LLM calls.
3. **Job tokens live in proxy process memory** (the plan §3.4). The gate app
   sees them only through a seam read, and only while the vault is unlocked.

| Fact a screen shows | Source | |
|---|---|---|
| OIDC trusts, their credentials and placeholder secrets | the vault page: `GET /v1/oidc-trusts` on the vault listener; the gate: the **trust read**, `GET /v1/oidc-trusts` on the fetch listener, seam §10, shaped as §8 and §9: only while unlocked, `503` while locked | new |
| Running job tokens, and those ended in the last 24 h | the same reads, from a bounded list in proxy process memory (the plan §3.4 keeps live ones only) | new |
| Which secrets each job reads | the workflow scan, widened to every job of a connected repo, guarded or not: a new finding `Reads` (workflow, job, events, environment, secret names) beside `Unguarded` | extends the scan |
| A secret's last write | the secrets lists through the read-through fetch: `/repos/*/*/actions/secrets` and `/repos/*/*/actions/organization-secrets` join `readThroughPaths`, read with the token's Secrets permission (setup §4.4) | new |
| A run's gated requests and their decisions | `decision` and `approval.*` records in the gate audit log, carrying the job claims of the authorize call (the plan §3.5) | new member |
| The job claims on an approval | `ApprovalDetail` gains `job`, the verified claims of the intent the passkey signs | new member |

**A secret's state**, derived at each read, never stored (as the token rows
of `ui-states.md` §4.11):

| State | When | Chip |
|---|---|---|
| `placeholder` | a trust names it as a placeholder secret (Q3), GitHub's last write came after the trust was signed, and, when scro let a write of it through (setup §4.7), it is that write | ✓ placeholder |
| `notSet` | a trust names it, and GitHub's last write came before the trust was signed: `scro ci init` did not set it | ✗ real value |
| `changed` | a trust names it, and GitHub's last write came after the last write scro let through | ⚠ changed since |
| `real` | a job reads it and no trust names it | ✗ real value |
| `unused` | GitHub lists it, no job reads it and no trust names it | left behind |
| `unknown` | scro cannot read the secrets list (no Secrets read, or the read failed) | names only |

`unknown` collapses the first three into "named by a trust" and drops
`unused`, and the page says why behind a hint.

## 4. Vault page

### 4.1 The trust request

**Purpose.** Check and sign the OIDC trust `scro ci init` proposes, with one
tap of a passkey that unlocks (the plan §5.2).

**How it starts** (new). `scro ci init`, run in the repo by the person or an
agent, reads the workflow files, finds each job's secrets with the scan's
reader (`@scro/core`, which the CLI already depends on), groups the jobs by
the set of secrets they read (Q4), and prints one link per group:

```
#trust=ci-pydantic-ai-release&repo=pydantic/pydantic-ai&repo_id=581224
  &owner_id=110818&workflow=release.yml&ref=refs/tags/v*&env=pypi
  &event=push&runner=github-hosted&secret=PYPI_TOKEN&req=Hk3…
```

`parseLinkFragment` takes `#trust=` under C150's rules: each value held to
its rule (D67's machine name, a repo name, numeric ids, a workflow file name,
ref patterns, environment names, event names from GitHub's list without a
wildcard, a runner environment, secret names as GitHub allows them), any
other key refuses the whole link, and the fragment is replaced before any
other code runs. The limit grows from 512 to 2,048 characters for this kind
only. The CLI always prints the URL, and a QR code only when the link is
short enough for a phone to read off a terminal (that length is unverified).
`req` is the request id the CLI reads its answer by (Afterward, below).

**What it shows.** The dialog "Add an OIDC trust", filled from the link and
from nothing else:

- The amber note, as the mint request's: "Proposed by `scro ci init`, which
  an agent can run. Check each value. No credential is picked."
- The repo by name, its ids under a hint. The name is safe to read: the page
  builds each `workflows` pattern from it, `owner/repo/.github/workflows/<file>@<ref>`,
  and refuses an owner or repo with a wildcard, so a link whose ids belong to
  another repo matches no job, since the exchange matches both
  `repository_id` and `workflow_ref` (the plan §3.2).
- The workflow, its refs or environments, its events, the runner.
- The machine name, editable, with the mint form's note when a stored token or
  trust has it.
- **Secrets the job reads**, one row each, each with a select that starts at
  "Choose…": the credentials whose placeholder names include the secret's
  name first, marked "reads PYPI_TOKEN"; then the others; last, "Leave its
  value as it is". The link never picks one (C150). A secret left as it is
  shows "keeps its real value: any step of the job can read it". An org
  secret is marked `org`.
- Under "More": the label (the page's, "pydantic-ai release"), credentials
  whose placeholders the scro step exports as env vars (none ticked), the
  `workflows`, `refs` and `environments` patterns as stored, and the job
  token lifetime: 15 min, 1 h (selected), 3 h, 6 h (the plan's default and
  cap).
- **Warnings that stay visible** (C130, C136), each where it applies:
  - `pull_request_target` or `workflow_run` among the events (the plan
    §3.2);
  - refs or events that reach a branch other than the default, or
    `pull_request`: "Code an agent pushes to a branch runs this workflow with
    these credentials.", naming each credential without a gate, whose use
    never asks;
  - a stored trust whose workflows and refs overlap: "Replaces the trust
    pydantic-ai release; its running job tokens end." (Q5);
  - an org secret given a placeholder: "Every repo of pydantic that reads
    OPENAI_API_KEY gets the placeholder; a job no trust matches then fails
    at its call."

**Data.** The link; the page's credential list (`GET /v1/credentials`,
existing), whose placeholder names order each secret's select; the token
list and the trusts (`GET /v1/tokens`, existing; `GET /v1/oidc-trusts`, new)
for the machine name note and the overlap.

**Prompt rule (C176).** "Store the trust" opens the tap dialog only once
every secret row has a choice and at least one credential is picked. The
dialog is `tap()` with `danger`: "Changes that widen access" in a sentence
per credential, the confirm checkbox, the signed change folded under "What
this tap signs", and "Sign the trust with passkey".

**Afterward** (new). `oidc_trust.put` carries `req` outside the signed
change. The proxy process keeps, for 10 minutes, the answer to
`GET /v1/oidc/trust-requests/<req>` on the agent host: the trust id, and each
placeholder secret's name and placeholder. Placeholders are no secret
(design review F12). `scro ci init` polls it with the machine's
token, then writes the secrets under one approval opened ahead and pushes
the workflow change, which asks (setup §4.1, §4.7), as D2 has `scro mint-request` collect its token (design review F12,
`ui-states.md` §6 step 5). The vault page's done state says so and offers
nothing to copy (F12).

**Device.** The computer runs `scro ci init` and opens the URL; the tap runs
on its passkey or a phone's over the hybrid transport. A QR code lands on
the phone, so the dialog fits a phone: values as short lines, everything
else under "More" (C130).

**Flow** (new, `trust` in `ui-flows.js`), the mint flow of `ui-states.md`
§4.10 with an edit entry:

```mermaid
stateDiagram-v2
  [*] --> closed
  closed --> linkWaiting: a trust request link, vault locked
  closed --> form: a trust request link, vault unlocked
  closed --> form: Edit on a trust row
  linkWaiting --> form: unlocked
  form --> closed: Cancel
  form --> confirm: Store the trust, every secret chosen
  confirm --> form: Cancel, or prompt cancelled
  confirm --> posting: assertion
  posting --> stored: committed
  posting --> form: refused, with its next step
  stored --> closed: Done
```

| State | Shows |
|---|---|
| closed | Cloud jobs; a refused link is the page's error banner, "this link's trust request was refused, and nothing was filled: …", as `openLinked` names a refused mint request |
| linkWaiting | the vault view, "Unlock the vault, and the OIDC trust form opens with the request for release.yml of pydantic/pydantic-ai." |
| form | the dialog; a field error at its field; Store disabled with its reason under it ("Choose a credential or Leave as it is for CODECOV_TOKEN.") |
| confirm | the tap dialog; "Needs a passkey that unlocks." while the plan §5.2 holds |
| posting | the button disabled |
| stored | in place of the dialog's body, focused: the outcome and what happens next on its own, and Done (R5) |
| form after a refusal | the refusal under the button with its action: Unlock on `vault_locked`, "Read the trusts again" on a conflict; the code under Details (R6, F18) |

The first screen, the link opened on a phone:

```
┌──────────────────────────────────────┐
│ Add an OIDC trust                  ✕ │
│ ▌Proposed by scro ci init, which an  │
│ ▌agent can run. Check each value. No │
│ ▌credential is picked.               │
│ Repository                         ⓘ │
│ pydantic/pydantic-ai                 │
│ Workflow   release.yml               │
│ Runs on    push of tags v*           │
│            environment pypi          │
│ Runner     GitHub-hosted             │
│ Machine name                         │
│ [ ci-pydantic-ai-release          ]  │
│                                      │
│ Secrets the job reads                │
│ PYPI_TOKEN      [ Choose…       ▾ ]  │
│ CODECOV_TOKEN   [ Choose…       ▾ ]  │
│ More: label, env vars, lifetime  ›   │
│                                      │
│ [ Store the trust ]  [   Cancel   ]  │
│ Choose a credential or Leave as it   │
│ is for each secret.                  │
└──────────────────────────────────────┘
```

Both secrets chosen:

```
│ PYPI_TOKEN      [ pypi-k3n9x2ab ▾ ]  │
│                   PyPI · reads it    │
│ CODECOV_TOKEN   [ Leave as it is▾ ]  │
│   ⚠ keeps its real value: any step   │
│   of the job can read it.            │
│                                      │
│ [ Store the trust ]  [   Cancel   ]  │
```

A trust for `ci.yml`, which runs on pull requests:

```
│ ⚠ Code an agent pushes to a branch   │
│   runs ci.yml with these             │
│   credentials. openai-x8k2m4pq has   │
│   no gate: its use never asks.       │
```

The tap:

```
┌──────────────────────────────────────┐
│ Store the OIDC trust                 │
│ Changes that widen access            │
│ Jobs of release.yml in               │
│ pydantic/pydantic-ai, on tags v* in  │
│ environment pypi, get pypi-k3n9x2ab  │
│ as PYPI_TOKEN, as agent              │
│ ci-pydantic-ai-release, for up to    │
│ 1 h each.                            │
│ ☐ I reviewed the changes in red and  │
│   want them                          │
│ What this tap signs           Show › │
│ Needs a passkey that unlocks.        │
│ [ Sign the trust with passkey ]      │
│ [ Cancel ]                           │
└──────────────────────────────────────┘
```

Stored:

```
┌──────────────────────────────────────┐
│ ✓ Trust stored                       │
│ Jobs of release.yml in               │
│ pydantic/pydantic-ai can get a job   │
│ token now. scro ci init, still       │
│ running in your terminal, sets       │
│ PYPI_TOKEN to its placeholder and    │
│ adds the scro step to release.yml.   │
│ [ Done ]                             │
└──────────────────────────────────────┘
```

### 4.2 OIDC trusts and their job tokens

**Purpose.** See which workflows get which credentials, which jobs hold a
job token now, and change or remove a trust.

**Where.** The sub-tab **Cloud jobs** of the Machines tab (Q1, then
C-vault-sub-tabs-and-icons): a cloud job gets tokens, and the tab already holds the other kind. No sixth tab. An empty section says "No workflow uses scro. Run
`scro ci init` in a repo." and offers no Add: a trust starts from a link,
since nobody types a numeric repo id.

**What a row shows** (new): the label; the machine name and the state chip; the
workflow and repo; its refs, environments and events; each credential with
the secret that holds its placeholder; the job token lifetime and when the
trust was signed; the warnings of §4.1 as one line each; and, while running,
one line per live job token: run number, attempt, ref, commit, minted, ends,
and a link to the run on GitHub. Job tokens ended in the last 24 h stay in
the gate app's run list (§5.2), not here.

**Data.** `GET /v1/oidc-trusts` on the vault listener (new), read with the
token list in `refresh`, so every 15 s and after every flow.

**Row states**, derived as the token rows' (`ui-states.md` §4.11):

| State | When | Actions |
|---|---|---|
| `running` | at least one live job token | Edit, Remove |
| `idle` | none | Edit, Remove |
| `locked` | the vault is locked: a lock ended every job token (the plan §3.4) | none; the row says "Locked: no job gets a token." |

A credential the trust names that is no longer stored shows "(deleted)" after
its id, since `State.Retire` leaves the names in place (§2); the job gets the
others, and Edit drops it.

**Edit** opens the trust form filled from the row, never from a fragment, as
"New token like this" does (C142): every field but the repo. Saving signs
`oidc_trust.put` on the stored id, which ends its job tokens (the plan
§3.2), so the tap dialog names them: "Saving ends the job token of run 57:
that job fails at its next request." **Remove** signs `oidc_trust.remove`
with the same line, and "Remove with passkey".

**Device.** Computer to read and edit; Remove belongs on the phone too, as
the way to stop one repo's jobs at once.

Cloud jobs on a phone:

```
┌──────────────────────────────────────┐
│ Machines 3   [Cloud jobs 2]          │
│                                      │
│ pydantic-ai release    ● 1 running   │
│ ci-pydantic-ai-release               │
│ release.yml of pydantic/pydantic-ai  │
│ push of tags v* · environment pypi   │
│ pypi-k3n9x2ab as PYPI_TOKEN          │
│ Job tokens 1 h · signed 26 Nov 14:00 │
│ ┄ run 57 · attempt 1 · v1.4.0        │
│   1a2b3c4 · 14:02 to 15:02 GitHub ↗  │
│               [check] [edit] [trash] │
│ ──────────────────────────────────── │
│ pydantic-ai CI                  idle │
│ ci-pydantic-ai-ci                    │
│ ci.yml of pydantic/pydantic-ai       │
│ pull_request · push to main          │
│ openai-x8k2m4pq as OPENAI_API_KEY    │
│ ⚠ Reaches code pushed to a branch    │
│               [check] [edit] [trash] │
└──────────────────────────────────────┘
```

Remove:

```
┌──────────────────────────────────────┐
│ Remove the OIDC trust                │
│ pydantic-ai release                  │
│ Jobs of release.yml get no job token │
│ from now on. The job token of run 57 │
│ ends now: that job fails at its next │
│ request.                             │
│ What this tap signs           Show › │
│ [ Remove with passkey ]  [ Cancel ]  │
└──────────────────────────────────────┘
```

## 5. Gate app

### 5.1 Overview

**Purpose.** Say what needs the person, and nothing else (design review F6).

**What it adds** (new), to `routes/index.tsx`:

- **One banner for workflow secrets**, in place of today's unguarded-jobs
  banner: the count of secrets in `notSet`, `changed` or `real` in connected
  repos, then today's count of unguarded jobs, each one line, "See them" to
  `/workflows`. Danger while the scan finds an unguarded job, as today;
  warning for real secrets alone.
- **The Approvals card** counts a job's requests apart: "2 waiting · 1 from a
  job". No countdown to the end of a hold (§7).
- **A Workflows card**, shown once any repo is connected: "3 repos use scro ·
  1 job running", to `/workflows`.

**Data.** `loadOverview` adds `GET /api/workflows` (new, §5.2) for the
counts; the queue already gives the waiting approvals, and `ApprovalSummary`
gains `job`, the workflow file and run number of a job's approval, else
`null` (new).

**States.** None new: the overview's reads (R4, C181) cover it.

**Device.** Phone.

```
┌──────────────────────────────────────┐
│ scro                                 │
│ Overview                             │
│ ▌⚠ Workflow secrets need you         │
│ ▌2 secrets of pydantic/pydantic-ai   │
│ ▌may hold real values.               │
│ ▌1 job hands secrets to any branch   │
│ ▌push.                  See them ›   │
│ [▣ Approvals                      › ]│
│    2 waiting · 1 from a job          │
│ [▣ Workflows                      › ]│
│    3 repos use scro · 1 job running  │
│ [▣ Policy                         › ]│
│    Version 9 in force                │
└──────────────────────────────────────┘
```

### 5.2 Workflows

**Purpose.** One place for the CI side: which repos and workflows use scro,
which secrets hold placeholders and which may hold real values, which jobs
run now, and recent runs.

**Why a new page** (Q2). The activity page answers "what may agents do
without asking, and what did they do", the approvals queue "what waits for
me". Neither has a repo as its object, and three of the page's four sections
(trusts, secret states, runs) are new data. The workflow scan card moves here
from the activity page, since it is about the same files, so the page count
grows by one and the activity page shrinks. Nav: "Workflows", after
Activity; on a phone under More, once D5 is built.

**What it shows**, one card per repo, connected repos first:

- the repo; "2 OIDC trusts · 1 job running";
- **Secrets**: one row per secret a job reads or GitHub lists, with its state
  chip (§3); a tap on a row opens its hint: which jobs read it, why the
  state, and the fix, such as "Map it with `scro ci init`, or delete it on
  GitHub if no job needs it.";
- **Workflows**: one row per trust (workflow, refs, the chip of §4.2), and
  "Edit on the vault page", a plain link to the vault page's Cloud jobs;
- **Recent runs**: up to 5 per repo, each with its workflow, ref, how many
  requests asked or were denied, and when; to the run page (§5.3).

Then "Not connected": the repos the scan reads that no trust names, each
with its `Unguarded` findings in today's words and "Connect it: `scro ci
init`" behind a hint that says where to run it. Then today's "scro could not
check these" list.

**Data.** `GET /api/workflows` (new), assembled by the gate process from the
trust read (trusts, job tokens), the workflow scan (findings, now with
`Reads`), the secrets lists (Q6), and its audit log's job-tagged records
(runs). `POST /api/workflow-scan` (existing) runs the scan; a repo whose
trust is new since its last scan is scanned at the next read (new).

**States** (new, `ui-flows/workflows.ts`):

```mermaid
stateDiagram-v2
  [*] --> Loading
  Loading --> Ready: Read
  Loading --> Empty: Read, no trust and no finding
  Loading --> Locked: Read, vault locked
  Loading --> Failed: read failed
  Failed --> Loading: Try again
  Ready --> Ready: Read on return, or Scan now
  Ready --> Locked: Read, vault locked
  Empty --> Ready: Read, a trust or a finding
  Locked --> Ready: Read, unlocked
```

| State | Shows |
|---|---|
| Loading | "Loading" |
| Ready | the repo cards; while a scan runs, "Scanning…" on its button (today's `scan.running`) |
| Empty | "No repo uses scro in GitHub Actions yet." and `scro ci init` behind a hint; the scan's findings would make it Ready |
| Locked | `VaultLockBanner` (its unlock hand-off and watch, C178) with one line: "Every job that uses scro fails at its scro step while the vault is locked."; then the repo cards as last read, "as of 14:02" (the gate keeps its last trust read in memory, new); no running jobs |
| Failed | what failed, Try again (R6) |

R4: it reads again when it comes back into view, such as after an edit on the
vault page. It starts no hand-off of its own; the lock banner's is C178's.

**Device.** Computer. On a phone it stays readable: one column, the secret
rows first.

A phone:

```
┌──────────────────────────────────────┐
│ Workflows                            │
│ GitHub Actions jobs that use scro ⓘ  │
│                                      │
│ pydantic/pydantic-ai                 │
│ 2 OIDC trusts · ● 1 job running      │
│ Secrets                              │
│ PYPI_TOKEN        ✓ placeholder      │
│ OPENAI_API_KEY    ✓ placeholder      │
│ CODECOV_TOKEN     ✗ real value       │
│ LOGFIRE_TOKEN     ⚠ changed since    │
│ OLD_PYPI_TOKEN    left behind        │
│ Workflows                            │
│ release.yml   tags v*   ● running    │
│ ci.yml        PRs, main ⚠ branches   │
│ Edit on the vault page ↗             │
│ Recent runs                          │
│ run 57  release.yml v1.4.0  1 asked  │
│   2 min ago · running            ›   │
│ run 1203  ci.yml #812   14 allowed   │
│   1 h ago                        ›   │
│ ──────────────────────────────────── │
│ Not connected                        │
│ acme/site                            │
│ deploy.yml, job deploy, reads        │
│ AWS_SECRET_ACCESS_KEY on push with   │
│ no environment.                      │
│ Connect it: scro ci init         ⓘ   │
└──────────────────────────────────────┘
```

A computer, where the layout differs in kind: the three lists of a repo side
by side.

```
┌────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│ Workflows                                                             GitHub Actions jobs that use scro ⓘ          │
│ pydantic/pydantic-ai · 2 OIDC trusts · ● 1 job running                                                             │
│   Secrets                          Workflows                           Recent runs                                 │
│   PYPI_TOKEN      ✓ placeholder    release.yml  tags v*    ● running   run 57    release.yml v1.4.0     1 asked ›  │
│   OPENAI_API_KEY  ✓ placeholder    ci.yml       PRs, main ⚠ branches   run 1203  ci.yml #812         14 allowed ›  │
│   CODECOV_TOKEN   ✗ real value     Edit on the vault page ↗            run 1199  ci.yml #810           2 denied ›  │
│   LOGFIRE_TOKEN   ⚠ changed since                                                                                  │
│   OLD_PYPI_TOKEN  left behind                                                                                      │
│ Not connected                                                                                                      │
│ acme/site · deploy.yml, job deploy, reads AWS_SECRET_ACCESS_KEY on push with no environment.  ⓘ                    │
└────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

### 5.3 A run

**Purpose.** What one workflow run did through scro: its job tokens and
what each gated request got. Reached from the Workflows page, a job's
approval ("See the run"), and the activity page's history.

**Why a route.** A run is an object the approval page and the history link
to, so it gets an address (`ui-states.md` §3, "The URL owns the address").
`/workflows/runs/1234567890` keeps to C178's return path rule (R8), so the
lock banner's unlock hand-off can come back to it.

**What it shows**: the run's job claims (repo, workflow, run number and
attempts, event, ref, commit, actor, environment) as "GitHub signed these";
"Open on GitHub"; each attempt's job token (minted, ended, and why: the post
step, its lifetime, the trust's edit or removal, a lock); the gated requests
as counts, then one line each, newest first, an ask linking to its approval;
"Approved by …" naming the person once persons exist (the plan §5.3);
"Requests with credentials that have no gate are not listed." behind a hint
(§3); and the link to the cloud job on the vault page, whose lock icon
blocks every run of the workflow (C-machine-block).

**Data.** `GET /api/workflows/runs/{run id}` (new): the audit log's records
with that `run_id`, and the trust read's job tokens of it.

**States** (new, `ui-flows/run.ts`):

```mermaid
stateDiagram-v2
  [*] --> Loading
  Loading --> Running: Read, a job token live
  Loading --> Ended: Read, none live
  Loading --> Unknown: Read, no record of the run
  Loading --> Failed: read failed
  Failed --> Loading: Try again
  Running --> Running: Read, every 5 s while visible
  Running --> Ended: Read, its last job token ended
  Ended --> Running: Read, a re-run's job token
  Ended --> Ended: Read on return
```

| State | Shows |
|---|---|
| Running | the run, "● running", the live job token; reads every 5 s while visible, like R3's watch, so an ask appears without a reload |
| Ended | the same, how its job tokens ended |
| Unknown | "scro has no record of this run: no job of it got a job token, or it ran more than 24 h ago and made no request through a gate." and Back to Workflows (R6) |
| Failed | what failed, Try again |

**Device.** Both.

```
┌──────────────────────────────────────┐
│ ‹ Workflows                          │
│ Run 57 · release.yml   ● running     │
│ pydantic/pydantic-ai                 │
│ push of tag v1.4.0 at 1a2b3c4        │
│ by octocat · environment pypi        │
│ Open on GitHub ↗                     │
│ Job token                            │
│ attempt 1 · 14:02, ends 15:02        │
│ Requests through a gate              │
│ 14 allowed · 1 asked · 0 denied      │
│ pypi.upload pydantic-ai 1.4.0        │
│   14:05 · waiting for you        ›   │
│ git.push tag v1.4.0                  │
│   14:04 · allowed                    │
│ 12 reads of pydantic/pydantic-ai     │
│   allowed                     Show › │
│ Credentials without a gate:          │
│ not listed                        ⓘ  │
│ Block ci-pydantic-ai-release on the  │
│ vault page ›                         │
└──────────────────────────────────────┘
```

### 5.4 A job's approval

**Purpose.** Approve or deny a job's request on the phone, seeing which job
asks: the plan §3.5 asks the page to show `repository`, `ref`, `sha`, the
workflow and `actor`, "so a person can see when they are approving their own
push".

**What changes** on `/approvals/$id`, which keeps its flow
(`ui-flows/approval.ts`) and views:

- **A job block** in the hero, under the action and target: "Job, as GitHub
  signed it", the workflow, run number and attempt, event, ref, commit,
  actor, environment; a hint says GitHub signed these and the proxy process
  checked them, unlike the agent text boxes below. It needs the workflow and
  the run number, which the plan's `job` member lacks (Q13).
- **The hold line** for a job: "The job waits now." while held.
- **The approval options** (`approval-options.md` §6, built in C190 to C192)
  with two changes for a job:
  - option 2 becomes **"for this run"**: a grant for that `run_id`, as the
    plan §3.5 decides, lasting the trust's job token lifetime, at most the
    action's grant cap; no duration chips (Q8). A re-run of the run keeps it;
    the next run asks.
  - option 3, **"Stop asking"**, drafts a rule with the job's conditions,
    `job.workflow` and `job.ref` (or `job.environment`), from the
    where-chips "on tags v*", the trust's ref pattern this run matched, and
    "any ref". It cannot match an agent's request (Q9), and its sentence
    says so: "Agents' requests still ask."
  - `pypi.upload` offers neither (Q10).
- **The Decided state** links "See the run" (§5.3) beside the next pending
  approval.

**Data.** The approval read, `GET /api/approval?id=` (existing, `routes/approvals.$id.tsx`), with
`ApprovalDetail.job` (new); option 2's end from the trust read's job token
(new).

**Queue and notifications.** A job's agent card in the queue shows "GitHub
Actions · release.yml" under the machine name and each item its run, from the
summary's `job` (new); each item stays one link to its approval (design
review F5). A notification reads "ci-pydantic-ai-release
(release.yml, run 57) asks: git.push to main of pydantic/pydantic-ai", as
approval notices already name the agent.

**States.** None new. `Deciding`'s option substate holds `ThisRun` in place
of `ForAWhile` for a job (`ui-states.md` §4.12); §5.6 adds views.

**Device.** Phone.

```
┌──────────────────────────────────────┐
│ ‹ Approvals                   1 of 2 │
│ ci-pydantic-ai-release asks to       │
│ Push 1 commit to main                │
│ pydantic/pydantic-ai                 │
│ 1 file · no sensitive paths  More ▾  │
│ Job, as GitHub signed it         ⓘ   │
│ release.yml · run 57 · attempt 1     │
│ push of tag v1.4.0 at 1a2b3c4        │
│ by octocat · environment pypi        │
│ The job waits now.                   │
│                                      │
│ How far should this approval reach?  │
│ ◉ Only this push                     │
│ ○ Pushes to main, for this run       │
│ ○ Stop asking for pushes to main     │
│   from release.yml                   │
│                                      │
│ [ Review and approve ] [   Deny   ]  │
│ Deny with a reason ›                 │
│ Block ci-pydantic-ai-release on the  │
│ vault page ›                         │
└──────────────────────────────────────┘
```

Option 2 picked:

```
│ ◉ Pushes to main, for this run       │
│   Run 57 of release.yml may push to  │
│   main of pydantic/pydantic-ai       │
│   without asking until about 15:02,  │
│   its job token lifetime. A re-run   │
│   of run 57 keeps it. Still asks:    │
│   force pushes, sensitive paths.     │
│                                      │
│ [ Review: approve for this run ]     │
│ [ Deny ]                             │
```

Option 3 picked:

```
│ ◉ Stop asking for pushes to main     │
│   from release.yml                   │
│   Where [■on tags v*] [ any ref ]    │
│   Jobs of release.yml in             │
│   pydantic/pydantic-ai may push to   │
│   main without asking, on tags v*.   │
│   Agents' requests still ask.        │
│   You sign policy version 9.         │
│                                      │
│ [ Review the policy change ][ Deny ] │
```

### 5.5 A publish approved ahead

**Purpose.** One tap for a whole PyPI publish (the plan §4.1): `scro ci
approve-ahead dist/*` opens one pending approval for the run, listing every
file with its digest.

**What it shows** on `/approvals/$id`: "Publish pydantic-ai 1.4.0 to PyPI",
the file count with the files folded ("Files ▾": name and the digest's first
and last characters, all of them in the fold); a looked-up line comparing
the version with the ref, "✓ Version 1.4.0 matches tag v1.4.0" (new; a
mismatch is a danger line, never a deny); the job block; "Asked ahead: no
file is sent until you approve. The job waits up to 10 min." (the time the
scro step sets); only "Review and approve" and Deny (Q10). `waiting` means the
job still polls (new for approve ahead; today it means a held call).

**Data.** The approval read (existing) over an approval the agent API opens
for the approve-ahead call (new, the plan §4.1); the version check from the
filenames and `job.ref` (new).

**On the vault page** (`ui-states.md` §4.3, `ready`), the first screen says
what the tap lets through, "these 14 uploads of run 57, each once", and
"Asked ahead: no upload yet." An approval opened ahead has no request
record, and today the page refuses an approval without one (§2). Q12 has the
proxy process keep an ahead record of the approve-ahead call instead, its
job claims and body HMAC, which the page checks the intent against as it
checks a request record. The button reads "Approve the publish with
passkey".

**The same view serves `scro ci init`'s secret writes** (setup §4.7): "Set
4 Actions secrets of pydantic/pydantic-ai", each name listed, and "scro
cannot read the values: `scro ci init` sealed the placeholders." in place
of the files and the version line.

**States.** The approval page's. `Decided` for a publish: "Approved. The
job's uploads go through, each file once." then, once each is used, "14 of
14 uploaded".

**Device.** Phone.

```
┌──────────────────────────────────────┐
│ ‹ Approvals                   1 of 1 │
│ ci-pydantic-ai-release asks to       │
│ Publish pydantic-ai 1.4.0 to PyPI    │
│ 14 files                    Files ▾  │
│ ✓ Version 1.4.0 matches tag v1.4.0   │
│ Job, as GitHub signed it         ⓘ   │
│ release.yml · run 57 · attempt 1     │
│ push of tag v1.4.0 at 1a2b3c4        │
│ by octocat · environment pypi        │
│ Asked ahead: no file is sent until   │
│ you approve. The job waits 10 min.   │
│                                      │
│ [ Review and approve ] [   Deny   ]  │
│ Deny with a reason ›                 │
│ Deny, and don't ask me again for 1 h │
└──────────────────────────────────────┘
```

The files, unfolded:

```
│ pydantic_ai-1.4.0.tar.gz   9f2c…a1e0 │
│ pydantic_ai-1.4.0-py3-none-any.whl   │
│                            03be…7d44 │
│ … 12 more                     Show › │
```

The vault page, first screen:

```
┌──────────────────────────────────────┐
│ Approve a publish                    │
│ pydantic-ai 1.4.0 to PyPI, 14 files  │
│ release.yml run 57 of                │
│ pydantic/pydantic-ai at 1a2b3c4      │
│ ✓ 4 of 4 checks against the proxy    │
│   process's ahead record match       │
│ Asked ahead: no upload yet.          │
│ This tap lets these 14 uploads of    │
│ run 57 through, each once.           │
│                                      │
│ [ Approve the publish with passkey ] │
│ Everything the passkey signs ›       │
└──────────────────────────────────────┘
```

### 5.6 After a job's hold ran out

**What happens.** A GitHub ask holds the job's call for 90 s (glossary
"hold"); the AWS gate answers at once with the ask refusal. Then the job's
step fails, usually the job with it. The approval stays pending for an hour
(`pendingTtlMs`). Approving it lets one retry through, and a re-run of the
same run matches it, since the request hash leaves out `run_attempt` and
`actor` (the plan §3.5). The job token of the failed attempt ended with its
post step or its lifetime; the re-run gets its own at the exchange.

**What the person does.** Approve on the phone, then re-run the job on
GitHub: from the phone's browser or GitHub's app (whether either offers
re-run is unverified), or later from the computer. Today an approved request
waits 15 min for its retry (`approvedTtlMs`); a re-run often comes later, so
a job's approved request waits 1 h (Q11).

**Data.** The approval read (existing): `waiting`, the status, and
`job`'s `repository` and `run_id`, which make the GitHub link
(`https://github.com/<repo>/actions/runs/<run_id>`).

**Views**, on the states the approval page has:

| State | The job's view |
|---|---|
| `Deciding`, no call held | in place of "The agent stopped waiting…": "The job stopped waiting after 90 s, so its step failed. Approve, then re-run it on GitHub within 1 h." |
| `Decided`, approved, unused | "Approved. Re-run run 57 on GitHub within 1 h: its push then goes through once." with **Open run 57 on GitHub** and See the run |
| `Decided`, consumed | "Approved and used by attempt 2 of run 57." |
| `Decided`, approved, no re-run within the hour | "No re-run came within 1 h. A re-run now asks again." |

No new state: the outcome comes from the read, as for any approval (R3, R5).
The GitHub link is the next step as an action (R5), and the only one the
person can take, since scro does not write to GitHub for the person.

`Deciding` after the hold:

```
┌──────────────────────────────────────┐
│ ‹ Approvals                          │
│ ci-pydantic-ai-release asked to      │
│ Push 1 commit to main                │
│ pydantic/pydantic-ai                 │
│ Job · release.yml · run 57 · att. 1  │
│ The job stopped waiting after 90 s,  │
│ so its step failed. Approve, then    │
│ re-run it on GitHub within 1 h.      │
│                                      │
│ [ Review and approve ] [   Deny   ]  │
└──────────────────────────────────────┘
```

`Decided`, waiting for the re-run:

```
┌──────────────────────────────────────┐
│ ✓ Approved. Re-run run 57 on GitHub  │
│   within 1 h: its push then goes     │
│   through once.                      │
│ [ Open run 57 on GitHub ↗ ]          │
│ Push 1 commit to main                │
│ pydantic/pydantic-ai                 │
│ See the run ›                        │
│ Next: pypi.upload pydantic-ai ›      │
└──────────────────────────────────────┘
```

## 6. Rules kept

| Rule | Where it holds |
|---|---|
| No passkey tap outside the vault page (C3) | trusts, edits, removals and approvals all tap there; the gate app links and hands off |
| A passkey button only after the person chose to act (C176) | Store the trust opens the tap only once every secret has a choice; Remove and Edit each open a dialog that names what ends |
| Less text, explanations behind hints (C130, C136) | repo ids, secret states, "not listed" and `scro ci init` sit behind hints; reach, `pull_request_target` and secrets left as they are stay visible |
| A link proposes, never picks (C150) | `#trust=` fills values marked as proposed and picks no credential; a refused value refuses the link |
| R1, one state, one view | trust rows and secret chips are derived; the run page's Running and Ended differ only by what the read says |
| R3, R4 | the lock banner's unlock hand-off on `/workflows` and the run page; both read on return |
| R5, R6 | the trust's stored state and the job approvals' Decided views lead with the outcome and the next step; every failure has Try again, Unlock or Back |
| R8 | `/workflows` and `/workflows/runs/<run id>` are valid return paths |

## 7. Scope decisions

Each deliberate:

- **No Add on the vault page.** A trust starts from `scro ci init`'s link;
  a stored trust is edited from its row.
- **No revoke of one job token.** Remove the trust (vault page) or block the
  cloud job for an hour (vault page). A new change for one token would add a tap
  for a case those cover.
- **A label edit re-signs the trust** and ends its job tokens, as any
  `oidc_trust.put` does; a label change of its own waits until it is asked
  for.
- **No countdown** on a job's waiting approval: time pressure invites the
  reflex tap C176 guards against, and §5.6 makes a missed hold cheap.
- **A run lists only gated requests** (§3). The vault audit log keeps every
  job token minted (the plan §3.3).
- **Refused exchanges** stay in the request log only (the plan §3.3); no
  screen shows them.
- **The npm preset** gets no screen: npm's own approval is the human step.
- **The CLI's terminal output** for `scro ci init` is not designed here, but
  for what the vault page and the approvals show of it.
- **Persons** appear only as the approver's name (the plan §5.3); the plan's
  limit holds until phase 4: its setup docs add no teammate's passkey.
- **The AWS gate's asks** from a job take §5.6's path with no hold.
- **iPhone sheets** stay unverified (`ui-states.md` §6 step 0); every
  outcome here comes from a read.

Builds, by the plan's phases (§10 there): §4, §5.1 to §5.4 and §5.6 with
phase 2; §5.5 with phase 3; the approver's name with phase 4.

## 8. New terms

To add to `GLOSSARY.md` with the build, beside the plan's §9:

| Term | Meaning |
|---|---|
| trust request | The vault page's link `#trust=…` that `scro ci init` prints: one proposed OIDC trust for a repo's workflow. The page opens the trust form filled from it, lists every value as proposed and picks no credential; the person picks a credential for each placeholder secret and signs `oidc_trust.put`. Not a hand-off. |
| placeholder secret | A GitHub Actions secret, of a repo or an org, that holds a credential's placeholder, so `${{ secrets.NAME }}` keeps working and the proxy process attaches the credential. An OIDC trust names each one with its credential (`secrets`). |
| real secret | An Actions secret of a connected repo that scro cannot show holds a placeholder: no OIDC trust names it, the trust's `scro ci init` did not set it, or GitHub says it was written after scro set it. Not an unguarded secret, which is about a job's environment. |
| connected repo | A repo an OIDC trust names. |
| ahead record | What the proxy process keeps of an approve-ahead call on the agent host: its machine name, job claims and body HMAC, in memory, as it keeps a request record for an authorize call. The vault page checks an approval opened ahead against it (Q12). |
| trust read | `GET /v1/oidc-trusts` on the fetch listener, with the seam secret: each OIDC trust and its job tokens, live or ended in the last 24 h, only while unlocked (`proxy/docs/seam.md` §10). |

## 9. What changes where

An estimate, for sizing; nothing here is built.

| Where | Change |
|---|---|
| `proxy/internal/admin/assets/vault.js`, `app.js`, `index.html`, `ui-flows.js` | `#trust=` in `parseLinkFragment`; the trust form and `trust` flow; the Cloud jobs sub-tab and its rows; Edit, Remove; the approve-ahead first screen |
| `proxy/internal/admin/` | `GET /v1/oidc-trusts` on the vault listener; `oidc_trust.put` with `secrets` (Q3) and the overlap refusal (Q5); `req` and the agent host's answer for the CLI |
| `proxy/docs/seam.md`, `vault-relay.md` | §10 the trust read; job claims on the agent host's forwarding; the ahead record and the approve-ahead render model (Q12) |
| `gate/apps/web/src/routes/workflows*.tsx`, `ui-flows/workflows.ts`, `ui-flows/run.ts`, `components/Nav.tsx` | the page, the run page, the nav entry |
| `gate/apps/web/src/server/github/workflow-scan.ts`, `packages/core/src/github/workflow-secrets.ts`, `read-through/broker-env.ts` | `Reads` findings; the secrets lists; the scan of a newly connected repo |
| `gate/apps/web/src/server/audit.ts`, `approvals/`, `lib/approval-api.ts` | job claims on records, `ApprovalDetail.job`, `ApprovalSummary.job`; 1 h for a job's approved request (Q11) |
| `components/ApprovalView.tsx`, `ApprovalDecision.tsx`, `routes/index.tsx`, `routes/activity.tsx` | the job block, "for this run", the job views of §5.6; the overview's banner and card; the scan card leaves the activity page |
| `gate/packages/core/src/github/policy.ts` | `job.*` conditions read as no match without job claims (Q9) |
| `GLOSSARY.md`, `gate/docs/getting-started.md`, the agent skill, `decisions/` | §8's terms; the user guide's screens; one file per decision |

## 10. Decisions for the owner

Each a yes or no, with the recommendation.

1. **Q1.** Put OIDC trusts on the vault page's Tokens tab, in a section
   "GitHub Actions" under the machine tokens, rather than a sixth tab?
   **Yes.** A trust mints machine tokens; the tab already holds them.
   C-vault-sub-tabs-and-icons made the section a sub-tab, Cloud jobs.
2. **Q2.** Add one gate app page, Workflows (`/workflows`), with a run page
   under it, and move the workflow scan card there from the activity page?
   **Decided: yes** (the owner, 2026-11-26). No existing page has a repo as
   its object (§5.2).
3. **Q3.** Give the OIDC trust a signed member `secrets`: which Actions
   secrets, of the repo or its org, hold which of its credentials'
   placeholders? **Yes.** The person picks each on the vault page (C150), the
   CLI sets exactly those, and the gate tells a placeholder from a real
   value by it. The plan's §3.2 table lacks it.
4. **Q4.** Have `scro ci init` propose one trust per group of workflows that
   read the same secrets, each its own link and tap, with no
   `oidc_trust.put_many` for now? **Yes.** A publish credential then never
   reaches the workflow that runs on pull requests; a repo with two such
   groups costs two taps once.
5. **Q5.** Refuse a trust whose workflows and refs overlap a stored trust's,
   so a job matches at most one, and offer "Replaces the trust …" instead?
   **Yes.** The plan's §3.3 does not say which trust an exchange picks when
   two match.
6. **Q6.** Read each connected repo's secrets lists, names and times only,
   through the read-through fetch, and have onboarding and `scro ci init`
   ask the GitHub token for Secrets read? **Settled** by setup §4.4: the
   token keeps Secrets read and write. Without it scro cannot tell a
   placeholder that someone overwrote, or list secrets left behind.
7. **Q7.** Let a `secret.write` through without asking when the gate checks
   that its value is the placeholder a stored trust names for that secret?
   **Rejected for now** (setup §5): the writes take one approval opened
   ahead (setup §4.7). The idea, for later: the CLI sends the sealed
   box's one-time key to the gate through the agent API, and the gate seals
   the placeholder again and compares, which needs XSalsa20-Poly1305 in the
   gate, a new dependency (unverified). A placeholder hands out nothing.
8. **Q8.** For a job's request, offer "for this run", a grant for that
   `run_id` that lasts the trust's job token lifetime, in place of "for a
   while"?
   **Yes.** The plan's §3.5 already scopes a job's grants to its run.
9. **Q9.** Make a rule with a `job.*` condition not match a request without
   job claims, rather than read as `Indeterminate`, which denies?
   **Yes.** Otherwise a rule written from a job's approval would deny every
   agent's request of that action (`approval-options.md` §2, rule
   conditions).
10. **Q10.** Offer only "Only this request" for `pypi.upload`, as for the
    cap-`none` actions (`approval-options.md` Q10), so every publish asks?
    **Yes.** The owner's answer 2 of the plan's §2 is that an upload asks.
11. **Q11.** Keep a job's approved request open for its re-run for 1 h,
    instead of `approvedTtlMs`'s 15 min? **Yes.** A re-run matches only the
    same run, at the same commit; the person often reaches GitHub later.
12. **Q12.** Have the proxy process keep an ahead record of each
    approve-ahead call, its job claims and body HMAC, and the vault page
    check an approval opened ahead against it as it checks a request
    record? **Yes.** Approve ahead (the plan §4.1) cannot work otherwise:
    such an approval has no request record, and today the page refuses one
    without. The record keeps the page's check against a gate that lies.
13. **Q13.** Add `workflow_ref` and `run_number` to the job claims on the
    authorize call (the plan §3.5)? **Yes.** The approval and run pages show
    the workflow and the run as GitHub does, and `job.workflow` needs it; the
    plan's list has only `job_workflow_ref`, which GitHub documents for
    reusable workflows (the plan §3.2).
