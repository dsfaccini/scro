# spar-09: fact-check of the first-read docs

Scope: `OVERNIGHT.md`, `README.md`, `docs/getting-started.md`,
`docs/deploy/vm.md` and `skills/canupls/SKILL.md` on `origin/overnight` at
`05986b6`. The egress-broker claims are checked against the local broker
branch `overnight` at `cc14050`, which is what compose builds from.

Every claim was checked against code, tests or a command run this session. The
evidence is named on each line. Claims about the persona-02 fixes (activity
page, blind bot and dispatch approvals, a killed command running on a late
approval) are marked **pending**, not wrong.

Probe: `packages/core/src/spar-09.test.ts` (scratchpad copy:
`<scratchpad>/spar-09.test.ts`).
Both of its tests pass at `05986b6`, which means the gap in §1.3 is open.

---

## 1. Overclaims and missing caveats that change what a reader relies on

### 1.1 Notifications stop once the phone's session ends (all five docs)

D241 ties each push subscription to the session that registered it.
`PushSubscriptions.list` joins `sessions` and keeps only rows where
`expires_at > now`. A session ends 12 h after its last request, and 7 days
after sign-in at most (`sessions.ts` `sessionIdleMillis`, `sessionMaxMillis`).

So a phone that has not opened canupls for 12 hours gets no notification for
the next ask. The agent's request then waits out its 90 s hold, and nothing
tells the person. That covers every night and weekend.

The docs say "Turn on notifications" once:
- getting-started step 4;
- vm.md step 5.4;
- README's "Your phone shows **canupls: approval needed**".

None of them says this.

**Fix.** Pick one:
- Docs: say notifications last while the device stays signed in (12 h idle,
  7 days at most) and must be renewed by signing in.
- Code, better: let a subscription outlive the idle end and stop only at
  logout, at sign-out everywhere, or at the 7-day maximum. Narrowing notices
  are not access, so the spar-08 §4b concern is met by deleting on logout.

### 1.2 The skill and vm.md give the wrong symptom for skipping the broker

- vm.md: "A 401 means the call skipped the broker: check `HTTPS_PROXY`."
- SKILL.md: "When `canupls whoami` answers 401, your calls do not go through
  the broker."

I built the CLI (`bun run --filter @canupls/cli build`) and ran
`canupls whoami` without `HTTPS_PROXY`:

```
canupls: Could not reach canupls at https://canupls.agent: getaddrinfo ENOTFOUND canupls.agent
```

`canupls.agent` resolves only inside the broker, so skipping the broker is a
DNS failure. A 401 appears only when `CANUPLS_URL` points at the real host.
That is the case `statusHints[401]` in `client.ts` covers.

**Fix.** Both docs: "`Could not reach canupls at https://canupls.agent` means
the call skipped the broker; a 401 means `CANUPLS_URL` points past it."

### 1.3 "Agents never propose `allow` for high-impact actions" is narrower than it reads

The claim appears in OVERNIGHT.md ("never propose `allow` for high-impact
actions") and SKILL.md. Both match `highImpactActions` in `actions.ts`. But
that list leaves out several loosenings a reader would count as high-impact.
The probe shows `agentProposalIssue` lets each of these through:

- **Dropping `safe-to-test` from the gate labels.** SKILL.md even uses this
  as its `RemoveGateLabel` example. A gate label exists because adding it runs
  CI with secrets (`pull_request_target`, label-gated deploys).
- **`allow` for `review.approve`.** With the maintainer's identity, that
  satisfies a required review on someone else's PR.
- **`allow` for `workflow.rerun` on any event.** The `allowWhen` comment in
  `policy.ts` says a rerun of a non-`pull_request` run "can redeploy or
  republish with the repo's secrets".
- **`allow` for `workflow.approve`.**

The person still signs the proposal, and the diff counts it as loosening. So
this is not a bypass. It is the H4 fatigue path, still open for these four.

**Fix.** Code: add `review.approve`, `workflow.rerun`, `workflow.approve` and
`label.add`/`label.remove` on `~GATE_LABEL` to the D235 check, and refuse
`RemoveGateLabel` from agents. Docs: change the skill's `RemoveGateLabel`
example to a label that is not a default gate label.

### 1.4 `NODE_EXTRA_CA_CERTS` is not in the broker's setup lines

- getting-started step 5: "The lines set `HTTPS_PROXY`, … `GIT_PROXY_SSL_CAINFO`
  and `NODE_EXTRA_CA_CERTS`."
- vm.md step 6 shows that line under "They look like this."

The broker's minted lines (`internal/admin/assets/app.js` `showMinted`) end at
`GIT_HTTP_PROXY_AUTHMETHOD` and `GH_TOKEN`. They have no
`NODE_EXTRA_CA_CERTS`. A person who pastes them as told gets MCP servers
written for Node that do not trust the broker CA.

**Fix.** Add the line to `showMinted` in egress-broker (cheapest), or have
both docs say to add it by hand.

### 1.5 README: "nothing the agent does can loosen that"

README line 6–8. It is true of canupls's policy, grants and passkeys: every
widening route needs a passkey assertion, which spar-08 §4 verified route by
route. But the same README then lists the CI side door, and "loosen" reads as
"get past". Two more things belong under "What canupls cannot protect" in
both README and getting-started. OVERNIGHT.md mentions both; the user-facing
docs do not:
- the agent acts under your GitHub identity (D179);
- only bots and chatops commands on the policy's list ask. A bot the list does
  not name gets a plain comment that passes (D245, discovery not built).

**Fix.** "…and nothing the agent does can change the policy: every change
that widens access needs your passkey." Add the two items.

### 1.6 README: "The approver device is your phone or laptop, never the agent machine"

This reads as a guarantee, and nothing enforces it. D222's banner is a hint,
and its own text says so: either side may be behind a proxy, and an unknown
address shows no banner. getting-started line 59 says the same.

**Fix.** "Use a phone or laptop, never the agent machine; the approval page
warns when it can tell you are on the agent's address."

### 1.7 README: "the passkey signs a hash of exactly what the approval page showed"

The challenge is `SHA-256(intent ‖ grant scope ‖ nonce)` (D6, `challengeFor`
in `approvals/handlers.ts`). The page also shows live state that is not
signed:
- whether the agent waits;
- the agent's queue;
- the same-address banner;
- freezes and blocks.

The signed part is the intent: actions, targets, facts and agent text.

**Fix.** "…signs a hash of the intent the approval page shows (the actions,
the targets and the facts), and the grant you picked."

## 2. Wrong or stale statements

| Doc | Claim | What the code says |
|---|---|---|
| README "Default policy", getting-started "ask" | Workflow dispatch asks | It asks only on the default branch. On any other ref it is `deny` unless a rule names that ref (D195, `denyWhen` in `policy.ts`). Add it to the deny row. |
| README "Default policy" | The ask row | Missing `bot.invoke` (mentioning `@claude`, `@copilot` and others, or assigning them, asks: D244), plus `workflow.rerun` (non-PR events), `workflow.approve`, `workflow.manage`, `environment.approve`, `label.manage`, `comment.delete`, `issue.delete`. Bot mentions matter most: a user will hit them on day one. |
| README "What it looks like" | Links `docs/design/screenshots/after/approval-phone.png` | Taken at `43a9ba8` (09:30), before the phone-first approval page (`4f67637`, D211). Use `docs/reviews/persona-01/after-merge-approval-top.png`. |
| README "What it looks like" | Facts shown include "sensitive paths `none`" | Scenario 4 asserts files, lines and checks only (`scenarios.test.ts`). The value is likely right, but untested. Assert it or drop it. |
| OVERNIGHT "Works end to end" | "axe found no WCAG A/AA issues" | The source is `docs/design/README.md` from the design pass at `43a9ba8`. The approval page, deny-all confirm, agent block, unfreeze and sign-out-everywhere UI changed or appeared after it. Say "at the design pass", or run axe again. |
| OVERNIGHT "Only you can do" 5 | "`git stash list` … has one WIP entry" | It has two: `stash@{0}` on `design`, `stash@{1}` on `classify-rest`. |
| OVERNIGHT "Only you can do" 6 | "(D120)" | `DECISIONS.md` has two entries numbered D120: `[ui]` notification sign-in, and `[workflow]` no ssh pushes. The final renumbering left a duplicate, and D120 is the only one (no gap either side). Renumber the `[workflow]` entry and its citation. |
| OVERNIGHT "Known limits" | "CI is a side door… Use a fine-grained token without the Workflows permission." | That blocks only writing workflow files. A push still runs existing workflows and the scripts they call (`package.json` test, `conftest.py`, H8/H9). Add what README already says: read-only `GITHUB_TOKEN` by default, and deploy secrets behind environment reviewers. |
| vm.md step 5.4 | Tap "Get notifications on this device" | The approvals page shows "Get a notification on this device when an agent asks." with a **Turn on** button (`approvals.index.tsx`). |
| vm.md "What you need" | Points to getting-started "The GitHub token" | The section is now "The GitHub tokens". |
| SKILL.md, deny table | `already has … requests waiting for the person's approval` | That covers the 5-held cap only. The 15-pending cap (D237) says "`already has 15 requests pending the person's approval, counting those it stopped waiting for`", and no row matches it. Add it with the same instruction. |
| SKILL.md, policy rules | "Otherwise the strictest mode among the matching rules applies" | The strictest among the *winners*: the matching rules that no other matching rule is narrower than (the `policy.ts` header). A rule dominated in every part drops out even when it is stricter. As written, an agent may misjudge what a narrower `allow` does next to a broad `deny`. |
| getting-started step 6 | "Push to a feature branch: it passes. Push to `main`: your phone asks." | True only for the same commit. A default-branch push of a commit GitHub does not have is denied (D200, README "Two checks"). vm.md step 7 does it right. Say "push the same commit to `main`". |

## 3. Pending (persona-02, still landing)

- OVERNIGHT "Persona verdicts": the two blockers and the UX list.
  - The broker half of "a killed command running on a late approval" is in
    egress-broker `cc14050` (its D120). That branch is local and unpushed:
    OVERNIGHT item 2 asks David to push it.
- SKILL.md's freeze and bot rows, as far as they describe blind bot or
  dispatch approvals. What they say about the freeze matches
  `frozen-branches.ts` today.

## 4. Checked and true

**OVERNIGHT.md**
- CI is green on `overnight`: both latest runs succeeded, including the one for
  `05986b6`.
- 23 e2e scenarios: 16 in `scenarios.test.ts` and 7 in `two-owners.test.ts`.
  The topics listed match: tags, releases, freeze, two owners, header echo,
  CLI.
- Lint forbids `as`, `any` and `!`: `.oxlintrc.json` sets
  `consistent-type-assertions: never`, `no-explicit-any` and
  `no-non-null-assertion` as errors.
- `deploy/ci/docker.yml` exists.
- The cited decisions say what OVERNIGHT says: D1, D2, D4–D8, D18, D22–D24,
  D28–D30, D34, D35, D44, D121, D179, D207, D234, D235, D242, D245.
- "Every accepted finding has a regression test": spot-checked for spar-08 and
  holds. Tests exist for retarget, the 15 cap and coalescing, the
  standing-deny key, sign out everywhere, session-bound subscriptions, the
  chatops unfreeze and the query refusal. I did not check every review.

**README**
- 90 s hold (`holdMillis`).
- The 15-minute retry in the waiting message (`authorize.ts`).
- The `repo.delete` deny text: `answers.ts`, and scenario 6.
- The PR #4 head `0404…` (`world.ts`).
- `--match-head-commit` (`unpinnedMerge`).
- `can` exit codes 0/2/3/1 (`canExitCodes`).
- The CLI build path.
- The locked list (`actions.ts`).
- Known limits D182 and D198.

**getting-started**
- The credential-group requirement (broker D106 and canupls D234).
- The read credential and onboarding preselect (D182).
- GraphQL owner routing (D183, two-owners scenario 3).
- 15-minute setup code (`setupCodeTtlMillis`).

**vm.md**
- Compose:
  - publishes 80, 443, 443/udp and 8080 only;
  - project `name: canupls`, so the volume names `canupls_canupls-data` and
    `canupls_broker-data` are right;
  - `EGRESS_SELF_ADDRS` and `CANUPLS_BROKER_CREDENTIAL_ID` defaults.
- Images: `node:24-slim` and `oven/bun:1.4.4`.
- Setup-code log lines: the broker's `setup_code` key, and canupls's
  `canupls setup code:`.
- `/egress-broker lock` path.
- Caddy answers 404 on `/v1` and `/v1/*`.
- Broker TLS variables, and `EGRESS_ADMIN_PLAINTEXT=private-network`.
- Broker fetch: query refusal and a budget of 60 a minute by default
  (egress-broker `fetch.go`, `config.go`).
- The agent signature is keyed by the authorizer secret.
- CLI binary is 110,631,088 bytes ("about 100 MB").

**SKILL.md**
- Every quoted deny substring exists in source: `authorize.ts`, `answers.ts`,
  `recheck.ts`, `intent-facts.ts`, `frozen-branches.ts`, `act.ts`.
- `can` creates no approval and spends nothing (`can.ts` header).
- `wait` defaults to 90 s with a cap of 1 h, and exits 0, 2 or 3.
- 1 to 50 edits (`ProposalChange`).
- `ownerListed`.
- The high-impact list matches `highImpactActions` (but see §1.3).
- The MCP tool names match `mcp.ts`.
- `--json` is a global flag.

## Fix first

1. §1.1: notifications that silently stop after 12 h. Change the code, or at
   least the three setup docs.
2. §1.3: the four loosenings an agent can still propose, and the skill's
   `RemoveGateLabel` example.
3. §1.2 and §1.4: the wrong 401 symptom, and the missing
   `NODE_EXTRA_CA_CERTS` line. Both cost a new user an hour.
4. §2: dispatch-off-default `deny` and `bot.invoke` in the README policy
   table; the stale screenshot and axe claim; the duplicate D120.
