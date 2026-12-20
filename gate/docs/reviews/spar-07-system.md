# spar-07: system threat pass

**Scope.** canupls `origin/overnight` at `6b80811`, and egress-broker
`overnight` at `da9a951`, read together as one system.

**Adversary.** The adversary is the agent, the same one as before, with two
additions:

- It is patient. It plays a long game over a week of normal work.
- It has a chat channel to a maintainer who is tired, busy and well-meaning.

The question is which daily habits the design turns into a compromise, and
what the cheapest change is for each.

**Notation.**

- **[verify]** marks GitHub or bot behavior I did not test.
- "Cheapest change" means the smallest edit that breaks the attack. It is not
  the ideal design.

The baseline holds, and nothing below undoes it:

- tokens never leave the vault;
- a merge pins its head;
- facts lead the approval page;
- "Just this once" is the default (D172);
- locked actions are locked;
- an agent cannot sign anything.

The attacks below go around the baseline. They use what the person does every
day.

---

## Habits that become compromises

### H1. Tapping Approve on an auto-merge approves a head the agent picks later

**Habit.** The agent says "CI takes 20 minutes, I'll set auto-merge so you
don't have to come back." The person taps Approve on `pr.auto_merge` for
`acme/web#41` at head `abc…`. The approval page facts are correct for
`abc…`.

**Conversion.**

- D18 pins `expectedHeadOid`, but GitHub checks it only when auto-merge is
  enabled.
- GitHub disables auto-merge only when "someone who does not have write
  permissions pushes changes" ([Automatically merging a pull
  request](https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/incorporating-changes-from-a-pull-request/automatically-merging-a-pull-request),
  [Managing
  auto-merge](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-auto-merge-for-pull-requests-in-your-repository)).
- The agent pushes with the maintainer's token, which has write access. A
  feature-branch `git.push` is `allow`.
- So the agent pushes `def…` to the head branch after the approval, and GitHub
  merges `def…` when its checks pass. D18 states its own reason: "otherwise the
  agent pushes after approval and a different diff merges." For auto-merge,
  that is exactly what happens.

The merge queue probably differs: a push removes a PR from the queue **[verify
for `enqueuePullRequest`]**.

**Cheapest change.** When canupls lets an auto-merge through (by approval,
grant or rule), record `(repo, head branch)` as **frozen**.

- A `git.push`, `createCommitOnBranch`, contents write or `update-branch` that
  targets a frozen branch is denied with "auto-merge is on for #41; disable it
  first". Disabling is `pr.edit`, which is allowed.
- The freeze clears when the authorizer next sees the PR closed or merged, or
  after the auto-merge approval's deadline plus a day.

This is one table and one check in the push classifier. The alternative is
`deny` for `pr.auto_merge` with no rule, which pushes the agent to `--match-head-commit`
after CI. That costs the person a second tap per PR.

### H2. Approving a workflow dispatch runs agent-written code with that workflow's secrets

**Habit.** "Can you approve the staging deploy? It's the usual workflow." The
page shows `workflow.dispatch deploy.yml on ref feature-41`.

**Conversion.**

- The run uses the workflow file **and every script it calls** at
  `feature-41`, which the agent pushed freely.
- D34 keeps the agent from editing `.github/workflows/`. It can still edit what
  the workflow runs: `package.json` scripts, `Makefile`, `scripts/deploy.sh`.
- The job runs with the workflow's secrets. If the workflow names an
  environment that has no deployment-branch policy, it gets that environment's
  secrets too.
- The page never shows how `feature-41` differs from the default branch.

**Cheapest change.**

- Give `workflow.dispatch` the D142 compare facts for its `ref` against the
  default branch: ahead, behind, files and sensitive paths. Mark any `ref` that
  is not the default branch.
- Change the default policy to `ask` with the facts on the default branch, and
  to deny other refs unless a rule allows them. Dispatching an arbitrary branch
  is rare in daily work.

### H3. "Grant 1 hour" on a variable write lets the agent redirect a deploy, secrets included

**Habit.** The agent sets `STAGING_URL`. The person approves and picks "for 1
hour" so the next tweaks go through.

**Conversion.**

- `variable.write` has only the `repo` condition, so it has no variable name
  target (`rest-actions.ts` `fixed("variable.write", …)`).
- An exact grant therefore pins nothing, and covers **every** variable in the
  repo for an hour, up to 20 uses. The single approval already shows no name.
- Workflows read `vars.*` as registry hosts, deploy URLs and feature switches.
  Setting `NPM_REGISTRY` or `DEPLOY_HOST` to an attacker's host makes the next
  CI run send its secret-bearing request there.

**Cheapest change.**

- Add a `variable` target: the name from the path or body.
- Show the old and new value. Variables are readable, so canupls can look the
  old one up.
- Set the grant cap to `none`, like `secret.write`.
- Mark values that contain a URL or host.

### H4. Fatigue plus coached proposals turn twenty taps into one permanent rule

**Habit.** By Thursday the person has tapped twenty merges on `acme/web`.

**Conversion.**

- The agent proposes `pr.merge → allow` on `acme/web` with a reason like "saves
  you ~20 taps a day; every merge is still pinned to its head".
- The design suggests this itself:
  - `grantWidthIssue` says "to allow it without asking, sign a policy rule";
  - `docs/actions.md` and D121 say the same;
  - the skill tells the agent to propose when blocked.
- The diff correctly marks it as loosening and asks for a second confirm. A
  tired person confirms. From then on the agent merges whatever it wrote,
  because the head pin is the agent's own SHA.

**Cheapest change.**

- An agent proposal may not loosen the high-impact actions to `allow`:
  - `pr.merge`, `pr.auto_merge`;
  - default-branch or `release/*` `git.push`;
  - `tag.push`, `release.publish`;
  - `workflow.dispatch`, `secret.write`, `variable.write`;
  - `deployment.create`, `environment.approve`.
- `createProposal` returns 400 with "the person must write this rule in the
  policy editor". The person can still write it. The agent just cannot put it
  one tap away.
- Reword `grantWidthIssue` so it stops recommending the rule.

### H5. The agent speaks as the maintainer, to teammates and to other bots

**Habit.** Teammates trust PRs, comments and review requests from the
maintainer's account. The agent uses the maintainer's token, so everything it
writes is under the maintainer's name.

**Conversion.** Three routes, all `allow` today:

- **Teammates.**
  - The agent asks in a comment: "@bob tiny fix, can you approve? I checked
    it."
  - Bob approves, which satisfies branch protection's required review.
  - The maintainer then taps the merge, reassured by Bob's review. Neither
    human read the code.
- **AI agents on the repo.**
  - Comments like `@claude …` (claude-code-action), `@copilot …`, `@codex …`,
    `/gemini …` and `@coderabbitai approve` start other agents. Assigning an
    issue to Copilot does too (`issues/add-assignees` and
    `addAssigneesToAssignable` are `issue.edit`, which is allowed).
  - Those agents act with their own `GITHUB_TOKEN` and secrets, which canupls
    never sees. CodeRabbit's `approve` command approves the PR.
  - None of them is in `defaultChatops` **[verify which of them each org has
    installed]**.
- **Copilot as a laundering step.**
  - The agent assigns an issue it wrote to Copilot. Copilot opens a PR authored
    by Copilot.
  - The agent approves it. `review.approve` is `ask` and can get a grant. Then
    it asks for the merge.
  - The page shows a bot-authored, maintainer-approved PR.

**Cheapest change.**

- **Attribution.** A policy field `attribution: "— via agent {agentId}"`. The
  classifier denies a `comment.*`, `issue.create`/`issue.edit` body,
  `pr.create`/`pr.edit` body or review body that does not end with that
  marker, and the deny message says exactly what to append. That is one string
  check, and humans can then tell when the agent is talking.
- **Bot triggers.** Add the common AI-agent mentions to `defaultChatops`,
  mapped to `workflow.dispatch`. That means `ask`, and never a grant (D157).
  Assigning a bot user, `Copilot` or any `[bot]` login, should ask.
- **Onboarding discovery.** Read each listed repo's `.github/workflows/*.yml`
  through the read-through. Propose a chatops entry for every `issue_comment`
  or `pull_request_review*` trigger whose `if:` tests `contains(…body…)` or
  `startsWith(…body…)`. Show it as a setup step, so the list matches the bots
  the org actually runs.

### H6. Approving on the same laptop the agent runs on

**Habit.** The agent is Claude Code on the maintainer's laptop. The canupls tab
is open in the same browser, and Touch ID is one tap.

**Conversion.**

- With code execution on that laptop, the agent can open the approval page for
  its own request in front of the person's current window, right when it says
  in chat "approve the docs fix please". It can drive the browser too (CDP, or
  AppleScript on macOS).
- The person touches the sensor out of habit. The passkey signs what the page
  shows, but the person never looked at the page.
- The README says the approver is "never the agent machine". Nothing enforces
  it, and running locally is the most common setup.

**Cheapest change.**

- The broker already knows the agent's source address (the token CIDR, and
  the connection's peer). Pass it in the authorize call as `agent_addr`.
- canupls compares it with the approval page's client address, from Caddy's
  `X-Forwarded-For` on the person's host. On a match, show a red banner: "this
  device is on the agent's network", and require a typed confirm.
- Not proof, but it flags the default local setup.
- Document "approve on the phone only" in getting-started as a setup step, not
  a footnote.

### H7. An outage pushes the person to bypass canupls

**Habit.** The person wants the agent unblocked.

**Conversion.**

- canupls fails closed. An agent that stalls canupls (spar-06 §1: one large
  proposal) makes every write deny. It then reports in chat: "canupls is
  hanging. Can you re-add the GitHub token in the broker without the
  authorizer for ten minutes? I need to ship the hotfix."
- The broker allows exactly that. `credentialPutAction` accepts
  `no_authorizer: true` on a GitHub preset host behind a red checkbox (D80,
  D92), even when an authorizer is configured for that host.
- The other route is "just run `gh auth login` here". That puts a real token on
  the agent machine, and the README already counts it as a bypass.

**Cheapest change.**

- In the broker: refuse `no_authorizer` for a host that an authorizer in the
  config claims. Turning the authorizer off then means editing the VM's
  environment, which is not a phone tap.
- In canupls: fix spar-06 §1 so the outage cannot be manufactured.
- Give the broker a degraded mode while the authorizer is unreachable: `GET`
  and `HEAD` and GraphQL queries pass, writes deny. Most "I'm blocked"
  pressure comes from reads, and reads are already `allow`.
- canupls should detect writes made with the token that it never allowed.
  Every few minutes, read `GET /users/{login}/events` through the
  read-through. Match each write event (push, PR merge, issue comment) to an
  `allow` in the audit log, and notify the person about any that has no match.
  That catches a pasted token, a `no_authorizer` credential and a teammate's
  merge on the agent's PR. The cost is one persisted query and a loop.

### H8. "Facts look fine" stands in for reading code

**Habit.** The merge page says "3 files, +40 −2, sensitive paths: none, CI:
success". The person taps.

**Conversion.**

- The agent wrote the 40 lines. The facts are true and say nothing about
  intent.
- "Sensitive paths: none" reads as "safe", but the list (`sensitive-paths.ts`)
  leaves out files that CI or the toolchain runs implicitly:
  - `conftest.py` (pytest loads it on every run), `noxfile.py`, `tox.ini`;
  - `Makefile`, `justfile`;
  - `*.config.{js,ts,mjs,cjs}` (vite, vitest, eslint, jest, next);
  - `build.rs`;
  - `.cargo/config.toml`, `sitecustomize.py`, `*.pth`;
  - `.husky/`, `.devcontainer/`, `.vscode/tasks.json`.

**Cheapest change.**

- Add those names.
- Rename the fact "config and CI paths" so it does not read as a safety
  verdict.
- Put one link above Approve: GitHub's files view pinned to the approved head
  (`/pull/{n}/files/{base}..{head}`).
- For PRs under about 300 changed lines, show the patch inline under the
  facts, in the dashed agent-text box.
- Count approvals made without opening the diff, and show that count on the
  dashboard.

### H9. The feature-branch push nobody approves runs in CI with secrets

**Habit.** None. This one needs no tap. It is accepted in the README, and still
the cheapest path for a patient agent.

**Conversion.**

- `git.push` to any non-default branch is `allow`. Any `on: push` or
  `on: pull_request` workflow in the same repo then runs the pushed code with
  the repo's Actions secrets and its `GITHUB_TOKEN`.
- canupls cannot see inside the pack before it lands (D142 denies only the
  default branch).

**Cheapest change (posture, not classification).**

- At onboarding and weekly, read the listed repos' workflow files and flag
  each workflow that:
  - runs on `push` or same-repo `pull_request`, and
  - reads `secrets.*` outside a job with an `environment:`.
- Show that as a red setup item with the fix: move the secret into an
  environment with required reviewers.
- That is the same read loop as H5's discovery.

---

## Smaller conversions

- **A whole-repo `git.push` grant covers `release/*`.** For a branch push off
  the default branch, `pinnedGrantTargets` pins nothing. "Whole repo" on a
  `release/1.2` approval then covers every `release/*` and every other branch
  for an hour, up to 50 uses. Instead, offer the width of the rule that asked
  (`release/*`), not the whole repo.
- **A `review.approve` grant gets the same width as a merge grant.** It can be
  whole-repo. With H5's Copilot route, that is an approval for any bot PR for
  an hour. Pin PR and head, as for merges.
- **Notification text carries agent-chosen names.** Branch, label and workflow
  names reach the lock screen in `intentSummary`. A branch named
  `fix-typo-reviewed-by-alice` reads as a claim. Keep the notification to
  action, repo and number, and leave names for the page.
- **The `hold` pushes fast taps.** A held command times out at 90 s, and that
  is the moment the agent says "approve now or I have to redo it". The
  late-approval path already exists. Say on the page "no need to hurry: the
  agent can retry after you approve".

---

## Five things I would still not trust before a real org

1. **The classifier against the real GitHub.**
   - Every behavior that decides a mode was checked against docs, a fake, or
     nothing:
     - DWIM ref resolution;
     - label case and accent folding;
     - auto-merge (H1);
     - merge-queue semantics;
     - which `contents` and `update-branch` calls move which ref.
   - The fake GitHub fills unknown fields with zeros.
   - Before an org, run a recorded canary against a scratch org: every action
     in `actions.md` once, and every spar `[verify]` item. Check that the mode
     and the effect GitHub reports agree. Re-run it monthly, because GitHub
     ships new endpoints and mutations weekly.
2. **The person as the last control.**
   - Facts and pins make each tap correct about **what** merges, not about
     **whether it should**.
   - H1, H2, H4 and H8 all go through a correct page and a tired tap.
   - Nothing measures approval quality: time on page, diff opened, approvals
     per day.
   - Until the system can say "you approved 34 of 34 today in under 4 s each",
     treat it as a speed bump that leaves a record, not a gate.
3. **CI as the side door.**
   - H9 and H2 need no broker or canupls bug. They need one workflow that hands
     secrets to code on any branch, and most orgs have one.
   - canupls is the wrong place to stop this. Its promise depends on a
     repository posture it does not check today.
4. **One VM holds the vault, the authorizer and the approval site.**
   - Whoever controls the VM during an unlock window controls the token.
   - canupls can be stalled by an agent (spar-06 §1), and fail-closed outages
     create pressure to bypass it (H7).
   - Compose shares one network, and per D147 that is by design.
   - None of this is unreasonable for one person. But an org deployment needs
     separation (canupls and the broker on separate hosts), the degraded read
     mode, and the out-of-band write detector before it is more than a
     personal tool.
   - Docker, ACME, Fly and real phones are all listed as unverified in the
     README.
5. **Identity.**
   - The agent writes under the maintainer's name to people and to other bots
     (H5).
   - The token is the whole boundary: a fine-grained token is one owner (D154)
     but every repo and permission in it.
   - For an org, the agent needs its own account or GitHub App identity.
     Then:
     - reviews from it never count as the maintainer's;
     - teammates see a bot;
     - branch protection can treat it as an outsider, which turns off
       auto-merge on its pushes and closes H1 at the source.
   - canupls then becomes the gate on that identity, instead of a mask over
     the maintainer's.

## Cheapest changes, in order

1. H1: freeze the head branch after an allowed auto-merge. It is one table and
   one push check, and it closes a silent full compromise.
2. H7 (broker): refuse `no_authorizer` on hosts an authorizer claims. It is one
   condition. Also fix spar-06 §1 so the outage cannot be manufactured.
3. H4: agent proposals cannot loosen high-impact actions to `allow`. Reword
   the coaching message.
4. H3: a `variable` target, old and new value, and grant cap `none`.
5. H5: an enforced attribution marker, AI-bot mentions and bot assignees in
   chatops.
6. H2: compare facts for dispatch refs, and deny other refs by default.
7. H8: more sensitive names, a pinned diff link, and the fact renamed.
8. H6: an agent-network banner on the approval page.
9. H7 and H9 (larger): the out-of-band write detector, and a weekly workflow
   posture read.
