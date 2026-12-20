# spar-06: hardening fixes, agent API, e2e

Scope: `origin/overnight` at `76dc5a0`, reviewed in a detached worktree.

- Fix commits: `13600d1`, `b395a80`, `fa5680a`, `b626a32`, `8315602`, `76dc5a0`.
- Agent API: `apps/web/src/server/agent/` (`api.ts`, `signature.ts`, `can.ts`,
  `approvals.ts`, `handlers.ts`), and the broker side in
  `egress-broker-overnight` `internal/proxy/terminated.go` `serveAgent`.
- The e2e: `e2e/src/`, `agent_docs/e2e.md`.

Out of scope, per the brief: spar-05 §3 (release pinning) and §5 (re-check at
consume).

Probes are vitest files in `packages/core/src`. Each one asserts the bug, so it
passes while the bug exists.

- `spar-06.test.ts` goes in `classify/`. All 7 tests pass at `76dc5a0`.
- `spar-06-diffcost.test.ts` goes in `src/`. It passes at `76dc5a0`.

**[verify]** marks GitHub or bot behavior I could not test from here.

---

## Fix verification

I re-ran the spar-03-core and spar-05 probes at `76dc5a0`. Every probe that
asserted a bug now fails, so each bug is gone.

| Finding | Decision | Probe at 76dc5a0 | Verdict |
|---|---|---|---|
| spar-03 §1: U+10FFFF hides a loosening (base and agent) | D134, D135 | fails: `diffLoosens` is now true | Closed. Samples now come from both policies, and `Glob` refuses `\p{C}`. See finding 1 for a cost problem the new diff has. |
| spar-03 §2, spar-05 §2: chatops only at line start | D136 | fails: a mid-line `/deploy` adds the action | Closed for comments. Findings 2 and 3 cover what is still missed. |
| spar-03 §3, spar-05 §1: branch `HEAD` | D137 | fails: `HEAD` is now `bad-ref` (REST) or a GraphQL classify error | Closed. See small item 1 for `heads/…`. |
| spar-03 §4: unpinned push grant, whole-repo merge grant | D121, D155, D156 | fails: the grant pins `sha`, and whole-repo is refused | Closed. `grantCovers` re-checks width and pins on every use, so stored grants narrow too. |
| spar-03 §5: fingerprint ignores headers and method case | D122, D160 | n/a | Closed. `authorizeRequestFingerprint` is `SHA-256(agentId ‖ requestHash(method, url, headers, body_sha256))`. The fixed-length hex suffix keeps the split unambiguous. |
| spar-05 §4: `workflow.rerun` allow with no target | D123, D169 | passes, correctly | Closed. Fixture run 123 is a `pull_request` run, so `allow` is right. Run 124 (`push`) asks, and a failed lookup leaves `event` unresolved, which denies. |
| spar-05: rename onto a gate label | D158 | fails: the rename adds `label.add` with `renamedFrom` | Closed, and never granted. |
| spar-05: `;` in write queries | D138 | not probed | The unit tests cover it. |
| spar-05: explicit `wholeRepo` | D155 | covered by the grant probe | Closed. Migration 0006 backfills it. |

---

## 1. An agent proposal of 20 rules stalls canupls for tens of seconds; 50 crash it

**Code.** `diffPolicies` builds the full cross product of every condition
dimension's samples for each action (`product(dims)`), then evaluates both
policies at each point. The work grows with the product of the number of
distinct patterns per dimension. The diff runs synchronously in
`getProposal` (`apps/web/src/server/policy/proposals.ts`), in the policy
preview (`policy/handlers.ts`) and in `sign.ts`. `ProposalChange` allows 50
edits.

**Attack.** An agent `POST`s `/v1/agent/proposals` with N `AddRule` edits. Each
edit is one `workflow.dispatch` rule with its own repo, `agent`, `workflow` and
`ref` (`acme/rI`, `agI`, `vI`, `vI`). Every rule passes the schema.

The person opens the proposal from the notification. canupls's event loop then
blocks. Measured times on this box:

| N | Time to diff |
|---|---|
| 1 | 0.4 s |
| 10 | 6.5 s |
| 20 | 23–43 s |
| 30 | 106 s |
| 50 | out of memory: a 2 GB heap, after 38 s |

While the loop is blocked, every `/v1/authorize` call stalls until the broker's
120 s timeout, so every agent is denied. The approval pages hang too. After an
OOM the process restarts, the proposal is still open, and opening it again
crashes canupls again. If rejecting the proposal goes through the page that
loads it, the person cannot reject it at all **[verify the reject path]**.

**Probe.** `spar-06-diffcost.test.ts` uses N = 20 and asserts the diff takes
over 10 s.

**Fix.** Give the diff a budget that fails closed:

- Count the sample points per action before evaluating anything.
- Past a fixed budget (say 50k points in total), skip the per-cell diff. Mark
  the proposal "too large to compare". Count that as loosening, so the second
  confirm applies, and show the raw edits.
- Cap the distinct patterns a proposal may add per dimension. Or diff each
  action only over the dimensions whose patterns changed between the two
  policies. A rule that changes nowhere needs no samples.
- Run the diff off the request loop, or at least keep it out of the authorize
  path's process time. That way a person's page load can never stall `allow`
  and `deny`.

## 2. Chatops and gate labels miss Unicode case folding that bots and GitHub may apply

**Code.** `chatopsText` uses `toLowerCase()`, and label matching
(`matchTargetCondition`) uses `toLowerCase()`. In JS, `"ſ".toLowerCase()` is
`"ſ"` and `"ı".toLowerCase()` is `"ı"`.

**Attack (chatops).** I tested this locally:

- Go `(?i)bors r\+` matches `borſ r+`.
- Python `re.I` matches `borſ r+`, `/ok-to-teſt` and `@mergıfyio queue`.
- canupls classifies all three as a plain allowed `comment.create`.

Probes 1b and 1c show this. Whether a given bot compiles its matcher
case-insensitively is **[verify per bot]**. It is plausible for Mergify
(Python), Prow-style Go bots and GitHub Actions `contains()`, which is
case-insensitive in .NET **[verify]**.

**Attack (gate labels).** GitHub matches label names case-insensitively, as
canupls already assumes. If its lookup uses an accent- and case-insensitive
collation, these all apply the existing `safe-to-test` label:

- `ſafe-to-test`
- `safé-to-test` (with a combining accent)
- fullwidth `ｓafe-to-test`

canupls allows them as ordinary `label.add`s (probe 2b). The gate workflow then
sees the real label name **[verify on a scratch repo: create `safe-to-test`,
then `POST …/labels` with each variant, and check which label ends up on the
issue]**.

**Fix.** Fold both sides with one function for chatops text, chatops commands,
gate labels and label patterns:

1. Normalize with NFKD.
2. Drop `\p{M}` and `\p{Cf}`.
3. Apply `toUpperCase().toLowerCase()`, so `ſ`→`s` and `ı`→`i`.
4. Collapse whitespace.

Over-folding only turns an allow into an ask, so it fails safe. Use the same
fold in `diffChatops` and in `policyIssues`' duplicate check.

## 3. Chatops is not checked in issue or PR bodies

**Code.** `chatopsCommandsIn` runs only for comments and reviews: `comment(…)`
and `review(…)` in `rest-actions.ts`, and `withChatops` in
`graphql-mutations.ts`. It does not run for these handlers:

- REST `issues/create`, `issues/update`, `pulls/create` and `pulls/update`
  (`createPull` and `updatePull` read only `base` and `state`).
- GraphQL `createIssue`, `updateIssue`, `createPullRequest` and
  `updatePullRequest`.

**Attack.** In probe 3:

- `POST /repos/acme/web/issues` with `{"title":"x","body":"/deploy"}` gives
  `issue.create`, which is allowed.
- `PATCH /repos/acme/web/pulls/12` with `{"body":"/merge"}` gives `pr.edit`,
  which is allowed.

Some bots and workflows act on these bodies. Prow turns an opened or edited
issue or PR body into a generic comment event. An Actions workflow on
`issues: [opened, edited]` can test `contains(github.event.issue.body, …)`
**[verify per bot]**. D136's comment says "a workflow's `contains(...)` reads
the whole raw body", and the same reasoning applies here.

**Fix.** Run the matcher on `body` in those handlers, REST and GraphQL, create
and edit. A match adds the command's action, with the same `command` target
and the same never-granted rule (D157).

## 4. Agent API: signature, replay and cross-agent isolation

What holds:

- **Every path verifies first.** `routes/v1/agent/$.ts` sends every method to
  `agentApi`, which verifies the signature before routing. The test "every
  /v1/agent route goes through the one signature-checking entry point" covers
  this.
- **The signed input matches the broker's.**
  - The broker signs `base.Path + RequestURI` (`serveAgent`). canupls verifies
    `url.pathname + url.search`.
  - The broker refuses dot segments after percent-decoding
    (`allowlist.pathSegments`), and checks
    `out.URL.RequestURI() == target`.
  - So `/v1/agent/%2e%2e/authorize` never reaches canupls. Any WHATWG
    normalization that changes the target makes the signature fail, a 401,
    which is closed.
- **The agent cannot set its own identity headers.** The forwarded headers are
  the fixed `forwardedHeaders` list, and the proxy sets `X-Egress-*` after
  building the header, so an agent-supplied `X-Egress-Agent-Id` is dropped.
- **Cross-agent isolation holds.** An agent sees only what is keyed to its own
  verified id:
  - approvals: `own` gives 404 on another agent's id, and `listByAgent`
    filters;
  - proposals: `listByAgent`;
  - grants: `GrantStore.active(agentId)`;
  - fingerprints: they include `agentId`, so `findApproved` and `findPending`
    in `can` cannot match another agent's request.
- **The replay window is consistent.** An entry lives until `signedAt + 60 s`,
  and the timestamp check accepts `|now − signedAt| ≤ 60 s`, so both expire
  together. A timestamp before `startedAt` is refused.

Gaps:

- **4a. The replay sweep is quadratic.**
  - Every verified call loops over all of `seen` (`for … of seen`). An agent
    that sends R calls/s through the broker keeps 60·R entries alive, which
    costs 60·R² iterations per second. The same process serves `/v1/authorize`,
    so this is a cheap way to slow the authorizer for every agent.
  - Fix: sweep at most once a second, or keep a queue ordered by expiry and pop
    from the front.
  - Add a per-agent rate limit on `/v1/agent/*`. `can` and `wait` are the
    expensive calls.
- **4b. A body without `Content-Length` is read in full before the size
  check.** `readBody` checks the header, then calls `arrayBuffer()` on
  whatever arrives. This is only reachable by a sender that can reach canupls
  without the broker, because the broker's `readBody` caps what it forwards
  **[verify the broker cap]**. Read the stream with a running byte count
  instead.
- **4c. The proposal `reason` has no length limit.** `ProposeRequest.reason` is
  `Schema.String`, so up to 256 KiB of agent prose can land on the proposal
  page. Cap it, for example at 2000 characters, as you would any agent text
  shown to the person.

## 5. What `can` and approvals tell an agent

None of these lets an agent act. They are what the agent learns.

- **5a. `can` reads repos the policy may not let the agent read.**
  - The action form looks up `defaultBranch` and a PR's `base` for any `repo`
    the agent names (`classifiedAction`), then echoes them in
    `actions[].targets`. The request form runs the full classifier, with every
    lookup it makes.
  - The answer applies no `read` check. A policy that denies `read` on
    `acme/secret` still tells the agent its default branch and its PR base
    names.
  - Each lookup also spends the broker's fetch budget (D47/D69). An agent
    looping on `can` can exhaust it, and then real authorize lookups fail.
    They fail closed, but that denies the other agents' requests too.
  - Fix: before any lookup, evaluate `read` on the repo for this agent, and
    answer `deny` without looking up if it is not `allow`. Rate-limit `can`
    per agent (4a).
- **5b. `GET /v1/agent/policy` returns the whole policy.** That includes rules
  conditioned on other agents' ids (`when.agent`), and the full chatops and
  gate-label lists. That is acceptable for one owner's agents. If agents ever
  belong to different people, filter `when.agent` rules to the caller. The
  chatops list also shows an agent which bot commands canupls does not know
  about. Findings 2 and 3 are the real fix for that; hiding the list is not.
- **5c. Approval timing.** `wait` returns the moment the person decides, so an
  agent can learn when the person is at their phone and approving. Any
  blocking ask leaks the same signal, so there is nothing to fix in the API.
  The real counter is the approval page: facts first (D139), and no
  rubber-stamp affordance. I mention it only so it is a known, accepted
  channel.
- `can` never opens an approval, never spends a grant or an approval, and
  skips D19. Its tests cover each of those, and the reply says so.

## 6. The e2e tests less than it claims

- **6a. Scenario 8 cannot fail on the product's behavior.**
  - `gh` runs under a seccomp filter that fails every `connect(2)`, so "gh
    fails; nothing upstream" is true whatever the broker and canupls do.
  - "The vaulted token is nowhere on the agent side" checks an environment and
    home directory the harness built from scratch. It catches only a testkit or
    CLI that writes the token there.
  - Keep the scenario as a harness guard, but name it that. For the property
    the table implies, add a scenario where the fake GitHub echoes the request
    headers back in its response body: a `GET` whose JSON contains the
    `Authorization` it received. Then assert the agent's stdout does not
    contain `stack.vaultedToken`. That tests the broker's response scrub (D84
    `WireForms`) end to end, and the e2e has nothing else that does.
- **6b. Every commit has green CI.** In `fake-github/graphql.ts`, both
  `pullRequestHeads` and `commitFixture` set `statusCheckRollup:
  passingChecks`. So `checks: "success"` in scenarios 4 and 7 holds whichever
  commit canupls looked up. Fix: give the PR head passing checks and every
  other commit (base, older heads) failing ones. Then assert the fact reads
  `success` only at the pinned head, and add one PR whose head fails and
  assert the page fact is marked.
- **6c. Missing fields become zero values in canupls's own lookups.** The
  fake fills every non-null field without a fixture with its type's zero:
  `false`, the first enum value, `""` or `"0"×40` for a `GitObjectID`. That
  is fine for `gh`'s queries. It is risky for canupls's persisted documents:
  a resolver field that drifts or is mis-named still gets a plausible value,
  and the scenario passes on fabricated data. Fix: for the persisted
  documents (`FETCH_QUERIES`), make the fake return a GraphQL error on any
  non-null field it has no fixture for, so drift fails the run.
- **6d. Not claimed, but uncovered.**
  - The fake never applies mutations (`world.ts`), so no scenario moves a PR
    head between approval and merge (D19), and none checks that the approved
    head is what gets merged when the head changed.
  - No scenario signs the agent API negatively through the broker, for
    example an agent that adds its own `X-Egress-Agent-Id: other` header.
    That is cheap to add next to scenario 9, and it guards the broker's header
    rebuild.

## Small items

1. **`heads/main` as a bare branch name.** `isValidRefName` refuses `refs/…`
   but accepts `heads/main`, `tags/v1` and `remotes/…`. Git's DWIM rules try
   `refs/%s` before `refs/heads/%s`, so if a GitHub endpoint resolves body
   branch names that way, `branch: "heads/main"` writes `main` while canupls
   sees a non-default branch, which is allowed (probe 4) **[verify against
   GitHub: contents `PUT` with `branch: "heads/<default>"`]**. Refusing a first
   component of `heads`, `tags` or `remotes` costs nothing and matches D137's
   reasoning.
2. **Separators in patterns.** `Glob` refuses `\p{C}` but accepts `\p{Zl}`,
   `\p{Zp}` and trailing `\p{Zs}`. So a rule's `"main "` or `"main "`
   reads as `main` on the page and never matches it. The diff catches it when
   it replaces a real rule, because removing that rule shows as loosening.
   Refusing `\p{Z}` other than U+0020, and leading or trailing spaces, keeps
   D134's promise that a rule names what the person reads.
3. **`signedAt < startedAt` compares seconds with milliseconds.** A call
   signed in the same second the process started, but after it, is refused.
   That is harmless: the CLI retries.

## Fix first

1. Finding 1: a budget for the proposal diff. An agent can take canupls down
   with one proposal today.
2. Finding 3: chatops in issue and PR bodies. It is a small change in the
   classifier.
3. Finding 2: one Unicode fold for chatops and labels. Check the label variants
   on a scratch repo first, to size it.
4. 4a and 5a: per-agent rate limits on `/v1/agent/*`, a linear replay sweep,
   and a `read` check before `can` looks anything up.
5. 6a and 6b: a response-scrub scenario and CI fixtures that differ by commit.
