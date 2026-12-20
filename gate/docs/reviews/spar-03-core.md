# spar-03-core: adversarial review of `packages/core`

Scope: `origin/overnight` at `ad72b08`, read in a detached worktree that has
since been removed. Files read:

- `policy.ts` (evaluator, D51 specificity), `pattern.ts`, `grant.ts`
- `approval.ts`, `intent.ts`, `digest.ts` (D50 challenge)
- `proposal-diff.ts`, `read-through.ts`
- `classify/graphql.ts` and `classify/graphql-mutations.ts`

The REST classifier is out of scope (not landed).

Goal: concrete inputs that get a dangerous action to `allow`, a grant wider
than signed, or a proposal diff that hides a loosening.

Every finding marked **[tested]** has a vitest probe that passed against
`ad72b08`; each asserts the wrong behavior. The probe file is reproduced at the
end. **[verify]** marks claims about GitHub or bot behavior I did not test.

Findings are ordered by my estimate of impact.

---

## 1. A proposal can hide a loosening behind a rule on U+10FFFF **[tested]**

**Code.** `proposal-diff.ts` stands for "a value no pattern names" with the
sample `prefix + "\u{10FFFF}"` (`fresh`). `Glob` in `pattern.ts` accepts any
character except `*` and a leading `~`, so a rule may name `"\u{10FFFF}"`
exactly. That exact rule then captures the sample the diff uses for every
other value.

**Input.** A proposal against `defaultPolicy(["acme"])` that adds:

```ts
{ action: "pr.merge", repo: "*", when: { agent: "*" },        mode: "allow" },
{ action: "pr.merge", repo: "*", when: { agent: "\u{10FFFF}" }, mode: "ask" },
```

**Wrong output.**

- `diffLoosens(policyDiff(before, after))` is `false`: the page shows no
  loosening and asks for no second confirm.
- `evaluate(after, { agentId: "laptop", actions: [pr.merge on acme/web base
  main] })` is `allow`.

Every merge by every agent is now allowed. The same works on any condition
dimension (base, branch, label, workflow, environment). The attacker covers
each non-fresh sample that other rules add with one more exact rule. For
`base`, the default policy's `release/*` needs a second rule on
`"release/\u{10FFFF}"`; tested.

U+10FFFF renders as nothing or as a box, so the person sees an odd rule with
mode `ask`, which reads as tightening.

**Fix.**

- Restrict `Glob` (and gate labels) to printable characters: no `\p{C}`, no
  noncharacters, no `\p{Cf}`.
- Better, do not rely on a reserved character. For each prefix, compute an
  "other" sample guaranteed to match no longer prefix and no exact value, e.g.
  the prefix plus a string longer than every pattern, built from a character no
  pattern uses at that position.
- Add the probe as a regression test.

## 2. Chatops commands are matched only at the start of a line **[tested]**

**Code.** `policy.ts` `chatopsActions` uses `line.trimStart().startsWith(command)`.

**Input.** A comment `ok, /deploy now` or `> bors r+`.

**Wrong output.** `chatopsActions(defaultChatops, "ok, /deploy now")` is `[]`,
so the comment is a plain `comment.create`, which is `allow`.

GitHub Actions chatops commonly gates on
`contains(github.event.comment.body, '/deploy')`, which matches anywhere in the
comment **[verify per repo]**. Some bots also accept commands mid-line or in
quotes **[verify per bot]**.

**Fix.** Match anywhere in the body, after dropping `\p{Cf}` and lower-casing.
A false positive only makes a comment `ask`, so the strict reading costs
little.

## 3. Branch names git reserves are classified as ordinary branches **[tested on our side, verify on GitHub]**

**Code.** `graphql-mutations.ts` `branchName` rejects only names starting with
`refs/`, `heads/`, `tags/` or `remotes/`.

**Input.**

```graphql
createCommitOnBranch(input: {branch: {repositoryNameWithOwner: "acme/web", branchName: "HEAD"}, …})
```

**Wrong output.** One `git.push` with branch `HEAD`. Under the default policy
it is `allow`; the same mutation with `main` is `ask`. If GitHub resolves
`HEAD` (or `@`) to the default branch **[verify]**, this is an unapproved
commit to `main`. The same name path feeds `mergeBranch.base`,
`createPullRequest.baseRefName` and `updatePullRequest.baseRefName`.

**Fix.** Deny any name `git check-ref-format --branch` rejects: `HEAD`, `@`,
anything containing `..`, `@{`, a control character, space, `~^:?*[\`, or
ending in `/`, `.` or `.lock`. Add a test per field.

## 4. A git.push grant covers any commit; a whole-repo merge grant is accepted **[tested]**

**Code.** `grant.ts` `grantTargetKeys` does not include `sha`. `grantScopeFor`
allows `wholeRepo` for any action whose cap is not `none`, `pr.merge`
(`hour20`) and `git.push` (`hour50`) included.

**Input and wrong output.**

- The person approves one push of commit `aaaa…` to `main` with an exact-scope
  grant. The scope is `{ branch: "main" }`, and `grantCovers` is `true` for a
  later push of `bbbb…` to `main`, for 50 uses or an hour.
- `grantScopeFor(policy, { action: pr.merge, wholeRepo: true, … })` succeeds.
  One tap then lets the agent merge any PR in the repo for 20 uses.

spar-01 §1.10 said `pr.merge`, default-branch `git.push`, releases and
`write.other` should never be grantable beyond their target. D26 limits that
only to `none`-cap actions, and D17 does not list this as a divergence.

**Fix.**

- Give `pr.merge`, `pr.auto_merge` and default-branch `git.push` a
  "never whole repo" flag in `actions.ts`, checked in `grantScopeFor`.
- Default-branch pushes need either `sha` in the exact scope (one commit) or a
  page that says "any commit to main for N uses" in red. Same for
  `status.set`: the scope has `context` but not `sha` or state, so approving
  `pending` grants `success`.

## 5. The request fingerprint ignores forwarded headers and method case

**Code.** `approval.ts` `requestFingerprint` covers agent id, upper-cased
method, canonical URL and body hash. It does not cover the forwarded headers
(`x-github-api-version`, `accept`, `content-type`, `content-encoding`). It
upper-cases the method that the broker forwards as written (spar-03 egress §4).

**Input.** An approved request, then a retry with the same body and a
different `X-GitHub-Api-Version` or `Accept` media type, or `post` in place of
`POST`.

**Wrong output.** The retry matches the approval's fingerprint and is
allowed, though the upstream request differs from what was approved. How much
a header changes semantics depends on the endpoint **[verify]**.

**Fix.** Build the fingerprint from the broker's `request_hash`, which already
covers the exact method, URL, forwarded headers and body:
`SHA-256(agentId ‖ request_hash)`. Then the canonical URL also no longer has to
map one-to-one onto upstream semantics. That matters when the REST classifier
lands: any canonicalization that merges two distinct upstream URLs would let a
retry ride an approval.

## 6. Smaller items

- **Chatops merges cannot be pinned.** `withChatops` gives a bot-triggered
  `pr.merge` the PR's current head. The bot merges whatever head exists when it
  runs. Approving a `bors r+` comment approves a future, unpinned merge. Say so
  on the approval page, and keep these `ask` with cap `none`.
- **Grant use counting is a contract hazard.** `coveringGrants` can return the
  same grant id once per action it covers, while `useGrant` adds 1 per call.
  The store must call it per returned id, not per distinct id. Return
  `(id, count)` pairs instead.
- **Method case in the classifier.** I found no method normalization outside
  `approval.ts` and `intent-schema.ts`. Make sure the REST classifier keys on
  the exact uppercase method and denies anything else (egress spar-03 §4).

## Checked and holding

- **Specificity (D51).** Pareto dominance with ties going to the strictest
  mode. A broad allow cannot beat a narrow ask in another dimension. Locked
  actions are checked before rules. Any indeterminate rule denies.
- **GraphQL classification.**
  - Every operation is classified whatever `operationName` says.
  - Fragments and inline fragments are flattened. Fields are keyed by name, not
    alias, and directives are ignored.
  - Variables fall back to their declared defaults.
  - List coercion of a single value (`listAt`) is handled.
  - Merges require `expectedHeadOid`.
  - Unknown review events read as approve.
  - Label replacement is diffed by name against current labels and fails
    closed on truncation.
  - Wrong node types leave `repo` unresolved, which denies.
- **Challenge (D50).** Length-prefixed fields. JCS key order by UTF-16 code
  units. Lone surrogates and non-finite numbers are refused.
  `parseCanonicalJson` refuses duplicate keys by re-serializing.
- **Approval state machine.** Deadlines are enforced on everything but
  `Expire`. A consumed approval cannot be consumed again.

## Probe file

Run it from `packages/core/src` on `ad72b08`. Every test passes, which means
every bug is present. Saved at
`<scratchpad>/spar-03-core.test.ts`.

```ts
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { chatopsActions, defaultChatops, defaultPolicy, evaluate, type Policy } from "./policy"
import { diffLoosens, diffPolicies, policyDiff } from "./proposal-diff"
import { classify, names } from "./classify/graphql-resolver.fixture"
import { grantCovers, grantScopeFor } from "./grant"

const base = defaultPolicy(["acme"])
const with_ = (p: Policy, rules: Policy["rules"]): Policy => ({ ...p, rules: [...p.rules, ...rules] })
const merge = { action: "pr.merge" as const, targets: { repo: "acme/web", base: "main", pr: 1 }, unresolved: [] }

describe("spar-03 proposal diff", () => {
  it("control: base '*' allow on pr.merge shows as a loosening", () => {
    const after = with_(base, [{ action: "pr.merge", repo: "*", when: { base: "*" }, mode: "allow" }])
    assert.isTrue(diffPolicies(base, after).some((c) => c.action === "pr.merge" && c.loosens))
  })
  it("an exact U+10FFFF rule hides the loosening (base)", () => {
    const after = with_(base, [
      { action: "pr.merge", repo: "*", when: { base: "*" }, mode: "allow" },
      { action: "pr.merge", repo: "*", when: { base: "\u{10FFFF}" }, mode: "ask" },
      { action: "pr.merge", repo: "*", when: { base: "release/\u{10FFFF}" }, mode: "ask" },
    ])
    assert.strictEqual(evaluate(after, { agentId: "laptop", actions: [merge] }).mode, "allow")
    assert.isFalse(diffLoosens(policyDiff(base, after)))
  })
  it("an exact U+10FFFF rule hides the loosening (agent)", () => {
    const after = with_(base, [
      { action: "pr.merge", repo: "*", when: { agent: "*" }, mode: "allow" },
      { action: "pr.merge", repo: "*", when: { agent: "\u{10FFFF}" }, mode: "ask" },
    ])
    assert.strictEqual(evaluate(after, { agentId: "laptop", actions: [merge] }).mode, "allow")
    assert.isFalse(diffLoosens(policyDiff(base, after)))
  })
})

describe("spar-03 chatops", () => {
  it("a command that is not at the start of a line is missed", () => {
    assert.deepStrictEqual(chatopsActions(defaultChatops, "/deploy"), ["deployment.create"])
    assert.deepStrictEqual(chatopsActions(defaultChatops, "ok, /deploy now"), [])
    assert.deepStrictEqual(chatopsActions(defaultChatops, "> bors r+"), [])
  })
})

describe("spar-03 branch names", () => {
  const commit = (branch: string) =>
    classify({
      query: `mutation { createCommitOnBranch(input: {branch: {repositoryNameWithOwner: "acme/web", branchName: "${branch}"}, expectedHeadOid: "0123456789abcdef0123456789abcdef01234567", message: {headline: "x"}, fileChanges: {}}) { clientMutationId } }`,
    })
  it.effect("createCommitOnBranch to HEAD is an allowed git.push", () =>
    Effect.gen(function* () {
      const head = yield* commit("HEAD")
      assert.deepStrictEqual(names(head), ["git.push"])
      assert.strictEqual(evaluate(base, { agentId: "laptop", actions: head }).mode, "allow")
      assert.strictEqual(evaluate(base, { agentId: "laptop", actions: yield* commit("main") }).mode, "ask")
    }),
  )
})

describe("spar-03 grants", () => {
  const push = (sha: string) => ({
    action: "git.push" as const,
    targets: { repo: "acme/web", branch: "main", defaultBranch: "main", sha },
    unresolved: [],
  })
  it("an exact git.push grant on main covers any commit", () => {
    const scope = Result.getOrThrow(grantScopeFor(base, {
      agentId: "laptop", action: push("a".repeat(40)), limit: { minutes: 60, uses: 50 }, wholeRepo: false,
    }))
    assert.deepStrictEqual(scope.targets, { branch: "main" })
    const grant = { id: "g", scope, createdAt: 0, used: 0 }
    assert.isTrue(grantCovers(base, grant, { agentId: "laptop", action: push("b".repeat(40)), now: 1 }))
  })
  it("a whole-repo pr.merge grant is accepted", () => {
    const m = { ...merge, targets: { ...merge.targets, headSha: "a".repeat(40) } }
    assert.isTrue(Result.isSuccess(grantScopeFor(base, {
      agentId: "laptop", action: m, limit: { minutes: 60, uses: 20 }, wholeRepo: true,
    })))
  })
})
```
