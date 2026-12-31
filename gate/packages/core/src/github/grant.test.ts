import { assert, describe, it } from "@effect/vitest"
import { Result, Schema } from "effect"
import { actionNames, actions } from "./actions"
import { type ClassifiedAction, Targets } from "./classified-action"
import {
  coveringGrants,
  type Grant,
  excludedBy,
  grantContains,
  grantOverlaps,
  GrantScope,
  grantScopeOf,
  grantCovers,
  grantLoophole,
  grantScopeFor,
  grantStatus,
  GrantWidth,
  noGrantReason,
  offeredGrantWidths,
  useGrant,
} from "./grant"
import { defaultPolicy, evaluate, grantCapFor, type Policy } from "./policy"

/** The defaults, and a rule of the person's that asks before `needs-*` labels, which are not gate labels. */
const policy: Policy = {
  ...defaultPolicy(["acme"]),
  rules: [...defaultPolicy(["acme"]).rules, { action: "label.add", repo: "*", when: { label: "needs-*" }, mode: "ask" }],
}
const shaA = "a".repeat(40)
const shaB = "b".repeat(40)
const hour = { minutes: 60, uses: 20 }

/** A merge of a PR whose head is in the repo and that changes no sensitive path, as the gate looked it up. */
const merge = (pr: number, headSha: string): ClassifiedAction => ({
  action: "pr.merge",
  targets: { repo: "acme/web", pr, headSha, base: "main", headRepo: "acme/web", sensitive: false },
  unresolved: [],
})

/** A push that drops no commit and changes no sensitive path. */
const push = (branch: string, sha?: string, defaultBranch = "main"): ClassifiedAction => ({
  action: "git.push",
  targets: { repo: "acme/web", branch, defaultBranch, forced: false, sensitive: false, ...(sha === undefined ? {} : { sha }) },
  unresolved: [],
})

const labelAdd = (label: string): ClassifiedAction => ({
  action: "label.add",
  targets: { repo: "acme/web", label },
  unresolved: [],
})

const status = (state: string | undefined, sha: string | null = shaA): ClassifiedAction => ({
  action: "status.set",
  targets: {
    repo: "acme/web",
    context: "ci",
    ...(sha === null ? {} : { sha }),
    ...(state === undefined ? {} : { state }),
  },
  unresolved: [],
})

const scope = (
  action: ClassifiedAction,
  options: { width?: GrantWidth; limit?: { minutes: number; uses: number } } = {},
): GrantScope =>
  Result.getOrThrow(
    grantScopeFor(policy, {
      agentId: "laptop",
      action,
      limit: options.limit ?? hour,
      width: options.width ?? "exact",
    }),
  )

const grant = (s: GrantScope, used = 0): Grant => ({ id: "g1", scope: s, createdAt: 0, used })

const reasonOf = (r: Result.Result<unknown, { readonly reason: string }>) =>
  Result.isFailure(r) ? r.failure.reason : "ok"

describe("grantScopeFor", () => {
  it("copies the approved action's identifying targets (D26)", () => {
    assert.deepStrictEqual(scope(merge(12, shaA)), {
      agentId: "laptop",
      action: "pr.merge",
      repo: "acme/web",
      wholeRepo: false,
      targets: { pr: 12, headSha: shaA, base: "main", fork: false, sensitive: false },
      limit: hour,
    })
  })

  it("drops the targets when widened to the whole repo, and says so", () => {
    const wide = scope(labelAdd("needs-design"), { width: "wholeRepo" })
    assert.deepStrictEqual([wide.wholeRepo, wide.targets], [true, {}])
  })

  it("leaves the pushed commit out of a grant for a branch that is not the default (D49)", () => {
    assert.deepStrictEqual(scope(push("feature", shaA)).targets, { branch: "feature", forced: false, sensitive: false })
  })

  it("spar-05 §7: an exact scope with no targets is not a whole-repo scope", () => {
    const action: ClassifiedAction = { action: "comment.delete", targets: { repo: "acme/web" }, unresolved: [] }
    const exact = scope(action)
    assert.deepStrictEqual([exact.wholeRepo, exact.targets], [false, {}])
    assert.notDeepEqual(exact, scope(action, { width: "wholeRepo" }))
    const bad = { ...scope(labelAdd("needs-design")), wholeRepo: true }
    assert.isFalse(Schema.is(GrantScope)(bad))
  })

  it("refuses actions with cap none, including locked and write.other", () => {
    for (const action of [
      { action: "release.publish", targets: { repo: "acme/web", tag: "v1" }, unresolved: [] },
      { action: "write.other", operation: "x", targets: { repo: "acme/web" }, unresolved: [] },
      { action: "credential.write", targets: {}, unresolved: [] },
      { action: "account.activity", targets: {}, unresolved: [] },
    ] satisfies ReadonlyArray<ClassifiedAction>) {
      const r = grantScopeFor(policy, { agentId: "laptop", action, limit: hour, width: "exact" })
      assert.strictEqual(reasonOf(r), "not-grantable", action.action)
    }
    const prCreate: ClassifiedAction = { action: "pr.create", targets: { repo: "acme/web", base: "main" }, unresolved: [] }
    assert.strictEqual(reasonOf(grantScopeFor(policy, { agentId: "laptop", action: prCreate, limit: hour, width: "exact" })), "ok")
  })

  it("enforces the per-action cap and the policy's tighter override", () => {
    const over = (limit: { minutes: number; uses: number }, p: Policy = policy) =>
      reasonOf(grantScopeFor(p, { agentId: "laptop", action: merge(1, shaA), limit, width: "exact" }))
    assert.strictEqual(over({ minutes: 1441, uses: 1 }), "cap-exceeded")
    assert.strictEqual(over({ minutes: 1, uses: 101 }), "cap-exceeded")
    assert.strictEqual(over({ minutes: 1440, uses: 100 }), "ok")
    const tight: Policy = { ...policy, grantCaps: [{ action: "pr.merge", cap: { minutes: 10, uses: 20 } }] }
    assert.strictEqual(over({ minutes: 30, uses: 1 }, tight), "cap-exceeded")
  })

  it("needs a repo", () => {
    const action: ClassifiedAction = { action: "pr.merge", targets: { pr: 1, headSha: shaA }, unresolved: [] }
    assert.strictEqual(
      reasonOf(grantScopeFor(policy, { agentId: "laptop", action, limit: hour, width: "exact" })),
      "no-repo",
    )
  })
})

describe("grantStatus", () => {
  it("ends at minutes or uses, whichever comes first", () => {
    const g = grant(scope(merge(1, shaA), { limit: { minutes: 10, uses: 2 } }))
    assert.strictEqual(grantStatus(g, 0), "active")
    assert.strictEqual(grantStatus(g, 10 * 60_000 - 1), "active")
    assert.strictEqual(grantStatus(g, 10 * 60_000), "expired")
    assert.strictEqual(grantStatus({ ...g, used: 2 }, 0), "used-up")
  })
})

describe("grantCovers", () => {
  const exact = grant(scope(merge(12, shaA)))
  const covers = (g: Grant, action: ClassifiedAction, agentId = "laptop", now = 0, p = policy) =>
    grantCovers(p, g, { agentId, action, now })

  it("covers the same action, repo, target and agent", () => {
    assert.isTrue(covers(exact, merge(12, shaA)))
  })

  it("does not cover another agent, PR, head SHA or repo", () => {
    assert.isFalse(covers(exact, merge(12, shaA), "other-agent"))
    assert.isFalse(covers(exact, merge(13, shaA)))
    assert.isFalse(covers(exact, merge(12, shaB)))
    const otherRepo = merge(12, shaA)
    assert.isFalse(covers(exact, { ...otherRepo, targets: { ...otherRepo.targets, repo: "acme/api" } }))
  })

  it("does not cover another action or unresolved targets", () => {
    assert.isFalse(covers(exact, { ...merge(12, shaA), action: "pr.auto_merge" }))
    assert.isFalse(covers(exact, { ...merge(12, shaA), unresolved: ["base"] }))
  })

  it("covers any target in the repo when widened", () => {
    const wide = grant(scope(labelAdd("needs-design"), { width: "wholeRepo" }))
    assert.isTrue(covers(wide, labelAdd("needs-review")))
  })

  it("stops covering once expired, used up, or over a tightened cap", () => {
    assert.isFalse(covers(exact, merge(12, shaA), "laptop", 60 * 60_000))
    assert.isFalse(covers({ ...exact, used: 20 }, merge(12, shaA)))
    const tight: Policy = { ...policy, grantCaps: [{ action: "pr.merge", cap: { minutes: 10, uses: 20 } }] }
    assert.isFalse(covers(exact, merge(12, shaA), "laptop", 0, tight))
  })
})

describe("coveringGrants", () => {
  const wide = (uses: number): Grant => ({
    ...grant(scope(labelAdd("needs-design"), { width: "wholeRepo", limit: { minutes: 60, uses } })),
    id: "wide",
  })
  const decide = (...actions: ReadonlyArray<ClassifiedAction>) =>
    evaluate(policy, { agentId: "laptop", actions })

  it("spar-03 §6: covers every ask action, returning each grant once with the uses it spends", () => {
    const decision = decide(labelAdd("needs-design"), labelAdd("needs-review"), labelAdd("bug"))
    assert.strictEqual(decision.mode, "ask")
    assert.deepStrictEqual(coveringGrants(policy, decision, [wide(2)], { agentId: "laptop", now: 0 }), [
      { id: "wide", count: 2 },
    ])
    const exact: Grant = { ...grant(scope(labelAdd("needs-tests"))), id: "exact" }
    const three = decide(labelAdd("needs-design"), labelAdd("needs-tests"), labelAdd("needs-review"))
    assert.deepStrictEqual(coveringGrants(policy, three, [exact, wide(5)], { agentId: "laptop", now: 0 }), [
      { id: "wide", count: 2 },
      { id: "exact", count: 1 },
    ])
  })

  it("covers nothing when a grant runs out of uses partway", () => {
    const decision = decide(labelAdd("needs-design"), labelAdd("needs-review"))
    assert.isUndefined(coveringGrants(policy, decision, [wide(1)], { agentId: "laptop", now: 0 }))
  })

  it("never turns a deny or an allow into a grant use", () => {
    const deny = evaluate(policy, {
      agentId: "laptop",
      actions: [labelAdd("needs-design"), { action: "credential.write", targets: {}, unresolved: [] }],
    })
    assert.strictEqual(deny.mode, "deny")
    assert.isUndefined(coveringGrants(policy, deny, [wide(5)], { agentId: "laptop", now: 0 }))
    assert.isUndefined(coveringGrants(policy, decide(labelAdd("bug")), [wide(5)], { agentId: "laptop", now: 0 }))
  })
})

describe("useGrant", () => {
  const g = grant(scope(merge(1, shaA), { limit: { minutes: 10, uses: 2 } }))

  it("counts uses", () => {
    assert.strictEqual(Result.getOrThrow(useGrant(g, 1, 0)).used, 1)
    assert.strictEqual(Result.getOrThrow(useGrant(g, 2, 0)).used, 2)
  })

  it("fails on a grant with too few uses left, or expired", () => {
    assert.strictEqual(reasonOf(useGrant({ ...g, used: 2 }, 1, 0)), "used-up")
    assert.strictEqual(reasonOf(useGrant({ ...g, used: 1 }, 2, 0)), "used-up")
    assert.strictEqual(reasonOf(useGrant(g, 1, 10 * 60_000)), "expired")
  })
})

describe("D121: pinned grants (spar-03 §4)", () => {
  const scopeResult = (action: ClassifiedAction, width: GrantWidth) =>
    grantScopeFor(policy, { agentId: "laptop", action, limit: hour, width })
  const covers = (s: GrantScope, action: ClassifiedAction) =>
    grantCovers(policy, grant(s), { agentId: "laptop", action, now: 0 })

  it("refuses a whole-repo grant for merges, auto-merges, default-branch pushes and release/* pushes", () => {
    const autoMerge: ClassifiedAction = { ...merge(12, shaA), action: "pr.auto_merge" }
    for (const action of [merge(12, shaA), autoMerge, push("main", shaA), push("dev", shaA, "dev"), push("release/1", shaA)]) {
      assert.strictEqual(reasonOf(scopeResult(action, "wholeRepo")), "not-grantable", action.action)
    }
    assert.strictEqual(reasonOf(scopeResult(push("release/1", shaA), "exact")), "ok")
    assert.strictEqual(reasonOf(scopeResult(push("feature", shaA), "wholeRepo")), "ok")
  })

  it("pins a default-branch push grant to its commit", () => {
    const pinned = scope(push("main", shaA))
    assert.deepStrictEqual(pinned.targets, { branch: "main", sha: shaA, forced: false, sensitive: false })
    assert.isTrue(covers(pinned, push("main", shaA)))
    assert.isFalse(covers(pinned, push("main", shaB)))
  })

  it("grants no default-branch push that names no commit, and treats an unknown default branch as the default", () => {
    assert.strictEqual(reasonOf(scopeResult(push("main"), "exact")), "not-grantable")
    const unknownDefault: ClassifiedAction = { action: "git.push", targets: { repo: "acme/web", branch: "x" }, unresolved: [] }
    assert.strictEqual(reasonOf(scopeResult(unknownDefault, "exact")), "not-grantable")
  })

  it("refuses status.set grants because they pin commit and state (grantCap none)", () => {
    assert.strictEqual(actions["status.set"].grantCap, "none")
    assert.strictEqual(reasonOf(scopeResult(status("pending"), "exact")), "not-grantable")
    assert.strictEqual(reasonOf(scopeResult(status("success"), "wholeRepo")), "not-grantable")
    const stored = grantScopeOf({ agentId: "laptop", action: status("pending"), limit: hour, width: "exact" })
    assert.deepStrictEqual(stored?.targets, { context: "ci", sha: shaA, state: "pending" })
    if (stored !== undefined) assert.isFalse(covers(stored, status("pending")))
  })

  it("a stored whole-repo merge grant, or one missing a pin, covers nothing", () => {
    const wideMerge: GrantScope = { agentId: "laptop", action: "pr.merge", repo: "acme/web", wholeRepo: true, targets: {}, limit: hour }
    assert.isFalse(covers(wideMerge, merge(12, shaA)))
    const unpinnedMain: GrantScope = { ...wideMerge, action: "git.push", wholeRepo: false, targets: { branch: "main" } }
    assert.isFalse(covers(unpinnedMain, push("main", shaA)))
  })

  it("a whole-repo push grant covers feature branches but never the default branch, release/* or sensitive paths", () => {
    const wide = scope(push("feature/a", shaA), { width: "wholeRepo" })
    assert.deepStrictEqual(wide.targets, { forced: false, sensitive: false })
    assert.isTrue(covers(wide, push("feature/b", shaB)))
    assert.isFalse(covers(wide, push("main", shaB)))
    assert.isFalse(covers(wide, push("release/1", shaB)))
    assert.isFalse(covers(wide, { ...push("feature/b", shaB), targets: { ...push("feature/b", shaB).targets, sensitive: true } }))
    const { sensitive: _s, ...unknownSensitive } = push("feature/b", shaB).targets
    assert.isFalse(covers(wide, { ...push("feature/b", shaB), targets: unknownSensitive }))
    const releaseExact = scope(push("release/1", shaA), { width: "exact" })
    assert.isFalse(grantContains(wide, releaseExact))
    assert.isFalse(grantOverlaps(wide, releaseExact))
    assert.deepStrictEqual(
      excludedBy(wide, { agentId: "laptop", action: { ...push("release/1", shaB), targets: { ...push("release/1", shaB).targets, sensitive: true } } }),
      [],
    )
    // A legacy stored wholeRepo push grant (without sensitive) still fails closed against release/*, and a new sensitive: false grant does not contain a legacy feature grant without sensitive.
    const legacyWide: GrantScope = { agentId: "laptop", action: "git.push", repo: "acme/web", wholeRepo: true, targets: { forced: false }, limit: hour }
    assert.isFalse(covers(legacyWide, push("release/1", shaB)))
    const legacyFeature: GrantScope = { agentId: "laptop", action: "git.push", repo: "acme/web", wholeRepo: false, targets: { branch: "feature/a", forced: false }, limit: hour }
    assert.isFalse(grantContains(wide, legacyFeature))
  })

  it("a whole-repo push grant keeps its exclusions, and decodes as a grant scope (C214)", () => {
    const wideScope = (action: ClassifiedAction, letThrough: ReadonlyArray<"sensitive"> = []) =>
      Result.getOrThrow(grantScopeFor(policy, { agentId: "laptop", action, limit: hour, width: "wholeRepo", letThrough }))
    const fork: ClassifiedAction = { action: "git.push", targets: { repo: "ada/web", branch: "fix-typo", defaultBranch: "main", forced: false, sensitive: false }, unresolved: [] }
    const cases: ReadonlyArray<{ readonly wide: GrantScope; readonly targets: GrantScope["targets"] }> = [
      { wide: wideScope(push("feature", shaA)), targets: { forced: false, sensitive: false } },
      { wide: wideScope(push("feature", shaA), ["sensitive"]), targets: { forced: false } },
      { wide: wideScope(fork), targets: { forced: false, sensitive: false } },
    ]
    for (const { wide, targets } of cases) {
      assert.deepStrictEqual([wide.wholeRepo, wide.targets], [true, targets])
      assert.deepStrictEqual(Schema.decodeUnknownSync(GrantScope)(wide), wide)
    }
    const forced = push("feature/2", shaB)
    assert.isFalse(covers(wideScope(push("feature", shaA)), { ...forced, targets: { ...forced.targets, forced: true } }))
    // A whole-repo grant still names no target but its exclusions.
    assert.isFalse(Schema.is(GrantScope)({ ...wideScope(push("feature", shaA)), targets: { branch: "feature", forced: false } }))
    assert.isFalse(Schema.is(GrantScope)({ ...wideScope(push("feature", shaA)), anyCommit: true }))
  })

  it("persona-01 §2: tag.push has grantCap none and never covers any stored grant", () => {
    const tagPush = (sha?: string): ClassifiedAction => ({
      action: "tag.push",
      targets: { repo: "acme/web", tag: "v1.4.0", ...(sha === undefined ? {} : { sha }) },
      unresolved: [],
    })
    assert.strictEqual(actions["tag.push"].grantCap, "none")
    assert.strictEqual(reasonOf(scopeResult(tagPush(shaA), "exact")), "not-grantable")
    assert.strictEqual(reasonOf(scopeResult(tagPush(shaA), "wholeRepo")), "not-grantable")
    assert.strictEqual(reasonOf(scopeResult(tagPush(), "exact")), "not-grantable")
    const stored = grantScopeOf({ agentId: "laptop", action: tagPush(shaA), limit: hour, width: "exact" })
    assert.deepStrictEqual(stored?.targets, { tag: "v1.4.0", sha: shaA })
    if (stored !== undefined) assert.isFalse(covers(stored, tagPush(shaA)))
  })

  it("a branch grant stops covering once that branch is the default", () => {
    const dev = scope(push("dev", shaA))
    assert.deepStrictEqual(dev.targets, { branch: "dev", forced: false, sensitive: false })
    assert.isFalse(covers(dev, push("dev", shaA, "dev")))
  })
})

describe("never-granted actions", () => {
  it("spar-03 §6: an action a chatops command triggers gets no grant and no grant covers it", () => {
    const viaBot: ClassifiedAction = { ...merge(12, shaA), targets: { ...merge(12, shaA).targets, command: "bors r+" } }
    for (const width of GrantWidth.literals) {
      const r = grantScopeFor(policy, { agentId: "laptop", action: viaBot, limit: hour, width })
      assert.strictEqual(reasonOf(r), "not-grantable")
    }
    assert.isFalse(grantCovers(policy, grant(scope(merge(12, shaA))), { agentId: "laptop", action: viaBot, now: 0 }))
    const approve: ClassifiedAction = { action: "review.approve", targets: { repo: "acme/web", pr: 12, base: "main" }, unresolved: [] }
    const wideApprove = grant(scope(approve, { width: "wholeRepo" }))
    const botApprove = { ...approve, targets: { ...approve.targets, command: "/lgtm" } }
    assert.isFalse(grantCovers(policy, wideApprove, { agentId: "laptop", action: botApprove, now: 0 }))
  })

  it("spar-05 §6: a label rename onto a gate label asks and no grant covers it", () => {
    const rename: ClassifiedAction = { action: "label.add", targets: { repo: "acme/web", label: "lgtm", renamedFrom: "bug" }, unresolved: [] }
    assert.strictEqual(evaluate(policy, { agentId: "laptop", actions: [rename] }).mode, "ask")
    assert.strictEqual(reasonOf(grantScopeFor(policy, { agentId: "laptop", action: rename, limit: hour, width: "exact" })), "not-grantable")
    const wide = grant({ agentId: "laptop", action: "label.add", repo: "acme/web", wholeRepo: true, targets: {}, limit: hour })
    assert.isFalse(grantCovers(policy, wide, { agentId: "laptop", action: rename, now: 0 }))
  })
})

describe("persona-02 §4: grant widths", () => {
  const scopeResult = (action: ClassifiedAction, width: GrantWidth) =>
    grantScopeFor(policy, { agentId: "laptop", action, limit: hour, width })
  const onIssue = (pr: number, label: string): ClassifiedAction => ({
    action: "label.add",
    targets: { repo: "acme/web", pr, label },
    unresolved: [],
  })
  const covers = (s: GrantScope, action: ClassifiedAction) =>
    grantCovers(policy, grant(s), { agentId: "laptop", action, now: 0 })

  it("an anyPr grant keeps the label and covers it on any issue or PR, but no other label", () => {
    const anyPr = scope(onIssue(12, "needs-design"), { width: "anyPr" })
    assert.deepStrictEqual([anyPr.wholeRepo, anyPr.targets], [false, { label: "needs-design" }])
    assert.isTrue(covers(anyPr, onIssue(13, "needs-design")))
    assert.isFalse(covers(anyPr, onIssue(13, "needs-review")))
    const exact = scope(onIssue(12, "needs-design"))
    assert.isFalse(covers(exact, onIssue(13, "needs-design")))
  })

  it("widens a merge or auto-merge to any PR only into its known base", () => {
    const autoMerge: ClassifiedAction = { ...merge(12, shaA), action: "pr.auto_merge" }
    for (const action of [merge(12, shaA), autoMerge]) {
      const anyPr = scope(action, { width: "anyPr" })
      assert.deepStrictEqual(anyPr.targets, { base: "main", fork: false, sensitive: false }, action.action)
      assert.isTrue(covers(anyPr, { ...action, targets: { ...action.targets, pr: 13, headSha: shaB } }), action.action)
      const into = (base: string): ClassifiedAction => ({ ...action, targets: { ...action.targets, pr: 13, base } })
      assert.isFalse(covers(anyPr, into("release/1")), action.action)
      const { base: _base, ...baseless } = action.targets
      assert.strictEqual(reasonOf(scopeResult({ ...action, targets: baseless }, "anyPr")), "not-grantable", action.action)
    }
    // A stored merge grant without its exclusions covers nothing.
    const stored: GrantScope = { ...scope(merge(12, shaA)), targets: { base: "main" } }
    assert.isFalse(covers(stored, merge(13, shaA)))
  })

  it("approval-options §6.5: anyCommit drops the commit of a default-branch push or an auto-merge, and of nothing else", () => {
    const main = scope(push("main", shaA), { width: "anyCommit" })
    assert.deepStrictEqual(main.targets, { branch: "main", forced: false, sensitive: false })
    assert.isTrue(covers(main, push("main", shaB)))
    assert.isFalse(covers(main, push("dev", shaB)))
    const autoMerge: ClassifiedAction = { ...merge(12, shaA), action: "pr.auto_merge" }
    const anyHead = scope(autoMerge, { width: "anyCommit" })
    assert.deepStrictEqual(anyHead.targets, { pr: 12, base: "main", fork: false, sensitive: false })
    assert.isTrue(covers(anyHead, { ...autoMerge, targets: { ...autoMerge.targets, headSha: shaB } }))
    assert.isFalse(covers(anyHead, { ...autoMerge, targets: { ...autoMerge.targets, pr: 13 } }))
    for (const action of [merge(12, shaA), push("feature", shaA), status("success"), labelAdd("needs-design")]) {
      assert.strictEqual(reasonOf(scopeResult(action, "anyCommit")), "not-grantable", action.action)
    }
  })

  it("approval-options §6.5: an exclusion keeps out the unusual request, and one the gate could not read", () => {
    const main = scope(push("main", shaA), { width: "anyCommit" })
    const facts = (forced: boolean | undefined, sensitive: boolean | undefined): ClassifiedAction => {
      const { forced: _f, sensitive: _s, ...targets } = push("main", shaB).targets
      return {
        ...push("main", shaB),
        targets: { ...targets, ...(forced === undefined ? {} : { forced }), ...(sensitive === undefined ? {} : { sensitive }) },
      }
    }
    assert.isTrue(covers(main, facts(false, false)))
    for (const [forced, sensitive] of [[true, false], [false, true], [undefined, false], [false, undefined]] as const) {
      assert.isFalse(covers(main, facts(forced, sensitive)), `forced ${forced} sensitive ${sensitive}`)
    }
    // The person may let sensitive paths through, never force pushes.
    const through = Result.getOrThrow(
      grantScopeFor(policy, { agentId: "laptop", action: push("main", shaA), limit: hour, width: "anyCommit", letThrough: ["sensitive"] }),
    )
    assert.deepStrictEqual(through.targets, { branch: "main", forced: false })
    assert.isTrue(covers(through, facts(false, true)))
    assert.isTrue(covers(through, facts(false, undefined)))
    assert.isFalse(covers(through, facts(true, false)))
    const forcedThrough = grantScopeFor(policy, { agentId: "laptop", action: push("main", shaA), limit: hour, width: "anyCommit", letThrough: ["forced"] })
    assert.strictEqual(reasonOf(forcedThrough), "not-grantable")
    // A merge grant never covers a PR from a fork, nor one whose head the gate could not place.
    const anyPr = scope(merge(12, shaA), { width: "anyPr" })
    const fromFork = merge(13, shaB)
    assert.isFalse(covers(anyPr, { ...fromFork, targets: { ...fromFork.targets, headRepo: "ada/web" } }))
    const { headRepo: _h, ...unplaced } = fromFork.targets
    assert.isFalse(covers(anyPr, { ...fromFork, targets: unplaced }))
  })

  it("offers only the widths that cover more than the narrower one, none that pins a commit, and merges and default-branch pushes the widths that drop it", () => {
    const offered = (action: ClassifiedAction) => offeredGrantWidths(policy, action)
    assert.deepStrictEqual(offered(onIssue(12, "needs-design")), ["exact", "anyPr", "wholeRepo"])
    assert.deepStrictEqual(offered(push("feature", shaA)), ["exact", "wholeRepo"])
    const deleteComment: ClassifiedAction = { action: "comment.delete", targets: { repo: "acme/web" }, unresolved: [] }
    assert.deepStrictEqual(offered(deleteComment), ["exact"])
    const approve: ClassifiedAction = { action: "review.approve", targets: { repo: "acme/web", pr: 12, base: "main" }, unresolved: [] }
    assert.deepStrictEqual(offered(approve), ["exact", "wholeRepo"])
    const tagPush: ClassifiedAction = { action: "tag.push", targets: { repo: "acme/web", tag: "v1", sha: shaA }, unresolved: [] }
    const autoMerge: ClassifiedAction = { ...merge(12, shaA), action: "pr.auto_merge" }
    const dispatch: ClassifiedAction = {
      action: "workflow.dispatch",
      targets: { repo: "acme/web", workflow: "deploy.yml", ref: "main", sha: shaA, defaultBranch: "main" },
      unresolved: [],
    }
    assert.deepStrictEqual(offered(merge(12, shaA)), ["anyPr"])
    assert.deepStrictEqual(offered(autoMerge), ["anyCommit", "anyPr"])
    assert.deepStrictEqual(offered(push("main", shaA)), ["anyCommit"])
    for (const pinned of [status("success"), tagPush, dispatch]) {
      assert.deepStrictEqual(offered(pinned), [], pinned.action)
    }
    const viaBot: ClassifiedAction = { ...onIssue(12, "lgtm"), targets: { ...onIssue(12, "lgtm").targets, command: "/lgtm" } }
    assert.deepStrictEqual(offered(viaBot), [])
  })
})

describe("spar-10 §1a: a dispatch grant pins the ref and the commit it points to", () => {
  const dispatch = (sha: string): ClassifiedAction => ({
    action: "workflow.dispatch",
    targets: { repo: "acme/web", workflow: "deploy.yml", ref: "staging", sha, defaultBranch: "main" },
    unresolved: [],
  })
  const covers = (s: GrantScope, action: ClassifiedAction) =>
    grantCovers(policy, grant(s), { agentId: "laptop", action, now: 0 })

  it("has grantCap none, rejects stored grants, and explains why no grant is offered", () => {
    assert.strictEqual(actions["workflow.dispatch"].grantCap, "none")
    assert.strictEqual(reasonOf(grantScopeFor(policy, { agentId: "laptop", action: dispatch(shaA), limit: hour, width: "exact" })), "not-grantable")
    const stored = grantScopeOf({ agentId: "laptop", action: dispatch(shaA), limit: hour, width: "exact" })
    assert.deepStrictEqual(stored?.targets, { ref: "staging", workflow: "deploy.yml", sha: shaA })
    if (stored !== undefined) assert.isFalse(covers(stored, dispatch(shaA)))
    assert.strictEqual(
      noGrantReason(policy, dispatch(shaA)),
      "a workflow.dispatch grant pins this commit, so it could only let this same change through again, which approving once does",
    )
    // #221: actions with grantCap: "none" return an explicit noGrantReason.
    const noneActions: ReadonlyArray<Pick<ClassifiedAction, "action" | "targets">> = [
      { action: "variable.write", targets: { repo: "acme/web", variable: "FOO" } },
      { action: "secret.write", targets: { repo: "acme/web", secret: "BAR" } },
      { action: "deployment.create", targets: { repo: "acme/web", environment: "prod" } },
      { action: "environment.approve", targets: { repo: "acme/web", environment: "prod" } },
      { action: "workflow.manage", targets: { repo: "acme/web", workflow: "ci.yml" } },
      { action: "repo.fork", targets: { owner: "acme" } },
      { action: "gist.write", targets: {} },
    ]
    for (const action of noneActions) {
      assert.strictEqual(
        noGrantReason(policy, action),
        `${action.action} gets no grant: each request needs its own approval`,
        action.action,
      )
    }
    assert.strictEqual(
      noGrantReason(policy, { action: "repo.create", targets: { owner: "acme" } }),
      "creating one repository cannot be repeated as a single-request grant; approve each creation or use a scoped grant bundle",
    )
    // Policy override setting grantCap: "none" also returns an explicit noGrantReason.
    const cappedPolicy: Policy = { ...policy, grantCaps: [{ action: "label.add", cap: "none" }] }
    assert.strictEqual(
      noGrantReason(cappedPolicy, labelAdd("needs-design")),
      "label.add gets no grant: each request needs its own approval",
    )
  })
})

describe("review.dismiss timed grants preserve author", () => {
  const dismiss = (pr: number, author?: string): ClassifiedAction => ({
    action: "review.dismiss",
    targets: { repo: "acme/web", pr, ...(author === undefined ? {} : { author }) },
    unresolved: [],
  })
  const covers = (s: GrantScope, action: ClassifiedAction) =>
    grantCovers(policy, grant(s), { agentId: "laptop", action, now: 0 })

  it("keeps author on exact and anyPr grants so approving a bot review dismissal never covers human reviews", () => {
    const bot = dismiss(12, "coderabbitai[bot]")
    const human = dismiss(12, "alice")
    const unknown = dismiss(12)
    assert.deepStrictEqual(offeredGrantWidths(policy, bot), ["exact", "anyPr", "wholeRepo"])

    const exact = scope(bot, { width: "exact" })
    assert.deepStrictEqual(exact.targets, { pr: 12, author: "coderabbitai[bot]" })
    assert.isTrue(covers(exact, bot))
    assert.isFalse(covers(exact, human))
    assert.isFalse(covers(exact, unknown))
    assert.isFalse(covers(exact, dismiss(13, "coderabbitai[bot]")))

    const anyPr = scope(bot, { width: "anyPr" })
    assert.deepStrictEqual(anyPr.targets, { author: "coderabbitai[bot]" })
    assert.isTrue(covers(anyPr, bot))
    assert.isTrue(covers(anyPr, dismiss(13, "coderabbitai[bot]")))
    assert.isFalse(covers(anyPr, human))
    assert.isFalse(covers(anyPr, unknown))
  })
})

describe("spar-10 §2: a gate label gets only the exact grant, on a PR whose head is in the repo", () => {
  const gate = (pr: number, headRepo?: string): ClassifiedAction => ({
    action: "label.add",
    targets: { repo: "acme/web", pr, label: "safe-to-test", ...(headRepo === undefined ? {} : { headRepo }) },
    unresolved: [],
  })
  const covers = (s: GrantScope, action: ClassifiedAction) =>
    grantCovers(policy, grant(s), { agentId: "laptop", action, now: 0 })
  const stored = (targets: GrantScope["targets"], wholeRepo = false): GrantScope => ({
    agentId: "laptop",
    action: "label.add",
    repo: "acme/web",
    wholeRepo,
    targets,
    limit: hour,
  })

  it("offers the exact grant only, refuses anyPr and the whole repo, and the exact one covers that PR only", () => {
    assert.deepStrictEqual(offeredGrantWidths(policy, gate(12, "acme/web")), ["exact"])
    for (const width of ["anyPr", "wholeRepo"] as const) {
      assert.strictEqual(
        reasonOf(grantScopeFor(policy, { agentId: "laptop", action: gate(12, "acme/web"), limit: hour, width })),
        "not-grantable",
        width,
      )
    }
    const exact = scope(gate(12, "acme/web"))
    assert.deepStrictEqual(exact.targets, { pr: 12, label: "safe-to-test" })
    assert.isTrue(covers(exact, gate(12, "acme/web")))
    assert.isFalse(covers(exact, gate(99, "acme/web")))
  })

  it("offers no grant on a fork's PR, or a PR scro could not look up, and says why", () => {
    assert.deepStrictEqual(offeredGrantWidths(policy, gate(12, "ada/web")), [])
    assert.strictEqual(
      noGrantReason(policy, gate(12, "ada/web")),
      'the head branch of #12 is in the fork ada/web, and a grant for the gate label "safe-to-test" would cover it after every push to that fork; approve each label',
    )
    assert.deepStrictEqual(offeredGrantWidths(policy, gate(12)), [])
    assert.strictEqual(
      noGrantReason(policy, gate(12)),
      'a grant for the gate label "safe-to-test" covers only a pull request whose head branch is in acme/web, and scro could not tell that #12 is one; approve each label',
    )
  })

  it("a grant made before covers no fork's PR, and no PR at all unless it names it", () => {
    const anyPr = stored({ label: "safe-to-test" })
    assert.isFalse(covers(anyPr, gate(99, "acme/web")))
    assert.isFalse(covers(anyPr, gate(99, "ada/web")))
    const wide = stored({}, true)
    assert.isFalse(covers(wide, gate(12, "acme/web")))
    const onFork = stored({ pr: 12, label: "safe-to-test" })
    assert.isFalse(covers(onFork, gate(12, "ada/web")))
    // A label that is not a gate keeps its wider grants.
    assert.isTrue(covers(stored({ label: "needs-design" }), { ...gate(99, "ada/web"), targets: { repo: "acme/web", pr: 99, label: "needs-design", headRepo: "ada/web" } }))
  })
})

describe("a rerun grant keeps out a rerun of a tag's run (C230)", () => {
  const rerun = (ref: string, tagRun: boolean | undefined): ClassifiedAction => ({
    action: "workflow.rerun",
    targets: { repo: "acme/web", runId: 7, workflow: "ci.yml", event: "push", ref, ...(tagRun === undefined ? {} : { tagRun }) },
    unresolved: [],
  })
  const covers = (s: GrantScope, action: ClassifiedAction) => grantCovers(policy, grant(s), { agentId: "laptop", action, now: 0 })

  it("signs tagRun: false at every width, and covers a branch run's rerun but not a tag's, nor one it could not tell", () => {
    for (const width of offeredGrantWidths(policy, rerun("main", false))) {
      const s = scope(rerun("main", false), { width })
      assert.strictEqual(s.targets.tagRun, false, width)
      assert.isTrue(covers(s, rerun("main", false)), width)
      assert.isFalse(covers(s, rerun("main", true)), width)
      assert.isFalse(covers(s, rerun("main", undefined)), width)
    }
    assert.isFalse(covers(scope(rerun("main", false), { width: "wholeRepo" }), rerun("v1.2.0", true)))
  })

  it("a run that names no branch, as a fork PR's does, gets no grant, and none covers its rerun", () => {
    const { ref: _ref, ...noBranch } = rerun("main", undefined).targets
    const fork: ClassifiedAction = { ...rerun("main", undefined), targets: { ...noBranch, event: "pull_request_target" } }
    assert.deepStrictEqual(offeredGrantWidths(policy, fork), [])
    assert.strictEqual(
      noGrantReason(policy, fork),
      "GitHub names no branch for the run this reruns, as for a fork PR's run, so scro cannot tell whether it ran on a tag; approve each rerun",
    )
    const wide = scope(rerun("main", false), { width: "wholeRepo" })
    assert.isFalse(covers(wide, fork))
  })

  it("warns of a loophole only when the grant does not name what the narrower rule asks (C278)", () => {
    const { loophole } = actions["workflow.rerun"]
    const exact = (event: string) => scope({ ...rerun("main", false), targets: { ...rerun("main", false).targets, event } })
    assert.isUndefined(grantLoophole(exact("pull_request")))
    assert.deepStrictEqual(grantLoophole(exact("pull_request_review")), { risk: loophole?.risk ?? "" })
    assert.deepStrictEqual(grantLoophole(scope(rerun("main", false), { width: "wholeRepo" })), loophole)
    const { tagRun: _tagRun, ...noExclusion } = exact("pull_request").targets
    assert.deepStrictEqual(grantLoophole({ ...exact("pull_request"), targets: noExclusion }), loophole)
    assert.deepStrictEqual(grantLoophole({ action: "workflow.dispatch", targets: { workflow: "ci.yml", ref: "main" } }), actions["workflow.dispatch"].loophole)
    assert.isUndefined(grantLoophole({ action: "pr.create", targets: {} }))
  })

  it("a rerun grant made before, without tagRun, covers nothing", () => {
    const { tagRun: _tagRun, ...before } = scope(rerun("main", false), { width: "wholeRepo" }).targets
    const stored: GrantScope = { ...scope(rerun("main", false), { width: "wholeRepo" }), targets: before }
    assert.isFalse(covers(stored, rerun("main", false)))
  })
})

describe("grantContains (in-force-now §4.2)", () => {
  it("nests the widths of one agent, action and repo: each wider one contains the narrower ones, never the reverse", () => {
    const widths = (action: ClassifiedAction) =>
      offeredGrantWidths(policy, action).map((width) => scope(action, { width }))
    const autoMerge: ClassifiedAction = { ...merge(12, shaA), action: "pr.auto_merge" }
    for (const action of [push("feature"), push("main", shaA), merge(12, shaA), autoMerge, labelAdd("bug")]) {
      const offered = widths(action)
      offered.forEach((outer, i) =>
        offered.forEach((inner, j) => {
          assert.strictEqual(grantContains(outer, inner), i >= j, `${action.action} ${i} ⊇ ${j}`)
        }),
      )
    }
  })

  it("does not reach across agents, actions, repos or other targets, nor past an exclusion it keeps", () => {
    const feature = scope(push("feature"))
    assert.isFalse(grantContains(feature, { ...feature, agentId: "ci" }))
    assert.isFalse(grantContains(feature, scope(push("fix"))))
    assert.isFalse(grantContains(scope(labelAdd("bug")), scope(labelAdd("docs"))))
    assert.isFalse(grantContains(feature, { ...feature, repo: "acme/api" }))
    // A grant without an exclusion contains one that keeps it, not the reverse.
    const { forced: _forced, ...open } = feature.targets
    assert.isTrue(grantContains({ ...feature, targets: open }, feature))
    assert.isFalse(grantContains(feature, { ...feature, targets: open }))
  })

  it("counts the pins: a grant for any branch but the default contains no default-branch push grant, which it never covers", () => {
    const anyBranch = scope(push("feature"), { width: "wholeRepo" })
    const main = scope(push("main", shaA), { width: "anyCommit" })
    assert.isFalse(grantCovers(policy, grant(anyBranch), { agentId: "laptop", action: push("main", shaB), now: 0 }))
    assert.isFalse(grantContains(anyBranch, main))
    // A push grant made before C190, pinned to its commit, is a default-branch one too.
    const { anyCommit: _anyCommit, ...rest } = main
    const exactMain: GrantScope = { ...rest, targets: { ...main.targets, sha: shaA } }
    assert.isFalse(grantContains(anyBranch, exactMain))
    assert.isTrue(grantContains(main, exactMain))
    // It still contains a push grant for another branch, which it covers.
    assert.isTrue(grantContains(anyBranch, scope(push("feature"))))
  })
})

describe("excludedBy (in-force-now §3.2)", () => {
  it("names the exclusions that alone keep a grant from a request", () => {
    const anyPr = scope(merge(12, shaA), { width: "anyPr" })
    const sensitive13: ClassifiedAction = { ...merge(13, shaB), targets: { ...merge(13, shaB).targets, sensitive: true } }
    assert.deepStrictEqual(excludedBy(anyPr, { agentId: "laptop", action: sensitive13 }), ["sensitive"])
    const forkUnknown: ClassifiedAction = { ...sensitive13, targets: { ...sensitive13.targets, headRepo: "ada/web" } }
    assert.deepStrictEqual(excludedBy(anyPr, { agentId: "laptop", action: forkUnknown }), ["sensitive", "fork"])
    const forced: ClassifiedAction = { ...push("feature"), targets: { ...push("feature").targets, forced: true } }
    assert.deepStrictEqual(excludedBy(scope(push("feature")), { agentId: "laptop", action: forced }), ["forced"])
  })

  it("names none when the grant covers the request, or misses it for another reason", () => {
    const anyPr = scope(merge(12, shaA), { width: "anyPr" })
    assert.deepStrictEqual(excludedBy(anyPr, { agentId: "laptop", action: merge(13, shaB) }), [])
    assert.deepStrictEqual(excludedBy(anyPr, { agentId: "ci", action: merge(13, shaB) }), [])
    const exact = scope(merge(12, shaA))
    const sensitive13: ClassifiedAction = { ...merge(13, shaB), targets: { ...merge(13, shaB).targets, sensitive: true } }
    assert.deepStrictEqual(excludedBy(exact, { agentId: "laptop", action: sensitive13 }), [])
    const forcedFix: ClassifiedAction = { ...push("fix"), targets: { ...push("fix").targets, forced: true } }
    assert.deepStrictEqual(excludedBy(scope(push("feature")), { agentId: "laptop", action: forcedFix }), [])
  })
})

describe("repo-scaffolding grant caps (C-repo-scaffolding-grant-caps)", () => {
  const limit15 = { minutes: 15, uses: 5 }
  const askSettings: Policy = {
    ...policy,
    rules: [
      ...policy.rules,
      { action: "repo.settings", repo: "acme/*", mode: "ask" },
      { action: "repo.protection", repo: "acme/*", mode: "ask" },
    ],
  }

  it("caps repo.create, repo.settings, and repo.protection at 15 min / 5 uses and rejects wholeRepo", () => {
    const create: ClassifiedAction = { action: "repo.create", targets: { owner: "acme", repo: "acme/proj" }, unresolved: [] }
    const settings: ClassifiedAction = { action: "repo.settings", targets: { repo: "acme/proj" }, unresolved: [] }
    const protection: ClassifiedAction = { action: "repo.protection", targets: { repo: "acme/proj", branch: "main" }, unresolved: [] }

    // Single-request approval screens offer no grant for repo.create, and exact-only for settings/protection.
    assert.deepStrictEqual(offeredGrantWidths(askSettings, create), [])
    assert.isString(noGrantReason(askSettings, create))
    assert.deepStrictEqual(offeredGrantWidths(askSettings, settings), ["exact"])
    assert.deepStrictEqual(offeredGrantWidths(askSettings, protection), ["exact"])

    for (const action of [create, settings, protection]) {
      assert.strictEqual(reasonOf(grantScopeFor(askSettings, { agentId: "laptop", action, limit: limit15, width: "exact" })), "ok", action.action)
      assert.strictEqual(reasonOf(grantScopeFor(askSettings, { agentId: "laptop", action, limit: { minutes: 16, uses: 5 }, width: "exact" })), "cap-exceeded", action.action)
      assert.strictEqual(reasonOf(grantScopeFor(askSettings, { agentId: "laptop", action, limit: { minutes: 15, uses: 6 }, width: "exact" })), "cap-exceeded", action.action)
      assert.strictEqual(reasonOf(grantScopeFor(askSettings, { agentId: "laptop", action, limit: limit15, width: "wholeRepo" })), "not-grantable", action.action)
    }

    // Missing repo target on repo.create must fail closed (no-repo), never widen to owner/*.
    const sluglessCreate: ClassifiedAction = { action: "repo.create", targets: { owner: "acme" }, unresolved: [] }
    assert.strictEqual(reasonOf(grantScopeFor(askSettings, { agentId: "laptop", action: sluglessCreate, limit: limit15, width: "exact" })), "no-repo")
  })

  it("scopes repo.create grants to explicit owner, repo prefix, or exact repo and rejects wildcards on other actions", () => {
    const mk = (action: "repo.create" | "repo.settings" | "repo.protection", repo: string, wholeRepo = false) => ({
      agentId: "laptop",
      action,
      repo,
      wholeRepo,
      targets: {},
      limit: limit15,
    })

    // Valid repo.create patterns: explicit owner/*, owner/prefix*, or owner/name.
    const ownerGrant = Schema.decodeUnknownSync(GrantScope)(mk("repo.create", "acme/*"))
    const prefixGrant = Schema.decodeUnknownSync(GrantScope)(mk("repo.create", "acme/proj*"))
    const exactGrant = Schema.decodeUnknownSync(GrantScope)(mk("repo.create", "acme/proj"))

    // Rejected: bare "*", wildcard owner, wholeRepo true, or pattern on non-repo.create actions.
    assert.isFalse(Schema.is(GrantScope)(mk("repo.create", "*")))
    assert.isFalse(Schema.is(GrantScope)(mk("repo.create", "ac*/proj")))
    assert.isFalse(Schema.is(GrantScope)(mk("repo.create", "acme/proj*", true)))
    assert.isFalse(Schema.is(GrantScope)(mk("repo.settings", "acme/*")))
    assert.isFalse(Schema.is(GrantScope)(mk("repo.settings", "acme/proj*")))
    assert.isFalse(Schema.is(GrantScope)(mk("repo.protection", "acme/proj*")))

    const proj: ClassifiedAction = { action: "repo.create", targets: { owner: "acme", repo: "acme/proj" }, unresolved: [] }
    const projPriv: ClassifiedAction = { action: "repo.create", targets: { owner: "acme", repo: "acme/proj-private" }, unresolved: [] }
    const otherRepo: ClassifiedAction = { action: "repo.create", targets: { owner: "acme", repo: "acme/unrelated" }, unresolved: [] }
    const otherOwner: ClassifiedAction = { action: "repo.create", targets: { owner: "beta", repo: "beta/proj" }, unresolved: [] }
    const noSlug: ClassifiedAction = { action: "repo.create", targets: { owner: "acme" }, unresolved: [] }

    // Prefix grant covers proj and proj-private only; fails closed when repo slug is missing.
    assert.isTrue(grantCovers(policy, grant(prefixGrant), { agentId: "laptop", action: proj, now: 0 }))
    assert.isTrue(grantCovers(policy, grant(prefixGrant), { agentId: "laptop", action: projPriv, now: 0 }))
    assert.isFalse(grantCovers(policy, grant(prefixGrant), { agentId: "laptop", action: otherRepo, now: 0 }))
    assert.isFalse(grantCovers(policy, grant(prefixGrant), { agentId: "laptop", action: otherOwner, now: 0 }))
    assert.isFalse(grantCovers(policy, grant(prefixGrant), { agentId: "laptop", action: noSlug, now: 0 }))

    // Owner grant covers any repo under that explicit owner only.
    assert.isTrue(grantCovers(policy, grant(ownerGrant), { agentId: "laptop", action: otherRepo, now: 0 }))
    assert.isTrue(grantCovers(policy, grant(ownerGrant), { agentId: "laptop", action: noSlug, now: 0 }))
    assert.isFalse(grantCovers(policy, grant(ownerGrant), { agentId: "laptop", action: otherOwner, now: 0 }))

    // Containment and overlap respect prefix hierarchy.
    assert.isTrue(grantContains(ownerGrant, prefixGrant))
    assert.isTrue(grantContains(prefixGrant, exactGrant))
    assert.isFalse(grantContains(prefixGrant, ownerGrant))
    assert.isFalse(grantContains(exactGrant, prefixGrant))
  })
})

describe("C-grants-cover-their-request: a grant covers the request it is signed on", () => {
  const rerun: ClassifiedAction = {
    action: "workflow.rerun",
    targets: { repo: "acme/web", runId: 7, workflow: "ci.yml", event: "push", ref: "v1.2.0", tagRun: false },
    unresolved: [],
  }
  const withTargets = (action: ClassifiedAction, targets: Partial<Targets>): ClassifiedAction => ({ ...action, targets: { ...action.targets, ...targets } })
  const autoMerge: ClassifiedAction = { ...merge(12, shaA), action: "pr.auto_merge" }
  const { forced: _forced, ...forcedUnread } = push("feature", shaA).targets
  const { headRepo: _headRepo, ...forkUnread } = merge(12, shaA).targets
  const { tagRun: _tagRun, ...tagRunUnread } = rerun.targets

  it("offers none and gives the reason when an exclusion keeps the request out, or scro could not read its fact", () => {
    const cases: ReadonlyArray<readonly [ClassifiedAction, string]> = [
      [withTargets(rerun, { tagRun: true }), "a rerun grant never covers a run on a tag"],
      [withTargets(push("main", shaA), { forced: true }), "a push grant never covers a force push"],
      [withTargets(push("feature", shaA), { forced: true, sensitive: true }), "a push grant never covers a force push"],
      [
        withTargets(push("release/1", shaA), { sensitive: true }),
        "a push grant never covers a change to CI, build or dependency files",
      ],
      [withTargets(merge(12, shaA), { headRepo: "ada/web" }), "a merge grant never covers a PR from a fork"],
      [
        withTargets(merge(12, shaA), { sensitive: true }),
        "a merge grant never covers a PR that changes CI, build or dependency files",
      ],
      [withTargets(autoMerge, { headRepo: "ada/web" }), "a merge grant never covers a PR from a fork"],
      [
        withTargets(autoMerge, { sensitive: true }),
        "a merge grant never covers a PR that changes CI, build or dependency files",
      ],
      [
        { ...push("feature"), targets: forcedUnread },
        "scro could not tell whether this push drops commits, and a push grant never covers a force push",
      ],
      [
        { ...merge(12, shaA), targets: forkUnread },
        "scro could not tell whether this PR comes from a fork, and a merge grant never covers a PR from a fork",
      ],
      [
        { ...rerun, targets: tagRunUnread },
        "scro could not tell whether this run was on a tag, and a rerun grant never covers a run on a tag",
      ],
    ]
    for (const [action, why] of cases) {
      assert.deepStrictEqual(offeredGrantWidths(policy, action), [], why)
      assert.strictEqual(noGrantReason(policy, action), why)
      for (const width of GrantWidth.literals) {
        assert.strictEqual(reasonOf(grantScopeFor(policy, { agentId: "laptop", action, limit: { minutes: 1, uses: 1 }, width })), "not-grantable", width)
      }
    }
  })

  it("a grant that lets sensitive paths through still fits a request that changes one", () => {
    const sensitive = withTargets(push("main", shaA), { sensitive: true })
    const through = Result.getOrThrow(
      grantScopeFor(policy, { agentId: "laptop", action: sensitive, limit: hour, width: "anyCommit", letThrough: ["sensitive"] }),
    )
    assert.isTrue(grantCovers(policy, grant(through), { agentId: "laptop", action: sensitive, now: 0 }))
  })

  it("returns undefined for noGrantReason when a non-commit width is offered, and reports missing repo accurately", () => {
    const { headSha: _headSha, ...mergeNoSha } = merge(12, shaA).targets
    const { sha: _sha, ...pushMainNoSha } = push("main", shaA).targets
    const { repo: _pushRepo, ...pushMainNoRepo } = push("main", shaA).targets
    const { repo: _mergeRepo, ...mergeNoRepo } = merge(12, shaA).targets

    const mergeWithoutHead: ClassifiedAction = { action: "pr.merge", targets: mergeNoSha, unresolved: [] }
    const autoMergeWithoutHead: ClassifiedAction = { action: "pr.auto_merge", targets: mergeNoSha, unresolved: [] }
    const pushWithoutSha: ClassifiedAction = { action: "git.push", targets: pushMainNoSha, unresolved: [] }
    assert.deepStrictEqual(offeredGrantWidths(policy, mergeWithoutHead), ["anyPr"])
    assert.isUndefined(noGrantReason(policy, mergeWithoutHead))
    assert.deepStrictEqual(offeredGrantWidths(policy, autoMergeWithoutHead), ["anyCommit", "anyPr"])
    assert.isUndefined(noGrantReason(policy, autoMergeWithoutHead))
    assert.deepStrictEqual(offeredGrantWidths(policy, pushWithoutSha), ["anyCommit"])
    assert.isUndefined(noGrantReason(policy, pushWithoutSha))

    const cappedMerge: Policy = { ...policy, grantCaps: [{ action: "pr.merge", cap: "none" }] }
    assert.strictEqual(
      noGrantReason(cappedMerge, mergeWithoutHead),
      "pr.merge gets no grant: each request needs its own approval",
    )

    assert.strictEqual(
      noGrantReason(policy, { action: "git.push", targets: pushMainNoRepo }),
      "a grant covers one repo, and this request names none",
    )
    assert.strictEqual(
      noGrantReason(policy, { action: "pr.merge", targets: mergeNoRepo }),
      "a grant covers one repo, and this request names none",
    )
  })

  it("every action, target and exclusion fact: each offered width covers the same request, and noGrantReason is defined iff none is offered", () => {
    const full: Targets = {
      repo: "acme/web",
      pr: 12,
      base: "main",
      headSha: shaA,
      sha: shaB,
      branch: "feature",
      defaultBranch: "main",
      tag: "v1.2.0",
      ref: "feature",
      label: "docs",
      environment: "prod",
      workflow: "ci.yml",
      inputs: "{}",
      event: "push",
      context: "ci",
      state: "success",
      secret: "TOKEN",
      author: "ada",
      kind: "delete",
    }
    const without = (key: string): Targets => Schema.decodeUnknownSync(Targets)(Object.fromEntries(Object.entries(full).filter(([k]) => k !== key)))
    const shapes: ReadonlyArray<Targets> = [
      full,
      { repo: "acme/web" },
      { ...full, branch: "main" },
      { ...full, branch: "release/1" },
      { ...full, label: "safe-to-test" },
      { ...full, command: "/merge" },
      { ...full, renamedFrom: "bug" },
      ...Object.keys(full).map(without),
    ]
    const flags = (key: "forced" | "sensitive" | "tagRun"): ReadonlyArray<Partial<Targets>> => [{}, { [key]: false }, { [key]: true }]
    const heads: ReadonlyArray<Partial<Targets>> = [{}, { headRepo: "acme/web" }, { headRepo: "ada/web" }]
    const facts = flags("forced").flatMap((a) => flags("sensitive").flatMap((b) => flags("tagRun").flatMap((c) => heads.map((d) => ({ ...a, ...b, ...c, ...d })))))
    const offeredFor = new Set<string>()
    for (const name of actionNames) {
      for (const shape of shapes) {
        for (const fact of facts) {
          const action: ClassifiedAction = {
            action: name,
            targets: { ...shape, ...fact },
            unresolved: [],
            ...(name === "write.other" ? { operation: "x" } : {}),
          }
          const widths = offeredGrantWidths(policy, action).filter((width) => grantCapFor(policy, name, width) !== "none")
          const reason = noGrantReason(policy, action)
          if (widths.length === 0 && reason === undefined) assert.fail(`no reason: ${JSON.stringify(action)}`)
          if (widths.length > 0 && reason !== undefined) assert.fail(`spurious reason "${reason}" when offering ${widths.join(",")}: ${JSON.stringify(action)}`)
          for (const width of widths) {
            offeredFor.add(name)
            const built = grantScopeFor(policy, { agentId: "laptop", action, limit: { minutes: 1, uses: 1 }, width })
            if (Result.isFailure(built) || !grantCovers(policy, grant(built.success), { agentId: "laptop", action, now: 0 })) {
              assert.fail(`dead on arrival: ${width} ${JSON.stringify(action)}`)
            }
          }
        }
      }
    }
    // Every action with a grant cap is offered one somewhere in the table, but repo.create, which only a bundle grants.
    assert.deepStrictEqual(
      actionNames.filter((name) => actions[name].grantCap !== "none" && !offeredFor.has(name)),
      ["repo.create"],
    )
  })
})
