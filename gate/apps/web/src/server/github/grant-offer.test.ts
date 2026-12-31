// Every grant the vault page can build for a push or a merge passes the gate's check at approval.finish (C214).
import { assert, describe, it } from "@effect/vitest"
import {
  type ActionName,
  actionNames,
  actions,
  buildIntent,
  canonicalJson,
  choiceCapOf,
  defaultPolicy,
  evaluate,
  grantCovers,
  type GrantOffer,
  parseCanonicalJson,
  type Policy,
  type Targets,
} from "@scro/core/github"
import { Result, Schema } from "effect"
import { withChosen } from "../vault/grant-offer"
import { approvalOptions } from "./approval-options"
import { approvalContext, checkedGrant, grantOffer } from "./grant-offer"

const shaA = "a".repeat(40)
const shaB = "b".repeat(40)

/** The defaults for `octo`, and a rule of the person's that asks before pushes to `feature/*`. */
const policy: Policy = {
  ...defaultPolicy(["octo"]),
  rules: [...defaultPolicy(["octo"]).rules, { action: "git.push", repo: "octo/hello", when: { branch: "feature/*" }, mode: "ask" }],
}

const intentOf = (action: ActionName, targets: Targets, under: Policy = policy) => {
  const decision = evaluate(under, { agentId: "laptop", actions: [{ action, targets, unresolved: [] }] })
  assert.deepStrictEqual(decision.actions.map((a) => a.mode), ["ask"])
  return buildIntent({
    agentId: "laptop",
    request: { method: "POST", url: "https://github.com/x", sentUrl: "https://github.com/x", bodyHmac: "0".repeat(64), bodyTruncated: false },
    decision,
    facts: [],
    agentText: [],
    credential: { id: "github-octo", owner: "octo" },
  })
}

/** The page's durations for the cap (app.js `grantDurations`): 1 h, 4 h, 8 h and 24 h under it, and the cap. */
const durations = (cap: number) => [...[60, 240, 480, 1440].filter((m) => m < cap), cap]

/** What the vault page signs for a choice (render-model.js `grantText`): its scope with the limit, as RFC 8785 text. */
const grantText = (scope: string, limit: { readonly minutes: number; readonly uses: number }) =>
  Result.getOrThrow(
    canonicalJson({ ...Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(Result.getOrThrow(parseCanonicalJson(scope))), limit }),
  )

const push = (repo: string, branch: string): Targets => ({ repo, branch, defaultBranch: "main", sha: shaA, forced: false, sensitive: false })
const merge: Targets = { repo: "octo/hello", pr: 12, base: "main", headSha: shaB, headRepo: "octo/hello", sensitive: false }
/** A rerun of a push run on `main`, whose tag lookup found no tag of that name. */
const rerun: Targets = { repo: "octo/hello", runId: 7, workflow: "ci.yml", event: "push", ref: "main", tagRun: false }
/** A rerun of a pull-request run: offers `anyWorkflow` (24 h) alongside `exact`/`anyRef`/`wholeRepo` (1 h). */
const rerunPr: Targets = { repo: "octo/hello", runId: 8, workflow: "ci.yml", event: "pull_request_target", ref: "feat/x", pr: 12, tagRun: false }

const cases: ReadonlyArray<{ readonly what: string; readonly action: ActionName; readonly targets: Targets; readonly widths: ReadonlyArray<string> }> = [
  { what: "a push to the default branch", action: "git.push", targets: push("octo/hello", "main"), widths: ["anyCommit"] },
  {
    what: "a push to release/*",
    action: "git.push",
    targets: push("octo/hello", "release/2.x"),
    widths: ["exact"],
  },
  { what: "a push to another branch a rule asks about", action: "git.push", targets: push("octo/hello", "feature/login"), widths: ["exact", "wholeRepo"] },
  { what: "a push to a contributor fork's branch", action: "git.push", targets: push("ada/hello", "fix-typo"), widths: ["exact", "wholeRepo"] },
  { what: "a merge", action: "pr.merge", targets: merge, widths: ["anyPr"] },
  { what: "an auto-merge", action: "pr.auto_merge", targets: merge, widths: ["anyCommit", "anyPr"] },
  { what: "a rerun of a branch run", action: "workflow.rerun", targets: rerun, widths: ["exact", "anyRef", "wholeRepo"] },
  { what: "a rerun of a PR run", action: "workflow.rerun", targets: rerunPr, widths: ["exact", "anyWorkflow", "anyRef", "wholeRepo"] },
]

describe("the vault page's grant passes checkedGrant", () => {
  for (const c of cases) {
    it(`${c.what}: every choice at every duration`, () => {
      const intent = intentOf(c.action, c.targets)
      const offer: GrantOffer | null = grantOffer(policy, intent)
      if (offer === null) return assert.fail("no grant offer")
      assert.deepStrictEqual(offer.choices.map((choice) => choice.width), c.widths)
      for (const choice of offer.choices) {
        const activeCap = choiceCapOf(offer, choice)
        for (const minutes of durations(activeCap.minutes)) {
          const text = grantText(choice.scope, { minutes, uses: activeCap.uses })
          const checked = checkedGrant(policy, intent, text)
          if (Result.isFailure(checked)) return assert.fail(`${choice.width} for ${minutes} min: ${checked.failure}`)
          assert.strictEqual(Result.getOrThrow(canonicalJson(checked.success)), text, choice.width)
        }
      }
    })
  }

  it("workflow.rerun with pr set populates per-width caps and withChosen enforces active choice cap and preserves uses", () => {
    const intent = intentOf("workflow.rerun", rerunPr)
    const offer = grantOffer(policy, intent)
    if (offer === null) return assert.fail("no grant offer")
    assert.deepStrictEqual(offer.cap, { minutes: 1440, uses: 20 })
    const exact = offer.choices.find((c) => c.width === "exact")
    const anyWorkflow = offer.choices.find((c) => c.width === "anyWorkflow")
    const anyRef = offer.choices.find((c) => c.width === "anyRef")
    const wholeRepo = offer.choices.find((c) => c.width === "wholeRepo")
    assert.deepStrictEqual(exact?.cap, { minutes: 60, uses: 20 })
    assert.deepStrictEqual(anyRef?.cap, { minutes: 60, uses: 20 })
    assert.deepStrictEqual(wholeRepo?.cap, { minutes: 60, uses: 20 })
    assert.isUndefined(anyWorkflow?.cap)
    assert.deepStrictEqual(anyWorkflow === undefined ? undefined : choiceCapOf(offer, anyWorkflow), { minutes: 1440, uses: 20 })

    // Fits exact's per-width cap and preserves custom uses.
    assert.deepStrictEqual(withChosen(offer, { width: "exact", minutes: 60, uses: 5 })?.chosen, {
      width: "exact",
      minutes: 60,
      uses: 5,
    })
    // Exceeds exact's 60 min cap (even though <= offer.cap.minutes 1440) -> falls back to approve once.
    assert.isNull(withChosen(offer, { width: "exact", minutes: 240 })?.chosen ?? null)
    // Exceeds exact's 20 uses cap -> falls back to approve once.
    assert.isNull(withChosen(offer, { width: "exact", minutes: 60, uses: 21 })?.chosen ?? null)
    // Fits anyWorkflow's 1440 min cap and preserves custom uses.
    assert.deepStrictEqual(withChosen(offer, { width: "anyWorkflow", minutes: 1440, uses: 5 })?.chosen, {
      width: "anyWorkflow",
      minutes: 1440,
      uses: 5,
    })
  })

  // An older version offered a grant that let a change to CI, build or dependency files through too, as `anyPrAndSensitive`.
  it("C-sentence-approval-form: a choice an older version stored shows as the same grant without those files", () => {
    const offer = grantOffer(policy, intentOf("pr.merge", merge))
    if (offer === null) return assert.fail("no offer")
    const shown = withChosen(offer, { width: "anyPrAndSensitive", minutes: 60 })
    assert.deepStrictEqual(shown?.chosen, { width: "anyPr", minutes: 60 })
    assert.isTrue(shown?.choices.every((choice) => choice.scope.includes('"sensitive":false')))
    assert.isNull(withChosen(offer, { width: "wholeRepoAndSensitive", minutes: 60 })?.chosen ?? null)
  })

  it("C-sentence-approval-form: a grant signed on a vault page an older version opened still passes, as the page showed it", () => {
    for (const [action, targets] of [["pr.merge", merge], ["git.push", push("octo/hello", "main")]] as const) {
      const intent = intentOf(action, targets)
      const scope = grantOffer(policy, intent)?.choices[0]?.scope
      if (scope === undefined) return assert.fail("no choice")
      const signed = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(Result.getOrThrow(parseCanonicalJson(scope)))
      const { sensitive, ...kept } = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(signed.targets)
      assert.isFalse(sensitive)
      const older = Result.getOrThrow(canonicalJson({ ...signed, targets: kept, limit: { minutes: 60, uses: 100 } }))
      const checked = checkedGrant(policy, intent, older)
      if (Result.isFailure(checked)) return assert.fail(checked.failure)
      assert.isFalse("sensitive" in checked.success.targets)
    }
  })

  it("C-sentence-approval-form: a merge that changes CI files offers no grant and nothing from now on", () => {
    const offered = (sensitive: boolean) => approvalOptions(policy, intentOf("pr.merge", { ...merge, sensitive }))
    assert.isAtLeast(offered(false)?.stopAsking?.reaches.length ?? 0, 1)
    assert.deepStrictEqual(offered(false)?.forAWhile?.widths.map((w) => w.stillAsks), [["PRs that change CI, build or dependency files", "PRs from forks"]])
    assert.isNull(offered(true))
  })

  it("a rerun's grants keep out a tag's run, and one that leaves it out is refused", () => {
    const intent = intentOf("workflow.rerun", rerun)
    const wide = grantOffer(policy, intent)?.choices.find((choice) => choice.width === "wholeRepo")
    if (wide === undefined) return assert.fail("no whole-repo choice")
    const scope = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(Result.getOrThrow(parseCanonicalJson(wide.scope)))
    assert.deepStrictEqual(scope.targets, { tagRun: false })
    const tagRunLeftOut = Result.getOrThrow(canonicalJson({ ...scope, targets: {}, limit: { minutes: 60, uses: 20 } }))
    assert.strictEqual(Result.getOrUndefined(Result.flip(checkedGrant(policy, intent, tagRunLeftOut))), "The policy in force does not allow this grant.")
  })

  it("omits loophole warning lines from Vault approval context (C-loophole-warnings-policy-only)", () => {
    const warning = (under: Policy, intent: ReturnType<typeof intentOf>, offer: GrantOffer) =>
      approvalContext(under, intent, offer).find((line) => line.label.startsWith("Loophole warning"))
    const pushRun = intentOf("workflow.rerun", rerun)
    const offer = grantOffer(policy, pushRun)
    if (offer === null) return assert.fail("no offer")
    assert.isUndefined(warning(policy, pushRun, offer))
    assert.isUndefined(warning(policy, pushRun, { ...offer, chosen: { width: "wholeRepo", minutes: 60 } }))
    assert.isUndefined(warning(policy, pushRun, { ...offer, chosen: { width: "exact", minutes: 60 } }))
    // Pure grantLoophole helper remains available for non-approval callers (C278).
    const { loophole } = actions["workflow.rerun"]
    assert.isDefined(loophole)
  })

  it("refuses a whole-repo push grant that names a branch, or one that leaves out a fixed exclusion, and includes sensitive: false on feature-branch wholeRepo grants", () => {
    const intent = intentOf("git.push", push("ada/hello", "fix-typo"))
    const wide = grantOffer(policy, intent)?.choices.find((choice) => choice.width === "wholeRepo")
    if (wide === undefined) return assert.fail("no whole-repo choice")
    const scope = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(Result.getOrThrow(parseCanonicalJson(wide.scope)))
    assert.deepStrictEqual(scope.targets, { forced: false, sensitive: false })
    const limit = { minutes: 60, uses: 250 }
    const named = Result.getOrThrow(canonicalJson({ ...scope, targets: { branch: "fix-typo", forced: false }, limit }))
    assert.strictEqual(Result.getOrUndefined(Result.flip(checkedGrant(policy, intent, named))), "The grant is not a grant scope.")
    const forcedLeftOut = Result.getOrThrow(canonicalJson({ ...scope, targets: {}, limit }))
    assert.strictEqual(Result.getOrUndefined(Result.flip(checkedGrant(policy, intent, forcedLeftOut))), "The policy in force does not allow this grant.")
  })

  it("rejects single-request repo.create grants in both grantOffer and checkedGrant", () => {
    const createWithRepo = intentOf("repo.create", { owner: "octo", repo: "octo/fresh" })
    const createWithoutRepo = intentOf("repo.create", { owner: "octo" })
    assert.isNull(grantOffer(policy, createWithRepo))
    assert.isNull(grantOffer(policy, createWithoutRepo))
    const exactGrant = Result.getOrThrow(
      canonicalJson({ agentId: "laptop", action: "repo.create", repo: "octo/fresh", wholeRepo: false, targets: {}, limit: { minutes: 15, uses: 5 } }),
    )
    const ownerGrant = Result.getOrThrow(
      canonicalJson({ agentId: "laptop", action: "repo.create", repo: "octo/*", wholeRepo: false, targets: {}, limit: { minutes: 15, uses: 5 } }),
    )
    assert.strictEqual(Result.getOrUndefined(Result.flip(checkedGrant(policy, createWithRepo, exactGrant))), "This approval cannot create a grant.")
    assert.strictEqual(Result.getOrUndefined(Result.flip(checkedGrant(policy, createWithoutRepo, ownerGrant))), "This approval cannot create a grant.")
  })
})

describe("no grant is offered or accepted that misses the request it is signed on", () => {
  const release = { ...rerun, ref: "v1.2.0" }
  const { sensitive: _sensitive, ...unread } = push("octo/hello", "main")
  const keptOut: ReadonlyArray<{ readonly what: string; readonly action: ActionName; readonly clean: Targets; readonly targets: Targets; readonly why: string }> = [
    {
      what: "a rerun of a tag's run",
      action: "workflow.rerun",
      clean: { ...release, tagRun: false },
      targets: { ...release, tagRun: true },
      why: "a rerun grant never covers a run on a tag",
    },
    {
      what: "a force push",
      action: "git.push",
      clean: push("octo/hello", "main"),
      targets: { ...push("octo/hello", "main"), forced: true },
      why: "a push grant never covers a force push",
    },
    {
      what: "a push that changes a sensitive path",
      action: "git.push",
      clean: push("octo/hello", "main"),
      targets: { ...push("octo/hello", "main"), sensitive: true },
      why: "a push grant never covers a change to CI, build or dependency files",
    },
    {
      what: "a push whose paths scro could not read",
      action: "git.push",
      clean: push("octo/hello", "main"),
      targets: unread,
      why: "scro could not check every path this changes, and a push grant never covers a change to CI, build or dependency files",
    },
    ...(["pr.merge", "pr.auto_merge"] as const).flatMap((action) => [
      {
        what: `${action} of a fork's PR`,
        action,
        clean: merge,
        targets: { ...merge, headRepo: "ada/hello" },
        why: "a merge grant never covers a PR from a fork",
      },
      {
        what: `${action} of a PR that changes a sensitive path`,
        action,
        clean: merge,
        targets: { ...merge, sensitive: true },
        why: "a merge grant never covers a PR that changes CI, build or dependency files",
      },
    ]),
  ]
  for (const c of keptOut) {
    it(`${c.what}: offers none, says why, and refuses each one the page could sign`, () => {
      const intent = intentOf(c.action, c.targets)
      assert.isNull(grantOffer(policy, intent))
      assert.deepStrictEqual(
        approvalContext(policy, intent, null).filter((line) => line.label === "No grant").map((line) => line.text),
        [c.why],
      )
      const choices = grantOffer(policy, intentOf(c.action, c.clean))?.choices ?? []
      assert.isAbove(choices.length, 0)
      for (const choice of choices) {
        const checked = checkedGrant(policy, intent, grantText(choice.scope, { minutes: 1, uses: 1 }))
        assert.strictEqual(Result.getOrUndefined(Result.flip(checked)), c.why, choice.width)
      }
    })
  }

  it("still accepts a grant an older page signed that lets sensitive paths through, since it covers the request", () => {
    const intent = intentOf("pr.merge", { ...merge, sensitive: true })
    const older = Result.getOrThrow(
      canonicalJson({
        agentId: "laptop",
        action: "pr.merge",
        repo: "octo/hello",
        wholeRepo: false,
        targets: { base: "main", fork: false },
        limit: { minutes: 60, uses: 100 },
      }),
    )
    const scope = Result.getOrThrow(checkedGrant(policy, intent, older))
    const action = { action: "pr.merge" as const, targets: { ...merge, sensitive: true }, unresolved: [] }
    assert.isTrue(grantCovers(policy, { id: "g", scope, createdAt: 0, used: 0 }, { agentId: "laptop", action, now: 0 }))
  })

  it("refuses an older grant without sensitive: false when a fixed exclusion is violated or unread", () => {
    const olderMerge = Result.getOrThrow(
      canonicalJson({
        agentId: "laptop",
        action: "pr.merge",
        repo: "octo/hello",
        wholeRepo: false,
        targets: { base: "main", fork: false },
        limit: { minutes: 60, uses: 100 },
      }),
    )
    const { headRepo: _headRepo, ...forkUnread } = merge
    assert.strictEqual(
      Result.getOrUndefined(Result.flip(checkedGrant(policy, intentOf("pr.merge", { ...merge, headRepo: "ada/hello", sensitive: true }), olderMerge))),
      "a merge grant never covers a PR from a fork",
    )
    assert.strictEqual(
      Result.getOrUndefined(Result.flip(checkedGrant(policy, intentOf("pr.merge", { ...forkUnread, sensitive: true }), olderMerge))),
      "scro could not tell whether this PR comes from a fork, and a merge grant never covers a PR from a fork",
    )

    const olderPush = Result.getOrThrow(
      canonicalJson({
        agentId: "laptop",
        action: "git.push",
        repo: "octo/hello",
        wholeRepo: false,
        anyCommit: true,
        targets: { branch: "main", forced: false },
        limit: { minutes: 60, uses: 100 },
      }),
    )
    const { forced: _forced, ...forcedUnread } = push("octo/hello", "main")
    assert.strictEqual(
      Result.getOrUndefined(Result.flip(checkedGrant(policy, intentOf("git.push", { ...push("octo/hello", "main"), forced: true, sensitive: true }), olderPush))),
      "a push grant never covers a force push",
    )
    assert.strictEqual(
      Result.getOrUndefined(Result.flip(checkedGrant(policy, intentOf("git.push", { ...forcedUnread, sensitive: true }), olderPush))),
      "scro could not tell whether this push drops commits, and a push grant never covers a force push",
    )
  })

  it("refuses an anyPr merge grant on a fork or sensitive PR without headSha with the exclusion reason", () => {
    const { headSha: _headSha, ...mergeNoSha } = merge
    const anyPrChoice = grantOffer(policy, intentOf("pr.merge", merge))?.choices.find((c) => c.width === "anyPr")
    if (anyPrChoice === undefined) return assert.fail("expected anyPr choice")
    const signed = grantText(anyPrChoice.scope, { minutes: 1, uses: 1 })
    assert.strictEqual(
      Result.getOrUndefined(Result.flip(checkedGrant(policy, intentOf("pr.merge", { ...mergeNoSha, headRepo: "ada/hello" }), signed))),
      "a merge grant never covers a PR from a fork",
    )
    assert.strictEqual(
      Result.getOrUndefined(Result.flip(checkedGrant(policy, intentOf("pr.merge", { ...mergeNoSha, sensitive: true }), signed))),
      "a merge grant never covers a PR that changes CI, build or dependency files",
    )
  })

  it("every action: each offered choice, signed at its cap, passes checkedGrant and covers the same request", () => {
    const grantable = actionNames.filter((name) => !actions[name].locked)
    const asks: Policy = { ...policy, rules: grantable.map((action) => ({ action, repo: "*", mode: "ask" })) }
    const base: Targets = {
      repo: "octo/hello",
      pr: 12,
      base: "main",
      headRepo: "octo/hello",
      headSha: shaB,
      sha: shaA,
      branch: "feature/login",
      defaultBranch: "main",
      tag: "v1.2.0",
      ref: "feature/login",
      label: "docs",
      workflow: "ci.yml",
      event: "push",
      context: "ci",
      state: "success",
      author: "ada",
      kind: "delete",
      forced: false,
      sensitive: false,
      tagRun: false,
    }
    const { forced: _f, ...noForced } = base
    const { sensitive: _s, ...noSensitive } = base
    const { tagRun: _t, ...noTagRun } = base
    const { headRepo: _h, ...noHeadRepo } = base
    const { pr: _p, ...noPr } = base
    const variants: ReadonlyArray<Targets> = [
      base,
      { ...base, branch: "main" },
      { ...base, branch: "release/1" },
      { ...base, label: "safe-to-test" },
      { ...base, forced: true },
      { ...base, sensitive: true },
      { ...base, tagRun: true },
      { ...base, headRepo: "ada/hello" },
      noForced,
      noSensitive,
      noTagRun,
      noHeadRepo,
      noPr,
    ]
    const offeredFor = new Set<ActionName>()
    for (const name of grantable) {
      for (const targets of variants) {
        const classified = { action: name, targets, unresolved: [], ...(name === "write.other" ? { operation: "x" } : {}) }
        const decision = evaluate(asks, { agentId: "laptop", actions: [classified] })
        assert.strictEqual(decision.mode, "ask", name)
        const intent = buildIntent({
          agentId: "laptop",
          request: { method: "POST", url: "https://github.com/x", sentUrl: "https://github.com/x", bodyHmac: "0".repeat(64), bodyTruncated: false },
          decision,
          facts: [],
          agentText: [],
          credential: { id: "github-octo", owner: "octo" },
        })
        const offer = grantOffer(asks, intent)
        for (const choice of offer?.choices ?? []) {
          offeredFor.add(name)
          if (offer === null) continue
          const at = `${name} ${choice.width} ${JSON.stringify(targets)}`
          const checked = checkedGrant(asks, intent, grantText(choice.scope, choiceCapOf(offer, choice)))
          if (Result.isFailure(checked)) return assert.fail(`${at}: ${checked.failure}`)
          const grant = { id: "g", scope: checked.success, createdAt: 0, used: 0 }
          assert.isTrue(grantCovers(asks, grant, { agentId: "laptop", action: classified, now: 0 }), at)
        }
      }
    }
    for (const name of ["git.push", "pr.merge", "pr.auto_merge", "workflow.rerun", "label.add", "review.dismiss"] as const) {
      assert.isTrue(offeredFor.has(name), name)
    }
  })
})
