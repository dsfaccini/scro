// Every grant the vault page can build for a push or a merge passes the gate's check at approval.finish (C214).
import { assert, describe, it } from "@effect/vitest"
import {
  type ActionName,
  actions,
  buildIntent,
  canonicalJson,
  choiceCapOf,
  defaultPolicy,
  evaluate,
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

  it("C-sentence-approval-form: a merge that changes CI files offers any pull request for a time, never from now on", () => {
    const offered = (sensitive: boolean) => approvalOptions(policy, intentOf("pr.merge", { ...merge, sensitive }))
    assert.isAtLeast(offered(false)?.stopAsking?.reaches.length ?? 0, 1)
    assert.isNull(offered(true)?.stopAsking ?? null)
    assert.deepStrictEqual(offered(true)?.forAWhile?.widths.map((w) => w.stillAsks), [["PRs that change CI, build or dependency files", "PRs from forks"]])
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
