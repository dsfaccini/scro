// Every grant the vault page can build for a push or a merge passes the gate's check at approval.finish (C214).
import { assert, describe, it } from "@effect/vitest"
import {
  type ActionName,
  actions,
  buildIntent,
  canonicalJson,
  defaultPolicy,
  evaluate,
  type GrantOffer,
  parseCanonicalJson,
  type Policy,
  type Targets,
} from "@scro/core/github"
import { Result, Schema } from "effect"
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

const cases: ReadonlyArray<{ readonly what: string; readonly action: ActionName; readonly targets: Targets; readonly widths: ReadonlyArray<string> }> = [
  { what: "a push to the default branch", action: "git.push", targets: push("octo/hello", "main"), widths: ["anyCommit", "anyCommitAndSensitive"] },
  {
    what: "a push to release/*",
    action: "git.push",
    targets: push("octo/hello", "release/2.x"),
    widths: ["exact", "exactAndSensitive", "wholeRepo", "wholeRepoAndSensitive"],
  },
  { what: "a push to another branch a rule asks about", action: "git.push", targets: push("octo/hello", "feature/login"), widths: ["exact", "wholeRepo"] },
  { what: "a push to a contributor fork's branch", action: "git.push", targets: push("ada/hello", "fix-typo"), widths: ["exact", "wholeRepo"] },
  { what: "a merge", action: "pr.merge", targets: merge, widths: ["anyPr", "anyPrAndSensitive"] },
  { what: "an auto-merge", action: "pr.auto_merge", targets: merge, widths: ["anyCommit", "anyCommitAndSensitive", "anyPr", "anyPrAndSensitive"] },
  { what: "a rerun of a branch run", action: "workflow.rerun", targets: rerun, widths: ["exact", "anyRef", "wholeRepo"] },
]

describe("the vault page's grant passes checkedGrant", () => {
  for (const c of cases) {
    it(`${c.what}: every choice at every duration`, () => {
      const intent = intentOf(c.action, c.targets)
      const offer: GrantOffer | null = grantOffer(policy, intent)
      if (offer === null) return assert.fail("no grant offer")
      assert.deepStrictEqual(offer.choices.map((choice) => choice.width), c.widths)
      for (const choice of offer.choices) {
        for (const minutes of durations(offer.cap.minutes)) {
          const text = grantText(choice.scope, { minutes, uses: offer.cap.uses })
          const checked = checkedGrant(policy, intent, text)
          if (Result.isFailure(checked)) return assert.fail(`${choice.width} for ${minutes} min: ${checked.failure}`)
          assert.strictEqual(Result.getOrThrow(canonicalJson(checked.success)), text, choice.width)
        }
      }
    })
  }

  it("a rerun's grants keep out a tag's run, and one that leaves it out is refused", () => {
    const intent = intentOf("workflow.rerun", rerun)
    const wide = grantOffer(policy, intent)?.choices.find((choice) => choice.width === "wholeRepo")
    if (wide === undefined) return assert.fail("no whole-repo choice")
    const scope = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(Result.getOrThrow(parseCanonicalJson(wide.scope)))
    assert.deepStrictEqual(scope.targets, { tagRun: false })
    const tagRunLeftOut = Result.getOrThrow(canonicalJson({ ...scope, targets: {}, limit: { minutes: 60, uses: 20 } }))
    assert.strictEqual(Result.getOrUndefined(Result.flip(checkedGrant(policy, intent, tagRunLeftOut))), "The policy in force does not allow this grant.")
  })

  it("warns of a rerun grant's loophole only as far as the chosen grant leaves it open (C278)", () => {
    const { loophole } = actions["workflow.rerun"]
    if (loophole === undefined) return assert.fail("no loophole for workflow.rerun")
    const full = `${loophole.risk} Narrower: ${loophole.narrower}`
    const warning = (under: Policy, intent: ReturnType<typeof intentOf>, offer: GrantOffer) =>
      approvalContext(under, intent, offer).find((line) => line.label === "Loophole warning: a grant of workflow.rerun")?.text
    const pushRun = intentOf("workflow.rerun", rerun)
    const offer = grantOffer(policy, pushRun)
    if (offer === null) return assert.fail("no offer")
    assert.isUndefined(warning(policy, pushRun, offer), "approve once: the vault page offers no grant (C287)")
    assert.strictEqual(warning(policy, pushRun, { ...offer, chosen: { width: "wholeRepo", minutes: 60 } }), full)
    assert.strictEqual(warning(policy, pushRun, { ...offer, chosen: { width: "exact", minutes: 60 } }), loophole.risk)
    const asksPrReruns: Policy = { ...policy, rules: [...policy.rules, { action: "workflow.rerun", repo: "octo/hello", when: { event: "pull_request" }, mode: "ask" }] }
    const prRun = intentOf("workflow.rerun", { ...rerun, event: "pull_request" }, asksPrReruns)
    const prOffer = grantOffer(asksPrReruns, prRun)
    if (prOffer === null) return assert.fail("no offer for a pull_request run")
    assert.isUndefined(warning(asksPrReruns, prRun, { ...prOffer, chosen: { width: "exact", minutes: 60 } }))
    assert.strictEqual(warning(asksPrReruns, prRun, { ...prOffer, chosen: { width: "wholeRepo", minutes: 60 } }), full)
  })

  it("refuses a whole-repo push grant that names a branch, or one that leaves out a fixed exclusion", () => {
    const intent = intentOf("git.push", push("ada/hello", "fix-typo"))
    const wide = grantOffer(policy, intent)?.choices.find((choice) => choice.width === "wholeRepo")
    if (wide === undefined) return assert.fail("no whole-repo choice")
    const scope = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(Result.getOrThrow(parseCanonicalJson(wide.scope)))
    const limit = { minutes: 60, uses: 250 }
    const named = Result.getOrThrow(canonicalJson({ ...scope, targets: { branch: "fix-typo", forced: false }, limit }))
    assert.strictEqual(Result.getOrUndefined(Result.flip(checkedGrant(policy, intent, named))), "The grant is not a grant scope.")
    const forcedLeftOut = Result.getOrThrow(canonicalJson({ ...scope, targets: {}, limit }))
    assert.strictEqual(Result.getOrUndefined(Result.flip(checkedGrant(policy, intent, forcedLeftOut))), "The policy in force does not allow this grant.")
  })
})
