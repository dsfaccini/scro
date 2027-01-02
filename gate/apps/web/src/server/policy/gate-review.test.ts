// The review of another gate's draft than GitHub's, as the policy page reads
// it: the server's answer must decode with the page's own `GateReview`, for
// every gate the page edits.
import { readdirSync, readFileSync } from "node:fs"
import { CloudflarePolicy, cloudflareDefaultPolicy } from "@scro/core/cloudflare"
import { FlyPolicy, flyDefaultPolicy } from "@scro/core/fly"
import { agentPaths, ProposalCreated } from "@scro/core/github"
import { GatePolicyReply } from "@scro/core"
import { HetznerPolicy, hetznerDefaultPolicy, hetznerPolicyChangePresentation } from "@scro/core/hetzner"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Schema } from "effect"
import { TestAgent } from "../../../test/agent"
import { decode, newAuthenticator, setUp, signDraft, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { GateProposalDetail, GateReview, policyInForceOf } from "../../lib/api"
import { createPolicyDraft, getPolicy, reviewPolicy } from "./handlers"
import { getProposal } from "./proposals"

const InForce = policyInForceOf(Schema.Unknown)

const review = (browser: TestBrowser, gate: string, edit: (policy: unknown) => unknown = (p) => p) =>
  Effect.gen(function* () {
    const inForce = yield* browser.get(getPolicy, `/api/policy?gate=${gate}`).pipe(Effect.flatMap(decode(InForce)))
    const reply = yield* browser.post(reviewPolicy, "/api/policy/review", { gate, base: inForce.version, policy: edit(inForce.policy) })
    assert.strictEqual(reply.status, 200, `${gate}: ${JSON.stringify(reply.body)}`)
    return Schema.decodeUnknownResult(GateReview)(reply.body)
  })

const PolicyWithRules = Schema.Struct({ rules: Schema.Array(Schema.Unknown) })

describe("a gate's review as the policy page decodes it", () => {
  it.effect("decodes for every gate but GitHub's, with one of its default asks loosened to allow, so its lines are checked too", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      assert.strictEqual((yield* setUp(browser, newAuthenticator())).status, 200)
      const { gates } = yield* browser.get(getPolicy, "/api/policy").pipe(Effect.flatMap(decode(InForce)))
      for (const gate of gates.filter((g) => g !== "github" && g !== "pg")) {
        const result = yield* review(browser, gate, (policy) => {
          const whole = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(policy)
          const rules = Schema.decodeUnknownSync(Schema.Array(Schema.Record(Schema.String, Schema.Unknown)))(whole["rules"])
          const i = rules.findIndex((r) => r["mode"] === "ask")
          // No rule allows an SSH login, so its loosened draft turns the denied action into an ask.
          if (gate === "ssh") return { ...whole, rules: rules.map((r) => ({ ...r, mode: "ask" })) }
          return { ...whole, rules: rules.map((r, j) => (j === i ? { ...r, mode: "allow" } : r)) }
        })
        assert.isTrue(result._tag === "Success", `${gate}: ${String(result._tag === "Failure" ? result.failure : "")}`)
        if (result._tag === "Success") assert.isAbove(result.success.lines.length, 0, `${gate}: no line`)
      }
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("decodes a Hetzner Cloud draft that allows deleting one server before any version is signed", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      assert.strictEqual((yield* setUp(browser, newAuthenticator())).status, 200)
      const result = yield* review(browser, "hetzner", (policy) => {
        const { rules } = Schema.decodeUnknownSync(PolicyWithRules)(policy)
        return { ...Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(policy), rules: [...rules, { action: "server.delete", server: "scro-ci", mode: "allow" }] }
      })
      assert.isTrue(result._tag === "Success", String(result._tag === "Failure" ? result.failure : ""))
      if (result._tag !== "Success") return
      assert.isTrue(result.success.loosens)
      assert.deepStrictEqual(
        result.success.lines.map((l) => l.text),
        ["server.delete on server scro-ci: ask → allow"],
      )
      assert.deepStrictEqual(
        result.success.lines.flatMap((l) => l.loopholes.map((x) => x.action)),
        ["server.delete"],
      )
      // The loosening carries the warning on its line, so no rule warning repeats it.
      assert.deepStrictEqual(result.success.ruleWarnings, [])
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("shows a Hetzner Cloud rule warning on the page as the signing view shows it: an added allow that widens nothing", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      assert.strictEqual((yield* setUp(browser, newAuthenticator())).status, 200)
      // The deny on the same server wins the tie, so the allow widens nothing but still carries server.delete's warning.
      const next = Schema.decodeUnknownSync(HetznerPolicy)({
        ...hetznerDefaultPolicy,
        rules: [...hetznerDefaultPolicy.rules, { action: "server.delete", server: "scro-ci", mode: "allow" }, { action: "server.delete", server: "scro-ci", mode: "deny" }],
      })
      const reply = yield* browser.post(reviewPolicy, "/api/policy/review", { gate: "hetzner", base: null, policy: next })
      const review = yield* decode(GateReview)(reply)
      assert.isFalse(review.loosens)
      assert.deepStrictEqual(
        review.ruleWarnings.map((w) => w.change),
        ["server.delete (allow server.delete on server scro-ci)"],
      )
      assert.deepStrictEqual(review.ruleWarnings, hetznerPolicyChangePresentation(hetznerDefaultPolicy, next).ruleWarnings)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("a draft made before another version was signed is stale, and after a reload it is reviewed against that version", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      assert.strictEqual((yield* setUp(browser, phone)).status, 200)
      const inForce = yield* browser.get(getPolicy, "/api/policy?gate=hetzner").pipe(Effect.flatMap(decode(InForce)))
      const withRule = (rule: unknown) => {
        const policy = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(inForce.policy)
        return { ...policy, rules: [...Schema.decodeUnknownSync(PolicyWithRules)(inForce.policy).rules, rule] }
      }
      // Someone else signs a version that denies renaming scro-ci while the person edits their draft.
      const other = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "hetzner", base: null, policy: withRule({ action: "server.rename", server: "scro-ci", mode: "deny" }) })
      assert.strictEqual(other.status, 200, JSON.stringify(other.body))
      const signedOther = yield* signDraft(phone, other, true)
      assert.strictEqual(signedOther.status, 200, JSON.stringify(signedOther.body))
      const draft = withRule({ action: "server.delete", server: "scro-ci", mode: "allow" })
      assert.strictEqual((yield* browser.post(reviewPolicy, "/api/policy/review", { gate: "hetzner", base: null, policy: draft })).status, 409)

      // After the reload the base is version 1, and the review shows that the draft undoes its deny.
      const reloaded = yield* browser.get(getPolicy, "/api/policy?gate=hetzner").pipe(Effect.flatMap(decode(InForce)))
      assert.strictEqual(reloaded.version, 1)
      const reply = yield* browser.post(reviewPolicy, "/api/policy/review", { gate: "hetzner", base: reloaded.version, policy: draft })
      const review = yield* decode(GateReview)(reply)
      assert.deepStrictEqual(
        review.lines.map((l) => [l.text, l.loosens]),
        [
          ["server.delete on server scro-ci: ask → allow", true],
          ["server.rename on server scro-ci: deny → ask", true],
          ["server.rename on unresolved servers: deny → ask", true],
        ],
      )
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("decodes a Hetzner Cloud proposal's review", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      assert.strictEqual((yield* setUp(browser, newAuthenticator())).status, 200)
      const rule = { action: "server.rename", server: "scro-ci", mode: "deny" }
      const created = yield* new TestAgent("laptop").post(agentPaths.proposals, { gate: "hetzner", reason: "Never rename scro-ci", edits: [{ _tag: "AddRule", rule }] })
      assert.strictEqual(created.status, 201, JSON.stringify(created.body))
      const { id } = yield* decode(ProposalCreated)(created)
      const detail = yield* browser.get(getProposal, `/api/proposal?id=${id}`)
      const result = Schema.decodeUnknownResult(GateProposalDetail)(detail.body)
      assert.isTrue(result._tag === "Success", String(result._tag === "Failure" ? result.failure : ""))
      if (result._tag !== "Success") return
      assert.deepStrictEqual(
        result.success.review?.lines.map((l) => l.text),
        [
          "server.rename on server scro-ci: ask → deny",
          "server.rename on unresolved servers: ask → deny",
        ],
      )
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("#158: Cloudflare review and agent APIs warn on incomparable deny shadow and clear once resource: * is added", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      assert.strictEqual((yield* setUp(browser, phone)).status, 200)
      const account = "0123456789abcdef0123456789abcdef"
      const denyRule = { action: "read", mode: "deny", account: "*", resource: "*", when: { agent: "A" } }
      const losingAllow = { action: "read", mode: "allow", account, when: { agent: "A" } }
      const winningAllow = { action: "read", mode: "allow", account, resource: "*", when: { agent: "A" } }

      // Sign baseline v1 containing the deny rule with resource: "*".
      const v1Policy = Schema.decodeUnknownSync(CloudflarePolicy)({
        ...cloudflareDefaultPolicy,
        rules: [...cloudflareDefaultPolicy.rules, denyRule],
      })
      const d1 = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "cloudflare", base: null, policy: v1Policy })
      assert.strictEqual(d1.status, 200)
      assert.strictEqual((yield* signDraft(phone, d1, true)).status, 200)

      // Draft v2 adding the losing allow (resource omitted): empty diff + shadowed emptyReason + shadowWarnings.
      const losingDraft = Schema.decodeUnknownSync(CloudflarePolicy)({
        ...v1Policy,
        rules: [...v1Policy.rules, losingAllow],
      })
      const losingReply = yield* browser.post(reviewPolicy, "/api/policy/review", { gate: "cloudflare", base: 1, policy: losingDraft })
      const losingReview = yield* decode(GateReview)(losingReply)
      assert.deepStrictEqual(losingReview.lines, [])
      assert.strictEqual(losingReview.emptyReason, "shadowed")
      assert.lengthOf(losingReview.shadowWarnings ?? [], 1)
      assert.deepStrictEqual(losingReview.shadowWarnings?.[0]?.addFields, [{ field: "resource", value: "*" }])
      assert.include(losingReview.shadowWarnings?.[0]?.message ?? "", "Never takes effect")
      assert.include(losingReview.shadowWarnings?.[0]?.message ?? "", '"resource": "*"')

      // Agent proposal adding the losing allow receives shadowWarnings alongside noEffect.
      const agent = new TestAgent("A")
      const proposed = yield* agent.post(agentPaths.proposals, {
        gate: "cloudflare",
        reason: "Allow reading account",
        edits: [{ _tag: "AddRule", rule: losingAllow }],
      })
      assert.strictEqual(proposed.status, 201, JSON.stringify(proposed.body))
      const created = yield* decode(ProposalCreated)(proposed)
      assert.lengthOf(created.noEffect, 1)
      assert.lengthOf(created.shadowWarnings ?? [], 1)
      assert.deepStrictEqual(created.shadowWarnings?.[0]?.addFields, [{ field: "resource", value: "*" }])

      // Even if signed anyway, GET /v1/agent/policy?gate=cloudflare reports the shadow warning.
      const d2 = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "cloudflare", base: 1, policy: losingDraft })
      assert.strictEqual(d2.status, 200)
      assert.strictEqual((yield* signDraft(phone, d2, false)).status, 200)
      const shown = yield* agent.get(`${agentPaths.policy}?gate=cloudflare`).pipe(Effect.flatMap(decode(GatePolicyReply)))
      assert.lengthOf(shown.shadowWarnings ?? [], 1)
      assert.include(shown.shadowWarnings?.[0]?.message ?? "", '"resource": "*"')

      // Adding resource: "*" to the allow produces a scoped deny -> allow diff and zero shadow warnings.
      const winningDraft = Schema.decodeUnknownSync(CloudflarePolicy)({
        ...v1Policy,
        rules: [...v1Policy.rules, winningAllow],
      })
      const winningReply = yield* browser.post(reviewPolicy, "/api/policy/review", { gate: "cloudflare", base: 2, policy: winningDraft })
      const winningReview = yield* decode(GateReview)(winningReply)
      assert.isTrue(winningReview.loosens)
      assert.isAbove(winningReview.lines.length, 0)
      assert.isUndefined(winningReview.shadowWarnings)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("#159: Fly empty-diff review explains why and first-ever signing (null -> 1) reads back with no-store", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      assert.strictEqual((yield* setUp(browser, phone)).status, 200)

      // Initial read before first-ever signing: version null and Cache-Control: no-store.
      const initialRes = yield* browser.get(getPolicy, "/api/policy?gate=fly")
      assert.strictEqual(initialRes.status, 200)
      assert.strictEqual(initialRes.headers["cache-control"], "no-store")
      const initial = yield* decode(InForce)(initialRes)
      assert.strictEqual(initial.version, null)

      // Reviewing unchanged defaults against version: null -> matches_in_force + beyondDefaults.
      const firstReview = yield* browser
        .post(reviewPolicy, "/api/policy/review", { gate: "fly", base: null, policy: flyDefaultPolicy })
        .pipe(Effect.flatMap(decode(GateReview)))
      assert.deepStrictEqual(firstReview.lines, [])
      assert.strictEqual(firstReview.emptyReason, "matches_in_force")
      assert.isTrue(firstReview.beyondDefaults)

      // First-ever signing (version: null -> 1) with a deny rule, then immediate no-store readback.
      const v1Policy = Schema.decodeUnknownSync(FlyPolicy)({
        ...flyDefaultPolicy,
        rules: [...flyDefaultPolicy.rules, { action: "machine.write", mode: "deny", app: "web-prod", resource: "*" }],
      })
      const d1 = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "fly", base: null, policy: v1Policy })
      assert.strictEqual(d1.status, 200)
      const s1 = yield* signDraft(phone, d1, true)
      assert.strictEqual(s1.status, 200)
      assert.deepStrictEqual(s1.body, { version: 1 })

      const afterRes = yield* browser.get(getPolicy, "/api/policy?gate=fly")
      assert.strictEqual(afterRes.status, 200)
      assert.strictEqual(afterRes.headers["cache-control"], "no-store")
      const after = yield* decode(InForce)(afterRes)
      assert.strictEqual(after.version, 1)

      // 1. Unchanged draft against v1 -> matches_in_force.
      const sameReview = yield* browser
        .post(reviewPolicy, "/api/policy/review", { gate: "fly", base: 1, policy: v1Policy })
        .pipe(Effect.flatMap(decode(GateReview)))
      assert.deepStrictEqual(sameReview.lines, [])
      assert.strictEqual(sameReview.emptyReason, "matches_in_force")

      // 2. Added rule shadowed by existing deny -> shadowed + shadowWarnings / shadowedRules surfaced.
      const shadowedDraft = Schema.decodeUnknownSync(FlyPolicy)({
        ...v1Policy,
        rules: [...v1Policy.rules, { action: "machine.write", mode: "allow", app: "web-prod", when: { agent: "ci" } }],
      })
      const shadowedReview = yield* browser
        .post(reviewPolicy, "/api/policy/review", { gate: "fly", base: 1, policy: shadowedDraft })
        .pipe(Effect.flatMap(decode(GateReview)))
      assert.deepStrictEqual(shadowedReview.lines, [])
      assert.strictEqual(shadowedReview.emptyReason, "shadowed")
      assert.lengthOf(shadowedReview.shadowWarnings ?? [], 1)

      // 3. Added redundant rule (read is already allow) -> redundant.
      const redundantDraft = Schema.decodeUnknownSync(FlyPolicy)({
        ...v1Policy,
        rules: [...v1Policy.rules, { action: "read", mode: "allow", app: "web-prod" }],
      })
      const redundantReview = yield* browser
        .post(reviewPolicy, "/api/policy/review", { gate: "fly", base: 1, policy: redundantDraft })
        .pipe(Effect.flatMap(decode(GateReview)))
      assert.deepStrictEqual(redundantReview.lines, [])
      assert.strictEqual(redundantReview.emptyReason, "redundant")
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it("forbids local sampleValues helpers and underscore unmatched sentinels across core gates", () => {
    const coreSrc = new URL("../../../../../packages/core/src/", import.meta.url)
    const files = readdirSync(coreSrc, { recursive: true, encoding: "utf8" }).filter(
      (file) => file.endsWith(".ts") && !file.endsWith(".test.ts"),
    )
    assert.isAbove(files.length, 0)
    for (const file of files) {
      const text = readFileSync(new URL(file, coreSrc), "utf8")
      assert.notMatch(text, /\bconst\s+sampleValues\b|\bfunction\s+sampleValues\b/, `${file} defines a local sampleValues helper`)
      assert.notInclude(text, "__other_unmatched__", `${file} uses an underscore unmatched sentinel`)
    }
    const hetznerPolicy = readFileSync(new URL("hetzner/policy.ts", coreSrc), "utf8")
    const mcpPolicy = readFileSync(new URL("mcp/policy.ts", coreSrc), "utf8")
    assert.include(hetznerPolicy, "sampleGlobCells")
    assert.include(mcpPolicy, "sampleGlobCells")
  })

  it.effect("flags broad allow paired with when.agent _* ask on Hetzner and MCP review and agent proposals", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      assert.strictEqual((yield* setUp(browser, newAuthenticator())).status, 200)
      const agent = new TestAgent("laptop")

      // Hetzner: review detects loosening; multi-edit agent proposal is refused by high-impact check.
      const hetznerReview = yield* review(browser, "hetzner", (policy) => {
        const whole = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(policy)
        const rules = Schema.decodeUnknownSync(PolicyWithRules)(policy).rules
        return {
          ...whole,
          rules: [
            ...rules,
            { action: "server.delete", when: { agent: "_*" }, mode: "ask" },
            { action: "server.delete", server: "*", mode: "allow" },
          ],
        }
      })
      assert.isTrue(hetznerReview._tag === "Success")
      if (hetznerReview._tag === "Success") {
        assert.isTrue(hetznerReview.success.loosens)
        assert.isFalse(hetznerReview.success.tooLarge)
      }
      const hetznerProposal = yield* agent.post(agentPaths.proposals, {
        gate: "hetzner",
        reason: "Broad delete allow beside underscore-prefixed ask",
        edits: [
          { _tag: "AddRule", rule: { action: "server.delete", when: { agent: "_*" }, mode: "ask" } },
          { _tag: "AddRule", rule: { action: "server.delete", server: "*", mode: "allow" } },
        ],
      })
      assert.strictEqual(hetznerProposal.status, 400)

      // MCP: review detects loosening; multi-edit agent proposal is refused by high-impact check.
      const mcpReview = yield* review(browser, "mcp", (policy) => {
        const whole = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(policy)
        const rules = Schema.decodeUnknownSync(PolicyWithRules)(policy).rules
        return {
          ...whole,
          rules: [
            ...rules,
            { action: "mcp.tool_call", when: { agent: "_*" }, mode: "ask" },
            { action: "mcp.tool_call", credential: "*", mode: "allow" },
          ],
        }
      })
      assert.isTrue(mcpReview._tag === "Success")
      if (mcpReview._tag === "Success") {
        assert.isTrue(mcpReview.success.loosens)
        assert.isFalse(mcpReview.success.tooLarge)
      }
      const mcpProposal = yield* agent.post(agentPaths.proposals, {
        gate: "mcp",
        reason: "Broad tool_call allow beside underscore-prefixed ask",
        edits: [
          { _tag: "AddRule", rule: { action: "mcp.tool_call", when: { agent: "_*" }, mode: "ask" } },
          { _tag: "AddRule", rule: { action: "mcp.tool_call", credential: "*", mode: "allow" } },
        ],
      })
      assert.strictEqual(mcpProposal.status, 400)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )
})
