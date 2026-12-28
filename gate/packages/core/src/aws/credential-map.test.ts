/**
 * An agent's proposal of a credential's first account
 * (`decisions/aws-initial-map-proposal.md`): the edit, and the reach the
 * person reads before signing it.
 */
import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import { renderBounds } from "../render-model"
import { awsMappingLines, awsMappingReach, awsReachLines, maxReachLines } from "./credential-map"
import { awsDefaultPolicy, type AwsPolicy, type AwsRule } from "./policy"
import { awsAgentProposalIssue } from "./policy-diff"
import { applyAwsEdits, type AwsPolicyEdit } from "./proposal"

const account = "123456789012"
const other = "210987654321"
const map: AwsPolicyEdit = { _tag: "MapCredential", credential: "aws-second", account }
const mapped: AwsPolicy = { ...awsDefaultPolicy, credentials: [{ credential: "aws-main", account }] }
const withRules = (...rules: ReadonlyArray<AwsRule>): AwsPolicy => ({ ...awsDefaultPolicy, rules: [...awsDefaultPolicy.rules, ...rules] })

const conflict = (policy: AwsPolicy, edits: ReadonlyArray<AwsPolicyEdit>): string =>
  Result.match(applyAwsEdits(policy, edits), { onFailure: (e) => e.message, onSuccess: () => assert.fail("applied") })

describe("MapCredential", () => {
  it("adds the one entry, keeps the others, and is high-impact", () => {
    const next = Result.getOrThrow(applyAwsEdits(mapped, [map]))
    assert.deepStrictEqual(next, { ...mapped, credentials: [{ credential: "aws-main", account }, { credential: "aws-second", account }] })
    const issue = awsAgentProposalIssue(mapped, next)
    assert.strictEqual(issue?._tag === "HighImpact" ? issue.kind : undefined, "credential-map")
    assert.deepStrictEqual(Result.getOrThrow(applyAwsEdits(awsDefaultPolicy, [map])).credentials, [{ credential: "aws-second", account }])
  })

  it("never changes an entry, to another account or the same one", () => {
    for (const to of [account, other]) {
      assert.include(conflict(mapped, [{ _tag: "MapCredential", credential: "aws-main", account: to }]), "already maps aws-main")
    }
  })

  it("stands alone: no other edit, and no second mapping", () => {
    const rule: AwsPolicyEdit = { _tag: "AddRule", rule: { action: "read", account, mode: "ask" } }
    const second: AwsPolicyEdit = { _tag: "MapCredential", credential: "aws-third", account }
    for (const edits of [[map, rule], [rule, map], [map, second]]) assert.include(conflict(mapped, edits), "only edit")
  })
})

const reachOf = (policy: AwsPolicy, agents: ReadonlyArray<string> = ["laptop"], work?: number) => awsMappingReach(policy, account, agents, work)
const actionsTo = (policy: AwsPolicy, after: string, agents?: ReadonlyArray<string>) =>
  Result.getOrThrow(reachOf(policy, agents)).flatMap((r) => (r.after === after ? r.actions : []))

describe("the reach of a mapping", () => {
  it("under the default rules, turns refused asks into asks and denies stay", () => {
    const reach = Result.getOrThrow(reachOf(awsDefaultPolicy))
    assert.isTrue(reach.some((r) => r.before === "refused" && r.after === "ask"))
    assert.include(actionsTo(awsDefaultPolicy, "ask"), "secret.read")
    assert.isFalse(reach.some((r) => r.actions.some((a) => a.startsWith("ssm.run"))))
    assert.isFalse(reach.some((r) => r.after === "refused"))
  })

  it("names what an allow rule on the account gives without asking, for the machines it covers", () => {
    const policy = withRules({ action: "secret.read", account, when: { agent: "laptop" }, mode: "allow" })
    const reach = Result.getOrThrow(reachOf(policy, ["ci", "laptop"]))
    const allowed = reach.filter((r) => r.after === "allow")
    assert.deepStrictEqual(allowed.map((r) => [r.agents, r.before]), [[["laptop"], "refused"]])
    assert.isTrue(allowed.every((r) => r.actions.every((a) => a.startsWith("secret.read"))))
    assert.isTrue(awsReachLines(reach).some((l) => l.startsWith("laptop may do this without asking you: secret.read")))
  })

  it("says when a call that went through must now ask", () => {
    assert.deepStrictEqual(awsReachLines([{ agents: ["laptop"], before: "allow", after: "ask", actions: ["object.read"] }]), [
      "laptop must now ask you first for: object.read",
    ])
  })

  it("counts an allow the S3 owner rule holds at ask until the owner is the credential's account", () => {
    assert.isTrue(actionsTo(withRules({ action: "object.read", account, mode: "allow" }), "allow").some((a) => a.startsWith("object.read")))
  })

  it("groups machines whose reach is the same", () => {
    const reach = Result.getOrThrow(reachOf(awsDefaultPolicy, ["ci", "laptop"]))
    assert.isTrue(reach.every((r) => r.agents.join() === "ci,laptop"))
  })

  it("refuses to lift a deny that holds only while the account is unknown", () => {
    const refused = reachOf(withRules({ action: "secret.read", account: other, mode: "deny" }))
    assert.include(Result.isFailure(refused) ? refused.failure : "", "would lift that deny")
  })

  it("refuses when the comparison runs past its budget", () => {
    const refused = reachOf(awsDefaultPolicy, ["laptop"], 5)
    assert.include(Result.isFailure(refused) ? refused.failure : "", "work budget")
  })

  it("keeps every line within what the vault page shows", () => {
    const lines = awsReachLines(Result.getOrThrow(reachOf(awsDefaultPolicy)))
    assert.isAbove(lines.length, 0)
    assert.isAtMost(lines.length, maxReachLines)
    for (const line of lines) assert.isAtMost(line.length, renderBounds.text)
  })

  it("bounds the no-change line when every action's effective mode stays the same", () => {
    const allDenied: AwsPolicy = { rules: [{ action: "*", mode: "deny" }], grantCaps: [] }
    const empty = Result.getOrThrow(reachOf(allDenied, ["laptop", "ci"]))
    assert.deepStrictEqual(empty, [])
    assert.deepStrictEqual(awsMappingLines(["laptop", "ci"], empty), ["No change of access for ci, laptop."])
    const manyAgents = Array.from({ length: 40 }, (_, i) => `machine-with-long-name-${String(i).padStart(2, "0")}`)
    const refused = reachOf(allDenied, manyAgents)
    assert.include(Result.isFailure(refused) ? refused.failure : "", "more than one page can show")
  })
})
