import { assert, describe, it } from "@effect/vitest"
import { defaultPolicy } from "@scro/core/github"
import { policyChanges, policyMatches } from "./PolicyView"

describe("C241: the policy page's tabs while searching and editing", () => {
  it("counts each tab's matches", () => {
    const policy = { ...defaultPolicy(["octo"]), mergeLabels: ["ship-it"] }
    const matches = policyMatches(policy, "ship")
    assert.deepStrictEqual(matches, { actions: 0, owners: 0, labels: 1, chatops: 0, caps: 0 })
    assert.strictEqual(policyMatches(policy, "octo").owners, 1)
    assert.isAbove(policyMatches(policy, "merge").chatops, 0)
  })

  it("marks the tabs whose part a draft changes", () => {
    const base = defaultPolicy(["octo"])
    assert.deepStrictEqual([...policyChanges(base, base)], [])
    assert.deepStrictEqual([...policyChanges(base, { ...base, owners: ["octo", "acme"] })], ["owners"])
    assert.deepStrictEqual([...policyChanges(base, { ...base, grantDurations: [30] })], ["caps"])
    assert.deepStrictEqual([...policyChanges({ ...base, grantDurations: [15, 60, 240, 480, 1440] }, base)], [])
    assert.deepStrictEqual([...policyChanges(base, { ...base, gateLabels: [...base.gateLabels, "deploy-*"], rules: [] })].sort(), ["actions", "labels"])
  })
})
