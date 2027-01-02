import { assert, describe, it } from "@effect/vitest"
import { cloudflareActionNames, cloudflareActions, CloudflarePolicy } from "@scro/core/cloudflare"
import { llmActionNames, llmActions, LlmPolicy } from "@scro/core/llm"
import { Schema } from "effect"
import {
  buildRuleObject,
  ceilingForAction,
  clampCustomCap,
  formatGrantCapShort,
  makeRuleBuilderSchema,
  observedValuesForField,
  parseCapDigits,
  parsePolicyPromoteSearch,
  presetsForCeiling,
  readRuleValues,
  ruleTargetEntries,
  suggestBundleName,
  unrepresentablePromoteBounds,
  upsertGrantCapOverride,
  valuesFromGrantTargets,
} from "./rule-builder-schema"

const cfSchema = makeRuleBuilderSchema({
  gate: "cloudflare",
  name: "Cloudflare",
  actionNames: cloudflareActionNames,
  meta: (a) => cloudflareActions[a],
  fields: [
    { key: "account", label: "Account", placeholder: "any account", dimensions: ["account"] },
    { key: "zone", label: "Zone", placeholder: "any zone", dimensions: ["zone"] },
    { key: "resource", label: "Worker / Resource", placeholder: "worker/*", dimensions: ["worker", "resource"] },
    { key: "when.agent", label: "Machine", placeholder: "any machine" },
  ],
})

const llmSchema = makeRuleBuilderSchema({
  gate: "llm",
  name: "Direct LLM",
  actionNames: llmActionNames,
  meta: (a) => llmActions[a],
  fields: [
    { key: "provider", label: "Provider", placeholder: "openai", choices: ["openai", "anthropic", "gemini", "openrouter"] },
    { key: "model", label: "Model", placeholder: "gpt-*", dimensions: ["model"] },
  ],
})

describe("rule-builder-schema", () => {
  it("excludes locked actions from real gate schemas", () => {
    for (const action of cfSchema.actions) {
      assert.isFalse(action.locked, `${action.id} must not be locked`)
    }
    assert.isTrue(cfSchema.actions.some((a) => a.id === "worker.deploy"))
    assert.isTrue(llmSchema.actions.some((a) => a.id === "llm.invoke"))
  })

  it("parses numeric cap digits without type=number inputs and clamps strictly to safety caps", () => {
    assert.strictEqual(parseCapDigits(""), null)
    assert.strictEqual(parseCapDigits("abc0"), null)
    assert.strictEqual(parseCapDigits("45m"), 45)
    assert.strictEqual(parseCapDigits("12"), 12)

    const ceiling = { minutes: 120, uses: 20 }
    const ok = clampCustomCap(45, 10, ceiling, "worker.deploy")
    assert.isFalse(ok.clamped)
    assert.deepStrictEqual(ok.cap, { minutes: 45, uses: 10 })
    assert.include(ok.hint, "Safety cap for worker.deploy: max 2h · 20 uses")

    const clamped = clampCustomCap(999, 500, ceiling, "worker.deploy")
    assert.isTrue(clamped.clamped)
    assert.deepStrictEqual(clamped.cap, { minutes: 120, uses: 20 })
    assert.include(clamped.hint, "Clamped to worker.deploy safety cap")
    assert.strictEqual(formatGrantCapShort({ minutes: 60, uses: 1 }), "1h · 1 use")
    assert.strictEqual(formatGrantCapShort({ minutes: 90, uses: 5 }), "1h 30m · 5 uses")
  })

  it("filters grant cap presets to the action's real ceiling and upserts overrides cleanly", () => {
    assert.strictEqual(presetsForCeiling("none").length, 1)
    assert.strictEqual(presetsForCeiling("none")[0]?.id, "once")

    const tightPresets = presetsForCeiling({ minutes: 30, uses: 10 })
    assert.deepStrictEqual(
      tightPresets.map((p) => p.id),
      ["once", "15m-5"],
    )

    const ceiling = { minutes: 240, uses: 50 }
    const added = upsertGrantCapOverride([], "worker.deploy", ceiling, { minutes: 60, uses: 10 })
    assert.deepStrictEqual(added, [{ action: "worker.deploy", cap: { minutes: 60, uses: 10 } }])
    // Setting back to the exact ceiling removes the redundant override.
    const cleared = upsertGrantCapOverride(added, "worker.deploy", ceiling, ceiling)
    assert.deepStrictEqual(cleared, [])
    // Passing null explicitly clears an existing override back to Default.
    const clearedNull = upsertGrantCapOverride(added, "worker.deploy", ceiling, null)
    assert.deepStrictEqual(clearedNull, [])

    assert.isDefined(ceilingForAction(cfSchema, "worker.deploy"))
  })

  it("round-trips target fields into real Effect-decoded gate rules", () => {
    const built = buildRuleObject({
      baseRule: undefined,
      fields: cfSchema.fields,
      action: "worker.deploy",
      mode: "ask",
      values: { account: "acc-123", resource: "worker/staging", "when.agent": "laptop" },
    })
    const decoded = Schema.decodeUnknownSync(CloudflarePolicy)({ rules: [built], grantCaps: [] })
    const rule = decoded.rules[0]
    assert.isDefined(rule)
    if (rule === undefined) return
    assert.deepStrictEqual(readRuleValues(rule, cfSchema.fields), {
      account: "acc-123",
      resource: "worker/staging",
      "when.agent": "laptop",
    })
    assert.deepStrictEqual(
      ruleTargetEntries(rule, cfSchema.fields).map((e) => e.value),
      ["acc-123", "worker/staging", "laptop"],
    )

    const llmBuilt = buildRuleObject({
      baseRule: undefined,
      fields: llmSchema.fields,
      action: "llm.invoke",
      mode: "allow",
      values: { provider: "anthropic", model: "claude-*" },
    })
    const llmDecoded = Schema.decodeUnknownSync(LlmPolicy)({ rules: [llmBuilt], grantCaps: [] })
    assert.strictEqual(llmDecoded.rules[0]?.provider, "anthropic")
  })

  it("collects observed chips, parses promote prefill, and suggests valid BundleName values", () => {
    const chips = observedValuesForField(
      [
        { dimension: "worker", partition: "acc", value: "worker/a" },
        { dimension: "resource", partition: "acc", value: "kv/b" },
        { dimension: "zone", partition: "acc", value: "example.com" },
      ],
      { key: "resource", label: "Resource", placeholder: "", dimensions: ["worker", "resource"] },
    )
    assert.deepStrictEqual(chips, ["worker/a", "kv/b"])

    const prefill = parsePolicyPromoteSearch({
      gate: "cloudflare",
      promote: "1",
      action: "worker.deploy",
      targets: JSON.stringify({ account: "cf-staging", resource: "worker/sift" }),
    })
    assert.deepStrictEqual(prefill, {
      gate: "cloudflare",
      action: "worker.deploy",
      targets: { account: "cf-staging", resource: "worker/sift" },
    })
    assert.deepStrictEqual(valuesFromGrantTargets(cfSchema.fields, prefill?.targets), {
      account: "cf-staging",
      resource: "worker/sift",
    })
    assert.isNull(parsePolicyPromoteSearch({ gate: "cloudflare", action: "worker.deploy" }))

    const nameSingle = suggestBundleName([{ gate: "cloudflare", action: "worker.deploy" }])
    const nameMulti = suggestBundleName([
      { gate: "cloudflare", action: "worker.deploy" },
      { gate: "cloudflare", action: "kv.write" },
    ])
    assert.match(nameSingle, /^[a-z0-9][a-z0-9_-]{0,47}$/)
    assert.match(nameMulti, /^[a-z0-9][a-z0-9_-]{0,47}$/)
    assert.strictEqual(nameMulti, "cloudflare-bundle-2")

    // valuesFromGrantTargets ignores inherited prototype properties (Object.hasOwn).
    const protoTargets: Record<string, string> = {}
    Object.setPrototypeOf(protoTargets, { account: "evil-inherited" })
    assert.deepStrictEqual(valuesFromGrantTargets(cfSchema.fields, protoTargets), {})

    // unrepresentablePromoteBounds flags bounds missing from the rule builder schema.
    assert.deepStrictEqual(
      unrepresentablePromoteBounds(cfSchema.fields, {
        account: "cf-staging",
        secretBindings: "false",
        resources: "worker/a, worker/b",
        groupId: "sess-1",
      }),
      ["groupId", "resources", "secretBindings"],
    )
  })
})
