/**
 * Tests for AWS Bedrock composable multi-axis scopes, strict base-model
 * normalization, Stop-asking honesty, explicit widthCaps, guardrail-only ops,
 * async_invoke S3 owner rule, policy-ends evaluation, and destructive
 * server-side restriction (`#69` Part 2a).
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { Hex } from "effect/encoding"
import { AuthorizeRequest, authorizeRequestBody } from "../authorize-request"
import { sha256 } from "../digest"
import { canonicalJson } from "../intent"
import { awsActionNames, bedrockAsyncInvokeWidthCaps, bedrockInvokeWidthCaps } from "./actions"
import { bedrockBaseModel, bedrockCrisPrefixes, bedrockTargetBaseModel } from "./bedrock"
import { classifyAwsCall } from "./classify"
import {
  type AwsGrant,
  awsGrantContains,
  awsGrantCovers,
  AwsGrantScope,
  awsGrantScopeFor,
  awsGrantScopeOf,
  AwsGrantWidth as AwsGrantWidthSchema,
  type AwsGrantWidth,
  checkedAwsGrant,
  coveringAwsGrants,
  offeredAwsGrantWidths,
} from "./grant"
import { buildAwsIntent, gatherAwsIntent } from "./intent"
import {
  type AwsCallAction,
  type AwsCredentialKey,
  awsCallActions,
  awsCredentialChoice,
  awsDefaultPolicy,
  awsGrantCapFor,
  type AwsPolicy,
  AwsRule,
  callAccount,
  callCredentialKey,
  evaluateAws,
} from "./policy"
import { awsPolicyDiff } from "./policy-diff"
import { awsAskedAction, awsGrantOffer, bedrockGrantSentence } from "./present"
import type { ReadableCall } from "./read"
import { call as testCall } from "./read/test-call"
import { awsLetsThrough, awsPolicyEnds, awsRuleChip, awsRuleReach, awsStopAskingDrafts } from "./stop-asking"

const account = "123456789012"
const otherAccount = "210987654321"
const now = 1_800_000_000_000
const key = { id: "aws-main", stamp: "5a".repeat(16) }

const basePolicy: AwsPolicy = {
  ...awsDefaultPolicy,
  credentials: [{ credential: "aws-main", account }],
  rules: [
    ...awsDefaultPolicy.rules,
    { action: "bedrock.invoke", account, mode: "ask" },
  ],
}

const converseCall = (model: string, region = "us-east-1", op: "Converse" | "ConverseStream" = "Converse"): ReadableCall =>
  testCall("bedrock-runtime", "POST", `https://bedrock-runtime.${region}.amazonaws.com/model/${encodeURIComponent(model)}/${op === "Converse" ? "converse" : "converse-stream"}`, {
    region,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ messages: [{ role: "user", content: [{ text: "hi" }] }] }),
  })

const guardrailCall = (guardrailId: string, region = "us-east-1"): ReadableCall =>
  testCall("bedrock-runtime", "POST", `https://bedrock-runtime.${region}.amazonaws.com/guardrail/${guardrailId}/version/DRAFT/apply`, {
    region,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ source: "INPUT", content: [{ text: { text: "hi" } }] }),
  })

const asyncCall = (model: string, bucket: string, key: string, region = "us-east-1", bucketOwner: string | null = account): ReadableCall =>
  testCall("bedrock-runtime", "POST", `https://bedrock-runtime.${region}.amazonaws.com/async-invoke`, {
    region,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      modelId: model,
      modelInput: { prompt: "hi" },
      outputDataConfig: {
        s3OutputDataConfig: {
          s3Uri: `s3://${bucket}/${key}`,
          ...(bucketOwner === null ? {} : { bucketOwner }),
        },
      },
    }),
  })

const actionOf = (c: ReadableCall, credAccount: string | null = account): AwsCallAction => {
  const res = classifyAwsCall(c, credAccount === null ? {} : { credentialAccount: credAccount })
  if (Result.isFailure(res)) throw new Error(`Unclassified: ${res.failure.code} ${res.failure.message}`)
  const [first] = awsCallActions(res.success, credAccount ?? undefined, credAccount === null ? undefined : key)
  if (first === undefined) throw new Error("expected at least one action")
  return first
}

const intentOf = (c: ReadableCall, policy: AwsPolicy = basePolicy) =>
  Effect.gen(function* () {
    const hash = yield* sha256(authorizeRequestBody(c))
    const auth = Schema.decodeUnknownSync(AuthorizeRequest)({
      ...c,
      request_id: "req_bedrock_1",
      gate: "aws",
      agent_id: "laptop",
      agent_addr: "192.0.2.10",
      credential_ids: ["aws-main"],
      credential_stamps: { "aws-main": "5a".repeat(16) },
      body_sha256: Hex.encode(hash),
    })
    const credAcc = callAccount(policy, auth.credential_ids)
    const classified = Result.getOrThrow(classifyAwsCall(auth, credAcc === undefined ? {} : { credentialAccount: credAcc }))
    const decision = evaluateAws(policy, { agentId: auth.agent_id, actions: awsCallActions(classified, credAcc, callCredentialKey(policy, auth)) })
    const gathered = yield* gatherAwsIntent(auth, decision, policy)
    const choice = awsCredentialChoice(policy, auth.credential_ids, auth.credential_stamps)
    if (choice._tag === "Refused") return assert.fail(choice.message)
    return buildAwsIntent({ call: auth, url: classified.url, decision, gathered, credential: choice.credential, bodyHmac: "0".repeat(64) })
  })

const grantOf = (action: AwsCallAction, width: AwsGrantWidth, limit = { minutes: 15, uses: 5 }, policy: AwsPolicy = basePolicy): AwsGrant => {
  const scope = Result.getOrThrow(awsGrantScopeFor(policy, { agentId: "laptop", action, width, limit }))
  return { id: `g_${width}`, scope, createdAt: now, used: 0 }
}

describe("bedrockBaseModel strict prefix allowlist & ARN inspection (Q2, Catch #1)", () => {
  it("strips each verified AWS CRIS prefix (including ca.) case-sensitively", () => {
    assert.deepStrictEqual(bedrockCrisPrefixes, ["global.", "us.", "eu.", "apac.", "jp.", "au.", "ca.", "us-gov."])
    for (const prefix of bedrockCrisPrefixes) {
      assert.strictEqual(bedrockBaseModel(`${prefix}amazon.ergo-1.0`), "amazon.ergo-1.0", prefix)
      assert.strictEqual(bedrockBaseModel(`${prefix}anthropic.claude-3-5-sonnet-20241022-v2:0`), "anthropic.claude-3-5-sonnet-20241022-v2:0", prefix)
      assert.strictEqual(
        bedrockBaseModel(`arn:aws:bedrock:us-east-1:${account}:inference-profile/${prefix}amazon.ergo-1.0`),
        "amazon.ergo-1.0",
        `arn ${prefix}`,
      )
    }
    assert.strictEqual(bedrockBaseModel("amazon.ergo-1.0"), "amazon.ergo-1.0")
    assert.strictEqual(
      bedrockBaseModel("arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-v2"),
      "anthropic.claude-v2",
    )
  })

  it("rejects uppercase, whitespace, double prefixes, wildcards, and non-CRIS inference-profile ARNs", () => {
    const rejected = [
      "",
      "GLOBAL.amazon.ergo-1.0",
      "US.amazon.ergo-1.0",
      " global.amazon.ergo-1.0",
      "global.amazon.ergo-1.0 ",
      "us.eu.amazon.ergo-1.0",
      "*.amazon.ergo-1.0",
      "amazon.*",
      "global.amazon.*",
      "global.",
      "arn:aws:bedrock:us-east-1:123456789012:inference-profile/my-custom-profile",
      "arn:aws:bedrock:us-east-1:123456789012:inference-profile/GLOBAL.amazon.ergo-1.0",
      "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.amazon.ergo-1.0/extra",
      "arn:aws:bedrock:us-east-1::foundation-model/amazon.ergo-1.0/extra",
      "arn:aws:bedrock:us-east-1::foundation-model/us.amazon.ergo-1.0",
      "arn:aws:bedrock-gov:us-gov-west-1::foundation-model/amazon.ergo-1.0",
      "arn:aws:sagemaker:us-east-1:123456789012:endpoint/my-endpoint",
    ]
    for (const input of rejected) {
      assert.isUndefined(bedrockBaseModel(input), `expected undefined for ${JSON.stringify(input)}`)
    }
  })

  it("inspects target.arn and fails closed on every opaque Bedrock ARN resource type (never falls back to name)", () => {
    const rejectedArnTypes = [
      `arn:aws:bedrock:us-east-1:${account}:application-inference-profile/us.amazon.ergo-1.0`,
      `arn:aws:bedrock:us-east-1:${account}:custom-model/amazon.ergo-1.0`,
      `arn:aws:bedrock:us-east-1:${account}:provisioned-model/us.amazon.ergo-1.0`,
      `arn:aws:bedrock:us-east-1:${account}:imported-model/us.amazon.ergo-1.0`,
      `arn:aws:bedrock:us-east-1:${account}:prompt-router/us.amazon.ergo-1.0`,
    ]
    for (const arn of rejectedArnTypes) {
      assert.isUndefined(bedrockTargetBaseModel({ name: "us.amazon.ergo-1.0", arn }), arn)
    }
  })

  it("omits baseModel widths for opaque application-inference-profile ARNs", () => {
    const action = actionOf(converseCall(`arn:aws:bedrock:us-east-1:${account}:application-inference-profile/abc123`))
    const widths = offeredAwsGrantWidths(basePolicy, action)
    assert.deepStrictEqual(widths, ["exact", "exactAnyOp", "exactAnyRegion", "anyModel", "anyModelAnyRegion"])
  })
})

describe("7 Bedrock widths, signed sentences & target retention (Q1, C1, C3)", () => {
  it.effect("offers exactly 7 widths (<= 8 for iOS v1.0) with honest verbatim sentences per width", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(converseCall("global.amazon.ergo-1.0", "us-east-1"))
      const offer = awsGrantOffer(basePolicy, intent)
      assert.isNotNull(offer)
      const widths = offer?.choices.map((c) => c.width) ?? []
      assert.deepStrictEqual(widths, [
        "exact",
        "exactAnyOp",
        "exactAnyRegion",
        "baseModel",
        "baseModelAnyRegion",
        "anyModel",
        "anyModelAnyRegion",
      ])
      assert.isAtMost(widths.length, 8)
      assert.deepStrictEqual(offer?.cap, { minutes: 480, uses: 50_000 })
      assert.isUndefined(offer?.choices.find((c) => c.width === "exact")?.cap)
      assert.deepStrictEqual(offer?.choices.find((c) => c.width === "anyModel")?.cap, { minutes: 240, uses: 10_000 })
      assert.deepStrictEqual(offer?.choices.find((c) => c.width === "anyModelAnyRegion")?.cap, { minutes: 60, uses: 2000 })

      const action = awsAskedAction(intent)
      if (action === undefined) return assert.fail("expected asked action")
      const expectedSentences: Readonly<Record<string, string>> = {
        exact: `Converse (bedrock.invoke) on global.amazon.ergo-1.0 in us-east-1 of account ${account}`,
        exactAnyOp: `any bedrock.invoke op on global.amazon.ergo-1.0 in us-east-1 of account ${account}`,
        exactAnyRegion: `any bedrock.invoke op on global.amazon.ergo-1.0 in any region of account ${account}`,
        baseModel: `any bedrock.invoke op on amazon.ergo-1.0 (any region prefix) in us-east-1 of account ${account}`,
        baseModelAnyRegion: `any bedrock.invoke op on amazon.ergo-1.0 (any region prefix) in any region of account ${account}`,
        anyModel: `any bedrock.invoke op on any model in us-east-1 of account ${account}`,
        anyModelAnyRegion: `any bedrock.invoke op on any model in any region of account ${account}`,
      }
      for (const choice of offer?.choices ?? []) {
        const width = Schema.decodeUnknownSync(AwsGrantWidthSchema)(choice.width)
        const scope = awsGrantScopeOf({ agentId: "laptop", action, width, limit: { minutes: 15, uses: 5 } })
        if (scope === undefined) return assert.fail(`missing scope for ${choice.width}`)
        assert.strictEqual(bedrockGrantSentence(intent, scope), expectedSentences[choice.width], choice.width)
        assert.strictEqual(choice.label, expectedSentences[choice.width], choice.width)
        if (choice.width !== "exact") assert.include(choice.label, "any bedrock.invoke op", choice.width)
      }
    }),
  )

  it("enforces target-retention invariant on targets.model and rejects forged scopes", () => {
    const action = actionOf(converseCall("global.amazon.ergo-1.0", "us-east-1"))
    const exact = grantOf(action, "exact").scope
    assert.strictEqual(exact.targets.model?.name, "global.amazon.ergo-1.0")
    assert.strictEqual(exact.targets.model?.region, "us-east-1")

    const exactAnyRegion = grantOf(action, "exactAnyRegion").scope
    assert.strictEqual(exactAnyRegion.targets.model?.name, "global.amazon.ergo-1.0")
    assert.isUndefined(exactAnyRegion.targets.model?.region)
    assert.isUndefined(exactAnyRegion.targets.model?.arn)

    const baseModel = grantOf(action, "baseModel").scope
    assert.strictEqual(baseModel.baseModel, "amazon.ergo-1.0")
    assert.isUndefined(baseModel.targets.model?.name)
    assert.isUndefined(baseModel.targets.model?.arn)
    assert.strictEqual(baseModel.targets.model?.region, "us-east-1")

    const baseModelAnyRegion = grantOf(action, "baseModelAnyRegion").scope
    assert.strictEqual(baseModelAnyRegion.baseModel, "amazon.ergo-1.0")
    assert.isUndefined(baseModelAnyRegion.targets.model)

    const anyModel = grantOf(action, "anyModel").scope
    assert.isUndefined(anyModel.targets.model?.name)
    assert.strictEqual(anyModel.targets.model?.region, "us-east-1")

    const anyModelAnyRegion = grantOf(action, "anyModelAnyRegion").scope
    assert.isUndefined(anyModelAnyRegion.targets.model)

    // Forged scope retaining model.name under baseModel must fail schema decode.
    assert.throws(() =>
      Schema.decodeUnknownSync(AwsGrantScope)({
        ...baseModel,
        targets: { model: { name: "global.amazon.ergo-1.0", region: "us-east-1" } },
      }),
    )
    // Forged scope omitting baseModel under baseModel width must fail.
    assert.throws(() => Schema.decodeUnknownSync(AwsGrantScope)({ ...baseModel, baseModel: undefined }))
    // Forged scope keeping model object under anyModelAnyRegion must fail.
    assert.throws(() =>
      Schema.decodeUnknownSync(AwsGrantScope)({ ...anyModelAnyRegion, targets: { model: { region: "us-east-1" } } }),
    )
  })

  it("pins explicit widthCaps for all 7 bedrock.invoke and all 7 bedrock.async_invoke widths (<= base grantCap)", () => {
    assert.deepStrictEqual(bedrockInvokeWidthCaps, {
      exact: { minutes: 480, uses: 50_000 },
      exactAnyOp: { minutes: 480, uses: 50_000 },
      baseModel: { minutes: 480, uses: 50_000 },
      exactAnyRegion: { minutes: 240, uses: 10_000 },
      baseModelAnyRegion: { minutes: 240, uses: 10_000 },
      anyModel: { minutes: 240, uses: 10_000 },
      anyModelAnyRegion: { minutes: 60, uses: 2_000 },
    })
    assert.deepStrictEqual(bedrockAsyncInvokeWidthCaps, {
      exact: { minutes: 60, uses: 20 },
      keyPrefix: { minutes: 60, uses: 20 },
      baseModel: { minutes: 60, uses: 20 },
      exactAnyRegion: { minutes: 15, uses: 10 },
      baseModelAnyRegion: { minutes: 15, uses: 10 },
      anyModel: { minutes: 15, uses: 10 },
      anyModelAnyRegion: { minutes: 15, uses: 10 },
    })

    const invoke = actionOf(converseCall("global.amazon.ergo-1.0", "us-east-1"))
    for (const [rawWidth, cap] of Object.entries(bedrockInvokeWidthCaps)) {
      const width = Schema.decodeUnknownSync(AwsGrantWidthSchema)(rawWidth)
      assert.deepStrictEqual(awsGrantCapFor(basePolicy, "bedrock.invoke", width), cap, width)
      assert.isTrue(Result.isSuccess(awsGrantScopeFor(basePolicy, { agentId: "laptop", action: invoke, width, limit: cap })), width)
      assert.isTrue(
        Result.isFailure(awsGrantScopeFor(basePolicy, { agentId: "laptop", action: invoke, width, limit: { minutes: cap.minutes + 1, uses: cap.uses } })),
        `${width} minutes + 1`,
      )
      assert.isTrue(
        Result.isFailure(awsGrantScopeFor(basePolicy, { agentId: "laptop", action: invoke, width, limit: { minutes: cap.minutes, uses: cap.uses + 1 } })),
        `${width} uses + 1`,
      )
    }

    // Tightening override clamps exact & narrower widths without loosening anyModelAnyRegion.
    const tighter: AwsPolicy = { ...basePolicy, grantCaps: [{ action: "bedrock.invoke", cap: { minutes: 240, uses: 5_000 } }] }
    assert.deepStrictEqual(awsGrantCapFor(tighter, "bedrock.invoke", "exact"), { minutes: 240, uses: 5_000 })
    assert.deepStrictEqual(awsGrantCapFor(tighter, "bedrock.invoke", "anyModel"), { minutes: 240, uses: 5_000 })
    assert.deepStrictEqual(awsGrantCapFor(tighter, "bedrock.invoke", "anyModelAnyRegion"), { minutes: 60, uses: 2_000 })

    // Raising base cap override never silently raises a widened width's built-in cap.
    const raised: AwsPolicy = { ...basePolicy, grantCaps: [{ action: "bedrock.invoke", cap: { minutes: 1440, uses: 100_000 } }] }
    assert.deepStrictEqual(awsGrantCapFor(raised, "bedrock.invoke", "anyModelAnyRegion"), { minutes: 60, uses: 2_000 })
    assert.deepStrictEqual(awsGrantCapFor(raised, "bedrock.invoke", "anyModel"), { minutes: 240, uses: 10_000 })
    assert.deepStrictEqual(awsGrantCapFor(raised, "bedrock.invoke", "exact"), { minutes: 480, uses: 50_000 })
  })

  it("evaluates covering, containment, and fail-closed absent matchers (C1, C2)", () => {
    const action = actionOf(converseCall("global.amazon.ergo-1.0", "us-east-1", "Converse"))
    const baseGrant = grantOf(action, "baseModelAnyRegion")
    assert.isTrue(awsGrantCovers(basePolicy, baseGrant, { agentId: "laptop", action: actionOf(converseCall("us.amazon.ergo-1.0", "eu-west-1", "ConverseStream")), now }))
    assert.isTrue(awsGrantCovers(basePolicy, baseGrant, { agentId: "laptop", action: actionOf(converseCall("ca.amazon.ergo-1.0", "ca-central-1", "Converse")), now }))
    assert.isFalse(awsGrantCovers(basePolicy, baseGrant, { agentId: "laptop", action: actionOf(converseCall("us.anthropic.claude-v2", "us-east-1", "Converse")), now }))
    // Agent & account pinning (C2).
    assert.isFalse(awsGrantCovers(basePolicy, baseGrant, { agentId: "desktop", action: actionOf(converseCall("us.amazon.ergo-1.0", "us-east-1")), now }))
    assert.isFalse(awsGrantCovers(basePolicy, baseGrant, { agentId: "laptop", action: actionOf(converseCall("us.amazon.ergo-1.0", "us-east-1"), otherAccount), now }))
    // Opaque profile never covered by baseModel.
    assert.isFalse(awsGrantCovers(basePolicy, baseGrant, { agentId: "laptop", action: actionOf(converseCall(`arn:aws:bedrock:us-east-1:${account}:application-inference-profile/abc123`)), now }))

    // Legacy exact scope without matchers defaults fail-closed to exact.
    const exact = grantOf(action, "exact")
    assert.isUndefined(exact.scope.modelMatch)
    assert.isUndefined(exact.scope.regionMatch)
    assert.isUndefined(exact.scope.operationMatch)
    assert.isFalse(awsGrantCovers(basePolicy, exact, { agentId: "laptop", action: actionOf(converseCall("global.amazon.ergo-1.0", "us-east-1", "ConverseStream")), now }))
    assert.isFalse(awsGrantCovers(basePolicy, exact, { agentId: "laptop", action: actionOf(converseCall("global.amazon.ergo-1.0", "us-west-2", "Converse")), now }))

    assert.isTrue(awsGrantContains(grantOf(action, "anyModelAnyRegion").scope, baseGrant.scope))
    assert.isTrue(awsGrantContains(baseGrant.scope, exact.scope))
    assert.isFalse(awsGrantContains(baseGrant.scope, grantOf(action, "anyModel").scope))
  })

  it("checkedAwsGrant accepts exact canonical text and refuses tampered widths or matchers", () => {
    const action = actionOf(converseCall("global.amazon.ergo-1.0", "us-east-1"))
    const scope = grantOf(action, "baseModel").scope
    const text = Result.getOrThrow(canonicalJson(scope))
    assert.isTrue(Result.isSuccess(checkedAwsGrant(basePolicy, { agentId: "laptop", action }, scope, text)))
    const { baseModel: _dropped, ...withoutBaseModel } = scope
    const widened = { ...withoutBaseModel, width: "anyModel" as const, modelMatch: "any" as const, targets: { model: { region: "us-east-1" } } }
    assert.isFalse(Result.isSuccess(checkedAwsGrant(basePolicy, { agentId: "laptop", action }, widened, text)))
  })
})

describe("guardrail-only bedrock.invoke ops (Catch #2)", () => {
  it("omits model widths and never matches guardrail-only calls with baseModel/anyModel grants", () => {
    const gAction = actionOf(guardrailCall("g-123", "us-east-1"))
    assert.isUndefined(gAction.targets.model)
    assert.strictEqual(gAction.targets.guardrail?.name, "g-123")
    assert.deepStrictEqual(offeredAwsGrantWidths(basePolicy, gAction), ["exact", "exactAnyOp", "exactAnyRegion"])

    const mAction = actionOf(converseCall("global.amazon.ergo-1.0", "us-east-1"))
    for (const width of ["baseModel", "baseModelAnyRegion", "anyModel", "anyModelAnyRegion"] as const) {
      const grant = grantOf(mAction, width)
      assert.isFalse(awsGrantCovers(basePolicy, grant, { agentId: "laptop", action: gAction, now }), width)
      assert.isTrue(Result.isFailure(awsGrantScopeFor(basePolicy, { agentId: "laptop", action: gAction, width, limit: { minutes: 10, uses: 1 } })), width)
    }

    const gGrant = grantOf(gAction, "exactAnyRegion")
    assert.isTrue(awsGrantCovers(basePolicy, gGrant, { agentId: "laptop", action: actionOf(guardrailCall("g-123", "eu-west-1")), now }))
    assert.isFalse(awsGrantCovers(basePolicy, gGrant, { agentId: "laptop", action: actionOf(guardrailCall("g-999", "eu-west-1")), now }))
    assert.isFalse(awsGrantCovers(basePolicy, gGrant, { agentId: "laptop", action: mAction, now }))
  })
})

describe("bedrock.async_invoke S3 owner rule & <= 8 choices (Catch #3)", () => {
  it("offers <= 7 widths with S3 owner rule enforced on every widened choice", () => {
    const owned = actionOf(asyncCall("global.amazon.nova-reel-v1:0", "out-bucket", "runs/1/out.mp4", "us-east-1", account))
    const widths = offeredAwsGrantWidths(basePolicy, owned)
    assert.deepStrictEqual(widths, [
      "exact",
      "keyPrefix",
      "exactAnyRegion",
      "baseModel",
      "baseModelAnyRegion",
      "anyModel",
      "anyModelAnyRegion",
    ])
    assert.isAtMost(widths.length, 8)

    // Missing or differing bucket owner fails closed on EVERY width.
    const unowned = actionOf(asyncCall("global.amazon.nova-reel-v1:0", "out-bucket", "runs/1/out.mp4", "us-east-1", null))
    const wrongOwner = actionOf(asyncCall("global.amazon.nova-reel-v1:0", "out-bucket", "runs/1/out.mp4", "us-east-1", otherAccount))
    assert.deepStrictEqual(offeredAwsGrantWidths(basePolicy, unowned), [])
    assert.deepStrictEqual(offeredAwsGrantWidths(basePolicy, wrongOwner), [])

    const anyGrant = grantOf(owned, "anyModelAnyRegion")
    assert.isTrue(awsGrantCovers(basePolicy, anyGrant, { agentId: "laptop", action: actionOf(asyncCall("eu.anthropic.claude-v2", "out-bucket", "runs/1/out.mp4", "eu-west-1", account)), now }))
    assert.isFalse(awsGrantCovers(basePolicy, anyGrant, { agentId: "laptop", action: unowned, now }))
    assert.isFalse(awsGrantCovers(basePolicy, anyGrant, { agentId: "laptop", action: wrongOwner, now }))
    assert.isFalse(awsGrantCovers(basePolicy, anyGrant, { agentId: "laptop", action: actionOf(asyncCall("eu.anthropic.claude-v2", "other-bucket", "runs/1/out.mp4", "eu-west-1", account)), now }))
  })
})

describe("Stop-asking honesty across all 12 (model x region x machine) combinations & policy-ends (C4)", () => {
  it.effect("drafts all 12 honest Stop-asking rules with zero 'whole account' mislabel", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(converseCall("global.amazon.ergo-1.0", "us-east-1"))
      const thisMachine = awsStopAskingDrafts(basePolicy, intent, "thisMachine")
      const everyMachine = awsStopAskingDrafts(basePolicy, intent, "everyMachine")
      assert.deepStrictEqual(thisMachine.map((d) => d.reach), [
        "exact",
        "exactAnyRegion",
        "baseModel",
        "baseModelAnyRegion",
        "anyModel",
        "anyModelAnyRegion",
      ])
      assert.deepStrictEqual(everyMachine.map((d) => d.reach), [
        "exact",
        "exactAnyRegion",
        "baseModel",
        "baseModelAnyRegion",
        "anyModel",
        "anyModelAnyRegion",
      ])
      for (const draft of [...thisMachine, ...everyMachine]) {
        assert.strictEqual(draft.rule.account, account)
        assert.isTrue(awsLetsThrough(draft.policy, intent, [], now))
        const chip = awsRuleChip(draft.rule)
        const reach = awsRuleReach(draft.rule)
        assert.notInclude(chip.toLowerCase(), "whole account")
        assert.notInclude(reach.toLowerCase(), "whole account")
      }
      const bmAny = everyMachine.find((d) => d.reach === "baseModelAnyRegion")
      assert.strictEqual(bmAny?.rule.when?.baseModel, "amazon.ergo-1.0")
      assert.isUndefined(bmAny?.rule.region)
      assert.strictEqual(awsRuleReach(bmAny?.rule ?? { action: "bedrock.invoke", mode: "allow" }), `do bedrock.invoke on amazon.ergo-1.0 (any region prefix) in any region of account ${account}`)
    }),
  )

  it.effect("policy-ends immediately terminates broader active grants when one model or region is tightened (C4)", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(converseCall("global.amazon.ergo-1.0", "us-east-1"))
      const action = awsAskedAction(intent)
      if (action === undefined) return assert.fail("expected asked action")
      const broadGrant = grantOf(action, "anyModelAnyRegion")
      const decision = evaluateAws(basePolicy, { agentId: "laptop", actions: [action] })
      assert.isDefined(coveringAwsGrants(basePolicy, decision, [broadGrant], { agentId: "laptop", now }))
      assert.isNull(awsPolicyEnds(basePolicy, intent, broadGrant, now))

      // Tighten policy to deny this specific model in us-east-1 -> ends broad grant!
      const denyModel: AwsPolicy = {
        ...basePolicy,
        rules: [...basePolicy.rules, { action: "bedrock.invoke", account, region: "us-east-1", when: { model: "global.amazon.ergo-1.0" }, mode: "deny" }],
      }
      assert.strictEqual(awsPolicyEnds(denyModel, intent, broadGrant, now), "forbidden")

      // Tighten policy to deny just us-east-1 -> ends exactAnyRegion / baseModelAnyRegion grants too!
      const denyRegion: AwsPolicy = {
        ...basePolicy,
        rules: [...basePolicy.rules, { action: "bedrock.invoke", account, region: "us-east-1", mode: "deny" }],
      }
      assert.strictEqual(awsPolicyEnds(denyRegion, intent, grantOf(action, "baseModelAnyRegion"), now), "forbidden")
      assert.strictEqual(awsPolicyEnds(denyRegion, intent, grantOf(action, "exactAnyRegion"), now), "forbidden")
    }),
  )
})

describe("server-side destructive restriction (C5)", () => {
  it("emits no composable widening widths for destructive actions", () => {
    const destructive = awsActionNames.filter(
      (name) =>
        name === "object.delete" ||
        name === "secret.write" ||
        name.startsWith("iam.") ||
        name === "bedrock.spend_commit" ||
        name === "bedrock.logging_write" ||
        name === "bedrock.guardrail_write",
    )
    const widenedWidths: ReadonlyArray<AwsGrantWidth> = [
      "exactAnyOp",
      "exactAnyRegion",
      "baseModel",
      "baseModelAnyRegion",
      "anyModel",
      "anyModelAnyRegion",
    ]
    for (const actionName of destructive) {
      const synthetic: AwsCallAction = {
        action: actionName,
        targets: { model: { name: "global.amazon.ergo-1.0", account: { _tag: "Credential" }, region: "us-east-1", where: "modelId" } },
        facts: {},
        unresolved: [],
        call: { serviceModel: "bedrock-runtime", operation: "Converse", region: "us-east-1", credentialAccount: account },
      }
      const widths = offeredAwsGrantWidths(basePolicy, synthetic)
      for (const w of widenedWidths) {
        assert.notInclude(widths, w, `${actionName} must not offer ${w}`)
        assert.isTrue(Result.isFailure(awsGrantScopeFor(basePolicy, { agentId: "laptop", action: synthetic, width: w, limit: { minutes: 1, uses: 1 } })), `${actionName} ${w}`)
      }
    }
  })
})

describe("when.baseModel schema & policy-diff", () => {
  it("rejects wildcards, CRIS prefixes, ARNs, and uppercase in when.baseModel", () => {
    assert.doesNotThrow(() =>
      Schema.decodeUnknownSync(AwsRule)({ action: "bedrock.invoke", account, when: { baseModel: "amazon.ergo-1.0" }, mode: "allow" }),
    )
    for (const bad of ["amazon.*", "*.ergo-1.0", "global.amazon.ergo-1.0", "GLOBAL.amazon.ergo-1.0", `arn:aws:bedrock:us-east-1::foundation-model/amazon.ergo-1.0`]) {
      assert.throws(() =>
        Schema.decodeUnknownSync(AwsRule)({ action: "bedrock.invoke", account, when: { baseModel: bad }, mode: "allow" }),
      )
    }
  })

  it("reports loosening when adding allow with when.baseModel over an ask policy", () => {
    const after: AwsPolicy = {
      ...basePolicy,
      rules: [...basePolicy.rules, { action: "bedrock.invoke", account, when: { baseModel: "amazon.ergo-1.0" }, mode: "allow" }],
    }
    const diff = awsPolicyDiff(basePolicy, after)
    assert.isTrue(diff.modes.some((m) => m.action === "bedrock.invoke" && m.loosens && m.where.baseModel === "amazon.ergo-1.0"))
  })
})

describe("the key pair a Bedrock grant keeps", () => {
  const model = "us.anthropic.claude-sonnet-4-20250514-v1:0"

  it("no width covers the same call on another key pair of the account, or after a rotation", () => {
    const action = actionOf(converseCall(model))
    const widths = offeredAwsGrantWidths(basePolicy, action)
    assert.include(widths, "anyModelAnyRegion")
    for (const width of widths) {
      const grant = grantOf(action, width)
      const covers = (credentialKey: AwsCredentialKey) =>
        awsGrantCovers(basePolicy, grant, { agentId: "laptop", action: { ...action, call: { ...action.call, credentialKey } }, now })
      assert.isTrue(covers(key), width)
      assert.isFalse(covers({ id: "aws-second", stamp: "6b".repeat(16) }), width)
      assert.isFalse(covers({ id: key.id, stamp: "6b".repeat(16) }), width)
    }
  })
})
