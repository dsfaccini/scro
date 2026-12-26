import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import { applyAwsEdits, awsDefaultPolicy, type AwsPolicy } from "./aws"
import { applyWorkspaceEdits, workspaceDefaultPolicy, type WorkspacePolicy } from "./googleworkspace"
import { lowerRuleAndGrantCapPolicy } from "./lower-policy"
import { applyPgEdits, lowerPgDesiredPolicy, pgDefaultPolicy, type PgPolicy, type PgTargetPin } from "./pg"

const awsLower = (base: AwsPolicy, desired: AwsPolicy) =>
  lowerRuleAndGrantCapPolicy(base, desired, [
    {
      name: "credentials",
      base: base.credentials ?? [],
      desired: desired.credentials ?? [],
      message: "AWS credential map changes (credentials) cannot be proposed via desired policy JSON; edit the AWS credential map separately.",
    },
    {
      name: "payloadVisibility",
      base: base.payloadVisibility ?? null,
      desired: desired.payloadVisibility ?? null,
      message: "payloadVisibility changes cannot be represented by policy proposal edits.",
    },
  ])

describe("lowerRuleAndGrantCapPolicy", () => {
  it("lowers AWS rule and grant-cap changes and round-trips through applyAwsEdits", () => {
    const base: AwsPolicy = {
      ...awsDefaultPolicy,
      credentials: [{ credential: "aws-prod", account: "123456789012" }],
      grantCaps: [{ action: "object.read", cap: { minutes: 15, uses: 5 } }],
    }
    const addedRule = { action: "object.read", resource: "arn:aws:s3:::web-assets/*", mode: "allow" } as const
    const desired: AwsPolicy = {
      ...base,
      rules: [...base.rules, addedRule],
      grantCaps: [{ action: "object.read", cap: { minutes: 10, uses: 3 } }],
    }
    const edits = Result.getOrThrow(awsLower(base, desired))
    assert.deepStrictEqual(edits, [
      { _tag: "AddRule", rule: addedRule },
      { _tag: "SetGrantCap", override: { action: "object.read", cap: { minutes: 10, uses: 3 } } },
    ])
    const applied = Result.getOrThrow(applyAwsEdits(base, edits))
    assert.deepStrictEqual(applied, desired)
  })

  it("refuses AWS credential-map and payloadVisibility changes", () => {
    const base: AwsPolicy = {
      ...awsDefaultPolicy,
      credentials: [{ credential: "aws-prod", account: "123456789012" }],
    }
    const changedCreds = awsLower(base, {
      ...base,
      credentials: [{ credential: "aws-prod", account: "210987654321" }],
    })
    assert.isTrue(Result.isFailure(changedCreds))
    if (Result.isFailure(changedCreds)) assert.include(changedCreds.failure, "credential map")

    const droppedCreds = awsLower(base, { ...awsDefaultPolicy })
    assert.isTrue(Result.isFailure(droppedCreds))

    const changedVisibility = awsLower(base, { ...base, payloadVisibility: "redacted" })
    assert.isTrue(Result.isFailure(changedVisibility))
    if (Result.isFailure(changedVisibility)) assert.include(changedVisibility.failure, "payloadVisibility")
  })

  it("refuses Google Workspace internalDomains changes", () => {
    const base: WorkspacePolicy = { ...workspaceDefaultPolicy, internalDomains: ["acme.example"] }
    const changed = lowerRuleAndGrantCapPolicy(base, { ...base, internalDomains: ["acme.example", "other.example"] }, [
      {
        name: "internalDomains",
        base: base.internalDomains,
        desired: ["acme.example", "other.example"],
        message: "internalDomains changes cannot be represented by policy proposal edits.",
      },
    ])
    assert.isTrue(Result.isFailure(changed))
    if (Result.isFailure(changed)) assert.include(changed.failure, "internalDomains")

    const addedRule = { action: "mail.send", when: { recipientDomain: "acme.example" }, mode: "allow" } as const
    const validDesired: WorkspacePolicy = { ...base, rules: [...base.rules, addedRule] }
    const edits = Result.getOrThrow(
      lowerRuleAndGrantCapPolicy(base, validDesired, [
        { name: "internalDomains", base: base.internalDomains, desired: validDesired.internalDomains },
      ]),
    )
    const applied = Result.getOrThrow(applyWorkspaceEdits(base, edits))
    assert.deepStrictEqual(applied.internalDomains, ["acme.example"])
  })

  it("refuses no-op changes, pure rule reorders, duplicate rules, and duplicate grantCaps", () => {
    const noop = awsLower(awsDefaultPolicy, { ...awsDefaultPolicy })
    assert.isTrue(Result.isFailure(noop))

    const ruleA = { action: "object.read", resource: "arn:aws:s3:::a/*", mode: "allow" } as const
    const ruleB = { action: "object.read", resource: "arn:aws:s3:::b/*", mode: "allow" } as const
    const withTwo: AwsPolicy = { ...awsDefaultPolicy, rules: [ruleA, ruleB] }
    const reordered = awsLower(withTwo, { ...awsDefaultPolicy, rules: [ruleB, ruleA] })
    assert.isTrue(Result.isFailure(reordered))

    const dupRule = awsLower(awsDefaultPolicy, { ...awsDefaultPolicy, rules: [...awsDefaultPolicy.rules, ruleA, ruleA] })
    assert.isTrue(Result.isFailure(dupRule))

    const dupCap = awsLower(awsDefaultPolicy, {
      ...awsDefaultPolicy,
      grantCaps: [
        { action: "object.read", cap: { minutes: 10, uses: 1 } },
        { action: "object.read", cap: { minutes: 15, uses: 2 } },
      ],
    })
    assert.isTrue(Result.isFailure(dupCap))

    // Own-key exhaustiveness: an undeclared field on base or desired fails closed rather than dropping edits.
    const undeclared = lowerRuleAndGrantCapPolicy(
      { rules: [], grantCaps: [], extraField: "a" },
      { rules: [], grantCaps: [], extraField: "b" },
    )
    assert.isTrue(Result.isFailure(undeclared))
    if (Result.isFailure(undeclared)) assert.include(undeclared.failure, "extraField")
  })
})

describe("lowerPgDesiredPolicy", () => {
  const sampleTarget: PgTargetPin = {
    targetId: "prod-ro",
    targetRevision: 1,
    environment: "prod",
    endpointHostPortDb: "db.internal:5432/app",
    tlsCaSha256: "a".repeat(64),
    readCredentialId: "pg-read-1",
    readDbUser: "reader",
    execCredentialId: "pg-exec-1",
    execDbUser: "executor",
    contractSha256: "b".repeat(64),
    operations: [
      {
        operationId: "list_users",
        kind: "read",
        opSha256: "c".repeat(64),
        sqlRevision: "1",
        expectedObjectSha256: "d".repeat(64),
        mode: "allow",
      },
    ],
  }

  it("lowers target pin/unpin changes and refuses rules or grantCaps changes", () => {
    const desired: PgPolicy = { ...pgDefaultPolicy, targets: [sampleTarget] }
    const edits = Result.getOrThrow(lowerPgDesiredPolicy(pgDefaultPolicy, desired))
    assert.deepStrictEqual(edits, [{ _tag: "PinTarget", target: sampleTarget }])
    assert.deepStrictEqual(Result.getOrThrow(applyPgEdits(pgDefaultPolicy, edits)), desired)

    const unpinEdits = Result.getOrThrow(lowerPgDesiredPolicy(desired, pgDefaultPolicy))
    assert.deepStrictEqual(unpinEdits, [{ _tag: "UnpinTarget", targetId: "prod-ro" }])

    const badRules = lowerPgDesiredPolicy(pgDefaultPolicy, {
      ...pgDefaultPolicy,
      rules: [{ action: "pg.read", mode: "ask" }],
    })
    assert.isTrue(Result.isFailure(badRules))

    const badCaps = lowerPgDesiredPolicy(pgDefaultPolicy, {
      ...pgDefaultPolicy,
      grantCaps: [{ action: "pg.read", cap: { minutes: 5, uses: 1 } }],
    })
    assert.isTrue(Result.isFailure(badCaps))
  })
})
