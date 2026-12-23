/**
 * Every operation of the pinned service models classifies to its row of
 * `operation-actions.ts`, adds only the rows its entry names beside it, or is
 * `Unclassified` with a reason (5b step 4). Each operation runs on two reads
 * built from the models, as the protocol readers return them: its required
 * members only, and every member with two items per list, which reaches the
 * rows beside the primary and the fan-out to one action per target. A value
 * planted in each secret member reaches no target, fact, finding or refusal.
 */
import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import type { AwsActionName } from "../actions"
import { type AwsServiceModel, inputMembers } from "../model"
import { awsModels } from "../models.gen"
import { operationActions } from "../operation-actions"
import { passedRoles } from "../passed-roles"
import type { AwsStruct } from "../read"
import { s3Routes } from "../read/s3"
import { secretMembers } from "../secret-members"
import { type AwsClassification, classifyAwsRead, valuesAt } from "./index"
import { operationTargets, serviceTargets, targetMembers } from "./targets"
import { fullFill, planted, readOf, requiredFill } from "./test-read"

const id = (model: AwsServiceModel, op: string) => `${model.serviceModel}.${op}`
const call = { url: "https://example.invalid/", region: "us-east-1" }

/**
 * Rows beside the primary that no read built from the models reaches, each
 * covered by a capture instead: the reference path needs a parameter name
 * under `/aws/reference/secretsmanager/` (`captured.test.ts`).
 */
const unreachedRows: ReadonlyArray<string> = ["ssm.GetParameter secret.read", "ssm.GetParameters secret.read"]

/** Target members whose values the classifier rewrites rather than fans out: a filtered read names `*`. */
const rewritten: ReadonlyArray<string> = ["secretsmanager.BatchGetSecretValue SecretIdList"]

/** Each value a target member holds in the full read that no primary action names at that member: a fan-out gap. */
const unspread = (
  model: AwsServiceModel,
  op: string,
  members: AwsStruct,
  out: AwsClassification,
  primary: AwsActionName,
): ReadonlyArray<string> => {
  const named = new Set(out.actions.filter((a) => a.action === primary).flatMap((a) => Object.values(a.targets).map((t) => t?.where)))
  return targetMembers(model.serviceModel, op).flatMap((member) => {
    if (member.arnOnly === true || member.selector === true || rewritten.includes(`${id(model, op)} ${member.path}`)) return []
    return valuesAt(members, member.path)
      .filter(([v, where]) => typeof v === "string" && !named.has(where))
      .map(([, where]) => `${id(model, op)}: no ${primary} names ${member.kind} ${where}`)
  })
}

describe("every operation of the pinned models", () => {
  it("classifies to its row, with only the rows its entry adds beside it, each once", () => {
    const off: Array<string> = []
    for (const model of awsModels) {
      for (const op of model.operations) {
        const decision = operationActions[model.serviceModel][op.name]
        if (decision === undefined) {
          off.push(`${id(model, op.name)}: undecided`)
          continue
        }
        const [primary, , also = []] = decision
        const reached = new Set<AwsActionName>()
        for (const fill of [requiredFill, fullFill()]) {
          for (const bodyTruncated of [false, true]) {
            const built = readOf(model, op, fill, bodyTruncated)
            // Keep DryRun false so the full fill exercises each EC2 operation's primary row.
            const read =
              model.serviceModel === "ec2" && built.members["DryRun"] === true
                ? { ...built, members: { ...built.members, DryRun: false } }
                : built
            const name = `${id(model, op.name)}${fill.full ? " (full)" : ""}${bodyTruncated ? " (cut)" : ""}`
            const out = classifyAwsRead(read, call, { credentialAccount: "123456789012" })
            if (Result.isFailure(out)) {
              off.push(`${name}: ${out.failure.code}`)
              continue
            }
            const [first, ...rest] = out.success.actions
            if (first?.action !== primary) off.push(`${name}: ${first?.action ?? "no action"}, decided ${primary}`)
            for (const a of rest) {
              reached.add(a.action)
              if (a.action !== primary && a.action !== "iam.pass_role" && !also.includes(a.action)) {
                off.push(`${name}: adds ${a.action}, not in its entry`)
              }
            }
            const seen = new Set<string>()
            for (const a of out.success.actions) {
              const key = JSON.stringify(a)
              if (seen.has(key)) off.push(`${name}: lists ${a.action} twice`)
              seen.add(key)
            }
            if (fill.full && !bodyTruncated) off.push(...unspread(model, op.name, read.members, out.success, primary))
          }
        }
        for (const row of also) {
          if (!reached.has(row) && !unreachedRows.includes(`${id(model, op.name)} ${row}`)) {
            off.push(`${id(model, op.name)}: never adds ${row}, which its entry names`)
          }
        }
      }
    }
    assert.deepStrictEqual(off, [])
  })

  it("leaves out of the S3 matcher only the operations off the gate's hosts and the deprecated aliases", () => {
    const s3 = awsModels.find((m) => m.serviceModel === "s3")
    const routed = new Set(s3 === undefined ? [] : s3Routes(s3).map((r) => r.operation.name))
    assert.deepStrictEqual(
      (s3?.operations ?? []).map((o) => o.name).filter((name) => !routed.has(name)),
      [
        "CreateSession",
        "GetBucketLifecycle",
        "GetBucketNotification",
        "ListDirectoryBuckets",
        "PutBucketLifecycle",
        "PutBucketNotification",
        "WriteGetObjectResponse",
      ],
    )
  })
})

/** A secret-member path covers itself and every member under it, as the classifier's walk prunes. */
const covered = (secrets: ReadonlyArray<string>, path: string): boolean =>
  secrets.some((p) => path === p || path.startsWith(`${p}.`) || path.startsWith(`${p}[]`) || path.startsWith(`${p}{`))

describe("the target tables", () => {
  it("name only members the pinned models have", () => {
    const stale: Array<string> = []
    for (const model of awsModels) {
      const paths = (op: string): ReadonlySet<string> => {
        const o = model.operations.find((x) => x.name === op)
        return new Set(o?.input === undefined ? [] : inputMembers(model, o.input.shape).map((x) => x.path))
      }
      for (const member of serviceTargets[model.serviceModel]) {
        if (!model.operations.some((o) => paths(o.name).has(member.path))) stale.push(`${model.serviceModel} ${member.path}`)
      }
      for (const [op, members] of Object.entries(operationTargets[model.serviceModel])) {
        for (const member of members) {
          if (!paths(op).has(member.path)) stale.push(`${id(model, op)} ${member.path}`)
          const owner = member.owner === undefined ? undefined : member.path.replace(/[^.]+$/, member.owner)
          if (owner !== undefined && !paths(op).has(owner)) stale.push(`${id(model, op)} ${owner}`)
        }
      }
    }
    assert.deepStrictEqual(stale, [])
  })

  it("list no target path twice for one operation", () => {
    const twice: Array<string> = []
    for (const model of awsModels) {
      for (const op of model.operations) {
        const paths = targetMembers(model.serviceModel, op.name).map((m) => m.path)
        for (const path of new Set(paths)) if (paths.filter((p) => p === path).length > 1) twice.push(`${id(model, op.name)} ${path}`)
      }
    }
    assert.deepStrictEqual(twice, [])
  })

  it("read no target and no passed role inside a secret member", () => {
    const inside: Array<string> = []
    for (const model of awsModels) {
      for (const op of model.operations) {
        const secrets = secretMembers[model.serviceModel][op.name]?.input ?? []
        const paths = [
          ...targetMembers(model.serviceModel, op.name).map((m) => m.path),
          ...(passedRoles[model.serviceModel][op.name]?.roles ?? []),
        ]
        for (const path of paths) if (covered(secrets, path)) inside.push(`${id(model, op.name)} ${path}`)
      }
    }
    assert.deepStrictEqual(inside, [])
  })
})

describe("every secret member of the pinned models", () => {
  // An account, an ARN, an S3 URI and a grant: what each finding and target reads, were it not pruned.
  const leaf = "PLANTED arn:aws:iam::210987654321:role/r s3://b/k id=\"x\" acs.amazonaws.com/groups/global/AllUsers"

  it("keeps only its byte length, whatever it holds", () => {
    const leaked: Array<string> = []
    for (const model of awsModels) {
      for (const [opName, sides] of Object.entries(secretMembers[model.serviceModel])) {
        const op = model.operations.find((o) => o.name === opName)
        if (op?.input === undefined) continue
        for (const path of sides.input ?? []) {
          const base = readOf(model, op, requiredFill, false)
          const read = { ...base, members: planted(model, op.input.shape, base.members, path, leaf) }
          const out = classifyAwsRead(read, call, { credentialAccount: "123456789012" })
          const name = `${id(model, opName)} ${path}`
          if (JSON.stringify(Result.isSuccess(out) ? out.success : out.failure).includes("PLANTED")) leaked.push(name)
          if (Result.isSuccess(out) && !out.success.secretMembers.some((m) => m.where.replace(/\[\d+\]/g, "[]").replace(/\{[^}]*\}/g, "{}").startsWith(path))) {
            leaked.push(`${name}: no byte length`)
          }
        }
      }
    }
    assert.deepStrictEqual(leaked, [])
  })
})
