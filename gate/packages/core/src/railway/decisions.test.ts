/**
 * Where every Railway mutation, selection and patch member lands
 * (`docs/design/railway.md` §8.1, §8.4 to §8.6): the vendored copies match
 * their pins; every mutation of the schema has a row and every row a
 * mutation; every flagged output coordinate is placed; every patch member
 * sits under a row; every document the pinned CLI sends to `/graphql/v2`
 * validates and classifies; and every action of the table classifies from a
 * real request.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import {
  getNamedType,
  type GraphQLArgument,
  type GraphQLNamedType,
  isInputObjectType,
  isInterfaceType,
  isObjectType,
  isScalarType,
  isSpecifiedScalarType,
  isUnionType,
  Kind,
  parse,
  validate,
  validateSchema,
} from "graphql"
import schemaSdl from "../../vendor/railway/schema.graphql?raw"
import environmentSchemaText from "../../vendor/railway/environment.schema.json?raw"
import pin from "../../vendor/railway/pin.json"
import { sha256, utf8 } from "../digest"
import { isRailwayHighImpact, railwayActionNames, railwayActions, railwayHighImpactActions } from "./actions"
import { classifyRailwayCall } from "./classify"
import { patchMembersOf } from "./model"
import { railwayModel } from "./models.gen"
import { mutationRows } from "./mutation-actions"
import { patchRows } from "./patch"
import { realRequests } from "./real-requests.fixture"
import { call, cliDocumentsByPath, cliRelease, gql, ids, sampleVariables } from "./requests.fixture"
import { railwayMutationType, railwayQueryType, railwaySchema } from "./schema"
import { flaggedWords, reviewedOutputs, secretCoordinates, secretHops } from "./secrets"

const hex = (bytes: Uint8Array): string => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("")

describe("the vendored copies", () => {
  it.effect("match their pins, and models.gen.ts holds the schema byte for byte", () =>
    Effect.gen(function* () {
      assert.strictEqual(hex(yield* sha256(utf8(schemaSdl))), pin.schema.sha256)
      assert.deepStrictEqual(railwayModel.schema, pin.schema)
      assert.strictEqual(railwayModel.sdl, schemaSdl)
      assert.strictEqual(hex(yield* sha256(utf8(environmentSchemaText))), pin.environmentSchema.sha256)
      assert.deepStrictEqual(railwayModel.environmentSchema, pin.environmentSchema)
    }),
  )

  it("generate the patch member table", () => {
    assert.deepStrictEqual(railwayModel.patchMembers, patchMembersOf(JSON.parse(environmentSchemaText)))
  })

  it("build a schema graphql-js finds valid (R§16)", () => {
    assert.deepStrictEqual(
      validateSchema(railwaySchema).map((e) => e.message),
      [],
    )
  })
})

describe("the mutation table", () => {
  const schemaFields = Object.keys(railwayMutationType.getFields()).toSorted()

  it("gives every mutation of the schema exactly one row, and no row to a field the schema lacks", () => {
    assert.deepStrictEqual(Object.keys(mutationRows).toSorted(), schemaFields)
  })

  it("reads only arguments each field takes", () => {
    for (const [name, row] of Object.entries(mutationRows)) {
      const field = railwayMutationType.getFields()[name]
      if (field === undefined) continue
      for (const path of Object.keys(row.ids ?? {})) {
        const [first = "", second] = path.split(".")
        const arg: GraphQLArgument | undefined = field.args.find((a) => a.name === first)
        assert.isDefined(arg, `${name}(${path})`)
        if (second === undefined || arg === undefined) continue
        const input = getNamedType(arg.type)
        assert.isTrue(isInputObjectType(input) && Object.hasOwn(input.getFields(), second), `${name}(${path})`)
      }
    }
  })

  it("gives no grant to a locked or deny row, and marks no allow row high-impact", () => {
    for (const name of railwayActionNames) {
      const meta = railwayActions[name]
      if (meta.locked || meta.defaultMode === "deny") assert.strictEqual(meta.grantCap, "none", name)
      if (meta.locked) assert.isUndefined(meta.loophole, name)
      if (meta.defaultMode === "allow") assert.isFalse(isRailwayHighImpact(name), name)
    }
    for (const name of railwayHighImpactActions) assert.notStrictEqual(railwayActions[name].defaultMode, "allow", name)
  })
})

describe("every action", () => {
  it("has a real request in the fixture", () => {
    assert.deepStrictEqual([...new Set(realRequests.map(([a]) => a))].toSorted(), [...railwayActionNames].toSorted())
  })

  for (const [action, sent] of realRequests) {
    it(`classifies a real request to ${action}`, () => {
      const out = classifyRailwayCall(call(sent))
      if (Result.isFailure(out)) throw new Error(`${action}: ${out.failure.code}: ${out.failure.message}`)
      assert.include(
        out.success.actions.map((a) => a.action),
        action,
      )
    })
  }
})

// ---------------------------------------------------------------- the CLI

/** The CLI documents, with what a command sends where the sampled variables would not: an owner, a staged revert, a change set. */
const cliVariables = (path: string, document: string) => {
  const sampled = sampleVariables(document)
  const input = sampled["input"]
  const object = typeof input === "object" && input !== null && !Array.isArray(input) ? input : {}
  if (path.includes("/signals/mutations/")) return { ...sampled, input: { ...object, owner: `project:${ids.project}` } }
  if (path.endsWith("TemplateRevert.graphql")) return { ...sampled, input: { ...object, stageOnly: true } }
  if (path === "src/iac/engine.rs#1") return { ...sampled, input: { version: 1, changes: [] } }
  return sampled
}

const operationsOf = (document: string) => parse(document).definitions.flatMap((d) => (d.kind === Kind.OPERATION_DEFINITION ? [d] : []))

describe(`the Railway CLI ${cliRelease}`, () => {
  it("sends only documents that validate against the vendored schema (A4)", () => {
    const invalid = Object.entries(cliDocumentsByPath).flatMap(([path, document]) => {
      const errors = validate(railwaySchema, parse(document))
      return errors.length === 0 ? [] : [`${path}: ${errors[0]?.message ?? ""}`]
    })
    assert.deepStrictEqual(invalid, [])
  })

  it("has each document classify, but the subscriptions, which scro does not carry", () => {
    const refused = Object.entries(cliDocumentsByPath).flatMap(([path, document]) => {
      const ops = operationsOf(document)
      const name = ops.length > 1 ? ops[0]?.name?.value : undefined
      const out = classifyRailwayCall(call(gql(document, cliVariables(path, document), name)))
      if (Result.isSuccess(out)) return []
      if (out.failure.code === "graphql-subscription" && ops.every((o) => o.operation === "subscription")) return []
      return [`${path}: ${out.failure.code}: ${out.failure.message}`]
    })
    assert.deepStrictEqual(refused, [])
  })

  it("reads each secret at the root or one hop under a root that names it (R§1)", () => {
    const secretReads = Object.entries(cliDocumentsByPath).flatMap(([path, document]) => {
      const out = classifyRailwayCall(call(gql(document, cliVariables(path, document), operationsOf(document)[0]?.name?.value)))
      return Result.isSuccess(out) ? out.success.actions.filter((a) => a.action === "secret.read").map((a) => a.field) : []
    })
    assert.includeMembers(
      ["Query.variables", "Query.variablesForServiceDeployment", "Query.bucketS3Credentials", "Environment.config", "EnvironmentPatch.patch", "Mutation.environmentPreviewChangeSet"],
      [...new Set(secretReads)],
    )
  })
})

// ---------------------------------------------------------------- the secret list

/** The root fields from which each composite type is reached, as `Query.x` and `Mutation.x`. */
const reachingRoots = (): ReadonlyMap<string, ReadonlySet<string>> => {
  const out = new Map<string, Set<string>>()
  const children = (t: GraphQLNamedType): ReadonlyArray<GraphQLNamedType> => {
    if (isObjectType(t) || isInterfaceType(t)) {
      const fields = Object.values(t.getFields()).map((f) => getNamedType(f.type))
      return isInterfaceType(t) ? [...fields, ...railwaySchema.getPossibleTypes(t)] : fields
    }
    return isUnionType(t) ? t.getTypes() : []
  }
  for (const root of [railwayQueryType, railwayMutationType]) {
    for (const [name, field] of Object.entries(root.getFields())) {
      const coordinate = `${root.name}.${name}`
      const seen = new Set<string>()
      const stack: Array<GraphQLNamedType> = [getNamedType(field.type)]
      for (let t = stack.pop(); t !== undefined; t = stack.pop()) {
        if (seen.has(t.name)) continue
        seen.add(t.name)
        out.set(t.name, (out.get(t.name) ?? new Set()).add(coordinate))
        stack.push(...children(t))
      }
    }
  }
  return out
}

/** Every output coordinate typed by a custom scalar or `JSON`, or named like a secret (§8.6), but the root types' own fields of `Mutation` and `Subscription`. */
const flaggedCoordinates = (): ReadonlyArray<string> =>
  Object.values(railwaySchema.getTypeMap()).flatMap((t) => {
    if ((!isObjectType(t) && !isInterfaceType(t)) || t.name.startsWith("__") || t.name === "Mutation" || t.name === "Subscription") return []
    return Object.values(t.getFields()).flatMap((f) => {
      const named = getNamedType(f.type)
      const opaque = isScalarType(named) && !isSpecifiedScalarType(named) && named.name !== "DateTime" && named.name !== "BigInt"
      return opaque || flaggedWords.test(f.name) ? [`${t.name}.${f.name}`] : []
    })
  })

const coordinateExists = (coordinate: string): boolean => {
  const [type = "", field = ""] = coordinate.split(".")
  const t = railwaySchema.getType(type)
  return (isObjectType(t) || isInterfaceType(t)) && Object.hasOwn(t.getFields(), field)
}

/** Whether a root field guards what its answer holds: a root on the secret list, or a mutation whose row reads, locks or denies. */
const guards = (root: string): boolean => {
  if (secretCoordinates[root] !== undefined) return true
  if (!root.startsWith("Mutation.")) return false
  const row = mutationRows[root.slice("Mutation.".length)]
  if (row === undefined) return false
  const meta = railwayActions[row.action]
  return meta.locked || meta.defaultMode === "deny" || row.action === "secret.read" || row.action === "data.read"
}

describe("the secret list (§8.6)", () => {
  it("places every flagged output coordinate on the list or the reviewed list, once", () => {
    const unplaced = flaggedCoordinates().filter((c) => secretCoordinates[c] === undefined && reviewedOutputs[c] === undefined)
    assert.deepStrictEqual(unplaced, [])
    assert.deepStrictEqual(
      Object.keys(reviewedOutputs).filter((c) => secretCoordinates[c] !== undefined),
      [],
    )
  })

  it("names only coordinates the schema has", () => {
    assert.deepStrictEqual(
      [...Object.keys(secretCoordinates), ...Object.keys(reviewedOutputs), ...Object.values(secretHops).flat()].filter((c) => !coordinateExists(c)),
      [],
    )
    for (const [root, coordinates] of Object.entries(secretHops)) {
      assert.isTrue(Object.hasOwn(railwayQueryType.getFields(), root), root)
      for (const c of coordinates) assert.isDefined(secretCoordinates[c], c)
    }
  })

  it("reaches each reviewed `under` coordinate only from the roots it names, each of which guards it", () => {
    const reach = reachingRoots()
    for (const [coordinate, review] of Object.entries(reviewedOutputs)) {
      if (!("under" in review)) continue
      const type = coordinate.split(".")[0] ?? ""
      const roots = [...(reach.get(type) ?? [])]
      assert.deepStrictEqual(
        roots.filter((r) => !review.under.includes(r)),
        [],
        coordinate,
      )
      for (const r of review.under) assert.isTrue(guards(r), `${coordinate}: ${r}`)
    }
  })
})

// ---------------------------------------------------------------- the patch members

describe("the patch rows (§8.4)", () => {
  const members = new Map(railwayModel.patchMembers)
  /** Row kinds that read every member under them themselves. */
  const whole = new Set(["action", "denied", "domain", "volume", "bucket-deleted", "bucket-expiry", "stop", "healthcheck", "created", "deleted"])

  it("place every member of the environment schema", () => {
    const unplaced = [...members.keys()].filter((path) => {
      const parts = path.split(".")
      for (let i = parts.length; i > 0; i--) {
        const prefix = parts.slice(0, i).join(".").replace(/\[\]$/, "")
        const row = patchRows[prefix]
        if (row !== undefined) return i < parts.length && !whole.has(row.kind)
      }
      return true
    })
    assert.deepStrictEqual(unplaced, [])
  })

  it("name only members the environment schema has", () => {
    assert.deepStrictEqual(
      Object.keys(patchRows).filter((p) => p !== "" && !members.has(p)),
      [],
    )
  })
})
