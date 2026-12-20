/**
 * Where every Fly operation lands (`docs/design/fly.md` §6.1 to §6.4): the
 * vendored copies match their pins; every Machines API operation and every
 * mutation has a row and every row an operation; every sweep hit is placed;
 * every document flyctl v0.5.21 sends validates and classifies, but those
 * whose fields Fly no longer serves.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { getNamedType, isObjectType, Kind, parse, validateSchema } from "graphql"
import schemaSdl from "../../vendor/fly/schema.graphql?raw"
import machinesText from "../../vendor/fly/machines.json?raw"
import documents from "../../vendor/fly/flyctl-documents.json"
import pin from "../../vendor/fly/pin.json"
import { sha256, utf8 } from "../digest"
import { flyActions, flyHighImpactActions } from "./actions"
import { classifyFlyCall } from "./classify"
import { flyMutationType, flyQueryType, flySchema } from "./graphql"
import { flySecretFieldPattern } from "./model"
import { flyModel } from "./models.gen"
import { machinesRows, mutationRows, registryRows, restRows, reviewedFields, reviewedSecretAnswers, secretFields, webRows } from "./operation-actions"
import { call, F } from "./requests.fixture"

const hex = (bytes: Uint8Array): string => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("")

/** The documents of flyctl v0.5.21 whose fields Fly's schema no longer serves: each is refused, and fails closed. */
const goneDocuments: Readonly<Record<string, string>> = {
  "fly-go/resource_apps.go#12": "lockApp",
  "fly-go/resource_apps.go#13": "unlockApp",
  "fly-go/resource_wireguard.go#4": "createDelegatedWireGuardToken",
  "fly-go/resource_wireguard.go#5": "deleteDelegatedWireGuardToken",
  "fly-go/resource_wireguard.go#6": "delegatedWireGuardTokens",
  "flyctl/gql/genqclient.graphql": "setVmCount",
}

describe("Fly decisions", () => {
  it.effect("the vendored copies match their pins and models.gen.ts", () =>
    Effect.gen(function* () {
      assert.strictEqual(hex(yield* sha256(utf8(schemaSdl))), pin.schema.sha256)
      assert.strictEqual(hex(yield* sha256(utf8(machinesText))), pin.machines.sha256)
      assert.strictEqual(flyModel.sdl, schemaSdl)
      assert.deepStrictEqual(flyModel.schema, pin.schema)
      assert.deepStrictEqual(flyModel.machines, pin.machines)
      assert.deepStrictEqual(flyModel.operations, JSON.parse(machinesText))
    }),
  )

  it("the schema is valid and has no subscription", () => {
    assert.deepStrictEqual(validateSchema(flySchema), [])
    assert.strictEqual(flySchema.getSubscriptionType(), undefined)
  })

  it("every Machines API operation has a row, and every row an operation", () => {
    const ids = new Set(flyModel.operations.map((o) => o.id))
    for (const id of ids) assert.ok(Object.hasOwn(machinesRows, id), `no row for ${id}`)
    for (const id of Object.keys(machinesRows)) assert.ok(ids.has(id), `a row for no operation: ${id}`)
  })

  it("every mutation has a row, and every row a mutation", () => {
    const fields = Object.keys(flyMutationType.getFields())
    for (const f of fields) assert.ok(Object.hasOwn(mutationRows, f), `no row for ${f}`)
    for (const f of Object.keys(mutationRows)) assert.ok(fields.includes(f), `a row for no mutation: ${f}`)
  })

  it("every sweep hit of the schema is a secret field or reviewed, and every listed field exists", () => {
    const hits = new Set<string>()
    for (const t of Object.values(flySchema.getTypeMap())) {
      if (!isObjectType(t) || t.name.startsWith("__") || t === flyQueryType || t === flyMutationType) continue
      for (const f of Object.values(t.getFields())) {
        const n = getNamedType(f.type).name
        if (flySecretFieldPattern.test(f.name) && (n === "String" || n === "ID")) hits.add(`${t.name}.${f.name}`)
      }
    }
    for (const h of hits) assert.ok(secretFields.has(h) || Object.hasOwn(reviewedFields, h), `the sweep hit ${h} is placed nowhere`)
    for (const c of [...secretFields, ...Object.keys(reviewedFields)]) assert.ok(hits.has(c), `${c} is no sweep hit`)
  })

  it("every Machines API answer the sweep flags sits on a row that reads or mints a secret, or is reviewed", () => {
    for (const op of flyModel.operations) {
      if ((op.secretMembers ?? []).length === 0) continue
      const row = machinesRows[op.id]
      const placed = row?.action === "secret.read" || row?.action === "credential.mint" || row?.split === "show-secrets" || Object.hasOwn(reviewedSecretAnswers, op.id)
      assert.ok(placed, `${op.id} answers ${op.secretMembers?.join(", ")}`)
    }
  })

  it("every hand row names a route the models lack", () => {
    for (const r of [...restRows, ...webRows, ...registryRows]) assert.ok(r.id.startsWith("scro:"), r.id)
    const ids = [...restRows, ...webRows, ...registryRows].map((r) => r.id)
    assert.strictEqual(new Set(ids).size, ids.length)
  })

  it("no high-impact action is locked or denied by default", () => {
    for (const a of flyHighImpactActions) assert.strictEqual(flyActions[a].defaultMode, "ask", a)
  })

  it("every document flyctl sends validates and classifies, but those whose fields Fly no longer serves", () => {
    for (const [path, query] of Object.entries(documents.documents)) {
      const doc = parse(query)
      const fragments = doc.definitions.filter((d) => d.kind === Kind.FRAGMENT_DEFINITION)
      const operations = doc.definitions.flatMap((d) => (d.kind === Kind.OPERATION_DEFINITION && d.name !== undefined ? [d.name.value] : []))
      if (operations.length === 0) continue
      const r = classifyFlyCall(call({ method: "POST", url: `${F}/graphql`, body: { query, operationName: operations[0] } }))
      const gone = goneDocuments[path]
      if (gone !== undefined) {
        assert.ok(Result.isFailure(r) && r.failure.code === "graphql-invalid" && r.failure.message.toLowerCase().includes(gone.toLowerCase()), `${path} should be refused for ${gone}`)
        continue
      }
      assert.ok(Result.isSuccess(r) || r.failure.code === "graphql-bad-variables", `${path}: ${Result.isFailure(r) ? r.failure.message : ""} (${fragments.length} fragments)`)
    }
  })
})
