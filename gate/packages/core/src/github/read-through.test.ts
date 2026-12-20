import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { Kind, OperationTypeNode, parse } from "graphql"
import { schemaErrors } from "./classify/github-schema.fixture"
import {
  type ReadThroughQuery,
  readThroughHash,
  readThroughHashes,
  readThroughQueries,
} from "./read-through"

const isQuery = (name: string): name is ReadThroughQuery => Object.hasOwn(readThroughQueries, name)
const names = Object.keys(readThroughQueries).filter(isQuery)
const entries = names.map((name) => [name, readThroughQueries[name]] as const)

describe("read-through queries (D44)", () => {
  it.effect("export the SHA-256 of each document", () =>
    Effect.gen(function* () {
      for (const [name, document] of entries) {
        assert.strictEqual(yield* readThroughHash(document), readThroughHashes[name], name)
      }
      assert.deepStrictEqual(Object.keys(readThroughHashes).sort(), Object.keys(readThroughQueries).sort())
      assert.strictEqual(new Set(Object.values(readThroughHashes)).size, entries.length)
    }),
  )

  it("are each one query GitHub's schema accepts", () => {
    for (const [name, document] of entries) {
      assert.deepStrictEqual(schemaErrors(document), [], name)
      const definitions = parse(document).definitions
      assert.strictEqual(definitions.length, 1, name)
      const operation = definitions[0]
      assert.strictEqual(operation?.kind, Kind.OPERATION_DEFINITION, name)
      assert.strictEqual(
        operation?.kind === Kind.OPERATION_DEFINITION ? operation.operation : undefined,
        OperationTypeNode.QUERY,
        name,
      )
    }
  })
})
