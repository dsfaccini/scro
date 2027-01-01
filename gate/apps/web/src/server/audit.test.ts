import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { SqlClient } from "effect/sql"
import { Audit, auditChainGenesis, verifyAuditChain } from "./audit"
import { sqliteLayer } from "./db/sqlite"

const makeAuditLayer = () => {
  const db = sqliteLayer(":memory:")
  return Audit.layer.pipe(Layer.provideMerge(db))
}

describe("Audit hash chain", () => {
  it.effect("verifies an empty chain, sequential entries with principal/workspace/actor, and concurrent writes", () =>
    Effect.gen(function* () {
      const audit = yield* Audit
      const sql = yield* SqlClient.SqlClient
      const empty = yield* verifyAuditChain
      assert.deepStrictEqual(empty, { ok: true, count: 0, tipHash: null })

      // Simulate a pre-migration legacy row with NULL chain columns.
      yield* sql`INSERT INTO audit (at, kind, agent_id, data) VALUES (1, 'decision', 'legacy-agent', '{}')`
      const legacyOnly = yield* verifyAuditChain
      assert.deepStrictEqual(legacyOnly, { ok: true, count: 0, tipHash: null })

      yield* audit.record({
        kind: "decision",
        gate: "github",
        agentId: "Agent-1",
        principalId: "owner",
        workspaceId: "default",
        actor: { principal_id: "owner", auth_method: "passkey" },
        data: { decision: "allow" },
      })
      yield* Effect.all(
        Array.from({ length: 8 }, (_, i) =>
          audit.record({
            kind: "grant.use",
            gate: "aws",
            agentId: `agent-${i}`,
            data: { index: i },
          }),
        ),
        { concurrency: "unbounded" },
      )

      const verified = yield* verifyAuditChain
      assert.isTrue(verified.ok)
      if (verified.ok) {
        assert.strictEqual(verified.count, 9)
        assert.isNotNull(verified.tipHash)
      }

      const first = yield* sql<{ readonly seq: number; readonly prev_hash: string; readonly principal_id: string | null; readonly workspace_id: string | null }>`
        SELECT seq, prev_hash, principal_id, workspace_id FROM audit WHERE seq = 1
      `
      assert.strictEqual(first[0]?.prev_hash, auditChainGenesis)
      assert.strictEqual(first[0]?.principal_id, "owner")
      assert.strictEqual(first[0]?.workspace_id, "default")
    }).pipe(Effect.provide(makeAuditLayer())),
  )

  it.effect("detects modified row data, modified attribution, deleted middle row, and broken prev_hash", () =>
    Effect.gen(function* () {
      const audit = yield* Audit
      const sql = yield* SqlClient.SqlClient
      for (let i = 0; i < 4; i++) {
        yield* audit.record({
          kind: "decision",
          principalId: "alice",
          workspaceId: "ws-1",
          actor: { principal_id: "alice" },
          data: { step: i },
        })
      }
      assert.isTrue((yield* verifyAuditChain).ok)

      // Tamper with data at seq 2.
      yield* sql`UPDATE audit SET data = '{"step":999}' WHERE seq = 2`
      const badData = yield* verifyAuditChain
      assert.isFalse(badData.ok)
      if (!badData.ok) assert.include(badData.reason, "entry_hash mismatch")

      // Restore data and tamper with principal_id.
      yield* sql`UPDATE audit SET data = '{"step":1}', principal_id = 'mallory' WHERE seq = 2`
      const badPrincipal = yield* verifyAuditChain
      assert.isFalse(badPrincipal.ok)
      if (!badPrincipal.ok) assert.include(badPrincipal.reason, "entry_hash mismatch")

      // Restore principal_id and delete middle row seq 2.
      yield* sql`UPDATE audit SET principal_id = 'alice' WHERE seq = 2`
      assert.isTrue((yield* verifyAuditChain).ok)
      yield* sql`DELETE FROM audit WHERE seq = 2`
      const missingMiddle = yield* verifyAuditChain
      assert.isFalse(missingMiddle.ok)
      if (!missingMiddle.ok) assert.include(missingMiddle.reason, "expected seq 2")
    }).pipe(Effect.provide(makeAuditLayer())),
  )

  it.effect("detects broken prev_hash links, reordered seq values, and partial chain metadata", () =>
    Effect.gen(function* () {
      const audit = yield* Audit
      const sql = yield* SqlClient.SqlClient
      yield* audit.record({ kind: "decision", data: { a: 1 } })
      yield* audit.record({ kind: "decision", data: { a: 2 } })
      assert.isTrue((yield* verifyAuditChain).ok)

      yield* sql`UPDATE audit SET prev_hash = 'deadbeef' WHERE seq = 2`
      const badPrev = yield* verifyAuditChain
      assert.isFalse(badPrev.ok)
      if (!badPrev.ok) assert.include(badPrev.reason, "broken prev_hash")

      // Swap seq numbers via a temporary value to simulate reordering.
      yield* sql`UPDATE audit SET seq = 99 WHERE id = 1`
      yield* sql`UPDATE audit SET seq = 1 WHERE id = 2`
      yield* sql`UPDATE audit SET seq = 2 WHERE id = 1`
      const reordered = yield* verifyAuditChain
      assert.isFalse(reordered.ok)

      yield* sql`INSERT INTO audit (at, kind, data, seq, prev_hash, entry_hash) VALUES (10, 'decision', '{}', NULL, 'orphan', NULL)`
      const partial = yield* verifyAuditChain
      assert.isFalse(partial.ok)
      if (!partial.ok) assert.include(partial.reason, "partial hash-chain metadata")
    }).pipe(Effect.provide(makeAuditLayer())),
  )
})
