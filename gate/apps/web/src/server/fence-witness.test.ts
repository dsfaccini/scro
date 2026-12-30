import { assert, describe, it } from "@effect/vitest"
import { Deferred, Effect, Fiber, Layer, Redacted } from "effect"
import { SqlClient } from "effect/sql"
import { WebConfig } from "./config"
import { sqliteLayer } from "./db/sqlite"
import { commitChainGenesis } from "./device-proof"
import { type CommitReconcileResponse, DeviceAuthority, DeviceAuthorityError, GateFence } from "./fence"
import { refreshFenceWitness } from "./fence-witness"

const seamSecret = "fence-witness-test-seam-secret-0001"
const vaultId = "1".repeat(64)
const w1 = "a".repeat(64)
const w2 = "b".repeat(64)
const w4 = "d".repeat(64)

const unexpected = () =>
  Effect.fail(new DeviceAuthorityError({ status: 500, code: "unexpected_call", message: "unexpected call", transient: false }))

const reconciled = (witness: string, fenceSeq: string): CommitReconcileResponse => ({
  ok: true,
  vault_id: vaultId,
  enforcement_mode: "enforced",
  enforcement_generation: "1",
  global_signout_epoch: "1",
  fence_seq: fenceSeq,
  fence_witness_hash: witness,
  next_commit_seq: "1",
  gc_floor_commit_seq: "0",
  gc_floor_digest_chain: commitChainGenesis(vaultId),
  contiguous_acked_commit_seq: "0",
  unacked_class1_redos: [],
  unacked_terminal_gaps: [],
  retired_class2_entries: [],
  generation_boundaries: [],
  pending_acks: [],
  all_acks_recorded: true,
})

const env = (
  commitReconcile: Effect.Effect<CommitReconcileResponse, DeviceAuthorityError>,
  options?: { readonly seamSecret?: string | undefined },
) =>
  GateFence.layer.pipe(
    Layer.provideMerge(
      Layer.mergeAll(
        sqliteLayer(":memory:"),
        Layer.effect(
          WebConfig,
          WebConfig.make({
            origin: "https://gate.example",
            databasePath: ":memory:",
            ...(options !== undefined && "seamSecret" in options
              ? options.seamSecret === undefined
                ? {}
                : { seamSecret: Redacted.make(options.seamSecret) }
              : { seamSecret: Redacted.make(seamSecret) }),
            vaultUrl: "https://vault.example",
          }).pipe(Effect.orDie),
        ),
        Layer.succeed(
          DeviceAuthority,
          DeviceAuthority.of({
            authorizeRequest: unexpected,
            checkLive: unexpected,
            commitAuthorize: unexpected,
            commitAuthorizeScopedDeny: unexpected,
            checkLiveCommit: unexpected,
            commitAbortIfAbsent: unexpected,
            commitAcked: unexpected,
            commitReconcile: () => commitReconcile,
            sessionEnd: unexpected,
            signoutEverywhere: unexpected,
            revocations: unexpected,
          }),
        ),
      ),
    ),
  )

const pinW1 = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`
    UPDATE gate_meta
    SET vault_id = ${vaultId}, enforcement_mode = 'enforced', enforcement_generation = 1,
        global_signout_epoch = 1, last_fence_seq = 1,
        pending_initial_setup_genesis = 1, initial_genesis_fence_witness = ${w1}
    WHERE id = 1
  `
})

const refreshRequest = (body: string, authorization?: string) =>
  new Request("http://localhost:3000/v1/internal/fence-witness/refresh", {
    method: "POST",
    headers: { "content-type": "application/json", ...(authorization === undefined ? {} : { authorization }) },
    body,
  })

describe("POST /v1/internal/fence-witness/refresh", () => {
  it.effect("pins the live witness before it answers, and only for the proxy process", () => {
    let reads = 0
    return Effect.gen(function* () {
      yield* pinW1
      const fence = yield* GateFence
      assert.strictEqual((yield* refreshFenceWitness(refreshRequest("{}"))).status, 401)
      assert.strictEqual((yield* refreshFenceWitness(refreshRequest("{}", "Bearer wrong-secret"))).status, 401)
      const claimed = refreshRequest(JSON.stringify({ fence_witness_hash: w2 }), `Bearer ${seamSecret}`)
      assert.strictEqual((yield* refreshFenceWitness(claimed)).status, 400)
      assert.strictEqual(reads, 0)
      assert.strictEqual((yield* fence.meta).initialGenesisFenceWitness, w1)

      const ok = yield* refreshFenceWitness(refreshRequest("{}", `Bearer ${seamSecret}`))
      assert.strictEqual(ok.status, 200)
      assert.strictEqual(ok.headers.get("cache-control"), "no-store")
      assert.strictEqual(reads, 1)
      assert.strictEqual((yield* fence.meta).initialGenesisFenceWitness, w4)
    }).pipe(
      Effect.provide(
        env(
          Effect.sync(() => {
            reads += 1
            return reconciled(w4, "4")
          }),
        ),
      ),
    )
  })

  it.effect("ends on the newest witness when an older read is still in flight", () =>
    Effect.gen(function* () {
      const firstReadStarted = yield* Deferred.make<void>()
      const releaseFirstRead = yield* Deferred.make<void>()
      let reads = 0
      const reconcile = Effect.suspend(() => {
        reads += 1
        return reads === 1
          ? Deferred.succeed(firstReadStarted, undefined).pipe(
              Effect.andThen(Deferred.await(releaseFirstRead)),
              Effect.as(reconciled(w2, "2")),
            )
          : Effect.succeed(reconciled(w4, "4"))
      })
      yield* Effect.gen(function* () {
        yield* pinW1
        const fence = yield* GateFence
        const poll = yield* Effect.forkChild(fence.refreshInitialGenesisWitness())
        yield* Deferred.await(firstReadStarted)
        // The proxy process commits twice more, then a sign-in asks for a refresh.
        const signIn = yield* Effect.forkChild(refreshFenceWitness(refreshRequest("{}", `Bearer ${seamSecret}`)))
        for (let i = 0; i < 20; i++) yield* Effect.yieldNow
        assert.strictEqual(reads, 1)
        yield* Deferred.succeed(releaseFirstRead, undefined)
        yield* Fiber.join(poll)
        assert.strictEqual((yield* Fiber.join(signIn)).status, 200)
        assert.strictEqual(reads, 2)
        assert.strictEqual((yield* fence.meta).initialGenesisFenceWitness, w4)
      }).pipe(Effect.provide(env(reconcile)))
    }),
  )

  it.effect("rejects unconfigured seam, malformed or oversized bodies, and fences on rollback", () =>
    Effect.gen(function* () {
      const unconfigured = yield* refreshFenceWitness(refreshRequest("{}", `Bearer ${seamSecret}`)).pipe(
        Effect.provide(env(Effect.succeed(reconciled(w4, "4")), { seamSecret: undefined })),
      )
      assert.strictEqual(unconfigured.status, 503)
      assert.deepStrictEqual(yield* Effect.promise(() => unconfigured.json()), { error: "seam_unconfigured" })

      let reads = 0
      yield* Effect.gen(function* () {
        yield* pinW1
        const fence = yield* GateFence
        assert.strictEqual(
          (yield* refreshFenceWitness(refreshRequest("not-json", `Bearer ${seamSecret}`))).status,
          400,
        )
        assert.strictEqual(
          (yield* refreshFenceWitness(refreshRequest(`{${" ".repeat(260)}}`, `Bearer ${seamSecret}`))).status,
          400,
        )
        assert.strictEqual(reads, 0)

        const fencedRes = yield* refreshFenceWitness(refreshRequest("{}", `Bearer ${seamSecret}`))
        assert.strictEqual(fencedRes.status, 503)
        assert.deepStrictEqual(yield* Effect.promise(() => fencedRes.json()), { error: "gate_db_rollback_detected" })
        assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
      }).pipe(
        Effect.provide(
          env(
            Effect.suspend(() => {
              reads += 1
              return Effect.fail(
                new DeviceAuthorityError({
                  status: 409,
                  code: "gate_db_rollback_detected",
                  message: "rollback detected",
                  transient: false,
                }),
              )
            }),
          ),
        ),
      )
    }),
  )

  it.effect("coalesces concurrent refresh bursts into one follow-up read", () =>
    Effect.gen(function* () {
      const firstReadStarted = yield* Deferred.make<void>()
      const releaseFirstRead = yield* Deferred.make<void>()
      let reads = 0
      const reconcile = Effect.suspend(() => {
        reads += 1
        return reads === 1
          ? Deferred.succeed(firstReadStarted, undefined).pipe(
              Effect.andThen(Deferred.await(releaseFirstRead)),
              Effect.as(reconciled(w2, "2")),
            )
          : Effect.succeed(reconciled(w4, "4"))
      })
      yield* Effect.gen(function* () {
        yield* pinW1
        const fence = yield* GateFence
        const poll = yield* Effect.forkChild(fence.refreshInitialGenesisWitness())
        yield* Deferred.await(firstReadStarted)
        const callers = yield* Effect.forEach(Array.from({ length: 8 }), () =>
          Effect.forkChild(refreshFenceWitness(refreshRequest("{}", `Bearer ${seamSecret}`))),
        )
        for (let i = 0; i < 20; i++) yield* Effect.yieldNow
        assert.strictEqual(reads, 1)
        yield* Deferred.succeed(releaseFirstRead, undefined)
        yield* Fiber.join(poll)
        const responses = yield* Effect.forEach(callers, Fiber.join)
        for (const res of responses) {
          assert.strictEqual(res.status, 200)
        }
        assert.strictEqual(reads, 2)
        assert.strictEqual((yield* fence.meta).initialGenesisFenceWitness, w4)
      }).pipe(Effect.provide(env(reconcile)))
    }),
  )
})
