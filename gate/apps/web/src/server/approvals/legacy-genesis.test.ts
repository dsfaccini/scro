import { assert, describe, it } from "@effect/vitest"
import { defaultPolicy } from "@scro/core/github"
import { Clock, Effect, Layer, Option, Redacted, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { brokerCall, brokerSecret, origin } from "../../../test/harness"
import { appLayer } from "../app-layer"
import { WebConfig } from "../config"
import { PolicySource } from "../policy/source"
import { ProxyCredentials } from "../proxy-credentials"
import { ProxyVaultState, type VaultState } from "../proxy-vault-state"
import { syncVaultBlocks } from "./vault-blocks"

const vaultA = "a".repeat(64)
const vaultB = "b".repeat(64)
const since = "2026-12-19T00:00:00Z"
const initial: VaultState = {
  vault: "unlocked",
  since,
  window_ends_at: "2026-12-20T00:00:00Z",
  locked_by: null,
  vault_id: vaultA,
  state_seq: 5,
  audit_records: 5,
  blocks: [],
}
const uninitialized: VaultState = {
  vault: "uninitialized",
  since,
  window_ends_at: null,
  locked_by: null,
  vault_id: null,
  state_seq: 0,
  audit_records: 0,
  blocks: [],
}
const staged: VaultState = {
  ...initial,
  enforcement_mode: "staged",
  enforcement_generation: "0",
  fence_seq: "1",
  global_signout_epoch: "1",
  blocks_rev: "0",
}

const testApp = (state: () => VaultState | undefined) =>
  appLayer(
    Layer.effect(WebConfig, WebConfig.make({
      origin,
      databasePath: ":memory:",
      seamSecret: Redacted.make(brokerSecret),
      brokerCredentialId: "github-main",
      vaultUrl: "https://vault.test",
    })),
    {
      policy: PolicySource.layerFixed(defaultPolicy(["octo"])),
      proxyCredentials: ProxyCredentials.layerFixed(() => Option.none()),
      vaultState: ProxyVaultState.layerFixed(() => Option.fromNullishOr(state())),
    },
  )

const read = () => brokerCall({ method: "GET", url: "https://api.github.com/repos/octo/hello" })

const expectUnavailable = () => Effect.gen(function* () {
  const reply = yield* read()
  if (reply.decision !== "deny") return assert.fail(`expected deny, got ${reply.decision}`)
  assert.strictEqual(reply.status, 503)
  assert.include(reply.body, "scro could not confirm vault identity")
})

const Identified = Schema.Struct({ vault_id: Schema.NullOr(Schema.String) })
const Witness = Schema.Struct({ ...Identified.fields, state_seq: Schema.Number, audit_records: Schema.Number })
const Watermark = Schema.Struct({ ...Identified.fields, legacy_authority_observed: Schema.Number })

const witness = () => Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  return Schema.decodeUnknownSync(Schema.Array(Witness))(
    yield* sql`SELECT vault_id, state_seq, audit_records FROM vault_witness`,
  )
})

const watermark = () => Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  return Schema.decodeUnknownSync(Schema.Array(Watermark))(
    yield* sql`SELECT vault_id, legacy_authority_observed FROM poll_watermark`,
  )
})

describe("unfenced first-authorize genesis", () => {
  for (const emptyObservation of [false, true]) {
    it.effect(`decides a first read after ${emptyObservation ? "an empty poll" : "an untouched database"}`, () =>
      Effect.gen(function* () {
        if (emptyObservation) yield* syncVaultBlocks(uninitialized)
        assert.deepStrictEqual(yield* watermark(), [{ vault_id: null, legacy_authority_observed: emptyObservation ? 1 : 0 }])
        assert.strictEqual((yield* read()).decision, "allow")
        assert.deepStrictEqual(yield* watermark(), [{ vault_id: vaultA, legacy_authority_observed: 1 }])
        assert.deepStrictEqual(yield* witness(), [{ vault_id: vaultA, state_seq: 5, audit_records: 5 }])
        assert.strictEqual((yield* read()).decision, "allow")
      }).pipe(Effect.provide(testApp(() => initial))),
    )
  }

  it.effect("keeps the creation-time identity when the first read names another Vault", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      yield* sql`UPDATE gate_meta SET vault_id = ${vaultA} WHERE id = 1`
      yield* expectUnavailable()
      assert.deepStrictEqual(yield* witness(), [])
      assert.deepStrictEqual(yield* watermark(), [{ vault_id: null, legacy_authority_observed: 0 }])
    }).pipe(Effect.provide(testApp(() => ({ ...initial, vault_id: vaultB })))),
  )

  it.effect("confirms the creation-time identity when a successful read agrees", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      yield* sql`UPDATE gate_meta SET vault_id = ${vaultA} WHERE id = 1`
      assert.strictEqual((yield* read()).decision, "allow")
      assert.deepStrictEqual(yield* witness(), [{ vault_id: vaultA, state_seq: 5, audit_records: 5 }])
    }).pipe(Effect.provide(testApp(() => initial))),
  )

  it.effect("waits for a successful read before confirming", () => {
    let current: VaultState | undefined
    return Effect.gen(function* () {
      yield* expectUnavailable()
      assert.deepStrictEqual(yield* witness(), [])
      current = initial
      assert.strictEqual((yield* read()).decision, "allow")
    }).pipe(Effect.provide(testApp(() => current)))
  })

  it.effect("carries the recorded identity and counters across an unfenced upgrade", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      yield* sql`INSERT INTO vault_witness VALUES (1, 4, 4, ${vaultA})`
      assert.deepStrictEqual(yield* watermark(), [{ vault_id: null, legacy_authority_observed: 0 }])
      assert.strictEqual((yield* read()).decision, "allow")
      assert.deepStrictEqual(yield* watermark(), [{ vault_id: vaultA, legacy_authority_observed: 1 }])
      assert.deepStrictEqual(yield* witness(), [{ vault_id: vaultA, state_seq: 5, audit_records: 5 }])
    }).pipe(Effect.provide(testApp(() => initial))),
  )

  it.effect("projects blocks only from the confirmed unfenced Vault", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      assert.strictEqual((yield* read()).decision, "allow")
      const block = { agent_id: "isolated-agent", instance_id: "", started_at: since, ends_at: "2099-12-20T00:00:00Z" }
      yield* syncVaultBlocks({ ...initial, vault_id: vaultB, blocks: [block] })
      assert.deepStrictEqual(yield* sql`SELECT agent_id FROM agent_blocks`, [])
      yield* syncVaultBlocks({ ...initial, state_seq: 6, audit_records: 6, blocks: [block] })
      assert.deepStrictEqual(yield* sql`SELECT agent_id FROM agent_blocks`, [{ agent_id: block.agent_id }])
      yield* syncVaultBlocks(initial)
      assert.deepStrictEqual(yield* sql`SELECT agent_id FROM agent_blocks`, [{ agent_id: block.agent_id }])
    }).pipe(Effect.provide(testApp(() => initial))),
  )

  const nonLegacy: ReadonlyArray<readonly [string, VaultState]> = [
    ["uninitialized", uninitialized],
    ["staged", staged],
    ["an isolated enforcement generation", { ...initial, enforcement_generation: "0" }],
    ["an isolated Fence sequence", { ...initial, fence_seq: "0" }],
    ["an isolated sign-out epoch", { ...initial, global_signout_epoch: "1" }],
    ["an isolated block revision", { ...initial, blocks_rev: "0" }],
  ]
  for (const [name, state] of nonLegacy) {
    it.effect(`does not record legacy genesis for ${name}`, () =>
      Effect.gen(function* () {
        yield* expectUnavailable()
        assert.deepStrictEqual(yield* witness(), [])
      }).pipe(Effect.provide(testApp(() => state))),
    )
  }

  it.effect("refuses a lower counter or a changed identity once confirmed", () => {
    let current = initial
    return Effect.gen(function* () {
      assert.strictEqual((yield* read()).decision, "allow")
      for (const state of [
        { ...initial, state_seq: 4 },
        { ...initial, audit_records: 4 },
        { ...initial, vault_id: vaultB },
      ]) {
        current = state
        yield* expectUnavailable()
        assert.deepStrictEqual(yield* witness(), [{ vault_id: vaultA, state_seq: 5, audit_records: 5 }])
      }
    }).pipe(Effect.provide(testApp(() => current)))
  })

  type Marker = readonly [string, (sql: SqlClient.SqlClient) => Effect.Effect<unknown, unknown>]
  const markers: ReadonlyArray<Marker> = [
    ["Gate generation", (sql) => sql`UPDATE gate_meta SET enforcement_generation = 1`],
    ["Gate sign-out epoch", (sql) => sql`UPDATE gate_meta SET global_signout_epoch = 1`],
    ["Gate Fence sequence", (sql) => sql`UPDATE gate_meta SET last_fence_seq = 1`],
    ["pending reconcile identity", (sql) => sql`UPDATE gate_meta SET pending_reconcile_vault_id = ${vaultA}`],
    ["pending reconcile generation", (sql) => sql`UPDATE gate_meta SET pending_reconcile_generation = 1`],
    ["pending genesis witness", (sql) => sql`UPDATE gate_meta SET pending_initial_setup_genesis = 1, initial_genesis_fence_witness = ${vaultA}`],
    ["enforced mode", (sql) => sql`UPDATE gate_meta SET enforcement_mode = 'enforced'`],
    ["reset-pending mode", (sql) => sql`UPDATE gate_meta SET enforcement_mode = 'reset_pending'`],
    ["fenced mode", (sql) => sql`UPDATE gate_meta SET enforcement_mode = 'fenced'`],
    ["watermark identity", (sql) => sql`UPDATE poll_watermark SET vault_id = ${vaultA}`],
    ["applied block revision", (sql) => sql`UPDATE poll_watermark SET blocks_applied_rev = '0'`],
    ["observed block revision", (sql) => sql`UPDATE poll_watermark SET blocks_observed_rev = '0'`],
    ["watermark Fence sequence", (sql) => sql`UPDATE poll_watermark SET fence_seq = 1`],
    ["watermark sign-out epoch", (sql) => sql`UPDATE poll_watermark SET global_signout_epoch = 1`],
    ["rollback notification", (sql) => sql`UPDATE poll_watermark SET rollback_notified_vault_id = ${vaultA}`],
    ["witness identity", (sql) => sql`INSERT INTO vault_witness VALUES (1, 0, 0, ${vaultA})`],
    ["witness state count", (sql) => sql`INSERT INTO vault_witness VALUES (1, 1, 0, NULL)`],
    ["witness audit count", (sql) => sql`INSERT INTO vault_witness VALUES (1, 0, 1, NULL)`],
    ["operator start-over record", (sql) => sql`INSERT INTO staged_start_over_authorizations (from_vault_id, to_vault_id, authorized_at) VALUES (${vaultA}, ${vaultB}, 1)`],
  ]
  for (const [marker, seed] of markers) {
    it.effect(`does not confirm genesis with ${marker}`, () =>
      Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        yield* seed(sql).pipe(Effect.orDie)
        const priorWitness = yield* witness()
        const priorWatermark = yield* watermark()
        yield* expectUnavailable()
        assert.deepStrictEqual(yield* witness(), priorWitness)
        assert.deepStrictEqual(yield* watermark(), priorWatermark)
      }).pipe(Effect.provide(testApp(() => initial))),
    )
  }

  for (const status of ["pending", "approved", "denied", "expired", "settled", "withdrawn", "consumed"]) {
    it.effect(`refuses genesis with a ${status} approval alone`, () =>
      Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        yield* sql`
          INSERT INTO approvals (id, agent_id, fingerprint, subject, intent, request_id, status, state, created_at)
          VALUES ('apr-history', 'old-agent', 'fp', 'octo/hello', '{}', 'req-history', ${status}, '{}', 1)
        `.pipe(Effect.orDie)
        yield* expectUnavailable()
        assert.deepStrictEqual(yield* witness(), [])
        assert.deepStrictEqual(yield* watermark(), [{ vault_id: null, legacy_authority_observed: 0 }])
      }).pipe(Effect.provide(testApp(() => initial))),
    )
  }

  for (const state of ["live", "expired", "revoked", "consumed"]) {
    it.effect(`refuses genesis with a ${state} grant alone`, () =>
      Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        const now = yield* Clock.currentTimeMillis
        // Exercise the grants check independently of the approval required by its foreign key.
        yield* sql`PRAGMA foreign_keys = OFF`
        yield* sql`
          INSERT INTO grants (id, approval_id, agent_id, scope, created_at, expires_at, uses, used, revoked_at)
          VALUES (
            'grant-history', 'missing-parent', 'old-agent', '{}', ${now - 2},
            ${state === "expired" ? now - 1 : now + 60_000}, 1,
            ${state === "consumed" ? 1 : 0}, ${state === "revoked" ? now - 1 : null}
          )
        `.pipe(Effect.ensuring(sql`PRAGMA foreign_keys = ON`.pipe(Effect.orDie)))
        yield* expectUnavailable()
        assert.deepStrictEqual(yield* witness(), [])
        assert.deepStrictEqual(yield* watermark(), [{ vault_id: null, legacy_authority_observed: 0 }])
      }).pipe(Effect.provide(testApp(() => initial))),
    )
  }

  it.effect("confirms genesis with the first signed policy and audit rows", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      yield* sql`
        INSERT INTO policy_versions (version, policy, change, signed_by, signature, created_at)
        VALUES (1, ${JSON.stringify(defaultPolicy(["octo"]))}, 'initial', 'approver', 'fixture-signature', 1)
      `
      yield* sql`INSERT INTO audit (at, kind, agent_id, data) VALUES (1, 'policy.sign', NULL, '{}')`
      assert.strictEqual((yield* read()).decision, "allow")
      assert.deepStrictEqual(yield* witness(), [{ vault_id: vaultA, state_seq: 5, audit_records: 5 }])
    }).pipe(Effect.provide(testApp(() => initial))),
  )
})
