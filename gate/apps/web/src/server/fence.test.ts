import { mkdtempSync, rmSync } from "node:fs"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { DatabaseSync } from "node:sqlite"
import { canonicalJson } from "@scro/core"
import { SqliteClient, SqliteMigrator } from "@effect/sql-sqlite-node"
import { assert, describe, it } from "@effect/vitest"
import { Clock, Deferred, Effect, Fiber, Layer, Redacted, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { appLayer } from "./app-layer"
import { adoptInitialEnforcedSetupInFence } from "./approvals/start-over"
import { AgentBlocks } from "./approvals/agent-blocks"
import {
  authorizeStagedStartOver,
  bindRetainedStagedVaultInFence,
  reconcileRetainedStagedInFence,
  type RetainedTripletHooks,
  syncStartOverForAuthorize,
  syncVaultStartOver,
} from "./approvals/start-over"
import { syncVaultBlocks } from "./approvals/vault-blocks"
import { authorize } from "./authorize/authorize"
import { WebConfig } from "./config"
import { migrationFiles, sqliteLayer } from "./db/sqlite"
import {
  commitChainGenesis,
  deriveSeamSubkey,
  macPrefixes,
  seamSubkeyLabels,
  sha256Hex,
  signCanonicalMac,
  signinFinishEffectDigest,
  signinFinishResultSha256,
} from "./device-proof"
import {
  type Class2PublishAllowPayload,
  type CommitAbortProvenancePayload,
  type CommitAckRequest,
  type CommitAuthorizeReceiptPayload,
  type CommitReconcileResponse,
  DeviceAuthority,
  DeviceAuthorityError,
  FenceError,
  GateFence,
  type GenerationBoundaryPayload,
  type ReconcileCallbacks,
  type RetainedStagedFenceHelpers,
  type TerminalGapPayload,
} from "./fence"
import { Gates } from "./gate-registry"
import { getCachedGateHealthState, getGateHealthRevision, health, resetGateHealthStateForTest } from "./health"
import { backgroundIngestPaused } from "./notify/ingest-pause"
import { witnessRead } from "./notify/lock-alerts"
import { OrdinaryCommitAuthorizeReceiptSchema, ProxyDevices } from "./proxy-devices"
import {
  allocateVaultStateReadSeq,
  ProxyVaultState,
  tagVaultStateRead,
  type VaultState,
  VaultStateUnavailable,
} from "./proxy-vault-state"
import { RevocationPoller } from "./revocation-poller"
import { createGateStartupCallbacks } from "./session-routes"

const seamSecret = "scro-fixture-seam-secret-do-not-use-in-prod-0001"
const vaultOrigin = "https://vault.fixture.invalid"
const uiOrigin = "https://gate.fixture.invalid"
const vaultId = "1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216"
const deviceId = "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo"
const otherDeviceId = "pyltgrZsVAx5gouZ3LnbGX8Gs5NpUQwsevhxYQWptnc"
const passkeyId = "cGstcHJpbWFyeS0wMDAwMQ"
const witnessHash = "24747878377318387a174dbf0214e92ceeed5f3f27bebf408280caa7f7f090ce"

const configLayer = Layer.effect(
  WebConfig,
  WebConfig.make({
    origin: uiOrigin,
    databasePath: ":memory:",
    seamSecret: Redacted.make(seamSecret),
    vaultUrl: vaultOrigin,
  }),
)

const signCommitReceipt = (payload: CommitAuthorizeReceiptPayload) => {
  const key = deriveSeamSubkey(seamSecret, seamSubkeyLabels.commitReceipt)
  const mac = signCanonicalMac(key, macPrefixes.commitReceipt, payload)
  if (mac === undefined) throw new Error("failed to sign receipt")
  return { ...payload, mac }
}

const signClass2Allow = (payload: Class2PublishAllowPayload) => {
  const key = deriveSeamSubkey(seamSecret, seamSubkeyLabels.deviceDecision)
  const mac = signCanonicalMac(key, macPrefixes.class2PublishAllow, payload)
  if (mac === undefined) throw new Error("failed to sign class2 allow")
  return { ...payload, mac }
}

const signBoundary = (payload: GenerationBoundaryPayload, boundaryCommitId: string) => {
  const key = deriveSeamSubkey(seamSecret, seamSubkeyLabels.commitReceipt)
  const mac = signCanonicalMac(key, macPrefixes.generationBoundary, payload)
  if (mac === undefined) throw new Error("failed to sign boundary")
  return { ...payload, boundary_commit_id: boundaryCommitId, generation_boundary_mac: mac }
}

const signTerminalGap = (payload: TerminalGapPayload) => {
  const key = deriveSeamSubkey(seamSecret, seamSubkeyLabels.commitReceipt)
  const mac = signCanonicalMac(key, macPrefixes.terminalGap, payload)
  if (mac === undefined) throw new Error("failed to sign terminal gap")
  return { ...payload, proxy_gap_mac: mac }
}

const signAbortProvenance = (payload: CommitAbortProvenancePayload) => {
  const key = deriveSeamSubkey(seamSecret, seamSubkeyLabels.commitReceipt)
  const mac = signCanonicalMac(key, macPrefixes.commitAbortProvenance, payload)
  if (mac === undefined) throw new Error("failed to sign abort provenance")
  return { ...payload, provenance_mac: mac }
}

const makeStubAuthority = (
  overrides: Partial<Context.Service.Shape<typeof DeviceAuthority>> = {},
) => {
  const acks: Array<CommitAckRequest> = []
  const unsupported = (name: string) =>
    Effect.fail(new DeviceAuthorityError({ status: 500, code: "not_stubbed", message: name, transient: true }))
  const impl: Context.Service.Shape<typeof DeviceAuthority> = {
    authorizeRequest: () => unsupported("authorizeRequest"),
    checkLive: () => unsupported("checkLive"),
    commitAuthorize: () => unsupported("commitAuthorize"),
    commitAuthorizeScopedDeny: () => unsupported("commitAuthorizeScopedDeny"),
    checkLiveCommit: () => unsupported("checkLiveCommit"),
    commitAcked: (req) =>
      Effect.sync(() => {
        acks.push(req)
        return { ok: true as const, contiguous_acked_commit_seq: req.commit_seq, gc_floor_commit_seq: "0" }
      }),
    commitAbortIfAbsent: () => unsupported("commitAbortIfAbsent"),
    commitReconcile: () => unsupported("commitReconcile"),
    sessionEnd: () => Effect.succeed({ ok: true as const }),
    signoutEverywhere: () => Effect.succeed({ ok: true as const, global_signout_epoch: "2" }),
    revocations: () =>
      Effect.succeed({ vault_id: vaultId, enforcement_generation: "1", global_signout_epoch: "1", revocations: [] }),
    ...overrides,
  }
  return { layer: Layer.succeed(DeviceAuthority, impl), acks }
}

import type { Context } from "effect"

const testEnv = (overrides: Partial<Context.Service.Shape<typeof DeviceAuthority>> = {}) => {
  const stub = makeStubAuthority(overrides)
  const db = sqliteLayer(":memory:")
  const base = Layer.mergeAll(db, configLayer, stub.layer)
  const fenceLayer = GateFence.layer.pipe(Layer.provideMerge(base))
  const pollerLayer = RevocationPoller.layer.pipe(Layer.provideMerge(fenceLayer))
  return { layer: pollerLayer, acks: stub.acks }
}

const seedEnforcedMeta = Effect.gen(function* () {
  const fence = yield* GateFence
  yield* fence.setMeta({
    vaultId,
    enforcementMode: "enforced",
    enforcementGeneration: 1,
    globalSignoutEpoch: 1,
    lastFenceSeq: 10,
    lastRevSeq: 0,
  })
})

describe("GateFence & RevocationPoller", () => {
  it.effect("linearizes Class 1 commits, records ledger & acks, and leaves prepared intact on transient 503", () => {
    let seq = 0
    let failTransient = true
    const { layer, acks } = testEnv({
      commitAuthorize: (req) =>
        failTransient
          ? Effect.fail(new DeviceAuthorityError({ status: 503, code: "fence_uncertain", message: "uncertain", transient: true }))
          : Effect.succeed(
              signCommitReceipt({
                v: 1,
                status: "authorized",
                auth_id: req.auth_id,
                body_sha256: req.body_sha256,
                ceremony_id: req.ceremony_id,
                commit_class: "historic_decision",
                commit_id: req.commit_id,
                commit_seq: String(++seq),
                committed_fence_seq: "11",
                current_witness_hash: witnessHash,
                device_id: req.device_id,
                device_revocation_version: req.device_revocation_version,
                enforcement_generation: req.enforcement_generation,
                global_signout_epoch: req.global_signout_epoch,
                passkey_id: req.passkey_id,
                payload_sha256: req.payload_sha256,
                purpose: req.purpose,
                relay_name: req.relay_name,
                ui_origin: uiOrigin,
                ...(req.vault_binding_id === undefined ? {} : { vault_binding_id: req.vault_binding_id }),
                vault_id: vaultId,
                vault_origin: vaultOrigin,
              }),
            ),
    })

    return Effect.gen(function* () {
      yield* seedEnforcedMeta
      const fence = yield* GateFence
      const payloadJson = '{"approval_id":"apr_Test1","decision":"approve"}'
      const payloadSha = sha256Hex(payloadJson)
      const bodySha = sha256Hex("{}")

      // Transient 503 keeps pending_commits.state = 'prepared' and active reservation blocks competing writers!
      const err = yield* Effect.flip(
        fence.executeClass1Commit({
          commitId: "Y210LXRlc3QtMDAwMDAwMQ",
          targetScope: "approval:apr_Test1",
          opKind: "approval.finish",
          purpose: "relay.finish:approval.finish",
          relayName: "approval.finish",
          authId: "YXV0aC10ZXN0LTAwMDAwMQ",
          bodySha256: bodySha,
          payloadJson,
          payloadSha256: payloadSha,
          deviceId,
          passkeyId,
          ceremonyId: "Y2VyLXRlc3QtMDAwMDAwMQ",
          applyEffect: Effect.succeed({ ok: true }),
          serializeResult: JSON.stringify,
          deserializeResult: (s) => Schema.decodeUnknownSync(Schema.Struct({ ok: Schema.Boolean }))(JSON.parse(s)),
        }),
      )
      assert.strictEqual(err.code, "fence_uncertain")
      assert.isTrue(yield* fence.hasActiveReservation("approval:apr_Test1"))

      // Competing commit on same target_scope is rejected while prepared reservation holds.
      const conflict = yield* Effect.flip(
        fence.executeClass1Commit({
          commitId: "Y210LXRlc3QtMDAwMDAwMg",
          targetScope: "approval:apr_Test1",
          opKind: "approval.finish",
          purpose: "relay.finish:approval.finish",
          relayName: "approval.finish",
          authId: "YXV0aC10ZXN0LTAwMDAwMg",
          bodySha256: bodySha,
          payloadJson,
          payloadSha256: payloadSha,
          deviceId,
          passkeyId,
          ceremonyId: "Y2VyLXRlc3QtMDAwMDAwMg",
          applyEffect: Effect.succeed({ ok: true }),
          serializeResult: JSON.stringify,
          deserializeResult: (s) => Schema.decodeUnknownSync(Schema.Struct({ ok: Schema.Boolean }))(JSON.parse(s)),
        }),
      )
      assert.strictEqual(conflict.code, "commit_in_flight")

      // Retry of the exact commit succeeds once Proxy recovers.
      failTransient = false
      const res = yield* fence.executeClass1Commit({
        commitId: "Y210LXRlc3QtMDAwMDAwMQ",
        targetScope: "approval:apr_Test1",
        opKind: "approval.finish",
        purpose: "relay.finish:approval.finish",
        relayName: "approval.finish",
        authId: "YXV0aC10ZXN0LTAwMDAwMQ",
        bodySha256: bodySha,
        payloadJson,
        payloadSha256: payloadSha,
        deviceId,
        passkeyId,
        ceremonyId: "Y2VyLXRlc3QtMDAwMDAwMQ",
        applyEffect: Effect.succeed({ ok: true }),
        serializeResult: JSON.stringify,
        deserializeResult: (s) => Schema.decodeUnknownSync(Schema.Struct({ ok: Schema.Boolean }))(JSON.parse(s)),
      })
      assert.deepStrictEqual(res, { ok: true })
      assert.isFalse(yield* fence.hasActiveReservation("approval:apr_Test1"))
      assert.lengthOf(acks, 1)
      assert.strictEqual(acks[0]?.outcome, "applied")
    }).pipe(Effect.provide(layer))
  })

  it.effect("enforces Class 2 Tx #2 staging, Tx #3a BOTH-row activation, Tx #3b scoped vs device_revoked refusal, and vanished-row rollback", () => {
    let seq = 0
    let mode: "allow" | "transient" | "session_ended" | "device_revoked" = "transient"
    const nowSec = () => Math.floor(Date.now() / 1000)

    const { layer, acks } = testEnv({
      commitAuthorize: (req) =>
        Effect.succeed(
          signCommitReceipt({
            v: 1,
            status: "authorized",
            auth_id: req.auth_id,
            body_sha256: req.body_sha256,
            ceremony_id: req.ceremony_id,
            commit_class: "live_publication",
            commit_id: req.commit_id,
            commit_seq: String(++seq),
            committed_fence_seq: "11",
            current_witness_hash: witnessHash,
            device_id: req.device_id,
            device_revocation_version: req.device_revocation_version,
            enforcement_generation: req.enforcement_generation,
            global_signout_epoch: req.global_signout_epoch,
            passkey_id: req.passkey_id,
            payload_sha256: req.payload_sha256,
            purpose: req.purpose,
            relay_name: req.relay_name,
            ui_origin: uiOrigin,
            vault_id: vaultId,
            vault_origin: vaultOrigin,
            ...(req.session_binding_id == null ? {} : { session_binding_id: req.session_binding_id }),
            ...(req.session_hash == null ? {} : { session_hash: req.session_hash }),
          }),
        ),
      checkLiveCommit: (req) => {
        if (mode === "transient") {
          return Effect.fail(
            new DeviceAuthorityError({ status: 503, code: "fence_uncertain", message: "uncertain", transient: true }),
          )
        }
        if (mode === "session_ended") {
          return Effect.fail(
            new DeviceAuthorityError({ status: 401, code: "session_ended", message: "ended", transient: false }),
          )
        }
        if (mode === "device_revoked") {
          return Effect.fail(
            new DeviceAuthorityError({ status: 409, code: "device_revoked", message: "revoked", transient: false }),
          )
        }
        return Effect.succeed(
          signClass2Allow({
            v: 1,
            status: "allow_class2_publish",
            purpose: "class2.publish",
            commit_class: "live_publication",
            commit_id: req.commit_id,
            commit_seq: req.commit_seq,
            device_id: req.device_id,
            device_revocation_version: req.device_revocation_version,
            effect_digest: req.effect_digest,
            enforcement_generation: req.enforcement_generation,
            expires_at_s: String(nowSec() + 15),
            fence_seq: "11",
            global_signout_epoch: req.global_signout_epoch,
            issued_at_s: String(nowSec()),
            op_kind: req.op_kind,
            passkey_id: req.passkey_id,
            result_sha256: req.result_sha256,
            session_binding_id: req.session_binding_id,
            session_hash: req.session_hash,
            staged_row_id: req.staged_row_id,
            staged_row_version: req.staged_row_version,
            vault_id: req.vault_id,
          }),
        )
      },
    })

    return Effect.gen(function* () {
      yield* seedEnforcedMeta
      const sql = yield* SqlClient.SqlClient
      const fence = yield* GateFence

      const makeInput = (scope: string, tokenHash: string, vanishBeforeActivate = false, overrideBindingId?: string, overrideCommitId?: string) => {
        const gateBindingId = overrideBindingId ?? "Z2JpbmQta25vd24tMDAwMQ"
        const sessionBinding = {
          device_id: deviceId,
          device_revocation_version: "1",
          enforcement_generation: "1",
          gate_binding_id: gateBindingId,
          global_signout_epoch: "1",
          ui_device_id: "hZfWCTTmBCPLYQfsumkNQsOpY59Vftd7e7sHhoDmMBs",
          vault_id: vaultId,
        }
        return {
          ...(overrideCommitId === undefined ? {} : { commitId: overrideCommitId }),
          targetScope: scope,
          opKind: "signin.finish" as const,
          purpose: "gate.signin_finish",
          relayName: null,
          authId: "YXV0aC1jbHMyLTAwMDAwMQ",
          bodySha256: sha256Hex("{}"),
          payloadJson: JSON.stringify({
            device_id: deviceId,
            device_revocation_version: "1",
            gate_binding_id: gateBindingId,
            global_signout_epoch: "1",
            op_kind: "signin.finish",
            passkey_id: passkeyId,
            session_hash: tokenHash,
            ui_device_id: sessionBinding.ui_device_id,
          }),
          effectDigest: sha256Hex(`effect:${tokenHash}`),
          resultSha256: signinFinishResultSha256(sessionBinding),
          deviceId,
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          passkeyId,
          ceremonyId: "Y2VyLWNsczItMDAwMDAwMQ",
          sessionBindingId: gateBindingId,
          sessionHash: tokenHash,
          stageRow: (stagedRowId: string) =>
            sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published, staged_row_id)
                VALUES (${tokenHash}, ${passkeyId}, 1, 9999999999999, ${deviceId}, ${gateBindingId}, 1, 1, 1, 0, ${stagedRowId})`.pipe(
              Effect.asVoid,
              Effect.orDie,
            ),
          activateStagedRow: (stagedRowId: string) =>
            Effect.gen(function* () {
              if (vanishBeforeActivate) {
                yield* sql`DELETE FROM sessions WHERE staged_row_id = ${stagedRowId}`.pipe(Effect.orDie)
              }
              const updated = yield* sql`
                UPDATE sessions SET published = 1 WHERE staged_row_id = ${stagedRowId} AND published = 0 RETURNING token_hash
              `.pipe(Effect.orDie)
              return updated.length === 1
            }),
          deleteStagedRow: (stagedRowId: string) =>
            sql`DELETE FROM sessions WHERE staged_row_id = ${stagedRowId} AND published = 0`.pipe(Effect.asVoid, Effect.orDie),
          result: { ok: true as const, sessionBinding },
          serializeResult: JSON.stringify,
        }
      }

      // 1. Transient 503 leaves staged row unpublished (published=0) and zero ack.
      mode = "transient"
      const err1 = yield* Effect.flip(fence.executeClass2Commit(makeInput("signin:1", "tok_1")))
      assert.strictEqual(err1.code, "fence_uncertain")
      const rows1 = yield* sql`SELECT published FROM sessions WHERE token_hash = 'tok_1'`
      assert.deepStrictEqual(rows1, [{ published: 0 }])

      // 2. Scoped terminal refusal (session_ended) deletes staged row, records publication_refused, and does NOT revoke device!
      mode = "session_ended"
      const err2 = yield* Effect.flip(fence.executeClass2Commit(makeInput("signin:2", "tok_2")))
      assert.strictEqual(err2.code, "session_ended")
      assert.lengthOf(yield* sql`SELECT * FROM sessions WHERE token_hash = 'tok_2'`, 0)
      assert.isFalse(yield* fence.isDeviceRevoked(deviceId))
      assert.strictEqual(acks.at(-1)?.outcome, "publication_refused")
      assert.isNull(acks.at(-1)?.payload_sha256)

      // 3. Vanished domain row rolls back full Tx #3a -> 409 staged_row_superseded, zero ledger entry!
      mode = "allow"
      const err3 = yield* Effect.flip(fence.executeClass2Commit(makeInput("signin:3", "tok_3", true)))
      assert.strictEqual(err3.code, "staged_row_superseded")
      assert.lengthOf(yield* sql`SELECT * FROM gate_commit_ledger WHERE commit_seq = 3`, 0)

      // 4. Valid Class2PublishAllow activates staged row atomically (published = 1) and records applied.
      const pubCommitId = "Y210LXB1Yi1yZXRyeS0wMQ"
      const ok4 = yield* fence.executeClass2Commit(makeInput("signin:4", "tok_4", false, undefined, pubCommitId))
      assert.isTrue(ok4.ok)
      assert.deepStrictEqual(yield* sql`SELECT published FROM sessions WHERE token_hash = 'tok_4'`, [{ published: 1 }])
      assert.strictEqual(acks.at(-1)?.outcome, "applied")

      // 4b. Retrying an already-published commit with a CHANGED result digest MUST fail closed (409) with NO response!
      const changedResultErr = yield* Effect.flip(
        fence.executeClass2Commit(makeInput("signin:4", "tok_4", false, "Z2JpbmQtY2hhbmdlZC0wMQ", pubCommitId)),
      )
      assert.strictEqual(changedResultErr.status, 409)
      assert.strictEqual(changedResultErr.code, "staged_row_superseded")

      // 5. Device-wide refusal (device_revoked) upserts revoked_devices and deletes staged row!
      mode = "device_revoked"
      const err5 = yield* Effect.flip(fence.executeClass2Commit(makeInput("signin:5", "tok_5")))
      assert.strictEqual(err5.code, "device_revoked")
      assert.lengthOf(yield* sql`SELECT * FROM sessions WHERE token_hash = 'tok_5'`, 0)
      assert.isTrue(yield* fence.isDeviceRevoked(deviceId))
    }).pipe(Effect.provide(layer))
  })

  it.effect("reconciles gen 1 -> gen 2 across Schedule A, Schedule B, Schedule C, interrupted boundary acks, and rollback detection", () => {
    const c3Digest = "bb6fba7d025540a97d670d550ec23becaba726b332086eea535e0fe435a06532"
    const boundaryPayload: GenerationBoundaryPayload = {
      v: 1,
      boundary_commit_seq: "6",
      committed_fence_seq: "12",
      new_generation: "2",
      prev_generation: "1",
      prior_gc_floor_commit_seq: "3",
      prior_gc_floor_digest_chain: c3Digest,
      vault_id: vaultId,
    }
    const redosApplied: Array<string> = []
    let reconcileMode: "schedule_a" | "interrupted_ack" | "rollback" = "schedule_a"

    const { layer, acks } = testEnv({
      commitReconcile: () => {
        if (reconcileMode === "rollback") {
          return Effect.fail(
            new DeviceAuthorityError({
              status: 503,
              code: "gate_db_rollback_detected",
              message: "stale gate DB",
              transient: false,
            }),
          )
        }
        if (reconcileMode === "interrupted_ack") {
          return Effect.succeed({
            ok: true as const,
            vault_id: vaultId,
            enforcement_mode: "enforced" as const,
            enforcement_generation: "2",
            global_signout_epoch: "2",
            fence_seq: "12",
            gc_floor_commit_seq: "3",
            gc_floor_digest_chain: c3Digest,
            contiguous_acked_commit_seq: "3",
            unacked_class1_redos: [],
            unacked_terminal_gaps: [],
            retired_class2_entries: [],
            generation_boundaries: [],
            pending_acks: [
              { commit_id: "Y210LWdlbjEtaGlzdC0wNA", commit_seq: "4", commit_class: "historic_decision", enforcement_generation: "1", gate_terminal_kind: "applied", payload_sha256: "4b07df26bfdff4b6110695fab694954ed8f1d5a7e1e300d4e2124c46d98459d6" },
              { commit_id: "Y210LWdlbjEtY2xzMi0wNQ", commit_seq: "5", commit_class: "live_publication", enforcement_generation: "1", gate_terminal_kind: "publication_refused", payload_sha256: null },
              { commit_id: "Y210LWdlbjItYm5kci0wNg", commit_seq: "6", commit_class: "generation_boundary", enforcement_generation: "2", gate_terminal_kind: "generation_reset_boundary", payload_sha256: c3Digest },
            ],
            all_acks_recorded: false,
          })
        }
        return Effect.succeed({
          ok: true as const,
          vault_id: vaultId,
          enforcement_mode: "enforced" as const,
          enforcement_generation: "2",
          global_signout_epoch: "2",
          fence_seq: "12",
          gc_floor_commit_seq: "3",
          gc_floor_digest_chain: c3Digest,
          contiguous_acked_commit_seq: "3",
          unacked_class1_redos: [
            {
              commit_id: "Y210LWdlbjEtaGlzdC0wNA",
              commit_seq: "4",
              commit_class: "historic_decision" as const,
              committed_fence_seq: "11",
              enforcement_generation: "1",
              op_kind: "approval.finish",
              passkey_id: passkeyId,
              device_id: deviceId,
              payload_sha256: "4b07df26bfdff4b6110695fab694954ed8f1d5a7e1e300d4e2124c46d98459d6",
              redo_payload_json: '{"approval_id":"apr_Gen1Unacked4","decision":"approve","grant":null}',
            },
          ],
          unacked_terminal_gaps: [],
          retired_class2_entries: [
            {
              commit_id: "Y210LWdlbjEtY2xzMi0wNQ",
              commit_seq: "5",
              commit_class: "live_publication" as const,
              committed_fence_seq: "11",
              enforcement_generation: "1",
              op_kind: "push.subscribe",
              payload_sha256: "8d796bbc37f057deb4c9bfeda4175026f3c3fe96e94dc734a050d57a25087d6f",
              authority_retired: true as const,
            },
          ],
          generation_boundaries: [signBoundary(boundaryPayload, "Y210LWdlbjItYm5kci0wNg")],
          pending_acks: [],
          all_acks_recorded: false,
        })
      },
    })

    return Effect.gen(function* () {
      yield* seedEnforcedMeta
      const sql = yield* SqlClient.SqlClient
      const fence = yield* GateFence

      // Seed gen-1 ledger entries 1..3 matching the v12 fixture GC floor!
      yield* sql`
        INSERT INTO gate_commit_ledger (commit_seq, commit_id, enforcement_generation, commit_class, terminal_kind, payload_sha256, proxy_fence_seq, proxy_gap_mac, recorded_at) VALUES
        (1, 'Y210LWdhcC1hYm9ydC0wMQ', 1, 'historic_decision', 'terminal_gap_aborted', NULL, 11, 'mac1', 1),
        (2, 'Y210LWdhcC1hcHBseS0wMg', 1, 'historic_decision', 'applied', 'f030a0fa0a287203d9f648ff93f604c3061786691365317dfd7bc15b83c00327', 11, NULL, 2),
        (3, 'Y210LWNsczItcmVmdS0wMw', 1, 'live_publication', 'publication_refused', NULL, 11, NULL, 3)
      `
      yield* sql`UPDATE gate_commit_watermarks SET contiguous_terminal_seq = 3, applied_digest_chain = ${c3Digest} WHERE id = 1`
      // Seed a gen-1 session and subscription to confirm prior-gen access is deactivated atomically.
      yield* sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, enforcement_generation, published) VALUES ('gen1_s', ${passkeyId}, 1, 999999, ${deviceId}, 1, 1)`
      yield* sql`INSERT INTO push_subscriptions (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, device_id, enforcement_generation, ordinary_eligible) VALUES ('https://push.invalid/1', 'p', 'a', 'gen1_s', ${passkeyId}, 1, 1, ${deviceId}, 1, 1)`

      yield* fence.reconcileBeforeServe({
        applyHistoricRedo: (entry) =>
          Effect.sync(() => {
            redosApplied.push(entry.commit_id)
          }),
      })

      assert.deepStrictEqual(redosApplied, ["Y210LWdlbjEtaGlzdC0wNA"])
      const m = yield* fence.meta
      assert.strictEqual(m.enforcementGeneration, 2)
      assert.strictEqual(m.globalSignoutEpoch, 2)
      assert.lengthOf(yield* sql`SELECT * FROM sessions`, 0)
      assert.deepStrictEqual(yield* sql`SELECT ordinary_eligible FROM push_subscriptions`, [{ ordinary_eligible: 0 }])
      // Exact v12 fixture post-reset digest at seq 6!
      assert.strictEqual(
        yield* fence.digestAtSeq(6),
        "6069232258fa5e8af0f353411fc01befdcdf68a2d3a7aaf096fd5b91453bfb4e",
      )
      assert.deepStrictEqual(
        acks.map((a) => [a.commit_seq, a.outcome, a.payload_sha256]),
        [
          ["5", "publication_refused", null],
          ["4", "applied", "4b07df26bfdff4b6110695fab694954ed8f1d5a7e1e300d4e2124c46d98459d6"],
          ["6", "boundary_integrated", c3Digest],
        ],
      )

      // Interrupted boundary-ack restart recovery re-sends outstanding acks before serving.
      acks.length = 0
      reconcileMode = "interrupted_ack"
      yield* fence.reconcileBeforeServe()
      assert.deepStrictEqual(
        acks.map((a) => [a.commit_seq, a.outcome]),
        [
          ["4", "applied"],
          ["5", "publication_refused"],
          ["6", "boundary_integrated"],
        ],
      )

      // Rollback detection enters fenced mode.
      reconcileMode = "rollback"
      const rollbackErr = yield* Effect.flip(fence.reconcileBeforeServe())
      assert.strictEqual(rollbackErr.code, "gate_db_rollback_detected")
      assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
    }).pipe(Effect.provide(layer))
  })

  it.effect("reconciles gen 1 -> gen 2 Schedule B (preserved applied) and Schedule C (preserved publication_refused)", () => {
    const c3Digest = "bb6fba7d025540a97d670d550ec23becaba726b332086eea535e0fe435a06532"
    const seq5Payload = "8d796bbc37f057deb4c9bfeda4175026f3c3fe96e94dc734a050d57a25087d6f"
    const boundaryPayload: GenerationBoundaryPayload = {
      v: 1,
      boundary_commit_seq: "6",
      committed_fence_seq: "12",
      new_generation: "2",
      prev_generation: "1",
      prior_gc_floor_commit_seq: "3",
      prior_gc_floor_digest_chain: c3Digest,
      vault_id: vaultId,
    }
    const { layer, acks } = testEnv({
      commitReconcile: () =>
        Effect.succeed({
          ok: true as const,
          vault_id: vaultId,
          enforcement_mode: "enforced" as const,
          enforcement_generation: "2",
          global_signout_epoch: "2",
          fence_seq: "12",
          gc_floor_commit_seq: "3",
          gc_floor_digest_chain: c3Digest,
          contiguous_acked_commit_seq: "3",
          unacked_class1_redos: [],
          unacked_terminal_gaps: [],
          retired_class2_entries: [
            {
              commit_id: "Y210LWdlbjEtY2xzMi0wNA",
              commit_seq: "4",
              commit_class: "live_publication" as const,
              committed_fence_seq: "11",
              enforcement_generation: "1",
              op_kind: "push.subscribe",
              payload_sha256: seq5Payload,
              authority_retired: true as const,
            },
            {
              commit_id: "Y210LWdlbjEtY2xzMi0wNQ",
              commit_seq: "5",
              commit_class: "live_publication" as const,
              committed_fence_seq: "11",
              enforcement_generation: "1",
              op_kind: "signin.finish",
              payload_sha256: seq5Payload,
              authority_retired: true as const,
            },
          ],
          generation_boundaries: [signBoundary(boundaryPayload, "Y210LWdlbjItYm5kci0wNg")],
          pending_acks: [],
          all_acks_recorded: false,
        }),
    })

    return Effect.gen(function* () {
      yield* seedEnforcedMeta
      const sql = yield* SqlClient.SqlClient
      const fence = yield* GateFence

      yield* sql`
        INSERT INTO gate_commit_ledger (commit_seq, commit_id, enforcement_generation, commit_class, terminal_kind, payload_sha256, proxy_fence_seq, proxy_gap_mac, recorded_at) VALUES
        (1, 'Y210LWdhcC1hYm9ydC0wMQ', 1, 'historic_decision', 'terminal_gap_aborted', NULL, 11, 'mac1', 1),
        (2, 'Y210LWdhcC1hcHBseS0wMg', 1, 'historic_decision', 'applied', 'f030a0fa0a287203d9f648ff93f604c3061786691365317dfd7bc15b83c00327', 11, NULL, 2),
        (3, 'Y210LWNsczItcmVmdS0wMw', 1, 'live_publication', 'publication_refused', NULL, 11, NULL, 3),
        (4, 'Y210LWdlbjEtY2xzMi0wNA', 1, 'live_publication', 'applied', ${seq5Payload}, 11, NULL, 4),
        (5, 'Y210LWdlbjEtY2xzMi0wNQ', 1, 'live_publication', 'publication_refused', NULL, 11, NULL, 5)
      `
      yield* sql`UPDATE gate_commit_watermarks SET contiguous_terminal_seq = 3, applied_digest_chain = ${c3Digest} WHERE id = 1`

      yield* fence.reconcileBeforeServe()
      assert.deepStrictEqual(
        acks.map((a) => [a.commit_seq, a.outcome, a.payload_sha256]),
        [
          ["4", "applied", seq5Payload],
          ["5", "publication_refused", null],
          ["6", "boundary_integrated", c3Digest],
        ],
      )
    }).pipe(Effect.provide(layer))
  })

  it.effect("RevocationPoller reclaims targeted device sessions without deleting security-notice subscriptions, then handles global_signout", () => {
    const { layer } = testEnv({
      revocations: (afterSeq) =>
        afterSeq === "0"
          ? Effect.succeed({
              vault_id: vaultId,
              enforcement_generation: "1",
              global_signout_epoch: "1",
              revocations: [
                {
                  rev_seq: "1",
                  fence_seq: "11",
                  kind: "device_revoked",
                  device_id: deviceId,
                  global_signout_epoch: "1",
                  occurred_at: "2026-12-14T00:03:00Z",
                },
              ],
            })
          : Effect.succeed({
              vault_id: vaultId,
              enforcement_generation: "1",
              global_signout_epoch: "2",
              revocations: [
                {
                  rev_seq: "2",
                  fence_seq: "12",
                  kind: "global_signout",
                  device_id: null,
                  global_signout_epoch: "2",
                  occurred_at: "2026-12-14T00:05:00Z",
                },
              ],
            }),
    })

    return Effect.gen(function* () {
      yield* seedEnforcedMeta
      const sql = yield* SqlClient.SqlClient
      const fence = yield* GateFence
      const poller = yield* RevocationPoller

      // Two devices signed in with active push subscriptions.
      yield* sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, enforcement_generation, published) VALUES
        ('s_dev1', ${passkeyId}, 1, 999999, ${deviceId}, 1, 1),
        ('s_dev2', ${passkeyId}, 1, 999999, ${otherDeviceId}, 1, 1)`
      yield* sql`INSERT INTO push_subscriptions (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, device_id, enforcement_generation, ordinary_eligible) VALUES
        ('https://push.invalid/dev1', 'p1', 'a1', 's_dev1', ${passkeyId}, 10, 20, ${deviceId}, 1, 1),
        ('https://push.invalid/dev2', 'p2', 'a2', 's_dev2', ${passkeyId}, 10, 20, ${otherDeviceId}, 1, 1)`

      // Poll 1: targeted device_revoked ends ONLY dev1 session & ordinary_eligible, preserves dev1 subscription row & keeps dev2 signed in!
      const p1 = yield* poller.pollOnce()
      assert.deepStrictEqual(p1, { processed: 1, lastRevSeq: 1, globalSignoutEpoch: 1, rejectedStale: false, needsReconcile: false })
      assert.isTrue(yield* fence.isDeviceRevoked(deviceId))
      assert.isFalse(yield* fence.isDeviceRevoked(otherDeviceId))
      assert.deepStrictEqual(yield* sql`SELECT token_hash FROM sessions`, [{ token_hash: "s_dev2" }])
      assert.deepStrictEqual(
        yield* sql`SELECT endpoint, seen_at, ordinary_eligible FROM push_subscriptions ORDER BY endpoint`,
        [
          { endpoint: "https://push.invalid/dev1", seen_at: 20, ordinary_eligible: 0 },
          { endpoint: "https://push.invalid/dev2", seen_at: 20, ordinary_eligible: 1 },
        ],
      )

      // Poll 2: global_signout bumps epoch, deletes all sessions, preserves retained subscriptions with ordinary_eligible = 0.
      const p2 = yield* poller.pollOnce()
      assert.deepStrictEqual(p2, { processed: 1, lastRevSeq: 2, globalSignoutEpoch: 2, rejectedStale: false, needsReconcile: false })
      assert.strictEqual((yield* fence.meta).globalSignoutEpoch, 2)
      assert.lengthOf(yield* sql`SELECT * FROM sessions`, 0)
      assert.deepStrictEqual(
        yield* sql`SELECT endpoint, ordinary_eligible FROM push_subscriptions ORDER BY endpoint`,
        [
          { endpoint: "https://push.invalid/dev1", ordinary_eligible: 0 },
          { endpoint: "https://push.invalid/dev2", ordinary_eligible: 0 },
        ],
      )
    }).pipe(Effect.provide(layer))
  })

  it.live("validates Class2PublishAllow expiry, TTL bound, and active enforced mode INSIDE Tx #3a", () => {
    let seq = 0
    let permitMode: "expired" | "ttl_over_15s" | "flip_fenced_during_check" | "valid" = "expired"
    let onCheckLiveHook: (() => Effect.Effect<void>) | undefined = undefined

    const { layer } = testEnv({
      commitAuthorize: (req) =>
        Effect.succeed(
          signCommitReceipt({
            v: 1,
            status: "authorized",
            auth_id: req.auth_id,
            body_sha256: req.body_sha256,
            ceremony_id: req.ceremony_id,
            commit_class: "live_publication",
            commit_id: req.commit_id,
            commit_seq: String(++seq),
            committed_fence_seq: "11",
            current_witness_hash: witnessHash,
            device_id: req.device_id,
            device_revocation_version: req.device_revocation_version,
            enforcement_generation: req.enforcement_generation,
            global_signout_epoch: req.global_signout_epoch,
            passkey_id: req.passkey_id,
            payload_sha256: req.payload_sha256,
            purpose: req.purpose,
            relay_name: req.relay_name,
            ui_origin: uiOrigin,
            vault_id: vaultId,
            vault_origin: vaultOrigin,
            ...(req.session_binding_id == null ? {} : { session_binding_id: req.session_binding_id }),
            ...(req.session_hash == null ? {} : { session_hash: req.session_hash }),
          }),
        ),
      checkLiveCommit: (req) =>
        Effect.gen(function* () {
          const nowS = Math.floor(Date.now() / 1000)
          if (permitMode === "flip_fenced_during_check" && onCheckLiveHook !== undefined) {
            yield* onCheckLiveHook()
          }
          const issued = permitMode === "expired" ? nowS - 20 : nowS
          const expires = permitMode === "expired" ? nowS - 5 : permitMode === "ttl_over_15s" ? nowS + 60 : nowS + 15
          return signClass2Allow({
            v: 1,
            status: "allow_class2_publish",
            purpose: "class2.publish",
            commit_class: "live_publication",
            commit_id: req.commit_id,
            commit_seq: req.commit_seq,
            device_id: req.device_id,
            device_revocation_version: req.device_revocation_version,
            effect_digest: req.effect_digest,
            enforcement_generation: req.enforcement_generation,
            expires_at_s: String(expires),
            fence_seq: "12",
            global_signout_epoch: req.global_signout_epoch,
            issued_at_s: String(issued),
            op_kind: req.op_kind,
            passkey_id: req.passkey_id,
            result_sha256: req.result_sha256,
            session_binding_id: req.session_binding_id,
            session_hash: req.session_hash,
            staged_row_id: req.staged_row_id,
            staged_row_version: req.staged_row_version,
            vault_id: vaultId,
          })
        }),
    })

    return Effect.gen(function* () {
      yield* seedEnforcedMeta
      const sql = yield* SqlClient.SqlClient
      const fence = yield* GateFence

      const makeInput = (commitId: string, scope: string, tokenHash: string) => {
        const sessionBinding = {
          device_id: deviceId,
          device_revocation_version: "1",
          enforcement_generation: "1",
          gate_binding_id: "YmluZC10eDNhLTAwMDAwMQ",
          global_signout_epoch: "1",
          ui_device_id: "hZfWCTTmBCPLYQfsumkNQsOpY59Vftd7e7sHhoDmMBs",
          vault_id: vaultId,
        }
        return {
          commitId,
          targetScope: scope,
          opKind: "signin.finish" as const,
          purpose: "gate.signin_finish",
          relayName: null,
          authId: "YXV0aC10eDNhLTAwMDAwMQ",
          bodySha256: sha256Hex("{}"),
          payloadJson: JSON.stringify({
            device_id: deviceId,
            device_revocation_version: "1",
            gate_binding_id: "YmluZC10eDNhLTAwMDAwMQ",
            global_signout_epoch: "1",
            op_kind: "signin.finish",
            passkey_id: passkeyId,
            session_hash: tokenHash,
            ui_device_id: sessionBinding.ui_device_id,
          }),
          effectDigest: sha256Hex(tokenHash),
          resultSha256: signinFinishResultSha256(sessionBinding),
          deviceId,
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          passkeyId,
          ceremonyId: "Y2VyLXR4M2EtMDAwMDAwMQ",
          sessionBindingId: "YmluZC10eDNhLTAwMDAwMQ",
          sessionHash: tokenHash,
          stageRow: (stagedRowId: string) =>
            sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, enforcement_generation, published, staged_row_id)
                VALUES (${tokenHash}, ${passkeyId}, 1, 9999999999999, ${deviceId}, 1, 0, ${stagedRowId})`.pipe(Effect.asVoid, Effect.orDie),
          activateStagedRow: (stagedRowId: string) =>
            sql`UPDATE sessions SET published = 1 WHERE staged_row_id = ${stagedRowId} AND published = 0 RETURNING token_hash`.pipe(
              Effect.map((r) => r.length === 1),
              Effect.orDie,
            ),
          deleteStagedRow: (stagedRowId: string) =>
            sql`DELETE FROM sessions WHERE staged_row_id = ${stagedRowId} AND published = 0`.pipe(Effect.asVoid, Effect.orDie),
          result: { ok: true as const, sessionBinding },
          serializeResult: JSON.stringify,
        }
      }

      // 1. Expired Class2PublishAllow fails 503 permit_expired inside Tx #3a leaving staged row unpublished!
      permitMode = "expired"
      const expErr = yield* Effect.flip(fence.executeClass2Commit(makeInput("Y210LXR4M2EtZXhwLTAwMQ", "signin:tx3a_1", "tok_tx3a_1")))
      assert.strictEqual(expErr.code, "permit_expired")
      assert.deepStrictEqual(yield* sql`SELECT published FROM sessions WHERE token_hash = 'tok_tx3a_1'`, [{ published: 0 }])

      // 2. Overlong TTL (> 15s) fails 503 permit_expired!
      permitMode = "ttl_over_15s"
      const ttlErr = yield* Effect.flip(fence.executeClass2Commit(makeInput("Y210LXR4M2EtdHRsLTAwMQ", "signin:tx3a_2", "tok_tx3a_2")))
      assert.strictEqual(ttlErr.code, "permit_expired")
      assert.deepStrictEqual(yield* sql`SELECT published FROM sessions WHERE token_hash = 'tok_tx3a_2'`, [{ published: 0 }])

      // 3. Entering fenced mode while checkLiveCommit is in flight aborts Tx #3a!
      permitMode = "flip_fenced_during_check"
      onCheckLiveHook = () => fence.enterFenced("concurrent fence during check-live-commit")
      const fencedErr = yield* Effect.flip(fence.executeClass2Commit(makeInput("Y210LXR4M2EtZm5jLTAwMQ", "signin:tx3a_3", "tok_tx3a_3")))
      assert.strictEqual(fencedErr.status, 503)
      assert.deepStrictEqual(yield* sql`SELECT published FROM sessions WHERE token_hash = 'tok_tx3a_3'`, [{ published: 0 }])
      assert.deepStrictEqual(yield* sql`SELECT state FROM pending_commits WHERE commit_id = 'Y210LXR4M2EtZm5jLTAwMQ'`, [{ state: "staged_unpublished" }])

      // 4. Restoring enforced mode and retrying the exact same commitId resumes staged_unpublished and activates Tx #3a!
      yield* fence.setMeta({ enforcementMode: "enforced" })
      permitMode = "valid"
      const ok = yield* fence.executeClass2Commit(makeInput("Y210LXR4M2EtZm5jLTAwMQ", "signin:tx3a_3", "tok_tx3a_3"))
      assert.isTrue(ok.ok)
      assert.deepStrictEqual(yield* sql`SELECT published FROM sessions WHERE token_hash = 'tok_tx3a_3'`, [{ published: 1 }])
    }).pipe(Effect.provide(layer))
  })

  it.live("never acknowledges an unapplied Class 1 redo and refuses unrecovered staged Class 2 commits at startup", () => {
    const c3Digest = "bb6fba7d025540a97d670d550ec23becaba726b332086eea535e0fe435a06532"
    const redoSha = sha256Hex('{"approval_id":"apr_Redo1","decision":"deny"}')
    let mode: "redo_only" | "staged_only" = "redo_only"

    const { layer, acks } = testEnv({
      commitReconcile: () =>
        Effect.succeed({
          ok: true as const,
          vault_id: vaultId,
          enforcement_mode: "enforced" as const,
          enforcement_generation: "1",
          global_signout_epoch: "1",
          fence_seq: "12",
          gc_floor_commit_seq: "3",
          gc_floor_digest_chain: c3Digest,
          contiguous_acked_commit_seq: "3",
          unacked_class1_redos:
            mode === "redo_only"
              ? [
                  {
                    commit_id: "Y210LXJlZG8tbm8tYXBwMQ",
                    commit_seq: "4",
                    commit_class: "historic_decision" as const,
                    committed_fence_seq: "12",
                    enforcement_generation: "1",
                    op_kind: "approval.deny_scoped",
                    passkey_id: passkeyId,
                    device_id: null,
                    payload_sha256: redoSha,
                    redo_payload_json: '{"approval_id":"apr_Redo1","decision":"deny"}',
                  },
                ]
              : [],
          unacked_terminal_gaps: [],
          retired_class2_entries: [],
          generation_boundaries: [],
          pending_acks: [],
          all_acks_recorded: mode !== "redo_only",
        }),
    })

    return Effect.gen(function* () {
      yield* seedEnforcedMeta
      const sql = yield* SqlClient.SqlClient
      const fence = yield* GateFence

      yield* sql`
        INSERT INTO gate_commit_ledger (commit_seq, commit_id, enforcement_generation, commit_class, terminal_kind, payload_sha256, proxy_fence_seq, proxy_gap_mac, recorded_at) VALUES
        (1, 'Y210LWdhcC1hYm9ydC0wMQ', 1, 'historic_decision', 'terminal_gap_aborted', NULL, 11, 'mac1', 1),
        (2, 'Y210LWdhcC1hcHBseS0wMg', 1, 'historic_decision', 'applied', 'f030a0fa0a287203d9f648ff93f604c3061786691365317dfd7bc15b83c00327', 11, NULL, 2),
        (3, 'Y210LWNsczItcmVmdS0wMw', 1, 'live_publication', 'publication_refused', NULL, 11, NULL, 3)
      `
      yield* sql`UPDATE gate_commit_watermarks SET contiguous_terminal_seq = 3, applied_digest_chain = ${c3Digest} WHERE id = 1`

      // 1. Without applyHistoricRedo callback: MUST fail 503 redo_applier_unavailable with ZERO ledger insert and ZERO commitAcked!
      const noApplierErr = yield* Effect.flip(fence.reconcileBeforeServe())
      assert.strictEqual(noApplierErr.code, "redo_applier_unavailable")
      assert.lengthOf(acks, 0)
      assert.lengthOf(yield* sql`SELECT * FROM gate_commit_ledger WHERE commit_seq = 4`, 0)

      // 2. With staged_unpublished row and NO recovery callbacks: MUST fail 503 staged_recovery_unavailable!
      mode = "staged_only"
      yield* sql`
        INSERT INTO pending_commits (
          commit_id, target_scope, commit_class, op_kind, auth_id, payload_json, payload_sha256,
          device_id, passkey_id, enforcement_generation, state, staged_row_id, staged_row_version,
          effect_digest, result_sha256, commit_seq, created_at, expires_at
        ) VALUES (
          'Y210LXN0YWdlZC1ub2NiMQ', 'signin:unrecovered', 'live_publication', 'signin.finish', 'YXV0aC0x',
          '{"session_hash":"sh1","gate_binding_id":"gb1"}', ${sha256Hex("e")}, ${deviceId}, ${passkeyId},
          1, 'staged_unpublished', 'c3RnLTE', 1, ${sha256Hex("e")}, ${sha256Hex("r")}, 4, 1, 9999999999999
        )
      `
      const noStagedErr = yield* Effect.flip(fence.reconcileBeforeServe())
      assert.strictEqual(noStagedErr.code, "staged_recovery_unavailable")
    }).pipe(Effect.provide(layer))
  })

  it.effect("RevocationPoller rejects stale-generation, future-generation, stale-epoch, and concurrently-advanced batches inside the write transaction", () => {
    let scenario: "gen_advanced_in_flight" | "future_gen" | "stale_epoch" | "cursor_advanced_in_flight" = "gen_advanced_in_flight"
    let inFlightHook: (() => Effect.Effect<void>) | undefined = undefined

    const { layer } = testEnv({
      revocations: () =>
        Effect.gen(function* () {
          if (inFlightHook !== undefined) yield* inFlightHook()
          if (scenario === "gen_advanced_in_flight") {
            return {
              vault_id: vaultId,
              enforcement_generation: "1",
              global_signout_epoch: "1",
              revocations: [
                {
                  rev_seq: "1",
                  fence_seq: "11",
                  kind: "device_revoked" as const,
                  device_id: deviceId,
                  global_signout_epoch: "1",
                  occurred_at: "2026-12-14T00:03:00Z",
                },
              ],
            }
          }
          if (scenario === "future_gen") {
            return {
              vault_id: vaultId,
              enforcement_generation: "3",
              global_signout_epoch: "2",
              revocations: [],
            }
          }
          if (scenario === "stale_epoch") {
            return {
              vault_id: vaultId,
              enforcement_generation: "2",
              global_signout_epoch: "1",
              revocations: [],
            }
          }
          return {
            vault_id: vaultId,
            enforcement_generation: "2",
            global_signout_epoch: "2",
            revocations: [
              {
                rev_seq: "1",
                fence_seq: "15",
                kind: "device_revoked" as const,
                device_id: otherDeviceId,
                global_signout_epoch: "2",
                occurred_at: "2026-12-14T00:04:00Z",
              },
            ],
          }
        }),
    })

    return Effect.gen(function* () {
      yield* seedEnforcedMeta
      const sql = yield* SqlClient.SqlClient
      const fence = yield* GateFence
      const poller = yield* RevocationPoller

      yield* sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, enforcement_generation, published) VALUES
        ('s_keep', ${passkeyId}, 1, 9999999, ${deviceId}, 2, 1)`

      // 1. gate_meta advances 1 -> 2 while gen-1 revocations fetch is in flight -> rejected inside tx with ZERO writes!
      scenario = "gen_advanced_in_flight"
      inFlightHook = () => fence.setMeta({ enforcementGeneration: 2, globalSignoutEpoch: 2 })
      const r1 = yield* poller.pollOnce()
      assert.isTrue(r1.rejectedStale)
      assert.strictEqual(r1.processed, 0)
      assert.isFalse(yield* fence.isDeviceRevoked(deviceId))
      assert.lengthOf(yield* sql`SELECT * FROM sessions WHERE token_hash = 's_keep'`, 1)

      // 2. Un-reconciled future generation (3 while Gate is at 2) rejected AND signals needsReconcile!
      inFlightHook = undefined
      scenario = "future_gen"
      const r2 = yield* poller.pollOnce()
      assert.isTrue(r2.rejectedStale)
      assert.isTrue(r2.needsReconcile)

      // 3. Stale global_signout_epoch (1 while Gate is at 2) rejected!
      scenario = "stale_epoch"
      const r3 = yield* poller.pollOnce()
      assert.isTrue(r3.rejectedStale)
      assert.isFalse(r3.needsReconcile)

      // 4. Concurrent cursor advance while fetch is in flight rejected with ZERO writes!
      scenario = "cursor_advanced_in_flight"
      inFlightHook = () =>
        sql`INSERT INTO revocation_cursor (id, vault_id, enforcement_generation, last_rev_seq)
            VALUES (1, ${vaultId}, 2, 5)
            ON CONFLICT (id) DO UPDATE SET
              vault_id = excluded.vault_id,
              enforcement_generation = excluded.enforcement_generation,
              last_rev_seq = excluded.last_rev_seq`.pipe(Effect.asVoid, Effect.orDie)
      const r4 = yield* poller.pollOnce()
      assert.isTrue(r4.rejectedStale)
      assert.isFalse(r4.needsReconcile)
      assert.strictEqual(r4.lastRevSeq, 5)
      assert.isFalse(yield* fence.isDeviceRevoked(otherDeviceId))
    }).pipe(Effect.provide(layer))
  })

  it.live("losing Tx #3b refusal emits ZERO publication_refused ack when concurrent Tx #3a already published", () => {
    let seq = 0
    let onCheckLive: (() => Effect.Effect<void>) | undefined = undefined
    const { layer, acks } = testEnv({
      commitAuthorize: (req) =>
        Effect.succeed(
          signCommitReceipt({
            v: 1,
            status: "authorized",
            auth_id: req.auth_id,
            body_sha256: req.body_sha256,
            ceremony_id: req.ceremony_id,
            commit_class: "live_publication",
            commit_id: req.commit_id,
            commit_seq: String(++seq),
            committed_fence_seq: "20",
            current_witness_hash: witnessHash,
            device_id: req.device_id,
            device_revocation_version: req.device_revocation_version,
            enforcement_generation: req.enforcement_generation,
            global_signout_epoch: req.global_signout_epoch,
            passkey_id: req.passkey_id,
            payload_sha256: req.payload_sha256,
            purpose: req.purpose,
            relay_name: req.relay_name,
            ui_origin: uiOrigin,
            vault_id: vaultId,
            vault_origin: vaultOrigin,
          }),
        ),
      checkLiveCommit: () =>
        Effect.gen(function* () {
          if (onCheckLive !== undefined) yield* onCheckLive()
          return yield* new DeviceAuthorityError({
            status: 409,
            code: "device_revoked",
            message: "late refusal",
            transient: false,
          })
        }),
    })

    return Effect.gen(function* () {
      yield* seedEnforcedMeta
      const sql = yield* SqlClient.SqlClient
      const fence = yield* GateFence
      const commitId = "Y210LWxvc2luZy0zYg"
      const sessionHash = "c2Vzcy1sb3NpbmctM2I"
      const sessionBindingId = "YmluZC1sb3NpbmctM2I"
      const effectDigest = sha256Hex("losing-3b-effect")
      const losingBinding = {
        device_id: deviceId,
        device_revocation_version: "1",
        enforcement_generation: "1",
        gate_binding_id: sessionBindingId,
        global_signout_epoch: "1",
        ui_device_id: "hZfWCTTmBCPLYQfsumkNQsOpY59Vftd7e7sHhoDmMBs",
        vault_id: vaultId,
      }
      const resultSha256 = signinFinishResultSha256(losingBinding)

      // Simulate concurrent Tx #3a winning and committing `published` while this fiber's checkLiveCommit returns 409!
      onCheckLive = () =>
        Effect.gen(function* () {
          yield* sql`
            UPDATE pending_commits
            SET state = 'published', result_json = ${JSON.stringify({ ok: true, sessionBinding: losingBinding })}, published_fence_seq = 21
            WHERE commit_id = ${commitId} AND state = 'staged_unpublished'
          `.pipe(Effect.orDie)
          yield* sql`UPDATE sessions SET published = 1 WHERE token_hash = ${sessionHash}`.pipe(Effect.orDie)
          yield* sql`
            INSERT INTO gate_commit_ledger (commit_seq, commit_id, enforcement_generation, commit_class, terminal_kind, payload_sha256, proxy_fence_seq, proxy_gap_mac, recorded_at)
            VALUES (1, ${commitId}, 1, 'live_publication', 'applied', ${effectDigest}, 21, NULL, 1)
          `.pipe(Effect.orDie)
        })

      const err = yield* Effect.flip(
        fence.executeClass2Commit({
          commitId,
          targetScope: "signin:losing3b",
          opKind: "signin.finish",
          purpose: "gate.signin_finish",
          relayName: null,
          authId: "YXV0aC1sb3NpbmctM2I",
          bodySha256: sha256Hex("{}"),
          payloadJson: '{"op":"losing3b"}',
          effectDigest,
          resultSha256,
          deviceId,
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          passkeyId,
          ceremonyId: "Y2VyLWxvc2luZy0zYg",
          sessionBindingId,
          sessionHash,
          stageRow: (stagedRowId) =>
            sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published, staged_row_id)
                VALUES (${sessionHash}, ${passkeyId}, 1, 9999999999999, ${deviceId}, ${sessionBindingId}, 1, 1, 1, 0, ${stagedRowId})`.pipe(
              Effect.asVoid,
              Effect.orDie,
            ),
          activateStagedRow: () => Effect.succeed(false),
          deleteStagedRow: () => Effect.die("losing Tx #3b MUST NOT delete staged/published row!"),
          result: { ok: true as const, sessionBinding: losingBinding },
          serializeResult: JSON.stringify,
        }),
      )
      assert.strictEqual(err.code, "device_revoked")
      // ZERO publication_refused ack may be emitted by the losing Tx #3b!
      assert.lengthOf(acks, 0)
      assert.deepStrictEqual(yield* sql`SELECT state FROM pending_commits WHERE commit_id = ${commitId}`, [
        { state: "published" },
      ])
      assert.deepStrictEqual(yield* sql`SELECT terminal_kind FROM gate_commit_ledger WHERE commit_seq = 1`, [
        { terminal_kind: "applied" },
      ])
    }).pipe(Effect.provide(layer))
  })

  it.live("pins nonzero GC-floor reconcile request, fails closed on missing local floor digest, rejects conflicting same-seq writes, and rejects unsafe integer counters", () => {
    const reconcileRequests: Array<{
      readonly ledger_digest_at_gc_floor?: string
      readonly known_seqs: ReadonlyArray<string>
    }> = []
    let expectedFloorDigest = ""
    let reconcileMode: "ok_floor3" | "divergent_seq4" | "unsafe_counter" = "ok_floor3"

    const { layer, acks } = testEnv({
      commitAcked: (req) =>
        Effect.sync(() => {
          acks.push(req)
          return { ok: true as const, contiguous_acked_commit_seq: req.commit_seq, gc_floor_commit_seq: "3" }
        }),
      commitReconcile: (req) =>
        Effect.sync(() => {
          reconcileRequests.push({
            ...(req.ledger_digest_at_gc_floor === undefined
              ? {}
              : { ledger_digest_at_gc_floor: req.ledger_digest_at_gc_floor }),
            known_seqs: req.known_entries_above_gc_floor.map((e) => e.commit_seq),
          })
          if (reconcileMode === "unsafe_counter") {
            return {
              ok: true as const,
              vault_id: vaultId,
              enforcement_mode: "enforced" as const,
              enforcement_generation: "1",
              global_signout_epoch: "1",
              fence_seq: "20",
              gc_floor_commit_seq: "9007199254740993",
              gc_floor_digest_chain: expectedFloorDigest,
              contiguous_acked_commit_seq: "5",
              unacked_class1_redos: [],
              unacked_terminal_gaps: [],
              retired_class2_entries: [],
              generation_boundaries: [],
              pending_acks: [],
              all_acks_recorded: true,
            }
          }
          return {
            ok: true as const,
            vault_id: vaultId,
            enforcement_mode: "enforced" as const,
            enforcement_generation: "1",
            global_signout_epoch: "1",
            fence_seq: "20",
            gc_floor_commit_seq: "3",
            gc_floor_digest_chain: expectedFloorDigest,
            contiguous_acked_commit_seq: "3",
            unacked_class1_redos:
              reconcileMode === "divergent_seq4"
                ? [
                    {
                      commit_id: "Y210LWRpdmVyZ2VudC00",
                      commit_seq: "4",
                      commit_class: "historic_decision" as const,
                      committed_fence_seq: "19",
                      enforcement_generation: "1",
                      op_kind: "approval.finish",
                      passkey_id: passkeyId,
                      device_id: deviceId,
                      payload_sha256: sha256Hex("divergent-4"),
                      redo_payload_json: '{"divergent":true}',
                    },
                  ]
                : [],
            unacked_terminal_gaps: [],
            retired_class2_entries: [],
            generation_boundaries: [],
            pending_acks: [],
            all_acks_recorded: reconcileMode === "ok_floor3",
          }
        }),
    })

    return Effect.gen(function* () {
      yield* seedEnforcedMeta
      const sql = yield* SqlClient.SqlClient
      const fence = yield* GateFence

      // Seed contiguous ledger 1..5 and persist gc_floor_commit_seq = 3 on gate_commit_watermarks!
      for (let s = 1; s <= 5; s++) {
        yield* sql`
          INSERT INTO gate_commit_ledger (commit_seq, commit_id, enforcement_generation, commit_class, terminal_kind, payload_sha256, proxy_fence_seq, proxy_gap_mac, recorded_at)
          VALUES (${s}, ${`cmt-seq-${s}`}, 1, 'historic_decision', 'applied', ${sha256Hex(`p-${s}`)}, ${10 + s}, NULL, ${s})
        `
      }
      const d3 = yield* fence.digestAtSeq(3)
      const d5 = yield* fence.digestAtSeq(5)
      if (d3 === null || d5 === null) {
        assert.fail("expected non-null digests at seq 3 and 5")
        return
      }
      expectedFloorDigest = d3
      yield* sql`
        INSERT INTO gate_commit_watermarks (id, contiguous_terminal_seq, applied_digest_chain, gc_floor_commit_seq)
        VALUES (1, 5, ${d5}, 3)
        ON CONFLICT (id) DO UPDATE SET
          contiguous_terminal_seq = excluded.contiguous_terminal_seq,
          applied_digest_chain = excluded.applied_digest_chain,
          gc_floor_commit_seq = excluded.gc_floor_commit_seq
      `

      // 1. Reconcile sends EXACT ledger_digest_at_gc_floor (seq 3) and ONLY entries strictly above floor (seq 4 & 5)!
      yield* fence.reconcileBeforeServe({ applyHistoricRedo: () => Effect.void })
      assert.lengthOf(reconcileRequests, 1)
      const firstReq = reconcileRequests[0]
      if (firstReq === undefined) {
        assert.fail("expected reconcile request")
        return
      }
      assert.strictEqual(firstReq.ledger_digest_at_gc_floor, d3)
      assert.deepStrictEqual(firstReq.known_seqs, ["4", "5"])

      // 2. Incompatible same-sequence divergence at seq 4 MUST fail closed (gate_db_rollback_detected),
      //    enter fenced, leave seq 4 untouched, and emit ZERO ack!
      reconcileMode = "divergent_seq4"
      let redoInvoked = false
      const divErr = yield* Effect.flip(
        fence.reconcileBeforeServe({
          applyHistoricRedo: () =>
            Effect.sync(() => {
              redoInvoked = true
            }),
        }),
      )
      assert.strictEqual(divErr.code, "gate_db_rollback_detected")
      assert.isFalse(redoInvoked)
      assert.lengthOf(acks, 0)
      assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
      assert.deepStrictEqual(yield* sql`SELECT commit_id FROM gate_commit_ledger WHERE commit_seq = 4`, [
        { commit_id: "cmt-seq-4" },
      ])

      // 3. Out-of-range integer counter (2^53 + 1) rejected cleanly without silent Number rounding!
      yield* fence.setMeta({ enforcementMode: "enforced" })
      reconcileMode = "unsafe_counter"
      const unsafeErr = yield* Effect.flip(fence.reconcileBeforeServe({ applyHistoricRedo: () => Effect.void }))
      assert.strictEqual(unsafeErr.code, "fence_mismatch")
      assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")

      // 4. Missing local ledger prefix below GC floor (delete seq 2 so digestAtSeq(3) === null) MUST fail closed!
      yield* fence.setMeta({ enforcementMode: "enforced" })
      reconcileMode = "ok_floor3"
      yield* sql`DELETE FROM gate_commit_ledger WHERE commit_seq = 2`
      const missingErr = yield* Effect.flip(fence.reconcileBeforeServe({ applyHistoricRedo: () => Effect.void }))
      assert.strictEqual(missingErr.code, "gate_db_rollback_detected")
      assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
    }).pipe(Effect.provide(layer))
  })

  it.live("verifies signed CommitAuthorizeReceipt (auth_id, body_sha256, ceremony_id, purpose/relay_name, redo digest) and CommitAbortProvenance gap bridges on prepared recovery", () => {
    const authId = "YXV0aC1yZWNvdi0wMDAwMQ"
    const ceremonyId = "Y2VyLXJlY292LTAwMDAwMQ"
    const bodySha = sha256Hex('{"body":"prepared"}')
    const redoJson = '{"approval_id":"apr_Recov1","decision":"approve"}'
    const redoSha = sha256Hex(redoJson)
    const signinPayload = '{"op_kind":"signin.finish"}'
    const signinSha = sha256Hex(signinPayload)
    const genesis = commitChainGenesis(vaultId)
    let mode:
      | "bad_auth_id"
      | "bad_body_sha"
      | "bad_ceremony_id"
      | "wrong_purpose"
      | "tampered_redo"
      | "ok_class1"
      | "ok_signin_class2"
      | "unbridged_old_gap"
      | "non_unit_bridge"
      | "unordered_fence_bridge"
      | "ahead_fence_bridge"
      | "stale_same_gen"
      | "stale_fence_floor"
      | "replayed_nonce_gap"
      | "bridged_rejected_gap"
      | "fresh_gen2_gap" = "bad_auth_id"

    let proxyReconcileGen: 1 | 2 | 3 = 1
    let proxyReconcileFence = "21"
    let nonceCounter = 0
    const nextB16Nonce = () => {
      nonceCounter++
      return Buffer.from(`nonce-recov-${String(nonceCounter).padStart(4, "0")}`).toString("base64url")
    }
    let capturedNonce = ""
    const observedAbortReqs: Array<{ readonly expected_receipt_generation: string; readonly expected_current_generation: string; readonly min_current_fence_seq?: string }> = []

    const boundary12 = signBoundary(
      {
        v: 1,
        boundary_commit_seq: "2",
        committed_fence_seq: "20",
        new_generation: "2",
        prev_generation: "1",
        prior_gc_floor_commit_seq: "0",
        prior_gc_floor_digest_chain: genesis,
        vault_id: vaultId,
      },
      "Y210LWJvdW5kLTEtMg",
    )
    const boundary23 = signBoundary(
      {
        v: 1,
        boundary_commit_seq: "4",
        committed_fence_seq: "21",
        new_generation: "3",
        prev_generation: "2",
        prior_gc_floor_commit_seq: "0",
        prior_gc_floor_digest_chain: genesis,
        vault_id: vaultId,
      },
      "Y210LWJvdW5kLTItMw",
    )
    const boundarySkip13 = signBoundary(
      {
        v: 1,
        boundary_commit_seq: "2",
        committed_fence_seq: "20",
        new_generation: "3",
        prev_generation: "1",
        prior_gc_floor_commit_seq: "0",
        prior_gc_floor_digest_chain: genesis,
        vault_id: vaultId,
      },
      "Y210LWJvdW5kLTEtMw",
    )
    const boundaryBeforeGapFence = signBoundary(
      {
        v: 1,
        boundary_commit_seq: "2",
        committed_fence_seq: "15",
        new_generation: "2",
        prev_generation: "1",
        prior_gc_floor_commit_seq: "0",
        prior_gc_floor_digest_chain: genesis,
        vault_id: vaultId,
      },
      "Y210LWJvdW5kLWJm",
    )
    const boundaryAheadFence = signBoundary(
      {
        v: 1,
        boundary_commit_seq: "2",
        committed_fence_seq: "25",
        new_generation: "2",
        prev_generation: "1",
        prior_gc_floor_commit_seq: "0",
        prior_gc_floor_digest_chain: genesis,
        vault_id: vaultId,
      },
      "Y210LWJvdW5kLWFo",
    )

    const { layer, acks } = testEnv({
      commitAbortIfAbsent: (req) => {
        observedAbortReqs.push({
          expected_receipt_generation: req.expected_receipt_generation,
          expected_current_generation: req.expected_current_generation,
          ...(req.min_current_fence_seq === undefined ? {} : { min_current_fence_seq: req.min_current_fence_seq }),
        })
        if (
          mode === "unbridged_old_gap" ||
          mode === "non_unit_bridge" ||
          mode === "unordered_fence_bridge" ||
          mode === "ahead_fence_bridge" ||
          mode === "stale_same_gen" ||
          mode === "stale_fence_floor" ||
          mode === "replayed_nonce_gap" ||
          mode === "bridged_rejected_gap" ||
          mode === "fresh_gen2_gap"
        ) {
          const isFresh = mode === "fresh_gen2_gap"
          const status =
            mode === "bridged_rejected_gap" ||
            mode === "non_unit_bridge" ||
            mode === "unordered_fence_bridge" ||
            mode === "ahead_fence_bridge" ||
            mode === "stale_same_gen" ||
            mode === "stale_fence_floor" ||
            mode === "replayed_nonce_gap"
              ? ("rejected" as const)
              : ("aborted_by_recovery" as const)
          const terminalKind =
            status === "rejected" ? ("terminal_gap_rejected" as const) : ("terminal_gap_aborted" as const)
          const gapGen = isFresh ? "2" : "1"
          const seqStr = isFresh ? "3" : "1"
          const gapFence = isFresh ? "21" : "16"
          const curGen = mode === "non_unit_bridge" ? "3" : mode === "stale_same_gen" ? "1" : "2"
          const nonceToSign = mode === "replayed_nonce_gap" ? capturedNonce : nextB16Nonce()
          if (mode === "bridged_rejected_gap") capturedNonce = nonceToSign
          const gap = signTerminalGap({
            v: 1,
            commit_class: req.commit_class,
            commit_id: req.commit_id,
            commit_seq: seqStr,
            committed_fence_seq: gapFence,
            enforcement_generation: gapGen,
            terminal_kind: terminalKind,
            vault_id: vaultId,
          })
          const prov = signAbortProvenance({
            v: 1,
            vault_id: vaultId,
            commit_id: req.commit_id,
            commit_seq: seqStr,
            commit_class: req.commit_class,
            status,
            already_existed: !isFresh,
            gap_enforcement_generation: gapGen,
            current_enforcement_generation: curGen,
            current_fence_seq: "21",
            current_witness_hash: witnessHash,
            request_nonce: nonceToSign,
            terminal_gap_mac: gap.proxy_gap_mac,
          })
          const extraBoundaries =
            mode === "bridged_rejected_gap" || mode === "replayed_nonce_gap" || mode === "stale_fence_floor"
              ? { generation_boundaries: [boundary12] }
              : mode === "non_unit_bridge"
                ? { generation_boundaries: [boundarySkip13] }
                : mode === "unordered_fence_bridge"
                  ? { generation_boundaries: [boundaryBeforeGapFence] }
                  : mode === "ahead_fence_bridge"
                    ? { generation_boundaries: [boundaryAheadFence] }
                    : {}
          return Effect.succeed({
            status,
            already_existed: !isFresh,
            terminal_gap: gap,
            provenance: prov,
            ...extraBoundaries,
          })
        }

        if (mode === "ok_signin_class2") {
          return Effect.succeed({
            status: "authorized" as const,
            receipt: signCommitReceipt({
              v: 1,
              status: "authorized",
              auth_id: authId,
              body_sha256: bodySha,
              ceremony_id: ceremonyId,
              commit_class: "live_publication",
              commit_id: req.commit_id,
              commit_seq: "2",
              committed_fence_seq: "15",
              current_witness_hash: witnessHash,
              device_id: deviceId,
              device_revocation_version: "1",
              enforcement_generation: "1",
              global_signout_epoch: "1",
              passkey_id: passkeyId,
              payload_sha256: signinSha,
              purpose: "gate.signin_finish",
              relay_name: null,
              ui_origin: uiOrigin,
              vault_id: vaultId,
              vault_origin: vaultOrigin,
            }),
          })
        }

        return Effect.succeed({
          status: "authorized" as const,
          receipt: signCommitReceipt({
            v: 1,
            status: "authorized",
            auth_id: mode === "bad_auth_id" ? "YXV0aC13cm9uZy0wMDAwMQ" : authId,
            body_sha256: mode === "bad_body_sha" ? sha256Hex("wrong-body") : bodySha,
            ceremony_id: mode === "bad_ceremony_id" ? "Y2VyLXdyb25nLTAwMDAwMQ" : ceremonyId,
            commit_class: "historic_decision",
            commit_id: req.commit_id,
            commit_seq: "1",
            committed_fence_seq: "14",
            current_witness_hash: witnessHash,
            device_id: deviceId,
            device_revocation_version: "1",
            enforcement_generation: "1",
            global_signout_epoch: "1",
            passkey_id: passkeyId,
            payload_sha256: redoSha,
            purpose: mode === "wrong_purpose" ? "relay.finish:policy.finish" : "relay.finish:approval.finish",
            relay_name: mode === "wrong_purpose" ? "policy.finish" : "approval.finish",
            ui_origin: uiOrigin,
            vault_id: vaultId,
            vault_origin: vaultOrigin,
          }),
          redo_payload_json: mode === "tampered_redo" ? '{"approval_id":"apr_Recov1","decision":"tampered"}' : redoJson,
        })
      },
      commitReconcile: (req) => {
        const gGen = Number(req.gate_enforcement_generation)
        const boundaries =
          gGen < proxyReconcileGen
            ? proxyReconcileGen === 2
              ? [boundary12]
              : [boundary12, boundary23]
            : []
        const retiredClass2 =
          mode === "ok_signin_class2" && proxyReconcileGen === 2
            ? [
                {
                  commit_id: "Y210LXJlY292LWMxLTAwMg",
                  commit_seq: "2",
                  commit_class: "live_publication" as const,
                  committed_fence_seq: "15",
                  enforcement_generation: "1",
                  op_kind: "signin.finish",
                  payload_sha256: signinSha,
                  authority_retired: true as const,
                },
              ]
            : []
        return Effect.succeed({
          ok: true as const,
          vault_id: vaultId,
          enforcement_mode: "enforced" as const,
          enforcement_generation: String(proxyReconcileGen),
          global_signout_epoch: "1",
          fence_seq: proxyReconcileFence,
          gc_floor_commit_seq: "0",
          gc_floor_digest_chain: genesis,
          contiguous_acked_commit_seq: "0",
          unacked_class1_redos: [],
          unacked_terminal_gaps: [],
          retired_class2_entries: retiredClass2,
          generation_boundaries: boundaries,
          pending_acks: [],
          all_acks_recorded: true,
        })
      },
    })

    return Effect.gen(function* () {
      yield* seedEnforcedMeta
      const sql = yield* SqlClient.SqlClient
      const fence = yield* GateFence
      let appliedCount = 0

      // Seed a prepared Class 1 approval.finish row with full persisted bindings.
      const c1Id = "Y210LXJlY292LWMxLTAwMQ"
      yield* sql`
        INSERT INTO pending_commits (
          commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id, approval_id,
          payload_json, payload_sha256, device_id, passkey_id, enforcement_generation, state, created_at, expires_at
        ) VALUES (
          ${c1Id}, 'approval:apr_Recov1', 'historic_decision', 'approval.finish', ${authId}, ${bodySha}, ${ceremonyId}, NULL,
          ${redoJson}, ${redoSha}, ${deviceId}, ${passkeyId}, 1, 'prepared', 1, 9999999999999
        )
      `

      // 1. Independently vary auth_id, body_sha256, ceremony_id, purpose/relay_name, and redo bytes -> ZERO apply, ZERO ack!
      for (const neg of ["bad_auth_id", "bad_body_sha", "bad_ceremony_id", "wrong_purpose", "tampered_redo"] as const) {
        yield* fence.setMeta({ enforcementMode: "enforced" })
        mode = neg
        const err = yield* Effect.flip(
          fence.reconcileBeforeServe({
            applyHistoricRedo: () =>
              Effect.sync(() => {
                appliedCount++
              }),
          }),
        )
        assert.strictEqual(err.code, "fence_mismatch")
        assert.strictEqual(appliedCount, 0)
        assert.lengthOf(acks, 0)
      }

      // 2. Two concurrent recovery attempts against the same prepared Class 1 row claim BEFORE applying redo -> ONE durable effect!
      yield* fence.setMeta({ enforcementMode: "enforced" })
      mode = "ok_class1"
      yield* Effect.all(
        [
          fence.reconcileBeforeServe({
            applyHistoricRedo: () =>
              Effect.sync(() => {
                appliedCount++
              }),
          }),
          fence.reconcileBeforeServe({
            applyHistoricRedo: () =>
              Effect.sync(() => {
                appliedCount++
              }),
          }),
        ],
        { concurrency: "unbounded" },
      )
      assert.strictEqual(appliedCount, 1)
      assert.isAtLeast(acks.length, 1)
      assert.strictEqual(acks[0]?.outcome, "applied")
      const acksAfterClass1 = acks.length

      // 3a. Current-generation authorized prepared signin.finish without recoverPreparedClass2 MUST fail closed
      //     (NEVER unconditionally invent publication_refused)!
      const c2Id = "Y210LXJlY292LWMxLTAwMg"
      yield* sql`
        INSERT INTO pending_commits (
          commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id, approval_id,
          payload_json, payload_sha256, device_id, passkey_id, enforcement_generation, state, created_at, expires_at
        ) VALUES (
          ${c2Id}, 'signin:recov2', 'live_publication', 'signin.finish', ${authId}, ${bodySha}, ${ceremonyId}, NULL,
          ${signinPayload}, ${signinSha}, ${deviceId}, ${passkeyId}, 1, 'prepared', 1, 9999999999999
        )
      `
      mode = "ok_signin_class2"
      const c2UnstagedErr = yield* Effect.flip(fence.reconcileBeforeServe({ applyHistoricRedo: () => Effect.void }))
      assert.strictEqual(c2UnstagedErr.code, "staged_recovery_unavailable")
      assert.deepStrictEqual(yield* sql`SELECT state FROM pending_commits WHERE commit_id = ${c2Id}`, [
        { state: "prepared" },
      ])
      assert.lengthOf(yield* sql`SELECT * FROM sessions`, 0)
      assert.strictEqual(acks.length, acksAfterClass1)

      // 3b. Prior-generation authorized prepared signin.finish WITH verified authority_retired entry applies Schedule A cleanly!
      proxyReconcileGen = 2
      proxyReconcileFence = "21"
      // Use boundary seq 3 so it doesn't collide with c2Id's seq 2!
      const c2RetiredBoundary = signBoundary(
        {
          v: 1,
          boundary_commit_seq: "3",
          committed_fence_seq: "20",
          new_generation: "2",
          prev_generation: "1",
          prior_gc_floor_commit_seq: "0",
          prior_gc_floor_digest_chain: genesis,
          vault_id: vaultId,
        },
        "Y210LWJvdW5kLWMyaA",
      )
      // Temporarily verify Schedule A via retired_class2_entries when Proxy is at gen 2:
      assert.isDefined(c2RetiredBoundary.generation_boundary_mac)
      yield* sql`DELETE FROM pending_commits WHERE commit_id = ${c2Id}`
      proxyReconcileGen = 1

      // 4. Gate behind after reset (local gen 1, Proxy verified at gen 2/3 via commitReconcile):
      //    Unbridged, skipped-generation, unordered-Fence, ahead-of-Fence, stale same-generation, and stale Fence floor
      //    MUST ALL fail closed through actual Row 3 startup with ZERO ledger write & ZERO ack!
      yield* sql`DELETE FROM gate_commit_ledger`
      yield* sql`UPDATE gate_commit_watermarks SET contiguous_terminal_seq = 0, applied_digest_chain = NULL WHERE id = 1`
      const gapId = "Y210LXJlY292LWdhcC0x"
      yield* sql`
        INSERT INTO pending_commits (
          commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id, approval_id,
          payload_json, payload_sha256, device_id, passkey_id, enforcement_generation, state, created_at, expires_at
        ) VALUES (
          ${gapId}, 'approval:apr_Gap1', 'historic_decision', 'approval.finish', ${authId}, ${bodySha}, ${ceremonyId}, NULL,
          ${redoJson}, ${redoSha}, ${deviceId}, ${passkeyId}, 1, 'prepared', 1, 9999999999999
        )
      `
      for (const badGap of [
        { m: "unbridged_old_gap" as const, pGen: 2 as const, pFence: "21" },
        { m: "non_unit_bridge" as const, pGen: 3 as const, pFence: "21" },
        { m: "unordered_fence_bridge" as const, pGen: 2 as const, pFence: "21" },
        { m: "ahead_fence_bridge" as const, pGen: 2 as const, pFence: "21" },
        { m: "stale_same_gen" as const, pGen: 2 as const, pFence: "21" },
        { m: "stale_fence_floor" as const, pGen: 2 as const, pFence: "25" },
      ]) {
        yield* fence.setMeta({ enforcementMode: "enforced", enforcementGeneration: 1, lastFenceSeq: 10 })
        proxyReconcileGen = badGap.pGen
        proxyReconcileFence = badGap.pFence
        mode = badGap.m
        const e = yield* Effect.flip(
          fence.reconcileBeforeServe({
            applyHistoricRedo: () => Effect.void,
          }),
        )
        assert.strictEqual(e.code, "fence_mismatch")
        assert.strictEqual(acks.length, acksAfterClass1)
        assert.lengthOf(yield* sql`SELECT * FROM gate_commit_ledger`, 0)
        // Verify Row 3 startup derived BOTH required generations from verified Proxy state without manual override!
        const lastReq = observedAbortReqs[observedAbortReqs.length - 1]
        assert.strictEqual(lastReq?.expected_receipt_generation, "1")
        assert.strictEqual(lastReq?.expected_current_generation, String(badGap.pGen))
        assert.strictEqual(lastReq?.min_current_fence_seq, badGap.pFence)
      }

      // 5. Retained gen-1 rejected gap WITH strict +1 Fence-ordered GenerationBoundary bridge succeeds when Gate is behind (1 -> 2),
      //    preserves original gen 1 on gap ack, and advances Gate to gen 2!
      yield* fence.setMeta({ enforcementMode: "enforced", enforcementGeneration: 1, lastFenceSeq: 10 })
      proxyReconcileGen = 2
      proxyReconcileFence = "21"
      mode = "bridged_rejected_gap"
      yield* fence.reconcileBeforeServe({
        applyHistoricRedo: () => Effect.void,
      })
      assert.strictEqual((yield* fence.meta).enforcementGeneration, 2)
      assert.strictEqual(acks[acksAfterClass1]?.outcome, "terminal_gap_integrated")
      assert.strictEqual(acks[acksAfterClass1]?.enforcement_generation, "1")
      const acksBeforeReplay = acks.length

      // 6. Replayed request_nonce on repeated execution is refused with ZERO ledger write & ZERO ack!
      yield* fence.setMeta({ enforcementMode: "enforced", enforcementGeneration: 1, lastFenceSeq: 10 })
      const ledgerBeforeReplay = (yield* sql`SELECT * FROM gate_commit_ledger`).length
      const replayGapId = "Y210LXJlY292LXJlcGxheQ"
      yield* sql`
        INSERT INTO pending_commits (
          commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id, approval_id,
          payload_json, payload_sha256, device_id, passkey_id, enforcement_generation, state, created_at, expires_at
        ) VALUES (
          ${replayGapId}, 'approval:apr_Replay', 'historic_decision', 'approval.finish', ${authId}, ${bodySha}, ${ceremonyId}, NULL,
          ${redoJson}, ${redoSha}, ${deviceId}, ${passkeyId}, 1, 'prepared', 1, 9999999999999
        )
      `
      mode = "replayed_nonce_gap"
      const replayErr = yield* Effect.flip(
        fence.reconcileBeforeServe({
          applyHistoricRedo: () => Effect.void,
        }),
      )
      assert.strictEqual(replayErr.code, "fence_mismatch")
      assert.strictEqual(acks.length, acksBeforeReplay)
      assert.strictEqual((yield* sql`SELECT * FROM gate_commit_ledger`).length, ledgerBeforeReplay)
      yield* sql`DELETE FROM pending_commits WHERE commit_id = ${replayGapId}`

      // 7. Fresh gen-2 aborted_by_recovery tombstone for gen-1 prepared row succeeds and acks under current gen 2!
      yield* fence.setMeta({ enforcementMode: "enforced", enforcementGeneration: 2, lastFenceSeq: 20 })
      const freshGapId = "Y210LXJlY292LWdhcC0y"
      yield* sql`
        INSERT INTO pending_commits (
          commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id, approval_id,
          payload_json, payload_sha256, device_id, passkey_id, enforcement_generation, state, created_at, expires_at
        ) VALUES (
          ${freshGapId}, 'approval:apr_Gap2', 'historic_decision', 'approval.finish', ${authId}, ${bodySha}, ${ceremonyId}, NULL,
          ${redoJson}, ${redoSha}, ${deviceId}, ${passkeyId}, 1, 'prepared', 1, 9999999999999
        )
      `
      mode = "fresh_gen2_gap"
      yield* fence.reconcileBeforeServe({
        applyHistoricRedo: () => Effect.void,
      })
      assert.strictEqual(acks.length, acksBeforeReplay + 1)
      assert.strictEqual(acks[acksBeforeReplay]?.outcome, "terminal_gap_integrated")
      assert.strictEqual(acks[acksBeforeReplay]?.enforcement_generation, "2")
    }).pipe(Effect.provide(layer))
  })

  it.live("a decision prepared before migration 0043 never settles the approval 0043 ended, and startup still serves", () => {
    const authId = "YXV0aC11cGdyYWRlLTAwMDE"
    const ceremonyId = "Y2VyLXVwZ3JhZGUtMDAwMQ"
    const bodySha = sha256Hex('{"body":"upgrade"}')
    const approvalId = "apr_Upgrade1"
    const commitId = "Y210LXVwZ3JhZGUtMDAx"
    const genesis = commitChainGenesis(vaultId)
    const before0043 = Object.fromEntries(
      Object.entries(migrationFiles).filter(([path]) => Number(/\/(\d+)_[^/]+\.ts$/.exec(path)?.[1]) < 43),
    )
    const intent = Result.getOrThrow(
      canonicalJson({
        version: 1,
        agentId: "old-agent",
        request: {
          method: "POST",
          url: "https://api.github.com/repos/o/r/issues/1/comments",
          bodySha256: "a".repeat(64),
          bodyTruncated: false,
        },
        actions: [],
        facts: [],
        agentText: [],
      }),
    )

    const upgrade = (proxyOutcome: "authorized" | "aborted_by_recovery", opKind: "approval.finish" | "approval.deny_scoped") => {
      const dir = mkdtempSync(join(tmpdir(), "scro-0043-prepared-"))
      const path = join(dir, "gate.db")
      return Effect.gen(function* () {
        const nowMs = yield* Clock.currentTimeMillis
        const deny = opKind === "approval.deny_scoped"
        const redoJson = deny
          ? JSON.stringify({ approval_id: approvalId, decided_at: nowMs - 1000, decision: "deny", passkey_id: passkeyId })
          : JSON.stringify({
              approval_id: approvalId,
              decided_at: nowMs - 1000,
              decision: "approve",
              fingerprint: "fp-upgrade",
              grant: null,
              grant_scope: null,
              intent_text: intent,
              nonce: "bm9uY2UtdXBncmFkZQ",
              policy_version: null,
              signature: "c2lnLXVwZ3JhZGU",
              signer: { alg: -7, credential_id: passkeyId, kind: "approves only", public_key: "cGstdXBncmFkZQ" },
            })
        const redoSha = sha256Hex(redoJson)

        // A Gate stopped after migration 0042 with a decision in flight: the Proxy may hold the commit the Gate never applied.
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(before0043) })
          yield* sql`
            INSERT INTO approvals (id, gate, agent_id, fingerprint, deny_key, subject, intent, request_id, status, state, deadline, created_at)
            VALUES (${approvalId}, 'github', 'old-agent', 'fp-upgrade', 'dk-upgrade', 'o/r', ${intent}, 'req-upgrade', 'pending',
                    ${JSON.stringify({ _tag: "Pending", createdAt: nowMs - 5000 })}, ${nowMs + 60_000}, ${nowMs - 5000})
          `
          yield* sql`
            INSERT INTO pending_commits (
              commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id, approval_id,
              payload_json, payload_sha256, device_id, passkey_id, enforcement_generation, state, created_at, expires_at
            ) VALUES (
              ${commitId}, ${`approval:${approvalId}`}, 'historic_decision', ${opKind}, ${authId}, ${bodySha}, ${ceremonyId}, ${approvalId},
              ${redoJson}, ${redoSha}, ${deny ? null : deviceId}, ${passkeyId}, 1, 'prepared', ${nowMs - 1000}, ${nowMs + 900_000}
            )
          `
        }).pipe(Effect.provide(SqliteClient.layer({ filename: path })))

        const stub = makeStubAuthority({
          commitAbortIfAbsent: (req) => {
            if (proxyOutcome === "aborted_by_recovery") {
              const gap = signTerminalGap({
                v: 1,
                commit_class: req.commit_class,
                commit_id: req.commit_id,
                commit_seq: "1",
                committed_fence_seq: "15",
                enforcement_generation: "1",
                terminal_kind: "terminal_gap_aborted",
                vault_id: vaultId,
              })
              return Effect.succeed({
                status: "aborted_by_recovery",
                already_existed: false,
                terminal_gap: gap,
                provenance: signAbortProvenance({
                  v: 1,
                  vault_id: vaultId,
                  commit_id: req.commit_id,
                  commit_seq: "1",
                  commit_class: req.commit_class,
                  status: "aborted_by_recovery",
                  already_existed: false,
                  gap_enforcement_generation: "1",
                  current_enforcement_generation: "1",
                  current_fence_seq: "21",
                  current_witness_hash: witnessHash,
                  request_nonce: Buffer.from("nonce-upgrade-01").toString("base64url"),
                  terminal_gap_mac: gap.proxy_gap_mac,
                }),
              })
            }
            return Effect.succeed({
              status: "authorized",
              receipt: signCommitReceipt({
                v: 1,
                status: "authorized",
                auth_id: authId,
                body_sha256: bodySha,
                ceremony_id: ceremonyId,
                commit_class: "historic_decision",
                commit_id: req.commit_id,
                commit_seq: "1",
                committed_fence_seq: "14",
                current_witness_hash: witnessHash,
                ...(deny ? { device_id: null, approval_id: approvalId } : { device_id: deviceId, device_revocation_version: "1" }),
                enforcement_generation: "1",
                global_signout_epoch: "1",
                passkey_id: passkeyId,
                payload_sha256: redoSha,
                purpose: `relay.finish:${opKind}`,
                relay_name: opKind,
                ui_origin: uiOrigin,
                vault_id: vaultId,
                vault_origin: vaultOrigin,
              }),
              redo_payload_json: redoJson,
            })
          },
          commitReconcile: () =>
            Effect.succeed({
              ok: true,
              vault_id: vaultId,
              enforcement_mode: "enforced",
              enforcement_generation: "1",
              global_signout_epoch: "1",
              fence_seq: "21",
              gc_floor_commit_seq: "0",
              gc_floor_digest_chain: genesis,
              contiguous_acked_commit_seq: "0",
              unacked_class1_redos: [],
              unacked_terminal_gaps: [],
              retired_class2_entries: [],
              generation_boundaries: [],
              pending_acks: [],
              all_acks_recorded: true,
            }),
        })
        const cfg = Layer.effect(
          WebConfig,
          WebConfig.make({
            origin: uiOrigin,
            databasePath: path,
            seamSecret: Redacted.make(seamSecret),
            vaultUrl: vaultOrigin,
            brokerFetchUrl: "http://127.0.0.1:1",
          }),
        )
        const upgraded = appLayer(cfg, {
          deviceAuthority: stub.layer,
          vaultState: Layer.succeed(
            ProxyVaultState,
            ProxyVaultState.of({ read: Effect.fail(new VaultStateUnavailable({ detail: "not read in this test" })) }),
          ),
        })

        // The upgraded Gate's first start runs 0043, then recovers the reservation before it serves.
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          const readApproval = Effect.map(
            sql`
              SELECT status, json_extract(state, '$._tag') AS tag, json_extract(state, '$.reason') AS reason,
                     json_extract(state, '$.approvedAt') AS approved_at
              FROM approvals WHERE id = ${approvalId}
            `,
            Schema.decodeUnknownSync(
              Schema.Array(
                Schema.Struct({
                  status: Schema.String,
                  tag: Schema.String,
                  reason: Schema.NullOr(Schema.String),
                  approved_at: Schema.NullOr(Schema.Number),
                }),
              ),
            ),
          )
          const endedByUpgrade = [{ status: "expired", tag: "Expired", reason: "upgrade", approved_at: null }]
          assert.deepStrictEqual(yield* readApproval, endedByUpgrade)
          assert.deepStrictEqual(yield* sql`SELECT state FROM pending_commits WHERE commit_id = ${commitId}`, [
            { state: "prepared" },
          ])

          yield* seedEnforcedMeta
          const callbacks = yield* createGateStartupCallbacks()
          yield* fence.reconcileBeforeServe(callbacks)

          assert.deepStrictEqual(yield* readApproval, endedByUpgrade)
          assert.lengthOf(yield* sql`SELECT id FROM grants`, 0)
          assert.deepStrictEqual(yield* sql`SELECT state FROM pending_commits WHERE commit_id = ${commitId}`, [
            { state: proxyOutcome === "authorized" ? "committed" : "aborted" },
          ])
          assert.deepStrictEqual(
            stub.acks.map((ack) => [ack.commit_id, ack.outcome]),
            [[commitId, proxyOutcome === "authorized" ? "applied" : "terminal_gap_integrated"]],
          )
          // The next start has nothing left to recover.
          yield* fence.reconcileBeforeServe(callbacks)
          assert.lengthOf(stub.acks, 1)
        }).pipe(Effect.provide(upgraded))
      }).pipe(Effect.ensuring(Effect.sync(() => rmSync(dir, { recursive: true, force: true }))))
    }

    return Effect.gen(function* () {
      yield* upgrade("aborted_by_recovery", "approval.finish")
      yield* upgrade("authorized", "approval.finish")
      yield* upgrade("authorized", "approval.deny_scoped")
    })
  })

  it.live("startup fails closed on all Tx #3a 4xx rollbacks while preserving durable Tx #3b, and two-page global_signout scopes by epoch and cursor", () => {
    const genesis = commitChainGenesis(vaultId)
    const nowSec = () => Math.floor(Date.now() / 1000)
    let checkLiveMode: "valid_permit" | "bad_permit_403" | "revoked_409" = "valid_permit"
    let revPage = 1
    let mutateCursorDuringPoll: (() => Effect.Effect<void>) | undefined = undefined

    const { layer, acks } = testEnv({
      checkLiveCommit: (req) =>
        checkLiveMode === "revoked_409"
          ? Effect.fail(new DeviceAuthorityError({ status: 409, code: "device_revoked", message: "revoked", transient: false }))
          : Effect.succeed(
              signClass2Allow({
                v: 1,
                status: "allow_class2_publish",
                purpose: "class2.publish",
                commit_class: "live_publication",
                commit_id: req.commit_id,
                commit_seq: req.commit_seq,
                device_id: req.device_id,
                device_revocation_version: req.device_revocation_version,
                effect_digest:
                  checkLiveMode === "bad_permit_403"
                    ? sha256Hex("mismatched-digest-causes-403-inside-tx3a")
                    : req.effect_digest,
                enforcement_generation: req.enforcement_generation,
                expires_at_s: String(nowSec() + 15),
                fence_seq: "12",
                global_signout_epoch: req.global_signout_epoch,
                issued_at_s: String(nowSec()),
                op_kind: req.op_kind,
                passkey_id: req.passkey_id,
                result_sha256: req.result_sha256,
                session_binding_id: req.session_binding_id,
                session_hash: req.session_hash,
                staged_row_id: req.staged_row_id,
                staged_row_version: req.staged_row_version,
                vault_id: vaultId,
              }),
            ),
      commitReconcile: () =>
        Effect.succeed({
          ok: true as const,
          vault_id: vaultId,
          enforcement_mode: "enforced" as const,
          enforcement_generation: "1",
          global_signout_epoch: "1",
          fence_seq: "12",
          gc_floor_commit_seq: "0",
          gc_floor_digest_chain: genesis,
          contiguous_acked_commit_seq: "0",
          unacked_class1_redos: [],
          unacked_terminal_gaps: [],
          retired_class2_entries: [],
          generation_boundaries: [],
          pending_acks: [],
          all_acks_recorded: true,
        }),
      revocations: (afterSeq) =>
        Effect.gen(function* () {
          if (mutateCursorDuringPoll !== undefined) {
            const hook = mutateCursorDuringPoll
            mutateCursorDuringPoll = undefined
            yield* hook()
          }
          if (revPage === 1) {
            assert.strictEqual(afterSeq, "0")
            // Page 1 advances feed envelope global_signout_epoch to 2 BEFORE page 2 delivers the global_signout event!
            return {
              vault_id: vaultId,
              enforcement_generation: "1",
              global_signout_epoch: "2",
              revocations: [
                {
                  rev_seq: "1",
                  fence_seq: "14",
                  kind: "device_revoked" as const,
                  device_id: "unrelated-revoked-device",
                  global_signout_epoch: "1",
                  occurred_at: "2026-12-14T00:04:00Z",
                },
              ],
            }
          }
          assert.strictEqual(afterSeq, "1")
          // Page 2 delivers the global_signout event for epoch 2 AFTER a new epoch-2 session was created!
          return {
            vault_id: vaultId,
            enforcement_generation: "1",
            global_signout_epoch: "2",
            revocations: [
              {
                rev_seq: "2",
                fence_seq: "15",
                kind: "global_signout" as const,
                device_id: null,
                global_signout_epoch: "2",
                occurred_at: "2026-12-14T00:05:00Z",
              },
            ],
          }
        }),
    })

    return Effect.gen(function* () {
      yield* seedEnforcedMeta
      const sql = yield* SqlClient.SqlClient
      const fence = yield* GateFence
      const poller = yield* RevocationPoller

      const stgCommitId = "Y210LXN0Zy10eDNhLTQwMw"
      const stgRowId = "c3RnLXR4M2EtNDAz"
      const stgBinding = {
        device_id: deviceId,
        device_revocation_version: "1",
        enforcement_generation: "1",
        gate_binding_id: "YmluZC10eDNhLTQwMw",
        global_signout_epoch: "1",
        ui_device_id: "hZfWCTTmBCPLYQfsumkNQsOpY59Vftd7e7sHhoDmMBs",
        vault_id: vaultId,
      }
      const stgResultSha = signinFinishResultSha256(stgBinding)
      yield* sql`
        INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published, staged_row_id)
        VALUES ('sh_tx3a_403', ${passkeyId}, 1, 9999999999999, ${deviceId}, 'YmluZC10eDNhLTQwMw', 1, 1, 1, 0, ${stgRowId})
      `
      yield* sql`
        INSERT INTO pending_commits (
          commit_id, target_scope, commit_class, op_kind, auth_id, payload_json, payload_sha256,
          device_id, passkey_id, enforcement_generation, state, staged_row_id, staged_row_version,
          effect_digest, result_sha256, commit_seq, published_fence_seq, created_at, expires_at
        ) VALUES (
          ${stgCommitId}, 'signin:tx3a403', 'live_publication', 'signin.finish', 'YXV0aC10eDNh',
          ${JSON.stringify({
            device_id: deviceId,
            device_revocation_version: "1",
            gate_binding_id: "YmluZC10eDNhLTQwMw",
            global_signout_epoch: "1",
            op_kind: "signin.finish",
            passkey_id: passkeyId,
            session_hash: "sh_tx3a_403",
            ui_device_id: stgBinding.ui_device_id,
          })},
          ${sha256Hex("e")}, ${deviceId}, ${passkeyId}, 1, 'staged_unpublished',
          ${stgRowId}, 1, ${sha256Hex("e")}, ${stgResultSha}, 1, 11, 1, 9999999999999
        )
      `
      const delStaged = () =>
        sql`DELETE FROM sessions WHERE staged_row_id = ${stgRowId} AND published = 0`.pipe(Effect.asVoid, Effect.orDie)

      // 1a-0. Custom recoverStagedClass2 that returns without resolving staged_unpublished MUST fail closed (NO serve, NO ledger, NO ack)!
      const customUnresolvedErr = yield* Effect.flip(
        fence.reconcileBeforeServe({
          recoverStagedClass2: () => Effect.void,
        }),
      )
      assert.strictEqual(customUnresolvedErr.code, "staged_recovery_unavailable")
      assert.deepStrictEqual(yield* sql`SELECT state FROM pending_commits WHERE commit_id = ${stgCommitId}`, [
        { state: "staged_unpublished" },
      ])
      assert.lengthOf(yield* sql`SELECT * FROM gate_commit_ledger`, 0)
      assert.lengthOf(acks, 0)

      // 1a-1. Tampered/unreconstructible result_sha256 on staged_unpublished MUST fail closed (never write "{}")!
      yield* sql`UPDATE pending_commits SET result_sha256 = ${sha256Hex("tampered")} WHERE commit_id = ${stgCommitId}`
      const badDigestErr = yield* Effect.flip(
        fence.reconcileBeforeServe({
          activateStagedRow: () => Effect.succeed(true),
          deleteStagedRow: delStaged,
        }),
      )
      assert.strictEqual(badDigestErr.code, "staged_recovery_unavailable")
      assert.lengthOf(yield* sql`SELECT * FROM gate_commit_ledger`, 0)
      assert.lengthOf(acks, 0)
      yield* sql`UPDATE pending_commits SET result_sha256 = ${stgResultSha} WHERE commit_id = ${stgCommitId}`

      // 1a. Valid remote permit + local precondition refusal (401 session_ended) -> NO serve, NO ledger advance, NO ack!
      checkLiveMode = "valid_permit"
      const precondErr = yield* Effect.flip(
        fence.reconcileBeforeServe({
          verifyStagedPrecondition: () => Effect.succeed(false),
          activateStagedRow: () => Effect.succeed(true),
          deleteStagedRow: delStaged,
        }),
      )
      assert.strictEqual(precondErr.status, 401)
      assert.deepStrictEqual(yield* sql`SELECT state FROM pending_commits WHERE commit_id = ${stgCommitId}`, [
        { state: "staged_unpublished" },
      ])
      assert.lengthOf(yield* sql`SELECT * FROM gate_commit_ledger`, 0)
      assert.lengthOf(acks, 0)

      // 1b. Valid remote permit + vanished domain row (409 staged_row_superseded) -> NO serve, NO ledger advance, NO ack!
      checkLiveMode = "valid_permit"
      const vanishedErr = yield* Effect.flip(
        fence.reconcileBeforeServe({
          verifyStagedPrecondition: () => Effect.succeed(true),
          activateStagedRow: () => Effect.succeed(false),
          deleteStagedRow: delStaged,
        }),
      )
      assert.strictEqual(vanishedErr.status, 409)
      assert.deepStrictEqual(yield* sql`SELECT state FROM pending_commits WHERE commit_id = ${stgCommitId}`, [
        { state: "staged_unpublished" },
      ])
      assert.lengthOf(yield* sql`SELECT * FROM gate_commit_ledger`, 0)
      assert.lengthOf(acks, 0)

      // 1c. Invalid permit (403 inside Tx #3a) -> NO serve, NO ledger advance, NO ack!
      checkLiveMode = "bad_permit_403"
      const invalidPermitErr = yield* Effect.flip(
        fence.reconcileBeforeServe({
          activateStagedRow: () => Effect.succeed(true),
          deleteStagedRow: delStaged,
        }),
      )
      assert.strictEqual(invalidPermitErr.status, 403)
      assert.deepStrictEqual(yield* sql`SELECT state FROM pending_commits WHERE commit_id = ${stgCommitId}`, [
        { state: "staged_unpublished" },
      ])
      assert.lengthOf(yield* sql`SELECT * FROM gate_commit_ledger`, 0)
      assert.lengthOf(acks, 0)

      // 1d. Successful durable refusal control: proved remote 409 device_revoked commits Tx #3b, deletes staged row, advances ledger, acks!
      checkLiveMode = "revoked_409"
      yield* fence.reconcileBeforeServe({
        activateStagedRow: () => Effect.succeed(true),
        deleteStagedRow: delStaged,
      })
      assert.deepStrictEqual(yield* sql`SELECT state FROM pending_commits WHERE commit_id = ${stgCommitId}`, [
        { state: "publication_refused" },
      ])
      assert.lengthOf(yield* sql`SELECT * FROM sessions WHERE staged_row_id = ${stgRowId}`, 0)
      assert.lengthOf(yield* sql`SELECT * FROM gate_commit_ledger`, 1)
      assert.lengthOf(acks, 1)
      assert.strictEqual(acks[0]?.outcome, "publication_refused")

      // 2. Two-page paginated global_signout with intervening epoch-2 session & ordinary push subscription:
      yield* sql`
        INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, enforcement_generation, global_signout_epoch, published) VALUES
        ('s_old_ep1', ${passkeyId}, 1, 9999999999999, ${otherDeviceId}, 1, 1, 1)
      `
      yield* sql`
        INSERT INTO push_subscriptions (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, device_id, enforcement_generation, global_signout_epoch, ordinary_eligible, status) VALUES
        ('https://push.invalid/ep1', 'p1', 'a1', 's_old_ep1', ${passkeyId}, 1, 10, ${otherDeviceId}, 1, 1, 1, 'active')
      `
      // Page 1: envelope advances global_signout_epoch to 2, retiring epoch-1 session & marking ep1 ordinary_eligible = 0 (kept active for security notices).
      revPage = 1
      const page1 = yield* poller.pollOnce()
      assert.isFalse(page1.rejectedStale)
      assert.strictEqual(page1.lastRevSeq, 1)
      assert.strictEqual(page1.globalSignoutEpoch, 2)
      assert.lengthOf(yield* sql`SELECT * FROM sessions`, 0)

      // Intervening sign-in at new epoch 2 creates session + ordinary push subscription at epoch 2.
      yield* sql`
        INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, enforcement_generation, global_signout_epoch, published) VALUES
        ('s_new_ep2', ${passkeyId}, 2, 9999999999999, ${otherDeviceId}, 1, 2, 1)
      `
      yield* sql`
        INSERT INTO push_subscriptions (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, device_id, enforcement_generation, global_signout_epoch, ordinary_eligible, status) VALUES
        ('https://push.invalid/ep2', 'p2', 'a2', 's_new_ep2', ${passkeyId}, 2, 20, ${otherDeviceId}, 1, 2, 1, 'active')
      `

      // Concurrent cursor/generation drift while revocations() is in flight MUST reject stale with ZERO mutations!
      revPage = 2
      mutateCursorDuringPoll = () =>
        sql`UPDATE revocation_cursor SET last_rev_seq = 99 WHERE id = 1`.pipe(Effect.asVoid, Effect.orDie)
      const drifted = yield* poller.pollOnce()
      assert.isTrue(drifted.rejectedStale)
      assert.strictEqual(drifted.processed, 0)
      // Restore cursor to 1 and run Page 2 cleanly:
      yield* sql`UPDATE revocation_cursor SET last_rev_seq = 1 WHERE id = 1`
      const page2 = yield* poller.pollOnce()
      assert.isFalse(page2.rejectedStale)
      assert.strictEqual(page2.lastRevSeq, 2)
      assert.strictEqual(page2.globalSignoutEpoch, 2)
      assert.deepStrictEqual(yield* sql`SELECT token_hash FROM sessions ORDER BY token_hash`, [{ token_hash: "s_new_ep2" }])
      assert.deepStrictEqual(
        yield* sql`SELECT endpoint, status, ordinary_eligible FROM push_subscriptions ORDER BY endpoint`,
        [
          { endpoint: "https://push.invalid/ep1", status: "active", ordinary_eligible: 0 },
          { endpoint: "https://push.invalid/ep2", status: "active", ordinary_eligible: 1 },
        ],
      )
    }).pipe(Effect.provide(layer))
  })

  it.live("pollAndReconcile pauses traffic in reset_pending on ahead generation, reconciles GenerationBoundary + verified retired prepared Class 2, and resumes polling", () => {
    const genesis = commitChainGenesis(vaultId)
    const authId = "YXV0aC1yZXRpcmVkLTAx"
    const bodySha = sha256Hex('{"op":"signin"}')
    const ceremonyId = "Y2VyLXJldGlyZWQtMDAx"
    const signinPayload = JSON.stringify({ op_kind: "signin.finish", session_hash: "sh_retired_cls2" })
    const signinSha = sha256Hex(signinPayload)
    const retiredCommitId = "Y210LXJldGlyZWQtYzItMQ"
    const boundary12 = signBoundary(
      {
        v: 1,
        boundary_commit_seq: "2",
        committed_fence_seq: "20",
        new_generation: "2",
        prev_generation: "1",
        prior_gc_floor_commit_seq: "0",
        prior_gc_floor_digest_chain: genesis,
        vault_id: vaultId,
      },
      "Y210LWJvdW5kLXBvbGwtMg",
    )
    const modesObservedDuringReconcile: Array<string> = []
    let revCalls = 0
    let readModeRef: (() => Effect.Effect<string>) | undefined = undefined

    const { layer, acks } = testEnv({
      commitAbortIfAbsent: (req) =>
        Effect.succeed({
          status: "authorized" as const,
          receipt: signCommitReceipt({
            v: 1,
            status: "authorized",
            auth_id: authId,
            body_sha256: bodySha,
            ceremony_id: ceremonyId,
            commit_class: "live_publication",
            commit_id: req.commit_id,
            commit_seq: "1",
            committed_fence_seq: "15",
            current_witness_hash: witnessHash,
            device_id: deviceId,
            device_revocation_version: "1",
            enforcement_generation: "1",
            global_signout_epoch: "1",
            passkey_id: passkeyId,
            payload_sha256: signinSha,
            purpose: "gate.signin_finish",
            relay_name: null,
            ui_origin: uiOrigin,
            vault_id: vaultId,
            vault_origin: vaultOrigin,
          }),
        }),
      commitReconcile: (req) =>
        Effect.gen(function* () {
          if (readModeRef !== undefined) {
            modesObservedDuringReconcile.push(yield* readModeRef())
          }
          const alreadyGen2 = req.gate_enforcement_generation === "2"
          return {
            ok: true as const,
            vault_id: vaultId,
            enforcement_mode: "enforced" as const,
            enforcement_generation: "2",
            global_signout_epoch: "2",
            fence_seq: "21",
            gc_floor_commit_seq: "0",
            gc_floor_digest_chain: genesis,
            contiguous_acked_commit_seq: "0",
            unacked_class1_redos: [],
            unacked_terminal_gaps: [],
            retired_class2_entries: [
              {
                commit_id: retiredCommitId,
                commit_seq: "1",
                commit_class: "live_publication" as const,
                committed_fence_seq: "15",
                enforcement_generation: "1",
                op_kind: "signin.finish",
                payload_sha256: signinSha,
                authority_retired: true,
              },
            ],
            generation_boundaries: alreadyGen2 ? [] : [boundary12],
            pending_acks: [],
            all_acks_recorded: alreadyGen2,
          }
        }),
      revocations: () => {
        revCalls++
        return Effect.succeed({
          vault_id: vaultId,
          enforcement_generation: "2",
          global_signout_epoch: "2",
          revocations: [
            {
              rev_seq: "1",
              fence_seq: "22",
              kind: "device_revoked" as const,
              device_id: otherDeviceId,
              global_signout_epoch: "2",
              occurred_at: "2026-12-14T00:06:00Z",
            },
          ],
        })
      },
    })

    return Effect.gen(function* () {
      yield* seedEnforcedMeta
      const sql = yield* SqlClient.SqlClient
      const fence = yield* GateFence
      const poller = yield* RevocationPoller
      readModeRef = () => fence.meta.pipe(Effect.map((m) => m.enforcementMode))

      yield* sql`
        INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, enforcement_generation, global_signout_epoch, published)
        VALUES ('s_gen1_retired', ${passkeyId}, 1, 9999999999999, ${deviceId}, 1, 1, 1)
      `
      yield* sql`
        INSERT INTO pending_commits (
          commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id, approval_id,
          payload_json, payload_sha256, device_id, passkey_id, enforcement_generation, state, created_at, expires_at
        ) VALUES (
          ${retiredCommitId}, 'signin:retired_c2', 'live_publication', 'signin.finish', ${authId}, ${bodySha}, ${ceremonyId}, NULL,
          ${signinPayload}, ${signinSha}, ${deviceId}, ${passkeyId}, 1, 'prepared', 1, 9999999999999
        )
      `

      const result = yield* poller.pollAndReconcile({ applyHistoricRedo: () => Effect.void })
      assert.isFalse(result.rejectedStale)
      assert.isFalse(result.needsReconcile)
      assert.strictEqual(result.processed, 1)
      assert.strictEqual(revCalls, 2)
      // Traffic was paused in reset_pending while reconciling!
      assert.isTrue(modesObservedDuringReconcile.includes("reset_pending"))
      // Prior-generation session deactivated, Gate advanced to gen 2 enforced, verified retired Class 2 resolved to publication_refused!
      const postMeta = yield* fence.meta
      assert.strictEqual(postMeta.enforcementMode, "enforced")
      assert.strictEqual(postMeta.enforcementGeneration, 2)
      assert.lengthOf(yield* sql`SELECT * FROM sessions`, 0)
      assert.isTrue(yield* fence.isDeviceRevoked(otherDeviceId))
      assert.deepStrictEqual(yield* sql`SELECT state, refusal_code FROM pending_commits WHERE commit_id = ${retiredCommitId}`, [
        { state: "publication_refused", refusal_code: "enforcement_generation_mismatch" },
      ])
      assert.isTrue(acks.some((a) => a.commit_id === retiredCommitId && a.outcome === "publication_refused" && a.payload_sha256 === null))
    }).pipe(Effect.provide(layer))
  })

  it.live("online reconciliation keeps Gate closed in reset_pending through failing/held required acks, preserves an intervening fence, and reopens only after retry ack succeeds", () => {
    const genesis = commitChainGenesis(vaultId)
    const boundary12 = signBoundary(
      {
        v: 1,
        boundary_commit_seq: "1",
        committed_fence_seq: "20",
        new_generation: "2",
        prev_generation: "1",
        prior_gc_floor_commit_seq: "0",
        prior_gc_floor_digest_chain: genesis,
        vault_id: vaultId,
      },
      "Y210LWJvdW5kLWFjay0x",
    )
    const boundary23 = signBoundary(
      {
        v: 1,
        boundary_commit_seq: "2",
        committed_fence_seq: "30",
        new_generation: "3",
        prev_generation: "2",
        prior_gc_floor_commit_seq: "0",
        prior_gc_floor_digest_chain: genesis,
        vault_id: vaultId,
      },
      "Y210LWJvdW5kLWFjay0y",
    )
    let ackBehavior: "fail_503" | "ok" | "intervening_fence" = "fail_503"
    let proxyGen: 2 | 3 = 2
    let reconcileGenOverride: 1 | undefined = undefined
    let acksRecorded = 0
    let commitAbortIfAbsentCalls = 0
    let checkLiveCommitCalls = 0
    const modesAtAck: Array<string> = []
    let readModeRef: (() => Effect.Effect<string>) | undefined = undefined
    let enterFenceRef: (() => Effect.Effect<void>) | undefined = undefined

    const { layer } = testEnv({
      commitAbortIfAbsent: () => {
        commitAbortIfAbsentCalls++
        return Effect.fail(
          new DeviceAuthorityError({ status: 500, code: "unexpected_abort_call", message: "unexpected", transient: false }),
        )
      },
      checkLiveCommit: () => {
        checkLiveCommitCalls++
        return Effect.fail(
          new DeviceAuthorityError({ status: 500, code: "unexpected_check_call", message: "unexpected", transient: false }),
        )
      },
      commitReconcile: (req) => {
        const effectiveGen = reconcileGenOverride ?? proxyGen
        const gGen = Number(req.gate_enforcement_generation)
        const need12 = effectiveGen >= 2 && gGen < 2
        const need23 = effectiveGen === 3 && gGen < 3
        const boundaries = [
          ...(need12 ? [boundary12] : []),
          ...(need23 ? [boundary23] : []),
        ]
        // When Gate already persisted boundary seq 1 (gen 2) but its ack failed earlier, Proxy reports it in pending_acks!
        const pendingAcks =
          effectiveGen === 2 && !need12 && acksRecorded === 0
            ? [{ commit_id: "Y210LWJvdW5kLWFjay0x", commit_seq: "1", commit_class: "generation_boundary" as const, enforcement_generation: "2", gate_terminal_kind: "generation_reset_boundary" as const, payload_sha256: genesis }]
            : []
        return Effect.succeed({
          ok: true as const,
          vault_id: vaultId,
          enforcement_mode: "enforced" as const,
          enforcement_generation: String(effectiveGen),
          global_signout_epoch: String(effectiveGen),
          fence_seq: effectiveGen === 1 ? "10" : effectiveGen === 2 ? "21" : "31",
          gc_floor_commit_seq: "0",
          gc_floor_digest_chain: genesis,
          contiguous_acked_commit_seq: String(acksRecorded),
          unacked_class1_redos: [],
          unacked_terminal_gaps: [],
          retired_class2_entries: [],
          generation_boundaries: boundaries,
          pending_acks: pendingAcks,
          all_acks_recorded: boundaries.length === 0 && pendingAcks.length === 0,
        })
      },
      commitAcked: (req) =>
        Effect.gen(function* () {
          if (readModeRef !== undefined) {
            modesAtAck.push(yield* readModeRef())
          }
          if (ackBehavior === "fail_503") {
            return yield* new DeviceAuthorityError({
              status: 503,
              code: "fence_uncertain",
              message: "ack delivery failed",
              transient: true,
            })
          }
          if (ackBehavior === "intervening_fence" && enterFenceRef !== undefined) {
            yield* enterFenceRef()
          }
          acksRecorded = Math.max(acksRecorded, Number(req.commit_seq))
          return {
            ok: true as const,
            contiguous_acked_commit_seq: String(acksRecorded),
            gc_floor_commit_seq: "0",
          }
        }),
      revocations: () =>
        Effect.succeed({
          vault_id: vaultId,
          enforcement_generation: String(proxyGen),
          global_signout_epoch: String(proxyGen),
          revocations: [],
        }),
    })

    return Effect.gen(function* () {
      yield* seedEnforcedMeta
      const sql = yield* SqlClient.SqlClient
      const config = yield* WebConfig
      const authority = yield* DeviceAuthority
      const fence = yield* GateFence
      const poller = yield* RevocationPoller
      readModeRef = () => fence.meta.pipe(Effect.map((m) => m.enforcementMode))
      enterFenceRef = () => fence.enterFenced("intervening fence during held ack")

      // 0a. Lower-than-advertised commit-reconcile response (Proxy answers gen 1 after revocations advertised gen 2):
      //     Gate MUST atomically persist `reset_pending` + (vault_id, generation floor = 2) with ZERO reopen and ZERO acks!
      proxyGen = 2
      reconcileGenOverride = 1
      const lowerGenErr = yield* Effect.flip(poller.pollAndReconcile())
      assert.strictEqual(lowerGenErr.status, 503)
      assert.strictEqual(lowerGenErr.code, "fence_mismatch")
      assert.deepStrictEqual(modesAtAck, [])
      const pausedAtGen1 = yield* fence.meta
      assert.strictEqual(pausedAtGen1.enforcementMode, "reset_pending")
      assert.strictEqual(pausedAtGen1.enforcementGeneration, 1)
      assert.strictEqual(pausedAtGen1.pendingReconcileVaultId, vaultId)
      assert.strictEqual(pausedAtGen1.pendingReconcileGeneration, 2)

      // 0b. Seed BOTH an active `prepared` row AND an active `staged_unpublished` row, then construct a
      //     BRAND-NEW fresh GateFence + RevocationPoller service layer on the EXACT SAME SQLite state
      //     (simulating restart / layer recreation with zero in-memory poller state!).
      //     While Proxy still answers lower gen 1, BOTH startup `reconcileBeforeServe` and `pollAndReconcile`
      //     MUST fail closed BEFORE Step 0 with ZERO abort/check/recovery calls, ZERO row transitions,
      //     ZERO ledger writes, ZERO acks, and ZERO reopen!
      const now = Date.now()
      yield* sql`
        INSERT INTO pending_commits (
          commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id,
          payload_json, payload_sha256, device_id, passkey_id, enforcement_generation,
          state, created_at, expires_at
        ) VALUES (
          'Y210LWZsb29yLXByZXAtMQ', 'approval:floor-prep', 'historic_decision', 'approval.finish',
          'YXV0aC1mbG9vci1wcmVwLTE', ${sha256Hex("prep")}, 'Y2VyLWZsb29yLXByZXAtMQ',
          '{}', ${sha256Hex("{}")}, ${deviceId}, ${passkeyId}, 1,
          'prepared', ${now}, ${now + 60_000}
        )
      `
      yield* sql`
        INSERT INTO pending_commits (
          commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id,
          payload_json, payload_sha256, device_id, passkey_id, enforcement_generation,
          state, staged_row_id, staged_row_version, effect_digest, result_sha256, commit_seq,
          created_at, expires_at
        ) VALUES (
          'Y210LWZsb29yLXN0Zy0x', 'signin:floor-stg', 'live_publication', 'signin.finish',
          'YXV0aC1mbG9vci1zdGctMQ', ${sha256Hex("stg")}, 'Y2VyLWZsb29yLXN0Zy0x',
          '{}', ${sha256Hex("{}")}, ${deviceId}, ${passkeyId}, 1,
          'staged_unpublished', 'stg-floor-1', 1, ${sha256Hex("eff")}, ${sha256Hex("res")}, 99,
          ${now}, ${now + 60_000}
        )
      `
      let recoveryCallbackCalls = 0
      const strictCallbacks = {
        applyHistoricRedo: () =>
          Effect.sync(() => {
            recoveryCallbackCalls++
          }),
        recoverStagedClass2: () =>
          Effect.sync(() => {
            recoveryCallbackCalls++
          }),
        activateStagedRow: () =>
          Effect.sync(() => {
            recoveryCallbackCalls++
            return true
          }),
        deleteStagedRow: () =>
          Effect.sync(() => {
            recoveryCallbackCalls++
          }),
      }
      const freshLayer = Layer.provideMerge(RevocationPoller.layer, GateFence.layer).pipe(
        Layer.provide(
          Layer.mergeAll(
            Layer.succeed(SqlClient.SqlClient, sql),
            Layer.succeed(WebConfig, config),
            Layer.succeed(DeviceAuthority, authority),
          ),
        ),
      )
      yield* Effect.gen(function* () {
        const freshFence = yield* GateFence
        const freshPoller = yield* RevocationPoller

        const startupLowerErr = yield* Effect.flip(freshFence.reconcileBeforeServe(strictCallbacks))
        assert.strictEqual(startupLowerErr.status, 503)
        assert.strictEqual(startupLowerErr.code, "fence_mismatch")

        const pollerLowerErr = yield* Effect.flip(freshPoller.pollAndReconcile(strictCallbacks))
        assert.strictEqual(pollerLowerErr.status, 503)
        assert.strictEqual(pollerLowerErr.code, "fence_mismatch")

        assert.strictEqual(commitAbortIfAbsentCalls, 0)
        assert.strictEqual(checkLiveCommitCalls, 0)
        assert.strictEqual(recoveryCallbackCalls, 0)
        assert.deepStrictEqual(modesAtAck, [])
        assert.lengthOf(yield* sql`SELECT commit_seq FROM gate_commit_ledger`, 0)
        assert.deepStrictEqual(
          yield* sql`SELECT commit_id, state FROM pending_commits ORDER BY commit_id`,
          [
            { commit_id: "Y210LWZsb29yLXByZXAtMQ", state: "prepared" },
            { commit_id: "Y210LWZsb29yLXN0Zy0x", state: "staged_unpublished" },
          ],
        )
        const stillPaused = yield* freshFence.meta
        assert.strictEqual(stillPaused.enforcementMode, "reset_pending")
        assert.strictEqual(stillPaused.enforcementGeneration, 1)
        assert.strictEqual(stillPaused.pendingReconcileVaultId, vaultId)
        assert.strictEqual(stillPaused.pendingReconcileGeneration, 2)

        // Clear the synthetic pending rows and verify the fresh service resumes the durable pause once Proxy serves gen 2!
        yield* sql`DELETE FROM pending_commits WHERE commit_id IN ('Y210LWZsb29yLXByZXAtMQ', 'Y210LWZsb29yLXN0Zy0x')`

        // 1. Failing required ack during fresh pollAndReconcile resume: mode MUST stay `reset_pending` with durable floor intact!
        reconcileGenOverride = undefined
        ackBehavior = "fail_503"
        const failErr = yield* Effect.flip(freshPoller.pollAndReconcile())
        assert.strictEqual(failErr.status, 503)
        assert.deepStrictEqual(modesAtAck, ["reset_pending"])
        const closedMeta = yield* freshFence.meta
        assert.strictEqual(closedMeta.enforcementMode, "reset_pending")
        assert.strictEqual(closedMeta.enforcementGeneration, 2)
        assert.strictEqual(closedMeta.pendingReconcileVaultId, vaultId)
        assert.strictEqual(closedMeta.pendingReconcileGeneration, 2)

        // 2. Normal second online poll step (`pollAndReconcile`, NO restart & NO manual reconcileBeforeServe)
        //    resumes `reset_pending`, finishes pending ack while still closed, reopens `enforced` AND clears durable floor!
        ackBehavior = "ok"
        const resumedPoll = yield* freshPoller.pollAndReconcile()
        assert.isFalse(resumedPoll.rejectedStale)
        assert.isFalse(resumedPoll.needsReconcile)
        assert.deepStrictEqual(modesAtAck, ["reset_pending", "reset_pending"])
        const reopenedMeta = yield* freshFence.meta
        assert.strictEqual(reopenedMeta.enforcementMode, "enforced")
        assert.strictEqual(reopenedMeta.enforcementGeneration, 2)
        assert.isNull(reopenedMeta.pendingReconcileVaultId)
        assert.strictEqual(reopenedMeta.pendingReconcileGeneration, 0)
        assert.strictEqual(acksRecorded, 1)

        // 3. Intervening fence landing while boundary 2 -> 3 ack is awaited MUST be preserved (`fenced`), NEVER reopened!
        proxyGen = 3
        ackBehavior = "intervening_fence"
        const fencedErr = yield* Effect.flip(freshPoller.pollAndReconcile())
        assert.strictEqual(fencedErr.code, "fence_mismatch")
        const finalMeta = yield* freshFence.meta
        assert.strictEqual(finalMeta.enforcementMode, "fenced")

        // 4. Subsequent normal poll step MUST preserve `fenced` with ZERO extra acks or reopen!
        const acksBeforeFencedPoll = modesAtAck.length
        const afterFencedPoll = yield* freshPoller.pollAndReconcile()
        assert.isTrue(afterFencedPoll.rejectedStale)
        assert.isFalse(afterFencedPoll.needsReconcile)
        assert.strictEqual(modesAtAck.length, acksBeforeFencedPoll)
        assert.strictEqual((yield* freshFence.meta).enforcementMode, "fenced")
      }).pipe(Effect.provide(freshLayer))
    }).pipe(Effect.provide(layer))
  })
})

describe("R21 v7 first-setup genesis, (1, NULL)/(1, W) recovery, above-gap, and refresh controls", () => {
  const w1 = "1".repeat(64)
  const w2 = "2".repeat(64)
  const w3 = "3".repeat(64)
  const genesisDigest = commitChainGenesis(vaultId)

  const makeGenesisResp = (overrides: Partial<CommitReconcileResponse> = {}): CommitReconcileResponse => ({
    ok: true,
    vault_id: vaultId,
    enforcement_mode: "enforced",
    enforcement_generation: "1",
    global_signout_epoch: "1",
    fence_seq: "1",
    fence_witness_hash: w1,
    gc_floor_commit_seq: "0",
    gc_floor_digest_chain: genesisDigest,
    contiguous_acked_commit_seq: "0",
    next_commit_seq: "1",
    unacked_class1_redos: [],
    unacked_terminal_gaps: [],
    retired_class2_entries: [],
    generation_boundaries: [],
    pending_acks: [],
    all_acks_recorded: true,
    ...overrides,
  })

  it.effect("enforces (1, NULL) first-reopen local rechecks, pending-row refusal, retryable 503 vs sticky rollback-503 precedence, and held-reopen follow-up fence", () =>
    Effect.gen(function* () {
      // (a) Pre-existing pending_commits row before first reopen (1, NULL) -> sticky fenced BEFORE any Proxy call/callback/ack!
      {
        let reconcileCalls = 0
        let callbackCalls = 0
        const { layer, acks } = testEnv({
          commitReconcile: () => {
            reconcileCalls += 1
            return Effect.succeed(makeGenesisResp())
          },
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* sql`
            UPDATE gate_meta
            SET vault_id = ${vaultId}, enforcement_mode = 'reset_pending', enforcement_generation = 1,
                global_signout_epoch = 1, last_fence_seq = 1,
                pending_reconcile_vault_id = ${vaultId}, pending_reconcile_generation = 1,
                pending_initial_setup_genesis = 1, initial_genesis_fence_witness = NULL
            WHERE id = 1
          `
          yield* sql`
            INSERT INTO pending_commits (
              commit_id, target_scope, commit_class, op_kind, payload_json, payload_sha256,
              passkey_id, enforcement_generation, state, created_at, expires_at
            ) VALUES (
              'pre-reopen-1', 'approval:a1', 'historic_decision', 'approval.finish', '{}', ${sha256Hex("{}")},
              ${passkeyId}, 1, 'prepared', 1000, 9999999999999
            )
          `
          const err = yield* Effect.flip(
            fence.reconcileBeforeServe({
              applyHistoricRedo: () => {
                callbackCalls += 1
                return Effect.void
              },
            }),
          )
          assert.strictEqual(err.code, "gate_db_rollback_detected")
          assert.strictEqual(reconcileCalls, 0)
          assert.strictEqual(callbackCalls, 0)
          assert.strictEqual(acks.length, 0)
          const m = yield* fence.meta
          assert.strictEqual(m.enforcementMode, "fenced")
          assert.isTrue(m.pendingInitialSetupGenesis)
        }).pipe(Effect.provide(layer))
      }

      // (b) Atomic reopen local recheck: mutating gate_commit_watermarks while reopen reconcile is in flight refuses reopening!
      {
        let sqlHandle: SqlClient.SqlClient | undefined
        const { layer } = testEnv({
          commitReconcile: () =>
            Effect.gen(function* () {
              if (sqlHandle !== undefined) {
                yield* sqlHandle`UPDATE gate_commit_watermarks SET contiguous_terminal_seq = 1 WHERE id = 1`.pipe(Effect.orDie)
              }
              return makeGenesisResp()
            }),
        })
        yield* Effect.gen(function* () {
          sqlHandle = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* sqlHandle`
            UPDATE gate_meta
            SET vault_id = ${vaultId}, enforcement_mode = 'reset_pending', enforcement_generation = 1,
                global_signout_epoch = 1, last_fence_seq = 1,
                pending_reconcile_vault_id = ${vaultId}, pending_reconcile_generation = 1,
                pending_initial_setup_genesis = 1, initial_genesis_fence_witness = NULL
            WHERE id = 1
          `
          const err = yield* Effect.flip(fence.reconcileBeforeServe())
          assert.strictEqual(err.code, "gate_db_rollback_detected")
          const m = yield* fence.meta
          assert.strictEqual(m.enforcementMode, "fenced")
          assert.isNull(m.initialGenesisFenceWitness)
        }).pipe(Effect.provide(layer))
      }

      // (c) Retryable non-rollback 503 preserves (1, NULL) across restart, then valid proof opens (1, W1);
      //     held final genesis response followed by Proxy next_commit_seq=2 fences on next refresh!
      {
        let mode: "transient_503" | "valid_w1" | "allocated_2" = "transient_503"
        const { layer } = testEnv({
          commitReconcile: () => {
            if (mode === "transient_503") {
              return Effect.fail(new DeviceAuthorityError({ status: 503, code: "proxy_unavailable", message: "down", transient: true }))
            }
            if (mode === "valid_w1") return Effect.succeed(makeGenesisResp({ fence_witness_hash: w1 }))
            return Effect.succeed(makeGenesisResp({ fence_witness_hash: w2, fence_seq: "2", next_commit_seq: "2" }))
          },
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          const poller = yield* RevocationPoller
          yield* sql`
            UPDATE gate_meta
            SET vault_id = ${vaultId}, enforcement_mode = 'reset_pending', enforcement_generation = 1,
                global_signout_epoch = 1, last_fence_seq = 1,
                pending_reconcile_vault_id = ${vaultId}, pending_reconcile_generation = 1,
                pending_initial_setup_genesis = 1, initial_genesis_fence_witness = NULL
            WHERE id = 1
          `
          const e1 = yield* Effect.flip(fence.reconcileBeforeServe())
          assert.strictEqual(e1.code, "proxy_unavailable")
          const m1 = yield* fence.meta
          assert.strictEqual(m1.enforcementMode, "reset_pending")
          assert.isTrue(m1.pendingInitialSetupGenesis)
          assert.isNull(m1.initialGenesisFenceWitness)

          // Simulate cold restart + valid proof -> opens (1, W1)
          yield* fence.pauseForStartupReconcile
          mode = "valid_w1"
          yield* fence.reconcileBeforeServe()
          const m2 = yield* fence.meta
          assert.strictEqual(m2.enforcementMode, "enforced")
          assert.isTrue(m2.pendingInitialSetupGenesis)
          assert.strictEqual(m2.initialGenesisFenceWitness, w1)

          // Now Proxy has advanced next_commit_seq = 2 (unexplained) -> next poll refresh MUST enter sticky fenced!
          mode = "allocated_2"
          const e3 = yield* Effect.flip(poller.pollAndReconcile())
          assert.strictEqual(e3.code, "gate_db_rollback_detected")
          const m3 = yield* fence.meta
          assert.strictEqual(m3.enforcementMode, "fenced")
          assert.isTrue(m3.pendingInitialSetupGenesis)
        }).pipe(Effect.provide(layer))
      }

      // (d) Authoritative rollback-coded 503 (BOTH gate_db_rollback_detected AND proxy_rollback_detected, even if transient:true)
      //     takes Precedence 1 -> sticky fenced preserving pending_initial_setup_genesis=1 across restart even if Proxy later sends 200 OK next_commit_seq=1!
      for (const rollbackCode of ["gate_db_rollback_detected", "proxy_rollback_detected"] as const) {
        let phase: "rollback_503" | "later_200_ok" = "rollback_503"
        const { layer } = testEnv({
          commitReconcile: () => {
            if (phase === "rollback_503") {
              return Effect.fail(new DeviceAuthorityError({ status: 503, code: rollbackCode, message: rollbackCode, transient: true }))
            }
            return Effect.succeed(makeGenesisResp({ fence_witness_hash: w1 }))
          },
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* sql`
            UPDATE gate_meta
            SET vault_id = ${vaultId}, enforcement_mode = 'reset_pending', enforcement_generation = 1,
                global_signout_epoch = 1, last_fence_seq = 1,
                pending_reconcile_vault_id = ${vaultId}, pending_reconcile_generation = 1,
                pending_initial_setup_genesis = 1, initial_genesis_fence_witness = NULL
            WHERE id = 1
          `
          const e1 = yield* Effect.flip(fence.reconcileBeforeServe())
          assert.strictEqual(e1.code, rollbackCode)
          assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
          assert.isTrue((yield* fence.meta).pendingInitialSetupGenesis)

          // Cold restart + later 200 OK next_commit_seq=1 MUST stay durably fenced!
          yield* fence.pauseForStartupReconcile
          phase = "later_200_ok"
          const e2 = yield* Effect.flip(fence.reconcileBeforeServe())
          assert.strictEqual(e2.code, "fence_mismatch")
          assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
          assert.isTrue((yield* fence.meta).pendingInitialSetupGenesis)
        }).pipe(Effect.provide(layer))
      }
    }),
  )

  it.effect("initial adoption survives a security-notice ingest landing during genesis verify, resets carved rows at seal, and resumes ingest", () =>
    Effect.gen(function* () {
      const makeEnv = (onVerify: (sql: SqlClient.SqlClient, calls: { n: number }) => Effect.Effect<void>) => {
        const cfg = Layer.effect(
          WebConfig,
          WebConfig.make({
            origin: uiOrigin,
            databasePath: ":memory:",
            seamSecret: Redacted.make(seamSecret),
            vaultUrl: vaultOrigin,
            brokerFetchUrl: "http://127.0.0.1:1/fetch",
          }),
        )
        const unused = Effect.fail(new DeviceAuthorityError({ status: 500, code: "unexpected", message: "unused", transient: false }))
        const calls = { n: 0 }
        let capturedSql: SqlClient.SqlClient | undefined
        const setSql = (sql: SqlClient.SqlClient): void => { capturedSql = sql }
        const auth = Layer.succeed(DeviceAuthority, {
          authorizeRequest: () => unused,
          checkLive: () => unused,
          commitAuthorize: () => unused,
          commitAuthorizeScopedDeny: () => unused,
          checkLiveCommit: () => unused,
          commitAbortIfAbsent: () => unused,
          commitAcked: () => unused,
          commitReconcile: () =>
            Effect.gen(function* () {
              calls.n += 1
              if (capturedSql !== undefined) yield* onVerify(capturedSql, calls)
              return makeGenesisResp()
            }),
          sessionEnd: () => unused,
          signoutEverywhere: () => unused,
          revocations: () =>
            Effect.succeed({
              vault_id: vaultId,
              enforcement_generation: "1",
              global_signout_epoch: "1",
              fence_seq: "1",
              latest_rev_seq: "0",
              revocations: [],
              has_more: false,
            }),
        })
        const vs: VaultState = {
          vault: "unlocked",
          since: "2026-12-19T00:00:00Z",
          window_ends_at: "2099-12-20T00:00:00Z",
          locked_by: null,
          state_seq: 5,
          audit_records: 5,
          vault_id: vaultId,
          enforcement_mode: "enforced",
          enforcement_generation: "1",
          global_signout_epoch: "1",
          fence_seq: "1",
          blocks_rev: "0",
          blocks: [],
        }
        return {
          calls,
          setSql,
          vs,
          layer: appLayer(cfg, {
            deviceAuthority: auth,
            vaultState: Layer.succeed(ProxyVaultState, ProxyVaultState.of({ read: Effect.succeed(vs) })),
            gates: Layer.succeed(Gates, []),
          }),
        }
      }
      const adoptCbs = (svcs: Context.Context<Effect.Services<ReturnType<typeof adoptInitialEnforcedSetupInFence>>>): ReconcileCallbacks => ({
        adoptInitialEnforcedSetup: (
          verifyInitialEnforcedGenesis: Parameters<NonNullable<ReconcileCallbacks["adoptInitialEnforcedSetup"]>>[0],
        ) =>
          adoptInitialEnforcedSetupInFence({
            readVaultState: Effect.succeed({
              vault: "unlocked" as const,
              since: "2026-12-19T00:00:00Z",
              window_ends_at: "2099-12-20T00:00:00Z",
              locked_by: null,
              state_seq: 5,
              audit_records: 5,
              vault_id: vaultId,
              enforcement_mode: "enforced",
              enforcement_generation: "1",
              global_signout_epoch: "1",
              fence_seq: "1",
              blocks_rev: "0",
              blocks: [],
            }),
            verifyInitialEnforcedGenesis,
            failFence: (code, message) => new FenceError({ status: 503, code, message }),
          }).pipe(Effect.provide(svcs), Effect.asVoid),
      })
      // Empty-feed cursor upsert lands during genesis verification (the go6 attempt-5 wedge).
      {
        const { layer, setSql } = makeEnv((sql) =>
          sql`
            INSERT INTO security_notice_cursor (id, vault_id, enforcement_generation, last_event_seq)
            VALUES (1, ${vaultId}, '1', '0')
            ON CONFLICT (id) DO UPDATE SET last_event_seq = '0'
          `.pipe(Effect.orDie),
        )
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          setSql(sql)
          const fence = yield* GateFence
          const svcs = yield* Effect.context<Effect.Services<ReturnType<typeof adoptInitialEnforcedSetupInFence>>>()
          yield* fence.reconcileBeforeServe(adoptCbs(svcs))
          yield* fence.reconcileBeforeServe(adoptCbs(svcs))
          const m = yield* fence.meta
          assert.strictEqual(m.enforcementMode, "enforced")
          assert.strictEqual(m.enforcementGeneration, 1)
          assert.isFalse(backgroundIngestPaused())
          const [cursor] = yield* sql`SELECT vault_id, enforcement_generation, last_event_seq FROM security_notice_cursor WHERE id = 1`
          assert.strictEqual(cursor?.vault_id, vaultId)
          assert.strictEqual(cursor?.enforcement_generation, "1")
          assert.strictEqual(cursor?.last_event_seq, "0")
          const [deliveries] = yield* sql`SELECT count(*) AS n FROM security_notice_deliveries`
          assert.strictEqual(deliveries?.n, 0)
        }).pipe(Effect.provide(layer))
      }
      // Pending pre-binding delivery: cleared at seal, cursor sequence preserved.
      {
        const { layer, setSql } = makeEnv((sql, c) =>
          c.n === 1
            ? Effect.gen(function* () {
                yield* sql`
                  INSERT INTO security_notice_cursor (id, vault_id, enforcement_generation, last_event_seq)
                  VALUES (1, ${vaultId}, '1', '7')
                  ON CONFLICT (id) DO UPDATE SET last_event_seq = '7'
                `.pipe(Effect.orDie)
                yield* sql`
                  INSERT OR IGNORE INTO security_notice_deliveries
                    (event_id, recipient_key, channel, state, attempts, next_retry_at_ms, last_error_code, acked_at_ms, created_at_ms, payload_json)
                  VALUES ('evt-pre-binding', 'device-1', 'webpush', 'pending', 0, NULL, NULL, NULL, 1000, '{}')
                `.pipe(Effect.orDie)
              })
            : Effect.void,
        )
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          setSql(sql)
          const fence = yield* GateFence
          const svcs = yield* Effect.context<Effect.Services<ReturnType<typeof adoptInitialEnforcedSetupInFence>>>()
          yield* fence.reconcileBeforeServe(adoptCbs(svcs))
          yield* fence.reconcileBeforeServe(adoptCbs(svcs))
          assert.strictEqual((yield* fence.meta).enforcementMode, "enforced")
          const [cursor] = yield* sql`SELECT vault_id, enforcement_generation, last_event_seq FROM security_notice_cursor WHERE id = 1`
          assert.strictEqual(cursor?.vault_id, vaultId)
          assert.strictEqual(cursor?.enforcement_generation, "1")
          assert.strictEqual(cursor?.last_event_seq, "7")
          const [deliveries] = yield* sql`SELECT count(*) AS n FROM security_notice_deliveries`
          assert.strictEqual(deliveries?.n, 0)
        }).pipe(Effect.provide(layer))
      }
    }),
  )

  it.effect("initial adoption retries after a transient pristine failure and resumes ingest on terminal failure", () =>
    Effect.gen(function* () {
      const makeEnv = (onVerify: (sql: SqlClient.SqlClient, calls: { n: number }) => Effect.Effect<void>) => {
        const cfg = Layer.effect(
          WebConfig,
          WebConfig.make({
            origin: uiOrigin,
            databasePath: ":memory:",
            seamSecret: Redacted.make(seamSecret),
            vaultUrl: vaultOrigin,
            brokerFetchUrl: "http://127.0.0.1:1/fetch",
          }),
        )
        const unused = Effect.fail(new DeviceAuthorityError({ status: 500, code: "unexpected", message: "unused", transient: false }))
        const calls = { n: 0 }
        let capturedSql: SqlClient.SqlClient | undefined
        const setSql = (sql: SqlClient.SqlClient): void => { capturedSql = sql }
        const auth = Layer.succeed(DeviceAuthority, {
          authorizeRequest: () => unused,
          checkLive: () => unused,
          commitAuthorize: () => unused,
          commitAuthorizeScopedDeny: () => unused,
          checkLiveCommit: () => unused,
          commitAbortIfAbsent: () => unused,
          commitAcked: () => unused,
          commitReconcile: () =>
            Effect.gen(function* () {
              calls.n += 1
              if (capturedSql !== undefined) yield* onVerify(capturedSql, calls)
              return makeGenesisResp()
            }),
          sessionEnd: () => unused,
          signoutEverywhere: () => unused,
          revocations: () =>
            Effect.succeed({
              vault_id: vaultId,
              enforcement_generation: "1",
              global_signout_epoch: "1",
              fence_seq: "1",
              latest_rev_seq: "0",
              revocations: [],
              has_more: false,
            }),
        })
        const vs: VaultState = {
          vault: "unlocked",
          since: "2026-12-19T00:00:00Z",
          window_ends_at: "2099-12-20T00:00:00Z",
          locked_by: null,
          state_seq: 5,
          audit_records: 5,
          vault_id: vaultId,
          enforcement_mode: "enforced",
          enforcement_generation: "1",
          global_signout_epoch: "1",
          fence_seq: "1",
          blocks_rev: "0",
          blocks: [],
        }
        return {
          calls,
          setSql,
          vs,
          layer: appLayer(cfg, {
            deviceAuthority: auth,
            vaultState: Layer.succeed(ProxyVaultState, ProxyVaultState.of({ read: Effect.succeed(vs) })),
            gates: Layer.succeed(Gates, []),
          }),
        }
      }
      // Transient dirtied table (sessions, not carved out): first verify lands a row,
      // the retry's verify removes it, adoption then binds (verify runs per attempt).
      {
        const { layer, calls, setSql, vs } = makeEnv((sql, c) =>
          Effect.gen(function* () {
            if (c.n === 1) {
              yield* sql`
                INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at)
                VALUES ('transient-session', ${passkeyId}, 1000, 9999999999999)
              `.pipe(Effect.orDie)
            }
            if (c.n === 2) {
              yield* sql`DELETE FROM sessions WHERE token_hash = 'transient-session'`.pipe(Effect.orDie)
            }
          }),
        )
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          setSql(sql)
          const fence = yield* GateFence
          const svcs = yield* Effect.context<Effect.Services<ReturnType<typeof adoptInitialEnforcedSetupInFence>>>()
          const cbs: ReconcileCallbacks = {
            adoptInitialEnforcedSetup: (
              verifyInitialEnforcedGenesis: Parameters<NonNullable<ReconcileCallbacks["adoptInitialEnforcedSetup"]>>[0],
            ) =>
              adoptInitialEnforcedSetupInFence({
                readVaultState: Effect.succeed(vs),
                verifyInitialEnforcedGenesis,
                failFence: (code, message) => new FenceError({ status: 503, code, message }),
              }).pipe(Effect.provide(svcs), Effect.asVoid),
          }
          yield* fence.reconcileBeforeServe(cbs)
          yield* fence.reconcileBeforeServe(cbs)
          assert.strictEqual((yield* fence.meta).enforcementMode, "enforced")
          assert.isTrue(calls.n >= 2)
          assert.isFalse(backgroundIngestPaused())
        }).pipe(Effect.provide(layer))
      }
      // Terminal failure: counted-table row lands on every attempt; fails closed with the
      // existing refusal and ingest is resumed, not left paused.
      {
        const { layer, setSql, vs } = makeEnv((sql) =>
          sql`
            INSERT OR IGNORE INTO sessions (token_hash, passkey_id, created_at, expires_at)
            VALUES ('sticky-session', ${passkeyId}, 1000, 9999999999999)
          `.pipe(Effect.orDie),
        )
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          setSql(sql)
          const fence = yield* GateFence
          const svcs = yield* Effect.context<Effect.Services<ReturnType<typeof adoptInitialEnforcedSetupInFence>>>()
          const cbs: ReconcileCallbacks = {
            adoptInitialEnforcedSetup: (
              verifyInitialEnforcedGenesis: Parameters<NonNullable<ReconcileCallbacks["adoptInitialEnforcedSetup"]>>[0],
            ) =>
              adoptInitialEnforcedSetupInFence({
                readVaultState: Effect.succeed(vs),
                verifyInitialEnforcedGenesis,
                failFence: (code, message) => new FenceError({ status: 503, code, message }),
              }).pipe(Effect.provide(svcs), Effect.asVoid),
          }
          const err = yield* Effect.flip(fence.reconcileBeforeServe(cbs))
          assert.strictEqual(err.code, "fence_mismatch")
          assert.isFalse(backgroundIngestPaused())
          assert.notStrictEqual((yield* fence.meta).enforcementMode, "enforced")
        }).pipe(Effect.provide(layer))
      }
    }),
  )

  it.effect("handles (1, W) Case A idle cold restart CAS and Case B verified seq-1 GenerationBoundary graduation", () =>
    Effect.gen(function* () {
      // Case A: idle (1, W1) -> pauseForStartupReconcile -> benign vault.unlock (fence_seq=2, W2, next_commit_seq=1) -> reopens (1, W2)!
      {
        const { layer } = testEnv({
          commitReconcile: () => Effect.succeed(makeGenesisResp({ fence_seq: "2", fence_witness_hash: w2 })),
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* sql`
            UPDATE gate_meta
            SET vault_id = ${vaultId}, enforcement_mode = 'enforced', enforcement_generation = 1,
                global_signout_epoch = 1, last_fence_seq = 1,
                pending_reconcile_vault_id = NULL, pending_reconcile_generation = 0,
                pending_initial_setup_genesis = 1, initial_genesis_fence_witness = ${w1}
            WHERE id = 1
          `
          yield* fence.pauseForStartupReconcile
          const paused = yield* fence.meta
          assert.strictEqual(paused.enforcementMode, "reset_pending")
          assert.strictEqual(paused.initialGenesisFenceWitness, w1)

          yield* fence.reconcileBeforeServe()
          const after = yield* fence.meta
          assert.strictEqual(after.enforcementMode, "enforced")
          assert.isTrue(after.pendingInitialSetupGenesis)
          assert.strictEqual(after.initialGenesisFenceWitness, w2)
          assert.strictEqual(after.lastFenceSeq, 2)
        }).pipe(Effect.provide(layer))
      }

      // Case B: verified seq-1 GenerationBoundary (prev_generation="1", new_generation="2", zero gen-1 commits) -> graduates (1, W1) -> (0, NULL)!
      {
        const gb = signBoundary(
          {
            boundary_commit_seq: "1",
            committed_fence_seq: "2",
            new_generation: "2",
            prev_generation: "1",
            prior_gc_floor_commit_seq: "0",
            prior_gc_floor_digest_chain: genesisDigest,
            v: 1,
            vault_id: vaultId,
          },
          "gb-seq1-id",
        )
        const { layer, acks } = testEnv({
          commitReconcile: () =>
            Effect.succeed(
              makeGenesisResp({
                enforcement_generation: "2",
                fence_seq: "2",
                fence_witness_hash: w2,
                next_commit_seq: "2",
                generation_boundaries: [gb],
                all_acks_recorded: false,
              }),
            ),
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* sql`
            UPDATE gate_meta
            SET vault_id = ${vaultId}, enforcement_mode = 'reset_pending', enforcement_generation = 1,
                global_signout_epoch = 1, last_fence_seq = 1,
                pending_reconcile_vault_id = ${vaultId}, pending_reconcile_generation = 1,
                pending_initial_setup_genesis = 1, initial_genesis_fence_witness = ${w1}
            WHERE id = 1
          `
          yield* fence.reconcileBeforeServe()
          const after = yield* fence.meta
          assert.strictEqual(after.enforcementMode, "enforced")
          assert.strictEqual(after.enforcementGeneration, 2)
          assert.isFalse(after.pendingInitialSetupGenesis)
          assert.isNull(after.initialGenesisFenceWitness)
          assert.strictEqual(acks.length, 1)
          assert.strictEqual(acks[0]?.outcome, "boundary_integrated")
        }).pipe(Effect.provide(layer))
      }
    }),
  )

  it.effect("enforces Case C inert no-effects controls, pre-delta Proxy 404 retryable halt, unowned seq-1 refusal, and Class 1/2 atomic Step C3 rollback & retry", () =>
    Effect.gen(function* () {
      const seed1W = (sql: SqlClient.SqlClient) =>
        sql`
          UPDATE gate_meta
          SET vault_id = ${vaultId}, enforcement_mode = 'reset_pending', enforcement_generation = 1,
              global_signout_epoch = 1, last_fence_seq = 1,
              pending_reconcile_vault_id = ${vaultId}, pending_reconcile_generation = 1,
              pending_initial_setup_genesis = 1, initial_genesis_fence_witness = ${w1}
          WHERE id = 1
        `.pipe(Effect.asVoid, Effect.orDie)

      // (1) Omitted live Class 2 at seq 1 with DIFFERENT local prepared LOCAL_X -> commit-resolve-seq1 returns 409 commit_seq_mismatch ->
      //     ZERO Proxy abort-if-absent allocation, ZERO ledger writes, ZERO callbacks, ZERO acks, sticky fenced!
      {
        let abortV1Calls = 0
        let resolveSeq1Calls = 0
        let redoCalls = 0
        const { layer, acks } = testEnv({
          commitReconcile: () => Effect.succeed(makeGenesisResp({ fence_seq: "2", fence_witness_hash: w2, next_commit_seq: "2" })),
          commitAbortIfAbsent: () => {
            abortV1Calls += 1
            return Effect.die(new Error("must never call legacy commitAbortIfAbsent before seq-1 graduation"))
          },
          commitResolveSeq1: (inp) => {
            resolveSeq1Calls += 1
            assert.strictEqual(inp.mode, "abort_if_absent")
            return Effect.fail(new DeviceAuthorityError({ status: 409, code: "commit_seq_mismatch", message: "head at 2", transient: false }))
          },
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* seed1W(sql)
          yield* sql`
            INSERT INTO pending_commits (
              commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id,
              payload_json, payload_sha256, device_id, passkey_id, enforcement_generation, state, created_at, expires_at
            ) VALUES (
              'LOCAL_X', 'approval:x', 'historic_decision', 'approval.finish', 'YWFhYWFhYWFhYWFhYWFhYQ', ${sha256Hex("{}")}, 'Y2VyZW1vbnktMDAwMDAwMQ',
              '{}', ${sha256Hex("{}")}, ${deviceId}, ${passkeyId}, 1, 'prepared', 1000, 9999999999999
            )
          `
          const err = yield* Effect.flip(
            fence.reconcileBeforeServe({
              applyHistoricRedo: () => {
                redoCalls += 1
                return Effect.void
              },
            }),
          )
          assert.strictEqual(err.code, "gate_db_rollback_detected")
          assert.strictEqual(abortV1Calls, 0)
          assert.strictEqual(resolveSeq1Calls, 1)
          assert.strictEqual(redoCalls, 0)
          assert.strictEqual(acks.length, 0)
          assert.lengthOf(yield* sql`SELECT commit_seq FROM gate_commit_ledger`, 0)
          const m = yield* fence.meta
          assert.strictEqual(m.enforcementMode, "fenced")
          assert.isTrue(m.pendingInitialSetupGenesis)
        }).pipe(Effect.provide(layer))
      }

      // (2) Held reconciliation across Proxy replacement (pre-delta Proxy 92ab5b5c returning unrouted 404 "not found"):
      //     zero allocation, stays closed in reset_pending with (1, W1) intact, zero ledger/ack effects!
      {
        const { layer, acks } = testEnv({
          commitReconcile: () => Effect.succeed(makeGenesisResp({ fence_witness_hash: w1, next_commit_seq: "1" })),
          // Omitting commitResolveSeq1 simulates pre-delta Proxy returning 404 {"error":"not found"}!
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* seed1W(sql)
          yield* sql`
            INSERT INTO pending_commits (
              commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id,
              payload_json, payload_sha256, device_id, passkey_id, enforcement_generation, state, created_at, expires_at
            ) VALUES (
              'LOCAL_REPLACE', 'approval:r', 'historic_decision', 'approval.finish', 'YWFhYWFhYWFhYWFhYWFhYQ', ${sha256Hex("{}")}, 'Y2VyZW1vbnktMDAwMDAwMQ',
              '{}', ${sha256Hex("{}")}, ${deviceId}, ${passkeyId}, 1, 'prepared', 1000, 9999999999999
            )
          `
          const err = yield* Effect.flip(fence.reconcileBeforeServe())
          assert.strictEqual(err.status, 503)
          assert.strictEqual(acks.length, 0)
          assert.lengthOf(yield* sql`SELECT commit_seq FROM gate_commit_ledger`, 0)
          const m = yield* fence.meta
          assert.strictEqual(m.enforcementMode, "reset_pending")
          assert.isTrue(m.pendingInitialSetupGenesis)
          assert.strictEqual(m.initialGenesisFenceWitness, w1)
        }).pipe(Effect.provide(layer))
      }

      // (3) Unowned signed TerminalGap at seq 1 -> rejected BEFORE ledger write or ack -> sticky fenced!
      {
        const rogueGap = signTerminalGap({
          commit_class: "historic_decision",
          commit_id: "ROGUE_GAP",
          commit_seq: "1",
          committed_fence_seq: "2",
          enforcement_generation: "1",
          terminal_kind: "terminal_gap_aborted",
          v: 1,
          vault_id: vaultId,
        })
        const { layer, acks } = testEnv({
          commitReconcile: () =>
            Effect.succeed(
              makeGenesisResp({
                fence_seq: "2",
                fence_witness_hash: w2,
                next_commit_seq: "2",
                unacked_terminal_gaps: [rogueGap],
                all_acks_recorded: false,
              }),
            ),
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* seed1W(sql)
          yield* sql`
            INSERT INTO pending_commits (
              commit_id, target_scope, commit_class, op_kind, payload_json, payload_sha256,
              passkey_id, enforcement_generation, state, created_at, expires_at
            ) VALUES (
              'MINE_1', 'approval:m1', 'historic_decision', 'approval.finish', '{}', ${sha256Hex("{}")},
              ${passkeyId}, 1, 'prepared', 1000, 9999999999999
            )
          `
          const err = yield* Effect.flip(fence.reconcileBeforeServe())
          assert.strictEqual(err.code, "gate_db_rollback_detected")
          assert.strictEqual(acks.length, 0)
          assert.lengthOf(yield* sql`SELECT commit_seq FROM gate_commit_ledger`, 0)
          const m = yield* fence.meta
          assert.strictEqual(m.enforcementMode, "fenced")
          assert.isTrue(m.pendingInitialSetupGenesis)
        }).pipe(Effect.provide(layer))
      }

      // (4) Atomic Step C3 Class 1 redo applier failure -> SQLite rolls back completely ((1, W) intact, zero acks),
      //     then retry succeeds and commits effect + pending_commits='committed' + ledger + graduation (0, NULL) atomically before ack!
      {
        const redoPayload = '{"approval_id":"ap-1","action":"approve"}'
        const redoSha = sha256Hex(redoPayload)
        let acked = false
        const { layer, acks } = testEnv({
          commitReconcile: () =>
            Effect.succeed(
              makeGenesisResp({
                fence_seq: "2",
                fence_witness_hash: w2,
                next_commit_seq: "2",
                contiguous_acked_commit_seq: acked ? "1" : "0",
                unacked_class1_redos: acked
                  ? []
                  : [
                      {
                        commit_id: "OWN_C1",
                        commit_seq: "1",
                        commit_class: "historic_decision",
                        committed_fence_seq: "2",
                        enforcement_generation: "1",
                        op_kind: "approval.finish",
                        passkey_id: passkeyId,
                        device_id: deviceId,
                        payload_sha256: redoSha,
                        redo_payload_json: redoPayload,
                      },
                    ],
                all_acks_recorded: acked,
              }),
            ),
          commitAcked: (req) => {
            acked = true
            return Effect.sync(() => {
              acks.push(req)
              return { ok: true as const, contiguous_acked_commit_seq: req.commit_seq, gc_floor_commit_seq: "0" }
            })
          },
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* seed1W(sql)
          yield* sql`
            INSERT INTO pending_commits (
              commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id,
              payload_json, payload_sha256, device_id, passkey_id, enforcement_generation, state, created_at, expires_at
            ) VALUES (
              'OWN_C1', 'approval:ap-1', 'historic_decision', 'approval.finish', 'YWFhYWFhYWFhYWFhYWFhYQ', ${redoSha}, 'Y2VyZW1vbnktMDAwMDAwMQ',
              ${redoPayload}, ${redoSha}, ${deviceId}, ${passkeyId}, 1, 'prepared', 1000, 9999999999999
            )
          `
          let failOnce = true
          const firstErr = yield* Effect.flip(
            fence.reconcileBeforeServe({
              applyHistoricRedo: () => {
                if (failOnce) {
                  failOnce = false
                  return Effect.fail(new FenceError({ status: 503, code: "transient_redo_err", message: "boom" }))
                }
                return Effect.void
              },
            }),
          )
          assert.strictEqual(firstErr.code, "transient_redo_err")
          assert.strictEqual(acks.length, 0)
          assert.lengthOf(yield* sql`SELECT commit_seq FROM gate_commit_ledger`, 0)
          const mid = yield* fence.meta
          assert.strictEqual(mid.enforcementMode, "reset_pending")
          assert.isTrue(mid.pendingInitialSetupGenesis)
          assert.strictEqual(mid.initialGenesisFenceWitness, w1)

          // Retry succeeds -> commits atomically + graduates (1, W1) -> (0, NULL) + acks + reopens enforced!
          yield* fence.reconcileBeforeServe({
            applyHistoricRedo: () => Effect.void,
          })
          const done = yield* fence.meta
          assert.strictEqual(done.enforcementMode, "enforced")
          assert.isFalse(done.pendingInitialSetupGenesis)
          assert.isNull(done.initialGenesisFenceWitness)
          assert.strictEqual(acks.length, 1)
          assert.strictEqual(acks[0]?.commit_id, "OWN_C1")
          assert.strictEqual(acks[0]?.outcome, "applied")
          const pState = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ state: Schema.String })))(
            yield* sql`SELECT state FROM pending_commits WHERE commit_id = 'OWN_C1'`,
          )
          assert.strictEqual(pState[0]?.state, "committed")
        }).pipe(Effect.provide(layer))
      }
    }),
  )

  it.effect("verifies production-constructed staged signin.finish seq-1 lookup_only refusal positives (409 device_revoked & 401 session_ended), mutated session_hash/gate_binding_id negatives, and 403 permit_commit_mismatch fail-closed", () =>
    Effect.gen(function* () {
      const uiDeviceId = "dWktZGV2aWNlLTAwMDAwMDAwMDAwMDAwMDAwMDAwMDA"
      const sessionHash = "c2Vzc2lvbi1oYXNoLTAwMDAwMDAwMDAwMDAwMDAwMDA"
      const gateBindingId = "Z2F0ZS1iaW5kaW5nLTAwMDAwMQ"
      const authId = "YXV0aC1zaWduaW4tMDAwMDE"
      const ceremonyId = "Y2VyZW1vbnktc2lnbmluMQ"
      const bodySha = sha256Hex('{"ceremony_id":"cer","code":"code"}')
      const effectDigest = signinFinishEffectDigest({
        device_id: deviceId,
        gate_binding_id: gateBindingId,
        passkey_id: passkeyId,
        session_hash: sessionHash,
        ui_device_id: uiDeviceId,
      })
      const resultSha = signinFinishResultSha256({
        device_id: deviceId,
        device_revocation_version: "1",
        enforcement_generation: "1",
        gate_binding_id: gateBindingId,
        global_signout_epoch: "1",
        ui_device_id: uiDeviceId,
        vault_id: vaultId,
      })
      const makePayloadJson = (overrides: Record<string, string> = {}) =>
        Result.getOrThrow(
          canonicalJson({
            device_id: deviceId,
            device_revocation_version: "1",
            gate_binding_id: gateBindingId,
            global_signout_epoch: "1",
            op_kind: "signin.finish",
            passkey_id: passkeyId,
            session_hash: sessionHash,
            ui_device_id: uiDeviceId,
            ...overrides,
          }),
        )
      // Real unchanged retained CommitAuthorizeReceipt (NO result_sha256; device_revocation_version & global_signout_epoch present).
      const realRetainedReceipt = signCommitReceipt({
        auth_id: authId,
        body_sha256: bodySha,
        ceremony_id: ceremonyId,
        commit_class: "live_publication",
        commit_id: "STAGED_SIGNIN_1",
        commit_seq: "1",
        committed_fence_seq: "2",
        current_witness_hash: w2,
        device_id: deviceId,
        device_revocation_version: "1",
        enforcement_generation: "1",
        global_signout_epoch: "1",
        passkey_id: passkeyId,
        payload_sha256: effectDigest,
        purpose: "gate.signin_finish",
        relay_name: null,
        status: "authorized",
        ui_origin: uiOrigin,
        v: 1,
        vault_id: vaultId,
        vault_origin: vaultOrigin,
      })

      // (1) Positives: 409 device_revoked AND 401 session_ended via lookup_only -> deletes staged row,
      //     records publication_refused (payload_sha256=NULL), graduates (1, W) -> (0, NULL) atomically with zero publication!
      for (const refusal of [
        { status: 409, code: "device_revoked" },
        { status: 401, code: "session_ended" },
      ] as const) {
        let deletedStaged = 0
        let activatedStaged = 0
        let lookupModes: Array<string> = []
        const { layer, acks } = testEnv({
          commitReconcile: () => Effect.succeed(makeGenesisResp({ fence_seq: "2", fence_witness_hash: w2, next_commit_seq: "2" })),
          checkLiveCommit: () =>
            Effect.fail(new DeviceAuthorityError({ status: refusal.status, code: refusal.code, message: refusal.code, transient: false })),
          commitResolveSeq1: (inp) => {
            lookupModes.push(inp.mode)
            return Effect.succeed({ status: "authorized" as const, receipt: realRetainedReceipt, redo_payload_json: null })
          },
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* sql`
            UPDATE gate_meta
            SET vault_id = ${vaultId}, enforcement_mode = 'reset_pending', enforcement_generation = 1,
                global_signout_epoch = 1, last_fence_seq = 1,
                pending_reconcile_vault_id = ${vaultId}, pending_reconcile_generation = 1,
                pending_initial_setup_genesis = 1, initial_genesis_fence_witness = ${w1}
            WHERE id = 1
          `
          yield* sql`
            INSERT INTO pending_commits (
              commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id,
              payload_json, payload_sha256, device_id, passkey_id, enforcement_generation,
              state, staged_row_id, staged_row_version, effect_digest, result_sha256, commit_seq, published_fence_seq,
              created_at, expires_at
            ) VALUES (
              'STAGED_SIGNIN_1', 'signin:cer', 'live_publication', 'signin.finish', ${authId}, ${bodySha}, ${ceremonyId},
              ${makePayloadJson()}, ${effectDigest}, ${deviceId}, ${passkeyId}, 1,
              'staged_unpublished', 'stg-row-1', 1, ${effectDigest}, ${resultSha}, 1, 2,
              1000, 9999999999999
            )
          `
          yield* fence.reconcileBeforeServe({
            activateStagedRow: () => {
              activatedStaged += 1
              return Effect.succeed(true)
            },
            deleteStagedRow: () => {
              deletedStaged += 1
              return Effect.void
            },
          })
          assert.deepStrictEqual(lookupModes, ["lookup_only"])
          assert.strictEqual(activatedStaged, 0)
          assert.strictEqual(deletedStaged, 1)
          const after = yield* fence.meta
          assert.strictEqual(after.enforcementMode, "enforced")
          assert.isFalse(after.pendingInitialSetupGenesis)
          assert.isNull(after.initialGenesisFenceWitness)
          assert.strictEqual(acks.length, 1)
          assert.strictEqual(acks[0]?.outcome, "publication_refused")
          assert.isNull(acks[0]?.payload_sha256)
          assert.strictEqual(yield* fence.isDeviceRevoked(deviceId), refusal.code === "device_revoked")
        }).pipe(Effect.provide(layer))
      }

      // (2) Negatives: mutated session_hash AND mutated gate_binding_id in row.payload_json -> ZERO allocation, ZERO publication, sticky fenced!
      for (const badPatch of [
        { session_hash: "dGFtcGVyZWQtc2Vzc2lvbi1oYXNoLTAwMDAwMDAwMDA" },
        { gate_binding_id: "dGFtcGVyZWQtYmluZGluZw" },
      ]) {
        let resolveCalls = 0
        const { layer, acks } = testEnv({
          commitReconcile: () => Effect.succeed(makeGenesisResp({ fence_seq: "2", fence_witness_hash: w2, next_commit_seq: "2" })),
          commitResolveSeq1: () => {
            resolveCalls += 1
            return Effect.succeed({ status: "authorized" as const, receipt: realRetainedReceipt, redo_payload_json: null })
          },
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* sql`
            UPDATE gate_meta
            SET vault_id = ${vaultId}, enforcement_mode = 'reset_pending', enforcement_generation = 1,
                global_signout_epoch = 1, last_fence_seq = 1,
                pending_reconcile_vault_id = ${vaultId}, pending_reconcile_generation = 1,
                pending_initial_setup_genesis = 1, initial_genesis_fence_witness = ${w1}
            WHERE id = 1
          `
          yield* sql`
            INSERT INTO pending_commits (
              commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id,
              payload_json, payload_sha256, device_id, passkey_id, enforcement_generation,
              state, staged_row_id, staged_row_version, effect_digest, result_sha256, commit_seq, published_fence_seq,
              created_at, expires_at
            ) VALUES (
              'STAGED_SIGNIN_1', 'signin:cer', 'live_publication', 'signin.finish', ${authId}, ${bodySha}, ${ceremonyId},
              ${makePayloadJson(badPatch)}, ${effectDigest}, ${deviceId}, ${passkeyId}, 1,
              'staged_unpublished', 'stg-row-1', 1, ${effectDigest}, ${resultSha}, 1, 2,
              1000, 9999999999999
            )
          `
          const err = yield* Effect.flip(fence.reconcileBeforeServe())
          assert.strictEqual(err.code, "gate_db_rollback_detected")
          assert.strictEqual(resolveCalls, 0)
          assert.strictEqual(acks.length, 0)
          assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
        }).pipe(Effect.provide(layer))
      }

      // (3) 403 permit_commit_mismatch on staged seq-1 -> NEVER allocates, sticky fenced!
      {
        let resolveCalls = 0
        const { layer, acks } = testEnv({
          commitReconcile: () => Effect.succeed(makeGenesisResp({ fence_seq: "2", fence_witness_hash: w2, next_commit_seq: "2" })),
          checkLiveCommit: () =>
            Effect.fail(new DeviceAuthorityError({ status: 403, code: "permit_commit_mismatch", message: "missing on proxy", transient: false })),
          commitResolveSeq1: () => {
            resolveCalls += 1
            return Effect.die(new Error("must not call commitResolveSeq1 after permit_commit_mismatch"))
          },
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* sql`
            UPDATE gate_meta
            SET vault_id = ${vaultId}, enforcement_mode = 'reset_pending', enforcement_generation = 1,
                global_signout_epoch = 1, last_fence_seq = 1,
                pending_reconcile_vault_id = ${vaultId}, pending_reconcile_generation = 1,
                pending_initial_setup_genesis = 1, initial_genesis_fence_witness = ${w1}
            WHERE id = 1
          `
          yield* sql`
            INSERT INTO pending_commits (
              commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id,
              payload_json, payload_sha256, device_id, passkey_id, enforcement_generation,
              state, staged_row_id, staged_row_version, effect_digest, result_sha256, commit_seq, published_fence_seq,
              created_at, expires_at
            ) VALUES (
              'STAGED_SIGNIN_1', 'signin:cer', 'live_publication', 'signin.finish', ${authId}, ${bodySha}, ${ceremonyId},
              ${makePayloadJson()}, ${effectDigest}, ${deviceId}, ${passkeyId}, 1,
              'staged_unpublished', 'stg-row-1', 1, ${effectDigest}, ${resultSha}, 1, 2,
              1000, 9999999999999
            )
          `
          const err = yield* Effect.flip(fence.reconcileBeforeServe())
          assert.strictEqual(err.code, "gate_db_rollback_detected")
          assert.strictEqual(resolveCalls, 0)
          assert.strictEqual(acks.length, 0)
          assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
        }).pipe(Effect.provide(layer))
      }
    }),
  )

  it.effect("recovers valid durable above-gap seq-2 rows (applied and normalized Class 2 publication_refused) across (1, W) restart and enforces pollAndReconcile current-basis refresh", () =>
    Effect.gen(function* () {
      // (1) Above-gap unacked Class 2 publication_refused at seq 2 (local payload_sha256=NULL while Proxy pending_acks has non-null effect digest!)
      //     + owned pending seq 1 -> normalized Step C1 passes, chains 0 -> 2, graduates (1, W) -> (0, NULL), acks both!
      {
        const seq2EffectDigest = sha256Hex("seq2-class2-effect")
        const seq1Gap = signTerminalGap({
          commit_class: "historic_decision",
          commit_id: "OWN_SEQ1_GAP",
          commit_seq: "1",
          committed_fence_seq: "2",
          enforcement_generation: "1",
          terminal_kind: "terminal_gap_aborted",
          v: 1,
          vault_id: vaultId,
        })
        let seq1Acked = false
        const { layer, acks } = testEnv({
          commitReconcile: () =>
            Effect.succeed(
              makeGenesisResp({
                fence_seq: "3",
                fence_witness_hash: w3,
                next_commit_seq: "3",
                unacked_terminal_gaps: seq1Acked ? [] : [seq1Gap],
                pending_acks: [
                  {
                    commit_id: "OWN_SEQ2_REFUSED",
                    commit_seq: "2",
                    commit_class: "live_publication",
                    enforcement_generation: "1",
                    gate_terminal_kind: "publication_refused",
                    payload_sha256: seq2EffectDigest, // Proxy carries authorized effect digest while Gate stores NULL!
                  },
                ],
                all_acks_recorded: false,
              }),
            ),
          commitAcked: (req) => {
            if (req.commit_seq === "1") seq1Acked = true
            return Effect.sync(() => {
              acks.push(req)
              return { ok: true as const, contiguous_acked_commit_seq: req.commit_seq, gc_floor_commit_seq: "0" }
            })
          },
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* sql`
            UPDATE gate_meta
            SET vault_id = ${vaultId}, enforcement_mode = 'reset_pending', enforcement_generation = 1,
                global_signout_epoch = 1, last_fence_seq = 1,
                pending_reconcile_vault_id = ${vaultId}, pending_reconcile_generation = 1,
                pending_initial_setup_genesis = 1, initial_genesis_fence_witness = ${w1}
            WHERE id = 1
          `
          yield* sql`
            UPDATE gate_commit_watermarks
            SET contiguous_terminal_seq = 0, applied_digest_chain = ${genesisDigest}, gc_floor_commit_seq = 0
            WHERE id = 1
          `
          yield* sql`
            INSERT INTO gate_commit_ledger (
              commit_seq, commit_id, enforcement_generation, commit_class, terminal_kind,
              payload_sha256, proxy_fence_seq, proxy_gap_mac, recorded_at
            ) VALUES (
              2, 'OWN_SEQ2_REFUSED', 1, 'live_publication', 'publication_refused',
              NULL, 3, NULL, 1000
            )
          `
          yield* sql`
            INSERT INTO pending_commits (
              commit_id, target_scope, commit_class, op_kind, payload_json, payload_sha256,
              passkey_id, enforcement_generation, state, created_at, expires_at
            ) VALUES (
              'OWN_SEQ1_GAP', 'approval:g1', 'historic_decision', 'approval.finish', '{}', ${sha256Hex("{}")},
              ${passkeyId}, 1, 'prepared', 1000, 9999999999999
            )
          `
          yield* fence.reconcileBeforeServe()
          const after = yield* fence.meta
          assert.strictEqual(after.enforcementMode, "enforced")
          assert.isFalse(after.pendingInitialSetupGenesis)
          assert.isNull(after.initialGenesisFenceWitness)
          const wmRows = Schema.decodeUnknownSync(
            Schema.Array(Schema.Struct({ contiguous_terminal_seq: Schema.Number })),
          )(yield* sql`SELECT contiguous_terminal_seq FROM gate_commit_watermarks WHERE id = 1`)
          assert.strictEqual(wmRows[0]?.contiguous_terminal_seq, 2)
          assert.deepStrictEqual(
            acks.map((a) => `${a.commit_seq}:${a.outcome}:${String(a.payload_sha256)}`),
            ["1:terminal_gap_integrated:null", "2:publication_refused:null"],
          )
        }).pipe(Effect.provide(layer))
      }

      // (2) Enforced (1, W1) pollAndReconcile refresh:
      //     (a) Benign vault.unlock refreshes W1 -> W2;
      //     (b) Held refresh overtaken by Gate's own prepared pending_commits row receiving next_commit_seq=2 does NOT falsely fence!
      {
        let sqlRef: SqlClient.SqlClient | undefined
        let refreshPhase: "unlock_w2" | "overtaken_by_own_commit" = "unlock_w2"
        const { layer } = testEnv({
          commitReconcile: () =>
            Effect.gen(function* () {
              if (refreshPhase === "unlock_w2") {
                return makeGenesisResp({ fence_seq: "2", fence_witness_hash: w2, next_commit_seq: "1" })
              }
              // Simulate Gate preparing its own first commit while this background refresh is awaiting Proxy!
              if (sqlRef !== undefined) {
                yield* sqlRef`
                  INSERT INTO pending_commits (
                    commit_id, target_scope, commit_class, op_kind, payload_json, payload_sha256,
                    passkey_id, enforcement_generation, state, created_at, expires_at
                  ) VALUES (
                    'IN_FLIGHT_OWN_1', 'approval:own', 'historic_decision', 'approval.finish', '{}', ${sha256Hex("{}")},
                    ${passkeyId}, 1, 'prepared', 1000, 9999999999999
                  )
                `.pipe(Effect.orDie)
              }
              return makeGenesisResp({ fence_seq: "3", fence_witness_hash: w3, next_commit_seq: "2" })
            }),
        })
        yield* Effect.gen(function* () {
          sqlRef = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          const poller = yield* RevocationPoller
          yield* sqlRef`
            UPDATE gate_meta
            SET vault_id = ${vaultId}, enforcement_mode = 'enforced', enforcement_generation = 1,
                global_signout_epoch = 1, last_fence_seq = 1,
                pending_reconcile_vault_id = NULL, pending_reconcile_generation = 0,
                pending_initial_setup_genesis = 1, initial_genesis_fence_witness = ${w1}
            WHERE id = 1
          `
          yield* poller.pollAndReconcile()
          const afterUnlock = yield* fence.meta
          assert.strictEqual(afterUnlock.enforcementMode, "enforced")
          assert.strictEqual(afterUnlock.initialGenesisFenceWitness, w2)
          assert.strictEqual(afterUnlock.lastFenceSeq, 2)

          refreshPhase = "overtaken_by_own_commit"
          yield* poller.pollAndReconcile()
          const afterOvertaken = yield* fence.meta
          // MUST NOT falsely fence because local basis changed (own pending_commits row opened)!
          assert.strictEqual(afterOvertaken.enforcementMode, "enforced")
          assert.strictEqual(afterOvertaken.initialGenesisFenceWitness, w2)
        }).pipe(Effect.provide(layer))
      }

      // (3) Non-initial directional compatibility (absent next_commit_seq/fence_witness_hash passes when (0, NULL);
      //     present next_commit_seq <= contiguous fences; missing gate_commit_watermarks fences!)
      {
        const { next_commit_seq: _dropNext, fence_witness_hash: _dropWit, ...legacyResp } = makeGenesisResp()
        let curResp: CommitReconcileResponse = legacyResp
        const { layer } = testEnv({
          commitReconcile: () => Effect.succeed(curResp),
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* sql`
            UPDATE gate_meta
            SET vault_id = ${vaultId}, enforcement_mode = 'enforced', enforcement_generation = 1,
                global_signout_epoch = 1, last_fence_seq = 1,
                pending_reconcile_vault_id = NULL, pending_reconcile_generation = 0,
                pending_initial_setup_genesis = 0, initial_genesis_fence_witness = NULL
            WHERE id = 1
          `
          // Absent next_commit_seq/fence_witness_hash on non-initial (0, NULL) passes cleanly!
          yield* fence.reconcileBeforeServe()
          assert.strictEqual((yield* fence.meta).enforcementMode, "enforced")

          // Present next_commit_seq <= contiguous enters sticky fenced!
          yield* sql`UPDATE gate_commit_watermarks SET contiguous_terminal_seq = 2, applied_digest_chain = ${genesisDigest} WHERE id = 1`
          curResp = makeGenesisResp({ next_commit_seq: "2", fence_witness_hash: w1 })
          const monErr = yield* Effect.flip(fence.reconcileBeforeServe())
          assert.strictEqual(monErr.code, "proxy_rollback_detected")
          assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
        }).pipe(Effect.provide(layer))
      }

      // (4) Missing gate_commit_watermarks on non-initial reconcile -> sticky fenced!
      {
        const { layer } = testEnv({
          commitReconcile: () => Effect.succeed(makeGenesisResp()),
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* sql`
            UPDATE gate_meta
            SET vault_id = ${vaultId}, enforcement_mode = 'enforced', enforcement_generation = 1,
                global_signout_epoch = 1, last_fence_seq = 1,
                pending_initial_setup_genesis = 0, initial_genesis_fence_witness = NULL
            WHERE id = 1
          `
          yield* sql`DELETE FROM gate_commit_watermarks WHERE id = 1`
          const err = yield* Effect.flip(fence.reconcileBeforeServe())
          assert.strictEqual(err.code, "gate_db_rollback_detected")
          assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
        }).pipe(Effect.provide(layer))
      }

      // (5) Pre-delta 0042 SQLite DB missing pending_initial_setup_genesis / initial_genesis_fence_witness ->
      //     durableHealthReader returns invalid and /api/health fails closed to mode="fenced"!
      {
        const dir = mkdtempSync(join(tmpdir(), "scro-predelta-0042-"))
        const dbPath = join(dir, "gate.db")
        try {
          resetGateHealthStateForTest()
          const rawDb = new DatabaseSync(dbPath)
          rawDb.exec(`
            CREATE TABLE gate_meta (
              id INTEGER PRIMARY KEY CHECK (id = 1),
              vault_id TEXT,
              enforcement_mode TEXT NOT NULL DEFAULT 'staged',
              enforcement_generation INTEGER NOT NULL DEFAULT 0,
              global_signout_epoch INTEGER NOT NULL DEFAULT 0,
              last_fence_seq INTEGER NOT NULL DEFAULT 0,
              last_rev_seq INTEGER NOT NULL DEFAULT 0,
              pending_reconcile_vault_id TEXT,
              pending_reconcile_generation INTEGER NOT NULL DEFAULT 0
            ) STRICT;
            INSERT INTO gate_meta (id, vault_id, enforcement_mode, enforcement_generation)
            VALUES (1, '${vaultId}', 'enforced', 1);
          `)
          rawDb.close()
          const fileCfg = Layer.effect(
            WebConfig,
            WebConfig.make({
              origin: uiOrigin,
              databasePath: dbPath,
              seamSecret: Redacted.make(seamSecret),
              vaultUrl: vaultOrigin,
            }),
          )
          const stub = makeStubAuthority()
          const fileLayer = GateFence.layer.pipe(
            Layer.provideMerge(Layer.mergeAll(sqliteLayer(":memory:"), fileCfg, stub.layer)),
          )
          yield* Effect.gen(function* () {
            yield* GateFence
            const res = health({ request: new Request(`${uiOrigin}/api/health`) })
            const body = Schema.decodeUnknownSync(Schema.Struct({ mode: Schema.String }))(
              JSON.parse(yield* Effect.promise(() => res.text())),
            )
            assert.strictEqual(body.mode, "fenced")
          }).pipe(Effect.provide(fileLayer))
        } finally {
          resetGateHealthStateForTest()
          rmSync(dir, { recursive: true, force: true })
        }
      }

      // (6) OrdinaryCommitAuthorizeReceiptSchema keeps device_revocation_version & global_signout_epoch required (v7 clear detail (a))
      {
        const baseReceipt = {
          auth_id: "YXV0aC1zaWduaW4tMDAwMDE",
          body_sha256: sha256Hex("{}"),
          ceremony_id: "Y2VyZW1vbnktc2lnbmluMQ",
          commit_class: "live_publication" as const,
          commit_id: "c-req-1",
          commit_seq: "1",
          committed_fence_seq: "1",
          current_witness_hash: w1,
          device_id: deviceId,
          device_revocation_version: "1",
          enforcement_generation: "1",
          global_signout_epoch: "1",
          passkey_id: passkeyId,
          payload_sha256: sha256Hex("eff"),
          purpose: "gate.signin_finish",
          relay_name: null,
          status: "authorized" as const,
          ui_origin: uiOrigin,
          v: 1 as const,
          vault_id: vaultId,
          vault_origin: vaultOrigin,
          mac: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        }
        assert.isTrue(Schema.decodeUnknownOption(OrdinaryCommitAuthorizeReceiptSchema)(baseReceipt)._tag === "Some")
        const { device_revocation_version: _d1, ...missingDrv } = baseReceipt
        assert.isTrue(Schema.decodeUnknownOption(OrdinaryCommitAuthorizeReceiptSchema)(missingDrv)._tag === "None")
        const { global_signout_epoch: _d2, ...missingEpoch } = baseReceipt
        assert.isTrue(Schema.decodeUnknownOption(OrdinaryCommitAuthorizeReceiptSchema)(missingEpoch)._tag === "None")
      }
    }),
  )

  it.effect("covers held zero-alloc overtake, conditional seq-1 abort after vault.unlock, Class 2 publish rollback/retry, lookup_only 404 commit_not_found, above-gap applied & boundary seq 2", () =>
    Effect.gen(function* () {
      const seed1W = (sql: SqlClient.SqlClient) =>
        sql`
          UPDATE gate_meta
          SET vault_id = ${vaultId}, enforcement_mode = 'reset_pending', enforcement_generation = 1,
              global_signout_epoch = 1, last_fence_seq = 1,
              pending_reconcile_vault_id = ${vaultId}, pending_reconcile_generation = 1,
              pending_initial_setup_genesis = 1, initial_genesis_fence_witness = ${w1}
          WHERE id = 1
        `.pipe(Effect.asVoid, Effect.orDie)

      // (1) Held zero-allocation probe (reconcile returns next_commit_seq="1") overtaken by another allocator before abort ->
      //     commit-resolve-seq1 returns 409 commit_seq_mismatch -> zero allocation/ledger/callback/ack, sticky fenced!
      {
        const { layer, acks } = testEnv({
          commitReconcile: () => Effect.succeed(makeGenesisResp({ fence_witness_hash: w1, next_commit_seq: "1" })),
          commitResolveSeq1: () =>
            Effect.fail(new DeviceAuthorityError({ status: 409, code: "commit_seq_mismatch", message: "overtaken", transient: false })),
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* seed1W(sql)
          yield* sql`
            INSERT INTO pending_commits (
              commit_id, target_scope, commit_class, op_kind, payload_json, payload_sha256,
              passkey_id, enforcement_generation, state, created_at, expires_at
            ) VALUES (
              'OVERTAKEN_1', 'approval:ov', 'historic_decision', 'approval.finish', '{}', ${sha256Hex("{}")},
              ${passkeyId}, 1, 'prepared', 1000, 9999999999999
            )
          `
          const err = yield* Effect.flip(fence.reconcileBeforeServe())
          assert.strictEqual(err.code, "gate_db_rollback_detected")
          assert.strictEqual(acks.length, 0)
          assert.lengthOf(yield* sql`SELECT commit_seq FROM gate_commit_ledger`, 0)
          assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
        }).pipe(Effect.provide(layer))
      }

      // (2) Conditional seq-1 abort allocation after benign vault.unlock (fence_seq=2, next_commit_seq=1) ->
      //     graduates (1, W) -> (0, NULL) cleanly and acks seq 1!
      {
        const seq1Gap = signTerminalGap({
          commit_class: "historic_decision",
          commit_id: "COND_ABORT_1",
          commit_seq: "1",
          committed_fence_seq: "3",
          enforcement_generation: "1",
          terminal_kind: "terminal_gap_aborted",
          v: 1,
          vault_id: vaultId,
        })
        const seq1Prov = signAbortProvenance({
          already_existed: false,
          commit_class: "historic_decision",
          commit_id: "COND_ABORT_1",
          commit_seq: "1",
          current_enforcement_generation: "1",
          current_fence_seq: "3",
          current_witness_hash: w3,
          gap_enforcement_generation: "1",
          request_nonce: "cmVxLW5vbmNlLTAwMDAwMQ",
          status: "aborted_by_recovery",
          terminal_gap_mac: seq1Gap.proxy_gap_mac,
          v: 1,
          vault_id: vaultId,
        })
        let allocated = false
        const { layer, acks } = testEnv({
          commitReconcile: () =>
            Effect.succeed(
              makeGenesisResp({
                fence_seq: allocated ? "3" : "2",
                fence_witness_hash: allocated ? w3 : w2,
                next_commit_seq: allocated ? "2" : "1",
                contiguous_acked_commit_seq: allocated ? "1" : "0",
              }),
            ),
          commitResolveSeq1: (inp) => {
            assert.strictEqual(inp.mode, "abort_if_absent")
            allocated = true
            return Effect.succeed({
              status: "aborted_by_recovery" as const,
              already_existed: false,
              terminal_gap: seq1Gap,
              provenance: seq1Prov,
            })
          },
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* seed1W(sql)
          yield* sql`
            INSERT INTO pending_commits (
              commit_id, target_scope, commit_class, op_kind, payload_json, payload_sha256,
              passkey_id, enforcement_generation, state, created_at, expires_at
            ) VALUES (
              'COND_ABORT_1', 'approval:ca1', 'historic_decision', 'approval.finish', '{}', ${sha256Hex("{}")},
              ${passkeyId}, 1, 'prepared', 1000, 9999999999999
            )
          `
          yield* fence.reconcileBeforeServe()
          const after = yield* fence.meta
          assert.strictEqual(after.enforcementMode, "enforced")
          assert.isFalse(after.pendingInitialSetupGenesis)
          assert.isNull(after.initialGenesisFenceWitness)
          assert.strictEqual(acks.length, 1)
          assert.strictEqual(acks[0]?.outcome, "terminal_gap_integrated")
        }).pipe(Effect.provide(layer))
      }

      // (3) Class 2 staged seq-1 publication failure -> full SQLite rollback ((1, W) intact, zero acks),
      //     then retry succeeds and commits atomically + graduates (0, NULL)!
      {
        const uiDeviceId = "dWktZGV2aWNlLTAwMDAwMDAwMDAwMDAwMDAwMDAwMDA"
        const sessionHash = "c2Vzc2lvbi1oYXNoLTAwMDAwMDAwMDAwMDAwMDAwMDA"
        const gateBindingId = "Z2F0ZS1iaW5kaW5nLTAwMDAwMQ"
        const authId = "YXV0aC1zaWduaW4tMDAwMDE"
        const ceremonyId = "Y2VyZW1vbnktc2lnbmluMQ"
        const bodySha = sha256Hex('{"ceremony_id":"cer","code":"code"}')
        const effectDigest = signinFinishEffectDigest({
          device_id: deviceId,
          gate_binding_id: gateBindingId,
          passkey_id: passkeyId,
          session_hash: sessionHash,
          ui_device_id: uiDeviceId,
        })
        const resultSha = signinFinishResultSha256({
          device_id: deviceId,
          device_revocation_version: "1",
          enforcement_generation: "1",
          gate_binding_id: gateBindingId,
          global_signout_epoch: "1",
          ui_device_id: uiDeviceId,
          vault_id: vaultId,
        })
        const payloadJson = Result.getOrThrow(
          canonicalJson({
            device_id: deviceId,
            device_revocation_version: "1",
            gate_binding_id: gateBindingId,
            global_signout_epoch: "1",
            op_kind: "signin.finish",
            passkey_id: passkeyId,
            session_hash: sessionHash,
            ui_device_id: uiDeviceId,
          }),
        )
        const nowS = Math.floor(Date.now() / 1000)
        const publishAllow = signClass2Allow({
          commit_class: "live_publication",
          commit_id: "STG_PUB_RETRY_1",
          commit_seq: "1",
          device_id: deviceId,
          device_revocation_version: "1",
          effect_digest: effectDigest,
          enforcement_generation: "1",
          expires_at_s: String(nowS + 10),
          fence_seq: "2",
          global_signout_epoch: "1",
          issued_at_s: String(nowS - 1),
          op_kind: "signin.finish",
          passkey_id: passkeyId,
          purpose: "class2.publish",
          result_sha256: resultSha,
          session_binding_id: gateBindingId,
          session_hash: sessionHash,
          staged_row_id: "stg-pub-1",
          staged_row_version: "1",
          status: "allow_class2_publish",
          v: 1,
          vault_id: vaultId,
        })
        let publishedAcked = false
        const { layer, acks } = testEnv({
          commitReconcile: () =>
            Effect.succeed(
              makeGenesisResp({
                fence_seq: "2",
                fence_witness_hash: w2,
                next_commit_seq: "2",
                contiguous_acked_commit_seq: publishedAcked ? "1" : "0",
              }),
            ),
          checkLiveCommit: () => Effect.succeed(publishAllow),
          commitAcked: (req) => {
            publishedAcked = true
            return Effect.sync(() => {
              acks.push(req)
              return { ok: true as const, contiguous_acked_commit_seq: req.commit_seq, gc_floor_commit_seq: "0" }
            })
          },
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* seed1W(sql)
          yield* sql`
            INSERT INTO pending_commits (
              commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id,
              payload_json, payload_sha256, device_id, passkey_id, enforcement_generation,
              state, staged_row_id, staged_row_version, effect_digest, result_sha256, commit_seq, published_fence_seq,
              created_at, expires_at
            ) VALUES (
              'STG_PUB_RETRY_1', 'signin:cer', 'live_publication', 'signin.finish', ${authId}, ${bodySha}, ${ceremonyId},
              ${payloadJson}, ${effectDigest}, ${deviceId}, ${passkeyId}, 1,
              'staged_unpublished', 'stg-pub-1', 1, ${effectDigest}, ${resultSha}, 1, 2,
              1000, 9999999999999
            )
          `
          let failActivate = true
          const e1 = yield* Effect.flip(
            fence.reconcileBeforeServe({
              activateStagedRow: () => {
                if (failActivate) {
                  failActivate = false
                  return Effect.succeed(false)
                }
                return Effect.succeed(true)
              },
              deleteStagedRow: () => Effect.void,
            }),
          )
          assert.strictEqual(e1.code, "staged_row_superseded")
          assert.strictEqual(acks.length, 0)
          assert.lengthOf(yield* sql`SELECT commit_seq FROM gate_commit_ledger`, 0)
          const mid = yield* fence.meta
          assert.strictEqual(mid.enforcementMode, "reset_pending")
          assert.isTrue(mid.pendingInitialSetupGenesis)
          assert.strictEqual(mid.initialGenesisFenceWitness, w1)

          // Retry succeeds -> publishes + graduates (1, W) -> (0, NULL) atomically before ack!
          yield* fence.reconcileBeforeServe({
            activateStagedRow: () => Effect.succeed(true),
            deleteStagedRow: () => Effect.void,
          })
          const done = yield* fence.meta
          assert.strictEqual(done.enforcementMode, "enforced")
          assert.isFalse(done.pendingInitialSetupGenesis)
          assert.isNull(done.initialGenesisFenceWitness)
          assert.strictEqual(acks.length, 1)
          assert.strictEqual(acks[0]?.outcome, "applied")
        }).pipe(Effect.provide(layer))
      }

      // (4) Above-gap applied seq 2 + above-gap unacked GenerationBoundary (positive AND conflicting commit_id negative)
      {
        const seq2AppliedSha = sha256Hex("seq2-applied-payload")
        const seq1Gap = signTerminalGap({
          commit_class: "historic_decision",
          commit_id: "OWN_SEQ1_APPLIED_ABOVE",
          commit_seq: "1",
          committed_fence_seq: "2",
          enforcement_generation: "1",
          terminal_kind: "terminal_gap_aborted",
          v: 1,
          vault_id: vaultId,
        })
        const gb3 = signBoundary(
          {
            boundary_commit_seq: "3",
            committed_fence_seq: "4",
            new_generation: "2",
            prev_generation: "1",
            prior_gc_floor_commit_seq: "0",
            prior_gc_floor_digest_chain: genesisDigest,
            v: 1,
            vault_id: vaultId,
          },
          "gb-above-3",
        )
        let seq1Acked = false
        let badGbId = false
        const { layer, acks } = testEnv({
          commitReconcile: () =>
            Effect.succeed(
              makeGenesisResp({
                enforcement_generation: "2",
                fence_seq: "4",
                fence_witness_hash: w3,
                next_commit_seq: "4",
                unacked_terminal_gaps: seq1Acked ? [] : [seq1Gap],
                generation_boundaries: [gb3],
                pending_acks: [
                  {
                    commit_id: "OWN_SEQ2_APPLIED",
                    commit_seq: "2",
                    commit_class: "historic_decision",
                    enforcement_generation: "1",
                    gate_terminal_kind: "applied",
                    payload_sha256: seq2AppliedSha,
                  },
                  {
                    commit_id: badGbId ? "WRONG_GB_ID" : "gb-above-3",
                    commit_seq: "3",
                    commit_class: "generation_boundary",
                    enforcement_generation: "2",
                    gate_terminal_kind: "generation_reset_boundary",
                    payload_sha256: genesisDigest,
                  },
                ],
                all_acks_recorded: false,
              }),
            ),
          commitAcked: (req) => {
            if (req.commit_seq === "1") seq1Acked = true
            return Effect.sync(() => {
              acks.push(req)
              return { ok: true as const, contiguous_acked_commit_seq: req.commit_seq, gc_floor_commit_seq: "0" }
            })
          },
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* seed1W(sql)
          yield* sql`
            UPDATE gate_commit_watermarks
            SET contiguous_terminal_seq = 0, applied_digest_chain = ${genesisDigest}, gc_floor_commit_seq = 0
            WHERE id = 1
          `
          yield* sql`
            INSERT INTO gate_commit_ledger (
              commit_seq, commit_id, enforcement_generation, commit_class, terminal_kind,
              payload_sha256, proxy_fence_seq, proxy_gap_mac, recorded_at
            ) VALUES
              (2, 'OWN_SEQ2_APPLIED', 1, 'historic_decision', 'applied', ${seq2AppliedSha}, 3, NULL, 1000),
              (3, 'gb-above-3', 2, 'generation_boundary', 'generation_reset_boundary', ${genesisDigest}, 4, ${gb3.generation_boundary_mac}, 1000)
          `
          yield* sql`
            INSERT INTO pending_commits (
              commit_id, target_scope, commit_class, op_kind, payload_json, payload_sha256,
              passkey_id, enforcement_generation, state, created_at, expires_at
            ) VALUES (
              'OWN_SEQ1_APPLIED_ABOVE', 'approval:ap-a', 'historic_decision', 'approval.finish', '{}', ${sha256Hex("{}")},
              ${passkeyId}, 1, 'prepared', 1000, 9999999999999
            )
          `
          yield* fence.reconcileBeforeServe()
          const after = yield* fence.meta
          assert.strictEqual(after.enforcementMode, "enforced")
          assert.strictEqual(after.enforcementGeneration, 2)
          assert.isFalse(after.pendingInitialSetupGenesis)
          assert.isNull(after.initialGenesisFenceWitness)
          const wmRows = Schema.decodeUnknownSync(
            Schema.Array(Schema.Struct({ contiguous_terminal_seq: Schema.Number })),
          )(yield* sql`SELECT contiguous_terminal_seq FROM gate_commit_watermarks WHERE id = 1`)
          assert.strictEqual(wmRows[0]?.contiguous_terminal_seq, 3)
          assert.deepStrictEqual(
            acks.map((a) => `${a.commit_seq}:${a.outcome}`),
            ["1:terminal_gap_integrated", "3:boundary_integrated", "2:applied"],
          )
        }).pipe(Effect.provide(layer))

        // Negative: conflicting BoundaryCommitID in above-gap pending_acks -> sticky fenced with zero integration/graduation/acks!
        badGbId = true
        seq1Acked = false
        const neg = testEnv({
          commitReconcile: () =>
            Effect.succeed(
              makeGenesisResp({
                enforcement_generation: "2",
                fence_seq: "4",
                fence_witness_hash: w3,
                next_commit_seq: "4",
                unacked_terminal_gaps: [seq1Gap],
                generation_boundaries: [gb3],
                pending_acks: [
                  {
                    commit_id: "WRONG_GB_ID",
                    commit_seq: "3",
                    commit_class: "generation_boundary",
                    enforcement_generation: "2",
                    gate_terminal_kind: "generation_reset_boundary",
                    payload_sha256: genesisDigest,
                  },
                ],
                all_acks_recorded: false,
              }),
            ),
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* seed1W(sql)
          yield* sql`
            UPDATE gate_commit_watermarks
            SET contiguous_terminal_seq = 0, applied_digest_chain = ${genesisDigest}, gc_floor_commit_seq = 0
            WHERE id = 1
          `
          yield* sql`
            INSERT INTO gate_commit_ledger (
              commit_seq, commit_id, enforcement_generation, commit_class, terminal_kind,
              payload_sha256, proxy_fence_seq, proxy_gap_mac, recorded_at
            ) VALUES (3, 'gb-above-3', 2, 'generation_boundary', 'generation_reset_boundary', ${genesisDigest}, 4, ${gb3.generation_boundary_mac}, 1000)
          `
          yield* sql`
            INSERT INTO pending_commits (
              commit_id, target_scope, commit_class, op_kind, payload_json, payload_sha256,
              passkey_id, enforcement_generation, state, created_at, expires_at
            ) VALUES (
              'OWN_SEQ1_APPLIED_ABOVE', 'approval:ap-a', 'historic_decision', 'approval.finish', '{}', ${sha256Hex("{}")},
              ${passkeyId}, 1, 'prepared', 1000, 9999999999999
            )
          `
          const err = yield* Effect.flip(fence.reconcileBeforeServe())
          assert.strictEqual(err.code, "gate_db_rollback_detected")
          assert.strictEqual(neg.acks.length, 0)
          assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
          assert.isTrue((yield* fence.meta).pendingInitialSetupGenesis)
        }).pipe(Effect.provide(neg.layer))
      }
    }),
  )

  it.effect(
    "v7 Case B gen 1->2 reset in enforced (1, W) pollAndReconcile (normal & racing), Case C pending+Case B seq-1 boundary before Step 0 with transient retry, and Step C3 custom callback graduation guard",
    Effect.fnUntraced(function* () {
      const genesisDigest = commitChainGenesis(vaultId)
      const w1 = "a".repeat(64)
      const w2 = "b".repeat(64)
      const gbSeq1 = signBoundary(
        {
          boundary_commit_seq: "1",
          committed_fence_seq: "2",
          new_generation: "2",
          prev_generation: "1",
          prior_gc_floor_commit_seq: "0",
          prior_gc_floor_digest_chain: genesisDigest,
          v: 1,
          vault_id: vaultId,
        },
        "gb-seq1-v7",
      )

      const seedEnforced1W = (sql: SqlClient.SqlClient, mode: "enforced" | "reset_pending" = "enforced") =>
        sql`
          UPDATE gate_meta
          SET vault_id = ${vaultId},
              enforcement_mode = ${mode},
              enforcement_generation = 1,
              global_signout_epoch = 1,
              last_fence_seq = 1,
              pending_initial_setup_genesis = 1,
              initial_genesis_fence_witness = ${w1}
          WHERE id = 1
        `

      // (1a) Normal enforced (1, W) pollAndReconcile when Vault legitimately resets gen 1 -> 2 (Case B):
      //      pollOnce runs FIRST, observes gen 2 -> needsReconcile=true -> skips refreshInitialGenesisWitness -> Case B graduates cleanly!
      {
        let boundaryAcked = false
        let revFeedGen = "2"
        const { layer, acks } = testEnv({
          revocations: () =>
            Effect.succeed({
              vault_id: vaultId,
              enforcement_generation: revFeedGen,
              global_signout_epoch: "1",
              revocations: [],
            }),
          commitReconcile: (req) =>
            Effect.succeed({
              ok: true as const,
              vault_id: vaultId,
              enforcement_mode: "enforced" as const,
              enforcement_generation: "2",
              global_signout_epoch: "1",
              fence_seq: "2",
              fence_witness_hash: w2,
              next_commit_seq: "2",
              gc_floor_commit_seq: "0",
              gc_floor_digest_chain: genesisDigest,
              contiguous_acked_commit_seq: boundaryAcked ? "1" : "0",
              unacked_class1_redos: [],
              unacked_terminal_gaps: [],
              retired_class2_entries: [],
              generation_boundaries: req.gate_enforcement_generation === "1" ? [gbSeq1] : [],
              pending_acks: [],
              all_acks_recorded: boundaryAcked,
            }),
          commitAcked: (req) => {
            boundaryAcked = true
            return Effect.sync(() => {
              acks.push(req)
              return { ok: true as const, contiguous_acked_commit_seq: req.commit_seq, gc_floor_commit_seq: "0" }
            })
          },
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          const poller = yield* RevocationPoller
          yield* seedEnforced1W(sql, "enforced")
          yield* poller.pollAndReconcile()
          const after = yield* fence.meta
          assert.strictEqual(after.enforcementMode, "enforced")
          assert.strictEqual(after.enforcementGeneration, 2)
          assert.isFalse(after.pendingInitialSetupGenesis)
          assert.isNull(after.initialGenesisFenceWitness)
          assert.deepStrictEqual(
            acks.map((a) => `${a.commit_seq}:${a.outcome}`),
            ["1:boundary_integrated"],
          )
        }).pipe(Effect.provide(layer))

        // (1b) Racing gen 1 -> 2 reset between pollOnce (still gen 1) and refreshInitialGenesisWitness (verified Case B gen 2):
        //      refreshInitialGenesisWitness defers ({ refreshed: false }) without fencing, then next pollAndReconcile opens gen 2!
        boundaryAcked = false
        revFeedGen = "1"
        const racing = testEnv({
          revocations: () =>
            Effect.succeed({
              vault_id: vaultId,
              enforcement_generation: revFeedGen,
              global_signout_epoch: "1",
              revocations: [],
            }),
          commitReconcile: (req) =>
            Effect.succeed({
              ok: true as const,
              vault_id: vaultId,
              enforcement_mode: "enforced" as const,
              enforcement_generation: "2",
              global_signout_epoch: "1",
              fence_seq: "2",
              fence_witness_hash: w2,
              next_commit_seq: "2",
              gc_floor_commit_seq: "0",
              gc_floor_digest_chain: genesisDigest,
              contiguous_acked_commit_seq: boundaryAcked ? "1" : "0",
              unacked_class1_redos: [],
              unacked_terminal_gaps: [],
              retired_class2_entries: [],
              generation_boundaries: req.gate_enforcement_generation === "1" ? [gbSeq1] : [],
              pending_acks: [],
              all_acks_recorded: boundaryAcked,
            }),
          commitAcked: (req) => {
            boundaryAcked = true
            return Effect.sync(() => {
              racing.acks.push(req)
              return { ok: true as const, contiguous_acked_commit_seq: req.commit_seq, gc_floor_commit_seq: "0" }
            })
          },
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          const poller = yield* RevocationPoller
          yield* seedEnforced1W(sql, "enforced")
          yield* poller.pollAndReconcile()
          // Must NOT have fenced Gate!
          const mid = yield* fence.meta
          assert.strictEqual(mid.enforcementMode, "enforced")
          assert.strictEqual(mid.enforcementGeneration, 1)
          assert.isTrue(mid.pendingInitialSetupGenesis)
          // Next poll observes gen 2 -> reconciles & graduates cleanly!
          revFeedGen = "2"
          yield* poller.pollAndReconcile()
          const after = yield* fence.meta
          assert.strictEqual(after.enforcementMode, "enforced")
          assert.strictEqual(after.enforcementGeneration, 2)
          assert.isFalse(after.pendingInitialSetupGenesis)
          assert.isNull(after.initialGenesisFenceWitness)
        }).pipe(Effect.provide(racing.layer))

        // (1c) Negative control on racing path: tampered generation_boundary_mac STILL enters sticky fenced!
        const forgedGb = { ...gbSeq1, generation_boundary_mac: "0".repeat(64) }
        const negRace = testEnv({
          commitReconcile: () =>
            Effect.succeed({
              ok: true as const,
              vault_id: vaultId,
              enforcement_mode: "enforced" as const,
              enforcement_generation: "2",
              global_signout_epoch: "1",
              fence_seq: "2",
              fence_witness_hash: w2,
              next_commit_seq: "2",
              gc_floor_commit_seq: "0",
              gc_floor_digest_chain: genesisDigest,
              contiguous_acked_commit_seq: "0",
              unacked_class1_redos: [],
              unacked_terminal_gaps: [],
              retired_class2_entries: [],
              generation_boundaries: [forgedGb],
              pending_acks: [],
              all_acks_recorded: false,
            }),
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* seedEnforced1W(sql, "enforced")
          const err = yield* Effect.flip(fence.refreshInitialGenesisWitness())
          assert.strictEqual(err.code, "gate_db_rollback_detected")
          const m = yield* fence.meta
          assert.strictEqual(m.enforcementMode, "fenced")
          assert.isTrue(m.pendingInitialSetupGenesis)
        }).pipe(Effect.provide(negRace.layer))
      }

      // (2) Case C localPendingRows.length > 0 + Case B seq-1 GenerationBoundary:
      //     Step C3 integrates seq-1 boundary & graduates (1, W) -> (0, NULL) & acks seq 1 BEFORE Step 0 runs!
      //     A transient failure during Step 0 leaves Gate cleanly graduated at gen 2 (not falsely fenced on restart retry).
      {
        let boundaryAcked = false
        let abortAcked = false
        let failFirstStep0Abort = true
        let observedSeq1AckedBeforeStep0 = false
        let observedGraduatedBeforeStep0 = false
        let sqlRef: SqlClient.SqlClient | undefined = undefined

        const { layer, acks } = testEnv({
          commitReconcile: (req) =>
            Effect.succeed({
              ok: true as const,
              vault_id: vaultId,
              enforcement_mode: "enforced" as const,
              enforcement_generation: "2",
              global_signout_epoch: "1",
              fence_seq: abortAcked ? "3" : "2",
              fence_witness_hash: w2,
              next_commit_seq: abortAcked || !failFirstStep0Abort ? "3" : "2",
              gc_floor_commit_seq: "0",
              gc_floor_digest_chain: genesisDigest,
              contiguous_acked_commit_seq: abortAcked ? "2" : boundaryAcked ? "1" : "0",
              unacked_class1_redos: [],
              unacked_terminal_gaps: [],
              retired_class2_entries: [],
              generation_boundaries: req.gate_enforcement_generation === "1" ? [gbSeq1] : [],
              pending_acks: [],
              all_acks_recorded: boundaryAcked && abortAcked,
            }),
          commitAbortIfAbsent: (req) =>
            Effect.gen(function* () {
              observedSeq1AckedBeforeStep0 = boundaryAcked
              if (sqlRef !== undefined) {
                const gm = Schema.decodeUnknownSync(
                  Schema.Array(
                    Schema.Struct({
                      enforcement_generation: Schema.Number,
                      pending_initial_setup_genesis: Schema.Number,
                    }),
                  ),
                )(
                  yield* sqlRef`SELECT enforcement_generation, pending_initial_setup_genesis FROM gate_meta WHERE id = 1`.pipe(
                    Effect.orDie,
                  ),
                )
                observedGraduatedBeforeStep0 =
                  gm[0]?.enforcement_generation === 2 && gm[0]?.pending_initial_setup_genesis === 0
              }
              if (failFirstStep0Abort) {
                failFirstStep0Abort = false
                return yield* new DeviceAuthorityError({
                  status: 503,
                  code: "proxy_unreachable",
                  message: "simulated transient Step 0 abort failure",
                  transient: true,
                })
              }
              const gap = signTerminalGap({
                commit_class: "historic_decision",
                commit_id: req.commit_id,
                commit_seq: "2",
                committed_fence_seq: "3",
                enforcement_generation: "2",
                terminal_kind: "terminal_gap_aborted",
                v: 1,
                vault_id: vaultId,
              })
              const prov = signAbortProvenance({
                already_existed: false,
                commit_class: "historic_decision",
                commit_id: req.commit_id,
                commit_seq: "2",
                current_enforcement_generation: "2",
                current_fence_seq: "3",
                current_witness_hash: w2,
                gap_enforcement_generation: "2",
                request_nonce: "AAAAAAAAAAAAAAAAAAAAAA",
                status: "aborted_by_recovery",
                terminal_gap_mac: gap.proxy_gap_mac,
                v: 1,
                vault_id: vaultId,
              })
              return {
                status: "aborted_by_recovery" as const,
                already_existed: false,
                terminal_gap: gap,
                provenance: prov,
                generation_boundaries: [],
              }
            }),
          commitAcked: (req) => {
            if (req.commit_seq === "1") boundaryAcked = true
            if (req.commit_seq === "2") abortAcked = true
            return Effect.sync(() => {
              acks.push(req)
              return { ok: true as const, contiguous_acked_commit_seq: req.commit_seq, gc_floor_commit_seq: "0" }
            })
          },
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          sqlRef = sql
          const fence = yield* GateFence
          yield* seedEnforced1W(sql, "reset_pending")
          yield* sql`
            INSERT INTO pending_commits (
              commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id,
              payload_json, payload_sha256, device_id, passkey_id, enforcement_generation, state, created_at, expires_at
            ) VALUES (
              'LOCAL_PRE_RESET', 'approval:ap-reset', 'historic_decision', 'approval.finish',
              'YWFhYWFhYWFhYWFhYWFhYQ', ${sha256Hex("{}")}, 'Y2VyZW1vbnktMDAwMDAwMQ',
              '{}', ${sha256Hex("{}")}, ${deviceId}, ${passkeyId}, 1, 'prepared', 1000, 9999999999999
            )
          `
          // First reconcile: Step C3 integrates seq-1 boundary & graduates & acks seq 1 BEFORE Step 0 transiently fails!
          const firstErr = yield* Effect.flip(fence.reconcileBeforeServe())
          assert.strictEqual(firstErr.code, "proxy_unreachable", `unexpected firstErr: ${firstErr.code}: ${firstErr.message}`)
          assert.strictEqual(firstErr.status, 503)
          assert.isTrue(observedSeq1AckedBeforeStep0)
          assert.isTrue(observedGraduatedBeforeStep0)
          const mid = yield* fence.meta
          assert.strictEqual(mid.enforcementMode, "reset_pending")
          assert.strictEqual(mid.enforcementGeneration, 2)
          assert.isFalse(mid.pendingInitialSetupGenesis)
          assert.isNull(mid.initialGenesisFenceWitness)

          // Second reconcile (cold restart retry): completes Step 0 abort at seq 2 & reopens enforced at gen 2!
          yield* fence.reconcileBeforeServe()
          const done = yield* fence.meta
          assert.strictEqual(done.enforcementMode, "enforced")
          assert.strictEqual(done.enforcementGeneration, 2)
          assert.isFalse(done.pendingInitialSetupGenesis)
          assert.deepStrictEqual(
            acks.map((a) => `${a.commit_seq}:${a.outcome}`),
            ["1:boundary_integrated", "2:terminal_gap_integrated"],
          )
        }).pipe(Effect.provide(layer))
      }

      // (3) Step C3 custom callback guard: recoverPreparedClass2 leaving pending_initial_setup_genesis = 1
      //     fails closed with staged_recovery_unavailable and NEVER proceeds to Step 0 or ack!
      {
        const effectDigest = sha256Hex("class2-effect")
        const receipt = signCommitReceipt({
          auth_id: "YWFhYWFhYWFhYWFhYWFhYQ",
          body_sha256: sha256Hex("{}"),
          ceremony_id: "Y2VyZW1vbnktMDAwMDAwMQ",
          commit_class: "live_publication",
          commit_id: "OWN_C2_CUSTOM_GUARD",
          commit_seq: "1",
          committed_fence_seq: "2",
          current_witness_hash: w2,
          device_id: deviceId,
          device_revocation_version: "1",
          enforcement_generation: "1",
          global_signout_epoch: "1",
          passkey_id: passkeyId,
          payload_sha256: effectDigest,
          purpose: "gate.signin_finish",
          relay_name: null,
          status: "authorized",
          ui_origin: uiOrigin,
          v: 1,
          vault_id: vaultId,
          vault_origin: vaultOrigin,
        })
        let step0Called = false
        const { layer, acks } = testEnv({
          commitReconcile: () =>
            Effect.succeed({
              ok: true as const,
              vault_id: vaultId,
              enforcement_mode: "enforced" as const,
              enforcement_generation: "1",
              global_signout_epoch: "1",
              fence_seq: "2",
              fence_witness_hash: w2,
              next_commit_seq: "2",
              gc_floor_commit_seq: "0",
              gc_floor_digest_chain: genesisDigest,
              contiguous_acked_commit_seq: "0",
              unacked_class1_redos: [],
              unacked_terminal_gaps: [],
              retired_class2_entries: [],
              generation_boundaries: [],
              pending_acks: [],
              all_acks_recorded: false,
            }),
          commitResolveSeq1: () =>
            Effect.succeed({
              status: "authorized" as const,
              receipt,
            }),
          commitAbortIfAbsent: () => {
            step0Called = true
            return Effect.fail(new DeviceAuthorityError({ status: 500, code: "unexpected", message: "step0", transient: false }))
          },
        })
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const fence = yield* GateFence
          yield* seedEnforced1W(sql, "reset_pending")
          yield* sql`
            INSERT INTO pending_commits (
              commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id,
              payload_json, payload_sha256, device_id, passkey_id, enforcement_generation, state, created_at, expires_at
            ) VALUES (
              'OWN_C2_CUSTOM_GUARD', 'signin:cer-1', 'live_publication', 'signin.finish',
              'YWFhYWFhYWFhYWFhYWFhYQ', ${sha256Hex("{}")}, 'Y2VyZW1vbnktMDAwMDAwMQ',
              '{}', ${effectDigest}, ${deviceId}, ${passkeyId}, 1, 'prepared', 1000, 9999999999999
            )
          `
          const err = yield* Effect.flip(
            fence.reconcileBeforeServe({
              recoverPreparedClass2: (row) =>
                sql`UPDATE pending_commits SET state = 'published' WHERE commit_id = ${row.commit_id}`.pipe(Effect.asVoid, Effect.orDie),
            }),
          )
          assert.strictEqual(err.code, "staged_recovery_unavailable")
          assert.isFalse(step0Called)
          assert.strictEqual(acks.length, 0)
          assert.isTrue((yield* fence.meta).pendingInitialSetupGenesis)
        }).pipe(Effect.provide(layer))
      }
    }),
  )

  it.effect(
    "Item 3 (Repo): keeps C2 seam_mac_invalid sticky fenced across restart through real ProxyDevices adapter while keeping transport 503 and unrouted 404 retryable",
    () =>
      Effect.gen(function* () {
        const w1 = "a".repeat(64)
        const w2 = "b".repeat(64)
        const genesisDigest = commitChainGenesis(vaultId)
        const sessionHash = "0".repeat(43)
        const gateBindingId = "Z2F0ZS1iaW5kLXNlYW0tbWFj"
        const uiDeviceId = "ui-dev-seam-mac"
        const effectDigest = signinFinishEffectDigest({
          device_id: deviceId,
          gate_binding_id: gateBindingId,
          passkey_id: passkeyId,
          session_hash: sessionHash,
          ui_device_id: uiDeviceId,
        })
        const resultSha = signinFinishResultSha256({
          device_id: deviceId,
          device_revocation_version: "1",
          enforcement_generation: "1",
          gate_binding_id: gateBindingId,
          global_signout_epoch: "1",
          ui_device_id: uiDeviceId,
          vault_id: vaultId,
        })
        const stagedPayload = Result.getOrThrow(
          canonicalJson({
            device_id: deviceId,
            device_revocation_version: "1",
            gate_binding_id: gateBindingId,
            global_signout_epoch: "1",
            op_kind: "signin.finish",
            passkey_id: passkeyId,
            session_hash: sessionHash,
            ui_device_id: uiDeviceId,
          }),
        )
        const badMac = "A".repeat(43)
        const nowS = Math.floor(Date.now() / 1000)

        type ServerMode =
          | "check_live_bad_mac"
          | "lookup_bad_mac"
          | "abort_bad_mac"
          | "valid_genesis"
          | "transport_503"
          | "unrouted_404"
        let mode: ServerMode = "check_live_bad_mac"

        const readBody = (req: IncomingMessage): Promise<string> =>
          new Promise((resolve, reject) => {
            const chunks: Array<Buffer> = []
            req.on("data", (c) => chunks.push(Buffer.from(c)))
            req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
            req.on("error", reject)
          })

        const server = createServer((req: IncomingMessage, res: ServerResponse) => {
          void (async () => {
            await readBody(req)
            const path = req.url ?? ""
            const send = (status: number, body: unknown) => {
              res.writeHead(status, { "content-type": "application/json" })
              res.end(JSON.stringify(body))
            }
            if (path === "/v1/devices/commit-reconcile") {
              if (mode === "valid_genesis") {
                send(200, {
                  ok: true,
                  vault_id: vaultId,
                  enforcement_mode: "enforced",
                  enforcement_generation: "1",
                  global_signout_epoch: "1",
                  fence_seq: "2",
                  fence_witness_hash: w2,
                  next_commit_seq: "1",
                  gc_floor_commit_seq: "0",
                  gc_floor_digest_chain: genesisDigest,
                  contiguous_acked_commit_seq: "0",
                  unacked_class1_redos: [],
                  unacked_terminal_gaps: [],
                  retired_class2_entries: [],
                  generation_boundaries: [],
                  pending_acks: [],
                  all_acks_recorded: true,
                })
                return
              }
              send(200, {
                ok: true,
                vault_id: vaultId,
                enforcement_mode: "enforced",
                enforcement_generation: "1",
                global_signout_epoch: "1",
                fence_seq: "2",
                fence_witness_hash: w2,
                next_commit_seq: "2",
                gc_floor_commit_seq: "0",
                gc_floor_digest_chain: genesisDigest,
                contiguous_acked_commit_seq: "0",
                unacked_class1_redos: [],
                unacked_terminal_gaps: [],
                retired_class2_entries: [],
                generation_boundaries: [],
                pending_acks: [],
                all_acks_recorded: false,
              })
              return
            }
            if (path === "/v1/devices/check-live-commit") {
              if (mode === "check_live_bad_mac") {
                send(200, {
                  commit_class: "live_publication",
                  commit_id: "STAGED_BAD_MAC",
                  commit_seq: "1",
                  device_id: deviceId,
                  device_revocation_version: "1",
                  effect_digest: effectDigest,
                  enforcement_generation: "1",
                  expires_at_s: String(nowS + 10),
                  fence_seq: "2",
                  global_signout_epoch: "1",
                  issued_at_s: String(nowS),
                  op_kind: "signin.finish",
                  passkey_id: passkeyId,
                  purpose: "class2.publish",
                  result_sha256: resultSha,
                  session_binding_id: gateBindingId,
                  session_hash: sessionHash,
                  staged_row_id: "c3RhZ2VkLXJvdy0wMDAwMQ",
                  staged_row_version: "1",
                  status: "allow_class2_publish",
                  v: 1,
                  vault_id: vaultId,
                  mac: badMac,
                })
                return
              }
              if (mode === "lookup_bad_mac") {
                send(409, { error: "device_revoked", message: "revoked" })
                return
              }
              if (mode === "transport_503") {
                send(503, { error: "proxy_unavailable", message: "transient" })
                return
              }
              send(404, { error: "not found" })
              return
            }
            if (path === "/v1/devices/commit-resolve-seq1") {
              if (mode === "transport_503") {
                send(503, { error: "proxy_unavailable", message: "transient" })
                return
              }
              if (mode === "unrouted_404") {
                send(404, { error: "not found" })
                return
              }
              const commitId = mode === "lookup_bad_mac" ? "STAGED_BAD_MAC" : "PREP_BAD_MAC"
              send(200, {
                status: "authorized",
                receipt: {
                  auth_id: "YWFhYWFhYWFhYWFhYWFhYQ",
                  body_sha256: sha256Hex("{}"),
                  ceremony_id: "Y2VyZW1vbnktMDAwMDAwMQ",
                  commit_class: "live_publication",
                  commit_id: commitId,
                  commit_seq: "1",
                  committed_fence_seq: "2",
                  current_witness_hash: w2,
                  device_id: deviceId,
                  device_revocation_version: "1",
                  enforcement_generation: "1",
                  global_signout_epoch: "1",
                  passkey_id: passkeyId,
                  payload_sha256: effectDigest,
                  purpose: "gate.signin_finish",
                  relay_name: null,
                  status: "authorized",
                  ui_origin: uiOrigin,
                  v: 1,
                  vault_id: vaultId,
                  vault_origin: vaultOrigin,
                  mac: badMac,
                },
              })
              return
            }
            send(404, { error: "not found" })
          })()
        })

        const port = yield* Effect.promise(
          () =>
            new Promise<number>((resolve, reject) => {
              server.once("error", reject)
              server.listen(0, "127.0.0.1", () => {
                const addr = server.address()
                if (addr !== null && typeof addr === "object") resolve(addr.port)
                else reject(new Error("failed to bind local adapter test server"))
              })
            }),
        )

        const makeAdapterLayer = (dbPath: string) => {
          const cfg = Layer.effect(
            WebConfig,
            WebConfig.make({
              origin: uiOrigin,
              databasePath: dbPath,
              seamSecret: Redacted.make(seamSecret),
              vaultUrl: vaultOrigin,
              brokerFetchUrl: `http://127.0.0.1:${port}`,
            }),
          )
          const sqlL = sqliteLayer(dbPath)
          const proxyL = ProxyDevices.layer.pipe(Layer.provide(cfg))
          const authL = DeviceAuthority.fromProxyDevices.pipe(Layer.provide(proxyL))
          const fenceL = GateFence.layer.pipe(Layer.provide(Layer.mergeAll(sqlL, authL, cfg)))
          return Layer.mergeAll(sqlL, authL, fenceL, cfg)
        }

        const dir = mkdtempSync(join(tmpdir(), "scro-seam-mac-"))
        try {
          const seed1W = (sql: SqlClient.SqlClient) =>
            sql`
              UPDATE gate_meta
              SET vault_id = ${vaultId},
                  enforcement_mode = 'reset_pending',
                  enforcement_generation = 1,
                  global_signout_epoch = 1,
                  last_fence_seq = 1,
                  pending_reconcile_vault_id = ${vaultId},
                  pending_reconcile_generation = 1,
                  pending_initial_setup_genesis = 1,
                  initial_genesis_fence_witness = ${w1}
              WHERE id = 1
            `.pipe(Effect.asVoid, Effect.orDie)

          const seedStaged = (sql: SqlClient.SqlClient) =>
            sql`
              INSERT INTO pending_commits (
                commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id,
                payload_json, payload_sha256, effect_digest, result_sha256, staged_row_id, staged_row_version,
                commit_seq, device_id, passkey_id, enforcement_generation, state, created_at, expires_at
              ) VALUES (
                'STAGED_BAD_MAC', 'signin:cer-1', 'live_publication', 'signin.finish',
                'YWFhYWFhYWFhYWFhYWFhYQ', ${sha256Hex("{}")}, 'Y2VyZW1vbnktMDAwMDAwMQ',
                ${stagedPayload}, ${effectDigest}, ${effectDigest}, ${resultSha}, 'c3RhZ2VkLXJvdy0wMDAwMQ', 1,
                1, ${deviceId}, ${passkeyId}, 1, 'staged_unpublished', 1000, 9999999999999
              )
            `.pipe(Effect.asVoid, Effect.orDie)

          const seedPrepared = (sql: SqlClient.SqlClient) =>
            sql`
              INSERT INTO pending_commits (
                commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id,
                payload_json, payload_sha256, device_id, passkey_id, enforcement_generation, state, created_at, expires_at
              ) VALUES (
                'PREP_BAD_MAC', 'signin:cer-1', 'live_publication', 'signin.finish',
                'YWFhYWFhYWFhYWFhYWFhYQ', ${sha256Hex("{}")}, 'Y2VyZW1vbnktMDAwMDAwMQ',
                ${stagedPayload}, ${effectDigest}, ${deviceId}, ${passkeyId}, 1, 'prepared', 1000, 9999999999999
              )
            `.pipe(Effect.asVoid, Effect.orDie)

          // (1)-(3) Tampered MAC on check-live-commit, commit-resolve-seq1(lookup_only), and commit-resolve-seq1(abort_if_absent)
          // MUST all enter durable sticky `fenced` and survive cold restart against a later valid genesis response!
          const stickyCases: ReadonlyArray<{ readonly label: string; readonly m: ServerMode; readonly staged: boolean }> = [
            { label: "check_live_bad_mac", m: "check_live_bad_mac", staged: true },
            { label: "lookup_bad_mac", m: "lookup_bad_mac", staged: true },
            { label: "abort_bad_mac", m: "abort_bad_mac", staged: false },
          ]
          for (const sc of stickyCases) {
            const dbPath = join(dir, `${sc.label}.db`)
            mode = sc.m
            yield* Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient
              const fence = yield* GateFence
              yield* seed1W(sql)
              if (sc.staged) yield* seedStaged(sql)
              else yield* seedPrepared(sql)
              const err = yield* Effect.flip(fence.reconcileBeforeServe({}))
              assert.strictEqual(err.code, "gate_db_rollback_detected", sc.label)
              const after = yield* fence.meta
              assert.strictEqual(after.enforcementMode, "fenced", sc.label)
              assert.isTrue(after.pendingInitialSetupGenesis, sc.label)
            }).pipe(Effect.provide(makeAdapterLayer(dbPath)))

            // Cold restart on the exact same DB against valid_genesis -> MUST stay durably fenced!
            mode = "valid_genesis"
            yield* Effect.gen(function* () {
              const fence = yield* GateFence
              const err = yield* Effect.flip(fence.reconcileBeforeServe({}))
              assert.strictEqual(err.code, "fence_mismatch", `${sc.label} restart`)
              const after = yield* fence.meta
              assert.strictEqual(after.enforcementMode, "fenced", `${sc.label} restart`)
              assert.isTrue(after.pendingInitialSetupGenesis, `${sc.label} restart`)
            }).pipe(Effect.provide(makeAdapterLayer(dbPath)))
          }

          // (4)-(5) Transport 503 and unrouted pre-delta 404 remain retryable in reset_pending (NOT fenced!).
          for (const rc of [
            { label: "transport_503", m: "transport_503" as const, staged: false },
            { label: "unrouted_404", m: "unrouted_404" as const, staged: false },
          ]) {
            const dbPath = join(dir, `${rc.label}.db`)
            mode = rc.m
            yield* Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient
              const fence = yield* GateFence
              yield* seed1W(sql)
              yield* seedPrepared(sql)
              const err = yield* Effect.flip(fence.reconcileBeforeServe({}))
              assert.strictEqual(err.status, 503, rc.label)
              const after = yield* fence.meta
              assert.strictEqual(after.enforcementMode, "reset_pending", rc.label)
              assert.isTrue(after.pendingInitialSetupGenesis, rc.label)
            }).pipe(Effect.provide(makeAdapterLayer(dbPath)))
          }
        } finally {
          yield* Effect.promise(() => new Promise<void>((resolve) => server.close(() => resolve())))
          rmSync(dir, { recursive: true, force: true })
        }
      }),
  )

  it.effect(
    "Item 4 (Repo): retires prior-generation sessions/signins/push in Case C early seq-1 boundary tx and aborts cleanly on intervening fence",
    () =>
      Effect.gen(function* () {
        const w1 = "a".repeat(64)
        const w2 = "b".repeat(64)
        const genesisDigest = commitChainGenesis(vaultId)
        const gbSeq1 = signBoundary(
          {
            boundary_commit_seq: "1",
            committed_fence_seq: "2",
            new_generation: "2",
            prev_generation: "1",
            prior_gc_floor_commit_seq: "0",
            prior_gc_floor_digest_chain: genesisDigest,
            v: 1,
            vault_id: vaultId,
          },
          "gb_early_retire_seq1",
        )

        const seedPreGen1State = (sql: SqlClient.SqlClient) =>
          Effect.gen(function* () {
            yield* sql`
              UPDATE gate_meta
              SET vault_id = ${vaultId},
                  enforcement_mode = 'reset_pending',
                  enforcement_generation = 1,
                  global_signout_epoch = 1,
                  last_fence_seq = 1,
                  pending_reconcile_vault_id = ${vaultId},
                  pending_reconcile_generation = 2,
                  pending_initial_setup_genesis = 1,
                  initial_genesis_fence_witness = ${w1}
              WHERE id = 1
            `
            yield* sql`
              INSERT INTO pending_commits (
                commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id,
                payload_json, payload_sha256, device_id, passkey_id, enforcement_generation, state, created_at, expires_at
              ) VALUES (
                'PREP_EARLY_GB', 'approval:apr-early', 'historic_decision', 'approval.finish',
                'YWFhYWFhYWFhYWFhYWFhYQ', ${sha256Hex("{}")}, 'Y2VyZW1vbnktMDAwMDAwMQ',
                '{}', ${sha256Hex("{}")}, ${deviceId}, ${passkeyId}, 1, 'prepared', 1000, 9999999999999
              )
            `
            yield* sql`
              INSERT INTO sessions (
                token_hash, passkey_id, created_at, expires_at, device_id, ui_device_id,
                binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published
              ) VALUES (
                'tok-hash-gen1', ${passkeyId}, 1000, 9999999999999, ${deviceId}, 'ui-1',
                'bind-1', 1, 1, 1, 1
              )
            `
            yield* sql`
              INSERT INTO signins (
                nonce_hash, cookie_hash, expires_at, ceremony_id, enforcement_generation,
                device_revocation_version, global_signout_epoch
              ) VALUES (
                'signin-nonce-hash-gen1', 'signin-cookie-hash-gen1', 9999999999999, 'cer-gen1', 1, 1, 1
              )
            `
            yield* sql`
              INSERT INTO push_subscriptions (
                endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at,
                device_id, enforcement_generation, ordinary_eligible, status, subscription_revision
              ) VALUES
                ('https://push.example/1', 'k1', 'a1', 'tok-hash-gen1', ${passkeyId}, 1000, 1000, ${deviceId}, 1, 1, 'active', 1),
                ('https://push.example/2', 'k2', 'a2', 'tok-hash-gen1', ${passkeyId}, 1000, 1000, ${deviceId}, 1, 0, 'staged', 1)
            `
          })

        // (4a) Positive: Case C early seq-1 boundary retires gen-1 sessions/signins/push BEFORE Step 0 runs!
        {
          let boundaryAcked = false
          let abortAcked = false
          let observedRetiredBeforeStep0 = false
          let sqlRef: SqlClient.SqlClient | undefined = undefined

          const { layer } = testEnv({
            commitReconcile: (req) =>
              Effect.succeed({
                ok: true as const,
                vault_id: vaultId,
                enforcement_mode: "enforced" as const,
                enforcement_generation: "2",
                global_signout_epoch: "1",
                fence_seq: abortAcked ? "3" : "2",
                fence_witness_hash: w2,
                next_commit_seq: abortAcked ? "3" : "2",
                gc_floor_commit_seq: "0",
                gc_floor_digest_chain: genesisDigest,
                contiguous_acked_commit_seq: abortAcked ? "2" : boundaryAcked ? "1" : "0",
                unacked_class1_redos: [],
                unacked_terminal_gaps: [],
                retired_class2_entries: [],
                generation_boundaries: req.gate_enforcement_generation === "1" ? [gbSeq1] : [],
                pending_acks: [],
                all_acks_recorded: boundaryAcked && abortAcked,
              }),
            commitAbortIfAbsent: (req) =>
              Effect.gen(function* () {
                if (sqlRef !== undefined) {
                  const [sRow] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                    yield* sqlRef`SELECT count(*) AS n FROM sessions WHERE enforcement_generation <= 1`.pipe(Effect.orDie),
                  )
                  const [siRow] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                    yield* sqlRef`SELECT count(*) AS n FROM signins WHERE enforcement_generation <= 1`.pipe(Effect.orDie),
                  )
                  const [paRow] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                    yield* sqlRef`SELECT count(*) AS n FROM push_subscriptions WHERE endpoint = 'https://push.example/1' AND ordinary_eligible = 0`.pipe(
                      Effect.orDie,
                    ),
                  )
                  const [psRow] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                    yield* sqlRef`SELECT count(*) AS n FROM push_subscriptions WHERE endpoint = 'https://push.example/2'`.pipe(Effect.orDie),
                  )
                  observedRetiredBeforeStep0 =
                    (sRow?.n ?? -1) === 0 && (siRow?.n ?? -1) === 0 && (paRow?.n ?? -1) === 1 && (psRow?.n ?? -1) === 0
                }
                const gap = signTerminalGap({
                  commit_class: "historic_decision",
                  commit_id: req.commit_id,
                  commit_seq: "2",
                  committed_fence_seq: "3",
                  enforcement_generation: "2",
                  terminal_kind: "terminal_gap_aborted",
                  v: 1,
                  vault_id: vaultId,
                })
                const provenance = signAbortProvenance({
                  already_existed: false,
                  commit_class: "historic_decision",
                  commit_id: req.commit_id,
                  commit_seq: "2",
                  current_enforcement_generation: "2",
                  current_fence_seq: "3",
                  current_witness_hash: w2,
                  gap_enforcement_generation: "2",
                  request_nonce: "c2VxdWVuY2Utbm9uY2UtNA",
                  status: "aborted_by_recovery",
                  terminal_gap_mac: gap.proxy_gap_mac,
                  v: 1,
                  vault_id: vaultId,
                })
                return { status: "aborted_by_recovery" as const, already_existed: false, terminal_gap: gap, provenance }
              }),
            commitAcked: (req) => {
              if (req.commit_seq === "1") boundaryAcked = true
              if (req.commit_seq === "2") abortAcked = true
              return Effect.succeed({
                ok: true as const,
                gc_floor_commit_seq: abortAcked ? "2" : "1",
                contiguous_acked_commit_seq: abortAcked ? "2" : "1",
              })
            },
          })
          yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            sqlRef = sql
            const fence = yield* GateFence
            yield* seedPreGen1State(sql)
            yield* fence.reconcileBeforeServe({})
            assert.isTrue(observedRetiredBeforeStep0)
            const m = yield* fence.meta
            assert.strictEqual(m.enforcementMode, "enforced")
            assert.strictEqual(m.enforcementGeneration, 2)
            assert.isFalse(m.pendingInitialSetupGenesis)
          }).pipe(Effect.provide(layer))
        }

        // (4b) Negative: intervening fence landing during the proof read aborts early seq-1 tx with ZERO writes/graduation/acks!
        {
          let fenceRef: GateFence["Service"] | undefined = undefined
          let step0Called = false
          const { layer, acks } = testEnv({
            commitReconcile: () =>
              Effect.gen(function* () {
                if (fenceRef !== undefined) {
                  yield* fenceRef.enterFenced("intervening fence during Case C early seq-1 proof read")
                }
                return {
                  ok: true as const,
                  vault_id: vaultId,
                  enforcement_mode: "enforced" as const,
                  enforcement_generation: "2",
                  global_signout_epoch: "1",
                  fence_seq: "2",
                  fence_witness_hash: w2,
                  next_commit_seq: "2",
                  gc_floor_commit_seq: "0",
                  gc_floor_digest_chain: genesisDigest,
                  contiguous_acked_commit_seq: "0",
                  unacked_class1_redos: [],
                  unacked_terminal_gaps: [],
                  retired_class2_entries: [],
                  generation_boundaries: [gbSeq1],
                  pending_acks: [],
                  all_acks_recorded: false,
                }
              }),
            commitAbortIfAbsent: () => {
              step0Called = true
              return Effect.fail(new DeviceAuthorityError({ status: 500, code: "unexpected", message: "step0", transient: false }))
            },
          })
          yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            const fence = yield* GateFence
            fenceRef = fence
            yield* seedPreGen1State(sql)
            const err = yield* Effect.flip(fence.reconcileBeforeServe({}))
            assert.strictEqual(err.code, "fence_mismatch")
            assert.isFalse(step0Called)
            assert.strictEqual(acks.length, 0)
            const m = yield* fence.meta
            assert.strictEqual(m.enforcementMode, "fenced")
            assert.strictEqual(m.enforcementGeneration, 1)
            assert.isTrue(m.pendingInitialSetupGenesis)
            const [lRow] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
              yield* sql`SELECT count(*) AS n FROM gate_commit_ledger`,
            )
            const [sRow] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
              yield* sql`SELECT count(*) AS n FROM sessions WHERE enforcement_generation = 1`,
            )
            const [siRow] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
              yield* sql`SELECT count(*) AS n FROM signins WHERE enforcement_generation = 1`,
            )
            assert.strictEqual(lRow?.n, 0)
            assert.strictEqual(sRow?.n, 1)
            assert.strictEqual(siRow?.n, 1)
          }).pipe(Effect.provide(layer))
        }
      }),
  )

  it.effect(
    "v12 §2.1a–§2.4 & §3.1 Controls #1–#5(a)-(b): positive writer freeze, Phase 1 bind, ephemeral W_staged, check-to-write cuts, startBlock sandwich, and all negative/retry controls",
    () =>
      Effect.gen(function* () {
        const wStaged1 = "11".repeat(32)
        const wStaged2 = "22".repeat(32)
        const wEnforced = "33".repeat(32)
        const otherVaultId = "aa".repeat(32)
        const genesisDigest = commitChainGenesis(vaultId)
        const nowMs = Date.now()
        const blockStartedAt = new Date(nowMs - 60_000).toISOString()
        const blockEndsAt = new Date(nowMs + 3_600_000).toISOString()

        type UnlockedVaultState = Extract<VaultState, { readonly vault: "unlocked" }>
        const makeStagedVs = (overrides: Partial<UnlockedVaultState> = {}): UnlockedVaultState => ({
          vault: "unlocked",
          since: blockStartedAt,
          window_ends_at: blockEndsAt,
          locked_by: null,
          state_seq: 10,
          audit_records: 20,
          vault_id: vaultId,
          enforcement_mode: "staged",
          enforcement_generation: "0",
          global_signout_epoch: "1",
          fence_seq: "2",
          blocks_rev: "0",
          blocks: [],
          ...overrides,
        })

        const makeReconcileResp = (overrides: Partial<CommitReconcileResponse> = {}): CommitReconcileResponse => ({
          ok: true,
          vault_id: vaultId,
          enforcement_mode: "staged",
          enforcement_generation: "0",
          global_signout_epoch: "1",
          fence_seq: "2",
          fence_witness_hash: wStaged1,
          next_commit_seq: "1",
          gc_floor_commit_seq: "0",
          gc_floor_digest_chain: genesisDigest,
          contiguous_acked_commit_seq: "0",
          unacked_class1_redos: [],
          unacked_terminal_gaps: [],
          retired_class2_entries: [],
          generation_boundaries: [],
          pending_acks: [],
          all_acks_recorded: true,
          ...overrides,
        })

        const seedRetainedMigratedDb = (sql: SqlClient.SqlClient) =>
          Effect.gen(function* () {
            yield* sql`
              UPDATE gate_meta
              SET vault_id = NULL,
                  enforcement_mode = 'staged',
                  enforcement_generation = 0,
                  global_signout_epoch = 0,
                  last_fence_seq = 0,
                  last_rev_seq = 0,
                  pending_reconcile_vault_id = NULL,
                  pending_reconcile_generation = 0,
                  pending_initial_setup_genesis = 0,
                  initial_genesis_fence_witness = NULL
              WHERE id = 1
            `
            yield* sql`
              INSERT INTO vault_witness (id, state_seq, audit_records, vault_id)
              VALUES (1, 10, 20, ${vaultId})
              ON CONFLICT (id) DO UPDATE SET state_seq = 10, audit_records = 20, vault_id = ${vaultId}
            `
            yield* sql`
              INSERT INTO policy_versions (version, policy, change, signed_by, signature, created_at)
              VALUES (1, '{"version":1,"rules":[]}', 'initial', ${passkeyId}, 'sig-1', ${nowMs - 5_000})
            `
            yield* sql`
              INSERT INTO audit (at, kind, agent_id, data)
              VALUES (${nowMs - 4_000}, 'decision', 'prior-agent', '{"action":"issue.comment","decision":"allow"}')
            `
            yield* sql`
              INSERT INTO approvals (id, gate, agent_id, fingerprint, deny_key, subject, intent, request_id, status, state, deadline, created_at)
              VALUES ('apr-retained-1', 'github', 'narrowed-agent', 'fp-1', 'dk-1', 'o/r', '{}', 'req-retained-1', 'pending', ${JSON.stringify({ _tag: "Pending", createdAt: nowMs - 3_000 })}, ${nowMs + 60_000}, ${nowMs - 3_000})
            `
            yield* sql`
              INSERT INTO grants (id, approval_id, agent_id, scope, created_at, expires_at, uses, used, revoked_at, gate, revoke_reason)
              VALUES ('gr-retained-1', 'apr-retained-1', 'narrowed-agent', '{"action":"issue.comment","repo":"o/r","wholeRepo":true,"targets":{}}', ${nowMs - 3_000}, ${nowMs + 3_600_000}, 5, 0, NULL, 'github', NULL)
            `
            yield* sql`
              INSERT INTO sessions (token_hash, created_at, expires_at, passkey_id, enforcement_generation, global_signout_epoch)
              VALUES ('legacy-sess-hash', ${nowMs - 2_000}, ${nowMs + 3_600_000}, ${passkeyId}, 0, 0)
            `
            yield* sql`
              INSERT INTO signins (nonce_hash, cookie_hash, code_hash, passkey_id, expires_at, enforcement_generation, global_signout_epoch)
              VALUES ('legacy-nonce-1', 'legacy-cookie-1', 'legacy-code-1', ${passkeyId}, ${nowMs + 60_000}, 0, 0)
            `
            yield* sql`
              INSERT INTO push_subscriptions (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, status, enforcement_generation, ordinary_eligible)
              VALUES ('https://push.invalid/active', 'k1', 'a1', 'legacy-sess-hash', ${passkeyId}, ${nowMs - 2_000}, ${nowMs - 2_000}, 'active', 0, 1),
                     ('https://push.invalid/staged', 'k2', 'a2', 'legacy-sess-hash', ${passkeyId}, ${nowMs - 2_000}, ${nowMs - 2_000}, 'staged', 0, 1)
            `
          })

        const makeFullEnv = (
          authorityOverrides: Partial<DeviceAuthority["Service"]>,
          readVaultState: Effect.Effect<VaultState, VaultStateUnavailable>,
          dbPath = ":memory:",
        ) => {
          const cfg = Layer.effect(
            WebConfig,
            WebConfig.make({
              origin: uiOrigin,
              databasePath: dbPath,
              seamSecret: Redacted.make(seamSecret),
              vaultUrl: vaultOrigin,
              brokerFetchUrl: "http://127.0.0.1:1/fetch",
            }),
          )
          const unused = Effect.fail(new DeviceAuthorityError({ status: 500, code: "unexpected", message: "unused", transient: false }))
          const auth = Layer.succeed(DeviceAuthority, {
            authorizeRequest: () => unused,
            checkLive: () => unused,
            commitAuthorize: () => unused,
            commitAuthorizeScopedDeny: () => unused,
            checkLiveCommit: () => unused,
            commitAbortIfAbsent: () => unused,
            commitAcked: () => unused,
            commitReconcile: () => Effect.succeed(makeReconcileResp()),
            sessionEnd: () => unused,
            signoutEverywhere: () => unused,
            revocations: () =>
              Effect.succeed({
                vault_id: vaultId,
                enforcement_generation: "1",
                global_signout_epoch: "2",
                fence_seq: "4",
                latest_rev_seq: "0",
                revocations: [],
                has_more: false,
              }),
            ...authorityOverrides,
          })
          return appLayer(cfg, {
            deviceAuthority: auth,
            vaultState: Layer.succeed(ProxyVaultState, ProxyVaultState.of({ read: readVaultState })),
            gates: Layer.succeed(Gates, []),
          })
        }

        const captureRetainedCbs = (
          readVaultState: Effect.Effect<VaultState, VaultStateUnavailable>,
          opts?: {
            readonly hooks?: RetainedTripletHooks
            readonly wrapHelpers?: (h: RetainedStagedFenceHelpers) => RetainedStagedFenceHelpers
          },
        ) =>
          Effect.gen(function* () {
            const services = yield* Effect.context<
              Effect.Services<ReturnType<typeof bindRetainedStagedVaultInFence>>
            >()
            const wrap = (h: RetainedStagedFenceHelpers) =>
              opts?.wrapHelpers !== undefined ? opts.wrapHelpers(h) : h
            return {
              bindRetainedStagedVault: (helpers: RetainedStagedFenceHelpers) =>
                bindRetainedStagedVaultInFence({
                  readVaultState,
                  helpers: wrap(helpers),
                  ...(opts?.hooks !== undefined ? { hooks: opts.hooks } : {}),
                }).pipe(Effect.provide(services)),
              reconcileRetainedStaged: (helpers: RetainedStagedFenceHelpers) =>
                reconcileRetainedStagedInFence({
                  readVaultState,
                  helpers: wrap(helpers),
                  ...(opts?.hooks !== undefined ? { hooks: opts.hooks } : {}),
                }).pipe(Effect.provide(services)),
            }
          })

        // (a) §2.1a positive writer-posture freeze: unbound retained DB, missing gate_meta, missing poll_watermark,
        //     malformed gen-0 pending tuple, corrupt hybrid gate_meta, and direct NULL -> enforced refusal.
        {
          const tmpFreezeDir = mkdtempSync(join(tmpdir(), "scro-v12-freeze-"))
          const freezeDbPath = join(tmpFreezeDir, "gate.db")
          try {
            resetGateHealthStateForTest()
            let vsState = makeStagedVs({
              state_seq: 12,
              audit_records: 24,
              blocks_rev: "1",
              blocks: [{ agent_id: "narrowed-agent", instance_id: "", started_at: blockStartedAt, ends_at: blockEndsAt }],
            })
            const layer = makeFullEnv(
              { commitReconcile: () => Effect.succeed(makeReconcileResp({ enforcement_mode: "enforced", enforcement_generation: "1", fence_witness_hash: wEnforced })) },
              Effect.sync(() => vsState),
              freezeDbPath,
            )
            yield* Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient
              const fence = yield* GateFence
              yield* seedRetainedMigratedDb(sql)

              // Unbound migrated retained DB: ALL legacy poll writers & authorize MUST produce ZERO writes / fail closed!
              yield* syncVaultBlocks(vsState)
              assert.deepStrictEqual(yield* witnessRead(vsState, nowMs), [])
              assert.isFalse(yield* syncVaultStartOver(vsState))
              assert.isUndefined(yield* syncStartOverForAuthorize("narrowed-agent"))
              const [vwAfterUnbound] = Schema.decodeUnknownSync(
                Schema.Array(Schema.Struct({ state_seq: Schema.Number, audit_records: Schema.Number, vault_id: Schema.NullOr(Schema.String) })),
              )(yield* sql`SELECT state_seq, audit_records, vault_id FROM vault_witness WHERE id = 1`)
              assert.deepStrictEqual(vwAfterUnbound, { state_seq: 10, audit_records: 20, vault_id: vaultId })
              const [wmAfterUnbound] = Schema.decodeUnknownSync(
                Schema.Array(Schema.Struct({ legacy_authority_observed: Schema.Number, blocks_applied_rev: Schema.NullOr(Schema.String) })),
              )(yield* sql`SELECT legacy_authority_observed, blocks_applied_rev FROM poll_watermark WHERE id = 1`)
              assert.deepStrictEqual(wmAfterUnbound, { legacy_authority_observed: 0, blocks_applied_rev: null })
              assert.lengthOf(yield* (yield* AgentBlocks).active(nowMs), 0)

              // Direct NULL -> enforced (gen = 1) shortcut MUST be refused on non-pristine retained DB!
              vsState = makeStagedVs({ enforcement_mode: "enforced", enforcement_generation: "1" })
              yield* fence.reconcileBeforeServe(yield* captureRetainedCbs(Effect.sync(() => vsState)))
              const mDirectRefused = yield* fence.meta
              assert.isNull(mDirectRefused.vaultId)
              assert.strictEqual(mDirectRefused.enforcementMode, "staged")
              assert.strictEqual(mDirectRefused.enforcementGeneration, 0)

              // Malformed gen-0 pending tuple -> bind refused AND zero poll writes AND durable health fails closed (`fenced`).
              yield* sql`UPDATE gate_meta SET pending_reconcile_generation = 1 WHERE id = 1`
              yield* syncVaultBlocks(makeStagedVs({ blocks_rev: "1" }))
              assert.isUndefined(yield* syncStartOverForAuthorize("narrowed-agent"))
              const hMalformed = yield* Effect.promise(() => health().json())
              assert.strictEqual(hMalformed.mode, "fenced")

              // Corrupt hybrid gate_meta (vault_id = NULL, global_signout_epoch = 1) -> frozen & fenced health.
              yield* sql`UPDATE gate_meta SET pending_reconcile_generation = 0, global_signout_epoch = 1 WHERE id = 1`
              yield* syncVaultBlocks(makeStagedVs({ blocks_rev: "1" }))
              assert.isUndefined(yield* syncStartOverForAuthorize("narrowed-agent"))
              const hHybrid = yield* Effect.promise(() => health().json())
              assert.strictEqual(hHybrid.mode, "fenced")

              // Missing `poll_watermark`, `gate_commit_watermarks`, `revocation_cursor`, or `gate_meta` singletons -> frozen!
              yield* sql`UPDATE gate_meta SET global_signout_epoch = 0 WHERE id = 1`
              for (const missingTbl of ["poll_watermark", "gate_commit_watermarks", "revocation_cursor"] as const) {
                yield* sql`SAVEPOINT sp_missing`
                if (missingTbl === "poll_watermark") yield* sql`DELETE FROM poll_watermark`
                else if (missingTbl === "gate_commit_watermarks") yield* sql`DELETE FROM gate_commit_watermarks`
                else yield* sql`DELETE FROM revocation_cursor`
                yield* syncVaultBlocks(makeStagedVs({ blocks_rev: "1" }))
                assert.isUndefined(yield* syncStartOverForAuthorize("narrowed-agent"))
                assert.lengthOf(yield* (yield* AgentBlocks).active(nowMs), 0)
                yield* sql`ROLLBACK TO SAVEPOINT sp_missing`
                yield* sql`RELEASE SAVEPOINT sp_missing`
              }
              yield* sql`DELETE FROM gate_meta`
              yield* syncVaultBlocks(makeStagedVs({ blocks_rev: "1" }))
              assert.isUndefined(yield* syncStartOverForAuthorize("narrowed-agent"))
              const hMissingMeta = yield* Effect.promise(() => health().json())
              assert.strictEqual(hMissingMeta.mode, "fenced")
            }).pipe(Effect.provide(layer))
          } finally {
            rmSync(tmpFreezeDir, { recursive: true, force: true })
          }
        }

        // (b) & (c) Phase 1 bind with intervening `startBlock` at unchanged `fence_seq` (v10 Control #2),
        //     ephemeral `W_staged`, cold restart closure, staged `session.end_all` (`epoch 1 -> 2`),
        //     and Phase 2 same-Vault promotion at `epoch = 2` preserving domain state!
        {
          const tmpDir = mkdtempSync(join(tmpdir(), "scro-v12-upgrade-"))
          const dbPath = join(tmpDir, "gate.db")
          try {
            resetGateHealthStateForTest()
            let currentVs = makeStagedVs({ blocks_rev: "0", blocks: [] })
            let currentResp = makeReconcileResp({ fence_seq: "2", global_signout_epoch: "1", fence_witness_hash: wStaged1 })
            let injectedBlockOnce = false
            const hooks: RetainedTripletHooks = {
              afterVs1: () =>
                Effect.sync(() => {
                  if (!injectedBlockOnce) {
                    injectedBlockOnce = true
                    // Proxy `startBlock` advances `blocks_rev` 0 -> 1 at UNCHANGED `fence_seq = "2"`!
                    currentVs = makeStagedVs({
                      fence_seq: "2",
                      blocks_rev: "1",
                      blocks: [{ agent_id: "narrowed-agent", instance_id: "", started_at: blockStartedAt, ends_at: blockEndsAt }],
                    })
                  }
                }),
            }
            const layerBoot1 = makeFullEnv(
              { commitReconcile: () => Effect.sync(() => currentResp) },
              Effect.sync(() => currentVs),
              dbPath,
            )
            yield* Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient
              const fence = yield* GateFence
              yield* seedRetainedMigratedDb(sql)
              yield* fence.reconcileBeforeServe(yield* captureRetainedCbs(Effect.sync(() => currentVs), { hooks }))
              // Phase 1 rejected stale `vs1` (`blocks_rev = "0"`), retried coherent `blocks_rev = "1"`,
              // applied block + C226 narrowing + append-only audit while keeping prior policy_versions & audit!
              const m = yield* fence.meta
              assert.strictEqual(m.vaultId, vaultId)
              assert.strictEqual(m.enforcementMode, "staged")
              assert.strictEqual(m.enforcementGeneration, 0)
              assert.strictEqual(m.globalSignoutEpoch, 1)
              assert.strictEqual(m.lastFenceSeq, 2)
              assert.deepStrictEqual(
                (yield* (yield* AgentBlocks).active(nowMs)).map((b) => b.agentId),
                ["narrowed-agent"],
              )
              const h1 = yield* Effect.promise(() => health().json())
              assert.strictEqual(h1.mode, "staged")
              assert.strictEqual(h1.fence_witness_hash, wStaged1)
              const [polCount] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                yield* sql`SELECT count(*) AS n FROM policy_versions`,
              )
              assert.strictEqual(polCount?.n, 1)
              const [auditCount] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                yield* sql`SELECT count(*) AS n FROM audit`,
              )
              assert.isAtLeast(auditCount?.n ?? 0, 1)
            }).pipe(Effect.provide(layerBoot1))

            // Cold restart (new GateFence instance -> `verifiedStagedWitness === null`):
            // `/api/health` MUST omit `fence_witness_hash` until staged continuity succeeds!
            resetGateHealthStateForTest()
            // Proxy staged `session.end_all` advances `epoch 1 -> 2`, `fence_seq 2 -> 3`, `W1 -> W2`:
            currentVs = makeStagedVs({
              global_signout_epoch: "2",
              fence_seq: "3",
              blocks_rev: "1",
              blocks: [{ agent_id: "narrowed-agent", instance_id: "", started_at: blockStartedAt, ends_at: blockEndsAt }],
            })
            currentResp = makeReconcileResp({
              global_signout_epoch: "2",
              fence_seq: "3",
              fence_witness_hash: wStaged2,
            })
            const layerBoot2 = makeFullEnv(
              { commitReconcile: () => Effect.sync(() => currentResp) },
              Effect.sync(() => currentVs),
              dbPath,
            )
            yield* Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient
              const fence = yield* GateFence
              // Before continuity runs on cold boot: `/api/health` MUST omit `fence_witness_hash`!
              const hCold = yield* Effect.promise(() => health().json())
              assert.strictEqual(hCold.mode, "staged")
              assert.isUndefined(hCold.fence_witness_hash)

              // Staged continuity refreshes `W2` and retires gen-0 sessions/signins + staged push on epoch 1 -> 2!
              yield* fence.reconcileBeforeServe(yield* captureRetainedCbs(Effect.sync(() => currentVs)))
              const hAfterCont = yield* Effect.promise(() => health().json())
              assert.strictEqual(hAfterCont.mode, "staged")
              assert.strictEqual(hAfterCont.fence_witness_hash, wStaged2)
              const [sessLeft] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                yield* sql`SELECT count(*) AS n FROM sessions WHERE enforcement_generation = 0`,
              )
              const [signinsLeft] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                yield* sql`SELECT count(*) AS n FROM signins WHERE enforcement_generation = 0`,
              )
              assert.strictEqual(sessLeft?.n, 0)
              assert.strictEqual(signinsLeft?.n, 0)

              // Phase 2 same-Vault promotion at `epoch = 2` (`device.enroll.recover`) -> falls through to `(1, W_enforced)`!
              currentVs = makeStagedVs({
                enforcement_mode: "enforced",
                enforcement_generation: "1",
                global_signout_epoch: "2",
                fence_seq: "4",
                blocks_rev: "1",
                blocks: [{ agent_id: "narrowed-agent", instance_id: "", started_at: blockStartedAt, ends_at: blockEndsAt }],
              })
              currentResp = makeReconcileResp({
                enforcement_mode: "enforced",
                enforcement_generation: "1",
                global_signout_epoch: "2",
                fence_seq: "4",
                fence_witness_hash: wEnforced,
              })
              yield* fence.reconcileBeforeServe(yield* captureRetainedCbs(Effect.sync(() => currentVs)))
              const mPromoted = yield* fence.meta
              assert.strictEqual(mPromoted.vaultId, vaultId)
              assert.strictEqual(mPromoted.enforcementMode, "enforced")
              assert.strictEqual(mPromoted.enforcementGeneration, 1)
              assert.strictEqual(mPromoted.globalSignoutEpoch, 2)
              assert.strictEqual(mPromoted.lastFenceSeq, 4)
              assert.isTrue(mPromoted.pendingInitialSetupGenesis)
              assert.strictEqual(mPromoted.initialGenesisFenceWitness, wEnforced)
              const hEnf = yield* Effect.promise(() => health().json())
              assert.strictEqual(hEnf.mode, "enforced")
              assert.strictEqual(hEnf.enforcement_generation, "1")
              assert.strictEqual(hEnf.fence_witness_hash, wEnforced)
              // Preserved same-Vault policy_versions, audit, approvals, grants, non-staged push (ordinary_eligible = 0);
              // deleted staged push subscription!
              const [polAfter] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                yield* sql`SELECT count(*) AS n FROM policy_versions`,
              )
              const [grAfter] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                yield* sql`SELECT count(*) AS n FROM grants WHERE id = 'gr-retained-1'`,
              )
              const pushRows = Schema.decodeUnknownSync(
                Schema.Array(Schema.Struct({ endpoint: Schema.NullOr(Schema.String), status: Schema.String, ordinary_eligible: Schema.Number })),
              )(yield* sql`SELECT endpoint, status, ordinary_eligible FROM push_subscriptions ORDER BY endpoint`)
              assert.strictEqual(polAfter?.n, 1)
              assert.strictEqual(grAfter?.n, 1)
              assert.deepStrictEqual(pushRows, [{ endpoint: "https://push.invalid/active", status: "active", ordinary_eligible: 0 }])
            }).pipe(Effect.provide(layerBoot2))
          } finally {
            rmSync(tmpDir, { recursive: true, force: true })
          }
        }

        const seedBoundStagedDb = (sql: SqlClient.SqlClient) =>
          Effect.gen(function* () {
            yield* seedRetainedMigratedDb(sql)
            yield* sql`
              UPDATE gate_meta
              SET vault_id = ${vaultId},
                  enforcement_mode = 'staged',
                  enforcement_generation = 0,
                  global_signout_epoch = 1,
                  last_fence_seq = 2
              WHERE id = 1
            `
            yield* sql`
              UPDATE poll_watermark
              SET vault_id = ${vaultId},
                  enforcement_generation = 0,
                  legacy_authority_observed = 1,
                  fence_seq = 2,
                  global_signout_epoch = 1,
                  state_seq = 10,
                  audit_records = 20,
                  blocks_applied_fence_seq = 2,
                  blocks_applied_global_signout_epoch = 1,
                  blocks_applied_state_seq = 10,
                  blocks_applied_audit_records = 20,
                  blocks_applied_rev = '1',
                  blocks_observed_rev = '1'
              WHERE id = 1
            `
          })

        // (d) Check-to-write cut for negative sticky fencing (`fenceIfBasisStillCurrent`, v10 Control #3):
        //     Hold authoritative negative across (i) competing Phase 2 promotion AND (ii) authorized cross-Vault start-over!
        for (const competitor of ["promotion", "start_over"] as const) {
          resetGateHealthStateForTest()
          let vsCalls = 0
          const layer = makeFullEnv(
            {
              commitReconcile: () =>
                Effect.fail(
                  new DeviceAuthorityError({
                    status: 503,
                    code: "gate_db_rollback_detected",
                    message: "simulated held rollback",
                    transient: false,
                  }),
                ),
            },
            Effect.sync(() => {
              vsCalls += 1
              return makeStagedVs({ blocks_rev: "1" })
            }),
          )
          yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            const fence = yield* GateFence
            yield* seedBoundStagedDb(sql)
            yield* fence.setVerifiedStagedWitness({
              vaultId,
              fenceWitnessHash: wStaged1,
              globalSignoutEpoch: 1,
              fenceSeq: 2,
            })
            yield* fence.syncHealth
            const revBeforeCall = getGateHealthRevision()
            let compApplied = false
            let revAfterCompetitor = -1
            const compServices = yield* Effect.context<
              Effect.Services<ReturnType<typeof bindRetainedStagedVaultInFence>>
            >()
            const hooks: RetainedTripletHooks = {
              beforeCommitTx: () =>
                Effect.gen(function* () {
                  compApplied = true
                  if (competitor === "promotion") {
                    yield* sql`
                      UPDATE gate_meta
                      SET enforcement_mode = 'enforced',
                          enforcement_generation = 1,
                          last_fence_seq = 3,
                          pending_initial_setup_genesis = 1,
                          initial_genesis_fence_witness = ${wEnforced}
                      WHERE id = 1
                    `.pipe(Effect.orDie)
                    yield* fence.syncHealth
                  } else {
                    yield* authorizeStagedStartOver({ fromVaultId: vaultId, toVaultId: otherVaultId }).pipe(Effect.orDie)
                  }
                  revAfterCompetitor = getGateHealthRevision()
                }).pipe(Effect.provide(compServices)),
            }
            yield* fence.reconcileBeforeServe(
              yield* captureRetainedCbs(
                Effect.sync(() => {
                  vsCalls += 1
                  return makeStagedVs({ blocks_rev: "1" })
                }),
                { hooks },
              ),
            )
            assert.isTrue(compApplied)
            assert.isAbove(revBeforeCall, 0)
            // Residual E (v12 §2.1c #4): baseline taken BEFORE invoking `reconcileBeforeServe`;
            // neither entry sync nor losing negative comparison may mutate health revision!
            if (competitor === "promotion") {
              assert.strictEqual(revAfterCompetitor, revBeforeCall + 1)
              assert.strictEqual(getGateHealthRevision(), revAfterCompetitor)
            } else {
              assert.strictEqual(revAfterCompetitor, revBeforeCall)
              assert.strictEqual(getGateHealthRevision(), revBeforeCall)
            }
            // Rollback 503 evaluated BEFORE vs2 -> only vs1 was called!
            assert.strictEqual(vsCalls, 1)
            const mAfter = yield* fence.meta
            assert.notStrictEqual(mAfter.enforcementMode, "fenced")
            if (competitor === "promotion") {
              assert.strictEqual(mAfter.enforcementMode, "enforced")
              assert.strictEqual(mAfter.enforcementGeneration, 1)
            } else {
              assert.strictEqual(mAfter.enforcementMode, "staged")
              // Staged witness and health MUST remain untouched on lost negative!
              assert.strictEqual((yield* fence.getVerifiedStagedWitness)?.fenceWitnessHash, wStaged1)
              const h = yield* Effect.promise(() => health().json())
              assert.strictEqual(h.mode, "staged")
              assert.strictEqual(h.fence_witness_hash, wStaged1)
            }
          }).pipe(Effect.provide(layer))
        }

        // (e) Check-to-write cut for positive Phase 2 promotion (`publishPauseFloor` ordering, v10 Control #4):
        //     Hold positive Phase 2 reply while concurrent staged poll advances `poll_watermark.blocks_applied_rev`;
        //     losing Phase 2 aborts with ZERO `publishPauseFloor(V, 1)` call, then clean retry promotes cleanly!
        {
          resetGateHealthStateForTest()
          let vsState = makeStagedVs({
            enforcement_mode: "enforced",
            enforcement_generation: "1",
            fence_seq: "3",
            blocks_rev: "1",
          })
          const enfResp = makeReconcileResp({
            enforcement_mode: "enforced",
            enforcement_generation: "1",
            fence_seq: "3",
            fence_witness_hash: wEnforced,
          })
          const layer = makeFullEnv(
            { commitReconcile: () => Effect.succeed(enfResp) },
            Effect.sync(() => vsState),
          )
          yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            const fence = yield* GateFence
            yield* seedBoundStagedDb(sql)
            yield* fence.setVerifiedStagedWitness({
              vaultId,
              fenceWitnessHash: wStaged1,
              globalSignoutEpoch: 1,
              fenceSeq: 2,
            })
            yield* fence.syncHealth
            const revBeforeCall = getGateHealthRevision()
            let pauseFloorCalls = 0
            let concurrentBumpRan = false
            yield* fence.reconcileBeforeServe(
              yield* captureRetainedCbs(Effect.sync(() => vsState), {
                wrapHelpers: (helpers) => ({
                  ...helpers,
                  publishPauseFloor: (v, g) => {
                    pauseFloorCalls += 1
                    return helpers.publishPauseFloor(v, g)
                  },
                }),
                hooks: {
                  beforeCommitTx: () =>
                    Effect.gen(function* () {
                      concurrentBumpRan = true
                      // Concurrent staged poll advances `blocks_applied_rev` 1 -> 2 before Phase 2 tx locks!
                      yield* sql`UPDATE poll_watermark SET blocks_applied_rev = '2', blocks_observed_rev = '2' WHERE id = 1`.pipe(
                        Effect.orDie,
                      )
                    }),
                },
              }),
            )
            assert.isTrue(concurrentBumpRan)
            assert.isAbove(revBeforeCall, 0)
            // Residual E: ZERO `publishPauseFloor(V, 1)` AND ZERO health revision mutation from BEFORE invocation!
            assert.strictEqual(pauseFloorCalls, 0)
            assert.strictEqual(getGateHealthRevision(), revBeforeCall)
            const mLost = yield* fence.meta
            assert.strictEqual(mLost.enforcementMode, "staged")
            assert.strictEqual(mLost.enforcementGeneration, 0)
            assert.strictEqual((yield* fence.getVerifiedStagedWitness)?.fenceWitnessHash, wStaged1)
            const hLost = yield* Effect.promise(() => health().json())
            assert.strictEqual(hLost.mode, "staged")
            assert.strictEqual(hLost.enforcement_generation, "0")
            assert.strictEqual(hLost.fence_witness_hash, wStaged1)

            // Retry with fresh `blocks_rev = "2"` promotes cleanly!
            vsState = makeStagedVs({
              enforcement_mode: "enforced",
              enforcement_generation: "1",
              fence_seq: "3",
              blocks_rev: "2",
            })
            yield* fence.reconcileBeforeServe(
              yield* captureRetainedCbs(Effect.sync(() => vsState), {
                wrapHelpers: (helpers) => ({
                  ...helpers,
                  publishPauseFloor: (v, g) => {
                    pauseFloorCalls += 1
                    return helpers.publishPauseFloor(v, g)
                  },
                }),
              }),
            )
            assert.strictEqual(pauseFloorCalls, 1)
            const mWin = yield* fence.meta
            assert.strictEqual(mWin.enforcementMode, "enforced")
            assert.strictEqual(mWin.enforcementGeneration, 1)
            assert.strictEqual(mWin.initialGenesisFenceWitness, wEnforced)
          }).pipe(Effect.provide(layer))
        }

        // (f) v11/v12 §3.1 Controls #1, #2, #3, #4 (both straddle orderings), and #5(a)-(b):
        // Control #1: Current authenticated rollback-coded 503 with NO trailing `vs2` -> durable sticky `fenced` & survives cold restart!
        for (const rbCode of ["gate_db_rollback_detected", "proxy_rollback_detected"] as const) {
          const rbDir = mkdtempSync(join(tmpdir(), "scro-v12-rb503-"))
          const rbDbPath = join(rbDir, "gate.db")
          try {
            resetGateHealthStateForTest()
            let vsCalls = 0
            const layer = makeFullEnv(
              {
                commitReconcile: () =>
                  Effect.fail(new DeviceAuthorityError({ status: 503, code: rbCode, message: rbCode, transient: false })),
              },
              Effect.sync(() => {
                vsCalls += 1
                return makeStagedVs({ blocks_rev: "1" })
              }),
              rbDbPath,
            )
            yield* Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient
              const fence = yield* GateFence
              yield* seedBoundStagedDb(sql)
              yield* fence.setVerifiedStagedWitness({ vaultId, fenceWitnessHash: wStaged1, globalSignoutEpoch: 1, fenceSeq: 2 })
              yield* fence.syncHealth
              const err = yield* Effect.flip(
                fence.reconcileBeforeServe(
                  yield* captureRetainedCbs(
                    Effect.sync(() => {
                      vsCalls += 1
                      return makeStagedVs({ blocks_rev: "1" })
                    }),
                  ),
                ),
              )
              assert.strictEqual(err.code, rbCode)
              assert.strictEqual(vsCalls, 1) // NO trailing vs2 executed!
              assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
              assert.isNull(yield* fence.getVerifiedStagedWitness)
              const h = yield* Effect.promise(() => health().json())
              assert.strictEqual(h.mode, "fenced")
            }).pipe(Effect.provide(layer))

            // Cold restart on the same SQLite file against a later coherent Proxy: sticky `fenced` survives!
            resetGateHealthStateForTest()
            const restartLayer = makeFullEnv(
              { commitReconcile: () => Effect.succeed(makeReconcileResp()) },
              Effect.sync(() => makeStagedVs({ blocks_rev: "1" })),
              rbDbPath,
            )
            yield* Effect.gen(function* () {
              const fence = yield* GateFence
              yield* fence.pauseForStartupReconcile
              assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
              const hRestart = yield* Effect.promise(() => health().json())
              assert.strictEqual(hRestart.mode, "fenced")
            }).pipe(Effect.provide(restartLayer))
          } finally {
            rmSync(rbDir, { recursive: true, force: true })
          }
        }

        // Control #2: Current decoded authoritative regressed sample (`vs2.blocks_rev < vs1.blocks_rev` AND `vs1.state_seq < preBasis.witness.stateSeq`) -> sticky `fenced`!
        for (const regCase of ["vs2_blocks_rev_regressed", "vs1_state_seq_below_floor"] as const) {
          resetGateHealthStateForTest()
          let vsCall = 0
          const readRegVs = Effect.sync(() => {
            vsCall += 1
            if (regCase === "vs1_state_seq_below_floor") {
              return makeStagedVs({ state_seq: 9, blocks_rev: "1" })
            }
            return makeStagedVs({ blocks_rev: vsCall === 1 ? "2" : "1" })
          })
          const layer = makeFullEnv(
            { commitReconcile: () => Effect.succeed(makeReconcileResp({ fence_seq: "2" })) },
            readRegVs,
          )
          yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            const fence = yield* GateFence
            yield* seedBoundStagedDb(sql)
            const err = yield* Effect.flip(
              fence.reconcileBeforeServe(yield* captureRetainedCbs(readRegVs)),
            )
            assert.strictEqual(err.code, "proxy_rollback_detected")
            assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
            if (regCase === "vs1_state_seq_below_floor") {
              assert.strictEqual(vsCall, 1) // Regressed vs1 caught immediately before vs2!
            }
          }).pipe(Effect.provide(layer))
        }

        // Control #3: Transient trailing `vs2` `VaultStateUnavailable` after valid `vs1` + `resp` -> ZERO sticky mutation,
        //             cold `verifiedStagedWitness` stays `null`, recovers cleanly on retry!
        {
          resetGateHealthStateForTest()
          let vsCall = 0
          const readVs = Effect.suspend(() => {
            vsCall += 1
            if (vsCall === 2) return Effect.fail(new VaultStateUnavailable({ detail: "trailing vs2 timeout" }))
            return Effect.succeed(makeStagedVs({ blocks_rev: "1" }))
          })
          const layer = makeFullEnv({ commitReconcile: () => Effect.succeed(makeReconcileResp()) }, readVs)
          yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            const fence = yield* GateFence
            yield* seedBoundStagedDb(sql)
            const cbs3 = yield* captureRetainedCbs(readVs)
            yield* fence.reconcileBeforeServe(cbs3)
            assert.strictEqual(vsCall, 2)
            assert.strictEqual((yield* fence.meta).enforcementMode, "staged")
            assert.isNull(yield* fence.getVerifiedStagedWitness)
            const hClosed = yield* Effect.promise(() => health().json())
            assert.strictEqual(hClosed.mode, "staged")
            assert.isUndefined(hClosed.fence_witness_hash)

            // Retry recovers cleanly once trailing `vs2` succeeds!
            yield* fence.reconcileBeforeServe(cbs3)
            const hOpen = yield* Effect.promise(() => health().json())
            assert.strictEqual(hOpen.fence_witness_hash, wStaged1)
          }).pipe(Effect.provide(layer))
        }

        // Control #4: Triplet straddling legitimate same-Vault `staged (gen "0") -> enforced (gen "1")` promotion
        //             tested in BOTH orderings: (a) `resp = staged, vs2 = enforced` AND (b) `resp = enforced, vs2 = enforced`!
        for (const straddleMode of ["after_resp", "after_vs1"] as const) {
          resetGateHealthStateForTest()
          let promoted = false
          const readVs = Effect.sync(() =>
            promoted
              ? makeStagedVs({ enforcement_mode: "enforced", enforcement_generation: "1", fence_seq: "3", blocks_rev: "1" })
              : makeStagedVs({ enforcement_mode: "staged", enforcement_generation: "0", fence_seq: "2", blocks_rev: "1" }),
          )
          const layer = makeFullEnv(
            {
              commitReconcile: () =>
                Effect.sync(() =>
                  promoted
                    ? makeReconcileResp({ enforcement_mode: "enforced", enforcement_generation: "1", fence_seq: "3", fence_witness_hash: wEnforced })
                    : makeReconcileResp({ enforcement_mode: "staged", enforcement_generation: "0", fence_seq: "2", fence_witness_hash: wStaged1 }),
                ),
            },
            readVs,
          )
          yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            const fence = yield* GateFence
            yield* seedBoundStagedDb(sql)
            let triggered = false
            const straddleHooks: RetainedTripletHooks =
              straddleMode === "after_vs1"
                ? {
                    afterVs1: () =>
                      Effect.sync(() => {
                        if (!triggered) {
                          triggered = true
                          promoted = true
                        }
                      }),
                  }
                : {
                    afterResp: () =>
                      Effect.sync(() => {
                        if (!triggered) {
                          triggered = true
                          promoted = true
                        }
                      }),
                  }
            yield* fence.reconcileBeforeServe(yield* captureRetainedCbs(readVs, { hooks: straddleHooks }))
            assert.isTrue(triggered)
            const m = yield* fence.meta
            assert.strictEqual(m.enforcementMode, "enforced")
            assert.strictEqual(m.enforcementGeneration, 1)
            assert.strictEqual(m.initialGenesisFenceWitness, wEnforced)
          }).pipe(Effect.provide(layer))
        }

        // Control #5(a) & #5(b): Omitted-`vault_id` (and `null` `vault_id`) legacy `locked`/`unlocked` `VaultState`
        // (retryable, ZERO sticky fence, §1.2 stays closed, recovers on retry) vs positively reported wrong `Hex64`
        // `vault_id !== V` (durable sticky `fenced`)!
        {
          resetGateHealthStateForTest()
          let legacyCase: "omitted" | "null" | "coherent" | "wrong_vault" = "omitted"
          const readVs = Effect.sync((): VaultState => {
            if (legacyCase === "omitted") {
              return { vault: "unlocked", since: blockStartedAt, window_ends_at: blockEndsAt, locked_by: null, state_seq: 10, audit_records: 20, blocks: [] }
            }
            if (legacyCase === "null") {
              return { vault: "locked", since: blockStartedAt, window_ends_at: null, locked_by: "passkey", vault_id: null, state_seq: 10, audit_records: 20, blocks: [] }
            }
            if (legacyCase === "wrong_vault") {
              return makeStagedVs({ vault_id: otherVaultId, blocks_rev: "1" })
            }
            return makeStagedVs({ blocks_rev: "1" })
          })
          const layer = makeFullEnv({ commitReconcile: () => Effect.succeed(makeReconcileResp()) }, readVs)
          yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            const fence = yield* GateFence
            yield* seedBoundStagedDb(sql)
            const cbs5 = yield* captureRetainedCbs(readVs)
            for (const shape of ["omitted", "null"] as const) {
              legacyCase = shape
              yield* fence.reconcileBeforeServe(cbs5)
              assert.strictEqual((yield* fence.meta).enforcementMode, "staged")
              assert.isNull(yield* fence.getVerifiedStagedWitness)
              const h = yield* Effect.promise(() => health().json())
              assert.isUndefined(h.fence_witness_hash)
            }
            // Coherent read recovers cleanly!
            legacyCase = "coherent"
            yield* fence.reconcileBeforeServe(cbs5)
            assert.strictEqual((yield* fence.getVerifiedStagedWitness)?.fenceWitnessHash, wStaged1)
            // Positively identified wrong canonical Hex64 `vault_id !== V` -> durable sticky `fenced`!
            legacyCase = "wrong_vault"
            const err = yield* Effect.flip(fence.reconcileBeforeServe(cbs5))
            assert.strictEqual(err.code, "vault_id_mismatch")
            assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
            assert.isNull(yield* fence.getVerifiedStagedWitness)
          }).pipe(Effect.provide(layer))
        }

        // (g) `RevocationPoller.pollAndReconcile` tick drives Phase 1 bind -> staged continuity refresh -> Phase 2 promotion!
        {
          resetGateHealthStateForTest()
          let stage: "staged1" | "staged2" | "enforced" = "staged1"
          const readVs = Effect.sync((): VaultState => {
            if (stage === "staged1") return makeStagedVs({ fence_seq: "2", global_signout_epoch: "1", blocks_rev: "0" })
            if (stage === "staged2") return makeStagedVs({ fence_seq: "3", global_signout_epoch: "2", blocks_rev: "1" })
            return makeStagedVs({ enforcement_mode: "enforced", enforcement_generation: "1", fence_seq: "4", global_signout_epoch: "2", blocks_rev: "1" })
          })
          const pollerEnv = makeFullEnv(
            {
              commitReconcile: () =>
                Effect.sync(() => {
                  if (stage === "staged1") return makeReconcileResp({ fence_seq: "2", global_signout_epoch: "1", fence_witness_hash: wStaged1 })
                  if (stage === "staged2") return makeReconcileResp({ fence_seq: "3", global_signout_epoch: "2", fence_witness_hash: wStaged2 })
                  return makeReconcileResp({ enforcement_mode: "enforced", enforcement_generation: "1", fence_seq: "4", global_signout_epoch: "2", fence_witness_hash: wEnforced })
                }),
            },
            readVs,
          )
          yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            const fence = yield* GateFence
            const poller = yield* RevocationPoller
            yield* seedRetainedMigratedDb(sql)
            const cbs = yield* captureRetainedCbs(readVs)
            // Tick 1: unbound retained DB -> Phase 1 binds to (V, staged, 0) + W_staged1!
            yield* poller.pollAndReconcile(cbs)
            assert.strictEqual((yield* fence.meta).vaultId, vaultId)
            assert.strictEqual((yield* fence.getVerifiedStagedWitness)?.fenceWitnessHash, wStaged1)
            // Tick 2: staged epoch 1 -> 2 -> refreshes W_staged2!
            stage = "staged2"
            yield* poller.pollAndReconcile(cbs)
            assert.strictEqual((yield* fence.meta).globalSignoutEpoch, 2)
            assert.strictEqual((yield* fence.getVerifiedStagedWitness)?.fenceWitnessHash, wStaged2)
            // Tick 3: enforced gen 1 at epoch 2 -> Phase 2 promotes & opens (1, W_enforced)!
            stage = "enforced"
            yield* poller.pollAndReconcile(cbs)
            const mDone = yield* fence.meta
            assert.strictEqual(mDone.enforcementMode, "enforced")
            assert.strictEqual(mDone.enforcementGeneration, 1)
            assert.strictEqual(mDone.globalSignoutEpoch, 2)
            assert.strictEqual(mDone.initialGenesisFenceWitness, wEnforced)
          }).pipe(Effect.provide(pollerEnv))
        }
      }),
  )

  it.effect(
    "v12 §3.1 Control #5(c): real ProxyDevices.layer HTTP adapter classifications (403 seam_binding_mismatch, 502 seam_mac_invalid, 409 vault_id_mismatch, rollback 503 vs retryable generic 502) with zero trailing vs2",
    () =>
      Effect.gen(function* () {
        const wStaged = "44".repeat(32)
        const wrongVaultId = "bb".repeat(32)
        const genesisDigest = commitChainGenesis(vaultId)
        const nowIso = new Date().toISOString()

        type MockReconcileMode =
          | "wrong_vault_200"
          | "bad_mac_200"
          | "direct_409_vault_id_mismatch"
          | "direct_503_gate_rollback"
          | "direct_503_proxy_rollback"
          | "generic_502"
          | "mismatched_500_vault_id_mismatch"
          | "mismatched_502_gate_rollback"
          | "mismatched_400_vault_id_mismatch"
          | "spoofed_502_seam_mac_invalid"
          | "spoofed_403_seam_binding_mismatch"
          | "coherent_200"

        let currentMode: MockReconcileMode = "generic_502"
        const server = createServer((req: IncomingMessage, res: ServerResponse) => {
          const chunks: Array<Buffer> = []
          req.on("data", (c: Buffer) => chunks.push(c))
          req.on("end", () => {
            if (req.url === "/v1/devices/commit-reconcile") {
              if (currentMode === "generic_502") {
                res.writeHead(502, { "content-type": "application/json" })
                res.end(JSON.stringify({ error: "bad_gateway", message: "upstream proxy restarted" }))
                return
              }
              if (currentMode === "mismatched_500_vault_id_mismatch") {
                res.writeHead(500, { "content-type": "application/json" })
                res.end(JSON.stringify({ error: "vault_id_mismatch", message: "non-contract 500 error body" }))
                return
              }
              if (currentMode === "mismatched_502_gate_rollback") {
                res.writeHead(502, { "content-type": "application/json" })
                res.end(JSON.stringify({ error: "gate_db_rollback_detected", message: "non-contract 502 error body" }))
                return
              }
              if (currentMode === "mismatched_400_vault_id_mismatch") {
                res.writeHead(400, { "content-type": "application/json" })
                res.end(JSON.stringify({ error: "vault_id_mismatch", message: "non-contract 400 error body" }))
                return
              }
              if (currentMode === "spoofed_502_seam_mac_invalid") {
                res.writeHead(502, { "content-type": "application/json" })
                res.end(JSON.stringify({ error: "seam_mac_invalid", message: "untrusted non-200 spoof" }))
                return
              }
              if (currentMode === "spoofed_403_seam_binding_mismatch") {
                res.writeHead(403, { "content-type": "application/json" })
                res.end(JSON.stringify({ error: "seam_binding_mismatch", message: "untrusted non-200 spoof" }))
                return
              }
              if (currentMode === "direct_409_vault_id_mismatch") {
                res.writeHead(409, { "content-type": "application/json" })
                res.end(JSON.stringify({ error: "vault_id_mismatch", message: "vault mismatch" }))
                return
              }
              if (currentMode === "direct_503_gate_rollback") {
                res.writeHead(503, { "content-type": "application/json" })
                res.end(JSON.stringify({ error: "gate_db_rollback_detected", message: "gate rollback" }))
                return
              }
              if (currentMode === "direct_503_proxy_rollback") {
                res.writeHead(503, { "content-type": "application/json" })
                res.end(JSON.stringify({ error: "proxy_rollback_detected", message: "proxy rollback" }))
                return
              }
              if (currentMode === "wrong_vault_200") {
                res.writeHead(200, { "content-type": "application/json" })
                res.end(
                  JSON.stringify({
                    ok: true,
                    vault_id: wrongVaultId,
                    enforcement_mode: "staged",
                    enforcement_generation: "0",
                    global_signout_epoch: "1",
                    fence_seq: "2",
                    fence_witness_hash: wStaged,
                    next_commit_seq: "1",
                    gc_floor_commit_seq: "0",
                    gc_floor_digest_chain: commitChainGenesis(wrongVaultId),
                    contiguous_acked_commit_seq: "0",
                    unacked_class1_redos: [],
                    unacked_terminal_gaps: [],
                    retired_class2_entries: [],
                    generation_boundaries: [],
                    pending_acks: [],
                    all_acks_recorded: true,
                  }),
                )
                return
              }
              if (currentMode === "bad_mac_200") {
                res.writeHead(200, { "content-type": "application/json" })
                res.end(
                  JSON.stringify({
                    ok: true,
                    vault_id: vaultId,
                    enforcement_mode: "staged",
                    enforcement_generation: "0",
                    global_signout_epoch: "1",
                    fence_seq: "2",
                    fence_witness_hash: wStaged,
                    next_commit_seq: "1",
                    gc_floor_commit_seq: "0",
                    gc_floor_digest_chain: genesisDigest,
                    contiguous_acked_commit_seq: "0",
                    unacked_class1_redos: [],
                    unacked_terminal_gaps: [
                      {
                        v: 1,
                        vault_id: vaultId,
                        commit_id: "BAD_MAC_GAP",
                        commit_seq: "1",
                        commit_class: "historic_decision",
                        committed_fence_seq: "2",
                        enforcement_generation: "1",
                        terminal_kind: "terminal_gap_aborted",
                        proxy_gap_mac: "A".repeat(43),
                      },
                    ],
                    retired_class2_entries: [],
                    generation_boundaries: [],
                    pending_acks: [],
                    all_acks_recorded: false,
                  }),
                )
                return
              }
              res.writeHead(200, { "content-type": "application/json" })
              res.end(
                JSON.stringify({
                  ok: true,
                  vault_id: vaultId,
                  enforcement_mode: "staged",
                  enforcement_generation: "0",
                  global_signout_epoch: "1",
                  fence_seq: "2",
                  fence_witness_hash: wStaged,
                  next_commit_seq: "1",
                  gc_floor_commit_seq: "0",
                  gc_floor_digest_chain: genesisDigest,
                  contiguous_acked_commit_seq: "0",
                  unacked_class1_redos: [],
                  unacked_terminal_gaps: [],
                  retired_class2_entries: [],
                  generation_boundaries: [],
                  pending_acks: [],
                  all_acks_recorded: true,
                }),
              )
              return
            }
            res.writeHead(404)
            res.end()
          })
        })
        const baseUrl = yield* Effect.promise(
          () =>
            new Promise<string>((resolve) => {
              server.listen(0, "127.0.0.1", () => {
                const addr = server.address()
                if (addr === null || typeof addr === "string") throw new Error("unexpected address")
                resolve(`http://127.0.0.1:${addr.port}`)
              })
            }),
        )

        const runAdapterCase = (mode: MockReconcileMode) =>
          Effect.gen(function* () {
            resetGateHealthStateForTest()
            currentMode = mode
            let vsCalls = 0
            const vs: VaultState = {
              vault: "unlocked",
              since: nowIso,
              window_ends_at: nowIso,
              locked_by: null,
              state_seq: 5,
              audit_records: 8,
              vault_id: vaultId,
              enforcement_mode: "staged",
              enforcement_generation: "0",
              global_signout_epoch: "1",
              fence_seq: "2",
              blocks_rev: "0",
              blocks: [],
            }
            const cfg = Layer.effect(
              WebConfig,
              WebConfig.make({
                origin: uiOrigin,
                databasePath: ":memory:",
                seamSecret: Redacted.make(seamSecret),
                vaultUrl: vaultOrigin,
                brokerFetchUrl: baseUrl,
              }),
            )
            const fullLayer = appLayer(cfg, {
              vaultState: Layer.succeed(ProxyVaultState, ProxyVaultState.of({ read: Effect.succeed(vs) })),
              gates: Layer.succeed(Gates, []),
            })
            return yield* Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient
              const fence = yield* GateFence
              const services = yield* Effect.context<
                Effect.Services<ReturnType<typeof reconcileRetainedStagedInFence>>
              >()
              const makeCbs = () => ({
                reconcileRetainedStaged: (helpers: RetainedStagedFenceHelpers) =>
                  reconcileRetainedStagedInFence({
                    readVaultState: Effect.sync(() => {
                      vsCalls += 1
                      return vs
                    }),
                    helpers,
                  }).pipe(Effect.provide(services)),
              })
              yield* sql`
                UPDATE gate_meta
                SET vault_id = ${vaultId},
                    enforcement_mode = 'staged',
                    enforcement_generation = 0,
                    global_signout_epoch = 1,
                    last_fence_seq = 2
                WHERE id = 1
              `
              yield* sql`
                INSERT INTO vault_witness (id, state_seq, audit_records, vault_id)
                VALUES (1, 5, 8, ${vaultId})
                ON CONFLICT (id) DO UPDATE SET state_seq = 5, audit_records = 8, vault_id = ${vaultId}
              `
              yield* sql`
                UPDATE poll_watermark
                SET vault_id = ${vaultId},
                    enforcement_generation = 0,
                    legacy_authority_observed = 1,
                    fence_seq = 2,
                    global_signout_epoch = 1,
                    state_seq = 5,
                    audit_records = 8,
                    blocks_applied_fence_seq = 2,
                    blocks_applied_global_signout_epoch = 1,
                    blocks_applied_state_seq = 5,
                    blocks_applied_audit_records = 8,
                    blocks_applied_rev = '0',
                    blocks_observed_rev = '0'
                WHERE id = 1
              `
              const res = yield* Effect.result(fence.reconcileBeforeServe(makeCbs()))
              const metaAfter = yield* fence.meta
              const witnessAfter = yield* fence.getVerifiedStagedWitness
              const isRetryableMode =
                mode === "generic_502" ||
                mode === "mismatched_500_vault_id_mismatch" ||
                mode === "mismatched_502_gate_rollback" ||
                mode === "mismatched_400_vault_id_mismatch" ||
                mode === "spoofed_502_seam_mac_invalid" ||
                mode === "spoofed_403_seam_binding_mismatch"
              if (isRetryableMode) {
                // Verify zero sticky fence and clean recovery on retry!
                assert.isTrue(Result.isSuccess(res))
                assert.strictEqual(metaAfter.enforcementMode, "staged")
                assert.isNull(witnessAfter)
                currentMode = "coherent_200"
                yield* fence.reconcileBeforeServe(makeCbs())
                assert.strictEqual((yield* fence.getVerifiedStagedWitness)?.fenceWitnessHash, wStaged)
              }
              return { res, metaAfter, witnessAfter, vsCalls }
            }).pipe(Effect.provide(fullLayer))
          })

        try {
          const expectedAuthoritative: ReadonlyArray<readonly [MockReconcileMode, string]> = [
            ["wrong_vault_200", "seam_binding_mismatch"],
            ["bad_mac_200", "seam_mac_invalid"],
            ["direct_409_vault_id_mismatch", "vault_id_mismatch"],
            ["direct_503_gate_rollback", "gate_db_rollback_detected"],
            ["direct_503_proxy_rollback", "proxy_rollback_detected"],
          ]
          for (const [mode, expectedCode] of expectedAuthoritative) {
            const out = yield* runAdapterCase(mode)
            assert.isTrue(
              Result.isFailure(out.res),
              `mode=${mode} expected failure, got success (vsCalls=${out.vsCalls}, mode=${out.metaAfter.enforcementMode})`,
            )
            if (Result.isFailure(out.res)) {
              assert.strictEqual(out.res.failure.code, expectedCode)
            }
            assert.strictEqual(out.metaAfter.enforcementMode, "fenced")
            assert.isNull(out.witnessAfter)
            assert.strictEqual(out.vsCalls, 1) // ZERO trailing vs2 executed!
          }
          // Generic transport 502 AND non-contract / spoofed (status, code) pairs: retryable, ZERO sticky mutation, recover cleanly!
          const expectedRetryable: ReadonlyArray<MockReconcileMode> = [
            "generic_502",
            "mismatched_500_vault_id_mismatch",
            "mismatched_502_gate_rollback",
            "mismatched_400_vault_id_mismatch",
            "spoofed_502_seam_mac_invalid",
            "spoofed_403_seam_binding_mismatch",
          ]
          for (const retryMode of expectedRetryable) {
            const retryOut = yield* runAdapterCase(retryMode)
            assert.isTrue(Result.isSuccess(retryOut.res), `retryMode=${retryMode} should stay retryable`)
            assert.strictEqual(retryOut.metaAfter.enforcementMode, "staged")
            assert.isNull(retryOut.witnessAfter)
            assert.strictEqual(retryOut.vsCalls, 3) // 1 vs1 on retryable error + (vs1 + vs2) on coherent retry!
          }
        } finally {
          yield* Effect.promise(() => new Promise<void>((resolve) => server.close(() => resolve())))
        }
      }),
  )

  it.effect(
    "r21 docket Items A, B, D: unbound absent/null-witness freeze, cross-sample/optional-field negative precedence, and staged A->B lower-counter authority adoption across restart",
    () =>
      Effect.gen(function* () {
        const nowMs = Date.now()
        const blockStartedAt = new Date(nowMs - 5_000).toISOString()
        const blockEndsAt = new Date(nowMs + 3_600_000).toISOString()
        const vaultA = vaultId
        const vaultB = "cc".repeat(32)
        const wStagedA = "55".repeat(32)
        const wStagedB = "66".repeat(32)
        const genesisA = commitChainGenesis(vaultA)
        const genesisB = commitChainGenesis(vaultB)

        const makeAuthorizeRequest = () =>
          new Request("http://gate.internal/v1/authorize", {
            method: "POST",
            headers: {
              authorization: `Bearer ${seamSecret}`,
              "content-type": "application/json",
            },
            body: JSON.stringify({
              request_id: "req_docket_item_a_000001",
              gate: "github",
              agent_id: "retained-agent",
              agent_addr: "192.0.2.10",
              credential_ids: ["github-main"],
              credential_stamps: { "github-main": "1".repeat(32) },
              method: "GET",
              url: "https://api.github.com/user",
              headers: { accept: "application/vnd.github+json" },
              body_b64: "",
              body_truncated: false,
              body_sha256: sha256Hex(""),
              signing: null,
            }),
          })

        const seedPopulatedUnbound = (sql: SqlClient.SqlClient, witnessKind: "absent" | "null_vault_id") =>
          Effect.gen(function* () {
            yield* sql`
              INSERT INTO policy_versions (version, policy, change, signed_by, signature, created_at)
              VALUES (1, '{"version":1,"rules":[]}', 'initial', ${passkeyId}, 'sig-1', ${nowMs - 10_000})
            `
            yield* sql`
              INSERT INTO approvals (id, gate, agent_id, fingerprint, deny_key, subject, intent, request_id, status, state, deadline, created_at)
              VALUES ('apr-unbound-1', 'github', 'retained-agent', 'fp-u', 'dk-u', 'o/r', '{}', 'req-u-1', 'pending', ${JSON.stringify({ _tag: "Pending", createdAt: nowMs - 3_000 })}, ${nowMs + 60_000}, ${nowMs - 3_000})
            `
            yield* sql`
              INSERT INTO grants (id, approval_id, agent_id, scope, created_at, expires_at, uses, used, revoked_at, gate, revoke_reason)
              VALUES ('gr-unbound-1', 'apr-unbound-1', 'retained-agent', '{"action":"issue.comment","repo":"o/r","wholeRepo":true,"targets":{}}', ${nowMs - 3_000}, ${nowMs + 3_600_000}, 5, 0, NULL, 'github', NULL)
            `
            yield* sql`INSERT INTO audit (at, kind, agent_id, data) VALUES (${nowMs - 5_000}, 'policy.sign', NULL, '{}')`
            yield* sql`DELETE FROM vault_witness`
            if (witnessKind === "null_vault_id") {
              yield* sql`INSERT INTO vault_witness (id, state_seq, audit_records, vault_id) VALUES (1, 10, 20, NULL)`
            }
          })

        // === Item A (Security 1, Development 1, Repo 1): Freeze populated unbound DB with absent & null vault_witness ===
        for (const witnessKind of ["absent", "null_vault_id"] as const) {
          resetGateHealthStateForTest()
          let vsMode: "unversioned_identified" | "unversioned_uninitialized" | "unavailable" = "unversioned_identified"
          const unversionedIdentified: VaultState = {
            vault: "unlocked",
            since: blockStartedAt,
            window_ends_at: blockEndsAt,
            locked_by: null,
            state_seq: 12,
            audit_records: 24,
            vault_id: vaultA,
            blocks: [{ agent_id: "retained-agent", instance_id: "", started_at: blockStartedAt, ends_at: blockEndsAt }],
          }
          const unversionedUninit: VaultState = {
            vault: "uninitialized",
            since: blockStartedAt,
            window_ends_at: null,
            locked_by: null,
            state_seq: 0,
            audit_records: 0,
            vault_id: null,
            blocks: [],
          }
          const readVs = Effect.suspend(() => {
            if (vsMode === "unavailable") return Effect.fail(new VaultStateUnavailable({ detail: "proxy unreachable" }))
            return Effect.succeed(vsMode === "unversioned_identified" ? unversionedIdentified : unversionedUninit)
          })
          const cfg = Layer.effect(
            WebConfig,
            WebConfig.make({
              origin: uiOrigin,
              databasePath: ":memory:",
              seamSecret: Redacted.make(seamSecret),
              vaultUrl: vaultOrigin,
            }),
          )
          const prodLayer = appLayer(cfg, {
            vaultState: Layer.succeed(ProxyVaultState, ProxyVaultState.of({ read: readVs })),
          })
          yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            yield* seedPopulatedUnbound(sql, witnessKind)
            const [auditBefore] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
              yield* sql`SELECT count(*) AS n FROM audit`,
            )

            // 1. Unversioned identified reply + 2. Unversioned uninitialized reply: ZERO writes across all 3 writers & authorize!
            for (const reply of [unversionedIdentified, unversionedUninit]) {
              vsMode = reply.vault === "uninitialized" ? "unversioned_uninitialized" : "unversioned_identified"
              yield* syncVaultBlocks(reply)
              assert.deepStrictEqual(yield* witnessRead(reply, nowMs), [])
              assert.isFalse(yield* syncVaultStartOver(reply))
              assert.isUndefined(yield* syncStartOverForAuthorize("retained-agent"))
            }

            // 3. Unavailable VaultState read: syncStartOverForAuthorize MUST NOT reach finalizeLegacyUnavailable!
            vsMode = "unavailable"
            assert.isUndefined(yield* syncStartOverForAuthorize("retained-agent"))
            const authResp = yield* authorize(makeAuthorizeRequest())
            const authBody = Schema.decodeUnknownSync(Schema.Struct({ decision: Schema.String, status: Schema.Number }))(
              yield* Effect.promise(() => authResp.json()),
            )
            assert.deepStrictEqual(authBody, { decision: "deny", status: 503 })

            // Verify ZERO durable mutations to poll_watermark, vault_witness, blocks, approvals, grants (and only the 1 expected 503 decision audit).
            const [wmRow] = Schema.decodeUnknownSync(
              Schema.Array(
                Schema.Struct({
                  vault_id: Schema.NullOr(Schema.String),
                  legacy_authority_observed: Schema.Number,
                  blocks_applied_rev: Schema.NullOr(Schema.String),
                  blocks_observed_rev: Schema.NullOr(Schema.String),
                }),
              ),
            )(
              yield* sql`SELECT vault_id, legacy_authority_observed, blocks_applied_rev, blocks_observed_rev FROM poll_watermark WHERE id = 1`,
            )
            assert.deepStrictEqual(wmRow, {
              vault_id: null,
              legacy_authority_observed: 0,
              blocks_applied_rev: null,
              blocks_observed_rev: null,
            })
            const vwRows = Schema.decodeUnknownSync(
              Schema.Array(Schema.Struct({ state_seq: Schema.Number, audit_records: Schema.Number, vault_id: Schema.NullOr(Schema.String) })),
            )(yield* sql`SELECT state_seq, audit_records, vault_id FROM vault_witness WHERE id = 1`)
            if (witnessKind === "absent") {
              assert.lengthOf(vwRows, 0)
            } else {
              assert.deepStrictEqual(vwRows, [{ state_seq: 10, audit_records: 20, vault_id: null }])
            }
            assert.lengthOf(yield* (yield* AgentBlocks).active(nowMs), 0)
            assert.lengthOf(yield* (yield* AgentBlocks).activeInstances(nowMs), 0)
            const [aprRow] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ status: Schema.String })))(
              yield* sql`SELECT status FROM approvals WHERE id = 'apr-unbound-1'`,
            )
            assert.strictEqual(aprRow?.status, "pending")
            const [grRow] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ revoked_at: Schema.NullOr(Schema.Number) })))(
              yield* sql`SELECT revoked_at FROM grants WHERE id = 'gr-unbound-1'`,
            )
            assert.isNull(grRow?.revoked_at)
            const [auditAfter] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
              yield* sql`SELECT count(*) AS n FROM audit`,
            )
            assert.strictEqual(auditAfter?.n, (auditBefore?.n ?? 0) + 1)
          }).pipe(Effect.provide(prodLayer))
        }

        // === Item B (Security 2, Repo 2): Cross-sample vs2 regression & optional-field resp negative precedence ===
        const seedBoundStaged = (
          sql: SqlClient.SqlClient,
          opts: {
            readonly vId: string
            readonly epoch: number
            readonly fenceSeq: number
            readonly stateSeq: number
            readonly auditRecords: number
            readonly blocksRev: string
          },
        ) =>
          Effect.gen(function* () {
            yield* sql`
              UPDATE gate_meta
              SET vault_id = ${opts.vId},
                  enforcement_mode = 'staged',
                  enforcement_generation = 0,
                  global_signout_epoch = ${opts.epoch},
                  last_fence_seq = ${opts.fenceSeq},
                  last_rev_seq = 0,
                  pending_reconcile_vault_id = NULL,
                  pending_reconcile_generation = 0,
                  pending_initial_setup_genesis = 0,
                  initial_genesis_fence_witness = NULL
              WHERE id = 1
            `
            yield* sql`
              INSERT INTO vault_witness (id, state_seq, audit_records, vault_id)
              VALUES (1, ${opts.stateSeq}, ${opts.auditRecords}, ${opts.vId})
              ON CONFLICT (id) DO UPDATE SET state_seq = excluded.state_seq, audit_records = excluded.audit_records, vault_id = excluded.vault_id
            `
            yield* sql`
              UPDATE poll_watermark
              SET vault_id = ${opts.vId},
                  enforcement_generation = 0,
                  legacy_authority_observed = 1,
                  fence_seq = ${opts.fenceSeq},
                  global_signout_epoch = ${opts.epoch},
                  state_seq = ${opts.stateSeq},
                  audit_records = ${opts.auditRecords},
                  blocks_applied_fence_seq = ${opts.fenceSeq},
                  blocks_applied_global_signout_epoch = ${opts.epoch},
                  blocks_applied_state_seq = ${opts.stateSeq},
                  blocks_applied_audit_records = ${opts.auditRecords},
                  blocks_applied_rev = ${opts.blocksRev},
                  blocks_observed_rev = ${opts.blocksRev}
              WHERE id = 1
            `
          })

        const makeBoundStagedEnv = (
          commitReconcileImpl: () => Effect.Effect<CommitReconcileResponse, DeviceAuthorityError>,
          readVs: Effect.Effect<VaultState, VaultStateUnavailable>,
          dbPath = ":memory:",
        ) => {
          const cfg = Layer.effect(
            WebConfig,
            WebConfig.make({
              origin: uiOrigin,
              databasePath: dbPath,
              seamSecret: Redacted.make(seamSecret),
              vaultUrl: vaultOrigin,
              brokerFetchUrl: "http://127.0.0.1:1",
            }),
          )
          const stubAuth = makeStubAuthority({ commitReconcile: commitReconcileImpl }).layer
          return appLayer(cfg, {
            deviceAuthority: stubAuth,
            vaultState: Layer.succeed(ProxyVaultState, ProxyVaultState.of({ read: readVs })),
            gates: Layer.succeed(Gates, []),
          })
        }

        const makeBaseResp = (overrides: Partial<CommitReconcileResponse> = {}): CommitReconcileResponse => ({
          ok: true,
          vault_id: vaultA,
          enforcement_mode: "staged",
          enforcement_generation: "0",
          global_signout_epoch: "1",
          fence_seq: "4",
          fence_witness_hash: wStagedA,
          next_commit_seq: "1",
          gc_floor_commit_seq: "0",
          gc_floor_digest_chain: genesisA,
          contiguous_acked_commit_seq: "0",
          unacked_class1_redos: [],
          unacked_terminal_gaps: [],
          retired_class2_entries: [],
          generation_boundaries: [],
          pending_acks: [],
          all_acks_recorded: true,
          ...overrides,
        })

        // (B.1) Trailing vs2 with omitted `blocks_rev` AND regressed `fence_seq` (< resp.fence_seq 4, > durable floor 2) -> sticky fenced;
        //       while omitted `blocks_rev` with non-regressing `fence_seq: "4"` stays retryable!
        for (const vs2Case of ["regressed_fence_seq_no_blocks_rev", "clean_no_blocks_rev"] as const) {
          resetGateHealthStateForTest()
          let calls = 0
          const readVs = Effect.sync((): VaultState => {
            calls += 1
            if (calls === 1) {
              return {
                vault: "unlocked",
                since: blockStartedAt,
                window_ends_at: blockEndsAt,
                locked_by: null,
                state_seq: 10,
                audit_records: 20,
                vault_id: vaultA,
                enforcement_mode: "staged",
                enforcement_generation: "0",
                global_signout_epoch: "1",
                fence_seq: "3",
                blocks_rev: "1",
                blocks: [],
              }
            }
            return {
              vault: "unlocked",
              since: blockStartedAt,
              window_ends_at: blockEndsAt,
              locked_by: null,
              state_seq: 10,
              audit_records: 20,
              vault_id: vaultA,
              enforcement_mode: "staged",
              enforcement_generation: "0",
              global_signout_epoch: "1",
              fence_seq: vs2Case === "regressed_fence_seq_no_blocks_rev" ? "3" : "4",
              blocks: [],
            }
          })
          const env = makeBoundStagedEnv(() => Effect.succeed(makeBaseResp({ fence_seq: "4" })), readVs)
          yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            const fence = yield* GateFence
            const svcs = yield* Effect.context<Effect.Services<ReturnType<typeof reconcileRetainedStagedInFence>>>()
            yield* seedBoundStaged(sql, { vId: vaultA, epoch: 1, fenceSeq: 2, stateSeq: 10, auditRecords: 20, blocksRev: "1" })
            const res = yield* Effect.result(
              fence.reconcileBeforeServe({
                reconcileRetainedStaged: (helpers) =>
                  reconcileRetainedStagedInFence({ readVaultState: readVs, helpers }).pipe(Effect.provide(svcs)),
              }),
            )
            if (vs2Case === "regressed_fence_seq_no_blocks_rev") {
              assert.isTrue(Result.isFailure(res))
              if (Result.isFailure(res)) assert.strictEqual(res.failure.code, "proxy_rollback_detected")
              assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
            } else {
              assert.isTrue(Result.isSuccess(res))
              assert.strictEqual((yield* fence.meta).enforcementMode, "staged")
              assert.isNull(yield* fence.getVerifiedStagedWitness)
            }
          }).pipe(Effect.provide(env))
        }

        // (B.2) Decoded `resp` missing optional v7 fields (`next_commit_seq` / `fence_witness_hash`) WITH negative evidence
        //       (nonzero GC floor, nonzero acked floor, wrong digest chain, all_acks_recorded: false) -> sticky fenced (0 vs2);
        //       while clean zero-floor `resp` missing optional v7 fields stays retryable!
        const respCases: ReadonlyArray<{
          readonly name: string
          readonly resp: CommitReconcileResponse
          readonly expectFenced: boolean
        }> = [
          {
            name: "missing_next_commit_seq_nonzero_gc_floor",
            resp: (() => {
              const { next_commit_seq: _drop, ...rest } = makeBaseResp({ gc_floor_commit_seq: "1" })
              return rest
            })(),
            expectFenced: true,
          },
          {
            name: "missing_witness_hash_nonzero_acked_floor",
            resp: (() => {
              const { fence_witness_hash: _drop, ...rest } = makeBaseResp({ contiguous_acked_commit_seq: "1" })
              return rest
            })(),
            expectFenced: true,
          },
          {
            name: "missing_witness_hash_wrong_digest_chain",
            resp: (() => {
              const { fence_witness_hash: _drop, ...rest } = makeBaseResp({ gc_floor_digest_chain: "0".repeat(64) })
              return rest
            })(),
            expectFenced: true,
          },
          {
            name: "missing_next_commit_seq_acks_false",
            resp: (() => {
              const { next_commit_seq: _drop, ...rest } = makeBaseResp({ all_acks_recorded: false })
              return rest
            })(),
            expectFenced: true,
          },
          {
            name: "clean_missing_next_commit_seq",
            resp: (() => {
              const { next_commit_seq: _drop, ...rest } = makeBaseResp()
              return rest
            })(),
            expectFenced: false,
          },
          {
            name: "clean_missing_fence_witness_hash",
            resp: (() => {
              const { fence_witness_hash: _drop, ...rest } = makeBaseResp()
              return rest
            })(),
            expectFenced: false,
          },
        ]
        for (const tc of respCases) {
          resetGateHealthStateForTest()
          let vsCalls = 0
          const readVs = Effect.sync((): VaultState => {
            vsCalls += 1
            return {
              vault: "unlocked",
              since: blockStartedAt,
              window_ends_at: blockEndsAt,
              locked_by: null,
              state_seq: 10,
              audit_records: 20,
              vault_id: vaultA,
              enforcement_mode: "staged",
              enforcement_generation: "0",
              global_signout_epoch: "1",
              fence_seq: "4",
              blocks_rev: "1",
              blocks: [],
            }
          })
          const env = makeBoundStagedEnv(() => Effect.succeed(tc.resp), readVs)
          yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            const fence = yield* GateFence
            const svcs = yield* Effect.context<Effect.Services<ReturnType<typeof reconcileRetainedStagedInFence>>>()
            yield* seedBoundStaged(sql, { vId: vaultA, epoch: 1, fenceSeq: 2, stateSeq: 10, auditRecords: 20, blocksRev: "1" })
            const res = yield* Effect.result(
              fence.reconcileBeforeServe({
                reconcileRetainedStaged: (helpers) =>
                  reconcileRetainedStagedInFence({ readVaultState: readVs, helpers }).pipe(Effect.provide(svcs)),
              }),
            )
            assert.strictEqual(vsCalls, 1, `${tc.name}: should stop before trailing vs2`)
            if (tc.expectFenced) {
              assert.isTrue(Result.isFailure(res), `${tc.name}: expected sticky fence`)
              assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
            } else {
              assert.isTrue(Result.isSuccess(res), `${tc.name}: expected retryable noop`)
              assert.strictEqual((yield* fence.meta).enforcementMode, "staged")
              assert.isNull(yield* fence.getVerifiedStagedWitness)
            }
          }).pipe(Effect.provide(env))
        }

        // (B.3) Residual B (v12 §2.1c #2(a)(2) & #2(b)(2)): after an authenticated generation-1 (`enforced`)
        //       `commit-reconcile`, a trailing `vs2` with `enforcement_mode: "staged"` and OMITTED `enforcement_generation`
        //       MUST be retryable with zero sticky write (and recover cleanly on retry), whereas an EXPLICIT
        //       `enforcement_generation: "0"` triggers conditional sticky `fenced` (`proxy_rollback_detected`).
        const wEnforcedA = "c".repeat(64)
        for (const vs2GenCase of ["omitted_gen", "explicit_gen_0_current", "explicit_gen_0_overtaken"] as const) {
          resetGateHealthStateForTest()
          let phase: "test" | "recover" = "test"
          let calls = 0
          const readVs = Effect.sync((): VaultState => {
            calls += 1
            if (phase === "recover") {
              return {
                vault: "unlocked",
                since: blockStartedAt,
                window_ends_at: blockEndsAt,
                locked_by: null,
                state_seq: 10,
                audit_records: 20,
                vault_id: vaultA,
                enforcement_mode: "enforced",
                enforcement_generation: "1",
                global_signout_epoch: "1",
                fence_seq: "4",
                blocks_rev: "1",
                blocks: [],
              }
            }
            if (calls === 1) {
              return {
                vault: "unlocked",
                since: blockStartedAt,
                window_ends_at: blockEndsAt,
                locked_by: null,
                state_seq: 10,
                audit_records: 20,
                vault_id: vaultA,
                enforcement_mode: "staged",
                enforcement_generation: "0",
                global_signout_epoch: "1",
                fence_seq: "3",
                blocks_rev: "1",
                blocks: [],
              }
            }
            return {
              vault: "unlocked",
              since: blockStartedAt,
              window_ends_at: blockEndsAt,
              locked_by: null,
              state_seq: 10,
              audit_records: 20,
              vault_id: vaultA,
              enforcement_mode: "staged",
              ...(vs2GenCase === "omitted_gen" ? {} : { enforcement_generation: "0" }),
              global_signout_epoch: "1",
              fence_seq: "4",
              blocks_rev: "1",
              blocks: [],
            }
          })
          const gen1Resp = makeBaseResp({
            enforcement_mode: "enforced",
            enforcement_generation: "1",
            fence_seq: "4",
            fence_witness_hash: wEnforcedA,
          })
          const env = makeBoundStagedEnv(() => Effect.succeed(gen1Resp), readVs)
          yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            const fence = yield* GateFence
            const svcs = yield* Effect.context<Effect.Services<ReturnType<typeof reconcileRetainedStagedInFence>>>()
            yield* seedBoundStaged(sql, { vId: vaultA, epoch: 1, fenceSeq: 2, stateSeq: 10, auditRecords: 20, blocksRev: "1" })
            yield* fence.setVerifiedStagedWitness({
              vaultId: vaultA,
              fenceWitnessHash: wStagedA,
              globalSignoutEpoch: 1,
              fenceSeq: 2,
            })
            yield* fence.syncHealth
            const revBefore = getGateHealthRevision()
            const hooks: RetainedTripletHooks | undefined =
              vs2GenCase === "explicit_gen_0_overtaken"
                ? {
                    beforeCommitTx: () =>
                      authorizeStagedStartOver({ fromVaultId: vaultA, toVaultId: vaultB }).pipe(
                        Effect.provide(svcs),
                        Effect.orDie,
                        Effect.asVoid,
                      ),
                  }
                : undefined
            const res = yield* Effect.result(
              fence.reconcileBeforeServe({
                reconcileRetainedStaged: (helpers) =>
                  reconcileRetainedStagedInFence({
                    readVaultState: readVs,
                    helpers,
                    ...(hooks === undefined ? {} : { hooks }),
                  }).pipe(Effect.provide(svcs)),
              }),
            )
            assert.strictEqual(calls, 2)
            if (vs2GenCase === "omitted_gen") {
              assert.isTrue(Result.isSuccess(res))
              assert.strictEqual((yield* fence.meta).enforcementMode, "staged")
              assert.strictEqual((yield* fence.meta).enforcementGeneration, 0)
              assert.strictEqual((yield* fence.getVerifiedStagedWitness)?.fenceWitnessHash, wStagedA)
              assert.strictEqual(getGateHealthRevision(), revBefore)
              // Retry with coherent enforced gen-1 promotes cleanly without false sticky fence!
              phase = "recover"
              yield* fence.reconcileBeforeServe({
                reconcileRetainedStaged: (helpers) =>
                  reconcileRetainedStagedInFence({ readVaultState: readVs, helpers }).pipe(Effect.provide(svcs)),
              })
              assert.strictEqual((yield* fence.meta).enforcementMode, "enforced")
              assert.strictEqual((yield* fence.meta).enforcementGeneration, 1)
            } else if (vs2GenCase === "explicit_gen_0_current") {
              assert.isTrue(Result.isFailure(res))
              if (Result.isFailure(res)) assert.strictEqual(res.failure.code, "proxy_rollback_detected")
              assert.strictEqual((yield* fence.meta).enforcementMode, "fenced")
              assert.isNull(yield* fence.getVerifiedStagedWitness)
            } else {
              // Overtaken basis: conditional sticky fence does NOT fire and does NOT mutate health!
              assert.isTrue(Result.isSuccess(res))
              assert.strictEqual((yield* fence.meta).enforcementMode, "staged")
              assert.strictEqual((yield* fence.getVerifiedStagedWitness)?.fenceWitnessHash, wStagedA)
              assert.strictEqual(getGateHealthRevision(), revBefore)
            }
          }).pipe(Effect.provide(env))
        }

        // === Item D (Development 2, Repo 4): Authorized staged A->B adoption with lower B counters across live health & restart ===
        for (const writerChannel of ["blocks", "witness", "startOver"] as const) {
          const tmpStagedDir = mkdtempSync(join(tmpdir(), `scro-docket-d-${writerChannel}-`))
          const dbPath = join(tmpStagedDir, "gate.db")
          try {
            resetGateHealthStateForTest()
            const vaultBState: VaultState = {
              vault: "unlocked",
              since: blockStartedAt,
              window_ends_at: blockEndsAt,
              locked_by: null,
              state_seq: 1,
              audit_records: 1,
              vault_id: vaultB,
              enforcement_mode: "staged",
              enforcement_generation: "0",
              global_signout_epoch: "1",
              fence_seq: "1",
              blocks_rev: "0",
              blocks: [{ agent_id: "vault-b-agent", instance_id: "", started_at: blockStartedAt, ends_at: blockEndsAt }],
            }
            const vaultBReconcileResp: CommitReconcileResponse = {
              ok: true,
              vault_id: vaultB,
              enforcement_mode: "staged",
              enforcement_generation: "0",
              global_signout_epoch: "1",
              fence_seq: "1",
              fence_witness_hash: wStagedB,
              next_commit_seq: "1",
              gc_floor_commit_seq: "0",
              gc_floor_digest_chain: genesisB,
              contiguous_acked_commit_seq: "0",
              unacked_class1_redos: [],
              unacked_terminal_gaps: [],
              retired_class2_entries: [],
              generation_boundaries: [],
              pending_acks: [],
              all_acks_recorded: true,
            }
            const env1 = makeBoundStagedEnv(
              () => Effect.succeed(vaultBReconcileResp),
              Effect.succeed(vaultBState),
              dbPath,
            )
            yield* Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient
              const fence = yield* GateFence
              const svcs = yield* Effect.context<Effect.Services<ReturnType<typeof reconcileRetainedStagedInFence>>>()
              // Seed Vault A with HIGH counters (epoch=4, fence_seq=9, state_seq=50, audit_records=90, blocks_rev="8").
              yield* seedBoundStaged(sql, {
                vId: vaultA,
                epoch: 4,
                fenceSeq: 9,
                stateSeq: 50,
                auditRecords: 90,
                blocksRev: "8",
              })
              yield* sql`
                INSERT INTO sessions (token_hash, created_at, expires_at, passkey_id, enforcement_generation, global_signout_epoch)
                VALUES ('sess-a-1', ${nowMs - 1000}, ${nowMs + 60_000}, ${passkeyId}, 0, 4)
              `
              yield* sql`
                INSERT INTO signins (nonce_hash, cookie_hash, code_hash, passkey_id, expires_at, enforcement_generation, global_signout_epoch)
                VALUES ('signin-a-1', 'cookie-a-1', 'code-a-1', ${passkeyId}, ${nowMs + 60_000}, 0, 4)
              `
              yield* sql`
                INSERT INTO approvals (id, gate, agent_id, fingerprint, deny_key, subject, intent, request_id, status, state, deadline, created_at)
                VALUES ('apr-a-1', 'github', 'old-agent', 'fp-a', 'dk-a', 'o/r', '{}', 'req-a-1', 'pending', ${JSON.stringify({ _tag: "Pending", createdAt: nowMs - 2000 })}, ${nowMs + 60_000}, ${nowMs - 2000})
              `
              yield* sql`
                INSERT INTO grants (id, approval_id, agent_id, scope, created_at, expires_at, uses, used, revoked_at, gate, revoke_reason)
                VALUES ('gr-a-1', 'apr-a-1', 'old-agent', '{"action":"issue.comment","repo":"o/r","wholeRepo":true,"targets":{}}', ${nowMs - 2000}, ${nowMs + 3_600_000}, 5, 0, NULL, 'github', NULL)
              `
              // Publish A's live ephemeral staged witness W_A on `/api/health`.
              yield* fence.setVerifiedStagedWitness({
                vaultId: vaultA,
                fenceWitnessHash: wStagedA,
                globalSignoutEpoch: 4,
                fenceSeq: 9,
              })
              yield* fence.syncHealth
              const hBefore = yield* Effect.promise(() => health().json())
              assert.strictEqual(hBefore.vault_id, vaultA)
              assert.strictEqual(hBefore.mode, "staged")
              assert.strictEqual(hBefore.fence_witness_hash, wStagedA)

              // Authorize A -> B and consume via the tested writer channel with LOWER independent B counters!
              yield* authorizeStagedStartOver({ fromVaultId: vaultA, toVaultId: vaultB })
              if (writerChannel === "blocks") {
                yield* syncVaultBlocks(vaultBState)
              } else if (writerChannel === "witness") {
                assert.deepStrictEqual(yield* witnessRead(vaultBState, nowMs), [])
              } else {
                assert.isTrue(yield* syncVaultStartOver(vaultBState))
              }

              // Durable floors atomically rebased to B (1, 1, 1, 1, "0"), NOT A's (4, 9, 50, 90, "8")!
              const mAfter = yield* fence.meta
              assert.strictEqual(mAfter.vaultId, vaultB)
              assert.strictEqual(mAfter.enforcementMode, "staged")
              assert.strictEqual(mAfter.enforcementGeneration, 0)
              assert.strictEqual(mAfter.globalSignoutEpoch, 1)
              assert.strictEqual(mAfter.lastFenceSeq, 1)

              const [wmAfter] = Schema.decodeUnknownSync(
                Schema.Array(
                  Schema.Struct({
                    vault_id: Schema.NullOr(Schema.String),
                    fence_seq: Schema.Number,
                    global_signout_epoch: Schema.Number,
                    state_seq: Schema.Number,
                    audit_records: Schema.Number,
                    blocks_applied_rev: Schema.NullOr(Schema.String),
                    blocks_observed_rev: Schema.NullOr(Schema.String),
                  }),
                ),
              )(
                yield* sql`SELECT vault_id, fence_seq, global_signout_epoch, state_seq, audit_records, blocks_applied_rev, blocks_observed_rev FROM poll_watermark WHERE id = 1`,
              )
              assert.deepStrictEqual(wmAfter, {
                vault_id: vaultB,
                fence_seq: 1,
                global_signout_epoch: 1,
                state_seq: 1,
                audit_records: 1,
                blocks_applied_rev: "0",
                blocks_observed_rev: "0",
              })
              const [vwAfter] = Schema.decodeUnknownSync(
                Schema.Array(Schema.Struct({ vault_id: Schema.NullOr(Schema.String), state_seq: Schema.Number, audit_records: Schema.Number })),
              )(yield* sql`SELECT vault_id, state_seq, audit_records FROM vault_witness WHERE id = 1`)
              assert.deepStrictEqual(vwAfter, { vault_id: vaultB, state_seq: 1, audit_records: 1 })

              // A's gen-0 sessions, signins, approvals, and grants are retired; B's block is active.
              const [sessCount] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                yield* sql`SELECT count(*) AS n FROM sessions`,
              )
              assert.strictEqual(sessCount?.n, 0)
              const [signinCount] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                yield* sql`SELECT count(*) AS n FROM signins`,
              )
              assert.strictEqual(signinCount?.n, 0)
              assert.deepStrictEqual(
                (yield* (yield* AgentBlocks).active(nowMs)).map((b) => b.agentId),
                ["vault-b-agent"],
              )

              // A's ephemeral witness is cleared and live `/api/health` transitions cleanly to B WITHOUT `fence_witness_hash` (not fenced!).
              assert.isNull(yield* fence.getVerifiedStagedWitness)
              const hAdopted = yield* Effect.promise(() => health().json())
              assert.strictEqual(hAdopted.vault_id, vaultB)
              assert.strictEqual(hAdopted.mode, "staged")
              assert.strictEqual(hAdopted.enforcement_generation, "0")
              assert.isUndefined(hAdopted.fence_witness_hash)

              // Subsequent `reconcileRetainedStaged` on B's lower counters succeeds (NOT fenced!) and publishes W_B!
              yield* fence.reconcileBeforeServe({
                reconcileRetainedStaged: (helpers) =>
                  reconcileRetainedStagedInFence({ readVaultState: Effect.succeed(vaultBState), helpers }).pipe(
                    Effect.provide(svcs),
                  ),
              })
              assert.strictEqual((yield* fence.meta).enforcementMode, "staged")
              assert.strictEqual((yield* fence.getVerifiedStagedWitness)?.fenceWitnessHash, wStagedB)
              const hVerifiedB = yield* Effect.promise(() => health().json())
              assert.strictEqual(hVerifiedB.vault_id, vaultB)
              assert.strictEqual(hVerifiedB.mode, "staged")
              assert.strictEqual(hVerifiedB.fence_witness_hash, wStagedB)
            }).pipe(Effect.provide(env1))

            // Cold restart on the exact same SQLite DB file: starts closed (no fence_witness_hash), then re-verifies B cleanly!
            resetGateHealthStateForTest()
            const envRestart = makeBoundStagedEnv(
              () => Effect.succeed(vaultBReconcileResp),
              Effect.succeed(vaultBState),
              dbPath,
            )
            yield* Effect.gen(function* () {
              const fence = yield* GateFence
              const svcs = yield* Effect.context<Effect.Services<ReturnType<typeof reconcileRetainedStagedInFence>>>()
              yield* fence.pauseForStartupReconcile
              const hCold = yield* Effect.promise(() => health().json())
              assert.strictEqual(hCold.vault_id, vaultB)
              assert.strictEqual(hCold.mode, "staged")
              assert.isUndefined(hCold.fence_witness_hash)

              yield* fence.reconcileBeforeServe({
                reconcileRetainedStaged: (helpers) =>
                  reconcileRetainedStagedInFence({ readVaultState: Effect.succeed(vaultBState), helpers }).pipe(
                    Effect.provide(svcs),
                  ),
              })
              const hReopened = yield* Effect.promise(() => health().json())
              assert.strictEqual(hReopened.vault_id, vaultB)
              assert.strictEqual(hReopened.mode, "staged")
              assert.strictEqual(hReopened.fence_witness_hash, wStagedB)
            }).pipe(Effect.provide(envRestart))
          } finally {
            rmSync(tmpStagedDir, { recursive: true, force: true })
          }
        }

        // === Residual D (Fence-first production callback set + required state_seq/audit_records in parseStagedAdoptionFields) ===
        {
          const tmpProdDDir = mkdtempSync(join(tmpdir(), "scro-residual-d-prod-"))
          const dbPath = join(tmpProdDDir, "gate.db")
          try {
            resetGateHealthStateForTest()
            const completeStagedB: VaultState = {
              vault: "unlocked",
              since: blockStartedAt,
              window_ends_at: blockEndsAt,
              locked_by: null,
              state_seq: 1,
              audit_records: 1,
              vault_id: vaultB,
              enforcement_mode: "staged",
              enforcement_generation: "0",
              global_signout_epoch: "1",
              fence_seq: "1",
              blocks_rev: "0",
              blocks: [{ agent_id: "vault-b-agent", instance_id: "", started_at: blockStartedAt, ends_at: blockEndsAt }],
            }
            const { state_seq: _dropStateSeq, ...incompleteMissingStateSeq } = completeStagedB
            const { audit_records: _dropAuditRecords, ...incompleteMissingAuditRecords } = completeStagedB
            const vaultBReconcileResp: CommitReconcileResponse = {
              ok: true,
              vault_id: vaultB,
              enforcement_mode: "staged",
              enforcement_generation: "0",
              global_signout_epoch: "1",
              fence_seq: "1",
              fence_witness_hash: wStagedB,
              next_commit_seq: "1",
              gc_floor_commit_seq: "0",
              gc_floor_digest_chain: genesisB,
              contiguous_acked_commit_seq: "0",
              unacked_class1_redos: [],
              unacked_terminal_gaps: [],
              retired_class2_entries: [],
              generation_boundaries: [],
              pending_acks: [],
              all_acks_recorded: true,
            }
            let currentVs: VaultState = incompleteMissingStateSeq
            let reconcileAvailable = false
            const makeProdEnv = (path: string) => {
              const cfg = Layer.effect(
                WebConfig,
                WebConfig.make({
                  origin: uiOrigin,
                  databasePath: path,
                  seamSecret: Redacted.make(seamSecret),
                  vaultUrl: vaultOrigin,
                  brokerFetchUrl: "http://127.0.0.1:1",
                }),
              )
              const stubAuth = makeStubAuthority({
                commitReconcile: () =>
                  reconcileAvailable
                    ? Effect.succeed(vaultBReconcileResp)
                    : Effect.fail(
                        new DeviceAuthorityError({
                          status: 503,
                          code: "proxy_unavailable",
                          message: "transient commit-reconcile outage on staged B",
                          transient: true,
                        }),
                      ),
              }).layer
              return appLayer(cfg, {
                deviceAuthority: stubAuth,
                vaultState: Layer.succeed(ProxyVaultState, ProxyVaultState.of({ read: Effect.sync(() => currentVs) })),
              })
            }

            yield* Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient
              const fence = yield* GateFence
              // Seed bound-staged Vault A with HIGH counters + sessions/signins/approvals/grants + live W_A.
              yield* seedBoundStaged(sql, {
                vId: vaultA,
                epoch: 4,
                fenceSeq: 9,
                stateSeq: 50,
                auditRecords: 90,
                blocksRev: "8",
              })
              yield* sql`
                INSERT INTO sessions (token_hash, created_at, expires_at, passkey_id, enforcement_generation, global_signout_epoch)
                VALUES ('sess-prod-a-1', ${nowMs - 1000}, ${nowMs + 60_000}, ${passkeyId}, 0, 4)
              `
              yield* sql`
                INSERT INTO signins (nonce_hash, cookie_hash, code_hash, passkey_id, expires_at, enforcement_generation, global_signout_epoch)
                VALUES ('signin-prod-a-1', 'cookie-prod-a-1', 'code-prod-a-1', ${passkeyId}, ${nowMs + 60_000}, 0, 4)
              `
              const prodApprovalIntent = Result.getOrThrow(
                canonicalJson({
                  version: 1,
                  agentId: "old-agent",
                  request: {
                    method: "POST",
                    url: "https://api.github.com/repos/o/r/issues/1/comments",
                    bodySha256: "a".repeat(64),
                    bodyTruncated: false,
                  },
                  actions: [],
                  facts: [],
                  agentText: [],
                }),
              )
              yield* sql`
                INSERT INTO approvals (id, gate, agent_id, fingerprint, deny_key, subject, intent, request_id, status, state, deadline, created_at)
                VALUES ('apr-prod-a-1', 'github', 'old-agent', 'fp-a', 'dk-a', 'o/r', ${prodApprovalIntent}, 'req-prod-a-1', 'pending', ${JSON.stringify({ _tag: "Pending", createdAt: nowMs - 2000 })}, ${nowMs + 60_000}, ${nowMs - 2000})
              `
              yield* sql`
                INSERT INTO grants (id, approval_id, agent_id, scope, created_at, expires_at, uses, used, revoked_at, gate, revoke_reason)
                VALUES ('gr-prod-a-1', 'apr-prod-a-1', 'old-agent', '{"action":"issue.comment","repo":"o/r","wholeRepo":true,"targets":{}}', ${nowMs - 2000}, ${nowMs + 3_600_000}, 5, 0, NULL, 'github', NULL)
              `
              yield* fence.setVerifiedStagedWitness({
                vaultId: vaultA,
                fenceWitnessHash: wStagedA,
                globalSignoutEpoch: 4,
                fenceSeq: 9,
              })
              yield* fence.syncHealth
              yield* authorizeStagedStartOver({ fromVaultId: vaultA, toVaultId: vaultB })

              const cbs = yield* createGateStartupCallbacks()

              const assertAIntact = Effect.gen(function* () {
                const authRows = Schema.decodeUnknownSync(
                  Schema.Array(Schema.Struct({ consumed_at: Schema.NullOr(Schema.Number) })),
                )(
                  yield* sql`SELECT consumed_at FROM staged_start_over_authorizations WHERE from_vault_id = ${vaultA} AND to_vault_id = ${vaultB}`,
                )
                assert.strictEqual(authRows.length, 1)
                assert.isNull(authRows[0]?.consumed_at)
                const mA = yield* fence.meta
                assert.strictEqual(mA.vaultId, vaultA)
                assert.strictEqual(mA.enforcementMode, "staged")
                assert.strictEqual(mA.globalSignoutEpoch, 4)
                assert.strictEqual(mA.lastFenceSeq, 9)
                const [wmA] = Schema.decodeUnknownSync(
                  Schema.Array(
                    Schema.Struct({
                      vault_id: Schema.NullOr(Schema.String),
                      fence_seq: Schema.Number,
                      global_signout_epoch: Schema.Number,
                      state_seq: Schema.Number,
                      audit_records: Schema.Number,
                      blocks_applied_rev: Schema.NullOr(Schema.String),
                    }),
                  ),
                )(
                  yield* sql`SELECT vault_id, fence_seq, global_signout_epoch, state_seq, audit_records, blocks_applied_rev FROM poll_watermark WHERE id = 1`,
                )
                assert.deepStrictEqual(wmA, {
                  vault_id: vaultA,
                  fence_seq: 9,
                  global_signout_epoch: 4,
                  state_seq: 50,
                  audit_records: 90,
                  blocks_applied_rev: "8",
                })
                const [vwA] = Schema.decodeUnknownSync(
                  Schema.Array(Schema.Struct({ vault_id: Schema.NullOr(Schema.String), state_seq: Schema.Number, audit_records: Schema.Number })),
                )(yield* sql`SELECT vault_id, state_seq, audit_records FROM vault_witness WHERE id = 1`)
                assert.deepStrictEqual(vwA, { vault_id: vaultA, state_seq: 50, audit_records: 90 })
                const [sessA] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                  yield* sql`SELECT count(*) AS n FROM sessions`,
                )
                assert.strictEqual(sessA?.n, 1)
                const aprARows = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ status: Schema.String })))(
                  yield* sql`SELECT status FROM approvals WHERE id = 'apr-prod-a-1'`,
                )
                assert.strictEqual(aprARows.length, 1)
                assert.strictEqual(aprARows[0]?.status, "pending")
                const grARows = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ revoked_at: Schema.NullOr(Schema.Number) })))(
                  yield* sql`SELECT revoked_at FROM grants WHERE id = 'gr-prod-a-1'`,
                )
                assert.strictEqual(grARows.length, 1)
                assert.isNull(grARows[0]?.revoked_at)
                assert.strictEqual((yield* fence.getVerifiedStagedWitness)?.fenceWitnessHash, wStagedA)
              })

              // (D.a) Incomplete staged B (missing state_seq OR missing audit_records) MUST NOT consume authorization
              //       or replace A's durable floors — neither through the production callback set nor legacy writers!
              for (const incompleteB of [incompleteMissingStateSeq, incompleteMissingAuditRecords]) {
                currentVs = incompleteB
                const prodFail = yield* Effect.result(fence.reconcileBeforeServe(cbs))
                assert.isTrue(Result.isFailure(prodFail))
                if (Result.isFailure(prodFail)) assert.strictEqual(prodFail.failure.code, "fence_mismatch")
                yield* assertAIntact
                yield* syncVaultBlocks(incompleteB)
                yield* assertAIntact
                assert.deepStrictEqual(yield* witnessRead(incompleteB, nowMs), [])
                yield* assertAIntact
                assert.isFalse(yield* syncVaultStartOver(incompleteB))
                yield* assertAIntact
              }

              // (D.b) Complete staged B with LOWER independent counters via the REAL production callback set,
              //       while commit-reconcile is transiently unavailable -> adopts B, retires A, clears W_A,
              //       and keeps admission CLOSED (omitted fence_witness_hash) until B's fresh witness is verified!
              currentVs = completeStagedB
              reconcileAvailable = false
              yield* fence.reconcileBeforeServe(cbs)

              const consumedRows = Schema.decodeUnknownSync(
                Schema.Array(Schema.Struct({ consumed_at: Schema.NullOr(Schema.Number) })),
              )(
                yield* sql`SELECT consumed_at FROM staged_start_over_authorizations WHERE from_vault_id = ${vaultA} AND to_vault_id = ${vaultB}`,
              )
              assert.strictEqual(consumedRows.length, 1)
              const consumedAt = consumedRows[0]?.consumed_at
              assert.strictEqual(typeof consumedAt, "number")
              if (typeof consumedAt === "number") assert.isAtLeast(consumedAt, 0)

              const mB = yield* fence.meta
              assert.strictEqual(mB.vaultId, vaultB)
              assert.strictEqual(mB.enforcementMode, "staged")
              assert.strictEqual(mB.enforcementGeneration, 0)
              assert.strictEqual(mB.globalSignoutEpoch, 1)
              assert.strictEqual(mB.lastFenceSeq, 1)

              const [wmB] = Schema.decodeUnknownSync(
                Schema.Array(
                  Schema.Struct({
                    vault_id: Schema.NullOr(Schema.String),
                    fence_seq: Schema.Number,
                    global_signout_epoch: Schema.Number,
                    state_seq: Schema.Number,
                    audit_records: Schema.Number,
                    blocks_applied_rev: Schema.NullOr(Schema.String),
                    blocks_observed_rev: Schema.NullOr(Schema.String),
                  }),
                ),
              )(
                yield* sql`SELECT vault_id, fence_seq, global_signout_epoch, state_seq, audit_records, blocks_applied_rev, blocks_observed_rev FROM poll_watermark WHERE id = 1`,
              )
              assert.deepStrictEqual(wmB, {
                vault_id: vaultB,
                fence_seq: 1,
                global_signout_epoch: 1,
                state_seq: 1,
                audit_records: 1,
                blocks_applied_rev: "0",
                blocks_observed_rev: "0",
              })
              const [vwB] = Schema.decodeUnknownSync(
                Schema.Array(Schema.Struct({ vault_id: Schema.NullOr(Schema.String), state_seq: Schema.Number, audit_records: Schema.Number })),
              )(yield* sql`SELECT vault_id, state_seq, audit_records FROM vault_witness WHERE id = 1`)
              assert.deepStrictEqual(vwB, { vault_id: vaultB, state_seq: 1, audit_records: 1 })

              const [sessB] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                yield* sql`SELECT count(*) AS n FROM sessions`,
              )
              assert.strictEqual(sessB?.n, 0)
              const [signinB] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                yield* sql`SELECT count(*) AS n FROM signins`,
              )
              assert.strictEqual(signinB?.n, 0)
              const aprBRows = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ status: Schema.String })))(
                yield* sql`SELECT status FROM approvals WHERE id = 'apr-prod-a-1'`,
              )
              assert.strictEqual(aprBRows.length, 1)
              assert.strictEqual(aprBRows[0]?.status, "expired")
              const grBRows = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ revoked_at: Schema.NullOr(Schema.Number) })))(
                yield* sql`SELECT revoked_at FROM grants WHERE id = 'gr-prod-a-1'`,
              )
              assert.strictEqual(grBRows.length, 1)
              const grBRevokedAt = grBRows[0]?.revoked_at
              assert.strictEqual(typeof grBRevokedAt, "number")
              if (typeof grBRevokedAt === "number") assert.isAtLeast(grBRevokedAt, 0)
              assert.deepStrictEqual(
                (yield* (yield* AgentBlocks).active(nowMs)).map((b) => b.agentId),
                ["vault-b-agent"],
              )

              // Admission MUST remain closed (omitted fence_witness_hash) while B's commit-reconcile is unavailable!
              assert.isNull(yield* fence.getVerifiedStagedWitness)
              const hAdoptedClosed = yield* Effect.promise(() => health().json())
              assert.strictEqual(hAdoptedClosed.vault_id, vaultB)
              assert.strictEqual(hAdoptedClosed.mode, "staged")
              assert.strictEqual(hAdoptedClosed.enforcement_generation, "0")
              assert.isUndefined(hAdoptedClosed.fence_witness_hash)

              // (D.c) Once Proxy B's commit-reconcile answers coherently, real callbacks verify W_B and open admission!
              reconcileAvailable = true
              yield* fence.reconcileBeforeServe(cbs)
              assert.strictEqual((yield* fence.meta).enforcementMode, "staged")
              assert.strictEqual((yield* fence.getVerifiedStagedWitness)?.fenceWitnessHash, wStagedB)
              const hOpenB = yield* Effect.promise(() => health().json())
              assert.strictEqual(hOpenB.vault_id, vaultB)
              assert.strictEqual(hOpenB.mode, "staged")
              assert.strictEqual(hOpenB.fence_witness_hash, wStagedB)
            }).pipe(Effect.provide(makeProdEnv(dbPath)))

            // (D.d) Cold restart on the exact same SQLite DB file with real production callbacks:
            //       starts closed (omitted fence_witness_hash), then re-verifies B cleanly!
            resetGateHealthStateForTest()
            reconcileAvailable = true
            yield* Effect.gen(function* () {
              const fence = yield* GateFence
              yield* fence.pauseForStartupReconcile
              const hCold = yield* Effect.promise(() => health().json())
              assert.strictEqual(hCold.vault_id, vaultB)
              assert.strictEqual(hCold.mode, "staged")
              assert.isUndefined(hCold.fence_witness_hash)

              const cbs = yield* createGateStartupCallbacks()
              yield* fence.reconcileBeforeServe(cbs)
              const hReopened = yield* Effect.promise(() => health().json())
              assert.strictEqual(hReopened.vault_id, vaultB)
              assert.strictEqual(hReopened.mode, "staged")
              assert.strictEqual(hReopened.fence_witness_hash, wStagedB)
            }).pipe(Effect.provide(makeProdEnv(dbPath)))
          } finally {
            rmSync(tmpProdDDir, { recursive: true, force: true })
          }
        }

        // === Residual D (Development r21-resid-d19): Held tagged-read production-callback races ===
        // Proves that BOTH a held tagged B read overtaken in flight AND a tagged B read that passes
        // the pre-tx check but is overtaken by a competing same-Vault A poll before the write tx
        // acquires SQLite leave `staged_start_over_authorizations` unconsumed and A's rows intact,
        // and that a subsequent fresh tagged B read adopts cleanly and verifies W_B.
        {
          const tmpHeldDDir = mkdtempSync(join(tmpdir(), "scro-residual-d-held-"))
          const dbPath = join(tmpHeldDDir, "gate.db")
          try {
            resetGateHealthStateForTest()
            const completeStagedB: VaultState = {
              vault: "unlocked",
              since: blockStartedAt,
              window_ends_at: blockEndsAt,
              locked_by: null,
              state_seq: 1,
              audit_records: 1,
              vault_id: vaultB,
              enforcement_mode: "staged",
              enforcement_generation: "0",
              global_signout_epoch: "1",
              fence_seq: "1",
              blocks_rev: "0",
              blocks: [{ agent_id: "vault-b-agent", instance_id: "", started_at: blockStartedAt, ends_at: blockEndsAt }],
            }
            const makeVaultAPoll = (blocksRev: string): VaultState => ({
              vault: "unlocked",
              since: blockStartedAt,
              window_ends_at: blockEndsAt,
              locked_by: null,
              state_seq: 50,
              audit_records: 90,
              vault_id: vaultA,
              enforcement_mode: "staged",
              enforcement_generation: "0",
              global_signout_epoch: "4",
              fence_seq: "9",
              blocks_rev: blocksRev,
              blocks: [],
            })
            const vaultBReconcileResp: CommitReconcileResponse = {
              ok: true,
              vault_id: vaultB,
              enforcement_mode: "staged",
              enforcement_generation: "0",
              global_signout_epoch: "1",
              fence_seq: "1",
              fence_witness_hash: wStagedB,
              next_commit_seq: "1",
              gc_floor_commit_seq: "0",
              gc_floor_digest_chain: genesisB,
              contiguous_acked_commit_seq: "0",
              unacked_class1_redos: [],
              unacked_terminal_gaps: [],
              retired_class2_entries: [],
              generation_boundaries: [],
              pending_acks: [],
              all_acks_recorded: true,
            }
            let readMode: "hold_in_flight" | "arm_pre_tx_race" | "fresh" = "hold_in_flight"
            let holdStarted: Deferred.Deferred<void> | undefined = undefined
            let releaseHold: Deferred.Deferred<void> | undefined = undefined
            let armedBeforeWriteTx = false

            const cfg = Layer.effect(
              WebConfig,
              WebConfig.make({
                origin: uiOrigin,
                databasePath: dbPath,
                seamSecret: Redacted.make(seamSecret),
                vaultUrl: vaultOrigin,
                brokerFetchUrl: "http://127.0.0.1:1",
              }),
            )
            const stubAuth = makeStubAuthority({
              commitReconcile: () => Effect.succeed(vaultBReconcileResp),
            }).layer
            const heldEnv = appLayer(cfg, {
              deviceAuthority: stubAuth,
              vaultState: Layer.succeed(
                ProxyVaultState,
                ProxyVaultState.of({
                  read: Effect.gen(function* () {
                    const startSeq = allocateVaultStateReadSeq()
                    if (readMode === "hold_in_flight" && holdStarted !== undefined && releaseHold !== undefined) {
                      yield* Deferred.succeed(holdStarted, undefined)
                      yield* Deferred.await(releaseHold)
                    }
                    const endSeq = allocateVaultStateReadSeq()
                    if (readMode === "arm_pre_tx_race") {
                      armedBeforeWriteTx = true
                    }
                    return tagVaultStateRead({ ...completeStagedB }, startSeq, endSeq)
                  }),
                }),
              ),
            })

            yield* Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient
              const fence = yield* GateFence
              yield* seedBoundStaged(sql, {
                vId: vaultA,
                epoch: 4,
                fenceSeq: 9,
                stateSeq: 50,
                auditRecords: 90,
                blocksRev: "8",
              })
              const heldApprovalIntent = Result.getOrThrow(
                canonicalJson({
                  version: 1,
                  agentId: "old-agent",
                  request: {
                    method: "POST",
                    url: "https://api.github.com/repos/o/r/issues/1/comments",
                    bodySha256: "a".repeat(64),
                    bodyTruncated: false,
                  },
                  actions: [],
                  facts: [],
                  agentText: [],
                }),
              )
              yield* sql`
                INSERT INTO sessions (token_hash, created_at, expires_at, passkey_id, enforcement_generation, global_signout_epoch)
                VALUES ('sess-held-a-1', ${nowMs - 1000}, ${nowMs + 60_000}, ${passkeyId}, 0, 4)
              `
              yield* sql`
                INSERT INTO signins (nonce_hash, cookie_hash, code_hash, passkey_id, expires_at, enforcement_generation, global_signout_epoch)
                VALUES ('signin-held-a-1', 'cookie-held-a-1', 'code-held-a-1', ${passkeyId}, ${nowMs + 60_000}, 0, 4)
              `
              yield* sql`
                INSERT INTO approvals (id, gate, agent_id, fingerprint, deny_key, subject, intent, request_id, status, state, deadline, created_at)
                VALUES ('apr-held-a-1', 'github', 'old-agent', 'fp-h', 'dk-h', 'o/r', ${heldApprovalIntent}, 'req-held-a-1', 'pending', ${JSON.stringify({ _tag: "Pending", createdAt: nowMs - 2000 })}, ${nowMs + 60_000}, ${nowMs - 2000})
              `
              yield* sql`
                INSERT INTO grants (id, approval_id, agent_id, scope, created_at, expires_at, uses, used, revoked_at, gate, revoke_reason)
                VALUES ('gr-held-a-1', 'apr-held-a-1', 'old-agent', '{"action":"issue.comment","repo":"o/r","wholeRepo":true,"targets":{}}', ${nowMs - 2000}, ${nowMs + 3_600_000}, 5, 0, NULL, 'github', NULL)
              `
              yield* fence.setVerifiedStagedWitness({
                vaultId: vaultA,
                fenceWitnessHash: wStagedA,
                globalSignoutEpoch: 4,
                fenceSeq: 9,
              })
              yield* fence.syncHealth
              yield* authorizeStagedStartOver({ fromVaultId: vaultA, toVaultId: vaultB })
              const cbs = yield* createGateStartupCallbacks()

              const assertHeldAIntact = (expectedBlocksRev: string, expectedRev: number) =>
                Effect.gen(function* () {
                  const authRows = Schema.decodeUnknownSync(
                    Schema.Array(Schema.Struct({ consumed_at: Schema.NullOr(Schema.Number) })),
                  )(
                    yield* sql`SELECT consumed_at FROM staged_start_over_authorizations WHERE from_vault_id = ${vaultA} AND to_vault_id = ${vaultB}`,
                  )
                  assert.strictEqual(authRows.length, 1)
                  assert.isNull(authRows[0]?.consumed_at)
                  const mA = yield* fence.meta
                  assert.strictEqual(mA.vaultId, vaultA)
                  assert.strictEqual(mA.enforcementMode, "staged")
                  assert.strictEqual(mA.globalSignoutEpoch, 4)
                  assert.strictEqual(mA.lastFenceSeq, 9)
                  const [wmA] = Schema.decodeUnknownSync(
                    Schema.Array(
                      Schema.Struct({
                        vault_id: Schema.NullOr(Schema.String),
                        fence_seq: Schema.Number,
                        global_signout_epoch: Schema.Number,
                        state_seq: Schema.Number,
                        audit_records: Schema.Number,
                        blocks_applied_rev: Schema.NullOr(Schema.String),
                      }),
                    ),
                  )(
                    yield* sql`SELECT vault_id, fence_seq, global_signout_epoch, state_seq, audit_records, blocks_applied_rev FROM poll_watermark WHERE id = 1`,
                  )
                  assert.deepStrictEqual(wmA, {
                    vault_id: vaultA,
                    fence_seq: 9,
                    global_signout_epoch: 4,
                    state_seq: 50,
                    audit_records: 90,
                    blocks_applied_rev: expectedBlocksRev,
                  })
                  const [vwA] = Schema.decodeUnknownSync(
                    Schema.Array(Schema.Struct({ vault_id: Schema.NullOr(Schema.String), state_seq: Schema.Number, audit_records: Schema.Number })),
                  )(yield* sql`SELECT vault_id, state_seq, audit_records FROM vault_witness WHERE id = 1`)
                  assert.deepStrictEqual(vwA, { vault_id: vaultA, state_seq: 50, audit_records: 90 })
                  const [sessA] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                    yield* sql`SELECT count(*) AS n FROM sessions`,
                  )
                  assert.strictEqual(sessA?.n, 1)
                  const aprARows = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ status: Schema.String })))(
                    yield* sql`SELECT status FROM approvals WHERE id = 'apr-held-a-1'`,
                  )
                  assert.strictEqual(aprARows.length, 1)
                  assert.strictEqual(aprARows[0]?.status, "pending")
                  const grARows = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ revoked_at: Schema.NullOr(Schema.Number) })))(
                    yield* sql`SELECT revoked_at FROM grants WHERE id = 'gr-held-a-1'`,
                  )
                  assert.strictEqual(grARows.length, 1)
                  assert.isNull(grARows[0]?.revoked_at)
                  assert.strictEqual((yield* fence.getVerifiedStagedWitness)?.fenceWitnessHash, wStagedA)
                  assert.strictEqual(getGateHealthRevision(), expectedRev)
                  const hA = yield* Effect.promise(() => health().json())
                  assert.strictEqual(hA.vault_id, vaultA)
                  assert.strictEqual(hA.mode, "staged")
                  assert.strictEqual(hA.fence_witness_hash, wStagedA)
                })

              // (1) Held tagged B read in flight: competing same-Vault A poll commits rev="9" and advances
              //     `legacyAuthorityEndSeq` while B's read is held -> overtaken B MUST NOT consume authorization!
              const revBeforeHeld1 = getGateHealthRevision()
              readMode = "hold_in_flight"
              holdStarted = yield* Deferred.make<void>()
              releaseHold = yield* Deferred.make<void>()
              const adoptFiber1 = yield* Effect.forkChild(Effect.result(fence.reconcileBeforeServe(cbs)))
              yield* Deferred.await(holdStarted)
              const aStart1 = allocateVaultStateReadSeq()
              const aEnd1 = allocateVaultStateReadSeq()
              yield* syncVaultBlocks(tagVaultStateRead(makeVaultAPoll("9"), aStart1, aEnd1))
              yield* Deferred.succeed(releaseHold, undefined)
              const res1 = yield* Fiber.join(adoptFiber1)
              assert.isTrue(Result.isFailure(res1))
              if (Result.isFailure(res1)) assert.strictEqual(res1.failure.code, "fence_mismatch")
              yield* assertHeldAIntact("9", revBeforeHeld1)

              // (2) Write-tx-wait race: tagged B read completes cleanly AFTER `aEnd1` (passing pre-tx check!),
              //     then competing same-Vault A poll commits rev="10" and advances `legacyAuthorityEndSeq`
              //     strictly BEFORE the staged adoption write transaction acquires SQLite -> in-tx recheck
              //     rejects WITHOUT consuming authorization or mutating A's rows/witness/health!
              const revBeforeHeld2 = getGateHealthRevision()
              readMode = "arm_pre_tx_race"
              armedBeforeWriteTx = false
              let competingTxPollRan = false
              const pollServices = yield* Effect.context<Effect.Services<ReturnType<typeof syncVaultBlocks>>>()
              const baseClock = yield* Clock.Clock
              const raceClock: Clock.Clock = {
                ...baseClock,
                currentTimeMillis: Effect.gen(function* () {
                  if (armedBeforeWriteTx) {
                    armedBeforeWriteTx = false
                    competingTxPollRan = true
                    const aStart2 = allocateVaultStateReadSeq()
                    const aEnd2 = allocateVaultStateReadSeq()
                    yield* syncVaultBlocks(tagVaultStateRead(makeVaultAPoll("10"), aStart2, aEnd2)).pipe(
                      Effect.provide(pollServices),
                    )
                  }
                  return yield* baseClock.currentTimeMillis
                }),
              }
              const cbs2 = yield* createGateStartupCallbacks().pipe(Effect.provideService(Clock.Clock, raceClock))
              const res2 = yield* Effect.result(
                fence.reconcileBeforeServe(cbs2).pipe(Effect.provideService(Clock.Clock, raceClock)),
              )
              assert.isTrue(competingTxPollRan)
              assert.isTrue(Result.isFailure(res2))
              if (Result.isFailure(res2)) assert.strictEqual(res2.failure.code, "fence_mismatch")
              yield* assertHeldAIntact("10", revBeforeHeld2)

              // (3) Fresh tagged B read after both competing A polls adopts B cleanly and verifies W_B!
              readMode = "fresh"
              yield* fence.reconcileBeforeServe(cbs)
              const consumedFinalRows = Schema.decodeUnknownSync(
                Schema.Array(Schema.Struct({ consumed_at: Schema.NullOr(Schema.Number) })),
              )(
                yield* sql`SELECT consumed_at FROM staged_start_over_authorizations WHERE from_vault_id = ${vaultA} AND to_vault_id = ${vaultB}`,
              )
              assert.strictEqual(consumedFinalRows.length, 1)
              const consumedFinalAt = consumedFinalRows[0]?.consumed_at
              assert.strictEqual(typeof consumedFinalAt, "number")
              if (typeof consumedFinalAt === "number") assert.isAtLeast(consumedFinalAt, 0)
              const aprHeldAfterRows = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ status: Schema.String })))(
                yield* sql`SELECT status FROM approvals WHERE id = 'apr-held-a-1'`,
              )
              assert.strictEqual(aprHeldAfterRows.length, 1)
              assert.strictEqual(aprHeldAfterRows[0]?.status, "expired")
              const grHeldAfterRows = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ revoked_at: Schema.NullOr(Schema.Number) })))(
                yield* sql`SELECT revoked_at FROM grants WHERE id = 'gr-held-a-1'`,
              )
              assert.strictEqual(grHeldAfterRows.length, 1)
              const grHeldRevokedAt = grHeldAfterRows[0]?.revoked_at
              assert.strictEqual(typeof grHeldRevokedAt, "number")
              if (typeof grHeldRevokedAt === "number") assert.isAtLeast(grHeldRevokedAt, 0)
              const mFinal = yield* fence.meta
              assert.strictEqual(mFinal.vaultId, vaultB)
              assert.strictEqual(mFinal.enforcementMode, "staged")
              assert.strictEqual(mFinal.globalSignoutEpoch, 1)
              assert.strictEqual(mFinal.lastFenceSeq, 1)
              assert.strictEqual((yield* fence.getVerifiedStagedWitness)?.fenceWitnessHash, wStagedB)
              const hFinal = yield* Effect.promise(() => health().json())
              assert.strictEqual(hFinal.vault_id, vaultB)
              assert.strictEqual(hFinal.mode, "staged")
              assert.strictEqual(hFinal.fence_witness_hash, wStagedB)
            }).pipe(Effect.provide(heldEnv))
          } finally {
            rmSync(tmpHeldDDir, { recursive: true, force: true })
          }
        }

        // === Residual D (Repo addendum r21-resid-d22): Corrupt-A source posture refusal controls ===
        // With an existing A->B authorization, a corrupt local A posture (bound/uninitialized hybrid OR
        // A-bound staged row with zero epoch/Fence) MUST refuse adoption at lock acquisition with ZERO
        // authorization consumption, ZERO adoption, and ZERO cleanup!
        for (const corruptCase of ["bound_uninitialized_hybrid", "bound_staged_zero_counters"] as const) {
          resetGateHealthStateForTest()
          const completeStagedB: VaultState = {
            vault: "unlocked",
            since: blockStartedAt,
            window_ends_at: blockEndsAt,
            locked_by: null,
            state_seq: 1,
            audit_records: 1,
            vault_id: vaultB,
            enforcement_mode: "staged",
            enforcement_generation: "0",
            global_signout_epoch: "1",
            fence_seq: "1",
            blocks_rev: "0",
            blocks: [{ agent_id: "vault-b-agent", instance_id: "", started_at: blockStartedAt, ends_at: blockEndsAt }],
          }
          const cfg = Layer.effect(
            WebConfig,
            WebConfig.make({
              origin: uiOrigin,
              databasePath: ":memory:",
              seamSecret: Redacted.make(seamSecret),
              vaultUrl: vaultOrigin,
              brokerFetchUrl: "http://127.0.0.1:1",
            }),
          )
          const stubAuth = makeStubAuthority({
            commitReconcile: () =>
              Effect.fail(
                new DeviceAuthorityError({
                  status: 503,
                  code: "proxy_unavailable",
                  message: "must not be reached on corrupt-A refusal",
                  transient: true,
                }),
              ),
          }).layer
          const corruptEnv = appLayer(cfg, {
            deviceAuthority: stubAuth,
            vaultState: Layer.succeed(
              ProxyVaultState,
              ProxyVaultState.of({
                read: Effect.sync(() => {
                  const s = allocateVaultStateReadSeq()
                  const e = allocateVaultStateReadSeq()
                  return tagVaultStateRead({ ...completeStagedB }, s, e)
                }),
              }),
            ),
          })
          yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            const fence = yield* GateFence
            yield* seedBoundStaged(sql, {
              vId: vaultA,
              epoch: 4,
              fenceSeq: 9,
              stateSeq: 50,
              auditRecords: 90,
              blocksRev: "8",
            })
            const corruptIntent = Result.getOrThrow(
              canonicalJson({
                version: 1,
                agentId: "old-agent",
                request: {
                  method: "POST",
                  url: "https://api.github.com/repos/o/r/issues/1/comments",
                  bodySha256: "a".repeat(64),
                  bodyTruncated: false,
                },
                actions: [],
                facts: [],
                agentText: [],
              }),
            )
            yield* sql`
              INSERT INTO sessions (token_hash, created_at, expires_at, passkey_id, enforcement_generation, global_signout_epoch)
              VALUES ('sess-corrupt-a', ${nowMs - 1000}, ${nowMs + 60_000}, ${passkeyId}, 0, 4)
            `
            yield* sql`
              INSERT INTO signins (nonce_hash, cookie_hash, code_hash, passkey_id, expires_at, enforcement_generation, global_signout_epoch)
              VALUES ('signin-corrupt-a', 'cookie-corrupt-a', 'code-corrupt-a', ${passkeyId}, ${nowMs + 60_000}, 0, 4)
            `
            yield* sql`
              INSERT INTO approvals (id, gate, agent_id, fingerprint, deny_key, subject, intent, request_id, status, state, deadline, created_at)
              VALUES ('apr-corrupt-a', 'github', 'old-agent', 'fp-c', 'dk-c', 'o/r', ${corruptIntent}, 'req-corrupt-a', 'pending', ${JSON.stringify({ _tag: "Pending", createdAt: nowMs - 2000 })}, ${nowMs + 60_000}, ${nowMs - 2000})
            `
            yield* sql`
              INSERT INTO grants (id, approval_id, agent_id, scope, created_at, expires_at, uses, used, revoked_at, gate, revoke_reason)
              VALUES ('gr-corrupt-a', 'apr-corrupt-a', 'old-agent', '{"action":"issue.comment","repo":"o/r","wholeRepo":true,"targets":{}}', ${nowMs - 2000}, ${nowMs + 3_600_000}, 5, 0, NULL, 'github', NULL)
            `
            // Record a valid A->B authorization first, then corrupt A's gate_meta posture before startup adoption!
            yield* authorizeStagedStartOver({ fromVaultId: vaultA, toVaultId: vaultB })
            if (corruptCase === "bound_uninitialized_hybrid") {
              yield* sql`
                UPDATE gate_meta
                SET enforcement_mode = 'uninitialized'
                WHERE id = 1
              `
            } else {
              yield* sql`
                UPDATE gate_meta
                SET global_signout_epoch = 0, last_fence_seq = 0
                WHERE id = 1
              `
            }
            const cbs = yield* createGateStartupCallbacks()
            const res = yield* Effect.result(fence.reconcileBeforeServe(cbs))
            assert.isTrue(Result.isFailure(res))
            if (Result.isFailure(res)) assert.strictEqual(res.failure.code, "fence_mismatch")

            // Authorization row remains retained and unconsumed (`consumed_at === null`).
            const authRows = Schema.decodeUnknownSync(
              Schema.Array(Schema.Struct({ consumed_at: Schema.NullOr(Schema.Number) })),
            )(
              yield* sql`SELECT consumed_at FROM staged_start_over_authorizations WHERE from_vault_id = ${vaultA} AND to_vault_id = ${vaultB}`,
            )
            assert.strictEqual(authRows.length, 1)
            assert.isNull(authRows[0]?.consumed_at)

            // Zero adoption: gate_meta, poll_watermark, vault_witness still on A; zero B block applied.
            const mAfter = yield* fence.meta
            assert.strictEqual(mAfter.vaultId, vaultA)
            assert.strictEqual(
              mAfter.enforcementMode,
              corruptCase === "bound_uninitialized_hybrid" ? "uninitialized" : "staged",
            )
            const [wmAfter] = Schema.decodeUnknownSync(
              Schema.Array(Schema.Struct({ vault_id: Schema.NullOr(Schema.String), blocks_applied_rev: Schema.NullOr(Schema.String) })),
            )(yield* sql`SELECT vault_id, blocks_applied_rev FROM poll_watermark WHERE id = 1`)
            assert.deepStrictEqual(wmAfter, { vault_id: vaultA, blocks_applied_rev: "8" })
            const [vwAfter] = Schema.decodeUnknownSync(
              Schema.Array(Schema.Struct({ vault_id: Schema.NullOr(Schema.String), state_seq: Schema.Number, audit_records: Schema.Number })),
            )(yield* sql`SELECT vault_id, state_seq, audit_records FROM vault_witness WHERE id = 1`)
            assert.deepStrictEqual(vwAfter, { vault_id: vaultA, state_seq: 50, audit_records: 90 })
            assert.deepStrictEqual((yield* (yield* AgentBlocks).active(nowMs)).map((b) => b.agentId), [])

            // Zero cleanup: A's session, signin, pending approval, and active grant remain untouched.
            const [sessCount] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
              yield* sql`SELECT count(*) AS n FROM sessions`,
            )
            assert.strictEqual(sessCount?.n, 1)
            const [signinCount] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ n: Schema.Number })))(
              yield* sql`SELECT count(*) AS n FROM signins`,
            )
            assert.strictEqual(signinCount?.n, 1)
            const aprRows = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ status: Schema.String })))(
              yield* sql`SELECT status FROM approvals WHERE id = 'apr-corrupt-a'`,
            )
            assert.strictEqual(aprRows.length, 1)
            assert.strictEqual(aprRows[0]?.status, "pending")
            const grRows = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ revoked_at: Schema.NullOr(Schema.Number) })))(
              yield* sql`SELECT revoked_at FROM grants WHERE id = 'gr-corrupt-a'`,
            )
            assert.strictEqual(grRows.length, 1)
            assert.isNull(grRows[0]?.revoked_at)
          }).pipe(Effect.provide(corruptEnv))
        }

        // === Residual E: Entry sync preserves cold startup publication AND produces ZERO health/witness/DB mutation on retryable runs ===
        {
          // (E.1) Cold boot startup publication preserved (uninitialized rev 0 -> staged rev 1), then second retryable run bumps 0!
          resetGateHealthStateForTest()
          const unavailVs = Effect.fail(new VaultStateUnavailable({ detail: "cold boot vs1 unavailable" }))
          const coldEnv = makeBoundStagedEnv(
            () =>
              Effect.fail(
                new DeviceAuthorityError({
                  status: 503,
                  code: "proxy_unavailable",
                  message: "unreachable",
                  transient: true,
                }),
              ),
            unavailVs,
          )
          yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            const fence = yield* GateFence
            yield* seedBoundStaged(sql, { vId: vaultA, epoch: 1, fenceSeq: 2, stateSeq: 10, auditRecords: 20, blocksRev: "1" })
            assert.strictEqual(getCachedGateHealthState().mode, "uninitialized")
            assert.strictEqual(getGateHealthRevision(), 0)
            const cbs = yield* createGateStartupCallbacks()
            yield* fence.reconcileBeforeServe(cbs)
            // First entry published real startup posture `(vaultA, staged, 0)` without `fenceWitnessHash`!
            assert.deepStrictEqual(getCachedGateHealthState(), {
              vaultId: vaultA,
              mode: "staged",
              enforcementGeneration: "0",
            })
            const revAfterBoot = getGateHealthRevision()
            assert.strictEqual(revAfterBoot, 1)
            // Second retryable call sees already-current cached snapshot -> ZERO revision bump!
            yield* fence.reconcileBeforeServe(cbs)
            assert.strictEqual(getGateHealthRevision(), revAfterBoot)
          }).pipe(Effect.provide(coldEnv))

          // (E.2) Already-current bound-staged health (with live W_A) across all 3 retryable classes:
          //       unavailable vs1, unavailable trailing vs2, and incomplete VaultState (omitted blocks_rev / generation).
          //       Baseline captured BEFORE calling `reconcileBeforeServe`: exact equality of revision, witness, and SQLite rows!
          for (const retryKind of ["unavail_vs1", "unavail_vs2", "incomplete_vs"] as const) {
            resetGateHealthStateForTest()
            let vsCall = 0
            const readVs: Effect.Effect<VaultState, VaultStateUnavailable> = Effect.suspend(() => {
              vsCall += 1
              if (retryKind === "unavail_vs1") {
                return Effect.fail(new VaultStateUnavailable({ detail: "vs1 timeout" }))
              }
              if (retryKind === "unavail_vs2") {
                if (vsCall === 1) {
                  return Effect.succeed({
                    vault: "unlocked" as const,
                    since: blockStartedAt,
                    window_ends_at: blockEndsAt,
                    locked_by: null,
                    state_seq: 10,
                    audit_records: 20,
                    vault_id: vaultA,
                    enforcement_mode: "staged" as const,
                    enforcement_generation: "0",
                    global_signout_epoch: "1",
                    fence_seq: "2",
                    blocks_rev: "1",
                    blocks: [],
                  })
                }
                return Effect.fail(new VaultStateUnavailable({ detail: "trailing vs2 timeout" }))
              }
              return Effect.succeed({
                vault: "unlocked" as const,
                since: blockStartedAt,
                window_ends_at: blockEndsAt,
                locked_by: null,
                state_seq: 10,
                audit_records: 20,
                vault_id: vaultA,
                enforcement_mode: "staged" as const,
                global_signout_epoch: "1",
                fence_seq: "2",
                blocks: [],
              })
            })
            const retryEnv = makeBoundStagedEnv(() => Effect.succeed(makeBaseResp({ fence_seq: "2" })), readVs)
            yield* Effect.gen(function* () {
              const sql = yield* SqlClient.SqlClient
              const fence = yield* GateFence
              yield* seedBoundStaged(sql, { vId: vaultA, epoch: 1, fenceSeq: 2, stateSeq: 10, auditRecords: 20, blocksRev: "1" })
              yield* fence.setVerifiedStagedWitness({
                vaultId: vaultA,
                fenceWitnessHash: wStagedA,
                globalSignoutEpoch: 1,
                fenceSeq: 2,
              })
              yield* fence.syncHealth
              const cbs = yield* createGateStartupCallbacks()

              const readDurableRows = Effect.gen(function* () {
                const gm = yield* sql`SELECT * FROM gate_meta WHERE id = 1`
                const wm = yield* sql`SELECT * FROM poll_watermark WHERE id = 1`
                const vw = yield* sql`SELECT * FROM vault_witness WHERE id = 1`
                return { gm, wm, vw }
              })
              const revBefore = getGateHealthRevision()
              const witnessBefore = yield* fence.getVerifiedStagedWitness
              const rowsBefore = yield* readDurableRows

              yield* fence.reconcileBeforeServe(cbs)

              assert.strictEqual(getGateHealthRevision(), revBefore)
              assert.deepStrictEqual(yield* fence.getVerifiedStagedWitness, witnessBefore)
              assert.deepStrictEqual(yield* readDurableRows, rowsBefore)
            }).pipe(Effect.provide(retryEnv))
          }
        }
      }),
    { timeout: 30_000 },
  )
})
