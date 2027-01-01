/**
 * Gate enforcement fence, active generation metadata, commit ledger & watermarks,
 * Class 1 (`historic_decision`) and Class 2 (`live_publication`) external-witness
 * commit linearization, Schedule A/B/C generation-reset reconciliation, and
 * typed `DeviceAuthority` seam interface consumed from `proxy-devices.ts` at
 * merge boundary 2 (`wire-contract.md` §§2.1, 5.2, 5.3, 6.2).
 */
import { createHash } from "node:crypto"
import { DatabaseSync } from "node:sqlite"
import { canonicalJson } from "@scro/core"
import { Clock, Context, Deferred, Effect, Exit, Layer, Option, Redacted, Result, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { ApprovalSignals } from "./approvals/signals"
import { WebConfig } from "./config"
import { randomBase64Url, sha256Base64Url } from "./crypto"
import { bumpDurableAuthorityGen, withDurableAuthorityWrite } from "./durable-authority-epoch"
import {
  type DurableHealthRead,
  type GateHealthSnapshot,
  getCachedGateHealthState,
  getGateHealthRevision,
  registerDurableHealthReader,
  setGateHealthState,
} from "./health"
import { expectedCommitPurposeForOpKind, ProxyDevices, type ProxyDeviceError } from "./proxy-devices"
import {
  type CommitClass,
  commitChainGenesis,
  commitChainStep,
  deriveSeamSubkey,
  type EnforcementMode,
  isB16,
  isB32,
  isD0,
  isDPlus,
  isHex64,
  macPrefixes,
  normalizeChainPayloadSha256,
  parseStrictJsonObject,
  ProofReplayCache,
  apnsV1EffectDigest,
  pushApnsEffectDigest,
  pushSubscribeEffectDigest,
  pushWriteResultSha256,
  seamSubkeyLabels,
  sha256Hex,
  signinFinishEffectDigest,
  signinFinishResultSha256,
  type TerminalKind,
  verifyCanonicalMac,
} from "./device-proof"

const maxSeamPermitTtlS = 15n
const maxSafeBigInt = BigInt(Number.MAX_SAFE_INTEGER)

const parseExactD0 = (raw: string, label: string): Effect.Effect<number, FenceError> => {
  if (!isD0(raw)) {
    return Effect.fail(new FenceError({ status: 503, code: "fence_mismatch", message: `Invalid D0 counter ${label}.` }))
  }
  const big = BigInt(raw)
  if (big > maxSafeBigInt) {
    return Effect.fail(new FenceError({ status: 503, code: "fence_mismatch", message: `Counter ${label} exceeds safe integer range.` }))
  }
  return Effect.succeed(Number(big))
}

const parseExactDPlus = (raw: string, label: string): Effect.Effect<number, FenceError> => {
  if (!isDPlus(raw)) {
    return Effect.fail(new FenceError({ status: 503, code: "fence_mismatch", message: `Invalid D+ counter ${label}.` }))
  }
  const big = BigInt(raw)
  if (big > maxSafeBigInt) {
    return Effect.fail(new FenceError({ status: 503, code: "fence_mismatch", message: `Counter ${label} exceeds safe integer range.` }))
  }
  return Effect.succeed(Number(big))
}

const utcSeconds = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z")

export interface VerifiedStagedWitness {
  readonly vaultId: string
  readonly fenceWitnessHash: string
  readonly globalSignoutEpoch: number
  readonly fenceSeq: number
}

const buildGateHealthSnapshot = (
  meta: {
    readonly vaultId: string | null
    readonly enforcementMode: EnforcementMode
    readonly enforcementGeneration: number
    readonly globalSignoutEpoch?: number
    readonly lastFenceSeq?: number
    readonly pendingReconcileGeneration?: number
    readonly pendingInitialSetupGenesis?: boolean
    readonly initialGenesisFenceWitness?: string | null
  },
  stagedWitness?: VerifiedStagedWitness | null,
): GateHealthSnapshot | undefined => {
  if (
    meta.vaultId === null &&
    (meta.enforcementMode === "staged" || meta.enforcementMode === "enforced" || meta.enforcementMode === "reset_pending")
  ) {
    return undefined
  }
  // During `reset_pending` or `fenced`, reflect the durable reconciliation floor so `/api/health`
  // and `X-Scro-Admission-Ack` follow the pause floor and never regress below it or advertise `enforced`.
  const effectiveGen =
    meta.enforcementMode === "reset_pending" || meta.enforcementMode === "fenced"
      ? Math.max(meta.enforcementGeneration, meta.pendingReconcileGeneration ?? 0)
      : meta.enforcementGeneration
  let mode: EnforcementMode = meta.enforcementMode
  let fenceWitnessHash: string | undefined = undefined
  if (mode === "enforced" && meta.pendingInitialSetupGenesis === true) {
    if (
      meta.initialGenesisFenceWitness === null ||
      meta.initialGenesisFenceWitness === undefined ||
      !isHex64(meta.initialGenesisFenceWitness)
    ) {
      mode = "fenced"
    } else {
      fenceWitnessHash = meta.initialGenesisFenceWitness
    }
  } else if (mode === "staged" && meta.vaultId !== null) {
    if (
      stagedWitness !== undefined &&
      stagedWitness !== null &&
      isHex64(stagedWitness.fenceWitnessHash) &&
      stagedWitness.vaultId === meta.vaultId &&
      meta.globalSignoutEpoch !== undefined &&
      meta.lastFenceSeq !== undefined &&
      stagedWitness.globalSignoutEpoch === meta.globalSignoutEpoch &&
      stagedWitness.fenceSeq === meta.lastFenceSeq
    ) {
      fenceWitnessHash = stagedWitness.fenceWitnessHash
    }
  }
  return {
    vaultId: meta.vaultId,
    mode,
    enforcementGeneration: String(effectiveGen),
    ...(fenceWitnessHash === undefined ? {} : { fenceWitnessHash }),
  }
}

const sameGateHealthSnapshot = (a: GateHealthSnapshot, b: GateHealthSnapshot): boolean =>
  a.vaultId === b.vaultId &&
  a.mode === b.mode &&
  a.enforcementGeneration === b.enforcementGeneration &&
  a.fenceWitnessHash === b.fenceWitnessHash

const syncGateHealth = (
  meta: Parameters<typeof buildGateHealthSnapshot>[0],
  options?: {
    readonly expectedRevision?: number
    readonly verifiedIdentityTransition?: boolean
    readonly stagedWitness?: VerifiedStagedWitness | null
  },
): void => {
  const snapshot = buildGateHealthSnapshot(meta, options?.stagedWitness)
  if (snapshot === undefined) {
    return
  }
  try {
    setGateHealthState(snapshot, options)
  } catch {
    // Keep live monotonic health watermarks intact; sticky `fenced` and stale revisions fail closed.
  }
}

const deterministicB16 = (label: string, ...parts: ReadonlyArray<string>): string => {
  const h = createHash("sha256")
  h.update(label, "utf8")
  for (const part of parts) {
    h.update("\0", "utf8")
    h.update(part, "utf8")
  }
  return h.digest().subarray(0, 16).toString("base64url")
}

const refusalStatusFor = (code: string | null): number => {
  if (code === "session_ended" || code === "signout_epoch_stale") return 401
  if (code === "passkey_removed") return 403
  return 409
}

// ---------------------------------------------------------------------------
// Typed DeviceAuthority seam interface (implemented by proxy-devices.ts at boundary 2)
// ---------------------------------------------------------------------------

export class DeviceAuthorityError extends Schema.TaggedError<DeviceAuthorityError>()("DeviceAuthorityError", {
  status: Schema.Number,
  code: Schema.String,
  message: Schema.String,
  transient: Schema.Boolean,
}) {}

/** Terminal refusal codes verified against live unfenced Fence (never treated as transient). */
const terminalClass2RefusalCodes: ReadonlySet<string> = new Set([
  "device_revoked",
  "session_ended",
  "passkey_removed",
  "subscription_replaced",
  "enforcement_generation_mismatch",
])

export const isTerminalClass2Refusal = (error: DeviceAuthorityError): boolean =>
  !error.transient && terminalClass2RefusalCodes.has(error.code)

export interface VaultDeviceDecisionPayload {
  readonly v: 1
  readonly decision: "allow"
  readonly decision_id: string
  readonly device_id: string
  readonly device_revocation_version: string
  readonly enforcement_generation: string
  readonly expires_at_s: string
  readonly fence_seq: string
  readonly global_signout_epoch: string
  readonly passkey_id: string
  readonly purpose: string
  readonly request_digest: string
  readonly session_binding_id: string
  readonly session_hash: string
  readonly ui_origin: string
  readonly vault_id: string
  readonly vault_origin: string
}

/** Flat `VaultDeviceDecision` matching boundary-2 `proxy-devices.ts`. */
export interface VaultDeviceDecisionResponse extends VaultDeviceDecisionPayload {
  readonly mac: string
}

export interface PublicationAllowPayload {
  readonly v: 1
  readonly status: "allow_publish"
  readonly decision_id: string
  readonly device_id: string
  readonly device_revocation_version: string
  readonly enforcement_generation: string
  readonly fence_seq: string
  readonly global_signout_epoch: string
  readonly method: string
  readonly passkey_id: string
  readonly path_and_query: string
  readonly session_binding_id: string
  readonly session_hash: string
  readonly snapshot_sha256: string
  readonly vault_id: string
}

/** Flat `PublicationAllow` matching boundary-2 `proxy-devices.ts`. */
export interface PublicationAllowResponse extends PublicationAllowPayload {
  readonly mac: string
}

export interface Class2PublishAllowPayload {
  readonly v: 1
  readonly status: "allow_class2_publish"
  readonly purpose: "class2.publish"
  readonly commit_class: "live_publication"
  readonly commit_id: string
  readonly commit_seq: string
  readonly device_id: string
  readonly device_revocation_version: string
  readonly effect_digest: string
  readonly enforcement_generation: string
  readonly expires_at_s: string
  readonly fence_seq: string
  readonly global_signout_epoch: string
  readonly issued_at_s: string
  readonly op_kind: "signin.finish" | "push.subscribe" | "push.apns" | "push.apns_v1"
  readonly passkey_id: string
  readonly result_sha256: string
  readonly session_binding_id: string
  readonly session_hash: string
  readonly staged_row_id: string
  readonly staged_row_version: string
  readonly vault_id: string
}

/** Flat `Class2PublishAllow` matching boundary-2 `proxy-devices.ts`. */
export interface Class2PublishAllowResponse extends Class2PublishAllowPayload {
  readonly mac: string
}

export interface CommitAuthorizeReceiptPayload {
  readonly v: 1
  readonly status: "authorized"
  readonly auth_id: string
  readonly body_sha256: string
  readonly ceremony_id: string
  readonly commit_class: "historic_decision" | "live_publication"
  readonly commit_id: string
  readonly commit_seq: string
  readonly committed_fence_seq: string
  readonly current_witness_hash: string
  readonly device_id: string | null
  readonly device_revocation_version?: string
  readonly enforcement_generation: string
  readonly global_signout_epoch?: string
  readonly passkey_id: string
  readonly payload_sha256: string
  readonly purpose: string
  readonly relay_name: string | null
  readonly ui_origin: string
  readonly vault_id: string
  readonly vault_origin: string
  readonly approval_id?: string
  readonly vault_binding_id?: string | null
  readonly session_binding_id?: string
  readonly session_hash?: string
}

/** Flat `CommitAuthorizeReceipt` matching boundary-2 `proxy-devices.ts`. */
export interface CommitAuthorizeReceiptResponse extends CommitAuthorizeReceiptPayload {
  readonly mac: string
}

export interface TerminalGapPayload {
  readonly v: 1
  readonly commit_class: "historic_decision" | "live_publication"
  readonly commit_id: string
  readonly commit_seq: string
  readonly committed_fence_seq: string
  readonly enforcement_generation: string
  readonly terminal_kind: "terminal_gap_aborted" | "terminal_gap_rejected"
  readonly vault_id: string
}

/** Flat `TerminalGap` matching boundary-2 `proxy-devices.ts`. */
export interface TerminalGapResponse extends TerminalGapPayload {
  readonly proxy_gap_mac: string
}

export interface GenerationBoundaryPayload {
  readonly v: 1
  readonly boundary_commit_seq: string
  readonly committed_fence_seq: string
  readonly new_generation: string
  readonly prev_generation: string
  readonly prior_gc_floor_commit_seq: string
  readonly prior_gc_floor_digest_chain: string
  readonly vault_id: string
}

/** Flat `GenerationBoundary` matching boundary-2 `proxy-devices.ts`. */
export interface GenerationBoundaryResponse extends GenerationBoundaryPayload {
  readonly generation_boundary_mac: string
  readonly boundary_commit_id?: string
}

/** Signed provenance envelope for `POST /v1/devices/commit-abort-if-absent` terminal gaps (`proxy-devices.ts`). */
export interface CommitAbortProvenancePayload {
  readonly v: 1
  readonly vault_id: string
  readonly commit_id: string
  readonly commit_seq: string
  readonly commit_class: "historic_decision" | "live_publication"
  readonly status: "aborted_by_recovery" | "rejected"
  readonly already_existed: boolean
  readonly gap_enforcement_generation: string
  readonly current_enforcement_generation: string
  readonly current_fence_seq: string
  readonly current_witness_hash: string
  readonly request_nonce: string
  readonly terminal_gap_mac: string
}

export interface CommitAbortProvenanceResponse extends CommitAbortProvenancePayload {
  readonly provenance_mac: string
}

/** Exact `POST /v1/devices/commit-abort-if-absent` response matching boundary-2 `proxy-devices.ts`. */
export type CommitAbortOrAuthorizedResponse =
  | {
      readonly status: "authorized"
      readonly receipt: CommitAuthorizeReceiptResponse
      readonly redo_payload_json?: string | null
    }
  | {
      readonly status: "aborted_by_recovery" | "rejected"
      readonly already_existed: boolean
      readonly terminal_gap: TerminalGapResponse
      readonly provenance: CommitAbortProvenanceResponse
      readonly generation_boundaries?: ReadonlyArray<GenerationBoundaryResponse>
    }

export interface ReconcileUnackedHistoric {
  readonly commit_id: string
  readonly commit_seq: string
  readonly commit_class: "historic_decision"
  readonly committed_fence_seq: string
  readonly enforcement_generation: string
  readonly op_kind: string
  readonly passkey_id: string
  readonly device_id: string | null
  readonly payload_sha256: string | null
  readonly redo_payload_json: string | null
}

export interface ReconcileRetiredClass2 {
  readonly commit_id: string
  readonly commit_seq: string
  readonly commit_class: "live_publication"
  readonly committed_fence_seq: string
  readonly enforcement_generation: string
  readonly op_kind: string
  readonly payload_sha256: string | null
  readonly authority_retired: true
}

export interface ReconcilePendingAck {
  readonly commit_id: string
  readonly commit_seq: string
  readonly commit_class: string
  readonly enforcement_generation: string
  readonly gate_terminal_kind: string
  readonly payload_sha256: string | null
}

/** Exact `POST /v1/devices/commit-reconcile` response matching boundary-2 `proxy-devices.ts`. */
export interface CommitReconcileResponse {
  readonly ok: true
  readonly vault_id: string
  readonly enforcement_mode: EnforcementMode
  readonly enforcement_generation: string
  readonly global_signout_epoch: string
  readonly fence_seq: string
  readonly fence_witness_hash?: string
  readonly gc_floor_commit_seq: string
  readonly gc_floor_digest_chain: string
  readonly contiguous_acked_commit_seq: string
  readonly next_commit_seq?: string
  readonly unacked_class1_redos: ReadonlyArray<ReconcileUnackedHistoric>
  readonly unacked_terminal_gaps: ReadonlyArray<TerminalGapResponse>
  readonly retired_class2_entries: ReadonlyArray<ReconcileRetiredClass2>
  readonly generation_boundaries: ReadonlyArray<GenerationBoundaryResponse>
  readonly pending_acks: ReadonlyArray<ReconcilePendingAck>
  readonly all_acks_recorded: boolean
}

export interface RevocationEvent {
  readonly rev_seq: string
  readonly fence_seq: string
  readonly kind: "device_revoked" | "global_signout"
  readonly device_id: string | null
  readonly global_signout_epoch: string
  readonly occurred_at: string
}

export interface RevocationFeedResponse {
  readonly vault_id: string
  readonly enforcement_generation: string
  readonly global_signout_epoch: string
  readonly revocations: ReadonlyArray<RevocationEvent>
}

export interface CommitAckRequest {
  readonly vault_id: string
  readonly enforcement_generation: string
  readonly commit_id: string
  readonly commit_seq: string
  readonly commit_class: CommitClass
  readonly outcome: "applied" | "publication_refused" | "terminal_gap_integrated" | "boundary_integrated"
  readonly payload_sha256: string | null
}

/**
 * Seam client to Proxy's fetch listener (`/v1/devices/*`).
 * Shape-matched 1:1 with `ProxyDevices` (`proxy-devices.ts`, `r21-wire-and-relay`)
 * at merge boundary 2, and provided by inert fixtures in Gate unit tests.
 */
export class DeviceAuthority extends Context.Service<
  DeviceAuthority,
  {
    authorizeRequest(input: {
      readonly vault_id: string
      readonly enforcement_generation: string
      readonly device_id: string
      readonly device_revocation_version: string
      readonly global_signout_epoch: string
      readonly passkey_id: string
      readonly session_hash: string
      readonly session_binding_id: string
      readonly purpose: string
      readonly request_digest: string
      readonly proof_header?: string
    }): Effect.Effect<VaultDeviceDecisionResponse, DeviceAuthorityError>

    checkLive(input: {
      readonly vault_id: string
      readonly enforcement_generation: string
      readonly decision_id: string
      readonly device_id: string
      readonly device_revocation_version: string
      readonly global_signout_epoch: string
      readonly session_hash: string
      readonly session_binding_id: string
      readonly passkey_id: string
      readonly method: string
      readonly path_and_query: string
      readonly snapshot_sha256: string
    }): Effect.Effect<PublicationAllowResponse, DeviceAuthorityError>

    commitAuthorize(input: {
      readonly vault_id: string
      readonly enforcement_generation: string
      readonly commit_id: string
      readonly commit_class: "historic_decision" | "live_publication"
      readonly op_kind: string
      readonly relay_name: string | null
      readonly auth_id: string
      readonly ceremony_id: string
      readonly device_id: string
      readonly device_revocation_version: string
      readonly global_signout_epoch: string
      readonly passkey_id: string
      readonly purpose: string
      readonly body_sha256: string
      readonly payload_sha256: string
      readonly result_sha256?: string
      readonly redo_payload_json?: string
      readonly vault_binding_id?: string
      readonly session_binding_id?: string
      readonly session_hash?: string
      readonly session_expires_at?: string
      readonly ui_device_id?: string
      readonly ui_device_public_key?: string
      readonly ui_bind_nonce_hash?: string
      readonly proof_header?: string
      readonly signin_tx_binding_id?: string
      readonly handoff_binding_id?: string
      readonly request_body?: string
      readonly request_method?: string
      readonly request_path_and_query?: string
      readonly expires_at: string
    }): Effect.Effect<CommitAuthorizeReceiptResponse, DeviceAuthorityError>

    commitAuthorizeScopedDeny(input: {
      readonly vault_id: string
      readonly enforcement_generation: string
      readonly commit_id: string
      readonly auth_id: string
      readonly approval_id: string
      readonly ceremony_id: string
      readonly passkey_id: string
      readonly body_sha256: string
      readonly payload_sha256: string
      readonly redo_payload_json?: string
      readonly expires_at: string
    }): Effect.Effect<CommitAuthorizeReceiptResponse, DeviceAuthorityError>

    checkLiveCommit(input: {
      readonly vault_id: string
      readonly enforcement_generation: string
      readonly commit_id: string
      readonly commit_seq: string
      readonly commit_class: "live_publication"
      readonly op_kind: "signin.finish" | "push.subscribe" | "push.apns" | "push.apns_v1"
      readonly staged_row_id: string
      readonly staged_row_version: string
      readonly effect_digest: string
      readonly result_sha256: string
      readonly session_hash: string
      readonly session_binding_id: string
      readonly passkey_id: string
      readonly device_id: string
      readonly device_revocation_version: string
      readonly global_signout_epoch: string
    }): Effect.Effect<Class2PublishAllowResponse, DeviceAuthorityError>

    commitAcked(input: CommitAckRequest): Effect.Effect<
      {
        readonly ok: true
        readonly contiguous_acked_commit_seq: string
        readonly gc_floor_commit_seq: string
      },
      DeviceAuthorityError
    >

    commitAbortIfAbsent(input: {
      readonly vault_id: string
      readonly commit_id: string
      readonly commit_class: "historic_decision" | "live_publication"
      readonly op_kind: string
      readonly expected_receipt_generation: string
      readonly expected_current_generation: string
      readonly min_current_fence_seq?: string
      readonly expected_current_witness_hash?: string
      readonly expected_auth_id?: string
      readonly expected_body_sha256?: string
      readonly expected_ceremony_id?: string
      readonly expected_payload_sha256?: string
      readonly expected_device_id?: string | null
      readonly expected_passkey_id?: string
      readonly expected_approval_id?: string
    }): Effect.Effect<CommitAbortOrAuthorizedResponse, DeviceAuthorityError>

    commitResolveSeq1?(input: {
      readonly vault_id: string
      readonly commit_id: string
      readonly commit_class: "historic_decision" | "live_publication"
      readonly op_kind: string
      readonly expected_receipt_generation: string
      readonly expected_current_generation: string
      readonly mode: "lookup_only" | "abort_if_absent"
      readonly min_current_fence_seq?: string
      readonly expected_current_witness_hash?: string
      readonly expected_auth_id?: string
      readonly expected_body_sha256?: string
      readonly expected_ceremony_id?: string
      readonly expected_payload_sha256?: string
      readonly expected_device_id?: string | null
      readonly expected_passkey_id?: string
      readonly expected_approval_id?: string
    }): Effect.Effect<CommitAbortOrAuthorizedResponse, DeviceAuthorityError>

    commitReconcile(input: {
      readonly vault_id: string
      readonly gate_enforcement_generation: string
      readonly contiguous_terminal_seq: string
      readonly ledger_digest_at_gc_floor?: string
      readonly ledger_digest_at_contiguous: string
      readonly known_entries_above_gc_floor: ReadonlyArray<{
        readonly commit_seq: string
        readonly commit_id: string
        readonly enforcement_generation: string
        readonly commit_class: CommitClass
        readonly terminal_kind: TerminalKind
        readonly payload_sha256: string | null
        readonly proxy_fence_seq: string
      }>
      readonly last_rev_seq: string
    }): Effect.Effect<CommitReconcileResponse, DeviceAuthorityError>

    sessionEnd(input: {
      readonly vault_id: string
      readonly session_hash: string
      readonly device_id: string
    }): Effect.Effect<{ readonly ok: true }, DeviceAuthorityError>

    signoutEverywhere(input: {
      readonly vault_id: string
    }): Effect.Effect<{ readonly ok: true; readonly global_signout_epoch: string }, DeviceAuthorityError>

    revocations(afterSeq: string, limit?: number): Effect.Effect<RevocationFeedResponse, DeviceAuthorityError>
  }
>()("@scro/web/server/fence/DeviceAuthority") {
  /** Live production adapter bridging typed `ProxyDevices` (`proxy-devices.ts`) to `DeviceAuthority`. */
  static readonly fromProxyDevices = Layer.effect(
    DeviceAuthority,
    Effect.gen(function* () {
      const proxy = yield* ProxyDevices
      const mapErr = (err: ProxyDeviceError): DeviceAuthorityError =>
        new DeviceAuthorityError({
          status: err.status,
          code: err.code,
          message: err.detail,
          transient: err.transient,
        })
      return DeviceAuthority.of({
        authorizeRequest: (input) => proxy.authorizeRequest(input).pipe(Effect.mapError(mapErr)),
        checkLive: (input) => proxy.checkLive(input).pipe(Effect.mapError(mapErr)),
        commitAuthorize: (input) => proxy.commitAuthorize(input).pipe(Effect.mapError(mapErr)),
        commitAuthorizeScopedDeny: (input) => proxy.commitAuthorizeScopedDeny(input).pipe(Effect.mapError(mapErr)),
        checkLiveCommit: (input) => proxy.checkLiveCommit(input).pipe(Effect.mapError(mapErr)),
        commitAcked: (input) => proxy.commitAcked(input).pipe(Effect.mapError(mapErr)),
        commitAbortIfAbsent: (input) => proxy.commitAbortIfAbsent(input).pipe(Effect.mapError(mapErr)),
        commitResolveSeq1: (input) => proxy.commitResolveSeq1(input).pipe(Effect.mapError(mapErr)),
        commitReconcile: (input) => proxy.commitReconcile(input).pipe(Effect.mapError(mapErr)),
        sessionEnd: (input) => proxy.sessionEnd(input).pipe(Effect.mapError(mapErr)),
        signoutEverywhere: (input) => proxy.signoutEverywhere(input).pipe(Effect.mapError(mapErr)),
        revocations: (afterSeq, limit) => proxy.revocations(afterSeq, limit).pipe(Effect.mapError(mapErr)),
      })
    }),
  )
}

// ---------------------------------------------------------------------------
// Verified RelayAuthContext (X-Scro-Device-Auth / X-Scro-Scoped-Deny-Auth)
// ---------------------------------------------------------------------------

export interface RelayDeviceAuthPayload {
  readonly v: 1
  readonly auth_id: string
  readonly body_sha256: string
  readonly ceremony_id: string
  readonly challenge_digest: string
  readonly device_id: string
  readonly device_revocation_version: string
  readonly enforcement_generation: string
  readonly expires_at_s: string
  readonly global_signout_epoch: string
  readonly issued_at_s: string
  readonly passkey_id: string
  readonly purpose: string
  readonly relay_name: string
  readonly ui_origin: string
  readonly vault_binding_id: string | null
  readonly vault_id: string
  readonly vault_origin: string
}

export interface ScopedDenyAuthPayload {
  readonly v: 1
  readonly approval_id: string
  readonly auth_id: string
  readonly body_sha256: string
  readonly ceremony_id: string
  readonly challenge_digest: string
  readonly device_id: null
  readonly enforcement_generation: string
  readonly expires_at_s: string
  readonly issued_at_s: string
  readonly passkey_id: string
  readonly purpose: "relay.finish:approval.deny_scoped"
  readonly ui_origin: string
  readonly vault_id: string
  readonly vault_origin: string
}

export type VerifiedRelayAuth =
  | { readonly kind: "device_auth"; readonly payload: RelayDeviceAuthPayload; readonly rawBodySha256: string }
  | { readonly kind: "scoped_deny_auth"; readonly payload: ScopedDenyAuthPayload; readonly rawBodySha256: string }

/** Context service providing verified relay auth headers for `/v1/vault/*` finish calls. */
export class RelayAuthContext extends Context.Service<RelayAuthContext, VerifiedRelayAuth>()(
  "@scro/web/server/fence/RelayAuthContext",
) {}

/** Context service providing the 32-byte key for `__Host-scro-session` v2 cookie MACs. */
export class GateSessionKey extends Context.Service<GateSessionKey, Uint8Array>()(
  "@scro/web/server/fence/GateSessionKey",
) {
  static readonly layer = Layer.effect(
    GateSessionKey,
    Effect.gen(function* () {
      const config = yield* WebConfig
      const secret = config.seamSecret === undefined ? "" : Redacted.value(config.seamSecret)
      if (secret.length === 0) {
        return yield* new FenceError({
          status: 503,
          code: "seam_secret_missing",
          message: "SCRO_GATE_SEAM_SECRET is required for enforced session keys.",
        })
      }
      return deriveSeamSubkey(secret, seamSubkeyLabels.gateSession)
    }),
  )
}

/** Verifies an `X-Scro-Device-Auth` envelope (`{ payload, mac_b32 }` base64url JSON) against `seamSecret`, time, and expected bindings. */
export const verifyRelayDeviceAuthEnvelope = (input: {
  readonly seamSecret: string
  readonly payload: RelayDeviceAuthPayload
  readonly macB32: string
  readonly nowMs: number
  readonly expectedRelayName: string
  readonly expectedPurpose: string
  readonly expectedBodySha256: string
  readonly expectedUiOrigin: string
  readonly expectedVaultOrigin: string
  readonly expectedVaultId: string
  readonly expectedGeneration: string
}): boolean => {
  if (input.seamSecret.length === 0) return false
  const { payload } = input
  if (
    payload.v !== 1 ||
    !isB16(payload.auth_id) ||
    !isHex64(payload.body_sha256) ||
    !isB16(payload.ceremony_id) ||
    !isB32(payload.challenge_digest) ||
    !isB32(payload.device_id) ||
    !isDPlus(payload.device_revocation_version) ||
    !isDPlus(payload.enforcement_generation) ||
    !isDPlus(payload.global_signout_epoch) ||
    !isDPlus(payload.issued_at_s) ||
    !isDPlus(payload.expires_at_s) ||
    (payload.vault_binding_id !== null && !isB16(payload.vault_binding_id)) ||
    !isHex64(payload.vault_id)
  ) {
    return false
  }
  if (
    payload.relay_name !== input.expectedRelayName ||
    payload.purpose !== input.expectedPurpose ||
    payload.body_sha256 !== input.expectedBodySha256 ||
    payload.ui_origin !== input.expectedUiOrigin ||
    payload.vault_origin !== input.expectedVaultOrigin ||
    payload.vault_id !== input.expectedVaultId ||
    payload.enforcement_generation !== input.expectedGeneration
  ) {
    return false
  }
  const nowS = BigInt(Math.floor(input.nowMs / 1000))
  if (nowS >= BigInt(payload.expires_at_s)) return false
  const subkey = deriveSeamSubkey(input.seamSecret, seamSubkeyLabels.relayDeviceAuth)
  return verifyCanonicalMac(subkey, macPrefixes.relayDeviceAuth, payload, input.macB32)
}

/** Verifies an `X-Scro-Scoped-Deny-Auth` envelope (passkey-only, `device_id: null`). */
export const verifyScopedDenyAuthEnvelope = (input: {
  readonly seamSecret: string
  readonly payload: ScopedDenyAuthPayload
  readonly macB32: string
  readonly nowMs: number
  readonly expectedApprovalId: string
  readonly expectedBodySha256: string
  readonly expectedUiOrigin: string
  readonly expectedVaultOrigin: string
  readonly expectedVaultId: string
  readonly expectedGeneration: string
}): boolean => {
  if (input.seamSecret.length === 0) return false
  const { payload } = input
  if (
    payload.v !== 1 ||
    payload.device_id !== null ||
    payload.purpose !== "relay.finish:approval.deny_scoped" ||
    !isB16(payload.auth_id) ||
    !isHex64(payload.body_sha256) ||
    !isB16(payload.ceremony_id) ||
    !isB32(payload.challenge_digest) ||
    !isDPlus(payload.enforcement_generation) ||
    !isDPlus(payload.issued_at_s) ||
    !isDPlus(payload.expires_at_s) ||
    !isHex64(payload.vault_id)
  ) {
    return false
  }
  if (
    payload.approval_id !== input.expectedApprovalId ||
    payload.body_sha256 !== input.expectedBodySha256 ||
    payload.ui_origin !== input.expectedUiOrigin ||
    payload.vault_origin !== input.expectedVaultOrigin ||
    payload.vault_id !== input.expectedVaultId ||
    payload.enforcement_generation !== input.expectedGeneration
  ) {
    return false
  }
  const nowS = BigInt(Math.floor(input.nowMs / 1000))
  if (nowS >= BigInt(payload.expires_at_s)) return false
  const subkey = deriveSeamSubkey(input.seamSecret, seamSubkeyLabels.scopedDenyAuth)
  return verifyCanonicalMac(subkey, macPrefixes.scopedDenyAuth, payload, input.macB32)
}

// ---------------------------------------------------------------------------
// GateFence service: gate_meta, commit ledger, Class 1/2 linearization, reconcile
// ---------------------------------------------------------------------------

export interface GateMeta {
  readonly vaultId: string | null
  readonly enforcementMode: EnforcementMode
  readonly enforcementGeneration: number
  readonly globalSignoutEpoch: number
  readonly lastFenceSeq: number
  readonly lastRevSeq: number
  readonly pendingReconcileVaultId: string | null
  readonly pendingReconcileGeneration: number
  readonly pendingInitialSetupGenesis: boolean
  readonly initialGenesisFenceWitness: string | null
}

export class FenceError extends Schema.TaggedError<FenceError>()("FenceError", {
  status: Schema.Number,
  code: Schema.String,
  message: Schema.String,
}) {}

const GateMetaRow = Schema.Struct({
  vault_id: Schema.NullOr(Schema.String),
  enforcement_mode: Schema.Literals(["uninitialized", "staged", "enforced", "reset_pending", "fenced"]),
  enforcement_generation: Schema.Number,
  global_signout_epoch: Schema.Number,
  last_fence_seq: Schema.Number,
  last_rev_seq: Schema.Number,
  pending_reconcile_vault_id: Schema.NullOr(Schema.String),
  pending_reconcile_generation: Schema.Number,
  pending_initial_setup_genesis: Schema.Number,
  initial_genesis_fence_witness: Schema.NullOr(Schema.String),
})

const WatermarkRow = Schema.Struct({
  contiguous_terminal_seq: Schema.Number,
  applied_digest_chain: Schema.NullOr(Schema.String),
  gc_floor_commit_seq: Schema.Number,
})

const LedgerRow = Schema.Struct({
  commit_seq: Schema.Number,
  commit_id: Schema.String,
  enforcement_generation: Schema.Number,
  commit_class: Schema.Literals(["historic_decision", "live_publication", "generation_boundary"]),
  terminal_kind: Schema.Literals([
    "applied",
    "publication_refused",
    "terminal_gap_aborted",
    "terminal_gap_rejected",
    "generation_reset_boundary",
  ]),
  payload_sha256: Schema.NullOr(Schema.String),
  proxy_fence_seq: Schema.Number,
  proxy_gap_mac: Schema.NullOr(Schema.String),
  recorded_at: Schema.Number,
})

const PendingCommitRow = Schema.Struct({
  commit_id: Schema.String,
  target_scope: Schema.String,
  commit_class: Schema.Literals(["historic_decision", "live_publication"]),
  op_kind: Schema.String,
  auth_id: Schema.NullOr(Schema.String),
  body_sha256: Schema.NullOr(Schema.String),
  ceremony_id: Schema.NullOr(Schema.String),
  approval_id: Schema.NullOr(Schema.String),
  payload_json: Schema.String,
  payload_sha256: Schema.String,
  auth_token_hash: Schema.NullOr(Schema.String),
  device_id: Schema.NullOr(Schema.String),
  passkey_id: Schema.String,
  enforcement_generation: Schema.Number,
  state: Schema.Literals(["prepared", "committed", "staged_unpublished", "published", "publication_refused", "aborted"]),
  staged_row_id: Schema.NullOr(Schema.String),
  staged_row_version: Schema.Number,
  effect_digest: Schema.NullOr(Schema.String),
  result_sha256: Schema.NullOr(Schema.String),
  result_json: Schema.NullOr(Schema.String),
  refusal_code: Schema.NullOr(Schema.String),
  commit_seq: Schema.NullOr(Schema.Number),
  published_fence_seq: Schema.NullOr(Schema.Number),
  created_at: Schema.Number,
  expires_at: Schema.Number,
})

export interface Class1CommitInput<A, E, R> {
  readonly commitId?: string
  readonly targetScope: string
  readonly opKind: string
  readonly purpose: string
  readonly relayName: string
  readonly authId: string
  readonly bodySha256: string
  readonly payloadJson: string
  readonly payloadSha256: string
  readonly authTokenHash?: string | null
  readonly deviceId: string | null
  readonly deviceRevocationVersion?: string
  readonly globalSignoutEpoch?: string
  readonly passkeyId: string
  readonly ceremonyId: string
  readonly vaultBindingId?: string | null
  readonly approvalId?: string
  readonly scopedDeny?: boolean
  /** Approval IDs covered by this commit (single or group), checked atomically in Tx #1 against overlapping reservations. */
  readonly reservedApprovalIds?: ReadonlyArray<string>
  /** Live domain invariant check executed atomically inside Tx #1 before INSERT into pending_commits. */
  readonly validatePrepareInTx?: Effect.Effect<void, FenceError, R>
  readonly applyEffect: Effect.Effect<A, E, R>
  readonly serializeResult: (result: A) => string
  readonly deserializeResult: (json: string) => A
}

export interface Class2CommitInput<A> {
  readonly commitId?: string
  readonly targetScope: string
  readonly opKind: "signin.finish" | "push.subscribe" | "push.apns" | "push.apns_v1"
  readonly purpose: string
  readonly relayName: string | null
  readonly authId: string
  readonly bodySha256: string
  readonly payloadJson: string
  readonly effectDigest: string
  readonly resultSha256: string
  readonly deviceId: string
  readonly deviceRevocationVersion: string
  readonly globalSignoutEpoch: string
  readonly passkeyId: string
  readonly ceremonyId: string
  readonly vaultBindingId?: string | null
  readonly sessionBindingId: string
  readonly sessionHash: string
  readonly uiDeviceId?: string | null
  readonly uiDevicePublicKey?: string | null
  readonly uiBindNonceHash?: string | null
  readonly proofHeader?: string
  readonly signinTxBindingId?: string
  readonly handoffBindingId?: string
  readonly requestBody?: string
  readonly requestMethod?: string
  readonly requestPathAndQuery?: string
  /** Optional local precondition checked inside Tx #2 and Tx #3a (e.g. owning session is still published = 1). */
  readonly verifyLocalPrecondition?: Effect.Effect<boolean>
  /** Optional check used on lost-reply retry after `published` (`recheckPublishedClass2`). Defaults to `verifyLocalPrecondition` or `Effect.succeed(true)`. */
  readonly verifyLocalRowStillActive?: Effect.Effect<boolean>
  /** Optional cleanup used on lost-reply retry terminal refusal after `published`. */
  readonly deactivateLocalRow?: Effect.Effect<void>
  /** Tx #2: inserts the domain row strictly inactive (`published = 0` or `ordinary_eligible = 0, status = 'staged'`). */
  readonly stageRow: (stagedRowId: string) => Effect.Effect<void>
  /** Tx #3a: flips the exact staged row active and returns `true` iff `changes === 1`. */
  readonly activateStagedRow: (stagedRowId: string) => Effect.Effect<boolean>
  /** Tx #3b: deletes ONLY the staged domain row on proved terminal refusal. */
  readonly deleteStagedRow: (stagedRowId: string) => Effect.Effect<void>
  readonly result: A
  readonly serializeResult: (result: A) => string
}

export type PendingCommitRecord = typeof PendingCommitRow.Type

export interface HistoricRedoApplyResult {
  /** Replay-safe canonical JSON persisted to `pending_commits.result_json` inside the recovery transaction. */
  readonly resultJson?: string | null
  /** Approval IDs settled by the redo domain write; delivered strictly AFTER the enclosing SQLite transaction commits. */
  readonly wakeApprovalIds?: ReadonlyArray<string>
}

export interface ReconcileCallbacks {
  /** Materializes an unacknowledged Class 1 redo payload inside the atomic transaction. REQUIRED whenever any unapplied Class 1 redo exists — `reconcileBeforeServe` NEVER acknowledges an unapplied redo! */
  readonly applyHistoricRedo?: (
    entry: ReconcileUnackedHistoric,
  ) => Effect.Effect<HistoricRedoApplyResult | void, FenceError>
  /** Read-only preflight validator mirroring `applyHistoricRedo` materializability checks before Fence-first staged start-over consumes `(A -> B)`. */
  readonly validateHistoricRedo?: (entry: ReconcileUnackedHistoric) => Effect.Effect<void, FenceError>
  /** Custom recovery for a `staged_unpublished` row discovered at startup. When omitted, `activateStagedRow` + `deleteStagedRow` drive built-in `checkLiveCommit` -> Tx #3a/Tx #3b recovery. */
  readonly recoverStagedClass2?: (row: PendingCommitRecord) => Effect.Effect<void, FenceError>
  /** Optional Phase 4 stage + `check-live-commit` recovery for a current-generation `prepared` Class 2 commit whose Proxy receipt is `authorized`. When omitted, startup fails closed rather than inventing `publication_refused`. */
  readonly recoverPreparedClass2?: (
    row: PendingCommitRecord,
    receipt: CommitAuthorizeReceiptPayload,
  ) => Effect.Effect<void, FenceError>
  /** Activates a staged Class 2 domain row during built-in startup recovery Tx #3a (`changes === 1`). */
  readonly activateStagedRow?: (row: PendingCommitRecord) => Effect.Effect<boolean>
  /** Deletes a staged Class 2 domain row during built-in startup recovery Tx #3b or Schedule A retirement. */
  readonly deleteStagedRow?: (row: PendingCommitRecord) => Effect.Effect<void>
  /** Optional local precondition check for built-in startup recovery Tx #3a (e.g. owning session live for `push.*`). */
  readonly verifyStagedPrecondition?: (row: PendingCommitRecord) => Effect.Effect<boolean>
  /** Optional floor override when caller already knows Proxy's current GC floor before reconcile. */
  readonly knownGcFloorCommitSeq?: number
  /** Trusted current Fence generation anchor for prepared commit recovery (defaults to verified Proxy `commit-reconcile` generation). */
  readonly trustedCurrentGeneration?: number
  /** Minimum acceptable current Fence sequence for prepared commit recovery (defaults to verified Proxy `commit-reconcile` Fence sequence). */
  readonly minCurrentFenceSeq?: number
  /** Optional trusted current Fence witness hash for prepared commit recovery. */
  readonly expectedCurrentWitnessHash?: string
  /** Minimum reconciled generation required before reopening `reset_pending -> enforced` (used by online poller pause/resume). */
  readonly minTargetGeneration?: number
  /**
   * Optional Fence-first staged start-over adoption hook (wired in production by `createGateStartupCallbacks`):
   * when Gate holds versioned staged Vault A with an unconsumed operator authorization `A -> B`, fetches a fresh
   * complete authenticated `VaultState`, verifies Proxy B via `verifyEnforcedProxy` (`/v1/devices/commit-reconcile`),
   * and atomically consumes `(A -> B)` + runs cleanup + projects B's blocks + pins `gate_meta` to `reset_pending`
   * before `reconcileBeforeServe` completes reconciliation and reopens `'reset_pending' -> 'enforced'`.
   */
  readonly adoptStagedStartOver?: (
    verifyEnforcedProxy: (input: {
      readonly vaultId: string
      readonly expectedGeneration: number
      readonly minFenceSeq: number
    }) => Effect.Effect<{ readonly proxyGen: number; readonly proxyEpoch: number; readonly proxyFenceSeq: number }, FenceError>,
  ) => Effect.Effect<void, FenceError>
  /**
   * Optional initial paired first-setup adoption hook (wired in production by `createGateStartupCallbacks`):
   * strictly for a pristine unseeded Gate DB (`vault_id IS NULL`, zero prior Vault/session/approval/commit
   * history), verifies an authenticated Proxy/Fence generation-1 genesis with zero commit floor via
   * `/v1/devices/commit-reconcile`, atomically binds `gate_meta` in `reset_pending` (keeping protected
   * ingress closed), and hands off to normal `reconcileBeforeServe` to verify and reopen to `'enforced'`.
   */
  readonly adoptInitialEnforcedSetup?: (
    verifyInitialEnforcedGenesis: (input: {
      readonly vaultId: string
      readonly minFenceSeq: number
    }) => Effect.Effect<{ readonly proxyEpoch: number; readonly proxyFenceSeq: number; readonly fenceWitnessHash: string }, FenceError>,
  ) => Effect.Effect<void, FenceError>
  /**
   * Phase 1 retained-state same-Vault staged binding hook (v12 §2.2):
   * binds an unbound migrated retained DB (`gate_meta.vault_id IS NULL`, `vault_witness.vault_id = V`)
   * to `(V, staged, 0)` after coherent `(vs1 -> resp -> vs2)` verification and publishes ephemeral `W_staged`.
   */
  readonly bindRetainedStagedVault?: (
    helpers: RetainedStagedFenceHelpers,
  ) => Effect.Effect<{ readonly bound: boolean }, FenceError>
  /**
   * Staged continuity & Phase 2 retained same-Vault promotion hook (v12 §2.2 #4, §2.3):
   * on a bound-staged DB `(V, staged, 0)`, refreshes ephemeral `W_staged` (retiring gen-0 access on epoch advance)
   * OR atomically promotes `(V, staged, 0) -> (V, reset_pending, 1, 1, NULL)` for `(1, NULL) -> (1, W)` reopen.
   */
  readonly reconcileRetainedStaged?: (
    helpers: RetainedStagedFenceHelpers,
  ) => Effect.Effect<{ readonly outcome: "noop" | "staged_refreshed" | "promoted" | "fenced" }, FenceError>
}

export interface RetainedStagedFenceHelpers {
  readonly commitReconcile: (input: {
    readonly vaultId: string
    readonly lastRevSeq: number
  }) => Effect.Effect<CommitReconcileResponse, DeviceAuthorityError>
  readonly verifyZeroAllocationEnforcedGenesis: (input: {
    readonly resp: CommitReconcileResponse
    readonly vaultId: string
    readonly minFenceSeq: number
    readonly minEpoch: number
  }) =>
    | {
        readonly ok: true
        readonly proxyEpoch: number
        readonly proxyFenceSeq: number
        readonly fenceWitnessHash: string
      }
    | {
        readonly ok: false
        readonly stickyFence: boolean
        readonly code: string
        readonly message: string
      }
  readonly setVerifiedStagedWitness: (w: VerifiedStagedWitness | null) => Effect.Effect<void>
  readonly publishPauseFloor: (vaultId: string, minGeneration: number) => Effect.Effect<void>
  readonly publishFencedHealth: (m: {
    readonly vaultId: string | null
    readonly enforcementGeneration: number
    readonly pendingReconcileGeneration?: number
  }) => Effect.Effect<void>
  readonly syncHealth: Effect.Effect<void>
  readonly failFence: (code: string, message: string) => FenceError
}

const isRecordObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v)

const isStringArray = (v: unknown): v is ReadonlyArray<string> =>
  Array.isArray(v) && v.every((item) => typeof item === "string")

const parseStringArrayJson = (raw: string): ReadonlyArray<string> | undefined => {
  try {
    const parsed: unknown = JSON.parse(raw)
    return isStringArray(parsed) ? parsed : undefined
  } catch {
    return undefined
  }
}

const verifyClass2ResultJson = (
  opKind: "signin.finish" | "push.subscribe" | "push.apns" | "push.apns_v1",
  resultJson: string,
  expectedResultSha256: string,
): boolean => {
  const parsed = parseStrictJsonObject(resultJson)
  if (parsed === undefined) return false
  if (opKind === "signin.finish") {
    if (parsed.ok !== true || !isRecordObj(parsed.sessionBinding)) return false
    const sb = parsed.sessionBinding
    if (
      typeof sb.device_id !== "string" ||
      typeof sb.device_revocation_version !== "string" ||
      typeof sb.enforcement_generation !== "string" ||
      typeof sb.gate_binding_id !== "string" ||
      typeof sb.global_signout_epoch !== "string" ||
      typeof sb.ui_device_id !== "string" ||
      typeof sb.vault_id !== "string"
    ) {
      return false
    }
    return (
      signinFinishResultSha256({
        device_id: sb.device_id,
        device_revocation_version: sb.device_revocation_version,
        enforcement_generation: sb.enforcement_generation,
        gate_binding_id: sb.gate_binding_id,
        global_signout_epoch: sb.global_signout_epoch,
        ui_device_id: sb.ui_device_id,
        vault_id: sb.vault_id,
      }) === expectedResultSha256
    )
  }
  if (opKind === "push.apns_v1") {
    if (parsed.state !== "committed") return false
    if (isRecordObj(parsed.registration)) {
      const reg = parsed.registration
      if (
        typeof reg.registration_id !== "string" ||
        reg.registration_id.length === 0 ||
        typeof reg.registration_revision !== "string" ||
        !isDPlus(reg.registration_revision)
      ) {
        return false
      }
      return (
        pushWriteResultSha256({
          subscription_id: reg.registration_id,
          subscription_revision: reg.registration_revision,
        }) === expectedResultSha256
      )
    }
    if (
      typeof parsed.recovery_id === "string" &&
      typeof parsed.registration_id === "string" &&
      typeof parsed.registration_revision === "string" &&
      isDPlus(parsed.registration_revision)
    ) {
      return (
        pushWriteResultSha256({
          subscription_id: parsed.registration_id,
          subscription_revision: parsed.registration_revision,
        }) === expectedResultSha256
      )
    }
    return false
  }
  if (
    typeof parsed.subscription_id !== "string" ||
    parsed.subscription_id.length === 0 ||
    typeof parsed.subscription_revision !== "string" ||
    !isDPlus(parsed.subscription_revision) ||
    !isStringArray(parsed.muted)
  ) {
    return false
  }
  if (opKind === "push.subscribe") {
    if (parsed.ok !== true) return false
  } else {
    if (typeof parsed.id !== "string" || parsed.id.length === 0) return false
  }
  return (
    pushWriteResultSha256({
      subscription_id: parsed.subscription_id,
      subscription_revision: parsed.subscription_revision,
    }) === expectedResultSha256
  )
}

const resultsMatchStoredClass2 = (
  _opKind: "signin.finish" | "push.subscribe" | "push.apns" | "push.apns_v1",
  callerResultJson: string,
  storedResultJson: string,
): boolean => {
  const caller = parseStrictJsonObject(callerResultJson)
  const stored = parseStrictJsonObject(storedResultJson)
  if (caller === undefined || stored === undefined) return false
  const cCanon = Result.getOrUndefined(canonicalJson(caller))
  const sCanon = Result.getOrUndefined(canonicalJson(stored))
  return cCanon !== undefined && cCanon === sCanon
}

interface StagedPushResultSource {
  readonly device_key: string | null
  readonly subscription_id: string | null
  readonly subscription_revision: number
  readonly muted: string
}

const reconstructStagedClass2ResultJson = (
  vaultId: string,
  opKind: "signin.finish" | "push.subscribe" | "push.apns" | "push.apns_v1",
  row: PendingCommitRecord,
  parsedPayload: Record<string, unknown>,
  stagedPush?: StagedPushResultSource,
): string | undefined => {
  if (row.result_sha256 === null) return undefined
  if (row.result_json !== null) {
    return verifyClass2ResultJson(opKind, row.result_json, row.result_sha256) ? row.result_json : undefined
  }
  if (opKind === "signin.finish") {
    const deviceId =
      typeof parsedPayload.device_id === "string" && parsedPayload.device_id.length > 0
        ? parsedPayload.device_id
        : row.device_id
    const drv = typeof parsedPayload.device_revocation_version === "string" ? parsedPayload.device_revocation_version : undefined
    const gateBindingId =
      typeof parsedPayload.gate_binding_id === "string"
        ? parsedPayload.gate_binding_id
        : typeof parsedPayload.session_binding_id === "string"
          ? parsedPayload.session_binding_id
          : undefined
    const epoch = typeof parsedPayload.global_signout_epoch === "string" ? parsedPayload.global_signout_epoch : undefined
    const uiDeviceId = typeof parsedPayload.ui_device_id === "string" ? parsedPayload.ui_device_id : undefined
    if (
      deviceId === null ||
      drv === undefined ||
      gateBindingId === undefined ||
      epoch === undefined ||
      uiDeviceId === undefined
    ) {
      return undefined
    }
    const sessionBinding = {
      device_id: deviceId,
      device_revocation_version: drv,
      enforcement_generation: String(row.enforcement_generation),
      gate_binding_id: gateBindingId,
      global_signout_epoch: epoch,
      ui_device_id: uiDeviceId,
      vault_id: vaultId,
    }
    if (signinFinishResultSha256(sessionBinding) !== row.result_sha256) return undefined
    return Result.getOrUndefined(canonicalJson({ ok: true, sessionBinding }))
  }
  // Authoritative operation-specific push result reconstruction (Web Push: {ok, subscription_id, subscription_revision, muted};
  // APNs: {id, subscription_id, subscription_revision, muted}) verified against both staged SQLite row and signed result_sha256!
  const subscriptionId = typeof parsedPayload.subscription_id === "string" ? parsedPayload.subscription_id : undefined
  const rawRev = parsedPayload.subscription_revision
  const subscriptionRevision =
    typeof rawRev === "string" ? rawRev : typeof rawRev === "number" ? String(rawRev) : undefined
  if (subscriptionId === undefined || subscriptionRevision === undefined) return undefined
  if (stagedPush === undefined) return undefined
  if (
    (stagedPush.subscription_id !== null && stagedPush.subscription_id !== subscriptionId) ||
    String(stagedPush.subscription_revision) !== subscriptionRevision
  ) {
    return undefined
  }
  const stagedMuted = parseStringArrayJson(stagedPush.muted)
  if (stagedMuted === undefined) return undefined
  if (parsedPayload.muted !== undefined) {
    if (!isStringArray(parsedPayload.muted)) return undefined
    const pMutedCanon = Result.getOrUndefined(canonicalJson(parsedPayload.muted))
    const sMutedCanon = Result.getOrUndefined(canonicalJson(stagedMuted))
    if (pMutedCanon === undefined || pMutedCanon !== sMutedCanon) return undefined
  }
  const reconstructed =
    opKind === "push.subscribe"
      ? Result.getOrUndefined(
          canonicalJson({
            ok: true,
            subscription_id: subscriptionId,
            subscription_revision: subscriptionRevision,
            muted: stagedMuted,
          }),
        )
      : (() => {
          if (stagedPush.device_key === null || stagedPush.device_key.length === 0) return undefined
          const derivedId = sha256Base64Url(stagedPush.device_key)
          if (parsedPayload.id !== undefined && parsedPayload.id !== derivedId) return undefined
          return Result.getOrUndefined(
            canonicalJson({
              id: derivedId,
              subscription_id: subscriptionId,
              subscription_revision: subscriptionRevision,
              muted: stagedMuted,
            }),
          )
        })()
  if (reconstructed === undefined) return undefined
  return verifyClass2ResultJson(opKind, reconstructed, row.result_sha256) ? reconstructed : undefined
}

const recomputeStagedClass2EffectDigest = (
  opKind: "signin.finish" | "push.subscribe" | "push.apns" | "push.apns_v1",
  row: PendingCommitRecord,
  parsedPayload: Readonly<Record<string, unknown>>,
): string | undefined => {
  if (parsedPayload.op_kind !== undefined && parsedPayload.op_kind !== opKind) return undefined
  if (parsedPayload.device_id !== undefined && parsedPayload.device_id !== row.device_id) return undefined
  if (parsedPayload.passkey_id !== undefined && parsedPayload.passkey_id !== row.passkey_id) return undefined
  const deviceId = isRecordWithString(parsedPayload, "device_id") ?? row.device_id
  const passkeyId = isRecordWithString(parsedPayload, "passkey_id") ?? row.passkey_id
  const sessionHash = isRecordWithString(parsedPayload, "session_hash")
  if (deviceId === null || deviceId.length === 0 || passkeyId.length === 0 || sessionHash === undefined || sessionHash.length === 0) {
    return undefined
  }
  if (opKind === "signin.finish") {
    const gateBindingId =
      isRecordWithString(parsedPayload, "gate_binding_id") ?? isRecordWithString(parsedPayload, "session_binding_id")
    const uiDeviceId = isRecordWithString(parsedPayload, "ui_device_id")
    if (
      gateBindingId === undefined ||
      gateBindingId.length === 0 ||
      uiDeviceId === undefined ||
      uiDeviceId.length === 0 ||
      (parsedPayload.gate_binding_id !== undefined &&
        parsedPayload.session_binding_id !== undefined &&
        parsedPayload.gate_binding_id !== parsedPayload.session_binding_id)
    ) {
      return undefined
    }
    return signinFinishEffectDigest({
      device_id: deviceId,
      gate_binding_id: gateBindingId,
      passkey_id: passkeyId,
      session_hash: sessionHash,
      ui_device_id: uiDeviceId,
    })
  }
  const destinationSha256 = isRecordWithString(parsedPayload, "destination_sha256")
  const sessionBindingId = isRecordWithString(parsedPayload, "session_binding_id")
  const subscriptionId = isRecordWithString(parsedPayload, "subscription_id")
  const rawRev = parsedPayload.subscription_revision
  const subscriptionRevision =
    typeof rawRev === "string" ? rawRev : typeof rawRev === "number" ? String(rawRev) : undefined
  if (
    destinationSha256 === undefined ||
    destinationSha256.length === 0 ||
    sessionBindingId === undefined ||
    sessionBindingId.length === 0 ||
    subscriptionId === undefined ||
    subscriptionId.length === 0 ||
    subscriptionRevision === undefined ||
    !isDPlus(subscriptionRevision)
  ) {
    return undefined
  }
  if (opKind === "push.subscribe") {
    return pushSubscribeEffectDigest({
      destination_sha256: destinationSha256,
      device_id: deviceId,
      passkey_id: passkeyId,
      session_binding_id: sessionBindingId,
      session_hash: sessionHash,
      subscription_id: subscriptionId,
      subscription_revision: subscriptionRevision,
    })
  }
  if (opKind === "push.apns_v1") {
    const operation = isRecordWithString(parsedPayload, "operation")
    const pairingId = isRecordWithString(parsedPayload, "pairing_id")
    const recipientFp = isRecordWithString(parsedPayload, "recipient_fingerprint")
    if (
      (operation !== "create" && operation !== "upgrade" && operation !== "refresh" && operation !== "recover") ||
      pairingId === undefined ||
      recipientFp === undefined
    ) {
      return undefined
    }
    const rawExpV1 = parsedPayload.relay_expires_at
    const relayExpiresAtV1 =
      typeof rawExpV1 === "string" && rawExpV1.length > 0
        ? rawExpV1
        : typeof rawExpV1 === "number" && Number.isSafeInteger(rawExpV1)
          ? String(rawExpV1)
          : undefined
    return apnsV1EffectDigest({
      destination_sha256: destinationSha256,
      device_id: deviceId,
      operation,
      pairing_id: pairingId,
      passkey_id: passkeyId,
      recipient_fingerprint: recipientFp,
      ...(relayExpiresAtV1 === undefined ? {} : { relay_expires_at: relayExpiresAtV1 }),
      session_binding_id: sessionBindingId,
      session_hash: sessionHash,
      subscription_id: subscriptionId,
      subscription_revision: subscriptionRevision,
    })
  }
  const rawExp = parsedPayload.relay_expires_at
  const relayExpiresAt =
    typeof rawExp === "string" && rawExp.length > 0
      ? rawExp
      : typeof rawExp === "number" && Number.isSafeInteger(rawExp)
        ? String(rawExp)
        : undefined
  if (relayExpiresAt === undefined) return undefined
  return pushApnsEffectDigest({
    destination_sha256: destinationSha256,
    device_id: deviceId,
    passkey_id: passkeyId,
    relay_expires_at: relayExpiresAt,
    session_binding_id: sessionBindingId,
    session_hash: sessionHash,
    subscription_id: subscriptionId,
    subscription_revision: subscriptionRevision,
  })
}

const verifyZeroAllocationGenesis = (input: {
  readonly resp: CommitReconcileResponse
  readonly vaultId: string
  readonly minFenceSeq: number
  readonly exactEpoch?: number
  readonly minEpoch?: number
}):
  | {
      readonly ok: true
      readonly proxyEpoch: number
      readonly proxyFenceSeq: number
      readonly fenceWitnessHash: string
    }
  | {
      readonly ok: false
      readonly stickyFence: boolean
      readonly code: string
      readonly message: string
    } => {
  const { resp, vaultId, minFenceSeq } = input
  if (resp.vault_id !== vaultId) {
    return {
      ok: false,
      stickyFence: true,
      code: "fence_mismatch",
      message: "Proxy commit-reconcile vault_id disagrees with target initial-setup Vault.",
    }
  }
  if (resp.enforcement_mode !== "enforced") {
    return {
      ok: false,
      stickyFence: false,
      code: "fence_mismatch",
      message: `Proxy commit-reconcile is not in enforced mode (${resp.enforcement_mode}) for initial setup.`,
    }
  }
  if (resp.next_commit_seq === undefined || resp.fence_witness_hash === undefined) {
    return {
      ok: false,
      stickyFence: false,
      code: "fence_mismatch",
      message: "Proxy commit-reconcile lacks required genesis next_commit_seq or fence_witness_hash.",
    }
  }
  if (
    !isDPlus(resp.enforcement_generation) ||
    !isDPlus(resp.global_signout_epoch) ||
    !isDPlus(resp.fence_seq) ||
    !isD0(resp.gc_floor_commit_seq) ||
    !isD0(resp.contiguous_acked_commit_seq) ||
    !isDPlus(resp.next_commit_seq) ||
    !isHex64(resp.fence_witness_hash)
  ) {
    return {
      ok: false,
      stickyFence: true,
      code: "fence_mismatch",
      message: "Proxy commit-reconcile returned non-canonical genesis counters or fence_witness_hash.",
    }
  }
  const genBig = BigInt(resp.enforcement_generation)
  const epochBig = BigInt(resp.global_signout_epoch)
  const fenceBig = BigInt(resp.fence_seq)
  const gcFloorBig = BigInt(resp.gc_floor_commit_seq)
  const contigAckedBig = BigInt(resp.contiguous_acked_commit_seq)
  const nextSeqBig = BigInt(resp.next_commit_seq)
  if (
    genBig > maxSafeBigInt ||
    epochBig > maxSafeBigInt ||
    fenceBig > maxSafeBigInt ||
    gcFloorBig > maxSafeBigInt ||
    contigAckedBig > maxSafeBigInt ||
    nextSeqBig > maxSafeBigInt
  ) {
    return {
      ok: false,
      stickyFence: true,
      code: "fence_mismatch",
      message: "Proxy commit-reconcile genesis counter exceeds safe integer range.",
    }
  }
  const proxyGen = Number(genBig)
  const proxyEpoch = Number(epochBig)
  const proxyFenceSeq = Number(fenceBig)
  const gcFloorSeq = Number(gcFloorBig)
  const contigAcked = Number(contigAckedBig)
  const nextCommitSeq = Number(nextSeqBig)
  if (input.exactEpoch !== undefined) {
    if (proxyGen !== 1 || proxyEpoch !== input.exactEpoch) {
      return {
        ok: false,
        stickyFence: true,
        code: "gate_db_rollback_detected",
        message: `Initial setup requires generation-1 epoch-${input.exactEpoch} genesis; Proxy reported generation ${proxyGen}, epoch ${proxyEpoch}.`,
      }
    }
  } else {
    if (proxyGen !== 1) {
      return {
        ok: false,
        stickyFence: true,
        code: "gate_db_rollback_detected",
        message: `Initial setup requires generation-1 genesis; Proxy reported generation ${proxyGen}, epoch ${proxyEpoch}.`,
      }
    }
    const minRequiredEpoch = Math.max(1, input.minEpoch ?? 1)
    if (proxyEpoch < minRequiredEpoch) {
      return {
        ok: false,
        stickyFence: true,
        code: "proxy_rollback_detected",
        message: `Proxy commit-reconcile global_signout_epoch ${proxyEpoch} lags behind required floor ${minRequiredEpoch}.`,
      }
    }
  }
  const genesisDigest = commitChainGenesis(vaultId)
  if (
    nextCommitSeq !== 1 ||
    gcFloorSeq !== 0 ||
    contigAcked !== 0 ||
    resp.gc_floor_digest_chain !== genesisDigest ||
    resp.generation_boundaries.length !== 0 ||
    resp.unacked_class1_redos.length !== 0 ||
    resp.unacked_terminal_gaps.length !== 0 ||
    resp.retired_class2_entries.length !== 0 ||
    resp.pending_acks.length !== 0 ||
    !resp.all_acks_recorded
  ) {
    return {
      ok: false,
      stickyFence: true,
      code: "gate_db_rollback_detected",
      message: `Proxy commit-reconcile does not prove a zero-allocation generation-1 genesis (next_commit_seq=${resp.next_commit_seq}).`,
    }
  }
  const minRequiredFence = Math.max(1, minFenceSeq)
  if (proxyFenceSeq < minRequiredFence) {
    return {
      ok: false,
      stickyFence: true,
      code: "proxy_rollback_detected",
      message: `Proxy commit-reconcile fence_seq ${proxyFenceSeq} lags behind required floor ${minRequiredFence}.`,
    }
  }
  return {
    ok: true,
    proxyEpoch,
    proxyFenceSeq,
    fenceWitnessHash: resp.fence_witness_hash,
  }
}

const isRecordWithString = (obj: Readonly<Record<string, unknown>>, key: string): string | undefined => {
  const val = obj[key]
  return typeof val === "string" ? val : undefined
}

const extractReservedApprovalIds = (
  targetScope: string,
  approvalId: string | null,
  opKind?: string,
  payloadJson?: string,
): ReadonlyArray<string> => {
  const ids = new Set<string>()
  if (approvalId !== null && approvalId.length > 0) ids.add(approvalId)
  if (targetScope.startsWith("approval:")) {
    const id = targetScope.slice("approval:".length)
    if (id.length > 0) ids.add(id)
  } else if (targetScope.startsWith("approvals:")) {
    for (const part of targetScope.slice("approvals:".length).split(",")) {
      if (part.length > 0) ids.add(part)
    }
  }
  if ((opKind === "bundle_template.finish" || opKind === "bundle_activate.finish") && typeof payloadJson === "string") {
    try {
      const parsed: unknown = JSON.parse(payloadJson)
      if (typeof parsed === "object" && parsed !== null && "replaces_approval_ids" in parsed) {
        const list = parsed.replaces_approval_ids
        if (Array.isArray(list)) {
          for (const item of list) {
            if (typeof item === "string" && item.length > 0) ids.add(item)
          }
        }
      }
    } catch {
      // Malformed payload is handled fail-closed elsewhere; leave extracted set unchanged here.
    }
  }
  return [...ids]
}

/**
 * Consumes any `deferred_block_narrowings` recorded for approvals released by an
 * aborted Class 1 reservation inside the same SQLite transaction that marks
 * `pending_commits.state = 'aborted'`, denying still-pending rows immediately so
 * they cannot become eligible for settlement or approval after a block lifts (C226).
 */
const consumeDeferredBlockNarrowingsOnAbortInTx = (
  sql: SqlClient.SqlClient,
  targetScope: string,
  approvalId: string | null,
  nowMs: number,
  opKind?: string,
  payloadJson?: string,
) =>
  Effect.gen(function* () {
    const ids = extractReservedApprovalIds(targetScope, approvalId, opKind, payloadJson)
    const deniedIds: Array<string> = []
    for (const id of ids) {
      const deferred = yield* sql`SELECT reason FROM deferred_block_narrowings WHERE approval_id = ${id} LIMIT 1`.pipe(
        Effect.orDie,
      )
      if (deferred.length === 0) continue
      const otherActive = yield* Schema.decodeUnknownEffect(
        Schema.Array(
          Schema.Struct({
            target_scope: Schema.String,
            approval_id: Schema.NullOr(Schema.String),
            op_kind: Schema.String,
            payload_json: Schema.String,
          }),
        ),
      )(
        yield* sql`
          SELECT target_scope, approval_id, op_kind, payload_json
          FROM pending_commits
          WHERE state IN ('prepared', 'staged_unpublished')
            AND (
              approval_id = ${id}
              OR target_scope = ${`approval:${id}`}
              OR (target_scope LIKE 'approvals:%' AND instr(',' || substr(target_scope, 11) || ',', ',' || ${id} || ',') > 0)
              OR op_kind IN ('bundle_template.finish', 'bundle_activate.finish')
            )
        `.pipe(Effect.orDie),
      ).pipe(Effect.orDie)
      const stillReserved = otherActive.some((r) => {
        if (r.approval_id === id || r.target_scope === `approval:${id}`) return true
        if (r.target_scope.startsWith("approvals:") && r.target_scope.slice("approvals:".length).split(",").includes(id)) {
          return true
        }
        if (r.op_kind === "bundle_template.finish" || r.op_kind === "bundle_activate.finish") {
          try {
            const parsed: unknown = JSON.parse(r.payload_json)
            if (typeof parsed === "object" && parsed !== null && "replaces_approval_ids" in parsed) {
              const list = parsed.replaces_approval_ids
              if (Array.isArray(list) && list.includes(id)) return true
            }
          } catch {
            return true
          }
        }
        return false
      })
      if (stillReserved) continue
      yield* sql`DELETE FROM deferred_block_narrowings WHERE approval_id = ${id}`.pipe(Effect.orDie)
      const rows = yield* Schema.decodeUnknownEffect(
        Schema.Array(Schema.Struct({ status: Schema.String, state: Schema.String, created_at: Schema.Number })),
      )(yield* sql`SELECT status, state, created_at FROM approvals WHERE id = ${id} LIMIT 1`.pipe(Effect.orDie)).pipe(
        Effect.orDie,
      )
      const row = rows[0]
      if (row !== undefined && row.status === "pending") {
        let createdAt = row.created_at
        try {
          const parsed = Schema.decodeUnknownOption(Schema.Struct({ createdAt: Schema.Number }))(JSON.parse(row.state))
          if (Option.isSome(parsed)) createdAt = parsed.value.createdAt
        } catch {
          // fall back to row.created_at
        }
        const deniedState = JSON.stringify({ _tag: "Denied", createdAt, deniedAt: nowMs })
        yield* sql`
          UPDATE approvals
          SET status = 'denied', state = ${deniedState}, deadline = NULL
          WHERE id = ${id} AND status = 'pending'
        `.pipe(Effect.orDie)
        deniedIds.push(id)
      }
    }
    return deniedIds
  })

const wakeApprovalIds = (ids: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    if (ids.length === 0) return
    const signalsOpt = yield* Effect.serviceOption(ApprovalSignals)
    if (Option.isSome(signalsOpt)) {
      for (const id of ids) yield* signalsOpt.value.wake(id)
    }
  })

export class GateFence extends Context.Service<
  GateFence,
  {
    readonly meta: Effect.Effect<GateMeta>
    readonly replayCache: ProofReplayCache
    setMeta(next: Partial<GateMeta>): Effect.Effect<void>
    /**
     * Atomically verifies exact `(vaultId, enforcementGeneration)`, advances `global_signout_epoch`
     * monotonically without touching `enforcement_mode` or `pending_reconcile_*`, and reclaims ONLY
     * sessions/signins/ordinary push eligibility retired by that `(enforcementGeneration, globalSignoutEpoch)`.
     */
    applyGlobalSignout(input: {
      readonly vaultId: string
      readonly enforcementGeneration: number
      readonly globalSignoutEpoch: number
    }): Effect.Effect<boolean>
    enterFenced(reason: string): Effect.Effect<void>
    /** Publishes the current persisted `gate_meta` state (and durable pause floor) to `/api/health`. */
    readonly syncHealth: Effect.Effect<void>
    /**
     * Pre-write admission closure: publishes `reset_pending` at the durable pause floor
     * BEFORE committing the SQLite pause transition so there is zero window for a stale
     * `enforced` admission acknowledgment.
     */
    publishPauseFloor(vaultId: string, minGeneration: number): Effect.Effect<void>
    /** Sets or clears the ephemeral per-boot staged Fence witness (never persisted across restarts). */
    setVerifiedStagedWitness(witness: VerifiedStagedWitness | null): Effect.Effect<void>
    /** Reads the current ephemeral per-boot staged Fence witness, if verified this boot. */
    readonly getVerifiedStagedWitness: Effect.Effect<VerifiedStagedWitness | null>
    /** Clears ephemeral staged witness and immediately publishes sticky `fenced` health before SQLite commit. */
    publishFencedHealth(m: {
      readonly vaultId: string | null
      readonly enforcementGeneration: number
      readonly pendingReconcileGeneration?: number
    }): Effect.Effect<void>
    /**
     * Cold-boot / restart startup gate: atomically pauses any persisted `enforced` DB into
     * `reset_pending` with its durable floor before serving, preserves `fenced` and existing
     * `reset_pending` floors, and immediately syncs `/api/health` so Gate never advertises
     * `enforced` until startup reconciliation and required Proxy acks finish.
     */
    readonly pauseForStartupReconcile: Effect.Effect<void>
    isDeviceRevoked(deviceId: string): Effect.Effect<boolean>
    recordDeviceRevoked(deviceId: string, revSeq: number, fenceSeq: number): Effect.Effect<void>
    /** Whether `targetScope` is currently reserved by an active `prepared` or `staged_unpublished` commit (`§5.3 #3`). */
    hasActiveReservation(targetScope: string): Effect.Effect<boolean>
    /** Looks up an active (`prepared` or `staged_unpublished`) commit for `targetScope` for durable route retries. */
    findActivePendingByScope(targetScope: string): Effect.Effect<Option.Option<PendingCommitRecord>>
    /** Looks up the latest `published` commit for `(targetScope, effectDigest)` for lost-reply Class 2 retries. */
    findLatestPublishedByScopeAndDigest(
      targetScope: string,
      effectDigest: string,
    ): Effect.Effect<Option.Option<PendingCommitRecord>>
    /** Consumes a single-use `auth_id`; fails with `409 auth_id_replayed` if already used. */
    consumeRelayAuth(authId: string, purpose: string, expiresAtMs: number): Effect.Effect<void, FenceError>
    /** Verifies `VaultDeviceDecision` MAC and bindings (`§5.2`). */
    verifyVaultDecision(input: {
      readonly decision: VaultDeviceDecisionResponse
      readonly expectedDeviceId: string
      readonly expectedDeviceRevocationVersion: string
      readonly expectedGlobalSignoutEpoch: string
      readonly expectedSessionBindingId: string
      readonly expectedSessionHash: string
      readonly expectedPasskeyId: string
      readonly expectedPurpose: string
      readonly expectedRequestDigest: string
    }): Effect.Effect<void, FenceError>
    /** Verifies post-gather `PublicationAllow` MAC and exact `snapshot_sha256` (`§5.2`). */
    verifyPublicationAllow(input: {
      readonly allow: PublicationAllowResponse
      readonly expectedDecisionId: string
      readonly expectedDeviceId: string
      readonly expectedDeviceRevocationVersion: string
      readonly expectedGlobalSignoutEpoch: string
      readonly expectedSessionBindingId: string
      readonly expectedSessionHash: string
      readonly expectedPasskeyId: string
      readonly expectedMethod: string
      readonly expectedPathAndQuery: string
      readonly expectedSnapshotSha256: string
    }): Effect.Effect<void, FenceError>
    /** Verifies `Class2PublishAllow` MAC strictly under `"scro/v1/class2-publish-allow\0"` (`§5.3.5`). */
    verifyClass2PublishAllow(input: {
      readonly allow: Class2PublishAllowResponse
      readonly expectedCommitId: string
      readonly expectedCommitSeq: string
      readonly expectedOpKind: "signin.finish" | "push.subscribe" | "push.apns" | "push.apns_v1"
      readonly expectedStagedRowId: string
      readonly expectedStagedRowVersion: string
      readonly expectedEffectDigest: string
      readonly expectedResultSha256: string
      readonly expectedDeviceId: string
      readonly expectedDeviceRevocationVersion: string
      readonly expectedGlobalSignoutEpoch: string
      readonly expectedSessionBindingId: string
      readonly expectedSessionHash: string
      readonly expectedPasskeyId: string
    }): Effect.Effect<void, FenceError>
    /** Executes a Class 1 (`historic_decision`) external-witness-linearized commit (`§5.3`). */
    executeClass1Commit<A, E, R>(input: Class1CommitInput<A, E, R>): Effect.Effect<A, FenceError | E, R>
    /** Executes a Class 2 (`live_publication`) staged-unpublished -> `Class2PublishAllow` -> Tx #3a/Tx #3b commit (`§5.3.5`). */
    executeClass2Commit<A>(input: Class2CommitInput<A>): Effect.Effect<A, FenceError>
    /**
     * Rechecks a lost-reply retry of an already-`published` Class 2 commit against live Proxy (`Class2PublishAllow`)
     * and local SQLite before re-emitting `Set-Cookie` or returning `200` (`§5.3.5`).
     */
    recheckPublishedClass2(input: {
      readonly commitId: string
      readonly opKind: "signin.finish" | "push.subscribe" | "push.apns" | "push.apns_v1"
      readonly deviceId: string
      readonly deviceRevocationVersion: string
      readonly globalSignoutEpoch: string
      readonly passkeyId: string
      readonly sessionBindingId: string
      readonly sessionHash: string
      readonly expectedResultJson?: string
      readonly verifyLocalRowStillActive: Effect.Effect<boolean>
      readonly deactivateLocalRow: Effect.Effect<void>
    }): Effect.Effect<string, FenceError>
    /** Pre-serve startup recovery & bidirectional commit reconciliation (`§5.3.6`). */
    reconcileBeforeServe(callbacks?: ReconcileCallbacks): Effect.Effect<void, FenceError>
    /**
     * Enforced `(1, W)` background witness refresh with transactional local-basis recheck on BOTH
     * positive (harmless `vault.unlock` witness advance) and negative (unexplained allocation / rollback)
     * outcomes so own in-flight first commits are never falsely fenced. Calls run one at a time
     * and coalesce waiting callers into a single follow-up read, so the Proxy read behind a call's
     * result always starts after that call: a poll that read an older witness cannot make a later
     * call lose its write, and concurrent bursts cannot build an unbounded serial RPC queue.
     */
    refreshInitialGenesisWitness(): Effect.Effect<{ readonly refreshed: boolean }, FenceError>
    /**
     * Phase 4 startup recovery for a current-generation `prepared` Class 2 commit whose Proxy
     * receipt is `authorized`: atomically stages the domain row into `staged_unpublished` and
     * runs `check-live-commit` -> Tx #3a (`published`) or Tx #3b (`publication_refused`) + ack.
     */
    stageAndFinalizePreparedClass2(input: {
      readonly row: PendingCommitRecord
      readonly receipt: CommitAuthorizeReceiptPayload
      readonly stageRow: (stagedRowId: string) => Effect.Effect<void>
      readonly verifyStagedPrecondition?: (row: PendingCommitRecord) => Effect.Effect<boolean>
      readonly activateStagedRow: (row: PendingCommitRecord) => Effect.Effect<boolean>
      readonly deleteStagedRow: (row: PendingCommitRecord) => Effect.Effect<void>
    }): Effect.Effect<void, FenceError>
    /** Computes the exact commit chain digest at `seq` using each entry's immutable `enforcement_generation`. */
    digestAtSeq(seq: number): Effect.Effect<string | null>
  }
>()("@scro/web/server/fence/GateFence") {
  static readonly layer = Layer.effect(
    GateFence,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const config = yield* WebConfig
      const authority = yield* DeviceAuthority
      const fenceScope = yield* Effect.scope
      let fenceScopeClosed = false
      yield* Effect.addFinalizer(() =>
        Effect.sync(() => {
          fenceScopeClosed = true
        }),
      )
      const replayCache = new ProofReplayCache()
      const seenAbortProvenanceNonces = new Set<string>()
      // Ephemeral per-boot staged witness: ALWAYS starts `null` on every process boot / layer init,
      // keeping §1.2 staged admission fail-closed across cold restarts until verified against live Fence.
      let verifiedStagedWitness: VerifiedStagedWitness | null = null

      // For file-backed SQLite databases, ALWAYS register a synchronous read-only durable health reader
      // consulted directly on every `GET /api/health` request. If opening the handle fails, register an
      // explicit fail-closed reader rather than silently falling back to cached health authority.
      if (config.databasePath !== ":memory:") {
        let roDb: DatabaseSync | undefined
        try {
          roDb = new DatabaseSync(config.databasePath, { readOnly: true })
          roDb.exec("PRAGMA busy_timeout = 1000")
        } catch {
          roDb = undefined
        }
        if (roDb === undefined) {
          const unregister = registerDurableHealthReader((): DurableHealthRead => ({
            kind: "invalid",
            reason: "durable_db_open_failed",
          }))
          yield* Effect.addFinalizer(() => Effect.sync(unregister))
        } else {
          const db = roDb
          let stmt: ReturnType<DatabaseSync["prepare"]> | undefined
          try {
            stmt = db.prepare(
              "SELECT vault_id, enforcement_mode, enforcement_generation, global_signout_epoch, last_fence_seq, pending_reconcile_vault_id, pending_reconcile_generation, pending_initial_setup_genesis, initial_genesis_fence_witness FROM gate_meta WHERE id = 1",
            )
          } catch {
            stmt = undefined
          }
          const decodeDurableMeta = Schema.decodeUnknownOption(
            Schema.Struct({
              vault_id: Schema.NullOr(Schema.String),
              enforcement_mode: Schema.Literals(["uninitialized", "staged", "enforced", "reset_pending", "fenced"]),
              enforcement_generation: Schema.Number,
              global_signout_epoch: Schema.Number,
              last_fence_seq: Schema.Number,
              pending_reconcile_vault_id: Schema.NullOr(Schema.String),
              pending_reconcile_generation: Schema.Number,
              pending_initial_setup_genesis: Schema.Number,
              initial_genesis_fence_witness: Schema.NullOr(Schema.String),
            }),
          )
          const unregister = registerDurableHealthReader((): DurableHealthRead => {
            if (stmt === undefined) {
              return { kind: "invalid", reason: "durable_db_prepare_failed" }
            }
            const raw = stmt.get()
            if (raw === undefined) return { kind: "missing" }
            const parsed = decodeDurableMeta(raw)
            if (Option.isNone(parsed)) return { kind: "invalid", reason: "gate_meta_decode_failed" }
            const r = parsed.value
            if (
              !Number.isSafeInteger(r.enforcement_generation) ||
              r.enforcement_generation < 0 ||
              !Number.isSafeInteger(r.global_signout_epoch) ||
              r.global_signout_epoch < 0 ||
              !Number.isSafeInteger(r.last_fence_seq) ||
              r.last_fence_seq < 0 ||
              !Number.isSafeInteger(r.pending_reconcile_generation) ||
              r.pending_reconcile_generation < 0
            ) {
              return { kind: "invalid", reason: "invalid_generation_counter" }
            }
            if (r.pending_initial_setup_genesis !== 0 && r.pending_initial_setup_genesis !== 1) {
              return { kind: "invalid", reason: "invalid_initial_setup_genesis_flag" }
            }
            if (r.pending_initial_setup_genesis === 0 && r.initial_genesis_fence_witness !== null) {
              return { kind: "invalid", reason: "unexpected_initial_genesis_fence_witness" }
            }
            if (r.initial_genesis_fence_witness !== null && !isHex64(r.initial_genesis_fence_witness)) {
              return { kind: "invalid", reason: "invalid_initial_genesis_fence_witness" }
            }
            // Freshly migrated DB row before vault setup (`vault_id = null, mode = 'staged', gen = 0, epoch = 0, fence_seq = 0, no pending markers`).
            if (
              r.vault_id === null &&
              r.enforcement_mode === "staged" &&
              r.enforcement_generation === 0 &&
              r.global_signout_epoch === 0 &&
              r.last_fence_seq === 0 &&
              r.pending_reconcile_vault_id === null &&
              r.pending_reconcile_generation === 0 &&
              r.pending_initial_setup_genesis === 0 &&
              r.initial_genesis_fence_witness === null
            ) {
              return {
                kind: "ok",
                snapshot: { vaultId: null, mode: "uninitialized", enforcementGeneration: "0" },
              }
            }
            if (
              r.vault_id === null &&
              (r.enforcement_mode === "staged" ||
                r.enforcement_mode === "enforced" ||
                r.enforcement_mode === "reset_pending")
            ) {
              return { kind: "invalid", reason: "null_vault_id_for_active_mode" }
            }
            // Bound-staged DB row (`vault_id = V, mode = 'staged', gen = 0, epoch >= 1, last_fence_seq >= 1, no pending markers`).
            // Any corrupt hybrid staged row fails closed to `invalid` -> `fenced`.
            if (r.enforcement_mode === "staged" && r.vault_id !== null) {
              if (
                !isHex64(r.vault_id) ||
                r.enforcement_generation !== 0 ||
                r.global_signout_epoch < 1 ||
                r.last_fence_seq < 1 ||
                r.pending_reconcile_vault_id !== null ||
                r.pending_reconcile_generation !== 0 ||
                r.pending_initial_setup_genesis !== 0 ||
                r.initial_genesis_fence_witness !== null
              ) {
                return { kind: "invalid", reason: "corrupt_bound_staged_gate_meta" }
              }
              const stagedWitnessHash =
                verifiedStagedWitness !== null &&
                isHex64(verifiedStagedWitness.fenceWitnessHash) &&
                verifiedStagedWitness.vaultId === r.vault_id &&
                verifiedStagedWitness.globalSignoutEpoch === r.global_signout_epoch &&
                verifiedStagedWitness.fenceSeq === r.last_fence_seq
                  ? verifiedStagedWitness.fenceWitnessHash
                  : undefined
              return {
                kind: "ok",
                snapshot: {
                  vaultId: r.vault_id,
                  mode: "staged",
                  enforcementGeneration: "0",
                  ...(stagedWitnessHash === undefined ? {} : { fenceWitnessHash: stagedWitnessHash }),
                },
              }
            }
            // A consistent enforced reopen clears BOTH `pending_reconcile_vault_id` (NULL) and
            // `pending_reconcile_generation` (0) atomically. Reject ANY retained pause marker!
            if (
              r.enforcement_mode === "enforced" &&
              (r.pending_reconcile_vault_id !== null || r.pending_reconcile_generation !== 0)
            ) {
              return { kind: "invalid", reason: "enforced_retains_pending_reconcile_marker" }
            }
            if (
              r.enforcement_mode === "enforced" &&
              r.pending_initial_setup_genesis === 1 &&
              r.initial_genesis_fence_witness === null
            ) {
              return { kind: "invalid", reason: "enforced_initial_setup_missing_fence_witness" }
            }
            if (
              r.enforcement_mode === "reset_pending" &&
              r.pending_reconcile_vault_id !== null &&
              r.vault_id !== null &&
              r.pending_reconcile_vault_id !== r.vault_id
            ) {
              return { kind: "invalid", reason: "pending_reconcile_vault_mismatch" }
            }
            const effectiveGen =
              r.enforcement_mode === "reset_pending" || r.enforcement_mode === "fenced"
                ? Math.max(r.enforcement_generation, r.pending_reconcile_generation)
                : r.enforcement_generation
            const fenceWitnessHash =
              r.enforcement_mode === "enforced" &&
              r.pending_initial_setup_genesis === 1 &&
              r.initial_genesis_fence_witness !== null
                ? r.initial_genesis_fence_witness
                : undefined
            return {
              kind: "ok",
              snapshot: {
                vaultId: r.vault_id,
                mode: r.enforcement_mode,
                enforcementGeneration: String(effectiveGen),
                ...(fenceWitnessHash === undefined ? {} : { fenceWitnessHash }),
              },
            }
          })
          yield* Effect.addFinalizer(() =>
            Effect.sync(() => {
              unregister()
              try {
                db.close()
              } catch {
                // ignore close errors during teardown
              }
            }),
          )
        }
      }

      const requireSeamSecret: Effect.Effect<string, FenceError> = Effect.suspend(() => {
        const secret = config.seamSecret === undefined ? "" : Redacted.value(config.seamSecret)
        if (secret.length === 0) {
          return Effect.fail(
            new FenceError({
              status: 503,
              code: "seam_secret_missing",
              message: "SCRO_GATE_SEAM_SECRET is required in enforced mode.",
            }),
          )
        }
        return Effect.succeed(secret)
      })

      const readMetaRow = SqlSchema.findOneOption({
        Request: Schema.Void,
        Result: GateMetaRow,
        execute: () =>
          sql`SELECT vault_id, enforcement_mode, enforcement_generation, global_signout_epoch, last_fence_seq, last_rev_seq, pending_reconcile_vault_id, pending_reconcile_generation, pending_initial_setup_genesis, initial_genesis_fence_witness
              FROM gate_meta WHERE id = 1`,
      })

      const meta: Effect.Effect<GateMeta> = readMetaRow().pipe(
        Effect.map((row) =>
          Option.match(row, {
            onNone: (): GateMeta => ({
              vaultId: null,
              enforcementMode: "staged",
              enforcementGeneration: 0,
              globalSignoutEpoch: 0,
              lastFenceSeq: 0,
              lastRevSeq: 0,
              pendingReconcileVaultId: null,
              pendingReconcileGeneration: 0,
              pendingInitialSetupGenesis: false,
              initialGenesisFenceWitness: null,
            }),
            onSome: (r): GateMeta => ({
              vaultId: r.vault_id,
              enforcementMode: r.enforcement_mode,
              enforcementGeneration: r.enforcement_generation,
              globalSignoutEpoch: r.global_signout_epoch,
              lastFenceSeq: r.last_fence_seq,
              lastRevSeq: r.last_rev_seq,
              pendingReconcileVaultId: r.pending_reconcile_vault_id,
              pendingReconcileGeneration: r.pending_reconcile_generation,
              pendingInitialSetupGenesis: r.pending_initial_setup_genesis === 1,
              initialGenesisFenceWitness: r.initial_genesis_fence_witness,
            }),
          }),
        ),
        Effect.orDie,
      )

      const setMeta = (next: Partial<GateMeta>) =>
        Effect.gen(function* () {
          yield* sql`INSERT OR IGNORE INTO gate_meta (id) VALUES (1)`
          const patch: Record<string, string | number | null> = {}
          if (next.vaultId !== undefined) patch.vault_id = next.vaultId
          if (next.enforcementMode !== undefined) patch.enforcement_mode = next.enforcementMode
          if (next.enforcementGeneration !== undefined) patch.enforcement_generation = next.enforcementGeneration
          if (next.globalSignoutEpoch !== undefined) patch.global_signout_epoch = next.globalSignoutEpoch
          if (next.lastFenceSeq !== undefined) patch.last_fence_seq = next.lastFenceSeq
          if (next.lastRevSeq !== undefined) patch.last_rev_seq = next.lastRevSeq
          if (next.pendingReconcileVaultId !== undefined) {
            patch.pending_reconcile_vault_id = next.pendingReconcileVaultId
          }
          if (next.pendingReconcileGeneration !== undefined) {
            patch.pending_reconcile_generation = next.pendingReconcileGeneration
          }
          if (next.pendingInitialSetupGenesis !== undefined) {
            patch.pending_initial_setup_genesis = next.pendingInitialSetupGenesis ? 1 : 0
          }
          if (next.initialGenesisFenceWitness !== undefined) {
            patch.initial_genesis_fence_witness = next.initialGenesisFenceWitness
          }
          if (Object.keys(patch).length > 0) {
            yield* sql`UPDATE gate_meta SET ${sql.update(patch)} WHERE id = 1`
            bumpDurableAuthorityGen(sql)
          }
        }).pipe(
          sql.withTransaction,
          Effect.andThen(meta),
          Effect.tap((latest) => Effect.sync(() => syncGateHealth(latest))),
          Effect.asVoid,
          Effect.orDie,
        )

      const applyGlobalSignout = (input: {
        readonly vaultId: string
        readonly enforcementGeneration: number
        readonly globalSignoutEpoch: number
      }) =>
        Effect.gen(function* () {
          const updated = yield* sql`
            UPDATE gate_meta
            SET global_signout_epoch = max(global_signout_epoch, ${input.globalSignoutEpoch})
            WHERE id = 1
              AND vault_id = ${input.vaultId}
              AND enforcement_generation = ${input.enforcementGeneration}
            RETURNING global_signout_epoch
          `
          if (updated.length !== 1) return false
          bumpDurableAuthorityGen(sql)
          yield* sql`
            DELETE FROM sessions
            WHERE enforcement_generation < ${input.enforcementGeneration}
               OR (enforcement_generation = ${input.enforcementGeneration} AND global_signout_epoch < ${input.globalSignoutEpoch})
          `
          yield* sql`
            DELETE FROM signins
            WHERE enforcement_generation < ${input.enforcementGeneration}
               OR (enforcement_generation = ${input.enforcementGeneration} AND global_signout_epoch < ${input.globalSignoutEpoch})
          `
          yield* sql`
            UPDATE push_subscriptions
            SET ordinary_eligible = 0
            WHERE status != 'staged'
              AND (
                enforcement_generation < ${input.enforcementGeneration}
                OR (enforcement_generation = ${input.enforcementGeneration} AND global_signout_epoch < ${input.globalSignoutEpoch})
              )
          `
          yield* sql`
            DELETE FROM push_subscriptions
            WHERE status = 'staged'
              AND (
                enforcement_generation < ${input.enforcementGeneration}
                OR (enforcement_generation = ${input.enforcementGeneration} AND global_signout_epoch < ${input.globalSignoutEpoch})
              )
          `
          return true
        }).pipe(sql.withTransaction, Effect.orDie)

      const syncHealthNow = (
        latest: Parameters<typeof syncGateHealth>[0],
        options?: { readonly expectedRevision?: number; readonly verifiedIdentityTransition?: boolean },
      ): void => {
        syncGateHealth(latest, { ...options, stagedWitness: verifiedStagedWitness })
      }

      const syncHealthIfChanged = (
        latest: Parameters<typeof syncGateHealth>[0],
        options?: { readonly expectedRevision?: number; readonly verifiedIdentityTransition?: boolean },
      ): void => {
        const next = buildGateHealthSnapshot(latest, verifiedStagedWitness)
        if (next === undefined) return
        if (sameGateHealthSnapshot(getCachedGateHealthState(), next)) return
        syncGateHealth(latest, { ...options, stagedWitness: verifiedStagedWitness })
      }

      const setVerifiedStagedWitness = (witness: VerifiedStagedWitness | null): Effect.Effect<void> =>
        Effect.sync(() => {
          verifiedStagedWitness = witness
        })

      const getVerifiedStagedWitness: Effect.Effect<VerifiedStagedWitness | null> = Effect.sync(
        () => verifiedStagedWitness,
      )

      const syncHealth: Effect.Effect<void> = meta.pipe(
        Effect.tap((latest) => Effect.sync(() => syncHealthNow(latest))),
        Effect.asVoid,
      )

      const publishPauseFloor = (vaultId: string, minGeneration: number): Effect.Effect<void> =>
        Effect.sync(() => {
          verifiedStagedWitness = null
          syncGateHealth(
            {
              vaultId,
              enforcementMode: "reset_pending",
              enforcementGeneration: minGeneration,
              pendingReconcileGeneration: minGeneration,
            },
            { stagedWitness: null },
          )
        })

      const publishFencedHealth = (m: {
        readonly vaultId: string | null
        readonly enforcementGeneration: number
        readonly pendingReconcileGeneration?: number
      }): Effect.Effect<void> =>
        Effect.sync(() => {
          verifiedStagedWitness = null
          syncGateHealth(
            {
              vaultId: m.vaultId,
              enforcementMode: "fenced",
              enforcementGeneration: m.enforcementGeneration,
              ...(m.pendingReconcileGeneration === undefined
                ? {}
                : { pendingReconcileGeneration: m.pendingReconcileGeneration }),
            },
            { stagedWitness: null },
          )
        })

      const pauseForStartupReconcile: Effect.Effect<void> = Effect.gen(function* () {
        const cur = yield* meta
        if (
          cur.vaultId !== null &&
          cur.enforcementMode === "enforced" &&
          cur.enforcementGeneration >= 1
        ) {
          // Close admission BEFORE writing `reset_pending` so no stale `enforced` ack can race the commit.
          verifiedStagedWitness = null
          syncGateHealth({
            vaultId: cur.vaultId,
            enforcementMode: "reset_pending",
            enforcementGeneration: cur.enforcementGeneration,
            pendingReconcileGeneration: Math.max(cur.pendingReconcileGeneration, cur.enforcementGeneration),
          })
          yield* sql`
            UPDATE gate_meta
            SET enforcement_mode = 'reset_pending',
                pending_reconcile_vault_id = ${cur.vaultId},
                pending_reconcile_generation = max(pending_reconcile_generation, ${cur.enforcementGeneration})
            WHERE id = 1
              AND vault_id = ${cur.vaultId}
              AND enforcement_mode = 'enforced'
              AND enforcement_generation = ${cur.enforcementGeneration}
          `.pipe(sql.withTransaction, Effect.orDie)
          bumpDurableAuthorityGen(sql)
        }
        yield* syncHealth
      })

      const enterFenced = (reason: string) =>
        Effect.logWarning(`gate entering fenced mode: ${reason}`).pipe(
          Effect.andThen(
            Effect.gen(function* () {
              // Close admission into sticky `fenced` BEFORE committing SQLite so no stale `enforced` ack races.
              const before = yield* meta
              verifiedStagedWitness = null
              syncGateHealth(
                {
                  vaultId: before.vaultId,
                  enforcementMode: "fenced",
                  enforcementGeneration: before.enforcementGeneration,
                  pendingReconcileGeneration: before.pendingReconcileGeneration,
                },
                { stagedWitness: null },
              )
              yield* sql`INSERT OR IGNORE INTO gate_meta (id) VALUES (1)`
              yield* sql`UPDATE gate_meta SET enforcement_mode = 'fenced' WHERE id = 1`
              bumpDurableAuthorityGen(sql)
            }).pipe(
              sql.withTransaction,
              Effect.andThen(meta),
              Effect.tap((latest) => Effect.sync(() => syncHealthNow(latest))),
              Effect.asVoid,
              Effect.orDie,
            ),
          ),
        )

      const isDeviceRevoked = (deviceId: string) =>
        sql`SELECT 1 FROM revoked_devices WHERE device_id = ${deviceId}`.pipe(
          Effect.map((rows) => rows.length > 0),
          Effect.orDie,
        )

      const recordDeviceRevoked = (deviceId: string, revSeq: number, fenceSeq: number) =>
        sql`
          INSERT INTO revoked_devices (device_id, revoked_at_rev_seq, revoked_at_fence_seq)
          VALUES (${deviceId}, ${revSeq}, ${fenceSeq})
          ON CONFLICT (device_id) DO UPDATE SET
            revoked_at_rev_seq = max(revoked_devices.revoked_at_rev_seq, excluded.revoked_at_rev_seq),
            revoked_at_fence_seq = max(revoked_devices.revoked_at_fence_seq, excluded.revoked_at_fence_seq)
        `.pipe(Effect.asVoid, Effect.orDie)

      const hasActiveReservation = (targetScope: string) =>
        sql`SELECT 1 FROM pending_commits WHERE target_scope = ${targetScope} AND state IN ('prepared', 'staged_unpublished') LIMIT 1`.pipe(
          Effect.map((rows) => rows.length > 0),
          Effect.orDie,
        )

      const consumeRelayAuth = (authId: string, purpose: string, expiresAtMs: number) =>
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          yield* sql`DELETE FROM consumed_relay_auths WHERE expires_at <= ${now}`.pipe(Effect.orDie)
          const inserted = yield* sql`
            INSERT INTO consumed_relay_auths (auth_id, purpose, consumed_at, expires_at)
            VALUES (${authId}, ${purpose}, ${now}, ${expiresAtMs})
            ON CONFLICT (auth_id) DO NOTHING
            RETURNING auth_id
          `.pipe(Effect.orDie)
          if (inserted.length !== 1) {
            return yield* new FenceError({ status: 409, code: "auth_id_replayed", message: "Relay authorization already used." })
          }
        })

      const readWatermark = SqlSchema.findOneOption({
        Request: Schema.Void,
        Result: WatermarkRow,
        execute: () =>
          sql`SELECT contiguous_terminal_seq, applied_digest_chain, gc_floor_commit_seq FROM gate_commit_watermarks WHERE id = 1`,
      })

      const updateGcFloor = (floorSeq: number) =>
        sql`
          INSERT INTO gate_commit_watermarks (id, contiguous_terminal_seq, applied_digest_chain, gc_floor_commit_seq)
          VALUES (1, 0, NULL, ${floorSeq})
          ON CONFLICT (id) DO UPDATE SET
            gc_floor_commit_seq = max(gate_commit_watermarks.gc_floor_commit_seq, excluded.gc_floor_commit_seq)
        `.pipe(Effect.asVoid, Effect.orDie)

      const recordAckAndFloor = (ack: CommitAckRequest) =>
        authority.commitAcked(ack).pipe(
          Effect.flatMap((res) =>
            parseExactD0(res.gc_floor_commit_seq, "gc_floor_commit_seq").pipe(
              Effect.flatMap((floor) => (floor > 0 ? updateGcFloor(floor) : Effect.void)),
              Effect.as(res),
            ),
          ),
        )

      const readLedgerAll = SqlSchema.findAll({
        Request: Schema.Void,
        Result: LedgerRow,
        execute: () =>
          sql`SELECT commit_seq, commit_id, enforcement_generation, commit_class, terminal_kind, payload_sha256, proxy_fence_seq, proxy_gap_mac, recorded_at
              FROM gate_commit_ledger ORDER BY commit_seq ASC`,
      })

      const readLedgerFrom = SqlSchema.findAll({
        Request: Schema.Number,
        Result: LedgerRow,
        execute: (afterSeq) =>
          sql`SELECT commit_seq, commit_id, enforcement_generation, commit_class, terminal_kind, payload_sha256, proxy_fence_seq, proxy_gap_mac, recorded_at
              FROM gate_commit_ledger WHERE commit_seq > ${afterSeq} ORDER BY commit_seq ASC`,
      })

      const readLedgerBySeq = SqlSchema.findOneOption({
        Request: Schema.Number,
        Result: LedgerRow,
        execute: (seq) =>
          sql`SELECT commit_seq, commit_id, enforcement_generation, commit_class, terminal_kind, payload_sha256, proxy_fence_seq, proxy_gap_mac, recorded_at
              FROM gate_commit_ledger WHERE commit_seq = ${seq}`,
      })

      /** Inserts a ledger entry (idempotently ONLY if identical; rejects conflicting same-seq divergence!) and advances contiguous watermarks. */
      const recordLedgerAndAdvance = (input: {
        readonly vaultId: string
        readonly commitSeq: number
        readonly commitId: string
        readonly enforcementGeneration: number
        readonly commitClass: CommitClass
        readonly terminalKind: TerminalKind
        readonly payloadSha256: string | null
        readonly proxyFenceSeq: number
        readonly proxyGapMac: string | null
        readonly nowMs: number
        readonly seq1GraduationProvenance?: "live_commit" | "verified_seq1_boundary" | "own_pending_seq1"
      }) =>
        Effect.gen(function* () {
          const normalized = normalizeChainPayloadSha256(input.terminalKind, input.payloadSha256)
          const existing = yield* readLedgerBySeq(input.commitSeq).pipe(Effect.orDie)
          if (Option.isSome(existing)) {
            const e = existing.value
            if (
              e.commit_id !== input.commitId ||
              e.enforcement_generation !== input.enforcementGeneration ||
              e.commit_class !== input.commitClass ||
              e.terminal_kind !== input.terminalKind ||
              e.payload_sha256 !== normalized
            ) {
              return yield* new FenceError({
                status: 503,
                code: "gate_db_rollback_detected",
                message: `Conflicting ledger entry already recorded at commit_seq ${input.commitSeq}.`,
              })
            }
          } else {
            yield* sql`
              INSERT INTO gate_commit_ledger (
                commit_seq, commit_id, enforcement_generation, commit_class, terminal_kind,
                payload_sha256, proxy_fence_seq, proxy_gap_mac, recorded_at
              )
              VALUES (
                ${input.commitSeq}, ${input.commitId}, ${input.enforcementGeneration}, ${input.commitClass},
                ${input.terminalKind}, ${normalized}, ${input.proxyFenceSeq}, ${input.proxyGapMac}, ${input.nowMs}
              )
            `.pipe(Effect.orDie)
          }

          const wmOpt = yield* readWatermark().pipe(Effect.orDie)
          const prevContiguous = Option.isSome(wmOpt) ? wmOpt.value.contiguous_terminal_seq : 0
          let contiguous = prevContiguous
          let digest = Option.isSome(wmOpt) && wmOpt.value.applied_digest_chain !== null
            ? wmOpt.value.applied_digest_chain
            : commitChainGenesis(input.vaultId)

          const candidates = yield* readLedgerFrom(contiguous).pipe(Effect.orDie)
          for (const row of candidates) {
            if (row.commit_seq !== contiguous + 1) break
            digest = commitChainStep(digest, {
              commit_class: row.commit_class,
              commit_id: row.commit_id,
              commit_seq: String(row.commit_seq),
              enforcement_generation: String(row.enforcement_generation),
              payload_sha256: row.payload_sha256,
              terminal_kind: row.terminal_kind,
            })
            contiguous = row.commit_seq
          }

          yield* sql`
            INSERT INTO gate_commit_watermarks (id, contiguous_terminal_seq, applied_digest_chain)
            VALUES (1, ${contiguous}, ${digest})
            ON CONFLICT (id) DO UPDATE SET
              contiguous_terminal_seq = excluded.contiguous_terminal_seq,
              applied_digest_chain = excluded.applied_digest_chain
          `.pipe(Effect.orDie)

          // Provenance-bound initial-setup graduation `(1, W) -> (0, NULL)`: ONLY when
          // `contiguous_terminal_seq` advances `0 -> >= 1` AND caller carries explicit seq-1 provenance.
          if (prevContiguous === 0 && contiguous >= 1) {
            const txMetaOpt = yield* readMetaRow().pipe(Effect.orDie)
            if (Option.isSome(txMetaOpt) && txMetaOpt.value.pending_initial_setup_genesis === 1) {
              if (input.seq1GraduationProvenance === undefined) {
                return yield* new FenceError({
                  status: 503,
                  code: "gate_db_rollback_detected",
                  message: "Refusing initial-setup genesis graduation without verified sequence-1 provenance.",
                })
              }
              yield* sql`
                UPDATE gate_meta
                SET pending_initial_setup_genesis = 0,
                    initial_genesis_fence_witness = NULL
                WHERE id = 1 AND pending_initial_setup_genesis = 1
              `.pipe(Effect.orDie)
              bumpDurableAuthorityGen(sql)
            }
          }
        })

      const digestAtSeq = (targetSeq: number) =>
        Effect.gen(function* () {
          const cur = yield* meta
          if (cur.vaultId === null) return null
          let digest = commitChainGenesis(cur.vaultId)
          if (targetSeq === 0) return digest
          const rows = yield* readLedgerAll().pipe(Effect.orDie)
          let seq = 0
          for (const row of rows) {
            if (row.commit_seq > targetSeq) break
            if (row.commit_seq !== seq + 1) return null
            digest = commitChainStep(digest, {
              commit_class: row.commit_class,
              commit_id: row.commit_id,
              commit_seq: String(row.commit_seq),
              enforcement_generation: String(row.enforcement_generation),
              payload_sha256: row.payload_sha256,
              terminal_kind: row.terminal_kind,
            })
            seq = row.commit_seq
          }
          return seq === targetSeq ? digest : null
        })

      const requireEnforcedMeta = Effect.gen(function* () {
        const cur = yield* meta
        if (cur.enforcementMode !== "enforced" || cur.vaultId === null || cur.enforcementGeneration < 1) {
          return yield* new FenceError({
            status: 503,
            code: cur.enforcementMode === "fenced" ? "fence_mismatch" : "vault_not_set_up",
            message: `Gate is in ${cur.enforcementMode} mode.`,
          })
        }
        return { ...cur, vaultId: cur.vaultId }
      })

      const verifyReceipt = (input: {
        readonly receipt: CommitAuthorizeReceiptResponse
        readonly expectedVaultId: string
        readonly expectedGeneration: string
        readonly expectedCommitId: string
        readonly expectedCommitClass: "historic_decision" | "live_publication"
        readonly expectedAuthId: string
        readonly expectedBodySha256: string
        readonly expectedPayloadSha256: string
        readonly expectedPurpose: string
        readonly expectedRelayName: string | null
        readonly expectedDeviceId: string | null
        readonly expectedDeviceRevocationVersion?: string
        readonly expectedGlobalSignoutEpoch?: string
        readonly expectedPasskeyId: string
        readonly expectedCeremonyId: string
        readonly expectedApprovalId?: string
      }) =>
        Effect.gen(function* () {
          const secret = yield* requireSeamSecret
          const { mac, ...payload } = input.receipt
          const vaultOrigin = config.vault?.origin ?? ""
          if (
            payload.v !== 1 ||
            payload.status !== "authorized" ||
            payload.vault_id !== input.expectedVaultId ||
            payload.enforcement_generation !== input.expectedGeneration ||
            payload.commit_id !== input.expectedCommitId ||
            payload.commit_class !== input.expectedCommitClass ||
            payload.auth_id !== input.expectedAuthId ||
            payload.body_sha256 !== input.expectedBodySha256 ||
            payload.payload_sha256 !== input.expectedPayloadSha256 ||
            payload.purpose !== input.expectedPurpose ||
            payload.relay_name !== input.expectedRelayName ||
            payload.device_id !== input.expectedDeviceId ||
            (input.expectedDeviceRevocationVersion !== undefined &&
              payload.device_revocation_version !== input.expectedDeviceRevocationVersion) ||
            (input.expectedGlobalSignoutEpoch !== undefined &&
              payload.global_signout_epoch !== input.expectedGlobalSignoutEpoch) ||
            payload.passkey_id !== input.expectedPasskeyId ||
            payload.ceremony_id !== input.expectedCeremonyId ||
            payload.ui_origin !== config.origin ||
            payload.vault_origin !== vaultOrigin ||
            (input.expectedApprovalId !== undefined && payload.approval_id !== input.expectedApprovalId) ||
            !isDPlus(payload.commit_seq) ||
            !isD0(payload.committed_fence_seq) ||
            !isHex64(payload.current_witness_hash)
          ) {
            return yield* new FenceError({
              status: 403,
              code: "commit_receipt_mismatch",
              message: "Commit receipt fields do not match the staged operation.",
            })
          }
          const subkey = deriveSeamSubkey(secret, seamSubkeyLabels.commitReceipt)
          if (!verifyCanonicalMac(subkey, macPrefixes.commitReceipt, payload, mac)) {
            return yield* new FenceError({
              status: 403,
              code: "commit_receipt_invalid",
              message: "Commit receipt MAC verification failed.",
            })
          }
        })

      const verifyVaultDecision = (input: {
        readonly decision: VaultDeviceDecisionResponse
        readonly expectedDeviceId: string
        readonly expectedDeviceRevocationVersion: string
        readonly expectedGlobalSignoutEpoch: string
        readonly expectedSessionBindingId: string
        readonly expectedSessionHash: string
        readonly expectedPasskeyId: string
        readonly expectedPurpose: string
        readonly expectedRequestDigest: string
      }) =>
        Effect.gen(function* () {
          const cur = yield* requireEnforcedMeta
          const nowMs = yield* Clock.currentTimeMillis
          const nowS = BigInt(Math.floor(nowMs / 1000))
          const { mac, ...payload } = input.decision
          const vaultOrigin = config.vault?.origin ?? ""
          if (
            payload.v !== 1 ||
            payload.decision !== "allow" ||
            payload.vault_id !== cur.vaultId ||
            payload.enforcement_generation !== String(cur.enforcementGeneration) ||
            payload.device_id !== input.expectedDeviceId ||
            payload.device_revocation_version !== input.expectedDeviceRevocationVersion ||
            payload.global_signout_epoch !== input.expectedGlobalSignoutEpoch ||
            payload.session_binding_id !== input.expectedSessionBindingId ||
            payload.session_hash !== input.expectedSessionHash ||
            payload.passkey_id !== input.expectedPasskeyId ||
            payload.purpose !== input.expectedPurpose ||
            payload.request_digest !== input.expectedRequestDigest ||
            payload.ui_origin !== config.origin ||
            payload.vault_origin !== vaultOrigin ||
            !isB16(payload.decision_id) ||
            !isDPlus(payload.expires_at_s) ||
            !isD0(payload.fence_seq) ||
            nowS >= BigInt(payload.expires_at_s)
          ) {
            return yield* new FenceError({
              status: 403,
              code: "device_decision_invalid",
              message: "Vault device decision is missing, expired, or mismatched.",
            })
          }
          const secret = yield* requireSeamSecret
          const subkey = deriveSeamSubkey(secret, seamSubkeyLabels.deviceDecision)
          if (!verifyCanonicalMac(subkey, macPrefixes.deviceDecision, payload, mac)) {
            return yield* new FenceError({
              status: 403,
              code: "device_decision_invalid",
              message: "Vault device decision MAC verification failed.",
            })
          }
        })

      const verifyPublicationAllow = (input: {
        readonly allow: PublicationAllowResponse
        readonly expectedDecisionId: string
        readonly expectedDeviceId: string
        readonly expectedDeviceRevocationVersion: string
        readonly expectedGlobalSignoutEpoch: string
        readonly expectedSessionBindingId: string
        readonly expectedSessionHash: string
        readonly expectedPasskeyId: string
        readonly expectedMethod: string
        readonly expectedPathAndQuery: string
        readonly expectedSnapshotSha256: string
      }) =>
        Effect.gen(function* () {
          const cur = yield* requireEnforcedMeta
          const { mac, ...payload } = input.allow
          if (
            payload.v !== 1 ||
            payload.status !== "allow_publish" ||
            payload.vault_id !== cur.vaultId ||
            payload.enforcement_generation !== String(cur.enforcementGeneration) ||
            payload.decision_id !== input.expectedDecisionId ||
            payload.device_id !== input.expectedDeviceId ||
            payload.device_revocation_version !== input.expectedDeviceRevocationVersion ||
            payload.global_signout_epoch !== input.expectedGlobalSignoutEpoch ||
            payload.session_binding_id !== input.expectedSessionBindingId ||
            payload.session_hash !== input.expectedSessionHash ||
            payload.passkey_id !== input.expectedPasskeyId ||
            payload.method !== input.expectedMethod ||
            payload.path_and_query !== input.expectedPathAndQuery ||
            payload.snapshot_sha256 !== input.expectedSnapshotSha256 ||
            !isD0(payload.fence_seq)
          ) {
            return yield* new FenceError({
              status: 403,
              code: "publication_allow_invalid",
              message: "Post-gather publication permit does not match this response.",
            })
          }
          const secret = yield* requireSeamSecret
          const subkey = deriveSeamSubkey(secret, seamSubkeyLabels.deviceDecision)
          if (!verifyCanonicalMac(subkey, macPrefixes.publicationAllow, payload, mac)) {
            return yield* new FenceError({
              status: 403,
              code: "publication_allow_invalid",
              message: "Post-gather publication permit MAC verification failed.",
            })
          }
        })

      const verifyClass2PublishAllow = (input: {
        readonly allow: Class2PublishAllowResponse
        readonly expectedCommitId: string
        readonly expectedCommitSeq: string
        readonly expectedOpKind: "signin.finish" | "push.subscribe" | "push.apns" | "push.apns_v1"
        readonly expectedStagedRowId: string
        readonly expectedStagedRowVersion: string
        readonly expectedEffectDigest: string
        readonly expectedResultSha256: string
        readonly expectedDeviceId: string
        readonly expectedDeviceRevocationVersion: string
        readonly expectedGlobalSignoutEpoch: string
        readonly expectedSessionBindingId: string
        readonly expectedSessionHash: string
        readonly expectedPasskeyId: string
        readonly allowResetPending?: boolean
      }) =>
        Effect.gen(function* () {
          const cur =
            input.allowResetPending === true
              ? yield* meta.pipe(
                  Effect.flatMap((m) =>
                    (m.enforcementMode === "enforced" || m.enforcementMode === "reset_pending") &&
                    m.vaultId !== null &&
                    m.enforcementGeneration >= 1
                      ? Effect.succeed({ ...m, vaultId: m.vaultId })
                      : Effect.fail(
                          new FenceError({
                            status: 503,
                            code: m.enforcementMode === "fenced" ? "fence_mismatch" : m.enforcementMode,
                            message: `Gate is in ${m.enforcementMode} mode.`,
                          }),
                        ),
                  ),
                )
              : yield* requireEnforcedMeta
          const nowMs = yield* Clock.currentTimeMillis
          const nowS = BigInt(Math.floor(nowMs / 1000))
          const { mac, ...payload } = input.allow
          if (payload.purpose !== "class2.publish" || payload.status !== "allow_class2_publish") {
            return yield* new FenceError({
              status: 403,
              code: "permit_purpose_mismatch",
              message: "Permit is not a Class 2 publication allow.",
            })
          }
          const secret = yield* requireSeamSecret
          const subkey = deriveSeamSubkey(secret, seamSubkeyLabels.deviceDecision)
          if (!verifyCanonicalMac(subkey, macPrefixes.class2PublishAllow, payload, mac)) {
            return yield* new FenceError({
              status: 403,
              code: "permit_purpose_mismatch",
              message: "Class 2 publication allow MAC verification failed.",
            })
          }
          if (!isDPlus(payload.issued_at_s) || !isDPlus(payload.expires_at_s)) {
            return yield* new FenceError({
              status: 503,
              code: "permit_expired",
              message: "Class 2 publication allow carries an invalid timestamp.",
            })
          }
          const issuedAt = BigInt(payload.issued_at_s)
          const expiresAt = BigInt(payload.expires_at_s)
          if (expiresAt < issuedAt || expiresAt - issuedAt > maxSeamPermitTtlS || nowS >= expiresAt) {
            return yield* new FenceError({
              status: 503,
              code: "permit_expired",
              message: "Class 2 publication allow expired before activation.",
            })
          }
          if (
            payload.v !== 1 ||
            payload.commit_class !== "live_publication" ||
            payload.vault_id !== cur.vaultId ||
            payload.enforcement_generation !== String(cur.enforcementGeneration) ||
            payload.commit_id !== input.expectedCommitId ||
            payload.commit_seq !== input.expectedCommitSeq ||
            payload.op_kind !== input.expectedOpKind ||
            payload.staged_row_id !== input.expectedStagedRowId ||
            payload.staged_row_version !== input.expectedStagedRowVersion ||
            payload.effect_digest !== input.expectedEffectDigest ||
            payload.result_sha256 !== input.expectedResultSha256 ||
            payload.device_id !== input.expectedDeviceId ||
            payload.device_revocation_version !== input.expectedDeviceRevocationVersion ||
            payload.global_signout_epoch !== input.expectedGlobalSignoutEpoch ||
            payload.session_binding_id !== input.expectedSessionBindingId ||
            payload.session_hash !== input.expectedSessionHash ||
            payload.passkey_id !== input.expectedPasskeyId ||
            !isD0(payload.fence_seq)
          ) {
            return yield* new FenceError({
              status: 403,
              code: "permit_commit_mismatch",
              message: "Class 2 publication allow does not match the staged row.",
            })
          }
        })

      const findPendingById = SqlSchema.findOneOption({
        Request: Schema.String,
        Result: PendingCommitRow,
        execute: (commitId) => sql`SELECT * FROM pending_commits WHERE commit_id = ${commitId}`,
      })

      const findActivePendingByScope = SqlSchema.findOneOption({
        Request: Schema.String,
        Result: PendingCommitRow,
        execute: (targetScope) =>
          sql`SELECT * FROM pending_commits WHERE target_scope = ${targetScope} AND state IN ('prepared', 'staged_unpublished') ORDER BY created_at DESC LIMIT 1`,
      })

      const findLatestPublishedByScopeAndDigest = SqlSchema.findOneOption({
        Request: Schema.Struct({ targetScope: Schema.String, effectDigest: Schema.String }),
        Result: PendingCommitRow,
        execute: ({ targetScope, effectDigest }) =>
          sql`SELECT * FROM pending_commits WHERE target_scope = ${targetScope} AND effect_digest = ${effectDigest} AND state = 'published' ORDER BY created_at DESC LIMIT 1`,
      })

      const findActivePending = SqlSchema.findAll({
        Request: Schema.Void,
        Result: PendingCommitRow,
        execute: () =>
          sql`SELECT * FROM pending_commits WHERE state IN ('prepared', 'staged_unpublished') ORDER BY created_at ASC`,
      })

      const maxClass1RedoPayloadBytes = 16 * 1024

      const executeClass1Commit = <A, E, R>(input: Class1CommitInput<A, E, R>): Effect.Effect<A, FenceError | E, R> =>
        Effect.gen(function* () {
          const cur = yield* requireEnforcedMeta
          if (Buffer.byteLength(input.payloadJson, "utf8") > maxClass1RedoPayloadBytes) {
            return yield* new FenceError({
              status: 400,
              code: "redo_payload_too_large",
              message: "Class 1 redo payload exceeds the 16 KiB wire bound.",
            })
          }
          const now = yield* Clock.currentTimeMillis
          const commitId = input.commitId ?? (yield* randomBase64Url(16))
          const genStr = String(cur.enforcementGeneration)

          // Tx #1: atomically recheck Gate posture, overlapping approval reservations, live domain invariants,
          // and reserve target_scope in pending_commits (zero network I/O inside SQLite).
          const existing = yield* Effect.gen(function* () {
            const latestMeta = yield* meta
            if (
              latestMeta.enforcementMode !== "enforced" ||
              latestMeta.vaultId !== cur.vaultId ||
              latestMeta.enforcementGeneration !== cur.enforcementGeneration ||
              latestMeta.pendingReconcileVaultId !== null ||
              latestMeta.pendingReconcileGeneration !== 0
            ) {
              return yield* new FenceError({
                status: 503,
                code: latestMeta.enforcementMode === "fenced" ? "fence_mismatch" : latestMeta.enforcementMode,
                message: `Gate posture changed before Class 1 prepare (${latestMeta.enforcementMode}).`,
              })
            }
            const found = yield* findPendingById(commitId).pipe(Effect.orDie)
            if (Option.isSome(found)) return found.value
            if (input.reservedApprovalIds !== undefined && input.reservedApprovalIds.length > 0) {
              const wanted = new Set(input.reservedApprovalIds)
              const activeScopes = yield* Schema.decodeUnknownEffect(
                Schema.Array(
                  Schema.Struct({
                    target_scope: Schema.String,
                    approval_id: Schema.NullOr(Schema.String),
                    op_kind: Schema.String,
                    payload_json: Schema.String,
                  }),
                ),
              )(
                yield* sql`
                  SELECT target_scope, approval_id, op_kind, payload_json
                  FROM pending_commits
                  WHERE state IN ('prepared', 'staged_unpublished')
                    AND (
                      approval_id IS NOT NULL
                      OR target_scope LIKE 'approval:%'
                      OR target_scope LIKE 'approvals:%'
                      OR op_kind IN ('bundle_template.finish', 'bundle_activate.finish')
                    )
                `.pipe(Effect.orDie),
              ).pipe(Effect.orDie)
              const hasOverlap = activeScopes.some((r) => {
                if (r.approval_id !== null && wanted.has(r.approval_id)) return true
                if (r.target_scope.startsWith("approval:")) {
                  if (wanted.has(r.target_scope.slice("approval:".length))) return true
                }
                if (r.target_scope.startsWith("approvals:")) {
                  if (
                    r.target_scope
                      .slice("approvals:".length)
                      .split(",")
                      .some((id) => wanted.has(id))
                  ) {
                    return true
                  }
                }
                if (r.op_kind === "bundle_template.finish" || r.op_kind === "bundle_activate.finish") {
                  try {
                    const parsed: unknown = JSON.parse(r.payload_json)
                    if (typeof parsed === "object" && parsed !== null && "replaces_approval_ids" in parsed) {
                      const ids = parsed.replaces_approval_ids
                      if (Array.isArray(ids) && ids.some((id) => typeof id === "string" && wanted.has(id))) {
                        return true
                      }
                    }
                  } catch {
                    // Fail closed if an active bundle commit payload is malformed.
                    return true
                  }
                }
                return false
              })
              if (hasOverlap) {
                return yield* new FenceError({
                  status: 409,
                  code: "commit_in_flight",
                  message: "An overlapping approval commit is already in progress.",
                })
              }
            }
            if (input.validatePrepareInTx !== undefined) {
              yield* input.validatePrepareInTx
            }
            yield* sql`
              INSERT INTO pending_commits (
                commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id, approval_id,
                payload_json, payload_sha256,
                auth_token_hash, device_id, passkey_id, enforcement_generation, state, created_at, expires_at
              )
              VALUES (
                ${commitId}, ${input.targetScope}, 'historic_decision', ${input.opKind}, ${input.authId},
                ${input.bodySha256}, ${input.ceremonyId}, ${input.approvalId ?? null},
                ${input.payloadJson}, ${input.payloadSha256}, ${input.authTokenHash ?? null},
                ${input.deviceId}, ${input.passkeyId}, ${cur.enforcementGeneration}, 'prepared',
                ${now}, ${now + 15 * 60_000}
              )
            `
            return null
          }).pipe(
            sql.withTransaction,
            Effect.catchTag("SqlError", () =>
              Effect.fail(
                new FenceError({
                  status: 409,
                  code: "commit_in_flight",
                  message: "Another commit is already in progress for this target.",
                }),
              ),
            ),
          )

          let effectiveAuthId = input.authId
          let effectiveBodySha256 = input.bodySha256
          let effectiveCeremonyId = input.ceremonyId
          let effectivePayloadJson = input.payloadJson
          let effectivePayloadSha256 = input.payloadSha256
          let effectiveApprovalId = input.approvalId
          if (existing !== null) {
            if (existing.state === "committed" && existing.result_json !== null) {
              if (
                existing.commit_class !== "historic_decision" ||
                existing.op_kind !== input.opKind ||
                existing.target_scope !== input.targetScope ||
                existing.device_id !== input.deviceId ||
                existing.passkey_id !== input.passkeyId ||
                existing.payload_sha256 !== input.payloadSha256
              ) {
                return yield* new FenceError({
                  status: 409,
                  code: "prepared_commit_mismatch",
                  message: "Committed operation does not match retry bindings.",
                })
              }
              return input.deserializeResult(existing.result_json)
            }
            if (existing.state === "aborted") {
              return yield* new FenceError({
                status: 409,
                code: existing.refusal_code ?? "commit_aborted",
                message: "This operation was aborted.",
              })
            }
            if (existing.state === "prepared") {
              // Resume the exact durable prepared tuple; NEVER allow retry inputs to alter prepared commit identity!
              if (
                existing.commit_class !== "historic_decision" ||
                existing.op_kind !== input.opKind ||
                existing.target_scope !== input.targetScope ||
                existing.device_id !== input.deviceId ||
                existing.passkey_id !== input.passkeyId ||
                existing.enforcement_generation !== cur.enforcementGeneration ||
                existing.payload_sha256 !== input.payloadSha256 ||
                existing.auth_id === null ||
                existing.body_sha256 === null ||
                existing.ceremony_id === null ||
                existing.body_sha256 !== input.bodySha256 ||
                (input.scopedDeny && existing.approval_id !== (input.approvalId ?? null))
              ) {
                return yield* new FenceError({
                  status: 409,
                  code: "prepared_commit_mismatch",
                  message: "Retry request does not match the prepared commit.",
                })
              }
              effectiveAuthId = existing.auth_id
              effectiveBodySha256 = existing.body_sha256
              effectiveCeremonyId = existing.ceremony_id
              effectivePayloadJson = existing.payload_json
              effectivePayloadSha256 = existing.payload_sha256
              effectiveApprovalId = existing.approval_id ?? undefined
            }
          }

          // Phase 3: External linearization at Proxy (outside SQLite!).
          // Always retain the bounded Class 1 redo payload at Proxy (frozen v12 §5.3); refuse >16 KiB before authorization.
          if (Buffer.byteLength(effectivePayloadJson, "utf8") > maxClass1RedoPayloadBytes) {
            return yield* new FenceError({
              status: 400,
              code: "redo_payload_too_large",
              message: "Class 1 redo payload exceeds the 16 KiB wire bound.",
            })
          }
          const expiresAtUtc = utcSeconds(now + 15 * 60_000)
          const receiptEffect = input.scopedDeny
            ? authority.commitAuthorizeScopedDeny({
                vault_id: cur.vaultId,
                enforcement_generation: genStr,
                commit_id: commitId,
                approval_id: effectiveApprovalId ?? "",
                auth_id: effectiveAuthId,
                body_sha256: effectiveBodySha256,
                payload_sha256: effectivePayloadSha256,
                redo_payload_json: effectivePayloadJson,
                passkey_id: input.passkeyId,
                ceremony_id: effectiveCeremonyId,
                expires_at: expiresAtUtc,
              })
            : authority.commitAuthorize({
                vault_id: cur.vaultId,
                enforcement_generation: genStr,
                commit_id: commitId,
                commit_class: "historic_decision",
                op_kind: input.opKind,
                purpose: input.purpose,
                relay_name: input.relayName,
                auth_id: effectiveAuthId,
                body_sha256: effectiveBodySha256,
                payload_sha256: effectivePayloadSha256,
                redo_payload_json: effectivePayloadJson,
                device_id: input.deviceId ?? "",
                device_revocation_version: input.deviceRevocationVersion ?? "1",
                global_signout_epoch: input.globalSignoutEpoch ?? String(cur.globalSignoutEpoch),
                passkey_id: input.passkeyId,
                ceremony_id: effectiveCeremonyId,
                ...(input.vaultBindingId == null ? {} : { vault_binding_id: input.vaultBindingId }),
                expires_at: expiresAtUtc,
              })

          const receipt = yield* receiptEffect.pipe(
            Effect.catchTag("DeviceAuthorityError", (err) =>
              Effect.gen(function* () {
                if (!err.transient && err.status >= 400 && err.status < 500) {
                  const nowMs = yield* Clock.currentTimeMillis
                  const deniedIds = yield* Effect.gen(function* () {
                    yield* sql`
                      UPDATE pending_commits SET state = 'aborted', refusal_code = ${err.code}
                      WHERE commit_id = ${commitId} AND state = 'prepared'
                    `.pipe(Effect.orDie)
                    return yield* consumeDeferredBlockNarrowingsOnAbortInTx(
                      sql,
                      input.targetScope,
                      input.approvalId ?? null,
                      nowMs,
                      input.opKind,
                      effectivePayloadJson,
                    )
                  }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
                  yield* wakeApprovalIds(deniedIds)
                }
                return yield* new FenceError({ status: err.status, code: err.code, message: err.message })
              }),
            ),
          )

          yield* verifyReceipt({
            receipt,
            expectedVaultId: cur.vaultId,
            expectedGeneration: genStr,
            expectedCommitId: commitId,
            expectedCommitClass: "historic_decision",
            expectedAuthId: effectiveAuthId,
            expectedBodySha256: effectiveBodySha256,
            expectedPayloadSha256: effectivePayloadSha256,
            expectedPurpose: input.purpose,
            expectedRelayName: input.relayName,
            expectedDeviceId: input.scopedDeny ? null : input.deviceId,
            ...(input.scopedDeny
              ? {}
              : {
                  expectedDeviceRevocationVersion: input.deviceRevocationVersion ?? "1",
                  expectedGlobalSignoutEpoch: input.globalSignoutEpoch ?? String(cur.globalSignoutEpoch),
                }),
            expectedPasskeyId: input.passkeyId,
            expectedCeremonyId: effectiveCeremonyId,
            ...(effectiveApprovalId === undefined ? {} : { expectedApprovalId: effectiveApprovalId }),
          })

          const commitSeq = yield* parseExactDPlus(receipt.commit_seq, "receipt.commit_seq")
          const fenceSeq = yield* parseExactD0(receipt.committed_fence_seq, "receipt.committed_fence_seq")

          // Tx #2: apply historic effect + record ledger + advance watermarks atomically.
          const finalized = yield* Effect.gen(function* () {
            const claimed = yield* sql`
              UPDATE pending_commits
              SET state = 'committed', commit_seq = ${commitSeq}, published_fence_seq = ${fenceSeq}
              WHERE commit_id = ${commitId} AND state = 'prepared'
              RETURNING commit_id
            `.pipe(Effect.orDie)
            if (claimed.length !== 1) {
              const row = yield* findPendingById(commitId).pipe(Effect.orDie)
              if (Option.isSome(row) && row.value.state === "committed" && row.value.result_json !== null) {
                return input.deserializeResult(row.value.result_json)
              }
              return yield* new FenceError({
                status: 409,
                code: "commit_superseded",
                message: "Commit state changed before finalization.",
              })
            }
            const effectResult = yield* input.applyEffect.pipe(
              Effect.mapError((error) => ({ _tag: "ApplyFailure" as const, error })),
            )
            const serialized = input.serializeResult(effectResult)
            yield* sql`UPDATE pending_commits SET result_json = ${serialized} WHERE commit_id = ${commitId}`.pipe(Effect.orDie)
            yield* recordLedgerAndAdvance({
              vaultId: cur.vaultId,
              commitSeq,
              commitId,
              enforcementGeneration: cur.enforcementGeneration,
              commitClass: "historic_decision",
              terminalKind: "applied",
              payloadSha256: input.payloadSha256,
              proxyFenceSeq: fenceSeq,
              proxyGapMac: null,
              nowMs: yield* Clock.currentTimeMillis,
              seq1GraduationProvenance: "live_commit",
            })
            yield* sql`UPDATE gate_meta SET last_fence_seq = max(last_fence_seq, ${fenceSeq}) WHERE id = 1`.pipe(Effect.orDie)
            bumpDurableAuthorityGen(sql)
            return effectResult
          }).pipe(
            sql.withTransaction,
            Effect.catchTag("SqlError", (err) => Effect.die(err)),
            Effect.tapError((err) =>
              err._tag === "FenceError" && err.code === "gate_db_rollback_detected" ? enterFenced(err.message) : Effect.void,
            ),
            Effect.mapError((err) => (err._tag === "ApplyFailure" ? err.error : err)),
          )
          syncGateHealth(yield* meta)

          // Best-effort post-commit acknowledgement to Proxy (records gc_floor_commit_seq).
          yield* recordAckAndFloor({
            vault_id: cur.vaultId,
            enforcement_generation: genStr,
            commit_id: commitId,
            commit_seq: String(commitSeq),
            commit_class: "historic_decision",
            outcome: "applied",
            payload_sha256: input.payloadSha256,
          }).pipe(Effect.ignore)

          return finalized
        })

      /**
       * Shared Class 2 Phase 4b (`check-live-commit` -> Tx #3a or Tx #3b) used by BOTH
       * live/retried `executeClass2Commit` AND startup `reconcileBeforeServe` recovery.
       * Validates `Class2PublishAllow` (MAC, bounded 15s TTL, fresh `nowS < expires_at_s`,
       * all commit/staged-row bindings) AND `enforcementMode === "enforced"` INSIDE Tx #3a!
       */
      const finalizeStagedClass2 = (params: {
        readonly vaultId: string
        readonly enforcementGeneration: number
        readonly commitId: string
        readonly commitSeq: number
        readonly committedFenceSeq: number
        readonly opKind: "signin.finish" | "push.subscribe" | "push.apns" | "push.apns_v1"
        readonly stagedRowId: string
        readonly stagedRowVersion: number
        readonly effectDigest: string
        readonly resultSha256: string
        readonly deviceId: string
        readonly deviceRevocationVersion: string
        readonly globalSignoutEpoch: string
        readonly passkeyId: string
        readonly sessionBindingId: string
        readonly sessionHash: string
        readonly serializedResult: string
        readonly verifyLocalPrecondition?: Effect.Effect<boolean>
        readonly activateStagedRow: (stagedRowId: string) => Effect.Effect<boolean>
        readonly deleteStagedRow: (stagedRowId: string) => Effect.Effect<void>
        readonly allowResetPending?: boolean
        readonly seq1GraduationProvenance?: "live_commit" | "own_pending_seq1"
      }) =>
        Effect.gen(function* () {
          const genStr = String(params.enforcementGeneration)
          const stagedVerStr = String(params.stagedRowVersion)

          // Synchronous check-live-commit (Class2PublishAllow) outside SQLite!
          const checkResult = yield* Effect.result(
            authority.checkLiveCommit({
              vault_id: params.vaultId,
              enforcement_generation: genStr,
              commit_id: params.commitId,
              commit_seq: String(params.commitSeq),
              commit_class: "live_publication",
              op_kind: params.opKind,
              staged_row_id: params.stagedRowId,
              staged_row_version: stagedVerStr,
              effect_digest: params.effectDigest,
              result_sha256: params.resultSha256,
              session_hash: params.sessionHash,
              session_binding_id: params.sessionBindingId,
              passkey_id: params.passkeyId,
              device_id: params.deviceId,
              device_revocation_version: params.deviceRevocationVersion,
              global_signout_epoch: params.globalSignoutEpoch,
            }),
          )

          if (checkResult._tag === "Failure") {
            const err = checkResult.failure
            if (!isTerminalClass2Refusal(err)) {
              // Transient uncertainty: ZERO mutation! Leave staged_unpublished for retry/recovery.
              return yield* new FenceError({ status: err.status, code: err.code, message: err.message })
            }
            // Tx #3b: proved terminal refusal -> single-winner delete staged row + publication_refused.
            // Emit publication_refused ack ONLY when THIS conditional update won OR the exact same durable refusal already exists!
            const shouldAckRefusal = yield* Effect.gen(function* () {
              const won = yield* sql`
                UPDATE pending_commits
                SET state = 'publication_refused', refusal_code = ${err.code}, result_json = NULL
                WHERE commit_id = ${params.commitId}
                  AND state = 'staged_unpublished'
                  AND staged_row_version = ${params.stagedRowVersion}
                RETURNING commit_id
              `.pipe(Effect.orDie)
              if (won.length !== 1) {
                const existingPending = yield* findPendingById(params.commitId).pipe(Effect.orDie)
                return (
                  Option.isSome(existingPending) &&
                  existingPending.value.state === "publication_refused" &&
                  existingPending.value.refusal_code === err.code
                )
              }
              yield* params.deleteStagedRow(params.stagedRowId)
              // Scoped refusal invariant: upsert revoked_devices ONLY on device_revoked!
              if (err.code === "device_revoked") {
                const curMeta = yield* meta
                yield* recordDeviceRevoked(
                  params.deviceId,
                  curMeta.lastRevSeq,
                  Math.max(curMeta.lastFenceSeq, params.committedFenceSeq),
                )
              }
              yield* recordLedgerAndAdvance({
                vaultId: params.vaultId,
                commitSeq: params.commitSeq,
                commitId: params.commitId,
                enforcementGeneration: params.enforcementGeneration,
                commitClass: "live_publication",
                terminalKind: "publication_refused",
                payloadSha256: null,
                proxyFenceSeq: params.committedFenceSeq,
                proxyGapMac: null,
                nowMs: yield* Clock.currentTimeMillis,
                seq1GraduationProvenance: params.seq1GraduationProvenance ?? "live_commit",
              })
              return true
            }).pipe(
              sql.withTransaction,
              Effect.catchTag("SqlError", (sqlErr) => Effect.die(sqlErr)),
              Effect.tapError((txErr) =>
                txErr.code === "gate_db_rollback_detected" ? enterFenced(txErr.message) : Effect.void,
              ),
            )
            syncGateHealth(yield* meta)

            if (shouldAckRefusal) {
              yield* recordAckAndFloor({
                vault_id: params.vaultId,
                enforcement_generation: genStr,
                commit_id: params.commitId,
                commit_seq: String(params.commitSeq),
                commit_class: "live_publication",
                outcome: "publication_refused",
                payload_sha256: null,
              }).pipe(Effect.ignore)
            }

            return yield* new FenceError({ status: err.status, code: err.code, message: err.message })
          }

          const allow = checkResult.success
          const allowFenceSeq = yield* parseExactD0(allow.fence_seq, "allow.fence_seq")

          // Tx #3a: atomic single-winner BOTH pending_commits AND exact domain-row activation (changes == 1 on BOTH!).
          // Validates Class2PublishAllow MAC, bounded 15s TTL, fresh expiry, AND active `enforced` mode INSIDE Tx #3a!
          // During pre-serve startup recovery (`allowResetPending: true`), `reset_pending` is permitted while `fenced` stays strictly refused.
          yield* Effect.gen(function* () {
            const latestMeta = yield* meta
            const modeAllowed =
              latestMeta.enforcementMode === "enforced" ||
              (params.allowResetPending === true && latestMeta.enforcementMode === "reset_pending")
            if (!modeAllowed) {
              return yield* new FenceError({
                status: 503,
                code: latestMeta.enforcementMode === "fenced" ? "fence_mismatch" : latestMeta.enforcementMode,
                message: `Gate is in ${latestMeta.enforcementMode} mode; Class 2 activation refused.`,
              })
            }
            if (
              latestMeta.vaultId !== params.vaultId ||
              latestMeta.enforcementGeneration !== params.enforcementGeneration
            ) {
              return yield* new FenceError({
                status: 409,
                code: "enforcement_generation_mismatch",
                message: "Enforcement generation changed before Class 2 activation.",
              })
            }
            if (BigInt(params.globalSignoutEpoch) < BigInt(latestMeta.globalSignoutEpoch)) {
              return yield* new FenceError({
                status: 401,
                code: "signout_epoch_stale",
                message: "Global sign-out epoch advanced before Class 2 activation.",
              })
            }
            if (yield* isDeviceRevoked(params.deviceId)) {
              return yield* new FenceError({
                status: 409,
                code: "device_revoked",
                message: "Device was revoked before Class 2 activation.",
              })
            }
            yield* verifyClass2PublishAllow({
              allow,
              expectedCommitId: params.commitId,
              expectedCommitSeq: String(params.commitSeq),
              expectedOpKind: params.opKind,
              expectedStagedRowId: params.stagedRowId,
              expectedStagedRowVersion: stagedVerStr,
              expectedEffectDigest: params.effectDigest,
              expectedResultSha256: params.resultSha256,
              expectedDeviceId: params.deviceId,
              expectedDeviceRevocationVersion: params.deviceRevocationVersion,
              expectedGlobalSignoutEpoch: params.globalSignoutEpoch,
              expectedSessionBindingId: params.sessionBindingId,
              expectedSessionHash: params.sessionHash,
              expectedPasskeyId: params.passkeyId,
              ...(params.allowResetPending === true ? { allowResetPending: true } : {}),
            })
            if (params.verifyLocalPrecondition !== undefined && !(yield* params.verifyLocalPrecondition)) {
              return yield* new FenceError({
                status: 401,
                code: "session_ended",
                message: "Owning session is no longer active.",
              })
            }
            if (!verifyClass2ResultJson(params.opKind, params.serializedResult, params.resultSha256)) {
              return yield* new FenceError({
                status: 409,
                code: "staged_row_superseded",
                message: "Serialized Class 2 result does not match signed result_sha256.",
              })
            }

            const wonPending = yield* sql`
              UPDATE pending_commits
              SET state = 'published', result_json = ${params.serializedResult}, published_fence_seq = ${allowFenceSeq}
              WHERE commit_id = ${params.commitId}
                AND state = 'staged_unpublished'
                AND staged_row_version = ${params.stagedRowVersion}
              RETURNING commit_id
            `.pipe(Effect.orDie)
            if (wonPending.length !== 1) {
              return yield* new FenceError({
                status: 409,
                code: "staged_row_superseded",
                message: "Staged commit was already finalized or superseded.",
              })
            }

            const wonDomain = yield* params.activateStagedRow(params.stagedRowId)
            if (!wonDomain) {
              // Full transaction rollback: ZERO published state, ZERO ledger row!
              return yield* new FenceError({
                status: 409,
                code: "staged_row_superseded",
                message: "Staged domain row vanished or was replaced before activation.",
              })
            }

            yield* recordLedgerAndAdvance({
              vaultId: params.vaultId,
              commitSeq: params.commitSeq,
              commitId: params.commitId,
              enforcementGeneration: params.enforcementGeneration,
              commitClass: "live_publication",
              terminalKind: "applied",
              payloadSha256: params.effectDigest,
              proxyFenceSeq: allowFenceSeq,
              proxyGapMac: null,
              nowMs: yield* Clock.currentTimeMillis,
              seq1GraduationProvenance: params.seq1GraduationProvenance ?? "live_commit",
            })
            yield* sql`UPDATE gate_meta SET last_fence_seq = max(last_fence_seq, ${allowFenceSeq}) WHERE id = 1`.pipe(
              Effect.orDie,
            )
            bumpDurableAuthorityGen(sql)
          }).pipe(
            sql.withTransaction,
            Effect.catchTag("SqlError", (sqlErr) => Effect.die(sqlErr)),
            Effect.tapError((txErr) =>
              txErr.code === "gate_db_rollback_detected" ? enterFenced(txErr.message) : Effect.void,
            ),
          )
          syncGateHealth(yield* meta)

          yield* recordAckAndFloor({
            vault_id: params.vaultId,
            enforcement_generation: genStr,
            commit_id: params.commitId,
            commit_seq: String(params.commitSeq),
            commit_class: "live_publication",
            outcome: "applied",
            payload_sha256: params.effectDigest,
          }).pipe(Effect.ignore)
        })

      const executeClass2Commit = <A>(input: Class2CommitInput<A>): Effect.Effect<A, FenceError> =>
        Effect.gen(function* () {
          const cur = yield* requireEnforcedMeta
          const now = yield* Clock.currentTimeMillis
          const commitId = input.commitId ?? (yield* randomBase64Url(16))
          const genStr = String(cur.enforcementGeneration)
          const serializedResult = input.serializeResult(input.result)
          if (!verifyClass2ResultJson(input.opKind, serializedResult, input.resultSha256)) {
            return yield* new FenceError({
              status: 409,
              code: "staged_row_superseded",
              message: "Class 2 result payload does not match its declared result_sha256.",
            })
          }

          // Tx #1: look up existing durable commit (for retry) OR reserve target_scope in pending_commits.
          const existing = yield* Effect.gen(function* () {
            const found = yield* findPendingById(commitId).pipe(Effect.orDie)
            if (Option.isSome(found)) return found.value
            yield* sql`
              INSERT INTO pending_commits (
                commit_id, target_scope, commit_class, op_kind, auth_id, body_sha256, ceremony_id, approval_id,
                payload_json, payload_sha256, effect_digest, result_sha256,
                device_id, passkey_id, enforcement_generation, state, created_at, expires_at
              )
              VALUES (
                ${commitId}, ${input.targetScope}, 'live_publication', ${input.opKind}, ${input.authId},
                ${input.bodySha256}, ${input.ceremonyId}, NULL,
                ${input.payloadJson}, ${input.effectDigest}, ${input.effectDigest}, ${input.resultSha256},
                ${input.deviceId}, ${input.passkeyId},
                ${cur.enforcementGeneration}, 'prepared', ${now}, ${now + 15 * 60_000}
              )
            `
            return null
          }).pipe(
            sql.withTransaction,
            Effect.mapError(
              () =>
                new FenceError({
                  status: 409,
                  code: "commit_in_flight",
                  message: "Another live publication is already in progress for this target.",
                }),
            ),
          )

          let effectiveAuthId = input.authId
          let effectiveBodySha256 = input.bodySha256
          let effectiveCeremonyId = input.ceremonyId
          if (existing !== null) {
            if (existing.state === "publication_refused" || existing.state === "aborted") {
              const code = existing.refusal_code ?? "publication_refused"
              return yield* new FenceError({
                status: refusalStatusFor(code),
                code,
                message: "This live publication was terminally refused.",
              })
            }
            if (existing.state === "published") {
              // Lost-reply retry AFTER Tx #3a: verify exact commit/result digest parity AND require fresh Class2PublishAllow!
              if (
                existing.commit_class !== "live_publication" ||
                existing.op_kind !== input.opKind ||
                existing.target_scope !== input.targetScope ||
                existing.device_id !== input.deviceId ||
                existing.passkey_id !== input.passkeyId ||
                existing.enforcement_generation !== cur.enforcementGeneration ||
                (existing.body_sha256 !== null && existing.body_sha256 !== input.bodySha256) ||
                existing.effect_digest !== input.effectDigest ||
                existing.result_sha256 === null ||
                existing.result_sha256 !== input.resultSha256 ||
                existing.result_json === null ||
                !verifyClass2ResultJson(input.opKind, serializedResult, existing.result_sha256) ||
                !verifyClass2ResultJson(input.opKind, existing.result_json, existing.result_sha256) ||
                !resultsMatchStoredClass2(input.opKind, serializedResult, existing.result_json)
              ) {
                return yield* new FenceError({
                  status: 409,
                  code: "staged_row_superseded",
                  message: "Published Class 2 commit is missing a matching verified stored result.",
                })
              }
              yield* recheckPublishedClass2({
                commitId,
                opKind: input.opKind,
                deviceId: input.deviceId,
                deviceRevocationVersion: input.deviceRevocationVersion,
                globalSignoutEpoch: input.globalSignoutEpoch,
                passkeyId: input.passkeyId,
                sessionBindingId: input.sessionBindingId,
                sessionHash: input.sessionHash,
                expectedResultJson: serializedResult,
                verifyLocalRowStillActive:
                  input.verifyLocalRowStillActive ?? input.verifyLocalPrecondition ?? Effect.succeed(true),
                deactivateLocalRow: input.deactivateLocalRow ?? Effect.void,
              })
              return input.result
            }
            if (existing.state === "staged_unpublished") {
              if (
                existing.commit_class !== "live_publication" ||
                existing.op_kind !== input.opKind ||
                existing.target_scope !== input.targetScope ||
                existing.device_id !== input.deviceId ||
                existing.passkey_id !== input.passkeyId ||
                existing.enforcement_generation !== cur.enforcementGeneration ||
                (existing.body_sha256 !== null && existing.body_sha256 !== input.bodySha256) ||
                existing.commit_seq === null ||
                existing.staged_row_id === null ||
                existing.effect_digest !== input.effectDigest ||
                existing.result_sha256 !== input.resultSha256
              ) {
                return yield* new FenceError({
                  status: 409,
                  code: "staged_row_superseded",
                  message: "Staged publication does not match retry bindings.",
                })
              }
              yield* finalizeStagedClass2({
                vaultId: cur.vaultId,
                enforcementGeneration: existing.enforcement_generation,
                commitId,
                commitSeq: existing.commit_seq,
                committedFenceSeq: existing.published_fence_seq ?? cur.lastFenceSeq,
                opKind: input.opKind,
                stagedRowId: existing.staged_row_id,
                stagedRowVersion: existing.staged_row_version,
                effectDigest: input.effectDigest,
                resultSha256: input.resultSha256,
                deviceId: input.deviceId,
                deviceRevocationVersion: input.deviceRevocationVersion,
                globalSignoutEpoch: input.globalSignoutEpoch,
                passkeyId: input.passkeyId,
                sessionBindingId: input.sessionBindingId,
                sessionHash: input.sessionHash,
                serializedResult,
                ...(input.verifyLocalPrecondition === undefined
                  ? {}
                  : { verifyLocalPrecondition: input.verifyLocalPrecondition }),
                activateStagedRow: input.activateStagedRow,
                deleteStagedRow: input.deleteStagedRow,
              })
              return input.result
            }
            if (existing.state === "prepared") {
              // Lost-reply retry BEFORE Tx #2: bind strictly to the stored operation, owner, effect,
              // raw body digest, and original (auth_id, body_sha256, ceremony_id) tuple!
              if (
                existing.commit_class !== "live_publication" ||
                existing.op_kind !== input.opKind ||
                existing.target_scope !== input.targetScope ||
                existing.device_id !== input.deviceId ||
                existing.passkey_id !== input.passkeyId ||
                existing.enforcement_generation !== cur.enforcementGeneration ||
                existing.payload_sha256 !== input.effectDigest ||
                existing.auth_id === null ||
                existing.body_sha256 === null ||
                existing.ceremony_id === null ||
                existing.body_sha256 !== input.bodySha256
              ) {
                return yield* new FenceError({
                  status: 409,
                  code: "prepared_commit_mismatch",
                  message: "Retry request does not match the prepared commit.",
                })
              }
              effectiveAuthId = existing.auth_id
              effectiveBodySha256 = existing.body_sha256
              effectiveCeremonyId = existing.ceremony_id
            }
          }

          const stagedRowId = yield* randomBase64Url(16)
          const expiresAtUtc = utcSeconds(now + 15 * 60_000)

          // Phase 3: Proxy commit-authorize (outside SQLite!).
          const receipt = yield* authority
            .commitAuthorize({
              vault_id: cur.vaultId,
              enforcement_generation: genStr,
              commit_id: commitId,
              commit_class: "live_publication",
              op_kind: input.opKind,
              purpose: input.purpose,
              relay_name: input.relayName,
              auth_id: effectiveAuthId,
              body_sha256: effectiveBodySha256,
              payload_sha256: input.effectDigest,
              result_sha256: input.resultSha256,
              device_id: input.deviceId,
              device_revocation_version: input.deviceRevocationVersion,
              global_signout_epoch: input.globalSignoutEpoch,
              passkey_id: input.passkeyId,
              ceremony_id: effectiveCeremonyId,
              ...(input.vaultBindingId == null ? {} : { vault_binding_id: input.vaultBindingId }),
              session_binding_id: input.sessionBindingId,
              session_hash: input.sessionHash,
              ...(input.uiDeviceId == null ? {} : { ui_device_id: input.uiDeviceId }),
              ...(input.uiDevicePublicKey == null ? {} : { ui_device_public_key: input.uiDevicePublicKey }),
              ...(input.uiBindNonceHash == null || input.uiBindNonceHash === ""
                ? {}
                : { ui_bind_nonce_hash: input.uiBindNonceHash }),
              ...(input.proofHeader === undefined ? {} : { proof_header: input.proofHeader }),
              ...(input.signinTxBindingId === undefined ? {} : { signin_tx_binding_id: input.signinTxBindingId }),
              ...(input.handoffBindingId === undefined ? {} : { handoff_binding_id: input.handoffBindingId }),
              ...(input.requestBody === undefined ? {} : { request_body: input.requestBody }),
              ...(input.requestMethod === undefined ? {} : { request_method: input.requestMethod }),
              ...(input.requestPathAndQuery === undefined
                ? {}
                : { request_path_and_query: input.requestPathAndQuery }),
              expires_at: expiresAtUtc,
            })
            .pipe(
              Effect.catchTag("DeviceAuthorityError", (err) =>
                Effect.gen(function* () {
                  if (!err.transient && err.status >= 400 && err.status < 500) {
                    yield* sql`
                      UPDATE pending_commits SET state = 'aborted', refusal_code = ${err.code}
                      WHERE commit_id = ${commitId} AND state = 'prepared'
                    `.pipe(Effect.orDie)
                  }
                  return yield* new FenceError({ status: err.status, code: err.code, message: err.message })
                }),
              ),
            )

          yield* verifyReceipt({
            receipt,
            expectedVaultId: cur.vaultId,
            expectedGeneration: genStr,
            expectedCommitId: commitId,
            expectedCommitClass: "live_publication",
            expectedAuthId: effectiveAuthId,
            expectedBodySha256: effectiveBodySha256,
            expectedPayloadSha256: input.effectDigest,
            expectedPurpose: input.purpose,
            expectedRelayName: input.relayName,
            expectedDeviceId: input.deviceId,
            expectedDeviceRevocationVersion: input.deviceRevocationVersion,
            expectedGlobalSignoutEpoch: input.globalSignoutEpoch,
            expectedPasskeyId: input.passkeyId,
            expectedCeremonyId: effectiveCeremonyId,
          })

          const commitSeq = yield* parseExactDPlus(receipt.commit_seq, "receipt.commit_seq")
          const committedFenceSeq = yield* parseExactD0(receipt.committed_fence_seq, "receipt.committed_fence_seq")

          // Tx #2: Stage unpublished domain row (published=0 / ordinary_eligible=0, result_json=NULL).
          const stagedOutcome = yield* Effect.gen(function* () {
            const latestMeta = yield* meta
            if (latestMeta.enforcementMode !== "enforced") {
              return yield* new FenceError({
                status: 503,
                code: latestMeta.enforcementMode === "fenced" ? "fence_mismatch" : latestMeta.enforcementMode,
                message: `Gate is in ${latestMeta.enforcementMode} mode; Class 2 staging refused.`,
              })
            }
            const revoked = yield* isDeviceRevoked(input.deviceId)
            const epochStale = BigInt(input.globalSignoutEpoch) < BigInt(latestMeta.globalSignoutEpoch)
            const localOk =
              input.verifyLocalPrecondition === undefined ? true : yield* input.verifyLocalPrecondition
            if (revoked || epochStale || !localOk) {
              const code = revoked ? "device_revoked" : epochStale ? "signout_epoch_stale" : "session_ended"
              const status = revoked ? 409 : 401
              yield* sql`
                UPDATE pending_commits
                SET state = 'publication_refused', refusal_code = ${code}, result_json = NULL,
                    commit_seq = ${commitSeq}, published_fence_seq = ${committedFenceSeq}
                WHERE commit_id = ${commitId} AND state = 'prepared'
              `.pipe(Effect.orDie)
              yield* recordLedgerAndAdvance({
                vaultId: cur.vaultId,
                commitSeq,
                commitId,
                enforcementGeneration: cur.enforcementGeneration,
                commitClass: "live_publication",
                terminalKind: "publication_refused",
                payloadSha256: null,
                proxyFenceSeq: committedFenceSeq,
                proxyGapMac: null,
                nowMs: yield* Clock.currentTimeMillis,
                seq1GraduationProvenance: "live_commit",
              })
              return { _tag: "refused" as const, status, code }
            }

            yield* input.stageRow(stagedRowId)
            const updated = yield* sql`
              UPDATE pending_commits
              SET state = 'staged_unpublished', staged_row_id = ${stagedRowId}, staged_row_version = 1,
                  effect_digest = ${input.effectDigest}, result_sha256 = ${input.resultSha256},
                  result_json = NULL, commit_seq = ${commitSeq}, published_fence_seq = ${committedFenceSeq}
              WHERE commit_id = ${commitId} AND state = 'prepared'
              RETURNING commit_id
            `.pipe(Effect.orDie)
            if (updated.length !== 1) {
              return yield* new FenceError({
                status: 409,
                code: "staged_row_superseded",
                message: "Staged commit was superseded before publication check.",
              })
            }
            return { _tag: "staged" as const }
          }).pipe(
            sql.withTransaction,
            Effect.catchTag("SqlError", (err) => Effect.die(err)),
            Effect.tapError((txErr) =>
              txErr.code === "gate_db_rollback_detected" ? enterFenced(txErr.message) : Effect.void,
            ),
          )

          if (stagedOutcome._tag === "refused") {
            syncGateHealth(yield* meta)
            yield* recordAckAndFloor({
              vault_id: cur.vaultId,
              enforcement_generation: genStr,
              commit_id: commitId,
              commit_seq: String(commitSeq),
              commit_class: "live_publication",
              outcome: "publication_refused",
              payload_sha256: null,
            }).pipe(Effect.ignore)
            return yield* new FenceError({
              status: stagedOutcome.status,
              code: stagedOutcome.code,
              message: "Publication refused because local authority ended before staging.",
            })
          }

          yield* finalizeStagedClass2({
            vaultId: cur.vaultId,
            enforcementGeneration: cur.enforcementGeneration,
            commitId,
            commitSeq,
            committedFenceSeq,
            opKind: input.opKind,
            stagedRowId,
            stagedRowVersion: 1,
            effectDigest: input.effectDigest,
            resultSha256: input.resultSha256,
            deviceId: input.deviceId,
            deviceRevocationVersion: input.deviceRevocationVersion,
            globalSignoutEpoch: input.globalSignoutEpoch,
            passkeyId: input.passkeyId,
            sessionBindingId: input.sessionBindingId,
            sessionHash: input.sessionHash,
            serializedResult,
            ...(input.verifyLocalPrecondition === undefined
              ? {}
              : { verifyLocalPrecondition: input.verifyLocalPrecondition }),
            activateStagedRow: input.activateStagedRow,
            deleteStagedRow: input.deleteStagedRow,
          })

          return input.result
        })

      const recheckPublishedClass2 = (input: {
        readonly commitId: string
        readonly opKind: "signin.finish" | "push.subscribe" | "push.apns" | "push.apns_v1"
        readonly deviceId: string
        readonly deviceRevocationVersion: string
        readonly globalSignoutEpoch: string
        readonly passkeyId: string
        readonly sessionBindingId: string
        readonly sessionHash: string
        readonly expectedResultJson?: string
        readonly verifyLocalRowStillActive: Effect.Effect<boolean>
        readonly deactivateLocalRow: Effect.Effect<void>
      }) =>
        Effect.gen(function* () {
          const cur = yield* requireEnforcedMeta
          const rowOpt = yield* findPendingById(input.commitId).pipe(Effect.orDie)
          if (Option.isNone(rowOpt)) {
            return yield* new FenceError({ status: 409, code: "staged_row_superseded", message: "Published commit record missing." })
          }
          const row = rowOpt.value
          const commitSeq = row.commit_seq
          const stagedRowId = row.staged_row_id
          const effectDigest = row.effect_digest
          const resultSha256 = row.result_sha256
          if (
            row.state !== "published" ||
            row.op_kind !== input.opKind ||
            row.device_id !== input.deviceId ||
            row.passkey_id !== input.passkeyId ||
            commitSeq === null ||
            stagedRowId === null ||
            effectDigest === null ||
            resultSha256 === null
          ) {
            return yield* new FenceError({ status: 409, code: "staged_row_superseded", message: "Published commit record missing." })
          }
          const storedResultJson = row.result_json
          if (storedResultJson === null || !verifyClass2ResultJson(input.opKind, storedResultJson, resultSha256)) {
            return yield* new FenceError({
              status: 409,
              code: "staged_row_superseded",
              message: "Published Class 2 commit is missing a verified stored operation result.",
            })
          }
          if (input.expectedResultJson !== undefined) {
            if (
              !verifyClass2ResultJson(input.opKind, input.expectedResultJson, resultSha256) ||
              !resultsMatchStoredClass2(input.opKind, input.expectedResultJson, storedResultJson)
            ) {
              return yield* new FenceError({
                status: 409,
                code: "staged_row_superseded",
                message: "Retry result fields do not match the published Class 2 operation result.",
              })
            }
          }
          if (!(yield* input.verifyLocalRowStillActive)) {
            return yield* new FenceError({ status: 401, code: "session_ended", message: "Published row is no longer active." })
          }
          const check = yield* Effect.result(
            authority.checkLiveCommit({
              vault_id: cur.vaultId,
              enforcement_generation: String(cur.enforcementGeneration),
              commit_id: row.commit_id,
              commit_seq: String(commitSeq),
              commit_class: "live_publication",
              op_kind: input.opKind,
              staged_row_id: stagedRowId,
              staged_row_version: String(row.staged_row_version),
              effect_digest: effectDigest,
              result_sha256: resultSha256,
              session_hash: input.sessionHash,
              session_binding_id: input.sessionBindingId,
              passkey_id: input.passkeyId,
              device_id: input.deviceId,
              device_revocation_version: input.deviceRevocationVersion,
              global_signout_epoch: input.globalSignoutEpoch,
            }),
          )
          if (check._tag === "Failure") {
            const err = check.failure
            if (isTerminalClass2Refusal(err)) {
              yield* input.deactivateLocalRow
              if (err.code === "device_revoked") {
                yield* recordDeviceRevoked(input.deviceId, cur.lastRevSeq, cur.lastFenceSeq)
              }
            }
            return yield* new FenceError({ status: err.status, code: err.code, message: err.message })
          }
          const latestMeta = yield* meta
          if (latestMeta.enforcementMode !== "enforced") {
            return yield* new FenceError({
              status: 503,
              code: latestMeta.enforcementMode === "fenced" ? "fence_mismatch" : latestMeta.enforcementMode,
              message: `Gate is in ${latestMeta.enforcementMode} mode.`,
            })
          }
          yield* verifyClass2PublishAllow({
            allow: check.success,
            expectedCommitId: row.commit_id,
            expectedCommitSeq: String(commitSeq),
            expectedOpKind: input.opKind,
            expectedStagedRowId: stagedRowId,
            expectedStagedRowVersion: String(row.staged_row_version),
            expectedEffectDigest: effectDigest,
            expectedResultSha256: resultSha256,
            expectedDeviceId: input.deviceId,
            expectedDeviceRevocationVersion: input.deviceRevocationVersion,
            expectedGlobalSignoutEpoch: input.globalSignoutEpoch,
            expectedSessionBindingId: input.sessionBindingId,
            expectedSessionHash: input.sessionHash,
            expectedPasskeyId: input.passkeyId,
          })
          if (!(yield* input.verifyLocalRowStillActive)) {
            return yield* new FenceError({ status: 401, code: "session_ended", message: "Published row ended during retry check." })
          }
          return storedResultJson
        })

      const isCaseBSeq1BoundaryResponse = (resp: CommitReconcileResponse, genesisDigest: string): boolean => {
        const first = resp.generation_boundaries[0]
        if (first === undefined) return false
        if (
          first.boundary_commit_seq !== "1" ||
          first.prev_generation !== "1" ||
          first.new_generation !== "2" ||
          first.prior_gc_floor_commit_seq !== "0" ||
          first.prior_gc_floor_digest_chain !== genesisDigest ||
          resp.gc_floor_commit_seq !== "0" ||
          resp.gc_floor_digest_chain !== genesisDigest
        ) {
          return false
        }
        const hasGen1OrSeq1 =
          resp.unacked_class1_redos.some((e) => e.commit_seq === "1" || e.enforcement_generation === "1") ||
          resp.unacked_terminal_gaps.some((e) => e.commit_seq === "1" || e.enforcement_generation === "1") ||
          resp.retired_class2_entries.some((e) => e.commit_seq === "1" || e.enforcement_generation === "1") ||
          resp.pending_acks.some((e) => e.commit_seq === "1" || e.enforcement_generation === "1")
        return !hasGen1OrSeq1
      }

      const verifyBoundaryChain = (params: {
        readonly commitKey: Uint8Array
        readonly vaultId: string
        readonly boundaries: ReadonlyArray<GenerationBoundaryResponse>
        readonly startGen: number
        readonly targetGen: number
        readonly minSeq: number
        readonly minFence: number
        readonly maxFence: number
      }): Effect.Effect<boolean, FenceError> =>
        Effect.gen(function* () {
          if (params.startGen === params.targetGen) {
            return params.boundaries.length === 0
          }
          if (params.targetGen < params.startGen || params.boundaries.length === 0) return false
          let curGenNum = params.startGen
          let prevSeq = params.minSeq
          let prevFence = params.minFence
          for (const b of params.boundaries) {
            const { generation_boundary_mac, boundary_commit_id: _ignoredBid, ...bPayload } = b
            if (!verifyCanonicalMac(params.commitKey, macPrefixes.generationBoundary, bPayload, generation_boundary_mac)) {
              return false
            }
            const prevG = yield* parseExactDPlus(b.prev_generation, "boundary.prev_generation")
            const newG = yield* parseExactDPlus(b.new_generation, "boundary.new_generation")
            const bSeq = yield* parseExactDPlus(b.boundary_commit_seq, "boundary.boundary_commit_seq")
            const bFence = yield* parseExactD0(b.committed_fence_seq, "boundary.committed_fence_seq")
            if (
              b.vault_id !== params.vaultId ||
              prevG !== curGenNum ||
              newG !== curGenNum + 1 ||
              bSeq <= prevSeq ||
              bFence <= prevFence ||
              bFence > params.maxFence
            ) {
              return false
            }
            curGenNum = newG
            prevSeq = bSeq
            prevFence = bFence
          }
          return curGenNum === params.targetGen
        })

      const recoverStagedClass2Row = (
        row: PendingCommitRecord,
        vaultId: string,
        cur: GateMeta,
        callbacks: Pick<ReconcileCallbacks, "activateStagedRow" | "deleteStagedRow" | "verifyStagedPrecondition">,
      ): Effect.Effect<void, FenceError> =>
        Effect.gen(function* () {
          if (callbacks.activateStagedRow === undefined || callbacks.deleteStagedRow === undefined) {
            return yield* new FenceError({
              status: 503,
              code: "staged_recovery_unavailable",
              message: `Cannot open traffic with unrecovered staged Class 2 commit ${row.commit_id}.`,
            })
          }
          const parsed = parseStrictJsonObject(row.payload_json)
          const opKind = row.op_kind
          if (
            parsed === undefined ||
            row.commit_seq === null ||
            row.staged_row_id === null ||
            row.effect_digest === null ||
            row.result_sha256 === null ||
            row.device_id === null ||
            (opKind !== "signin.finish" && opKind !== "push.subscribe" && opKind !== "push.apns" && opKind !== "push.apns_v1")
          ) {
            return yield* new FenceError({
              status: 503,
              code: "staged_recovery_unavailable",
              message: `Malformed staged Class 2 commit ${row.commit_id} during startup recovery.`,
            })
          }
          const sessionHash = isRecordWithString(parsed, "session_hash")
          const sessionBindingId =
            isRecordWithString(parsed, "session_binding_id") ?? isRecordWithString(parsed, "gate_binding_id")
          const drv = isRecordWithString(parsed, "device_revocation_version") ?? "1"
          const epoch = isRecordWithString(parsed, "global_signout_epoch") ?? String(cur.globalSignoutEpoch)
          let stagedPushMeta: StagedPushResultSource | undefined = undefined
          if (opKind === "push.subscribe" || opKind === "push.apns" || opKind === "push.apns_v1") {
            const stagedPushOpt = yield* SqlSchema.findOneOption({
              Request: Schema.String,
              Result: Schema.Struct({
                device_key: Schema.NullOr(Schema.String),
                subscription_id: Schema.NullOr(Schema.String),
                subscription_revision: Schema.Number,
                muted: Schema.String,
              }),
              execute: (id) =>
                sql`SELECT device_key, subscription_id, subscription_revision, muted
                    FROM push_subscriptions
                    WHERE staged_row_id = ${id} AND status = 'staged'`,
            })(row.staged_row_id).pipe(Effect.orDie)
            if (Option.isSome(stagedPushOpt)) {
              stagedPushMeta = stagedPushOpt.value
            }
          }
          const verifiedResultJson = reconstructStagedClass2ResultJson(
            vaultId,
            opKind,
            row,
            parsed,
            stagedPushMeta,
          )
          if (sessionHash === undefined || sessionBindingId === undefined || verifiedResultJson === undefined) {
            return yield* new FenceError({
              status: 503,
              code: "staged_recovery_unavailable",
              message: `Missing session bindings or unverified result digest on staged Class 2 commit ${row.commit_id}.`,
            })
          }
          const activate = callbacks.activateStagedRow
          const del = callbacks.deleteStagedRow
          const precond = callbacks.verifyStagedPrecondition
          yield* finalizeStagedClass2({
            vaultId,
            enforcementGeneration: row.enforcement_generation,
            commitId: row.commit_id,
            commitSeq: row.commit_seq,
            committedFenceSeq: row.published_fence_seq ?? cur.lastFenceSeq,
            opKind,
            stagedRowId: row.staged_row_id,
            stagedRowVersion: row.staged_row_version,
            effectDigest: row.effect_digest,
            resultSha256: row.result_sha256,
            deviceId: row.device_id,
            deviceRevocationVersion: drv,
            globalSignoutEpoch: epoch,
            passkeyId: row.passkey_id,
            sessionBindingId,
            sessionHash,
            serializedResult: verifiedResultJson,
            ...(precond === undefined ? {} : { verifyLocalPrecondition: precond(row) }),
            activateStagedRow: () => activate(row),
            deleteStagedRow: () => del(row),
            allowResetPending: true,
          }).pipe(
            Effect.catchTag("FenceError", (err) =>
              Effect.gen(function* () {
                const afterOpt = yield* findPendingById(row.commit_id).pipe(Effect.orDie)
                const resolved =
                  Option.isSome(afterOpt) &&
                  (afterOpt.value.state === "publication_refused" ||
                    afterOpt.value.state === "published" ||
                    afterOpt.value.state === "aborted")
                if (err.status >= 400 && err.status < 500 && resolved) {
                  return
                }
                return yield* Effect.fail(err)
              }),
            ),
          )
        })

      const stageAndFinalizePreparedClass2 = (input: {
        readonly row: PendingCommitRecord
        readonly receipt: CommitAuthorizeReceiptPayload
        readonly stageRow: (stagedRowId: string) => Effect.Effect<void>
        readonly verifyStagedPrecondition?: (row: PendingCommitRecord) => Effect.Effect<boolean>
        readonly activateStagedRow: (row: PendingCommitRecord) => Effect.Effect<boolean>
        readonly deleteStagedRow: (row: PendingCommitRecord) => Effect.Effect<void>
      }): Effect.Effect<void, FenceError> =>
        Effect.gen(function* () {
          const cur = yield* meta
          if (cur.vaultId === null || cur.enforcementGeneration < 1) {
            return yield* new FenceError({
              status: 503,
              code: "fence_mismatch",
              message: "Gate fence is not initialized for prepared Class 2 recovery.",
            })
          }
          const commitSeq = yield* parseExactDPlus(input.receipt.commit_seq, "receipt.commit_seq")
          const fenceSeq = yield* parseExactD0(input.receipt.committed_fence_seq, "receipt.committed_fence_seq")
          const stagedRowId = yield* randomBase64Url(16)
          yield* Effect.gen(function* () {
            const claimed = yield* sql`
              UPDATE pending_commits
              SET state = 'staged_unpublished',
                  staged_row_id = ${stagedRowId},
                  staged_row_version = 1,
                  effect_digest = coalesce(effect_digest, payload_sha256),
                  commit_seq = ${commitSeq},
                  published_fence_seq = ${fenceSeq}
              WHERE commit_id = ${input.row.commit_id} AND state = 'prepared'
              RETURNING commit_id
            `.pipe(Effect.orDie)
            if (claimed.length === 1) {
              yield* input.stageRow(stagedRowId)
            }
          }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (e) => Effect.die(e)))

          const refreshedOpt = yield* findPendingById(input.row.commit_id).pipe(Effect.orDie)
          if (Option.isNone(refreshedOpt)) {
            return yield* new FenceError({
              status: 503,
              code: "staged_recovery_unavailable",
              message: `Prepared Class 2 commit ${input.row.commit_id} vanished during recovery.`,
            })
          }
          const refreshed = refreshedOpt.value
          if (
            refreshed.state === "published" ||
            refreshed.state === "publication_refused" ||
            refreshed.state === "aborted"
          ) {
            return
          }
          if (refreshed.state !== "staged_unpublished") {
            return yield* new FenceError({
              status: 503,
              code: "staged_recovery_unavailable",
              message: `Prepared Class 2 commit ${input.row.commit_id} entered unexpected state ${refreshed.state}.`,
            })
          }
          yield* recoverStagedClass2Row(refreshed, cur.vaultId, cur, {
            activateStagedRow: input.activateStagedRow,
            deleteStagedRow: input.deleteStagedRow,
            ...(input.verifyStagedPrecondition === undefined
              ? {}
              : { verifyStagedPrecondition: input.verifyStagedPrecondition }),
          })
        })

      const reconcileBeforeServe = (callbacks: ReconcileCallbacks = {}) =>
        Effect.gen(function* () {
          let cur = yield* meta
          syncHealthIfChanged(cur)
          if (cur.enforcementMode === "fenced") {
            return yield* new FenceError({
              status: 503,
              code: "fence_mismatch",
              message: "Gate is in fenced mode; refusing to reconcile or reopen.",
            })
          }
          const retainedStagedHelpers: RetainedStagedFenceHelpers = {
            commitReconcile: (input) =>
              authority.commitReconcile({
                vault_id: input.vaultId,
                gate_enforcement_generation: "0",
                contiguous_terminal_seq: "0",
                ledger_digest_at_contiguous: commitChainGenesis(input.vaultId),
                known_entries_above_gc_floor: [],
                last_rev_seq: String(input.lastRevSeq),
              }),
            verifyZeroAllocationEnforcedGenesis: (input) =>
              verifyZeroAllocationGenesis({
                resp: input.resp,
                vaultId: input.vaultId,
                minFenceSeq: input.minFenceSeq,
                minEpoch: input.minEpoch,
              }),
            setVerifiedStagedWitness,
            publishPauseFloor,
            publishFencedHealth,
            syncHealth,
            failFence: (code, message) => new FenceError({ status: 503, code, message }),
          }
          if ((cur.vaultId === null || cur.enforcementGeneration < 1) && callbacks.adoptStagedStartOver !== undefined) {
            yield* callbacks.adoptStagedStartOver((input) =>
              Effect.gen(function* () {
                const adoptSecret = yield* requireSeamSecret
                const adoptCommitKey = deriveSeamSubkey(adoptSecret, seamSubkeyLabels.commitReceipt)
                const genesisDigest = commitChainGenesis(input.vaultId)
                const resp = yield* authority
                  .commitReconcile({
                    vault_id: input.vaultId,
                    gate_enforcement_generation: String(input.expectedGeneration),
                    contiguous_terminal_seq: "0",
                    ledger_digest_at_contiguous: genesisDigest,
                    known_entries_above_gc_floor: [],
                    last_rev_seq: "0",
                  })
                  .pipe(
                    Effect.mapError((err) => new FenceError({ status: err.status, code: err.code, message: err.message })),
                  )
                if (resp.vault_id !== input.vaultId) {
                  return yield* new FenceError({
                    status: 503,
                    code: "fence_mismatch",
                    message: "Proxy commit-reconcile vault_id does not match authorized successor Vault.",
                  })
                }
                const gcFloorSeq = yield* parseExactD0(resp.gc_floor_commit_seq, "response.gc_floor_commit_seq")
                if (gcFloorSeq !== 0 || resp.gc_floor_digest_chain !== genesisDigest) {
                  return yield* new FenceError({
                    status: 503,
                    code: "gate_db_rollback_detected",
                    message: "Proxy commit-reconcile GC floor or genesis digest chain disagrees with fresh successor Vault adoption.",
                  })
                }
                const proxyGen = yield* parseExactDPlus(resp.enforcement_generation, "response.enforcement_generation")
                const proxyEpoch = yield* parseExactDPlus(resp.global_signout_epoch, "response.global_signout_epoch")
                const proxyFenceSeq = yield* parseExactD0(resp.fence_seq, "response.fence_seq")
                if (proxyGen < input.expectedGeneration || proxyFenceSeq < input.minFenceSeq) {
                  return yield* new FenceError({
                    status: 503,
                    code: "fence_mismatch",
                    message: "Proxy commit-reconcile generation or fence_seq is behind authorized successor VaultState.",
                  })
                }
                if (
                  !(yield* verifyBoundaryChain({
                    commitKey: adoptCommitKey,
                    vaultId: input.vaultId,
                    boundaries: resp.generation_boundaries,
                    startGen: input.expectedGeneration,
                    targetGen: proxyGen,
                    minSeq: 0,
                    minFence: 0,
                    maxFence: proxyFenceSeq,
                  }))
                ) {
                  return yield* new FenceError({
                    status: 503,
                    code: "fence_mismatch",
                    message: "GenerationBoundary chain failed MAC, unit-generation, or Fence-order verification before adoption.",
                  })
                }
                for (const gap of resp.unacked_terminal_gaps) {
                  const { proxy_gap_mac, ...gapPayload } = gap
                  const gapSeq = yield* parseExactDPlus(gapPayload.commit_seq, "gap.commit_seq")
                  const gapGen = yield* parseExactDPlus(gapPayload.enforcement_generation, "gap.enforcement_generation")
                  const gapFenceSeq = yield* parseExactD0(gapPayload.committed_fence_seq, "gap.committed_fence_seq")
                  if (gapGen > proxyGen || gapFenceSeq > proxyFenceSeq) {
                    return yield* new FenceError({
                      status: 503,
                      code: "fence_mismatch",
                      message: `TerminalGap ${gapPayload.commit_id} (seq ${gapSeq}) exceeds reconciled authority bounds before adoption.`,
                    })
                  }
                  if (!verifyCanonicalMac(adoptCommitKey, macPrefixes.terminalGap, gapPayload, proxy_gap_mac)) {
                    return yield* new FenceError({
                      status: 503,
                      code: "fence_mismatch",
                      message: "TerminalGap MAC verification failed before staged start-over adoption.",
                    })
                  }
                }
                for (const redo of resp.unacked_class1_redos) {
                  const redoSeq = yield* parseExactDPlus(redo.commit_seq, "redo.commit_seq")
                  const redoGen = yield* parseExactDPlus(redo.enforcement_generation, "redo.enforcement_generation")
                  const redoFenceSeq = yield* parseExactD0(redo.committed_fence_seq, "redo.committed_fence_seq")
                  if (redoGen > proxyGen || redoFenceSeq > proxyFenceSeq) {
                    return yield* new FenceError({
                      status: 503,
                      code: "fence_mismatch",
                      message: `Class 1 redo ${redo.commit_id} exceeds reconciled authority bounds before adoption.`,
                    })
                  }
                  if (callbacks.applyHistoricRedo === undefined) {
                    return yield* new FenceError({
                      status: 503,
                      code: "redo_applier_unavailable",
                      message: `Cannot adopt successor with unapplied Class 1 redo ${redo.commit_id} without redo applier.`,
                    })
                  }
                  const existingRow = yield* readLedgerBySeq(redoSeq).pipe(Effect.orDie)
                  if (Option.isSome(existingRow)) {
                    if (
                      existingRow.value.commit_id !== redo.commit_id ||
                      existingRow.value.enforcement_generation !== redoGen ||
                      existingRow.value.terminal_kind !== "applied" ||
                      existingRow.value.payload_sha256 !== redo.payload_sha256
                    ) {
                      return yield* new FenceError({
                        status: 503,
                        code: "gate_db_rollback_detected",
                        message: `Existing ledger row at seq ${redoSeq} diverges from Class 1 redo ${redo.commit_id} before adoption.`,
                      })
                    }
                    continue
                  }
                  if (redo.redo_payload_json === null) {
                    return yield* new FenceError({
                      status: 503,
                      code: "redo_apply_failed",
                      message: `Class 1 redo ${redo.commit_id} (${redo.op_kind}) lacks redo_payload_json with no applied local ledger row; refusing adoption before consuming operator evidence.`,
                    })
                  }
                  if (sha256Hex(redo.redo_payload_json) !== redo.payload_sha256) {
                    return yield* new FenceError({
                      status: 503,
                      code: "fence_mismatch",
                      message: `Class 1 redo payload digest mismatch for ${redo.commit_id} before adoption.`,
                    })
                  }
                  if (callbacks.validateHistoricRedo !== undefined) {
                    yield* callbacks.validateHistoricRedo(redo)
                  }
                }
                for (const retired of resp.retired_class2_entries) {
                  yield* parseExactDPlus(retired.commit_seq, "retired.commit_seq")
                  const rGen = yield* parseExactDPlus(retired.enforcement_generation, "retired.enforcement_generation")
                  const rFenceSeq = yield* parseExactD0(retired.committed_fence_seq, "retired.committed_fence_seq")
                  if (rGen > proxyGen || rFenceSeq > proxyFenceSeq) {
                    return yield* new FenceError({
                      status: 503,
                      code: "fence_mismatch",
                      message: `Retired Class 2 entry ${retired.commit_id} exceeds reconciled authority bounds before adoption.`,
                    })
                  }
                }
                return { proxyGen, proxyEpoch, proxyFenceSeq }
              }),
            )
            const prevVaultId = cur.vaultId
            const nextCur = yield* meta
            const changed =
              nextCur.vaultId !== cur.vaultId ||
              nextCur.enforcementMode !== cur.enforcementMode ||
              nextCur.enforcementGeneration !== cur.enforcementGeneration ||
              nextCur.pendingReconcileGeneration !== cur.pendingReconcileGeneration
            cur = nextCur
            if (changed || cur.enforcementGeneration >= 1) {
              verifiedStagedWitness = null
            }
            if (changed) {
              syncHealthIfChanged(
                cur,
                prevVaultId !== null && nextCur.vaultId !== prevVaultId
                  ? { verifiedIdentityTransition: true }
                  : undefined,
              )
            }
          }
          if (
            cur.vaultId === null &&
            cur.enforcementGeneration === 0 &&
            cur.enforcementMode !== "fenced" &&
            callbacks.adoptInitialEnforcedSetup !== undefined
          ) {
            yield* callbacks.adoptInitialEnforcedSetup((input) =>
              Effect.gen(function* () {
                const genesisDigest = commitChainGenesis(input.vaultId)
                const resp = yield* authority
                  .commitReconcile({
                    vault_id: input.vaultId,
                    gate_enforcement_generation: "1",
                    contiguous_terminal_seq: "0",
                    ledger_digest_at_contiguous: genesisDigest,
                    known_entries_above_gc_floor: [],
                    last_rev_seq: "0",
                  })
                  .pipe(
                    Effect.mapError((err) => new FenceError({ status: err.status, code: err.code, message: err.message })),
                  )
                const ver = verifyZeroAllocationGenesis({
                  resp,
                  vaultId: input.vaultId,
                  minFenceSeq: input.minFenceSeq,
                  exactEpoch: 1,
                })
                if (!ver.ok) {
                  return yield* new FenceError({
                    status: 503,
                    code: ver.code,
                    message: ver.message,
                  })
                }
                return {
                  proxyEpoch: ver.proxyEpoch,
                  proxyFenceSeq: ver.proxyFenceSeq,
                  fenceWitnessHash: ver.fenceWitnessHash,
                }
              }),
            )
            const nextCur = yield* meta
            const changed =
              nextCur.vaultId !== cur.vaultId ||
              nextCur.enforcementMode !== cur.enforcementMode ||
              nextCur.enforcementGeneration !== cur.enforcementGeneration ||
              nextCur.pendingReconcileGeneration !== cur.pendingReconcileGeneration
            cur = nextCur
            if (changed) {
              syncHealthNow(cur)
            }
          }
          let justBoundRetainedStaged = false
          if (
            cur.vaultId === null &&
            cur.enforcementGeneration === 0 &&
            cur.enforcementMode !== "fenced" &&
            callbacks.bindRetainedStagedVault !== undefined
          ) {
            const bindRes = yield* callbacks.bindRetainedStagedVault(retainedStagedHelpers)
            justBoundRetainedStaged = bindRes.bound
            if (bindRes.bound) {
              cur = yield* meta
            }
          }
          if (
            !justBoundRetainedStaged &&
            cur.vaultId !== null &&
            cur.enforcementMode === "staged" &&
            cur.enforcementGeneration === 0 &&
            callbacks.reconcileRetainedStaged !== undefined
          ) {
            const retainedRes = yield* callbacks.reconcileRetainedStaged(retainedStagedHelpers)
            if (retainedRes.outcome !== "promoted") return
            cur = yield* meta
          }
          if (cur.vaultId === null || cur.enforcementGeneration < 1) return
          const vaultId = cur.vaultId
          if (cur.pendingReconcileVaultId !== null && cur.pendingReconcileVaultId !== vaultId) {
            return yield* new FenceError({
              status: 503,
              code: "fence_mismatch",
              message: "Persisted pending reconcile vault does not match current vault.",
            })
          }
          const requiredMinGen = Math.max(
            cur.enforcementGeneration,
            cur.pendingReconcileGeneration,
            callbacks.minTargetGeneration ?? 0,
          )

          const secret = yield* requireSeamSecret
          const commitKey = deriveSeamSubkey(secret, seamSubkeyLabels.commitReceipt)

          // Shared helper: call read-only POST /v1/devices/commit-reconcile and verify
          // unconditional watermark presence, vault_id, gc_floor_digest_chain, rollback checks,
          // non-initial next_commit_seq monotonicity when present, and GenerationBoundary chains.
          const fetchAndVerifyReconcile = () =>
            Effect.gen(function* () {
              const wmOpt = yield* readWatermark().pipe(Effect.orDie)
              if (Option.isNone(wmOpt)) {
                yield* enterFenced("missing gate_commit_watermarks singleton row during commit-reconcile")
                return yield* new FenceError({
                  status: 503,
                  code: "gate_db_rollback_detected",
                  message: "Gate commit watermarks singleton row is missing.",
                })
              }
              const contiguous = wmOpt.value.contiguous_terminal_seq
              const contiguousDigest =
                wmOpt.value.applied_digest_chain !== null
                  ? wmOpt.value.applied_digest_chain
                  : commitChainGenesis(vaultId)
              const persistedGcFloor = wmOpt.value.gc_floor_commit_seq
              const knownGcFloor = Math.max(persistedGcFloor, callbacks.knownGcFloorCommitSeq ?? 0)
              let ledgerDigestAtGcFloor: string | undefined = undefined
              if (knownGcFloor > 0) {
                const d = yield* digestAtSeq(knownGcFloor)
                if (d === null) {
                  yield* enterFenced(`missing local ledger digest at known gc_floor_commit_seq ${knownGcFloor}`)
                  return yield* new FenceError({
                    status: 503,
                    code: "gate_db_rollback_detected",
                    message: "Gate commit ledger is missing entries below known GC floor.",
                  })
                }
                ledgerDigestAtGcFloor = d
              }
              const entriesAboveGcFloor = yield* readLedgerFrom(knownGcFloor).pipe(Effect.orDie)

              const response = yield* authority
                .commitReconcile({
                  vault_id: vaultId,
                  gate_enforcement_generation: String(cur.enforcementGeneration),
                  contiguous_terminal_seq: String(contiguous),
                  ...(ledgerDigestAtGcFloor === undefined ? {} : { ledger_digest_at_gc_floor: ledgerDigestAtGcFloor }),
                  ledger_digest_at_contiguous: contiguousDigest,
                  known_entries_above_gc_floor: entriesAboveGcFloor.map((r) => ({
                    commit_seq: String(r.commit_seq),
                    commit_id: r.commit_id,
                    enforcement_generation: String(r.enforcement_generation),
                    commit_class: r.commit_class,
                    terminal_kind: r.terminal_kind,
                    payload_sha256: r.payload_sha256,
                    proxy_fence_seq: String(r.proxy_fence_seq),
                  })),
                  last_rev_seq: String(cur.lastRevSeq),
                })
                .pipe(
                  Effect.catchTag("DeviceAuthorityError", (err) =>
                    Effect.gen(function* () {
                      // Precedence 1: authoritative rollback-coded 503 ALWAYS enters sticky `fenced`
                      // BEFORE any retryable/transient 503 handling!
                      if (err.code === "gate_db_rollback_detected" || err.code === "proxy_rollback_detected") {
                        yield* enterFenced(err.code)
                      }
                      return yield* new FenceError({ status: err.status, code: err.code, message: err.message })
                    }),
                  ),
                )

              if (response.vault_id !== vaultId) {
                yield* enterFenced("commit-reconcile vault_id mismatch")
                return yield* new FenceError({
                  status: 503,
                  code: "fence_mismatch",
                  message: "Proxy commit-reconcile vault_id mismatch.",
                })
              }

              // Verify Proxy's reported gc_floor_digest_chain against Gate's own ledger at gc_floor_commit_seq.
              const gcFloorSeq = yield* parseExactD0(response.gc_floor_commit_seq, "response.gc_floor_commit_seq").pipe(
                Effect.tapError((e) => enterFenced(e.message)),
              )
              const contigAckedSeq = yield* parseExactD0(
                response.contiguous_acked_commit_seq,
                "response.contiguous_acked_commit_seq",
              ).pipe(Effect.tapError((e) => enterFenced(e.message)))
              if (response.next_commit_seq !== undefined) {
                const proxyNextSeq = yield* parseExactDPlus(
                  response.next_commit_seq,
                  "response.next_commit_seq",
                ).pipe(Effect.tapError((e) => enterFenced(e.message)))
                const maxLocalAboveGap = entriesAboveGcFloor.reduce(
                  (acc, r) => (r.commit_seq > acc ? r.commit_seq : acc),
                  0,
                )
                if (
                  proxyNextSeq <= contiguous ||
                  proxyNextSeq <= gcFloorSeq ||
                  proxyNextSeq <= contigAckedSeq ||
                  proxyNextSeq <= maxLocalAboveGap
                ) {
                  yield* enterFenced("proxy next_commit_seq violates monotonicity against gate or proxy watermarks")
                  return yield* new FenceError({
                    status: 503,
                    code: "proxy_rollback_detected",
                    message: "Proxy next_commit_seq is not strictly greater than contiguous/GC/acked/above-gap commit sequences.",
                  })
                }
              }
              if (contiguous < gcFloorSeq) {
                yield* enterFenced("gate contiguous_terminal_seq behind proxy gc_floor_commit_seq")
                return yield* new FenceError({
                  status: 503,
                  code: "gate_db_rollback_detected",
                  message: "Gate commit ledger is behind Proxy GC floor.",
                })
              }
              const localFloorDigest = yield* digestAtSeq(gcFloorSeq)
              if (localFloorDigest === null || localFloorDigest !== response.gc_floor_digest_chain) {
                yield* enterFenced("gate gc_floor_digest_chain missing or mismatched")
                return yield* new FenceError({
                  status: 503,
                  code: "gate_db_rollback_detected",
                  message: "Gate commit ledger digest at GC floor is missing or disagrees with Proxy.",
                })
              }

              const proxyGen = yield* parseExactDPlus(
                response.enforcement_generation,
                "response.enforcement_generation",
              ).pipe(Effect.tapError((e) => enterFenced(e.message)))
              const proxyFenceSeq = yield* parseExactD0(response.fence_seq, "response.fence_seq").pipe(
                Effect.tapError((e) => enterFenced(e.message)),
              )
              if (proxyGen < cur.enforcementGeneration || proxyFenceSeq < cur.lastFenceSeq) {
                yield* enterFenced("proxy enforcement_generation or fence_seq behind gate")
                return yield* new FenceError({
                  status: 503,
                  code: "proxy_rollback_detected",
                  message: "Proxy enforcement generation or Fence sequence is behind Gate.",
                })
              }
              if (
                !(yield* verifyBoundaryChain({
                  commitKey,
                  vaultId,
                  boundaries: response.generation_boundaries,
                  startGen: cur.enforcementGeneration,
                  targetGen: proxyGen,
                  minSeq: 0,
                  minFence: 0,
                  maxFence: proxyFenceSeq,
                }))
              ) {
                yield* enterFenced("invalid GenerationBoundary chain in commit-reconcile")
                return yield* new FenceError({
                  status: 503,
                  code: "fence_mismatch",
                  message: "GenerationBoundary chain failed MAC, unit-generation, or Fence-order verification.",
                })
              }
              if (proxyGen < requiredMinGen) {
                return yield* new FenceError({
                  status: 503,
                  code: "fence_mismatch",
                  message: `Refusing to reconcile or reopen Gate before generation ${requiredMinGen} is installed (Proxy at ${proxyGen}).`,
                })
              }

              return { response, gcFloorSeq, persistedGcFloor, proxyGen, proxyFenceSeq }
            })

          const countTable = (table: "gate_commit_ledger" | "pending_commits") =>
            Effect.gen(function* () {
              const raw =
                table === "gate_commit_ledger"
                  ? yield* sql`SELECT count(*) AS n FROM gate_commit_ledger`.pipe(Effect.orDie)
                  : yield* sql`SELECT count(*) AS n FROM pending_commits`.pipe(Effect.orDie)
              const rows = yield* Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ n: Schema.Number })))(raw).pipe(
                Effect.orDie,
              )
              return rows[0]?.n ?? 0
            })

          // -------------------------------------------------------------------
          // Dedicated initial-setup first-reopen branch for `(1, NULL)` — runs
          // STRICTLY BEFORE Step 0 / Step 2 callbacks, ledger writes, or acks!
          // -------------------------------------------------------------------
          if (cur.pendingInitialSetupGenesis && cur.initialGenesisFenceWitness === null) {
            const preWmOpt = yield* readWatermark().pipe(Effect.orDie)
            const preLedgerCount = yield* countTable("gate_commit_ledger")
            const prePendingCount = yield* countTable("pending_commits")
            if (
              cur.enforcementMode !== "reset_pending" ||
              cur.enforcementGeneration !== 1 ||
              Option.isNone(preWmOpt) ||
              preWmOpt.value.contiguous_terminal_seq !== 0 ||
              preWmOpt.value.gc_floor_commit_seq !== 0 ||
              preWmOpt.value.applied_digest_chain !== null ||
              preLedgerCount !== 0 ||
              prePendingCount !== 0
            ) {
              yield* enterFenced("non-pristine local state before initial setup first reopen (1, NULL)")
              return yield* new FenceError({
                status: 503,
                code: "gate_db_rollback_detected",
                message: "Initial setup first reopen refused: local watermark, ledger, or pending_commits is not pristine.",
              })
            }

            const { response } = yield* fetchAndVerifyReconcile()
            const ver = verifyZeroAllocationGenesis({
              resp: response,
              vaultId,
              minFenceSeq: cur.lastFenceSeq,
              minEpoch: Math.max(1, cur.globalSignoutEpoch),
            })
            if (!ver.ok) {
              if (ver.stickyFence) {
                yield* enterFenced(ver.message)
              }
              return yield* new FenceError({
                status: 503,
                code: ver.code,
                message: ver.message,
              })
            }

            const preReopenRev = getGateHealthRevision()
            const reopenStatus = yield* Effect.gen(function* () {
              const txWmOpt = yield* readWatermark().pipe(Effect.orDie)
              const [lRow] = yield* Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                yield* sql`SELECT count(*) AS n FROM gate_commit_ledger`.pipe(Effect.orDie),
              ).pipe(Effect.orDie)
              const [pRow] = yield* Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                yield* sql`SELECT count(*) AS n FROM pending_commits`.pipe(Effect.orDie),
              ).pipe(Effect.orDie)
              if (
                Option.isNone(txWmOpt) ||
                txWmOpt.value.contiguous_terminal_seq !== 0 ||
                txWmOpt.value.gc_floor_commit_seq !== 0 ||
                txWmOpt.value.applied_digest_chain !== null ||
                (lRow?.n ?? 0) !== 0 ||
                (pRow?.n ?? 0) !== 0
              ) {
                return "non_pristine" as const
              }
              const updated = yield* sql`
                UPDATE gate_meta
                SET enforcement_mode = 'enforced',
                    pending_reconcile_vault_id = NULL,
                    pending_reconcile_generation = 0,
                    global_signout_epoch = max(global_signout_epoch, ${ver.proxyEpoch}),
                    last_fence_seq = max(last_fence_seq, ${ver.proxyFenceSeq}),
                    pending_initial_setup_genesis = 1,
                    initial_genesis_fence_witness = ${ver.fenceWitnessHash}
                WHERE id = 1
                  AND vault_id = ${vaultId}
                  AND enforcement_mode = 'reset_pending'
                  AND enforcement_generation = 1
                  AND pending_reconcile_vault_id = ${vaultId}
                  AND pending_reconcile_generation = 1
                  AND pending_initial_setup_genesis = 1
                  AND initial_genesis_fence_witness IS NULL
                RETURNING enforcement_mode
              `.pipe(Effect.orDie)
              if (updated.length !== 1) return "cas_failed" as const
              bumpDurableAuthorityGen(sql)
              return "reopened" as const
            }).pipe(sql.withTransaction, (tx) => withDurableAuthorityWrite(sql, tx), Effect.catchTag("SqlError", Effect.die))

            if (reopenStatus === "non_pristine") {
              yield* enterFenced("local state became non-pristine before initial setup first reopen commit")
              return yield* new FenceError({
                status: 503,
                code: "gate_db_rollback_detected",
                message: "Initial setup first reopen aborted: local watermark, ledger, or pending state changed.",
              })
            }
            if (reopenStatus !== "reopened") {
              return yield* new FenceError({
                status: 503,
                code: "fence_mismatch",
                message: "Refusing initial setup first reopen: gate_meta binding changed during reconciliation.",
              })
            }
            syncGateHealth(yield* meta, { expectedRevision: preReopenRev })
            return
          }

          const retirePriorGenerationAccessInTx = (maxPrevGen: number) =>
            Effect.gen(function* () {
              yield* sql`DELETE FROM sessions WHERE enforcement_generation <= ${maxPrevGen}`.pipe(Effect.orDie)
              yield* sql`DELETE FROM signins WHERE enforcement_generation <= ${maxPrevGen}`.pipe(Effect.orDie)
              yield* sql`UPDATE push_subscriptions SET ordinary_eligible = 0 WHERE enforcement_generation <= ${maxPrevGen}`.pipe(
                Effect.orDie,
              )
              yield* sql`DELETE FROM push_subscriptions WHERE status = 'staged' AND enforcement_generation <= ${maxPrevGen}`.pipe(
                Effect.orDie,
              )
            })

          // -------------------------------------------------------------------
          // Pre-effect sequence-1 provenance gate, normalized above-gap check,
          // and distinct restart CAS for `(1, W_captured)` — runs STRICTLY
          // BEFORE ordinary Step 0 / Step 2 callbacks, ledger writes, or acks!
          // -------------------------------------------------------------------
          let verifiedCaseBSeq1Boundary = false
          if (cur.pendingInitialSetupGenesis && cur.initialGenesisFenceWitness !== null) {
            const capturedWitness = cur.initialGenesisFenceWitness
            const genesisDigest = commitChainGenesis(vaultId)
            if (!isHex64(capturedWitness) || cur.enforcementGeneration !== 1) {
              yield* enterFenced("corrupt (1, W) initial setup metadata during restart reconcile")
              return yield* new FenceError({
                status: 503,
                code: "gate_db_rollback_detected",
                message: "Invalid initial_genesis_fence_witness or generation in (1, W) state.",
              })
            }

            const preWmOpt = yield* readWatermark().pipe(Effect.orDie)
            const localLedgerRows = yield* readLedgerAll().pipe(Effect.orDie)
            const hasSeqLe1 = localLedgerRows.some((r) => r.commit_seq <= 1)
            if (
              Option.isNone(preWmOpt) ||
              preWmOpt.value.contiguous_terminal_seq !== 0 ||
              preWmOpt.value.gc_floor_commit_seq !== 0 ||
              (preWmOpt.value.applied_digest_chain !== null && preWmOpt.value.applied_digest_chain !== genesisDigest) ||
              hasSeqLe1 ||
              (localLedgerRows.length > 0 && preWmOpt.value.applied_digest_chain !== genesisDigest)
            ) {
              yield* enterFenced("corrupt local watermark or ledger state in (1, W) initial setup restart")
              return yield* new FenceError({
                status: 503,
                code: "gate_db_rollback_detected",
                message: "Invalid watermark or commit_seq <= 1 ledger state while pending_initial_setup_genesis = 1.",
              })
            }

            const localPendingRows = yield* findActivePending().pipe(Effect.orDie)
            const localPendingById = new Map(localPendingRows.map((r) => [r.commit_id, r]))
            const preReconcile = yield* fetchAndVerifyReconcile()
            const resp = preReconcile.response

            if (resp.next_commit_seq === undefined) {
              // Precedence 2: pre-delta Proxy lacking next_commit_seq stays closed in reset_pending with (1, W) intact.
              return yield* new FenceError({
                status: 503,
                code: "fence_mismatch",
                message: "Proxy commit-reconcile lacks required next_commit_seq for initial-setup recovery.",
              })
            }

            const isVerifiedCaseBSeq1Boundary = (): boolean => isCaseBSeq1BoundaryResponse(resp, genesisDigest)

            // Case A: Idle zero-commit restart (`localPendingRows.length === 0 && next_commit_seq === "1"`).
            if (localPendingRows.length === 0 && resp.next_commit_seq === "1") {
              if (preWmOpt.value.applied_digest_chain !== null || localLedgerRows.length !== 0) {
                yield* enterFenced("non-pristine local ledger with next_commit_seq = 1 on (1, W) idle restart")
                return yield* new FenceError({
                  status: 503,
                  code: "gate_db_rollback_detected",
                  message: "Local ledger or applied_digest_chain is non-empty despite zero-allocation Proxy proof.",
                })
              }
              const ver = verifyZeroAllocationGenesis({
                resp,
                vaultId,
                minFenceSeq: cur.lastFenceSeq,
                minEpoch: Math.max(1, cur.globalSignoutEpoch),
              })
              if (!ver.ok) {
                if (ver.stickyFence) {
                  yield* enterFenced(ver.message)
                }
                return yield* new FenceError({ status: 503, code: ver.code, message: ver.message })
              }
              const preReopenRev = getGateHealthRevision()
              const expectedMode = cur.enforcementMode
              const restartStatus = yield* Effect.gen(function* () {
                const txWmOpt = yield* readWatermark().pipe(Effect.orDie)
                const [lRow] = yield* Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                  yield* sql`SELECT count(*) AS n FROM gate_commit_ledger`.pipe(Effect.orDie),
                ).pipe(Effect.orDie)
                const [pRow] = yield* Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                  yield* sql`SELECT count(*) AS n FROM pending_commits`.pipe(Effect.orDie),
                ).pipe(Effect.orDie)
                if (
                  Option.isNone(txWmOpt) ||
                  txWmOpt.value.contiguous_terminal_seq !== 0 ||
                  txWmOpt.value.gc_floor_commit_seq !== 0 ||
                  txWmOpt.value.applied_digest_chain !== null ||
                  (lRow?.n ?? 0) !== 0 ||
                  (pRow?.n ?? 0) !== 0
                ) {
                  return "non_pristine" as const
                }
                const updated = yield* sql`
                  UPDATE gate_meta
                  SET enforcement_mode = 'enforced',
                      pending_reconcile_vault_id = NULL,
                      pending_reconcile_generation = 0,
                      global_signout_epoch = max(global_signout_epoch, ${ver.proxyEpoch}),
                      last_fence_seq = max(last_fence_seq, ${ver.proxyFenceSeq}),
                      pending_initial_setup_genesis = 1,
                      initial_genesis_fence_witness = ${ver.fenceWitnessHash}
                  WHERE id = 1
                    AND vault_id = ${vaultId}
                    AND enforcement_mode = ${expectedMode}
                    AND enforcement_mode != 'fenced'
                    AND enforcement_generation = 1
                    AND (pending_reconcile_vault_id IS NULL OR pending_reconcile_vault_id = ${vaultId})
                    AND pending_reconcile_generation <= 1
                    AND pending_initial_setup_genesis = 1
                    AND initial_genesis_fence_witness = ${capturedWitness}
                  RETURNING enforcement_mode
                `.pipe(Effect.orDie)
                if (updated.length !== 1) return "cas_failed" as const
                bumpDurableAuthorityGen(sql)
                return "reopened" as const
              }).pipe(sql.withTransaction, (tx) => withDurableAuthorityWrite(sql, tx), Effect.catchTag("SqlError", Effect.die))

              if (restartStatus === "non_pristine") {
                yield* enterFenced("local state became non-pristine before (1, W) idle restart CAS")
                return yield* new FenceError({
                  status: 503,
                  code: "gate_db_rollback_detected",
                  message: "Local watermark, ledger, or pending state changed before idle restart reopen.",
                })
              }
              if (restartStatus !== "reopened") {
                return yield* new FenceError({
                  status: 503,
                  code: "fence_mismatch",
                  message: "Refusing (1, W) idle restart reopen: gate_meta binding or witness changed during reconciliation.",
                })
              }
              syncGateHealth(yield* meta, { expectedRevision: preReopenRev })
              return
            }

            // Case B: Verified sequence-1 GenerationBoundary (`localPendingRows.length === 0`).
            if (localPendingRows.length === 0 && isVerifiedCaseBSeq1Boundary()) {
              if (preWmOpt.value.applied_digest_chain !== null || localLedgerRows.length !== 0) {
                yield* enterFenced("non-pristine local ledger with Case B seq-1 GenerationBoundary")
                return yield* new FenceError({
                  status: 503,
                  code: "gate_db_rollback_detected",
                  message: "Local ledger must be empty before integrating a Case B sequence-1 GenerationBoundary.",
                })
              }
              verifiedCaseBSeq1Boundary = true
            } else if (localPendingRows.length > 0) {
              // Case C: Gate's own interrupted first commit (with zero or more verified above-gap rows >= 2).
              // Step C1: Canonical normalized verification of every local above-gap row against resp.pending_acks.
              const ledgerBySeq = new Map(localLedgerRows.map((r) => [String(r.commit_seq), r]))
              for (const pa of resp.pending_acks) {
                const r = ledgerBySeq.get(pa.commit_seq)
                if (r === undefined) continue
                const idMatch =
                  pa.commit_id === r.commit_id &&
                  pa.commit_class === r.commit_class &&
                  pa.enforcement_generation === String(r.enforcement_generation) &&
                  pa.gate_terminal_kind === r.terminal_kind
                const payloadMatch =
                  r.terminal_kind === "publication_refused" ||
                  r.terminal_kind === "terminal_gap_aborted" ||
                  r.terminal_kind === "terminal_gap_rejected"
                    ? r.payload_sha256 === null
                    : r.payload_sha256 !== null && r.payload_sha256 === pa.payload_sha256
                if (!idMatch || !payloadMatch) {
                  yield* enterFenced(`above-gap pending_ack canonical parity mismatch at commit_seq ${pa.commit_seq}`)
                  return yield* new FenceError({
                    status: 503,
                    code: "gate_db_rollback_detected",
                    message: `Local above-gap ledger row at commit_seq ${pa.commit_seq} disagrees with Proxy pending_ack.`,
                  })
                }
              }

              // Step C2: Positive sequence-1 provenance gate STRICTLY BEFORE ordinary Step 0 / Step 2 / acks!
              // 1. Every visible commit_seq === "1" entry in resp MUST belong to localPendingById.
              let visibleSeq1Class1: { readonly row: PendingCommitRecord; readonly redo: ReconcileUnackedHistoric } | undefined = undefined
              let visibleSeq1Gap: { readonly row: PendingCommitRecord; readonly gap: TerminalGapResponse } | undefined = undefined
              let visibleSeq1Retired: { readonly row: PendingCommitRecord; readonly retired: ReconcileRetiredClass2 } | undefined = undefined

              for (const redo of resp.unacked_class1_redos) {
                if (redo.commit_seq !== "1") continue
                const local = localPendingById.get(redo.commit_id)
                if (
                  local === undefined ||
                  local.commit_class !== redo.commit_class ||
                  local.enforcement_generation !== 1 ||
                  redo.enforcement_generation !== "1" ||
                  local.op_kind !== redo.op_kind ||
                  (redo.payload_sha256 !== null && redo.payload_sha256 !== local.payload_sha256)
                ) {
                  yield* enterFenced(`unowned visible seq-1 Class 1 redo ${redo.commit_id} during (1, W) restart`)
                  return yield* new FenceError({
                    status: 503,
                    code: "gate_db_rollback_detected",
                    message: `Unowned sequence-1 Class 1 redo ${redo.commit_id} refused before graduation.`,
                  })
                }
                visibleSeq1Class1 = { row: local, redo }
              }
              for (const gap of resp.unacked_terminal_gaps) {
                if (gap.commit_seq !== "1") continue
                const local = localPendingById.get(gap.commit_id)
                if (
                  local === undefined ||
                  local.commit_class !== gap.commit_class ||
                  local.enforcement_generation !== 1 ||
                  gap.enforcement_generation !== "1"
                ) {
                  yield* enterFenced(`unowned visible seq-1 TerminalGap ${gap.commit_id} during (1, W) restart`)
                  return yield* new FenceError({
                    status: 503,
                    code: "gate_db_rollback_detected",
                    message: `Unowned sequence-1 TerminalGap ${gap.commit_id} refused before graduation.`,
                  })
                }
                const { proxy_gap_mac, ...gapPayload } = gap
                if (!verifyCanonicalMac(commitKey, macPrefixes.terminalGap, gapPayload, proxy_gap_mac)) {
                  yield* enterFenced("invalid visible seq-1 TerminalGap MAC during (1, W) restart")
                  return yield* new FenceError({
                    status: 503,
                    code: "fence_mismatch",
                    message: "Visible sequence-1 TerminalGap MAC verification failed.",
                  })
                }
                visibleSeq1Gap = { row: local, gap }
              }
              for (const retired of resp.retired_class2_entries) {
                if (retired.commit_seq !== "1") continue
                const local = localPendingById.get(retired.commit_id)
                const localDigest = local?.effect_digest ?? local?.payload_sha256
                if (
                  local === undefined ||
                  local.commit_class !== retired.commit_class ||
                  local.enforcement_generation !== 1 ||
                  retired.enforcement_generation !== "1" ||
                  local.op_kind !== retired.op_kind ||
                  (retired.payload_sha256 !== null && retired.payload_sha256 !== localDigest)
                ) {
                  yield* enterFenced(`unowned visible seq-1 retired Class 2 ${retired.commit_id} during (1, W) restart`)
                  return yield* new FenceError({
                    status: 503,
                    code: "gate_db_rollback_detected",
                    message: `Unowned sequence-1 retired Class 2 entry ${retired.commit_id} refused before graduation.`,
                  })
                }
                visibleSeq1Retired = { row: local, retired }
              }
              for (const pa of resp.pending_acks) {
                if (pa.commit_seq !== "1") continue
                const local = localPendingById.get(pa.commit_id)
                const localDigest = local?.effect_digest ?? local?.payload_sha256
                if (
                  local === undefined ||
                  local.commit_class !== pa.commit_class ||
                  local.enforcement_generation !== 1 ||
                  pa.enforcement_generation !== "1" ||
                  (pa.payload_sha256 !== null && pa.payload_sha256 !== localDigest)
                ) {
                  yield* enterFenced(`unowned visible seq-1 pending_ack ${pa.commit_id} during (1, W) restart`)
                  return yield* new FenceError({
                    status: 503,
                    code: "gate_db_rollback_detected",
                    message: `Unowned sequence-1 pending_ack ${pa.commit_id} refused before graduation.`,
                  })
                }
              }

              const callResolveSeq1 = (input: Parameters<NonNullable<typeof authority.commitResolveSeq1>>[0]) =>
                authority.commitResolveSeq1 !== undefined
                  ? authority.commitResolveSeq1(input)
                  : Effect.fail(
                      new DeviceAuthorityError({
                        status: 404,
                        code: "not found",
                        message: "commit-resolve-seq1 endpoint not available on pre-delta Proxy",
                        transient: false,
                      }),
                    )

              const trustedCurrentGen = callbacks.trustedCurrentGeneration ?? preReconcile.proxyGen
              const minCurrentFenceSeq = Math.max(
                cur.lastFenceSeq,
                preReconcile.proxyFenceSeq,
                callbacks.minCurrentFenceSeq ?? 0,
              )

              type ProvenSeq1Outcome =
                | { readonly kind: "visible_class1_redo"; readonly row: PendingCommitRecord; readonly redo: ReconcileUnackedHistoric }
                | { readonly kind: "visible_terminal_gap"; readonly row: PendingCommitRecord; readonly gap: TerminalGapResponse }
                | { readonly kind: "visible_retired_class2"; readonly row: PendingCommitRecord; readonly retired: ReconcileRetiredClass2 }
                | { readonly kind: "case_b_boundary" }
                | {
                    readonly kind: "staged_class2_publish"
                    readonly row: PendingCommitRecord
                    readonly allow: Class2PublishAllowResponse
                    readonly opKind: "signin.finish" | "push.subscribe" | "push.apns" | "push.apns_v1"
                    readonly stagedRowId: string
                    readonly effectDigest: string
                    readonly resultSha256: string
                    readonly deviceId: string
                    readonly sessionHash: string
                    readonly sessionBindingId: string
                    readonly drv: string
                    readonly epoch: string
                    readonly verifiedResultJson: string
                  }
                | {
                    readonly kind: "staged_class2_refuse"
                    readonly row: PendingCommitRecord
                    readonly refusalCode: string
                    readonly receipt: CommitAuthorizeReceiptResponse
                  }
                | {
                    readonly kind: "prepared_authorized"
                    readonly row: PendingCommitRecord
                    readonly resolution: Extract<CommitAbortOrAuthorizedResponse, { readonly status: "authorized" }>
                  }
                | {
                    readonly kind: "prepared_gap"
                    readonly row: PendingCommitRecord
                    readonly resolution: Extract<CommitAbortOrAuthorizedResponse, { readonly status: "aborted_by_recovery" | "rejected" }>
                  }

              let proven: ProvenSeq1Outcome | undefined = undefined
              if (visibleSeq1Class1 !== undefined) {
                proven = { kind: "visible_class1_redo", ...visibleSeq1Class1 }
              } else if (visibleSeq1Gap !== undefined) {
                proven = { kind: "visible_terminal_gap", ...visibleSeq1Gap }
              } else if (visibleSeq1Retired !== undefined) {
                proven = { kind: "visible_retired_class2", ...visibleSeq1Retired }
              } else if (localLedgerRows.length === 0 && isVerifiedCaseBSeq1Boundary()) {
                proven = { kind: "case_b_boundary" }
              } else {
                // First try staged_unpublished rows with commit_seq === 1 (STRICTLY lookup-only; NEVER allocates!).
                for (const row of localPendingRows) {
                  if (proven !== undefined) break
                  if (row.state !== "staged_unpublished" || row.commit_seq !== 1) continue
                  const parsed = parseStrictJsonObject(row.payload_json)
                  const opKind = row.op_kind
                  if (
                    parsed === undefined ||
                    row.staged_row_id === null ||
                    row.effect_digest === null ||
                    row.result_sha256 === null ||
                    row.device_id === null ||
                    row.auth_id === null ||
                    row.body_sha256 === null ||
                    row.ceremony_id === null ||
                    row.enforcement_generation !== 1 ||
                    (opKind !== "signin.finish" && opKind !== "push.subscribe" && opKind !== "push.apns" && opKind !== "push.apns_v1")
                  ) {
                    yield* enterFenced(`malformed staged seq-1 Class 2 row ${row.commit_id} during (1, W) restart`)
                    return yield* new FenceError({
                      status: 503,
                      code: "gate_db_rollback_detected",
                      message: `Malformed staged sequence-1 Class 2 commit ${row.commit_id}.`,
                    })
                  }
                  const recomputedEffect = recomputeStagedClass2EffectDigest(opKind, row, parsed)
                  const sessionHash = isRecordWithString(parsed, "session_hash")
                  const sessionBindingId =
                    isRecordWithString(parsed, "session_binding_id") ?? isRecordWithString(parsed, "gate_binding_id")
                  const drv = isRecordWithString(parsed, "device_revocation_version") ?? "1"
                  const epoch = isRecordWithString(parsed, "global_signout_epoch") ?? String(cur.globalSignoutEpoch)
                  let stagedPushMeta: StagedPushResultSource | undefined = undefined
                  if (opKind === "push.subscribe" || opKind === "push.apns" || opKind === "push.apns_v1") {
                    const stagedPushOpt = yield* SqlSchema.findOneOption({
                      Request: Schema.String,
                      Result: Schema.Struct({
                        device_key: Schema.NullOr(Schema.String),
                        subscription_id: Schema.NullOr(Schema.String),
                        subscription_revision: Schema.Number,
                        muted: Schema.String,
                      }),
                      execute: (id) =>
                        sql`SELECT device_key, subscription_id, subscription_revision, muted
                            FROM push_subscriptions
                            WHERE staged_row_id = ${id} AND status = 'staged'`,
                    })(row.staged_row_id).pipe(Effect.orDie)
                    if (Option.isSome(stagedPushOpt)) {
                      stagedPushMeta = stagedPushOpt.value
                    }
                  }
                  const verifiedResultJson = reconstructStagedClass2ResultJson(
                    vaultId,
                    opKind,
                    row,
                    parsed,
                    stagedPushMeta,
                  )
                  if (
                    recomputedEffect === undefined ||
                    recomputedEffect !== row.effect_digest ||
                    recomputedEffect !== row.payload_sha256 ||
                    sessionHash === undefined ||
                    sessionBindingId === undefined ||
                    verifiedResultJson === undefined
                  ) {
                    yield* enterFenced(`staged seq-1 Class 2 local effect/result parity mismatch on ${row.commit_id}`)
                    return yield* new FenceError({
                      status: 503,
                      code: "gate_db_rollback_detected",
                      message: `Staged sequence-1 Class 2 commit ${row.commit_id} failed local canonical effect or result parity check.`,
                    })
                  }

                  const checkRes = yield* Effect.result(
                    authority.checkLiveCommit({
                      vault_id: vaultId,
                      enforcement_generation: "1",
                      commit_id: row.commit_id,
                      commit_seq: "1",
                      commit_class: "live_publication",
                      op_kind: opKind,
                      staged_row_id: row.staged_row_id,
                      staged_row_version: String(row.staged_row_version),
                      effect_digest: row.effect_digest,
                      result_sha256: row.result_sha256,
                      session_hash: sessionHash,
                      session_binding_id: sessionBindingId,
                      passkey_id: row.passkey_id,
                      device_id: row.device_id,
                      device_revocation_version: drv,
                      global_signout_epoch: epoch,
                    }),
                  )
                  if (checkRes._tag === "Success") {
                    proven = {
                      kind: "staged_class2_publish",
                      row,
                      allow: checkRes.success,
                      opKind,
                      stagedRowId: row.staged_row_id,
                      effectDigest: row.effect_digest,
                      resultSha256: row.result_sha256,
                      deviceId: row.device_id,
                      sessionHash,
                      sessionBindingId,
                      drv,
                      epoch,
                      verifiedResultJson,
                    }
                    break
                  }
                  const cErr = checkRes.failure
                  if (
                    cErr.code === "permit_commit_mismatch" ||
                    cErr.code === "seam_mac_invalid" ||
                    cErr.code === "seam_binding_mismatch" ||
                    cErr.code === "gate_db_rollback_detected" ||
                    cErr.code === "proxy_rollback_detected"
                  ) {
                    yield* enterFenced(`staged seq-1 check-live-commit refused: ${cErr.code}`)
                    return yield* new FenceError({
                      status: 503,
                      code: cErr.code === "proxy_rollback_detected" ? cErr.code : "gate_db_rollback_detected",
                      message: `Staged sequence-1 commit ${row.commit_id} failed live-commit check (${cErr.code}).`,
                    })
                  }
                  if (!isTerminalClass2Refusal(cErr)) {
                    // Precedence 2: transient/non-terminal uncertainty keeps reset_pending + (1, W) intact.
                    return yield* new FenceError({ status: cErr.status, code: cErr.code, message: cErr.message })
                  }
                  // Terminal Class 2 refusal on staged seq-1 -> verify unchanged retained CommitAuthorizeReceipt read-only via lookup_only!
                  const expectedOp = expectedCommitPurposeForOpKind("live_publication", opKind)
                  if (expectedOp === undefined) {
                    yield* enterFenced(`unsupported staged seq-1 opKind ${opKind}`)
                    return yield* new FenceError({ status: 503, code: "fence_mismatch", message: `Unsupported opKind ${opKind}.` })
                  }
                  const lookupRes = yield* Effect.result(
                    callResolveSeq1({
                      vault_id: vaultId,
                      commit_id: row.commit_id,
                      commit_class: "live_publication",
                      op_kind: opKind,
                      expected_receipt_generation: "1",
                      expected_current_generation: String(trustedCurrentGen),
                      mode: "lookup_only",
                      min_current_fence_seq: String(minCurrentFenceSeq),
                      ...(callbacks.expectedCurrentWitnessHash === undefined
                        ? {}
                        : { expected_current_witness_hash: callbacks.expectedCurrentWitnessHash }),
                      expected_auth_id: row.auth_id,
                      expected_body_sha256: row.body_sha256,
                      expected_ceremony_id: row.ceremony_id,
                      expected_payload_sha256: row.effect_digest,
                      expected_device_id: row.device_id,
                      expected_passkey_id: row.passkey_id,
                    }),
                  )
                  if (lookupRes._tag === "Failure") {
                    const lErr = lookupRes.failure
                    if (
                      lErr.code === "commit_not_found" ||
                      lErr.code === "commit_seq_mismatch" ||
                      lErr.code === "commit_conflict" ||
                      lErr.code === "seam_mac_invalid" ||
                      lErr.code === "seam_binding_mismatch" ||
                      lErr.code === "gate_db_rollback_detected" ||
                      lErr.code === "proxy_rollback_detected"
                    ) {
                      yield* enterFenced(`staged seq-1 lookup_only refused: ${lErr.code}`)
                      return yield* new FenceError({
                        status: 503,
                        code: lErr.code === "proxy_rollback_detected" ? lErr.code : "gate_db_rollback_detected",
                        message: `Staged sequence-1 lookup_only refused for ${row.commit_id} (${lErr.code}).`,
                      })
                    }
                    // Unrouted 404 from pre-delta Proxy (lacking error === "commit_not_found") or Precedence 2 transient error.
                    return yield* new FenceError({ status: 503, code: lErr.code, message: lErr.message })
                  }
                  const lVal = lookupRes.success
                  if (
                    lVal.status !== "authorized" ||
                    lVal.receipt.commit_seq !== "1" ||
                    (lVal.redo_payload_json !== undefined && lVal.redo_payload_json !== null)
                  ) {
                    yield* enterFenced(`staged seq-1 lookup_only returned non-authorized or mismatched receipt for ${row.commit_id}`)
                    return yield* new FenceError({
                      status: 503,
                      code: "gate_db_rollback_detected",
                      message: `Staged sequence-1 lookup_only did not return an authorized seq-1 receipt for ${row.commit_id}.`,
                    })
                  }
                  // Verify ONLY the unchanged CommitAuthorizeReceipt's actual MAC-bound fields (no result_sha256 on receipt!).
                  yield* verifyReceipt({
                    receipt: lVal.receipt,
                    expectedVaultId: vaultId,
                    expectedGeneration: "1",
                    expectedCommitId: row.commit_id,
                    expectedCommitClass: "live_publication",
                    expectedAuthId: row.auth_id,
                    expectedBodySha256: row.body_sha256,
                    expectedPayloadSha256: row.effect_digest,
                    expectedPurpose: expectedOp.purpose,
                    expectedRelayName: expectedOp.relayName,
                    expectedDeviceId: row.device_id,
                    expectedDeviceRevocationVersion: drv,
                    expectedGlobalSignoutEpoch: epoch,
                    expectedPasskeyId: row.passkey_id,
                    expectedCeremonyId: row.ceremony_id,
                  }).pipe(
                    Effect.tapError((e) => enterFenced(`staged seq-1 retained receipt verification failed: ${e.message}`)),
                    Effect.mapError((e) => new FenceError({ status: 503, code: "gate_db_rollback_detected", message: e.message })),
                  )
                  // Check optional receipt session/vault bindings when present on the receipt.
                  if (
                    (lVal.receipt.session_hash !== undefined && lVal.receipt.session_hash !== sessionHash) ||
                    (lVal.receipt.session_binding_id !== undefined && lVal.receipt.session_binding_id !== sessionBindingId) ||
                    recomputedEffect !== lVal.receipt.payload_sha256
                  ) {
                    yield* enterFenced(`staged seq-1 retained receipt session/effect mismatch for ${row.commit_id}`)
                    return yield* new FenceError({
                      status: 503,
                      code: "gate_db_rollback_detected",
                      message: `Retained CommitAuthorizeReceipt session or effect bindings disagree with staged row ${row.commit_id}.`,
                    })
                  }
                  proven = {
                    kind: "staged_class2_refuse",
                    row,
                    refusalCode: cErr.code,
                    receipt: lVal.receipt,
                  }
                }

                // Next try prepared rows (Class 1 or Class 2) via dedicated commit-resolve-seq1(mode: "abort_if_absent").
                for (const row of localPendingRows) {
                  if (proven !== undefined) break
                  if (row.state !== "prepared") continue
                  const expectedOp = expectedCommitPurposeForOpKind(row.commit_class, row.op_kind)
                  if (expectedOp === undefined) {
                    yield* enterFenced(`unsupported prepared seq-1 op_kind ${row.op_kind}`)
                    return yield* new FenceError({ status: 503, code: "fence_mismatch", message: `Unsupported op_kind ${row.op_kind}.` })
                  }
                  const res = yield* Effect.result(
                    callResolveSeq1({
                      vault_id: vaultId,
                      commit_id: row.commit_id,
                      commit_class: row.commit_class,
                      op_kind: row.op_kind,
                      expected_receipt_generation: String(row.enforcement_generation),
                      expected_current_generation: String(trustedCurrentGen),
                      mode: "abort_if_absent",
                      min_current_fence_seq: String(minCurrentFenceSeq),
                      ...(callbacks.expectedCurrentWitnessHash === undefined
                        ? {}
                        : { expected_current_witness_hash: callbacks.expectedCurrentWitnessHash }),
                      ...(row.auth_id === null ? {} : { expected_auth_id: row.auth_id }),
                      ...(row.body_sha256 === null ? {} : { expected_body_sha256: row.body_sha256 }),
                      ...(row.ceremony_id === null ? {} : { expected_ceremony_id: row.ceremony_id }),
                      expected_payload_sha256: row.payload_sha256,
                      expected_device_id: row.device_id,
                      expected_passkey_id: row.passkey_id,
                      ...(row.approval_id === null ? {} : { expected_approval_id: row.approval_id }),
                    }),
                  )
                  if (res._tag === "Failure") {
                    const rErr = res.failure
                    if (rErr.code === "commit_seq_mismatch") {
                      // Zero Proxy/Fence mutation occurred; try remaining prepared candidates.
                      continue
                    }
                    if (
                      rErr.code === "gate_db_rollback_detected" ||
                      rErr.code === "proxy_rollback_detected" ||
                      rErr.code === "seam_mac_invalid" ||
                      rErr.code === "seam_binding_mismatch" ||
                      rErr.code === "commit_conflict"
                    ) {
                      yield* enterFenced(`prepared seq-1 commit-resolve-seq1 refused: ${rErr.code}`)
                      return yield* new FenceError({
                        status: 503,
                        code: rErr.code === "proxy_rollback_detected" ? rErr.code : "gate_db_rollback_detected",
                        message: `Prepared sequence-1 commit-resolve-seq1 refused (${rErr.code}).`,
                      })
                    }
                    // Unrouted 404 (pre-delta Proxy 92ab5b5c) or Precedence 2 transient error -> retryable reset_pending, zero allocation!
                    return yield* new FenceError({ status: 503, code: rErr.code, message: rErr.message })
                  }
                  const resolution = res.success
                  if (resolution.status === "authorized") {
                    const receipt = resolution.receipt
                    if (
                      receipt.commit_seq !== "1" ||
                      row.auth_id === null ||
                      row.body_sha256 === null ||
                      row.ceremony_id === null ||
                      (expectedOp.scopedDeny && (row.device_id !== null || row.approval_id === null)) ||
                      (!expectedOp.scopedDeny && row.device_id === null)
                    ) {
                      yield* enterFenced(`prepared seq-1 authorized receipt missing bindings or seq != 1 for ${row.commit_id}`)
                      return yield* new FenceError({
                        status: 503,
                        code: "gate_db_rollback_detected",
                        message: `Prepared sequence-1 authorized receipt invalid for ${row.commit_id}.`,
                      })
                    }
                    yield* verifyReceipt({
                      receipt,
                      expectedVaultId: vaultId,
                      expectedGeneration: String(row.enforcement_generation),
                      expectedCommitId: row.commit_id,
                      expectedCommitClass: row.commit_class,
                      expectedAuthId: row.auth_id,
                      expectedBodySha256: row.body_sha256,
                      expectedPayloadSha256: row.payload_sha256,
                      expectedPurpose: expectedOp.purpose,
                      expectedRelayName: expectedOp.relayName,
                      expectedDeviceId: expectedOp.scopedDeny ? null : row.device_id,
                      expectedPasskeyId: row.passkey_id,
                      expectedCeremonyId: row.ceremony_id,
                      ...(expectedOp.scopedDeny && row.approval_id !== null ? { expectedApprovalId: row.approval_id } : {}),
                    }).pipe(
                      Effect.tapError((e) => enterFenced(`prepared seq-1 receipt verification failed: ${e.message}`)),
                      Effect.mapError((e) => new FenceError({ status: 503, code: "gate_db_rollback_detected", message: e.message })),
                    )
                    proven = { kind: "prepared_authorized", row, resolution }
                  } else {
                    const { proxy_gap_mac, ...gapPayload } = resolution.terminal_gap
                    const { provenance_mac, ...provPayload } = resolution.provenance
                    if (
                      gapPayload.commit_seq !== "1" ||
                      provPayload.commit_seq !== "1" ||
                      !verifyCanonicalMac(commitKey, macPrefixes.terminalGap, gapPayload, proxy_gap_mac) ||
                      !verifyCanonicalMac(commitKey, macPrefixes.commitAbortProvenance, provPayload, provenance_mac) ||
                      !isB16(provPayload.request_nonce) ||
                      seenAbortProvenanceNonces.has(provPayload.request_nonce)
                    ) {
                      yield* enterFenced(`prepared seq-1 TerminalGap/provenance MAC or seq != 1 failed for ${row.commit_id}`)
                      return yield* new FenceError({
                        status: 503,
                        code: "gate_db_rollback_detected",
                        message: `Prepared sequence-1 TerminalGap provenance verification failed for ${row.commit_id}.`,
                      })
                    }
                    seenAbortProvenanceNonces.add(provPayload.request_nonce)
                    const wantKind =
                      resolution.status === "aborted_by_recovery" ? "terminal_gap_aborted" : "terminal_gap_rejected"
                    const gapFenceSeq = yield* parseExactD0(gapPayload.committed_fence_seq, "gap.committed_fence_seq")
                    const gapGen = yield* parseExactDPlus(gapPayload.enforcement_generation, "gap.enforcement_generation")
                    const provCurGen = yield* parseExactDPlus(
                      provPayload.current_enforcement_generation,
                      "provenance.current_enforcement_generation",
                    )
                    const provCurFenceSeq = yield* parseExactD0(
                      provPayload.current_fence_seq,
                      "provenance.current_fence_seq",
                    )
                    if (
                      gapPayload.vault_id !== vaultId ||
                      gapPayload.commit_id !== row.commit_id ||
                      gapPayload.commit_class !== row.commit_class ||
                      gapPayload.terminal_kind !== wantKind ||
                      provPayload.vault_id !== vaultId ||
                      provPayload.commit_id !== row.commit_id ||
                      provPayload.commit_class !== row.commit_class ||
                      provPayload.status !== resolution.status ||
                      provPayload.already_existed !== resolution.already_existed ||
                      provPayload.gap_enforcement_generation !== gapPayload.enforcement_generation ||
                      provPayload.terminal_gap_mac !== proxy_gap_mac ||
                      provCurGen !== trustedCurrentGen ||
                      provCurFenceSeq < minCurrentFenceSeq ||
                      provCurFenceSeq < gapFenceSeq ||
                      (callbacks.expectedCurrentWitnessHash !== undefined &&
                        provPayload.current_witness_hash !== callbacks.expectedCurrentWitnessHash)
                    ) {
                      yield* enterFenced(`prepared seq-1 TerminalGap provenance field mismatch for ${row.commit_id}`)
                      return yield* new FenceError({
                        status: 503,
                        code: "gate_db_rollback_detected",
                        message: `Prepared sequence-1 TerminalGap provenance fields mismatched for ${row.commit_id}.`,
                      })
                    }
                    const bridged = yield* verifyBoundaryChain({
                      commitKey,
                      vaultId,
                      boundaries: resolution.generation_boundaries ?? [],
                      startGen: gapGen,
                      targetGen: provCurGen,
                      minSeq: 1,
                      minFence: gapFenceSeq,
                      maxFence: provCurFenceSeq,
                    })
                    if (
                      (resolution.status === "rejected" &&
                        (!provPayload.already_existed || gapGen !== row.enforcement_generation || !bridged)) ||
                      (resolution.status === "aborted_by_recovery" &&
                        provPayload.already_existed &&
                        (gapGen < row.enforcement_generation || !bridged)) ||
                      (resolution.status === "aborted_by_recovery" &&
                        !provPayload.already_existed &&
                        (gapGen !== provCurGen || gapGen < row.enforcement_generation))
                    ) {
                      yield* enterFenced(`prepared seq-1 TerminalGap bridge check failed for ${row.commit_id}`)
                      return yield* new FenceError({
                        status: 503,
                        code: "gate_db_rollback_detected",
                        message: `Prepared sequence-1 TerminalGap generation bridge invalid for ${row.commit_id}.`,
                      })
                    }
                    proven = { kind: "prepared_gap", row, resolution }
                  }
                }
              }

              if (proven === undefined) {
                yield* enterFenced("no local pending commit established sequence-1 provenance during (1, W) restart")
                return yield* new FenceError({
                  status: 503,
                  code: "gate_db_rollback_detected",
                  message: "Refusing initial-setup recovery: no local pending commit proved ownership of sequence 1.",
                })
              }

              // Step C3: Atomic class-specific sequence-1 terminal outcome + pending transition +
              // recordLedgerAndAdvance(commit_seq = 1, above-gap chaining) + (1, W) -> (0, NULL) graduation
              // inside ONE SQLite transaction BEFORE wakes, acks, or post-seq-1 Step 0/Step 2 recovery!
              if (proven.kind === "case_b_boundary") {
                const boundary = resp.generation_boundaries[0]
                if (boundary === undefined) {
                  yield* enterFenced("missing verified Case B seq-1 GenerationBoundary in Step C3")
                  return yield* new FenceError({
                    status: 503,
                    code: "gate_db_rollback_detected",
                    message: "Missing Case B sequence-1 generation boundary.",
                  })
                }
                const boundaryFenceSeq = yield* parseExactD0(boundary.committed_fence_seq, "boundary.committed_fence_seq")
                const newGen = yield* parseExactDPlus(boundary.new_generation, "boundary.new_generation")
                const newEpoch = yield* parseExactDPlus(resp.global_signout_epoch, "resp.global_signout_epoch")
                const boundaryCommitId =
                  boundary.boundary_commit_id ?? `gen_boundary_${boundary.new_generation}_${boundary.boundary_commit_seq}`
                yield* Effect.gen(function* () {
                  // Recheck live Gate authority before the first write — abort cleanly if fenced or changed during proof read!
                  const txStartMeta = yield* meta
                  if (
                    txStartMeta.enforcementMode === "fenced" ||
                    txStartMeta.vaultId !== vaultId ||
                    txStartMeta.enforcementGeneration !== 1 ||
                    !txStartMeta.pendingInitialSetupGenesis ||
                    txStartMeta.initialGenesisFenceWitness !== capturedWitness
                  ) {
                    return yield* new FenceError({
                      status: 503,
                      code: "fence_mismatch",
                      message: "Gate posture or binding changed before early sequence-1 GenerationBoundary persistence.",
                    })
                  }
                  // Deactivate ALL prior-generation live access in the exact same transaction as the boundary!
                  yield* retirePriorGenerationAccessInTx(newGen - 1)
                  yield* recordLedgerAndAdvance({
                    vaultId,
                    commitSeq: 1,
                    commitId: boundaryCommitId,
                    enforcementGeneration: newGen,
                    commitClass: "generation_boundary",
                    terminalKind: "generation_reset_boundary",
                    payloadSha256: boundary.prior_gc_floor_digest_chain,
                    proxyFenceSeq: boundaryFenceSeq,
                    proxyGapMac: boundary.generation_boundary_mac,
                    nowMs: yield* Clock.currentTimeMillis,
                    seq1GraduationProvenance: "verified_seq1_boundary",
                  })
                  const updatedMeta = yield* sql`
                    UPDATE gate_meta
                    SET enforcement_mode = 'reset_pending',
                        enforcement_generation = ${newGen},
                        global_signout_epoch = max(global_signout_epoch, ${newEpoch}),
                        last_fence_seq = max(last_fence_seq, ${boundaryFenceSeq})
                    WHERE id = 1
                      AND vault_id = ${vaultId}
                      AND enforcement_mode != 'fenced'
                      AND enforcement_generation = 1
                    RETURNING enforcement_mode
                  `.pipe(Effect.orDie)
                  if (updatedMeta.length !== 1) {
                    return yield* new FenceError({
                      status: 503,
                      code: "fence_mismatch",
                      message: "Refusing early sequence-1 GenerationBoundary update: gate_meta no longer matches.",
                    })
                  }
                  bumpDurableAuthorityGen(sql)
                }).pipe(
                  sql.withTransaction,
                  (tx) => withDurableAuthorityWrite(sql, tx),
                  Effect.catchTag("SqlError", (sqlErr) => Effect.die(sqlErr)),
                  Effect.tapError((txErr) =>
                    txErr.code === "gate_db_rollback_detected" ? enterFenced(txErr.message) : Effect.void,
                  ),
                )
                cur = yield* meta
                syncGateHealth(cur)
                verifiedCaseBSeq1Boundary = true
                yield* recordAckAndFloor({
                  vault_id: vaultId,
                  enforcement_generation: boundary.new_generation,
                  commit_id: boundaryCommitId,
                  commit_seq: boundary.boundary_commit_seq,
                  commit_class: "generation_boundary",
                  outcome: "boundary_integrated",
                  payload_sha256: boundary.prior_gc_floor_digest_chain,
                }).pipe(
                  Effect.mapError((err) =>
                    err._tag === "FenceError" ? err : new FenceError({ status: err.status, code: err.code, message: err.message }),
                  ),
                )
              } else if (proven.kind === "visible_class1_redo" || (proven.kind === "prepared_authorized" && proven.row.commit_class === "historic_decision")) {
                if (callbacks.applyHistoricRedo === undefined) {
                  return yield* new FenceError({
                    status: 503,
                    code: "redo_applier_unavailable",
                    message: `Cannot apply sequence-1 Class 1 redo ${proven.row.commit_id} without redo applier.`,
                  })
                }
                const row = proven.row
                const payloadSha =
                  proven.kind === "visible_class1_redo"
                    ? proven.redo.payload_sha256 ?? row.payload_sha256
                    : proven.resolution.receipt.payload_sha256
                const committedFenceStr =
                  proven.kind === "visible_class1_redo"
                    ? proven.redo.committed_fence_seq
                    : proven.resolution.receipt.committed_fence_seq
                const committedFenceSeq = yield* parseExactD0(committedFenceStr, "seq1.committed_fence_seq")
                const proxyRedo =
                  proven.kind === "visible_class1_redo"
                    ? proven.redo.redo_payload_json
                    : proven.resolution.redo_payload_json ?? null
                if (proxyRedo !== null && sha256Hex(proxyRedo) !== payloadSha) {
                  yield* enterFenced(`seq-1 proxy redo digest mismatch for ${row.commit_id}`)
                  return yield* new FenceError({ status: 503, code: "gate_db_rollback_detected", message: "Sequence-1 redo payload digest mismatch." })
                }
                if (sha256Hex(row.payload_json) !== payloadSha) {
                  yield* enterFenced(`seq-1 local pending payload digest mismatch for ${row.commit_id}`)
                  return yield* new FenceError({ status: 503, code: "gate_db_rollback_detected", message: "Local sequence-1 pending payload digest mismatch." })
                }
                const redoPayload = proxyRedo ?? row.payload_json
                const applyRedo = callbacks.applyHistoricRedo
                const stepC3Wakes = yield* Effect.gen(function* () {
                  const claimed = yield* sql`
                    UPDATE pending_commits SET state = 'committed', commit_seq = 1, published_fence_seq = ${committedFenceSeq}
                    WHERE commit_id = ${row.commit_id} AND state = 'prepared'
                    RETURNING commit_id
                  `.pipe(Effect.orDie)
                  if (claimed.length !== 1) {
                    return yield* new FenceError({
                      status: 503,
                      code: "fence_mismatch",
                      message: `Sequence-1 prepared Class 1 commit ${row.commit_id} could not be claimed atomically.`,
                    })
                  }
                  const applyOutcome = yield* applyRedo({
                    commit_id: row.commit_id,
                    commit_seq: "1",
                    commit_class: "historic_decision",
                    committed_fence_seq: committedFenceStr,
                    enforcement_generation: "1",
                    op_kind: row.op_kind,
                    passkey_id: row.passkey_id,
                    device_id: row.device_id,
                    payload_sha256: payloadSha,
                    redo_payload_json: redoPayload,
                  })
                  const persistedResultJson =
                    applyOutcome !== undefined && applyOutcome.resultJson !== undefined ? applyOutcome.resultJson : null
                  if (persistedResultJson !== null) {
                    yield* sql`
                      UPDATE pending_commits SET result_json = ${persistedResultJson}
                      WHERE commit_id = ${row.commit_id}
                    `.pipe(Effect.orDie)
                  }
                  yield* recordLedgerAndAdvance({
                    vaultId,
                    commitSeq: 1,
                    commitId: row.commit_id,
                    enforcementGeneration: 1,
                    commitClass: "historic_decision",
                    terminalKind: "applied",
                    payloadSha256: payloadSha,
                    proxyFenceSeq: committedFenceSeq,
                    proxyGapMac: null,
                    nowMs: yield* Clock.currentTimeMillis,
                    seq1GraduationProvenance: "own_pending_seq1",
                  })
                  return applyOutcome?.wakeApprovalIds ?? []
                }).pipe(
                  sql.withTransaction,
                  (tx) => withDurableAuthorityWrite(sql, tx),
                  Effect.catchTag("SqlError", (sqlErr) => Effect.die(sqlErr)),
                  Effect.tapError((txErr) =>
                    txErr.code === "gate_db_rollback_detected" ? enterFenced(txErr.message) : Effect.void,
                  ),
                )
                cur = yield* meta
                syncGateHealth(cur)
                yield* wakeApprovalIds(stepC3Wakes)
                yield* recordAckAndFloor({
                  vault_id: vaultId,
                  enforcement_generation: "1",
                  commit_id: row.commit_id,
                  commit_seq: "1",
                  commit_class: "historic_decision",
                  outcome: "applied",
                  payload_sha256: payloadSha,
                }).pipe(
                  Effect.mapError((err) =>
                    err._tag === "FenceError" ? err : new FenceError({ status: err.status, code: err.code, message: err.message }),
                  ),
                )
              } else if (proven.kind === "staged_class2_publish") {
                const p = proven
                const allowFenceSeq = yield* parseExactD0(p.allow.fence_seq, "allow.fence_seq")
                if (callbacks.activateStagedRow === undefined) {
                  if (callbacks.recoverStagedClass2 === undefined) {
                    return yield* new FenceError({
                      status: 503,
                      code: "staged_recovery_unavailable",
                      message: `Cannot publish staged sequence-1 Class 2 commit ${p.row.commit_id} without activateStagedRow.`,
                    })
                  }
                  yield* callbacks.recoverStagedClass2(p.row)
                  const afterOpt = yield* findPendingById(p.row.commit_id).pipe(Effect.orDie)
                  const resolved =
                    Option.isSome(afterOpt) &&
                    (afterOpt.value.state === "published" ||
                      afterOpt.value.state === "publication_refused" ||
                      afterOpt.value.state === "aborted")
                  cur = yield* meta
                  syncGateHealth(cur)
                  if (!resolved || cur.pendingInitialSetupGenesis) {
                    return yield* new FenceError({
                      status: 503,
                      code: "staged_recovery_unavailable",
                      message: `Custom staged seq-1 Class 2 recovery left commit ${p.row.commit_id} unresolved or ungraduated.`,
                    })
                  }
                } else {
                  const activate = callbacks.activateStagedRow
                  const precond = callbacks.verifyStagedPrecondition
                  yield* Effect.gen(function* () {
                    const latestMeta = yield* meta
                    if (latestMeta.enforcementMode !== "enforced" && latestMeta.enforcementMode !== "reset_pending") {
                      return yield* new FenceError({
                        status: 503,
                        code: latestMeta.enforcementMode === "fenced" ? "fence_mismatch" : latestMeta.enforcementMode,
                        message: `Gate is in ${latestMeta.enforcementMode} mode; seq-1 Class 2 activation refused.`,
                      })
                    }
                    if (latestMeta.vaultId !== vaultId || latestMeta.enforcementGeneration !== 1) {
                      return yield* new FenceError({
                        status: 409,
                        code: "enforcement_generation_mismatch",
                        message: "Enforcement generation changed before seq-1 Class 2 activation.",
                      })
                    }
                    if (BigInt(p.epoch) < BigInt(latestMeta.globalSignoutEpoch)) {
                      return yield* new FenceError({
                        status: 401,
                        code: "signout_epoch_stale",
                        message: "Global sign-out epoch advanced before seq-1 Class 2 activation.",
                      })
                    }
                    if (yield* isDeviceRevoked(p.deviceId)) {
                      return yield* new FenceError({
                        status: 409,
                        code: "device_revoked",
                        message: "Device was revoked before seq-1 Class 2 activation.",
                      })
                    }
                    yield* verifyClass2PublishAllow({
                      allow: p.allow,
                      expectedCommitId: p.row.commit_id,
                      expectedCommitSeq: "1",
                      expectedOpKind: p.opKind,
                      expectedStagedRowId: p.stagedRowId,
                      expectedStagedRowVersion: String(p.row.staged_row_version),
                      expectedEffectDigest: p.effectDigest,
                      expectedResultSha256: p.resultSha256,
                      expectedDeviceId: p.deviceId,
                      expectedDeviceRevocationVersion: p.drv,
                      expectedGlobalSignoutEpoch: p.epoch,
                      expectedSessionBindingId: p.sessionBindingId,
                      expectedSessionHash: p.sessionHash,
                      expectedPasskeyId: p.row.passkey_id,
                      allowResetPending: true,
                    })
                    if (precond !== undefined && !(yield* precond(p.row))) {
                      return yield* new FenceError({
                        status: 401,
                        code: "session_ended",
                        message: "Owning session is no longer active.",
                      })
                    }
                    if (!verifyClass2ResultJson(p.opKind, p.verifiedResultJson, p.resultSha256)) {
                      return yield* new FenceError({
                        status: 409,
                        code: "staged_row_superseded",
                        message: "Serialized seq-1 Class 2 result does not match signed result_sha256.",
                      })
                    }
                    const wonPending = yield* sql`
                      UPDATE pending_commits
                      SET state = 'published', result_json = ${p.verifiedResultJson}, published_fence_seq = ${allowFenceSeq}
                      WHERE commit_id = ${p.row.commit_id}
                        AND state = 'staged_unpublished'
                        AND staged_row_version = ${p.row.staged_row_version}
                      RETURNING commit_id
                    `.pipe(Effect.orDie)
                    if (wonPending.length !== 1) {
                      return yield* new FenceError({
                        status: 409,
                        code: "staged_row_superseded",
                        message: "Staged seq-1 commit was already finalized or superseded.",
                      })
                    }
                    const wonDomain = yield* activate(p.row)
                    if (!wonDomain) {
                      return yield* new FenceError({
                        status: 409,
                        code: "staged_row_superseded",
                        message: "Staged seq-1 domain row vanished or failed activation.",
                      })
                    }
                    yield* recordLedgerAndAdvance({
                      vaultId,
                      commitSeq: 1,
                      commitId: p.row.commit_id,
                      enforcementGeneration: 1,
                      commitClass: "live_publication",
                      terminalKind: "applied",
                      payloadSha256: p.effectDigest,
                      proxyFenceSeq: allowFenceSeq,
                      proxyGapMac: null,
                      nowMs: yield* Clock.currentTimeMillis,
                      seq1GraduationProvenance: "own_pending_seq1",
                    })
                    yield* sql`UPDATE gate_meta SET last_fence_seq = max(last_fence_seq, ${allowFenceSeq}) WHERE id = 1`.pipe(
                      Effect.orDie,
                    )
                    bumpDurableAuthorityGen(sql)
                  }).pipe(
                    sql.withTransaction,
                    (tx) => withDurableAuthorityWrite(sql, tx),
                    Effect.catchTag("SqlError", (sqlErr) => Effect.die(sqlErr)),
                    Effect.tapError((txErr) =>
                      txErr.code === "gate_db_rollback_detected" ? enterFenced(txErr.message) : Effect.void,
                    ),
                  )
                }
                cur = yield* meta
                syncGateHealth(cur)
                yield* recordAckAndFloor({
                  vault_id: vaultId,
                  enforcement_generation: "1",
                  commit_id: p.row.commit_id,
                  commit_seq: "1",
                  commit_class: "live_publication",
                  outcome: "applied",
                  payload_sha256: p.effectDigest,
                }).pipe(
                  Effect.mapError((err) =>
                    err._tag === "FenceError" ? err : new FenceError({ status: err.status, code: err.code, message: err.message }),
                  ),
                )
              } else if (proven.kind === "staged_class2_refuse" || proven.kind === "visible_retired_class2") {
                const row = proven.row
                const refusalCode =
                  proven.kind === "staged_class2_refuse" ? proven.refusalCode : "enforcement_generation_mismatch"
                const committedFenceStr =
                  proven.kind === "staged_class2_refuse"
                    ? proven.receipt.committed_fence_seq
                    : proven.retired.committed_fence_seq
                const committedFenceSeq = yield* parseExactD0(committedFenceStr, "seq1.refusal.committed_fence_seq")
                if (proven.kind === "staged_class2_refuse" && callbacks.deleteStagedRow === undefined) {
                  return yield* new FenceError({
                    status: 503,
                    code: "staged_recovery_unavailable",
                    message: `Cannot finalize refused staged sequence-1 commit ${row.commit_id} without deleteStagedRow.`,
                  })
                }
                yield* Effect.gen(function* () {
                  const won =
                    proven.kind === "staged_class2_refuse"
                      ? yield* sql`
                          UPDATE pending_commits
                          SET state = 'publication_refused', refusal_code = ${refusalCode}, result_json = NULL,
                              commit_seq = 1, published_fence_seq = ${committedFenceSeq}
                          WHERE commit_id = ${row.commit_id}
                            AND state = 'staged_unpublished'
                            AND staged_row_version = ${row.staged_row_version}
                          RETURNING commit_id
                        `.pipe(Effect.orDie)
                      : yield* sql`
                          UPDATE pending_commits
                          SET state = 'publication_refused', refusal_code = ${refusalCode}, result_json = NULL,
                              commit_seq = 1, published_fence_seq = ${committedFenceSeq}
                          WHERE commit_id = ${row.commit_id}
                            AND state IN ('prepared', 'staged_unpublished')
                          RETURNING commit_id
                        `.pipe(Effect.orDie)
                  if (won.length !== 1) {
                    return yield* new FenceError({
                      status: 503,
                      code: "fence_mismatch",
                      message: `Sequence-1 Class 2 refusal row ${row.commit_id} could not be claimed atomically.`,
                    })
                  }
                  if (callbacks.deleteStagedRow !== undefined && row.staged_row_id !== null) {
                    yield* callbacks.deleteStagedRow(row)
                  }
                  if (refusalCode === "device_revoked" && row.device_id !== null) {
                    const curMeta = yield* meta
                    yield* recordDeviceRevoked(
                      row.device_id,
                      curMeta.lastRevSeq,
                      Math.max(curMeta.lastFenceSeq, committedFenceSeq),
                    )
                  }
                  yield* recordLedgerAndAdvance({
                    vaultId,
                    commitSeq: 1,
                    commitId: row.commit_id,
                    enforcementGeneration: 1,
                    commitClass: "live_publication",
                    terminalKind: "publication_refused",
                    payloadSha256: null,
                    proxyFenceSeq: committedFenceSeq,
                    proxyGapMac: null,
                    nowMs: yield* Clock.currentTimeMillis,
                    seq1GraduationProvenance: "own_pending_seq1",
                  })
                }).pipe(
                  sql.withTransaction,
                  (tx) => withDurableAuthorityWrite(sql, tx),
                  Effect.catchTag("SqlError", (sqlErr) => Effect.die(sqlErr)),
                  Effect.tapError((txErr) =>
                    txErr.code === "gate_db_rollback_detected" ? enterFenced(txErr.message) : Effect.void,
                  ),
                )
                cur = yield* meta
                syncGateHealth(cur)
                yield* recordAckAndFloor({
                  vault_id: vaultId,
                  enforcement_generation: "1",
                  commit_id: row.commit_id,
                  commit_seq: "1",
                  commit_class: "live_publication",
                  outcome: "publication_refused",
                  payload_sha256: null,
                }).pipe(
                  Effect.mapError((err) =>
                    err._tag === "FenceError" ? err : new FenceError({ status: err.status, code: err.code, message: err.message }),
                  ),
                )
              } else if (proven.kind === "prepared_authorized" && proven.row.commit_class === "live_publication") {
                const row = proven.row
                const receipt = proven.resolution.receipt
                const fenceSeq = yield* parseExactD0(receipt.committed_fence_seq, "receipt.committed_fence_seq")
                const commitGen = yield* parseExactDPlus(receipt.enforcement_generation, "receipt.enforcement_generation")
                if (commitGen < trustedCurrentGen) {
                  const verifiedRetired = resp.retired_class2_entries.find(
                    (e) =>
                      e.authority_retired === true &&
                      e.commit_id === row.commit_id &&
                      e.commit_seq === "1" &&
                      e.enforcement_generation === receipt.enforcement_generation &&
                      e.payload_sha256 === receipt.payload_sha256,
                  )
                  if (verifiedRetired === undefined) {
                    return yield* new FenceError({
                      status: 503,
                      code: "staged_recovery_unavailable",
                      message: `Prior-generation seq-1 prepared Class 2 commit ${row.commit_id} lacks verified authority_retired entry.`,
                    })
                  }
                  yield* Effect.gen(function* () {
                    yield* sql`
                      UPDATE pending_commits
                      SET state = 'publication_refused', refusal_code = 'enforcement_generation_mismatch',
                          result_json = NULL, commit_seq = 1, published_fence_seq = ${fenceSeq}
                      WHERE commit_id = ${row.commit_id} AND state = 'prepared'
                    `.pipe(Effect.orDie)
                    yield* recordLedgerAndAdvance({
                      vaultId,
                      commitSeq: 1,
                      commitId: row.commit_id,
                      enforcementGeneration: commitGen,
                      commitClass: "live_publication",
                      terminalKind: "publication_refused",
                      payloadSha256: null,
                      proxyFenceSeq: fenceSeq,
                      proxyGapMac: null,
                      nowMs: yield* Clock.currentTimeMillis,
                      seq1GraduationProvenance: "own_pending_seq1",
                    })
                  }).pipe(
                    sql.withTransaction,
                    (tx) => withDurableAuthorityWrite(sql, tx),
                    Effect.catchTag("SqlError", (sqlErr) => Effect.die(sqlErr)),
                    Effect.tapError((txErr) =>
                      txErr.code === "gate_db_rollback_detected" ? enterFenced(txErr.message) : Effect.void,
                    ),
                  )
                  cur = yield* meta
                  syncGateHealth(cur)
                  yield* recordAckAndFloor({
                    vault_id: vaultId,
                    enforcement_generation: receipt.enforcement_generation,
                    commit_id: row.commit_id,
                    commit_seq: "1",
                    commit_class: "live_publication",
                    outcome: "publication_refused",
                    payload_sha256: null,
                  }).pipe(
                    Effect.mapError((err) =>
                      err._tag === "FenceError" ? err : new FenceError({ status: err.status, code: err.code, message: err.message }),
                    ),
                  )
                } else {
                  if (callbacks.recoverPreparedClass2 === undefined) {
                    return yield* new FenceError({
                      status: 503,
                      code: "staged_recovery_unavailable",
                      message: `Current-generation prepared seq-1 Class 2 commit ${row.commit_id} requires recoverPreparedClass2.`,
                    })
                  }
                  yield* callbacks.recoverPreparedClass2(row, receipt)
                  const afterOpt = yield* findPendingById(row.commit_id).pipe(Effect.orDie)
                  const resolved =
                    Option.isSome(afterOpt) &&
                    (afterOpt.value.state === "published" ||
                      afterOpt.value.state === "publication_refused" ||
                      afterOpt.value.state === "aborted")
                  cur = yield* meta
                  syncGateHealth(cur)
                  if (!resolved || cur.pendingInitialSetupGenesis) {
                    return yield* new FenceError({
                      status: 503,
                      code: "staged_recovery_unavailable",
                      message: `Prepared seq-1 Class 2 recovery left commit ${row.commit_id} unresolved or ungraduated.`,
                    })
                  }
                }
              } else if (proven.kind === "visible_terminal_gap" || proven.kind === "prepared_gap") {
                const row = proven.row
                const gap = proven.kind === "visible_terminal_gap" ? proven.gap : proven.resolution.terminal_gap
                const gapStatus =
                  proven.kind === "visible_terminal_gap"
                    ? gap.terminal_kind === "terminal_gap_rejected"
                      ? "rejected"
                      : "aborted_by_recovery"
                    : proven.resolution.status
                const gapFenceSeq = yield* parseExactD0(gap.committed_fence_seq, "gap.committed_fence_seq")
                const gapGen = yield* parseExactDPlus(gap.enforcement_generation, "gap.enforcement_generation")
                const deniedOnAbort = yield* Effect.gen(function* () {
                  const nowMs = yield* Clock.currentTimeMillis
                  yield* sql`
                    UPDATE pending_commits SET state = 'aborted', refusal_code = ${gapStatus}, commit_seq = 1
                    WHERE commit_id = ${row.commit_id} AND state IN ('prepared', 'staged_unpublished')
                  `.pipe(Effect.orDie)
                  const deniedIds = yield* consumeDeferredBlockNarrowingsOnAbortInTx(
                    sql,
                    row.target_scope,
                    row.approval_id,
                    nowMs,
                    row.op_kind,
                    row.payload_json,
                  )
                  yield* recordLedgerAndAdvance({
                    vaultId,
                    commitSeq: 1,
                    commitId: row.commit_id,
                    enforcementGeneration: gapGen,
                    commitClass: gap.commit_class,
                    terminalKind: gap.terminal_kind,
                    payloadSha256: null,
                    proxyFenceSeq: gapFenceSeq,
                    proxyGapMac: gap.proxy_gap_mac,
                    nowMs,
                    seq1GraduationProvenance: "own_pending_seq1",
                  })
                  return deniedIds
                }).pipe(
                  sql.withTransaction,
                  (tx) => withDurableAuthorityWrite(sql, tx),
                  Effect.catchTag("SqlError", (sqlErr) => Effect.die(sqlErr)),
                  Effect.tapError((txErr) =>
                    txErr.code === "gate_db_rollback_detected" ? enterFenced(txErr.message) : Effect.void,
                  ),
                )
                cur = yield* meta
                syncGateHealth(cur)
                yield* wakeApprovalIds(deniedOnAbort)
                yield* recordAckAndFloor({
                  vault_id: vaultId,
                  enforcement_generation: gap.enforcement_generation,
                  commit_id: row.commit_id,
                  commit_seq: "1",
                  commit_class: gap.commit_class,
                  outcome: "terminal_gap_integrated",
                  payload_sha256: null,
                }).pipe(
                  Effect.mapError((err) =>
                    err._tag === "FenceError" ? err : new FenceError({ status: err.status, code: err.code, message: err.message }),
                  ),
                )
              }
            } else {
              // Refusal: localPendingRows is empty, next_commit_seq >= 2, and no verified Case B seq-1 boundary.
              yield* enterFenced("unexplained Proxy sequence advance >= 2 with empty local pending_commits in (1, W) restart")
              return yield* new FenceError({
                status: 503,
                code: "gate_db_rollback_detected",
                message: "Proxy advanced past sequence 1 without a verified generation boundary or local pending commit.",
              })
            }
          }

          // Step 0: Resolve all pending prepared / staged_unpublished commits before opening traffic.
          const pendingRows = yield* findActivePending().pipe(Effect.orDie)

          // Step 0a: Before ANY prepared OR staged recovery starts, verify live Proxy authority at or above
          // the durable/advertised generation floor whenever a persisted/caller floor is active or any
          // `prepared` row requires verified current Proxy authority (`enforcement_generation` & `fence_seq`).
          let verifiedCurrentGen = callbacks.trustedCurrentGeneration ?? cur.enforcementGeneration
          let verifiedMinFenceSeq = Math.max(cur.lastFenceSeq, callbacks.minCurrentFenceSeq ?? 0)
          let preAuthResponse: CommitReconcileResponse | undefined = undefined
          const hasFloorGuard =
            cur.pendingReconcileGeneration > 0 ||
            (callbacks.minTargetGeneration !== undefined && callbacks.minTargetGeneration > cur.enforcementGeneration)
          if (pendingRows.length > 0 && (hasFloorGuard || pendingRows.some((r) => r.state === "prepared"))) {
            const preAuth = yield* fetchAndVerifyReconcile()
            if (
              callbacks.trustedCurrentGeneration !== undefined &&
              callbacks.trustedCurrentGeneration !== preAuth.proxyGen
            ) {
              yield* enterFenced(
                `trustedCurrentGeneration ${callbacks.trustedCurrentGeneration} disagrees with verified Proxy generation ${preAuth.proxyGen}`,
              )
              return yield* new FenceError({
                status: 503,
                code: "fence_mismatch",
                message: "Trusted current generation disagrees with verified Proxy authority.",
              })
            }
            preAuthResponse = preAuth.response
            verifiedCurrentGen = preAuth.proxyGen
            verifiedMinFenceSeq = Math.max(cur.lastFenceSeq, preAuth.proxyFenceSeq, callbacks.minCurrentFenceSeq ?? 0)
          }

          for (const row of pendingRows) {
            if (row.state === "staged_unpublished") {
              if (callbacks.recoverStagedClass2 !== undefined) {
                yield* callbacks.recoverStagedClass2(row)
                // Require verified durable terminal state after custom recovery callback — never serve with an unresolved row!
                const afterCustomOpt = yield* findPendingById(row.commit_id).pipe(Effect.orDie)
                const customResolved =
                  Option.isSome(afterCustomOpt) &&
                  (afterCustomOpt.value.state === "published" ||
                    afterCustomOpt.value.state === "publication_refused" ||
                    afterCustomOpt.value.state === "aborted")
                if (!customResolved) {
                  return yield* new FenceError({
                    status: 503,
                    code: "staged_recovery_unavailable",
                    message: `Custom staged Class 2 recovery left commit ${row.commit_id} unresolved.`,
                  })
                }
                continue
              }
              yield* recoverStagedClass2Row(row, vaultId, cur, callbacks)
              continue
            }

            // state === 'prepared': ask Proxy commit-abort-if-absent with full persisted prepared bindings,
            // trusted current generation/Fence floor, and a fresh per-execution request_nonce!
            const expectedOp = expectedCommitPurposeForOpKind(row.commit_class, row.op_kind)
            if (expectedOp === undefined) {
              yield* enterFenced(`unsupported prepared commit op_kind ${row.op_kind} for ${row.commit_class}`)
              return yield* new FenceError({
                status: 503,
                code: "fence_mismatch",
                message: `Unsupported prepared commit operation ${row.op_kind}.`,
              })
            }
            const trustedCurrentGen = verifiedCurrentGen
            const minCurrentFenceSeq = verifiedMinFenceSeq
            const resolution: CommitAbortOrAuthorizedResponse = yield* authority
              .commitAbortIfAbsent({
                vault_id: vaultId,
                commit_id: row.commit_id,
                commit_class: row.commit_class,
                op_kind: row.op_kind,
                expected_receipt_generation: String(row.enforcement_generation),
                expected_current_generation: String(trustedCurrentGen),
                min_current_fence_seq: String(minCurrentFenceSeq),
                ...(callbacks.expectedCurrentWitnessHash === undefined
                  ? {}
                  : { expected_current_witness_hash: callbacks.expectedCurrentWitnessHash }),
                ...(row.auth_id === null ? {} : { expected_auth_id: row.auth_id }),
                ...(row.body_sha256 === null ? {} : { expected_body_sha256: row.body_sha256 }),
                ...(row.ceremony_id === null ? {} : { expected_ceremony_id: row.ceremony_id }),
                expected_payload_sha256: row.payload_sha256,
                expected_device_id: row.device_id,
                expected_passkey_id: row.passkey_id,
                ...(row.approval_id === null ? {} : { expected_approval_id: row.approval_id }),
              })
              .pipe(
                Effect.mapError((err) => new FenceError({ status: err.status, code: err.code, message: err.message })),
              )
            if (resolution.status === "aborted_by_recovery" || resolution.status === "rejected") {
              const { proxy_gap_mac, ...gapPayload } = resolution.terminal_gap
              const { provenance_mac, ...provPayload } = resolution.provenance
              if (
                !verifyCanonicalMac(commitKey, macPrefixes.terminalGap, gapPayload, proxy_gap_mac) ||
                !verifyCanonicalMac(commitKey, macPrefixes.commitAbortProvenance, provPayload, provenance_mac)
              ) {
                yield* enterFenced("invalid TerminalGap or CommitAbortProvenance MAC during startup recovery")
                return yield* new FenceError({ status: 503, code: "fence_mismatch", message: "Invalid TerminalGap or provenance MAC." })
              }
              if (!isB16(provPayload.request_nonce) || seenAbortProvenanceNonces.has(provPayload.request_nonce)) {
                yield* enterFenced("invalid or replayed CommitAbortProvenance request_nonce during startup recovery")
                return yield* new FenceError({
                  status: 503,
                  code: "fence_mismatch",
                  message: "Invalid or replayed CommitAbortProvenance request_nonce.",
                })
              }
              seenAbortProvenanceNonces.add(provPayload.request_nonce)
              const boundaries = resolution.generation_boundaries ?? []
              const wantKind = resolution.status === "aborted_by_recovery" ? "terminal_gap_aborted" : "terminal_gap_rejected"
              if (
                gapPayload.vault_id !== vaultId ||
                gapPayload.commit_id !== row.commit_id ||
                gapPayload.commit_class !== row.commit_class ||
                gapPayload.terminal_kind !== wantKind ||
                provPayload.vault_id !== vaultId ||
                provPayload.commit_id !== row.commit_id ||
                provPayload.commit_class !== row.commit_class ||
                provPayload.commit_seq !== gapPayload.commit_seq ||
                provPayload.status !== resolution.status ||
                provPayload.already_existed !== resolution.already_existed ||
                provPayload.gap_enforcement_generation !== gapPayload.enforcement_generation ||
                provPayload.terminal_gap_mac !== proxy_gap_mac ||
                (callbacks.expectedCurrentWitnessHash !== undefined &&
                  provPayload.current_witness_hash !== callbacks.expectedCurrentWitnessHash)
              ) {
                yield* enterFenced("mismatched TerminalGap or provenance fields during startup recovery")
                return yield* new FenceError({ status: 503, code: "fence_mismatch", message: "TerminalGap/provenance mismatch." })
              }
              const gapSeq = yield* parseExactDPlus(gapPayload.commit_seq, "gap.commit_seq")
              const gapFenceSeq = yield* parseExactD0(gapPayload.committed_fence_seq, "gap.committed_fence_seq")
              const gapGen = yield* parseExactDPlus(gapPayload.enforcement_generation, "gap.enforcement_generation")
              const provCurGen = yield* parseExactDPlus(
                provPayload.current_enforcement_generation,
                "provenance.current_enforcement_generation",
              )
              const provCurFenceSeq = yield* parseExactD0(
                provPayload.current_fence_seq,
                "provenance.current_fence_seq",
              )
              if (
                provCurGen !== trustedCurrentGen ||
                provCurFenceSeq < minCurrentFenceSeq ||
                provCurFenceSeq < gapFenceSeq
              ) {
                yield* enterFenced("CommitAbortProvenance failed trusted current generation or Fence floor check")
                return yield* new FenceError({
                  status: 503,
                  code: "fence_mismatch",
                  message: "CommitAbortProvenance current generation or Fence sequence is stale or mismatched.",
                })
              }

              // Verify strict +1 unit-increment, commit_seq & committed_fence_seq ordered bridge bounded by current Fence!
              const verifyGapBridged = () =>
                verifyBoundaryChain({
                  commitKey,
                  vaultId,
                  boundaries,
                  startGen: gapGen,
                  targetGen: provCurGen,
                  minSeq: gapSeq,
                  minFence: gapFenceSeq,
                  maxFence: provCurFenceSeq,
                })

              if (resolution.status === "rejected") {
                if (!provPayload.already_existed || gapGen !== row.enforcement_generation || !(yield* verifyGapBridged())) {
                  yield* enterFenced("unverified rejected TerminalGap provenance or generation bridge")
                  return yield* new FenceError({ status: 503, code: "fence_mismatch", message: "Invalid rejected TerminalGap provenance." })
                }
              } else if (provPayload.already_existed) {
                if (gapGen < row.enforcement_generation || !(yield* verifyGapBridged())) {
                  yield* enterFenced("unverified retained aborted TerminalGap provenance or generation bridge")
                  return yield* new FenceError({ status: 503, code: "fence_mismatch", message: "Invalid retained aborted TerminalGap provenance." })
                }
              } else {
                if (gapGen !== provCurGen || gapGen < row.enforcement_generation) {
                  yield* enterFenced("fresh aborted TerminalGap generation does not match current Fence generation")
                  return yield* new FenceError({ status: 503, code: "fence_mismatch", message: "Invalid fresh aborted TerminalGap generation." })
                }
              }

              const deniedOnAbort = yield* Effect.gen(function* () {
                const nowMs = yield* Clock.currentTimeMillis
                yield* sql`
                  UPDATE pending_commits SET state = 'aborted', refusal_code = ${resolution.status}, commit_seq = ${gapSeq}
                  WHERE commit_id = ${row.commit_id} AND state = 'prepared'
                `.pipe(Effect.orDie)
                const deniedIds = yield* consumeDeferredBlockNarrowingsOnAbortInTx(
                  sql,
                  row.target_scope,
                  row.approval_id,
                  nowMs,
                  row.op_kind,
                  row.payload_json,
                )
                yield* recordLedgerAndAdvance({
                  vaultId,
                  commitSeq: gapSeq,
                  commitId: row.commit_id,
                  enforcementGeneration: gapGen,
                  commitClass: gapPayload.commit_class,
                  terminalKind: gapPayload.terminal_kind,
                  payloadSha256: null,
                  proxyFenceSeq: gapFenceSeq,
                  proxyGapMac: proxy_gap_mac,
                  nowMs,
                })
                return deniedIds
              }).pipe(
                sql.withTransaction,
                Effect.catchTag("SqlError", (sqlErr) => Effect.die(sqlErr)),
                Effect.tapError((txErr) =>
                  txErr.code === "gate_db_rollback_detected" ? enterFenced(txErr.message) : Effect.void,
                ),
              )
              yield* wakeApprovalIds(deniedOnAbort)
              yield* recordAckAndFloor({
                vault_id: vaultId,
                enforcement_generation: gapPayload.enforcement_generation,
                commit_id: row.commit_id,
                commit_seq: gapPayload.commit_seq,
                commit_class: gapPayload.commit_class,
                outcome: "terminal_gap_integrated",
                payload_sha256: null,
              }).pipe(
                Effect.mapError((err) =>
                  err._tag === "FenceError" ? err : new FenceError({ status: err.status, code: err.code, message: err.message }),
                ),
              )
            } else if (resolution.status === "authorized") {
              // Verify full signed CommitAuthorizeReceipt against EVERY prepared binding in pending_commits!
              const receipt = resolution.receipt
              if (
                row.auth_id === null ||
                row.body_sha256 === null ||
                row.ceremony_id === null ||
                (expectedOp.scopedDeny && (row.device_id !== null || row.approval_id === null)) ||
                (!expectedOp.scopedDeny && row.device_id === null)
              ) {
                yield* enterFenced(`prepared pending commit ${row.commit_id} lacks required recovery bindings`)
                return yield* new FenceError({
                  status: 503,
                  code: "fence_mismatch",
                  message: `Prepared commit ${row.commit_id} is missing auth_id/body_sha256/ceremony_id recovery bindings.`,
                })
              }
              yield* verifyReceipt({
                receipt,
                expectedVaultId: vaultId,
                expectedGeneration: String(row.enforcement_generation),
                expectedCommitId: row.commit_id,
                expectedCommitClass: row.commit_class,
                expectedAuthId: row.auth_id,
                expectedBodySha256: row.body_sha256,
                expectedPayloadSha256: row.payload_sha256,
                expectedPurpose: expectedOp.purpose,
                expectedRelayName: expectedOp.relayName,
                expectedDeviceId: expectedOp.scopedDeny ? null : row.device_id,
                expectedPasskeyId: row.passkey_id,
                expectedCeremonyId: row.ceremony_id,
                ...(expectedOp.scopedDeny && row.approval_id !== null ? { expectedApprovalId: row.approval_id } : {}),
              }).pipe(
                Effect.tapError((e) => enterFenced(`recovery receipt verification failed: ${e.message}`)),
                Effect.mapError((e) => new FenceError({ status: 503, code: "fence_mismatch", message: e.message })),
              )
              const commitSeq = yield* parseExactDPlus(receipt.commit_seq, "receipt.commit_seq")
              const fenceSeq = yield* parseExactD0(receipt.committed_fence_seq, "receipt.committed_fence_seq")
              const commitGen = yield* parseExactDPlus(receipt.enforcement_generation, "receipt.enforcement_generation")

              if (row.commit_class === "historic_decision") {
                // NEVER acknowledge an unapplied Class 1 redo! Require applyHistoricRedo callback!
                if (callbacks.applyHistoricRedo === undefined) {
                  return yield* new FenceError({
                    status: 503,
                    code: "redo_applier_unavailable",
                    message: `Cannot acknowledge unapplied Class 1 redo ${row.commit_id} without redo applier.`,
                  })
                }
                const proxyRedo = resolution.redo_payload_json ?? null
                if (proxyRedo !== null && sha256Hex(proxyRedo) !== receipt.payload_sha256) {
                  yield* enterFenced(`proxy redo payload digest mismatch for pending commit ${row.commit_id}`)
                  return yield* new FenceError({
                    status: 503,
                    code: "fence_mismatch",
                    message: `Proxy redo payload bytes do not match signed receipt ${row.commit_id}.`,
                  })
                }
                if (sha256Hex(row.payload_json) !== receipt.payload_sha256) {
                  yield* enterFenced(`local pending payload digest mismatch for pending commit ${row.commit_id}`)
                  return yield* new FenceError({
                    status: 503,
                    code: "fence_mismatch",
                    message: `Local pending payload bytes do not match signed receipt ${row.commit_id}.`,
                  })
                }
                const redoPayload = proxyRedo ?? row.payload_json
                const applyRedo = callbacks.applyHistoricRedo
                const step0Wakes = yield* Effect.gen(function* () {
                  // Claim the exact prepared row inside the write transaction BEFORE invoking applyRedo
                  // so two recovery attempts against the same prepared row execute at most ONE durable effect!
                  const claimed = yield* sql`
                    UPDATE pending_commits SET state = 'committed', commit_seq = ${commitSeq}, published_fence_seq = ${fenceSeq}
                    WHERE commit_id = ${row.commit_id} AND state = 'prepared'
                    RETURNING commit_id
                  `.pipe(Effect.orDie)
                  if (claimed.length === 1) {
                    const applyOutcome = yield* applyRedo({
                      commit_id: row.commit_id,
                      commit_seq: receipt.commit_seq,
                      commit_class: "historic_decision",
                      committed_fence_seq: receipt.committed_fence_seq,
                      enforcement_generation: receipt.enforcement_generation,
                      op_kind: row.op_kind,
                      passkey_id: row.passkey_id,
                      device_id: row.device_id,
                      payload_sha256: receipt.payload_sha256,
                      redo_payload_json: redoPayload,
                    })
                    const persistedResultJson =
                      applyOutcome !== undefined && applyOutcome.resultJson !== undefined ? applyOutcome.resultJson : null
                    if (persistedResultJson !== null) {
                      yield* sql`
                        UPDATE pending_commits SET result_json = ${persistedResultJson}
                        WHERE commit_id = ${row.commit_id}
                      `.pipe(Effect.orDie)
                    }
                    yield* recordLedgerAndAdvance({
                      vaultId,
                      commitSeq,
                      commitId: row.commit_id,
                      enforcementGeneration: commitGen,
                      commitClass: "historic_decision",
                      terminalKind: "applied",
                      payloadSha256: receipt.payload_sha256,
                      proxyFenceSeq: fenceSeq,
                      proxyGapMac: null,
                      nowMs: yield* Clock.currentTimeMillis,
                    })
                    return applyOutcome?.wakeApprovalIds ?? []
                  } else {
                    const currentPending = yield* findPendingById(row.commit_id).pipe(Effect.orDie)
                    const currentLedger = yield* readLedgerBySeq(commitSeq).pipe(Effect.orDie)
                    const alreadyAppliedParity =
                      Option.isSome(currentPending) &&
                      currentPending.value.state === "committed" &&
                      Option.isSome(currentLedger) &&
                      currentLedger.value.commit_id === row.commit_id &&
                      currentLedger.value.enforcement_generation === commitGen &&
                      currentLedger.value.commit_class === "historic_decision" &&
                      currentLedger.value.terminal_kind === "applied" &&
                      currentLedger.value.payload_sha256 === receipt.payload_sha256
                    if (!alreadyAppliedParity) {
                      return yield* new FenceError({
                        status: 503,
                        code: "fence_mismatch",
                        message: `Prepared Class 1 commit ${row.commit_id} could not be claimed and lacks exact applied ledger parity.`,
                      })
                    }
                    const emptyWakes: ReadonlyArray<string> = []
                    return emptyWakes
                  }
                }).pipe(
                  sql.withTransaction,
                  Effect.catchTag("SqlError", (sqlErr) => Effect.die(sqlErr)),
                  Effect.tapError((txErr) =>
                    txErr.code === "gate_db_rollback_detected" ? enterFenced(txErr.message) : Effect.void,
                  ),
                )
                yield* wakeApprovalIds(step0Wakes)
                yield* recordAckAndFloor({
                  vault_id: vaultId,
                  enforcement_generation: receipt.enforcement_generation,
                  commit_id: row.commit_id,
                  commit_seq: receipt.commit_seq,
                  commit_class: "historic_decision",
                  outcome: "applied",
                  payload_sha256: receipt.payload_sha256,
                }).pipe(
                  Effect.mapError((err) =>
                    err._tag === "FenceError" ? err : new FenceError({ status: err.status, code: err.code, message: err.message }),
                  ),
                )
              } else {
                // Class 2 commit interrupted in `prepared` with an `authorized` Proxy receipt:
                // refuse any historic redo payload; NEVER invent `publication_refused` for a current-generation commit!
                if (resolution.redo_payload_json !== undefined && resolution.redo_payload_json !== null) {
                  yield* enterFenced(`Class 2 recovery carried unexpected redo_payload_json for ${row.commit_id}`)
                  return yield* new FenceError({
                    status: 503,
                    code: "fence_mismatch",
                    message: "Class 2 recovery must not carry historic redo payload.",
                  })
                }
                if (commitGen < verifiedCurrentGen) {
                  // Prior-generation Class 2 commit: ONLY apply Schedule A `publication_refused` when Proxy's
                  // verified `commit-reconcile` response explicitly proves `authority_retired === true` for this exact commit!
                  const verifiedRetired = preAuthResponse?.retired_class2_entries.find(
                    (e) =>
                      e.authority_retired === true &&
                      e.commit_id === row.commit_id &&
                      e.commit_seq === receipt.commit_seq &&
                      e.enforcement_generation === receipt.enforcement_generation &&
                      e.payload_sha256 === receipt.payload_sha256,
                  )
                  if (verifiedRetired === undefined) {
                    return yield* new FenceError({
                      status: 503,
                      code: "staged_recovery_unavailable",
                      message: `Prior-generation prepared Class 2 commit ${row.commit_id} lacks verified authority_retired entry.`,
                    })
                  }
                  yield* Effect.gen(function* () {
                    yield* sql`
                      UPDATE pending_commits
                      SET state = 'publication_refused', refusal_code = 'enforcement_generation_mismatch',
                          result_json = NULL, commit_seq = ${commitSeq}, published_fence_seq = ${fenceSeq}
                      WHERE commit_id = ${row.commit_id} AND state = 'prepared'
                    `.pipe(Effect.orDie)
                    yield* recordLedgerAndAdvance({
                      vaultId,
                      commitSeq,
                      commitId: row.commit_id,
                      enforcementGeneration: commitGen,
                      commitClass: "live_publication",
                      terminalKind: "publication_refused",
                      payloadSha256: null,
                      proxyFenceSeq: fenceSeq,
                      proxyGapMac: null,
                      nowMs: yield* Clock.currentTimeMillis,
                    })
                  }).pipe(
                    sql.withTransaction,
                    Effect.catchTag("SqlError", (sqlErr) => Effect.die(sqlErr)),
                    Effect.tapError((txErr) =>
                      txErr.code === "gate_db_rollback_detected" ? enterFenced(txErr.message) : Effect.void,
                    ),
                  )
                  yield* recordAckAndFloor({
                    vault_id: vaultId,
                    enforcement_generation: receipt.enforcement_generation,
                    commit_id: row.commit_id,
                    commit_seq: receipt.commit_seq,
                    commit_class: "live_publication",
                    outcome: "publication_refused",
                    payload_sha256: null,
                  }).pipe(
                    Effect.mapError((err) =>
                      err._tag === "FenceError" ? err : new FenceError({ status: err.status, code: err.code, message: err.message }),
                    ),
                  )
                } else {
                  // Current-generation authorized Class 2 receipt is NOT a proved terminal refusal!
                  // Require explicit Phase 4 stage + live-check recovery callback, or fail closed with ZERO mutation/ack!
                  if (callbacks.recoverPreparedClass2 === undefined) {
                    return yield* new FenceError({
                      status: 503,
                      code: "staged_recovery_unavailable",
                      message: `Current-generation prepared Class 2 commit ${row.commit_id} is authorized and requires Phase 4 stage/live-check recovery.`,
                    })
                  }
                  yield* callbacks.recoverPreparedClass2(row, receipt)
                  const afterPreparedOpt = yield* findPendingById(row.commit_id).pipe(Effect.orDie)
                  const preparedResolved =
                    Option.isSome(afterPreparedOpt) &&
                    (afterPreparedOpt.value.state === "published" ||
                      afterPreparedOpt.value.state === "publication_refused" ||
                      afterPreparedOpt.value.state === "aborted")
                  if (!preparedResolved) {
                    return yield* new FenceError({
                      status: 503,
                      code: "staged_recovery_unavailable",
                      message: `Prepared Class 2 recovery left commit ${row.commit_id} unresolved.`,
                    })
                  }
                }
              }
            }
          }

          // Post-Step-0 guard: never proceed to serve if ANY prepared/staged_unpublished row remains unresolved!
          const remainingActive = yield* findActivePending().pipe(Effect.orDie)
          if (remainingActive.length > 0) {
            return yield* new FenceError({
              status: 503,
              code: "staged_recovery_unavailable",
              message: `Refusing to open traffic with ${remainingActive.length} unresolved pending commit(s).`,
            })
          }

          // Step 1: Send commit-reconcile to Proxy with exact nonzero GC floor digest & strictly above-floor entries.
          // (`fetchAndVerifyReconcile` already enforces `proxyGen >= requiredMinGen` before any GC floor, ledger, ack, or reopen.)
          const { response, gcFloorSeq, persistedGcFloor, proxyGen } = yield* fetchAndVerifyReconcile()
          if (gcFloorSeq > persistedGcFloor) {
            yield* updateGcFloor(gcFloorSeq)
          }

          // Verify MACs on all returned terminal gaps BEFORE mutating SQLite (GenerationBoundaries already verified!).
          for (const gap of response.unacked_terminal_gaps) {
            const { proxy_gap_mac, ...gapPayload } = gap
            if (!verifyCanonicalMac(commitKey, macPrefixes.terminalGap, gapPayload, proxy_gap_mac)) {
              yield* enterFenced("invalid TerminalGap MAC in commit-reconcile")
              return yield* new FenceError({
                status: 503,
                code: "fence_mismatch",
                message: "TerminalGap MAC verification failed.",
              })
            }
          }

          // Step 2: Atomic integration of unacked redos, terminal gaps, retired Class 2 entries, & GenerationBoundaries.
          const acksToSend: Array<CommitAckRequest> = []
          const hasWork =
            response.unacked_class1_redos.length > 0 ||
            response.unacked_terminal_gaps.length > 0 ||
            response.retired_class2_entries.length > 0 ||
            response.generation_boundaries.length > 0

          if (hasWork) {
            const expectedPrevGen = cur.enforcementGeneration + response.generation_boundaries.length

            const newEpoch = yield* parseExactD0(response.global_signout_epoch, "response.global_signout_epoch")

            const step2Wakes = yield* Effect.gen(function* () {
              const deferredWakes: Array<string> = []
              // Never mutate generation/boundary state if Gate has already entered fenced mode!
              const txStartMeta = yield* meta
              if (txStartMeta.enforcementMode === "fenced") {
                return yield* new FenceError({
                  status: 503,
                  code: "fence_mismatch",
                  message: "Gate entered fenced mode before GenerationBoundary persistence.",
                })
              }
              // 1. If advancing generation, deactivate ALL prior-generation live access unconditionally.
              if (response.generation_boundaries.length > 0) {
                yield* retirePriorGenerationAccessInTx(expectedPrevGen - 1)
              }

              // 2. Reconcile retired prior-generation Class 2 entries across Schedules A, B, and C.
              for (const retired of response.retired_class2_entries) {
                const seq = yield* parseExactDPlus(retired.commit_seq, "retired.commit_seq")
                const rGen = yield* parseExactDPlus(retired.enforcement_generation, "retired.enforcement_generation")
                const rFenceSeq = yield* parseExactD0(retired.committed_fence_seq, "retired.committed_fence_seq")
                const existingRow = yield* readLedgerBySeq(seq).pipe(Effect.orDie)
                if (Option.isNone(existingRow)) {
                  // Schedule A: staged or missing -> publication_refused (payload_sha256 = NULL).
                  const pendingRowOpt = yield* findPendingById(retired.commit_id).pipe(Effect.orDie)
                  if (Option.isSome(pendingRowOpt) && callbacks.deleteStagedRow !== undefined) {
                    yield* callbacks.deleteStagedRow(pendingRowOpt.value)
                  }
                  yield* sql`
                    UPDATE pending_commits
                    SET state = 'publication_refused', refusal_code = 'enforcement_generation_mismatch', result_json = NULL
                    WHERE commit_id = ${retired.commit_id} AND state IN ('prepared', 'staged_unpublished')
                  `.pipe(Effect.orDie)
                  yield* recordLedgerAndAdvance({
                    vaultId,
                    commitSeq: seq,
                    commitId: retired.commit_id,
                    enforcementGeneration: rGen,
                    commitClass: "live_publication",
                    terminalKind: "publication_refused",
                    payloadSha256: null,
                    proxyFenceSeq: rFenceSeq,
                    proxyGapMac: null,
                    nowMs: yield* Clock.currentTimeMillis,
                  })
                  acksToSend.push({
                    vault_id: vaultId,
                    enforcement_generation: retired.enforcement_generation,
                    commit_id: retired.commit_id,
                    commit_seq: retired.commit_seq,
                    commit_class: "live_publication",
                    outcome: "publication_refused",
                    payload_sha256: null,
                  })
                } else if (
                  existingRow.value.commit_id === retired.commit_id &&
                  existingRow.value.enforcement_generation === rGen &&
                  existingRow.value.terminal_kind === "applied" &&
                  existingRow.value.payload_sha256 === retired.payload_sha256
                ) {
                  // Schedule B: already committed Tx #3a applied before reset -> preserve immutable applied row!
                  acksToSend.push({
                    vault_id: vaultId,
                    enforcement_generation: retired.enforcement_generation,
                    commit_id: retired.commit_id,
                    commit_seq: retired.commit_seq,
                    commit_class: "live_publication",
                    outcome: "applied",
                    payload_sha256: retired.payload_sha256,
                  })
                } else if (
                  existingRow.value.commit_id === retired.commit_id &&
                  existingRow.value.enforcement_generation === rGen &&
                  existingRow.value.terminal_kind === "publication_refused" &&
                  existingRow.value.payload_sha256 === null
                ) {
                  // Schedule C: already committed Tx #3b publication_refused before reset -> preserve intact!
                  acksToSend.push({
                    vault_id: vaultId,
                    enforcement_generation: retired.enforcement_generation,
                    commit_id: retired.commit_id,
                    commit_seq: retired.commit_seq,
                    commit_class: "live_publication",
                    outcome: "publication_refused",
                    payload_sha256: null,
                  })
                } else {
                  return yield* new FenceError({
                    status: 503,
                    code: "gate_db_rollback_detected",
                    message: `Conflicting ledger state at retired Class 2 seq ${seq}.`,
                  })
                }
              }

              // 3. Materialize unacked Class 1 redos idempotently (NEVER ack an unapplied redo or divergent seq!).
              for (const historic of response.unacked_class1_redos) {
                const seq = yield* parseExactDPlus(historic.commit_seq, "historic.commit_seq")
                const hGen = yield* parseExactDPlus(historic.enforcement_generation, "historic.enforcement_generation")
                const hFenceSeq = yield* parseExactD0(historic.committed_fence_seq, "historic.committed_fence_seq")
                const existingRow = yield* readLedgerBySeq(seq).pipe(Effect.orDie)
                if (Option.isNone(existingRow)) {
                  if (callbacks.applyHistoricRedo === undefined) {
                    return yield* new FenceError({
                      status: 503,
                      code: "redo_applier_unavailable",
                      message: `Cannot acknowledge unapplied Class 1 redo ${historic.commit_id} without redo applier.`,
                    })
                  }
                  const applyOutcome = yield* callbacks.applyHistoricRedo(historic)
                  const persistedResultJson =
                    applyOutcome !== undefined && applyOutcome.resultJson !== undefined ? applyOutcome.resultJson : null
                  if (persistedResultJson !== null) {
                    yield* sql`
                      UPDATE pending_commits
                      SET state = 'committed', commit_seq = ${seq}, published_fence_seq = ${hFenceSeq}, result_json = ${persistedResultJson}
                      WHERE commit_id = ${historic.commit_id}
                        AND (state = 'prepared' OR (state = 'committed' AND result_json IS NULL))
                    `.pipe(Effect.orDie)
                  }
                  if (applyOutcome?.wakeApprovalIds !== undefined) {
                    deferredWakes.push(...applyOutcome.wakeApprovalIds)
                  }
                  yield* recordLedgerAndAdvance({
                    vaultId,
                    commitSeq: seq,
                    commitId: historic.commit_id,
                    enforcementGeneration: hGen,
                    commitClass: "historic_decision",
                    terminalKind: "applied",
                    payloadSha256: historic.payload_sha256,
                    proxyFenceSeq: hFenceSeq,
                    proxyGapMac: null,
                    nowMs: yield* Clock.currentTimeMillis,
                  })
                } else {
                  const e = existingRow.value
                  const normalized = normalizeChainPayloadSha256("applied", historic.payload_sha256)
                  if (
                    e.commit_id !== historic.commit_id ||
                    e.enforcement_generation !== hGen ||
                    e.commit_class !== "historic_decision" ||
                    e.terminal_kind !== "applied" ||
                    e.payload_sha256 !== normalized
                  ) {
                    return yield* new FenceError({
                      status: 503,
                      code: "gate_db_rollback_detected",
                      message: `Conflicting ledger state at historic Class 1 seq ${seq}.`,
                    })
                  }
                }
                acksToSend.push({
                  vault_id: vaultId,
                  enforcement_generation: historic.enforcement_generation,
                  commit_id: historic.commit_id,
                  commit_seq: historic.commit_seq,
                  commit_class: "historic_decision",
                  outcome: "applied",
                  payload_sha256: historic.payload_sha256,
                })
              }

              for (const gap of response.unacked_terminal_gaps) {
                const seq = yield* parseExactDPlus(gap.commit_seq, "gap.commit_seq")
                const gGen = yield* parseExactDPlus(gap.enforcement_generation, "gap.enforcement_generation")
                const gFenceSeq = yield* parseExactD0(gap.committed_fence_seq, "gap.committed_fence_seq")
                yield* recordLedgerAndAdvance({
                  vaultId,
                  commitSeq: seq,
                  commitId: gap.commit_id,
                  enforcementGeneration: gGen,
                  commitClass: gap.commit_class,
                  terminalKind: gap.terminal_kind,
                  payloadSha256: null,
                  proxyFenceSeq: gFenceSeq,
                  proxyGapMac: gap.proxy_gap_mac,
                  nowMs: yield* Clock.currentTimeMillis,
                })
                acksToSend.push({
                  vault_id: vaultId,
                  enforcement_generation: gap.enforcement_generation,
                  commit_id: gap.commit_id,
                  commit_seq: gap.commit_seq,
                  commit_class: gap.commit_class,
                  outcome: "terminal_gap_integrated",
                  payload_sha256: null,
                })
              }

              // 4. Persist GenerationBoundaries & advance gate_meta to G+1 while STAYING CLOSED (`reset_pending`)
              //    until ALL required post-boundary acknowledgements succeed!
              for (const boundary of response.generation_boundaries) {
                const boundarySeq = yield* parseExactDPlus(boundary.boundary_commit_seq, "boundary.boundary_commit_seq")
                const boundaryFenceSeq = yield* parseExactD0(boundary.committed_fence_seq, "boundary.committed_fence_seq")
                const newGen = yield* parseExactDPlus(boundary.new_generation, "boundary.new_generation")
                const boundaryCommitId =
                  boundary.boundary_commit_id ?? `gen_boundary_${boundary.new_generation}_${boundary.boundary_commit_seq}`
                yield* recordLedgerAndAdvance({
                  vaultId,
                  commitSeq: boundarySeq,
                  commitId: boundaryCommitId,
                  enforcementGeneration: newGen,
                  commitClass: "generation_boundary",
                  terminalKind: "generation_reset_boundary",
                  payloadSha256: boundary.prior_gc_floor_digest_chain,
                  proxyFenceSeq: boundaryFenceSeq,
                  proxyGapMac: boundary.generation_boundary_mac,
                  nowMs: yield* Clock.currentTimeMillis,
                  ...(boundarySeq === 1 && verifiedCaseBSeq1Boundary
                    ? { seq1GraduationProvenance: "verified_seq1_boundary" as const }
                    : {}),
                })
                yield* sql`
                  UPDATE gate_meta
                  SET enforcement_mode = 'reset_pending',
                      enforcement_generation = ${newGen},
                      global_signout_epoch = max(global_signout_epoch, ${newEpoch}),
                      last_fence_seq = max(last_fence_seq, ${boundaryFenceSeq})
                  WHERE id = 1 AND enforcement_mode != 'fenced'
                `.pipe(Effect.orDie)
                bumpDurableAuthorityGen(sql)
                acksToSend.push({
                  vault_id: vaultId,
                  enforcement_generation: boundary.new_generation,
                  commit_id: boundaryCommitId,
                  commit_seq: boundary.boundary_commit_seq,
                  commit_class: "generation_boundary",
                  outcome: "boundary_integrated",
                  payload_sha256: boundary.prior_gc_floor_digest_chain,
                })
              }
              return deferredWakes
            }).pipe(
              sql.withTransaction,
              Effect.catchTag("SqlError", (sqlErr) => Effect.die(sqlErr)),
              Effect.tapError((err) =>
                err.code === "gate_db_rollback_detected" ? enterFenced(err.message) : Effect.void,
              ),
            )
            // Reflect any `reset_pending` boundary transition in `/api/health` immediately BEFORE wakes/acks run!
            syncGateHealth(yield* meta)
            yield* wakeApprovalIds(step2Wakes)
          }

          // Interrupted boundary-ack restart recovery: re-send idempotent acks for any pending acks Proxy still holds.
          const sentSeqs = new Set(acksToSend.map((a) => a.commit_seq))
          for (const pending of response.pending_acks) {
            if (sentSeqs.has(pending.commit_seq)) continue
            const pendingSeq = yield* parseExactDPlus(pending.commit_seq, "pending.commit_seq")
            const row = yield* readLedgerBySeq(pendingSeq).pipe(Effect.orDie)
            if (Option.isNone(row)) {
              yield* enterFenced(`missing ledger entry for Proxy pending ack seq ${pending.commit_seq}`)
              return yield* new FenceError({
                status: 503,
                code: "gate_db_rollback_detected",
                message: `Missing local ledger entry for seq ${pending.commit_seq}.`,
              })
            }
            const r = row.value
            const outcome =
              r.terminal_kind === "applied"
                ? "applied"
                : r.terminal_kind === "publication_refused"
                  ? "publication_refused"
                  : r.terminal_kind === "generation_reset_boundary"
                    ? "boundary_integrated"
                    : "terminal_gap_integrated"
            acksToSend.push({
              vault_id: vaultId,
              enforcement_generation: String(r.enforcement_generation),
              commit_id: r.commit_id,
              commit_seq: String(r.commit_seq),
              commit_class: r.commit_class,
              outcome,
              payload_sha256: r.payload_sha256,
            })
          }

          // All pre-serve acks MUST succeed while Gate stays closed (`reset_pending`) before reopening traffic!
          for (const ack of acksToSend) {
            yield* recordAckAndFloor(ack).pipe(
              Effect.mapError((err) =>
                err._tag === "FenceError" ? err : new FenceError({ status: err.status, code: err.code, message: err.message }),
              ),
            )
          }

          // Exact conditional reopen AFTER all required acks finish — NEVER clobber an intervening `fenced` mode!
          const preReopenRev = getGateHealthRevision()
          const afterAcksMeta = yield* meta
          if (afterAcksMeta.enforcementMode === "fenced") {
            syncGateHealth(afterAcksMeta)
            return yield* new FenceError({
              status: 503,
              code: "fence_mismatch",
              message: "Gate entered fenced mode during reconciliation; refusing to reopen.",
            })
          }
          if (
            cur.enforcementMode === "reset_pending" ||
            cur.pendingReconcileGeneration > 0 ||
            response.generation_boundaries.length > 0
          ) {
            if (proxyGen < requiredMinGen) {
              return yield* new FenceError({
                status: 503,
                code: "fence_mismatch",
                message: `Refusing to reopen Gate before generation ${requiredMinGen} is installed (Proxy at ${proxyGen}).`,
              })
            }
            const reopened = yield* sql`
              UPDATE gate_meta
              SET enforcement_mode = 'enforced',
                  pending_reconcile_vault_id = NULL,
                  pending_reconcile_generation = 0
              WHERE id = 1
                AND vault_id = ${vaultId}
                AND enforcement_mode = 'reset_pending'
                AND enforcement_generation = ${proxyGen}
                AND enforcement_generation >= ${requiredMinGen}
                AND (pending_reconcile_vault_id IS NULL OR pending_reconcile_vault_id = ${vaultId})
                AND pending_reconcile_generation <= ${proxyGen}
              RETURNING enforcement_mode
            `.pipe(Effect.orDie)
            if (reopened.length !== 1) {
              return yield* new FenceError({
                status: 503,
                code: "fence_mismatch",
                message: "Refusing to reopen Gate: mode or generation changed during reconciliation.",
              })
            }
            bumpDurableAuthorityGen(sql)
          }
          syncGateHealth(yield* meta, { expectedRevision: preReopenRev })
        })

      type GenesisRefreshResult = { readonly refreshed: boolean }
      let inFlightGenesisRefresh: Deferred.Deferred<GenesisRefreshResult, FenceError> | undefined
      let nextGenesisRefresh: Deferred.Deferred<GenesisRefreshResult, FenceError> | undefined

      const runGenesisRefreshOnce = (): Effect.Effect<GenesisRefreshResult, FenceError> =>
        Effect.gen(function* () {
          const cur = yield* meta
          if (
            cur.enforcementMode !== "enforced" ||
            cur.vaultId === null ||
            !cur.pendingInitialSetupGenesis ||
            cur.initialGenesisFenceWitness === null ||
            cur.enforcementGeneration !== 1
          ) {
            return { refreshed: false }
          }
          const vaultId = cur.vaultId
          const capturedWitness = cur.initialGenesisFenceWitness
          const genesisDigest = commitChainGenesis(vaultId)

          const isLocalBasisCurrentInTx = () =>
            Effect.gen(function* () {
              const txMetaOpt = yield* readMetaRow().pipe(Effect.orDie)
              if (Option.isNone(txMetaOpt)) return false
              const m = txMetaOpt.value
              if (
                m.vault_id !== vaultId ||
                m.enforcement_mode !== "enforced" ||
                m.enforcement_generation !== 1 ||
                m.pending_initial_setup_genesis !== 1 ||
                m.initial_genesis_fence_witness !== capturedWitness
              ) {
                return false
              }
              const wmOpt = yield* readWatermark().pipe(Effect.orDie)
              if (
                Option.isNone(wmOpt) ||
                wmOpt.value.contiguous_terminal_seq !== 0 ||
                wmOpt.value.gc_floor_commit_seq !== 0 ||
                wmOpt.value.applied_digest_chain !== null
              ) {
                return false
              }
              const [lRow] = yield* Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                yield* sql`SELECT count(*) AS n FROM gate_commit_ledger`.pipe(Effect.orDie),
              ).pipe(Effect.orDie)
              const [pRow] = yield* Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ n: Schema.Number })))(
                yield* sql`SELECT count(*) AS n FROM pending_commits`.pipe(Effect.orDie),
              ).pipe(Effect.orDie)
              return (lRow?.n ?? 0) === 0 && (pRow?.n ?? 0) === 0
            })

          // Pre-check before contacting Proxy: skip refresh immediately if pending_commits or ledger is non-empty!
          if (!(yield* isLocalBasisCurrentInTx())) {
            return { refreshed: false }
          }

          // Await commit-reconcile strictly OUTSIDE any SQLite write transaction.
          const reconcileRes = yield* Effect.result(
            authority.commitReconcile({
              vault_id: vaultId,
              gate_enforcement_generation: "1",
              contiguous_terminal_seq: "0",
              ledger_digest_at_contiguous: genesisDigest,
              known_entries_above_gc_floor: [],
              last_rev_seq: String(cur.lastRevSeq),
            }),
          )

          const fenceIfBasisStillCurrent = (code: string, message: string) =>
            Effect.gen(function* () {
              const fenced = yield* Effect.gen(function* () {
                if (!(yield* isLocalBasisCurrentInTx())) {
                  return false
                }
                yield* sql`UPDATE gate_meta SET enforcement_mode = 'fenced' WHERE id = 1`.pipe(Effect.orDie)
                bumpDurableAuthorityGen(sql)
                return true
              }).pipe(sql.withTransaction, (tx) => withDurableAuthorityWrite(sql, tx), Effect.catchTag("SqlError", Effect.die))
              if (fenced) {
                syncGateHealth(yield* meta)
                return yield* new FenceError({ status: 503, code, message })
              }
              return { refreshed: false as const }
            })

          if (reconcileRes._tag === "Failure") {
            const err = reconcileRes.failure
            if (err.code === "gate_db_rollback_detected" || err.code === "proxy_rollback_detected") {
              return yield* fenceIfBasisStillCurrent(err.code, err.message)
            }
            // Precedence 2 non-rollback transient error: no-op, retry on next tick.
            return { refreshed: false }
          }

          const ver = verifyZeroAllocationGenesis({
            resp: reconcileRes.success,
            vaultId,
            minFenceSeq: cur.lastFenceSeq,
            minEpoch: Math.max(1, cur.globalSignoutEpoch),
          })
          if (!ver.ok) {
            if (!ver.stickyFence) {
              // Precedence 2 (non-enforced posture or absent fields): no-op, retry next tick.
              return { refreshed: false }
            }
            // A legitimate gen 1 -> 2 reset racing between pollOnce and commitReconcile carries a
            // cryptographically verified Case B seq-1 GenerationBoundary: defer to pollOnce / Case B
            // reconciliation instead of permanently fencing Gate.
            const resp = reconcileRes.success
            const racingGen = isDPlus(resp.enforcement_generation) ? Number(resp.enforcement_generation) : undefined
            const racingFenceSeq = isD0(resp.fence_seq) ? Number(resp.fence_seq) : undefined
            if (
              resp.vault_id === vaultId &&
              resp.enforcement_mode === "enforced" &&
              racingGen !== undefined &&
              Number.isSafeInteger(racingGen) &&
              racingGen >= 2 &&
              racingFenceSeq !== undefined &&
              Number.isSafeInteger(racingFenceSeq) &&
              racingFenceSeq >= cur.lastFenceSeq &&
              isCaseBSeq1BoundaryResponse(resp, genesisDigest)
            ) {
              const seamSecret = yield* requireSeamSecret
              const commitKey = deriveSeamSubkey(seamSecret, seamSubkeyLabels.commitReceipt)
              const boundaryVerified = yield* verifyBoundaryChain({
                commitKey,
                vaultId,
                boundaries: resp.generation_boundaries,
                startGen: 1,
                targetGen: racingGen,
                minSeq: 0,
                minFence: 0,
                maxFence: racingFenceSeq,
              }).pipe(Effect.catchTag("FenceError", () => Effect.succeed(false)))
              if (boundaryVerified) {
                return { refreshed: false }
              }
            }
            return yield* fenceIfBasisStillCurrent(ver.code, ver.message)
          }

          const updated = yield* Effect.gen(function* () {
            if (!(yield* isLocalBasisCurrentInTx())) {
              return false
            }
            const res = yield* sql`
              UPDATE gate_meta
              SET initial_genesis_fence_witness = ${ver.fenceWitnessHash},
                  global_signout_epoch = max(global_signout_epoch, ${ver.proxyEpoch}),
                  last_fence_seq = max(last_fence_seq, ${ver.proxyFenceSeq})
              WHERE id = 1
                AND vault_id = ${vaultId}
                AND enforcement_mode = 'enforced'
                AND enforcement_generation = 1
                AND pending_initial_setup_genesis = 1
                AND initial_genesis_fence_witness = ${capturedWitness}
              RETURNING initial_genesis_fence_witness
            `.pipe(Effect.orDie)
            if (res.length !== 1) return false
            bumpDurableAuthorityGen(sql)
            return true
          }).pipe(sql.withTransaction, (tx) => withDurableAuthorityWrite(sql, tx), Effect.catchTag("SqlError", Effect.die))

          if (updated) {
            syncGateHealth(yield* meta)
          }
          return { refreshed: updated }
        })

      const drainGenesisRefresh = (
        initial: Deferred.Deferred<GenesisRefreshResult, FenceError>,
      ): Effect.Effect<void> =>
        Effect.gen(function* () {
          let active: Deferred.Deferred<GenesisRefreshResult, FenceError> | undefined = initial
          while (active !== undefined) {
            const current = active
            const exit = yield* Effect.exit(runGenesisRefreshOnce())
            Deferred.doneUnsafe(current, exit)
            if (nextGenesisRefresh !== undefined) {
              active = nextGenesisRefresh
              inFlightGenesisRefresh = active
              nextGenesisRefresh = undefined
            } else {
              inFlightGenesisRefresh = undefined
              active = undefined
            }
          }
        }).pipe(
          Effect.onExit((exit) =>
            Effect.sync(() => {
              if (!Exit.isFailure(exit)) return
              const fail = Exit.failCause(exit.cause)
              if (inFlightGenesisRefresh !== undefined) {
                Deferred.doneUnsafe(inFlightGenesisRefresh, fail)
                inFlightGenesisRefresh = undefined
              }
              if (nextGenesisRefresh !== undefined) {
                Deferred.doneUnsafe(nextGenesisRefresh, fail)
                nextGenesisRefresh = undefined
              }
            }),
          ),
        )

      const refreshInitialGenesisWitness = (): Effect.Effect<GenesisRefreshResult, FenceError> =>
        Effect.suspend(() => {
          if (fenceScopeClosed) {
            return Effect.succeed({ refreshed: false })
          }
          if (inFlightGenesisRefresh === undefined) {
            const batch = Deferred.makeUnsafe<GenesisRefreshResult, FenceError>()
            inFlightGenesisRefresh = batch
            return Effect.forkIn(drainGenesisRefresh(batch), fenceScope).pipe(
              Effect.andThen(Deferred.await(batch)),
            )
          }
          if (nextGenesisRefresh === undefined) {
            nextGenesisRefresh = Deferred.makeUnsafe<GenesisRefreshResult, FenceError>()
          }
          return Deferred.await(nextGenesisRefresh)
        })

      return GateFence.of({
        meta,
        replayCache,
        setMeta,
        applyGlobalSignout,
        enterFenced,
        syncHealth,
        publishPauseFloor,
        setVerifiedStagedWitness,
        getVerifiedStagedWitness,
        publishFencedHealth,
        pauseForStartupReconcile,
        isDeviceRevoked,
        recordDeviceRevoked,
        hasActiveReservation,
        findActivePendingByScope: (targetScope) => findActivePendingByScope(targetScope).pipe(Effect.orDie),
        findLatestPublishedByScopeAndDigest: (targetScope, effectDigest) =>
          findLatestPublishedByScopeAndDigest({ targetScope, effectDigest }).pipe(Effect.orDie),
        consumeRelayAuth,
        verifyVaultDecision,
        verifyPublicationAllow,
        verifyClass2PublishAllow,
        executeClass1Commit,
        executeClass2Commit,
        recheckPublishedClass2,
        reconcileBeforeServe,
        refreshInitialGenesisWitness,
        stageAndFinalizePreparedClass2,
        digestAtSeq,
      })
    }),
  )
}

/** Parses a flat `X-Scro-Device-Auth` or `X-Scro-Scoped-Deny-Auth` base64url JSON header (`{ ...fields, mac }`, matching `vault/device-auth.ts`). */
export const parseSignedRelayHeader = (
  headerValue: string,
): { readonly payload: Readonly<Record<string, unknown>>; readonly mac_b32: string } | undefined => {
  const raw = Buffer.from(headerValue, "base64url")
  if (raw.length === 0 || raw.length > 4096 || raw.toString("base64url") !== headerValue) return undefined
  const obj = parseStrictJsonObject(raw.toString("utf8"))
  if (obj === undefined) return undefined
  const mac = isRecordWithString(obj, "mac")
  if (mac === undefined || !isB32(mac)) return undefined
  const record: Record<string, unknown> = {}
  for (const key of Object.keys(obj)) {
    if (key === "mac") continue
    Object.defineProperty(record, key, { value: Reflect.get(obj, key), enumerable: true, configurable: true, writable: true })
  }
  return { payload: record, mac_b32: mac }
}

/**
 * Shared §5.3 Class 1 external-witness linearization guard for privileged relay finishes
 * (`approval.finish`, `approvals.finish`, `policy.finish`, `unfreeze.finish`, `audit_export.finish`,
 * `bundle_template.finish`, `bundle_activate.finish`, `bundle_remove.finish`).
 * In staged mode (`enforcement_generation === 0`) runs `applyEffect` directly.
 */
export const linearizeRelayFinish = <A, E, R>(input: {
  readonly relayName:
    | "approval.finish"
    | "approvals.finish"
    | "policy.finish"
    | "unfreeze.finish"
    | "audit_export.finish"
    | "bundle_template.finish"
    | "bundle_activate.finish"
    | "bundle_remove.finish"
  readonly ceremonyId: string
  readonly targetScope: string
  readonly signerCredentialId: string
  readonly payloadJson: string
  readonly payloadSha256: string
  readonly reservedApprovalIds?: ReadonlyArray<string>
  readonly validatePrepareInTx?: Effect.Effect<void, FenceError, R>
  readonly applyEffect: Effect.Effect<A, E, R>
  readonly serializeResult: (result: A) => string
  readonly deserializeResult: (json: string) => A
  readonly mapFenceError: (error: FenceError) => E
}): Effect.Effect<A, E, R> =>
  Effect.gen(function* () {
    const sqlOpt = yield* Effect.serviceOption(SqlClient.SqlClient)
    const fenceOpt = yield* Effect.serviceOption(GateFence)

    let enforcementMode: string = "staged"
    let enforcementGeneration = 0
    let vaultId: string | null = null
    if (Option.isSome(fenceOpt)) {
      const m = yield* fenceOpt.value.meta
      enforcementMode = m.enforcementMode
      enforcementGeneration = m.enforcementGeneration
      vaultId = m.vaultId
    } else if (Option.isSome(sqlOpt)) {
      const rows = yield* Schema.decodeUnknownEffect(
        Schema.Array(
          Schema.Struct({
            vault_id: Schema.NullOr(Schema.String),
            enforcement_mode: Schema.String,
            enforcement_generation: Schema.Number,
          }),
        ),
      )(
        yield* sqlOpt.value`SELECT vault_id, enforcement_mode, enforcement_generation FROM gate_meta WHERE id = 1`.pipe(
          Effect.orDie,
        ),
      ).pipe(Effect.orDie)
      if (rows[0] !== undefined) {
        vaultId = rows[0].vault_id
        enforcementMode = rows[0].enforcement_mode
        enforcementGeneration = rows[0].enforcement_generation
      }
    }

    if (enforcementMode === "fenced" || enforcementMode === "reset_pending" || enforcementMode === "uninitialized") {
      return yield* Effect.fail(
        input.mapFenceError(
          new FenceError({ status: 503, code: enforcementMode, message: `Gate is in ${enforcementMode} mode.` }),
        ),
      )
    }
    if (enforcementGeneration < 1) {
      return yield* input.applyEffect
    }

    const relayOpt = yield* Effect.serviceOption(RelayAuthContext)
    if (Option.isNone(fenceOpt) || Option.isNone(relayOpt) || relayOpt.value.kind !== "device_auth" || vaultId === null) {
      return yield* Effect.fail(
        input.mapFenceError(
          new FenceError({
            status: 401,
            code: "device_auth_required",
            message: "Device-authenticated relay authorization is required in enforced mode.",
          }),
        ),
      )
    }

    const fence = fenceOpt.value
    const auth = relayOpt.value.payload
    const expectedPurpose = `relay.finish:${input.relayName}`
    if (
      auth.vault_id !== vaultId ||
      auth.body_sha256 !== relayOpt.value.rawBodySha256 ||
      auth.relay_name !== input.relayName ||
      auth.purpose !== expectedPurpose ||
      auth.ceremony_id !== input.ceremonyId ||
      auth.passkey_id !== input.signerCredentialId ||
      auth.enforcement_generation !== String(enforcementGeneration)
    ) {
      const genMismatch = auth.enforcement_generation !== String(enforcementGeneration)
      return yield* Effect.fail(
        input.mapFenceError(
          new FenceError({
            status: genMismatch ? 409 : 403,
            code: genMismatch ? "enforcement_generation_mismatch" : "relay_auth_mismatch",
            message: "Relay device authorization does not match this ceremony.",
          }),
        ),
      )
    }
    if (yield* fence.isDeviceRevoked(auth.device_id)) {
      return yield* Effect.fail(
        input.mapFenceError(
          new FenceError({
            status: 409,
            code: "device_revoked",
            message: "Device was revoked before relay commit.",
          }),
        ),
      )
    }
    const authExpiresAtS = yield* parseExactDPlus(auth.expires_at_s, "auth.expires_at_s").pipe(
      Effect.mapError(input.mapFenceError),
    )

    yield* fence
      .consumeRelayAuth(auth.auth_id, auth.purpose, authExpiresAtS * 1000)
      .pipe(Effect.mapError(input.mapFenceError))

    return yield* fence
      .executeClass1Commit({
        commitId: deterministicB16("scro/v1/class1-commit", input.relayName, input.ceremonyId, input.payloadSha256),
        targetScope: input.targetScope,
        opKind: input.relayName,
        purpose: expectedPurpose,
        relayName: input.relayName,
        authId: auth.auth_id,
        bodySha256: relayOpt.value.rawBodySha256,
        payloadJson: input.payloadJson,
        payloadSha256: input.payloadSha256,
        deviceId: auth.device_id,
        deviceRevocationVersion: auth.device_revocation_version,
        globalSignoutEpoch: auth.global_signout_epoch,
        passkeyId: input.signerCredentialId,
        ceremonyId: input.ceremonyId,
        vaultBindingId: auth.vault_binding_id,
        ...(input.reservedApprovalIds === undefined ? {} : { reservedApprovalIds: input.reservedApprovalIds }),
        ...(input.validatePrepareInTx === undefined ? {} : { validatePrepareInTx: input.validatePrepareInTx }),
        applyEffect: input.applyEffect.pipe(Effect.mapError((error) => ({ _tag: "InnerError" as const, error }))),
        serializeResult: input.serializeResult,
        deserializeResult: input.deserializeResult,
      })
      .pipe(Effect.mapError((err) => (err._tag === "FenceError" ? input.mapFenceError(err) : err.error)))
  })
