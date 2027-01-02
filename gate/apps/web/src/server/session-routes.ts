import {
  type ApprovalStateOf,
  approvalDeadline,
  BundleActivateSignedChange,
  BundleRemoveSignedChange,
  BundleTemplateSignedChange,
  canonicalJson,
  challengeDigest,
  defaultPrincipalId,
  effectivePrincipalId,
  type GateTypes,
  hasAuthority,
  nextVersion,
  parseCanonicalJson,
  PrincipalId,
  PrincipalRole,
} from "@scro/core"
import { Base64Url } from "effect/encoding"
import { Clock, Effect, Option, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { AgentBlocks } from "./approvals/agent-blocks"
import { approveApproval, denyApproval, findApprovalOn, sameRequest } from "./approvals/approvals"
import { ApprovalSignals } from "./approvals/signals"
import {
  adoptAuthorizedStagedStartOverInFence,
  adoptInitialEnforcedSetupInFence,
  bindRetainedStagedVaultInFence,
  reconcileRetainedStagedInFence,
} from "./approvals/start-over"
import type { Signer } from "./assertion"
import { Audit } from "./audit"
import { AuditExportSignedChange } from "@scro/core"
import { AuditExports } from "./audit-exports/store"
import type { ApprovalRecordOf, ServedGate } from "./authorize/served-gate"
import { GrantBundles } from "./bundles/store"
import { applyBundleActivationSideEffects, endorseBundleTemplateMembers } from "./vault/bundles"
import { evaluateReplacesForBundle, withdrawReplacedApprovalsInTx } from "./bundles/replaces"
import { changeChallenge, recordApprovalSignature } from "./vault/verify"
import { WebConfig } from "./config"
import { isDPlus, parseStrictJsonObject, sha256Hex } from "./device-proof"
import {
  type CommitAuthorizeReceiptPayload,
  DeviceAuthority,
  FenceError,
  GateFence,
  type HistoricRedoApplyResult,
  type PendingCommitRecord,
  type ReconcileCallbacks,
  type ReconcileUnackedHistoric,
} from "./fence"
import { Gates, type GateServices, servedGate } from "./gate-registry"
import { FrozenBranches } from "./github/frozen-branches"
import { ApiError, readAtMost, readJson, respond } from "./http"
import { PushSubscriptions } from "./notify/push-subscriptions"
import { DraftProposal, PolicyDrafts } from "./policy/drafts"
import { storePolicyVersion, validatePolicyVersion } from "./policy/sign"
import { ProxyPasskeys } from "./proxy-passkeys"
import { ProxyVaultState } from "./proxy-vault-state"
import {
  authorizeGateRequest,
  clearedSessionCookie,
  cookieSessionHash,
  currentSession,
  protectedRead,
  readLocalMeta,
  type Session,
  sessionBindingOf,
  Sessions,
} from "./sessions"
import { Telemetry } from "./telemetry/service"

const Empty = Schema.Struct({})

/**
 * GET /api/session: whether the proxy process's passkey list holds a passkey
 * yet, whether the gate process could read it, the vault's state, whether
 * this browser is signed in, the non-bearer `sessionBinding` (when enforced),
 * and the vault page every tap hands off to. It needs no session and returns
 * zero protected data (`Cache-Control: no-store`, `Vary: Cookie`).
 */
export const sessionStatus = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const config = yield* WebConfig
      const [list, vault, meta] = yield* Effect.all(
        [Effect.option((yield* ProxyPasskeys).list), Effect.option((yield* ProxyVaultState).read), readLocalMeta],
        { concurrency: 3 },
      )
      const session = yield* currentSession(request)
      const nothingAsked = { wantsPlace: false, question: false }
      // A failed telemetry read asks nothing: it never keeps a person out of the app.
      const telemetry = Option.isSome(session)
        ? yield* (yield* Telemetry).view.pipe(Effect.catchCause((cause) => Effect.as(Effect.logWarning("telemetry state unread", cause), nothingAsked)))
        : nothingAsked
      const proxyBuild = Option.match(vault, { onNone: () => undefined, onSome: (state) => state.build })
      const proxyStartedAt = Option.match(vault, { onNone: () => undefined, onSome: (state) => state.started_at })
      const sessionBinding = Option.match(session, {
        onNone: () => null,
        onSome: (s) => sessionBindingOf(s, meta.vaultId),
      })
      return Response.json(
        {
          setupRequired: Option.isSome(list) && list.value.length === 0,
          passkeysAvailable: Option.isSome(list),
          vault: Option.match(vault, { onNone: () => null, onSome: (state) => state.vault }),
          signedIn: Option.isSome(session),
          vaultUrl: config.vaultUrl ?? null,
          ...(config.cookieFreeSession ? { sessionTransport: "header" as const } : {}),
          ...(meta.enforcementGeneration >= 1 || meta.enforcementMode !== "staged"
            ? {
                vaultId: meta.vaultId,
                enforcementMode: meta.enforcementMode,
                enforcementGeneration: String(meta.enforcementGeneration),
                sessionBinding,
              }
            : {}),
          ...(proxyBuild === undefined ? {} : { proxyBuild }),
          ...(proxyStartedAt === undefined ? {} : { proxyStartedAt }),
          ...(telemetry.wantsPlace || telemetry.question ? { telemetry } : {}),
        },
        {
          headers: {
            "cache-control": "no-store",
            pragma: "no-cache",
            vary: config.cookieFreeSession ? "X-Scro-Session" : "Cookie",
          },
        },
      )
    }),
  )

/** GET /api/passkeys: the proxy process's passkey list (protected read in enforced mode). */
export const listPasskeys = (request: Request) =>
  respond(
    protectedRead(request, (session) =>
      Effect.gen(function* () {
        const list = yield* Effect.option((yield* ProxyPasskeys).list)
        const sessionPrincipal = effectivePrincipalId(session.principalId)
        return Response.json({
          available: Option.isSome(list),
          ...(sessionPrincipal === defaultPrincipalId ? {} : { principalId: sessionPrincipal }),
          passkeys: Option.getOrElse(list, () => []).map((p) => ({
            id: p.credential_id,
            name: p.name,
            kind: p.kind,
            ...(p.backup_eligible === undefined ? {} : { canSync: p.backup_eligible }),
            createdAt: p.created_at,
            current: p.credential_id === session.passkeyId,
            ...(p.principal_id === undefined ? {} : { principalId: p.principal_id }),
            ...(p.roles === undefined ? {} : { roles: p.roles }),
          })),
        })
      }),
    ),
  )

/**
 * POST /api/logout: ends this browser's session and marks its local push
 * subscriptions ended/ineligible in SQLite FIRST, then sends best-effort
 * `POST /v1/devices/session-end` to Proxy (§5.2, §5.4 #6). Defensive action:
 * works with own session cookie alone.
 */
export const logout = (request: Request) =>
  respond(
    Effect.gen(function* () {
      yield* readJson(Empty, request)
      const tokenHash = yield* cookieSessionHash(request)
      const sessionOpt = Option.flatten(yield* Effect.option(currentSession(request)))
      const meta = yield* readLocalMeta
      if (Option.isSome(tokenHash)) {
        yield* (yield* Sessions).end(tokenHash.value)
        const authorityOpt = yield* Effect.serviceOption(DeviceAuthority)
        const deviceId = Option.isSome(sessionOpt) ? (sessionOpt.value.deviceId ?? null) : null
        if (Option.isSome(authorityOpt) && meta.vaultId !== null && deviceId !== null) {
          yield* authorityOpt.value
            .sessionEnd({
              vault_id: meta.vaultId,
              session_hash: tokenHash.value,
              device_id: deviceId,
            })
            .pipe(Effect.ignore)
        }
      }
      const config = yield* WebConfig
      return Response.json(
        { ok: true },
        {
          headers: {
            ...(config.cookieFreeSession ? {} : { "set-cookie": yield* clearedSessionCookie }),
            "cache-control": "no-store",
            pragma: "no-cache",
          },
        },
      )
    }),
  )

/**
 * POST /api/logout-everywhere: ends every session of the calling principal
 * (C272), bumping `principal_signout_epochs` and clearing that principal's
 * pending sign-ins without affecting other principals or calling vault-wide
 * global sign-out.
 */
export const logoutEverywhere = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const config = yield* WebConfig
      if (request.headers.get("origin") !== config.origin) {
        return yield* new ApiError({ status: 403, message: "Cross-origin request refused" })
      }
      if (!request.headers.get("content-type")?.startsWith("application/json")) {
        return yield* new ApiError({ status: 415, message: "Send application/json" })
      }
      const rawBytes = yield* Effect.tryPromise({
        try: () => readAtMost(request.body, 64 * 1024),
        catch: () => new ApiError({ status: 400, message: "Unreadable request body" }),
      })
      if (rawBytes === undefined) return yield* new ApiError({ status: 413, message: "Request body too large" })
      const parsed = yield* Effect.try({
        try: (): unknown => JSON.parse(new TextDecoder().decode(rawBytes)),
        catch: () => new ApiError({ status: 400, message: "Request body is not JSON" }),
      })
      yield* Schema.decodeUnknownEffect(Empty)(parsed).pipe(
        Effect.mapError(() => new ApiError({ status: 400, message: "Invalid request body" })),
      )

      const auth = yield* authorizeGateRequest(request, "gate.session_action", rawBytes)
      const session = auth.session
      const principalId = effectivePrincipalId(session.principalId)

      if (auth.enforced) {
        const fenceOpt = yield* Effect.serviceOption(GateFence)
        const authorityOpt = yield* Effect.serviceOption(DeviceAuthority)
        if (Option.isNone(fenceOpt) || Option.isNone(authorityOpt)) {
          return yield* new ApiError({ status: 503, message: "Device authority fence is unavailable." })
        }
        const fence = fenceOpt.value
        const authority = authorityOpt.value
        const meta = yield* fence.meta
        if (meta.vaultId === null || session.deviceId == null || session.bindingId == null) {
          return yield* new ApiError({ status: 503, message: "Gate fence unavailable." })
        }
        let allowGlobalSignout = false
        if (principalId === defaultPrincipalId) {
          const passkeysOpt = yield* Effect.option((yield* ProxyPasskeys).list)
          if (Option.isNone(passkeysOpt)) {
            return yield* new ApiError({
              status: 503,
              message: "Cannot verify sign-out scope while passkeys are unavailable.",
            })
          }
          const matched = passkeysOpt.value.find((p) => p.credential_id === session.passkeyId)
          const hasVaultAdmin =
            matched !== undefined &&
            hasAuthority(
              {
                principalId: effectivePrincipalId(matched.principal_id),
                kind: matched.kind,
                roles: matched.roles,
              },
              "vault.admin",
            )
          const hasOtherPasskeyPrincipal = passkeysOpt.value.some(
            (p) => effectivePrincipalId(p.principal_id) !== defaultPrincipalId,
          )
          if (hasVaultAdmin && !hasOtherPasskeyPrincipal) {
            const sql = yield* SqlClient.SqlClient
            const now = yield* Clock.currentTimeMillis
            const otherActiveSessions = yield* sql`
              SELECT 1 FROM sessions
              WHERE principal_id != ${defaultPrincipalId} AND expires_at > ${now}
              LIMIT 1
            `.pipe(Effect.orDie)
            allowGlobalSignout = otherActiveSessions.length === 0
          }
        }
        if (allowGlobalSignout) {
          // Single-principal owner with verified live vault.admin authority preserves cross-origin R21 global sign-out revocation on Proxy.
          const res = yield* authority
            .signoutEverywhere({
              vault_id: meta.vaultId,
            })
            .pipe(Effect.mapError((err) => new ApiError({ status: err.status, message: `${err.code}: ${err.message}` })))
          const nextEpoch = isDPlus(res.global_signout_epoch) ? Number(res.global_signout_epoch) : Number.NaN
          if (!Number.isSafeInteger(nextEpoch) || nextEpoch < meta.globalSignoutEpoch) {
            return yield* new ApiError({ status: 503, message: "Invalid global_signout_epoch from device authority." })
          }
          yield* fence.applyGlobalSignout({
            vaultId: meta.vaultId,
            enforcementGeneration: meta.enforcementGeneration,
            globalSignoutEpoch: nextEpoch,
          })
        } else {
          // Non-owner, non-admin owner passkey, or multi-principal vault:
          // revoke only the calling principal's sessions locally and notify Proxy per session.
          const ended = yield* (yield* Sessions).endAll(principalId)
          for (const s of ended) {
            if (s.deviceId !== null) {
              yield* authority
                .sessionEnd({
                  vault_id: meta.vaultId,
                  session_hash: s.tokenHash,
                  device_id: s.deviceId,
                })
                .pipe(Effect.ignore)
            }
          }
        }
      } else {
        yield* (yield* Sessions).endAll(principalId)
      }
      yield* (yield* Audit).record({ kind: "session.end_all", passkeyId: session.passkeyId, data: { principalId } })
      return Response.json(
        { ok: true },
        {
          headers: {
            ...(auth.enforced || config.cookieFreeSession ? {} : { "set-cookie": yield* clearedSessionCookie }),
            "cache-control": "no-store",
            pragma: "no-cache",
          },
        },
      )
    }),
  )

/**
 * Explicit vault-wide admin revocation (R21 `signoutEverywhere` /
 * `applyGlobalSignout` or staged `Sessions.endAllVaultWide`). Requires
 * owner/vault-wide authority; never invoked by a single-principal logout.
 */
export const logoutEverywhereVaultWide = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const config = yield* WebConfig
      if (request.headers.get("origin") !== config.origin) {
        return yield* new ApiError({ status: 403, message: "Cross-origin request refused" })
      }
      if (!request.headers.get("content-type")?.startsWith("application/json")) {
        return yield* new ApiError({ status: 415, message: "Send application/json" })
      }
      const rawBytes = yield* Effect.tryPromise({
        try: () => readAtMost(request.body, 64 * 1024),
        catch: () => new ApiError({ status: 400, message: "Unreadable request body" }),
      })
      if (rawBytes === undefined) return yield* new ApiError({ status: 413, message: "Request body too large" })
      const parsed = yield* Effect.try({
        try: (): unknown => JSON.parse(new TextDecoder().decode(rawBytes)),
        catch: () => new ApiError({ status: 400, message: "Request body is not JSON" }),
      })
      yield* Schema.decodeUnknownEffect(Empty)(parsed).pipe(
        Effect.mapError(() => new ApiError({ status: 400, message: "Invalid request body" })),
      )

      const auth = yield* authorizeGateRequest(request, "gate.session_action", rawBytes)
      const session = auth.session
      const sessionPrincipal = effectivePrincipalId(session.principalId)
      if (sessionPrincipal !== defaultPrincipalId) {
        return yield* new ApiError({ status: 403, message: "Vault-wide sign-out requires owner authority." })
      }
      const passkeysOpt = yield* Effect.option((yield* ProxyPasskeys).list)
      if (Option.isNone(passkeysOpt)) {
        return yield* new ApiError({ status: 503, message: "Cannot verify owner authority while passkeys are unavailable." })
      }
      const matched = passkeysOpt.value.find((p) => p.credential_id === session.passkeyId)
      if (
        matched === undefined ||
        !hasAuthority(
          {
            principalId: effectivePrincipalId(matched.principal_id),
            kind: matched.kind,
            roles: matched.roles,
          },
          "vault.admin",
        )
      ) {
        return yield* new ApiError({ status: 403, message: "Vault-wide sign-out requires owner authority." })
      }

      if (auth.enforced) {
        const fenceOpt = yield* Effect.serviceOption(GateFence)
        const authorityOpt = yield* Effect.serviceOption(DeviceAuthority)
        if (Option.isNone(fenceOpt) || Option.isNone(authorityOpt)) {
          return yield* new ApiError({ status: 503, message: "Device authority fence is unavailable." })
        }
        const fence = fenceOpt.value
        const authority = authorityOpt.value
        const meta = yield* fence.meta
        if (meta.vaultId === null || session.deviceId == null || session.bindingId == null) {
          return yield* new ApiError({ status: 503, message: "Gate fence unavailable." })
        }
        const res = yield* authority
          .signoutEverywhere({
            vault_id: meta.vaultId,
          })
          .pipe(Effect.mapError((err) => new ApiError({ status: err.status, message: `${err.code}: ${err.message}` })))
        const nextEpoch = isDPlus(res.global_signout_epoch) ? Number(res.global_signout_epoch) : Number.NaN
        if (!Number.isSafeInteger(nextEpoch) || nextEpoch < meta.globalSignoutEpoch) {
          return yield* new ApiError({ status: 503, message: "Invalid global_signout_epoch from device authority." })
        }
        // Atomically check exact addressed `(vaultId, enforcementGeneration)`, advance `global_signout_epoch`
        // without touching `enforcement_mode` or `pending_reconcile_*`, AND reclaim ONLY retired-generation /
        // prior-epoch sessions, signins, and ordinary push eligibility (preserving successor generations!).
        yield* fence.applyGlobalSignout({
          vaultId: meta.vaultId,
          enforcementGeneration: meta.enforcementGeneration,
          globalSignoutEpoch: nextEpoch,
        })
      } else {
        yield* (yield* Sessions).endAllVaultWide
      }
      yield* (yield* Audit).record({
        kind: "session.end_all",
        passkeyId: session.passkeyId,
        principalId: sessionPrincipal,
        data: { vaultWide: true },
      })
      return Response.json(
        { ok: true },
        {
          headers: {
            // In enforced mode, omit host-wide cookie deletion so a stale or delayed global
            // sign-out reply cannot erase a replacement cookie installed at the same origin
            // (retired cookies fail server-side authority/epoch checks). Preserve the legacy
            // expiration header in pre-enforcement staged mode.
            ...(auth.enforced || config.cookieFreeSession ? {} : { "set-cookie": yield* clearedSessionCookie }),
            "cache-control": "no-store",
            pragma: "no-cache",
          },
        },
      )
    }),
  )

const redoApplyFailed = (message: string) =>
  new FenceError({
    status: 503,
    code: "redo_apply_failed",
    message,
  })

/**
 * Migration 0043 ended this approval while it was pending. A decision on it that the Proxy committed
 * before the upgrade settles nothing: recovery acknowledges the commit and the approval stays ended.
 */
const endedPendingByUpgrade = <G>(state: ApprovalStateOf<G>): boolean =>
  state._tag === "Expired" && state.approvedAt === undefined && state.reason === "upgrade"

const RedoSignerSchema = Schema.Struct({
  alg: Schema.Literals([-7, -8]),
  credential_id: Schema.String,
  kind: Schema.Literals(["approves only", "unlocks"]),
  principal_id: Schema.optionalKey(PrincipalId),
  public_key: Schema.String,
  roles: Schema.optionalKey(Schema.Array(PrincipalRole)),
})

const RedoNoticeKindSchema = Schema.Literals([
  "approval",
  "key",
  "lock",
  "passkey_offer",
  "proposal",
  "scan",
  "token",
  "unfreeze",
])

const toSigner = (raw: typeof RedoSignerSchema.Type): Signer => ({
  credentialId: raw.credential_id,
  publicKey: raw.public_key,
  alg: raw.alg,
  kind: raw.kind,
  ...(raw.principal_id === undefined ? {} : { principalId: raw.principal_id }),
  ...(raw.roles === undefined ? {} : { roles: raw.roles }),
})

const ApprovalFinishRedoSchema = Schema.Struct({
  approval_id: Schema.String,
  decided_at: Schema.Int,
  decision: Schema.Literal("approve"),
  fingerprint: Schema.String,
  grant: Schema.NullOr(Schema.String),
  grant_scope: Schema.Unknown,
  intent_text: Schema.String,
  nonce: Schema.String,
  policy_version: Schema.NullOr(Schema.Int),
  signature: Schema.String,
  signer: RedoSignerSchema,
})

const ApprovalGroupFinishRedoSchema = Schema.Struct({
  decided_at: Schema.Int,
  decision: Schema.Literals(["approve_group", "approve_batch"]),
  group: Schema.String,
  members: Schema.Array(
    Schema.Struct({
      approval_id: Schema.String,
      fingerprint: Schema.String,
      intent_text: Schema.String,
      nonce: Schema.String,
      policy_version: Schema.optionalKey(Schema.NullOr(Schema.Int)),
    }),
  ),
  signature: Schema.String,
  signer: RedoSignerSchema,
})

const PolicyFinishRedoSchema = Schema.Struct({
  base: Schema.NullOr(Schema.Int),
  change: Schema.String,
  draft_id: Schema.String,
  gate: Schema.String,
  policy: Schema.optionalKey(Schema.String),
  proposal: Schema.NullOr(DraftProposal),
  signature: Schema.String,
  signer: RedoSignerSchema,
})

const UnfreezeFinishRedoSchema = Schema.Struct({
  change: Schema.String,
  frozen_at: Schema.Number,
  pr: Schema.Number,
  pr_repo: Schema.String,
  signature: Schema.String,
  signer: RedoSignerSchema,
})

const AuditExportFinishRedoSchema = Schema.Struct({
  change: Schema.String,
  export_id: Schema.String,
  nonce: Schema.String,
  signature: Schema.String,
  signer: RedoSignerSchema,
  snapshot_at: Schema.Number,
  snapshot_audit_id: Schema.Number,
})

const BundleTemplateFinishRedoSchema = Schema.Struct({
  change: Schema.String,
  decided_at: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
  name: Schema.String,
  nonce: Schema.String,
  proposal_id: Schema.String,
  replaces_approval_ids: Schema.optionalKey(Schema.Array(Schema.String)),
  signature: Schema.String,
  signer: RedoSignerSchema,
  template_digest: Schema.String,
  version: Schema.Int.check(Schema.isGreaterThanOrEqualTo(1)),
})

const BundleActivateFinishRedoSchema = Schema.Struct({
  activation_id: Schema.String,
  change: Schema.String,
  decided_at: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
  nonce: Schema.String,
  policy_snapshots: Schema.Array(
    Schema.Struct({
      gate: Schema.String,
      version: Schema.NullOr(Schema.Int),
      policySha256: Schema.String,
    }),
  ),
  replaces_approval_ids: Schema.optionalKey(Schema.Array(Schema.String)),
  signature: Schema.String,
  signer: RedoSignerSchema,
  template_digest: Schema.String,
  template_name: Schema.String,
  template_version: Schema.Int.check(Schema.isGreaterThanOrEqualTo(1)),
})

const BundleRemoveFinishRedoSchema = Schema.Struct({
  change: Schema.String,
  nonce: Schema.String,
  removal_id: Schema.String,
  signature: Schema.String,
  signer: RedoSignerSchema,
})

const SignedApprovalRowSchema = Schema.Struct({
  signed_by: Schema.NullOr(Schema.String),
  nonce: Schema.NullOr(Schema.String),
  grant_scope: Schema.NullOr(Schema.String),
  signature: Schema.NullOr(Schema.String),
  intent: Schema.String,
})

const verifyDurableApprovedParity = (
  approvalId: string,
  expected: {
    readonly signedBy: string
    readonly nonce: string
    readonly grantScopeText: string
    readonly signature: string
    readonly intentText: string
  },
) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const rows = yield* Schema.decodeUnknownEffect(Schema.Array(SignedApprovalRowSchema))(
      yield* sql`
        SELECT signed_by, nonce, grant_scope, signature, intent
        FROM approvals WHERE id = ${approvalId}
      `.pipe(Effect.orDie),
    ).pipe(Effect.orDie)
    const row = rows[0]
    if (row === undefined) return false
    return (
      row.signed_by === expected.signedBy &&
      row.nonce === expected.nonce &&
      row.grant_scope === expected.grantScopeText &&
      row.signature === expected.signature &&
      row.intent === expected.intentText
    )
  })

const applyRecoveredScopedDeny = <T extends GateTypes>(
  gate: ServedGate<T, GateServices>,
  record: ApprovalRecordOf<T["intent"], T["grantScope"]>,
  input: {
    readonly commitId: string
    readonly passkeyId: string
    readonly decidedAt: number
    readonly deferWakes?: Set<string>
    readonly change?: string | undefined
    readonly signature?: string | undefined
    readonly signer?: Signer | undefined
  },
  mode: "apply" | "validate_after_start_over" = "apply",
) =>
  Effect.gen(function* () {
    const wallNow = yield* Clock.currentTimeMillis
    if (record.state._tag === "Denied") {
      // Exact durable parity required before shortcutting an already-denied row: must be
      // person-denied at the authenticated timestamp with a recorded `approval.deny` audit entry by the exact passkey!
      const sql = yield* SqlClient.SqlClient
      const matchingAudit = yield* sql`
        SELECT id FROM audit
        WHERE kind = 'approval.deny' AND approval_id = ${record.id} AND passkey_id = ${input.passkeyId}
        LIMIT 1
      `.pipe(Effect.orDie)
      if (!record.deniedByPerson || record.state.deniedAt !== input.decidedAt || matchingAudit.length === 0) {
        return yield* redoApplyFailed(
          `Conflicting existing Denied approval ${record.id} lacks durable parity for redo ${input.commitId}.`,
        )
      }
      return
    }
    if (endedPendingByUpgrade(record.state)) return
    if (record.state._tag !== "Pending") {
      return yield* redoApplyFailed(
        `Cannot apply historic deny redo ${input.commitId}: approval ${record.id} is ${record.state._tag}.`,
      )
    }
    if (mode === "validate_after_start_over") {
      // Staged start-over adoption (`endForStartOverInTx`) unconditionally expires every Pending
      // approval from Vault A before Step 2 replay runs, so a redo targeting a Pending row would
      // fail after `(A -> B)` consumption; refuse it before any irreversible adoption work.
      return yield* redoApplyFailed(
        `Cannot adopt successor with historic deny redo ${input.commitId}: start-over cleanup will expire pending approval ${record.id}.`,
      )
    }
    const pendingDeadline = approvalDeadline(record.state)
    if (
      !Number.isSafeInteger(input.decidedAt) ||
      input.decidedAt < record.state.createdAt ||
      (pendingDeadline !== undefined && input.decidedAt >= pendingDeadline) ||
      input.decidedAt > wallNow + 5_000
    ) {
      return yield* redoApplyFailed(
        `Historic deny redo ${input.commitId} carries invalid or post-deadline decided_at (${input.decidedAt}).`,
      )
    }
    yield* denyApproval(gate, record.id, input.passkeyId, {
      standing: false,
      decidedAt: input.decidedAt,
      ...(input.deferWakes === undefined ? {} : { deferWakes: input.deferWakes }),
      ...(input.signer !== undefined && input.change !== undefined && input.signature !== undefined
        ? {
            afterDenyInTx: recordApprovalSignature({
              targetKind: "approval",
              targetId: record.id,
              signer: input.signer,
              challenge: changeChallenge(input.change),
              signatureJson: input.signature,
              signedAt: input.decidedAt,
            }).pipe(Effect.orDie),
          }
        : {}),
    }).pipe(
      Effect.catchTags({
        ApprovalNotFound: () => Effect.fail(redoApplyFailed(`Approval ${record.id} not found for redo ${input.commitId}.`)),
        ApprovalConflict: () => Effect.fail(redoApplyFailed(`Approval ${record.id} conflict during redo ${input.commitId}.`)),
        IllegalTransition: () => Effect.fail(redoApplyFailed(`Approval ${record.id} illegal transition during redo ${input.commitId}.`)),
        DeadlinePassed: () => Effect.fail(redoApplyFailed(`Approval ${record.id} deadline passed during redo ${input.commitId}.`)),
      }),
    )
  })

const applyRecoveredOrdinaryApproval = <T extends GateTypes>(
  gate: ServedGate<T, GateServices>,
  record: ApprovalRecordOf<T["intent"], T["grantScope"]>,
  input: {
    readonly commitId: string
    readonly intentText: string
    readonly fingerprint: string
    readonly grant: string | null
    readonly expectedGrantScopeText: string
    readonly signer: Signer
    readonly nonce: string
    readonly signature: string
    readonly decidedAt: number
    readonly policyVersion?: number | null | undefined
    readonly group?: string | undefined
    readonly deferWakes?: Set<string> | undefined
  },
  mode: "apply" | "validate_after_start_over" = "apply",
) =>
  Effect.gen(function* () {
    const wallNow = yield* Clock.currentTimeMillis
    if (
      record.state._tag === "Approved" ||
      record.state._tag === "Consumed" ||
      (record.state._tag === "Expired" && record.state.approvedAt !== undefined)
    ) {
      const exactMatch = yield* verifyDurableApprovedParity(record.id, {
        signedBy: input.signer.credentialId,
        nonce: input.nonce,
        grantScopeText: input.expectedGrantScopeText,
        signature: input.signature,
        intentText: input.intentText,
      })
      if (!exactMatch || record.state.approvedAt !== input.decidedAt) {
        return yield* redoApplyFailed(
          `Conflicting ${record.state._tag} approval ${record.id} does not match committed redo ${input.commitId}.`,
        )
      }
      return
    }
    if (endedPendingByUpgrade(record.state)) return
    if (record.state._tag !== "Pending") {
      return yield* redoApplyFailed(
        `Cannot apply historic approve redo ${input.commitId}: approval ${record.id} is ${record.state._tag}.`,
      )
    }
    if (mode === "validate_after_start_over") {
      // Staged start-over adoption (`endForStartOverInTx`) unconditionally expires every Pending
      // approval from Vault A (leaving `Expired` with `approvedAt = undefined`) before Step 2
      // replay runs, so a redo targeting Vault A's Pending approval cannot materialize after cleanup.
      return yield* redoApplyFailed(
        `Cannot adopt successor with historic approve redo ${input.commitId}: start-over cleanup will expire pending approval ${record.id}.`,
      )
    }
    const pendingDeadline = approvalDeadline(record.state)
    if (
      !Number.isSafeInteger(input.decidedAt) ||
      input.decidedAt < record.state.createdAt ||
      (pendingDeadline !== undefined && input.decidedAt >= pendingDeadline) ||
      input.decidedAt > wallNow + 5_000
    ) {
      return yield* redoApplyFailed(
        `Historic approve redo ${input.commitId} carries invalid or post-deadline decided_at (${input.decidedAt}).`,
      )
    }
    if (!sameRequest({ intentText: input.intentText, fingerprint: input.fingerprint }, record)) {
      return yield* redoApplyFailed(`Approval ${record.id} intent moved before redo ${input.commitId}.`)
    }
    // Validate the signed grant against the exact authenticated policy version in force when
    // the decision was authorized (failing closed on tampered/invalid grants), then let
    // `approveApproval` apply intervening policy & credential-move narrowing atomically in SQLite
    // without stranding the committed decision or its Proxy acknowledgment.
    const policyVersion = input.policyVersion
    const originalPolicy =
      policyVersion === undefined
        ? yield* gate.policy
        : yield* Effect.gen(function* () {
            const policies = yield* gate.policies
            if (policyVersion === null && (yield* policies.current).version === null) {
              return yield* gate.policy
            }
            const opt = yield* policies.atVersion(policyVersion)
            if (Option.isSome(opt)) return opt.value
            return yield* redoApplyFailed(
              `Historic redo ${input.commitId} references unknown policy version ${String(policyVersion)}.`,
            )
          })
    const checked = input.grant === null ? Result.succeed(null) : gate.pages.checkedGrant(originalPolicy, record.intent, input.grant, "committed")
    if (Result.isFailure(checked)) {
      return yield* redoApplyFailed(`Historic redo ${input.commitId} grant rejected: ${checked.failure}`)
    }
    const checkedGrantScopeText = yield* Effect.orDie(Effect.fromResult(canonicalJson(checked.success)))
    if (checkedGrantScopeText !== input.expectedGrantScopeText) {
      return yield* redoApplyFailed(
        `Historic redo ${input.commitId} grant scope does not match authenticated redo payload.`,
      )
    }
    // Reuse the exact live domain path (`approveApproval`) with the authenticated original `decidedAt`:
    // enforces `sameRequest`, stores signed evidence, creates grant anchored to `decidedAt`, preserves
    // effective expiry semantics, settles waiting requests only if still live, and wakes held authorize calls.
    yield* approveApproval(gate, {
      id: record.id,
      intentText: input.intentText,
      fingerprint: input.fingerprint,
      grantScope: checked.success,
      signer: input.signer,
      nonce: input.nonce,
      signature: input.signature,
      decidedAt: input.decidedAt,
      ...(input.policyVersion === undefined ? {} : { policyVersion: input.policyVersion }),
      ...(input.group === undefined ? {} : { group: input.group }),
      ...(input.deferWakes === undefined ? {} : { deferWakes: input.deferWakes }),
      beforeCommitInTx: Effect.gen(function* () {
        const digestBytes =
          input.group !== undefined
            ? changeChallenge(input.group)
            : yield* Effect.gen(function* () {
                const intentObj = yield* Effect.orDie(Effect.fromResult(parseCanonicalJson(input.intentText)))
                const nonceBytes = Result.getOrThrow(Base64Url.decode(input.nonce))
                return yield* challengeDigest({
                  intent: intentObj,
                  grantScope: checked.success,
                  nonce: nonceBytes,
                }).pipe(
                  Effect.orElseSucceed(() => changeChallenge(`${input.intentText}\0${checkedGrantScopeText}\0${input.nonce}`)),
                )
              })
        yield* recordApprovalSignature({
          targetKind: "approval",
          targetId: record.id,
          signer: input.signer,
          challenge: digestBytes,
          signatureJson: input.signature,
          signedAt: input.decidedAt,
        }).pipe(Effect.orDie)
      }),
    }).pipe(
      Effect.catchTags({
        IntentMoved: () => Effect.fail(redoApplyFailed(`Approval ${record.id} intent moved before redo ${input.commitId}.`)),
        ApprovalNotFound: () => Effect.fail(redoApplyFailed(`Approval ${record.id} not found for redo ${input.commitId}.`)),
        ApprovalConflict: () => Effect.fail(redoApplyFailed(`Approval ${record.id} conflict during redo ${input.commitId}.`)),
        IllegalTransition: () => Effect.fail(redoApplyFailed(`Approval ${record.id} illegal transition during redo ${input.commitId}.`)),
        DeadlinePassed: () => Effect.fail(redoApplyFailed(`Approval ${record.id} deadline passed during redo ${input.commitId}.`)),
      }),
    )
  })

const parseSafePositiveInt = (raw: unknown): number | undefined => {
  const n = typeof raw === "string" || typeof raw === "number" ? Number(raw) : Number.NaN
  return Number.isSafeInteger(n) && n >= 1 ? n : undefined
}

/**
 * Connected startup & online recovery callbacks for `GateFence.reconcileBeforeServe` (`§5.3.6`):
 * - Materializes ALL Class 1 historic decisions (`approval.deny_scoped`, `approval.finish`,
 *   `approvals.finish`, `policy.finish`, `unfreeze.finish`) durably into SQLite inside the recovery
 *   transaction BEFORE Proxy acknowledgement, enforcing exact signed request/policy/parity checks.
 * - Wires Phase 4 Class 2 recovery for BOTH `staged_unpublished` rows AND current-generation
 *   authorized `prepared` rows (`signin.finish`, `push.subscribe`, `push.apns`).
 * - Fails closed on any unknown operation or conflicting/missing local state (never acknowledging
 *   an unapplied redo).
 */
export const createGateStartupCallbacks = (options?: {
  readonly applyHistoricRedo?: NonNullable<ReconcileCallbacks["applyHistoricRedo"]>
  readonly beforeApplyHistoricRedo?: (entry: ReconcileUnackedHistoric) => Effect.Effect<void, FenceError>
}) =>
  Effect.gen(function* () {
    const sessions = yield* Sessions
    const subscriptions = yield* PushSubscriptions
    const fenceOpt = yield* Effect.serviceOption(GateFence)
    const vaultStateOpt = yield* Effect.serviceOption(ProxyVaultState)
    const agentBlocksOpt = yield* Effect.serviceOption(AgentBlocks)
    const redoServices = yield* Effect.context<
      Gates | SqlClient.SqlClient | Audit | ApprovalSignals | PolicyDrafts | FrozenBranches | AuditExports | GrantBundles | GateServices
    >()

    const runHistoricRedo = (
      entry: ReconcileUnackedHistoric,
      mode: "apply" | "validate_after_start_over",
    ): Effect.Effect<HistoricRedoApplyResult, FenceError> =>
      Effect.gen(function* () {
        const deferredWakes = new Set<string>()
        if (mode === "apply" && options?.beforeApplyHistoricRedo !== undefined) {
          yield* options.beforeApplyHistoricRedo(entry)
        }
        if (entry.redo_payload_json === null) {
          return yield* redoApplyFailed(`Historic redo ${entry.commit_id} (${entry.op_kind}) lacks redo_payload_json.`)
        }
        if (entry.payload_sha256 !== null && sha256Hex(entry.redo_payload_json) !== entry.payload_sha256) {
          return yield* new FenceError({
            status: 503,
            code: "fence_mismatch",
            message: `Historic redo ${entry.commit_id} payload digest mismatch.`,
          })
        }
        const parsed = parseStrictJsonObject(entry.redo_payload_json)
        if (parsed === undefined) {
          return yield* redoApplyFailed(`Historic redo ${entry.commit_id} payload is not a JSON object.`)
        }

        if (entry.op_kind === "approval.deny_scoped") {
          const approvalId = typeof parsed.approval_id === "string" ? parsed.approval_id : undefined
          const decidedAt = parseSafePositiveInt(parsed.decided_at)
          if (
            approvalId === undefined ||
            approvalId.length === 0 ||
            decidedAt === undefined ||
            parsed.decision !== "deny" ||
            (typeof parsed.passkey_id === "string" && parsed.passkey_id !== entry.passkey_id)
          ) {
            return yield* redoApplyFailed(`Malformed scoped-deny redo payload for ${entry.commit_id}.`)
          }
          const decodedSigner =
            parsed.signer !== undefined ? Schema.decodeUnknownOption(RedoSignerSchema)(parsed.signer) : Option.none()
          const denySigner = Option.isSome(decodedSigner) ? toSigner(decodedSigner.value) : undefined
          if (denySigner !== undefined && denySigner.credentialId !== entry.passkey_id) {
            return yield* redoApplyFailed(`Redo signer credential_id mismatch for ${entry.commit_id}.`)
          }
          const denyChange = typeof parsed.change === "string" ? parsed.change : undefined
          const denySignature = typeof parsed.signature === "string" ? parsed.signature : undefined
          const found = yield* findApprovalOn(approvalId, (gate, record) =>
            applyRecoveredScopedDeny(
              gate,
              record,
              {
                commitId: entry.commit_id,
                passkeyId: entry.passkey_id,
                decidedAt,
                ...(mode === "apply" ? { deferWakes: deferredWakes } : {}),
                ...(denyChange === undefined ? {} : { change: denyChange }),
                ...(denySignature === undefined ? {} : { signature: denySignature }),
                ...(denySigner === undefined ? {} : { signer: denySigner }),
              },
              mode,
            ),
          ).pipe(Effect.provide(redoServices))
          if (Option.isNone(found)) {
            return yield* redoApplyFailed(`Approval ${approvalId} not found while applying redo ${entry.commit_id}.`)
          }
          return { resultJson: JSON.stringify({ ok: true }), wakeApprovalIds: [...deferredWakes] }
        }

        if (entry.op_kind === "approval.finish") {
          const decoded = Schema.decodeUnknownOption(ApprovalFinishRedoSchema)(parsed)
          if (Option.isNone(decoded)) {
            return yield* redoApplyFailed(`Malformed approval.finish redo payload for ${entry.commit_id}.`)
          }
          const data = decoded.value
          if (data.signer.credential_id !== entry.passkey_id) {
            return yield* redoApplyFailed(`Redo signer credential_id mismatch for ${entry.commit_id}.`)
          }
          const expectedGrantScopeRes = canonicalJson(data.grant_scope)
          if (Result.isFailure(expectedGrantScopeRes)) {
            return yield* redoApplyFailed(`Invalid grant_scope in approval.finish redo ${entry.commit_id}.`)
          }
          const found = yield* findApprovalOn(data.approval_id, (gate, record) =>
            applyRecoveredOrdinaryApproval(
              gate,
              record,
              {
                commitId: entry.commit_id,
                intentText: data.intent_text,
                fingerprint: data.fingerprint,
                grant: data.grant,
                expectedGrantScopeText: expectedGrantScopeRes.success,
                signer: toSigner(data.signer),
                nonce: data.nonce,
                signature: data.signature,
                decidedAt: data.decided_at,
                policyVersion: data.policy_version,
                ...(mode === "apply" ? { deferWakes: deferredWakes } : {}),
              },
              mode,
            ),
          ).pipe(Effect.provide(redoServices))
          if (Option.isNone(found)) {
            return yield* redoApplyFailed(`Approval ${data.approval_id} not found while applying redo ${entry.commit_id}.`)
          }
          return { resultJson: JSON.stringify({ ok: true }), wakeApprovalIds: [...deferredWakes] }
        }

        if (entry.op_kind === "approvals.finish") {
          const decoded = Schema.decodeUnknownOption(ApprovalGroupFinishRedoSchema)(parsed)
          if (Option.isNone(decoded) || decoded.value.members.length === 0) {
            return yield* redoApplyFailed(`Malformed approvals.finish redo payload for ${entry.commit_id}.`)
          }
          const data = decoded.value
          if (data.signer.credential_id !== entry.passkey_id) {
            return yield* redoApplyFailed(`Redo signer credential_id mismatch for ${entry.commit_id}.`)
          }
          const signer = toSigner(data.signer)
          const applyAllMembers = Effect.gen(function* () {
            for (const member of data.members) {
              const found = yield* findApprovalOn(member.approval_id, (gate, record) =>
                applyRecoveredOrdinaryApproval(
                  gate,
                  record,
                  {
                    commitId: entry.commit_id,
                    intentText: member.intent_text,
                    fingerprint: member.fingerprint,
                    grant: null,
                    expectedGrantScopeText: "null",
                    signer,
                    nonce: member.nonce,
                    signature: data.signature,
                    decidedAt: data.decided_at,
                    ...(member.policy_version === undefined ? {} : { policyVersion: member.policy_version }),
                    group: data.group,
                    ...(mode === "apply" ? { deferWakes: deferredWakes } : {}),
                  },
                  mode,
                ),
              )
              if (Option.isNone(found)) {
                return yield* redoApplyFailed(
                  `Group approval ${member.approval_id} not found while applying redo ${entry.commit_id}.`,
                )
              }
            }
          })
          yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            return yield* (data.decision === "approve_batch"
              ? applyAllMembers.pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
              : applyAllMembers)
          }).pipe(Effect.provide(redoServices))
          return { resultJson: JSON.stringify({ ok: true }), wakeApprovalIds: [...deferredWakes] }
        }

        if (entry.op_kind === "policy.finish") {
          const decoded = Schema.decodeUnknownOption(PolicyFinishRedoSchema)(parsed)
          if (Option.isNone(decoded)) {
            return yield* redoApplyFailed(`Malformed policy.finish redo payload for ${entry.commit_id}.`)
          }
          const data = decoded.value
          if (data.signer.credential_id !== entry.passkey_id) {
            return yield* redoApplyFailed(`Redo signer credential_id mismatch for ${entry.commit_id}.`)
          }
          const signer = toSigner(data.signer)
          const targetVersion = nextVersion(data.base)
          yield* Effect.gen(function* () {
            const gateOpt = yield* servedGate(data.gate)
            if (Option.isNone(gateOpt)) {
              return yield* redoApplyFailed(`Served gate ${data.gate} not found for policy redo ${entry.commit_id}.`)
            }
            yield* gateOpt.value.use((g) =>
              Effect.gen(function* () {
                const parsedChange = parseStrictJsonObject(data.change)
                const canonicalSignedPolicy =
                  parsedChange !== undefined && Object.hasOwn(parsedChange, "policy")
                    ? canonicalJson(parsedChange.policy)
                    : undefined
                if (canonicalSignedPolicy === undefined || Result.isFailure(canonicalSignedPolicy)) {
                  return yield* redoApplyFailed(`Policy change JSON lacks canonical policy in redo ${entry.commit_id}.`)
                }
                if (data.policy !== undefined && data.policy !== canonicalSignedPolicy.success) {
                  return yield* redoApplyFailed(`Policy redo payload policy disagrees with signed change in ${entry.commit_id}.`)
                }
                const decodedPolicy = yield* Schema.decodeEffect(g.policyPages.policyJson)(canonicalSignedPolicy.success).pipe(
                  Effect.mapError(() => redoApplyFailed(`Invalid policy JSON in redo ${entry.commit_id}.`)),
                )
                const inForce = yield* (yield* g.policies).current
                if (
                  inForce.version === targetVersion &&
                  inForce.change === data.change &&
                  inForce.signature === data.signature
                ) {
                  if (mode === "apply") {
                    yield* (yield* PolicyDrafts).signed(data.draft_id)
                  }
                  return
                }
                if (mode === "validate_after_start_over") {
                  yield* validatePolicyVersion(g, {
                    base: data.base,
                    policy: decodedPolicy,
                    proposal: data.proposal,
                  }).pipe(
                    Effect.mapError((err) =>
                      redoApplyFailed(`Failed to validate policy redo ${entry.commit_id}: ${err.message}`),
                    ),
                  )
                  return
                }
                yield* storePolicyVersion(g, {
                  change: data.change,
                  base: data.base,
                  policy: decodedPolicy,
                  proposal: data.proposal,
                  signer,
                  signature: data.signature,
                  deferWakes: deferredWakes,
                  beforeCommitInTx: (storedVersion, signedAt) =>
                    recordApprovalSignature({
                      targetKind: "policy_version",
                      targetId: `${data.gate}:v${storedVersion}`,
                      signer,
                      challenge: changeChallenge(data.change),
                      signatureJson: data.signature,
                      signedAt,
                    }).pipe(Effect.orDie),
                }).pipe(
                  Effect.mapError((err) =>
                    redoApplyFailed(`Failed to apply policy redo ${entry.commit_id}: ${err.message}`),
                  ),
                )
                yield* (yield* PolicyDrafts).signed(data.draft_id)
              }),
            )
          }).pipe(Effect.provide(redoServices))
          return { resultJson: JSON.stringify({ ok: true, version: targetVersion }), wakeApprovalIds: [...deferredWakes] }
        }

        if (entry.op_kind === "unfreeze.finish") {
          const decoded = Schema.decodeUnknownOption(UnfreezeFinishRedoSchema)(parsed)
          if (Option.isNone(decoded)) {
            return yield* redoApplyFailed(`Malformed unfreeze.finish redo payload for ${entry.commit_id}.`)
          }
          const data = decoded.value
          if (data.signer.credential_id !== entry.passkey_id) {
            return yield* redoApplyFailed(`Redo signer credential_id mismatch for ${entry.commit_id}.`)
          }
          const signer = toSigner(data.signer)
          yield* Effect.gen(function* () {
            if (mode === "validate_after_start_over") {
              const sql = yield* SqlClient.SqlClient
              const activeFreeze = yield* sql`
                SELECT 1 FROM frozen_branches
                WHERE pr_repo = ${data.pr_repo} AND pr = ${data.pr} AND frozen_at = ${data.frozen_at}
                LIMIT 1
              `.pipe(Effect.orDie)
              if (activeFreeze.length > 0) return
            } else {
              const ended = yield* (yield* FrozenBranches).lift(data.pr_repo, data.pr, data.frozen_at)
              if (Option.isSome(ended)) {
                const f = ended.value
                yield* (yield* Audit).record({
                  kind: "branch.unfreeze",
                  agentId: f.agentId,
                  signer,
                  data: {
                    repo: f.repo,
                    branch: f.branch,
                    prRepo: data.pr_repo,
                    pr: data.pr,
                    reason: "lifted",
                    change: data.change,
                  },
                  signature: data.signature,
                })
                yield* recordApprovalSignature({
                  targetKind: "branch_unfreeze",
                  targetId: `${data.pr_repo}#${data.pr}:${data.frozen_at}`,
                  signer,
                  challenge: changeChallenge(data.change),
                  signatureJson: data.signature,
                  signedAt: yield* Clock.currentTimeMillis,
                }).pipe(Effect.orDie)
                return
              }
            }
            // Exact durable parity check if already lifted before crash/retry!
            const sql = yield* SqlClient.SqlClient
            const matchingAudit = yield* sql`
              SELECT id FROM audit
              WHERE kind = 'branch.unfreeze'
                AND signature = ${data.signature}
                AND json_extract(data, '$.change') = ${data.change}
              LIMIT 1
            `.pipe(Effect.orDie)
            if (matchingAudit.length === 0) {
              return yield* redoApplyFailed(
                `Freeze ${data.pr_repo}#${data.pr}@${data.frozen_at} is absent and lacks matching audit parity for redo ${entry.commit_id}.`,
              )
            }
          }).pipe(Effect.provide(redoServices))
          return { resultJson: JSON.stringify({ ok: true }), wakeApprovalIds: [...deferredWakes] }
        }

        if (entry.op_kind === "audit_export.finish") {
          const decoded = Schema.decodeUnknownOption(AuditExportFinishRedoSchema)(parsed)
          if (Option.isNone(decoded)) {
            return yield* redoApplyFailed(`Malformed audit_export.finish redo payload for ${entry.commit_id}.`)
          }
          const data = decoded.value
          if (data.signer.credential_id !== entry.passkey_id) {
            return yield* redoApplyFailed(`Redo signer credential_id mismatch for ${entry.commit_id}.`)
          }
          const signedChange = Schema.decodeUnknownOption(Schema.fromJsonString(AuditExportSignedChange))(data.change)
          if (Option.isNone(signedChange) || signedChange.value.exportId !== data.export_id) {
            return yield* redoApplyFailed(`Invalid audit export signed change in redo ${entry.commit_id}.`)
          }
          const signer = toSigner(data.signer)
          yield* Effect.gen(function* () {
            const store = yield* AuditExports
            if (mode === "validate_after_start_over") {
              const found = yield* store.find(data.export_id)
              if (Option.isNone(found)) {
                return yield* redoApplyFailed(`Audit export ${data.export_id} is absent for redo ${entry.commit_id}.`)
              }
              return
            }
            yield* store
              .approve({
                id: data.export_id,
                change: signedChange.value,
                changeJson: data.change,
                snapshotAt: data.snapshot_at,
                signer,
                signature: data.signature,
                nonce: data.nonce,
                beforeCommitInTx: recordApprovalSignature({
                  targetKind: "audit_export",
                  targetId: data.export_id,
                  signer,
                  challenge: changeChallenge(data.change),
                  signatureJson: data.signature,
                  signedAt: data.snapshot_at,
                }).pipe(Effect.orDie),
              })
              .pipe(
                Effect.catchTags({
                  AuditExportNotFoundError: () =>
                    Effect.fail(redoApplyFailed(`Audit export ${data.export_id} missing for redo ${entry.commit_id}.`)),
                  AuditExportConflictError: (err) =>
                    Effect.fail(redoApplyFailed(`Audit export ${data.export_id} conflict for redo ${entry.commit_id}: ${err.message}`)),
                }),
              )
          }).pipe(Effect.provide(redoServices))
          return { resultJson: JSON.stringify({ ok: true, export_id: data.export_id }), wakeApprovalIds: [...deferredWakes] }
        }

        if (entry.op_kind === "bundle_template.finish") {
          const decoded = Schema.decodeUnknownOption(BundleTemplateFinishRedoSchema)(parsed)
          if (Option.isNone(decoded)) {
            return yield* redoApplyFailed(`Malformed bundle_template.finish redo payload for ${entry.commit_id}.`)
          }
          const data = decoded.value
          if (data.signer.credential_id !== entry.passkey_id) {
            return yield* redoApplyFailed(`Redo signer credential_id mismatch for ${entry.commit_id}.`)
          }
          if (!hasAuthority(data.signer, "bundle.template")) {
            return yield* redoApplyFailed(`Bundle template redo ${entry.commit_id} lacks bundle.template authority.`)
          }
          if (sha256Hex(data.change) !== data.template_digest) {
            return yield* redoApplyFailed(`Bundle template digest mismatch for redo ${entry.commit_id}.`)
          }
          const signedChange = Schema.decodeUnknownOption(Schema.fromJsonString(BundleTemplateSignedChange))(data.change)
          if (
            Option.isNone(signedChange) ||
            signedChange.value.proposalId !== data.proposal_id ||
            signedChange.value.name !== data.name ||
            signedChange.value.version !== data.version ||
            signedChange.value.nonce !== data.nonce
          ) {
            return yield* redoApplyFailed(`Invalid bundle template signed change in redo ${entry.commit_id}.`)
          }
          const sc = signedChange.value
          const resultJson = yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            const bundles = yield* GrantBundles
            const gates = yield* Gates
            return yield* Effect.gen(function* () {
              const existing = yield* bundles.findTemplateVersion(sc.name, sc.version)
              if (Option.isSome(existing)) {
                if (existing.value.templateDigest === data.template_digest) {
                  return JSON.stringify({
                    ok: true,
                    name: sc.name,
                    version: sc.version,
                    template_digest: data.template_digest,
                  })
                }
                return yield* redoApplyFailed(
                  `Bundle template ${sc.name} v${sc.version} digest mismatch for redo ${entry.commit_id}.`,
                )
              }
              if (mode === "validate_after_start_over") {
                return yield* redoApplyFailed(
                  `Bundle template ${sc.name} v${sc.version} is absent for redo ${entry.commit_id}.`,
                )
              }
              yield* bundles
                .commitSignedTemplate({
                  proposalId: sc.proposalId,
                  name: sc.name,
                  version: sc.version,
                  baseVersion: sc.baseVersion,
                  templateDigest: data.template_digest,
                  description: sc.description,
                  allowedAgents: sc.allowedAgents,
                  members: sc.members,
                  highImpact: sc.highImpact,
                  changeJson: data.change,
                  signer: toSigner(data.signer),
                  nonce: data.nonce,
                  signature: data.signature,
                  now: data.decided_at,
                })
                .pipe(
                  Effect.mapError((err) =>
                    redoApplyFailed(`Bundle template ${sc.name} v${sc.version} for redo ${entry.commit_id}: ${err.message}`),
                  ),
                )
              yield* endorseBundleTemplateMembers({
                gates,
                members: sc.members,
                allowedAgents: sc.allowedAgents,
                at: data.decided_at,
              })
              const replacesIds = data.replaces_approval_ids ?? sc.replacesApprovalIds ?? []
              if (replacesIds.length > 0) {
                const evaluatedReplaces = yield* evaluateReplacesForBundle({
                  replacesApprovalIds: replacesIds,
                  bundleMembers: sc.members.map((m) => ({
                    memberKey: m.memberKey,
                    gate: m.gate,
                    action: m.action,
                    scope: m.scope,
                    defaultLimit: m.defaultLimit,
                    maxLimit: m.maxLimit,
                    allowedAgents: sc.allowedAgents,
                  })),
                  now: data.decided_at,
                  redo: true,
                }).pipe(
                  Effect.mapError((err) =>
                    redoApplyFailed(`Bundle template replaces evaluation for redo ${entry.commit_id}: ${err.message}`),
                  ),
                )
                yield* withdrawReplacedApprovalsInTx({
                  replacesApprovalIds: replacesIds,
                  scopeDelta: evaluatedReplaces.scopeDelta,
                  replacedBy: sc.proposalId,
                  now: data.decided_at,
                  deferWakes: deferredWakes,
                  redo: true,
                }).pipe(
                  Effect.mapError((err) =>
                    redoApplyFailed(`Bundle template replaces for redo ${entry.commit_id}: ${err.message}`),
                  ),
                )
              }
              yield* recordApprovalSignature({
                targetKind: "bundle_template",
                targetId: `${sc.name}:v${sc.version}`,
                signer: toSigner(data.signer),
                challenge: changeChallenge(data.change),
                signatureJson: data.signature,
                signedAt: data.decided_at,
              }).pipe(Effect.orDie)
              return JSON.stringify({
                ok: true,
                name: sc.name,
                version: sc.version,
                template_digest: data.template_digest,
              })
            }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (e) => Effect.die(e)))
          }).pipe(Effect.provide(redoServices))
          return { resultJson, wakeApprovalIds: [...deferredWakes] }
        }

        if (entry.op_kind === "bundle_activate.finish") {
          const decoded = Schema.decodeUnknownOption(BundleActivateFinishRedoSchema)(parsed)
          if (Option.isNone(decoded)) {
            return yield* redoApplyFailed(`Malformed bundle_activate.finish redo payload for ${entry.commit_id}.`)
          }
          const data = decoded.value
          if (data.signer.credential_id !== entry.passkey_id) {
            return yield* redoApplyFailed(`Redo signer credential_id mismatch for ${entry.commit_id}.`)
          }
          const signedChange = Schema.decodeUnknownOption(Schema.fromJsonString(BundleActivateSignedChange))(data.change)
          if (
            Option.isNone(signedChange) ||
            signedChange.value.activationId !== data.activation_id ||
            signedChange.value.templateName !== data.template_name ||
            signedChange.value.templateVersion !== data.template_version ||
            signedChange.value.templateDigest !== data.template_digest ||
            signedChange.value.nonce !== data.nonce
          ) {
            return yield* redoApplyFailed(`Invalid bundle activation signed change in redo ${entry.commit_id}.`)
          }
          const sc = signedChange.value
          const alreadyAllowedCount = sc.members.filter((m) => m.disposition === "already_allowed").length
          const resultJson = yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            const bundles = yield* GrantBundles
            const gates = yield* Gates
            return yield* Effect.gen(function* () {
              const existing = yield* bundles.findActivation(data.activation_id)
              if (Option.isSome(existing) && (existing.value.status === "active" || existing.value.status === "ended")) {
                if (existing.value.nonce !== data.nonce || existing.value.signature !== data.signature) {
                  return yield* redoApplyFailed(
                    `Bundle activation ${data.activation_id} nonce/signature mismatch for redo ${entry.commit_id}.`,
                  )
                }
                const existingGrants = yield* bundles.memberGrantsFor(data.activation_id)
                return JSON.stringify({
                  ok: true,
                  activation_id: data.activation_id,
                  grant_ids: existingGrants.map((g) => g.id),
                  already_allowed_count: alreadyAllowedCount,
                })
              }
              if (mode === "validate_after_start_over") {
                return yield* redoApplyFailed(
                  `Bundle activation ${data.activation_id} is not applied for redo ${entry.commit_id}.`,
                )
              }
              const template = yield* bundles.findTemplateVersion(sc.templateName, sc.templateVersion)
              if (
                Option.isNone(template) ||
                template.value.status !== "active" ||
                template.value.templateDigest !== sc.templateDigest
              ) {
                return yield* redoApplyFailed(
                  `Bundle template ${sc.templateName} v${sc.templateVersion} is not active for redo ${entry.commit_id}.`,
                )
              }
              const grantIds = yield* bundles
                .commitActivation({
                  activationId: data.activation_id,
                  members: sc.members,
                  signer: toSigner(data.signer),
                  nonce: data.nonce,
                  signature: data.signature,
                  now: data.decided_at,
                })
                .pipe(
                  Effect.mapError((err) =>
                    redoApplyFailed(`Bundle activation ${data.activation_id} for redo ${entry.commit_id}: ${err.message}`),
                  ),
                )
              const replacesIds = data.replaces_approval_ids ?? sc.replacesApprovalIds ?? []
              if (replacesIds.length > 0) {
                const evaluatedReplaces = yield* evaluateReplacesForBundle({
                  replacesApprovalIds: replacesIds,
                  bundleMembers: sc.members
                    .filter((m) => m.disposition === "mint" && m.scope !== null)
                    .map((m) => ({
                      memberKey: m.memberKey,
                      gate: m.gate,
                      action: m.action,
                      scope: m.scope ?? {},
                      limit: m.limit,
                      audience: sc.groupId === null ? "machine" : "group",
                      groupId: sc.groupId,
                    })),
                  now: data.decided_at,
                  redo: true,
                }).pipe(
                  Effect.mapError((err) =>
                    redoApplyFailed(`Bundle activation replaces evaluation for redo ${entry.commit_id}: ${err.message}`),
                  ),
                )
                yield* withdrawReplacedApprovalsInTx({
                  replacesApprovalIds: replacesIds,
                  scopeDelta: evaluatedReplaces.scopeDelta,
                  replacedBy: data.activation_id,
                  now: data.decided_at,
                  deferWakes: deferredWakes,
                  redo: true,
                }).pipe(
                  Effect.mapError((err) =>
                    redoApplyFailed(`Bundle activation replaces for redo ${entry.commit_id}: ${err.message}`),
                  ),
                )
              }
              yield* applyBundleActivationSideEffects({
                gates,
                agentId: sc.agentId,
                groupId: sc.groupId,
                members: sc.members,
                grantIds,
                now: data.decided_at,
                settledToWake: deferredWakes,
              })
              yield* recordApprovalSignature({
                targetKind: "bundle_activate",
                targetId: data.activation_id,
                signer: toSigner(data.signer),
                challenge: changeChallenge(data.change),
                signatureJson: data.signature,
                signedAt: data.decided_at,
              }).pipe(Effect.orDie)
              return JSON.stringify({
                ok: true,
                activation_id: data.activation_id,
                grant_ids: grantIds,
                already_allowed_count: alreadyAllowedCount,
              })
            }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (e) => Effect.die(e)))
          }).pipe(Effect.provide(redoServices))
          return { resultJson, wakeApprovalIds: [...deferredWakes] }
        }

        if (entry.op_kind === "bundle_remove.finish") {
          const decoded = Schema.decodeUnknownOption(BundleRemoveFinishRedoSchema)(parsed)
          if (Option.isNone(decoded)) {
            return yield* redoApplyFailed(`Malformed bundle_remove.finish redo payload for ${entry.commit_id}.`)
          }
          const data = decoded.value
          if (data.signer.credential_id !== entry.passkey_id) {
            return yield* redoApplyFailed(`Redo signer credential_id mismatch for ${entry.commit_id}.`)
          }
          const signedChange = Schema.decodeUnknownOption(Schema.fromJsonString(BundleRemoveSignedChange))(data.change)
          if (Option.isNone(signedChange) || signedChange.value.removalId !== data.removal_id || signedChange.value.nonce !== data.nonce) {
            return yield* redoApplyFailed(`Invalid bundle removal signed change in redo ${entry.commit_id}.`)
          }
          const { templateName, templateVersion, templateDigest } = signedChange.value
          const ended = yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            const bundles = yield* GrantBundles
            return yield* Effect.gen(function* () {
              const template = yield* bundles.findTemplateVersion(templateName, templateVersion)
              // A template no longer active needs nothing more: the removal only narrows.
              if (Option.isSome(template) && template.value.status !== "active") return 0
              if (Option.isNone(template) || mode === "validate_after_start_over") {
                return yield* redoApplyFailed(`Bundle template ${templateName} v${templateVersion} is not removed for redo ${entry.commit_id}.`)
              }
              if (template.value.templateDigest !== templateDigest) {
                return yield* redoApplyFailed(`Bundle template ${templateName} v${templateVersion} digest mismatch for redo ${entry.commit_id}.`)
              }
              const done = yield* bundles
                .commitRemoval({
                  removalId: data.removal_id,
                  signer: toSigner(data.signer),
                  nonce: data.nonce,
                  signature: data.signature,
                  now: yield* Clock.currentTimeMillis,
                  redo: true,
                  expected: { templateName, templateVersion, templateDigest },
                })
                .pipe(Effect.mapError((err) => redoApplyFailed(`Bundle removal ${data.removal_id} for redo ${entry.commit_id}: ${err.message}`)))
              yield* recordApprovalSignature({
                targetKind: "bundle_remove",
                targetId: data.removal_id,
                signer: toSigner(data.signer),
                challenge: changeChallenge(data.change),
                signatureJson: data.signature,
                signedAt: yield* Clock.currentTimeMillis,
              }).pipe(Effect.orDie)
              return done.endedActivations
            }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (e) => Effect.die(e)))
          }).pipe(Effect.provide(redoServices))
          return {
            resultJson: JSON.stringify({ ok: true, name: templateName, version: templateVersion, ended }),
            wakeApprovalIds: [...deferredWakes],
          }
        }

        return yield* unhandledRedoError(entry.op_kind, entry.commit_id)
      })

    const defaultApplyHistoricRedo = (
      entry: ReconcileUnackedHistoric,
    ): Effect.Effect<HistoricRedoApplyResult, FenceError> => runHistoricRedo(entry, "apply")

    const validateHistoricRedo = (entry: ReconcileUnackedHistoric): Effect.Effect<void, FenceError> =>
      runHistoricRedo(entry, "validate_after_start_over").pipe(Effect.asVoid)

    const revisionOf = (row: PendingCommitRecord): number | undefined => {
      const parsed = parseStrictJsonObject(row.payload_json)
      if (parsed === undefined) return undefined
      return parseSafePositiveInt(parsed.subscription_revision)
    }

    const subscriptionIdOf = (row: PendingCommitRecord): string | undefined => {
      const parsed = parseStrictJsonObject(row.payload_json)
      if (parsed === undefined) return undefined
      return typeof parsed.subscription_id === "string" && parsed.subscription_id.length > 0
        ? parsed.subscription_id
        : undefined
    }

    const sessionHashOf = (row: PendingCommitRecord): string | undefined => {
      const parsed = parseStrictJsonObject(row.payload_json)
      if (parsed === undefined) return undefined
      return typeof parsed.session_hash === "string" ? parsed.session_hash : undefined
    }

    const verifyStagedPrecondition = (row: PendingCommitRecord) => {
      if (row.op_kind === "signin.finish") return Effect.succeed(true)
      const sh = sessionHashOf(row)
      return sh === undefined ? Effect.succeed(false) : sessions.isPublishedActive(sh)
    }

    const activateStagedRow = (row: PendingCommitRecord) => {
      if (row.staged_row_id === null) return Effect.succeed(false)
      if (row.op_kind === "signin.finish") {
        return sessions.activateStaged(row.staged_row_id)
      }
      if (row.op_kind === "push.subscribe" || row.op_kind === "push.apns") {
        const rev = revisionOf(row)
        const subId = subscriptionIdOf(row)
        if (rev === undefined) return Effect.succeed(false)
        return subscriptions.activateStaged(row.staged_row_id, rev, subId)
      }
      return Effect.succeed(false)
    }

    const deleteStagedRow = (row: PendingCommitRecord) => {
      if (row.staged_row_id === null) return Effect.void
      if (row.op_kind === "signin.finish") {
        return sessions.deleteStaged(row.staged_row_id)
      }
      if (row.op_kind === "push.subscribe" || row.op_kind === "push.apns") {
        return subscriptions.deleteStaged(row.staged_row_id)
      }
      return Effect.void
    }

    const recoverPreparedClass2 = (
      row: PendingCommitRecord,
      receipt: CommitAuthorizeReceiptPayload,
    ): Effect.Effect<void, FenceError> =>
      Effect.gen(function* () {
        if (Option.isNone(fenceOpt)) {
          return yield* new FenceError({
            status: 503,
            code: "staged_recovery_unavailable",
            message: `GateFence unavailable while recovering prepared Class 2 commit ${row.commit_id}.`,
          })
        }
        const parsed = parseStrictJsonObject(row.payload_json)
        if (parsed === undefined || row.device_id === null) {
          return yield* new FenceError({
            status: 503,
            code: "staged_recovery_unavailable",
            message: `Malformed prepared Class 2 payload for ${row.commit_id}.`,
          })
        }
        const drv = parseSafePositiveInt(parsed.device_revocation_version)
        const epoch = parseSafePositiveInt(parsed.global_signout_epoch)
        const sessionHash = typeof parsed.session_hash === "string" ? parsed.session_hash : undefined
        if (drv === undefined || epoch === undefined || sessionHash === undefined) {
          return yield* new FenceError({
            status: 503,
            code: "staged_recovery_unavailable",
            message: `Missing session counters/hash on prepared Class 2 commit ${row.commit_id}.`,
          })
        }

        let stageRow: ((stagedRowId: string) => Effect.Effect<void>) | undefined
        if (row.op_kind === "signin.finish") {
          const uiDeviceId = typeof parsed.ui_device_id === "string" ? parsed.ui_device_id : undefined
          const bindingId = typeof parsed.gate_binding_id === "string" ? parsed.gate_binding_id : undefined
          if (uiDeviceId === undefined || bindingId === undefined) {
            return yield* new FenceError({
              status: 503,
              code: "staged_recovery_unavailable",
              message: `Missing signin.finish staging fields on prepared commit ${row.commit_id}.`,
            })
          }
          const deviceId = row.device_id
          const principalId =
            typeof parsed.principal_id === "string" && parsed.principal_id.length > 0
              ? parsed.principal_id
              : defaultPrincipalId
          const principalSignoutEpoch =
            parsed.principal_signout_epoch !== undefined
              ? parseSafePositiveInt(parsed.principal_signout_epoch) ??
                (parsed.principal_signout_epoch === "0" ? 0 : undefined)
              : undefined
          stageRow = (stagedRowId) =>
            sessions.stageEnforced({
              tokenHash: sessionHash,
              passkeyId: row.passkey_id,
              principalId,
              ...(principalSignoutEpoch === undefined ? {} : { principalSignoutEpoch }),
              deviceId,
              uiDeviceId,
              bindingId,
              enforcementGeneration: row.enforcement_generation,
              deviceRevocationVersion: drv,
              globalSignoutEpoch: epoch,
              stagedRowId,
            })
        } else if (row.op_kind === "push.subscribe" || row.op_kind === "push.apns") {
          const subId = subscriptionIdOf(row)
          const subRev = revisionOf(row)
          const destSha = typeof parsed.destination_sha256 === "string" ? parsed.destination_sha256 : undefined
          const bindingId = typeof parsed.session_binding_id === "string" ? parsed.session_binding_id : undefined
          const mutedOpt = Schema.decodeUnknownOption(Schema.Array(RedoNoticeKindSchema))(parsed.muted ?? [])
          const userAgent = typeof parsed.user_agent === "string" ? parsed.user_agent : null
          if (
            subId === undefined ||
            subRev === undefined ||
            destSha === undefined ||
            bindingId === undefined ||
            Option.isNone(mutedOpt)
          ) {
            return yield* new FenceError({
              status: 503,
              code: "staged_recovery_unavailable",
              message: `Missing push staging metadata on prepared commit ${row.commit_id}.`,
            })
          }
          const synthSession: Session = {
            tokenHash: sessionHash,
            passkeyId: row.passkey_id,
            expiresAt: 0,
            deviceId: row.device_id,
            bindingId,
            enforcementGeneration: row.enforcement_generation,
            deviceRevocationVersion: drv,
            globalSignoutEpoch: epoch,
          }
          const plan = {
            subscriptionId: subId,
            subscriptionRevision: subRev,
            destinationSha256: destSha,
            muted: mutedOpt.value,
          }
          if (row.op_kind === "push.subscribe") {
            const endpoint = typeof parsed.endpoint === "string" ? parsed.endpoint : undefined
            const p256dh = typeof parsed.p256dh === "string" ? parsed.p256dh : undefined
            const auth = typeof parsed.auth === "string" ? parsed.auth : undefined
            if (endpoint === undefined || p256dh === undefined || auth === undefined) {
              return yield* new FenceError({
                status: 503,
                code: "staged_recovery_unavailable",
                message: `Missing Web Push subscription fields on prepared commit ${row.commit_id}.`,
              })
            }
            stageRow = (stagedRowId) =>
              subscriptions.stageWebPush({
                stagedRowId,
                plan,
                subscription: { endpoint, keys: { p256dh, auth } },
                session: synthSession,
                userAgent,
              })
          } else {
            const deviceKey = typeof parsed.device_key === "string" ? parsed.device_key : undefined
            const relayToken = typeof parsed.relay_token === "string" ? parsed.relay_token : undefined
            const relayExpiresAt = parseSafePositiveInt(parsed.relay_expires_at)
            if (deviceKey === undefined || relayToken === undefined || relayExpiresAt === undefined) {
              return yield* new FenceError({
                status: 503,
                code: "staged_recovery_unavailable",
                message: `Missing APNs registration fields on prepared commit ${row.commit_id}.`,
              })
            }
            stageRow = (stagedRowId) =>
              subscriptions.stageApns({
                stagedRowId,
                plan,
                registration: {
                  device_key: deviceKey,
                  relay_token: relayToken,
                  relay_expires_at: relayExpiresAt,
                },
                session: synthSession,
                userAgent,
              })
          }
        }

        if (stageRow === undefined) {
          return yield* new FenceError({
            status: 503,
            code: "staged_recovery_unavailable",
            message: `Unsupported prepared Class 2 operation ${row.op_kind} (${row.commit_id}).`,
          })
        }

        yield* fenceOpt.value.stageAndFinalizePreparedClass2({
          row,
          receipt,
          stageRow,
          verifyStagedPrecondition,
          activateStagedRow,
          deleteStagedRow,
        })
      })

    const adoptStagedStartOver: ReconcileCallbacks["adoptStagedStartOver"] =
      Option.isSome(vaultStateOpt) && Option.isSome(agentBlocksOpt)
        ? (verifyEnforcedProxy) => {
            const eff = adoptAuthorizedStagedStartOverInFence({
              readVaultState: vaultStateOpt.value.read,
              verifyEnforcedProxy,
              failFence: (code, message) => new FenceError({ status: 503, code, message }),
            }).pipe(
              Effect.asVoid,
              Effect.provideService(AgentBlocks, agentBlocksOpt.value),
              Effect.provide(redoServices),
            )
            return Option.isSome(fenceOpt) ? Effect.provideService(eff, GateFence, fenceOpt.value) : eff
          }
        : undefined

    const adoptInitialEnforcedSetup: ReconcileCallbacks["adoptInitialEnforcedSetup"] =
      Option.isSome(vaultStateOpt) && Option.isSome(agentBlocksOpt)
        ? (verifyInitialEnforcedGenesis) =>
            adoptInitialEnforcedSetupInFence({
              readVaultState: vaultStateOpt.value.read,
              verifyInitialEnforcedGenesis,
              failFence: (code, message) => new FenceError({ status: 503, code, message }),
            }).pipe(
              Effect.asVoid,
              Effect.provideService(AgentBlocks, agentBlocksOpt.value),
              Effect.provide(redoServices),
            )
        : undefined

    const bindRetainedStagedVault: ReconcileCallbacks["bindRetainedStagedVault"] =
      Option.isSome(vaultStateOpt) && Option.isSome(agentBlocksOpt)
        ? (helpers) =>
            bindRetainedStagedVaultInFence({
              readVaultState: vaultStateOpt.value.read,
              helpers,
            }).pipe(
              Effect.provideService(AgentBlocks, agentBlocksOpt.value),
              Effect.provide(redoServices),
            )
        : undefined

    const reconcileRetainedStaged: ReconcileCallbacks["reconcileRetainedStaged"] =
      Option.isSome(vaultStateOpt) && Option.isSome(agentBlocksOpt)
        ? (helpers) =>
            reconcileRetainedStagedInFence({
              readVaultState: vaultStateOpt.value.read,
              helpers,
            }).pipe(
              Effect.provideService(AgentBlocks, agentBlocksOpt.value),
              Effect.provide(redoServices),
            )
        : undefined

    const callbacks: ReconcileCallbacks = {
      applyHistoricRedo: (entry) =>
        options?.applyHistoricRedo !== undefined ? options.applyHistoricRedo(entry) : defaultApplyHistoricRedo(entry),
      ...(options?.applyHistoricRedo !== undefined ? {} : { validateHistoricRedo }),
      recoverPreparedClass2,
      verifyStagedPrecondition,
      activateStagedRow,
      deleteStagedRow,
      ...(adoptStagedStartOver === undefined ? {} : { adoptStagedStartOver }),
      ...(adoptInitialEnforcedSetup === undefined ? {} : { adoptInitialEnforcedSetup }),
      ...(bindRetainedStagedVault === undefined ? {} : { bindRetainedStagedVault }),
      ...(reconcileRetainedStaged === undefined ? {} : { reconcileRetainedStaged }),
    }
    return callbacks
  })

/** Helper for callers asserting that an unknown Class 1 redo op_kind fails closed rather than silently acknowledging. */
export const unhandledRedoError = (opKind: string, commitId: string) =>
  new FenceError({
    status: 503,
    code: "redo_applier_unavailable",
    message: `No startup redo applier for ${opKind} (${commitId}).`,
  })
