/**
 * `audit_export.begin` / `audit_export.finish` (`decisions/audit-export.md`):
 * passkey-approved, one-off, frozen-snapshot audit export ceremony.
 *
 * - `audit_export.begin`: reads the pending export, validates any vault-UI
 *   edited scope strictly (closed `kinds` enum), reads the provisional
 *   `snapshot_audit_id` and `snapshot_at` **gate-side** from SQLite (never
 *   agent- or client-supplied), builds the canonical `audit.export` signed
 *   change + render model, and stores the pending ceremony.
 * - `audit_export.finish`: takes the ceremony, re-validates the closed `kinds`
 *   enum structurally, verifies the passkey assertion over `SHA-256(change)`,
 *   and commits `approved_scope`, `snapshot_audit_id`, and `snapshot_at` via
 *   `linearizeRelayFinish` (R21). A failed verification writes no snapshot.
 */
import {
  AuditExportEditableScope,
  AuditExportId,
  auditExportKinds,
  type AuditExportModel,
  AuditExportSignedChange,
  canonicalJson,
  contextLine,
  renderModelVersion,
  revealInvisible,
} from "@scro/core"
import { Clock, Effect, Option, Result, Schema } from "effect"
import { canonicalizeEditableScope, defaultEditableScope, AuditExports } from "../audit-exports/store"
import { Ceremonies } from "../ceremonies"
import { sha256Hex } from "../device-proof"
import { type FenceError, linearizeRelayFinish } from "../fence"
import { signableChange } from "../signed-change"
import { ceremonyGone, Id128, VaultAssertion, vaultCall, vaultError } from "./http"
import { changeChallenge, checkedModel, recordApprovalSignature, requireAuthority, verifiedSigner } from "./verify"

const auditExportKindSet: ReadonlySet<string> = new Set(auditExportKinds)

const AuditExportCeremony = Schema.fromJsonString(
  Schema.Struct({
    exportId: AuditExportId,
    change: Schema.String,
    nonce: Schema.String,
    snapshotAt: Schema.Number,
    snapshotAuditId: Schema.Number,
  }),
)

const notPending = (status: string) =>
  vaultError("not_pending", `This audit export request is already ${status}.`)

const mapFenceError = (err: FenceError) =>
  vaultError(
    err.status === 400
      ? "bad_request"
      : err.status === 401
        ? "unauthorized"
        : err.status === 403
          ? "assertion_refused"
          : err.status === 409
            ? "not_pending"
            : "passkeys_unavailable",
    `${err.code}: ${err.message}`,
  )

const scopeSummaryText = (change: AuditExportSignedChange): string => {
  const machines = change.agents === "all" ? "all machines" : change.agents.join(", ")
  const gates = change.gates === "all" ? "all gates" : change.gates.join(", ")
  const kinds = change.kinds.join(", ")
  const notes = change.includeDenyReasons ? "including deny notes" : "without deny notes"
  return `${machines} · ${gates} · ${kinds} · ${notes}`
}

export const auditExportBegin = vaultCall(
  Schema.Struct({
    export_id: AuditExportId,
    scope: Schema.optionalKey(AuditExportEditableScope),
  }),
  ({ export_id, scope }) =>
    Effect.gen(function* () {
      const store = yield* AuditExports
      const found = yield* store.find(export_id)
      if (Option.isNone(found)) return yield* vaultError("not_found", "This audit export request does not exist.")
      const record = found.value
      if (record.status !== "pending") return yield* notPending(record.status)

      const now = yield* Clock.currentTimeMillis
      // Gate-side snapshot freeze: NEVER accepted from agent or client input.
      const snapshotAuditId = yield* store.currentMaxAuditId
      const editableRaw = scope ?? defaultEditableScope(record, now)
      const canonicalScope = canonicalizeEditableScope(editableRaw, now)
      if (Result.isFailure(canonicalScope)) {
        return yield* vaultError("bad_request", canonicalScope.failure)
      }
      const chosen = canonicalScope.success
      if (chosen.kinds.some((k) => !auditExportKindSet.has(k))) {
        return yield* vaultError("bad_request", "One or more requested record kinds are permanently excluded from agent exports.")
      }

      const { change: changeJson, nonce } = yield* signableChange((n) => ({
        kind: "audit.export",
        version: 1,
        exportId: record.id,
        requestingAgentId: record.agentId,
        requestingInstanceId: record.instanceId,
        agents: chosen.agents,
        gates: chosen.gates,
        kinds: chosen.kinds,
        since: chosen.since,
        until: chosen.until,
        includeDenyReasons: chosen.includeDenyReasons,
        snapshotAuditId,
        nonce: n,
      }))

      // Ensure the canonical JSON decodes strictly against AuditExportSignedChange.
      const decodedChange = Schema.decodeUnknownResult(Schema.fromJsonString(AuditExportSignedChange))(changeJson)
      if (Result.isFailure(decodedChange)) {
        return yield* vaultError("bad_request", "Invalid audit export scope.")
      }

      const widened =
        chosen.agents === "all" ||
        chosen.agents.some((a) => a !== record.agentId)
      const viewItems = [
        { ref: "/exportId", label: "Export ID", style: "code" as const },
        { ref: "/requestingAgentId", label: "Requesting machine", style: "code" as const },
        ...(record.instanceId === null ? [] : [{ ref: "/requestingInstanceId" as const, label: "Requesting session", style: "code" as const }]),
        { ref: "/agents", label: "Machines included", style: "document" as const },
        { ref: "/gates", label: "Gates included", style: "document" as const },
        { ref: "/kinds", label: "Record kinds", style: "document" as const },
        ...(chosen.since === null ? [] : [{ ref: "/since" as const, label: "From", style: "time" as const }]),
        { ref: "/until", label: "Through", style: "time" as const },
        { ref: "/includeDenyReasons", label: "Include deny notes", style: "plain" as const },
        { ref: "/snapshotAuditId", label: "Snapshot upper bound (audit id)", style: "plain" as const },
      ]

      const context = [
        contextLine("Reason given (untrusted)", revealInvisible(record.requestedScope.reason), "info"),
        ...(record.displayHint === null
          ? []
          : [contextLine("Session label (untrusted)", revealInvisible(record.displayHint), "info")]),
        contextLine("Summary", scopeSummaryText(decodedChange.success), widened || chosen.includeDenyReasons ? "warning" : "info"),
        ...(widened
          ? [contextLine("Widened scope", "Includes history from machines other than the requester.", "warning")]
          : []),
        ...(chosen.includeDenyReasons
          ? [contextLine("Deny notes included", "Deny notes are free text and may contain anything you pasted.", "warning")]
          : []),
        contextLine("One-off collection", "Collectible once within 15 minutes of approval; permanently excludes session, push, recovery, and passkey logs.", "info"),
      ]

      const model: AuditExportModel = {
        v: renderModelVersion,
        gate: null,
        ceremony: "audit.export",
        signed: { change: changeJson, nonce },
        view: [{ title: "Audit export scope", items: viewItems }],
        context,
      }
      yield* checkedModel(model)

      const ceremonyId = yield* (yield* Ceremonies).begin({
        kind: "audit-export",
        schema: AuditExportCeremony,
        data: {
          exportId: record.id,
          change: changeJson,
          nonce,
          snapshotAt: now,
          snapshotAuditId,
        },
      })
      const knownAgents = yield* store.knownAgents
      return {
        ceremony_id: ceremonyId,
        model,
        export_meta: {
          id: record.id,
          requesting_agent_id: record.agentId,
          requesting_instance_id: record.instanceId,
          display_hint: record.displayHint,
          reason: record.requestedScope.reason,
          requested_all_machines: record.requestedScope.agents === "all",
          known_agents: knownAgents.includes(record.agentId) ? knownAgents : [record.agentId, ...knownAgents].toSorted(),
        },
      }
    }),
)

export const auditExportFinish = vaultCall(
  Schema.Struct({ ceremony_id: Id128, assertion: VaultAssertion }),
  (body) =>
    Effect.gen(function* () {
      const ceremony = yield* (yield* Ceremonies).take({
        id: body.ceremony_id,
        kind: "audit-export",
        schema: AuditExportCeremony,
      })
      if (Option.isNone(ceremony)) return yield* ceremonyGone
      const { exportId, change: changeJson, nonce, snapshotAt, snapshotAuditId } = ceremony.value

      // Structural re-check of closed kinds enum before verifying/committing.
      const decodedChange = Schema.decodeUnknownResult(Schema.fromJsonString(AuditExportSignedChange))(changeJson)
      if (
        Result.isFailure(decodedChange) ||
        decodedChange.success.exportId !== exportId ||
        decodedChange.success.snapshotAuditId !== snapshotAuditId ||
        decodedChange.success.nonce !== nonce ||
        decodedChange.success.kinds.some((k) => !auditExportKindSet.has(k))
      ) {
        return yield* vaultError("bad_request", "The signed audit export scope is invalid.")
      }
      const change = decodedChange.success

      // Verify WebAuthn assertion and audit.export authority BEFORE committing any snapshot to SQLite.
      const challenge = changeChallenge(changeJson)
      const signer = yield* requireAuthority(
        yield* verifiedSigner(body.assertion, challenge),
        "audit.export",
        undefined,
        "Exporting audit history",
      )
      const signatureText = JSON.stringify(body.assertion)
      const redoPayloadJson = Result.getOrThrow(
        canonicalJson({
          change: changeJson,
          export_id: exportId,
          nonce,
          signature: signatureText,
          signer: {
            alg: signer.alg,
            credential_id: signer.credentialId,
            kind: signer.kind,
            ...(signer.principalId === undefined ? {} : { principal_id: signer.principalId }),
            public_key: signer.publicKey,
            ...(signer.roles === undefined ? {} : { roles: signer.roles }),
          },
          snapshot_at: snapshotAt,
          snapshot_audit_id: snapshotAuditId,
        }),
      )

      const store = yield* AuditExports
      const applyEffect = store
        .approve({
          id: exportId,
          change,
          changeJson,
          snapshotAt,
          signer,
          signature: signatureText,
          nonce,
          beforeCommitInTx: recordApprovalSignature({
            targetKind: "audit_export",
            targetId: exportId,
            signer,
            challenge,
            signatureJson: signatureText,
            signedAt: snapshotAt,
          }).pipe(Effect.orDie),
        })
        .pipe(
          Effect.map(() => ({ ok: true as const, export_id: exportId })),
          Effect.catchTags({
            AuditExportNotFoundError: () => Effect.fail(vaultError("not_found", "This audit export request no longer exists.")),
            AuditExportConflictError: (e) => Effect.fail(vaultError("not_pending", e.message)),
          }),
        )

      return yield* linearizeRelayFinish({
        relayName: "audit_export.finish",
        ceremonyId: body.ceremony_id,
        targetScope: `audit_export:${exportId}`,
        signerCredentialId: signer.credentialId,
        payloadJson: redoPayloadJson,
        payloadSha256: sha256Hex(redoPayloadJson),
        applyEffect,
        serializeResult: JSON.stringify,
        deserializeResult: (raw) =>
          Schema.decodeUnknownSync(Schema.Struct({ ok: Schema.Literal(true), export_id: AuditExportId }))(JSON.parse(raw)),
        mapFenceError,
      })
    }),
)
