/**
 * SQLite store and lifecycle operations for passkey-approved, one-off,
 * frozen-snapshot audit exports (`decisions/audit-export.md`).
 */
import {
  type AuditExportAgents,
  auditExportCollectTtlMs,
  type AuditExportEditableScope,
  type AuditExportGates,
  auditExportMaxRowsPerPage,
  type AuditExportPage,
  auditExportPendingCap,
  auditExportPendingTtlMs,
  AuditExportRequestedScope,
  AuditExportSignedChange,
  type AuditExportStatus,
  canonicalJson,
  normalizeExportKinds,
  normalizeStringSet,
} from "@scro/core"
import { Clock, Context, Effect, Layer, Option, Result, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { type Signer, signerRecord } from "../assertion"
import { Audit } from "../audit"
import { randomBase64Url } from "../crypto"
import {
  decodeExportCursor,
  encodeExportCursor,
  expandedAuditKindMatchers,
  packExportPage,
  projectAuditRow,
  type RawAuditRow,
} from "./serializer"
import { AuditExportSignals } from "./signals"

export interface AuditExportRecord {
  readonly id: string
  readonly agentId: string
  readonly instanceId: string | null
  readonly displayHint: string | null
  readonly status: AuditExportStatus
  readonly requestedScope: AuditExportRequestedScope
  readonly approvedScope: AuditExportSignedChange | null
  readonly snapshotAuditId: number | null
  readonly snapshotAt: number | null
  readonly createdAt: number
  readonly deadline: number
  readonly decidedAt: number | null
  readonly collectedAt: number | null
  readonly collectedRows: number | null
}

const ExportDbRow = Schema.Struct({
  id: Schema.String,
  agent_id: Schema.String,
  instance_id: Schema.NullOr(Schema.String),
  display_hint: Schema.NullOr(Schema.String),
  status: Schema.Literals(["pending", "approved", "denied", "collected", "expired", "withdrawn"]),
  requested_scope: Schema.String,
  approved_scope: Schema.NullOr(Schema.String),
  snapshot_audit_id: Schema.NullOr(Schema.Number),
  snapshot_at: Schema.NullOr(Schema.Number),
  created_at: Schema.Number,
  deadline: Schema.Number,
  decided_at: Schema.NullOr(Schema.Number),
  collected_at: Schema.NullOr(Schema.Number),
  collected_rows: Schema.NullOr(Schema.Number),
})

const AuditQueryRow = Schema.Struct({
  id: Schema.Number,
  at: Schema.Number,
  kind: Schema.String,
  gate: Schema.NullOr(Schema.String),
  agent_id: Schema.NullOr(Schema.String),
  approval_id: Schema.NullOr(Schema.String),
  grant_id: Schema.NullOr(Schema.String),
  data: Schema.String,
})

const decodeRecord = (row: typeof ExportDbRow.Type): Effect.Effect<AuditExportRecord> =>
  Effect.gen(function* () {
    const requestedScope = yield* Schema.decodeUnknownEffect(Schema.fromJsonString(AuditExportRequestedScope))(row.requested_scope)
    const approvedScope =
      row.approved_scope === null
        ? null
        : yield* Schema.decodeUnknownEffect(Schema.fromJsonString(AuditExportSignedChange))(row.approved_scope)
    return {
      id: row.id,
      agentId: row.agent_id,
      instanceId: row.instance_id,
      displayHint: row.display_hint,
      status: row.status,
      requestedScope,
      approvedScope,
      snapshotAuditId: row.snapshot_audit_id,
      snapshotAt: row.snapshot_at,
      createdAt: row.created_at,
      deadline: row.deadline,
      decidedAt: row.decided_at,
      collectedAt: row.collected_at,
      collectedRows: row.collected_rows,
    }
  }).pipe(Effect.orDie)

export class AuditExportCapError extends Schema.TaggedError<AuditExportCapError>()("AuditExportCapError", {
  message: Schema.String,
}) {}

export class AuditExportNotFoundError extends Schema.TaggedError<AuditExportNotFoundError>()("AuditExportNotFoundError", {}) {}

export class AuditExportConflictError extends Schema.TaggedError<AuditExportConflictError>()("AuditExportConflictError", {
  message: Schema.String,
}) {}

export class AuditExportGoneError extends Schema.TaggedError<AuditExportGoneError>()("AuditExportGoneError", {
  message: Schema.String,
}) {}

export class AuditExportBadCursorError extends Schema.TaggedError<AuditExportBadCursorError>()("AuditExportBadCursorError", {
  message: Schema.String,
}) {}

/** Exact creator binding: same `agent_id` AND exact same `instance_id` (both null or equal string). */
export const exportCreatedBy = (
  record: Pick<AuditExportRecord, "agentId" | "instanceId">,
  caller: { readonly agentId: string; readonly instanceId?: string | undefined },
): boolean => record.agentId === caller.agentId.toLowerCase() && record.instanceId === (caller.instanceId ?? null)

/** Builds the canonical narrowest default editable scope from a pending export request. */
export const defaultEditableScope = (
  record: AuditExportRecord,
  snapshotAt: number,
): AuditExportEditableScope => {
  const requested = record.requestedScope
  return {
    // Narrowest safe default on the vault approval screen: only the requesting machine.
    agents: [record.agentId],
    gates: requested.gates === "all" ? "all" : normalizeStringSet(requested.gates),
    kinds: normalizeExportKinds(requested.kinds),
    since: requested.since,
    until: requested.until === null ? snapshotAt : Math.min(requested.until, snapshotAt),
    // Deny notes are free text and ALWAYS default off regardless of what was asked.
    includeDenyReasons: false,
  }
}

/** Validates and canonicalizes an editable scope against the gate's frozen `snapshotAt`. */
export const canonicalizeEditableScope = (
  scope: AuditExportEditableScope,
  snapshotAt: number,
): Result.Result<AuditExportEditableScope, string> => {
  const agents: AuditExportAgents =
    scope.agents === "all" ? "all" : normalizeStringSet(scope.agents)
  if (agents !== "all" && agents.length === 0) return Result.fail("Select at least one machine or all machines.")
  const gates: AuditExportGates =
    scope.gates === "all" ? "all" : normalizeStringSet(scope.gates)
  if (gates !== "all" && gates.length === 0) return Result.fail("Select at least one gate or all gates.")
  const kinds = normalizeExportKinds(scope.kinds)
  if (kinds.length === 0) return Result.fail("Select at least one record kind.")
  const until = scope.until === null ? snapshotAt : Math.min(scope.until, snapshotAt)
  if (scope.since !== null && scope.since > until) return Result.fail("Start time must be at or before end time.")
  return Result.succeed({
    agents,
    gates,
    kinds,
    since: scope.since,
    until,
    includeDenyReasons: scope.includeDenyReasons,
  })
}

export class AuditExports extends Context.Service<
  AuditExports,
  {
    create(input: {
      readonly agentId: string
      readonly instanceId?: string | null
      readonly displayHint?: string | null
      readonly requestedScope: AuditExportRequestedScope
    }): Effect.Effect<AuditExportRecord, AuditExportCapError>
    /** Finds one export and lazily expires it if past its deadline. */
    find(id: string): Effect.Effect<Option.Option<AuditExportRecord>>
    /** Every currently pending (non-expired) export request, oldest first. */
    readonly listPending: Effect.Effect<ReadonlyArray<AuditExportRecord>>
    /** Current max `audit.id` (for gate-side snapshot freeze at begin). */
    readonly currentMaxAuditId: Effect.Effect<number>
    /** Known agent IDs seen in `audit` or `approvals` (for vault UI scope selector). */
    readonly knownAgents: Effect.Effect<ReadonlyArray<string>>
    /** Atomically approves a pending export after passkey verification succeeds. */
    approve(input: {
      readonly id: string
      readonly change: AuditExportSignedChange
      readonly changeJson: string
      readonly snapshotAt: number
      readonly signer: Signer
      readonly signature: string
      readonly nonce: string
      /** Optional in-transaction callback executed before commit and before `signals.wake`. */
      readonly beforeCommitInTx?: Effect.Effect<void, never, SqlClient.SqlClient> | undefined
    }): Effect.Effect<AuditExportRecord, AuditExportNotFoundError | AuditExportConflictError>
    /** Denies a pending export from a signed-in UI session. */
    deny(id: string, passkeyId?: string): Effect.Effect<AuditExportRecord, AuditExportNotFoundError | AuditExportConflictError>
    /** Withdraws a pending or approved-but-uncollected export (exact creator only). */
    withdraw(
      id: string,
      caller: { readonly agentId: string; readonly instanceId?: string | undefined },
    ): Effect.Effect<AuditExportRecord, AuditExportNotFoundError | AuditExportConflictError>
    /** Reads one bounded page from the frozen snapshot (exact creator only). */
    readPage(input: {
      readonly id: string
      readonly caller: { readonly agentId: string; readonly instanceId?: string | undefined }
      readonly cursor?: string | undefined
      readonly limit?: number | undefined
    }): Effect.Effect<
      AuditExportPage,
      AuditExportNotFoundError | AuditExportGoneError | AuditExportBadCursorError
    >
  }
>()("@scro/web/server/audit-exports/store/AuditExports") {
  static readonly layer = Layer.effect(
    AuditExports,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const audit = yield* Audit
      const signals = yield* AuditExportSignals

      const findRaw = (id: string) =>
        sql`SELECT id, agent_id, instance_id, display_hint, status, requested_scope, approved_scope,
                   snapshot_audit_id, snapshot_at, created_at, deadline, decided_at, collected_at, collected_rows
            FROM audit_exports WHERE id = ${id}`.pipe(
          Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(ExportDbRow))),
          Effect.flatMap((rows) => (rows[0] === undefined ? Effect.succeedNone : Effect.asSome(decodeRecord(rows[0])))),
          Effect.orDie,
        )

      const expireIfOverdue = (record: AuditExportRecord, now: number): Effect.Effect<AuditExportRecord> => {
        if ((record.status !== "pending" && record.status !== "approved") || record.deadline > now) {
          return Effect.succeed(record)
        }
        return sql`UPDATE audit_exports SET status = 'expired'
                   WHERE id = ${record.id} AND status = ${record.status} AND deadline <= ${now}
                   RETURNING id`.pipe(
          Effect.flatMap((updated) =>
            updated.length === 1
              ? Effect.succeed<AuditExportRecord>({ ...record, status: "expired" })
              : Effect.map(findRaw(record.id), (opt) => Option.getOrElse(opt, () => record)),
          ),
          Effect.orDie,
        )
      }

      const expireAllOverdue = (now: number) =>
        sql`UPDATE audit_exports SET status = 'expired'
            WHERE status IN ('pending', 'approved') AND deadline <= ${now}`.pipe(Effect.asVoid, Effect.orDie)

      const maxAuditIdQuery = SqlSchema.findOneOption({
        Request: Schema.Void,
        Result: Schema.Struct({ max_id: Schema.NullOr(Schema.Number) }),
        execute: () => sql`SELECT MAX(id) AS max_id FROM audit`,
      })

      const countPending = SqlSchema.findOneOption({
        Request: Schema.String,
        Result: Schema.Struct({ n: Schema.Number }),
        execute: (agentId) => sql`SELECT COUNT(*) AS n FROM audit_exports WHERE agent_id = ${agentId} AND status = 'pending'`,
      })

      const knownAgentRows = SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ agent_id: Schema.String }),
        execute: () =>
          sql`SELECT DISTINCT agent_id FROM (
                SELECT agent_id FROM audit WHERE agent_id IS NOT NULL
                UNION
                SELECT agent_id FROM approvals WHERE agent_id IS NOT NULL
              ) ORDER BY agent_id`,
      })

      return AuditExports.of({
        create: (input) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const agentId = input.agentId.toLowerCase()
            yield* expireAllOverdue(now)
            const pendingCount = Option.match(yield* countPending(agentId).pipe(Effect.orDie), {
              onNone: () => 0,
              onSome: (r) => r.n,
            })
            if (pendingCount >= auditExportPendingCap) {
              return yield* new AuditExportCapError({
                message: `You already have ${auditExportPendingCap} pending audit export requests. Withdraw one or wait for the person to decide.`,
              })
            }
            const id = `exp_${yield* randomBase64Url(16)}`
            const deadline = now + auditExportPendingTtlMs
            const requestedScopeJson = yield* Effect.fromResult(canonicalJson(input.requestedScope)).pipe(Effect.orDie)
            const record: AuditExportRecord = yield* Effect.gen(function* () {
              yield* sql`INSERT INTO audit_exports ${sql.insert({
                id,
                agent_id: agentId,
                instance_id: input.instanceId ?? null,
                display_hint: input.displayHint ?? null,
                status: "pending",
                requested_scope: requestedScopeJson,
                approved_scope: null,
                snapshot_audit_id: null,
                snapshot_at: null,
                created_at: now,
                deadline,
                decided_at: null,
                collected_at: null,
                collected_rows: null,
                signed_by: null,
                signer_key: null,
                nonce: null,
                signature: null,
              })}`
              yield* audit.record({
                kind: "audit_export.request",
                agentId,
                data: {
                  exportId: id,
                  ...(input.instanceId ? { instanceId: input.instanceId } : {}),
                  ...(input.displayHint ? { displayHint: input.displayHint } : {}),
                  agents: input.requestedScope.agents,
                  gates: input.requestedScope.gates,
                  kinds: input.requestedScope.kinds,
                  since: input.requestedScope.since,
                  until: input.requestedScope.until,
                  reason: input.requestedScope.reason,
                },
              })
              return {
                id,
                agentId,
                instanceId: input.instanceId ?? null,
                displayHint: input.displayHint ?? null,
                status: "pending" as const,
                requestedScope: input.requestedScope,
                approvedScope: null,
                snapshotAuditId: null,
                snapshotAt: null,
                createdAt: now,
                deadline,
                decidedAt: null,
                collectedAt: null,
                collectedRows: null,
              }
            }).pipe(sql.withTransaction, Effect.orDie)
            return record
          }),

        find: (id) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const found = yield* findRaw(id)
            if (Option.isNone(found)) return Option.none()
            return Option.some(yield* expireIfOverdue(found.value, now))
          }),

        listPending: Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          yield* expireAllOverdue(now)
          const rows = yield* sql`
            SELECT id, agent_id, instance_id, display_hint, status, requested_scope, approved_scope,
                   snapshot_audit_id, snapshot_at, created_at, deadline, decided_at, collected_at, collected_rows
            FROM audit_exports
            WHERE status = 'pending' AND deadline > ${now}
            ORDER BY created_at ASC, id ASC
          `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(ExportDbRow))), Effect.orDie)
          return yield* Effect.forEach(rows, decodeRecord)
        }),

        currentMaxAuditId: maxAuditIdQuery().pipe(
          Effect.map((opt) => Option.match(opt, { onNone: () => 0, onSome: (r) => r.max_id ?? 0 })),
          Effect.orDie,
        ),

        knownAgents: knownAgentRows().pipe(
          Effect.map((rows) => rows.map((r) => r.agent_id)),
          Effect.orDie,
        ),

        approve: ({ id, change, changeJson, snapshotAt, signer, signature, nonce, beforeCommitInTx }) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const newDeadline = now + auditExportCollectTtlMs
            const applied = yield* Effect.gen(function* () {
              const found = yield* findRaw(id)
              if (Option.isNone(found)) return yield* new AuditExportNotFoundError()
              const current = yield* expireIfOverdue(found.value, now)
              if (current.status === "approved" && current.approvedScope !== null && current.snapshotAuditId === change.snapshotAuditId) {
                return current
              }
              if (current.status !== "pending") {
                return yield* new AuditExportConflictError({ message: `This export request is already ${current.status}.` })
              }
              const updated = yield* sql`
                UPDATE audit_exports
                SET status = 'approved',
                    approved_scope = ${changeJson},
                    snapshot_audit_id = ${change.snapshotAuditId},
                    snapshot_at = ${snapshotAt},
                    deadline = ${newDeadline},
                    decided_at = ${now},
                    signed_by = ${signer.credentialId},
                    signer_key = ${signerRecord(signer)},
                    nonce = ${nonce},
                    signature = ${signature}
                WHERE id = ${id} AND status = 'pending' AND deadline > ${now}
                RETURNING id
              `.pipe(Effect.orDie)
              if (updated.length !== 1) {
                return yield* new AuditExportConflictError({ message: "This export request changed or expired before approval completed." })
              }
              yield* audit.record({
                kind: "audit_export.approve",
                agentId: current.agentId,
                signer,
                data: {
                  exportId: id,
                  requestingInstanceId: current.instanceId,
                  agents: change.agents,
                  gates: change.gates,
                  kinds: change.kinds,
                  since: change.since,
                  until: change.until,
                  includeDenyReasons: change.includeDenyReasons,
                  snapshotAuditId: change.snapshotAuditId,
                  snapshotAt,
                  change: changeJson,
                },
                signature,
              })
              if (beforeCommitInTx !== undefined) {
                yield* beforeCommitInTx.pipe(Effect.provideService(SqlClient.SqlClient, sql))
              }
              return {
                ...current,
                status: "approved" as const,
                approvedScope: change,
                snapshotAuditId: change.snapshotAuditId,
                snapshotAt,
                deadline: newDeadline,
                decidedAt: now,
              }
            }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
            yield* signals.wake(id)
            return applied
          }),

        deny: (id, passkeyId) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const denied = yield* Effect.gen(function* () {
              const found = yield* findRaw(id)
              if (Option.isNone(found)) return yield* new AuditExportNotFoundError()
              const current = yield* expireIfOverdue(found.value, now)
              if (current.status !== "pending") {
                return yield* new AuditExportConflictError({ message: `This export request is already ${current.status}.` })
              }
              const updated = yield* sql`
                UPDATE audit_exports
                SET status = 'denied', decided_at = ${now}
                WHERE id = ${id} AND status = 'pending' AND deadline > ${now}
                RETURNING id
              `.pipe(Effect.orDie)
              if (updated.length !== 1) {
                return yield* new AuditExportConflictError({ message: "This export request changed before it could be denied." })
              }
              yield* audit.record({
                kind: "audit_export.deny",
                agentId: current.agentId,
                ...(passkeyId === undefined ? {} : { passkeyId }),
                data: { exportId: id },
              })
              return { ...current, status: "denied" as const, decidedAt: now }
            }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
            yield* signals.wake(id)
            return denied
          }),

        withdraw: (id, caller) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const withdrawn = yield* Effect.gen(function* () {
              const found = yield* findRaw(id)
              if (Option.isNone(found) || !exportCreatedBy(found.value, caller)) {
                return yield* new AuditExportNotFoundError()
              }
              const current = yield* expireIfOverdue(found.value, now)
              if (current.status !== "pending" && current.status !== "approved") {
                return yield* new AuditExportConflictError({ message: `Cannot withdraw export ${id}: it is already ${current.status}.` })
              }
              const updated = yield* sql`
                UPDATE audit_exports
                SET status = 'withdrawn'
                WHERE id = ${id} AND status IN ('pending', 'approved')
                RETURNING id
              `.pipe(Effect.orDie)
              if (updated.length !== 1) {
                return yield* new AuditExportConflictError({ message: "This export request changed before it could be withdrawn." })
              }
              yield* audit.record({
                kind: "audit_export.withdraw",
                agentId: current.agentId,
                data: { exportId: id, was: current.status },
              })
              return { ...current, status: "withdrawn" as const }
            }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
            yield* signals.wake(id)
            return withdrawn
          }),

        readPage: ({ id, caller, cursor, limit }) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const found = yield* findRaw(id)
            if (Option.isNone(found) || !exportCreatedBy(found.value, caller)) {
              return yield* new AuditExportNotFoundError()
            }
            const current = yield* expireIfOverdue(found.value, now)
            if (current.status === "collected") {
              return yield* new AuditExportGoneError({ message: "This audit export has already been collected." })
            }
            if (current.status === "expired") {
              return yield* new AuditExportGoneError({ message: "This audit export expired before collection completed." })
            }
            if (current.status === "denied" || current.status === "withdrawn" || current.status === "pending") {
              return yield* new AuditExportGoneError({ message: `This audit export is ${current.status} and cannot be collected.` })
            }
            const scope = current.approvedScope
            const snapshotAuditId = current.snapshotAuditId
            const snapshotAt = current.snapshotAt
            if (scope === null || snapshotAuditId === null || snapshotAt === null) {
              return yield* new AuditExportGoneError({ message: "This audit export has no verified snapshot." })
            }

            let after: { readonly at: number; readonly id: number } | undefined
            if (cursor !== undefined && cursor !== "") {
              const decoded = decodeExportCursor(cursor, id, snapshotAuditId)
              if (Result.isFailure(decoded)) {
                return yield* new AuditExportBadCursorError({ message: decoded.failure })
              }
              after = { at: decoded.success.a, id: decoded.success.i }
            }

            const effectiveLimit = Math.min(Math.max(1, limit ?? auditExportMaxRowsPerPage), auditExportMaxRowsPerPage)
            const matchers = expandedAuditKindMatchers(scope.kinds)
            const kindsSql = sql.or(
              matchers.map((matcher) =>
                matcher.endsWith(".")
                  ? sql`substr(kind, 1, ${matcher.length}) = ${matcher}`
                  : sql`kind = ${matcher}`,
              ),
            )
            // Always re-apply the stored passkey-signed scope on every page.
            const agentsSql =
              scope.agents === "all"
                ? sql`1`
                : sql`agent_id IN ${sql.in(scope.agents)}`
            const gatesSql =
              scope.gates === "all"
                ? sql`1`
                : sql`gate IN ${sql.in(scope.gates)}`
            const sinceSql = scope.since === null ? sql`1` : sql`at >= ${scope.since}`
            const untilSql = sql`at <= ${Math.min(scope.until, snapshotAt)}`
            const cursorSql =
              after === undefined
                ? sql`1`
                : sql`(at > ${after.at} OR (at = ${after.at} AND id > ${after.id}))`

            // Fetch one extra row to detect whether another page exists.
            const rawRows = yield* sql`
              SELECT id, at, kind, gate, agent_id, approval_id, grant_id, data
              FROM audit
              WHERE id <= ${snapshotAuditId}
                AND ${kindsSql}
                AND ${agentsSql}
                AND ${gatesSql}
                AND ${sinceSql}
                AND ${untilSql}
                AND ${cursorSql}
              ORDER BY at ASC, id ASC
              LIMIT ${effectiveLimit + 1}
            `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(AuditQueryRow))), Effect.orDie)

            const projected = rawRows.flatMap((r: RawAuditRow) => {
              const row = projectAuditRow(r, scope.includeDenyReasons)
              return row === undefined ? [] : [row]
            })
            const packed = packExportPage(projected, effectiveLimit)
            const lastRow = packed.rows.at(-1)
            const hasMore = packed.hasMoreByLimit || (rawRows.length > effectiveLimit && packed.rows.length > 0 && lastRow !== undefined && rawRows.some((r) => r.at > lastRow.at || (r.at === lastRow.at && r.id > lastRow.id)))
            const next =
              hasMore && lastRow !== undefined
                ? encodeExportCursor({ e: id, s: snapshotAuditId, a: lastRow.at, i: lastRow.id })
                : null

            if (next === null) {
              const updatedCount = yield* Effect.gen(function* () {
                const updated = yield* sql`
                  UPDATE audit_exports
                  SET status = 'collected',
                      collected_at = ${now},
                      collected_rows = COALESCE(collected_rows, 0) + ${packed.rows.length}
                  WHERE id = ${id} AND status = 'approved'
                  RETURNING id
                `.pipe(Effect.orDie)
                if (updated.length !== 1) return 0
                yield* audit.record({
                  kind: "audit_export.collect",
                  agentId: current.agentId,
                  data: { exportId: id, rows: packed.rows.length, bytes: packed.bytes, snapshotAuditId },
                })
                return 1
              }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
              if (updatedCount !== 1) {
                return yield* new AuditExportGoneError({ message: "This audit export was already collected." })
              }
            } else {
              yield* sql`
                UPDATE audit_exports
                SET collected_rows = COALESCE(collected_rows, 0) + ${packed.rows.length}
                WHERE id = ${id} AND status = 'approved'
              `.pipe(Effect.asVoid, Effect.orDie)
            }

            return {
              exportId: id,
              snapshotAt,
              rows: packed.rows,
              next,
              collected: next === null,
            } satisfies AuditExportPage
          }),
      })
    }),
  )
}
