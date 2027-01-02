/**
 * Quarantined approval and bundle communication service.
 *
 * Security invariants:
 * - Plain text only; bidirectional `secretShape` and link/fragment checks
 *   return HTTP 422 before persistence.
 * - Message and note text are NEVER written to `audit_log`, telemetry, or
 *   Vault signing records.
 * - Reply push notifications emit pure gate-owned text only
 *   (`"<agent> replied on <summary>"`); intermediate ACKs emit zero pushes.
 * - Messages are stamped `resolved_at` when an item finishes and purged 30 days
 *   later.
 */
import {
  type ApprovalMessage,
  type CommsErrorCode,
  clampAckTimeoutSeconds,
  clampReplyTimeoutSeconds,
  defaultOrgMaxReplyTimeoutSeconds,
  defaultReplyTimeoutSeconds,
  formatAgentText,
  isLegalTurnTransition,
  maxAgentReplyLength,
  maxAskQuestionLength,
  maxAskTurnsPerItem,
  messageRetentionAfterEndMs,
  pendingTtlMs,
  quoteSuppliedText,
  refreshedConversationDeadline,
  revealInvisible,
  stagedNoteTokenPattern,
  stagedNoteTtlMs,
  type TurnState,
  validateCommsText,
} from "@scro/core"
import { Clock, Deferred, Effect, Option, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { waitingId } from "../../lib/waiting-api"
import { randomBase64Url } from "../crypto"
import { ApiError } from "../http"
import { Notifier } from "../notify/notifier"
import { awaitUntilWallClock } from "../wall-clock"
import { ApprovalSignals } from "./signals"

export type CommsTargetKind = "approval" | "bundle_proposal" | "bundle_activation"

export interface CommsSnapshot {
  readonly turnState: TurnState
  readonly turnCount: number
  readonly turnDeadline: number | null
  readonly questionDeliveredAt: number | null
  readonly agentNote: string | null
  readonly replyTimeoutMs: number | null
  readonly interactive: boolean
  readonly question: string | null
  readonly reply: string | null
  readonly messages: ReadonlyArray<ApprovalMessage>
}

export class CommsValidationError extends Schema.TaggedError<CommsValidationError>()("CommsValidationError", {
  status: Schema.Int,
  code: Schema.String,
  message: Schema.String,
}) {}

const targetTable = (kind: CommsTargetKind): "approvals" | "grant_bundle_proposals" | "grant_bundle_activations" => {
  switch (kind) {
    case "approval":
      return "approvals"
    case "bundle_proposal":
      return "grant_bundle_proposals"
    case "bundle_activation":
      return "grant_bundle_activations"
  }
}

const MsgRow = Schema.Struct({
  id: Schema.String,
  kind: Schema.Literals(["question", "reply", "note"]),
  text: Schema.String,
  reply_id: Schema.NullOr(Schema.String),
  created_at: Schema.Number,
})

const TargetRow = Schema.Struct({
  id: Schema.String,
  agent_id: Schema.String,
  instance_id: Schema.NullOr(Schema.String),
  status: Schema.String,
  created_at: Schema.Number,
  deadline: Schema.NullOr(Schema.Number),
  turn_state: Schema.Literals(["waiting_for_person", "waiting_for_agent", "replied", "timed_out"]),
  turn_count: Schema.Number,
  turn_deadline: Schema.NullOr(Schema.Number),
  question_delivered_at: Schema.NullOr(Schema.Number),
  reply_timeout_ms: Schema.NullOr(Schema.Number),
})

const ApprovalMetaRow = Schema.Struct({
  ...TargetRow.fields,
  agent_note: Schema.NullOr(Schema.String),
  hold_millis: Schema.NullOr(Schema.Number),
})

const StagedNoteRow = Schema.Struct({
  token: Schema.String,
  agent_id: Schema.String,
  instance_id: Schema.NullOr(Schema.String),
  note: Schema.String,
  expires_at: Schema.Number,
})

const toApiError = (err: CommsValidationError): ApiError =>
  new ApiError({ status: err.status, message: err.message })

export const commsJsonError = (err: CommsValidationError): Response =>
  Response.json({ error: err.message, code: err.code }, { status: err.status, headers: { "cache-control": "no-store" } })

const failValidation = (code: CommsErrorCode, message: string, status = 422) =>
  new CommsValidationError({ status, code, message })

/** Lists pending approval IDs belonging to the same `(agentId, instanceId)` session. */
export const listSessionPendingIds = (
  agentId: string,
  instanceId: string | null,
  excludeId?: string,
): Effect.Effect<ReadonlyArray<string>, never, SqlClient.SqlClient> =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const rows = yield* sql`
      SELECT id FROM approvals
      WHERE status = 'pending'
        AND agent_id = ${agentId.toLowerCase()}
        AND instance_id IS ${instanceId}
      ORDER BY created_at, id
    `.pipe(
      Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ id: Schema.String })))),
      Effect.orDie,
    )
    return excludeId === undefined ? rows.map((r) => r.id) : rows.filter((r) => r.id !== excludeId).map((r) => r.id)
  })

/** Reads the effective comms settings directly from `person_settings` (avoids importing `person-settings` -> `vault/http`). */
export const readCommsSettings = Effect.gen(function* () {
  const sqlOpt = yield* Effect.serviceOption(SqlClient.SqlClient)
  if (Option.isNone(sqlOpt)) {
    return {
      agentNoteMaxChars: 500,
      defaultReplyTimeoutSeconds,
      orgMaxReplyTimeoutSeconds: defaultOrgMaxReplyTimeoutSeconds,
    }
  }
  const sql = sqlOpt.value
  const rows = yield* sql<{
    readonly agent_note_max_chars: number
    readonly default_reply_timeout_seconds: number
    readonly org_max_reply_timeout_seconds: number
  }>`
    SELECT agent_note_max_chars, default_reply_timeout_seconds, org_max_reply_timeout_seconds
    FROM person_settings WHERE principal_id = 'owner'
  `.pipe(Effect.orElseSucceed(() => []))
  const row = rows[0]
  if (row === undefined) {
    return {
      agentNoteMaxChars: 500,
      defaultReplyTimeoutSeconds,
      orgMaxReplyTimeoutSeconds: defaultOrgMaxReplyTimeoutSeconds,
    }
  }
  return {
    agentNoteMaxChars: row.agent_note_max_chars,
    defaultReplyTimeoutSeconds: row.default_reply_timeout_seconds,
    orgMaxReplyTimeoutSeconds: row.org_max_reply_timeout_seconds,
  }
})

/** Transitions any `waiting_for_agent` items past `turn_deadline` to `timed_out` (items stay `pending`). */
export const expireTimedOutTurns = (now: number) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    for (const table of ["approvals", "grant_bundle_proposals", "grant_bundle_activations"] as const) {
      yield* sql`
        UPDATE ${sql.literal(table)}
        SET turn_state = 'timed_out'
        WHERE status = 'pending'
          AND turn_state = 'waiting_for_agent'
          AND turn_deadline IS NOT NULL
          AND turn_deadline <= ${now}
      `.pipe(Effect.orDie)
    }
  })

/** Maximum active staged note tokens allowed per `(agentId, instanceId)` session. */
export const maxStagedNotesPerSession = 32
/** Defensive limit on messages read for a single approval or bundle snapshot. */
const maxSnapshotMessages = 200

/** Extends `Pending.extendedUntil` inside the serialized `approvals.state` JSON if still `Pending`. */
const extendPendingStateJson = (stateJson: string, nextDeadline: number): string | null => {
  try {
    const parsed: unknown = JSON.parse(stateJson)
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null
    if (!("_tag" in parsed) || parsed._tag !== "Pending") return null
    return JSON.stringify({ ...parsed, extendedUntil: nextDeadline })
  } catch {
    return null
  }
}

/** Stamps `resolved_at` on messages of ended items and purges messages and `agent_note` older than 30 days. */
export const purgeExpiredComms = (now: number) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    yield* sql`DELETE FROM staged_agent_notes WHERE expires_at <= ${now}`.pipe(Effect.orDie)
    yield* sql`
      UPDATE approval_messages SET resolved_at = ${now}
      WHERE resolved_at IS NULL AND (
        (target_kind = 'approval' AND EXISTS (
          SELECT 1 FROM approvals a WHERE a.id = approval_messages.target_id AND a.status != 'pending'
        )) OR
        (target_kind = 'bundle_proposal' AND EXISTS (
          SELECT 1 FROM grant_bundle_proposals p WHERE p.id = approval_messages.target_id AND p.status != 'pending'
        )) OR
        (target_kind = 'bundle_activation' AND EXISTS (
          SELECT 1 FROM grant_bundle_activations b WHERE b.id = approval_messages.target_id AND b.status != 'pending'
        ))
      )
    `.pipe(Effect.orDie)
    const cutoff = now - messageRetentionAfterEndMs
    // Clear `approvals.agent_note` for ended approvals past the 30-day retention window
    // (using message `resolved_at` when present, else falling back to COALESCE(deadline, approved_at, created_at)).
    yield* sql`
      UPDATE approvals
      SET agent_note = NULL
      WHERE status != 'pending'
        AND agent_note IS NOT NULL
        AND (
          EXISTS (
            SELECT 1 FROM approval_messages m
            WHERE m.target_kind = 'approval'
              AND m.target_id = approvals.id
              AND m.resolved_at IS NOT NULL
              AND m.resolved_at <= ${cutoff}
          )
          OR COALESCE(deadline, approved_at, created_at) <= ${cutoff}
        )
    `.pipe(Effect.orDie)
    yield* sql`DELETE FROM approval_messages WHERE resolved_at IS NOT NULL AND resolved_at <= ${cutoff}`.pipe(Effect.orDie)
  })

/** Stages a creation-time agent note (`ntk_...`, 60s TTL) for direct non-forwarder CONNECT fallback. */
export const stageAgentNote = (input: {
  readonly agentId: string
  readonly instanceId: string | null
  readonly note: string
}) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const now = yield* Clock.currentTimeMillis
    const settings = yield* readCommsSettings
    const validated = validateCommsText(input.note, {
      direction: "agent",
      kind: "note",
      maxChars: settings.agentNoteMaxChars,
    })
    if (!validated.ok) return yield* failValidation(validated.code, validated.message)
    const token = `ntk_${yield* randomBase64Url(16)}`
    const expiresAt = now + stagedNoteTtlMs
    const agent = input.agentId.toLowerCase()
    const inserted = yield* Effect.gen(function* () {
      yield* sql`DELETE FROM staged_agent_notes WHERE expires_at <= ${now}`
      const counts = yield* sql`
        SELECT COUNT(*) AS cnt FROM staged_agent_notes
        WHERE agent_id = ${agent} AND instance_id IS ${input.instanceId}
      `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ cnt: Schema.Number })))))
      if ((counts[0]?.cnt ?? 0) >= maxStagedNotesPerSession) {
        return false
      }
      yield* sql`
        INSERT INTO staged_agent_notes (token, agent_id, instance_id, note, created_at, expires_at)
        VALUES (${token}, ${agent}, ${input.instanceId}, ${validated.text}, ${now}, ${expiresAt})
      `
      return true
    }).pipe(sql.withTransaction, Effect.orDie)
    if (!inserted) {
      return yield* new CommsValidationError({
        status: 429,
        code: "staged_note_cap",
        message: "Too many active staged notes for this session.",
      })
    }
    return { token, expiresAt: new Date(expiresAt).toISOString() }
  })

/**
 * Resolves an incoming `agent_note` on `/v1/authorize` (either inline text or a
 * staged `ntk_...` token scoped strictly to `(agentId, instanceId)`).
 * Never fails the authorize call itself: disabled or invalid notes drop cleanly
 * with a warning code (`X-Scro-Warning`).
 */
export const resolveIncomingAgentNote = (input: {
  readonly agentId: string
  readonly instanceId: string | null
  readonly rawNote: string | undefined
}): Effect.Effect<{ readonly note: string | null; readonly warning?: string }, never, SqlClient.SqlClient> =>
  Effect.gen(function* () {
    if (input.rawNote === undefined || input.rawNote === "") return { note: null }
    const settings = yield* readCommsSettings
    if (settings.agentNoteMaxChars <= 0) {
      return { note: null, warning: "agent_notes_disabled" }
    }
    const sql = yield* SqlClient.SqlClient
    const now = yield* Clock.currentTimeMillis
    let text = input.rawNote
    if (stagedNoteTokenPattern.test(text)) {
      const rows = yield* sql`
        DELETE FROM staged_agent_notes
        WHERE token = ${text}
          AND agent_id = ${input.agentId.toLowerCase()}
          AND instance_id IS ${input.instanceId}
          AND expires_at > ${now}
        RETURNING token, agent_id, instance_id, note, expires_at
      `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(StagedNoteRow))), Effect.orDie)
      const hit = rows[0]
      if (hit === undefined) return { note: null, warning: "staged_note_not_found" }
      text = hit.note
    }
    const validated = validateCommsText(text, {
      direction: "agent",
      kind: "note",
      maxChars: settings.agentNoteMaxChars,
    })
    if (!validated.ok) return { note: null, warning: validated.code }
    return { note: validated.text }
  })

/** Records creation-time note and timeout metadata on a freshly created approval row. */
export const recordApprovalCreateComms = (input: {
  readonly approvalId: string
  readonly agentNote: string | null
  readonly replyTimeoutMs: number | null
  readonly holdMillis: number | null
  readonly now: number
}) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    yield* sql`
      UPDATE approvals
      SET agent_note = ${input.agentNote},
          reply_timeout_ms = ${input.replyTimeoutMs},
          hold_millis = ${input.holdMillis}
      WHERE id = ${input.approvalId}
    `.pipe(Effect.orDie)
    if (input.agentNote !== null) {
      const msgId = `msg_${yield* randomBase64Url(12)}`
      yield* sql`
        INSERT INTO approval_messages (id, target_kind, target_id, kind, text, created_at)
        VALUES (${msgId}, 'approval', ${input.approvalId}, 'note', ${input.agentNote}, ${input.now})
      `.pipe(Effect.orDie)
    }
  })

/** Attaches a write-once creation-time note via `POST /v1/agent/approvals/{id}/note`. */
export const attachAgentNote = (input: {
  readonly approvalId: string
  readonly agentId: string
  readonly instanceId: string | null
  readonly note: string
}) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const now = yield* Clock.currentTimeMillis
    const settings = yield* readCommsSettings
    const validated = validateCommsText(input.note, {
      direction: "agent",
      kind: "note",
      maxChars: settings.agentNoteMaxChars,
    })
    if (!validated.ok) return yield* failValidation(validated.code, validated.message)
    const msgId = `msg_${yield* randomBase64Url(12)}`
    const outcome = yield* Effect.gen(function* () {
      const rows = yield* sql`
        SELECT id, agent_id, instance_id, status, created_at, deadline, turn_state, turn_count, turn_deadline, question_delivered_at, reply_timeout_ms, agent_note, hold_millis
        FROM approvals WHERE id = ${input.approvalId} LIMIT 1
      `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(ApprovalMetaRow))))
      const row = rows[0]
      if (row === undefined || row.agent_id !== input.agentId.toLowerCase() || row.instance_id !== input.instanceId) {
        return "not_found" as const
      }
      if (row.status !== "pending" || (row.deadline !== null && row.deadline <= now)) return "not_pending" as const
      if (row.agent_note !== null) return "already_set" as const
      const updated = yield* sql`
        UPDATE approvals SET agent_note = ${validated.text}
        WHERE id = ${input.approvalId}
          AND status = 'pending'
          AND (deadline IS NULL OR deadline > ${now})
          AND agent_note IS NULL
        RETURNING id
      `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ id: Schema.String })))))
      if (updated.length !== 1) return "already_set" as const
      yield* sql`
        INSERT INTO approval_messages (id, target_kind, target_id, kind, text, created_at)
        VALUES (${msgId}, 'approval', ${input.approvalId}, 'note', ${validated.text}, ${now})
      `
      return "ok" as const
    }).pipe(sql.withTransaction, Effect.orDie)
    if (outcome === "not_found") {
      return yield* new CommsValidationError({ status: 404, code: "not_found", message: "No such approval for this agent." })
    }
    if (outcome === "not_pending") {
      return yield* failValidation("not_pending", "This approval is no longer pending.", 409)
    }
    if (outcome === "already_set") {
      return yield* new CommsValidationError({ status: 409, code: "note_already_set", message: "This approval already has an agent note." })
    }
    const signals = yield* Effect.serviceOption(ApprovalSignals)
    if (Option.isSome(signals)) yield* signals.value.emitWaiting
    return { ok: true, agentNote: formatAgentText(validated.text) }
  })

/** Reads the full comms snapshot for an approval or bundle (with invisible chars revealed on agent text). */
export const readCommsSnapshot = (
  targetKind: CommsTargetKind,
  targetId: string,
): Effect.Effect<CommsSnapshot, never, SqlClient.SqlClient> =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const now = yield* Clock.currentTimeMillis
    yield* expireTimedOutTurns(now)
    const settings = yield* readCommsSettings
    const table = targetTable(targetKind)
    const targetRows =
      targetKind === "approval"
        ? yield* sql`
            SELECT id, agent_id, instance_id, status, created_at, deadline, turn_state, turn_count, turn_deadline, question_delivered_at, reply_timeout_ms, agent_note, hold_millis
            FROM approvals WHERE id = ${targetId} LIMIT 1
          `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(ApprovalMetaRow))), Effect.orDie)
        : yield* sql`
            SELECT id, agent_id, instance_id, status, created_at, deadline, turn_state, turn_count, turn_deadline, question_delivered_at, reply_timeout_ms
            FROM ${sql.literal(table)} WHERE id = ${targetId} LIMIT 1
          `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(TargetRow))), Effect.orDie)
    const row = targetRows[0]
    if (row === undefined) {
      return {
        turnState: "waiting_for_person",
        turnCount: 0,
        turnDeadline: null,
        questionDeliveredAt: null,
        agentNote: null,
        replyTimeoutMs: null,
        interactive: settings.defaultReplyTimeoutSeconds > 0,
        question: null,
        reply: null,
        messages: [],
      }
    }
    const msgRows = yield* sql`
      SELECT id, kind, text, reply_id, created_at
      FROM approval_messages
      WHERE target_kind = ${targetKind} AND target_id = ${targetId}
      ORDER BY created_at ASC, rowid ASC
      LIMIT ${maxSnapshotMessages}
    `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(MsgRow))), Effect.orDie)
    const messages: ReadonlyArray<ApprovalMessage> = msgRows.map((m) => ({
      id: m.id,
      kind: m.kind,
      text: m.kind === "question" ? m.text : formatAgentText(m.text),
      createdAt: m.created_at,
      replyId: m.reply_id,
    }))
    const rawNote = "agent_note" in row && typeof row.agent_note === "string" ? row.agent_note : null
    const latestQuestion = [...messages].reverse().find((m) => m.kind === "question")?.text ?? null
    const latestReply = [...messages].reverse().find((m) => m.kind === "reply")?.text ?? null
    const effectiveReplyMs =
      row.reply_timeout_ms ??
      clampReplyTimeoutSeconds(undefined, settings.defaultReplyTimeoutSeconds, settings.orgMaxReplyTimeoutSeconds) * 1000
    return {
      turnState: row.turn_state,
      turnCount: row.turn_count,
      turnDeadline: row.turn_deadline,
      questionDeliveredAt: row.question_delivered_at,
      agentNote: settings.agentNoteMaxChars > 0 && rawNote !== null ? formatAgentText(rawNote) : null,
      replyTimeoutMs: row.reply_timeout_ms,
      interactive: effectiveReplyMs > 0,
      question: latestQuestion,
      reply: latestReply,
      messages,
    }
  })

/** Stamps `question_delivered_at` when Gate delivers a pending question to the agent. */
export const stampQuestionDelivered = (targetKind: CommsTargetKind, targetId: string) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const now = yield* Clock.currentTimeMillis
    const table = targetTable(targetKind)
    const updated = yield* sql`
      UPDATE ${sql.literal(table)}
      SET question_delivered_at = ${now}
      WHERE id = ${targetId}
        AND status = 'pending'
        AND turn_state = 'waiting_for_agent'
        AND question_delivered_at IS NULL
      RETURNING id
    `.pipe(
      Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ id: Schema.String })))),
      Effect.orDie,
    )
    if (updated.length === 1) {
      const signals = yield* Effect.serviceOption(ApprovalSignals)
      if (Option.isSome(signals)) yield* signals.value.emitWaiting
    }
  })

/**
 * Person sends `Ask agent` on a pending approval or whole bundle.
 * Releases ALL concurrently held proxy/CLI holds on `(agentId, instanceId)`
 * without changing sibling `turn_state` values, and refreshes `deadline`.
 */
export const personAsk = (input: {
  readonly targetKind: CommsTargetKind
  readonly targetId: string
  readonly text: string
}) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const now = yield* Clock.currentTimeMillis
    const settings = yield* readCommsSettings
    const validated = validateCommsText(input.text, {
      direction: "human",
      kind: "question",
      maxChars: maxAskQuestionLength,
    })
    if (!validated.ok) return yield* failValidation(validated.code, validated.message)
    const table = targetTable(input.targetKind)
    const msgId = `msg_${yield* randomBase64Url(12)}`
    const txResult = yield* Effect.gen(function* () {
      yield* sql`
        UPDATE ${sql.literal(table)}
        SET turn_state = 'timed_out'
        WHERE id = ${input.targetId}
          AND status = 'pending'
          AND turn_state = 'waiting_for_agent'
          AND turn_deadline IS NOT NULL
          AND turn_deadline <= ${now}
      `
      const rows = yield* sql`
        SELECT id, agent_id, instance_id, status, created_at, deadline, turn_state, turn_count, turn_deadline, question_delivered_at, reply_timeout_ms
        FROM ${sql.literal(table)} WHERE id = ${input.targetId} LIMIT 1
      `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(TargetRow))))
      const row = rows[0]
      if (row === undefined) return { kind: "err" as const, status: 404, code: "not_found", message: "Item not found." }
      if (row.status !== "pending" || (row.deadline !== null && row.deadline <= now)) {
        return { kind: "err" as const, status: 409, code: "not_pending", message: "This item is no longer pending." }
      }
      if (!isLegalTurnTransition(row.turn_state, "ask")) {
        return { kind: "err" as const, status: 409, code: "already_waiting", message: "Already waiting for the agent to reply." }
      }
      const effectiveReplyMs =
        row.reply_timeout_ms ??
        clampReplyTimeoutSeconds(undefined, settings.defaultReplyTimeoutSeconds, settings.orgMaxReplyTimeoutSeconds) * 1000
      if (effectiveReplyMs <= 0) {
        return { kind: "err" as const, status: 422, code: "non_interactive", message: "This job is non-interactive (replyTimeout = 0s)." }
      }
      if (row.turn_count >= maxAskTurnsPerItem) {
        return {
          kind: "err" as const,
          status: 409,
          code: "max_turns_reached",
          message: `Maximum of ${maxAskTurnsPerItem} questions reached on this item.`,
        }
      }
      const nextDeadline = refreshedConversationDeadline(row.created_at, row.deadline, now, pendingTtlMs)
      const turnDeadline = now + effectiveReplyMs
      const updated =
        input.targetKind === "approval"
          ? yield* Effect.gen(function* () {
              const stateRows = yield* sql`
                SELECT state FROM approvals WHERE id = ${input.targetId} AND status = 'pending' LIMIT 1
              `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ state: Schema.String })))))
              const nextState = stateRows[0] === undefined ? null : extendPendingStateJson(stateRows[0].state, nextDeadline)
              if (nextState === null) return []
              return yield* sql`
                UPDATE approvals
                SET turn_state = 'waiting_for_agent',
                    turn_count = turn_count + 1,
                    turn_deadline = ${turnDeadline},
                    question_delivered_at = NULL,
                    deadline = ${nextDeadline},
                    state = ${nextState}
                WHERE id = ${input.targetId}
                  AND status = 'pending'
                  AND (deadline IS NULL OR deadline > ${now})
                  AND turn_state IN ('waiting_for_person', 'replied', 'timed_out')
                  AND turn_count < ${maxAskTurnsPerItem}
                RETURNING id
              `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ id: Schema.String })))))
            })
          : yield* sql`
              UPDATE ${sql.literal(table)}
              SET turn_state = 'waiting_for_agent',
                  turn_count = turn_count + 1,
                  turn_deadline = ${turnDeadline},
                  question_delivered_at = NULL,
                  deadline = ${nextDeadline}
              WHERE id = ${input.targetId}
                AND status = 'pending'
                AND (deadline IS NULL OR deadline > ${now})
                AND turn_state IN ('waiting_for_person', 'replied', 'timed_out')
                AND turn_count < ${maxAskTurnsPerItem}
              RETURNING id
            `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ id: Schema.String })))))
      if (updated.length !== 1) {
        return { kind: "err" as const, status: 409, code: "conflict", message: "Item state changed before the question could be sent." }
      }
      yield* sql`
        INSERT INTO approval_messages (id, target_kind, target_id, kind, text, created_at)
        VALUES (${msgId}, ${input.targetKind}, ${input.targetId}, 'question', ${validated.text}, ${now})
      `
      return {
        kind: "ok" as const,
        agentId: row.agent_id,
        instanceId: row.instance_id,
        turnCount: row.turn_count + 1,
        turnDeadline,
        deadline: nextDeadline,
      }
    }).pipe(sql.withTransaction, Effect.orDie)

    if (txResult.kind === "err") {
      return yield* new CommsValidationError({ status: txResult.status, code: txResult.code, message: txResult.message })
    }

    const signals = yield* ApprovalSignals
    // Invisible backend session-hold release breaks parallel tool-call deadlocks with zero UI checkbox.
    yield* signals.releaseSessionHolds(txResult.agentId, txResult.instanceId)
    yield* signals.wake(input.targetId)
    return {
      ok: true,
      turnState: "waiting_for_agent" as const,
      turnCount: txResult.turnCount,
      turnDeadline: txResult.turnDeadline,
      deadline: txResult.deadline,
      question: validated.text,
    }
  })

/** Person cancels an active `Ask agent` wait, returning the item to `waiting_for_person`. */
export const personCancelAsk = (input: {
  readonly targetKind: CommsTargetKind
  readonly targetId: string
}) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const now = yield* Clock.currentTimeMillis
    const table = targetTable(input.targetKind)
    const txResult = yield* Effect.gen(function* () {
      const rows = yield* sql`
        SELECT id, status, deadline, turn_state FROM ${sql.literal(table)} WHERE id = ${input.targetId} LIMIT 1
      `.pipe(
        Effect.flatMap(
          Schema.decodeUnknownEffect(
            Schema.Array(
              Schema.Struct({
                id: Schema.String,
                status: Schema.String,
                deadline: Schema.NullOr(Schema.Number),
                turn_state: Schema.Literals(["waiting_for_person", "waiting_for_agent", "replied", "timed_out"]),
              }),
            ),
          ),
        ),
      )
      const row = rows[0]
      if (row === undefined) return "not_found" as const
      if (row.status !== "pending" || (row.deadline !== null && row.deadline <= now)) return "not_pending" as const
      if (!isLegalTurnTransition(row.turn_state, "cancel")) return "not_waiting" as const
      const updated = yield* sql`
        UPDATE ${sql.literal(table)}
        SET turn_state = 'waiting_for_person',
            turn_deadline = NULL
        WHERE id = ${input.targetId}
          AND status = 'pending'
          AND (deadline IS NULL OR deadline > ${now})
          AND turn_state = 'waiting_for_agent'
        RETURNING id
      `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ id: Schema.String })))))
      return updated.length === 1 ? ("ok" as const) : ("not_waiting" as const)
    }).pipe(sql.withTransaction, Effect.orDie)
    if (txResult === "not_found") {
      return yield* new CommsValidationError({ status: 404, code: "not_found", message: "Pending item not found." })
    }
    if (txResult === "not_pending") {
      return yield* failValidation("not_pending", "This item is no longer pending.", 409)
    }
    if (txResult === "not_waiting") {
      return yield* failValidation("not_waiting_for_agent", "No active question to cancel.", 409)
    }
    const signals = yield* ApprovalSignals
    yield* signals.wake(input.targetId)
    return { ok: true, turnState: "waiting_for_person" as const }
  })

/** Agent acknowledges a question to extend its working deadline. Emits ZERO push notifications. */
export const agentAck = (input: {
  readonly targetKind: CommsTargetKind
  readonly targetId: string
  readonly agentId: string
  readonly instanceId: string | null
  readonly timeoutSeconds?: number | undefined
}) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const now = yield* Clock.currentTimeMillis
    const settings = yield* readCommsSettings
    const table = targetTable(input.targetKind)
    const clampedSec = clampAckTimeoutSeconds(
      input.timeoutSeconds,
      settings.defaultReplyTimeoutSeconds > 0 ? settings.defaultReplyTimeoutSeconds : 45,
      settings.orgMaxReplyTimeoutSeconds > 0 ? settings.orgMaxReplyTimeoutSeconds : 300,
    )
    const turnDeadline = now + clampedSec * 1000
    const txResult = yield* Effect.gen(function* () {
      const rows = yield* sql`
        SELECT id, agent_id, instance_id, status, created_at, deadline, turn_state, turn_count, turn_deadline, question_delivered_at, reply_timeout_ms
        FROM ${sql.literal(table)} WHERE id = ${input.targetId} LIMIT 1
      `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(TargetRow))))
      const row = rows[0]
      if (row === undefined || row.agent_id !== input.agentId.toLowerCase() || row.instance_id !== input.instanceId) {
        return "not_found" as const
      }
      if (row.status !== "pending" || (row.deadline !== null && row.deadline <= now)) return "not_pending" as const
      if (row.turn_state !== "waiting_for_agent") return "not_waiting" as const
      if (row.turn_deadline !== null && row.turn_deadline <= now) {
        yield* sql`
          UPDATE ${sql.literal(table)}
          SET turn_state = 'timed_out'
          WHERE id = ${input.targetId}
            AND status = 'pending'
            AND turn_state = 'waiting_for_agent'
            AND turn_deadline IS NOT NULL
            AND turn_deadline <= ${now}
        `
        return "timed_out" as const
      }
      const updated = yield* sql`
        UPDATE ${sql.literal(table)}
        SET turn_deadline = ${turnDeadline},
            question_delivered_at = COALESCE(question_delivered_at, ${now})
        WHERE id = ${input.targetId}
          AND status = 'pending'
          AND (deadline IS NULL OR deadline > ${now})
          AND turn_state = 'waiting_for_agent'
          AND (turn_deadline IS NULL OR turn_deadline > ${now})
        RETURNING id
      `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ id: Schema.String })))))
      return updated.length === 1 ? ("ok" as const) : ("not_waiting" as const)
    }).pipe(sql.withTransaction, Effect.orDie)
    if (txResult === "not_found") {
      return yield* new CommsValidationError({ status: 404, code: "not_found", message: "No such item for this agent." })
    }
    if (txResult === "not_pending") {
      return yield* failValidation("not_pending", "This item is no longer pending.", 409)
    }
    if (txResult === "timed_out") {
      return yield* failValidation("not_waiting_for_agent", "The question deadline has passed.", 409)
    }
    if (txResult === "not_waiting") {
      return yield* failValidation("not_waiting_for_agent", "No active question is waiting for an acknowledgment.", 409)
    }
    const signals = yield* ApprovalSignals
    yield* signals.emitWaiting
    return {
      ok: true as const,
      status: "pending" as const,
      turn_state: "waiting_for_agent" as const,
      turnState: "waiting_for_agent" as const,
      turn_deadline: turnDeadline,
      turnDeadline,
      timeoutSeconds: clampedSec,
    }
  })

/**
 * Agent posts a solicited reply (idempotent on `replyId`), transitions
 * `turn_state = 'replied'`, refreshes both `approvals.state` JSON and
 * `deadline` column atomically, emits a pure sanitized gate-owned push
 * notification, and returns whether this call created a new reply.
 */
export const commitAgentReply = (input: {
  readonly targetKind: CommsTargetKind
  readonly targetId: string
  readonly agentId: string
  readonly instanceId: string | null
  readonly replyId: string
  readonly message: string
  readonly summary: string
  readonly openUrl: string
}) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const now = yield* Clock.currentTimeMillis
    const validated = validateCommsText(input.message, {
      direction: "agent",
      kind: "reply",
      maxChars: maxAgentReplyLength,
    })
    if (!validated.ok) return yield* failValidation(validated.code, validated.message)
    const table = targetTable(input.targetKind)
    const msgId = `msg_${yield* randomBase64Url(12)}`
    const txResult = yield* Effect.gen(function* () {
      const rows = yield* sql`
        SELECT id, agent_id, instance_id, status, created_at, deadline, turn_state, turn_count, turn_deadline, question_delivered_at, reply_timeout_ms
        FROM ${sql.literal(table)} WHERE id = ${input.targetId} LIMIT 1
      `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(TargetRow))))
      const row = rows[0]
      if (row === undefined || row.agent_id !== input.agentId.toLowerCase() || row.instance_id !== input.instanceId) {
        return { kind: "err" as const, status: 404, code: "not_found", message: "No such item for this agent." }
      }
      if (row.status !== "pending" || (row.deadline !== null && row.deadline <= now)) {
        return { kind: "err" as const, status: 409, code: "not_pending", message: "This item is no longer pending." }
      }

      // Idempotency check on (target_kind, target_id, reply_id) inside the transaction.
      const existingRows = yield* sql`
        SELECT id, kind, text, reply_id, created_at FROM approval_messages
        WHERE target_kind = ${input.targetKind} AND target_id = ${input.targetId} AND reply_id = ${input.replyId}
        LIMIT 1
      `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(MsgRow))))
      if (existingRows.length > 0) {
        return {
          kind: "existing" as const,
          reply: formatAgentText(existingRows[0]?.text ?? validated.text),
          deadline: row.deadline,
        }
      }

      if (!isLegalTurnTransition(row.turn_state, "reply")) {
        return {
          kind: "err" as const,
          status: 409,
          code: "not_waiting_for_agent",
          message: "No active question is waiting for a reply.",
        }
      }

      const nextDeadline = refreshedConversationDeadline(row.created_at, row.deadline, now, pendingTtlMs)
      // Run guarded UPDATE BEFORE INSERT so a lost race never leaves an orphan reply row.
      const updated =
        input.targetKind === "approval"
          ? yield* Effect.gen(function* () {
              const stateRows = yield* sql`
                SELECT state FROM approvals
                WHERE id = ${input.targetId}
                  AND status = 'pending'
                  AND (deadline IS NULL OR deadline > ${now})
                LIMIT 1
              `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ state: Schema.String })))))
              const nextState = stateRows[0] === undefined ? null : extendPendingStateJson(stateRows[0].state, nextDeadline)
              if (nextState === null) return []
              return yield* sql`
                UPDATE approvals
                SET turn_state = 'replied',
                    turn_deadline = NULL,
                    deadline = ${nextDeadline},
                    state = ${nextState}
                WHERE id = ${input.targetId}
                  AND status = 'pending'
                  AND (deadline IS NULL OR deadline > ${now})
                  AND turn_state IN ('waiting_for_agent', 'timed_out')
                RETURNING id
              `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ id: Schema.String })))))
            })
          : yield* sql`
              UPDATE ${sql.literal(table)}
              SET turn_state = 'replied',
                  turn_deadline = NULL,
                  deadline = ${nextDeadline}
              WHERE id = ${input.targetId}
                AND status = 'pending'
                AND (deadline IS NULL OR deadline > ${now})
                AND turn_state IN ('waiting_for_agent', 'timed_out')
              RETURNING id
            `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ id: Schema.String })))))
      if (updated.length !== 1) {
        const raced = yield* sql`
          SELECT id, kind, text, reply_id, created_at FROM approval_messages
          WHERE target_kind = ${input.targetKind} AND target_id = ${input.targetId} AND reply_id = ${input.replyId}
          LIMIT 1
        `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(MsgRow))))
        if (raced.length > 0) {
          return {
            kind: "existing" as const,
            reply: formatAgentText(raced[0]?.text ?? validated.text),
            deadline: row.deadline,
          }
        }
        return { kind: "err" as const, status: 409, code: "not_waiting_for_agent", message: "Item state changed before the reply could be committed." }
      }
      const inserted = yield* sql`
        INSERT INTO approval_messages (id, target_kind, target_id, kind, text, reply_id, created_at)
        VALUES (${msgId}, ${input.targetKind}, ${input.targetId}, 'reply', ${validated.text}, ${input.replyId}, ${now})
        ON CONFLICT (target_kind, target_id, reply_id) WHERE reply_id IS NOT NULL DO NOTHING
        RETURNING id
      `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ id: Schema.String })))))
      if (inserted.length === 0) {
        const raced = yield* sql`
          SELECT id, kind, text, reply_id, created_at FROM approval_messages
          WHERE target_kind = ${input.targetKind} AND target_id = ${input.targetId} AND reply_id = ${input.replyId}
          LIMIT 1
        `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(MsgRow))))
        return {
          kind: "existing" as const,
          reply: formatAgentText(raced[0]?.text ?? validated.text),
          deadline: row.deadline,
        }
      }
      return { kind: "created" as const, reply: formatAgentText(validated.text), deadline: nextDeadline }
    }).pipe(sql.withTransaction, Effect.orDie)

    if (txResult.kind === "err") {
      return yield* new CommsValidationError({ status: txResult.status, code: txResult.code, message: txResult.message })
    }
    if (txResult.kind === "existing") {
      return { created: false, reply: txResult.reply, deadline: txResult.deadline }
    }

    // Pure gate-owned push notification strictly after tx commit — zero agent free text in APNs, Web Push, or ntfy.
    const notifierOpt = yield* Effect.serviceOption(Notifier)
    if (Option.isSome(notifierOpt)) {
      const safeAgent = revealInvisible(input.agentId)
      const safeSummary = quoteSuppliedText(input.summary)
      const waitTag =
        input.targetKind === "approval"
          ? waitingId.approval(input.targetId)
          : input.targetKind === "bundle_proposal"
            ? waitingId.bundleTemplate(input.targetId)
            : waitingId.bundleActivate(input.targetId)
      yield* notifierOpt.value.notify({
        kind: "approval",
        title: "scro: agent replied",
        body: `${safeAgent} replied on ${safeSummary}`,
        url: input.openUrl,
        waits: [waitTag],
      })
    }
    // Emit waiting tick for UI refresh WITHOUT calling signals.wake(targetId),
    // which would self-wake the caller's own pre-registered `reply?wait=60` cliWaiter in 0ms.
    const signals = yield* ApprovalSignals
    yield* signals.emitWaiting
    return { created: true, reply: txResult.reply, deadline: txResult.deadline }
  })

/** Helper for long-polling a CLI waiter atomically for up to `waitSeconds` (honoring `AbortSignal`). */
export const waitOnCliSignal = <E, R>(input: {
  readonly targetId: string
  readonly agentId: string
  readonly instanceId: string | null
  readonly waitSeconds: number
  readonly stillPending: Effect.Effect<boolean, E, R>
  readonly signal?: AbortSignal
  readonly preRegistered?: Deferred.Deferred<void>
}): Effect.Effect<void, E, R | ApprovalSignals> =>
  Effect.scoped(
    Effect.gen(function* () {
      if (input.waitSeconds <= 0 || input.signal?.aborted) return
      const signals = yield* ApprovalSignals
      const woken =
        input.preRegistered ??
        (yield* signals.cliWait(input.targetId, {
          agentId: input.agentId,
          instanceId: input.instanceId,
        }))
      if (!(yield* input.stillPending) || input.signal?.aborted) return
      if (input.signal === undefined) {
        yield* awaitUntilWallClock(input.waitSeconds * 1000, Deferred.await(woken))
        return
      }
      const aborted = Effect.callback<void>((resume) => {
        if (input.signal?.aborted) {
          resume(Effect.void)
          return
        }
        const onAbort = () => resume(Effect.void)
        input.signal?.addEventListener("abort", onAbort, { once: true })
        return Effect.sync(() => input.signal?.removeEventListener("abort", onAbort))
      })
      yield* awaitUntilWallClock(input.waitSeconds * 1000, Effect.raceFirst(Deferred.await(woken), aborted))
    }),
  )

/** Re-export helper so callers can map validation errors to ApiError cleanly. */
export { toApiError }
