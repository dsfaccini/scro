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
  maxAgentReplyLength,
  maxAskQuestionLength,
  maxAskTurnsPerItem,
  messageRetentionAfterEndMs,
  pendingTtlMs,
  refreshedConversationDeadline,
  stagedNoteTokenPattern,
  stagedNoteTtlMs,
  type TurnState,
  validateCommsText,
} from "@scro/core"
import { Clock, Deferred, Effect, Option, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { randomBase64Url } from "../crypto"
import { ApiError } from "../http"
import { Notifier } from "../notify/notifier"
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
    FROM person_settings WHERE id = 1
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

/** Stamps `resolved_at` on messages of ended items and purges messages older than 30 days + expired staged notes. */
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
    yield* sql`DELETE FROM staged_agent_notes WHERE expires_at <= ${now}`.pipe(Effect.orDie)
    yield* sql`
      INSERT INTO staged_agent_notes (token, agent_id, instance_id, note, created_at, expires_at)
      VALUES (${token}, ${input.agentId.toLowerCase()}, ${input.instanceId}, ${validated.text}, ${now}, ${expiresAt})
    `.pipe(Effect.orDie)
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

/** Attaches a creation-time note via `POST /v1/agent/approvals/{id}/note`. */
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
    const rows = yield* sql`
      SELECT id, agent_id, instance_id, status, created_at, deadline, turn_state, turn_count, turn_deadline, question_delivered_at, reply_timeout_ms, agent_note, hold_millis
      FROM approvals WHERE id = ${input.approvalId} LIMIT 1
    `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(ApprovalMetaRow))), Effect.orDie)
    const row = rows[0]
    if (row === undefined || row.agent_id !== input.agentId.toLowerCase() || row.instance_id !== input.instanceId) {
      return yield* new CommsValidationError({ status: 404, code: "not_found", message: "No such approval for this agent." })
    }
    if (row.status !== "pending") {
      return yield* failValidation("not_pending", "This approval is no longer pending.", 409)
    }
    yield* sql`UPDATE approvals SET agent_note = ${validated.text} WHERE id = ${input.approvalId}`.pipe(Effect.orDie)
    const msgId = `msg_${yield* randomBase64Url(12)}`
    yield* sql`
      INSERT INTO approval_messages (id, target_kind, target_id, kind, text, created_at)
      VALUES (${msgId}, 'approval', ${input.approvalId}, 'note', ${validated.text}, ${now})
    `.pipe(Effect.orDie)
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
    yield* sql`
      UPDATE ${sql.literal(table)}
      SET question_delivered_at = COALESCE(question_delivered_at, ${now})
      WHERE id = ${targetId} AND turn_state = 'waiting_for_agent'
    `.pipe(Effect.orDie)
    const signals = yield* Effect.serviceOption(ApprovalSignals)
    if (Option.isSome(signals)) yield* signals.value.emitWaiting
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
    const rows = yield* sql`
      SELECT id, agent_id, instance_id, status, created_at, deadline, turn_state, turn_count, turn_deadline, question_delivered_at, reply_timeout_ms
      FROM ${sql.literal(table)} WHERE id = ${input.targetId} LIMIT 1
    `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(TargetRow))), Effect.orDie)
    const row = rows[0]
    if (row === undefined) {
      return yield* new CommsValidationError({ status: 404, code: "not_found", message: "Item not found." })
    }
    if (row.status !== "pending") {
      return yield* failValidation("not_pending", "This item is no longer pending.", 409)
    }
    const effectiveReplyMs =
      row.reply_timeout_ms ??
      clampReplyTimeoutSeconds(undefined, settings.defaultReplyTimeoutSeconds, settings.orgMaxReplyTimeoutSeconds) * 1000
    if (effectiveReplyMs <= 0) {
      return yield* failValidation("non_interactive", "This job is non-interactive (replyTimeout = 0s).", 422)
    }
    if (row.turn_count >= maxAskTurnsPerItem) {
      return yield* failValidation("max_turns_reached", `Maximum of ${maxAskTurnsPerItem} questions reached on this item.`, 409)
    }
    const nextDeadline = refreshedConversationDeadline(row.created_at, row.deadline, now, pendingTtlMs)
    const turnDeadline = now + effectiveReplyMs
    const msgId = `msg_${yield* randomBase64Url(12)}`
    yield* Effect.gen(function* () {
      yield* sql`
        UPDATE ${sql.literal(table)}
        SET turn_state = 'waiting_for_agent',
            turn_count = turn_count + 1,
            turn_deadline = ${turnDeadline},
            question_delivered_at = NULL,
            deadline = ${nextDeadline}
        WHERE id = ${input.targetId} AND status = 'pending'
      `
      yield* sql`
        INSERT INTO approval_messages (id, target_kind, target_id, kind, text, created_at)
        VALUES (${msgId}, ${input.targetKind}, ${input.targetId}, 'question', ${validated.text}, ${now})
      `
    }).pipe(sql.withTransaction, Effect.orDie)

    const signals = yield* ApprovalSignals
    // Invisible backend session-hold release breaks parallel tool-call deadlocks with zero UI checkbox.
    yield* signals.releaseSessionHolds(row.agent_id, row.instance_id)
    yield* signals.wake(input.targetId)
    return {
      ok: true,
      turnState: "waiting_for_agent" as const,
      turnCount: row.turn_count + 1,
      turnDeadline,
      deadline: nextDeadline,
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
    const table = targetTable(input.targetKind)
    const rows = yield* sql`
      SELECT id FROM ${sql.literal(table)} WHERE id = ${input.targetId} AND status = 'pending' LIMIT 1
    `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ id: Schema.String })))), Effect.orDie)
    if (rows.length === 0) {
      return yield* new CommsValidationError({ status: 404, code: "not_found", message: "Pending item not found." })
    }
    yield* sql`
      UPDATE ${sql.literal(table)}
      SET turn_state = 'waiting_for_person',
          turn_deadline = NULL
      WHERE id = ${input.targetId} AND status = 'pending'
    `.pipe(Effect.orDie)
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
    const rows = yield* sql`
      SELECT id, agent_id, instance_id, status, created_at, deadline, turn_state, turn_count, turn_deadline, question_delivered_at, reply_timeout_ms
      FROM ${sql.literal(table)} WHERE id = ${input.targetId} LIMIT 1
    `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(TargetRow))), Effect.orDie)
    const row = rows[0]
    if (row === undefined || row.agent_id !== input.agentId.toLowerCase() || row.instance_id !== input.instanceId) {
      return yield* new CommsValidationError({ status: 404, code: "not_found", message: "No such item for this agent." })
    }
    if (row.status !== "pending") {
      return yield* failValidation("not_pending", "This item is no longer pending.", 409)
    }
    const clampedSec = clampAckTimeoutSeconds(
      input.timeoutSeconds,
      settings.defaultReplyTimeoutSeconds > 0 ? settings.defaultReplyTimeoutSeconds : 45,
      settings.orgMaxReplyTimeoutSeconds > 0 ? settings.orgMaxReplyTimeoutSeconds : 300,
    )
    const turnDeadline = now + clampedSec * 1000
    yield* sql`
      UPDATE ${sql.literal(table)}
      SET turn_deadline = ${turnDeadline},
          question_delivered_at = COALESCE(question_delivered_at, ${now})
      WHERE id = ${input.targetId} AND status = 'pending'
    `.pipe(Effect.orDie)
    const signals = yield* ApprovalSignals
    yield* signals.emitWaiting
    return { ok: true, turnState: row.turn_state, turnDeadline, timeoutSeconds: clampedSec }
  })

/**
 * Agent posts a solicited reply (idempotent on `replyId`), transitions
 * `turn_state = 'replied'`, refreshes `deadline`, emits a pure gate-owned push
 * notification (`"<agent> replied on <summary>"`), and returns whether this call
 * created a new reply.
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
    const rows = yield* sql`
      SELECT id, agent_id, instance_id, status, created_at, deadline, turn_state, turn_count, turn_deadline, question_delivered_at, reply_timeout_ms
      FROM ${sql.literal(table)} WHERE id = ${input.targetId} LIMIT 1
    `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(TargetRow))), Effect.orDie)
    const row = rows[0]
    if (row === undefined || row.agent_id !== input.agentId.toLowerCase() || row.instance_id !== input.instanceId) {
      return yield* new CommsValidationError({ status: 404, code: "not_found", message: "No such item for this agent." })
    }
    if (row.status !== "pending") {
      return yield* failValidation("not_pending", "This item is no longer pending.", 409)
    }

    // Idempotency check on (target_kind, target_id, reply_id).
    const existingRows = yield* sql`
      SELECT id, kind, text, reply_id, created_at FROM approval_messages
      WHERE target_kind = ${input.targetKind} AND target_id = ${input.targetId} AND reply_id = ${input.replyId}
      LIMIT 1
    `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(MsgRow))), Effect.orDie)
    if (existingRows.length > 0) {
      return { created: false, reply: formatAgentText(existingRows[0]?.text ?? validated.text), deadline: row.deadline }
    }

    if (row.turn_state !== "waiting_for_agent" && row.turn_state !== "timed_out") {
      return yield* failValidation("not_waiting_for_agent", "No active question is waiting for a reply.", 409)
    }

    const nextDeadline = refreshedConversationDeadline(row.created_at, row.deadline, now, pendingTtlMs)
    const msgId = `msg_${yield* randomBase64Url(12)}`
    yield* Effect.gen(function* () {
      yield* sql`
        INSERT INTO approval_messages (id, target_kind, target_id, kind, text, reply_id, created_at)
        VALUES (${msgId}, ${input.targetKind}, ${input.targetId}, 'reply', ${validated.text}, ${input.replyId}, ${now})
      `
      yield* sql`
        UPDATE ${sql.literal(table)}
        SET turn_state = 'replied',
            turn_deadline = NULL,
            deadline = ${nextDeadline}
        WHERE id = ${input.targetId} AND status = 'pending'
      `
    }).pipe(sql.withTransaction, Effect.orDie)

    // Pure gate-owned push notification — zero agent free text in APNs, Web Push, or ntfy.
    const notifierOpt = yield* Effect.serviceOption(Notifier)
    if (Option.isSome(notifierOpt)) {
      const pureBody = `${input.agentId} replied on ${input.summary}`
      yield* notifierOpt.value.notify({
        kind: "approval",
        title: "scro: agent replied",
        body: pureBody,
        url: input.openUrl,
        ...(input.targetKind === "approval" ? { waits: [`approval:${input.targetId}`] } : {}),
      })
    }
    const signals = yield* ApprovalSignals
    yield* signals.wake(input.targetId)
    return { created: true, reply: formatAgentText(validated.text), deadline: nextDeadline }
  })

/** Helper for long-polling a CLI waiter atomically for up to `waitSeconds`. */
export const waitOnCliSignal = <E, R>(input: {
  readonly targetId: string
  readonly agentId: string
  readonly instanceId: string | null
  readonly waitSeconds: number
  readonly stillPending: Effect.Effect<boolean, E, R>
}): Effect.Effect<void, E, R | ApprovalSignals> =>
  Effect.scoped(
    Effect.gen(function* () {
      if (input.waitSeconds <= 0) return
      const signals = yield* ApprovalSignals
      const woken = yield* signals.cliWait(input.targetId, {
        agentId: input.agentId,
        instanceId: input.instanceId,
      })
      if (yield* input.stillPending) {
        yield* Deferred.await(woken).pipe(Effect.timeoutOption(input.waitSeconds * 1000))
      }
    }),
  )

/** Re-export helper so callers can map validation errors to ApiError cleanly. */
export { toApiError }
