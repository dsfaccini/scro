/**
 * Agent-side approval & bundle communication wire schemas and operations.
 *
 * Implements the pinned wire contract without modifying `@scro/core`:
 * - `POST /v1/agent/approvals/{id}/reply?wait=0..60`
 * - `POST /v1/agent/approvals/{id}/ack`
 * - `POST /v1/agent/approvals/{id}/note`
 * - `POST /v1/agent/bundles/{kind}/{id}/reply?wait=0..60`
 * - `POST /v1/agent/bundles/{kind}/{id}/ack`
 * - `GET  /v1/agent/bundles/{kind}/{id}?wait=0..60` (long-poll parity)
 * - `POST /v1/agent/notes/stage` (direct non-forwarder token fallback)
 */
import { randomUUID } from "node:crypto"
import { AgentApproval, agentPaths, maxApprovalWaitSeconds } from "@scro/core/github"
import { Clock, Effect, Result, Schema } from "effect"
import { type ClientError, outage, ScroClient } from "./client"
import {
  defaultPostReplyWaitTimeoutMs,
  defaultWaitTimeoutMs,
  waitTimeoutMaxMs,
  validateAgentNote,
  validateReplyMessage,
} from "./cli-config"
import { maxWaitMillis, outagePollMillis, type Say, UsageError } from "./operations"
import { escapeLines, escapeTerminal as e } from "./terminal"

export const TurnStateSchema = Schema.Literals(["waiting_for_person", "waiting_for_agent", "replied", "timed_out"])
export type TurnState = typeof TurnStateSchema.Type

/**
 * A question or reply field may arrive as a plain string or an object carrying
 * `{ text | message | body, ... }`. Extracting defensively keeps the CLI
 * compatible with evolving server envelopes.
 */
export const CommsTextPayload = Schema.Union([Schema.String, Schema.Record(Schema.String, Schema.Unknown)])
export type CommsTextPayload = typeof CommsTextPayload.Type

export const extractCommsText = (value: CommsTextPayload | null | undefined): string | undefined => {
  if (value === null || value === undefined) return undefined
  if (typeof value === "string") return value
  for (const key of ["text", "message", "body"]) {
    const field = value[key]
    if (typeof field === "string" && field !== "") return field
  }
  return undefined
}

/** Optional communication fields on `GET /v1/agent/approvals[/{id}]`. */
export const CommsApproval = Schema.Struct({
  ...AgentApproval.fields,
  turn_state: Schema.optionalKey(TurnStateSchema),
  question: Schema.optionalKey(Schema.NullOr(CommsTextPayload)),
  reply: Schema.optionalKey(Schema.NullOr(CommsTextPayload)),
  interactive: Schema.optionalKey(Schema.Boolean),
  sessionPendingIds: Schema.optionalKey(Schema.Array(Schema.String)),
  remainingApprovedSeconds: Schema.optionalKey(Schema.NullOr(Schema.Number)),
})
export type CommsApproval = typeof CommsApproval.Type

export const CommsApprovals = Schema.Struct({
  approvals: Schema.Array(CommsApproval),
  next: Schema.optionalKey(Schema.NullOr(Schema.String)),
})
export type CommsApprovals = typeof CommsApprovals.Type

/** `POST /v1/agent/approvals/{id}/reply?wait=0..60` response envelope. */
export const ApprovalReplyResponse = Schema.Struct({
  id: Schema.optionalKey(Schema.String),
  status: Schema.String,
  turn_state: Schema.optionalKey(TurnStateSchema),
  question: Schema.optionalKey(Schema.NullOr(CommsTextPayload)),
  reply: Schema.optionalKey(Schema.NullOr(CommsTextPayload)),
  retryNow: Schema.optionalKey(Schema.Boolean),
  sessionPendingIds: Schema.optionalKey(Schema.Array(Schema.String)),
  remainingApprovedSeconds: Schema.optionalKey(Schema.NullOr(Schema.Number)),
  summary: Schema.optionalKey(Schema.String),
  url: Schema.optionalKey(Schema.String),
  message: Schema.optionalKey(Schema.String),
  denyReason: Schema.optionalKey(Schema.String),
  expiredBy: Schema.optionalKey(Schema.String),
})
export type ApprovalReplyResponse = typeof ApprovalReplyResponse.Type

export const AckResponse = Schema.Struct({
  ok: Schema.optionalKey(Schema.Boolean),
  status: Schema.optionalKey(Schema.String),
  turn_state: Schema.optionalKey(TurnStateSchema),
  turnState: Schema.optionalKey(TurnStateSchema),
  deadline: Schema.optionalKey(Schema.NullOr(Schema.Number)),
  replyDeadline: Schema.optionalKey(Schema.NullOr(Schema.Number)),
  turn_deadline: Schema.optionalKey(Schema.NullOr(Schema.Number)),
  turnDeadline: Schema.optionalKey(Schema.NullOr(Schema.Number)),
  timeoutSeconds: Schema.optionalKey(Schema.Number),
  message: Schema.optionalKey(Schema.String),
})
export type AckResponse = typeof AckResponse.Type

export const clampAckTimeoutSeconds = (seconds: number): number => Math.min(900, Math.max(1, Math.round(seconds)))

export const NoteResponse = Schema.Struct({
  ok: Schema.optionalKey(Schema.Boolean),
  status: Schema.optionalKey(Schema.String),
  message: Schema.optionalKey(Schema.String),
})
export type NoteResponse = typeof NoteResponse.Type

export const StageNoteResponse = Schema.Struct({
  token: Schema.String,
})
export type StageNoteResponse = typeof StageNoteResponse.Type

export type BundleCommsKind = "proposals" | "activations"

export const BundleCommsResponse = Schema.Struct({
  id: Schema.optionalKey(Schema.String),
  name: Schema.optionalKey(Schema.String),
  templateName: Schema.optionalKey(Schema.String),
  status: Schema.String,
  turn_state: Schema.optionalKey(TurnStateSchema),
  question: Schema.optionalKey(Schema.NullOr(CommsTextPayload)),
  reply: Schema.optionalKey(Schema.NullOr(CommsTextPayload)),
  url: Schema.optionalKey(Schema.String),
  message: Schema.optionalKey(Schema.String),
  sessionPendingIds: Schema.optionalKey(Schema.Array(Schema.String)),
  retryNow: Schema.optionalKey(Schema.Boolean),
})
export type BundleCommsResponse = typeof BundleCommsResponse.Type

/** Exit codes for `scro approval reply` and `scro bundle reply`. */
export const replyExitCodes = {
  approved: 0,
  denied: 1,
  pending: 2,
  restart: 4,
  question: 5,
} as const

/** Determines whether an approval response carries a pending question from the person. */
export const isQuestionPending = (res: {
  readonly status: string
  readonly turn_state?: TurnState | undefined
}): boolean => res.status === "pending" && res.turn_state === "waiting_for_agent"

/** Exit code for `scro approval reply`. */
export const approvalReplyExitCode = (res: ApprovalReplyResponse): number => {
  if (isQuestionPending(res)) return replyExitCodes.question
  if (res.status === "approved" || res.status === "consumed") return replyExitCodes.approved
  if (res.status === "expired" && res.expiredBy === "restart") return replyExitCodes.restart
  if (res.status === "pending") return replyExitCodes.pending
  return replyExitCodes.denied
}

/** Exit code for `scro bundle reply`. */
export const bundleReplyExitCode = (kind: BundleCommsKind, res: BundleCommsResponse): number => {
  if (isQuestionPending(res)) return replyExitCodes.question
  const doneStatus = kind === "proposals" ? "signed" : "active"
  if (res.status === doneStatus || res.status === "approved") return replyExitCodes.approved
  if (res.status === "pending") return replyExitCodes.pending
  return replyExitCodes.denied
}

const idPattern = /^[A-Za-z0-9_-]{1,64}$/
const noSay: Say = () => Effect.void

const reportCommsOutage = (say: Say) => {
  let said = false
  return (error: ClientError) =>
    Effect.suspend(() => {
      if (said) return Effect.void
      said = true
      return say(`scro does not answer now, reconnecting:\n${error.message}`)
    })
}

const callThroughOutages = <A>(
  deadline: number,
  report: (error: ClientError) => Effect.Effect<void>,
  call: Effect.Effect<A, ClientError, ScroClient>,
) =>
  Effect.gen(function* () {
    while (true) {
      const result = yield* Effect.result(call)
      if (Result.isSuccess(result)) return result.success
      const left = deadline - (yield* Clock.currentTimeMillis)
      if (!outage(result.failure) || left <= 0) return yield* Effect.fail(result.failure)
      yield* report(result.failure)
      yield* Effect.sleep(Math.min(outagePollMillis, left))
    }
  })

/** Reads the calling agent's approvals including optional communication metadata. */
export const listApprovalsComms = (options: {
  readonly pending?: boolean | undefined
  readonly gate?: string | undefined
  readonly since?: number | undefined
  readonly until?: number | undefined
  readonly before?: string | undefined
  readonly limit?: number | undefined
}) => {
  const query: Record<string, string> = {}
  if (options.pending) query.status = "pending"
  if (options.gate !== undefined && options.gate !== "") query.gate = options.gate
  if (options.since !== undefined) query.since = String(options.since)
  if (options.until !== undefined) query.until = String(options.until)
  if (options.before !== undefined && options.before !== "") query.before = options.before
  if (options.limit !== undefined) query.limit = String(options.limit)
  return ScroClient.use((c) =>
    c.call("GET", agentPaths.approvals, CommsApprovals, Object.keys(query).length > 0 ? { query } : {}),
  )
}

const readApprovalComms = (id: string, waitSeconds: number) =>
  ScroClient.use((c) =>
    c.call("GET", `${agentPaths.approvals}/${id}`, CommsApproval, {
      query: { wait: String(waitSeconds) },
      timeoutMillis: (waitSeconds + 30) * 1000,
    }),
  )

/**
 * Waits on approval `id` up to `timeoutMillis`, waking immediately on a
 * terminal decision OR when the person asks a question (`turn_state === "waiting_for_agent"`).
 */
export const waitForApprovalComms = (id: string, timeoutMillis: number = defaultWaitTimeoutMs, say: Say = noSay) =>
  Effect.gen(function* () {
    if (!idPattern.test(id)) return yield* new UsageError({ message: `Not an approval id: ${id}` })
    const deadline = (yield* Clock.currentTimeMillis) + Math.min(timeoutMillis, maxWaitMillis)
    const report = reportCommsOutage(say)
    const read = Effect.gen(function* () {
      const started = yield* Clock.currentTimeMillis
      const seconds = Math.min(Math.max(0, Math.ceil((deadline - started) / 1000)), maxApprovalWaitSeconds)
      const approval = yield* readApprovalComms(id, seconds)
      return { approval, early: (yield* Clock.currentTimeMillis) - started < seconds * 1000 }
    })
    while (true) {
      const { approval, early } = yield* callThroughOutages(deadline, report, read)
      const left = deadline - (yield* Clock.currentTimeMillis)
      if (approval.status !== "pending" || isQuestionPending(approval) || left <= 0) return approval
      if (early) yield* Effect.sleep(Math.min(outagePollMillis, left))
    }
  })

/**
 * Waits across one or more approval IDs up to `timeoutMillis`, waking as soon
 * as any approval asks a question (`turn_state === "waiting_for_agent"`) or
 * once every approval reaches a non-pending state or the deadline elapses.
 */
export const waitForApprovalsComms = (
  ids: ReadonlyArray<string>,
  timeoutMillis: number = defaultWaitTimeoutMs,
  say: Say = noSay,
) =>
  Effect.gen(function* () {
    const uniqueIds = [...new Set(ids)]
    if (uniqueIds.length === 0) {
      return yield* new UsageError({ message: "Expected at least one approval id" })
    }
    for (const id of uniqueIds) {
      if (!idPattern.test(id)) return yield* new UsageError({ message: `Not an approval id: ${id}` })
    }
    const deadline = (yield* Clock.currentTimeMillis) + Math.min(timeoutMillis, maxWaitMillis)
    const report = reportCommsOutage(say)
    const latest = new Map<string, CommsApproval>()
    while (true) {
      const pendingIds = uniqueIds.filter((id) => {
        const cur = latest.get(id)
        return cur === undefined || (cur.status === "pending" && !isQuestionPending(cur))
      })
      if (pendingIds.length === 0) break
      const started = yield* Clock.currentTimeMillis
      const left = deadline - started
      if (left <= 0 && latest.size === uniqueIds.length) break
      const seconds = Math.min(Math.max(0, Math.ceil(Math.max(0, left) / 1000)), maxApprovalWaitSeconds)
      const fetched = yield* Effect.all(
        pendingIds.map((id) => callThroughOutages(deadline, report, readApprovalComms(id, seconds))),
        { concurrency: "unbounded" },
      )
      for (const approval of fetched) {
        latest.set(approval.id, approval)
        if (isQuestionPending(approval)) {
          return uniqueIds.flatMap((id) => {
            const row = latest.get(id)
            return row === undefined ? [] : [row]
          })
        }
      }
      const remaining = deadline - (yield* Clock.currentTimeMillis)
      const stillPending = uniqueIds.some((id) => latest.get(id)?.status === "pending")
      if (!stillPending || remaining <= 0) break
      const early = (yield* Clock.currentTimeMillis) - started < seconds * 1000
      if (early) yield* Effect.sleep(Math.min(outagePollMillis, remaining))
    }
    return uniqueIds.flatMap((id) => {
      const row = latest.get(id)
      return row === undefined ? [] : [row]
    })
  })

/**
 * Posts a reply to a pending approval's question. When `wait` is true (default),
 * the initial `POST .../reply?wait=N` registers the CLI waiter atomically and
 * subsequent reconnects poll `GET .../approvals/{id}?wait=60` across transient
 * outages until approved, denied, follow-up question, or timeout.
 */
export const replyToApproval = (input: {
  readonly id: string
  readonly message: string
  readonly replyId?: string | undefined
  readonly wait?: boolean | undefined
  readonly timeoutMillis?: number | undefined
  readonly say?: Say | undefined
}) =>
  Effect.gen(function* () {
    if (!idPattern.test(input.id)) return yield* new UsageError({ message: `Not an approval id: ${input.id}` })
    if (input.replyId !== undefined && !idPattern.test(input.replyId)) {
      return yield* new UsageError({ message: `Invalid replyId: ${input.replyId}` })
    }
    const problem = validateReplyMessage(input.message)
    if (problem !== undefined) return yield* new UsageError({ message: problem })
    const wait = input.wait ?? true
    const replyId = input.replyId ?? randomUUID()
    const timeoutMs = Math.min(input.timeoutMillis ?? defaultPostReplyWaitTimeoutMs, waitTimeoutMaxMs)
    const now = yield* Clock.currentTimeMillis
    const deadline = now + timeoutMs
    const firstWaitSeconds = wait ? Math.min(Math.max(0, Math.ceil(timeoutMs / 1000)), maxApprovalWaitSeconds) : 0
    const report = reportCommsOutage(input.say ?? noSay)

    const initial = yield* callThroughOutages(
      wait ? deadline : now + 30_000,
      report,
      ScroClient.use((c) =>
        c.call("POST", `${agentPaths.approvals}/${input.id}/reply`, ApprovalReplyResponse, {
          query: { wait: String(firstWaitSeconds) },
          body: { message: input.message.trim(), replyId },
          timeoutMillis: (firstWaitSeconds + 30) * 1000,
        }),
      ),
    )

    if (!wait || initial.status !== "pending" || isQuestionPending(initial)) {
      return initial
    }

    // Continue waiting via GET .../approvals/{id}?wait=60 (zero gap after atomic POST handoff).
    let last: ApprovalReplyResponse = initial
    while (true) {
      const left = deadline - (yield* Clock.currentTimeMillis)
      if (left <= 0) return last
      const started = yield* Clock.currentTimeMillis
      const seconds = Math.min(Math.max(0, Math.ceil(left / 1000)), maxApprovalWaitSeconds)
      const polled = yield* callThroughOutages(
        deadline,
        report,
        ScroClient.use((c) =>
          c.call("GET", `${agentPaths.approvals}/${input.id}`, ApprovalReplyResponse, {
            query: { wait: String(seconds) },
            timeoutMillis: (seconds + 30) * 1000,
          }),
        ),
      )
      last = polled
      const early = (yield* Clock.currentTimeMillis) - started < seconds * 1000
      if (polled.status !== "pending" || isQuestionPending(polled)) return polled
      const remaining = deadline - (yield* Clock.currentTimeMillis)
      if (remaining <= 0) return polled
      if (early) yield* Effect.sleep(Math.min(outagePollMillis, remaining))
    }
  })

/** Sends an ACK extending the working deadline while preparing an approval reply. */
export const ackApproval = (input: {
  readonly id: string
  readonly timeoutSeconds?: number | undefined
}) =>
  Effect.gen(function* () {
    if (!idPattern.test(input.id)) return yield* new UsageError({ message: `Not an approval id: ${input.id}` })
    const timeoutSeconds = input.timeoutSeconds === undefined ? undefined : clampAckTimeoutSeconds(input.timeoutSeconds)
    return yield* ScroClient.use((c) =>
      c.call("POST", `${agentPaths.approvals}/${input.id}/ack`, AckResponse, {
        body: timeoutSeconds === undefined ? {} : { timeoutSeconds },
      }),
    )
  })

/** Attaches a creation-time note directly to an existing pending approval. */
export const postApprovalNote = (input: {
  readonly id: string
  readonly note: string
  readonly maxChars?: number | undefined
}) =>
  Effect.gen(function* () {
    if (!idPattern.test(input.id)) return yield* new UsageError({ message: `Not an approval id: ${input.id}` })
    const problem = validateAgentNote(input.note, input.maxChars)
    if (problem !== undefined) return yield* new UsageError({ message: problem })
    return yield* ScroClient.use((c) =>
      c.call("POST", `${agentPaths.approvals}/${input.id}/note`, NoteResponse, {
        body: { note: input.note.trim() },
      }),
    )
  })

/** Stages a creation-time agent note for direct non-forwarder proxy URL fallback (`~n=ntk_...`). */
export const stageAgentNote = (note: string, maxChars?: number) =>
  Effect.gen(function* () {
    const problem = validateAgentNote(note, maxChars)
    if (problem !== undefined) return yield* new UsageError({ message: problem })
    return yield* ScroClient.use((c) =>
      c.call("POST", "/v1/agent/notes/stage", StageNoteResponse, {
        body: { note: note.trim() },
      }),
    )
  })

/** Determines whether a bundle id is a proposal (`bdp_...`) or activation (`bda_...`). */
export const bundleKindOfId = (id: string): BundleCommsKind | undefined => {
  if (id.startsWith("bdp_")) return "proposals"
  if (id.startsWith("bda_")) return "activations"
  return undefined
}

/**
 * Long-polls a bundle proposal or activation using `?wait=0..60`, waking
 * immediately on terminal state or `turn_state === "waiting_for_agent"`.
 * Falls back gracefully to a short pause when an older server ignores `?wait=`.
 */
export const waitForBundleComms = (input: {
  readonly kind: BundleCommsKind
  readonly id: string
  readonly timeoutMillis?: number | undefined
  readonly say?: Say | undefined
}) =>
  Effect.gen(function* () {
    if (!idPattern.test(input.id)) return yield* new UsageError({ message: `Not a bundle id: ${input.id}` })
    const timeoutMs = Math.min(input.timeoutMillis ?? defaultWaitTimeoutMs, maxWaitMillis)
    const deadline = (yield* Clock.currentTimeMillis) + timeoutMs
    const report = reportCommsOutage(input.say ?? noSay)
    while (true) {
      const started = yield* Clock.currentTimeMillis
      const seconds = Math.min(Math.max(0, Math.ceil((deadline - started) / 1000)), maxApprovalWaitSeconds)
      const polled = yield* callThroughOutages(
        deadline,
        report,
        ScroClient.use((c) =>
          c.call("GET", `${agentPaths.bundles}/${input.kind}/${input.id}`, BundleCommsResponse, {
            query: { wait: String(seconds) },
            timeoutMillis: (seconds + 30) * 1000,
          }),
        ),
      )
      const early = (yield* Clock.currentTimeMillis) - started < seconds * 1000
      const left = deadline - (yield* Clock.currentTimeMillis)
      if (polled.status !== "pending" || isQuestionPending(polled) || left <= 0) return polled
      if (early) yield* Effect.sleep(Math.min(2_000, left))
    }
  })

/** Posts a reply to a pending bundle proposal or activation, blocking with `--wait` by default. */
export const replyToBundle = (input: {
  readonly kind: BundleCommsKind
  readonly id: string
  readonly message: string
  readonly replyId?: string | undefined
  readonly wait?: boolean | undefined
  readonly timeoutMillis?: number | undefined
  readonly say?: Say | undefined
}) =>
  Effect.gen(function* () {
    if (!idPattern.test(input.id)) return yield* new UsageError({ message: `Not a bundle id: ${input.id}` })
    if (input.replyId !== undefined && !idPattern.test(input.replyId)) {
      return yield* new UsageError({ message: `Invalid replyId: ${input.replyId}` })
    }
    const problem = validateReplyMessage(input.message)
    if (problem !== undefined) return yield* new UsageError({ message: problem })
    const wait = input.wait ?? true
    const replyId = input.replyId ?? randomUUID()
    const timeoutMs = Math.min(input.timeoutMillis ?? defaultPostReplyWaitTimeoutMs, waitTimeoutMaxMs)
    const now = yield* Clock.currentTimeMillis
    const deadline = now + timeoutMs
    const firstWaitSeconds = wait ? Math.min(Math.max(0, Math.ceil(timeoutMs / 1000)), maxApprovalWaitSeconds) : 0
    const report = reportCommsOutage(input.say ?? noSay)

    const initial = yield* callThroughOutages(
      wait ? deadline : now + 30_000,
      report,
      ScroClient.use((c) =>
        c.call("POST", `${agentPaths.bundles}/${input.kind}/${input.id}/reply`, BundleCommsResponse, {
          query: { wait: String(firstWaitSeconds) },
          body: { message: input.message.trim(), replyId },
          timeoutMillis: (firstWaitSeconds + 30) * 1000,
        }),
      ),
    )

    if (!wait || initial.status !== "pending" || isQuestionPending(initial)) {
      return initial
    }

    let last: BundleCommsResponse = initial
    while (true) {
      const left = deadline - (yield* Clock.currentTimeMillis)
      if (left <= 0) return last
      const started = yield* Clock.currentTimeMillis
      const seconds = Math.min(Math.max(0, Math.ceil(left / 1000)), maxApprovalWaitSeconds)
      const polled = yield* callThroughOutages(
        deadline,
        report,
        ScroClient.use((c) =>
          c.call("GET", `${agentPaths.bundles}/${input.kind}/${input.id}`, BundleCommsResponse, {
            query: { wait: String(seconds) },
            timeoutMillis: (seconds + 30) * 1000,
          }),
        ),
      )
      last = polled
      const early = (yield* Clock.currentTimeMillis) - started < seconds * 1000
      if (polled.status !== "pending" || isQuestionPending(polled)) return polled
      const remaining = deadline - (yield* Clock.currentTimeMillis)
      if (remaining <= 0) return polled
      if (early) yield* Effect.sleep(Math.min(2_000, remaining))
    }
  })

/** Sends an ACK extending the working deadline on a pending bundle proposal or activation. */
export const ackBundle = (input: {
  readonly kind: BundleCommsKind
  readonly id: string
  readonly timeoutSeconds?: number | undefined
}) =>
  Effect.gen(function* () {
    if (!idPattern.test(input.id)) return yield* new UsageError({ message: `Not a bundle id: ${input.id}` })
    const timeoutSeconds = input.timeoutSeconds === undefined ? undefined : clampAckTimeoutSeconds(input.timeoutSeconds)
    return yield* ScroClient.use((c) =>
      c.call("POST", `${agentPaths.bundles}/${input.kind}/${input.id}/ack`, AckResponse, {
        body: timeoutSeconds === undefined ? {} : { timeoutSeconds },
      }),
    )
  })

const formatSiblings = (currentId: string, siblingIds: ReadonlyArray<string> | undefined): ReadonlyArray<string> => {
  const others = (siblingIds ?? []).filter((sid) => sid !== currentId)
  if (others.length === 0) return []
  return [`Other pending approvals in this session: ${others.map(e).join(" ")} — wait with: scro approval wait ${others.map(e).join(" ")}`]
}

/** Human-readable output for `scro approval wait` / `scro approval reply` including questions & siblings. */
export const formatApprovalReplyOutcome = (
  id: string,
  res: ApprovalReplyResponse,
): ReadonlyArray<string> => {
  const lines: Array<string> = []
  if (isQuestionPending(res)) {
    const q = extractCommsText(res.question)
    lines.push(`question_pending (${e(id)}): the person asked a question before deciding.`)
    if (q !== undefined) lines.push(`  Question: ${e(q)}`)
    lines.push(`  Reply with: scro approval reply ${e(id)} "<your plain-text answer>"`)
    lines.push(...formatSiblings(id, res.sessionPendingIds))
    return lines
  }
  if (res.status === "approved") {
    const rem = res.remainingApprovedSeconds
    const ttlNote = rem !== undefined && rem !== null && rem > 0 ? ` (valid ${Math.ceil(rem)}s)` : " (valid 15m)"
    lines.push(`approved (${e(id)}): your reply was accepted and the approval is signed${ttlNote}. Re-run the original command now to execute it.`)
    lines.push(...formatSiblings(id, res.sessionPendingIds))
    return lines
  }
  if (res.status === "consumed") {
    lines.push(`consumed (${e(id)}): this approval was already used.`)
    lines.push(...formatSiblings(id, res.sessionPendingIds))
    return lines
  }
  if (res.status === "pending") {
    lines.push(`${e(id)} is still waiting for the person to review your reply — run 'scro approval wait ${e(id)} --timeout 15m' to keep waiting.`)
    lines.push(...formatSiblings(id, res.sessionPendingIds))
    return lines
  }
  if (res.status === "expired" && res.expiredBy === "restart") {
    lines.push(`expired (${e(id)}): scro restarted before the person decided. Send the same request again: it asks again.`)
    return lines
  }
  const reason = res.denyReason !== undefined ? ` The person said: ${e(res.denyReason)}` : ""
  lines.push(`${e(res.status)} (${e(id)}):${reason || " this request will not proceed."}`)
  if (res.message !== undefined && res.message !== "") lines.push(...escapeLines(res.message))
  return lines
}

/** Human-readable output for `scro bundle reply` / `scro bundle request --wait` / `propose --wait`. */
export const formatBundleCommsOutcome = (
  kind: BundleCommsKind,
  id: string,
  res: BundleCommsResponse,
): ReadonlyArray<string> => {
  const lines: Array<string> = []
  if (isQuestionPending(res)) {
    const q = extractCommsText(res.question)
    lines.push(`question_pending (${e(id)}): the person asked a question about this bundle before deciding.`)
    if (q !== undefined) lines.push(`  Question: ${e(q)}`)
    lines.push(`  Reply with: scro bundle reply ${e(id)} "<your plain-text answer>"`)
    lines.push(...formatSiblings(id, res.sessionPendingIds))
    return lines
  }
  if (kind === "proposals" && res.status === "signed") {
    lines.push(`signed bundle template ${e(res.name ?? id)}`)
    return lines
  }
  if (kind === "activations" && res.status === "active") {
    lines.push(`active bundle: ${e(id)}`)
    return lines
  }
  if (res.status === "pending") {
    lines.push(`still pending: ${e(id)} — run 'scro bundle wait ${e(id)} --timeout 15m' to keep waiting.`)
    return lines
  }
  lines.push(`bundle ${kind === "proposals" ? "proposal" : "activation"} ${e(id)} ${e(res.status)}`)
  if (res.message !== undefined && res.message !== "") lines.push(...escapeLines(res.message))
  return lines
}
