/**
 * The agent's view of its own approvals: `GET /v1/agent/approvals` and
 * `GET /v1/agent/approvals/{id}?wait=N`. An agent reads only approvals it
 * opened; any other id is 404, the same as one that does not exist. An
 * instance of an agent opened only the approvals with its instance id, and
 * a call without one only those without one (`openedBy`).
 */
import {
  AgentAckBody,
  AgentReplyBody,
  AttachAgentNoteBody,
  StageAgentNoteBody,
  agentTime,
  approvalDeadline,
  type GateTypes,
  personSaid,
} from "@scro/core"
import {
  type AgentApproval,
  AgentApprovalAction,
  AgentApprovalStatus,
  type AgentApprovals,
  maxApprovalWaitSeconds,
} from "@scro/core/github"
import { Clock, Effect, Option, Schema } from "effect"
import { expireOverdue, findApprovalOn, withdrawApproval as withdrawRecord } from "../approvals/approvals"
import {
  agentAck,
  attachAgentNote,
  commitAgentReply,
  commsJsonError,
  expireTimedOutTurns,
  listSessionPendingIds,
  purgeExpiredComms,
  readCommsSnapshot,
  stageAgentNote,
  stampQuestionDelivered,
  waitOnCliSignal,
} from "../approvals/comms"
import { ApprovalSignals } from "../approvals/signals"
import { statusOf } from "../approvals/store"
import type { ApprovalRecordOf, ServedGate } from "../authorize/served-gate"
import { WebConfig } from "../config"
import { everyGate, Gates, type GateServices } from "../gate-registry"
import { ApiError } from "../http"
import { agentJson, readBody } from "./handlers"
import type { AgentCall } from "./signature"

const notFound = new ApiError({ status: 404, message: "No such approval for this agent" })

export const approvalUrl = (origin: string, id: string) => `${origin}/approvals/${encodeURIComponent(id)}`

type GateApproval<T extends GateTypes> = ApprovalRecordOf<T["intent"], T["grantScope"]>

const messageFor = <T extends GateTypes>(gate: ServedGate<T, GateServices>, record: GateApproval<T>, url: string, now: number): string => {
  const summary = (gate.module.agentSummary ?? gate.module.intentSummary)(record.intent)
  const { state } = record
  const said = record.denyReason === null ? "" : ` ${personSaid(record.denyReason)}.`
  switch (state._tag) {
    case "Pending":
      return `pending: the person has not decided. Tell them to approve ${summary} at ${url}, then run scro approval wait ${record.id}.`
    case "Approved": {
      const deadline = approvalDeadline(state)
      const until = deadline === undefined ? "" : ` before ${agentTime(deadline, now)}`
      const grant =
        state.grant === null
          ? ""
          : ` A grant also covers ${gate.pages.grantText(state.grant)} for ${state.grant.limit.minutes} min or ${state.grant.limit.uses} uses.`
      return `approved: send the same request again${until}; scro lets it through once.${grant}`
    }
    case "Consumed":
      return "consumed: a request already used this approval. If your command went through, you are done; sending it again asks again."
    case "Denied":
      return record.deniedUntil === null || record.deniedUntil <= now
        ? `denied: the person denied ${summary}.${said} Do not send it again; ask the person what to do instead.`
        : `denied: the person denied ${summary}.${said} Do not send it again: scro denies the same request, however it is worded, without asking until ${agentTime(record.deniedUntil, now, "up")}. Ask the person what to do instead.`
    case "Expired":
      if (state.reason === "restart") {
        return "expired: scro restarted before the person decided, so this approval ended. Send the same request again: it asks the person again."
      }
      if (state.reason === "start-over") {
        return "expired: the vault started over before the person decided, so this approval ended. Send the same request again: it asks the person again."
      }
      if (state.reason === "upgrade") {
        return "expired: scro was upgraded before the person decided, so this approval ended. Send the same request again: it asks the person again."
      }
      return record.approvedAt === null
        ? `expired: nobody approved ${summary} in time. Send the request again to ask again.`
        : `expired: the person approved ${summary}, but no retry matched it before it expired. Send the request again to ask again.`
    case "Settled":
      return state.by._tag === "Grant"
        ? "approved: a grant the person gave for another request covers this one. Send the same request again; it goes through by the grant."
        : `approved: policy version ${state.by.version} allows this request now. Send the same request again.`
    case "Withdrawn":
      return state.approvedAt === undefined
        ? "withdrawn: this agent withdrew this approval request. Send the request again if you still need it."
        : "withdrawn: this agent withdrew this approval before sending the request. Send the request again if you still need it."
  }
}

/** The intent's actions and a grant scope as the agent reads them, any gate's. */
const ActionsOf = Schema.Struct({ actions: Schema.Array(Schema.Record(Schema.String, Schema.Unknown)) })
const GrantOf = Schema.NullOr(Schema.Record(Schema.String, Schema.Unknown))

/**
 * Each action with its targets: an action's `targets`, or, where the gate's
 * intent keeps them beside the action, as the Cloudflare intent keeps its
 * account, zone and resource, its other members.
 */
const agentActions = (intent: object): ReadonlyArray<typeof AgentApprovalAction.Type> =>
  Schema.decodeUnknownSync(ActionsOf)(intent).actions.map(({ action, operation, mode, targets, ...beside }) =>
    Schema.decodeUnknownSync(AgentApprovalAction)({ action, ...(operation === undefined ? {} : { operation }), mode, targets: targets ?? beside }),
  )

export const agentApprovalView = <T extends GateTypes>(
  gate: ServedGate<T, GateServices>,
  origin: string,
  record: GateApproval<T>,
  now: number,
): AgentApproval => {
  const url = approvalUrl(origin, record.id)
  const { state } = record
  // A settled approval reads as approved: the agent's next step is the same, sending the request again (approval-options §6.7).
  const settled = statusOf(state)
  const status: AgentApprovalStatus = settled === "settled" ? "approved" : settled
  return {
    id: record.id,
    gate: gate.module.id,
    status,
    summary: (gate.module.agentSummary ?? gate.module.intentSummary)(record.intent),
    actions: agentActions(record.intent),
    createdAt: state.createdAt,
    deadline: approvalDeadline(state) ?? null,
    grant: Schema.decodeUnknownSync(GrantOf)(state._tag === "Approved" || state._tag === "Consumed" ? state.grant : null),
    url,
    message: messageFor(gate, record, url, now),
    ...(record.denyReason === null ? {} : { denyReason: record.denyReason }),
    ...(state._tag === "Expired" && state.reason !== undefined ? { expiredBy: state.reason } : {}),
  }
}

/** Whether the calling agent opened `record`: the same agent id, and the same instance id or neither has one. */
const openedBy = (call: Pick<AgentCall, "agentId" | "instanceId">, record: { readonly agentId: string; readonly instanceId: string | null }) =>
  record.agentId === call.agentId && record.instanceId === (call.instanceId ?? null)

const defaultApprovalListLimit = 50
const maxApprovalListLimit = 200

const parseApprovalLimit = (raw: string | null): Effect.Effect<number, ApiError> => {
  if (raw === null || raw === "") return Effect.succeed(defaultApprovalListLimit)
  if (!/^-?\d+$/.test(raw)) return Effect.fail(new ApiError({ status: 400, message: "limit must be an integer between 1 and 200" }))
  const parsed = Number(raw)
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > maxApprovalListLimit) {
    return Effect.fail(new ApiError({ status: 400, message: "limit must be an integer between 1 and 200" }))
  }
  return Effect.succeed(parsed)
}

const parseMillisParam = (raw: string | null, name: string): Effect.Effect<number | undefined, ApiError> => {
  if (raw === null || raw === "") return Effect.succeed(undefined)
  if (!/^\d+$/.test(raw)) return Effect.fail(new ApiError({ status: 400, message: `${name} must be unix milliseconds` }))
  const parsed = Number(raw)
  if (!Number.isSafeInteger(parsed)) return Effect.fail(new ApiError({ status: 400, message: `${name} must be unix milliseconds` }))
  return Effect.succeed(parsed)
}

const parseBeforeCursor = (raw: string | null): Effect.Effect<{ readonly at: number; readonly id: string } | undefined, ApiError> => {
  if (raw === null || raw === "") return Effect.succeed(undefined)
  const sep = raw.indexOf(":")
  if (sep <= 0 || sep === raw.length - 1) return Effect.fail(new ApiError({ status: 400, message: "before must be <createdAt>:<id>" }))
  const atRaw = raw.slice(0, sep)
  const id = raw.slice(sep + 1)
  if (!/^\d+$/.test(atRaw) || !/^[A-Za-z0-9_-]{1,64}$/.test(id)) {
    return Effect.fail(new ApiError({ status: 400, message: "before must be <createdAt>:<id>" }))
  }
  const at = Number(atRaw)
  if (!Number.isSafeInteger(at)) return Effect.fail(new ApiError({ status: 400, message: "before must be <createdAt>:<id>" }))
  return Effect.succeed({ at, id })
}

/**
 * GET /v1/agent/approvals[?status=pending&gate=…&since=…&until=…&before=<createdAt>:<id>&limit=50]:
 * the calling agent's own approvals (strictly isolated by `agent_id` AND `instance_id`), newest first.
 */
export const listApprovals = (call: AgentCall) =>
  Effect.gen(function* () {
    const param = call.url.searchParams.get("status")
    const status =
      param === null
        ? null
        : yield* Schema.decodeUnknownEffect(AgentApprovalStatus)(param).pipe(
            Effect.mapError(
              () =>
                new ApiError({ status: 400, message: "status is one of pending, approved, denied, expired, withdrawn, consumed" }),
            ),
          )
    const gateParam = call.url.searchParams.get("gate")
    if (gateParam !== null && gateParam !== "") {
      const registered = yield* Gates
      if (!registered.some((g) => g.id === gateParam)) {
        return yield* new ApiError({ status: 400, message: `Unknown gate: ${gateParam}` })
      }
    }
    const since = yield* parseMillisParam(call.url.searchParams.get("since"), "since")
    const until = yield* parseMillisParam(call.url.searchParams.get("until"), "until")
    if (since !== undefined && until !== undefined && since > until) {
      return yield* new ApiError({ status: 400, message: "since must be at or before until" })
    }
    const before = yield* parseBeforeCursor(call.url.searchParams.get("before"))
    const limit = yield* parseApprovalLimit(call.url.searchParams.get("limit"))
    const targetGate = gateParam === null || gateParam === "" ? undefined : gateParam
    yield* expireOverdue
    const { origin } = yield* WebConfig
    const now = yield* Clock.currentTimeMillis
    yield* expireTimedOutTurns(now)
    yield* purgeExpiredComms(now)
    const filter = {
      ...(since === undefined ? {} : { since }),
      ...(until === undefined ? {} : { until }),
      ...(before === undefined ? {} : { before }),
      limit: limit + 1,
    }
    const perGate = yield* everyGate((gate) =>
      targetGate !== undefined && gate.module.id !== targetGate
        ? Effect.succeed<ReadonlyArray<AgentApproval>>([])
        : Effect.flatMap(
            Effect.flatMap(gate.approvals, (store) => store.listByAgent(call.agentId, status, call.instanceId ?? null, filter)),
            (records) =>
              Effect.forEach(records, (r) => enrichAgentApproval(agentApprovalView(gate, origin, r, now), r, now)),
          ),
    )
    const merged = perGate
      .flat()
      .toSorted((a, b) => b.createdAt - a.createdAt || (a.id < b.id ? 1 : a.id > b.id ? -1 : 0))
    const hasMore = merged.length > limit
    const approvals = hasMore ? merged.slice(0, limit) : merged
    const last = approvals.at(-1)
    const next = hasMore && last !== undefined ? `${last.createdAt}:${last.id}` : null
    return agentJson({ approvals, next } satisfies AgentApprovals)
  })

/** Enriches an `AgentApproval` with live turn-state, comms fields, session siblings, and remaining approved seconds. */
const enrichAgentApproval = (
  view: AgentApproval,
  record: { readonly agentId: string; readonly instanceId: string | null },
  now: number,
) =>
  Effect.gen(function* () {
    const comms = yield* readCommsSnapshot("approval", view.id)
    const sessionPendingIds = yield* listSessionPendingIds(record.agentId, record.instanceId, view.id)
    const remainingApprovedSeconds =
      view.status === "approved" && view.deadline !== null
        ? Math.max(0, Math.floor((view.deadline - now) / 1000))
        : undefined
    return {
      ...view,
      turn_state: comms.turnState,
      question: comms.question,
      reply: comms.reply,
      interactive: comms.interactive,
      sessionPendingIds,
      ...(remainingApprovedSeconds === undefined ? {} : { remainingApprovedSeconds }),
      ...(comms.agentNote === null ? {} : { agentNote: comms.agentNote }),
      turnCount: comms.turnCount,
      turnDeadline: comms.turnDeadline,
      questionDeliveredAt: comms.questionDeliveredAt,
    } satisfies AgentApproval
  })

/** The approval as the agent reads it, and whether it is pending; `404` unless the calling agent opened it. */
const own = (call: AgentCall, id: string) =>
  Effect.gen(function* () {
    yield* expireOverdue
    const { origin } = yield* WebConfig
    const now = yield* Clock.currentTimeMillis
    const found = yield* findApprovalOn(id, (gate, record) =>
      Effect.gen(function* () {
        if (!openedBy(call, record)) return Option.none()
        const view = yield* enrichAgentApproval(agentApprovalView(gate, origin, record, now), record, now)
        return Option.some({
          view,
          pending: record.state._tag === "Pending",
          turnState: view.turn_state,
        })
      }),
    )
    const mine = Option.flatten(found)
    if (Option.isNone(mine)) return yield* notFound
    return mine.value
  })

const waitSeconds = (call: AgentCall) => {
  const param = call.url.searchParams.get("wait")
  if (param === null) return Effect.succeed(0)
  const seconds = /^[0-9]{1,3}$/.test(param) ? Number(param) : Number.NaN
  return seconds <= maxApprovalWaitSeconds
    ? Effect.succeed(seconds)
    : Effect.fail(new ApiError({ status: 400, message: `wait is 0 to ${maxApprovalWaitSeconds} seconds` }))
}

/**
 * GET /v1/agent/approvals/{id}?wait=N: one approval. With `wait`, a pending
 * approval is held up to N seconds until the person decides or asks a question.
 */
export const getApproval = (call: AgentCall, id: string) =>
  Effect.gen(function* () {
    const wait = yield* waitSeconds(call)
    const first = yield* own(call, id)
    if (first.turnState === "waiting_for_agent") {
      yield* stampQuestionDelivered("approval", id)
      return agentJson((yield* own(call, id)).view)
    }
    if (!first.pending || wait === 0) return agentJson(first.view)
    yield* waitOnCliSignal({
      targetId: id,
      agentId: call.agentId,
      instanceId: call.instanceId ?? null,
      waitSeconds: wait,
      ...(call.signal === undefined ? {} : { signal: call.signal }),
      stillPending: Effect.map(own(call, id), (c) => c.pending && c.turnState !== "waiting_for_agent"),
    })
    const latest = yield* own(call, id)
    if (latest.turnState === "waiting_for_agent") {
      yield* stampQuestionDelivered("approval", id)
      return agentJson((yield* own(call, id)).view)
    }
    return agentJson(latest.view)
  })

/** `POST /v1/agent/notes/stage`: stages a creation-time agent note token (`ntk_...`, 60s TTL). */
export const stageNote = (call: AgentCall) =>
  Effect.gen(function* () {
    const body = yield* readBody(StageAgentNoteBody, call)
    const result = yield* Effect.result(
      stageAgentNote({ agentId: call.agentId, instanceId: call.instanceId ?? null, note: body.note }),
    )
    if (result._tag === "Failure") return commsJsonError(result.failure)
    return agentJson(result.success)
  })

/**
 * `POST /v1/agent/approvals/{id}/reply?wait=0..60`: commits an idempotent
 * `<AgentText>` reply, transitions `turn_state = 'replied'`, fires a pure
 * gate-owned push notification, and atomically registers `cliWaiters` to
 * long-poll up to `wait` seconds so the agent never strands an approved item.
 */
export const replyApproval = (call: AgentCall, id: string) =>
  Effect.gen(function* () {
    const wait = yield* waitSeconds(call)
    const body = yield* readBody(AgentReplyBody, call)
    const current = yield* own(call, id)
    const { origin } = yield* WebConfig
    const out = yield* Effect.scoped(
      Effect.gen(function* () {
        // Register cliWait BEFORE commitAgentReply so no follow-up /ask or decision can miss a wakeup.
        const signals = yield* ApprovalSignals
        const preWait =
          wait > 0
            ? yield* signals.cliWait(id, { agentId: call.agentId, instanceId: call.instanceId ?? null })
            : undefined
        const committed = yield* Effect.result(
          commitAgentReply({
            targetKind: "approval",
            targetId: id,
            agentId: call.agentId,
            instanceId: call.instanceId ?? null,
            replyId: body.replyId,
            message: body.message,
            summary: current.view.summary,
            openUrl: approvalUrl(origin, id),
          }),
        )
        if (committed._tag === "Failure") return { err: committed.failure } as const
        if (wait > 0 && preWait !== undefined) {
          yield* waitOnCliSignal({
            targetId: id,
            agentId: call.agentId,
            instanceId: call.instanceId ?? null,
            waitSeconds: wait,
            preRegistered: preWait,
            ...(call.signal === undefined ? {} : { signal: call.signal }),
            stillPending: Effect.map(own(call, id), (c) => c.pending && c.turnState !== "waiting_for_agent"),
          })
        }
        return { reply: committed.success.reply } as const
      }),
    )
    if ("err" in out) return commsJsonError(out.err)
    const after = yield* own(call, id)
    if (after.turnState === "waiting_for_agent") {
      yield* stampQuestionDelivered("approval", id)
    }
    const latest = after.turnState === "waiting_for_agent" ? yield* own(call, id) : after
    return agentJson({
      status: latest.view.status,
      turn_state: latest.view.turn_state,
      question: latest.view.question ?? null,
      reply: latest.view.reply ?? out.reply,
      retryNow: latest.view.status === "approved",
      message: latest.view.message,
      sessionPendingIds: latest.view.sessionPendingIds ?? [],
      ...(latest.view.denyReason === undefined ? {} : { denyReason: latest.view.denyReason }),
      ...(latest.view.expiredBy === undefined ? {} : { expiredBy: latest.view.expiredBy }),
      ...(latest.view.remainingApprovedSeconds === undefined
        ? {}
        : { remainingApprovedSeconds: latest.view.remainingApprovedSeconds }),
    })
  })

/** `POST /v1/agent/approvals/{id}/ack`: extends the working deadline (zero push). */
export const ackApproval = (call: AgentCall, id: string) =>
  Effect.gen(function* () {
    const body = yield* readBody(AgentAckBody, call)
    const result = yield* Effect.result(
      agentAck({
        targetKind: "approval",
        targetId: id,
        agentId: call.agentId,
        instanceId: call.instanceId ?? null,
        timeoutSeconds: body.timeoutSeconds,
      }),
    )
    if (result._tag === "Failure") return commsJsonError(result.failure)
    return agentJson(result.success)
  })

/** `POST /v1/agent/approvals/{id}/note`: attaches a creation-time note to a pending approval. */
export const noteApproval = (call: AgentCall, id: string) =>
  Effect.gen(function* () {
    const body = yield* readBody(AttachAgentNoteBody, call)
    const result = yield* Effect.result(
      attachAgentNote({
        approvalId: id,
        agentId: call.agentId,
        instanceId: call.instanceId ?? null,
        note: body.note,
      }),
    )
    if (result._tag === "Failure") return commsJsonError(result.failure)
    return agentJson(result.success)
  })

/**
 * POST /v1/agent/approvals/{id}/withdraw: withdraws an approval the calling
 * agent opened while it is pending, or approved and not yet sent.
 * Another agent's or instance's approval is 404; one already
 * decided, consumed, expired or withdrawn is 409.
 */
export const withdrawApproval = (call: AgentCall, id: string) =>
  Effect.gen(function* () {
    yield* expireOverdue
    const { origin } = yield* WebConfig
    const now = yield* Clock.currentTimeMillis
    const found = yield* findApprovalOn(id, (gate, record) =>
      Effect.gen(function* () {
        if (!openedBy(call, record)) return Option.none<AgentApproval>()
        const updated = yield* withdrawRecord(gate, id).pipe(
          Effect.catchTags({
            ApprovalNotFound: () => Effect.fail(notFound),
            ApprovalConflict: () =>
              Effect.fail(new ApiError({ status: 409, message: "This approval changed before it could be withdrawn" })),
            IllegalTransition: () =>
              Effect.fail(
                new ApiError({
                  status: 409,
                  message: `Cannot withdraw approval ${id}: it is already ${statusOf(record.state)}`,
                }),
              ),
            DeadlinePassed: () =>
              Effect.fail(new ApiError({ status: 409, message: `Cannot withdraw approval ${id}: it has already expired` })),
          }),
        )
        return Option.some(agentApprovalView(gate, origin, updated, now))
      }),
    )
    const withdrawn = Option.flatten(found)
    if (Option.isNone(withdrawn)) return yield* notFound
    return agentJson(withdrawn.value)
  })
