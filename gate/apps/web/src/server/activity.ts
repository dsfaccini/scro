/**
 * The History page's API (C226): what was asked and how it ended, the yeses
 * for a while that ended and why, and the audit log. What is in force lists
 * only on the Now page (`now.ts`). Everything here reads or narrows access,
 * so a session is enough: ending a grant takes access away (D207).
 */
import { type GateTypes, quoteSuppliedText, revealInvisible } from "@scro/core"
import { GrantScope } from "@scro/core/github"
import { sshGrantReach, SshGrantScope } from "@scro/core/ssh"
import { Clock, Effect, Option, Schema } from "effect"
import { grantScopeText } from "../lib/grant-words"
import { SqlClient } from "effect/sql"
import {
  type ApprovalOutcome,
  AuditFilter,
  type EndedReasonFilter,
  EndedReasonFilter as EndedReasonFilterSchema,
  type EndedYes,
  GrantIdRequest,
  type HistoryItem,
  type HistoryOutcomeFilter,
  HistoryOutcomeFilter as HistoryOutcomeFilterSchema,
} from "../lib/activity-api"
import { EndReason } from "../lib/now-api"
import { endsWhenCovered } from "../lib/approval-status"
import { expireOverdue } from "./approvals/approvals"
import { forgetGrantRememberedPicksInTx } from "./approvals/remembered-picks"
import { ApprovalSignals } from "./approvals/signals"
import type { ApprovalRecordOf, ServedGate } from "./authorize/served-gate"
import { type AnyGate, everyGate, Gates, type GateServices } from "./gate-registry"
import { Audit, type AuditChainVerification, type AuditQuery, type AuditRecord, readAuditChainTip, recentChainedAuditRows, verifyAuditChain } from "./audit"
import { ActionExecutions } from "./authorize/action-executions"
import { ApiError, respond } from "./http"
import { protectedRead, readAuthenticatedJson } from "./sessions"

/** How many approvals `GET /api/activity` lists, newest first. */
export const historyLimit = 100
/** How many ended yeses `GET /api/activity` lists, most recently ended first. */
export const endedLimit = 50
/** Default page size for paginated history and audit endpoints. */
export const defaultPageSize = 50
/** Maximum page size allowed for paginated history and audit endpoints. */
export const maxPageSize = 200
/** Maximum search query length in characters. */
export const maxSearchLength = 128
/** How many audit records one page of the log lists by default. */
export const auditPageSize = defaultPageSize

type AnyRecord = Pick<
  ApprovalRecordOf<unknown, unknown>,
  "id" | "agentId" | "instanceId" | "displayHint" | "intent" | "state" | "approvedAt" | "deniedByPerson" | "endedBy"
>

interface CompoundCursor {
  readonly at: number
  readonly id: string
}

const escapeLike = (value: string): string => value.replace(/[\\%_]/g, (ch) => `\\${ch}`)

const parseLimit = (raw: string | null, fallback: number): Effect.Effect<number, ApiError> => {
  if (raw === null || raw === "") return Effect.succeed(fallback)
  if (!/^-?\d+$/.test(raw)) return Effect.fail(new ApiError({ status: 400, message: "Invalid limit" }))
  const parsed = Number(raw)
  if (!Number.isSafeInteger(parsed)) return Effect.fail(new ApiError({ status: 400, message: "Invalid limit" }))
  return Effect.succeed(Math.min(maxPageSize, Math.max(1, parsed)))
}

const parseMillis = (raw: string | null, label: string): Effect.Effect<number | undefined, ApiError> => {
  if (raw === null || raw === "") return Effect.succeed(undefined)
  if (!/^\d+$/.test(raw)) return Effect.fail(new ApiError({ status: 400, message: `Invalid ${label}` }))
  const parsed = Number(raw)
  if (!Number.isSafeInteger(parsed)) return Effect.fail(new ApiError({ status: 400, message: `Invalid ${label}` }))
  return Effect.succeed(parsed)
}

const parseCursor = (raw: string | null): Effect.Effect<CompoundCursor | undefined, ApiError> => {
  if (raw === null || raw === "") return Effect.succeed(undefined)
  const sep = raw.indexOf(":")
  if (sep <= 0 || sep === raw.length - 1) return Effect.fail(new ApiError({ status: 400, message: "Invalid cursor" }))
  const atRaw = raw.slice(0, sep)
  const id = raw.slice(sep + 1)
  if (!/^\d+$/.test(atRaw) || id.length === 0) return Effect.fail(new ApiError({ status: 400, message: "Invalid cursor" }))
  const at = Number(atRaw)
  if (!Number.isSafeInteger(at)) return Effect.fail(new ApiError({ status: 400, message: "Invalid cursor" }))
  return Effect.succeed({ at, id })
}

const parseSearchPattern = (raw: string | null): Effect.Effect<string | undefined, ApiError> => {
  if (raw === null) return Effect.succeed(undefined)
  const trimmed = raw.trim()
  if (trimmed === "") return Effect.succeed(undefined)
  if (trimmed.length > maxSearchLength) {
    return Effect.fail(new ApiError({ status: 400, message: `Search must be at most ${maxSearchLength} characters` }))
  }
  return Effect.succeed(`%${escapeLike(trimmed.toLowerCase())}%`)
}

const parseGateFilter = (raw: string | null, knownGates: ReadonlySet<string>): Effect.Effect<string | undefined, ApiError> => {
  if (raw === null || raw === "") return Effect.succeed(undefined)
  if (!knownGates.has(raw)) return Effect.fail(new ApiError({ status: 400, message: "Unknown gate" }))
  return Effect.succeed(raw)
}

const parseAgentFilter = (raw: string | null): string | undefined => {
  if (raw === null || raw === "") return undefined
  return raw.toLowerCase()
}

const outcomeStatuses: Readonly<Record<Exclude<HistoryOutcomeFilter, "all">, ReadonlyArray<string>>> = {
  waiting: ["pending"],
  approved: ["approved", "consumed"],
  denied: ["denied"],
  expired: ["expired"],
  settled: ["settled"],
  withdrawn: ["withdrawn"],
}

const CrossGateApprovalRow = Schema.Struct({
  id: Schema.String,
  gate: Schema.String,
  agent_id: Schema.String,
  instance_id: Schema.NullOr(Schema.String),
  display_hint: Schema.NullOr(Schema.String),
  intent: Schema.String,
  state: Schema.String,
  approved_at: Schema.NullOr(Schema.Number),
  denied_by_person: Schema.NullOr(Schema.Number),
  ended_by: Schema.NullOr(EndReason),
  created_at: Schema.Number,
})

const CrossGateEndedRow = Schema.Struct({
  id: Schema.String,
  gate: Schema.String,
  approval_id: Schema.NullOr(Schema.String),
  bundle_activation_id: Schema.NullOr(Schema.String),
  agent_id: Schema.String,
  group_id: Schema.NullOr(Schema.String),
  scope: Schema.String,
  used: Schema.Number,
  uses: Schema.Number,
  expires_at: Schema.Number,
  revoked_at: Schema.NullOr(Schema.Number),
  revoke_reason: Schema.NullOr(EndReason),
  ended_at: Schema.Number,
})

const AgentIdRow = Schema.Struct({ agent_id: Schema.String })
const GateIdRow = Schema.Struct({ gate: Schema.String })

const outcomeOf = (record: AnyRecord, held: boolean): ApprovalOutcome => {
  switch (record.state._tag) {
    case "Pending":
      return held ? "waiting" : "stopped-waiting"
    case "Approved":
      return "approved-unused"
    case "Consumed":
      return "approved-used"
    case "Denied":
      return record.deniedByPerson ? "denied" : "denied-by-block"
    case "Expired":
      if (record.state.reason === "restart") return "expired-by-restart"
      if (record.state.reason === "start-over") return "expired-by-start-over"
      if (record.state.reason === "upgrade") return "expired-by-upgrade"
      return record.approvedAt === null ? "expired" : record.endedBy !== null ? "approved-ended" : "approved-never-retried"
    case "Settled":
      return record.state.by._tag === "Grant" ? "settled-by-grant" : "settled-by-policy"
    case "Withdrawn":
      return "withdrawn"
  }
}

const decidedAt = (record: AnyRecord): number | null => {
  switch (record.state._tag) {
    case "Pending":
      return null
    case "Approved":
      return record.state.approvedAt
    case "Consumed":
      return record.state.consumedAt
    case "Denied":
      return record.state.deniedAt
    case "Expired":
      return record.state.expiredAt
    case "Settled":
      return record.state.settledAt
    case "Withdrawn":
      return record.state.withdrawnAt
  }
}

const granted = (record: AnyRecord): boolean =>
  (record.state._tag === "Approved" || record.state._tag === "Consumed") && record.state.grant !== null

const historyItem = <T extends GateTypes>(
  gate: ServedGate<T, GateServices>,
  record: Pick<
    ApprovalRecordOf<T["intent"], T["grantScope"]>,
    "id" | "agentId" | "instanceId" | "displayHint" | "intent" | "state" | "approvedAt" | "deniedByPerson" | "endedBy"
  >,
) =>
  Effect.map(
    ApprovalSignals.use((signals) => signals.held(record.id)),
    (held): HistoryItem => ({
      id: record.id,
      gate: gate.module.id,
      agentId: record.agentId,
      instanceId: record.instanceId,
      displayHint: record.displayHint,
      summary: gate.module.intentSummary(record.intent),
      title: gate.pages.intentTitle(record.intent),
      outcome: outcomeOf(record, held),
      granted: granted(record),
      createdAt: record.state.createdAt,
      decidedAt: decidedAt(record),
    }),
  )

interface RequestsQuery {
  readonly before?: CompoundCursor
  readonly since?: number
  readonly until?: number
  readonly agent?: string
  readonly gate?: string
  readonly outcome: HistoryOutcomeFilter
  readonly qPattern?: string
  readonly limit: number
}

const decodeHistoryRow = (gateById: ReadonlyMap<string, AnyGate>, row: typeof CrossGateApprovalRow.Type) =>
  Effect.gen(function* () {
    const served = gateById.get(row.gate)
    if (served === undefined) {
      yield* Effect.logWarning(`approval ${row.id} of unknown gate ${row.gate} is skipped in history`)
      return Option.none<HistoryItem>()
    }
    return yield* served.use((gate) =>
      Effect.gen(function* () {
        const intent = yield* Effect.fromResult(gate.pages.parseIntent(row.intent)).pipe(Effect.option)
        const state = yield* Schema.decodeEffect(gate.pages.stateJson)(row.state).pipe(Effect.option)
        if (Option.isNone(intent) || Option.isNone(state)) {
          yield* Effect.logWarning(`approval ${row.id} of gate ${row.gate} is skipped: failed to decode`)
          return Option.none<HistoryItem>()
        }
        return Option.some(
          yield* historyItem(gate, {
            id: row.id,
            agentId: row.agent_id.toLowerCase(),
            instanceId: row.instance_id,
            displayHint: row.display_hint,
            intent: intent.value,
            state: state.value,
            approvedAt: row.approved_at,
            deniedByPerson: row.denied_by_person === 1,
            endedBy: row.ended_by,
          }),
        )
      }),
    )
  })

const queryRequests = (query: RequestsQuery) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const gateById = new Map((yield* Gates).map((g) => [g.id, g]))
    const outcomeFilter =
      query.outcome === "all"
        ? sql`1`
        : sql`status IN ${sql.in(outcomeStatuses[query.outcome])}`
    const qFilter =
      query.qPattern === undefined
        ? sql`1`
        : sql`(lower(id) LIKE ${query.qPattern} ESCAPE '\\'
            OR lower(subject) LIKE ${query.qPattern} ESCAPE '\\'
            OR lower(agent_id) LIKE ${query.qPattern} ESCAPE '\\'
            OR lower(coalesce(display_hint, '')) LIKE ${query.qPattern} ESCAPE '\\'
            OR lower(intent) LIKE ${query.qPattern} ESCAPE '\\')`
    const cursorFilter =
      query.before === undefined
        ? sql`1`
        : sql`(created_at < ${query.before.at} OR (created_at = ${query.before.at} AND id < ${query.before.id}))`
    const rawRows = yield* sql`
      SELECT id, gate, agent_id, instance_id, display_hint, intent, state, approved_at, denied_by_person, ended_by, created_at
      FROM approvals
      WHERE ${outcomeFilter}
        AND (${query.since ?? null} IS NULL OR created_at >= ${query.since ?? null})
        AND (${query.until ?? null} IS NULL OR created_at <= ${query.until ?? null})
        AND (${query.agent ?? null} IS NULL OR agent_id = ${query.agent ?? null})
        AND (${query.gate ?? null} IS NULL OR gate = ${query.gate ?? null})
        AND ${qFilter}
        AND ${cursorFilter}
      ORDER BY created_at DESC, id DESC
      LIMIT ${query.limit + 1}`.pipe(Effect.orDie)
    const rows = yield* Schema.decodeUnknownEffect(Schema.Array(CrossGateApprovalRow))(rawRows).pipe(Effect.orDie)
    const page = rows.slice(0, query.limit)
    const decoded = yield* Effect.forEach(page, (row) => decodeHistoryRow(gateById, row))
    const items = decoded.flatMap((entry) => (Option.isSome(entry) ? [entry.value] : []))
    const agentRows = yield* sql`SELECT DISTINCT agent_id FROM approvals ORDER BY agent_id`.pipe(
      Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(AgentIdRow))),
      Effect.orDie,
    )
    const gateRows = yield* sql`SELECT DISTINCT gate FROM approvals ORDER BY gate`.pipe(
      Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(GateIdRow))),
      Effect.orDie,
    )
    const last = page.at(-1)
    return {
      items,
      agents: agentRows.map((row) => row.agent_id),
      gates: gateRows.map((row) => row.gate),
      next: rows.length > query.limit && last !== undefined ? `${last.created_at}:${last.id}` : null,
    }
  })

interface EndedQuery {
  readonly before?: CompoundCursor
  readonly since?: number
  readonly until?: number
  readonly agent?: string
  readonly gate?: string
  readonly reason: EndedReasonFilter
  readonly qPattern?: string
  readonly limit: number
}

const decodeEndedRow = (gateById: ReadonlyMap<string, AnyGate>, row: typeof CrossGateEndedRow.Type, now: number) =>
  Effect.gen(function* () {
    const served = gateById.get(row.gate)
    if (served === undefined) {
      yield* Effect.logWarning(`grant ${row.id} of unknown gate ${row.gate} is skipped in history`)
      return Option.none<EndedYes>()
    }
    return yield* served.use((gate) =>
      Schema.decodeEffect(gate.pages.grantScopeJson)(row.scope).pipe(
        Effect.map((scope): Option.Option<EndedYes> =>
          Option.some({
            id: row.id,
            gate: gate.module.id,
            approvalId: row.approval_id,
            ...(row.bundle_activation_id === null ? {} : { bundleActivationId: row.bundle_activation_id }),
            agentId: scope.agentId.toLowerCase(),
            groupId: row.group_id,
            reach: gate.pages.grantReach(scope),
            ended: row.revoked_at !== null ? (row.revoke_reason ?? "person") : row.used >= row.uses ? "used-up" : "ran-out",
            endedAt: row.revoked_at ?? Math.min(row.expires_at, now),
            used: row.used,
            uses: scope.limit.uses,
          }),
        ),
        Effect.catch(() =>
          Effect.as(Effect.logWarning(`grant ${row.id} of gate ${row.gate} is ignored: its scope does not decode`), Option.none<EndedYes>()),
        ),
      ),
    )
  })

const queryEnded = (query: EndedQuery, now: number) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const gateById = new Map((yield* Gates).map((g) => [g.id, g]))
    const endedExpr = sql`coalesce(revoked_at, min(expires_at, ${now}))`
    const reasonFilter =
      query.reason === "all"
        ? sql`1`
        : query.reason === "ran-out"
          ? sql`(revoked_at IS NULL AND used < uses AND expires_at <= ${now})`
          : query.reason === "used-up"
            ? sql`(revoked_at IS NULL AND used >= uses)`
            : sql`(revoked_at IS NOT NULL AND coalesce(revoke_reason, 'person') = ${query.reason})`
    const qFilter =
      query.qPattern === undefined
        ? sql`1`
        : sql`(lower(id) LIKE ${query.qPattern} ESCAPE '\\'
            OR lower(coalesce(approval_id, '')) LIKE ${query.qPattern} ESCAPE '\\'
            OR lower(coalesce(bundle_activation_id, '')) LIKE ${query.qPattern} ESCAPE '\\'
            OR lower(agent_id) LIKE ${query.qPattern} ESCAPE '\\'
            OR lower(scope) LIKE ${query.qPattern} ESCAPE '\\')`
    const cursorFilter =
      query.before === undefined
        ? sql`1`
        : sql`(${endedExpr} < ${query.before.at} OR (${endedExpr} = ${query.before.at} AND id < ${query.before.id}))`
    const rawRows = yield* sql`
      SELECT id, gate, approval_id, bundle_activation_id, agent_id, group_id, scope, used, uses, expires_at, revoked_at, revoke_reason, ${endedExpr} AS ended_at
      FROM grants
      WHERE (revoked_at IS NOT NULL OR expires_at <= ${now} OR used >= uses)
        AND ${reasonFilter}
        AND (${query.since ?? null} IS NULL OR ${endedExpr} >= ${query.since ?? null})
        AND (${query.until ?? null} IS NULL OR ${endedExpr} <= ${query.until ?? null})
        AND (${query.agent ?? null} IS NULL OR agent_id = ${query.agent ?? null})
        AND (${query.gate ?? null} IS NULL OR gate = ${query.gate ?? null})
        AND ${qFilter}
        AND ${cursorFilter}
      ORDER BY ${endedExpr} DESC, id DESC
      LIMIT ${query.limit + 1}`.pipe(Effect.orDie)
    const rows = yield* Schema.decodeUnknownEffect(Schema.Array(CrossGateEndedRow))(rawRows).pipe(Effect.orDie)
    const page = rows.slice(0, query.limit)
    const decoded = yield* Effect.forEach(page, (row) => decodeEndedRow(gateById, row, now))
    const items = decoded.flatMap((entry) => (Option.isSome(entry) ? [entry.value] : []))
    const agentRows = yield* sql`SELECT DISTINCT agent_id FROM grants ORDER BY agent_id`.pipe(
      Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(AgentIdRow))),
      Effect.orDie,
    )
    const gateRows = yield* sql`SELECT DISTINCT gate FROM grants ORDER BY gate`.pipe(
      Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(GateIdRow))),
      Effect.orDie,
    )
    const last = page.at(-1)
    return {
      items,
      agents: agentRows.map((row) => row.agent_id),
      gates: gateRows.map((row) => row.gate),
      next: rows.length > query.limit && last !== undefined ? `${last.ended_at}:${last.id}` : null,
    }
  })

/** GET /api/history/requests: paginated, filterable approvals across every gate (protected read `gate.read` + `check-live`). */
export const listHistoryRequests = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        const params = new URL(request.url).searchParams
        const knownGates = new Set((yield* Gates).map((g) => g.id))
        const before = yield* parseCursor(params.get("before"))
        const since = yield* parseMillis(params.get("since"), "since")
        const until = yield* parseMillis(params.get("until"), "until")
        const agent = parseAgentFilter(params.get("agent"))
        const gate = yield* parseGateFilter(params.get("gate"), knownGates)
        const outcome = yield* Schema.decodeUnknownEffect(HistoryOutcomeFilterSchema)(params.get("outcome") ?? "all").pipe(
          Effect.mapError(() => new ApiError({ status: 400, message: "Unknown outcome filter" })),
        )
        const qPattern = yield* parseSearchPattern(params.get("q"))
        const limit = yield* parseLimit(params.get("limit"), defaultPageSize)
        yield* expireOverdue
        return Response.json(
          yield* queryRequests({
            ...(before === undefined ? {} : { before }),
            ...(since === undefined ? {} : { since }),
            ...(until === undefined ? {} : { until }),
            ...(agent === undefined ? {} : { agent }),
            ...(gate === undefined ? {} : { gate }),
            outcome,
            ...(qPattern === undefined ? {} : { qPattern }),
            limit,
          }),
        )
      }),
    ),
  )

/** GET /api/history/ended: paginated, filterable ended grants across every gate (protected read `gate.read` + `check-live`). */
export const listHistoryEnded = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        const params = new URL(request.url).searchParams
        const knownGates = new Set((yield* Gates).map((g) => g.id))
        const before = yield* parseCursor(params.get("before"))
        const since = yield* parseMillis(params.get("since"), "since")
        const until = yield* parseMillis(params.get("until"), "until")
        const agent = parseAgentFilter(params.get("agent"))
        const gate = yield* parseGateFilter(params.get("gate"), knownGates)
        const reason = yield* Schema.decodeUnknownEffect(EndedReasonFilterSchema)(params.get("reason") ?? "all").pipe(
          Effect.mapError(() => new ApiError({ status: 400, message: "Unknown end reason filter" })),
        )
        const qPattern = yield* parseSearchPattern(params.get("q"))
        const limit = yield* parseLimit(params.get("limit"), defaultPageSize)
        const now = yield* Clock.currentTimeMillis
        return Response.json(
          yield* queryEnded(
            {
              ...(before === undefined ? {} : { before }),
              ...(since === undefined ? {} : { since }),
              ...(until === undefined ? {} : { until }),
              ...(agent === undefined ? {} : { agent }),
              ...(gate === undefined ? {} : { gate }),
              reason,
              ...(qPattern === undefined ? {} : { qPattern }),
              limit,
            },
            now,
          ),
        )
      }),
    ),
  )

/** GET /api/activity: backwards-compatible wrapper returning the newest approvals and ended grants (protected read `gate.read` + `check-live`). */
export const getActivity = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        yield* expireOverdue
        const now = yield* Clock.currentTimeMillis
        const [requests, ended] = yield* Effect.all([
          queryRequests({ outcome: "all", limit: historyLimit }),
          queryEnded({ reason: "all", limit: endedLimit }, now),
        ])
        return Response.json({ history: requests.items, ended: ended.items })
      }),
    ),
  )

/**
 * POST /api/grants/revoke: ends a live grant now. It takes access away, so
 * the session is enough; the audit log records which passkey's session did it.
 */
export const revokeGrant = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { session, body } = yield* readAuthenticatedJson(GrantIdRequest, request)
      const sql = yield* SqlClient.SqlClient
      const revoked = yield* Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        const revokedBy = yield* everyGate((gate) =>
          Effect.flatMap(gate.grants, (store) =>
            Effect.map(store.revoke(body.grantId, now, "person"), Option.map((agentId) => ({ gate: gate.module.id, agentId }))),
          ),
        )
        const match = Option.firstSomeOf(revokedBy)
        if (Option.isNone(match)) return false
        yield* forgetGrantRememberedPicksInTx(body.grantId)
        yield* (yield* Audit).record({
          kind: "grant.revoke",
          gate: match.value.gate,
          agentId: match.value.agentId,
          grantId: body.grantId,
          passkeyId: session.passkeyId,
          data: {},
        })
        return true
      }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
      if (!revoked) {
        return yield* new ApiError({ status: 409, message: "This grant already ended or was revoked. Reload the page." })
      }
      return Response.json({ ok: true })
    }),
  )

const queries: { readonly [F in AuditFilter]: Omit<AuditQuery, "agentId" | "gate" | "since" | "until" | "qPattern" | "before" | "limit"> } = {
  all: { kinds: [] },
  denied: { kinds: ["decision"], decision: "deny" },
  allowed: { kinds: ["decision"], decision: "allow" },
  approvals: { kinds: ["approval."] },
  grants: { kinds: ["grant."] },
  blocks: { kinds: ["agent.", "instance.", "branch."] },
  sessions: { kinds: ["session.", "push.", "recovery.", "passkey."] },
}

const field = (data: unknown, key: string): unknown =>
  typeof data === "object" && data !== null && !Array.isArray(data) ? Reflect.get(data, key) : undefined

const text = (data: unknown, key: string): string | undefined => {
  const value = field(data, key)
  return typeof value === "string" ? value : undefined
}

const quotedField = (data: unknown, key: string): string | undefined => {
  const value = text(data, key)
  return value === undefined ? undefined : quoteSuppliedText(value)
}

const number = (data: unknown, key: string): number | undefined => {
  const value = field(data, key)
  return typeof value === "number" ? value : undefined
}

/** The policy version a row names: "policy version 4". */
const versionWords = (data: unknown): string => {
  const version = number(data, "version")
  return version === undefined ? "a policy version" : `policy version ${version}`
}

const strings = (data: unknown, key: string): ReadonlyArray<string> => {
  const value = field(data, key)
  return Array.isArray(value) ? value.filter((v) => typeof v === "string") : []
}

/** Why the authorizer answered as it did, in words; the stored code when it has none. */
const reasons: Readonly<Record<string, string>> = {
  policy: "the policy",
  approval: "your approval",
  grant: "a grant",
  credential: "no GitHub token fits it",
  "denied-by-person": "you denied it within the hour",
  expired: "its approval expired",
  frozen: "it would move a frozen branch",
  "freeze-lookup": "scro could not look up a branch to freeze",
  "paired-grant": "allowed by a grant's tracked-ID paired delete",
  "teardown-grant": "allowed as the delete of what an approved create made",
  unreviewable: "scro could not show it to you well enough to ask",
  changed: "it changed since it was approved",
  malformed: "scro could not read the proxy process's call",
  internal: "scro failed to decide",
  unclassified: "scro could not classify it",
  "pending-cap": "too many of the agent's requests were waiting for you",
  used: "its approval was already used",
  waiting: "you had not decided when the agent stopped waiting",
  withdrawn: "the agent withdrew its approval request",
  blocked: "you blocked the agent",
  "instance-blocked": "you blocked this agent instance",
}

const scopeText = (data: unknown, gate: string | null | undefined): string => {
  const limited = (reach: string, limit: { readonly minutes: number; readonly uses: number }) =>
    `${quoteSuppliedText(reach)}, for ${limit.minutes} min or ${limit.uses} uses`
  if (gate === "ssh") {
    return Option.match(Schema.decodeUnknownOption(Schema.fromJsonString(SshGrantScope))(text(data, "scope") ?? ""), {
      onNone: () => "a grant",
      onSome: (s) => limited(sshGrantReach(s), s.limit),
    })
  }
  const scope = Schema.decodeUnknownOption(Schema.fromJsonString(GrantScope))(text(data, "scope") ?? "")
  return Option.match(scope, {
    onNone: () => "a grant",
    onSome: (s) => limited(grantScopeText(s), s.limit),
  })
}

/** Why a freeze ended, in words: the stored reason, or the PR's state when it closed or merged. */
const unfreezeReasons: Readonly<Record<string, string>> = {
  lifted: "you lifted it with your passkey",
  "auto-merge-off": "auto-merge is off and the PR is out of the merge queue",
  "label-removed": "the merge label is gone from the PR",
}

const auditData = (data: string): unknown => Option.getOrUndefined(Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Unknown))(data))

/**
 * The agent's unverified label (`display_hint`) a record carries. History
 * shows it boxed beside the record, never inside `auditText`, so no label
 * reads as scro's words.
 */
export const auditHint = (record: Pick<AuditRecord, "data">): string | undefined => text(auditData(record.data), "displayHint")

/** What became of a login scro let through. scro sees no more of it than its signature. */
const sshOutcomes: Readonly<Record<string, string>> = {
  succeeded: "signed the login",
  refused_pre_exec: "did not sign the login",
  outcome_unknown: "cannot tell whether it signed the login",
}

/** One record in one line, from the fields scro stored for its kind. */
export const auditText = (record: Pick<AuditRecord, "kind" | "data" | "grant_id" | "approval_id"> & Partial<Pick<AuditRecord, "gate">>): string => {
  const data = auditData(record.data)
  const grant = record.grant_id ?? "a grant"
  switch (record.kind) {
    case "decision": {
      const actions = strings(data, "actions")
      const reason = text(data, "reason")
      const instanceId = text(data, "instanceId")
      const request = [text(data, "method"), quotedField(data, "path")].filter((p) => p !== undefined).join(" ")
      const who = instanceId === undefined ? "" : ` [${revealInvisible(instanceId)}]`
      return [
        `${text(data, "decision") ?? "answered"} ${request}${who}`.trim(),
        actions.length === 0 ? "" : ` (${actions.map(quoteSuppliedText).join(", ")})`,
        reason === undefined ? "" : `: ${Object.hasOwn(reasons, reason) ? reasons[reason] : quoteSuppliedText(reason)}`,
      ].join("")
    }
    case "approval.create":
      return "the agent asked; scro opened an approval"
    case "approval.approve":
      return "you approved with your passkey"
    case "approval.deny": {
      const said = quotedField(data, "reason")
      const stands = number(data, "until") !== undefined ? "; the same request, however it is worded, is denied for an hour" : ""
      return `you denied${stands}${said === undefined ? "" : `; you told the agent ${said}`}`
    }
    case "approval.expire":
      switch (text(data, "reason")) {
        case "changed":
          return "expired: the request changed since you approved it"
        case "restart":
          return "ended: scro restarted before you decided"
        case "start-over":
          return "ended when the vault started over"
        case "upgrade":
          return "ended when scro was upgraded, before you decided"
        default:
          return "expired"
      }
    case "approval.extend":
      return "retry window started again for 15 min after a restart unlock"
    case "approval.consume":
      // An action.v1 call hands its approval over before the proxy process acts; `action.outcome` says what came of it.
      return text(data, "actionId") === undefined
        ? "the approved request went through"
        : `scro passed the approved ${record.gate === "ssh" ? "login" : "operation"} to the proxy process`
    case "approval.end":
      switch (text(data, "reason")) {
        case "block":
          return "ended when you blocked the agent, before it sent the request"
        case "instance-block":
          return "ended when you blocked this agent instance, before it sent the request"
        case "replaced":
          return "a wider yes you signed replaced it, before the agent sent the request"
        case "policy":
          return "ended before the agent sent the request: the policy now decides it"
        case "forbidden":
          return "ended before the agent sent the request: the policy no longer permits it"
        case "start-over":
          return "ended when the vault started over, before the agent sent the request"
        case "upgrade":
          return "ended when scro was upgraded, before the agent sent the request"
        default:
          return "you ended it before the agent sent the request"
      }
    case "approval.repeat":
      return `the agent asked again for a request you approved that never went through (${text(data, "of") ?? "an approval"})`
    case "approval.ask_again":
      return text(data, "reason") === "policy"
        ? `${versionWords(data)} allows the request, so the deny that stood for an hour ended`
        : "you ended the deny that stood for an hour: the agent's next try asks you"
    case "approval.settle": {
      const version = number(data, "version")
      if (endsWhenCovered(record.gate)) {
        return `${version === undefined ? grant : `policy version ${version}`} now covers it, so this login ended: the agent has to run it again`
      }
      return version === undefined ? `${grant} lets it through, so it no longer waits` : `policy version ${version} allows it, so it no longer waits`
    }
    case "approval.withdraw":
      return text(data, "was") === "approved"
        ? "the agent withdrew it before sending the request"
        : "the agent withdrew its approval request"
    case "proposal.withdraw":
      return "the agent withdrew its policy proposal"
    case "grant.create":
      return `you granted ${scopeText(data, record.gate)}`
    case "grant.use":
      return `${grant} let a request through (${number(data, "count") ?? 1} ${number(data, "count") === 1 ? "use" : "uses"})`
    case "grant.revoke":
      switch (text(data, "reason")) {
        case "replaced":
          return `a wider yes you signed replaced ${grant}`
        case "policy":
          return `${versionWords(data)} allows its request, so ${grant} ended: the policy now decides it`
        case "forbidden":
          return `${versionWords(data)} no longer permits ${grant}, so it ended`
        case "start-over":
          return `${grant} ended when the vault started over`
        case "upgrade":
          return `${grant} ended when scro was upgraded`
        default:
          return `you ended ${grant}`
      }
    case "agent.block": {
      const denied = strings(data, "denied").length
      const ended = strings(data, "ended").length + strings(data, "revoked").length
      return `you blocked the agent for an hour; ${denied} pending ${denied === 1 ? "request" : "requests"} denied${ended === 0 ? "" : `, and what it was allowed for now ended`}`
    }
    case "agent.unblock":
      return "you lifted the agent's block with your passkey"
    case "instance.block": {
      const denied = strings(data, "denied").length
      const inst = text(data, "instanceId") ?? "an instance"
      return `you blocked instance ${inst} for an hour; ${denied} pending ${denied === 1 ? "request" : "requests"} denied`
    }
    case "instance.unblock":
      return `you lifted the block on instance ${text(data, "instanceId") ?? "an instance"} with your passkey`
    case "branch.freeze":
      return `froze ${quotedField(data, "branch") ?? "a branch"} in ${quotedField(data, "repo") ?? "a repo"} for ${quotedField(data, "prRepo") ?? ""}#${number(data, "pr") ?? ""}`
    case "branch.unfreeze": {
      const reason = text(data, "reason") ?? "over"
      const why = Object.hasOwn(unfreezeReasons, reason) ? unfreezeReasons[reason] : `the PR is ${reason === "merged" || reason === "closed" ? reason : quoteSuppliedText(reason)}`
      return `unfroze ${quotedField(data, "branch") ?? "a branch"} in ${quotedField(data, "repo") ?? "a repo"}: ${why}`
    }
    case "branch.unfreeze_ask":
      return `the agent asked you to unfreeze ${quotedField(data, "branch") ?? "a branch"} in ${quotedField(data, "repo") ?? "a repo"}`
    case "session.end_all":
      return field(data, "vaultWide") === true
        ? "you signed out all devices across the vault"
        : "you signed out your devices"
    case "push.stop":
      return `you stopped notifications to ${text(data, "device") ?? "a device"}`
    case "vault.start_over_authorize":
      return "the operator authorized a one-time staged start-over transition in gate.db"
    case "recovery.issue":
      return "scro-gate-admin recover printed a recovery code on the server's console"
    case "passkey.recover":
      return `a recovery code registered the passkey ${text(data, "name") ?? "with no name"}`
    case "hetzner.create_pending":
      return `authorized Hetzner server create ${quotedField(data, "server") ?? ""} under prefix ${quotedField(data, "prefix") ?? ""} (awaiting server id)`
    case "hetzner.server_tracked":
      return `tracked Hetzner server ${text(data, "serverId") ?? ""} (${quotedField(data, "server") ?? ""}) created under ${grant}`
    case "hetzner.create_untracked":
      return `did not track Hetzner server create for paired delete: ${text(data, "reason") ?? "ambiguous outcome"}`
    case "hetzner.paired_delete":
      return `deleted tracked Hetzner server ${text(data, "serverId") ?? ""} (${quotedField(data, "server") ?? ""}) under ${grant}`
    case "teardown.pending":
      return `sent the create whose result ${grant} may delete`
    case "teardown.tracked":
      return `${grant} may delete ${text(data, "resourceKind") ?? "resource"} ${quotedField(data, "resourceId") ?? ""}, which its create made`
    case "teardown.untracked":
      return `${grant} may delete nothing: ${text(data, "reason") ?? "scro could not tell what its create made"}`
    case "teardown.delete":
      return `deleted ${text(data, "resourceKind") ?? "resource"} ${quotedField(data, "resourceId") ?? ""}, which the create of ${grant} made`
    case "action.outcome":
    case "action.outcome_unknown": {
      const state = text(data, "state") ?? "unknown"
      const target = text(data, "targetId") ?? ""
      const op = text(data, "operationId") ?? ""
      const role = text(data, "requestedRole") ?? ""
      const ref = text(data, "resourceRef") ?? ""
      const pv = number(data, "policyVersion")
      const opSha = text(data, "opSha256")
      const sqlRev = text(data, "sqlRevision")
      const rows = number(data, "rowCount")
      const dur = number(data, "durationMs")
      const refusal = text(data, "refusalReason")
      const parts = [
        `${record.gate === "ssh" ? (sshOutcomes[state] ?? `login ${state}`) : `execution ${state}`}: ${target}/${op}`,
        role ? `role ${role}` : "",
        ref ? `ref ${ref}` : "",
        pv !== undefined ? `policy v${pv}` : "",
        opSha ? `op ${opSha.slice(0, 12)}` : "",
        sqlRev ? `${ref.startsWith("ssh_target:") ? "signature" : "sql"} ${sqlRev}` : "",
        rows !== undefined ? `${rows} ${rows === 1 ? "row" : "rows"}` : "",
        dur !== undefined ? `${dur} ms` : "",
        refusal ? `reason ${refusal}` : "",
      ].filter(Boolean)
      return parts.join(" · ")
    }
    default:
      return record.kind
  }
}

const AuditParams = Schema.Struct({
  show: AuditFilter,
  agent: Schema.optionalKey(Schema.String),
  before: Schema.optionalKey(Schema.NumberFromString),
})

/** GET /api/audit?show=…&agent=…&gate=…&since=…&until=…&q=…&limit=…&before=…: one page of the audit log, newest first (protected read `gate.read` + `check-live`). */
export const listAudit = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        const params = new URL(request.url).searchParams
        const knownGates = new Set((yield* Gates).map((g) => g.id))
        const query = yield* Schema.decodeUnknownEffect(AuditParams)({
          show: params.get("show") ?? "all",
          ...(params.get("agent") === null || params.get("agent") === "" ? {} : { agent: params.get("agent") }),
          ...(params.get("before") === null ? {} : { before: params.get("before") }),
        }).pipe(Effect.mapError(() => new ApiError({ status: 400, message: "Unknown audit filter" })))
        const gate = yield* parseGateFilter(params.get("gate"), knownGates)
        const since = yield* parseMillis(params.get("since"), "since")
        const until = yield* parseMillis(params.get("until"), "until")
        const qPattern = yield* parseSearchPattern(params.get("q"))
        const limit = yield* parseLimit(params.get("limit"), defaultPageSize)
        const audit = yield* Audit
        const rows = yield* audit.list({
          ...queries[query.show],
          ...(query.agent === undefined ? {} : { agentId: query.agent }),
          ...(gate === undefined ? {} : { gate }),
          ...(since === undefined ? {} : { since }),
          ...(until === undefined ? {} : { until }),
          ...(qPattern === undefined ? {} : { qPattern }),
          ...(query.before === undefined ? {} : { before: query.before }),
          limit: limit + 1,
        })
        const page = rows.slice(0, limit)
        return Response.json({
          entries: page.map((row) => {
            const displayHint = auditHint(row)
            return {
              id: row.id,
              at: row.at,
              kind: row.kind,
              gate: row.gate,
              agentId: row.agent_id,
              approvalId: row.approval_id,
              text: auditText(row),
              ...(displayHint === undefined ? {} : { displayHint }),
            }
          }),
          agents: yield* audit.agents,
          gates: yield* audit.gates,
          next: rows.length > limit ? (page.at(-1)?.id ?? null) : null,
        })
      }),
    ),
  )

const auditChainCacheTtlMs = 10_000

interface CachedAuditChain {
  readonly checkedAt: number
  readonly tipSeq: number | null
  readonly tipHash: string | null
  readonly result: AuditChainVerification
  readonly recent: ReadonlyArray<{
    readonly id: number
    readonly seq: number
    readonly at: number
    readonly kind: string
    readonly gate: string | null
    readonly agentId: string | null
    readonly prevHash: string
    readonly entryHash: string
    readonly principalId?: string
    readonly workspaceId?: string
  }>
}

const auditChainCacheBySql = new WeakMap<SqlClient.SqlClient, CachedAuditChain>()
const auditChainInFlightBySql = new WeakMap<
  SqlClient.SqlClient,
  Effect.Effect<{
    readonly result: AuditChainVerification
    readonly recent: CachedAuditChain["recent"]
  }>
>()

/** GET /api/audit/chain: verifies Gate's SHA-256 audit hash chain with single-flight coalescing and tip-keyed TTL caching. */
export const getAuditChain = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        const now = yield* Clock.currentTimeMillis
        const tip = yield* readAuditChainTip
        const tipSeq = tip?.seq ?? null
        const tipHash = tip?.entry_hash ?? null
        const cached = auditChainCacheBySql.get(sql)
        const computeFresh = Effect.gen(function* () {
          const [result, recentRows] = yield* Effect.all([verifyAuditChain, recentChainedAuditRows(12)])
          const recent = recentRows.map((row) => ({
            id: row.id,
            seq: row.seq,
            at: row.at,
            kind: row.kind,
            gate: row.gate,
            agentId: row.agent_id,
            prevHash: row.prev_hash === "genesis" ? "genesis" : row.prev_hash.slice(0, 12),
            entryHash: row.entry_hash.slice(0, 12),
            ...(row.principal_id === null ? {} : { principalId: row.principal_id }),
            ...(row.workspace_id === null ? {} : { workspaceId: row.workspace_id }),
          }))
          if (result.ok) {
            auditChainCacheBySql.set(sql, {
              checkedAt: yield* Clock.currentTimeMillis,
              tipSeq: result.count === 0 ? null : result.count,
              tipHash: result.tipHash,
              result,
              recent,
            })
          } else {
            auditChainCacheBySql.delete(sql)
          }
          return { result, recent }
        })

        let loaded: { readonly result: AuditChainVerification; readonly recent: CachedAuditChain["recent"] }
        if (
          cached !== undefined &&
          cached.result.ok &&
          cached.tipSeq === tipSeq &&
          cached.tipHash === tipHash &&
          now - cached.checkedAt < auditChainCacheTtlMs &&
          now >= cached.checkedAt
        ) {
          loaded = { result: cached.result, recent: cached.recent }
        } else {
          const existing = auditChainInFlightBySql.get(sql)
          if (existing !== undefined) {
            loaded = yield* existing
          } else {
            let flight: Effect.Effect<{
              readonly result: AuditChainVerification
              readonly recent: CachedAuditChain["recent"]
            }>
            flight = yield* Effect.cached(
              computeFresh.pipe(
                Effect.provideService(SqlClient.SqlClient, sql),
                Effect.ensuring(
                  Effect.sync(() => {
                    if (auditChainInFlightBySql.get(sql) === flight) {
                      auditChainInFlightBySql.delete(sql)
                    }
                  }),
                ),
              ),
            )
            auditChainInFlightBySql.set(sql, flight)
            loaded = yield* flight
          }
        }

        const { result, recent } = loaded
        const latestSeq = tipSeq ?? recent[0]?.seq ?? null
        if (result.ok) {
          return Response.json({
            ok: true,
            checkedCount: result.count,
            latestSeq,
            tipHash: result.tipHash === null ? null : result.tipHash.slice(0, 12),
            recent,
          })
        }
        return Response.json({
          ok: false,
          checkedCount: result.checked ?? 0,
          latestSeq,
          brokenSeq: result.seq,
          brokenId: result.id,
          reason: result.reason,
          recent,
        })
      }),
    ),
  )

/** GET /api/history/executions: separate outcome receipts for `action.v1` calls. */
export const listActionExecutions = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        const params = new URL(request.url).searchParams
        const limit = yield* parseLimit(params.get("limit"), defaultPageSize)
        const executions = yield* ActionExecutions
        const rows = yield* executions.listRecent(limit)
        return Response.json({
          items: rows.map((row) => ({
            actionId: row.action_id,
            requestId: row.request_id,
            gate: row.gate,
            agentId: row.agent_id,
            targetId: row.target_id,
            targetRevision: row.target_revision,
            operationId: row.operation_id,
            requestedRole: row.requested_role,
            resourceRef: row.resource_ref,
            policyVersion: row.policy_version,
            opSha256: row.op_sha256,
            sqlRevision: row.sql_revision,
            approvalId: row.approval_id,
            state: row.state,
            rowCount: row.row_count,
            resultBytes: row.result_bytes,
            durationMs: row.duration_ms,
            refusalReason: row.refusal_reason,
            authorizedAt: row.authorized_at,
            settledAt: row.settled_at,
          })),
        })
      }),
    ),
  )
