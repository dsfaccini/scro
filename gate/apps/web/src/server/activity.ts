/**
 * The History page's API (C226): what was asked and how it ended, the yeses
 * for a while that ended and why, and the audit log. What is in force lists
 * only on the Now page (`now.ts`). Everything here reads or narrows access,
 * so a session is enough: ending a grant takes access away (D207).
 */
import { type GateTypes, quoteSuppliedText, revealInvisible } from "@scro/core"
import { GrantScope } from "@scro/core/github"
import { Clock, Effect, Option, Schema } from "effect"
import { grantScopeText } from "../lib/grant-words"
import { SqlClient } from "effect/sql"
import { type ApprovalOutcome, AuditFilter, type EndedYes, GrantIdRequest, type HistoryItem } from "../lib/activity-api"
import { expireOverdue } from "./approvals/approvals"
import { ApprovalSignals } from "./approvals/signals"
import type { ApprovalRecordOf, ServedGate } from "./authorize/served-gate"
import { everyGate, type GateServices } from "./gate-registry"
import { Audit, type AuditQuery, type AuditRecord } from "./audit"
import { ApiError, respond } from "./http"
import { protectedRead, readAuthenticatedJson } from "./sessions"

/** How many approvals the history lists, newest first. */
export const historyLimit = 100
/** How many audit records one page of the log lists. */
export const auditPageSize = 50

type AnyRecord = ApprovalRecordOf<unknown, unknown>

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

const historyItem = <T extends GateTypes>(gate: ServedGate<T, GateServices>, record: ApprovalRecordOf<T["intent"], T["grantScope"]>) =>
  Effect.map(
    ApprovalSignals.use((signals) => signals.held(record.id)),
    (held): HistoryItem => ({
      id: record.id,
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

/** How many ended yeses the History page lists. */
export const endedLimit = 50

/** GET /api/activity: the newest approvals, and the yeses for a while that ended (protected read `gate.read` + `check-live`). */
export const getActivity = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        yield* expireOverdue
      const now = yield* Clock.currentTimeMillis
      const perGate = yield* everyGate((gate) =>
        Effect.gen(function* () {
          const ended = (yield* (yield* gate.grants).ended(now, endedLimit)).map(
            ({ grant, approvalId, ended, endedAt }): EndedYes => ({
              id: grant.id,
              gate: gate.module.id,
              approvalId,
              agentId: grant.scope.agentId.toLowerCase(),
              reach: gate.pages.grantReach(grant.scope),
              ended,
              endedAt,
              used: grant.used,
              uses: grant.scope.limit.uses,
            }),
          )
          const history = yield* Effect.forEach(yield* (yield* gate.approvals).listRecent(historyLimit), (record) =>
            Effect.map(historyItem(gate, record), (item) => ({ item, rowOrder: record.state.createdAt })),
          )
          return { ended, history }
        }),
      )
      const history = perGate
        .flatMap((g) => g.history)
        .toSorted((a, b) => b.rowOrder - a.rowOrder)
        .slice(0, historyLimit)
        .map((h) => h.item)
      const ended = perGate.flatMap((g) => g.ended).toSorted((a, b) => b.endedAt - a.endedAt).slice(0, endedLimit)
      return Response.json({ history, ended })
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
        const revokedBy = yield* everyGate((gate) => Effect.flatMap(gate.grants, (store) => store.revoke(body.grantId, now, "person")))
        const agentId = Option.firstSomeOf(revokedBy)
        if (Option.isNone(agentId)) return false
        yield* (yield* Audit).record({
          kind: "grant.revoke",
          agentId: agentId.value,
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

const queries: { readonly [F in AuditFilter]: Omit<AuditQuery, "agentId" | "before" | "limit"> } = {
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

const scopeText = (data: unknown): string => {
  const scope = Schema.decodeUnknownOption(Schema.fromJsonString(GrantScope))(text(data, "scope") ?? "")
  return Option.match(scope, {
    onNone: () => "a grant",
    onSome: (s) => `${quoteSuppliedText(grantScopeText(s))}, for ${s.limit.minutes} min or ${s.limit.uses} uses`,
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

/** One record in one line, from the fields scro stored for its kind. */
export const auditText = (record: Pick<AuditRecord, "kind" | "data" | "grant_id" | "approval_id">): string => {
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
      return "the approved request went through"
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
      return version === undefined ? `${grant} lets it through, so it no longer waits` : `policy version ${version} allows it, so it no longer waits`
    }
    case "approval.withdraw":
      return text(data, "was") === "approved"
        ? "the agent withdrew it before sending the request"
        : "the agent withdrew its approval request"
    case "grant.create":
      return `you granted ${scopeText(data)}`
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
      return "you signed out everywhere"
    case "push.stop":
      return `you stopped notifications to ${text(data, "device") ?? "a device"}`
    case "vault.start_over_authorize":
      return "the operator authorized a one-time staged start-over transition in gate.db"
    case "recovery.issue":
      return "scro-gate-admin recover printed a recovery code on the server's console"
    case "passkey.recover":
      return `a recovery code registered the passkey ${text(data, "name") ?? "with no name"}`
    default:
      return record.kind
  }
}

const AuditParams = Schema.Struct({
  show: AuditFilter,
  agent: Schema.optionalKey(Schema.String),
  before: Schema.optionalKey(Schema.NumberFromString),
})

/** GET /api/audit?show=…&agent=…&before=…: one page of the audit log, newest first (protected read `gate.read` + `check-live`). */
export const listAudit = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        const params = new URL(request.url).searchParams
      const query = yield* Schema.decodeUnknownEffect(AuditParams)({
        show: params.get("show") ?? "all",
        ...(params.get("agent") === null || params.get("agent") === "" ? {} : { agent: params.get("agent") }),
        ...(params.get("before") === null ? {} : { before: params.get("before") }),
      }).pipe(Effect.mapError(() => new ApiError({ status: 400, message: "Unknown audit filter" })))
      const audit = yield* Audit
      const rows = yield* audit.list({
        ...queries[query.show],
        ...(query.agent === undefined ? {} : { agentId: query.agent }),
        ...(query.before === undefined ? {} : { before: query.before }),
        limit: auditPageSize + 1,
      })
      const page = rows.slice(0, auditPageSize)
      return Response.json({
        entries: page.map((row) => {
          const displayHint = auditHint(row)
          return {
            id: row.id,
            at: row.at,
            kind: row.kind,
            agentId: row.agent_id,
            approvalId: row.approval_id,
            text: auditText(row),
            ...(displayHint === undefined ? {} : { displayHint }),
          }
        }),
        agents: yield* audit.agents,
        next: rows.length > auditPageSize ? (page.at(-1)?.id ?? null) : null,
      })
    }),
    ),
  )
