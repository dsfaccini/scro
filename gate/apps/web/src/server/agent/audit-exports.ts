/**
 * Agent API endpoints for passkey-approved one-off audit exports
 * (`decisions/audit-export.md`):
 * - `POST /v1/agent/audit-exports`
 * - `GET /v1/agent/audit-exports/:id[?wait=N]`
 * - `POST /v1/agent/audit-exports/:id/withdraw`
 * - `GET /v1/agent/audit-exports/:id/data[?cursor=…&limit=…]`
 */
import {
  type AuditExportCreated,
  auditExportKinds,
  auditExportMaxRowsPerPage,
  auditExportMaxWaitSeconds,
  type AuditExportRequestedScope,
  type AuditExportStatusReply,
  CreateAuditExportRequest,
  normalizeExportKinds,
  normalizeStringSet,
} from "@scro/core"
import { Deferred, Effect, Option } from "effect"
import { findApprovalOn } from "../approvals/approvals"
import { AuditExportSignals } from "../audit-exports/signals"
import { type AuditExportRecord, AuditExports, exportCreatedBy } from "../audit-exports/store"
import { WebConfig } from "../config"
import { Gates } from "../gate-registry"
import { ApiError } from "../http"
import { awaitUntilWallClock } from "../wall-clock"
import { agentJson, readBody } from "./handlers"
import type { AgentCall } from "./signature"

const notFound = new ApiError({ status: 404, message: "No such audit export for this agent" })

export const auditExportUrl = (origin: string, id: string) => `${origin}/audit-exports/${encodeURIComponent(id)}`

const statusMessage = (record: AuditExportRecord, url: string): string => {
  switch (record.status) {
    case "pending":
      return `pending: the person has not decided. Ask them to review and sign the export at ${url}, then run scro audit export wait ${record.id}.`
    case "approved":
      return `approved: collect the frozen snapshot now with scro audit export wait ${record.id} (single collection before deadline).`
    case "denied":
      return "denied: the person denied this audit export request."
    case "withdrawn":
      return "withdrawn: this audit export request was withdrawn."
    case "expired":
      return "expired: this audit export request expired before it was approved or collected."
    case "collected":
      return "collected: this audit export snapshot has already been collected."
  }
}

const toStatusReply = (origin: string, record: AuditExportRecord): AuditExportStatusReply => {
  const url = auditExportUrl(origin, record.id)
  return {
    id: record.id,
    status: record.status,
    url,
    createdAt: record.createdAt,
    deadline: record.deadline,
    decidedAt: record.decidedAt,
    collectedAt: record.collectedAt,
    collectedRows: record.collectedRows,
    snapshotAt: record.snapshotAt,
    approvedScope:
      record.approvedScope === null
        ? null
        : {
            agents: record.approvedScope.agents,
            gates: record.approvedScope.gates,
            kinds: record.approvedScope.kinds,
            since: record.approvedScope.since,
            until: record.approvedScope.until,
            includeDenyReasons: record.approvedScope.includeDenyReasons,
          },
    message: statusMessage(record, url),
  }
}

/**
 * `POST /v1/agent/audit-exports`: creates a pending export request. Restricted /
 * `--no-credentials` forwarder sessions are permitted because zero data flows
 * until the passkey signs on the vault origin.
 */
export const createAuditExport = (call: AgentCall) =>
  Effect.gen(function* () {
    const body = yield* readBody(CreateAuditExportRequest, call)
    const registered = yield* Gates
    if (body.gates !== undefined && body.gates !== "all") {
      const normalized = normalizeStringSet(body.gates)
      if (normalized.length === 0) return yield* new ApiError({ status: 400, message: "gates must be non-empty or 'all'" })
      for (const g of normalized) {
        if (!registered.some((gate) => gate.id === g)) {
          return yield* new ApiError({ status: 400, message: `Unknown gate: ${g}` })
        }
      }
    }
    let since = body.since ?? null
    if (body.afterApprovalId !== undefined) {
      const aprId = body.afterApprovalId
      // Validate strictly against the calling agent's own approvals (same agentId & instanceId).
      const found = yield* findApprovalOn(aprId, (_gate, record) =>
        Effect.succeed(
          record.agentId === call.agentId && record.instanceId === (call.instanceId ?? null)
            ? Option.some(record.state.createdAt)
            : Option.none(),
        ),
      )
      const createdAt = Option.flatten(found)
      if (Option.isNone(createdAt)) {
        return yield* new ApiError({ status: 404, message: "No such approval for this agent" })
      }
      since = since === null ? createdAt.value : Math.max(since, createdAt.value)
    }
    const until = body.until ?? null
    if (since !== null && until !== null && since > until) {
      return yield* new ApiError({ status: 400, message: "since must be at or before until" })
    }
    const requestedScope: AuditExportRequestedScope = {
      agents: body.allMachines === true ? "all" : "self",
      gates: body.gates === undefined || body.gates === "all" ? "all" : normalizeStringSet(body.gates),
      kinds: body.kinds === undefined ? [...auditExportKinds] : normalizeExportKinds(body.kinds),
      since,
      until,
      ...(body.afterApprovalId === undefined ? {} : { afterApprovalId: body.afterApprovalId }),
      reason: body.reason,
    }
    const created = yield* (yield* AuditExports)
      .create({
        agentId: call.agentId,
        instanceId: call.instanceId ?? null,
        displayHint: body.displayHint ?? null,
        requestedScope,
      })
      .pipe(
        Effect.catchTag("AuditExportCapError", (err) =>
          Effect.fail(new ApiError({ status: 429, message: err.message })),
        ),
      )
    const { origin } = yield* WebConfig
    const url = auditExportUrl(origin, created.id)
    return agentJson(
      {
        id: created.id,
        status: "pending",
        url,
        expiresAt: created.deadline,
      } satisfies AuditExportCreated,
      { status: 201, headers: { location: url } },
    )
  })

const ownExport = (call: AgentCall, id: string) =>
  Effect.gen(function* () {
    const found = yield* (yield* AuditExports).find(id)
    if (Option.isNone(found) || !exportCreatedBy(found.value, call)) {
      return yield* notFound
    }
    return found.value
  })

const waitSeconds = (call: AgentCall) => {
  const param = call.url.searchParams.get("wait")
  if (param === null) return Effect.succeed(0)
  const seconds = /^[0-9]{1,3}$/.test(param) ? Number(param) : Number.NaN
  return seconds <= auditExportMaxWaitSeconds
    ? Effect.succeed(seconds)
    : Effect.fail(new ApiError({ status: 400, message: `wait is 0 to ${auditExportMaxWaitSeconds} seconds` }))
}

/** `GET /v1/agent/audit-exports/:id[?wait=N]`: polls status (exact creator only). */
export const getAuditExport = (call: AgentCall, id: string) =>
  Effect.gen(function* () {
    const wait = yield* waitSeconds(call)
    const { origin } = yield* WebConfig
    const first = yield* ownExport(call, id)
    if (first.status !== "pending" || wait === 0) return agentJson(toStatusReply(origin, first))
    yield* Effect.scoped(
      Effect.gen(function* () {
        const woken = yield* (yield* AuditExportSignals).listen(id)
        const current = yield* ownExport(call, id)
        if (current.status === "pending") {
          yield* awaitUntilWallClock(wait * 1000, Deferred.await(woken))
        }
      }),
    )
    return agentJson(toStatusReply(origin, yield* ownExport(call, id)))
  })

/** `POST /v1/agent/audit-exports/:id/withdraw`: cancels pending or uncollected export (exact creator only). */
export const withdrawAuditExport = (call: AgentCall, id: string) =>
  Effect.gen(function* () {
    const { origin } = yield* WebConfig
    const record = yield* (yield* AuditExports).withdraw(id, call).pipe(
      Effect.catchTags({
        AuditExportNotFoundError: () => Effect.fail(notFound),
        AuditExportConflictError: (e) => Effect.fail(new ApiError({ status: 409, message: e.message })),
      }),
    )
    return agentJson(toStatusReply(origin, record))
  })

/**
 * Allowed query params on `/data`; any scope-override param is rejected with 400.
 * The CLI adds `nonce` to every signed call so that equal calls in one second
 * carry different signatures. The handler never reads it.
 */
const allowedDataParams = new Set(["cursor", "limit", "nonce"])

/** `GET /v1/agent/audit-exports/:id/data[?cursor=…&limit=…]`: collects one page (exact creator only). */
export const getAuditExportData = (call: AgentCall, id: string) =>
  Effect.gen(function* () {
    for (const key of call.url.searchParams.keys()) {
      if (!allowedDataParams.has(key)) {
        return yield* new ApiError({
          status: 400,
          message: `Scope parameter '${key}' is not allowed on /data; the passkey-signed scope governs every page.`,
        })
      }
    }
    const rawLimit = call.url.searchParams.get("limit")
    let limit: number | undefined
    if (rawLimit !== null && rawLimit !== "") {
      if (!/^\d+$/.test(rawLimit)) {
        return yield* new ApiError({ status: 400, message: `limit must be 1 to ${auditExportMaxRowsPerPage}` })
      }
      const parsed = Number(rawLimit)
      if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > auditExportMaxRowsPerPage) {
        return yield* new ApiError({ status: 400, message: `limit must be 1 to ${auditExportMaxRowsPerPage}` })
      }
      limit = parsed
    }
    const cursor = call.url.searchParams.get("cursor") ?? undefined
    const page = yield* (yield* AuditExports)
      .readPage({ id, caller: call, cursor, limit })
      .pipe(
        Effect.catchTags({
          AuditExportNotFoundError: () => Effect.fail(notFound),
          AuditExportGoneError: (e) => Effect.fail(new ApiError({ status: 410, message: e.message })),
          AuditExportBadCursorError: (e) => Effect.fail(new ApiError({ status: 400, message: e.message })),
        }),
      )
    return agentJson(page)
  })
