/**
 * Signed-in UI-origin endpoints for audit export review handoff and Deny.
 * Approving ALWAYS happens on the vault origin via `audit_export.begin` / `audit_export.finish`.
 */
import { AuditExportId } from "@scro/core"
import { Effect, Option, Schema } from "effect"
import { WebConfig } from "../config"
import { ApiError, respond } from "../http"
import { protectedRead, readAuthenticatedJson } from "../sessions"
import { AuditExports } from "./store"

const DenyAuditExportRequest = Schema.Struct({ exportId: AuditExportId })

/** `GET /api/audit-exports/:id`: UI-origin handoff page read. */
export const getAuditExportUi = (id: string) => (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        const parsedId = yield* Schema.decodeUnknownEffect(AuditExportId)(id).pipe(
          Effect.mapError(() => new ApiError({ status: 400, message: "Invalid export id" })),
        )
        const found = yield* (yield* AuditExports).find(parsedId)
        if (Option.isNone(found)) return yield* new ApiError({ status: 404, message: "Export request not found" })
        const config = yield* WebConfig
        const r = found.value
        return Response.json({
          export: {
            id: r.id,
            agentId: r.agentId,
            instanceId: r.instanceId,
            displayHint: r.displayHint,
            status: r.status,
            requestedScope: r.requestedScope,
            approvedScope: r.approvedScope
              ? {
                  agents: r.approvedScope.agents,
                  gates: r.approvedScope.gates,
                  kinds: r.approvedScope.kinds,
                  since: r.approvedScope.since,
                  until: r.approvedScope.until,
                  includeDenyReasons: r.approvedScope.includeDenyReasons,
                }
              : null,
            snapshotAt: r.snapshotAt,
            createdAt: r.createdAt,
            deadline: r.deadline,
            decidedAt: r.decidedAt,
            collectedAt: r.collectedAt,
            collectedRows: r.collectedRows,
          },
          vaultUrl: config.vault === undefined ? null : `${config.vault.origin}/#audit-export=${r.id}`,
        })
      }),
    ),
  )

/** `POST /api/audit-exports/deny`: denies a pending export request from the signed-in UI origin. */
export const denyAuditExportUi = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { session, body } = yield* readAuthenticatedJson(DenyAuditExportRequest, request)
      const denied = yield* (yield* AuditExports).deny(body.exportId, session.passkeyId).pipe(
        Effect.catchTags({
          AuditExportNotFoundError: () => Effect.fail(new ApiError({ status: 404, message: "Export request not found" })),
          AuditExportConflictError: (e) => Effect.fail(new ApiError({ status: 409, message: e.message })),
        }),
      )
      return Response.json({ id: denied.id, status: denied.status })
    }),
  )
