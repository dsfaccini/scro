/**
 * The gate status read (`GET /v1/status`, `docs/design/upgrade-robustness.md`
 * §3.4): authenticated with `SCRO_GATE_SEAM_SECRET`, answers `{version, pending,
 * held}` for the host kit's restart plan and `scro-host status`.
 */
import { Clock, Effect, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { serverScroVersion } from "../lib/version"
import { ApprovalSignals } from "./approvals/signals"
import { bearerMatches } from "./authorize/authorize"
import { WebConfig } from "./config"

const CountRow = Schema.Struct({ count: Schema.Number })

export const gateStatus = (request: Request) =>
  Effect.gen(function* () {
    const config = yield* WebConfig
    if (config.seamSecret === undefined || !bearerMatches(request.headers.get("authorization"), config.seamSecret)) {
      return Response.json({ error: "unauthorized" }, { status: 401 })
    }
    const sql = yield* SqlClient.SqlClient
    const now = yield* Clock.currentTimeMillis
    const rows = yield* SqlSchema.findAll({
      Request: Schema.Void,
      Result: CountRow,
      execute: () => sql`SELECT COUNT(*) AS count FROM approvals WHERE status = 'pending' AND deadline > ${now}`,
    })().pipe(Effect.orDie)
    const pending = rows[0]?.count ?? 0
    const held = yield* (yield* ApprovalSignals).heldCount
    return Response.json({ version: serverScroVersion(), pending, held })
  })
