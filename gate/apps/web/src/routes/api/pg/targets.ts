import { createFileRoute } from "@tanstack/react-router"
import { Effect } from "effect"
import { ApiError, respond } from "../../../server/http"
import { ProxyPgTargets } from "../../../server/proxy-pg-targets"
import { route } from "../../../server/runtime"
import { protectedReadRoute } from "../../../server/sessions"

const listPgTargets = () =>
  respond(
    Effect.gen(function* () {
      const targets = yield* (yield* ProxyPgTargets).list.pipe(
        Effect.mapError((err) => new ApiError({ status: 503, message: err.detail })),
      )
      return Response.json({ targets })
    }),
  )

export const Route = createFileRoute("/api/pg/targets")({
  server: { handlers: { GET: route(protectedReadRoute(listPgTargets)) } },
})
