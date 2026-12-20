import { createFileRoute } from "@tanstack/react-router"
import { postNoticeMuted } from "../../../../../server/notify/signed-handlers"
import { route } from "../../../../../server/runtime"

export const Route = createFileRoute("/api/push/apns/v1/muted")({
  server: { handlers: { POST: route(postNoticeMuted) } },
})
