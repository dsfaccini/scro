import { createFileRoute } from "@tanstack/react-router"
import { postNoticeWaiting } from "../../../../../server/notify/signed-handlers"
import { route } from "../../../../../server/runtime"

export const Route = createFileRoute("/api/push/apns/v1/waiting")({
  server: { handlers: { POST: route(postNoticeWaiting) } },
})
