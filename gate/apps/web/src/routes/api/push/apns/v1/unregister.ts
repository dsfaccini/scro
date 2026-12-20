import { createFileRoute } from "@tanstack/react-router"
import { postNoticeUnregister } from "../../../../../server/notify/signed-handlers"
import { route } from "../../../../../server/runtime"

export const Route = createFileRoute("/api/push/apns/v1/unregister")({
  server: { handlers: { POST: route(postNoticeUnregister) } },
})
