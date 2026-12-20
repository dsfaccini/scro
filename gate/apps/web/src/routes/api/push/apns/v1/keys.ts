import { createFileRoute } from "@tanstack/react-router"
import { getNoticeKeys } from "../../../../../server/notify/signed-handlers"
import { route } from "../../../../../server/runtime"

export const Route = createFileRoute("/api/push/apns/v1/keys")({
  server: { handlers: { GET: route(getNoticeKeys) } },
})
