import { createFileRoute } from "@tanstack/react-router"
import { getNoticeRegistration, postNoticeRegistration } from "../../../../../server/notify/signed-handlers"
import { route } from "../../../../../server/runtime"

export const Route = createFileRoute("/api/push/apns/v1/registration")({
  server: { handlers: { GET: route(getNoticeRegistration), POST: route(postNoticeRegistration) } },
})
