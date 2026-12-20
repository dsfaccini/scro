import { createFileRoute } from "@tanstack/react-router"
import { getNoticeRecoveryStatus } from "../../../../../../server/notify/signed-handlers"
import { route } from "../../../../../../server/runtime"

export const Route = createFileRoute("/api/push/apns/v1/recovery/status")({
  server: { handlers: { GET: route(getNoticeRecoveryStatus) } },
})
