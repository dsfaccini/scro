import { createFileRoute } from "@tanstack/react-router"
import { postNoticeRecoveryStart } from "../../../../../../server/notify/signed-handlers"
import { route } from "../../../../../../server/runtime"

export const Route = createFileRoute("/api/push/apns/v1/recovery/start")({
  server: { handlers: { POST: route(postNoticeRecoveryStart) } },
})
