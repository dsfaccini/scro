import { createFileRoute } from "@tanstack/react-router"
import { postNoticeRecoveryRedeem } from "../../../../../../server/notify/signed-handlers"
import { route } from "../../../../../../server/runtime"

export const Route = createFileRoute("/api/push/apns/v1/recovery/redeem")({
  server: { handlers: { POST: route(postNoticeRecoveryRedeem) } },
})
