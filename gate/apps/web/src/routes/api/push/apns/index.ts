import { createFileRoute } from "@tanstack/react-router"
import { pushApnsRegister } from "../../../../server/notify/handlers"
import { route } from "../../../../server/runtime"

export const Route = createFileRoute("/api/push/apns/")({
  server: { handlers: { POST: route(pushApnsRegister) } },
})
