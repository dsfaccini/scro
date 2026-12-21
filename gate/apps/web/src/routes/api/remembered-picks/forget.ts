import { createFileRoute } from "@tanstack/react-router"
import { forgetRememberedPickRoute } from "../../../server/approvals/remembered-picks"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/remembered-picks/forget")({
  server: { handlers: { POST: route(forgetRememberedPickRoute) } },
})
