import { createFileRoute } from "@tanstack/react-router"
import { askAgainRoute } from "../../../server/approvals/handlers"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/approvals/ask-again")({
  server: { handlers: { POST: route(askAgainRoute) } },
})
