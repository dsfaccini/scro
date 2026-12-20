import { createFileRoute } from "@tanstack/react-router"
import { chooseRoute } from "../../../server/approvals/handlers"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/approvals/choose")({
  server: { handlers: { POST: route(chooseRoute) } },
})
