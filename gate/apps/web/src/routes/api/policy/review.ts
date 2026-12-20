import { createFileRoute } from "@tanstack/react-router"
import { reviewPolicy } from "../../../server/policy/handlers"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/policy/review")({
  server: { handlers: { POST: route(reviewPolicy) } },
})
