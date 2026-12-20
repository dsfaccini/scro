import { createFileRoute } from "@tanstack/react-router"
import { discoverChatopsHandler } from "../../../server/github/discover"
import { route } from "../../../server/runtime"
import { authenticatedPostRoute } from "../../../server/sessions"

export const Route = createFileRoute("/api/policy/discover")({
  server: { handlers: { POST: route(authenticatedPostRoute(discoverChatopsHandler, { protectedResponse: true })) } },
})
