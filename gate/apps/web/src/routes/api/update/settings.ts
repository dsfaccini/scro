import { createFileRoute } from "@tanstack/react-router"
import { route } from "../../../server/runtime"
import { postUpdateSettings } from "../../../server/update-check"

export const Route = createFileRoute("/api/update/settings")({
  server: { handlers: { POST: route(postUpdateSettings) } },
})
