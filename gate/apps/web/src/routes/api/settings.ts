import { createFileRoute } from "@tanstack/react-router"
import { getSettings, settingsRoute } from "../../server/person-settings"
import { route } from "../../server/runtime"

export const Route = createFileRoute("/api/settings")({
  server: { handlers: { GET: route(getSettings), POST: route(settingsRoute) } },
})
