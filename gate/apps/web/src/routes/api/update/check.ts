import { createFileRoute } from "@tanstack/react-router"
import { route } from "../../../server/runtime"
import { postUpdateCheck } from "../../../server/update-check"

export const Route = createFileRoute("/api/update/check")({
  server: { handlers: { POST: route(postUpdateCheck) } },
})
