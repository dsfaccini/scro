import { createFileRoute } from "@tanstack/react-router"
import { route } from "../../../server/runtime"
import { getUpdateStatus } from "../../../server/update-check"

export const Route = createFileRoute("/api/update/")({
  server: { handlers: { GET: route(getUpdateStatus) } },
})
