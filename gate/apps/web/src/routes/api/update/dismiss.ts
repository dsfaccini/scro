import { createFileRoute } from "@tanstack/react-router"
import { route } from "../../../server/runtime"
import { postUpdateDismiss } from "../../../server/update-check"

export const Route = createFileRoute("/api/update/dismiss")({
  server: { handlers: { POST: route(postUpdateDismiss) } },
})
