import { createFileRoute } from "@tanstack/react-router"
import { getNow } from "../../server/now"
import { route } from "../../server/runtime"

export const Route = createFileRoute("/api/now")({
  server: { handlers: { GET: route(getNow) } },
})
