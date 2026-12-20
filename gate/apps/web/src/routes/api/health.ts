import { createFileRoute } from "@tanstack/react-router"
import { health } from "../../server/health"

export const Route = createFileRoute("/api/health")({
  server: { handlers: { GET: ({ request }) => health({ request }) } },
})
