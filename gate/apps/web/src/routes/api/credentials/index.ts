import { createFileRoute } from "@tanstack/react-router"
import { knownCredentials } from "../../../server/credentials"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/credentials/")({
  server: { handlers: { GET: route(knownCredentials) } },
})
