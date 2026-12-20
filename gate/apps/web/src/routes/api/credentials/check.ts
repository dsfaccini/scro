import { createFileRoute } from "@tanstack/react-router"
import { checkCredential } from "../../../server/credentials"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/credentials/check")({
  server: { handlers: { POST: route(checkCredential) } },
})
