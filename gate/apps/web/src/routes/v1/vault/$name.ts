import { createFileRoute } from "@tanstack/react-router"
import { route } from "../../../server/runtime"
import { vault } from "../../../server/vault/calls"

export const Route = createFileRoute("/v1/vault/$name")({
  server: { handlers: { POST: route(vault) } },
})
