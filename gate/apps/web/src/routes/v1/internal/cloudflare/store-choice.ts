import { createFileRoute } from "@tanstack/react-router"
import { cloudflareStoreChoiceState } from "../../../../server/cloudflare/store-choice"
import { route } from "../../../../server/runtime"

export const Route = createFileRoute("/v1/internal/cloudflare/store-choice")({
  server: { handlers: { GET: route(cloudflareStoreChoiceState) } },
})
