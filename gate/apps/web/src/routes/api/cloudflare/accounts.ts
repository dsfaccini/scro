import { createFileRoute } from "@tanstack/react-router"
import { cloudflareAccounts } from "../../../server/cloudflare/accounts"
import { route } from "../../../server/runtime"
import { protectedReadRoute } from "../../../server/sessions"

export const Route = createFileRoute("/api/cloudflare/accounts")({
  server: { handlers: { GET: route(protectedReadRoute(cloudflareAccounts)) } },
})
