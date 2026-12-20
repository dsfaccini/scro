import { createFileRoute } from "@tanstack/react-router"
import { createPolicyDraft } from "../../../server/policy/handlers"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/policy/drafts")({
  server: { handlers: { POST: route(createPolicyDraft) } },
})
