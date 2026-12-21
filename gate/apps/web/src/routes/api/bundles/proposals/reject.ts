import { createFileRoute } from "@tanstack/react-router"
import { rejectBundleProposal } from "../../../../server/bundles/handlers"
import { route } from "../../../../server/runtime"

export const Route = createFileRoute("/api/bundles/proposals/reject")({
  server: { handlers: { POST: route(rejectBundleProposal) } },
})
