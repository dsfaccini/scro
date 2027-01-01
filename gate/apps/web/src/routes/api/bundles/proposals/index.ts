import { createFileRoute } from "@tanstack/react-router"
import { createBundleProposalFromGrants } from "../../../../server/bundles/handlers"
import { route } from "../../../../server/runtime"

export const Route = createFileRoute("/api/bundles/proposals/")({
  server: { handlers: { POST: route(createBundleProposalFromGrants) } },
})
