import { createFileRoute } from "@tanstack/react-router"
import { cancelAskApprovalRoute } from "../../../../server/approvals/handlers"
import { route } from "../../../../server/runtime"

export const Route = createFileRoute("/api/approvals/$id/cancel-ask")({
  server: {
    handlers: {
      POST: ({ request, params }) => route((req) => cancelAskApprovalRoute(req, params.id))({ request }),
    },
  },
})
