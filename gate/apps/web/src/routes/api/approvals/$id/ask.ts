import { createFileRoute } from "@tanstack/react-router"
import { askApprovalRoute } from "../../../../server/approvals/handlers"
import { route } from "../../../../server/runtime"

export const Route = createFileRoute("/api/approvals/$id/ask")({
  server: {
    handlers: {
      POST: ({ request, params }) => route((req) => askApprovalRoute(req, params.id))({ request }),
    },
  },
})
