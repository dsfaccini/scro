import { createFileRoute } from "@tanstack/react-router"
import { askBundleRoute } from "../../../../../server/approvals/handlers"
import { route } from "../../../../../server/runtime"

export const Route = createFileRoute("/api/bundles/$kind/$id/ask")({
  server: {
    handlers: {
      POST: ({ request, params }) => {
        if (params.kind !== "proposals" && params.kind !== "activations") {
          return Promise.resolve(Response.json({ error: "Invalid bundle kind" }, { status: 400 }))
        }
        const kind = params.kind
        return route((req) => askBundleRoute(req, kind, params.id))({ request })
      },
    },
  },
})
