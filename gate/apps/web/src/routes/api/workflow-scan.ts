import { createFileRoute } from "@tanstack/react-router"
import { route } from "../../server/runtime"
import { getWorkflowScan, startWorkflowScan } from "../../server/github/workflow-scan"
import { authenticatedPostRoute, protectedReadRoute } from "../../server/sessions"

export const Route = createFileRoute("/api/workflow-scan")({
  server: {
    handlers: {
      GET: route(protectedReadRoute(getWorkflowScan)),
      POST: route(authenticatedPostRoute(startWorkflowScan)),
    },
  },
})
