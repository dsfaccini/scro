import { createFileRoute } from "@tanstack/react-router"
import { agentApi } from "../../../server/agent/api"
import { route } from "../../../server/runtime"

// Every method and path under /v1/agent/ goes through agentApi, which checks
// the proxy process's agent signature before it routes. Add agent endpoints there,
// not as route files here.
export const Route = createFileRoute("/v1/agent/$")({
  server: { handlers: { ANY: route(agentApi) } },
})
