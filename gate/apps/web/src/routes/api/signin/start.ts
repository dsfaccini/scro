import { createFileRoute } from "@tanstack/react-router"
import { route } from "../../../server/runtime"
import { startSignIn } from "../../../server/signin"

export const Route = createFileRoute("/api/signin/start")({
  server: { handlers: { POST: route(startSignIn) } },
})
