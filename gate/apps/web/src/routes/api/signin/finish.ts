import { createFileRoute } from "@tanstack/react-router"
import { route } from "../../../server/runtime"
import { finishSignIn } from "../../../server/signin"

export const Route = createFileRoute("/api/signin/finish")({
  server: { handlers: { POST: route(finishSignIn) } },
})
