import { createFileRoute } from "@tanstack/react-router"
import { getActivity } from "../../server/activity"
import { route } from "../../server/runtime"

export const Route = createFileRoute("/api/activity")({
  server: { handlers: { GET: route(getActivity) } },
})
