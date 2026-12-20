import { createFileRoute, redirect } from "@tanstack/react-router"

// The activity page is History now (C226); an old link lands there.
export const Route = createFileRoute("/activity")({
  beforeLoad: () => {
    throw redirect({ to: "/history" })
  },
})
