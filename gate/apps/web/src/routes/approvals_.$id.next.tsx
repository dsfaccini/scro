import { createFileRoute } from "@tanstack/react-router"
import { ApprovalFlow } from "../components/ApprovalFlow"

/**
 * Where the vault page's Back to scro goes after the person approves
 * (C217): the approval page, which moves on from a decided read as their
 * setting says. A pending approval shows its decision as on its own page.
 */
export const Route = createFileRoute("/approvals_/$id/next")({
  head: () => ({ meta: [{ title: "Approval · scro" }] }),
  component: ApprovalNext,
})

function ApprovalNext() {
  const { id } = Route.useParams()
  return <ApprovalFlow key={id} id={id} moveOn />
}
