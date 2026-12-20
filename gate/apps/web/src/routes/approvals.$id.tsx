import { createFileRoute } from "@tanstack/react-router"
import { ApprovalFlow } from "../components/ApprovalFlow"
import { afterSearch } from "../lib/after-decision"

export const Route = createFileRoute("/approvals/$id")({
  head: () => ({ meta: [{ title: "Approval · scro" }] }),
  validateSearch: afterSearch,
  component: Approval,
})

function Approval() {
  const { id } = Route.useParams()
  const { after } = Route.useSearch()
  return <ApprovalFlow key={id} id={id} moveOn={false} {...(after === undefined ? {} : { after })} />
}
