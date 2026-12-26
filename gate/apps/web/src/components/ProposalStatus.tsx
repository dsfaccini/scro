import type { ProposalSummary } from "../lib/api"
import { Badge } from "./ui"

/** The proposal's state as a badge: open ones need the person, a stale one needs a rebase first. */
export function ProposalStatus({ proposal }: { readonly proposal: ProposalSummary }) {
  switch (proposal.state._tag) {
    case "Open":
      return proposal.stale ? <Badge tone="ask">open, stale</Badge> : <Badge tone="accent">open</Badge>
    case "Applied":
      return (
        <Badge tone="allow" icon="check">
          applied as version {proposal.state.version}
        </Badge>
      )
    case "Rejected":
      return <Badge>rejected</Badge>
    case "Withdrawn":
      return <Badge>withdrawn</Badge>
  }
}
