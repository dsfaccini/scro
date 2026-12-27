import { revealInvisible } from "@scro/core"
import { useQuery } from "@tanstack/react-query"
import { createFileRoute, Link } from "@tanstack/react-router"
import { Icon } from "../components/icons"
import { Page } from "../components/Page"
import { ProposalStatus } from "../components/ProposalStatus"
import { Loading } from "../components/Loader"
import { Ago, Card, EmptyState, ErrorBanner } from "../components/ui"
import { errorMessage } from "../lib/client"
import { gateName } from "../lib/gate-name"
import { reads } from "../lib/reads"
import { onReturn, useReads } from "../ui-flows/flow"

export const Route = createFileRoute("/proposals/")({
  head: () => ({ meta: [{ title: "Proposals · scro" }] }),
  component: Proposals,
})

function Proposals() {
  const read = useQuery(reads.proposals)
  useReads(onReturn, () => read.refetch())
  const list = read.data ?? null
  const error = list === null && read.error !== null ? errorMessage(read.error) : null

  return (
    <Page>
      {/* The Proposals tab names the page, so its title is for a screen reader only (C513). */}
      <h1 className="visually-hidden">Proposals</h1>
      {error && <ErrorBanner>{error}</ErrorBanner>}
      {list === null ? (
        error ? null : <Loading />
      ) : list.proposals.length === 0 ? (
        <Card>
          <EmptyState icon="proposal" title="No proposals" />
        </Card>
      ) : (
        <ul className="list proposal-list">
          {list.proposals.map((proposal) => (
            <li key={proposal.id}>
              <Link to="/proposals/$id" params={{ id: proposal.id }} className="list-row">
                <span className="list-main">
                  <span className="row">
                    <ProposalStatus proposal={proposal} />
                    <span className="list-meta">
                      {proposal.gate !== "github" && <>{gateName(proposal.gate)} policy · </>}from{" "}
                      <code translate="no">{revealInvisible(proposal.agentId)}</code> · <Ago millis={proposal.state.createdAt} />
                    </span>
                  </span>
                  <span className="agent-text-inline clamp-2">
                    <span className="visually-hidden">Reason, from the agent: </span>
                    {proposal.reason}
                  </span>
                </span>
                <span className="chevron">
                  <Icon name="chevron" />
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
      <details className="about-end">
        <summary>About proposals</summary>
        <p>Policy changes agents suggested. A proposal changes nothing until you sign it with a passkey.</p>
      </details>
    </Page>
  )
}
