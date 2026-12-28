import { useQuery } from "@tanstack/react-query"
import { createFileRoute, Link } from "@tanstack/react-router"
import type { ReactNode } from "react"
import { BackupPasskey, backupPasskeyDue, unlocksAllSync } from "../components/BackupPasskey"
import { Icon, type IconName } from "../components/icons"
import { Page } from "../components/Page"
import { Loading } from "../components/Loader"
import { Badge, Banner, Card, ErrorBanner } from "../components/ui"
import { TelemetryQuestion } from "../components/Telemetry"
import { VaultLockBanner } from "../components/VaultLock"
import type { PasskeyList, PolicyInForce, ProposalList } from "../lib/api"
import type { WorkflowScanReply } from "../lib/activity-api"
import type { NowReply } from "../lib/now-api"
import type { WaitingReply } from "../lib/waiting-api"
import { errorMessage, httpVaultUrl } from "../lib/client"
import { reads } from "../lib/reads"
import { onReturn, useReads } from "../ui-flows/flow"

export const Route = createFileRoute("/")({
  component: Index,
})

interface Overview {
  readonly waiting: number
  /** What is allowed or blocked for now, beyond the policy. */
  readonly inForce: number
  readonly policyVersion: number | null
  readonly openProposals: number
  /** Workflow jobs the last scan found handing secrets to any branch push (spar-07 H9). */
  readonly unguardedJobs: number
  /** An approval worked and fewer than two passkeys unlock (F2), or all that unlock can sync. */
  readonly backupDue: boolean
  /** Every passkey that unlocks can sync. */
  readonly allSync: boolean
}

const overviewOf = (
  waiting: WaitingReply,
  now: NowReply,
  policy: PolicyInForce,
  proposals: typeof ProposalList.Type,
  scan: WorkflowScanReply,
  passkeys: typeof PasskeyList.Type,
): Overview => {
  return {
    waiting: waiting.count,
    inForce: now.allowed.length + now.blocked.length,
    policyVersion: policy.version,
    openProposals: proposals.proposals.filter((p) => p.state._tag === "Open").length,
    unguardedJobs: scan.subjects.reduce((sum, s) => sum + s.findings.filter((f) => f._tag === "Unguarded").length, 0),
    backupDue: backupPasskeyDue(now.approvedOnce, passkeys),
    allSync: unlocksAllSync(passkeys),
  }
}

function OverviewLink({
  to,
  icon,
  title,
  children,
}: {
  readonly to: "/approvals" | "/policy" | "/proposals" | "/passkeys"
  readonly icon: IconName
  readonly title: string
  readonly children: ReactNode
}) {
  return (
    <Link to={to} className="card card-link">
      <span className="overview-icon">
        <Icon name={icon} />
      </span>
      <span className="list-main">
        <span className="list-title">
          <strong>{title}</strong>
        </span>
        <span className="list-meta">{children}</span>
      </span>
      <span className="chevron">
        <Icon name="chevron" />
      </span>
    </Link>
  )
}

function Index() {
  // A signed-in overview's six reads run side by side once the session says signed in.
  const session = useQuery(reads.session)
  const status = session.data ?? null
  const signedIn = status?.signedIn === true
  const waiting = useQuery({ ...reads.waiting, enabled: signedIn })
  const now = useQuery({ ...reads.now, enabled: signedIn })
  const policy = useQuery({ ...reads.policy, enabled: signedIn })
  const proposals = useQuery({ ...reads.proposals, enabled: signedIn })
  const scan = useQuery({ ...reads.workflowScan, enabled: signedIn })
  const passkeys = useQuery({ ...reads.passkeys, enabled: signedIn })
  const overview =
    waiting.data && now.data && policy.data && proposals.data && scan.data && passkeys.data
      ? overviewOf(waiting.data, now.data, policy.data, proposals.data, scan.data, passkeys.data)
      : null
  const failed = [session, waiting, now, policy, proposals, scan, passkeys].find((read) => read.error !== null)
  const error = failed === undefined ? null : errorMessage(failed.error)

  // R4: the overview as it is when the page comes back into view, such as after setting the vault up on the vault
  // page; each read of the session loads the overview again.
  useReads(onReturn, () =>
    Promise.all([session.refetch(), ...(signedIn ? [waiting, now, policy, proposals, scan, passkeys].map((read) => read.refetch()) : [])]),
  )

  if (status === null || (status.signedIn && overview === null)) {
    return (
      <Page nav={status?.signedIn ?? false} title="scro">
        {error ? <ErrorBanner>{error}</ErrorBanner> : <Loading page />}
      </Page>
    )
  }

  if (status.setupRequired) {
    const setupHref = httpVaultUrl(status.vaultUrl) === null ? null : status.vaultUrl
    return (
      <Page
        nav={false}
        title="Welcome to scro"
        about="scro decides what your AI agents may do on GitHub, and asks you when the policy says to. The vault page's setup code registers your first passkey; there you store your GitHub tokens. Then sign in here and sign the first policy."
      >
        <Card>
          <div className="stack">
            <p>Set scro up on the vault page first.</p>
            {setupHref === null ? (
              <p className="muted">Set SCRO_GATE_VAULT_URL so scro can link to the vault page.</p>
            ) : (
              <a href={setupHref} className="btn btn-primary btn-lg btn-block">
                Open the vault page
              </a>
            )}
          </div>
        </Card>
      </Page>
    )
  }

  if (!status.signedIn || overview === null) {
    return (
      <Page nav={false} title="scro">
        <Card>
          <div className="stack">
            <p>Sign in to see what your agents are waiting on.</p>
            <Link to="/login" className="btn btn-primary btn-lg btn-block">
              Sign in with a passkey
            </Link>
          </div>
        </Card>
      </Page>
    )
  }

  return (
    <Page title="Overview">
      <div className="stack">
        <VaultLockBanner />
        {error && <ErrorBanner>{error}</ErrorBanner>}
        {overview.policyVersion === null && (
          <Banner tone="warning" title="No policy is signed yet.">
            <p>
              Every write an agent makes asks for your approval until you sign one.{" "}
              <Link to="/onboarding">Set up the policy</Link>
            </p>
          </Banner>
        )}
        {overview.backupDue && (
          <Banner tone="warning" title="Your first approval worked. Now add a backup passkey.">
            <BackupPasskey vaultUrl={status.vaultUrl} allSync={overview.allSync} />
          </Banner>
        )}
        {overview.unguardedJobs > 0 && (
          <Banner tone="danger" title="Secrets reach any branch an agent pushes.">
            <p>
              {overview.unguardedJobs === 1
                ? "1 workflow job runs on a branch push or a pull request with secrets and no environment."
                : `${overview.unguardedJobs} workflow jobs run on a branch push or a pull request with secrets and no environment.`}{" "}
              <Link to="/history" search={{ section: "scan" }}>See them and the fix</Link>
            </p>
          </Banner>
        )}
        <div className="overview">
          <OverviewLink to="/approvals" icon="inbox" title="Now">
            {overview.waiting === 0 ? "Nothing waits" : <Badge tone="ask">{`${overview.waiting} waiting`}</Badge>}
            {overview.inForce > 0 && ` · ${overview.inForce} in force`}
          </OverviewLink>
          <OverviewLink to="/policy" icon="policy" title="Policy">
            {overview.policyVersion === null ? "Default policy, not signed" : `Version ${overview.policyVersion} in force`}
          </OverviewLink>
          <OverviewLink to="/proposals" icon="proposal" title="Proposals">
            {overview.openProposals === 0
              ? "No open proposals."
              : overview.openProposals === 1
                ? "1 open proposal"
                : `${overview.openProposals} open proposals`}
          </OverviewLink>
          <OverviewLink to="/passkeys" icon="key" title="Passkeys">
            Add a device, remove one, sign out.
          </OverviewLink>
        </div>
        {(status.proxyBuild || status.proxyStartedAt) && (
          <p className="muted">
            {[
              status.proxyBuild ? `Proxy build ${status.proxyBuild}` : null,
              status.proxyStartedAt ? `up since ${status.proxyStartedAt.slice(0, 16).replace("T", " ")} UTC` : null,
            ]
              .filter(Boolean)
              .join(" · ")}
          </p>
        )}
        <TelemetryQuestion />
      </div>
    </Page>
  )
}
