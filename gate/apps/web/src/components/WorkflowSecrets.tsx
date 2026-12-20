import { revealInvisible } from "@scro/core"
import type { WorkflowScanReply } from "../lib/activity-api"
import { formatTime } from "../lib/time"
import { Banner, Button, Card } from "./ui"

const secretWords = (secrets: ReadonlyArray<string>) =>
  secrets.map((secret, i) => (
    <span key={secret}>
      {i > 0 && ", "}
      {secret === "inherit" ? (
        <>every secret (<code>secrets: inherit</code>)</>
      ) : secret === "*" ? (
        "secrets by a computed name"
      ) : (
        <code>{revealInvisible(secret)}</code>
      )}
    </span>
  ))

/**
 * The workflow scan (spar-07 H9): each workflow job that a branch push or a
 * pull request runs with secrets and no environment, with the fix, and what
 * scro could not read.
 */
export function WorkflowSecrets({
  scan,
  busy,
  onScan,
}: {
  readonly scan: WorkflowScanReply
  readonly busy: boolean
  readonly onScan: () => void
}) {
  const findings = scan.subjects.flatMap((s) =>
    s.findings.flatMap((f) => (f._tag === "Unguarded" ? [{ repo: s.subject, ...f }] : [])),
  )
  const unread = [
    ...scan.subjects.flatMap((s) => (s.failure === null ? [] : [{ where: s.subject, reason: s.failure }])),
    ...scan.subjects.flatMap((s) =>
      s.findings.flatMap((f) => (f._tag === "Unread" ? [{ where: `${s.subject} ${f.workflow}`, reason: f.reason }] : [])),
    ),
  ]
  return (
    <div className="stack">
      <Card>
        <div className="stack">
          <div className="row row-between">
            <span className="muted small">
              {scan.scannedAt === null
                ? scan.running
                  ? "The first scan is running."
                  : "No scan has run yet."
                : `Last scanned ${formatTime(scan.scannedAt)}.`}
            </span>
            <Button size="sm" disabled={busy || scan.running} aria-busy={busy || scan.running || undefined} onClick={onScan}>
              {scan.running ? "Scanning…" : "Scan now"}
            </Button>
          </div>
          {scan.scannedAt === null ? null : findings.length === 0 ? (
            <Banner tone="success" title="No secret reaches a branch push.">
              <p className="small">Last scanned {formatTime(scan.scannedAt)}.</p>
            </Banner>
          ) : (
            <Banner tone="danger" alert title={findings.length === 1 ? "1 job hands secrets to any branch push" : `${findings.length} jobs hand secrets to any branch push`}>
              <ul className="list">
                {findings.map((f) => (
                  <li key={`${f.repo} ${f.workflow} ${f.job}`} className="list-row">
                    <span className="list-main">
                      <strong className="list-title">
                        <code>{f.repo}</code> <code>{revealInvisible(f.workflow)}</code>, job <code>{revealInvisible(f.job)}</code>
                      </strong>
                      <span className="list-meta">
                        On {f.events.join(" and ")}, reads {secretWords(f.secrets)}.
                      </span>
                    </span>
                  </li>
                ))}
              </ul>
              <p className="small">
                Fix: move each secret into an environment with required reviewers, and add <code>environment:</code> to the
                job. The job then waits for a reviewer before it gets the secret. Last scanned {formatTime(scan.scannedAt)}.
              </p>
            </Banner>
          )}
          {unread.length > 0 && (
            <Banner tone="warning" title="scro could not check these; read them yourself.">
              <ul className="small">
                {unread.map((u) => (
                  <li key={u.where}>
                    <code>{revealInvisible(u.where)}</code>: {u.reason}
                  </li>
                ))}
              </ul>
            </Banner>
          )}
        </div>
      </Card>
      <details className="about-end">
        <summary>About workflow scan</summary>
        <p>
          scro lets an agent push to any branch but the default. A workflow that runs on that push or its pull request
          runs the pushed code with the secrets its job reads. scro checks the workflow files of every repo your tokens
          can push to once a week.
        </p>
      </details>
    </div>
  )
}
