import {
  canScopeChatopsWord,
  type ChatopsFinding,
  chatopsKey,
  chatopsWordReposOf,
  type Policy,
} from "@scro/core/github"
import { useState } from "react"
import { ChatopsDiscovery as DiscoveryAnswer } from "../lib/api"
import { errorMessage, postJson } from "../lib/client"
import { applyDiscoveryFinding } from "../lib/draft"
import { Icon } from "./icons"
import { Badge, Button, Card, ErrorBanner } from "./ui"

/** What a finding offers to add, in words. */
const offer = (finding: ChatopsFinding) => {
  switch (finding._tag) {
    case "Commands":
      return (
        <p>
          A comment carrying{" "}
          {finding.commands.map((command, i) => (
            <span key={command}>
              {i > 0 && ", "}
              <code>{command}</code>
            </span>
          ))}{" "}
          starts it. Add {finding.commands.length === 1 ? "it" : "them"} as chatops commands for{" "}
          <code>bot.invoke</code>, so such a comment asks.
        </p>
      )
    case "Labels":
      return (
        <p>
          Adding or removing the label{" "}
          {finding.labels.map((label, i) => (
            <span key={label}>
              {i > 0 && ", "}
              <code>{label}</code>
            </span>
          ))}{" "}
          starts it. Add {finding.labels.length === 1 ? "it" : "them"} as gate labels, so that asks.
        </p>
      )
    case "AnyText":
      return (
        <p>
          scro cannot tell which texts start it: {finding.reason}. Add rules so{" "}
          {finding.actions.map((action, i) => (
            <span key={action}>
              {i > 0 && ", "}
              <code>{action}</code>
            </span>
          ))}{" "}
          on this repo ask.
        </p>
      )
  }
}

/**
 * The findings of one discovery against `policy`: each says what starts the
 * workflow and offers its edits, or that the policy already has them. When no
 * default-branch workflow tests `/deploy` (and none failed closed on text),
 * offers scoping `/deploy` to whole-word matching in `repo` (C-chatops-word-repos).
 */
export function ChatopsFindings({
  policy,
  findings,
  repo,
  onAdd,
  onScopeDeployWord,
}: {
  readonly policy: Policy
  readonly findings: ReadonlyArray<ChatopsFinding>
  readonly repo?: string
  readonly onAdd: (finding: ChatopsFinding) => void
  readonly onScopeDeployWord?: (repo: string) => void
}) {
  const deploy = policy.chatops.find((c) => chatopsKey(c.command) === "/deploy")
  const normalizedRepo = repo?.trim().toLowerCase()
  const offersDeployScope =
    normalizedRepo !== undefined &&
    onScopeDeployWord !== undefined &&
    deploy !== undefined &&
    canScopeChatopsWord(findings, "/deploy")
  const deployAlreadyScoped =
    offersDeployScope && chatopsWordReposOf(deploy).some((r) => r === normalizedRepo)

  return (
    <div className="stack stack-sm">
      {findings.length === 0 ? (
        <p className="muted">No workflow in this repo starts on a comment, a review, an issue text or a label.</p>
      ) : (
        <ul className="stack stack-sm">
          {findings.map((finding) => {
            const covered = applyDiscoveryFinding(policy, finding, normalizedRepo) === undefined
            return (
              <li key={`${finding.workflow} ${finding.event} ${finding._tag}`} className="stack stack-sm">
                <p>
                  <code>{finding.workflow}</code>
                  {finding.event === "*" ? " could not be read" : <> on <code>{finding.event}</code></>}{" "}
                  {finding._tag === "AnyText" && <Badge tone="ask">fails closed</Badge>}
                </p>
                {offer(finding)}
                {covered ? (
                  <p className="muted small">Already in the policy.</p>
                ) : (
                  <div>
                    <Button size="sm" icon="plus" onClick={() => onAdd(finding)}>
                      Add to the draft
                    </Button>
                  </div>
                )}
              </li>
            )
          })}
        </ul>
      )}
      {offersDeployScope && normalizedRepo !== undefined && (
        <div className="stack stack-sm">
          {deployAlreadyScoped ? (
            <p className="muted small">
              <code>/deploy</code> already matches as a whole word only in <code>{normalizedRepo}</code>.
            </p>
          ) : (
            <>
              <p>
                No workflow on the default branch tests <code>/deploy</code>. Match <code>/deploy</code> as a whole word
                only in <code>{normalizedRepo}</code> (skipping paths, URLs and inline code).
              </p>
              <p className="small">
                <Icon name="alert" /> Discovery reads the default branch only: a PR branch workflow or an external
                GitHub App could still read raw comment text.
              </p>
              <div>
                <Button size="sm" icon="plus" onClick={() => onScopeDeployWord(normalizedRepo)}>
                  Match /deploy as whole word
                </Button>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  )
}

/**
 * Chatops discovery on the policy page (spar-07 H5): reads a repo's workflow
 * files and offers the commands, gate labels and rules that make what starts
 * them ask. Adding one only edits the draft; signing it takes the passkey.
 */
export function ChatopsDiscovery({
  policy,
  onAdd,
  onScopeDeployWord,
}: {
  /** The draft, or the policy in force when nothing is being edited. */
  readonly policy: Policy
  readonly onAdd: (finding: ChatopsFinding, repo: string) => void
  readonly onScopeDeployWord?: (repo: string) => void
}) {
  const [repo, setRepo] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [found, setFound] = useState<DiscoveryAnswer | null>(null)
  return (
    <Card
      id="discover"
      className="policy-section"
      title="Find what starts a repo's bots"
      aboutLabel="How scro finds them"
      about="Find the comments, reviews, issue texts and labels that start a repo's workflows. scro reads the repo's workflow files on its default branch. A workflow they start runs with the repo's secrets."
    >
      <div className="stack">
        <form
          className="inline-form"
          onSubmit={(event) => {
            event.preventDefault()
            setBusy(true)
            setError(null)
            postJson("/api/policy/discover", { repo }, DiscoveryAnswer)
              .then(setFound)
              .catch((cause: unknown) => setError(errorMessage(cause)))
              .finally(() => setBusy(false))
          }}
        >
          <input
            aria-label="Repo to read workflow files from"
            value={repo}
            onChange={(e) => setRepo(e.target.value)}
            placeholder="owner/name"
            autoCapitalize="none"
            autoCorrect="off"
            autoComplete="off"
            spellCheck={false}
            enterKeyHint="search"
            required
          />
          <Button type="submit" disabled={busy}>
            Read workflow files
          </Button>
        </form>
        {error && <ErrorBanner>{error}</ErrorBanner>}
        {found && (
          <div className="stack stack-sm">
            <h3>{found.repo}</h3>
            <ChatopsFindings
              policy={policy}
              findings={found.findings}
              repo={found.repo}
              onAdd={(finding) => onAdd(finding, found.repo)}
              {...(onScopeDeployWord === undefined ? {} : { onScopeDeployWord })}
            />
          </div>
        )}
      </div>
    </Card>
  )
}
