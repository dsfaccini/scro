import { type ReactNode, useId, useState } from "react"
import {
  actionLabel,
  actions,
  factNeedsAttention,
  type Intent,
  type IntentChange,
  type IntentFact,
  type IntentCredential,
  revealInvisible,
  targetKeys,
  targetLabel,
  targetLabels,
} from "@scro/core/github"
import { agentIdLabel, policyRedactedContext, policyRedactedKey, truncatedContext, truncatedKey, unshownContext, unshownKey } from "@scro/core"
import { mergeSameChanges, sharedPath } from "../lib/change-words"
import { factSource, factSourceLabels, type FactSource } from "../lib/github-fact-source"
import { formatTime } from "../lib/time"
import { wordDiff } from "../lib/word-diff"
import { AgentText, type TextSource } from "./AgentText"
import { CredentialIdLink } from "./CredentialLink"
import { Icon } from "./icons"
import { Card, Fact, FactList, Hint, ModeBadge } from "./ui"

/**
 * Two values as one inline word diff (C488): the words only the earlier has
 * struck through, the words only the later has marked, each also said in
 * words for a screen reader.
 */
export function WordDiff({ before, after }: { readonly before: string; readonly after: string }) {
  return (
    <code className="word-diff">
      {wordDiff(before, after).map((run, index) =>
        run.kind === "same" ? (
          <span key={index}>{revealInvisible(run.text)}</span>
        ) : run.kind === "removed" ? (
          <del key={index}>
            <span className="visually-hidden">removed: </span>
            {revealInvisible(run.text)}
          </del>
        ) : (
          <ins key={index}>
            <span className="visually-hidden">added: </span>
            {revealInvisible(run.text)}
          </ins>
        ),
      )}
    </code>
  )
}

const variableViews = { change: "Change", next: "New value", now: "Value now" }
type VariableView = keyof typeof variableViews

function VariableFacts({ name, now, next, hosts }: {
  readonly name: string
  readonly now: IntentFact
  readonly next: IntentFact
  readonly hosts: IntentFact | undefined
}) {
  const hasChange = now.code && next.code && now.value !== next.value
  const views: ReadonlyArray<VariableView> = hasChange ? ["change", "next", "now"] : ["next", "now"]
  const [picked, setPicked] = useState<VariableView>()
  const view = picked === undefined || !views.includes(picked) ? (hasChange ? "change" : "next") : picked
  const currentAbsent = !now.code && now.value === "not set"
  const valueSource = view === "change" ? "GitHub value → requested value"
    : view === "now" ? "GitHub lookup"
    : next.code ? "From the request" : "What the request changes"
  const id = useId()
  const tabId = (choice: VariableView) => `${id}-${choice}-tab`
  const panelId = (choice: VariableView) => `${id}-${choice}-panel`
  const shown = view === "now" ? now : next
  return (
    <div className="fact variable-fact">
      <dt id={`${id}-name`}><code>{revealInvisible(name)}</code></dt>
      <dd>
        {!now.code && (
          <p className={currentAbsent ? "variable-status" : "variable-status attention"}>
            {currentAbsent ? "No current value on GitHub." : "Could not look up the current value on GitHub."}
          </p>
        )}
        <div className="subtabs in-card-subtabs">
          <div role="tablist" aria-labelledby={`${id}-name`}>
            {views.map((choice, index) => (
              <button
                key={choice}
                id={tabId(choice)}
                type="button"
                role="tab"
                aria-selected={view === choice}
                aria-controls={panelId(choice)}
                tabIndex={view === choice ? 0 : -1}
                onClick={() => setPicked(choice)}
                onKeyDown={(event) => {
                  let nextIndex: number
                  switch (event.key) {
                    case "ArrowLeft":
                      nextIndex = (index + views.length - 1) % views.length
                      break
                    case "ArrowRight":
                      nextIndex = (index + 1) % views.length
                      break
                    case "Home":
                      nextIndex = 0
                      break
                    case "End":
                      nextIndex = views.length - 1
                      break
                    default: return
                  }
                  const target = views[nextIndex]
                  if (target === undefined) return
                  event.preventDefault()
                  setPicked(target)
                  event.currentTarget.ownerDocument.getElementById(tabId(target))?.focus()
                }}
              >
                {variableViews[choice]}
              </button>
            ))}
          </div>
        </div>
        <p className="muted small">{valueSource}</p>
        {views.map((choice) => (
          <div
            key={choice}
            id={panelId(choice)}
            className="variable-value"
            role="tabpanel"
            aria-labelledby={tabId(choice)}
            hidden={view !== choice}
            tabIndex={0}
          >
            {view === choice && (view === "change" ? (
              <WordDiff before={now.value} after={next.value} />
            ) : shown.code ? (
              <code>{revealInvisible(shown.value)}</code>
            ) : revealInvisible(shown.value))}
          </div>
        ))}
        {hosts !== undefined && (
          factNeedsAttention(hosts) ? (
            <p className="variable-hosts attention">
              <Icon name="alert" />
              <span className="visually-hidden">Needs attention: </span>
              Hosts in the requested value: <code>{revealInvisible(hosts.value.split("\n").join(", "))}</code>
            </p>
          ) : <p className="variable-hosts">No hosts in the requested value.</p>
        )}
      </dd>
    </div>
  )
}

/** A fact that is a link to GitHub's diff, pinned to the commits the page shows (spar-07 H8). */
const isDiffLink = (fact: IntentFact): boolean =>
  fact.key.endsWith(":diff") && /^https:\/\/github\.com\/[^\s]+$/.test(fact.value)

/** The name a fact's key ends in: `pr:octo/hello#12:checks` → `checks`. */
const factName = (key: string) => key.slice(key.lastIndexOf(":") + 1)
const factTarget = (key: string) => key.replace(/:[^:]*$/, "")

function signedFactTarget(key: string): {
  readonly repo: string
  readonly subject: string
  readonly numbered?: { readonly prefix: string; readonly target: string }
} | undefined {
  const [, kindOfItem, repo, number] = /^(pr|issue):([^:#]+\/[^:#]+)#(\d+):/.exec(key) ?? []
  if (kindOfItem !== undefined && repo !== undefined && number !== undefined) {
    const name = kindOfItem === "pr" ? "PR" : "Issue"
    return { repo, subject: `${kindOfItem}:${number}`, numbered: { prefix: `${name} #${number}`, target: `${repo}#${number}` } }
  }
  const [, kind, refRepo, ref] = /^(push|tag|dispatch|release):([^:]+\/[^:]+):([^:]+):/.exec(key) ?? []
  if (kind === undefined || refRepo === undefined || ref === undefined) return undefined
  return { repo: refRepo, subject: `${kind}:${ref}` }
}

const detailOnly: ReadonlySet<string> = new Set(["base", "default-head", "labels", "diff", "check-counts", "operation"])

/** The facts the page shows open and folded, with their labels; the banner and the GitHub link already show theirs. */
export function approvalFacts(
  facts: ReadonlyArray<IntentFact>,
  diffKey: string | undefined,
  agentText: Intent["agentText"] = [],
) {
  const reposBySubject = new Map<string, Set<string>>()
  for (const { key } of [...facts, ...agentText]) {
    const target = signedFactTarget(key)
    if (target === undefined) continue
    const repos = reposBySubject.get(target.subject) ?? new Set<string>()
    repos.add(target.repo)
    reposBySubject.set(target.subject, repos)
  }
  const qualifyTargetLabel = ({ key, label }: Pick<IntentFact, "key" | "label">): string => {
    const signed = signedFactTarget(key)
    if (signed === undefined || (reposBySubject.get(signed.subject)?.size ?? 0) < 2) return label
    if (signed.numbered === undefined) return `${label} (${signed.repo})`
    const { prefix, target } = signed.numbered
    return label === prefix || label.startsWith(`${prefix} `)
      ? target + label.slice(prefix.length)
      : `${label} (${target})`
  }
  const byLabel = new Map<string, Set<string>>()
  const summary: Array<IntentFact> = []
  const details: Array<IntentFact> = []
  for (const fact of facts) {
    if (fact.key === unshownKey || fact.key === truncatedKey || fact.key === policyRedactedKey || fact.key === diffKey) continue
    const targets = byLabel.get(fact.label) ?? new Set<string>()
    targets.add(factTarget(fact.key))
    byLabel.set(fact.label, targets)
    const rows = factNeedsAttention(fact) || !detailOnly.has(factName(fact.key)) ? summary : details
    rows.push(fact)
  }
  // The sentence names the one pull request or issue the facts are about, so their labels need not.
  const only = [...reposBySubject.values()].reduce((count, repos) => count + repos.size, 0) === 1
  const label = (fact: IntentFact) => {
    const prefix = signedFactTarget(fact.key)?.numbered?.prefix
    if (only && prefix !== undefined && fact.label.startsWith(`${prefix} `)) {
      const rest = fact.label.slice(prefix.length + 1)
      return rest.charAt(0).toUpperCase() + rest.slice(1)
    }
    const qualified = qualifyTargetLabel(fact)
    if (qualified !== fact.label) return qualified
    const targets = byLabel.get(fact.label)
    return targets !== undefined && targets.size > 1
      ? `${fact.label} (${factTarget(fact.key)})`
      : fact.label
  }
  return { summary, details, label, qualifyTargetLabel }
}

const lookupFailed = "could not be looked up"

/** Files of one pull request that decide what CI, a build or a dependency install runs. */
export interface SensitiveFiles {
  readonly key: string
  readonly pr: string
  readonly files: ReadonlyArray<string>
  /** What the lookup says it did not check, such as renamed files' old paths. */
  readonly unchecked: ReadonlyArray<string>
}

const uncheckedLine = /^(?:\d+ renamed: old paths not checked|only the first \d+ of \d+ files checked)$/

/**
 * The pull requests that change CI, build or dependency files, from the
 * signed facts, and those facts' keys: one notice says what their rows would.
 * A fact with no list of files, such as a failed lookup, keeps its row.
 */
export const sensitiveChanges = (facts: ReadonlyArray<IntentFact>): { readonly keys: ReadonlySet<string>; readonly changes: ReadonlyArray<SensitiveFiles> } => {
  const found = facts.flatMap((fact): ReadonlyArray<SensitiveFiles> => {
    const pr = /^pr:[^:#]+#(\d+):sensitive-paths$/.exec(fact.key)?.[1]
    const lines = fact.value.split("\n")
    return pr === undefined || !fact.code || !factNeedsAttention(fact) || fact.value === lookupFailed ? []
      : [{ key: fact.key, pr, files: lines.filter((line) => !uncheckedLine.test(line)), unchecked: lines.filter((line) => uncheckedLine.test(line)) }]
  })
  return { keys: new Set(found.map((f) => f.key)), changes: found }
}

/** The notice of `sensitiveChanges`: `widened` when the yes covers other pull requests too, of which those like it, and from `forks`, still ask. */
export function SensitiveChange({ change, widened }: { readonly change: SensitiveFiles; readonly widened: { readonly forks: boolean } | null }) {
  const onlyCi = change.files.every((file) => /^\.github\/(?:workflows|actions)\//.test(file))
  return (
    <div className="ask-note">
      <Icon name="alert" />
      <p>
        {change.files.length > 0 && `Pull request ${change.pr} changes `}
        {change.files.map((file, i) => (
          <span key={file}>
            {i > 0 && ", "}
            <code translate="no">{revealInvisible(file)}</code>
          </span>
        ))}
        {change.files.length > 0 && (onlyCi ? ", which decides what runs in CI." : ", which can decide what CI, a build or an install runs.")}
        {change.unchecked.length > 0 && ` scro did not check all of pull request ${change.pr}: ${change.unchecked.join(", ")}.`}
        {widened !== null && ` You allow it now, but others like it${widened.forks ? ", and ones from forks," : ""} still ask.`}
      </p>
    </div>
  )
}

function FactValue({ fact }: { readonly fact: IntentFact }) {
  const text = revealInvisible(fact.value)
  if (isDiffLink(fact)) {
    return <a href={fact.value} target="_blank" rel="noopener noreferrer">{text}</a>
  }
  return fact.code ? <code>{text}</code> : text
}

interface ApprovalFactsProps {
  readonly facts: ReadonlyArray<IntentFact>
  readonly label: (fact: IntentFact) => string
}

export function IntentFacts({ facts, label }: ApprovalFactsProps) {
  const byKey = new Map(facts.map((fact) => [fact.key, fact]))
  const rows = new Map<FactSource | "variable", ReactNode[]>()
  const add = (source: FactSource | "variable", row: ReactNode) => {
    const group = rows.get(source) ?? []
    group.push(row)
    rows.set(source, group)
  }
  for (const fact of facts) {
    if (fact.key.startsWith("variable:")) {
      const target = factTarget(fact.key)
      const now = byKey.get(`${target}:value-now`)
      const next = byKey.get(`${target}:new-value`)
      const hosts = byKey.get(`${target}:hosts`)
      if (now !== undefined && next !== undefined) {
        if (fact === next || fact === hosts) continue
        if (fact === now) {
          const name = label(now) === now.label ? now.label.replace(/: value now$/, "") : target.slice("variable:".length)
          add("variable", <dl key={target} className="facts"><VariableFacts name={name} now={now} next={next} hosts={hosts} /></dl>)
          continue
        }
      }
    }
    const name = revealInvisible(label(fact))
    const attention = factNeedsAttention(fact)
    const sensitivePaths = attention && factName(fact.key) === "sensitive-paths"
    const source = factSource(fact.key)
    if (!attention && fact.code && /^[a-f0-9]{40}(?:[a-f0-9]{24})?$/i.test(fact.value)) {
      add(source,
        <details key={fact.key} className="approval-fact-disclosure">
          <summary className="approval-fact-row">
            <span>{name}</span>
            <code className="approval-fact-preview">{fact.value.slice(0, 12)}…</code>
          </summary>
          <div className="approval-fact-value"><FactValue fact={fact} /></div>
        </details>,
      )
      continue
    }
    add(source,
      <dl
        key={fact.key}
        className={`approval-fact-row${attention ? " attention" : ""}${sensitivePaths ? " approval-fact-paths" : ""}`}
      >
        <dt>
          {attention && (
            <>
              <Icon name="alert" />
              <span className="visually-hidden">Needs attention: </span>
            </>
          )}
          {name}
        </dt>
        <dd><FactValue fact={fact} /></dd>
      </dl>,
    )
  }
  if (rows.size === 0) return null
  return (
    <section className="approval-facts" aria-label="Approval facts">
      {[...rows].map(([source, group]) => (
        <div className="approval-fact-group" key={source} role="group" aria-label={source === "variable" ? "Variable values" : factSourceLabels[source]}>
          {source !== "variable" && <p className="muted small">{factSourceLabels[source]}</p>}
          {group}
        </div>
      ))}
    </section>
  )
}

export function IntentFactDetails({ facts, label }: ApprovalFactsProps) {
  if (facts.length === 0) return null
  return (
    <Card>
      <details>
        <summary>GitHub details</summary>
        <FactList>
          {facts.map((fact) => (
            <Fact key={fact.key} label={revealInvisible(label(fact))}><FactValue fact={fact} /></Fact>
          ))}
        </FactList>
      </details>
    </Card>
  )
}

/**
 * Payload caveats for `request:policy-redacted` and `request:truncated`.
 * Default `summary` mode omits earlier turns with amber warning treatment;
 * explicit `redacted` mode renders a calm strip on Gate.
 */
export function PayloadCaveatNotices({ facts }: { readonly facts: ReadonlyArray<IntentFact> }) {
  const [policyLine] = policyRedactedContext(facts)
  const [truncatedLine] = truncatedContext(facts)
  if (policyLine === undefined && truncatedLine === undefined) return null
  const rawPolicy = facts.find((f) => f.key === policyRedactedKey)
  const rawTruncated = facts.find((f) => f.key === truncatedKey)
  const isRedactedCalm = policyLine !== undefined && policyLine.tone === "info"
  return (
    <>
      {policyLine !== undefined && rawPolicy !== undefined && (
        <div
          className={
            isRedactedCalm
              ? "banner banner-compact policy-redacted-notice is-calm"
              : "banner banner-warning banner-compact policy-redacted-notice"
          }
        >
          {!isRedactedCalm && <Icon name="alert" />}
          <p className="banner-compact-text">
            {revealInvisible(rawPolicy.label)}:{" "}
            {rawPolicy.code ? <code>{revealInvisible(rawPolicy.value)}</code> : revealInvisible(rawPolicy.value)}
          </p>
          <Hint label="About policy-redacted request fields">{revealInvisible(policyLine.text)}</Hint>
        </div>
      )}
      {truncatedLine !== undefined && rawTruncated !== undefined && (
        <div className="banner banner-warning banner-compact truncated-notice">
          <Icon name="alert" />
          <p className="banner-compact-text">
            {revealInvisible(rawTruncated.label)}:{" "}
            {rawTruncated.code ? <code>{revealInvisible(rawTruncated.value)}</code> : revealInvisible(rawTruncated.value)}
          </p>
          <Hint label="About truncated request fields">{revealInvisible(truncatedLine.text)}</Hint>
        </div>
      )}
    </>
  )
}

/**
 * What the request sends that the approval does not show in full, above the
 * decision, as always-visible compact amber strips with code-styled member
 * names (the agent chose them) and the full note in a Hint. Unseen fields
 * (`request:unshown`) always stay above the decision; `includePayloadCaveats`
 * lets `GateApprovalDeciding` place `request:policy-redacted` and
 * `request:truncated` inside the collapsible `"What the request carries"`
 * section when present.
 */
export function UnshownNotice({
  facts,
  includePayloadCaveats = true,
}: {
  readonly facts: ReadonlyArray<IntentFact>
  readonly includePayloadCaveats?: boolean
}) {
  const [unshownLine] = unshownContext(facts)
  const rawUnshown = facts.find((f) => f.key === unshownKey)
  if (unshownLine === undefined && !includePayloadCaveats) return null
  return (
    <>
      {unshownLine !== undefined && (
        <div className="banner banner-warning banner-compact unshown-notice">
          <Icon name="alert" />
          <p className="banner-compact-text">
            {rawUnshown === undefined || (!rawUnshown.code && rawUnshown.value === "the body") ? (
              <>Body sent unseen</>
            ) : rawUnshown.code ? (
              <>
                Sent unseen: <code>{revealInvisible(rawUnshown.value)}</code>
              </>
            ) : (
              <>Sent unseen: {revealInvisible(rawUnshown.value)}</>
            )}
          </p>
          <Hint label="About unseen request fields">{revealInvisible(unshownLine.text)}</Hint>
        </div>
      )}
      {includePayloadCaveats && <PayloadCaveatNotices facts={facts} />}
    </>
  )
}

/**
 * The page came from the address the proxy process reported for the agent (spar-07
 * H6, persona-02 §3). Whoever controls the agent's machine may also control
 * this browser. An amber warning only on strong evidence: an address one machine
 * has (`host`), or the same public address from a desktop-class browser. A
 * phone on the home network the agent's laptop shares gets a quiet line, so
 * the warning keeps its meaning.
 */
export function SameAddressNotice({
  match,
  desktop,
}: {
  readonly match: "no" | "network" | "host"
  /** The page runs in a desktop-class browser (`desktopClass`). */
  readonly desktop: boolean
}) {
  if (match === "no") return null
  if (match === "network" && !desktop) {
    return (
      <div className="same-address-strip">
        <p className="banner-compact-text">Same public network as agent — only if you started this prompt.</p>
        <Hint label="About approving from the same network">
          This page came from the same public address as the agent's requests, as it does when this phone and the
          agent's machine share a home network. Approve here only if you started this prompt and this machine is not an
          agent factory.
        </Hint>
      </div>
    )
  }
  const shortLine =
    match === "host"
      ? "Approving from agent's machine — only if this is your own machine."
      : "Same network as agent — only if you started this prompt."
  const detailLine =
    match === "host"
      ? "This page was requested from the address the agent's requests come from, an address only one machine has."
      : "This page was requested from the address the agent's requests come from, in a desktop browser."
  return (
    <div className="banner banner-warning banner-compact same-address-notice" role="alert">
      <Icon name="alert" />
      <p className="banner-compact-text">{shortLine}</p>
      <Hint label="About approving from this machine or network">
        {detailLine} Approve here only if this is your own machine, you started this prompt, and this is not an agent
        factory.
      </Hint>
    </div>
  )
}

/** Repos the person never approved anything on and an agent that never asked before, in one short warning. */
export function FirstTime({
  agentId,
  firstTime,
}: {
  readonly agentId: string
  readonly firstTime: { readonly repos: ReadonlyArray<string>; readonly agent: boolean }
}) {
  if (firstTime.repos.length === 0 && !firstTime.agent) return null
  return (
    <div className="banner banner-warning first-time">
      <Icon name="alert" />
      <p>
        <strong>A first time. Read this one closely.</strong>
        {firstTime.repos.map((repo) => (
          <span key={repo}>
            {" "}
            You never approved anything on <code>{revealInvisible(repo)}</code>.
          </span>
        ))}
        {firstTime.agent && (
          <span>
            {" "}
            <code>{revealInvisible(agentId)}</code> never asked before.
          </span>
        )}
      </p>
    </div>
  )
}

/** The GitHub token the request goes out with (D186): an approval is for that token only. */
function IntentCredentialLine({ credential, vaultUrl = null }: { readonly credential: IntentCredential; readonly vaultUrl?: string | null }) {
  return (
    <p className="intent-credential">
      Goes out with the GitHub token <CredentialIdLink id={credential.id} vaultUrl={vaultUrl} />
      {credential.owner === undefined ? (
        ", which the policy maps to no owner."
      ) : (
        <>
          , which covers <code>{credential.owner}</code>.
        </>
      )}
    </p>
  )
}

/**
 * The classified actions with their targets, the GitHub token the request goes
 * out with, and the request itself, rendered only from the intent the passkey
 * signs.
 */
export function IntentActions({ intent, vaultUrl = null }: { readonly intent: Intent; readonly vaultUrl?: string | null }) {
  return (
    <Card title="What the request does">
      <div className="stack">
        <ul className="intent-summary">
          {intent.actions.map((action, index) => (
            <li key={index}>
              <ModeBadge mode={action.mode} /> <strong className="mono">{actionLabel(action)}</strong>
              <span className="muted"> — {actions[action.action].description}</span>
              <code className="target">{targetLabel(action.targets)}</code>
            </li>
          ))}
        </ul>
        {intent.version !== 1 && <IntentCredentialLine credential={intent.credential} vaultUrl={vaultUrl} />}
        <details>
          <summary>Every target and the request as sent</summary>
          <div className="stack">
            {intent.actions.map((action, index) => (
              <FactList key={index}>
                {targetKeys.flatMap((key) => {
                  const value = action.targets[key]
                  return value === undefined
                    ? []
                    : [
                        <Fact key={key} label={targetLabels[key]}>
                          <code>{revealInvisible(String(value))}</code>
                        </Fact>,
                      ]
                })}
              </FactList>
            ))}
            <FactList>
              <Fact label={agentIdLabel(intent)}>
                <code>{revealInvisible(intent.agentId)}</code>
              </Fact>
              <Fact label="Method and URL">
                <code>
                  {intent.request.method} {revealInvisible(intent.request.url)}
                </code>
              </Fact>
              <Fact label={"bodyHmac" in intent.request ? "Body HMAC" : "Body SHA-256"}>
                <code>{"bodyHmac" in intent.request ? intent.request.bodyHmac : intent.request.bodySha256}</code>
                {intent.request.bodyTruncated && " — scro read only the first 1 MiB"}
              </Fact>
            </FactList>
          </div>
        </details>
      </div>
    </Card>
  )
}

/**
 * Where agent text comes from, by the name its key ends in: GitHub for a PR
 * title, its patch and commit messages and the issue a bot is assigned, the
 * request or GitHub for release notes, the agent for anything else.
 */
const sources: ReadonlyMap<string, TextSource> = new Map([
  ["title", "github"],
  ["patch", "github"],
  ["commits", "github"],
  ["issue-text", "github"],
  ["notes", "request-or-github"],
])

const sourceOf = (key: string): TextSource => {
  const name = factName(key)
  if (name === "title") return key.startsWith("pr:") || key.startsWith("issue:") ? "github" : "agent"
  return sources.get(name) ?? "agent"
}

/** Text a bot reads (persona-02 §1): what the person decides on for a bot command, so the summary shows it. */
const isBotText = (key: string) => factName(key) === "bot-text" || factName(key) === "issue-text"

/**
 * The text each bot reads, whole, in the summary above the decision: for a
 * bot mention the text is the request, so approving without it is blind.
 */
export function IntentBotText({ intent }: { readonly intent: Intent }) {
  return (
    <>
      {intent.agentText
        .filter((text) => isBotText(text.key))
        .map((text) => (
          <AgentText key={text.key} label={text.label} text={text.text} source={sourceOf(text.key)} />
        ))}
    </>
  )
}

/** A PR's or issue's title from GitHub: the summary shows it, since the person knows it by its title (persona-03 §8). */
const isTitle = (key: string) => (key.startsWith("pr:") || key.startsWith("issue:")) && factName(key) === "title"

/** Titles from GitHub in the summary near the top of the page. */
export function IntentTitles({ intent, label }: {
  readonly intent: Intent
  readonly label: (text: Intent["agentText"][number]) => string
}) {
  return (
    <>
      {intent.agentText
        .filter((text) => isTitle(text.key))
        .map((text) => (
          <AgentText key={text.key} label={revealInvisible(label(text))} text={text.text} source={sourceOf(text.key)} compact />
        ))}
    </>
  )
}

/** Text scro did not check but bot texts and PR titles, each piece in its own labeled box, below the facts. */
export function IntentAgentText({ intent }: { readonly intent: Intent }) {
  return (
    <>
      {intent.agentText.filter((text) => !isBotText(text.key) && !isTitle(text.key)).map((text) => (
        <AgentText
          key={text.key}
          label={text.label}
          text={text.text}
          source={sourceOf(text.key)}
          code={text.key.endsWith(":patch")}
        />
      ))}
    </>
  )
}

/** What differs from the last intent the person approved for this agent, action and target (spar 3.3). */
export function IntentChanges({
  approvedAt,
  changes,
}: {
  readonly approvedAt: number
  readonly changes: ReadonlyArray<IntentChange>
}) {
  return (
    <Card
      title="Changed since you last approved this"
      description={`You approved the same action on the same target on ${formatTime(approvedAt)}.`}
    >
      {mergeSameChanges(changes).length === 0 ? (
        <p>Nothing changed.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">
                  <span className="visually-hidden">Fact</span>
                </th>
                <th scope="col">Then → now</th>
              </tr>
            </thead>
            <tbody>
              {mergeSameChanges(changes).map((change) => {
                const shared = change.before === null || change.after === null ? "" : sharedPath(change.before, change.after)
                return (
                  <tr key={change.label}>
                    <th scope="row">
                      {change.label}
                      {shared !== "" && (
                        <span className="list-meta">
                          under <code>{revealInvisible(shared)}</code>
                        </span>
                      )}
                    </th>
                    <td>
                      {change.before === null || change.after === null ? (
                        <code>
                          {change.before === null ? "—" : revealInvisible(change.before)} → {change.after === null ? "—" : revealInvisible(change.after)}
                        </code>
                      ) : (
                        <WordDiff before={change.before.slice(shared.length)} after={change.after.slice(shared.length)} />
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  )
}
