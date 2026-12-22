import {
  applicableEdits,
  type ChatopsFinding,
  missingPolicyCredentials,
  type Policy,
} from "@scro/core/github"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router"
import { Result } from "effect"
import { useCallback, useEffect, useRef, useState } from "react"
import { AwsPolicyPanel } from "../components/AwsPolicyPanel"
import { ChatopsDiscovery } from "../components/ChatopsDiscovery"
import { CloudflarePolicyPanel } from "../components/CloudflarePolicyPanel"
import { FlyPolicyPanel } from "../components/FlyPolicyPanel"
import { HetznerPolicyPanel } from "../components/HetznerPolicyPanel"
import { LlmPolicyPanel } from "../components/LlmPolicyPanel"
import { McpPolicyPanel } from "../components/McpPolicyPanel"
import { AzurePolicyPanel } from "../components/AzurePolicyPanel"
import { RailwayPolicyPanel } from "../components/RailwayPolicyPanel"
import { GcpPolicyPanel } from "../components/GcpPolicyPanel"
import { SlackPolicyPanel } from "../components/SlackPolicyPanel"
import type { CheckState } from "../components/Onboarding"
import { Page } from "../components/Page"
import { Icon } from "../components/icons"
import { policyChanges, policyMatches, type PolicyTab, PolicyView, policyTabs, RuleNoteView } from "../components/PolicyView"
import { sectionSearch, SubTabs } from "../components/SubTabs"
import { ReviewAndSign, SignerName } from "../components/ReviewAndSign"
import { Banner, Button, Card, ErrorBanner, Hint, Loading, OutcomeBanner } from "../components/ui"
import { CredentialCheck, type KnownCredentials, PolicyReview } from "../lib/api"
import { errorMessage, postJson, signOnVault } from "../lib/client"
import { botCommandFromSearch, botCommandRule, type DraftResult, editDraft } from "../lib/draft"
import { ruleLine, ruleNotes } from "../lib/policy-view"
import { reads } from "../lib/reads"
import { formatTime } from "../lib/time"
import { useUnsavedGuard } from "../lib/unsaved"
import { onReturn, useReads, useUiFlow } from "../ui-flows/flow"
import { useHandOff, useOpening } from "../ui-flows/opening"
import { policySignFlow, policySignReads, signedPast } from "../ui-flows/policy-sign"

/** A gate's name, as the gate select shows it. */
const gateName = (id: string): string =>
  id === "github"
    ? "GitHub"
    : id === "aws"
      ? "AWS"
      : id === "gcp"
        ? "Google Cloud"
        : id === "cloudflare"
          ? "Cloudflare"
          : id === "railway"
            ? "Railway"
            : id === "fly"
              ? "Fly.io"
              : id === "hetzner"
                ? "Hetzner Cloud"
                : id === "slack"
                  ? "Slack"
                  : id === "llm"
                    ? "Direct LLM"
                    : id === "mcp"
                      ? "MCP"
                      : id === "azure"
                        ? "Azure"
                        : id

const policySection = sectionSearch(policyTabs.map((t) => t.id))

const gateSearch = (search: Record<string, unknown>): { readonly gate?: string } => {
  const g = search["gate"]
  return typeof g === "string" && g !== "" && g !== "github" ? { gate: g } : {}
}

export const Route = createFileRoute("/policy")({
  head: () => ({ meta: [{ title: "Policy · scro" }] }),
  validateSearch: (search: Record<string, unknown>) => ({ ...policySection(search), ...gateSearch(search) }),
  component: PolicyPage,
})

// Viewing → editing a draft → reviewing its diff → signing on the vault page
// (docs/design/ui-states.md §4.5). Nothing changes on the server until the
// signature, and the page learns of it from its own reads of the policy.
interface Review {
  readonly draft: Policy
  readonly review: PolicyReview
  /** The version the draft was made against. */
  readonly base: number | null
}
const policyFlow = policySignFlow<Policy, Review>("policy-sign")
const emptyKnown: KnownCredentials = { known: [], labels: {} }

function PolicyPage() {
  const { section, gate: searchedGate } = Route.useSearch()
  const tab: PolicyTab = section ?? "actions"
  const gate = searchedGate ?? "github"
  const navigate = useNavigate({ from: Route.fullPath })
  const queries = useQueryClient()
  const policyRead = useQuery(reads.policy)
  const credentialsRead = useQuery(reads.credentials)
  const vaultUrl = useQuery(reads.session).data?.vaultUrl ?? null
  const inForce = policyRead.data ?? null
  const known = credentialsRead.data ?? emptyKnown
  const [checks, setChecks] = useState<Readonly<Record<string, CheckState>>>({})
  const { state: step, send, peek, root } = useUiFlow(policyFlow, { _tag: "Viewing" })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [filter, setFilter] = useState("")
  /** "Always allow this bot command on this repo", from an approval page (persona-03 §4). */
  const [wanted, setWanted] = useState<string | null>(null)
  const handledWanted = useRef(false)
  const flushPendingRef = useRef<(() => Policy) | null>(null)

  useEffect(() => {
    if (inForce === null || gate !== "github" || window.location.hash !== "#read-credential") return
    if (tab !== "owners") {
      void navigate({ search: { section: "owners" }, hash: "read-credential", replace: true })
      return
    }
    document.getElementById("read-credential")?.scrollIntoView({ block: "nearest" })
  }, [inForce, gate, tab, navigate])

  const load = useCallback(() => queries.fetchQuery(reads.policy), [queries])

  useEffect(() => {
    if (inForce === null || gate !== "github" || handledWanted.current) return
    const asked = botCommandFromSearch(window.location.search)
    if (asked === undefined) return
    handledWanted.current = true
    const rule = botCommandRule(asked)
    const draft = Result.flatMap(rule, (r) => editDraft(inForce.policy, { _tag: "AddRule", rule: r }))
    if (Result.isFailure(draft)) return setError(`This bot command cannot be a rule: ${draft.failure}`)
    postJson("/api/policy/review", { base: inForce.version, policy: draft.success }, PolicyReview).then(
      (result) => {
        setWanted(`${asked.bot} ${asked.command}`)
        send({ _tag: "Review", review: { draft: draft.success, review: result, base: inForce.version } })
      },
      (cause: unknown) => setError(errorMessage(cause)),
    )
  }, [inForce, gate, send])

  /** After the hand-off: the policy again, signed once a version past the draft's base is in force. */
  const readSigned = useCallback(async () => {
    const before = peek()
    if (before._tag !== "HandedOff") return
    const loaded = await load()
    if (peek() === before) send({ _tag: "Read", signed: signedPast(before.review.base, loaded.version) })
  }, [load, peek, send])
  useReads(policySignReads(step), readSigned, () => send({ _tag: "WatchEnded" }))
  useReads(onReturn, async () => {
    const tag = peek()._tag
    if (gate === "github" && (tag === "Viewing" || tag === "Signed")) await policyRead.refetch()
  })
  // Between a tap and the page leaving for the vault page, the screen stays as it was (C218).
  const { opening, handOff } = useHandOff(policyFlow, peek, send, readSigned)
  const resigning = useOpening()
  const dirty =
    gate === "github" &&
    step._tag === "Editing" &&
    inForce !== null &&
    JSON.stringify(step.draft) !== JSON.stringify(inForce.policy)
  useUnsavedGuard(dirty, {
    samePathBlocks: (cur, next) => (cur["gate"] ?? "github") !== (next["gate"] ?? "github"),
  })

  const run = async (action: () => Promise<unknown>) => {
    setBusy(true)
    setError(null)
    setNotice(null)
    try {
      await action()
    } catch (cause) {
      setError(errorMessage(cause))
    } finally {
      setBusy(false)
    }
  }

  const edit = (result: DraftResult) => {
    if (Result.isFailure(result)) return setError(result.failure)
    setError(null)
    send({ _tag: "Edit", draft: result.success })
  }

  const check = (credential: string) => {
    setChecks((current) => ({ ...current, [credential]: "checking" }))
    postJson("/api/credentials/check", { credential }, CredentialCheck).then(
      (result) => setChecks((current) => ({ ...current, [credential]: result })),
      (cause: unknown) => {
        setChecks((current) => Object.fromEntries(Object.entries(current).filter(([id]) => id !== credential)))
        setError(errorMessage(cause))
      },
    )
  }

  /** Adds a chatops discovery finding's edits to the draft, starting one from `policy` when none is open. */
  const addFinding = (policy: Policy, finding: ChatopsFinding) => {
    const { applied, policy: draft } = applicableEdits(policy, finding.edits)
    if (applied.length === 0) return
    setError(null)
    send({ _tag: "Edit", draft })
  }

  // The Policy tab names the page, so its title is for a screen reader only (C508).
  const title = <h1 className="visually-hidden">Policy</h1>
  const loadError = inForce === null && policyRead.error !== null ? errorMessage(policyRead.error) : null

  if (inForce === null) {
    return (
      <Page width="wide">
        {title}
        {error ?? loadError ? <ErrorBanner>{error ?? loadError}</ErrorBanner> : <Loading />}
      </Page>
    )
  }

  /**
   * The served gates, when scro serves more than GitHub's (C241, C506): the
   * pick in small type over the real select, which keeps 16 px so a phone
   * does not zoom in when it opens (C508). A pick opens that gate's policy.
   */
  const gatePick = inForce.gates.length > 1 && (
    <span className="small-select gate-pick">
      <span aria-hidden="true">{gateName(gate)}</span>
      <select
        aria-label="Gate"
        value={gate}
        onChange={(event) => {
          const id = event.currentTarget.value
          void navigate({ search: id === "github" ? {} : { gate: id } })
        }}
      >
        {inForce.gates.map((id) => (
          <option key={id} value={id}>
            {gateName(id)}
          </option>
        ))}
      </select>
    </span>
  )

  if (gate !== "github") {
    return (
      <Page width="wide">
        {title}
        <div className="stack">
          {gate === "aws" && inForce.gates.includes("aws") ? (
            <AwsPolicyPanel gatePick={gatePick} vaultUrl={vaultUrl} />
          ) : gate === "gcp" && inForce.gates.includes("gcp") ? (
            <GcpPolicyPanel gatePick={gatePick} />
          ) : gate === "azure" && inForce.gates.includes("azure") ? (
            <AzurePolicyPanel gatePick={gatePick} />
          ) : gate === "cloudflare" && inForce.gates.includes("cloudflare") ? (
            <CloudflarePolicyPanel gatePick={gatePick} />
          ) : gate === "railway" && inForce.gates.includes("railway") ? (
            <RailwayPolicyPanel gatePick={gatePick} />
          ) : gate === "fly" && inForce.gates.includes("fly") ? (
            <FlyPolicyPanel gatePick={gatePick} />
          ) : gate === "hetzner" && inForce.gates.includes("hetzner") ? (
            <HetznerPolicyPanel gatePick={gatePick} />
          ) : gate === "slack" && inForce.gates.includes("slack") ? (
            <SlackPolicyPanel gatePick={gatePick} />
          ) : gate === "llm" && inForce.gates.includes("llm") ? (
            <LlmPolicyPanel gatePick={gatePick} />
          ) : gate === "mcp" && inForce.gates.includes("mcp") ? (
            <McpPolicyPanel gatePick={gatePick} />
          ) : (
            <>
              {gatePick && <div className="policy-bar">{gatePick}</div>}
              <ErrorBanner>scro serves no gate {gate} with a policy page.</ErrorBanner>
            </>
          )}
        </div>
      </Page>
    )
  }

  const review = (draft: Policy) => {
    const flushed = flushPendingRef.current?.() ?? draft
    if (flushed !== draft) send({ _tag: "Edit", draft: flushed })
    return run(async () => {
      const result = await postJson("/api/policy/review", { base: inForce.version, policy: flushed }, PolicyReview)
      send({ _tag: "Review", review: { draft: flushed, review: result, base: inForce.version } })
    })
  }

  const sign = (review: Review) =>
    handOff(async () => {
      await signOnVault("/api/policy/drafts", { base: review.base, policy: review.draft })
      return true
    })

  /** Re-signs the version in force; back from the vault page, the policy reads again. */
  const resign = () =>
    resigning.open(
      async () => {
        await signOnVault("/api/policy/drafts", { base: inForce.version, policy: inForce.policy })
        return true
      },
      () => {
        load().catch(() => undefined)
      },
      (cause) => setError(errorMessage(cause)),
    )

  // F15: the passkey as the passkeys page names it, so the line wraps on a phone.
  const signed =
    inForce.version === null ? undefined : (
      <>
        Version {inForce.version}, signed by{" "}
        <SignerName signedBy={inForce.signedBy} name={inForce.signedByName} />
        {inForce.signedAt === null ? "" : ` on ${formatTime(inForce.signedAt)}`}.
      </>
    )
  const reviewing = step._tag === "Reviewing" || step._tag === "HandedOff" ? step : null
  const searching = filter.trim() !== ""
  const viewing = step._tag === "Viewing" || step._tag === "Signed"
  const missingInForce = known.held == null ? [] : missingPolicyCredentials(inForce.policy, known.held)
  const missingInReview = known.held == null || reviewing === null ? [] : missingPolicyCredentials(reviewing.review.draft, known.held)
  /** The policy the tabs show: the draft while editing. */
  const shownPolicy = step._tag === "Editing" ? step.draft : inForce.policy
  const matches = searching ? policyMatches(shownPolicy, filter) : null
  const totalMatches = matches === null ? 0 : Object.values(matches).reduce((sum, n) => sum + n, 0)
  const changed = step._tag === "Editing" ? policyChanges(inForce.policy, step.draft) : new Set<PolicyTab>()
  /**
   * The sub-tabs (C239, C241). While a filter is typed, every tab's matches
   * show at once, each tab says how many it holds, and a tap goes to them.
   * While editing, a dot marks each tab whose part the draft changes.
   */
  const tabs = (
    <SubTabs
      label="Policy sections"
      tabs={policyTabs.map((t) => ({ ...t, ...(matches === null ? {} : { count: matches[t.id] }), changed: changed.has(t.id) }))}
      current={searching ? null : tab}
      onPick={(section) => {
        if (!searching) return void navigate({ search: (prev) => ({ ...prev, section }), replace: true })
        const ids = { actions: ["actions"], owners: ["owners", "tokens"], labels: ["gate-labels"], chatops: ["chatops"], caps: ["grant-caps"] }[section]
        const first = ids.map((id) => document.getElementById(id)).find((element) => element !== null)
        first?.scrollIntoView({ block: "start" })
      }}
    />
  )
  /** Finding what starts a repo's bots adds chatops commands, so it sits under Chatops. */
  const showsDiscovery = searching || tab === "chatops"

  return (
    <Page width="wide">
      {title}
      <div {...root} className="stack policy-view">
        {/* Search, gate switcher and policy version info share one non-wrapping row (C508); Edit sits in the bottom-right FAB. */}
        <div className="policy-bar">
          {reviewing === null && (
            <label className="policy-filter">
              <span className="visually-hidden">Find in the policy</span>
              <input
                type="search"
                value={filter}
                onChange={(event) => setFilter(event.target.value)}
                placeholder="Find action, repo…"
                autoCapitalize="none"
                autoCorrect="off"
                autoComplete="off"
                spellCheck={false}
                enterKeyHint="search"
              />
            </label>
          )}
          {gatePick}
          <Hint label="About Policy">What every agent may do with your GitHub tokens. {signed}</Hint>
        </div>
        {searching && (
          <p className="visually-hidden" role="status" aria-live="polite">
            {totalMatches === 0
              ? `No matches for ${filter.trim()}.`
              : `${totalMatches} ${totalMatches === 1 ? "match" : "matches"} for ${filter.trim()}.`}
          </p>
        )}
        {step._tag === "Signed" && (
          <OutcomeBanner>
            <p role="status">Signed. Version {step.version} is in force.</p>
          </OutcomeBanner>
        )}
        {inForce.version === null && (
          <Banner tone="warning" title="No policy version is signed yet.">
            <p>
              The default policy with no listed owners is in force: every write asks.{" "}
              <Link to="/onboarding">Set up the policy</Link>
            </p>
          </Banner>
        )}
        {viewing && missingInForce.length > 0 && (
          <Banner
            tone="warning"
            title={
              missingInForce.length === 1
                ? "A GitHub token in this policy is not in the vault."
                : "GitHub tokens in this policy are not in the vault."
            }
          >
            <p>
              <code translate="no">{missingInForce.map((m) => m.credential).join(", ")}</code>{" "}
              {missingInForce.length === 1 ? "is" : "are"} not in the vault; GitHub lookups using{" "}
              {missingInForce.length === 1 ? "it" : "them"} will fail.
              {tab !== "owners" && (
                <>
                  {" "}
                  <Link to="/policy" search={{ section: "owners" }}>
                    Open Owners
                  </Link>
                </>
              )}
            </p>
          </Banner>
        )}
        {inForce.needsResign && (
          <Banner tone="warning" title="The policy in force needs re-signing.">
            <p>
              Review version {inForce.version} on the vault page and sign it again, once.
              <Hint label="Why it needs re-signing">
                It was signed before the vault page held your passkeys.
              </Hint>
            </p>
            <Button
              variant="primary"
              disabled={busy || resigning.opening}
              aria-busy={resigning.opening || undefined}
              onClick={resign}
            >
              Re-sign on the vault page
            </Button>
          </Banner>
        )}
        {notice && (
          <Banner tone="success">
            <p role="status">{notice}</p>
          </Banner>
        )}
        {error && step._tag !== "Editing" && <ErrorBanner>{error}</ErrorBanner>}

        {viewing && (
          <>
            {tabs}
            <PolicyView policy={inForce.policy} filter={filter} tab={tab} credentials={known} vaultUrl={vaultUrl} />
            {showsDiscovery && <ChatopsDiscovery policy={inForce.policy} onAdd={(finding) => addFinding(inForce.policy, finding)} />}
            <button
              type="button"
              className="policy-fab"
              aria-label="Edit the policy"
              title="Edit the policy"
              onClick={() => {
                setError(null)
                send({ _tag: "Edit", draft: inForce.policy })
              }}
            >
              <Icon name="pencil" />
            </button>
          </>
        )}

        {step._tag === "Editing" && (
          <>
            {tabs}
            <PolicyView
              policy={step.draft}
              edit={edit}
              base={inForce.policy}
              filter={filter}
              tab={tab}
              credentials={known}
              checks={checks}
              onCheck={check}
              vaultUrl={vaultUrl}
              flushPendingRef={flushPendingRef}
            />
            {showsDiscovery && <ChatopsDiscovery policy={step.draft} onAdd={(finding) => addFinding(step.draft, finding)} />}
            <div className="draft-bar stack stack-sm">
              {error && <ErrorBanner>{error}</ErrorBanner>}
              <div className="row row-between">
                <span className="muted small">Draft, not signed</span>
                <div className="actions">
                  <Button
                    disabled={busy}
                    onClick={() => {
                      setError(null)
                      send({ _tag: "Discard" })
                    }}
                  >
                    Discard draft
                  </Button>
                  <Button variant="primary" disabled={busy} onClick={() => review(step.draft)}>
                    Review changes
                  </Button>
                </div>
              </div>
            </div>
          </>
        )}

        {reviewing !== null && wanted !== null && (
          <Banner tone="info" title={`Always allow ${wanted}?`}>
            <p>
              Your draft adds one rule: scro lets this exact command through on that repo without asking.
              <Hint label="What still asks">
                The same bot with any other text, and every other bot, still asks. Review the change, then sign it.
              </Hint>
            </p>
          </Banner>
        )}

        {reviewing !== null && (
          <Card
            title="Review the changes"
            about={`What every request would get after you sign, compared with ${
              inForce.version === null ? "the default policy" : `version ${inForce.version}`
            }.`}
          >
            {missingInReview.length > 0 && (
              <Banner
                tone="danger"
                title={
                  missingInReview.length === 1
                    ? "A GitHub token in this draft is not in the vault."
                    : "GitHub tokens in this draft are not in the vault."
                }
              >
                <p>
                  <code translate="no">{missingInReview.map((m) => m.credential).join(", ")}</code>{" "}
                  {missingInReview.length === 1 ? "is" : "are"} not in the vault; GitHub lookups using{" "}
                  {missingInReview.length === 1 ? "it" : "them"} will fail. Go back to the draft to change it.
                </p>
              </Banner>
            )}
            {ruleNotes(inForce.policy, reviewing.review.draft).length > 0 && (
              <div className="stack stack-sm review-notes">
                <h3>Notes on the rules you added</h3>
                {ruleNotes(inForce.policy, reviewing.review.draft).map((note) => {
                  const rule = reviewing.review.draft.rules[note.index]
                  return rule === undefined ? null : (
                    <div key={note.index} className="stack stack-sm">
                      <p>
                        <code translate="no">{ruleLine(rule)}</code>
                      </p>
                      <RuleNoteView note={note} />
                    </div>
                  )
                })}
                <p className="muted small">The changes below are what signing does. Go back to the draft to change a rule.</p>
              </div>
            )}
            <ReviewAndSign
              review={reviewing.review.review}
              busy={busy}
              opening={opening}
              signLabel="Sign on the vault page"
              onSign={() => sign(reviewing.review)}
              onClose={() => send({ _tag: "Close" })}
              handedOff={reviewing._tag === "HandedOff"}
              onCheck={() => {
                readSigned().catch(() => undefined)
              }}
              error={reviewing._tag === "Reviewing" ? reviewing.error : null}
              secondary={
                <Button disabled={busy || opening} onClick={() => send({ _tag: "BackToDraft", draft: reviewing.review.draft })}>
                  Back to the draft
                </Button>
              }
            />
          </Card>
        )}
      </div>
    </Page>
  )
}
