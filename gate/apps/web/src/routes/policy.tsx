import {
  type ActionName,
  actionNames,
  actions,
  type ChatopsFinding,
  type GrantCap,
  missingPolicyCredentials,
  Policy,
  targetConditionKeys,
} from "@scro/core/github"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router"
import { Result, Schema } from "effect"
import { startTransition, Suspense, useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from "react"
import { ChatopsDiscovery } from "../components/ChatopsDiscovery"
import { CopyPolicyButton } from "../components/CopyPolicyButton"
import { GatePanelErrorBoundary } from "../components/GatePanelErrorBoundary"
import type { CheckState } from "../components/Onboarding"
import { Page } from "../components/Page"
import { Icon } from "../components/icons"
import { PolicyToolbar } from "../components/PolicyToolbar"
import { policyChanges, policyMatches, type PolicyTab, PolicyView, policyTabs, RuleNoteView } from "../components/PolicyView"
import { RuleBuilderSheet } from "../components/RuleBuilderSheet"
import { sectionSearch, SubTabs } from "../components/SubTabs"
import { ReviewAndSign, SignerName } from "../components/ReviewAndSign"
import { Loading } from "../components/Loader"
import { Banner, Button, Card, ErrorBanner, Field, Hint, OutcomeBanner } from "../components/ui"
import { CredentialCheck, type KnownCredentials, PolicyReview } from "../lib/api"
import { errorMessage, postJson, signOnVault } from "../lib/client"
import { addChatopsWordRepo, applyDiscoveryFinding, botCommandFromSearch, botCommandRule, type DraftResult, editDraft } from "../lib/draft"
import { gateName } from "../lib/gate-name"
import { getLazyGatePanel, isLazyGateId, preloadGatePanel, resetGatePanel } from "../lib/policy-panels"
import { ruleLine, ruleNotes } from "../lib/policy-view"
import { reads } from "../lib/reads"
import {
  buildRuleObject,
  ceilingForAction,
  fieldsForRuleAction,
  makeRuleBuilderSchema,
  parsePolicyPromoteSearch,
  type RuleBuilderSaveResult,
  type RuleDraftInput,
  type RuleFieldSpec,
  unrepresentablePromoteBounds,
  upsertGrantCapOverride,
  valuesFromGrantTargets,
} from "../lib/rule-builder-schema"
import { formatTime } from "../lib/time"
import { useUnsavedGuard } from "../lib/unsaved"
import { onReturn, useReads, useUiFlow } from "../ui-flows/flow"
import { useHandOff, useOpening } from "../ui-flows/opening"
import { policySignFlow, policySignReads, signedPast } from "../ui-flows/policy-sign"

const githubBaseFields: ReadonlyArray<RuleFieldSpec> = [
  { key: "repo", label: "Repository", placeholder: "owner/repo, owner/*, or *", dimensions: ["repo"], requiredDefault: "*" },
  { key: "when.agent", label: "Machine", placeholder: "any machine" },
]

const githubConditionLabels: Readonly<Record<string, string>> = {
  base: "Base branch",
  branch: "Branch",
  ref: "Ref",
  tag: "Tag",
  label: "Label",
  environment: "Environment",
  workflow: "Workflow",
  event: "Event",
  context: "Status context",
  secret: "Secret name",
  variable: "Variable name",
  bot: "Bot",
  command: "Command",
  author: "Author",
  kind: "Kind",
}

const githubAllFields: ReadonlyArray<RuleFieldSpec> = [
  ...githubBaseFields,
  ...targetConditionKeys.map((key): RuleFieldSpec => ({
    key: `when.${key}`,
    label: githubConditionLabels[key] ?? key,
    placeholder: key === "branch" || key === "base" || key === "ref" ? "e.g. main or ~DEFAULT_BRANCH" : `any ${key}`,
    dimensions: [key],
  })),
]

const githubBuilderSchema = makeRuleBuilderSchema({
  gate: "github",
  name: "GitHub",
  actionNames,
  meta: (action) => actions[action],
  fields: githubAllFields,
  fieldsForAction: (actionId) => {
    const matched = actionNames.find((a): a is ActionName => a === actionId)
    if (matched === undefined) return githubBaseFields
    const conds = actions[matched].conditions
    return [
      ...githubBaseFields,
      ...targetConditionKeys
        .filter((key) => conds.includes(key))
        .map((key): RuleFieldSpec => ({
          key: `when.${key}`,
          label: githubConditionLabels[key] ?? key,
          placeholder: key === "branch" || key === "base" || key === "ref" ? "e.g. main or ~DEFAULT_BRANCH" : `any ${key}`,
          dimensions: [key],
        })),
    ]
  },
})

const policySection = sectionSearch(policyTabs.map((t) => t.id))

const gateSearch = (
  search: Record<string, unknown>,
): {
  readonly gate?: string
  readonly promote?: string
  readonly action?: string
  readonly targets?: string
} => {
  const g = search["gate"]
  const promote = search["promote"] === "1" || search["promote"] === 1 ? "1" : undefined
  const action = typeof search["action"] === "string" && search["action"] !== "" ? search["action"] : undefined
  const targets = typeof search["targets"] === "string" && search["targets"] !== "" ? search["targets"] : undefined
  return {
    ...(typeof g === "string" && g !== "" && g !== "github" ? { gate: g } : {}),
    ...(promote === undefined ? {} : { promote }),
    ...(action === undefined ? {} : { action }),
    ...(targets === undefined ? {} : { targets }),
  }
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
  const search = Route.useSearch()
  const { section, gate: searchedGate } = search
  const tab: PolicyTab = section ?? "actions"
  const gate = searchedGate ?? "github"
  const promotePrefill = useMemo(
    () =>
      parsePolicyPromoteSearch({
        gate: search.gate ?? "github",
        promote: search.promote,
        action: search.action,
        targets: search.targets,
      }),
    [search.gate, search.promote, search.action, search.targets],
  )
  // Defer switching to a lazy gate panel so React keeps the previous panel visible until the new chunk resolves (zero blank flash).
  const renderedGate = useDeferredValue(gate)
  const navigate = useNavigate({ from: Route.fullPath })
  const clearPromote = useCallback(() => {
    void navigate({
      search: (prev) => ({
        ...(prev.section === undefined ? {} : { section: prev.section }),
        ...(prev.gate === undefined ? {} : { gate: prev.gate }),
      }),
      replace: true,
    })
  }, [navigate])

  useEffect(() => {
    preloadGatePanel(gate)
  }, [gate])
  const queries = useQueryClient()
  const policyRead = useQuery(reads.policy)
  const credentialsRead = useQuery(reads.credentials)
  const vaultUrl = useQuery(reads.session).data?.vaultUrl ?? null
  const inForce = policyRead.data ?? null
  const known = credentialsRead.data ?? emptyKnown
  const [checks, setChecks] = useState<Readonly<Record<string, CheckState>>>({})
  const { state: step, send, peek, root } = useUiFlow(policyFlow, { _tag: "Viewing" })
  const [viewMode, setViewMode] = useState<"builder" | "json">("builder")
  const [jsonText, setJsonText] = useState<string>("")
  const [jsonError, setJsonError] = useState<string | null>(null)
  const [sheetDraft, setSheetDraft] = useState<RuleDraftInput | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [filter, setFilter] = useState("")
  const [retryKey, setRetryKey] = useState(0)
  /** "Always allow this bot command on this repo", from an approval page (persona-03 §4). */
  const [wanted, setWanted] = useState<string | null>(null)
  const handledWanted = useRef(false)
  const consumedPromote = useRef<string | null>(null)
  const flushPendingRef = useRef<(() => Policy | null) | null>(null)

  // Open the 3-step RuleBuilderSheet on Step 2 (Scope review) with mode "ask" when promoted from Active Grants.
  useEffect(() => {
    if (inForce === null || gate !== "github" || promotePrefill === null || promotePrefill.gate !== "github") return
    const key = `github:${promotePrefill.action}:${JSON.stringify(promotePrefill.targets)}`
    if (consumedPromote.current === key) return
    consumedPromote.current = key
    const fields = fieldsForRuleAction(githubBuilderSchema, promotePrefill.action)
    const values = valuesFromGrantTargets(fields, promotePrefill.targets)
    const promoteWarnings = unrepresentablePromoteBounds(fields, promotePrefill.targets)
    const existingCap = inForce.policy.grantCaps.find((c) => c.action === promotePrefill.action)?.cap
    setViewMode("builder")
    setSheetDraft({
      index: null,
      initialStep: 2,
      action: promotePrefill.action,
      mode: "ask",
      values,
      cap: existingCap !== undefined && existingCap !== "none" ? existingCap : null,
      capConfigured: existingCap !== undefined,
      ...(promoteWarnings.length === 0 ? {} : { promoteWarnings }),
    })
    clearPromote()
  }, [inForce, gate, promotePrefill, clearPromote])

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
  const addFinding = (policy: Policy, finding: ChatopsFinding, repo: string) => {
    const draft = applyDiscoveryFinding(policy, finding, repo)
    if (draft === undefined) return
    setError(null)
    send({ _tag: "Edit", draft })
  }

  /** Scopes `/deploy` to whole-word matching (skipping inline code) for `repo` in the draft. */
  const scopeDeployWord = (policy: Policy, repo: string) => {
    edit(addChatopsWordRepo(policy, "/deploy", repo))
  }

  const selectGate = useCallback(
    (id: string) => {
      preloadGatePanel(id)
      startTransition(() => {
        void navigate({ search: id === "github" ? {} : { gate: id } })
      })
    },
    [navigate],
  )

  // The Policy tab names the page, so its title is for a screen reader only (C508).
  const title = <h1 className="visually-hidden">Policy</h1>
  const loadError = inForce === null && policyRead.error !== null ? errorMessage(policyRead.error) : null

  if (inForce === null) {
    return (
      <Page width="wide">
        {title}
        {error ?? loadError ? <ErrorBanner>{error ?? loadError}</ErrorBanner> : <Loading page />}
      </Page>
    )
  }

  /**
   * The served gates, when scro serves more than GitHub's (C241, C506): the
   * pick in small type over the real select, which keeps 16 px so a phone
   * does not zoom in when it opens (C508). Picking a gate loads only that
   * gate's chunk while keeping the current view visible inside the persistent
   * Suspense boundary until it resolves.
   */
  const gatePick = inForce.gates.length > 1 && (
    <span className="small-select gate-pick">
      <span aria-hidden="true">{gateName(gate)}</span>
      <select
        aria-label="Gate"
        value={gate}
        onChange={(event) => selectGate(event.currentTarget.value)}
      >
        {inForce.gates.map((id) => (
          <option key={id} value={id}>
            {gateName(id)}
          </option>
        ))}
      </select>
    </span>
  )

  const handleSaveGithubRule = (result: RuleBuilderSaveResult): string | null => {
    const basePolicy = step._tag === "Editing" ? step.draft : inForce.policy
    const baseRule = result.index === null ? undefined : basePolicy.rules[result.index]
    const fields = fieldsForRuleAction(githubBuilderSchema, result.action)
    const candidateRule = buildRuleObject({
      baseRule,
      fields,
      action: result.action,
      mode: result.mode,
      values: result.values,
    })
    const nextRules =
      result.index === null
        ? [candidateRule, ...basePolicy.rules]
        : basePolicy.rules.map((r, i) => (i === result.index ? candidateRule : r))
    const ceiling = ceilingForAction(githubBuilderSchema, result.action)
    const nextGrantCaps: ReadonlyArray<{ readonly action: string; readonly cap: GrantCap }> =
      result.capExplicit && result.capUpdate !== undefined
        ? upsertGrantCapOverride(basePolicy.grantCaps, result.action, ceiling, result.capUpdate)
        : basePolicy.grantCaps
    const decoded = Schema.decodeUnknownResult(Policy)({
      ...basePolicy,
      rules: nextRules,
      grantCaps: nextGrantCaps,
    })
    if (Result.isFailure(decoded)) {
      return `Invalid rule: ${decoded.failure.message}`
    }
    setError(null)
    send({ _tag: "Edit", draft: decoded.success })
    setSheetDraft(null)
    return null
  }

  const LazyPanel =
    renderedGate !== "github" && isLazyGateId(renderedGate) && inForce.gates.includes(renderedGate)
      ? getLazyGatePanel(renderedGate)
      : null
  const pendingFallback = (
    <div className="stack policy-panel-pending">
      {gatePick && <div className="policy-bar">{gatePick}</div>}
      <Loading page />
    </div>
  )

  const review = (draft: Policy) => {
    const flushed = flushPendingRef.current === null ? draft : flushPendingRef.current()
    if (flushed === null) return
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
  const reviewRuleNotes = reviewing === null ? [] : ruleNotes(inForce.policy, reviewing.review.draft)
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
      <GatePanelErrorBoundary
        resetKey={renderedGate}
        gatePick={gatePick}
        onReset={(failedGate) => {
          if (isLazyGateId(failedGate)) resetGatePanel(failedGate)
        }}
        onRetry={() => {
          if (isLazyGateId(renderedGate)) resetGatePanel(renderedGate)
          setRetryKey((k) => k + 1)
        }}
      >
        <Suspense fallback={pendingFallback}>
          {renderedGate !== "github" ? (
            <div className="stack">
              {LazyPanel !== null ? (
                <LazyPanel
                  key={`${renderedGate}:${retryKey}`}
                  gatePick={gatePick}
                  vaultUrl={vaultUrl}
                  gates={inForce.gates}
                  onSelectGate={selectGate}
                  promotePrefill={promotePrefill}
                  onPromoteConsumed={clearPromote}
                />
              ) : (
                <>
                  {gatePick && <div className="policy-bar">{gatePick}</div>}
                  <ErrorBanner>scro serves no gate {renderedGate} with a policy page.</ErrorBanner>
                </>
              )}
            </div>
          ) : (
            <div {...root} className="stack policy-view">
        {/* Compact single-row Policy toolbar (zero stagger/wrap at 390px) + quiet filter/info subbar. */}
        {reviewing === null && (
          <PolicyToolbar
            gate="github"
            gates={inForce.gates}
            gateLabel={`GitHub · ${inForce.version === null ? "defaults" : `v${inForce.version}`} (${shownPolicy.rules.length})`}
            optionLabel={(id) =>
              id === "github"
                ? `GitHub · ${inForce.version === null ? "defaults" : `v${inForce.version}`} (${shownPolicy.rules.length})`
                : gateName(id)
            }
            viewMode={viewMode}
            onSelectGate={selectGate}
            onViewMode={(nextMode) => {
              if (nextMode === "builder" && viewMode === "json") {
                try {
                  const parsed: unknown = JSON.parse(jsonText)
                  const decoded = Schema.decodeUnknownResult(Policy)(parsed)
                  if (Result.isFailure(decoded)) {
                    setJsonError(`Invalid policy: ${decoded.failure.message}`)
                    return
                  }
                  setJsonError(null)
                  send({ _tag: "Edit", draft: decoded.success })
                } catch {
                  setJsonError("The draft is not JSON.")
                  return
                }
              } else if (nextMode === "json") {
                setJsonText(JSON.stringify(shownPolicy, null, 2))
                setJsonError(null)
              }
              setViewMode(nextMode)
            }}
            onAddRule={() => {
              setError(null)
              setSheetDraft({
                index: null,
                initialStep: 1,
                action: githubBuilderSchema.actions[0]?.id ?? "read",
                mode: "ask",
                values: { repo: "*" },
                cap: null,
                capConfigured: false,
              })
            }}
            addLabel="Add GitHub rule"
          />
        )}
        <div className="policy-subbar">
          {reviewing === null && viewMode === "builder" && (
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
          <Hint label="About Policy">What every agent may do with your GitHub tokens. {signed}</Hint>
          <CopyPolicyButton inForce={inForce} />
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

        {viewing && viewMode === "builder" && (
          <>
            {tabs}
            <PolicyView policy={inForce.policy} filter={filter} tab={tab} credentials={known} vaultUrl={vaultUrl} />
            {showsDiscovery && (
              <ChatopsDiscovery
                policy={inForce.policy}
                onAdd={(finding, repo) => addFinding(inForce.policy, finding, repo)}
                onScopeDeployWord={(repo) => scopeDeployWord(inForce.policy, repo)}
              />
            )}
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

        {(viewing || step._tag === "Editing") && viewMode === "json" && (
          <>
            <Field
              label="The GitHub policy as JSON"
              hint="Rules, owners, labels, chatops commands and grant caps, as scro stores them."
              error={jsonError ?? undefined}
            >
              {(control) => (
                <textarea
                  {...control}
                  className="policy-json"
                  rows={20}
                  autoCapitalize="none"
                  autoCorrect="off"
                  autoComplete="off"
                  spellCheck={false}
                  value={jsonText}
                  onChange={(event) => {
                    const nextText = event.currentTarget.value
                    setJsonText(nextText)
                    try {
                      const parsed: unknown = JSON.parse(nextText)
                      const decoded = Schema.decodeUnknownResult(Policy)(parsed)
                      if (Result.isSuccess(decoded)) {
                        setJsonError(null)
                        send({ _tag: "Edit", draft: decoded.success })
                      } else {
                        setJsonError(`Invalid policy: ${decoded.failure.message}`)
                      }
                    } catch {
                      setJsonError("The draft is not JSON.")
                    }
                  }}
                />
              )}
            </Field>
            {(dirty || jsonText !== JSON.stringify(inForce.policy, null, 2)) && (
              <div className="draft-bar stack stack-sm">
                {error && <ErrorBanner>{error}</ErrorBanner>}
                <div className="row row-between">
                  <span className="muted small">
                    <strong>Unsaved draft</strong> · GitHub
                  </span>
                  <div className="actions">
                    <Button
                      disabled={busy}
                      onClick={() => {
                        setError(null)
                        setJsonError(null)
                        setJsonText(JSON.stringify(inForce.policy, null, 2))
                        send({ _tag: "Discard" })
                      }}
                    >
                      Discard
                    </Button>
                    <Button
                      variant="primary"
                      disabled={busy}
                      onClick={() => {
                        try {
                          const parsed: unknown = JSON.parse(jsonText)
                          const decoded = Schema.decodeUnknownResult(Policy)(parsed)
                          if (Result.isFailure(decoded)) {
                            setJsonError(`Invalid policy: ${decoded.failure.message}`)
                            return
                          }
                          setJsonError(null)
                          void review(decoded.success)
                        } catch {
                          setJsonError("The draft is not JSON.")
                        }
                      }}
                    >
                      Review &amp; sign
                    </Button>
                  </div>
                </div>
              </div>
            )}
          </>
        )}

        {step._tag === "Editing" && viewMode === "builder" && (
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
            {showsDiscovery && (
              <ChatopsDiscovery
                policy={step.draft}
                onAdd={(finding, repo) => addFinding(step.draft, finding, repo)}
                onScopeDeployWord={(repo) => scopeDeployWord(step.draft, repo)}
              />
            )}
            <div className="draft-bar stack stack-sm">
              {error && <ErrorBanner>{error}</ErrorBanner>}
              <div className="row row-between">
                <span className="muted small">
                  <strong>Unsaved draft</strong> · GitHub
                </span>
                <div className="actions">
                  <Button
                    disabled={busy}
                    onClick={() => {
                      setError(null)
                      send({ _tag: "Discard" })
                    }}
                  >
                    Discard
                  </Button>
                  <Button variant="primary" disabled={busy} onClick={() => review(step.draft)}>
                    Review &amp; sign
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
            {reviewRuleNotes.length > 0 && (
              <div className="stack stack-sm review-notes">
                <h3>Notes on the rules you added</h3>
                {reviewRuleNotes.map((note) => {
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
              shadowWarnings={(reviewing.review.review.shadowWarnings ?? []).filter(
                (w) => !reviewRuleNotes.some((n) => n.index === w.rule && n.blockers.length > 0),
              )}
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
          )}
        </Suspense>
      </GatePanelErrorBoundary>
      {gate === "github" && (
        <RuleBuilderSheet
          open={sheetDraft !== null}
          schema={githubBuilderSchema}
          observed={inForce.observed ?? []}
          initial={sheetDraft}
          onSave={handleSaveGithubRule}
          onClose={() => setSheetDraft(null)}
        />
      )}
    </Page>
  )
}
