import type { GrantCap, Mode } from "@scro/core"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Result, Schema } from "effect"
import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react"
import { GateReview, type PolicyInForce, policyInForceOf } from "../lib/api"
import { errorMessage, postJson, signOnVault } from "../lib/client"
import { gateName } from "../lib/gate-name"
import { type ActionLoophole, capText, durationsText, filterMatches, gateChangeLines, gateEmptyMessage, gateRuleWarnings } from "../lib/policy-view"
import { reads } from "../lib/reads"
import {
  buildRuleObject,
  ceilingForAction,
  fieldsForRuleAction,
  type PolicyPromotePrefill,
  readRuleValues,
  type RuleBuilderSaveResult,
  type RuleBuilderSchema,
  type RuleDraftInput,
  ruleTargetEntries,
  unrepresentablePromoteBounds,
  upsertGrantCapOverride,
  valuesFromGrantTargets,
} from "../lib/rule-builder-schema"
import { formatTime } from "../lib/time"
import { useUnsavedGuard } from "../lib/unsaved"
import { onReturn, useReads, useUiFlow } from "../ui-flows/flow"
import { useHandOff } from "../ui-flows/opening"
import { policySignFlow, policySignReads, signedPast } from "../ui-flows/policy-sign"
import { CopyPolicyButton } from "./CopyPolicyButton"
import { DraftBarFailure, type DraftFailure, draftFailure } from "./DraftBarFailure"
import { LoopholeWarnings } from "./LoopholeWarnings"
import { Loading } from "./Loader"
import { formatOptionalCapChip, PolicyRuleCard } from "./PolicyRuleCard"
import { PolicyToolbar } from "./PolicyToolbar"
import { ChangesAndSign, SignerName } from "./ReviewAndSign"
import { RuleBuilderSheet } from "./RuleBuilderSheet"
import { Banner, Button, Card, ErrorBanner, Field, Hint, ModeBadge, OutcomeBanner } from "./ui"

/** Strips the duplicate leading mode verb when rendering beside `<ModeBadge>`. */
const stripLeadingMode = (text: string, mode: Mode): string =>
  text.startsWith(`${mode} `) ? text.slice(mode.length + 1) : text

/** What the panel reads of a policy: its rules and grant caps. */
export interface JsonPolicy<R> {
  readonly rules: ReadonlyArray<R>
  readonly grantCaps: ReadonlyArray<{ readonly action: string; readonly cap: GrantCap }>
  readonly grantDurations?: ReadonlyArray<number>
}

/** One gate whose policy the panel edits as structured rules or JSON. */
export interface JsonPolicyGate<R extends { readonly action: string; readonly mode: Mode }, P extends JsonPolicy<R>> {
  readonly gate: string
  readonly name: string
  readonly policy: Schema.Codec<P, unknown>
  readonly ruleText: (rule: R) => string
  /** A rule's loophole warnings: an `allow`'s, per action. */
  readonly ruleLoopholes: (rule: R) => ReadonlyArray<ActionLoophole>
  /** Optional schema driving the 3-step RuleBuilderSheet and rigid 2-row rule cards. */
  readonly builder?: RuleBuilderSchema
}

interface Review<P> {
  readonly text: string
  readonly policy: P
  readonly review: GateReview
  readonly base: number | null
  readonly fromPage: boolean
}
const jsonPolicyFlow = policySignFlow<string, Review<unknown>>("policy-sign")

const pretty = (policy: unknown) => JSON.stringify(policy, null, 2)

/** What a gate's own card on the policy page gets. */
interface PolicyCardContext<P> {
  readonly policy: P
  readonly suggestions: ReadonlyArray<string>
  readonly observed: NonNullable<PolicyInForce["observed"]>
  readonly busy: boolean
  readonly review: (text: string) => void
}

export function JsonPolicyPanel<R extends { readonly action: string; readonly mode: Mode }, P extends JsonPolicy<R>>({
  of,
  gatePick,
  gates,
  onSelectGate,
  promotePrefill,
  onPromoteConsumed,
  beforeRules,
  afterRules,
}: {
  readonly of: JsonPolicyGate<R, P>
  readonly gatePick?: ReactNode
  readonly gates?: ReadonlyArray<string>
  readonly onSelectGate?: (id: string) => void
  readonly promotePrefill?: PolicyPromotePrefill | null
  readonly onPromoteConsumed?: () => void
  readonly beforeRules?: (ctx: PolicyCardContext<P> & { readonly failure: ReactNode }) => ReactNode
  readonly afterRules?: (ctx: PolicyCardContext<P>) => ReactNode
}) {
  const { gate, name, builder } = of
  const queries = useQueryClient()
  const policyQuery = useMemo(() => reads.gatePolicy(gate, policyInForceOf(of.policy)), [gate, of.policy])
  const read = useQuery(policyQuery)
  const inForce = read.data ?? null

  const readDraft = useCallback(
    (text: string): Result.Result<P, string> =>
      Result.flatMap(
        Result.try({ try: (): unknown => JSON.parse(text), catch: () => "The draft is not JSON." }),
        (json) => Result.mapError(Schema.decodeUnknownResult(of.policy)(json), (error) => `Invalid policy: ${error.message}`),
      ),
    [of.policy],
  )

  const { state: step, send, peek, root } = useUiFlow(jsonPolicyFlow, { _tag: "Viewing" })
  const [viewMode, setViewMode] = useState<"builder" | "json">(builder !== undefined ? "builder" : "json")
  const [sheetDraft, setSheetDraft] = useState<RuleDraftInput | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [failure, setFailure] = useState<DraftFailure | null>(null)
  const [filter, setFilter] = useState("")
  const jsonRef = useRef<HTMLTextAreaElement>(null)
  const consumedPromote = useRef<string | null>(null)

  const load = useCallback(() => queries.fetchQuery(policyQuery), [queries, policyQuery])

  const readSigned = useCallback(async () => {
    const before = peek()
    if (before._tag !== "HandedOff") return
    const loaded = await load()
    if (peek() === before) send({ _tag: "Read", signed: signedPast(before.review.base, loaded.version) })
  }, [load, peek, send])
  useReads(policySignReads(step), readSigned, () => send({ _tag: "WatchEnded" }))
  useReads(onReturn, async () => {
    const tag = peek()._tag
    if (tag === "Viewing" || tag === "Signed") await read.refetch()
  })
  const { opening, handOff } = useHandOff(jsonPolicyFlow, peek, send, readSigned)
  const dirty = step._tag === "Editing" && inForce !== null && step.draft !== pretty(inForce.policy)
  useUnsavedGuard(dirty, {
    samePathBlocks: (cur, next) => (cur["gate"] ?? "github") !== (next["gate"] ?? "github"),
  })

  // Open the Rule Builder sheet on Step 2 (Scope review) with mode "ask" when promoted from Active Grants.
  useEffect(() => {
    if (inForce === null || builder === undefined || promotePrefill === undefined || promotePrefill === null) return
    if (promotePrefill.gate !== gate) return
    const key = `${promotePrefill.gate}:${promotePrefill.action}:${JSON.stringify(promotePrefill.targets)}`
    if (consumedPromote.current === key) return
    consumedPromote.current = key
    const fields = fieldsForRuleAction(builder, promotePrefill.action)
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
    onPromoteConsumed?.()
  }, [inForce, builder, gate, promotePrefill, onPromoteConsumed])

  const shownError = error ?? (inForce === null && read.error !== null ? errorMessage(read.error) : null)
  if (inForce === null) {
    return (
      <div className="stack">
        {gatePick && <div className="policy-bar">{gatePick}</div>}
        {shownError ? <ErrorBanner>{shownError}</ErrorBanner> : <Loading />}
      </div>
    )
  }

  const run = async (action: () => Promise<unknown>) => {
    setBusy(true)
    setFailure(null)
    try {
      await action()
    } catch (cause) {
      setFailure(draftFailure(cause))
    } finally {
      setBusy(false)
    }
  }

  const review = (text: string, fromPage = false) => {
    const policy = readDraft(text)
    setFailure(null)
    if (Result.isFailure(policy)) {
      setError(policy.failure)
      jsonRef.current?.focus()
      jsonRef.current?.scrollIntoView({ block: "center" })
      return
    }
    return run(async () => {
      const result = await postJson("/api/policy/review", { gate, base: inForce.version, policy: policy.success }, GateReview)
      send({ _tag: "Review", review: { text, policy: policy.success, review: result, base: inForce.version, fromPage } })
    })
  }

  const sign = (reviewItem: Review<unknown>) =>
    handOff(async () => {
      await signOnVault("/api/policy/drafts", { gate, base: reviewItem.base, policy: reviewItem.policy })
      return true
    })

  // Effective policy shown in structured builder: the decoded draft while editing, else in-force.
  const decodedDraft = step._tag === "Editing" ? readDraft(step.draft) : null
  const policy: P = decodedDraft !== null && Result.isSuccess(decodedDraft) ? decodedDraft.success : inForce.policy
  const viewing = step._tag === "Viewing" || step._tag === "Signed"
  const editing = step._tag === "Editing"
  const reviewing = step._tag === "Reviewing" || step._tag === "HandedOff" ? step : null
  const signed =
    inForce.version === null ? undefined : (
      <>
        {name} policy version {inForce.version}, signed by{" "}
        <SignerName signedBy={inForce.signedBy} name={inForce.signedByName} />
        {inForce.signedAt === null ? "" : ` on ${formatTime(inForce.signedAt)}`}.
      </>
    )

  const filteredRules = policy.rules
    .map((rule, i) => ({ rule, i, text: of.ruleText(rule) }))
    .filter(({ rule, text }) => filterMatches(filter, rule.action, rule.mode, text))
  const filteredCaps = policy.grantCaps.filter((c) => filterMatches(filter, c.action, capText(c.cap)))
  const searching = filter.trim() !== ""
  const capByAction = new Map<string, GrantCap>(policy.grantCaps.map((c) => [c.action, c.cap]))
  const card: PolicyCardContext<P> = {
    policy,
    suggestions: inForce.suggestions ?? [],
    observed: inForce.observed ?? [],
    busy,
    review: (text) => {
      void review(text, true)
    },
  }
  const pageFailure = (
    <>
      {error && !editing && <ErrorBanner>{error}</ErrorBanner>}
      {failure && viewing && (
        <DraftBarFailure failure={failure} busy={busy} onReload={() => run(() => read.refetch({ throwOnError: true }))} />
      )}
    </>
  )

  const openNewRule = () => {
    if (builder === undefined) return
    const firstAction = builder.actions[0]?.id ?? ""
    setError(null)
    setFailure(null)
    setSheetDraft({
      index: null,
      initialStep: 1,
      action: firstAction,
      mode: "ask",
      values: {},
      cap: null,
      capConfigured: false,
    })
  }

  const openEditRule = (index: number) => {
    if (builder === undefined) return
    const rule = policy.rules[index]
    if (rule === undefined) return
    const fields = fieldsForRuleAction(builder, rule.action)
    const existingCap = capByAction.get(rule.action)
    setError(null)
    setFailure(null)
    setSheetDraft({
      index,
      initialStep: 3,
      action: rule.action,
      mode: rule.mode,
      values: readRuleValues(rule, fields),
      cap: existingCap !== undefined && existingCap !== "none" ? existingCap : null,
      capConfigured: existingCap !== undefined,
    })
  }

  const commitPolicyDraft = (next: P) => {
    setError(null)
    setFailure(null)
    send({ _tag: "Edit", draft: pretty(next) })
  }

  const handleSaveRule = (result: RuleBuilderSaveResult): string | null => {
    if (builder === undefined) return "Rule builder is unavailable for this gate."
    const baseRule = result.index === null ? undefined : policy.rules[result.index]
    const fields = fieldsForRuleAction(builder, result.action)
    const candidateRule = buildRuleObject({
      baseRule,
      fields,
      action: result.action,
      mode: result.mode,
      values: result.values,
    })
    const nextRules =
      result.index === null
        ? [candidateRule, ...policy.rules]
        : policy.rules.map((r, i) => (i === result.index ? candidateRule : r))
    const ceiling = ceilingForAction(builder, result.action)
    const nextGrantCaps =
      result.capExplicit && result.capUpdate !== undefined
        ? upsertGrantCapOverride(policy.grantCaps, result.action, ceiling, result.capUpdate)
        : policy.grantCaps
    const decoded = Schema.decodeUnknownResult(of.policy)({
      ...policy,
      rules: nextRules,
      grantCaps: nextGrantCaps,
    })
    if (Result.isFailure(decoded)) {
      return `Invalid rule: ${decoded.failure.message}`
    }
    commitPolicyDraft(decoded.success)
    setSheetDraft(null)
    return null
  }

  const handleRemoveRule = (index: number) => {
    const nextRules = policy.rules.filter((_, i) => i !== index)
    const decoded = Schema.decodeUnknownResult(of.policy)({ ...policy, rules: nextRules })
    if (Result.isFailure(decoded)) {
      setError(`Could not remove rule: ${decoded.failure.message}`)
      return
    }
    commitPolicyDraft(decoded.success)
  }

  const versionTag = inForce.version === null ? "defaults" : `v${inForce.version}`
  const gateSummaryLabel = `${name} · ${versionTag}`
  const servedGates = gates ?? [gate]

  return (
    <div {...root} className="stack policy-view">
      {reviewing === null && (
        <PolicyToolbar
          gate={gate}
          gates={servedGates}
          gateLabel={gateSummaryLabel}
          optionLabel={(id) => (id === gate ? gateSummaryLabel : gateName(id))}
          viewMode={viewMode}
          onSelectGate={onSelectGate}
          onViewMode={(nextMode) => {
            if (nextMode === "builder" && step._tag === "Editing") {
              const check = readDraft(step.draft)
              if (Result.isFailure(check)) {
                setError(check.failure)
                return
              }
            }
            setViewMode(nextMode)
            if (nextMode === "json" && step._tag !== "Editing") {
              setError(null)
              send({ _tag: "Edit", draft: pretty(policy) })
            }
          }}
          onAddRule={builder !== undefined ? openNewRule : undefined}
          showAdd={builder !== undefined}
          addLabel={`Add ${name} rule`}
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
              placeholder="Find a rule…"
              autoCapitalize="none"
              autoCorrect="off"
              autoComplete="off"
              spellCheck={false}
              enterKeyHint="search"
            />
          </label>
        )}
        <Hint label={`About ${name} policy`}>
          What every agent may do with your {name} credentials. {signed}
        </Hint>
        <CopyPolicyButton inForce={inForce} />
      </div>

      {step._tag === "Signed" && (
        <OutcomeBanner>
          <p role="status">Signed. {name} policy version {step.version} is in force.</p>
        </OutcomeBanner>
      )}
      {inForce.version === null && (
        <Banner tone="warning" title={`No ${name} policy version is signed yet.`}>
          <p>The {name} defaults are in force.</p>
        </Banner>
      )}
      {beforeRules === undefined && pageFailure}

      {(viewing || editing) && viewMode === "builder" && (
        <>
          {beforeRules?.({ ...card, failure: pageFailure })}
          {builder !== undefined ? (
            <div className="stack stack-sm">
              {filteredRules.length === 0 ? (
                <p className="muted">
                  {searching ? `No rule matches “${filter.trim()}”.` : "No rules configured yet."}
                </p>
              ) : (
                <ul className="rule-cards-list" aria-label={`${name} rules`}>
                  {filteredRules.map(({ rule, i }) => {
                    const fields = fieldsForRuleAction(builder, rule.action)
                    const capOverride = rule.mode === "ask" ? capByAction.get(rule.action) : undefined
                    return (
                      <PolicyRuleCard
                        key={`${i}:${rule.action}`}
                        mode={rule.mode}
                        action={rule.action}
                        targets={ruleTargetEntries(rule, fields)}
                        capText={formatOptionalCapChip(capOverride)}
                        loopholes={of.ruleLoopholes(rule)}
                        onEdit={() => openEditRule(i)}
                        onRemove={() => handleRemoveRule(i)}
                      />
                    )
                  })}
                </ul>
              )}
            </div>
          ) : (
            <Card title="Rules" about="The more specific rule wins; a tie goes to the stricter mode.">
              {filteredRules.length === 0 ? (
                <p className="muted">No rule matches “{filter.trim()}”.</p>
              ) : (
                <ul className="list">
                  {filteredRules.map(({ rule, i, text }) => (
                    <li key={`${i}:${rule.action}`} className="list-row">
                      <span className="list-main">
                        <span className="gate-rule-line">
                          <ModeBadge mode={rule.mode} />
                          <code translate="no">{stripLeadingMode(text, rule.mode)}</code>
                        </span>
                        <LoopholeWarnings loopholes={of.ruleLoopholes(rule)} />
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          )}
          {afterRules?.(card)}
          {(!searching || filteredCaps.length > 0) && (
            <details className="about-end">
              <summary>
                Grant caps{filteredCaps.length === 0 ? "" : ` (${filteredCaps.length} custom)`}
              </summary>
              <div className="stack stack-sm">
                <p className="muted small">
                  Overrides that tighten an action's built-in grant cap. Edit an Ask rule to adjust its cap.
                </p>
                {policy.grantDurations !== undefined && (
                  <p className="small">Times offered: {durationsText(policy.grantDurations)}</p>
                )}
                {filteredCaps.length === 0 ? (
                  <p className="muted small">Built-in caps.</p>
                ) : (
                  <ul className="list">
                    {filteredCaps.map((c) => (
                      <li key={c.action} className="list-row">
                        <code translate="no">{c.action}</code> {capText(c.cap)}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </details>
          )}
        </>
      )}

      {(viewing || editing) && viewMode === "json" && (
        <Field
          label={`The ${name} policy as JSON`}
          hint="Rules and grant caps, as scro stores them."
          error={error ?? undefined}
        >
          {(control) => (
            <textarea
              {...control}
              ref={jsonRef}
              className="policy-json"
              rows={20}
              autoCapitalize="none"
              autoCorrect="off"
              autoComplete="off"
              spellCheck={false}
              value={editing ? step.draft : pretty(policy)}
              onChange={(event) => {
                if (error !== null) setError(null)
                if (failure !== null) setFailure(null)
                send({ _tag: "Edit", draft: event.target.value })
              }}
            />
          )}
        </Field>
      )}

      {editing && (dirty || inForce.version === null || failure !== null) && (
        <div className="draft-bar stack stack-sm">
          {failure && (
            <DraftBarFailure failure={failure} busy={busy} onReload={() => run(() => read.refetch({ throwOnError: true }))} />
          )}
          <div className="row row-between">
            <span className="muted small">
              {dirty ? (
                <>
                  <strong>Unsaved draft</strong> · {name}
                </>
              ) : (
                <>
                  <strong>Draft, not signed</strong> · {name}
                </>
              )}
            </span>
            <div className="actions">
              <Button
                disabled={busy}
                onClick={() => {
                  setError(null)
                  setFailure(null)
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
      )}

      {reviewing !== null && (
        <Card
          title="Review the changes"
          about={`What every ${name} request would get after you sign, compared with ${
            inForce.version === null ? `the ${name} defaults` : `version ${inForce.version}`
          }.`}
        >
          <ChangesAndSign
            lines={gateChangeLines(reviewing.review.review)}
            loosens={reviewing.review.review.loosens}
            ruleWarnings={gateRuleWarnings(reviewing.review.review)}
            shadowWarnings={reviewing.review.review.shadowWarnings ?? []}
            shadowedRules={reviewing.review.review.shadowedRules ?? []}
            empty={gateEmptyMessage(name, inForce.version, reviewing.review.review)}
            allowPrimarySignWhenEmpty={inForce.version === null && reviewing.review.review.emptyReason === "matches_in_force"}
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
              reviewing.review.fromPage ? (
                <Button disabled={busy || opening} onClick={() => send({ _tag: "Close" })}>
                  Cancel
                </Button>
              ) : (
                <Button disabled={busy || opening} onClick={() => send({ _tag: "BackToDraft", draft: reviewing.review.text })}>
                  Back to the draft
                </Button>
              )
            }
          />
        </Card>
      )}

      {builder !== undefined && (
        <RuleBuilderSheet
          open={sheetDraft !== null}
          schema={builder}
          observed={inForce.observed ?? []}
          initial={sheetDraft}
          onSave={handleSaveRule}
          onClose={() => setSheetDraft(null)}
        />
      )}
    </div>
  )
}
