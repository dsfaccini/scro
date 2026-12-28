import type { GrantCap, Mode } from "@scro/core"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Result, Schema } from "effect"
import { type ReactNode, useCallback, useMemo, useRef, useState } from "react"
import { GateReview, type PolicyInForce, policyInForceOf } from "../lib/api"
import { errorMessage, postJson, signOnVault } from "../lib/client"
import { type ActionLoophole, capText, durationsText, filterMatches, gateChangeLines, gateEmptyMessage, gateRuleWarnings } from "../lib/policy-view"
import { reads } from "../lib/reads"
import { formatTime } from "../lib/time"
import { useUnsavedGuard } from "../lib/unsaved"
import { onReturn, useReads, useUiFlow } from "../ui-flows/flow"
import { useHandOff } from "../ui-flows/opening"
import { policySignFlow, policySignReads, signedPast } from "../ui-flows/policy-sign"
import { CopyPolicyButton } from "./CopyPolicyButton"
import { Icon } from "./icons"
import { LoopholeWarnings } from "./LoopholeWarnings"
import { DraftBarFailure, type DraftFailure, draftFailure } from "./DraftBarFailure"
import { ChangesAndSign, SignerName } from "./ReviewAndSign"
import { Loading } from "./Loader"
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

/** One gate whose policy the panel edits as JSON: its id, its name on the page, its policy schema and how a rule reads. */
export interface JsonPolicyGate<R extends { readonly action: string; readonly mode: Mode }, P extends JsonPolicy<R>> {
  readonly gate: string
  readonly name: string
  readonly policy: Schema.Codec<P, unknown>
  readonly ruleText: (rule: R) => string
  /** A rule's loophole warnings: an `allow`'s, per action. */
  readonly ruleLoopholes: (rule: R) => ReadonlyArray<ActionLoophole>
}

// Viewing → editing the policy's JSON → reviewing its diff → signing on the
// vault page (docs/design/ui-states.md §4.5), learnt from reads of the policy.
interface Review<P> {
  readonly text: string
  readonly policy: P
  readonly review: GateReview
  /** The version the draft was made against. */
  readonly base: number | null
  /** One choice on the policy page made it, so the way out leads back there, not to a draft nobody opened. */
  readonly fromPage: boolean
}
const jsonPolicyFlow = policySignFlow<string, Review<unknown>>("policy-sign")

const pretty = (policy: unknown) => JSON.stringify(policy, null, 2)

/**
 * A gate's policy on the policy page (C74), edited as its JSON: its rules
 * with their loophole warnings and its grant caps; the draft is the
 * policy's JSON, which scro reviews against the version in force and the
 * vault page signs. Nothing changes until the passkey signs.
 */
/** What a gate's own card on the policy page gets. */
interface PolicyCardContext<P> {
  readonly policy: P
  /** What the server suggests for this policy; empty for a gate that suggests nothing. */
  readonly suggestions: ReadonlyArray<string>
  /** The names the person endorsed before (C-observed-values); empty for a gate that keeps none. */
  readonly observed: NonNullable<PolicyInForce["observed"]>
  readonly busy: boolean
  readonly review: (text: string) => void
}

export function JsonPolicyPanel<R extends { readonly action: string; readonly mode: Mode }, P extends JsonPolicy<R>>({
  of,
  gatePick,
  beforeRules,
  afterRules,
}: {
  readonly of: JsonPolicyGate<R, P>
  readonly gatePick?: ReactNode
  /** The card a person edits without JSON, above the rules; it shows a review's `failure` itself. */
  readonly beforeRules?: (ctx: PolicyCardContext<P> & { readonly failure: ReactNode }) => ReactNode
  readonly afterRules?: (ctx: PolicyCardContext<P>) => ReactNode
}) {
  const { gate, name } = of
  const queries = useQueryClient()
  const policyQuery = useMemo(() => reads.gatePolicy(gate, policyInForceOf(of.policy)), [gate, of.policy])
  const read = useQuery(policyQuery)
  const inForce = read.data ?? null
  /** The draft's text as the gate's policy, or what is wrong with it. */
  const readDraft = (text: string): Result.Result<P, string> =>
    Result.flatMap(
      Result.try({ try: (): unknown => JSON.parse(text), catch: () => "The draft is not JSON." }),
      (json) => Result.mapError(Schema.decodeUnknownResult(of.policy)(json), (error) => `Invalid policy: ${error.message}`),
    )
  const { state: step, send, peek, root } = useUiFlow(jsonPolicyFlow, { _tag: "Viewing" })
  const [busy, setBusy] = useState(false)
  /** What is wrong with the draft's JSON: the JSON field's error. */
  const [error, setError] = useState<string | null>(null)
  /** A review that failed for another reason: the draft bar's. */
  const [failure, setFailure] = useState<DraftFailure | null>(null)
  const [filter, setFilter] = useState("")
  const jsonRef = useRef<HTMLTextAreaElement>(null)

  const load = useCallback(() => queries.fetchQuery(policyQuery), [queries, policyQuery])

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
    if (tag === "Viewing" || tag === "Signed") await read.refetch()
  })
  // Between the tap and the page leaving for the vault page, the screen stays as it was (C218).
  const { opening, handOff } = useHandOff(jsonPolicyFlow, peek, send, readSigned)
  const dirty = step._tag === "Editing" && inForce !== null && step.draft !== pretty(inForce.policy)
  useUnsavedGuard(dirty, {
    samePathBlocks: (cur, next) => (cur["gate"] ?? "github") !== (next["gate"] ?? "github"),
  })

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

  const sign = (review: Review<unknown>) =>
    handOff(async () => {
      await signOnVault("/api/policy/drafts", { gate, base: review.base, policy: review.policy })
      return true
    })

  const { policy } = inForce
  const viewing = step._tag === "Viewing" || step._tag === "Signed"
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
  const card: PolicyCardContext<P> = { policy, suggestions: inForce.suggestions ?? [], observed: inForce.observed ?? [], busy, review: (text) => { void review(text, true) } }
  const pageFailure = (
    <>
      {error && step._tag !== "Editing" && <ErrorBanner>{error}</ErrorBanner>}
      {failure && viewing && <DraftBarFailure failure={failure} busy={busy} onReload={() => run(() => read.refetch({ throwOnError: true }))} />}
    </>
  )

  return (
    <div {...root} className="stack policy-view">
      <div className="policy-bar">
        {reviewing === null && (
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
        {gatePick}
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

      {viewing && (
        <>
          {beforeRules?.({ ...card, failure: pageFailure })}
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
          {afterRules?.(card)}
          {(!searching || filteredCaps.length > 0) && (
            <Card title="Grant caps" about="Overrides that tighten an action's built-in grant cap. grantDurations in the policy's JSON sets the times an approval offers, in minutes.">
              {policy.grantDurations !== undefined && <p className="small">Times offered: {durationsText(policy.grantDurations)}</p>}
              {filteredCaps.length === 0 ? (
                <p className="muted">Built-in caps.</p>
              ) : (
                <ul className="list">
                  {filteredCaps.map((c) => (
                    <li key={c.action} className="list-row">
                      <code translate="no">{c.action}</code> {capText(c.cap)}
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          )}
          <button
            type="button"
            className="policy-fab"
            aria-label={`Edit the ${name} policy`}
            title={`Edit the ${name} policy`}
            onClick={() => {
              setError(null)
              send({ _tag: "Edit", draft: pretty(policy) })
            }}
          >
            <Icon name="pencil" />
          </button>
        </>
      )}

      {step._tag === "Editing" && (
        <>
          <Banner tone="info" title="Editing a draft.">
            <p>Nothing changes until you review the changes and sign them with a passkey.</p>
          </Banner>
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
                rows={24}
                autoCapitalize="none"
                autoCorrect="off"
                autoComplete="off"
                spellCheck={false}
                value={step.draft}
                onChange={(event) => {
                  if (error !== null) setError(null)
                  if (failure !== null) setFailure(null)
                  send({ _tag: "Edit", draft: event.target.value })
                }}
              />
            )}
          </Field>
          <div className="draft-bar stack stack-sm">
            {failure && <DraftBarFailure failure={failure} busy={busy} onReload={() => run(() => read.refetch({ throwOnError: true }))} />}
            <div className="row row-between">
              <span className="muted small">Draft, not signed</span>
              <div className="actions">
                <Button
                  disabled={busy}
                  onClick={() => {
                    setError(null)
                    setFailure(null)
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
    </div>
  )
}
