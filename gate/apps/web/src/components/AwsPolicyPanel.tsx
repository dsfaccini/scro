import { type Mode, revealInvisible } from "@scro/core"
import { awsPayloadVisibilityOf, AwsPolicy, awsRuleText } from "@scro/core/aws"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Result, Schema } from "effect"
import { type ReactNode, useCallback, useRef, useState } from "react"
import { GateReview, policyInForceOf } from "../lib/api"
import { awsRuleLoopholes } from "../lib/aws-policy-view"
import { errorMessage, postJson, signOnVault } from "../lib/client"
import { capText, durationsText, filterMatches, gateChangeLines, gateEmptyMessage, gateRuleWarnings } from "../lib/policy-view"
import { reads } from "../lib/reads"
import { formatTime } from "../lib/time"
import { useUnsavedGuard } from "../lib/unsaved"
import { onReturn, useReads, useUiFlow } from "../ui-flows/flow"
import { useHandOff } from "../ui-flows/opening"
import { policySignFlow, policySignReads, signedPast } from "../ui-flows/policy-sign"
import { CopyPolicyButton } from "./CopyPolicyButton"
import { CredentialIdLink } from "./CredentialLink"
import { Icon } from "./icons"
import { LoopholeWarnings } from "./LoopholeWarnings"
import { PayloadVisibilityCard, type PayloadVisibilityOption } from "./PayloadVisibilityCard"
import { DraftBarFailure, type DraftFailure, draftFailure } from "./DraftBarFailure"
import { ChangesAndSign, SignerName } from "./ReviewAndSign"
import { Loading } from "./Loader"
import { Banner, Button, Card, ErrorBanner, Field, Hint, ModeBadge, OutcomeBanner } from "./ui"

/** Strips the duplicate leading mode verb when rendering beside `<ModeBadge>`. */
const stripLeadingMode = (text: string, mode: Mode): string =>
  text.startsWith(`${mode} `) ? text.slice(mode.length + 1) : text

const AwsPolicyInForce = policyInForceOf(AwsPolicy)
const awsPolicyRead = reads.gatePolicy("aws", AwsPolicyInForce)

// Viewing → editing the policy's JSON → reviewing its diff → signing on the
// vault page (docs/design/ui-states.md §4.5), learnt from reads of the policy.
interface Review {
  readonly text: string
  readonly policy: AwsPolicy
  readonly review: GateReview
  /** By credential id, the region scro checks each new credential map entry in. */
  readonly regions: Readonly<Record<string, string>>
  /** The version the draft was made against. */
  readonly base: number | null
}
const awsPolicyFlow = policySignFlow<string, Review>("policy-sign")

const pretty = (policy: AwsPolicy) => JSON.stringify(policy, null, 2)

/** The credential map entries of `next` the policy in force does not hold: scro checks each one's account before it stores the draft. */
const newEntries = (inForce: AwsPolicy, next: AwsPolicy) =>
  (next.credentials ?? []).filter((c) => !(inForce.credentials ?? []).some((o) => o.credential === c.credential && o.account === c.account))

/** Initial STS check regions for each new credential map entry, pre-filled from the credential's first allowed STS host when known (#188). */
export const initialCheckRegions = (
  inForce: AwsPolicy,
  next: AwsPolicy,
  credentialRegions?: Readonly<Record<string, ReadonlyArray<string>>>,
): Readonly<Record<string, string>> => {
  const initial: Record<string, string> = {}
  for (const entry of newEntries(inForce, next)) {
    const first = credentialRegions?.[entry.credential]?.[0]
    if (first !== undefined) initial[entry.credential] = first
  }
  return initial
}

/**
 * Resolves the effective STS check regions sent on Sign so that if `credentialRegions`
 * arrives after Review opens (e.g. vault unlocked while reviewing), each empty entry
 * submits the same fallback region the UI displays.
 */
export const effectiveCheckRegions = (
  inForce: AwsPolicy,
  next: AwsPolicy,
  regions: Readonly<Record<string, string>>,
  credentialRegions?: Readonly<Record<string, ReadonlyArray<string>>>,
): Readonly<Record<string, string>> => {
  const fallback = initialCheckRegions(inForce, next, credentialRegions)
  const resolved: Record<string, string> = {}
  for (const entry of newEntries(inForce, next)) {
    const allowed = credentialRegions?.[entry.credential] ?? []
    const chosen = regions[entry.credential]?.trim() ?? ""
    const validForSelect = allowed.length <= 1 || allowed.includes(chosen)
    const value = chosen !== "" && validForSelect ? chosen : (fallback[entry.credential] ?? "")
    if (value !== "") resolved[entry.credential] = value
  }
  return resolved
}

/** The draft's text as an AWS policy, or what is wrong with it. */
const readDraft = (text: string): Result.Result<AwsPolicy, string> =>
  Result.flatMap(
    Result.try({ try: (): unknown => JSON.parse(text), catch: () => "The draft is not JSON." }),
    (json) => Result.mapError(Schema.decodeUnknownResult(AwsPolicy)(json), (error) => `Invalid policy: ${error.message}`),
  )

const payloadVisibilityOptions: ReadonlyArray<PayloadVisibilityOption> = [
  {
    value: "summary",
    label: "Summary",
    description: "Shows inference settings, tools, latest prompt, and system prompt (up to 1,024 chars).",
  },
  {
    value: "redacted",
    label: "Redacted",
    description: "Shows metadata and tool names only — zero prompt text on approvals or in History.",
  },
  {
    value: "full",
    label: "Full",
    description: "Shows all conversation turns and tool schemas (up to 4,096 chars per field).",
  },
]

/**
 * The AWS gate's policy on the policy page (C74): its rules with their
 * loophole warnings, its credential map and grant caps; the draft is the
 * policy's JSON, which scro reviews against the version in force and the
 * vault page signs. Nothing changes until the passkey signs.
 */
export function AwsPolicyPanel({ gatePick, vaultUrl = null }: { readonly gatePick?: ReactNode; readonly vaultUrl?: string | null }) {
  const queries = useQueryClient()
  const read = useQuery(awsPolicyRead)
  const inForce = read.data ?? null
  const { state: step, send, peek, root } = useUiFlow(awsPolicyFlow, { _tag: "Viewing" })
  const [busy, setBusy] = useState(false)
  /** What is wrong with the draft's JSON: the JSON field's error. */
  const [error, setError] = useState<string | null>(null)
  /** A review that failed for another reason: the draft bar's. */
  const [failure, setFailure] = useState<DraftFailure | null>(null)
  const [filter, setFilter] = useState("")
  const jsonRef = useRef<HTMLTextAreaElement>(null)

  const load = useCallback(() => queries.fetchQuery(awsPolicyRead), [queries])

  /** After the hand-off: the AWS policy again, signed once a version past the draft's base is in force. */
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
  const { opening, handOff } = useHandOff(awsPolicyFlow, peek, send, readSigned)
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

  const review = (text: string) => {
    const policy = readDraft(text)
    setFailure(null)
    if (Result.isFailure(policy)) {
      setError(policy.failure)
      jsonRef.current?.focus()
      jsonRef.current?.scrollIntoView({ block: "center" })
      return
    }
    return run(async () => {
      const result = await postJson("/api/policy/review", { gate: "aws", base: inForce.version, policy: policy.success }, GateReview)
      const regions = initialCheckRegions(inForce.policy, policy.success, inForce.credentialRegions)
      send({ _tag: "Review", review: { text, policy: policy.success, review: result, regions, base: inForce.version } })
    })
  }

  const sign = (review: Review) =>
    handOff(async () => {
      const regions = effectiveCheckRegions(inForce.policy, review.policy, review.regions, inForce.credentialRegions)
      await signOnVault("/api/policy/drafts", { gate: "aws", base: review.base, policy: review.policy, regions })
      return true
    })

  const { policy } = inForce
  const activeVisibility = awsPayloadVisibilityOf(policy)
  const viewing = step._tag === "Viewing" || step._tag === "Signed"
  const reviewing = step._tag === "Reviewing" || step._tag === "HandedOff" ? step : null
  const signed =
    inForce.version === null ? undefined : (
      <>
        AWS policy version {inForce.version}, signed by{" "}
        <SignerName signedBy={inForce.signedBy} name={inForce.signedByName} />
        {inForce.signedAt === null ? "" : ` on ${formatTime(inForce.signedAt)}`}.
      </>
    )
  const filteredRules = policy.rules
    .map((rule, i) => ({ rule, i, text: awsRuleText(rule) }))
    .filter(({ rule, text }) => filterMatches(filter, rule.action, rule.mode, text))
  const filteredCredentials = (policy.credentials ?? []).filter((c) => filterMatches(filter, c.credential, c.account))
  const filteredCaps = policy.grantCaps.filter((c) => filterMatches(filter, c.action, capText(c.cap)))
  const searching = filter.trim() !== ""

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
        <Hint label="About AWS policy">
          What every agent may do with your AWS credentials. {signed}
        </Hint>
        <CopyPolicyButton inForce={inForce} />
      </div>
      {step._tag === "Signed" && (
        <OutcomeBanner>
          <p role="status">Signed. AWS policy version {step.version} is in force.</p>
        </OutcomeBanner>
      )}
      {inForce.version === null && (
        <Banner tone="warning" title="No AWS policy version is signed yet.">
          <p>The AWS defaults are in force.</p>
        </Banner>
      )}
      {error && step._tag !== "Editing" && <ErrorBanner>{error}</ErrorBanner>}

      {viewing && (
        <>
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
                      <LoopholeWarnings loopholes={awsRuleLoopholes(rule)} />
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </Card>
          <PayloadVisibilityCard
            active={activeVisibility}
            options={payloadVisibilityOptions}
            busy={busy}
            onSelect={(value) => {
              const nextPolicy: AwsPolicy = { ...policy, payloadVisibility: value }
              review(pretty(nextPolicy))
            }}
          />
          {(!searching || filteredCredentials.length > 0) && (
            <Card title="Credential map" about="The account each AWS credential's key pair is in.">
              {filteredCredentials.length === 0 ? (
                <p className="muted">None: only rules scoped to any account allow a call, and no call gets a grant.</p>
              ) : (
                <ul className="list">
                  {filteredCredentials.map((c) => (
                    <li key={c.credential} className="list-row">
                      <CredentialIdLink id={c.credential} vaultUrl={vaultUrl} /> → <code translate="no">{c.account}</code>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          )}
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
            aria-label="Edit the AWS policy"
            title="Edit the AWS policy"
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
            label="The AWS policy as JSON"
            hint="Rules, grant caps and the credential map, as scro stores them."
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
          about={`What every AWS request would get after you sign, compared with ${
            inForce.version === null ? "the AWS defaults" : `version ${inForce.version}`
          }.`}
        >
          <div className="stack">
            {newEntries(policy, reviewing.review.policy).map((entry) => {
              const allowed = inForce.credentialRegions?.[entry.credential] ?? []
              const chosen = reviewing.review.regions[entry.credential] ?? allowed[0] ?? ""
              const setRegion = (region: string) =>
                send({
                  _tag: "Review",
                  review: { ...reviewing.review, regions: { ...reviewing.review.regions, [entry.credential]: region } },
                })
              return (
                <Field
                  key={entry.credential}
                  label={`Region to check ${revealInvisible(entry.credential)} in`}
                  hint={`scro asks AWS STS in this region which account the key pair is in, and refuses the draft unless it is ${entry.account}. Use a region the credential names.`}
                >
                  {(control) =>
                    allowed.length > 1 ? (
                      <select
                        {...control}
                        value={chosen}
                        onChange={(event) => setRegion(event.target.value)}
                      >
                        {allowed.map((region) => (
                          <option key={region} value={region}>
                            {region}
                          </option>
                        ))}
                      </select>
                    ) : (
                      <input
                        {...control}
                        type="text"
                        autoCapitalize="none"
                        autoCorrect="off"
                        autoComplete="off"
                        spellCheck={false}
                        enterKeyHint="done"
                        placeholder={allowed[0] ?? "AWS region"}
                        value={chosen}
                        onChange={(event) => setRegion(event.target.value.trim())}
                      />
                    )
                  }
                </Field>
              )
            })}
            <ChangesAndSign
              lines={gateChangeLines(reviewing.review.review)}
              loosens={reviewing.review.review.loosens}
              ruleWarnings={gateRuleWarnings(reviewing.review.review)}
              shadowWarnings={reviewing.review.review.shadowWarnings ?? []}
              shadowedRules={reviewing.review.review.shadowedRules ?? []}
              empty={gateEmptyMessage("AWS", inForce.version, reviewing.review.review)}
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
                <Button disabled={busy || opening} onClick={() => send({ _tag: "BackToDraft", draft: reviewing.review.text })}>
                  Back to the draft
                </Button>
              }
            />
          </div>
        </Card>
      )}
    </div>
  )
}
