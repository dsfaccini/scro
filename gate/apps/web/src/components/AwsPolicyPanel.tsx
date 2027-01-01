import { type GrantCap, revealInvisible } from "@scro/core"
import { awsActionNames, awsActions, awsPayloadVisibilityOf, AwsPolicy, awsRuleText } from "@scro/core/aws"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Result, Schema } from "effect"
import { useCallback, useEffect, useRef, useState } from "react"
import { GateReview, policyInForceOf } from "../lib/api"
import { awsRuleLoopholes } from "../lib/aws-policy-view"
import { errorMessage, postJson, signOnVault } from "../lib/client"
import { gateName } from "../lib/gate-name"
import type { LazyGatePanelProps } from "../lib/policy-panels"
import { capText, durationsText, filterMatches, gateChangeLines, gateEmptyMessage, gateRuleWarnings } from "../lib/policy-view"
import { reads } from "../lib/reads"
import {
  buildRuleObject,
  ceilingForAction,
  fieldsForRuleAction,
  makeRuleBuilderSchema,
  readRuleValues,
  type RuleBuilderSaveResult,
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
import { CredentialIdLink } from "./CredentialLink"
import { DraftBarFailure, type DraftFailure, draftFailure } from "./DraftBarFailure"
import { Loading } from "./Loader"
import { PayloadVisibilityCard, type PayloadVisibilityOption } from "./PayloadVisibilityCard"
import { formatOptionalCapChip, PolicyRuleCard } from "./PolicyRuleCard"
import { PolicyToolbar } from "./PolicyToolbar"
import { ChangesAndSign, SignerName } from "./ReviewAndSign"
import { RuleBuilderSheet } from "./RuleBuilderSheet"
import { Banner, Button, Card, ErrorBanner, Field, Hint, OutcomeBanner } from "./ui"

const builder = makeRuleBuilderSchema({
  gate: "aws",
  name: "AWS",
  actionNames: awsActionNames,
  meta: (action) => awsActions[action],
  fields: [
    { key: "account", label: "Account", placeholder: "12-digit account id or *", dimensions: ["account"] },
    { key: "region", label: "Region", placeholder: "e.g. us-east-1", dimensions: ["region"] },
    { key: "resource", label: "Resource ARN", placeholder: "e.g. arn:aws:s3:::my-bucket/*", dimensions: ["bucket", "secret", "parameter", "key", "instance", "resource"] },
    { key: "when.agent", label: "Machine", placeholder: "any machine" },
  ],
})

const AwsPolicyInForce = policyInForceOf(AwsPolicy)
const awsPolicyRead = reads.gatePolicy("aws", AwsPolicyInForce)

interface Review {
  readonly text: string
  readonly policy: AwsPolicy
  readonly review: GateReview
  readonly regions: Readonly<Record<string, string>>
  readonly base: number | null
}
const awsPolicyFlow = policySignFlow<string, Review>("policy-sign")

const pretty = (policy: AwsPolicy) => JSON.stringify(policy, null, 2)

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

/** Resolves effective STS check regions sent on Sign so unlocked-after-review drift never submits an empty or out-of-allowlist region. */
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

const readDraft = (text: string): Result.Result<AwsPolicy, string> =>
  Result.flatMap(
    Result.try({ try: (): unknown => JSON.parse(text), catch: () => "The draft is not JSON." }),
    (json) => Result.mapError(Schema.decodeUnknownResult(AwsPolicy)(json), (error) => `Invalid policy: ${error.message}`),
  )

const payloadVisibilityOptions: ReadonlyArray<PayloadVisibilityOption> = [
  {
    value: "summary",
    label: "Summary",
    description: "Default on AWS. Shows model, inference settings, tool names, latest prompt, and system prompt (up to 1,024 chars).",
  },
  {
    value: "redacted",
    label: "Redacted",
    description: "Shows counts and metadata only — zero prompt text, tool names, function names, or S3 URIs on approvals or in History.",
  },
  {
    value: "full",
    label: "Full",
    description: "Shows all conversation turns and tool schemas (up to 4,096 chars per field).",
  },
]

/** The AWS gate's policy on the policy page (C74), with schema-driven rule builder, JSON mode, credential map, and STS region verification. */
export function AwsPolicyPanel({ gatePick, vaultUrl = null, gates, onSelectGate, promotePrefill, onPromoteConsumed }: LazyGatePanelProps) {
  const queries = useQueryClient()
  const read = useQuery(awsPolicyRead)
  const inForce = read.data ?? null
  const { state: step, send, peek, root } = useUiFlow(awsPolicyFlow, { _tag: "Viewing" })
  const [viewMode, setViewMode] = useState<"builder" | "json">("builder")
  const [sheetDraft, setSheetDraft] = useState<RuleDraftInput | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [failure, setFailure] = useState<DraftFailure | null>(null)
  const [filter, setFilter] = useState("")
  const jsonRef = useRef<HTMLTextAreaElement>(null)
  const consumedPromote = useRef<string | null>(null)

  const load = useCallback(() => queries.fetchQuery(awsPolicyRead), [queries])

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
  const { opening, handOff } = useHandOff(awsPolicyFlow, peek, send, readSigned)
  const dirty = step._tag === "Editing" && inForce !== null && step.draft !== pretty(inForce.policy)
  useUnsavedGuard(dirty, {
    samePathBlocks: (cur, next) => (cur["gate"] ?? "github") !== (next["gate"] ?? "github"),
  })

  useEffect(() => {
    if (inForce === null || promotePrefill === undefined || promotePrefill === null || promotePrefill.gate !== "aws") return
    const key = `aws:${promotePrefill.action}:${JSON.stringify(promotePrefill.targets)}`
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
  }, [inForce, promotePrefill, onPromoteConsumed])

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

  const sign = (reviewItem: Review) =>
    handOff(async () => {
      const regions = effectiveCheckRegions(inForce.policy, reviewItem.policy, reviewItem.regions, inForce.credentialRegions)
      await signOnVault("/api/policy/drafts", { gate: "aws", base: reviewItem.base, policy: reviewItem.policy, regions })
      return true
    })

  const decodedDraft = step._tag === "Editing" ? readDraft(step.draft) : null
  const policy: AwsPolicy = decodedDraft !== null && Result.isSuccess(decodedDraft) ? decodedDraft.success : inForce.policy
  const activeVisibility = awsPayloadVisibilityOf(policy)
  const viewing = step._tag === "Viewing" || step._tag === "Signed"
  const editing = step._tag === "Editing"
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
  const capByAction = new Map<string, GrantCap>(policy.grantCaps.map((c) => [c.action, c.cap]))

  const commitDraft = (next: AwsPolicy) => {
    setError(null)
    setFailure(null)
    send({ _tag: "Edit", draft: pretty(next) })
  }

  const handleSaveRule = (result: RuleBuilderSaveResult): string | null => {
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
    const decoded = Schema.decodeUnknownResult(AwsPolicy)({
      ...policy,
      rules: nextRules,
      grantCaps: nextGrantCaps,
    })
    if (Result.isFailure(decoded)) return `Invalid rule: ${decoded.failure.message}`
    commitDraft(decoded.success)
    setSheetDraft(null)
    return null
  }

  const versionTag = inForce.version === null ? "defaults" : `v${inForce.version}`
  const gateSummaryLabel = `AWS · ${versionTag} (${policy.rules.length})`

  return (
    <div {...root} className="stack policy-view">
      {reviewing === null && (
        <PolicyToolbar
          gate="aws"
          gates={gates ?? ["aws"]}
          gateLabel={gateSummaryLabel}
          optionLabel={(id) => (id === "aws" ? gateSummaryLabel : gateName(id))}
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
          onAddRule={() => {
            setError(null)
            setFailure(null)
            setSheetDraft({
              index: null,
              initialStep: 1,
              action: builder.actions[0]?.id ?? "",
              mode: "ask",
              values: {},
              cap: null,
              capConfigured: false,
            })
          }}
          addLabel="Add AWS rule"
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
      {error && !editing && <ErrorBanner>{error}</ErrorBanner>}

      {(viewing || editing) && viewMode === "builder" && (
        <>
          {filteredRules.length === 0 ? (
            <p className="muted">
              {searching ? `No rule matches “${filter.trim()}”.` : "No rules configured yet."}
            </p>
          ) : (
            <ul className="rule-cards-list" aria-label="AWS rules">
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
                    loopholes={awsRuleLoopholes(rule)}
                    onEdit={() => {
                      const existingCap = capByAction.get(rule.action)
                      setError(null)
                      setSheetDraft({
                        index: i,
                        initialStep: 3,
                        action: rule.action,
                        mode: rule.mode,
                        values: readRuleValues(rule, fields),
                        cap: existingCap !== undefined && existingCap !== "none" ? existingCap : null,
                        capConfigured: existingCap !== undefined,
                      })
                    }}
                    onRemove={() => {
                      const nextRules = policy.rules.filter((_, idx) => idx !== i)
                      commitDraft({ ...policy, rules: nextRules })
                    }}
                  />
                )
              })}
            </ul>
          )}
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
          label="The AWS policy as JSON"
          hint="Rules, grant caps and the credential map, as scro stores them."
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

      {editing && dirty && (
        <div className="draft-bar stack stack-sm">
          {failure && <DraftBarFailure failure={failure} busy={busy} onReload={() => run(() => read.refetch({ throwOnError: true }))} />}
          <div className="row row-between">
            <span className="muted small">
              <strong>Unsaved draft</strong> · AWS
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
          about={`What every AWS request would get after you sign, compared with ${
            inForce.version === null ? "the AWS defaults" : `version ${inForce.version}`
          }.`}
        >
          <div className="stack">
            {newEntries(inForce.policy, reviewing.review.policy).map((entry) => {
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

      <RuleBuilderSheet
        open={sheetDraft !== null}
        schema={builder}
        observed={inForce.observed ?? []}
        initial={sheetDraft}
        onSave={handleSaveRule}
        onClose={() => setSheetDraft(null)}
      />
    </div>
  )
}
