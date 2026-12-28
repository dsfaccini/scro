import type { Mode } from "@scro/core"
import { Glob, Sha256Hex } from "@scro/core"
import {
  mcpActionNames,
  McpPolicy,
  mcpPolicyRules,
  type McpRule,
  mcpRuleText,
} from "@scro/core/mcp"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Result, Schema } from "effect"
import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react"
import { GateReview, policyInForceOf } from "../lib/api"
import { errorMessage, postJson, signOnVault } from "../lib/client"
import { capText, durationsText, filterMatches, gateChangeLines, gateEmptyMessage, gateRuleWarnings, ruleLoopholesWith } from "../lib/policy-view"
import { reads } from "../lib/reads"
import { formatTime } from "../lib/time"
import { useUnsavedGuard } from "../lib/unsaved"
import { onReturn, useReads, useUiFlow } from "../ui-flows/flow"
import { useHandOff } from "../ui-flows/opening"
import { policySignFlow, policySignReads, signedPast } from "../ui-flows/policy-sign"
import { CopyPolicyButton } from "./CopyPolicyButton"
import { DraftBarFailure, type DraftFailure, draftFailure } from "./DraftBarFailure"
import { Icon } from "./icons"
import { LoopholeWarnings } from "./LoopholeWarnings"
import { ChangesAndSign, SignerName } from "./ReviewAndSign"
import { Loading } from "./Loader"
import { Banner, Button, Card, ErrorBanner, Field, Hint, ModeBadge, OutcomeBanner } from "./ui"

const stripLeadingMode = (text: string, mode: Mode): string =>
  text.startsWith(`${mode} `) ? text.slice(mode.length + 1) : text

const mcpRuleLoopholes = (rule: McpRule) => ruleLoopholesWith(mcpPolicyRules, rule)

const actionChoices: ReadonlyArray<{ readonly value: string; readonly label: string }> = [
  ...mcpActionNames.map((a) => ({ value: a, label: a })),
  { value: "*", label: "* (all actions)" },
]

const modeChoices: ReadonlyArray<{ readonly value: Mode; readonly label: string }> = [
  { value: "allow", label: "allow" },
  { value: "ask", label: "ask" },
  { value: "deny", label: "deny" },
]

const isGlob = Schema.is(Glob)
const isSha256 = Schema.is(Sha256Hex)
const pretty = (policy: unknown) => JSON.stringify(policy, null, 2)

interface Review {
  readonly policy: McpPolicy
  readonly review: GateReview
  readonly base: number | null
}

const mcpPolicyFlow = policySignFlow<McpPolicy, Review>("policy-sign")

interface RuleFormState {
  readonly action: string
  readonly credential: string
  readonly tool: string
  readonly uri: string
  readonly prompt: string
  readonly schemaSha256: string
  readonly machineScope: "every" | "specific"
  readonly agent: string
  readonly mode: Mode
}

const emptyRuleForm = (): RuleFormState => ({
  action: "mcp.tool_call",
  credential: "",
  tool: "",
  uri: "",
  prompt: "",
  schemaSha256: "",
  machineScope: "every",
  agent: "",
  mode: "ask",
})

const formFromRule = (rule: McpRule): RuleFormState => ({
  action: rule.action,
  credential: rule.credential ?? "",
  tool: rule.tool ?? "",
  uri: rule.uri ?? "",
  prompt: rule.prompt ?? "",
  schemaSha256: rule.when?.schemaSha256 ?? "",
  machineScope: rule.when?.agent === undefined ? "every" : "specific",
  agent: rule.when?.agent ?? "",
  mode: rule.mode,
})

const validateRuleForm = (form: RuleFormState): Result.Result<McpRule, string> => {
  const credential = form.credential.trim()
  const tool = form.tool.trim()
  const uri = form.uri.trim()
  const prompt = form.prompt.trim()
  const schemaSha256 = form.schemaSha256.trim().toLowerCase()
  const agent = form.agent.trim()

  if (credential !== "" && !isGlob(credential)) return Result.fail("Credential must be an exact id, prefix*, or *.")
  if (tool !== "" && !isGlob(tool)) return Result.fail("Tool name must be an exact name, prefix*, or *.")
  if (uri !== "" && !isGlob(uri)) return Result.fail("URI must be an exact URI, prefix* (e.g. docs://* ), or *.")
  if (prompt !== "" && !isGlob(prompt)) return Result.fail("Prompt name must be an exact name, prefix*, or *.")
  if (schemaSha256 !== "" && !isSha256(schemaSha256)) return Result.fail("Schema SHA-256 must be 64 lowercase hex characters.")
  if (form.machineScope === "specific") {
    if (agent === "") return Result.fail("Enter a machine name, or pick Every machine.")
    if (!isGlob(agent)) return Result.fail("Machine name must be an exact name, prefix*, or *.")
  }

  const when: Record<string, string> = {
    ...(form.machineScope === "specific" ? { agent } : {}),
    ...(schemaSha256 === "" ? {} : { schemaSha256 }),
  }
  const candidate: Record<string, unknown> = {
    action: form.action,
    ...(credential === "" ? {} : { credential }),
    ...(tool === "" ? {} : { tool }),
    ...(uri === "" ? {} : { uri }),
    ...(prompt === "" ? {} : { prompt }),
    ...(Object.keys(when).length === 0 ? {} : { when }),
    mode: form.mode,
  }
  const decoded = Schema.decodeUnknownResult(McpPolicy)({ rules: [candidate], grantCaps: [] })
  if (Result.isFailure(decoded)) return Result.fail(decoded.failure.message)
  const rule = decoded.success.rules[0]
  return rule === undefined ? Result.fail("Invalid rule.") : Result.succeed(rule)
}

function RuleEditorFields({
  form,
  onChange,
  error,
  submitLabel,
  onSubmit,
  onCancel,
  existingAction,
}: {
  readonly form: RuleFormState
  readonly onChange: (next: RuleFormState) => void
  readonly error: string | null
  readonly submitLabel: string
  readonly onSubmit: () => void
  readonly onCancel: () => void
  readonly existingAction?: string
}) {
  const options =
    existingAction !== undefined && !actionChoices.some((c) => c.value === existingAction)
      ? [{ value: existingAction, label: existingAction }, ...actionChoices]
      : actionChoices

  return (
    <div className="hz-rule-card stack stack-sm">
      <div className="hz-rule-fields">
        <Field label="Action">
          {(control) => (
            <select {...control} value={form.action} onChange={(e) => onChange({ ...form, action: e.target.value })}>
              {options.map((choice) => (
                <option key={choice.value} value={choice.value}>
                  {choice.label}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Field label="MCP server credential" hint="Optional. Leave blank for any MCP server.">
          {(control) => (
            <input
              {...control}
              type="text"
              value={form.credential}
              placeholder="mcp-linear"
              autoCapitalize="none"
              autoCorrect="off"
              autoComplete="off"
              spellCheck={false}
              onChange={(e) => onChange({ ...form, credential: e.target.value })}
            />
          )}
        </Field>
        {(form.action === "mcp.tool_call" || form.action === "*") && (
          <>
            <Field label="Tool name" hint="Optional exact name or prefix*.">
              {(control) => (
                <input
                  {...control}
                  type="text"
                  value={form.tool}
                  placeholder="list_issues"
                  autoCapitalize="none"
                  autoCorrect="off"
                  autoComplete="off"
                  spellCheck={false}
                  onChange={(e) => onChange({ ...form, tool: e.target.value })}
                />
              )}
            </Field>
            <Field label="Schema SHA-256" hint="Optional inputSchema pin from Stop asking (64 hex chars).">
              {(control) => (
                <input
                  {...control}
                  type="text"
                  value={form.schemaSha256}
                  placeholder="optional 64-char hex"
                  autoCapitalize="none"
                  autoCorrect="off"
                  autoComplete="off"
                  spellCheck={false}
                  onChange={(e) => onChange({ ...form, schemaSha256: e.target.value })}
                />
              )}
            </Field>
          </>
        )}
        {(form.action === "mcp.resource_read" || form.action === "*") && (
          <Field label="Resource URI" hint="Optional exact URI or prefix glob such as docs://*.">
            {(control) => (
              <input
                {...control}
                type="text"
                value={form.uri}
                placeholder="docs://*"
                autoCapitalize="none"
                autoCorrect="off"
                autoComplete="off"
                spellCheck={false}
                onChange={(e) => onChange({ ...form, uri: e.target.value })}
              />
            )}
          </Field>
        )}
        {(form.action === "mcp.prompt_get" || form.action === "*") && (
          <Field label="Prompt name" hint="Optional exact name or prefix*.">
            {(control) => (
              <input
                {...control}
                type="text"
                value={form.prompt}
                placeholder="summarize"
                autoCapitalize="none"
                autoCorrect="off"
                autoComplete="off"
                spellCheck={false}
                onChange={(e) => onChange({ ...form, prompt: e.target.value })}
              />
            )}
          </Field>
        )}
        <Field label="Machine">
          {(control) => (
            <select
              {...control}
              value={form.machineScope}
              onChange={(e) => onChange({ ...form, machineScope: e.target.value === "specific" ? "specific" : "every" })}
            >
              <option value="every">Every machine</option>
              <option value="specific">Specific machine</option>
            </select>
          )}
        </Field>
        {form.machineScope === "specific" && (
          <Field label="Machine name" hint="Exact name or prefix*.">
            {(control) => (
              <input
                {...control}
                type="text"
                value={form.agent}
                placeholder="laptop-claude"
                autoCapitalize="none"
                autoCorrect="off"
                autoComplete="off"
                spellCheck={false}
                onChange={(e) => onChange({ ...form, agent: e.target.value })}
              />
            )}
          </Field>
        )}
        <Field label="Mode">
          {(control) => (
            <select
              {...control}
              value={form.mode}
              onChange={(e) => {
                const value = e.target.value
                if (value === "allow" || value === "ask" || value === "deny") onChange({ ...form, mode: value })
              }}
            >
              {modeChoices.map((choice) => (
                <option key={choice.value} value={choice.value}>
                  {choice.label}
                </option>
              ))}
            </select>
          )}
        </Field>
      </div>
      {error !== null && <ErrorBanner>{error}</ErrorBanner>}
      <div className="hz-rule-actions">
        <Button onClick={onCancel}>Cancel</Button>
        <Button variant="primary" onClick={onSubmit}>
          {submitLabel}
        </Button>
      </div>
    </div>
  )
}

interface PendingRemoval {
  readonly index: number
  readonly rule: McpRule
  readonly timer: number
}

/** The MCP gate's policy on the policy page, edited with a rule form and optional raw JSON fallback. */
export function McpPolicyPanel({ gatePick }: { readonly gatePick?: ReactNode }) {
  const gate = "mcp"
  const name = "MCP"
  const queries = useQueryClient()
  const policyQuery = useMemo(() => reads.gatePolicy(gate, policyInForceOf(McpPolicy)), [])
  const read = useQuery(policyQuery)
  const inForce = read.data ?? null
  const { state: step, send, peek, root } = useUiFlow(mcpPolicyFlow, { _tag: "Viewing" })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [failure, setFailure] = useState<DraftFailure | null>(null)
  const [filter, setFilter] = useState("")
  const [editingIndex, setEditingIndex] = useState<number | null>(null)
  const [editForm, setEditForm] = useState<RuleFormState>(emptyRuleForm)
  const [editError, setEditError] = useState<string | null>(null)
  const [adding, setAdding] = useState(false)
  const [addForm, setAddForm] = useState<RuleFormState>(emptyRuleForm)
  const [addError, setAddError] = useState<string | null>(null)
  const [jsonOpen, setJsonOpen] = useState(false)
  const [jsonText, setJsonText] = useState("")
  const [jsonError, setJsonError] = useState<string | null>(null)
  const [removed, setRemoved] = useState<ReadonlyArray<PendingRemoval>>([])
  const jsonRef = useRef<HTMLTextAreaElement>(null)
  const removedRef = useRef<ReadonlyArray<PendingRemoval>>([])
  removedRef.current = removed

  useEffect(() => {
    return () => {
      for (const item of removedRef.current) window.clearTimeout(item.timer)
    }
  }, [])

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
  const { opening, handOff } = useHandOff(mcpPolicyFlow, peek, send, readSigned)
  const dirty = step._tag === "Editing" && inForce !== null && pretty(step.draft) !== pretty(inForce.policy)
  useUnsavedGuard(dirty, {
    samePathBlocks: (cur, next) => (cur["gate"] ?? "github") !== (next["gate"] ?? "github"),
  })

  const clearEditorSubstate = () => {
    for (const item of removedRef.current) window.clearTimeout(item.timer)
    setRemoved([])
    setEditingIndex(null)
    setEditError(null)
    setAdding(false)
    setAddError(null)
    setJsonError(null)
    setJsonOpen(false)
  }

  const startEditing = (policy: McpPolicy) => {
    clearEditorSubstate()
    setError(null)
    setFailure(null)
    setJsonText(pretty(policy))
    send({ _tag: "Edit", draft: policy })
  }

  const applyDraft = (next: McpPolicy) => {
    setJsonText(pretty(next))
    setJsonError(null)
    setFailure(null)
    send({ _tag: "Edit", draft: next })
  }

  const removeRuleWithUndo = (draft: McpPolicy, index: number) => {
    const rule = draft.rules[index]
    if (rule === undefined) return
    const timer = window.setTimeout(() => {
      setRemoved((cur) => cur.filter((item) => item.timer !== timer))
    }, 5000)
    setRemoved((cur) => [...cur, { index, rule, timer }])
    applyDraft({ ...draft, rules: draft.rules.filter((_, i) => i !== index) })
  }

  const undoRemove = (draft: McpPolicy, item: PendingRemoval) => {
    window.clearTimeout(item.timer)
    setRemoved((cur) => cur.filter((x) => x.timer !== item.timer))
    const nextRules = [...draft.rules]
    nextRules.splice(Math.min(item.index, nextRules.length), 0, item.rule)
    applyDraft({ ...draft, rules: nextRules })
  }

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

  const reviewDraft = (draft: McpPolicy) => {
    let candidate = draft
    if (jsonOpen && jsonText !== pretty(draft)) {
      const parsed = Result.try({ try: (): unknown => JSON.parse(jsonText), catch: () => "The draft is not JSON." }).pipe(
        Result.flatMap((json) =>
          Result.mapError(Schema.decodeUnknownResult(McpPolicy)(json), (err) => `Invalid policy: ${err.message}`),
        ),
      )
      if (Result.isFailure(parsed)) {
        setJsonError(parsed.failure)
        jsonRef.current?.focus()
        jsonRef.current?.scrollIntoView({ block: "center" })
        return
      }
      candidate = parsed.success
      setJsonError(null)
    }
    return run(async () => {
      const result = await postJson("/api/policy/review", { gate, base: inForce.version, policy: candidate }, GateReview)
      clearEditorSubstate()
      send({ _tag: "Review", review: { policy: candidate, review: result, base: inForce.version } })
    })
  }

  const sign = (rev: Review) =>
    handOff(async () => {
      await signOnVault("/api/policy/drafts", { gate, base: rev.base, policy: rev.policy })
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
    .map((rule, i) => ({ rule, i, text: mcpRuleText(rule) }))
    .filter(({ rule, text }) => filterMatches(filter, rule.action, rule.mode, text))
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
              onChange={(e) => setFilter(e.target.value)}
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
          What every agent may do with your remote MCP server credentials. {signed}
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
      {error && step._tag !== "Editing" && <ErrorBanner>{error}</ErrorBanner>}

      {viewing && (
        <>
          <Card title="Rules" about="The more specific rule wins; ties go to the stricter mode. Schema-pinned allow rules fall back to ask if inputSchema changes.">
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
                      <LoopholeWarnings loopholes={mcpRuleLoopholes(rule)} />
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </Card>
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
            onClick={() => startEditing(policy)}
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
          <Card title="Rules" about="Add, edit, or remove MCP rules. Schema-pinned allow rules ask again if inputSchema changes.">
            <div className="hz-rule-list">
              {step.draft.rules.length === 0 && <p className="muted">No rules in this draft.</p>}
              {step.draft.rules.map((rule, index) =>
                editingIndex === index ? (
                  <RuleEditorFields
                    key={`edit-${index}`}
                    form={editForm}
                    onChange={(next) => {
                      setEditForm(next)
                      setEditError(null)
                    }}
                    error={editError}
                    submitLabel="Save rule"
                    existingAction={rule.action}
                    onCancel={() => {
                      setEditingIndex(null)
                      setEditError(null)
                    }}
                    onSubmit={() => {
                      const validated = validateRuleForm(editForm)
                      if (Result.isFailure(validated)) {
                        setEditError(validated.failure)
                        return
                      }
                      const nextRules = [...step.draft.rules]
                      nextRules[index] = validated.success
                      setEditingIndex(null)
                      setEditError(null)
                      applyDraft({ ...step.draft, rules: nextRules })
                    }}
                  />
                ) : (
                  <div key={`${index}:${mcpRuleText(rule)}`} className="hz-rule-card">
                    <div className="row row-between">
                      <span className="list-main">
                        <span className="gate-rule-line">
                          <ModeBadge mode={rule.mode} />
                          <code translate="no">{stripLeadingMode(mcpRuleText(rule), rule.mode)}</code>
                        </span>
                        <LoopholeWarnings loopholes={mcpRuleLoopholes(rule)} />
                      </span>
                      <div className="hz-rule-row-actions">
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={`Edit rule ${mcpRuleText(rule)}`}
                          onClick={() => {
                            setAdding(false)
                            setAddError(null)
                            setEditingIndex(index)
                            setEditForm(formFromRule(rule))
                            setEditError(null)
                          }}
                        >
                          Edit
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={`Remove rule ${mcpRuleText(rule)}`}
                          onClick={() => {
                            setEditingIndex(null)
                            removeRuleWithUndo(step.draft, index)
                          }}
                        >
                          Remove
                        </Button>
                      </div>
                    </div>
                  </div>
                ),
              )}
              {removed.map((item) => (
                <div key={item.timer} className="hz-rule-card hz-rule-removed" role="status">
                  <div className="row row-between">
                    <span className="small">
                      Removed <code translate="no">{mcpRuleText(item.rule)}</code>
                    </span>
                    <Button size="sm" variant="secondary" onClick={() => undoRemove(step.draft, item)}>
                      Undo
                    </Button>
                  </div>
                </div>
              ))}
              {adding ? (
                <RuleEditorFields
                  form={addForm}
                  onChange={(next) => {
                    setAddForm(next)
                    setAddError(null)
                  }}
                  error={addError}
                  submitLabel="Add rule"
                  onCancel={() => {
                    setAdding(false)
                    setAddError(null)
                  }}
                  onSubmit={() => {
                    const validated = validateRuleForm(addForm)
                    if (Result.isFailure(validated)) {
                      setAddError(validated.failure)
                      return
                    }
                    setAdding(false)
                    setAddError(null)
                    applyDraft({ ...step.draft, rules: [...step.draft.rules, validated.success] })
                  }}
                />
              ) : (
                <div className="hz-rule-add">
                  <Button
                    variant="secondary"
                    onClick={() => {
                      setEditingIndex(null)
                      setEditError(null)
                      setAddForm(emptyRuleForm())
                      setAddError(null)
                      setAdding(true)
                    }}
                  >
                    Add rule
                  </Button>
                </div>
              )}
            </div>
            <details
              className="policy-json-fold"
              open={jsonOpen}
              onToggle={(e) => {
                const isOpen = e.currentTarget.open
                setJsonOpen(isOpen)
                if (isOpen) setJsonText(pretty(step.draft))
              }}
            >
              <summary>Edit raw JSON</summary>
              <Field label={`The ${name} policy as JSON`} hint="Rules and grant caps, as scro stores them." error={jsonError ?? undefined}>
                {(control) => (
                  <textarea
                    {...control}
                    ref={jsonRef}
                    className="policy-json"
                    rows={16}
                    autoCapitalize="none"
                    autoCorrect="off"
                    autoComplete="off"
                    spellCheck={false}
                    value={jsonText}
                    onChange={(e) => {
                      const nextText = e.target.value
                      setJsonText(nextText)
                      setJsonError(null)
                      if (failure !== null) setFailure(null)
                      const parsed = Result.try({ try: (): unknown => JSON.parse(nextText), catch: () => null }).pipe(
                        Result.flatMap((json) => Schema.decodeUnknownResult(McpPolicy)(json)),
                      )
                      if (Result.isSuccess(parsed)) {
                        send({ _tag: "Edit", draft: parsed.success })
                      }
                    }}
                  />
                )}
              </Field>
            </details>
          </Card>
          <div className="draft-bar stack stack-sm">
            {failure && <DraftBarFailure failure={failure} busy={busy} onReload={() => run(() => read.refetch({ throwOnError: true }))} />}
            <div className="row row-between">
              <span className="muted small">Draft, not signed</span>
              <div className="actions">
                <Button
                  disabled={busy}
                  onClick={() => {
                    clearEditorSubstate()
                    setError(null)
                    setFailure(null)
                    send({ _tag: "Discard" })
                  }}
                >
                  Discard draft
                </Button>
                <Button variant="primary" disabled={busy} onClick={() => reviewDraft(step.draft)}>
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
              <Button
                disabled={busy || opening}
                onClick={() => {
                  setJsonText(pretty(reviewing.review.policy))
                  send({ _tag: "BackToDraft", draft: reviewing.review.policy })
                }}
              >
                Back to the draft
              </Button>
            }
          />
        </Card>
      )}
    </div>
  )
}
