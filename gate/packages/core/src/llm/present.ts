/**
 * Presenter for the shared direct LLM gate (`decisions/llm-gate.md`), under
 * RenderModel version 1 (zero Vault UI changes required).
 *
 * Groups `llm:*` agent-supplied facts inside `"What the request carries"`
 * (which Gate collapses with named caveats and Vault shows with `gateLines`),
 * while surfacing findings (`finding:llm-high-risk-tool`, body findings, etc.)
 * and loophole warnings clearly above the decision.
 */
import { Result } from "effect"
import type { GatePresenter, GateTypes, GrantPresentation } from "../gate-module"
import { agentIdLabel, grantOfferGroup } from "../grant"
import { canonicalJson } from "../intent"
import {
  approvalTitle,
  boundText,
  type ContextLine,
  contextLine,
  type GrantOffer,
  offerWithChoiceCaps,
  operationWords,
  renderBounds,
  requestBodyItem,
  type ViewItem,
  type ViewSection,
} from "../render-model"
import { anyOperation, modelSentence, sentenceLabel } from "../sentence"
import { policyRedactedContext, truncatedContext, unshownContext, unshownItem } from "../unshown"
import { llmActions } from "./actions"
import type { LlmCallAction } from "./classify"
import { type LlmGrant, llmGrantIssue, type LlmGrantScope, llmGrantScopeOf, llmGrantWidthsFor } from "./grant"
import { type LlmIntent, type LlmIntentAction, llmIntentAction } from "./intent"
import { type LlmCredential, llmGrantCapFor, type LlmPolicy, type LlmRule } from "./policy"
import { llmPolicyChange } from "./policy-diff"
import type { LlmPolicyEdit } from "./proposal"
import { llmReachWords } from "./reach-words"
import type { LlmSignedAction } from "./recheck"

export interface LlmGateTypes extends GateTypes {
  readonly targetKey: "provider" | "model"
  readonly classified: LlmCallAction
  readonly signed: LlmSignedAction
  readonly rule: LlmRule
  readonly policy: LlmPolicy
  readonly credential: LlmCredential
  readonly intent: LlmIntent
  readonly grantScope: LlmGrantScope
  readonly grant: LlmGrant
  readonly edit: LlmPolicyEdit
  readonly lookups: never
}

const label = (text: string) => boundText(text, renderBounds.label)
const code = (ref: string, text: string): ViewItem => ({ ref, label: label(text), style: "code" })

const actionItems = (i: number, a: LlmIntentAction, prefix: string): ReadonlyArray<ViewItem> => {
  const at = `/actions/${i}`
  return [
    code(`${at}/action`, `${prefix}Action`),
    code(`${at}/mode`, `${prefix}Mode`),
    code(`${at}/provider`, `${prefix}Provider`),
    ...(a.model === undefined ? [] : [code(`${at}/model`, `${prefix}Model`)]),
    code(`${at}/operationId`, `${prefix}Operation`),
    ...a.unknown.map((_, j): ViewItem => code(`${at}/unknown/${j}`, `${prefix}Named in a part scro could not read`)),
  ]
}

const isFinding = (key: string) => key.startsWith("finding:") || key.startsWith("loophole:")
const isPayloadFact = (key: string) =>
  (key.startsWith("llm:") && key !== "llm:provider" && key !== "llm:operation" && key !== "llm:path") || key.startsWith("member:")

const factItems = (intent: LlmIntent, keep: (key: string) => boolean, style?: ViewItem["style"]): ReadonlyArray<ViewItem> =>
  intent.facts.flatMap((f, i): ReadonlyArray<ViewItem> =>
    keep(f.key) ? [{ ref: `/facts/${i}/value`, label: label(f.label), style: style ?? (f.code ? "code" : "plain") }] : [],
  )

const withinBounds = (sections: ReadonlyArray<ViewSection>): ReadonlyArray<ViewSection> => {
  let budget = renderBounds.items
  const kept: Array<ViewSection> = []
  for (const section of sections.slice(0, renderBounds.sections)) {
    const items = section.items.slice(0, budget)
    budget -= items.length
    if (items.length > 0) kept.push({ title: section.title, items })
  }
  return kept
}

const llmOperationTitles: Readonly<Record<string, string>> = {
  "chat.completions.create": "Create chat completion",
  "responses.create": "Create response",
  "completions.create": "Create completion",
  "embeddings.create": "Create embedding",
  "moderations.create": "Create moderation",
  "audio.create": "Create audio request",
  "images.create": "Create image",
  "messages.create": "Create message",
  "messages.count_tokens": "Count tokens",
  "messages.batches.create": "Create message batch",
  "messages.batches.list": "List message batches",
  "messages.batches.get": "Get message batch",
  "models.generateContent": "Generate content",
  "models.streamGenerateContent": "Stream generated content",
  "models.embedContent": "Embed content",
  "models.batchEmbedContents": "Batch embed content",
  "models.batchGenerateContent": "Create batch generation",
  "models.countTokens": "Count tokens",
  "models.list": "List models",
  "models.get": "Get model",
  "batches.create": "Create batch",
  "batches.list": "List batches",
  "batches.get": "Get batch",
  "fine_tuning.jobs.create": "Create fine-tuning job",
  "evals.create": "Create evaluation",
  "files.write": "Upload or modify file",
  "files.upload": "Upload file",
  "files.delete": "Delete file",
  "files.list": "List files",
  "files.get": "Get file",
  "vector_stores.write": "Modify vector store",
  "containers.write": "Modify container",
  "storage.write": "Modify storage",
  "tunedModels.write": "Modify tuned model",
  "key.get": "Get key info",
  "realtime.client_secrets.create": "Create realtime client secret",
}

const httpMethodVerb: Readonly<Record<string, string>> = {
  GET: "Get",
  POST: "Post",
  PUT: "Put",
  PATCH: "Patch",
  DELETE: "Delete",
}

const pathnameOf = (rawUrl: string): string | undefined => {
  const m = /^https:\/\/[^/?#]+(\/[^?#]*)/.exec(rawUrl)
  return m?.[1]
}

export const llmOperationWords = (
  operationId: string,
  request?: { readonly method: string; readonly url: string },
): string => {
  const stripped = operationId.replace(/^[a-z]+:/, "")
  const known = llmOperationTitles[stripped]
  if (known !== undefined) return known
  if (stripped.startsWith("other.") && request !== undefined) {
    const path = pathnameOf(request.url)
    if (path !== undefined) {
      const upper = request.method.toUpperCase()
      const verb = httpMethodVerb[upper]
      return verb !== undefined ? `${verb} ${path}` : `Send ${upper} ${path}`
    }
  }
  return operationWords(stripped.replaceAll(".", "-"))
}

const approval = (intent: LlmIntent): ReadonlyArray<ViewSection> => {
  const hero = Math.max(
    0,
    intent.actions.findIndex((a) => a.mode === "ask"),
  )
  const heroAction = intent.actions[hero]
  const others = intent.actions.flatMap((action, i) => (i === hero ? [] : actionItems(i, action, `${action.action}: `)))
  const pathItems = factItems(intent, (key) => key === "llm:path")
  return withinBounds([
    {
      title:
        heroAction === undefined
          ? "Direct LLM request"
          : approvalTitle(
              llmOperationWords(intent.request.operationId, { method: intent.request.method, url: intent.request.url }),
              llmActions[heroAction.action].description,
            ),
      items: [
        ...unshownItem(intent.facts),
        ...pathItems,
        ...(heroAction === undefined ? [] : actionItems(hero, heroAction, "")),
        code("/credential/id", "Credential"),
      ],
    },
    { title: "What scro found in the request", items: factItems(intent, isFinding) },
    { title: "What the request carries", items: factItems(intent, isPayloadFact, "agent") },
    { title: "Other actions in this request", items: others },
    {
      title: "Request",
      items: [
        code("/agentId", agentIdLabel(intent)),
        ...(intent.request.userAgent === undefined ? [] : [{ ref: "/request/userAgent", label: "User agent, which the agent sets", style: "agent" } satisfies ViewItem]),
        code("/request/method", "HTTP method"),
        code("/request/sentUrl", "URL as sent"),
        code("/request/url", "URL scro classified"),
        requestBodyItem(intent.request),
        { ref: "/request/bodyTruncated", label: "Body cut at 64 KiB", style: "plain" },
      ],
    },
  ])
}

/** A choice's label, from its scope only: what any request it covers does, in words. */
const widthLabel = ({ action, width, targets }: LlmGrantScope): string =>
  width === "exact"
    ? targets.model === undefined
      ? boundText(`This operation via ${targets.provider}`, renderBounds.label)
      : "This operation on this model only"
    : sentenceLabel(modelSentence({ ...anyOperation(action, llmReachWords[action]), model: width === "anyModel" ? "any model" : (targets.model ?? "any model"), rest: ` via ${targets.provider}` }))

const grant = (intent: LlmIntent, width: string, scope: LlmGrantScope): GrantPresentation => {
  const targets = Object.keys(scope.targets).toSorted()
  return {
    label: widthLabel(scope),
    tone: width === "exact" ? "info" : "warning",
    items: [
      code("/action", "Action"),
      code("/agentId", agentIdLabel(intent)),
      code("/width", "Width"),
      ...(scope.operationId === undefined ? [] : [code("/operationId", "Operation")]),
      ...targets.map((k) => code(`/targets/${k}`, k)),
      { ref: "/limit/minutes", label: "Minutes", style: "plain" },
      { ref: "/limit/uses", label: "Uses", style: "plain" },
    ],
  }
}

export const llmPresenter: GatePresenter<LlmGateTypes> = {
  approval,
  grant,
  policyChange: llmPolicyChange,
  changes: {},
}

/** The intent's one `ask` action as the policy reads it; `undefined` unless exactly one asks. */
export const llmAskedAction = (intent: LlmIntent): LlmCallAction | undefined => {
  const asked = intent.actions.flatMap((a, i) => (a.mode === "ask" ? [i] : []))
  const [only] = asked
  return asked.length === 1 && only !== undefined ? llmIntentAction(intent, only) : undefined
}

export const llmGrantOffer = (policy: LlmPolicy, intent: LlmIntent): GrantOffer | null => {
  const action = llmAskedAction(intent)
  if (action === undefined) return null
  if (llmGrantCapFor(policy, action.action) === "none") return null
  const choices = llmGrantWidthsFor(action).flatMap((width) => {
    const widthCap = llmGrantCapFor(policy, action.action, width)
    if (widthCap === "none") return []
    const scope = llmGrantScopeOf({ agentId: intent.agentId, action, width, limit: { minutes: 1, uses: 1 } })
    if (scope === undefined) return []
    const { limit: _limit, ...withoutLimit } = scope
    const text = canonicalJson(withoutLimit)
    if (Result.isFailure(text)) return []
    const shown = grant(intent, width, scope)
    return [{ choice: { width, label: shown.label, tone: shown.tone, scope: text.success, view: shown.items }, cap: widthCap }]
  })
  return offerWithChoiceCaps({ action: action.action, choices, group: grantOfferGroup(intent.instanceId) })
}

export const llmNoGrantReason = (policy: LlmPolicy, intent: LlmIntent): string | undefined => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  if (asked.length > 1) return `the request needs approval for ${asked.length} actions, and a grant covers one`
  const action = llmAskedAction(intent)
  if (action === undefined) return undefined
  if (llmGrantCapFor(policy, action.action) === "none") return `${action.action} gets no grant: each request needs its own approval`
  return llmGrantIssue(action)
}

export const llmApprovalContext = (policy: LlmPolicy, intent: LlmIntent, offer: GrantOffer | null): ReadonlyArray<ContextLine> => {
  const findings = intent.facts.flatMap((f) => (f.key.startsWith("finding:") ? [contextLine(f.label, f.value, "danger")] : []))
  const reason = offer === null ? llmNoGrantReason(policy, intent) : undefined
  return [
    ...unshownContext(intent.facts),
    ...policyRedactedContext(intent.facts),
    ...truncatedContext(intent.facts),
    ...findings,
    ...(reason === undefined ? [] : [contextLine("No grant", reason, "info")]),
  ].slice(0, renderBounds.context)
}
