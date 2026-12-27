/**
 * The shared direct LLM gate's signed intent (`decisions/llm-gate.md`).
 *
 * Security Q4 invariant:
 * - Prompt-bearing `llm.read` routes (`POST /v1/messages/count_tokens`,
 *   `POST /v1[beta|alpha]/models/{model}:countTokens`) run through
 *   `extractDirectLlmPayload` under `payloadVisibility` (`redacted` count-only
 *   default) identically to `llm.invoke` bodies — never persist raw prompts
 *   into signed intents!
 * - `redacted` mode emits gate-computed counts and numbers only: zero prompt
 *   text, zero tool/function names, zero raw MIME strings, zero file URIs, and
 *   zero credentials.
 */
import { Effect, Result, Schema } from "effect"
import {
  type AuthorizeRequest,
  authorizeRequestBody,
  bodyPreviewLimitOf,
  effectiveBodyPreviewLimit,
  formatBodyPreviewLimit,
} from "../authorize-request"
import type { GatheredIntent, RetryRequest } from "../gate-module"
import { isJsonObject, parseStrictJson } from "../github/classify/json"
import { canonicalJson } from "../intent"
import { actionLabel, AgentText, IntentFact, IntentRequestV3, intentVersion, parseIntentWith, revealInvisible } from "../intent-schema"
import { extractDirectLlmPayload, type PayloadVisibility, payloadVisibilityMaxChars } from "../llm-payload"
import { Mode } from "../mode"
import { boundText, loopholeText } from "../render-model"
import { truncatedAndUnshownFacts, unshownFact, wholeBody } from "../unshown"
import { llmActions } from "./actions"
import { classifyLlmCall, type LlmCallAction, type LlmClassification, type LlmFinding, llmTargetKinds } from "./classify"
import { LlmProvider } from "./model"
import { LlmActionNameSchema, LlmCredential, type LlmDecision, llmPayloadVisibilityOf, type LlmPolicy } from "./policy"
import { type LlmSignedAction, llmSignedAction } from "./recheck"

export const LlmIntentAction = Schema.Struct({
  action: LlmActionNameSchema,
  operationId: Schema.NonEmptyString,
  operation: Schema.optionalKey(Schema.NonEmptyString),
  mode: Mode,
  provider: LlmProvider,
  model: Schema.optionalKey(Schema.NonEmptyString),
  unknown: Schema.Array(Schema.Literals(llmTargetKinds)),
})
export type LlmIntentAction = typeof LlmIntentAction.Type

export const LlmIntentRequest = Schema.Struct({
  ...IntentRequestV3.fields,
  operationId: Schema.NonEmptyString,
  provider: LlmProvider,
  userAgent: Schema.optionalKey(Schema.String),
})
export type LlmIntentRequest = typeof LlmIntentRequest.Type

export const LlmIntent = Schema.Struct({
  version: Schema.Literal(intentVersion),
  agentId: Schema.NonEmptyString,
  instanceId: Schema.optionalKey(Schema.NonEmptyString),
  credential: LlmCredential,
  request: LlmIntentRequest,
  actions: Schema.Array(LlmIntentAction),
  facts: Schema.Array(IntentFact),
  agentText: Schema.Array(AgentText),
})
export type LlmIntent = typeof LlmIntent.Type

export const parseLlmIntent = parseIntentWith(LlmIntent)

const maxUserAgent = 1024
const maxMemberText = 4096

export const llmRetryRequest = (call: Pick<AuthorizeRequest, "headers">): RetryRequest => ({
  headers: Object.fromEntries(Object.entries(call.headers).filter(([name]) => name !== "user-agent")),
  body: undefined,
})

export const findingText = (
  finding: LlmFinding,
  previewLimit: number = bodyPreviewLimitOf("llm"),
): { readonly label: string; readonly text: string } => {
  switch (finding.kind) {
    case "body-not-read": {
      const cap = formatBodyPreviewLimit(previewLimit)
      return {
        label: `Body not read past ${cap}`,
        text: `The request body exceeded the ${cap} preview scro reads, so model identity and tool declarations past the cut are unseen.`,
      }
    }
    case "body-not-json":
      return {
        label: "Body not JSON",
        text: "The request body is empty, non-object, or not strict JSON (duplicate keys are rejected), so scro cannot verify model identity or tools.",
      }
    case "openrouter-models-array":
      return {
        label: "OpenRouter fallback models array",
        text: "OpenRouter request includes a models array, so scro cannot verify which model will execute.",
      }
    case "invalid-model":
      return {
        label: "Model missing or invalid",
        text: "The request omits a valid scalar model identifier matching scro's model grammar.",
      }
    case "llm-high-risk-tool":
      return {
        label: "High-risk model tools",
        text: `Request declares high-risk model tools: ${finding.categories.join(", ")}`,
      }
  }
}

const pathnameOf = (rawUrl: string): string | undefined => {
  const m = /^https:\/\/[^/?#]+(\/[^?#]*)/.exec(rawUrl)
  return m?.[1]
}

export const llmFacts = (
  call: AuthorizeRequest,
  classification: LlmClassification,
  visibility: PayloadVisibility,
): ReadonlyArray<IntentFact> => {
  const isOther = classification.actions.some((a) => a.action === "llm.other")
  const otherPath = isOther ? pathnameOf(classification.url) : undefined
  const baseFacts: ReadonlyArray<IntentFact> = [
    { key: "llm:provider", label: "Provider", value: classification.provider, code: true },
    { key: "llm:operation", label: "Operation", value: classification.operationId, code: true },
    ...(otherPath === undefined ? [] : [{ key: "llm:path", label: "Path", value: otherPath, code: true }]),
  ]
  const appendFindingsAndLoopholes = (findings: ReadonlyArray<LlmFinding>): ReadonlyArray<IntentFact> => [
    ...findings.map((finding, i): IntentFact => {
      const { label, text } = findingText(finding, effectiveBodyPreviewLimit(call))
      return { key: `finding:${i}:${finding.kind}`, label: `Finding: ${label}`, value: text, code: false }
    }),
    ...[...new Set(classification.actions.map((a) => a.action))].flatMap((action): ReadonlyArray<IntentFact> => {
      const loophole = llmActions[action].loophole
      return loophole === undefined ? [] : [{ key: `loophole:${action}`, label: `Loophole warning: ${action}`, value: loopholeText(loophole), code: false }]
    }),
  ]

  if (classification.promptBearing) {
    const bytes = authorizeRequestBody(call)
    if (call.body_streamed === true || call.body_truncated) {
      return [...baseFacts, ...unshownFact(wholeBody), ...appendFindingsAndLoopholes(classification.findings)]
    }
    if (bytes.length > 0) {
      const parsed = parseStrictJson(bytes)
      if (Result.isFailure(parsed) || !isJsonObject(parsed.success)) {
        return [...baseFacts, ...unshownFact(wholeBody), ...appendFindingsAndLoopholes(classification.findings)]
      }
      const extracted = extractDirectLlmPayload(parsed.success, visibility, { where: "body", maxFullChars: maxMemberText })
      const maxChars = visibility === "full" ? maxMemberText : payloadVisibilityMaxChars.summary
      // Avoid duplicating llm-high-risk-tool finding already emitted by classifyLlmCall.
      const seenToolFinding = classification.findings.some((f) => f.kind === "llm-high-risk-tool")
      const allFindings: ReadonlyArray<LlmFinding> = seenToolFinding
        ? classification.findings
        : [...classification.findings, ...extracted.findings]
      return [
        ...baseFacts,
        ...extracted.facts,
        ...truncatedAndUnshownFacts(extracted.unshown, extracted.truncated, maxChars, extracted.policyRedacted, visibility),
        ...appendFindingsAndLoopholes(allFindings),
      ]
    }
  }

  return [
    ...baseFacts,
    ...(call.body_streamed === true || call.body_truncated ? unshownFact(wholeBody) : []),
    ...appendFindingsAndLoopholes(classification.findings),
  ]
}

export const gatherLlmIntent = (call: AuthorizeRequest, _decision: LlmDecision, policy: LlmPolicy): Effect.Effect<GatheredIntent> =>
  Effect.sync((): GatheredIntent => {
    const classified = classifyLlmCall(call)
    if (Result.isFailure(classified)) {
      return { facts: [], agentText: [], unreviewable: [`scro: could not classify the request again: ${classified.failure.message}`] }
    }
    return {
      facts: llmFacts(call, classified.success, llmPayloadVisibilityOf(policy)),
      agentText: [],
      unreviewable: [],
    }
  })

export const buildLlmIntent = (input: {
  readonly call: AuthorizeRequest
  readonly url: string
  readonly decision: LlmDecision
  readonly gathered: GatheredIntent
  readonly credential: LlmCredential
  readonly bodyHmac: string
}): LlmIntent => {
  const { call, decision, gathered } = input
  const userAgent = call.headers["user-agent"]
  const [first] = decision.actions
  const operationId = first?.action.operationId ?? "unclassified"
  const provider = first?.action.provider ?? "openai"
  return {
    version: intentVersion,
    agentId: call.agent_id,
    ...(call.instance_id === undefined ? {} : { instanceId: call.instance_id }),
    credential: input.credential,
    request: {
      method: call.method.toUpperCase(),
      url: input.url,
      sentUrl: call.url,
      bodyHmac: input.bodyHmac,
      bodyTruncated: call.body_truncated,
      operationId,
      provider,
      ...(userAgent === undefined ? {} : { userAgent: boundText(userAgent, maxUserAgent) }),
    },
    actions: decision.actions.map(({ action, mode }) => ({
      action: action.action,
      operationId: action.operationId,
      ...(action.operation === undefined ? {} : { operation: action.operation }),
      mode,
      provider: action.provider,
      ...(action.model === undefined ? {} : { model: action.model }),
      unknown: action.unknown,
    })),
    facts: gathered.facts,
    agentText: gathered.agentText,
  }
}

export const llmIntentAction = (intent: LlmIntent, index: number): LlmCallAction | undefined => {
  const a = intent.actions[index]
  if (a === undefined) return undefined
  return {
    action: a.action,
    operationId: a.operationId,
    ...(a.operation === undefined ? {} : { operation: a.operation }),
    provider: a.provider,
    ...(a.model === undefined ? {} : { model: a.model }),
    targets: { provider: a.provider, ...(a.model === undefined ? {} : { model: a.model }) },
    unknown: a.unknown,
    unresolved: [],
  }
}

export const llmIntentSignedActions = (intent: LlmIntent): ReadonlyArray<LlmSignedAction> =>
  intent.actions.flatMap((_, i) => {
    const action = llmIntentAction(intent, i)
    return action === undefined ? [] : [llmSignedAction(action)]
  })

export const llmIntentSubject = (intent: LlmIntent): string =>
  Result.getOrElse(
    canonicalJson({
      agentId: intent.agentId,
      actions: llmIntentSignedActions(intent).map((a) => ({
        action: actionLabel(a),
        provider: a.provider,
        ...(a.model === undefined ? {} : { model: a.model }),
      })),
    }),
    () => "",
  )

export const llmActionWhere = (action: { readonly action: string; readonly operation?: string; readonly provider: string; readonly model?: string | undefined }): string => {
  const target = action.model !== undefined ? `${action.provider}/${action.model}` : action.provider
  return `${actionLabel(action)} on ${revealInvisible(target)}`
}

export const llmIntentSummary = (intent: LlmIntent): string => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  const [first, ...rest] = asked.length > 0 ? asked : intent.actions
  if (first === undefined) return `${intent.request.operationId} ${intent.request.url}`
  const line = llmActionWhere(first)
  return rest.length === 0 ? line : `${line} (+${rest.length} more)`
}

export const llmIntentMatchesCredential = (intent: LlmIntent, credential: LlmCredential): boolean =>
  intent.credential.id === credential.id
