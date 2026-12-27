/**
 * The Google Cloud gate's intent: intent version 3 over the Google Cloud
 * actions and targets, plus
 *
 * - `request.methodId`, the discovery method, and `request.document`, the
 *   API and version, which a grant keeps;
 * - `request.userAgent`: the client's `user-agent`, a hint the agent sets;
 * - each action's `method`, `resource` and the kinds it leaves `unknown`;
 * - `facts`: the quota project the request bills (`x-goog-user-project`),
 *   the body's top-level member names, the findings, and the loophole
 *   warnings that apply.
 *
 * No body value reaches the intent: a Vertex AI body can carry an API key or
 * a token for a tool, so the intent signs the member names and the body
 * HMAC, and the targets the classifier read.
 *
 * Also the Google Cloud `retryRequest`: the call less its `user-agent`,
 * which gcloud fills with a fresh invocation id on each run.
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
import { canonicalJson } from "../intent"
import { isJsonObject, parseStrictJson } from "../github/classify/json"
import { extractVertexLlmPayload, isLlmVertexMethod, type PayloadVisibility, payloadVisibilityMaxChars } from "../llm-payload"
import { actionLabel, AgentText, IntentFact, IntentRequestV3, intentVersion, parseIntentWith, revealInvisible } from "../intent-schema"
import { Mode } from "../mode"
import { boundText, loopholeText } from "../render-model"
import { type Unshown, truncatedAndUnshownFacts, unshownFact, unshownOfBody, wholeBody } from "../unshown"
import { type GcpActionName, gcpActions } from "./actions"
import { type GcpAction, type GcpClassification, classifyGcpCall, type GcpFinding, type GcpTargetKind, gcpTargetKinds } from "./classify"
import { GcpTargetsSchema } from "./grant"
import { type GcpApi, gcpDocumentNames } from "./model"
import { GcpActionNameSchema, GcpCredential, type GcpDecision, gcpPayloadVisibilityOf, type GcpPolicy } from "./policy"
import { gcpResourceText, type GcpSignedAction, gcpSignedAction } from "./recheck"

export const GcpIntentAction = Schema.Struct({
  action: GcpActionNameSchema,
  /** Set exactly on `write.other`: the method id it names. */
  operation: Schema.optionalKey(Schema.NonEmptyString),
  mode: Mode,
  /** The discovery method id. */
  method: Schema.NonEmptyString,
  targets: GcpTargetsSchema,
  /** Absent: the request leaves the resource unknown; `""`: the method names none. */
  resource: Schema.optionalKey(Schema.String),
  /** The resource names every object under it. */
  resourceSet: Schema.optionalKey(Schema.Literal(true)),
  /** The kinds the request may name but scro cannot read. */
  unknown: Schema.Array(Schema.Literals(gcpTargetKinds)),
})
export type GcpIntentAction = typeof GcpIntentAction.Type

export const GcpIntentRequest = Schema.Struct({
  ...IntentRequestV3.fields,
  /** The discovery method the classifier matched. */
  methodId: Schema.NonEmptyString,
  /** The discovery document, `{api}.{version}`. */
  document: Schema.Literals(gcpDocumentNames),
  /** The client's `user-agent`: the agent sets it, so it is a hint only. */
  userAgent: Schema.optionalKey(Schema.String),
})
export type GcpIntentRequest = typeof GcpIntentRequest.Type

/** The Google Cloud intent, version 3. */
export const GcpIntent = Schema.Struct({
  version: Schema.Literal(intentVersion),
  agentId: Schema.NonEmptyString,
  instanceId: Schema.optionalKey(Schema.NonEmptyString),
  credential: GcpCredential,
  request: GcpIntentRequest,
  actions: Schema.Array(GcpIntentAction),
  facts: Schema.Array(IntentFact),
  agentText: Schema.Array(AgentText),
})
export type GcpIntent = typeof GcpIntent.Type

export const parseGcpIntent = parseIntentWith(GcpIntent)

const maxUserAgent = 1024
const maxHeaderText = 1024
const maxMemberText = 4096

/** The Google Cloud `retryRequest`: every header but `user-agent`; the body by its `body_sha256`. */
export const gcpRetryRequest = (call: Pick<AuthorizeRequest, "headers">): RetryRequest => ({
  headers: Object.fromEntries(Object.entries(call.headers).filter(([name]) => name !== "user-agent")),
  body: undefined,
})

// ---------------------------------------------------------------- findings and loophole warnings

export const findingText = (
  finding: GcpFinding,
  previewLimit: number = bodyPreviewLimitOf("gcp"),
): { readonly label: string; readonly text: string } => {
  switch (finding.kind) {
    case "body-not-read": {
      const cap = formatBodyPreviewLimit(previewLimit)
      return { label: `Body not read past ${cap}`, text: `the body is longer than the ${cap} scro reads, so a gs:// URI or service account past the cut is unseen` }
    }
    case "body-not-json":
      return { label: "Body not JSON", text: "the body is not strict JSON, so scro cannot see what it names" }
    case "no-object-name":
      return { label: "No object name", text: "the upload names no object scro can read" }
    case "public":
      return { label: "Public", text: `${finding.where} names allUsers or allAuthenticatedUsers, or a public ACL: anyone gets access` }
    case "llm-high-risk-tool":
      return {
        label: "High-risk model tools",
        text: `Request declares high-risk model tools: ${finding.categories.join(", ")}`,
      }
  }
}

/** The findings that trigger an action's loophole warning; an action with a warning and no entry carries it always. */
const loopholeFindings: Readonly<Partial<Record<GcpActionName, ReadonlyArray<GcpFinding["kind"]>>>> = {
  "bucket.policy_write": ["public"],
  "resource.policy_write": ["public"],
}

export const triggeredLoopholes = (actions: ReadonlyArray<GcpActionName>, findings: ReadonlyArray<GcpFinding>): ReadonlyArray<GcpActionName> =>
  [...new Set(actions)].filter((action) => {
    if (gcpActions[action].loophole === undefined) return false
    const when = loopholeFindings[action]
    return when === undefined || findings.some((f) => when.includes(f.kind))
  })

// ---------------------------------------------------------------- gather and build

const headerFact = (call: AuthorizeRequest, header: string, key: string, label: string): ReadonlyArray<IntentFact> => {
  const value = call.headers[header]
  return value === undefined ? [] : [{ key, label, value: boundText(value, maxHeaderText), code: true }]
}

const unshownBody = (call: AuthorizeRequest, classification: GcpClassification): Unshown => {
  const shown = classification.shownBodyMembers ?? []
  if (call.body_streamed === true || call.body_truncated) return wholeBody
  if (call.headers["content-type"]?.toLowerCase().startsWith("multipart/related") && classification.bodyMembers !== undefined) {
    return [...classification.bodyMembers.filter((member) => !shown.includes(member)), "upload data"]
  }
  if (classification.method === "storage.objects.insert" && classification.bodyMembers === undefined) {
    return authorizeRequestBody(call).length === 0 ? [] : wholeBody
  }
  return unshownOfBody(call, shown)
}

/** The facts a Google Cloud approval signs, from the call read and classified again under `visibility`. */
export const gcpFacts = (
  call: AuthorizeRequest,
  classification: GcpClassification,
  actions: ReadonlyArray<GcpActionName>,
  visibility: PayloadVisibility,
): ReadonlyArray<IntentFact> => {
  const baseFacts: ReadonlyArray<IntentFact> = [
    { key: "gcp:method", label: "Google API method", value: classification.method, code: true },
    { key: "gcp:document", label: "API and version", value: classification.document, code: true },
    ...headerFact(call, "x-goog-user-project", "gcp:quota-project", "Quota project, which the agent sets"),
    ...headerFact(call, "anthropic-beta", "gcp:anthropic-beta", "Anthropic beta features, which the agent sets"),
  ]
  if (isLlmVertexMethod(classification.method)) {
    const bytes = authorizeRequestBody(call)
    if (call.body_streamed === true || call.body_truncated) {
      return [
        ...baseFacts,
        ...unshownFact(wholeBody),
        ...classification.findings.map((finding, i): IntentFact => {
          const { label, text } = findingText(finding, effectiveBodyPreviewLimit(call))
          return { key: `finding:${i}:${finding.kind}`, label: `Finding: ${label}`, value: text, code: false }
        }),
        ...triggeredLoopholes(actions, classification.findings).flatMap((action): ReadonlyArray<IntentFact> => {
          const loophole = gcpActions[action].loophole
          return loophole === undefined ? [] : [{ key: `loophole:${action}`, label: `Loophole warning: ${action}`, value: loopholeText(loophole), code: false }]
        }),
      ]
    }
    if (bytes.length > 0) {
      const parsed = parseStrictJson(bytes)
      if (Result.isFailure(parsed) || !isJsonObject(parsed.success)) {
        return [
          ...baseFacts,
          ...unshownFact(wholeBody),
          ...classification.findings.map((finding, i): IntentFact => {
            const { label, text } = findingText(finding, effectiveBodyPreviewLimit(call))
            return { key: `finding:${i}:${finding.kind}`, label: `Finding: ${label}`, value: text, code: false }
          }),
          ...triggeredLoopholes(actions, classification.findings).flatMap((action): ReadonlyArray<IntentFact> => {
            const loophole = gcpActions[action].loophole
            return loophole === undefined ? [] : [{ key: `loophole:${action}`, label: `Loophole warning: ${action}`, value: loopholeText(loophole), code: false }]
          }),
        ]
      }
      const extracted = extractVertexLlmPayload(parsed.success, visibility, { where: "body", maxFullChars: maxMemberText })
      const maxChars = visibility === "full" ? maxMemberText : payloadVisibilityMaxChars.summary
      const allFindings: ReadonlyArray<GcpFinding> = [...classification.findings, ...extracted.findings]
      return [
        ...baseFacts,
        ...extracted.facts,
        ...truncatedAndUnshownFacts(extracted.unshown, extracted.truncated, maxChars, extracted.policyRedacted, visibility),
        ...allFindings.map((finding, i): IntentFact => {
          const { label, text } = findingText(finding, effectiveBodyPreviewLimit(call))
          return { key: `finding:${i}:${finding.kind}`, label: `Finding: ${label}`, value: text, code: false }
        }),
        ...triggeredLoopholes(actions, allFindings).flatMap((action): ReadonlyArray<IntentFact> => {
          const loophole = gcpActions[action].loophole
          return loophole === undefined ? [] : [{ key: `loophole:${action}`, label: `Loophole warning: ${action}`, value: loopholeText(loophole), code: false }]
        }),
      ]
    }
  }
  return [
    ...baseFacts,
    ...unshownFact(unshownBody(call, classification)),
    ...(classification.bodyMembers === undefined || classification.bodyMembers.length === 0
      ? []
      : [{ key: "gcp:body-members", label: "Body members", value: boundText(classification.bodyMembers.join(", "), 4096), code: true }]),
    ...classification.findings.map((finding, i): IntentFact => {
      const { label, text } = findingText(finding, effectiveBodyPreviewLimit(call))
      return { key: `finding:${i}:${finding.kind}`, label: `Finding: ${label}`, value: text, code: false }
    }),
    ...triggeredLoopholes(actions, classification.findings).flatMap((action): ReadonlyArray<IntentFact> => {
      const loophole = gcpActions[action].loophole
      return loophole === undefined ? [] : [{ key: `loophole:${action}`, label: `Loophole warning: ${action}`, value: loopholeText(loophole), code: false }]
    }),
  ]
}

export const gatherGcpIntent = (call: AuthorizeRequest, decision: GcpDecision, policy: GcpPolicy): Effect.Effect<GatheredIntent> =>
  Effect.sync((): GatheredIntent => {
    const classified = classifyGcpCall(call)
    if (Result.isFailure(classified)) {
      return { facts: [], agentText: [], unreviewable: [`scro: could not classify the request again: ${classified.failure.message}`] }
    }
    return {
      facts: gcpFacts(
        call,
        classified.success,
        decision.actions.map((d) => d.action.action),
        gcpPayloadVisibilityOf(policy),
      ),
      agentText: [],
      unreviewable: [],
    }
  })

export const buildGcpIntent = (input: {
  readonly call: AuthorizeRequest
  readonly url: string
  readonly decision: GcpDecision
  readonly gathered: GatheredIntent
  readonly credential: GcpCredential
  readonly bodyHmac: string
}): GcpIntent => {
  const { call, decision, gathered } = input
  const userAgent = call.headers["user-agent"]
  const [first] = decision.actions
  const methodId = first?.action.method ?? "unclassified"
  const document = first?.action.document ?? "aiplatform.v1"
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
      methodId,
      document,
      ...(userAgent === undefined ? {} : { userAgent: boundText(userAgent, maxUserAgent) }),
    },
    actions: decision.actions.map(({ action, mode }) => ({
      action: action.action,
      ...(action.operation === undefined ? {} : { operation: action.operation }),
      mode,
      method: action.method,
      targets: action.targets,
      ...(action.resource === undefined ? {} : { resource: action.resource }),
      ...(action.resourceSet === true ? { resourceSet: true } : {}),
      unknown: action.unknown,
    })),
    facts: gathered.facts,
    agentText: gathered.agentText,
  }
}

// ---------------------------------------------------------------- reading an intent back

const apiOf = (methodId: string): GcpApi | undefined => {
  const api = methodId.split(".", 1)[0]
  return api === "aiplatform" || api === "speech" || api === "storage" || api === "iam" || api === "cloudresourcemanager" ? api : undefined
}

/** The intent's action at `index` as the policy and grants read it, rebuilt from the signed bytes. */
export const gcpIntentAction = (intent: GcpIntent, index: number): GcpAction | undefined => {
  const a = intent.actions[index]
  const api = a === undefined ? undefined : apiOf(a.method)
  if (a === undefined || api === undefined) return undefined
  return {
    action: a.action,
    ...(a.operation === undefined ? {} : { operation: a.operation }),
    method: a.method,
    api,
    document: intent.request.document,
    targets: a.targets,
    resource: a.resource,
    ...(a.resourceSet === true ? { resourceSet: true } : {}),
    unknown: a.unknown,
    unresolved: [],
  }
}

/** The actions as the person signed them: what the re-check and the standing deny compare. */
export const gcpIntentSignedActions = (intent: GcpIntent): ReadonlyArray<GcpSignedAction> =>
  intent.actions.flatMap((_, i) => {
    const action = gcpIntentAction(intent, i)
    return action === undefined ? [] : [gcpSignedAction(action)]
  })

export const gcpIntentSubject = (intent: GcpIntent): string =>
  Result.getOrElse(
    canonicalJson({ agentId: intent.agentId, actions: gcpIntentSignedActions(intent).map((a) => ({ action: actionLabel(a), targets: a.targets })) }),
    () => "",
  )

/** An action and where it acts, in a few words: `object.read on gs://bkt/a.txt`. */
export const gcpActionWhere = (action: {
  readonly action: string
  readonly operation?: string
  readonly resource?: string | undefined
  readonly resourceSet?: true
  readonly targets: Readonly<Partial<Record<GcpTargetKind, string>>>
  readonly unknown?: ReadonlyArray<GcpTargetKind>
}): string => {
  const where =
    action.resource !== undefined && action.resource !== ""
      ? gcpResourceText(action.resource, action.resourceSet === true)
      : action.targets.bucket !== undefined && action.targets.object === undefined && action.unknown?.includes("object") === true
        ? `unnamed object in bucket ${action.targets.bucket}`
        : gcpTargetKinds.flatMap((k) => (action.targets[k] === undefined ? [] : [`${k} ${action.targets[k] ?? ""}`])).join(", ")
  return where === "" ? actionLabel(action) : `${actionLabel(action)} on ${revealInvisible(where)}`
}

export const gcpIntentSummary = (intent: GcpIntent): string => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  const [first, ...rest] = asked.length > 0 ? asked : intent.actions
  if (first === undefined) return `${intent.request.methodId} ${intent.request.url}`
  const line = gcpActionWhere(first)
  return rest.length === 0 ? line : `${line} (+${rest.length} more)`
}

export const gcpIntentMatchesCredential = (intent: GcpIntent, credential: GcpCredential): boolean => intent.credential.id === credential.id
