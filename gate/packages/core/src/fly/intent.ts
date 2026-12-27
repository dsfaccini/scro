/**
 * The Fly gate's intent: intent version 3 over the Fly actions and targets
 * (`docs/design/fly.md` §6.5), plus
 *
 * - `request.operationId`, the Machines operation, GraphQL root field or hand
 *   row, and `request.userAgent`, the client's `user-agent`, a hint the agent
 *   sets;
 * - each action's org, app, resource and the kinds it leaves unknown;
 * - `facts`: the operation, each finding and each loophole warning of an
 *   action the request carries.
 *
 * No secret reaches the intent: the classifier reads names, an exec's
 * command and an image reference, never a secret's value, and the body stays
 * its HMAC.
 *
 * Also the Fly `retryRequest`: the call less its `fly-machine-lease-nonce`,
 * which each run of flyctl takes afresh, so a rerun of a Machine change joins
 * the approval its first run opened.
 */
import { Effect, Result, Schema } from "effect"
import {
  type AuthorizeRequest,
  authorizeRequestBody,
  bodyPreviewLimitOf,
  effectiveBodyPreviewLimit,
} from "../authorize-request"
import type { GatheredIntent, RetryRequest } from "../gate-module"
import { isJsonObject, parseStrictJson } from "../github/classify/json"
import { canonicalJson } from "../intent"
import { actionLabel, AgentText, IntentFact, IntentRequestV3, intentVersion, parseIntentWith, revealInvisible } from "../intent-schema"
import { Mode } from "../mode"
import { boundText, loopholeText } from "../render-model"
import { type Unshown, unshownFact, unshownMembers, unshownOfBody } from "../unshown"
import { type FlyActionName, flyActions } from "./actions"
import { classifyFlyCall, type FlyFinding, flyTargetKinds } from "./classify"
import { findingFits, findingText, signedFindingText } from "./findings"
import type { FlyCallAction } from "./lookup"
import { FlyActionNameSchema, FlyCredential, type FlyDecision } from "./policy"
import { type FlySignedAction, flySignedAction, flyTargetText } from "./recheck"

export const FlyIntentAction = Schema.Struct({
  action: FlyActionNameSchema,
  /** Set exactly on `write.other`: the operation it names. */
  operation: Schema.optionalKey(Schema.NonEmptyString),
  mode: Mode,
  operationId: Schema.NonEmptyString,
  org: Schema.optionalKey(Schema.String),
  orgAlias: Schema.optionalKey(Schema.Literal("personal")),
  app: Schema.optionalKey(Schema.String),
  /** `{kind}/{id}`; absent: unknown; `""`: the operation names none. */
  resource: Schema.optionalKey(Schema.String),
  /** The kinds the request may name but scro cannot read. */
  unknown: Schema.Array(Schema.Literals(flyTargetKinds)),
})
export type FlyIntentAction = typeof FlyIntentAction.Type

export const FlyIntentRequest = Schema.Struct({
  ...IntentRequestV3.fields,
  /** The Machines operation id, `graphql:{root field}`, or the hand row's `scro:` id. */
  operationId: Schema.NonEmptyString,
  /** The client's `user-agent`: the agent sets it, so it is a hint only. */
  userAgent: Schema.optionalKey(Schema.String),
})
export type FlyIntentRequest = typeof FlyIntentRequest.Type

/** The Fly intent, version 3. */
export const FlyIntent = Schema.Struct({
  version: Schema.Literal(intentVersion),
  agentId: Schema.NonEmptyString,
  instanceId: Schema.optionalKey(Schema.NonEmptyString),
  credential: FlyCredential,
  request: FlyIntentRequest,
  actions: Schema.Array(FlyIntentAction),
  facts: Schema.Array(IntentFact),
  agentText: Schema.Array(AgentText),
})
export type FlyIntent = typeof FlyIntent.Type

export const parseFlyIntent = parseIntentWith(FlyIntent)

const maxUserAgent = 1024

/** The Fly `retryRequest`: the call's headers less the lease nonce; the body's SHA-256 stands. */
export const flyRetryRequest = (call: AuthorizeRequest): RetryRequest | undefined => {
  if (!Object.hasOwn(call.headers, "fly-machine-lease-nonce")) return undefined
  const { "fly-machine-lease-nonce": _nonce, ...headers } = call.headers
  return { headers, body: undefined }
}

// ---------------------------------------------------------------- findings and loophole warnings

/** The actions whose loophole warning the approval shows: each one the request carries. */
export const triggeredLoopholes = (actions: ReadonlyArray<FlyActionName>): ReadonlyArray<FlyActionName> =>
  [...new Set(actions)].filter((action) => flyActions[action].loophole !== undefined)

// ---------------------------------------------------------------- gather and build

/** The facts a Fly approval signs: the operation, the findings and the loophole warnings. */
export const flyFacts = (
  operationId: string,
  findings: ReadonlyArray<FlyFinding>,
  actions: ReadonlyArray<FlyCallAction>,
  previewLimit: number = bodyPreviewLimitOf("fly"),
): ReadonlyArray<IntentFact> => [
  { key: "fly:operation", label: "Fly.io operation", value: operationId, code: true },
  ...findings
    .map((finding) => findingText(finding, previewLimit))
    .map(({ label, text }, i): IntentFact => ({ key: `finding:${i}:${label}`, label: `Finding: ${label}`, value: signedFindingText(text), code: false })),
  ...triggeredLoopholes(actions.map((a) => a.action)).flatMap((action): ReadonlyArray<IntentFact> => {
    const loophole = flyActions[action].loophole
    return loophole === undefined ? [] : [{ key: `loophole:${action}`, label: `Loophole warning: ${action}`, value: loopholeText(loophole), code: false }]
  }),
]

const unshownBody = (call: AuthorizeRequest, action: FlyCallAction | undefined): Unshown => {
  const parsed = Result.getOrUndefined(parseStrictJson(authorizeRequestBody(call)))
  if (!isJsonObject(parsed) || call.body_truncated || call.body_streamed === true) return unshownOfBody(call, [])
  const shown: Array<string> = []
  if (action?.operationId === "Apps_create") {
    if (parsed["name"] === action.app && action.app !== undefined) shown.push("name")
    if ((parsed["org_slug"] === action.org && action.org !== undefined) || (parsed["org_slug"] === "personal" && (action.org !== undefined || action.orgAlias === "personal"))) {
      shown.push("org_slug")
    }
  }
  if (action?.operationId === "scro:build-create" || action?.operationId === "scro:build-finish" || action?.operationId === "scro:release-create") {
    if (parsed["app_name"] === action.app && action.app !== undefined) shown.push("app_name")
    const image = parsed["image"]
    if (action.operationId === "scro:release-create" && typeof image === "string" && image !== "" && findingFits({ kind: "image", image })) shown.push("image")
  }
  const command = parsed["cmd"]
  if (action?.operationId === "Machines_exec" && !Array.isArray(parsed["command"]) && typeof command === "string" && command !== "" && findingFits({ kind: "exec-command", command })) shown.push("cmd")
  const config = parsed["config"]
  if ((action?.operationId === "Machines_create" || action?.operationId === "Machines_update") && isJsonObject(config)) {
    const image = config["image"]
    return [
      ...unshownMembers(parsed, [...shown, "config"]),
      ...unshownMembers(config, typeof image === "string" && image !== "" && findingFits({ kind: "image", image }) ? ["image"] : []).map((name) => `config.${name}`),
    ]
  }
  return unshownMembers(parsed, shown)
}

export const gatherFlyIntent = (call: AuthorizeRequest, decision: FlyDecision): Effect.Effect<GatheredIntent> =>
  Effect.sync((): GatheredIntent => {
    const classified = classifyFlyCall(call)
    if (Result.isFailure(classified)) return { facts: [], agentText: [], unreviewable: [`scro: could not classify the request again: ${classified.failure.message}`] }
    const actions = decision.actions.map((d) => d.action)
    const [first] = actions
    return {
      facts: [
        ...flyFacts(first?.operationId ?? "unclassified", classified.success.findings, actions, effectiveBodyPreviewLimit(call)),
        ...unshownFact(classified.success.unshown ?? unshownBody(call, first)),
      ],
      agentText: [],
      // A lookup that failed leaves the approval without what the request changes.
      unreviewable: decision.actions.filter((d) => d.mode === "ask").flatMap((d) => (d.action.lookupFailed === undefined ? [] : [d.action.lookupFailed])),
    }
  })

/** An action as the intent keeps it: every absent member left out. */
export const flyIntentActionOf = (action: FlyCallAction, mode: Mode): FlyIntentAction => ({
  action: action.action,
  ...(action.operation === undefined ? {} : { operation: action.operation }),
  mode,
  operationId: action.operationId,
  ...(action.org === undefined ? {} : { org: action.org }),
  ...(action.orgAlias === undefined ? {} : { orgAlias: action.orgAlias }),
  ...(action.app === undefined ? {} : { app: action.app }),
  ...(action.resource === undefined ? {} : { resource: action.resource }),
  unknown: action.unknown,
})

export const buildFlyIntent = (input: {
  readonly call: AuthorizeRequest
  readonly url: string
  readonly decision: FlyDecision
  readonly gathered: GatheredIntent
  readonly credential: FlyCredential
  readonly bodyHmac: string
}): FlyIntent => {
  const { call, decision, gathered } = input
  const userAgent = call.headers["user-agent"]
  const [first] = decision.actions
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
      operationId: first?.action.operationId ?? "unclassified",
      ...(userAgent === undefined ? {} : { userAgent: boundText(userAgent, maxUserAgent) }),
    },
    actions: decision.actions.map(({ action, mode }) => flyIntentActionOf(action, mode)),
    facts: gathered.facts,
    agentText: gathered.agentText,
  }
}

// ---------------------------------------------------------------- reading an intent back

/** The intent's action at `index` as the policy and grants read it, rebuilt from the signed bytes. */
export const flyIntentAction = (intent: FlyIntent, index: number): FlyCallAction | undefined => {
  const a = intent.actions[index]
  if (a === undefined) return undefined
  return {
    action: a.action,
    ...(a.operation === undefined ? {} : { operation: a.operation }),
    operationId: a.operationId,
    org: a.org,
    ...(a.orgAlias === undefined ? {} : { orgAlias: a.orgAlias }),
    app: a.app,
    resource: a.resource,
    unknown: a.unknown,
    unresolved: [],
    lookups: [],
  }
}

/** The intent's actions as the policy and grants read them. */
export const flyIntentActions = (intent: FlyIntent): ReadonlyArray<FlyCallAction> =>
  intent.actions.flatMap((_, i) => {
    const action = flyIntentAction(intent, i)
    return action === undefined ? [] : [action]
  })

/** The actions as the person signed them: what the re-check and the standing deny compare. */
export const flyIntentSignedActions = (intent: FlyIntent): ReadonlyArray<FlySignedAction> => flyIntentActions(intent).map(flySignedAction)

export const flyIntentSubject = (intent: FlyIntent): string =>
  Result.getOrElse(canonicalJson({ agentId: intent.agentId, actions: flyIntentSignedActions(intent).map((a) => ({ action: actionLabel(a), targets: a.targets })) }), () => "")

/** An action and where it acts, in a few words: `machine.write on machine/e784… (you-proxy)`. */
export const flyActionWhere = (action: {
  readonly action: string
  readonly operation?: string
  readonly org?: string | undefined
  readonly app?: string | undefined
  readonly resource?: string | undefined
}): string => {
  const resource = action.resource === undefined || action.resource === "" ? undefined : flyTargetText(action.resource)
  const app = action.app === undefined || action.app === "" ? undefined : action.app
  const where =
    resource !== undefined
      ? app === undefined
        ? resource
        : `${resource} (${app})`
      : app !== undefined
        ? `app ${app}`
        : action.org !== undefined && action.org !== ""
          ? `org ${action.org}`
          : ""
  return where === "" ? actionLabel(action) : `${actionLabel(action)} on ${revealInvisible(where)}`
}

export const flyIntentSummary = (intent: FlyIntent): string => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  const [first, ...rest] = asked.length > 0 ? asked : intent.actions
  if (first === undefined) return `${intent.request.operationId} ${intent.request.url}`
  const line = flyActionWhere(first)
  return rest.length === 0 ? line : `${line} (+${rest.length} more)`
}

export const flyIntentMatchesCredential = (intent: FlyIntent, credential: FlyCredential): boolean => intent.credential.id === credential.id
