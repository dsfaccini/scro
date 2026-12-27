/**
 * The Railway gate's intent: intent version 3 over the Railway actions and
 * targets (`docs/design/railway.md` §8.7), plus
 *
 * - `request.userAgent`, the client's `user-agent`, a hint the agent sets;
 * - each action's field, patch member, workspace, project, environment,
 *   service and resource by id, the names the project lookup read beside
 *   them, the reference a written value holds, and the kinds it leaves
 *   unknown;
 * - `facts`: each finding of §8.6, the staged patch's among them, and each
 *   loophole warning of an action the request carries.
 *
 * No secret reaches the intent: the classifier reads variable names and
 * references, never a value, and the body stays its HMAC.
 *
 * The Railway `retryRequest` keeps the call as it is (§8.7): the fingerprint
 * is the method, the URL, the forwarded headers and the body, and the
 * upload's tarball, past 64 KiB, keeps its `body_sha256`.
 */
import { Effect, Result, Schema } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import type { GatheredIntent, RetryRequest } from "../gate-module"
import { canonicalJson } from "../intent"
import { actionLabel, AgentText, IntentFact, IntentRequestV3, intentVersion, parseIntentWith, quoteSuppliedText, revealInvisible } from "../intent-schema"
import { Mode } from "../mode"
import { boundText, loopholeText } from "../render-model"
import { unshownFact } from "../unshown"
import { type RailwayActionName, railwayActions } from "./actions"
import { type RailwayFinding, railwayTargetKinds } from "./classified"
import { classifyRailwayCall } from "./classify"
import { type RailwayCallAction, railwayUnshownTargets } from "./lookup"
import { RailwayActionNameSchema, RailwayCredential, type RailwayDecision } from "./policy"
import { type RailwaySignedAction, railwaySignedAction } from "./recheck"

const NamedSchema = Schema.Struct({
  project: Schema.optionalKey(Schema.String),
  environment: Schema.optionalKey(Schema.String),
  service: Schema.optionalKey(Schema.String),
})

export const RailwayIntentAction = Schema.Struct({
  action: RailwayActionNameSchema,
  /** Set exactly on `write.other`: the mutation field it is keyed by. */
  operation: Schema.optionalKey(Schema.NonEmptyString),
  mode: Mode,
  /** The schema coordinate the action comes from, or `up` for the upload. */
  field: Schema.NonEmptyString,
  /** The patch member, keys as sent; `""` for a patch with no member scro names. */
  member: Schema.optionalKey(Schema.String),
  /** Each target an id; `*` every one; `""` none; absent: unknown. */
  workspace: Schema.optionalKey(Schema.String),
  project: Schema.optionalKey(Schema.String),
  environment: Schema.optionalKey(Schema.String),
  service: Schema.optionalKey(Schema.String),
  resource: Schema.optionalKey(Schema.String),
  /** The service is one the request creates. */
  newService: Schema.optionalKey(Schema.Literal(true)),
  /** The answer's `id` is the created resource's own (`RailwayAction.answersCreatedId`). */
  answersCreatedId: Schema.optionalKey(Schema.Literal(true)),
  /** The service as the request names it, by name. */
  serviceName: Schema.optionalKey(Schema.String),
  /** The variable names a variable write sets or deletes, never a value. */
  variables: Schema.optionalKey(Schema.Array(Schema.String)),
  /** The `${{…}}` reference a written value holds, as written. */
  reference: Schema.optionalKey(Schema.Struct({ service: Schema.optionalKey(Schema.String), text: Schema.String })),
  /** The approval shows the resource id alone (§8.3). */
  idOnly: Schema.optionalKey(Schema.Literal(true)),
  /** The names the project lookup read, beside the ids. */
  named: Schema.optionalKey(NamedSchema),
  /** The kinds the request may name but scro cannot. */
  unknown: Schema.Array(Schema.Literals(railwayTargetKinds)),
})
export type RailwayIntentAction = typeof RailwayIntentAction.Type

export const RailwayIntentRequest = Schema.Struct({
  ...IntentRequestV3.fields,
  /** The client's `user-agent`: the agent sets it, so it is a hint only. */
  userAgent: Schema.optionalKey(Schema.String),
})
export type RailwayIntentRequest = typeof RailwayIntentRequest.Type

/** The Railway intent, version 3. */
export const RailwayIntent = Schema.Struct({
  version: Schema.Literal(intentVersion),
  agentId: Schema.NonEmptyString,
  instanceId: Schema.optionalKey(Schema.NonEmptyString),
  credential: RailwayCredential,
  request: RailwayIntentRequest,
  actions: Schema.Array(RailwayIntentAction),
  facts: Schema.Array(IntentFact),
  agentText: Schema.Array(AgentText),
})
export type RailwayIntent = typeof RailwayIntent.Type

export const parseRailwayIntent = parseIntentWith(RailwayIntent)

const maxUserAgent = 1024

/** The Railway `retryRequest`: the call as it is, so the fingerprint keeps `request_hash` (§8.7). */
export const railwayRetryRequest = (_call: AuthorizeRequest): RetryRequest | undefined => undefined

// ---------------------------------------------------------------- findings and loophole warnings

export const railwayFindingText = (finding: RailwayFinding): { readonly label: string; readonly text: string } => {
  switch (finding.kind) {
    case "variables-replaced":
      return { label: "Replaces every variable", text: "every other variable of the service is deleted" }
    case "redeploys":
      return { label: "Redeploys", text: "the services redeploy with the change" }
    case "variable-reference":
      return { label: "Variable reference", text: `a value references ${quoteSuppliedText(finding.reference)}, another service's or the shared variables` }
    case "tcp-proxy":
      return {
        label: "TCP proxy",
        text: `opens a TCP port${finding.service === undefined ? "" : ` of service ${quoteSuppliedText(finding.service)}`} to the internet; on a database, the database`,
      }
    case "authentication-off":
      return { label: "Railway Authentication off", text: "anyone on the internet can reach the service" }
    case "volume-attached":
      return { label: "Volume attached", text: `the code of service ${quoteSuppliedText(finding.service)} reads the volume's data` }
    case "environment-copied":
      return { label: "Environment copied", text: `copies the services, volumes and variables of environment ${quoteSuppliedText(finding.source)}` }
    case "pr-deploys":
      return { label: "Pull request deploys", text: "every pull request's branch deploys into an environment built from the base" }
    case "compose-unread":
      return { label: "Compose file not read", text: "images, commands and environment from a compose file scro does not read" }
    case "shared-variable-enabled":
      return { label: "Shared variables handed out", text: `services ${finding.services.map(quoteSuppliedText).join(", ")} get the shared variables` }
    case "sandbox-public-domains":
      return {
        label: "Public domains",
        text: `publishes the sandbox on the internet: ${finding.domains.map((d) => (d.prefix === undefined ? `port ${d.port}` : `${quoteSuppliedText(d.prefix)} (port ${d.port})`)).join(", ")}`,
      }
    case "sandbox-volume-fork":
      return {
        label: "Durable volume forked into sandbox",
        text: `forks volume instance ${quoteSuppliedText(finding.volumeInstance)} into the sandbox at ${quoteSuppliedText(finding.mountPath)}, where sandbox commands can read its data`,
      }
    case "bucket-expiry":
      return {
        label: "Bucket expiry rules",
        text: `permanently deletes files in ${finding.bucket === "" ? "the bucket" : quoteSuppliedText(finding.bucket)}: ${finding.rules
          .map((r) => `${r.prefix === "" ? "every file" : `prefix ${quoteSuppliedText(r.prefix)}`} after ${r.days}d`)
          .join(", ")}`,
      }
  }
}

/** The actions whose loophole warning the approval shows: each one the request carries. */
export const railwayTriggeredLoopholes = (actions: ReadonlyArray<RailwayActionName>): ReadonlyArray<RailwayActionName> =>
  [...new Set(actions)].filter((action) => railwayActions[action].loophole !== undefined)

// ---------------------------------------------------------------- gather and build

const distinctFindings = (findings: ReadonlyArray<RailwayFinding>): ReadonlyArray<RailwayFinding> => {
  const seen = new Set<string>()
  return findings.filter((f) => {
    const key = JSON.stringify(f)
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
}

/** The facts a Railway approval signs: the findings of the request and of the staged patch, and the loophole warnings. */
export const railwayFacts = (findings: ReadonlyArray<RailwayFinding>, actions: ReadonlyArray<RailwayCallAction>): ReadonlyArray<IntentFact> => [
  ...distinctFindings([...findings, ...actions.flatMap((a) => a.findings ?? [])])
    .map(railwayFindingText)
    .map(({ label, text }, i): IntentFact => ({ key: `finding:${i}:${label}`, label: `Finding: ${label}`, value: boundText(text, 4096), code: false })),
  ...railwayTriggeredLoopholes(actions.map((a) => a.action)).flatMap((action): ReadonlyArray<IntentFact> => {
    const loophole = railwayActions[action].loophole
    return loophole === undefined ? [] : [{ key: `loophole:${action}`, label: `Loophole warning: ${action}`, value: loopholeText(loophole), code: false }]
  }),
]

/** Why an ask cannot be shown (§8.3): a lookup failed, or no lookup names its project, environment or service. */
export const railwayUnreviewable = (action: RailwayCallAction): string | undefined => {
  if (action.lookupFailed !== undefined) return action.lookupFailed
  const unshown = railwayUnshownTargets(action)
  return unshown.length === 0
    ? undefined
    : `scro: denied ${railwayActionWhere(action)} (${action.field}): scro cannot name its ${unshown.join(", ")} on Railway, so the approval cannot show what it acts on`
}

export const gatherRailwayIntent = (call: AuthorizeRequest, decision: RailwayDecision): Effect.Effect<GatheredIntent> =>
  Effect.sync((): GatheredIntent => {
    const classified = classifyRailwayCall(call)
    if (Result.isFailure(classified)) {
      return { facts: [], agentText: [], unreviewable: [`scro: could not classify the request again: ${classified.failure.message}`] }
    }
    return {
      facts: [
        ...railwayFacts(classified.success.findings, decision.actions.map((d) => d.action)),
        ...unshownFact(classified.success.unshown),
      ],
      agentText: [],
      unreviewable: decision.actions.flatMap((d) => {
        const why = d.mode === "ask" ? railwayUnreviewable(d.action) : undefined
        return why === undefined ? [] : [why]
      }),
    }
  })

/** An action as the intent keeps it: every absent member left out. */
export const railwayIntentActionOf = (action: RailwayCallAction, mode: Mode): RailwayIntentAction => ({
  action: action.action,
  ...(action.operation === undefined ? {} : { operation: action.operation }),
  mode,
  field: action.field,
  ...(action.member === undefined ? {} : { member: action.member }),
  ...(action.workspace === undefined ? {} : { workspace: action.workspace }),
  ...(action.project === undefined ? {} : { project: action.project }),
  ...(action.environment === undefined ? {} : { environment: action.environment }),
  ...(action.service === undefined ? {} : { service: action.service }),
  ...(action.resource === undefined ? {} : { resource: action.resource }),
  ...(action.newService === true ? { newService: true } : {}),
  ...(action.answersCreatedId === true ? { answersCreatedId: true } : {}),
  ...(action.serviceName === undefined ? {} : { serviceName: action.serviceName }),
  ...(action.variables === undefined ? {} : { variables: action.variables }),
  ...(action.reference === undefined
    ? {}
    : { reference: { ...(action.reference.service === undefined ? {} : { service: action.reference.service }), text: action.reference.text } }),
  ...(action.idOnly === true ? { idOnly: true } : {}),
  ...(action.named === undefined ? {} : { named: action.named }),
  unknown: action.unknown,
})

export const buildRailwayIntent = (input: {
  readonly call: AuthorizeRequest
  readonly url: string
  readonly decision: RailwayDecision
  readonly gathered: GatheredIntent
  readonly credential: RailwayCredential
  readonly bodyHmac: string
}): RailwayIntent => {
  const { call, decision, gathered } = input
  const userAgent = call.headers["user-agent"]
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
      ...(userAgent === undefined ? {} : { userAgent: boundText(userAgent, maxUserAgent) }),
    },
    actions: decision.actions.map(({ action, mode }) => railwayIntentActionOf(action, mode)),
    facts: gathered.facts,
    agentText: gathered.agentText,
  }
}

// ---------------------------------------------------------------- reading an intent back

/** The intent's action at `index` as the policy and grants read it, rebuilt from the signed bytes. */
export const railwayIntentAction = (intent: RailwayIntent, index: number): RailwayCallAction | undefined => {
  const a = intent.actions[index]
  if (a === undefined) return undefined
  return {
    action: a.action,
    ...(a.operation === undefined ? {} : { operation: a.operation }),
    field: a.field,
    ...(a.member === undefined ? {} : { member: a.member }),
    workspace: a.workspace,
    project: a.project,
    environment: a.environment,
    service: a.service,
    resource: a.resource,
    ...(a.newService === undefined ? {} : { newService: a.newService }),
    ...(a.answersCreatedId === undefined ? {} : { answersCreatedId: a.answersCreatedId }),
    ...(a.serviceName === undefined ? {} : { serviceName: a.serviceName }),
    ...(a.variables === undefined ? {} : { variables: a.variables }),
    ...(a.reference === undefined ? {} : { reference: { service: a.reference.service, text: a.reference.text } }),
    ...(a.idOnly === undefined ? {} : { idOnly: a.idOnly }),
    ...(a.named === undefined ? {} : { named: a.named }),
    unknown: a.unknown,
    unresolved: [],
    lookups: [],
  }
}

/** The intent's actions as the policy and grants read them. */
export const railwayIntentActions = (intent: RailwayIntent): ReadonlyArray<RailwayCallAction> =>
  intent.actions.flatMap((_, i) => {
    const action = railwayIntentAction(intent, i)
    return action === undefined ? [] : [action]
  })

/** The actions as the person signed them: what the re-check and the standing deny compare. */
export const railwayIntentSignedActions = (intent: RailwayIntent): ReadonlyArray<RailwaySignedAction> => railwayIntentActions(intent).map(railwaySignedAction)

export const railwayIntentSubject = (intent: RailwayIntent): string =>
  Result.getOrElse(
    canonicalJson({ agentId: intent.agentId, actions: railwayIntentSignedActions(intent).map((a) => ({ action: actionLabel(a), targets: a.targets })) }),
    () => "",
  )

const quoted = (name: string): string => JSON.stringify(revealInvisible(name))

const named = (v: string | undefined): v is string => v !== undefined && v !== "" && v !== "*"

/**
 * An action and where it acts, in a few words, each name Railway gave
 * quoted, else the id: `service.deploy on "api" ("production") in "shop"`.
 * A target scro could not name is left out: the approval lists it.
 */
export const railwayActionWhere = (action: {
  readonly action: string
  readonly operation?: string
  readonly workspace?: string | undefined
  readonly project?: string | undefined
  readonly environment?: string | undefined
  readonly service?: string | undefined
  readonly resource?: string | undefined
  readonly newService?: boolean
  readonly named?: { readonly project?: string; readonly environment?: string; readonly service?: string }
  readonly unknown?: ReadonlyArray<string>
}): string => {
  const known = (key: "workspace" | "project" | "environment" | "service", v: string | undefined) => (action.unknown?.includes(key) === true ? undefined : v)
  const service = known("service", action.service)
  const environment = known("environment", action.environment)
  const project = known("project", action.project)
  const workspace = known("workspace", action.workspace)
  const serviceText =
    action.newService === true
      ? "a new service"
      : service === "*"
        ? "every service"
        : named(service)
          ? action.named?.service === undefined
            ? `service ${service}`
            : quoted(action.named.service)
          : undefined
  const environmentText =
    environment === "*"
      ? "every environment"
      : named(environment)
        ? action.named?.environment === undefined
          ? `environment ${environment}`
          : quoted(action.named.environment)
        : undefined
  const resource = action.resource === undefined || action.resource === "" ? undefined : revealInvisible(action.resource)
  const subject = [serviceText, resource].filter((s) => s !== undefined).join(" ")
  const location = named(project)
    ? `in ${action.named?.project === undefined ? `project ${project}` : quoted(action.named.project)}`
    : named(workspace)
      ? `in workspace ${workspace}`
      : undefined
  const label = actionLabel(action)
  const head =
    subject !== ""
      ? `${label} on ${subject}${environmentText === undefined ? "" : ` (${environmentText})`}`
      : environmentText !== undefined
        ? `${label} on ${environmentText}`
        : label
  return location === undefined ? head : `${head} ${location}`
}

export const railwayIntentSummary = (intent: RailwayIntent): string => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  const [first, ...rest] = asked.length > 0 ? asked : intent.actions
  if (first === undefined) return `${intent.request.method} ${intent.request.url}`
  const line = railwayActionWhere(first)
  return rest.length === 0 ? line : `${line} (+${rest.length} more)`
}

export const railwayIntentMatchesCredential = (intent: RailwayIntent, credential: RailwayCredential): boolean => intent.credential.id === credential.id
