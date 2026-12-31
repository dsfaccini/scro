/** The broker gate's signed intent, its facts and the re-check before a request goes out. */
import { Result, Schema } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import type { GatheredIntent } from "../gate-module"
import { canonicalJson } from "../intent"
import { type IntentFact, intentActionSchema, intentSchemas, intentVersion, parseIntentWith } from "../intent-schema"
import type { Mode } from "../mode"
import { boundText, renderBounds } from "../render-model"
import { unshownFact, unshownKey } from "../unshown"
import { type SsbrokerCallAction, type SsbrokerDirectoryHost, SsbrokerTier, ssbrokerUnnamedTargets } from "./classify"
import { SsbrokerActionNameSchema, SsbrokerCredential, type SsbrokerDecision } from "./policy"

export const SsbrokerTargets = Schema.Struct({
  broker: Schema.NonEmptyString,
  host: Schema.optionalKey(Schema.NonEmptyString),
  tier: Schema.optionalKey(SsbrokerTier),
  /** The tier a revoke states. */
  statedTier: Schema.optionalKey(SsbrokerTier),
  expiresAtMs: Schema.optionalKey(Schema.Int),
  projects: Schema.optionalKey(Schema.Array(Schema.NonEmptyString)),
  keyId: Schema.optionalKey(Schema.NonEmptyString),
  tokenHash: Schema.optionalKey(Schema.NonEmptyString),
  device: Schema.optionalKey(Schema.NonEmptyString),
  directoryVersion: Schema.optionalKey(Schema.Int),
})
export type SsbrokerTargets = typeof SsbrokerTargets.Type

export const SsbrokerIntentAction = intentActionSchema(SsbrokerActionNameSchema, SsbrokerTargets)
export type SsbrokerIntentAction = typeof SsbrokerIntentAction.Type

const schemas = intentSchemas(SsbrokerIntentAction, SsbrokerCredential)
export const SsbrokerIntent = schemas.Intent
export type SsbrokerIntent = typeof SsbrokerIntent.Type
export const SsbrokerIntentV3 = schemas.IntentV3
export type SsbrokerIntentV3 = typeof SsbrokerIntentV3.Type

export const parseSsbrokerIntent = parseIntentWith(SsbrokerIntent)

const fact = (key: string, label: string, value: string, code = false): IntentFact => ({ key: `ssbroker:${key}`, label, value, code })

export const ssbrokerTimeText = (ms: number): string => `${new Date(ms).toISOString().slice(0, 16).replace("T", " ")} UTC`

/** What a call does, after "to" or a machine's name. */
export const ssbrokerActionSummary = (action: SsbrokerCallAction): string => {
  switch (action.action) {
    case "broker.machine.enroll":
      return `enroll ${action.host ?? "a machine"}${action.enrollment === undefined ? "" : ` as ${action.enrollment.tier}`} on ${action.broker}`
    case "broker.machine.revoke":
      return `revoke ${action.host ?? "a machine"} on ${action.broker}`
    case "broker.directory.publish":
      return `replace the machine directory${action.directory === undefined ? "" : ` with version ${action.directory.version}`} on ${action.broker}`
    case "broker.pending_device.delete":
      return `delete pending device ${action.device ?? ""} on ${action.broker}`
    case "broker.read":
      return `read ${action.broker}`
  }
}

/** The title the vault page's sentence says after the machine's name, so it names the target. */
const titleOf = (action: SsbrokerCallAction): string => {
  switch (action.action) {
    case "broker.machine.enroll":
      return boundText(`Enroll ${action.host ?? "a machine"}${action.enrollment === undefined ? "" : ` as ${action.enrollment.tier}`}`, renderBounds.title)
    case "broker.machine.revoke":
      return boundText(`Revoke ${action.host ?? "a machine"}`, renderBounds.title)
    case "broker.directory.publish":
      return "Replace the machine directory"
    case "broker.pending_device.delete":
      return `Delete pending device ${action.device ?? ""}`.trimEnd()
    case "broker.read":
      return "Read the broker"
  }
}

/** What approving does beyond the request's own values. Each is signed, so both pages show it open; `danger` marks the red ones. */
const findingsOf = (action: SsbrokerCallAction): ReadonlyArray<{ readonly label: string; readonly text: string; readonly danger: boolean }> => [
  ...(action.enrollment?.tier === "controller"
    ? [{ label: "Controller", text: "A controller can send instructions to all your other machines, as you.", danger: true }]
    : []),
  ...(action.action === "broker.machine.enroll"
    ? [{ label: "If already enrolled", text: "If this machine is already enrolled, approving replaces its keys, token and tier, and undoes a revoke.", danger: false }]
    : []),
  ...(action.action === "broker.machine.revoke"
    ? [{ label: "Cut off at once", text: "The broker disconnects this machine and refuses it until it is enrolled again.", danger: false }]
    : []),
  ...(action.action === "broker.directory.publish"
    ? [{ label: "Replaces the whole directory", text: "This replaces the whole directory: machines trust only what it lists. scro does not check its signature or compare it with the last one.", danger: true }]
    : []),
]

export const isSsbrokerFinding = (key: string): boolean => key.startsWith("finding:")

const findingFacts = (action: SsbrokerCallAction): ReadonlyArray<IntentFact> =>
  findingsOf(action).map(({ danger, label, text }, i) => ({ key: `finding:${i}:${danger ? "danger" : "effect"}`, label: `Finding: ${label}`, value: text, code: false }))

/** The facts of the request section: neither tells the person what approving does. */
export const ssbrokerRequestFactKeys: ReadonlySet<string> = new Set(["ssbroker:token", "ssbroker:stated_tier"])

const expiryText = (ms: number | undefined): string => (ms === undefined ? "never" : ssbrokerTimeText(ms))
const projectsText = (projects: ReadonlyArray<string> | undefined): string =>
  projects === undefined ? "all" : projects.length === 0 ? "none" : projects.join(", ")

/** All a directory grants one machine: a changed key or a wider project list must not read as before. */
const directoryHostText = (h: SsbrokerDirectoryHost): string =>
  `${h.revokedAtMs === undefined ? "" : `revoked from ${ssbrokerTimeText(h.revokedAtMs)}; `}${h.tier}; key ${h.keyId}; expires ${expiryText(h.expiresAtMs)}; projects ${projectsText(h.projects)}`

const actionFacts = (action: SsbrokerCallAction, now: number): ReadonlyArray<IntentFact> => {
  const { device, directory, enrollment, host } = action
  if (enrollment !== undefined && host !== undefined) {
    return [
      fact("host", "Broker machine", host, true),
      fact("tier", "Tier", enrollment.tier, true),
      fact("expires", "Expires", expiryText(enrollment.expiresAtMs)),
      fact("projects", "Projects", projectsText(enrollment.projects)),
      fact("key", "Public key fingerprint", enrollment.keyId, true),
      fact("token", "Token hash starts with", enrollment.tokenHash, true),
    ]
  }
  if (directory !== undefined) {
    const cutoff = Math.min(now, directory.issuedAtMs)
    const isAlreadyRevoked = (h: SsbrokerDirectoryHost): boolean => h.revokedAtMs !== undefined && h.revokedAtMs <= cutoff
    const active = directory.hosts.filter((h) => !isAlreadyRevoked(h))
    const alreadyRevoked = directory.hosts.filter(isAlreadyRevoked)
    const futureRevoked = active.filter((h) => h.revokedAtMs !== undefined)
    const controllers = active.filter((h) => h.tier === "controller")
    const others = active.filter((h) => h.tier !== "controller")
    const controllerText = (h: SsbrokerDirectoryHost): string =>
      h.revokedAtMs === undefined ? h.host : `${h.host} (revoked from ${ssbrokerTimeText(h.revokedAtMs)})`
    const revokedEntries = [
      ...alreadyRevoked.map((h) => h.host),
      ...futureRevoked.flatMap((h) => (h.revokedAtMs === undefined ? [] : [`${h.host} (from ${ssbrokerTimeText(h.revokedAtMs)})`])),
    ]
    return [
      fact("controllers", "Controllers", controllers.length === 0 ? "none" : controllers.map(controllerText).join(", ")),
      fact("revoked", "Revoked machines", revokedEntries.length === 0 ? "none" : revokedEntries.join(", ")),
      ...[...controllers, ...others, ...alreadyRevoked].map((h) => fact(`machine:${h.host}`, `Machine ${h.host}`, directoryHostText(h))),
      fact("version", "Version", String(directory.version)),
      fact("issuer", "Issued by", directory.issuer, true),
      fact("issued", "Issued", ssbrokerTimeText(directory.issuedAtMs)),
      fact("root", "Root key fingerprint", directory.rootKeyId, true),
      fact("expires", "Directory expires", ssbrokerTimeText(directory.expiresAtMs)),
    ]
  }
  if (device !== undefined) return [fact("device", "Pending device", device, true)]
  if (host !== undefined) {
    return [
      fact("host", "Broker machine", host, true),
      ...(action.statedTier === undefined ? [] : [fact("stated_tier", "Tier the request states, which the broker ignores", action.statedTier, true)]),
    ]
  }
  return []
}

/** The approval's facts, all read from the request. */
export const gatherSsbrokerIntent = (decision: SsbrokerDecision, now: number = Date.now()): GatheredIntent => {
  const action = decision.actions.find((d) => d.mode === "ask")?.action
  if (action === undefined) return { facts: [], agentText: [], unreviewable: [] }
  return {
    facts: [
      fact("title", "Action", titleOf(action)),
      fact("summary", "Summary", ssbrokerActionSummary(action)),
      ...actionFacts(action, now),
      fact("broker", "Broker", action.broker, true),
      ...unshownFact(action.unshown),
      ...findingFacts(action),
    ],
    agentText: [],
    unreviewable: [],
  }
}

const targetsOf = (action: SsbrokerCallAction): SsbrokerTargets => {
  const { device, directory, enrollment, host, statedTier } = action
  return {
    broker: action.broker,
    ...(host === undefined ? {} : { host }),
    ...(enrollment === undefined ? {} : { tier: enrollment.tier, keyId: enrollment.keyId, tokenHash: enrollment.tokenHash }),
    ...(enrollment?.expiresAtMs === undefined ? {} : { expiresAtMs: enrollment.expiresAtMs }),
    ...(enrollment?.projects === undefined ? {} : { projects: enrollment.projects }),
    ...(statedTier === undefined ? {} : { statedTier }),
    ...(device === undefined ? {} : { device }),
    ...(directory === undefined ? {} : { directoryVersion: directory.version }),
  }
}

export const buildSsbrokerIntent = (input: {
  readonly call: AuthorizeRequest
  readonly url: string
  readonly decision: SsbrokerDecision
  readonly gathered: GatheredIntent
  readonly credential: SsbrokerCredential
  readonly bodyHmac: string
}): SsbrokerIntentV3 => ({
  version: intentVersion,
  agentId: input.call.agent_id,
  ...(input.call.instance_id === undefined ? {} : { instanceId: input.call.instance_id }),
  request: {
    method: input.call.method.toUpperCase(),
    url: input.url,
    sentUrl: input.call.url,
    bodyHmac: input.bodyHmac,
    bodyTruncated: input.call.body_truncated,
  },
  actions: input.decision.actions.map((d): { action: SsbrokerCallAction["action"]; mode: Mode; targets: SsbrokerTargets } => ({
    action: d.action.action,
    mode: d.mode,
    targets: targetsOf(d.action),
  })),
  facts: input.gathered.facts,
  agentText: input.gathered.agentText,
  credential: input.credential,
})

export const ssbrokerFactValue = (intent: SsbrokerIntent, key: string): string | undefined =>
  intent.facts.find((f) => f.key === `ssbroker:${key}`)?.value

export const ssbrokerIntentSummary = (intent: SsbrokerIntent): string =>
  ssbrokerFactValue(intent, "summary") ?? `${intent.request.method} ${intent.request.url}`

const subject = (agentId: string, action: string, targets: SsbrokerTargets): string =>
  [agentId, action, targets.broker, targets.host ?? targets.device ?? "", ...(targets.tier === undefined ? [] : [targets.tier])].join(":")

export const ssbrokerIntentSubject = (intent: SsbrokerIntent): string => {
  const [first] = intent.actions
  return first === undefined ? `${intent.agentId}:${intent.request.method}:${intent.request.url}` : subject(intent.agentId, first.action, first.targets)
}

export const ssbrokerStandingDenyKey = (agentId: string, actions: ReadonlyArray<SsbrokerCallAction>): string => {
  const [first] = actions
  return first === undefined ? `${agentId}:ssbroker` : subject(agentId, first.action, targetsOf(first))
}

export const ssbrokerIntentMatchesCredential = (intent: SsbrokerIntent, credential: SsbrokerCredential): boolean =>
  "credential" in intent && intent.credential.id === credential.id

export const ssbrokerIntentSignedActions = (intent: SsbrokerIntent): ReadonlyArray<SsbrokerIntentAction> => intent.actions

const toCallAction = (signed: SsbrokerIntentAction, facts: ReadonlyArray<IntentFact>): SsbrokerCallAction => {
  const { action, targets } = signed
  const { broker, device, expiresAtMs, host, keyId, projects, statedTier, tier, tokenHash } = targets
  return {
    action,
    targets: { broker, ...(host === undefined ? {} : { host }), ...(tier === undefined ? {} : { tier }) },
    unresolved: [],
    unnamed: ssbrokerUnnamedTargets(action),
    broker,
    ...(host === undefined ? {} : { host }),
    ...(tier === undefined || keyId === undefined || tokenHash === undefined
      ? {}
      : { enrollment: { tier, keyId, tokenHash, ...(expiresAtMs === undefined ? {} : { expiresAtMs }), ...(projects === undefined ? {} : { projects }) } }),
    ...(statedTier === undefined ? {} : { statedTier }),
    ...(device === undefined ? {} : { device }),
    unshown: facts.filter((f) => f.key === unshownKey).map((f) => f.value),
  }
}

export const ssbrokerIntentActions = (intent: SsbrokerIntent): ReadonlyArray<SsbrokerCallAction> =>
  intent.actions.map((a) => toCallAction(a, intent.facts))

/** The one action the approval asks about; none when it asks about several. */
export const ssbrokerAskedAction = (intent: SsbrokerIntent): SsbrokerCallAction | undefined => {
  const [only, ...rest] = intent.actions.filter((a) => a.mode === "ask")
  return only === undefined || rest.length > 0 ? undefined : toCallAction(only, intent.facts)
}

/** Why the request classified again differs from what the person signed. */
export const ssbrokerRecheckDifference = (
  before: ReadonlyArray<SsbrokerIntentAction | SsbrokerCallAction>,
  fresh: ReadonlyArray<SsbrokerCallAction>,
): string | undefined => {
  const [a] = before
  const [b] = fresh
  if (a === undefined || b === undefined || before.length !== fresh.length) return "the broker request changed"
  if (a.action !== b.action) return `the action changed from ${a.action} to ${b.action}`
  const signed = canonicalJson("mode" in a ? a.targets : targetsOf(a))
  const now = canonicalJson(targetsOf(b))
  return Result.isSuccess(signed) && Result.isSuccess(now) && signed.success === now.success ? undefined : `what ${b.action} sends changed`
}
