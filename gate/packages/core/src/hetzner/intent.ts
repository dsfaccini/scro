/**
 * The Hetzner Cloud gate's signed intent, fact gathering and re-check.
 */
import { Effect, Schema } from "effect"
import { type AuthorizeRequest, Sha256Hex } from "../authorize-request"
import type { GatheredIntent } from "../gate-module"
import { type IntentFact, intentActionSchema, intentSchemas, intentVersion, parseIntentWith } from "../intent-schema"
import type { Mode } from "../mode"
import { unshownFact, unshownOfBody } from "../unshown"
import { type HetznerCallAction, type HetznerTargetKind } from "./classify"
import { HetznerLocationKind } from "./grant"
import { HetznerActionNameSchema, HetznerCredential, type HetznerDecision } from "./policy"

export const HetznerTargets = Schema.Struct({
  server: Schema.optionalKey(Schema.String),
  serverId: Schema.optionalKey(Schema.String),
  newName: Schema.optionalKey(Schema.String),
  /** Pinned `server_type` from the create body (used by `namePrefix` grants). */
  serverType: Schema.optionalKey(Schema.String),
  /** Pinned `location` or `datacenter` from the create body (used by `namePrefix` grants). */
  location: Schema.optionalKey(Schema.String),
  /** Whether `location` came from `location` or `datacenter`. */
  locationKind: Schema.optionalKey(HetznerLocationKind),
  /** Keyed HMAC of the canonical create body without the server name (`canonicalBodyWithoutName`). */
  bodyNoNameHmac: Schema.optionalKey(Sha256Hex),
})
export type HetznerTargets = typeof HetznerTargets.Type

export const HetznerIntentAction = intentActionSchema(HetznerActionNameSchema, HetznerTargets)
export type HetznerIntentAction = typeof HetznerIntentAction.Type

const schemas = intentSchemas(HetznerIntentAction, HetznerCredential)
export const HetznerIntent = schemas.Intent
export type HetznerIntent = typeof HetznerIntent.Type
export const HetznerIntentV3 = schemas.IntentV3
export type HetznerIntentV3 = typeof HetznerIntentV3.Type

export const parseHetznerIntent = parseIntentWith(HetznerIntent)

const fact = (key: string, label: string, value: string, code = false): IntentFact => ({ key, label, value, code })

const pad2 = (n: number): string => String(n).padStart(2, "0")
const formatUtc = (ms: number): string => {
  const d = new Date(ms)
  return `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())} ${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())} UTC`
}

/** The body members each action's approval shows; the gate names any other as not shown. */
const shownMembers = (action: HetznerCallAction): ReadonlyArray<string> => {
  switch (action.action) {
    case "server.create":
      return action.createInfo?.shown ?? ["name"]
    case "server.rename":
      return ["name"]
    default:
      return []
  }
}

/**
 * Builds the approval facts for a Hetzner ask. If any asked action's server
 * lookup failed, `unreviewable` carries the failure so the gate denies rather
 * than asking blind or offering a grant.
 */
export const gatherHetznerIntent = (
  call: AuthorizeRequest,
  decision: HetznerDecision,
): Effect.Effect<GatheredIntent> =>
  Effect.sync((): GatheredIntent => {
    const asked = decision.actions.filter((d) => d.mode === "ask")
    const unreviewable = asked.flatMap((d) => (d.action.lookupFailed === undefined ? [] : [d.action.lookupFailed]))
    if (unreviewable.length > 0) return { facts: [], agentText: [], unreviewable }

    const first = asked[0]?.action
    if (first === undefined) return { facts: [], agentText: [], unreviewable: [] }

    const info = first.serverInfo
    const facts: Array<IntentFact> = []
    if (first.action === "server.create") {
      const created = first.createInfo
      const name = created?.name ?? first.server ?? "unknown"
      facts.push(
        fact("hetzner:title", "Action", "Create a Hetzner server"),
        fact("hetzner:summary", "Summary", `create Hetzner server ${name}`),
        fact("hetzner:server:name", "Server", name),
      )
      if (created !== undefined) {
        if (created.serverType !== undefined) facts.push(fact("hetzner:server:type", "Type", created.serverType, true))
        if (created.image !== undefined) facts.push(fact("hetzner:server:image", "Image", created.image, true))
        if (created.location !== undefined) {
          facts.push(fact("hetzner:server:location", created.locationKind === "datacenter" ? "Datacenter" : "Location", created.location))
        }
        facts.push(
          fact(
            "hetzner:server:ssh_keys",
            "SSH keys",
            created.sshKeys.length > 0
              ? `${created.sshKeys.slice(0, 6).join(", ")}${created.sshKeys.length > 6 ? ` (+${created.sshKeys.length - 6} more)` : ""}`
              : "none",
            created.sshKeys.length > 0,
          ),
        )
      }
    } else if (first.action === "server.delete") {
      const name = info?.name ?? first.server ?? first.serverId ?? "unknown"
      facts.push(
        fact("hetzner:title", "Action", "Delete a Hetzner server"),
        fact("hetzner:summary", "Summary", `delete Hetzner server ${name}`),
        fact("hetzner:server:name", "Server", name),
        ...(first.serverId === undefined ? [] : [fact("hetzner:server:id", "Server id", first.serverId, true)]),
      )
    } else if (first.action === "server.rename") {
      const from = info?.name ?? first.server ?? first.serverId ?? "unknown"
      const to = first.newName ?? "unknown"
      facts.push(
        fact("hetzner:title", "Action", "Rename a Hetzner server"),
        fact("hetzner:summary", "Summary", `rename Hetzner server ${from} to ${to}`),
        fact("hetzner:server:name", "Current name", from),
        fact("hetzner:server:new_name", "New name", to),
        ...(first.serverId === undefined ? [] : [fact("hetzner:server:id", "Server id", first.serverId, true)]),
      )
    }
    if (info !== undefined) {
      if (info.status !== undefined) facts.push(fact("hetzner:server:status", "Status", info.status))
      if (info.serverType !== undefined) facts.push(fact("hetzner:server:type", "Type", info.serverType, true))
      if (info.location !== undefined) facts.push(fact("hetzner:server:location", "Location", info.location))
      if (info.createdAt !== undefined) facts.push(fact("hetzner:server:created", "Created", formatUtc(info.createdAt)))
      facts.push(
        fact("hetzner:server:addresses", "Public addresses", info.addresses.length > 0 ? info.addresses.join(", ") : "none", true),
        fact("hetzner:server:self", "The scro VM's server", info.isSelf ? "yes" : "no"),
      )
    }
    facts.push(...unshownFact(unshownOfBody(call, shownMembers(first))))
    return { facts, agentText: [], unreviewable: [] }
  })

const toIntentAction = (action: HetznerCallAction, mode: Mode): HetznerIntentAction => ({
  action: action.action,
  mode,
  targets: {
    ...(action.server === undefined ? {} : { server: action.server }),
    ...(action.serverId === undefined ? {} : { serverId: action.serverId }),
    ...(action.newName === undefined ? {} : { newName: action.newName }),
    ...(action.action !== "server.create" || action.createInfo?.serverType === undefined ? {} : { serverType: action.createInfo.serverType }),
    ...(action.action !== "server.create" || action.createInfo?.location === undefined ? {} : { location: action.createInfo.location }),
    ...(action.action !== "server.create" || action.createInfo?.locationKind === undefined ? {} : { locationKind: action.createInfo.locationKind }),
    ...(action.action !== "server.create" || action.createInfo?.bodyNoNameHmac === undefined ? {} : { bodyNoNameHmac: action.createInfo.bodyNoNameHmac }),
  },
})

export const buildHetznerIntent = (input: {
  readonly call: AuthorizeRequest
  readonly url: string
  readonly decision: HetznerDecision
  readonly gathered: GatheredIntent
  readonly credential: HetznerCredential
  readonly bodyHmac: string
}): HetznerIntentV3 => ({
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
  actions: input.decision.actions.map((d) => toIntentAction(d.action, d.mode)),
  facts: input.gathered.facts,
  agentText: input.gathered.agentText,
  credential: input.credential,
})

const factValue = (intent: HetznerIntent, key: string): string | undefined => intent.facts.find((f) => f.key === key)?.value

export const hetznerIntentSummary = (intent: HetznerIntent): string =>
  factValue(intent, "hetzner:summary") ?? `${intent.request.method} ${intent.request.url}`

export const hetznerIntentSubject = (intent: HetznerIntent): string => {
  const first = intent.actions[0]
  if (first === undefined) return `${intent.agentId}:${intent.request.method}:${intent.request.url}`
  const target = first.targets.server ?? first.targets.serverId ?? intent.request.url
  return `${intent.agentId}:${first.action}:${target}`
}

export const hetznerStandingDenyKey = (agentId: string, actions: ReadonlyArray<HetznerCallAction>): string => {
  const first = actions[0]
  if (first === undefined) return `${agentId}:hetzner`
  const target = first.server ?? first.serverId ?? ""
  const extra = first.newName === undefined ? "" : `:${first.newName}`
  return `${agentId}:${first.action}:${target}${extra}`
}

export const hetznerIntentMatchesCredential = (intent: HetznerIntent, credential: HetznerCredential): boolean =>
  "credential" in intent && intent.credential.id === credential.id

export const hetznerIntentSignedActions = (intent: HetznerIntent): ReadonlyArray<HetznerIntentAction> => intent.actions

const toCallAction = (a: HetznerIntentAction, facts: ReadonlyArray<IntentFact>): HetznerCallAction => {
  const server = a.targets.server
  const factOf = (key: string): string | undefined => facts.find((f) => f.key === key)?.value
  const hasCreateMeta =
    a.action === "server.create" &&
    server !== undefined &&
    (a.targets.serverType !== undefined ||
      a.targets.location !== undefined ||
      a.targets.bodyNoNameHmac !== undefined ||
      factOf("hetzner:server:image") !== undefined)
  const status = factOf("hetzner:server:status")
  const serverType = factOf("hetzner:server:type")
  const location = factOf("hetzner:server:location")
  const createdRaw = factOf("hetzner:server:created")
  const createdMs = createdRaw === undefined ? Number.NaN : Date.parse(createdRaw)
  const rawAddresses = factOf("hetzner:server:addresses")
  const rawSelf = factOf("hetzner:server:self")
  const hasServerMeta =
    (a.action === "server.delete" || a.action === "server.rename") &&
    server !== undefined &&
    (status !== undefined ||
      serverType !== undefined ||
      location !== undefined ||
      createdRaw !== undefined ||
      rawAddresses !== undefined ||
      rawSelf !== undefined)
  const image = factOf("hetzner:server:image")
  return {
    action: a.action,
    targets: server === undefined ? {} : { server },
    unresolved: server === undefined ? (["server"] satisfies ReadonlyArray<HetznerTargetKind>) : [],
    ...(server === undefined ? {} : { server }),
    ...(a.targets.serverId === undefined ? {} : { serverId: a.targets.serverId }),
    ...(a.targets.newName === undefined ? {} : { newName: a.targets.newName }),
    ...(hasServerMeta && server !== undefined
      ? {
          serverInfo: {
            id: a.targets.serverId ?? "",
            name: server,
            ...(status === undefined ? {} : { status }),
            ...(serverType === undefined ? {} : { serverType }),
            ...(location === undefined ? {} : { location }),
            ...(Number.isSafeInteger(createdMs) && createdMs > 0 ? { createdAt: createdMs } : {}),
            addresses: rawAddresses === undefined || rawAddresses === "none" ? [] : rawAddresses.split(", ").filter((s) => s !== ""),
            isSelf: rawSelf === "yes",
          },
        }
      : {}),
    ...(hasCreateMeta && server !== undefined
      ? {
          createInfo: {
            name: server,
            ...(a.targets.serverType === undefined ? {} : { serverType: a.targets.serverType }),
            ...(image === undefined ? {} : { image }),
            ...(a.targets.location === undefined ? {} : { location: a.targets.location }),
            ...(a.targets.locationKind === undefined ? {} : { locationKind: a.targets.locationKind }),
            ...(a.targets.bodyNoNameHmac === undefined ? {} : { bodyNoNameHmac: a.targets.bodyNoNameHmac }),
            sshKeys: [],
            shown: ["name"],
          },
        }
      : {}),
  }
}

export const hetznerIntentActions = (intent: HetznerIntent): ReadonlyArray<HetznerCallAction> =>
  intent.actions.map((a) => toCallAction(a, intent.facts))

export const hetznerAskedAction = (intent: HetznerIntent): HetznerCallAction | undefined => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  if (asked.length !== 1) return undefined
  const [only] = asked
  if (only === undefined) return undefined
  return toCallAction(only, intent.facts)
}

/** The `bodyNoNameHmac` recorded on a `server.create` intent's asked action, if any. */
export const hetznerIntentBodyNoNameHmac = (intent: HetznerIntent): string | undefined =>
  hetznerAskedAction(intent)?.createInfo?.bodyNoNameHmac

/**
 * Re-checks an approved Hetzner request before sending it upstream: ensures the
 * action, resolved server name and (for renames) new name still match what the
 * person approved. If the server was renamed between approval and retry, the
 * retry is refused.
 */
export const hetznerRecheckDifference = (
  before: ReadonlyArray<HetznerIntentAction | HetznerCallAction>,
  fresh: ReadonlyArray<HetznerCallAction>,
): string | undefined => {
  const a = before[0]
  const b = fresh[0]
  if (a === undefined || b === undefined) return "the Hetzner request changed"
  if (a.action !== b.action) return `the action changed from ${a.action} to ${b.action}`
  const aServer = "mode" in a ? a.targets.server : a.server
  const bServer = b.server
  if (aServer !== bServer) return `the server name changed from ${aServer ?? "unknown"} to ${bServer ?? "unknown"}`
  const aNew = "mode" in a ? a.targets.newName : a.newName
  if (aNew !== b.newName) return `the new server name changed from ${aNew ?? "none"} to ${b.newName ?? "none"}`
  if (a.action === "server.create") {
    const aType = "mode" in a ? a.targets.serverType : a.createInfo?.serverType
    const bType = b.createInfo?.serverType
    if (aType !== undefined && aType !== bType) return `the server type changed from ${aType} to ${bType ?? "none"}`
    const aLoc = "mode" in a ? a.targets.location : a.createInfo?.location
    const bLoc = b.createInfo?.location
    if (aLoc !== undefined && aLoc !== bLoc) return `the location changed from ${aLoc} to ${bLoc ?? "none"}`
    const aNoName = "mode" in a ? a.targets.bodyNoNameHmac : a.createInfo?.bodyNoNameHmac
    const bNoName = b.createInfo?.bodyNoNameHmac
    if (aNoName !== undefined && aNoName !== bNoName) return "the create request body changed"
  }
  return undefined
}
