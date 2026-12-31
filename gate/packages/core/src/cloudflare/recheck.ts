/**
 * The Cloudflare re-check and standing deny key (`../recheck.ts`), over an
 * action as the person signs it: its targets as text. The lookups read
 * Cloudflare's state, so the re-check compares what they read again: a
 * zone's name and account, a record's name and type before a write by id,
 * a Workers v2 Worker's name, and whether the code can read a secret.
 */
import { type RecheckRules, recheckDifferenceWith, standingDenyKeyWith } from "../recheck"
import type { CloudflareActionName } from "./actions"
import type { CloudflareCallAction } from "./lookup"

/** What the re-check compares in each action. */
export const cloudflareSignedKeys = ["account", "zoneId", "zone", "resource", "object", "upload", "key", "recordType", "before", "beforeType", "secretBindings"] as const
export type CloudflareSignedKey = (typeof cloudflareSignedKeys)[number]

/** A Cloudflare action as the person signed it. */
export interface CloudflareSignedAction {
  readonly action: CloudflareActionName
  readonly operation?: string
  readonly targets: Readonly<Partial<Record<CloudflareSignedKey, string>>>
}

/** The text of a target scro could not read. */
export const unknownText = "(unknown)"

/** A resource as one text: unknown, none, or the name. */
export const cloudflareResourceText = (resource: string | undefined): string => (resource === undefined ? unknownText : resource === "" ? "(none)" : resource)

export const cloudflareSignedAction = (action: CloudflareCallAction): CloudflareSignedAction => {
  const doubt = (kind: CloudflareCallAction["unknown"][number]) => action.unknown.includes(kind)
  const text = (value: string | undefined, kind?: CloudflareCallAction["unknown"][number]) =>
    kind !== undefined && doubt(kind) ? unknownText : value
  const targets: Partial<Record<CloudflareSignedKey, string>> = {}
  const set = (key: CloudflareSignedKey, value: string | undefined) => {
    if (value !== undefined) targets[key] = value
  }
  set("account", text(action.account, "account"))
  set("zoneId", action.zoneId)
  set("zone", text(action.zone, "zone"))
  targets.resource = cloudflareResourceText(action.resource)
  set("object", action.object)
  set("upload", action.upload)
  set("key", action.key)
  set("recordType", text(action.record?.type, "record"))
  set("before", action.before?.name === undefined ? undefined : `record/${action.before.name}`)
  set("beforeType", action.before?.type)
  if (action.worker !== undefined) targets.secretBindings = action.worker.secretBindings === undefined ? unknownText : String(action.worker.secretBindings)
  return { action: action.action, ...(action.operation === undefined ? {} : { operation: action.operation }), targets }
}

const describe = (action: CloudflareSignedAction): string => {
  const label = action.operation === undefined ? action.action : `${action.action}:${action.operation}`
  const targets = cloudflareSignedKeys.flatMap((k) => {
    const v = action.targets[k]
    return v === undefined ? [] : [`${k} ${v}`]
  })
  return [label, ...targets].join(" ")
}

export const cloudflareRecheckRules: RecheckRules<CloudflareSignedKey, CloudflareSignedAction> = {
  recheckedTargets: cloudflareSignedKeys,
  targetNouns: { zoneId: "zone id", upload: "upload id", recordType: "record type", before: "record before the write", beforeType: "record type before the write", secretBindings: "secret bindings" },
  describe,
  cannotRecheck: (described, keys) => `scro cannot re-check ${described}: it could not read its ${keys.join(", ")}`,
  standingDenyForm: (action) => action,
}

/** Why the call classified again now differs from what was signed, or `undefined` when it does not. */
export const cloudflareRecheckDifference = (signed: ReadonlyArray<CloudflareSignedAction>, fresh: ReadonlyArray<CloudflareCallAction>): string | undefined =>
  recheckDifferenceWith(
    cloudflareRecheckRules,
    signed,
    // Every lookup fills or fails its targets, so a fresh action leaves none unresolved for the generic check.
    fresh.map((action) => ({ ...cloudflareSignedAction(action), unresolved: [] })),
  )

export const cloudflareStandingDenyKey = (agentId: string, actions: ReadonlyArray<CloudflareSignedAction>): string =>
  standingDenyKeyWith(cloudflareRecheckRules, agentId, actions)
