/**
 * The grant widths that reach several targets of one zone
 * (C-cloudflare-zone-widths):
 *
 * - `recordPrefix`: DNS records of one type whose name starts with a prefix,
 *   as `record/<prefix>*`. Never the zone's own name, whatever the prefix.
 * - `anyInZone`: every DNS record of one type (`record/*`); on
 *   `security.write`, every zone setting that is `security.write` and every
 *   ruleset with its phases, rules and versions (`*`), or only the one kind
 *   (`setting/*`, `ruleset*`); every other zone setting (`setting/*`) on
 *   `zone.settings_write`; every DNS setting (`*`) on `dns.settings_write`.
 *
 * A scope at either width pins the account, the zone id and the zone's name.
 * A bundle member at `anyOperation` that leaves `targets.resource` out reaches
 * as far as `anyInZone` on `zoneWideActions`, and on no other action
 * (`zoneScopeOf`).
 */
import { globMatches, sampleGlobCells } from "../pattern"
import { actionPatternMatches } from "../policy"
import type { CloudflareActionName } from "./actions"
import type { CloudflareTargets } from "./grant"
import { cloudflareOtherAction, type CloudflarePolicy } from "./policy"
import { unknownText } from "./recheck"

/** The members of a grant scope the zone widths read. */
interface ZoneScope {
  readonly action: CloudflareActionName
  readonly width: string
  readonly targets: CloudflareTargets
}

export const cloudflareZoneWidths = ["recordPrefix", "anyInZone"] as const
export type CloudflareZoneWidth = (typeof cloudflareZoneWidths)[number]

export const isCloudflareZoneWidth = (width: string): width is CloudflareZoneWidth => width === "recordPrefix" || width === "anyInZone"

/** The wildcards an `anyInZone` scope of each action but the DNS record ones may name, the widest first: what an approval offers, and what a scope without a resource stands for. */
const zoneWideActions: Readonly<Partial<Record<CloudflareActionName, readonly [string, ...ReadonlyArray<string>]>>> = {
  "security.write": ["*", "setting/*", "ruleset*"],
  "zone.settings_write": ["setting/*"],
  "dns.settings_write": ["*"],
}

export const isDnsRecordAction = (action: CloudflareActionName): boolean => action === "dns.record_write" || action === "dns.record_delete"

/** `record/<prefix>*`, with at least one character of the name before the `*`. */
const recordPrefixPattern = /^record\/[a-z0-9_][a-z0-9_.-]{0,251}\*$/
/** A record a prefix may cover: a name in the letters DNS gives it, so never a wildcard record. */
const plainRecordPattern = /^record\/[a-z0-9_][a-z0-9_.-]*$/
const settingPattern = /^setting\/[^/*]+$/
const rulesetPattern = /^ruleset(?:-phase|-rule|-version)?\/[^*]+$/
/** A target the operation does not name, as a request holds it and as a scope does. */
const isNoResource = (resource: string): boolean => resource === "" || resource === "(none)"

/** Whether the one target `resource` is of a kind the wildcard `held` of `action` covers. */
const kindCovers = (action: CloudflareActionName, held: string, resource: string): boolean => {
  if (zoneWideActions[action]?.includes(held) !== true) return false
  // Every DNS setting is the zone's own: its operations name no resource.
  if (action === "dns.settings_write") return isNoResource(resource)
  return (held !== "ruleset*" && settingPattern.test(resource)) || (held !== "setting/*" && rulesetPattern.test(resource))
}

/** The wildcard an `anyInZone` grant of `action` on `resource` holds; `undefined` when it gets none. */
export const zoneWildcardOf = (action: CloudflareActionName, resource: string | undefined): string | undefined => {
  if (resource === undefined) return undefined
  if (isDnsRecordAction(action)) return resource.startsWith("record/") && resource.length > "record/".length ? "record/*" : undefined
  const widest = zoneWideActions[action]?.[0]
  return widest !== undefined && kindCovers(action, widest, resource) ? widest : undefined
}

/**
 * The prefix scro proposes for the record `resource` of `zone`, cut in its
 * first label: at the last `-` (`pr-` for `pr-12.example.com`), or after the
 * whole label when it starts with `_` (`_acme-challenge.` for
 * `_acme-challenge.app.example.com`). `undefined` for any other name.
 */
export const recordPrefixOf = (resource: string | undefined, zone: string | undefined): string | undefined => {
  if (resource === undefined || zone === undefined || !plainRecordPattern.test(resource) || !resource.endsWith(`.${zone}`)) return undefined
  const [label = ""] = resource.slice("record/".length, -(zone.length + 1)).split(".")
  const cut = label.lastIndexOf("-")
  const prefix = label.startsWith("_") ? (label.length > 1 ? `${label}.` : "") : cut > 0 ? label.slice(0, cut + 1) : ""
  return prefix === "" ? undefined : `record/${prefix}*`
}

/** Whether the wildcard `held` of a scope on `zone` covers the one target `resource`. */
export const zoneWildcardCovers = (action: CloudflareActionName, held: string | undefined, resource: string | undefined, zone: string | undefined): boolean => {
  if (held === undefined || resource === undefined || zone === undefined) return false
  if (recordPrefixPattern.test(held)) {
    return isDnsRecordAction(action) && plainRecordPattern.test(resource) && resource.endsWith(`.${zone}`) && globMatches(held, resource)
  }
  if (resource.endsWith("*")) return false
  return isDnsRecordAction(action) ? zoneWildcardOf(action, resource) === held : kindCovers(action, held, resource)
}

/** Whether every target the wildcard `inner` covers, `outer` covers too, for two scopes of one action. */
export const zoneWildcardContains = (outer: string | undefined, inner: string | undefined): boolean =>
  outer !== undefined && inner !== undefined && (outer === inner || outer === "*" || (recordPrefixPattern.test(inner) && (outer === "record/*" || recordPrefixPattern.test(outer)) && globMatches(outer, inner)))

const pinned = (value: string | undefined): boolean => value !== undefined && value !== "" && value !== unknownText && value !== "(none)" && !value.includes("*")

/**
 * The scope `scope` stands for: on an action of `zoneWideActions`, one at
 * `anyOperation` that pins an account and a zone and nothing else reaches
 * what the widest `anyInZone` scope of its action does, and takes that width's
 * cap. Any other scope is itself.
 */
export const zoneScopeOf = <S extends ZoneScope & { readonly resources?: ReadonlyArray<string> | undefined }>(
  scope: S,
): Omit<S, "width" | "targets"> & { readonly width: S["width"] | "anyInZone"; readonly targets: CloudflareTargets } => {
  const { action, width, targets, resources } = scope
  const widest = zoneWideActions[action]?.[0]
  return widest === undefined ||
    width !== "anyOperation" ||
    Object.keys(targets).some((key) => !zoneKeys.has(key)) ||
    resources !== undefined ||
    !pinned(targets.account) ||
    !pinned(targets.zone) ||
    (targets.zoneId !== undefined && !pinned(targets.zoneId))
    ? scope
    : { ...scope, width: "anyInZone", targets: { ...targets, resource: widest } }
}

/** The targets a scope without a resource may name; with any other it covers no request. */
const zoneKeys: ReadonlySet<string> = new Set(["account", "zoneId", "zone"])

const pinnedKeys: ReadonlySet<string> = new Set(["account", "zoneId", "zone", "resource", "recordType"])

/** Why a scope at a zone width is malformed; `undefined` when it is not, or has another width. */
export const zoneWidthIssue = (scope: ZoneScope): string | undefined => {
  const { action, width, targets } = scope
  if (!isCloudflareZoneWidth(width)) return undefined
  const dns = isDnsRecordAction(action)
  const wildcards = dns ? ["record/*"] : zoneWideActions[action]
  if (wildcards === undefined || (width === "recordPrefix" && !dns)) return `${action} gets no ${width} grant`
  if (!pinned(targets.account) || !pinned(targets.zoneId) || !pinned(targets.zone)) return `a ${width} grant must pin targets.account, zoneId and zone`
  if (dns ? !pinned(targets.recordType) : targets.recordType !== undefined) return dns ? `a ${width} grant of ${action} must pin targets.recordType` : `a ${width} grant of ${action} has no targets.recordType`
  if (Object.keys(targets).some((key) => !pinnedKeys.has(key))) return `a ${width} grant must pin only targets.account, zoneId, zone, resource and, on DNS records, recordType`
  const resource = targets.resource ?? ""
  if (width === "recordPrefix") return recordPrefixPattern.test(resource) ? undefined : "a recordPrefix grant must name record/<prefix>*, with one * at the end"
  return wildcards.includes(resource) ? undefined : `an anyInZone grant of ${action} must name ${wildcards.join(" or ")}`
}

/** Whether `resource` names one record that is not in `zone`. */
const namesRecordOutside = (resource: string, zone: string | undefined): boolean => resource.startsWith("record/") && resource !== `record/${zone}` && !resource.endsWith(`.${zone}`)

/**
 * Targets that stand for every one a zone-width scope covers: `policy`
 * decides each other as it decides one of these. `undefined` when no sample
 * can be told apart from the policy's rules.
 */
export const cloudflareZoneWidthSamples = (policy: Pick<CloudflarePolicy, "rules">, scope: Pick<ZoneScope, "action" | "targets">): ReadonlyArray<string> | undefined => {
  const { resource: held, zone } = scope.targets
  if (held === undefined) return undefined
  // No rule tells two DNS settings apart: none of their operations names a resource.
  if (scope.action === "dns.settings_write") return held === "*" ? ["(none)"] : undefined
  const coveredExact = (resource: string): boolean => !namesRecordOutside(resource, zone) && zoneWildcardCovers(scope.action, held, resource, zone)
  const samplesOf = (kind: string): ReadonlyArray<string> | undefined => {
    const narrower = policy.rules.flatMap(({ action, resource }) =>
      resource !== undefined && actionPatternMatches(cloudflareOtherAction, action, scope.action, undefined) && globMatches(kind, resource) ? [resource] : [],
    )
    const samples = sampleGlobCells([kind, ...narrower])?.flatMap((cell) =>
      cell.isOther === true || (!cell.label.endsWith("*") && !coveredExact(cell.label)) ? [] : [cell.value],
    )
    return samples === undefined || samples.length === 0 ? undefined : samples
  }
  const samples = (held === "*" ? ["setting/*", "ruleset*"] : [held]).map(samplesOf)
  return samples.some((s) => s === undefined) ? undefined : samples.flatMap((s) => s ?? [])
}

/** What a zone-width scope covers, as the target of a sentence: `any DNS setting in zone example.com`. */
export const zoneWidthTarget = (scope: Pick<ZoneScope, "action" | "targets">): string => {
  const { resource = "", zone = unknownText, zoneId, account = unknownText, recordType } = scope.targets
  const place = zoneId === undefined ? `every zone named ${zone} in account ${account}` : `zone ${zone}`
  const ofType = recordType === undefined ? "" : ` of type ${recordType}`
  if (scope.action === "zone.settings_write") return `any zone setting in ${place}`
  if (scope.action === "dns.settings_write") return `any DNS setting in ${place}`
  if (resource === "*") return `every security setting and ruleset in ${place}`
  if (resource === "setting/*") return `any security setting in zone ${zone}`
  if (resource === "ruleset*") return `any ruleset in zone ${zone}`
  if (resource === "record/*") return `any DNS record in zone ${zone}${ofType}`
  return `any DNS name starting with ${resource.slice("record/".length, -1)} (${zone})${ofType}`
}
