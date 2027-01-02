/**
 * Cloudflare grants, over the generic bounds and spending of `../grant.ts`
 * (`docs/design/cloudflare.md` §8.4, §8.7).
 *
 * A grant's scope is the agent, the action, its width and the targets of
 * the action the person approved:
 *
 * - `exact`: the same operation on the same targets, every target the
 *   re-check compares (`cloudflareSignedKeys`);
 *   A grant of `r2.upload_part` has this width only, and pins the object and
 *   the upload id (§7.8): it covers the parts of one started upload.
 * - `anyOperation`: any operation of the same action on the same account,
 *   zone and resource (plus `recordType` on `dns.record_write` and
 *   `dns.record_delete`, where type-changing or renaming writes offer `exact`
 *   only, and a delete offers the zone's widths instead), such as every step
 *   of one `wrangler deploy` that deploys the Worker: the script upload, the
 *   triggers and the Workflows `PUT`. Offered only for an action that names a
 *   resource. On the steps of a deploy, a tail and a Worker's delete it may
 *   name several Workers (`takesSeveralWorkers`): the scope then holds them in
 *   `resources` and no `targets.resource`, so a build that does not know the
 *   member matches nothing with it. For the same actions but the delete, a
 *   bundle member's `targets.resource` may be `worker/<prefix>*`, which covers
 *   each Worker of the account whose name starts with the prefix
 *   (C-cloudflare-worker-prefix-grants). No approval page offers one.
 * - `recordPrefix` and `anyInZone`: DNS records of one type, security
 *   settings and rulesets, other zone settings, or DNS settings of one
 *   verified zone (`zone-widths.ts`). A bundle member of the last three at
 *   `anyOperation` that names no resource reaches as far, and may name its
 *   zone without the zone id (C-cloudflare-zone-settings-width).
 * - `anyResource`: for the four v1 data-plane actions (`d1.query`,
 *   `d1.write`, `kv.write`, `r2.object_write`), any non-excluded operation of
 *   the same action on any resource of the same kind (and R2 jurisdiction) in
 *   the pinned account: `d1/*`, `kv/*`, or `bucket/<jurisdiction>/*`. Never
 *   covers empty-resource creates (`resource === ""`) or
 *   `d1-time-travel-restore`.
 * - `modelFamily`: for `ai.invoke` model calls with a structural
 *   `@cf/<vendor>/<model>` or `@hf/<vendor>/<model>` prefix, any `ai.invoke`
 *   op on `model/@<ns>/<vendor>/*` in the pinned account.
 * - `anyModel`: for `ai.invoke` model calls (`resource.startsWith("model/")`),
 *   any `ai.invoke` op on any `model/*` in the pinned account. Never covers
 *   `/browser-rendering/*`, `/ai/websearch`, or unknown-resource calls.
 * - `teardown`: only the delete of the one D1 database the approved create makes.
 *   This module never covers a request with it: the gate process does, by the
 *   id it tracked (`../teardown.ts`).
 *
 * An action whose account, zone, resource or record is unknown gets no
 * grant: each such request needs its own approval. Doubt about the secret
 * bindings does not bar one, since no scope names them: the approval shows
 * the bindings scro could not read.
 */
import { Result, Schema } from "effect"
import { coveringGrantsWith, fitsCap, type GrantCap, GrantError, grantGroupContains, grantGroupMatches, GrantLimit, grantSchema, grantStatus, type GrantUse, groupOf } from "../grant"
import { canonicalJson } from "../intent"
import { type CloudflareActionName, cloudflareAnyResourceWidthCaps } from "./actions"
import { canonicalValues, isCanonicalSelection } from "../observed"
import type { Mode } from "../mode"
import { teardownCap, type TeardownCreate, teardownScopeIssue, type TeardownTarget, teardownUnmadeId, teardownWidth } from "../teardown"
import { cloudflareModelFamily } from "./ai-model"
import type { CloudflareCallAction } from "./lookup"
import { CloudflareActionNameSchema, type CloudflareDecision, evaluateCloudflare, cloudflareGrantCapFor, type CloudflarePolicy } from "./policy"
import { r2S3Actions } from "./r2-s3"
import { type CloudflareSignedKey, cloudflareSignedAction, cloudflareSignedKeys, unknownText } from "./recheck"
import {
  cloudflareWorkerPattern,
  cloudflareWorkerPrefixCovers,
  isCloudflareWorker,
  isCloudflareWorkerPrefix,
  readsAsCloudflarePattern,
  takesSeveralWorkers,
  takesWorkerPrefix,
} from "./workers"
import {
  cloudflareZoneWidths,
  isCloudflareZoneWidth,
  isDnsRecordAction,
  recordPrefixOf,
  zoneScopeOf,
  zoneWidthIssue,
  zoneWildcardContains,
  zoneWildcardCovers,
  zoneWildcardOf,
} from "./zone-widths"

export const cloudflareGrantWidths = ["exact", "anyOperation", ...cloudflareZoneWidths, "anyResource", "modelFamily", "anyModel", teardownWidth] as const
export const CloudflareGrantWidth = Schema.Literals(cloudflareGrantWidths)
export type CloudflareGrantWidth = typeof CloudflareGrantWidth.Type

const target = Schema.optionalKey(Schema.NonEmptyString)

export const CloudflareTargetsSchema = Schema.Struct({
  account: target,
  zoneId: target,
  zone: target,
  resource: target,
  object: target,
  upload: target,
  key: target,
  recordType: target,
  before: target,
  beforeType: target,
  secretBindings: target,
})
export type CloudflareTargets = typeof CloudflareTargetsSchema.Type

/** Whether `action` is a Workers AI model call with a verified `model/` resource target (never Browser Rendering, web search, or unknown). */
export const isCloudflareModelAction = (action: CloudflareCallAction): boolean =>
  action.action === "ai.invoke" &&
  action.resource !== undefined &&
  action.resource.startsWith("model/") &&
  !action.unknown.includes("resource")

const hasPinnedAccount = (action: CloudflareCallAction): boolean =>
  action.account !== undefined && action.account !== "" && !action.unknown.includes("account")

/** Operations excluded from `anyResource` even on an allowed action. */
export const anyResourceExcludedOperations: ReadonlySet<string> = new Set(["d1-time-travel-restore"])

/** Valid R2 jurisdiction token (matching `classify.ts` `jurisdictionOf`). */
const r2JurisdictionPattern = /^[a-z][a-z0-9-]{0,31}$/

/** Whether `action` is in the v1 `anyResource` allowlist. */
export const isCloudflareAnyResourceAction = (action: CloudflareActionName): boolean =>
  Object.hasOwn(cloudflareAnyResourceWidthCaps, action)

/**
 * The kind- and jurisdiction-pinned wildcard resource for an `anyResource`
 * grant on `(action, resource)`, or `undefined` when empty or mismatched.
 */
export const anyResourceTargetOf = (
  action: CloudflareActionName,
  resource: string | undefined,
): string | undefined => {
  if (resource === undefined || resource === "" || resource.endsWith("/*")) return undefined
  switch (action) {
    case "d1.query":
    case "d1.write":
      return resource.startsWith("d1/") && resource.length > "d1/".length ? "d1/*" : undefined
    case "kv.write":
      return resource.startsWith("kv/") && resource.length > "kv/".length ? "kv/*" : undefined
    case "r2.object_write": {
      if (!resource.startsWith("bucket/")) return undefined
      const rest = resource.slice("bucket/".length)
      const slash = rest.indexOf("/")
      if (slash <= 0 || slash === rest.length - 1) return undefined
      const jurisdiction = rest.slice(0, slash)
      return r2JurisdictionPattern.test(jurisdiction) ? `bucket/${jurisdiction}/*` : undefined
    }
    default:
      return undefined
  }
}

/** Whether `resource` is a valid wildcard shape for an `anyResource` grant on `action`. */
const isValidAnyResourceWildcard = (action: CloudflareActionName, resource: string | undefined): boolean => {
  if (resource === undefined) return false
  switch (action) {
    case "d1.query":
    case "d1.write":
      return resource === "d1/*"
    case "kv.write":
      return resource === "kv/*"
    case "r2.object_write": {
      const m = /^bucket\/([a-z][a-z0-9-]{0,31})\/\*$/.exec(resource)
      return m !== null
    }
    default:
      return false
  }
}

/** Whether an account or zone holds a `*`, which a grant never reads as a pattern there. */
const hasWildcardPlace = (at: { readonly account?: string | undefined; readonly zoneId?: string | undefined; readonly zone?: string | undefined }): boolean =>
  [at.account, at.zoneId, at.zone].some((v) => v?.includes("*") === true)

export const CloudflareGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: CloudflareActionNameSchema,
  width: CloudflareGrantWidth,
  /** The operation id, for `exact`. */
  operationId: Schema.optionalKey(Schema.NonEmptyString),
  /** For `teardown`: the action that deletes what the approved create made. */
  deletes: Schema.optionalKey(CloudflareActionNameSchema),
  targets: CloudflareTargetsSchema,
  /** Several Workers, in place of `targets.resource`: canonical, 2 to `maxSelectedValues`. */
  resources: Schema.optionalKey(Schema.Array(Schema.NonEmptyString)),
  limit: GrantLimit,
}).check(
  Schema.makeFilter((scope) => {
    const teardown = teardownScopeIssue(scope)
    if (teardown !== undefined) return teardown
    if (scope.width !== "exact" && scope.operationId !== undefined) {
      return `a ${scope.width} grant must omit operationId`
    }
    if ((scope.width === "exact" || scope.width === "anyOperation") && scope.targets.resource !== undefined && readsAsCloudflarePattern(scope.targets.resource)) {
      if (scope.width !== "anyOperation" || !takesWorkerPrefix(scope.action)) return `a ${scope.width} grant of ${scope.action} must not use a wildcard resource`
      if (!isCloudflareWorkerPrefix(scope.targets.resource)) return "a wildcard resource must be worker/<prefix>*, with one * at the end"
      if (scope.targets.account === undefined) return "a grant of a Worker name prefix must pin targets.account"
    }
    if (hasWildcardPlace(scope.targets)) {
      return "a grant names one account and one zone, with no wildcard"
    }
    const zoneIssue = zoneWidthIssue(scope)
    if (zoneIssue !== undefined) return zoneIssue
    if (scope.resources !== undefined) {
      if (scope.width !== "anyOperation" || !takesSeveralWorkers(scope.action)) return `a ${scope.width} grant of ${scope.action} cannot name several resources`
      if (scope.targets.resource !== undefined) return "a grant names targets.resource or resources, not both"
      if (scope.targets.account === undefined) return "a grant of several Workers must pin targets.account"
      if (!isCanonicalSelection(cloudflareWorkerPattern, scope.resources)) return "resources must be 2 to 16 distinct worker/<name> resources, sorted"
    }
    if (scope.width === "anyOperation" && isDnsRecordAction(scope.action) && scope.targets.recordType === undefined) {
      return `a ${scope.action} anyOperation grant must pin targets.recordType`
    }
    if (r2S3Actions.has(scope.action)) {
      if (scope.action !== "r2.upload_part") return `${scope.action} gets no grant`
      if (scope.width !== "exact") return "an r2.upload_part grant covers one upload, at width exact"
      const { account, resource, object, upload } = scope.targets
      if (account === undefined || resource === undefined || object === undefined || upload === undefined) {
        return "an r2.upload_part grant must pin targets.account, resource, object and upload"
      }
    }
    if (scope.width === "anyResource") {
      if (!isCloudflareAnyResourceAction(scope.action)) return `${scope.action} gets no anyResource grant`
      if (scope.targets.account === undefined) return "an anyResource grant must pin targets.account"
      if (!isValidAnyResourceWildcard(scope.action, scope.targets.resource)) {
        return `an anyResource grant for ${scope.action} must pin its kind wildcard resource`
      }
      if (
        scope.targets.zoneId !== undefined ||
        scope.targets.zone !== undefined ||
        scope.targets.object !== undefined ||
        scope.targets.upload !== undefined ||
        scope.targets.key !== undefined ||
        scope.targets.recordType !== undefined ||
        scope.targets.before !== undefined ||
        scope.targets.beforeType !== undefined ||
        scope.targets.secretBindings !== undefined
      ) {
        return "an anyResource grant must pin only targets.account and targets.resource"
      }
    }
    if (scope.width === "modelFamily") {
      if (scope.action !== "ai.invoke") return `${scope.action} gets no modelFamily grant`
      if (scope.targets.account === undefined) return "a modelFamily grant must pin targets.account"
      if (scope.targets.resource === undefined || !scope.targets.resource.startsWith("model/") || !scope.targets.resource.endsWith("/*")) {
        return "a modelFamily grant must scope targets.resource to model/<namespace>/*"
      }
      if (cloudflareModelFamily(`${scope.targets.resource.slice(0, -1)}probe`) !== scope.targets.resource) {
        return "a modelFamily grant must name a valid structural model family prefix"
      }
    }
    if (scope.width === "anyModel") {
      if (scope.action !== "ai.invoke") return `${scope.action} gets no anyModel grant`
      if (scope.targets.account === undefined) return "an anyModel grant must pin targets.account"
      if (scope.targets.resource !== undefined) return "an anyModel grant must omit targets.resource"
    }
    return undefined
  }),
)
export type CloudflareGrantScope = typeof CloudflareGrantScope.Type

export const CloudflareGrant = grantSchema(CloudflareGrantScope)
export type CloudflareGrant = typeof CloudflareGrant.Type

/** The targets `anyOperation` keeps. */
const anyOperationKeys: ReadonlyArray<CloudflareSignedKey> = ["account", "zoneId", "zone", "resource"]

/** The single effective DNS record type of a DNS write or delete, or `undefined` when absent or changing type. */
const singleDnsRecordType = (action: CloudflareCallAction): string | undefined => {
  const afterType = action.record?.type
  const beforeType = action.before?.type
  const types = [...new Set([afterType ?? beforeType, beforeType].filter((t): t is string => t !== undefined && t !== ""))]
  return types.length === 1 ? types[0] : undefined
}

/** Whether a DNS write renames an existing record to another name, touching two record names. */
const renamesDnsRecord = (action: CloudflareCallAction): boolean =>
  action.before?.name !== undefined && `record/${action.before.name}` !== action.resource

/** Account-level Worker routes and custom domains (`PUT …/routes`, `POST …/domains/changeset`, `PUT …/domains/records`, `PUT …/workers/domains`) name the Worker on an account path with no zone in the URL, so a grant pinned to the account and the Worker is still valid. Its scope also holds `zone: "(unknown)"`. */
export const isAccountWorkerRoute = (action: CloudflareCallAction): boolean =>
  action.action === "worker.route_write" &&
  action.zoneId === undefined &&
  action.account !== undefined &&
  action.resource !== undefined &&
  action.resource.startsWith("worker/")

/** Why `action` gets no grant, or `undefined` when it can. The cap is checked apart. */
export const cloudflareGrantIssue = (action: CloudflareCallAction): string | undefined =>
  action.resource === undefined ||
  action.unknown.some((k) => k !== "secretBindings" && !(k === "zone" && isAccountWorkerRoute(action)))
    ? `${action.action} names a target scro cannot read, so it gets no grant`
    : action.lookupFailed !== undefined
      ? `${action.action} needs a lookup that failed, so it gets no grant`
      : readsAsCloudflarePattern(action.resource) || hasWildcardPlace(action)
        ? `${action.action} names a target with a *, which a grant would read as a pattern, so it gets no grant`
        : undefined

const pinnedAccount = (action: CloudflareCallAction): string | undefined =>
  action.lookupFailed === undefined && action.unknown.length === 0 && action.account !== "" ? action.account : undefined

/** A D1 database create, whose one new database a teardown grant may delete; `undefined` for any other request. */
export const cloudflareTeardownCreate = (action: CloudflareCallAction): TeardownCreate<"d1.delete"> | undefined => {
  const partition = pinnedAccount(action)
  return action.action !== "d1.write" || action.operationId !== "d1-create-database" || partition === undefined
    ? undefined
    : { kind: "d1", noun: "database", deletes: "d1.delete", partition, idPath: ["result", "uuid"] }
}

/** The one D1 database a delete names; `undefined` for any other request. */
export const cloudflareTeardownTarget = (action: CloudflareCallAction): TeardownTarget | undefined => {
  const partition = pinnedAccount(action)
  if (action.action !== "d1.delete" || action.operationId !== "d1-delete-database" || partition === undefined) return undefined
  const id = /^d1\/([^/]+)$/.exec(action.resource ?? "")?.[1]
  return id === undefined ? undefined : { kind: "d1", partition, id }
}

/** What the policy decides on the delete of what the create in `action` will make; `deny` for any other request. */
export const cloudflareTeardownMode = (policy: CloudflarePolicy, agentId: string, action: CloudflareCallAction): Mode => {
  const create = cloudflareTeardownCreate(action)
  return create === undefined
    ? "deny"
    : evaluateCloudflare(policy, { agentId, actions: [{ ...action, action: create.deletes, operationId: "d1-delete-database", resource: `d1/${teardownUnmadeId}` }] }).mode
}

/** The cap in force for a grant of `action` at `width`: a teardown grant takes the delete's. */
export const cloudflareWidthCapFor = (policy: Pick<CloudflarePolicy, "grantCaps">, action: CloudflareCallAction, width: CloudflareGrantWidth): GrantCap => {
  if (width !== teardownWidth) return cloudflareGrantCapFor(policy, action.action, width)
  if (cloudflareGrantCapFor(policy, action.action) === "none") return "none"
  const create = cloudflareTeardownCreate(action)
  return create === undefined ? "none" : teardownCap(cloudflareGrantCapFor(policy, create.deletes))
}

/** The cap in force for a grant of `scope`, at the width it stands for (`zoneScopeOf`). */
export const cloudflareScopeCapFor = (policy: Pick<CloudflarePolicy, "grantCaps">, scope: CloudflareGrantScope): GrantCap =>
  cloudflareGrantCapFor(policy, scope.action, zoneScopeOf(scope).width)

/** Whether scro read the account and the zone `action` acts in. */
const hasVerifiedZone = (action: CloudflareCallAction): boolean =>
  hasPinnedAccount(action) && action.zoneId !== undefined && action.zoneId !== "" && action.zone !== undefined && action.zone !== "" && !action.unknown.includes("zone")

/** The zone widths offered for `action`, narrowest first. */
const zoneWidthsFor = (action: CloudflareCallAction): ReadonlyArray<CloudflareGrantWidth> => {
  if (!hasVerifiedZone(action) || zoneWildcardOf(action.action, action.resource) === undefined) return []
  return isDnsRecordAction(action.action) && recordPrefixOf(action.resource, action.zone) !== undefined ? ["recordPrefix", "anyInZone"] : ["anyInZone"]
}

/** The widths offered for `action`: `exact` always, `anyOperation` when it names a resource (but on a DNS delete, where it would reach only the same record again), the zone widths on DNS records, security settings, rulesets, other zone settings and DNS settings of a verified zone, `anyResource` for allowed data-plane actions with a pinned account and valid target, plus `modelFamily`/`anyModel` on `ai.invoke` model calls with a pinned account. */
export const cloudflareGrantWidthsFor = (action: CloudflareCallAction): ReadonlyArray<CloudflareGrantWidth> => {
  if (cloudflareGrantIssue(action) !== undefined) return []
  const teardown: ReadonlyArray<CloudflareGrantWidth> = cloudflareTeardownCreate(action) === undefined ? [] : [teardownWidth]
  if (r2S3Actions.has(action.action)) return action.action === "r2.upload_part" ? ["exact"] : []
  if (action.resource === "") return ["exact", ...zoneWidthsFor(action), ...teardown]
  if (isDnsRecordAction(action.action)) {
    if (singleDnsRecordType(action) === undefined || renamesDnsRecord(action)) return ["exact"]
    return ["exact", ...(action.action === "dns.record_delete" ? [] : ["anyOperation" as const]), ...zoneWidthsFor(action)]
  }
  if (isCloudflareModelAction(action) && hasPinnedAccount(action)) {
    const family = cloudflareModelFamily(action.resource)
    return family === undefined ? ["exact", "anyOperation", "anyModel"] : ["exact", "anyOperation", "modelFamily", "anyModel"]
  }
  if (
    isCloudflareAnyResourceAction(action.action) &&
    !anyResourceExcludedOperations.has(action.operationId) &&
    hasPinnedAccount(action) &&
    anyResourceTargetOf(action.action, action.resource) !== undefined
  ) {
    return ["exact", "anyOperation", "anyResource"]
  }
  return ["exact", "anyOperation", ...zoneWidthsFor(action), ...teardown]
}

/**
 * Whether a grant at `width` may cover `action`. A grant bundle may hold a DNS
 * delete at `anyOperation`, and a record prefix other than the one scro
 * proposes for the request's name.
 */
const takesWidth = (action: CloudflareCallAction, width: CloudflareGrantWidth): boolean => {
  if (!isDnsRecordAction(action.action) || (width !== "anyOperation" && width !== "recordPrefix")) return cloudflareGrantWidthsFor(action).includes(width)
  const single = cloudflareGrantIssue(action) === undefined && singleDnsRecordType(action) !== undefined && !renamesDnsRecord(action)
  return single && (width === "anyOperation" || hasVerifiedZone(action))
}

const targetsAt = (action: CloudflareCallAction, width: CloudflareGrantWidth): CloudflareTargets => {
  const signed = cloudflareSignedAction(action).targets
  const out: Partial<Record<CloudflareSignedKey, string>> = {}
  if (width === "anyResource") {
    const wildcard = anyResourceTargetOf(action.action, action.resource)
    if (signed.account !== undefined && signed.account !== "") out.account = signed.account
    if (wildcard !== undefined) out.resource = wildcard
    return out
  }
  if (width === "modelFamily") {
    const family = cloudflareModelFamily(action.resource)
    for (const k of anyOperationKeys) {
      if (k === "resource") {
        if (family !== undefined) out.resource = family
        continue
      }
      const v = signed[k]
      if (v !== undefined && v !== "") out[k] = v
    }
    return out
  }
  if (width === "anyModel") {
    for (const k of anyOperationKeys) {
      if (k === "resource") continue
      const v = signed[k]
      if (v !== undefined && v !== "") out[k] = v
    }
    return out
  }
  for (const k of width === "exact" || width === teardownWidth ? cloudflareSignedKeys : anyOperationKeys) {
    const v = signed[k]
    if (v !== undefined && v !== "") out[k] = v
  }
  if (isCloudflareZoneWidth(width)) {
    delete out.resource
    const wildcard = width === "recordPrefix" ? recordPrefixOf(action.resource, action.zone) : zoneWildcardOf(action.action, action.resource)
    if (wildcard !== undefined) out.resource = wildcard
  }
  if ((width === "anyOperation" || isCloudflareZoneWidth(width)) && isDnsRecordAction(action.action)) {
    const rt = singleDnsRecordType(action)
    if (rt !== undefined) out.recordType = rt
  }
  return out
}

/** The resources a scope names: its set, or its one. */
export const cloudflareScopeResources = (scope: Pick<CloudflareGrantScope, "resources" | "targets">): ReadonlyArray<string> =>
  scope.resources ?? (scope.targets.resource === undefined ? [] : [scope.targets.resource])

/** Whether a grant of `action` may name other Workers of its account beside its own. */
export const cloudflareTakesSeveral = (action: CloudflareCallAction): boolean =>
  takesSeveralWorkers(action.action) &&
  isCloudflareWorker(action.resource) &&
  hasPinnedAccount(action) &&
  cloudflareGrantWidthsFor(action).includes("anyOperation")

/**
 * The Workers a scope for `action` holds when the person picked `selected`
 * beside its own: canonical, the request's own always one; `undefined` for a
 * grant of the one resource.
 */
const severalOf = (action: CloudflareCallAction, width: CloudflareGrantWidth, selected: ReadonlyArray<string>): ReadonlyArray<string> | undefined => {
  if (width !== "anyOperation" || action.resource === undefined || !cloudflareTakesSeveral(action)) return undefined
  const all = canonicalValues(cloudflareWorkerPattern, [action.resource, ...selected])
  return all.length < 2 ? undefined : all
}

/** The scope the approval page offers at `width`, with no policy check; `undefined` when the action gets no grant there. */
export const cloudflareGrantScopeOf = (options: {
  readonly agentId: string
  readonly groupId?: string | undefined
  readonly action: CloudflareCallAction
  readonly width: CloudflareGrantWidth
  readonly limit: GrantLimit
  /** The Workers picked beside the request's own. */
  readonly selected?: ReadonlyArray<string> | undefined
}): CloudflareGrantScope | undefined => {
  const { agentId, groupId, action, width, limit } = options
  if (!cloudflareGrantWidthsFor(action).includes(width)) return undefined
  const deletes = width === teardownWidth ? cloudflareTeardownCreate(action)?.deletes : undefined
  const resources = severalOf(action, width, options.selected ?? [])
  const { resource, ...others } = targetsAt(action, width)
  return {
    agentId,
    ...(groupId === undefined ? {} : { groupId }),
    action: action.action,
    width,
    ...(width === "exact" ? { operationId: action.operationId } : {}),
    ...(deletes === undefined ? {} : { deletes }),
    targets: resources === undefined && resource !== undefined ? { ...others, resource } : others,
    ...(resources === undefined ? {} : { resources }),
    limit,
  }
}

/** A grant scope for an approved action at `width`, checked against the policy: a per-width cap, a limit under it, and an action that gets a grant there. */
export const cloudflareGrantScopeFor = (
  policy: Pick<CloudflarePolicy, "grantCaps">,
  options: {
    readonly agentId: string
    readonly groupId?: string | undefined
    readonly action: CloudflareCallAction
    readonly width: CloudflareGrantWidth
    readonly limit: GrantLimit
    readonly selected?: ReadonlyArray<string> | undefined
  },
): Result.Result<CloudflareGrantScope, GrantError> => {
  const { action, width, limit } = options
  const cap = cloudflareWidthCapFor(policy, action, width)
  if (cap === "none") return Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted at ${width}` }))
  const issue = cloudflareGrantIssue(action)
  if (issue !== undefined) return Result.fail(new GrantError({ reason: "not-grantable", message: issue }))
  if (!fitsCap(limit, cap)) {
    return Result.fail(new GrantError({ reason: "cap-exceeded", message: `${action.action} grants at width ${width} are capped at ${cap.minutes} min and ${cap.uses} uses` }))
  }
  const scope = cloudflareGrantScopeOf(options)
  return scope === undefined
    ? Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted at ${width}` }))
    : Result.succeed(scope)
}

/**
 * The grant the person signed: a scope whose canonical text equals what
 * `cloudflareGrantScopeFor` builds for its width and limit. Of several
 * Workers, each but the request's own must be one of `known`: the ones the
 * approval page could offer.
 */
export const checkedCloudflareGrant = (
  policy: Pick<CloudflarePolicy, "grantCaps">,
  options: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: CloudflareCallAction; readonly known?: ReadonlyArray<string> | undefined },
  scope: CloudflareGrantScope,
  signedText: string,
): Result.Result<CloudflareGrantScope, GrantError> => {
  if (scope.groupId !== undefined && scope.groupId !== groupOf(options.instanceId)) {
    return Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant names another session or group" }))
  }
  const selected = scope.resources?.filter((r) => r !== options.action.resource)
  if (selected?.some((r) => options.known?.includes(r) !== true) === true) {
    return Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant names a Worker scro has not seen on this account" }))
  }
  return Result.flatMap(cloudflareGrantScopeFor(policy, { ...options, groupId: scope.groupId, width: scope.width, limit: scope.limit, selected }), (expected) =>
    Result.getOrUndefined(canonicalJson(expected)) === signedText
      ? Result.succeed(expected)
      : Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant is not one the policy in force offers for this approval" })),
  )
}

/**
 * Whether a grant of `action` on `held` names its zone by name only, as a
 * bundle member of a Worker route or custom domain may: the zone lookup reads
 * the name and the account. Every other action needs the zone id, since an
 * account may hold internal zones with the name of its public one, whose DNS
 * records a name cannot tell apart. A scope that covers the zone's settings
 * may name it by name too (`byName`): it covers them on every zone of that
 * name in the account.
 */
const namesZoneOnly = (action: CloudflareActionName, held: CloudflareTargets, byName: boolean): boolean =>
  (action === "worker.route_write" || byName) && held.zoneId === undefined && held.zone !== undefined && held.zone !== unknownText && held.account !== undefined

const sameKeys = (action: CloudflareActionName, keys: ReadonlyArray<CloudflareSignedKey>, held: CloudflareTargets, asked: CloudflareTargets, byName = false): boolean =>
  keys.every((k) => held[k] === asked[k] || (k === "zoneId" && namesZoneOnly(action, held, byName) && asked.zoneId !== undefined))

const sameTargets = (action: CloudflareActionName, held: CloudflareTargets, asked: CloudflareTargets): boolean => sameKeys(action, cloudflareSignedKeys, held, asked)

/** Whether a scope's resources cover `resource`: one is it, or is a prefix of its name. */
const resourcesCover = (held: ReadonlyArray<string>, resource: string): boolean =>
  held.some((h) => h === resource || cloudflareWorkerPrefixCovers(h, resource))

/** Whether the targets a scope keeps are those of a request: of several Workers or a name prefix, the request's is one. */
const scopeTargetsCover = (signed: CloudflareGrantScope, action: CloudflareCallAction): boolean => {
  const scope = zoneScopeOf(signed)
  const asked = targetsAt(action, scope.width)
  if (isCloudflareZoneWidth(scope.width)) {
    const { resource: _, ...others } = asked
    const { resource: wildcard, ...held } = scope.targets
    return zoneWildcardCovers(scope.action, wildcard, action.resource, scope.targets.zone) && sameKeys(scope.action, cloudflareSignedKeys, held, others, !isDnsRecordAction(scope.action))
  }
  if (scope.resources === undefined && !isCloudflareWorkerPrefix(scope.targets.resource)) return sameTargets(scope.action, scope.targets, asked)
  const { resource, ...others } = asked
  const { resource: _, ...held } = scope.targets
  return isCloudflareWorker(resource) && resourcesCover(cloudflareScopeResources(scope), resource) && sameTargets(scope.action, held, others)
}

/** Whether an active grant covers one action: same agent and action, the operation and targets its width keeps, within the policy's per-width cap. */
export const cloudflareGrantCovers = (
  policy: Pick<CloudflarePolicy, "grantCaps">,
  grant: CloudflareGrant,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: CloudflareCallAction; readonly now: number },
): boolean => {
  const { scope } = grant
  const { action } = request
  if (scope.width === teardownWidth) return false
  if ((scope.width === "modelFamily" || scope.width === "anyModel") && !isCloudflareModelAction(action)) return false
  return (
    grantStatus(grant, request.now) === "active" &&
    fitsCap(scope.limit, cloudflareScopeCapFor(policy, scope)) &&
    scope.agentId.toLowerCase() === request.agentId.toLowerCase() &&
    grantGroupMatches(scope.groupId, request.instanceId) &&
    scope.action === action.action &&
    takesWidth(action, zoneScopeOf(scope).width) &&
    (scope.width !== "exact" || scope.operationId === action.operationId) &&
    scopeTargetsCover(scope, action)
  )
}

export const coveringCloudflareGrants = (
  policy: Pick<CloudflarePolicy, "grantCaps">,
  decision: CloudflareDecision,
  grants: ReadonlyArray<CloudflareGrant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number },
): ReadonlyArray<GrantUse> | undefined =>
  coveringGrantsWith((grant: CloudflareGrant, action: CloudflareCallAction) => cloudflareGrantCovers(policy, grant, { ...request, action }), decision, grants)

const sameNonResourceKeys = (outer: CloudflareGrantScope, inner: CloudflareGrantScope, byName = false): boolean =>
  sameKeys(outer.action, anyOperationKeys.filter((k) => k !== "resource"), outer.targets, inner.targets, byName)

/** Whether a DNS scope `inner` stays on records of `outer`'s one type, and an `exact` one renames none. */
const sameRecordType = (outer: CloudflareGrantScope, inner: CloudflareGrantScope): boolean => {
  const outerType = outer.targets.recordType
  if (outerType === undefined) return false
  if (inner.width !== "exact") return inner.targets.recordType === outerType
  const innerAfter = inner.targets.recordType ?? inner.targets.beforeType
  const innerBefore = inner.targets.beforeType ?? inner.targets.recordType
  return innerAfter === outerType && innerBefore === outerType && (inner.targets.before === undefined || inner.targets.before === inner.targets.resource)
}

/** Whether `outer` covers every request `inner` covers, for the same agent and action. */
export const cloudflareGrantContains = (outerSigned: CloudflareGrantScope, innerSigned: CloudflareGrantScope): boolean => {
  const outer = zoneScopeOf(outerSigned)
  const inner = zoneScopeOf(innerSigned)
  if (
    outer.agentId.toLowerCase() !== inner.agentId.toLowerCase() ||
    !grantGroupContains(outer.groupId, inner.groupId) ||
    outer.action !== inner.action ||
    outer.width === teardownWidth ||
    inner.width === teardownWidth
  ) {
    return false
  }
  if (outer.width === "anyResource") {
    if (outer.targets.account === undefined || outer.targets.account !== inner.targets.account) return false
    if (outer.targets.resource === undefined || !isValidAnyResourceWildcard(outer.action, outer.targets.resource)) return false
    if (inner.operationId !== undefined && anyResourceExcludedOperations.has(inner.operationId)) return false
    if (inner.width === "anyResource") return inner.targets.resource === outer.targets.resource
    if (inner.width !== "exact" && inner.width !== "anyOperation") return false
    const prefix = outer.targets.resource.slice(0, -1)
    return (
      inner.targets.resource !== undefined &&
      inner.targets.resource.startsWith(prefix) &&
      inner.targets.resource.length > prefix.length &&
      !inner.targets.resource.endsWith("/*")
    )
  }
  if (isCloudflareZoneWidth(outer.width)) {
    if (!sameNonResourceKeys(outer, inner, !isDnsRecordAction(outer.action))) return false
    if (isDnsRecordAction(outer.action) && !sameRecordType(outer, inner)) return false
    if (isCloudflareZoneWidth(inner.width)) return zoneWildcardContains(outer.targets.resource, inner.targets.resource)
    return (inner.width === "exact" || inner.width === "anyOperation") && zoneWildcardCovers(outer.action, outer.targets.resource, inner.targets.resource, outer.targets.zone)
  }
  if (outer.width === "anyModel") {
    if (!sameNonResourceKeys(outer, inner)) return false
    return inner.width === "anyModel" || (inner.targets.resource?.startsWith("model/") ?? false)
  }
  if (outer.width === "modelFamily") {
    if (!sameNonResourceKeys(outer, inner)) return false
    if (inner.width === "anyModel") return false
    if (inner.width === "modelFamily") return outer.targets.resource === inner.targets.resource
    return outer.targets.resource !== undefined && cloudflareModelFamily(inner.targets.resource) === outer.targets.resource
  }
  if (outer.width === "anyOperation") {
    if (inner.width !== "anyOperation" && inner.width !== "exact") return false
    if (!sameNonResourceKeys(outer, inner)) return false
    const covered = cloudflareScopeResources(outer)
    const asked = cloudflareScopeResources(inner)
    if (covered.length === 0 ? asked.length > 0 : asked.length === 0 || !asked.every((r) => resourcesCover(covered, r))) return false
    return !isDnsRecordAction(outer.action) || sameRecordType(outer, inner)
  }
  return inner.width === "exact" && outer.operationId === inner.operationId && sameTargets(outer.action, outer.targets, inner.targets)
}
