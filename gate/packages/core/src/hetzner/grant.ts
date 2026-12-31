/**
 * Hetzner Cloud grants, over the generic bounds and spending of `../grant.ts`.
 *
 * Widths:
 * - `server`: exact server name (`server.create` pinning full body HMAC, or
 *   `server.delete` by name). Because server names are unique per project and
 *   reusable after a delete, a delete grant by name covers a re-created server
 *   with a new integer id. A failed lookup gets no grant.
 * - `namePrefix`: `server.create` for names matching a strict `[a-z0-9-]`
 *   prefix (length 3..59, ending with `-`, non-empty suffix up to total length
 *   63), pinning the HMAC of the canonical create body without the server name
 *   (`canonicalBodyWithoutName`), plus paired delete authority enforced strictly by tracked server
 *   IDs in SQLite (`hetzner_grant_servers`). This pure module NEVER authorizes
 *   `server.delete` for a `namePrefix` grant.
 * - `teardown`: only the delete of the one server the approved create makes.
 *   This module never covers a request with it: the gate process does, by the
 *   id it tracked (`../teardown.ts`).
 */
import { Result, Schema } from "effect"
import { Sha256Hex } from "../authorize-request"
import { sameDigest } from "../digest"
import { coveringGrantsWith, fitsCap, type GrantCap, GrantError, grantGroupContains, grantGroupMatches, GrantLimit, grantSchema, grantStatus, type GrantUse, groupOf } from "../grant"
import { canonicalJson } from "../intent"
import { teardownCap, type TeardownCreate, teardownScopeIssue, type TeardownTarget, teardownWidth } from "../teardown"
import { hetznerNamePrefixCap } from "./actions"
import type { HetznerCallAction } from "./classify"
import { HetznerActionNameSchema, type HetznerDecision, hetznerGrantCapFor, type HetznerPolicy } from "./policy"

export const hetznerGrantWidths = ["server", "namePrefix", teardownWidth] as const
export const HetznerGrantWidth = Schema.Literals(hetznerGrantWidths)
export type HetznerGrantWidth = typeof HetznerGrantWidth.Type

export const hetznerPrefixMinLength = 3
export const hetznerPrefixMaxLength = 59
export const hetznerNameMaxLength = 63
export const hetznerPrefixPattern = /^[a-z0-9][a-z0-9-]{1,57}-$/
export const hetznerSuffixPattern = /^[a-z0-9][a-z0-9-]{0,60}$/

/** Validates a strict Hetzner create-prefix (`[a-z0-9-]`, starts alnum, ends `-`, length 3..59). */
export const isValidHetznerPrefix = (prefix: string): boolean =>
  prefix.length >= hetznerPrefixMinLength &&
  prefix.length <= hetznerPrefixMaxLength &&
  hetznerPrefixPattern.test(prefix)

/** Validates that `name` starts with `prefix`, fits DNS label length (<= 63), and has a valid `[a-z0-9-]` suffix. */
export const hetznerNameMatchesPrefix = (name: string, prefix: string): boolean => {
  if (!isValidHetznerPrefix(prefix)) return false
  if (name.length <= prefix.length || name.length > hetznerNameMaxLength) return false
  if (!name.startsWith(prefix)) return false
  return hetznerSuffixPattern.test(name.slice(prefix.length))
}

/** Proposes the approved server name cut at its last `-`, or `undefined` when no valid prefix exists. */
export const proposeHetznerPrefix = (serverName: string): string | undefined => {
  const idx = serverName.lastIndexOf("-")
  if (idx < 1) return undefined
  const candidate = serverName.slice(0, idx + 1)
  return hetznerNameMatchesPrefix(serverName, candidate) ? candidate : undefined
}

export const HetznerLocationKind = Schema.Literals(["location", "datacenter"])
export type HetznerLocationKind = typeof HetznerLocationKind.Type

export const HetznerGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: HetznerActionNameSchema,
  width: HetznerGrantWidth,
  /** Server name from the create body or resolved via GET /v1/servers/{id}. */
  server: Schema.NonEmptyString,
  /** For `width: "server"` and `server.create`: the body HMAC of the approved request, repeated byte for byte. */
  bodyHmac: Schema.optionalKey(Sha256Hex),
  /** For `width: "namePrefix"`: strict prefix ending in `-` (length 3..59). */
  prefix: Schema.optionalKey(Schema.NonEmptyString),
  /** For `width: "namePrefix"`: explicitly marks paired tracked-ID delete authority. */
  pairedDelete: Schema.optionalKey(Schema.Literal(true)),
  /** For `width: "namePrefix"`: pinned `server_type` from the approved create body. */
  serverType: Schema.optionalKey(Schema.NonEmptyString),
  /** For `width: "namePrefix"`: pinned `location` or `datacenter` from the approved create body. */
  location: Schema.optionalKey(Schema.NonEmptyString),
  /** For `width: "namePrefix"`: whether `location` came from `location` or `datacenter`. */
  locationKind: Schema.optionalKey(HetznerLocationKind),
  /** For `width: "namePrefix"`: HMAC of the canonical create body without the server name (`canonicalBodyWithoutName`). */
  bodyNoNameHmac: Schema.optionalKey(Sha256Hex),
  /** For `width: "teardown"`: the action that deletes what the approved create made. */
  deletes: Schema.optionalKey(HetznerActionNameSchema),
  limit: GrantLimit,
}).check(Schema.makeFilter(teardownScopeIssue))
export type HetznerGrantScope = typeof HetznerGrantScope.Type

export const HetznerGrant = grantSchema(HetznerGrantScope)
export type HetznerGrant = typeof HetznerGrant.Type

/** A server create, whose one new server a teardown grant may delete; `undefined` for any other request. */
export const hetznerTeardownCreate = (action: HetznerCallAction): TeardownCreate<"server.delete"> | undefined =>
  action.action !== "server.create" || hetznerGrantIssue(action) !== undefined || action.server === undefined
    ? undefined
    : { kind: "server", noun: "server", deletes: "server.delete", partition: "", idPath: ["server", "id"], name: action.server }

/** The one server a delete names, with its live name and creation time; `undefined` for any other request, or when Hetzner tells neither. */
export const hetznerTeardownTarget = (action: HetznerCallAction): TeardownTarget | undefined => {
  const { serverId, serverInfo } = action
  if (action.action !== "server.delete" || hetznerGrantIssue(action) !== undefined) return undefined
  if (serverId === undefined || serverInfo?.createdAt === undefined) return undefined
  return { kind: "server", partition: "", id: serverId, name: serverInfo.name, createdAt: serverInfo.createdAt }
}

/** Effective grant cap for one Hetzner action + width (respecting any policy tightening override). */
export const hetznerWidthCapFor = (
  policy: Pick<HetznerPolicy, "grantCaps">,
  action: HetznerGrantScope["action"],
  width: HetznerGrantWidth,
): GrantCap => {
  if (width === teardownWidth) return action === "server.create" && hetznerGrantCapFor(policy, action) !== "none" ? teardownCap(hetznerGrantCapFor(policy, "server.delete")) : "none"
  const base = hetznerGrantCapFor(policy, action)
  if (base === "none") return "none"
  if (width !== "namePrefix") return base
  if (action !== "server.create") return "none"
  const hasOverride = policy.grantCaps.some((o) => o.action === action)
  if (!hasOverride) return hetznerNamePrefixCap
  return {
    minutes: Math.min(base.minutes, hetznerNamePrefixCap.minutes),
    uses: Math.min(base.uses, hetznerNamePrefixCap.uses),
  }
}

const exactBodyMatches = (scope: HetznerGrantScope, hmac: string | undefined): boolean =>
  scope.action !== "server.create" || (scope.bodyHmac !== undefined && hmac !== undefined && sameDigest(scope.bodyHmac, hmac))

const prefixBodyMatches = (scope: HetznerGrantScope, bodyNoNameHmac: string | undefined): boolean =>
  scope.bodyNoNameHmac !== undefined && bodyNoNameHmac !== undefined && sameDigest(scope.bodyNoNameHmac, bodyNoNameHmac)

const pinMatches = (scope: HetznerGrantScope, action: HetznerCallAction): boolean => {
  const info = action.createInfo
  if (scope.serverType !== undefined && info?.serverType !== scope.serverType) return false
  if (scope.location !== undefined) {
    if (info?.location !== scope.location) return false
    if (scope.locationKind !== undefined && info.locationKind !== scope.locationKind) return false
  }
  return true
}

export const hetznerGrantContains = (a: HetznerGrantScope, b: HetznerGrantScope): boolean => {
  if (a.agentId.toLowerCase() !== b.agentId.toLowerCase()) return false
  if (!grantGroupContains(a.groupId, b.groupId)) return false
  if (a.action !== b.action) return false
  if (a.width === "server" && b.width === "server") {
    return a.server === b.server && exactBodyMatches(a, b.bodyHmac)
  }
  if (a.width === "namePrefix" && b.width === "namePrefix") {
    return (
      a.prefix !== undefined &&
      b.prefix !== undefined &&
      b.prefix.startsWith(a.prefix) &&
      a.serverType === b.serverType &&
      a.location === b.location &&
      a.locationKind === b.locationKind &&
      prefixBodyMatches(a, b.bodyNoNameHmac)
    )
  }
  return false
}

/** Why `action` gets no grant, or `undefined` when it can. The cap is checked apart. */
export const hetznerGrantIssue = (action: HetznerCallAction): string | undefined =>
  action.lookupFailed !== undefined
    ? `${action.action} needs a lookup that failed, so it gets no grant`
    : action.server === undefined || action.server === "" || action.unresolved.length > 0
      ? `${action.action} names no resolved server name, so it gets no grant`
      : undefined

export const hetznerGrantWidthsFor = (action: HetznerCallAction): ReadonlyArray<HetznerGrantWidth> => {
  if (hetznerGrantIssue(action) !== undefined) return []
  if (action.action === "server.create" && action.server !== undefined && proposeHetznerPrefix(action.server) !== undefined) {
    return ["server", "namePrefix", teardownWidth]
  }
  return hetznerTeardownCreate(action) === undefined ? ["server"] : ["server", teardownWidth]
}

export const hetznerGrantScopeOf = (options: {
  readonly agentId: string
  readonly groupId?: string | undefined
  readonly action: HetznerCallAction
  readonly width: HetznerGrantWidth
  readonly limit: GrantLimit
  /** The approved request's body HMAC, which an exact create grant pins; none gets a create no grant. */
  readonly bodyHmac: string | undefined
  /** For `width: "namePrefix"`: the approved body HMAC without the server name. */
  readonly bodyNoNameHmac?: string | undefined
  /** For `width: "namePrefix"`: the person-confirmed prefix; defaults to `proposeHetznerPrefix(action.server)`. */
  readonly prefix?: string | undefined
}): HetznerGrantScope | undefined => {
  const { agentId, groupId, action, width, limit, bodyHmac } = options
  if (action.server === undefined || action.server === "" || hetznerGrantIssue(action) !== undefined) return undefined
  const groupPart = groupId === undefined ? {} : { groupId }
  if (width === "namePrefix") {
    if (action.action !== "server.create") return undefined
    const bodyNoNameHmac = options.bodyNoNameHmac ?? action.createInfo?.bodyNoNameHmac
    if (bodyNoNameHmac === undefined) return undefined
    const prefix = options.prefix ?? proposeHetznerPrefix(action.server)
    if (prefix === undefined || !hetznerNameMatchesPrefix(action.server, prefix)) return undefined
    const serverType = action.createInfo?.serverType
    const location = action.createInfo?.location
    const locationKind = action.createInfo?.locationKind
    return {
      agentId,
      ...groupPart,
      action: "server.create",
      width: "namePrefix",
      server: action.server,
      prefix,
      pairedDelete: true,
      ...(serverType === undefined ? {} : { serverType }),
      ...(location === undefined ? {} : { location }),
      ...(locationKind === undefined ? {} : { locationKind }),
      bodyNoNameHmac,
      limit,
    }
  }
  const deletes = width === teardownWidth ? hetznerTeardownCreate(action)?.deletes : undefined
  if (width === teardownWidth && deletes === undefined) return undefined
  const deletesPart = deletes === undefined ? {} : { deletes }
  if (action.action !== "server.create") return { agentId, ...groupPart, action: action.action, width, server: action.server, limit }
  return bodyHmac === undefined ? undefined : { agentId, ...groupPart, action: action.action, width, server: action.server, bodyHmac, ...deletesPart, limit }
}

export const hetznerGrantScopeFor = (
  policy: Pick<HetznerPolicy, "grantCaps">,
  options: {
    readonly agentId: string
    readonly groupId?: string | undefined
    readonly action: HetznerCallAction
    readonly width: HetznerGrantWidth
    readonly limit: GrantLimit
    readonly bodyHmac: string | undefined
    readonly bodyNoNameHmac?: string | undefined
    readonly prefix?: string | undefined
  },
): Result.Result<HetznerGrantScope, GrantError> => {
  const { action, limit, width } = options
  const cap = hetznerWidthCapFor(policy, action.action, width)
  if (cap === "none") return Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted` }))
  const issue = hetznerGrantIssue(action)
  if (issue !== undefined) return Result.fail(new GrantError({ reason: "not-grantable", message: issue }))
  if (!fitsCap(limit, cap)) {
    return Result.fail(
      new GrantError({ reason: "cap-exceeded", message: `${action.action} grants are capped at ${cap.minutes} min and ${cap.uses} uses` }),
    )
  }
  const scope = hetznerGrantScopeOf(options)
  return scope === undefined
    ? Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted at ${options.width}` }))
    : Result.succeed(scope)
}

export const checkedHetznerGrant = (
  policy: Pick<HetznerPolicy, "grantCaps">,
  options: {
    readonly agentId: string
    readonly instanceId?: string | undefined
    readonly action: HetznerCallAction
    readonly bodyHmac: string | undefined
    readonly bodyNoNameHmac?: string | undefined
  },
  scope: HetznerGrantScope,
  signedText: string,
): Result.Result<HetznerGrantScope, GrantError> => {
  if (scope.groupId !== undefined && scope.groupId !== groupOf(options.instanceId)) {
    return Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant names another session or group" }))
  }
  if (scope.width === "namePrefix") {
    if (scope.prefix === undefined || !isValidHetznerPrefix(scope.prefix)) {
      return Result.fail(new GrantError({ reason: "scope-mismatch", message: "the prefix must be 3 to 59 lowercase letters, digits or hyphens, ending in -" }))
    }
    if (options.action.server === undefined || !hetznerNameMatchesPrefix(options.action.server, scope.prefix)) {
      return Result.fail(new GrantError({ reason: "scope-mismatch", message: "the prefix does not match the approved server name" }))
    }
    if (scope.pairedDelete !== true) {
      return Result.fail(new GrantError({ reason: "scope-mismatch", message: "the namePrefix grant must explicitly name pairedDelete" }))
    }
  }
  return Result.flatMap(
    hetznerGrantScopeFor(policy, {
      ...options,
      groupId: scope.groupId,
      width: scope.width,
      limit: scope.limit,
      ...(scope.width === "namePrefix" ? { prefix: scope.prefix } : {}),
    }),
    (expected) => {
      const ok =
        expected.width === "namePrefix"
          ? prefixBodyMatches(expected, scope.bodyNoNameHmac)
          : exactBodyMatches(expected, scope.bodyHmac)
      return ok && Result.getOrUndefined(canonicalJson(expected)) === signedText
        ? Result.succeed(expected)
        : Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant is not one the policy in force offers for this approval" }))
    },
  )
}

export const hetznerGrantCovers = (
  policy: Pick<HetznerPolicy, "grantCaps">,
  grant: HetznerGrant,
  request: {
    readonly agentId: string
    readonly instanceId?: string | undefined
    readonly action: HetznerCallAction
    readonly now: number
    readonly bodyHmac?: string | undefined
    readonly bodyNoNameHmac?: string | undefined
  },
): boolean => {
  const { scope } = grant
  const { action } = request
  if (scope.width === teardownWidth) return false
  if (grantStatus(grant, request.now) !== "active") return false
  if (!fitsCap(scope.limit, hetznerWidthCapFor(policy, scope.action, scope.width))) return false
  if (scope.agentId.toLowerCase() !== request.agentId.toLowerCase()) return false
  if (!grantGroupMatches(scope.groupId, request.instanceId)) return false
  if (scope.action !== action.action) return false
  if (hetznerGrantIssue(action) !== undefined || action.server === undefined) return false
  if (scope.width === "namePrefix") {
    // Pure grant evaluation only covers `server.create`; paired delete is strictly
    // authorized via tracked server IDs in `hetzner_grant_servers`.
    if (action.action !== "server.create" || scope.prefix === undefined || scope.pairedDelete !== true) return false
    if (!hetznerNameMatchesPrefix(action.server, scope.prefix)) return false
    if (!pinMatches(scope, action)) return false
    return prefixBodyMatches(scope, request.bodyNoNameHmac ?? action.createInfo?.bodyNoNameHmac)
  }
  return scope.server === action.server && exactBodyMatches(scope, request.bodyHmac)
}

export const coveringHetznerGrants = (
  policy: Pick<HetznerPolicy, "grantCaps">,
  decision: HetznerDecision,
  grants: ReadonlyArray<HetznerGrant>,
  request: {
    readonly agentId: string
    readonly instanceId?: string | undefined
    readonly now: number
    readonly bodyHmac?: string | undefined
    readonly bodyNoNameHmac?: string | undefined
  },
): ReadonlyArray<GrantUse> | undefined =>
  coveringGrantsWith((grant: HetznerGrant, action: HetznerCallAction) => hetznerGrantCovers(policy, grant, { ...request, action }), decision, grants)
