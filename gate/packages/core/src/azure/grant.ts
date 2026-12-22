/**
 * Azure grants, over the generic bounds and spending of `../grant.ts`.
 *
 * Three widths, narrowest first. The subscription, or the vault, is always
 * pinned, and an action with no grant cap gets none of them:
 *
 * - `exact`: this operation on this resource;
 * - `anyOfType`: this operation on any resource of its type in the resource
 *   group, or in the vault;
 * - `anyInGroup`: any operation of the same action in the resource group, or
 *   in the vault.
 */
import { Result, Schema } from "effect"
import { coveringGrantsWith, fitsCap, GrantError, grantGroupContains, grantGroupMatches, GrantLimit, grantSchema, grantStatus, type GrantUse, groupOf } from "../grant"
import { canonicalJson } from "../intent"
import type { AzureAction } from "./classify"
import { AzureActionNameSchema, type AzureDecision, azureGrantCapFor, type AzurePolicy } from "./policy"

export const AzureGrantWidth = Schema.Literals(["exact", "anyOfType", "anyInGroup"])
export type AzureGrantWidth = typeof AzureGrantWidth.Type

const target = Schema.optionalKey(Schema.NonEmptyString)

/** The place a grant pins: a resource group of a subscription, or a vault. */
export const AzureGrantPlace = Schema.Struct({ subscription: target, resourceGroup: target, vault: target })
export type AzureGrantPlace = typeof AzureGrantPlace.Type

const pinned = (place: AzureGrantPlace): boolean => place.vault !== undefined || (place.subscription !== undefined && place.resourceGroup !== undefined)

export const AzureGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: AzureActionNameSchema,
  width: AzureGrantWidth,
  /** The RBAC operation in lower case; absent when `width` takes any. */
  rbacOperation: target,
  place: AzureGrantPlace,
  /** The resource below its place, empty for the place itself; absent when `width` takes any. */
  resource: Schema.optionalKey(Schema.String),
  limit: GrantLimit,
}).check(
  Schema.makeFilter((scope) => {
    if ((scope.rbacOperation === undefined) !== (scope.width === "anyInGroup")) return `width ${scope.width} and its operation do not match`
    if ((scope.resource === undefined) !== (scope.width !== "exact")) return `width ${scope.width} and its resource do not match`
    return scope.width === "exact" || pinned(scope.place) ? undefined : "a widened grant pins a resource group or a vault"
  }),
)
export type AzureGrantScope = typeof AzureGrantScope.Type

export const AzureGrant = grantSchema(AzureGrantScope)
export type AzureGrant = typeof AzureGrant.Type

const placeOf = ({ targets }: AzureAction): AzureGrantPlace => ({
  ...(targets.subscription === undefined ? {} : { subscription: targets.subscription }),
  ...(targets.resourceGroup === undefined ? {} : { resourceGroup: targets.resourceGroup }),
  ...(targets.vault === undefined ? {} : { vault: targets.vault }),
})

/** Why `action` gets no grant of `width`, or `undefined` when it can. The cap is checked apart. */
export const azureGrantWidthIssue = (action: AzureAction, width: AzureGrantWidth): string | undefined => {
  if (action.unknown.length > 0) return `${action.action} names a target scro cannot read, so it gets no grant`
  if (action.resourceSet === true) return `${action.action} reaches more than one resource, so it gets no grant`
  return width === "exact" || pinned(placeOf(action)) ? undefined : `${action.action} acts outside a resource group, so it gets a grant for this resource only`
}

/** The widths the approval page offers, narrowest first. */
export const offeredAzureGrantWidths = (policy: Pick<AzurePolicy, "grantCaps">, action: AzureAction): ReadonlyArray<AzureGrantWidth> =>
  azureGrantCapFor(policy, action.action) === "none" ? [] : AzureGrantWidth.literals.filter((width) => azureGrantWidthIssue(action, width) === undefined)

interface GrantOptions {
  readonly agentId: string
  readonly groupId?: string | undefined
  readonly action: AzureAction
  readonly limit: GrantLimit
  readonly width: AzureGrantWidth
}

/** The scope the approval page offers, with no policy check; `undefined` when the action gets no grant of `width`. */
export const azureGrantScopeOf = ({ agentId, groupId, action, limit, width }: GrantOptions): AzureGrantScope | undefined =>
  azureGrantWidthIssue(action, width) !== undefined
    ? undefined
    : {
        agentId,
        ...(groupId === undefined ? {} : { groupId }),
        action: action.action,
        width,
        ...(width === "anyInGroup" ? {} : { rbacOperation: action.rbacOperation.toLowerCase() }),
        place: placeOf(action),
        ...(width === "exact" ? { resource: action.resource } : {}),
        limit,
      }

/** A grant scope for an approved action, checked against the policy: a cap, a limit under it, and a width the action gets. */
export const azureGrantScopeFor = (policy: Pick<AzurePolicy, "grantCaps">, options: GrantOptions): Result.Result<AzureGrantScope, GrantError> => {
  const { action, limit, width } = options
  const cap = azureGrantCapFor(policy, action.action)
  const refused = (message: string) => Result.fail(new GrantError({ reason: "not-grantable", message }))
  if (cap === "none") return refused(`${action.action} cannot be granted`)
  if (!fitsCap(limit, cap)) {
    return Result.fail(new GrantError({ reason: "cap-exceeded", message: `${action.action} grants are capped at ${cap.minutes} min and ${cap.uses} uses` }))
  }
  const scope = azureGrantScopeOf(options)
  return scope === undefined ? refused(azureGrantWidthIssue(action, width) ?? `${action.action} cannot be granted`) : Result.succeed(scope)
}

/** The grant the person signed: a scope whose canonical text equals what `azureGrantScopeFor` builds for its width and limit. */
export const checkedAzureGrant = (
  policy: Pick<AzurePolicy, "grantCaps">,
  options: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: AzureAction },
  scope: AzureGrantScope,
  signedText: string,
): Result.Result<AzureGrantScope, GrantError> => {
  if (scope.groupId !== undefined && scope.groupId !== groupOf(options.instanceId)) {
    return Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant names another session or group" }))
  }
  const { agentId, action } = options
  return Result.flatMap(azureGrantScopeFor(policy, { agentId, action, groupId: scope.groupId, limit: scope.limit, width: scope.width }), (expected) =>
    Result.getOrUndefined(canonicalJson(expected)) === signedText
      ? Result.succeed(expected)
      : Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant is not one the policy in force offers for this approval" })),
  )
}

const samePlace = (a: AzureGrantPlace, b: AzureGrantPlace): boolean => a.subscription === b.subscription && a.resourceGroup === b.resourceGroup && a.vault === b.vault

/** Whether an active grant covers one action, within the policy's cap. */
export const azureGrantCovers = (
  policy: Pick<AzurePolicy, "grantCaps">,
  grant: AzureGrant,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: AzureAction; readonly now: number },
): boolean => {
  const { scope } = grant
  const { action } = request
  return (
    grantStatus(grant, request.now) === "active" &&
    fitsCap(scope.limit, azureGrantCapFor(policy, scope.action)) &&
    scope.agentId.toLowerCase() === request.agentId.toLowerCase() &&
    grantGroupMatches(scope.groupId, request.instanceId) &&
    scope.action === action.action &&
    azureGrantWidthIssue(action, scope.width) === undefined &&
    samePlace(scope.place, placeOf(action)) &&
    (scope.rbacOperation === undefined || scope.rbacOperation === action.rbacOperation.toLowerCase()) &&
    (scope.resource === undefined || scope.resource === action.resource)
  )
}

export const coveringAzureGrants = (
  policy: Pick<AzurePolicy, "grantCaps">,
  decision: AzureDecision,
  grants: ReadonlyArray<AzureGrant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number },
): ReadonlyArray<GrantUse> | undefined =>
  coveringGrantsWith((grant: AzureGrant, action: AzureAction) => azureGrantCovers(policy, grant, { ...request, action }), decision, grants)

export const azureGrantContains = (outer: AzureGrantScope, inner: AzureGrantScope): boolean =>
  outer.agentId.toLowerCase() === inner.agentId.toLowerCase() &&
  grantGroupContains(outer.groupId, inner.groupId) &&
  outer.action === inner.action &&
  samePlace(outer.place, inner.place) &&
  (outer.rbacOperation === undefined || outer.rbacOperation === inner.rbacOperation) &&
  (outer.resource === undefined || outer.resource === inner.resource)
