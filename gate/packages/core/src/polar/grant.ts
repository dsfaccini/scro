/**
 * Polar grants, over the generic bounds and spending of `../grant.ts`.
 *
 * Every grant names the credential, since each stored token reaches one
 * organization. A grant for refunds or charges also names one currency and
 * the most one request may move, the approved amount, so what the grant can
 * move is at most that amount times its uses. A refund grant also binds
 * `revoke_benefits`, and a charge grant binds an explicit `payment_method_id`
 * (or the customer's default when absent). A grant for a subscription write
 * covers only the same change.
 *
 * Widths:
 * - `customer`, `product`, `benefit`: the action on that one;
 * - `anyCustomer`: a refund or a charge of any customer;
 * - `item`: the one item the request changed;
 * - `action`: every request of an action that moves no money.
 */
import { Result, Schema } from "effect"
import { coveringGrantsWith, fitsCap, type GrantCap, GrantError, grantGroupContains, grantGroupMatches, GrantLimit, grantSchema, grantStatus, type GrantUse, groupOf } from "../grant"
import { canonicalJson } from "../intent"
import type { PolarActionName } from "./actions"
import type { PolarCallAction } from "./classify"
import { PolarActionNameSchema, type PolarDecision, polarGrantCapFor, type PolarPolicy } from "./policy"

export const polarGrantWidths = ["customer", "anyCustomer", "product", "benefit", "item", "action"] as const
export const PolarGrantWidth = Schema.Literals(polarGrantWidths)
export type PolarGrantWidth = typeof PolarGrantWidth.Type

export const PolarGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  credential: Schema.NonEmptyString,
  action: PolarActionNameSchema,
  width: PolarGrantWidth,
  customer: Schema.optionalKey(Schema.NonEmptyString),
  product: Schema.optionalKey(Schema.NonEmptyString),
  benefit: Schema.optionalKey(Schema.NonEmptyString),
  item: Schema.optionalKey(Schema.NonEmptyString),
  currency: Schema.optionalKey(Schema.NonEmptyString),
  /** The most one request may move, in the currency's smallest unit. */
  maxAmount: Schema.optionalKey(Schema.Int),
  /** The one change it covers, as `PolarTargets.change`. */
  change: Schema.optionalKey(Schema.NonEmptyString),
  /** Whether a refund grant covers revoking benefits. */
  revokeBenefits: Schema.optionalKey(Schema.Boolean),
  /** The explicit payment method id a charge grant covers; absent covers only the customer's default. */
  paymentMethodId: Schema.optionalKey(Schema.NonEmptyString),
  limit: GrantLimit,
})
export type PolarGrantScope = typeof PolarGrantScope.Type

export const PolarGrant = grantSchema(PolarGrantScope)
export type PolarGrant = typeof PolarGrant.Type

export const movesMoney = (action: PolarActionName): boolean => action === "refund.create" || action === "order.charge"

/** Why `action` gets no grant, without its final period, or `undefined` when it can. The cap is checked apart. */
export const polarGrantIssue = (action: PolarCallAction): string | undefined =>
  action.targets.resumes === true ? "Resuming charges the customer, so each resume needs its own approval" : undefined

/** The widths offered for `action`, narrowest first. */
export const polarGrantWidthsFor = (action: PolarCallAction): ReadonlyArray<PolarGrantWidth> => {
  if (polarGrantIssue(action) !== undefined) return []
  const { customer, product, benefit, item } = action.targets
  const known = (width: PolarGrantWidth, value: string | undefined): ReadonlyArray<PolarGrantWidth> => (value === undefined ? [] : [width])
  switch (action.action) {
    case "refund.create":
    case "order.charge":
      return [...known("customer", customer), "anyCustomer"]
    case "subscription.change":
      return known("product", product)
    case "subscription.cancel":
    case "subscription.pause":
    case "subscription.annotate":
      return [...known("customer", customer), ...known("product", product)]
    case "customer.update":
      return known("customer", customer)
    case "entitlement.grant":
    case "entitlement.revoke":
      return [...known("customer", customer), ...known("benefit", benefit)]
    case "catalog.change":
    case "discount.write":
      return known("item", item)
    case "read":
    case "catalog.create":
    case "checkout.write":
    case "order.draft":
    case "usage.ingest":
    case "customer.create":
    case "webhook.read":
      return ["action"]
    default:
      return []
  }
}

export interface PolarGrantOptions {
  readonly agentId: string
  readonly groupId?: string | undefined
  readonly action: PolarCallAction
  readonly width: PolarGrantWidth
  readonly limit: GrantLimit
}

/** The scope `width` gives `action`; `undefined` when the action is not offered it. */
export const polarGrantScopeOf = ({ agentId, groupId, action, width, limit }: PolarGrantOptions): PolarGrantScope | undefined => {
  if (!polarGrantWidthsFor(action).includes(width)) return undefined
  const { credential, customer, product, benefit, item, currency, amount, change, revokeBenefits, paymentMethodId } = action.targets
  if (movesMoney(action.action) && (currency === undefined || amount === undefined)) return undefined
  if (action.action === "refund.create" && revokeBenefits === undefined) return undefined
  return {
    agentId,
    ...(groupId === undefined ? {} : { groupId }),
    credential,
    action: action.action,
    width,
    ...(width === "customer" && customer !== undefined ? { customer } : {}),
    ...(width === "product" && product !== undefined ? { product } : {}),
    ...(width === "benefit" && benefit !== undefined ? { benefit } : {}),
    ...(width === "item" && item !== undefined ? { item } : {}),
    ...(movesMoney(action.action) && currency !== undefined && amount !== undefined ? { currency, maxAmount: amount } : {}),
    ...(change === undefined ? {} : { change }),
    ...(revokeBenefits === undefined ? {} : { revokeBenefits }),
    ...(paymentMethodId === undefined ? {} : { paymentMethodId }),
    limit,
  }
}

export const checkedPolarGrant = (
  policy: Pick<PolarPolicy, "grantCaps">,
  options: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: PolarCallAction },
  scope: PolarGrantScope,
  signedText: string,
): Result.Result<PolarGrantScope, GrantError> => {
  const fail = (reason: string, message: string) => Result.fail(new GrantError({ reason, message }))
  if (scope.groupId !== undefined && scope.groupId !== groupOf(options.instanceId)) return fail("scope-mismatch", "the grant names another session or group")
  const cap: GrantCap = polarGrantCapFor(policy, options.action.action)
  if (cap === "none") return fail("not-grantable", `${options.action.action} cannot be granted`)
  const issue = polarGrantIssue(options.action)
  if (issue !== undefined) return fail("not-grantable", issue)
  if (!fitsCap(scope.limit, cap)) return fail("cap-exceeded", `${options.action.action} grants are capped at ${cap.minutes} min and ${cap.uses} uses`)
  const expected = polarGrantScopeOf({ agentId: options.agentId, groupId: scope.groupId, action: options.action, width: scope.width, limit: scope.limit })
  return expected !== undefined && Result.getOrUndefined(canonicalJson(expected)) === signedText
    ? Result.succeed(expected)
    : fail("scope-mismatch", "the grant is not one the policy in force offers for this approval")
}

/** The parts a grant fixes: each one it names, the request must have. */
const fixed = ["customer", "product", "benefit", "item", "currency", "change"] as const

/** Whether a scope names what its width is about: one that leaves it out would cover any. */
const namesItsWidth = (scope: PolarGrantScope): boolean => scope.width === "anyCustomer" || scope.width === "action" || scope[scope.width] !== undefined

export const polarGrantCovers = (
  policy: Pick<PolarPolicy, "grantCaps">,
  grant: PolarGrant,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: PolarCallAction; readonly now: number },
): boolean => {
  const { scope } = grant
  const { action } = request
  const { targets } = action
  return (
    grantStatus(grant, request.now) === "active" &&
    fitsCap(scope.limit, polarGrantCapFor(policy, scope.action)) &&
    scope.agentId.toLowerCase() === request.agentId.toLowerCase() &&
    grantGroupMatches(scope.groupId, request.instanceId) &&
    polarGrantIssue(action) === undefined &&
    scope.credential === targets.credential &&
    scope.action === action.action &&
    polarGrantWidthsFor(action).includes(scope.width) &&
    namesItsWidth(scope) &&
    fixed.every((key) => scope[key] === undefined || scope[key] === targets[key]) &&
    // A change scro reads and the grant does not name is not one it covers.
    scope.change === targets.change &&
    (action.action === "refund.create" ? scope.revokeBenefits !== undefined && scope.revokeBenefits === targets.revokeBenefits : scope.revokeBenefits === targets.revokeBenefits) &&
    scope.paymentMethodId === targets.paymentMethodId &&
    (movesMoney(action.action) ? scope.maxAmount !== undefined && scope.currency !== undefined && targets.amount !== undefined && targets.amount <= scope.maxAmount : true)
  )
}

/** Whether `a` covers every request `b` covers. */
export const polarGrantContains = (a: PolarGrantScope, b: PolarGrantScope): boolean =>
  a.agentId.toLowerCase() === b.agentId.toLowerCase() &&
  grantGroupContains(a.groupId, b.groupId) &&
  a.credential === b.credential &&
  a.action === b.action &&
  namesItsWidth(a) &&
  fixed.every((key) => a[key] === undefined || a[key] === b[key]) &&
  a.change === b.change &&
  (a.action === "refund.create" ? a.revokeBenefits !== undefined && a.revokeBenefits === b.revokeBenefits : a.revokeBenefits === b.revokeBenefits) &&
  a.paymentMethodId === b.paymentMethodId &&
  (movesMoney(a.action)
    ? a.maxAmount !== undefined && a.currency !== undefined && b.maxAmount !== undefined && b.maxAmount <= a.maxAmount && a.currency === b.currency
    : a.maxAmount === undefined || (b.maxAmount !== undefined && b.maxAmount <= a.maxAmount))

export const coveringPolarGrants = (
  policy: Pick<PolarPolicy, "grantCaps">,
  decision: PolarDecision,
  grants: ReadonlyArray<PolarGrant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number },
): ReadonlyArray<GrantUse> | undefined => coveringGrantsWith((grant: PolarGrant, action: PolarCallAction) => polarGrantCovers(policy, grant, { ...request, action }), decision, grants)
