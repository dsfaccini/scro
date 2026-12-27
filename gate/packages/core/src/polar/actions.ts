/**
 * The Polar gate's actions (`docs/guides/polar.md`). Reads and writes that add
 * without moving money are allowed. A write that moves money, ends something a
 * customer has or changes what is on sale asks. What answers a credential that
 * works without scro, and payouts, are locked.
 */
import type { GrantCap, GrantLimit } from "../grant"
import type { Mode } from "../mode"
import type { ActionMeta } from "../policy"

export const polarActionNames = [
  "read",
  "catalog.create",
  "checkout.write",
  "order.draft",
  "usage.ingest",
  "customer.create",
  "refund.create",
  "order.charge",
  "dispute.accept",
  "subscription.cancel",
  "subscription.pause",
  "subscription.revoke",
  "subscription.change",
  "subscription.annotate",
  "customer.update",
  "customer.delete",
  "entitlement.grant",
  "entitlement.revoke",
  "catalog.change",
  "catalog.publish",
  "discount.write",
  "organization.write",
  "webhook.read",
  "webhook.write",
  "customer_session.create",
  "token.mint",
  "payout.write",
] as const
export type PolarActionName = (typeof polarActionNames)[number]

/** What a rule may name besides the action and `when.agent`. */
export const polarScopeKeys = ["customer", "product", "benefit"] as const
export type PolarScopeKey = (typeof polarScopeKeys)[number]

export interface PolarActionMeta extends ActionMeta<never> {
  /** Only the person may make it `allow`, never an agent's proposal with other edits. */
  readonly highImpact: boolean
  /** The targets a rule for this action may name. */
  readonly scopes: ReadonlyArray<PolarScopeKey>
}

const limit = (minutes: number, uses: number): GrantLimit => ({ minutes, uses })

const meta = (
  description: string,
  defaultMode: Mode,
  scopes: ReadonlyArray<PolarScopeKey>,
  grantCap: GrantCap,
  extra: Partial<Pick<PolarActionMeta, "capReason" | "loophole" | "highImpact" | "fixedCap">> = {},
): PolarActionMeta => ({ description, defaultMode, scopes, grantCap, locked: false, conditions: [], highImpact: false, ...extra })

const locked = (description: string): PolarActionMeta => ({ description, defaultMode: "deny", scopes: [], grantCap: "none", locked: true, conditions: [], highImpact: true })

const loophole = (risk: string, narrower?: string) => ({ loophole: narrower === undefined ? { risk } : { risk, narrower } })
const quiet = limit(240, 100)
const quietReason = { capReason: "It moves no money, so a grant lasts up to 4 h and 100 uses." }
const asked = limit(60, 20)
const askedReason = { capReason: "It changes what customers have or see, so a grant lasts up to 1 h and 20 uses." }
/** A refund and a charge: the cap bounds what one grant can move, so the owner cannot raise it. */
const money = { capReason: "It moves money, so a grant lasts up to 1 h and 10 uses.", fixedCap: true as const, highImpact: true }

export const polarActions: Readonly<Record<PolarActionName, PolarActionMeta>> = {
  read: meta("Read Polar data", "allow", [], quiet, quietReason),
  "catalog.create": meta("Create products, benefits, meters and files, or edit a custom field", "allow", [], quiet, quietReason),
  "checkout.write": meta("Create or edit a checkout, or create a checkout link", "allow", [], quiet, quietReason),
  "order.draft": meta("Draft an order, or edit an order's invoice details", "allow", [], quiet, quietReason),
  "usage.ingest": meta("Send usage events, check license keys and resend webhook events", "allow", [], quiet, {
    ...quietReason,
    ...loophole("Usage events add to what customers on usage-based prices owe."),
  }),
  "customer.create": meta("Create a customer, or assign a paid seat", "allow", [], quiet, quietReason),
  "refund.create": meta("Refund an order", "ask", ["customer", "product"], limit(60, 10), {
    ...money,
    ...loophole("Any agent can send money back, of any amount, without asking.", "Allow it for a while instead: a grant has a maximum amount."),
  }),
  "order.charge": meta("Charge a customer's saved payment method for a draft order", "ask", ["customer", "product"], limit(60, 10), {
    ...money,
    ...loophole("Any agent can charge saved cards, of any amount, without asking.", "Allow it for a while instead: a grant has a maximum amount."),
  }),
  "dispute.accept": meta("Accept a dispute, which gives up the money for good", "ask", ["customer"], "none", {
    highImpact: true,
    ...loophole("Accepting a dispute cannot be undone."),
  }),
  "subscription.cancel": meta("Cancel a subscription at the end of its period, or undo that", "ask", ["customer", "product"], asked, {
    ...askedReason,
    ...loophole("Canceled subscriptions stop paying at the end of their period.", "Name one product or one customer."),
  }),
  "subscription.pause": meta("Pause or resume a subscription", "ask", ["customer", "product"], asked, {
    ...askedReason,
    ...loophole("Paused subscriptions stop paying.", "Name one product or one customer."),
  }),
  "subscription.revoke": meta("End a subscription now", "ask", ["customer", "product"], "none", {
    highImpact: true,
    ...loophole("The customer loses access at once, and the subscription cannot be brought back.", "Allow subscription.cancel, which ends it at the end of the period."),
  }),
  "subscription.change": meta("Change a subscription's plan, seats, units, discount, trial or billing date", "ask", ["customer", "product"], asked, {
    capReason: "It can charge the customer now, so a grant lasts up to 1 h and 20 uses.",
    highImpact: true,
    ...loophole("A change can charge customers now, of any amount.", "Name one product."),
  }),
  "subscription.annotate": meta("Change a subscription's metadata", "allow", ["customer", "product"], quiet, quietReason),
  "customer.update": meta("Change a customer or their members", "ask", ["customer"], asked, {
    ...askedReason,
    ...loophole("A new email address gives someone else the customer's portal.", "Name one customer."),
  }),
  "customer.delete": meta("Delete a customer, their subscriptions and benefits", "ask", ["customer"], "none", {
    highImpact: true,
    ...loophole("It cancels every active subscription and cannot be undone."),
  }),
  "entitlement.grant": meta("Give a customer a benefit, credits or a free subscription", "ask", ["customer", "benefit"], asked, {
    ...askedReason,
    ...loophole("Any agent can give away what customers pay for.", "Name one benefit."),
  }),
  "entitlement.revoke": meta("Take a benefit, seat, credits or license key from a customer", "ask", ["customer", "benefit"], asked, {
    ...askedReason,
    ...loophole("Customers can lose what they paid for.", "Name one benefit."),
  }),
  "catalog.change": meta("Change or delete a product, benefit, meter, checkout link, custom field or file", "ask", ["product", "benefit"], asked, {
    ...askedReason,
    ...loophole("A change to a benefit reaches every customer who has it.", "Name one product or one benefit."),
  }),
  "catalog.publish": meta("Publish, start or turn off Pricing as Code", "ask", [], "none", {
    highImpact: true,
    ...loophole("Publishing changes what is on sale and can move existing subscriptions."),
  }),
  "discount.write": meta("Create, change or delete a discount", "ask", [], asked, {
    ...askedReason,
    ...loophole("Any agent can make a discount of 100%."),
  }),
  "organization.write": meta("Change the organization, its domains, embed hosts or migrations", "ask", [], "none", {
    highImpact: true,
    ...loophole("It changes settings that reach every customer."),
  }),
  "webhook.read": meta("Read webhook endpoints without their secrets", "allow", [], quiet, quietReason),
  "webhook.write": locked("Create, change or delete a webhook endpoint or its secret"),
  "customer_session.create": locked("Create a token that acts as a customer"),
  "token.mint": locked("Create, read or change access tokens"),
  "payout.write": locked("Withdraw money or change where it is paid out"),
}

export const isPolarHighImpact = (action: PolarActionName): boolean => polarActions[action].highImpact
