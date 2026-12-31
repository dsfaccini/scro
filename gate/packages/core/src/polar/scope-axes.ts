/**
 * Gate-owned `ScopeAxis` descriptors for Polar. The customer, product and
 * benefit are observable (#76): a token reaches one organization, so the
 * credential partitions them, and a value is a Polar id, never a name or an
 * email address. An order, a subscription, a dispute and a refund are one-off,
 * so they are facts and no axis.
 */
import type { ScopeAxis } from "../scope-axis"

const polarId = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"

const axis = (id: string, label: string, tone: ScopeAxis["tone"], placement: "primary" | "secondary"): ScopeAxis => ({
  id,
  label,
  targetSlot: id,
  tone,
  placement,
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: { dimension: id, partitionKey: "credential", valuePattern: polarId },
})

export const polarCustomerAxis = axis("customer", "Customer", "a", "primary")
export const polarProductAxis = axis("product", "Product", "b", "primary")
export const polarBenefitAxis = axis("benefit", "Benefit", "c", "secondary")

export const polarScopeAxes: ReadonlyArray<ScopeAxis> = [polarCustomerAxis, polarProductAxis, polarBenefitAxis]
