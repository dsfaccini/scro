/**
 * Gate-owned `ScopeAxis` descriptors for Cloudflare (`#69` Part 2):
 * Resource (`a`), Zone (`b`), Operation (`c`).
 * Includes `#76` `observable` metadata on high-cardinality dimensions.
 */
import type { ScopeAxis } from "../scope-axis"

export const cloudflareResourceAxis: ScopeAxis = {
  id: "resource",
  label: "Resource",
  targetSlot: "resource",
  tone: "a",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "resource",
    partitionKey: "account",
    valuePattern: "^[a-z0-9-]+/[a-zA-Z0-9._-]+$",
  },
}

export const cloudflareZoneAxis: ScopeAxis = {
  id: "zone",
  label: "Zone",
  targetSlot: "zone",
  tone: "b",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "zone",
    partitionKey: "account",
    valuePattern: "^[a-zA-Z0-9.-]+$",
  },
}

export const cloudflareOperationAxis: ScopeAxis = {
  id: "operation",
  label: "Operation",
  targetSlot: "operation",
  tone: "c",
  placement: "secondary",
  appliesToGrant: true,
  appliesToStopAsking: false,
  options: [],
}

export const cloudflareScopeAxes: ReadonlyArray<ScopeAxis> = [
  cloudflareResourceAxis,
  cloudflareZoneAxis,
  cloudflareOperationAxis,
]
