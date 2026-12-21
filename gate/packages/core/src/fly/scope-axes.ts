/**
 * Gate-owned `ScopeAxis` descriptors for Fly.io (`#69` Part 2):
 * Resource (`a`), App (`b`), Operation (`c`).
 * Includes `#76` `observable` metadata on high-cardinality dimensions.
 */
import type { ScopeAxis } from "../scope-axis"

export const flyResourceAxis: ScopeAxis = {
  id: "resource",
  label: "Resource",
  targetSlot: "resource",
  tone: "a",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "resource",
    partitionKey: "app",
    valuePattern: "^[a-zA-Z0-9._:/-]+$",
  },
}

export const flyAppAxis: ScopeAxis = {
  id: "app",
  label: "App",
  targetSlot: "app",
  tone: "b",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "app",
    partitionKey: "org",
    valuePattern: "^[a-z0-9][a-z0-9-]*$",
  },
}

export const flyOperationAxis: ScopeAxis = {
  id: "operation",
  label: "Operation",
  targetSlot: "operation",
  tone: "c",
  placement: "secondary",
  appliesToGrant: true,
  appliesToStopAsking: false,
  options: [],
}

export const flyScopeAxes: ReadonlyArray<ScopeAxis> = [
  flyResourceAxis,
  flyAppAxis,
  flyOperationAxis,
]
