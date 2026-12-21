/**
 * Gate-owned `ScopeAxis` descriptors for Railway (`#69` Part 2):
 * Service (`a`), Environment (`b`), Operation (`c`).
 * Includes `#76` `observable` metadata on high-cardinality dimensions.
 */
import type { ScopeAxis } from "../scope-axis"

export const railwayServiceAxis: ScopeAxis = {
  id: "service",
  label: "Service",
  targetSlot: "service",
  tone: "a",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "service",
    partitionKey: "project",
    valuePattern: "^[a-zA-Z0-9._-]+$",
  },
}

export const railwayEnvironmentAxis: ScopeAxis = {
  id: "environment",
  label: "Environment",
  targetSlot: "environment",
  tone: "b",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "environment",
    partitionKey: "project",
    valuePattern: "^[a-zA-Z0-9._-]+$",
  },
}

export const railwayOperationAxis: ScopeAxis = {
  id: "operation",
  label: "Operation",
  targetSlot: "operation",
  tone: "c",
  placement: "secondary",
  appliesToGrant: true,
  appliesToStopAsking: false,
  options: [],
}

export const railwayScopeAxes: ReadonlyArray<ScopeAxis> = [
  railwayServiceAxis,
  railwayEnvironmentAxis,
  railwayOperationAxis,
]
