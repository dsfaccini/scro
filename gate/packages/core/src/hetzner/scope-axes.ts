/**
 * Gate-owned `ScopeAxis` descriptors for Hetzner Cloud (`#69` Part 2):
 * Server (`a`), Location (`b`). Preserves `namePrefix` tracked-ID invariants.
 * Includes `#76` `observable` metadata on high-cardinality dimensions.
 */
import type { ScopeAxis } from "../scope-axis"

export const hetznerServerAxis: ScopeAxis = {
  id: "server",
  label: "Server",
  targetSlot: "server",
  tone: "a",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "server",
    partitionKey: "credential",
    valuePattern: "^[a-z0-9][a-z0-9-]*$",
  },
}

export const hetznerLocationAxis: ScopeAxis = {
  id: "location",
  label: "Location",
  targetSlot: "location",
  tone: "b",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: false,
  options: [],
  observable: {
    dimension: "location",
    partitionKey: "credential",
    valuePattern: "^[a-z0-9-]+$",
  },
}

export const hetznerScopeAxes: ReadonlyArray<ScopeAxis> = [hetznerServerAxis, hetznerLocationAxis]
