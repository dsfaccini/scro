/**
 * Gate-owned `ScopeAxis` descriptors for MCP (`#69` Part 2):
 * Tool/Resource (`a`), Server/Credential (`b`).
 * Includes `#76` `observable` metadata on high-cardinality dimensions.
 */
import type { ScopeAxis } from "../scope-axis"

export const mcpToolAxis: ScopeAxis = {
  id: "tool",
  label: "Tool",
  targetSlot: "tool",
  tone: "a",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "tool",
    partitionKey: "credential",
    valuePattern: "^[a-zA-Z0-9._:/-]+$",
  },
}

export const mcpServerAxis: ScopeAxis = {
  id: "server",
  label: "Server",
  targetSlot: "credential",
  tone: "b",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "server",
    partitionKey: "credential",
    valuePattern: "^[a-zA-Z0-9._-]+$",
  },
}

export const mcpScopeAxes: ReadonlyArray<ScopeAxis> = [mcpToolAxis, mcpServerAxis]
