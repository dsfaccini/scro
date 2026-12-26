/**
 * Gate-owned `ScopeAxis` descriptors for Cloudflare (`#69` Part 2, `#84`):
 * Model (`a`, Workers AI model `ai.invoke` only), Resource (`a`), Zone (`b`),
 * Operation (`c`).
 * Includes `#76` `observable` metadata on high-cardinality dimensions.
 */
import type { ScopeAxis } from "../scope-axis"
import type { CloudflareActionName } from "./actions"
import { cloudflareModelPatternSource } from "./ai-model"

export const cloudflareModelAxis: ScopeAxis = {
  id: "model",
  label: "Model",
  targetSlot: "model",
  tone: "a",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "model",
    partitionKey: "account",
    valuePattern: cloudflareModelPatternSource,
  },
}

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
    valuePattern: "^[a-z0-9-]+/[a-zA-Z0-9._/@:%+-]+$",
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

export const cloudflareAiModelScopeAxes: ReadonlyArray<ScopeAxis> = [
  cloudflareModelAxis,
  cloudflareOperationAxis,
]

export const cloudflareNonModelScopeAxes: ReadonlyArray<ScopeAxis> = [
  cloudflareResourceAxis,
  cloudflareZoneAxis,
  cloudflareOperationAxis,
]

/** Static gate-owned `ScopeAxis` descriptors by Cloudflare action family. */
export const cloudflareScopeAxesForAction = (
  action: CloudflareActionName,
  options?: { readonly hasModel?: boolean },
): ReadonlyArray<ScopeAxis> =>
  action === "ai.invoke"
    ? options?.hasModel === true
      ? cloudflareAiModelScopeAxes
      : [cloudflareOperationAxis]
    : cloudflareNonModelScopeAxes

export const cloudflareScopeAxes: ReadonlyArray<ScopeAxis> = [
  cloudflareModelAxis,
  cloudflareResourceAxis,
  cloudflareZoneAxis,
  cloudflareOperationAxis,
]
