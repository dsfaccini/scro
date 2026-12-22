/**
 * Gate-owned `ScopeAxis` descriptors for the shared direct LLM gate (`llm`):
 * Model (`a`, with `#76` credential-partitioned `observable` metadata),
 * Provider (`b`), and Operation (`c`).
 */
import type { ScopeAxis } from "../scope-axis"
import { llmModelPatternSource } from "./model"

export const llmModelAxis: ScopeAxis = {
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
    partitionKey: "credential",
    valuePattern: llmModelPatternSource,
  },
}

export const llmProviderAxis: ScopeAxis = {
  id: "provider",
  label: "Provider",
  targetSlot: "provider",
  tone: "b",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: true,
  options: [],
}

export const llmOperationAxis: ScopeAxis = {
  id: "operation",
  label: "Operation",
  targetSlot: "operation",
  tone: "c",
  placement: "secondary",
  appliesToGrant: true,
  appliesToStopAsking: false,
  options: [],
}

export const llmScopeAxes: ReadonlyArray<ScopeAxis> = [
  llmModelAxis,
  llmProviderAxis,
  llmOperationAxis,
]
