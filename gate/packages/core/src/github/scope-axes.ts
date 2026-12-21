/**
 * Gate-owned `ScopeAxis` descriptors for GitHub (`#69` Part 2):
 * Workflow (`a`), Target/Branch (`b`), Repo (`a` for non-workflow actions).
 * Includes `#76` `observable` metadata on high-cardinality dimensions.
 */
import type { ScopeAxis } from "../scope-axis"

export const githubWorkflowAxis: ScopeAxis = {
  id: "workflow",
  label: "Workflow",
  targetSlot: "workflow",
  tone: "a",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "workflow",
    partitionKey: "repo",
    valuePattern: "^[^\\u0000]+$",
  },
}

export const githubTargetAxis: ScopeAxis = {
  id: "target",
  label: "Target",
  targetSlot: "branch",
  tone: "b",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "branch",
    partitionKey: "repo",
    valuePattern: "^[^\\u0000]+$",
  },
}

export const githubRepoAxis: ScopeAxis = {
  id: "repo",
  label: "Repository",
  targetSlot: "repo",
  tone: "a",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "repo",
    partitionKey: "owner",
    valuePattern: "^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$",
  },
}

export const githubRerunScopeAxes: ReadonlyArray<ScopeAxis> = [githubWorkflowAxis, githubTargetAxis]
export const githubScopeAxes: ReadonlyArray<ScopeAxis> = [githubWorkflowAxis, githubTargetAxis, githubRepoAxis]
