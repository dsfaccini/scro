/**
 * Gate-owned `ScopeAxis` descriptors for Google Cloud (`#69` Part 2):
 * - Vertex AI (`vertex.invoke`): Model/Endpoint (`a`), Location (`b`), Method (`c`)
 * - Storage (`object.read`, `object.write`): Bucket (`a`), Method (`c`)
 *
 * Includes `#76` (`product-principles.md` #11) `observable` metadata on
 * high-cardinality dimensions (models, locations, buckets).
 */
import type { ScopeAxis } from "../scope-axis"
import type { GcpActionName } from "./actions"

export const gcpModelAxis: ScopeAxis = {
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
    partitionKey: "project",
    valuePattern: "^[a-zA-Z0-9._/@-]+$",
  },
}

export const gcpEndpointAxis: ScopeAxis = {
  id: "endpoint",
  label: "Endpoint",
  targetSlot: "endpoint",
  tone: "a",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: false,
  options: [],
  observable: {
    dimension: "endpoint",
    partitionKey: "project",
    valuePattern: "^[a-zA-Z0-9._/-]+$",
  },
}

export const gcpLocationAxis: ScopeAxis = {
  id: "location",
  label: "Location",
  targetSlot: "location",
  tone: "b",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "location",
    partitionKey: "project",
    valuePattern: "^(?:global|[a-z]{2}(?:-[a-z]+)*(?:-\\d+)?)$",
  },
}

export const gcpOperationAxis: ScopeAxis = {
  id: "operation",
  label: "Operation",
  targetSlot: "operation",
  tone: "c",
  placement: "secondary",
  appliesToGrant: true,
  appliesToStopAsking: false,
  options: [],
}

export const gcpBucketAxis: ScopeAxis = {
  id: "bucket",
  label: "Bucket",
  targetSlot: "bucket",
  tone: "a",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "bucket",
    partitionKey: "project",
    valuePattern: "^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$",
  },
}

export const gcpVertexScopeAxes: ReadonlyArray<ScopeAxis> = [gcpModelAxis, gcpLocationAxis, gcpOperationAxis]
export const gcpVertexEndpointScopeAxes: ReadonlyArray<ScopeAxis> = [gcpEndpointAxis, gcpLocationAxis, gcpOperationAxis]
export const gcpStorageScopeAxes: ReadonlyArray<ScopeAxis> = [gcpBucketAxis, gcpOperationAxis]

/** Static gate-owned `ScopeAxis` descriptors by GCP action family. */
export const gcpScopeAxesForAction = (action: GcpActionName, options?: { readonly hasModel?: boolean }): ReadonlyArray<ScopeAxis> => {
  switch (action) {
    case "vertex.invoke":
      return options?.hasModel === false ? gcpVertexEndpointScopeAxes : gcpVertexScopeAxes
    case "object.read":
    case "object.write":
      return gcpStorageScopeAxes
    default:
      return []
  }
}

/** All static GCP `ScopeAxis` descriptors for schema & observable validation. */
export const gcpScopeAxes: ReadonlyArray<ScopeAxis> = [
  gcpModelAxis,
  gcpEndpointAxis,
  gcpLocationAxis,
  gcpOperationAxis,
  gcpBucketAxis,
]
