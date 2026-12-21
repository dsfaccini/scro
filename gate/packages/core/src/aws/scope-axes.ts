/**
 * Gate-owned `ScopeAxis` descriptors for AWS (`#69` Part 2):
 * - Bedrock (`bedrock.invoke`, `bedrock.async_invoke`): Model (`a`), Region (`b`), Operation (`c`)
 * - S3 (`object.read`, `object.put`): Path/Key (`a`), Region (`b`), Operation (`c`)
 * - Secrets/SSM (`secret.read`, `parameter.read`): Path (`a`), Region (`b`)
 *
 * Includes `#76` (`product-principles.md` #11) `observable` metadata on
 * high-cardinality dimensions (models, regions, buckets, secrets, parameters).
 */
import type { ScopeAxis } from "../scope-axis"
import type { AwsActionName } from "./actions"

export const awsModelAxis: ScopeAxis = {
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
    valuePattern: "^[a-zA-Z0-9._:/@-]+$",
  },
}

export const awsGuardrailAxis: ScopeAxis = {
  id: "guardrail",
  label: "Guardrail",
  targetSlot: "guardrail",
  tone: "a",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: false,
  options: [],
  observable: {
    dimension: "guardrail",
    partitionKey: "account",
    valuePattern: "^[a-zA-Z0-9._:/@-]+$",
  },
}

export const awsRegionAxis: ScopeAxis = {
  id: "region",
  label: "Region",
  targetSlot: "region",
  tone: "b",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "region",
    partitionKey: "account",
    valuePattern: "^[a-z]{2}(?:-[a-z]+)+-\\d+$",
  },
}

export const awsOperationAxis: ScopeAxis = {
  id: "operation",
  label: "Operation",
  targetSlot: "operation",
  tone: "c",
  placement: "secondary",
  appliesToGrant: true,
  appliesToStopAsking: false,
  options: [],
}

export const awsKeyAxis: ScopeAxis = {
  id: "key",
  label: "Output key",
  targetSlot: "key",
  tone: "c",
  placement: "secondary",
  appliesToGrant: true,
  appliesToStopAsking: false,
  options: [],
  observable: {
    dimension: "key",
    partitionKey: "bucket",
    valuePattern: "^[^\\u0000]+$",
  },
}

export const awsS3BucketAxis: ScopeAxis = {
  id: "bucket",
  label: "Bucket",
  targetSlot: "bucket",
  tone: "a",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "bucket",
    partitionKey: "account",
    valuePattern: "^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$",
  },
}

export const awsS3KeyAxis: ScopeAxis = {
  id: "path",
  label: "Path",
  targetSlot: "key",
  tone: "a",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: false,
  options: [],
  observable: {
    dimension: "key",
    partitionKey: "bucket",
    valuePattern: "^[^\\u0000]+$",
  },
}

export const awsSecretAxis: ScopeAxis = {
  id: "secret",
  label: "Secret",
  targetSlot: "secret",
  tone: "a",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "secret",
    partitionKey: "account",
    valuePattern: "^[a-zA-Z0-9/_+=.@-]+$",
  },
}

export const awsParameterAxis: ScopeAxis = {
  id: "parameter",
  label: "Parameter",
  targetSlot: "parameter",
  tone: "a",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "parameter",
    partitionKey: "account",
    valuePattern: "^[a-zA-Z0-9/_.-]+$",
  },
}

export const awsBedrockScopeAxes: ReadonlyArray<ScopeAxis> = [awsModelAxis, awsRegionAxis, awsOperationAxis]
export const awsBedrockGuardrailScopeAxes: ReadonlyArray<ScopeAxis> = [awsGuardrailAxis, awsRegionAxis, awsOperationAxis]
export const awsBedrockAsyncScopeAxes: ReadonlyArray<ScopeAxis> = [awsModelAxis, awsRegionAxis, awsKeyAxis]
export const awsS3ScopeAxes: ReadonlyArray<ScopeAxis> = [awsS3BucketAxis, awsRegionAxis, awsOperationAxis]
export const awsSecretScopeAxes: ReadonlyArray<ScopeAxis> = [awsSecretAxis, awsRegionAxis]
export const awsParameterScopeAxes: ReadonlyArray<ScopeAxis> = [awsParameterAxis, awsRegionAxis]

/** Static gate-owned `ScopeAxis` descriptors by AWS action family. */
export const awsScopeAxesForAction = (action: AwsActionName, options?: { readonly hasModel?: boolean }): ReadonlyArray<ScopeAxis> => {
  switch (action) {
    case "bedrock.invoke":
      return options?.hasModel === false ? awsBedrockGuardrailScopeAxes : awsBedrockScopeAxes
    case "bedrock.async_invoke":
      return awsBedrockAsyncScopeAxes
    case "object.read":
    case "object.put":
      return awsS3ScopeAxes
    case "secret.read":
      return awsSecretScopeAxes
    case "parameter.read":
      return awsParameterScopeAxes
    default:
      return []
  }
}

/** All static AWS `ScopeAxis` descriptors for schema & observable validation. */
export const awsScopeAxes: ReadonlyArray<ScopeAxis> = [
  awsModelAxis,
  awsGuardrailAxis,
  awsRegionAxis,
  awsOperationAxis,
  awsKeyAxis,
  awsS3BucketAxis,
  awsS3KeyAxis,
  awsSecretAxis,
  awsParameterAxis,
]
