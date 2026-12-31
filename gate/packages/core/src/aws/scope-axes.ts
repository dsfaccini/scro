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

export const awsInstanceAxis: ScopeAxis = {
  id: "instance",
  label: "Instance",
  targetSlot: "instance",
  tone: "a",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: true,
  options: [],
  observable: {
    dimension: "instance",
    partitionKey: "account",
    valuePattern: "^[a-zA-Z0-9._:/-]+$",
  },
}

export const awsSecurityGroupAxis: ScopeAxis = {
  id: "securityGroup",
  label: "Security group",
  targetSlot: "securityGroup",
  tone: "a",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: false,
  options: [],
  observable: {
    dimension: "securityGroup",
    partitionKey: "account",
    valuePattern: "^[a-zA-Z0-9._:/-]+$",
  },
}

export const awsVpcAxis: ScopeAxis = {
  id: "vpc",
  label: "VPC",
  targetSlot: "vpc",
  tone: "a",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: false,
  options: [],
  observable: {
    dimension: "vpc",
    partitionKey: "account",
    valuePattern: "^[a-zA-Z0-9._:/-]+$",
  },
}

export const awsSubnetAxis: ScopeAxis = {
  id: "subnet",
  label: "Subnet",
  targetSlot: "subnet",
  tone: "a",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: false,
  options: [],
  observable: {
    dimension: "subnet",
    partitionKey: "account",
    valuePattern: "^[a-zA-Z0-9._:/-]+$",
  },
}

export const awsVolumeAxis: ScopeAxis = {
  id: "volume",
  label: "Volume",
  targetSlot: "volume",
  tone: "a",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: false,
  options: [],
  observable: {
    dimension: "volume",
    partitionKey: "account",
    valuePattern: "^[a-zA-Z0-9._:/-]+$",
  },
}

export const awsSnapshotAxis: ScopeAxis = {
  id: "snapshot",
  label: "Snapshot",
  targetSlot: "snapshot",
  tone: "a",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: false,
  options: [],
  observable: {
    dimension: "snapshot",
    partitionKey: "account",
    valuePattern: "^[a-zA-Z0-9._:/-]+$",
  },
}

export const awsImageAxis: ScopeAxis = {
  id: "image",
  label: "Image",
  targetSlot: "image",
  tone: "a",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: false,
  options: [],
  observable: {
    dimension: "image",
    partitionKey: "account",
    valuePattern: "^[a-zA-Z0-9._:/-]+$",
  },
}

export const awsKeyPairAxis: ScopeAxis = {
  id: "keyPair",
  label: "Key pair",
  targetSlot: "keyPair",
  tone: "a",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: false,
  options: [],
  observable: {
    dimension: "keyPair",
    partitionKey: "account",
    valuePattern: "^[^\\u0000]+$",
  },
}

export const awsResourceAxis: ScopeAxis = {
  id: "resource",
  label: "Resource",
  targetSlot: "resource",
  tone: "a",
  placement: "primary",
  appliesToGrant: false,
  appliesToStopAsking: false,
  options: [],
  observable: {
    dimension: "resource",
    partitionKey: "account",
    valuePattern: "^[a-zA-Z0-9._:/-]+$",
  },
}

export const awsBedrockScopeAxes: ReadonlyArray<ScopeAxis> = [awsModelAxis, awsRegionAxis, awsOperationAxis]
export const awsBedrockGuardrailScopeAxes: ReadonlyArray<ScopeAxis> = [awsGuardrailAxis, awsRegionAxis, awsOperationAxis]
export const awsBedrockAsyncScopeAxes: ReadonlyArray<ScopeAxis> = [awsModelAxis, awsRegionAxis, awsKeyAxis]
export const awsS3ScopeAxes: ReadonlyArray<ScopeAxis> = [awsS3BucketAxis, awsS3KeyAxis, awsRegionAxis, awsOperationAxis]
export const awsSecretScopeAxes: ReadonlyArray<ScopeAxis> = [awsSecretAxis, awsRegionAxis]
export const awsParameterScopeAxes: ReadonlyArray<ScopeAxis> = [awsParameterAxis, awsRegionAxis]
export const awsEc2ScopeAxes: ReadonlyArray<ScopeAxis> = [
  awsInstanceAxis,
  awsSecurityGroupAxis,
  awsVpcAxis,
  awsSubnetAxis,
  awsVolumeAxis,
  awsSnapshotAxis,
  awsImageAxis,
  awsKeyPairAxis,
  awsResourceAxis,
  awsRegionAxis,
  awsOperationAxis,
]

/** Static gate-owned `ScopeAxis` descriptors by AWS action family. */
export const awsScopeAxesForAction = (action: AwsActionName, options?: { readonly hasModel?: boolean }): ReadonlyArray<ScopeAxis> => {
  switch (action) {
    case "bedrock.invoke":
      return options?.hasModel === false ? awsBedrockGuardrailScopeAxes : awsBedrockScopeAxes
    case "bedrock.async_invoke":
      return awsBedrockAsyncScopeAxes
    case "object.read":
    case "object.put":
    case "object.delete":
      return awsS3ScopeAxes
    case "secret.read":
      return awsSecretScopeAxes
    case "parameter.read":
      return awsParameterScopeAxes
    case "ec2.data_read":
    case "ec2.instance_write":
    case "ec2.network_write":
    case "ec2.storage_write":
    case "ec2.key_pair_write":
    case "ec2.key_pair_mint":
    case "ec2.tag_write":
    case "ec2.policy_write":
      return awsEc2ScopeAxes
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
  awsInstanceAxis,
  awsSecurityGroupAxis,
  awsVpcAxis,
  awsSubnetAxis,
  awsVolumeAxis,
  awsSnapshotAxis,
  awsImageAxis,
  awsKeyPairAxis,
  awsResourceAxis,
]
