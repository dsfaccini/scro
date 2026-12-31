/**
 * Which input members carry which targets (`gate/docs/design/aws-gate.md`
 * §2, "Targets"; §3, "Targets, ARNs and accounts"), and how a member's value
 * becomes a target: a name, or an ARN parsed into its account, region and
 * resource name. The classifier builds no ARN it cannot see.
 *
 * Paths start at the operation's input shape, as `passed-roles.ts` writes
 * them: `.` between members, `[]` for a list member. `classify.test.ts` fails
 * on a path the pinned models lack.
 */
import type { ServiceModelName } from "../model"
import { reservedBucketSuffixes } from "../read/s3"
import { type Arn, isAccountId, parseArn } from "./arn"
import { ClassifyRefusal } from "./refusal"

export type AwsTargetKind =
  | "bucket"
  | "command"
  | "destination"
  | "document"
  | "group"
  | "guardrail"
  | "image"
  | "instance"
  | "job"
  | "key"
  | "keyPair"
  | "logGroup"
  | "model"
  | "parameter"
  | "policy"
  | "provider"
  | "resource"
  | "role"
  | "secret"
  | "securityGroup"
  | "setting"
  | "snapshot"
  | "subnet"
  | "user"
  | "volume"
  | "vpc"
  | "window"

/**
 * Whose account a target is in: one an ARN or an owner member names, the
 * credential's for a target given by name, or unknown for an S3 bucket with no
 * expected owner and an ARN with no account.
 */
export type TargetAccount =
  | { readonly _tag: "Named"; readonly id: string }
  | { readonly _tag: "Credential" }
  | { readonly _tag: "Unknown" }

export interface AwsTarget {
  /** The name the request gave, the name an ARN's resource gives, or `*` for a filtered `BatchGetSecretValue`. */
  readonly name: string
  /** The ARN, when the request named the target by one. */
  readonly arn?: string
  /** The IAM path an ARN carries, `/` through its last `/`. */
  readonly path?: string
  readonly account: TargetAccount
  readonly region: string
  /** The input member it came from, with list indices. */
  readonly where: string
}

/**
 * One target member: its path and kind. `arnOnly` keeps it only when an ARN
 * of its kind names it. `owner` names the sibling member whose account id is
 * the target's account when the value carries none, as a replication
 * destination's `Account`. A `selector` picks targets of its kind the
 * request does not name, as SSM's `Targets` picks nodes by tag: it gives no
 * target, but the operation names the kind, so the policy reads the action's
 * target of that kind as unknown (§6, "Conditions"; spar-12 §1.4).
 */
export interface TargetMember {
  readonly path: string
  readonly kind: AwsTargetKind
  readonly arnOnly?: true
  readonly owner?: string
  readonly selector?: true
}

const m = (path: string, kind: AwsTargetKind, owner?: string): TargetMember =>
  owner === undefined ? { path, kind } : { path, kind, owner }

/** The bucket a model provider's retained prompts and responses go to. */
const dataRetentionBucket: ReadonlyArray<TargetMember> = [m("storageConfiguration.s3BucketArn", "bucket", "s3BucketOwner")]

/** Top-level members that carry the same kind of target on every operation of a service. */
export const serviceTargets: Readonly<Record<ServiceModelName, ReadonlyArray<TargetMember>>> = {
  iam: [
    m("UserName", "user"),
    m("RoleName", "role"),
    m("GroupName", "group"),
    m("PolicyArn", "policy"),
    m("PolicyName", "policy"),
    m("OpenIDConnectProviderArn", "provider"),
    m("SAMLProviderArn", "provider"),
    m("WorkloadIdentityProviderArn", "provider"),
    m("WorkloadIdentityTemplateArn", "provider"),
  ],
  sts: [m("RoleArn", "role")],
  bedrock: [
    m("modelIdentifier", "model"),
    m("modelId", "model"),
    m("baseModelIdentifier", "model"),
    m("sourceModelArn", "model"),
    m("modelArn", "model"),
    m("modelName", "model"),
    m("importedModelName", "model"),
    m("modelSourceIdentifier", "model"),
    m("provisionedModelId", "model"),
    m("inferenceProfileIdentifier", "model"),
    m("endpointArn", "model"),
    m("jobName", "job"),
    m("jobIdentifier", "job"),
    m("jobIdentifiers", "job"),
    m("jobArn", "job"),
    m("guardrailIdentifier", "guardrail"),
  ],
  "bedrock-runtime": [m("modelId", "model"), m("guardrailIdentifier", "guardrail")],
  secretsmanager: [m("SecretId", "secret"), m("SecretIdList", "secret")],
  ec2: [
    m("InstanceId", "instance"),
    m("InstanceIds", "instance"),
    m("VpcId", "vpc"),
    m("SubnetId", "subnet"),
    m("VolumeId", "volume"),
    m("SnapshotId", "snapshot"),
    m("ImageId", "image"),
    m("KeyName", "keyPair"),
    m("KeyPairId", "keyPair"),
  ],
  servicequotas: [],
  ssm: [
    m("DocumentName", "document"),
    m("InstanceIds", "instance"),
    m("InstanceId", "instance"),
    m("CommandId", "command"),
    m("WindowId", "window"),
    m("SettingId", "setting"),
    // Nodes picked by tag, resource group or a file of target locations, in this account or others.
    { path: "Targets", kind: "instance", selector: true },
    { path: "TargetLocations", kind: "instance", selector: true },
    { path: "TargetLocationsURL", kind: "instance", selector: true },
  ],
  s3: [m("Bucket", "bucket"), m("Key", "key")],
}

const ssmParameterByName = [m("Name", "parameter")]
const ssmDocumentByName = [m("Name", "document")]
const ssmPolicyResource: ReadonlyArray<TargetMember> = [{ path: "ResourceArn", kind: "parameter", arnOnly: true }]
const ssmTaskTargets = [m("TaskArn", "document"), m("TaskInvocationParameters.RunCommand.OutputS3BucketName", "bucket")]
const ssmAssociationTargets = [...ssmDocumentByName, m("OutputLocation.S3Location.OutputS3BucketName", "bucket")]

/** Members whose kind depends on the operation, beside the service's. */
export const operationTargets: Readonly<Record<ServiceModelName, Readonly<Record<string, ReadonlyArray<TargetMember>>>>> = {
  iam: {
    CreateOpenIDConnectProvider: [m("Url", "provider")],
    CreateSAMLProvider: [m("Name", "provider")],
    CreateWorkloadIdentityProvider: [m("ProviderName", "provider")],
  },
  sts: {
    GetTrustBundles: [m("ProviderArn", "provider")],
    IssueWorkloadIdentityContext: [m("TargetRoleArn", "role")],
  },
  // The S3 URIs a job reads and writes name its buckets (spar-12 §3.4).
  bedrock: {
    CreateAdvancedPromptOptimizationJob: [m("inputConfig.s3Uri", "bucket"), m("outputConfig.s3Uri", "bucket")],
    CreateCustomModel: [m("modelSourceConfig.s3DataSource.s3Uri", "bucket")],
    CreateEvaluationJob: [
      m("evaluationConfig.automated.datasetMetricConfigs[].dataset.datasetLocation.s3Uri", "bucket"),
      m("evaluationConfig.human.datasetMetricConfigs[].dataset.datasetLocation.s3Uri", "bucket"),
      m("inferenceConfig.ragConfigs[].knowledgeBaseConfig.retrieveAndGenerateConfig.externalSourcesConfiguration.sources[].s3Location.uri", "bucket"),
      m("outputDataConfig.s3Uri", "bucket"),
    ],
    CreateModelCustomizationJob: [
      m("trainingDataConfig.s3Uri", "bucket"),
      m("trainingDataConfig.invocationLogsConfig.invocationLogSource.s3Uri", "bucket"),
      m("validationDataConfig.validators[].s3Uri", "bucket"),
      m("outputDataConfig.s3Uri", "bucket"),
    ],
    CreateModelImportJob: [m("modelDataSource.s3DataSource.s3Uri", "bucket")],
    CreateModelInvocationJob: [
      m("inputDataConfig.s3InputDataConfig.s3Uri", "bucket", "s3BucketOwner"),
      m("outputDataConfig.s3OutputDataConfig.s3Uri", "bucket", "s3BucketOwner"),
    ],
    PutAccountDataRetentionStorage: dataRetentionBucket,
    PutModelInvocationLoggingConfiguration: [
      m("loggingConfig.s3Config.bucketName", "bucket"),
      m("loggingConfig.cloudWatchConfig.logGroupName", "logGroup"),
      m("loggingConfig.cloudWatchConfig.largeDataDeliveryS3Config.bucketName", "bucket"),
    ],
    PutOrganizationDataRetentionStorage: dataRetentionBucket,
    PutProjectDataRetentionStorage: dataRetentionBucket,
  },
  "bedrock-runtime": {
    StartAsyncInvoke: [m("outputDataConfig.s3OutputDataConfig.s3Uri", "bucket", "bucketOwner")],
  },
  secretsmanager: {
    CreateSecret: [m("Name", "secret")],
  },
  ec2: {
    AssociateSecurityGroupVpc: [m("GroupId", "securityGroup")],
    AuthorizeSecurityGroupEgress: [m("GroupId", "securityGroup")],
    AuthorizeSecurityGroupIngress: [m("GroupId", "securityGroup")],
    CreateTags: [m("Resources", "resource")],
    DeleteSecurityGroup: [m("GroupId", "securityGroup")],
    DeleteTags: [m("Resources", "resource")],
    DescribeSecurityGroupReferences: [m("GroupId", "securityGroup")],
    DisassociateSecurityGroupVpc: [m("GroupId", "securityGroup")],
    ModifySecurityGroupAttribute: [m("GroupId", "securityGroup")],
    ModifySecurityGroupRules: [m("GroupId", "securityGroup")],
    ResetSecurityGroupAttribute: [m("GroupId", "securityGroup")],
    RevokeSecurityGroupEgress: [m("GroupId", "securityGroup")],
    RevokeSecurityGroupIngress: [m("GroupId", "securityGroup")],
    UpdateSecurityGroupRuleDescriptionsEgress: [m("GroupId", "securityGroup")],
    UpdateSecurityGroupRuleDescriptionsIngress: [m("GroupId", "securityGroup")],
  },
  servicequotas: {},
  ssm: {
    CreateActivation: [m("IamRole", "role")],
    CreateAssociation: ssmAssociationTargets,
    CreateAssociationBatch: [
      m("Entries[].Name", "document"),
      m("Entries[].InstanceId", "instance"),
      m("Entries[].OutputLocation.S3Location.OutputS3BucketName", "bucket"),
    ],
    CreateDocument: ssmDocumentByName,
    DeleteAssociation: ssmDocumentByName,
    DeleteDocument: ssmDocumentByName,
    DeleteParameter: ssmParameterByName,
    DeleteParameters: [m("Names", "parameter")],
    DeleteResourcePolicy: ssmPolicyResource,
    DescribeAssociation: ssmDocumentByName,
    DescribeDocument: ssmDocumentByName,
    DescribeDocumentPermission: ssmDocumentByName,
    GetConnectionStatus: [m("Target", "instance")],
    GetDocument: ssmDocumentByName,
    GetParameter: ssmParameterByName,
    GetParameterHistory: ssmParameterByName,
    GetParameters: [m("Names", "parameter")],
    GetParametersByPath: [m("Path", "parameter")],
    GetResourcePolicies: ssmPolicyResource,
    LabelParameterVersion: ssmParameterByName,
    ListDocumentMetadataHistory: ssmDocumentByName,
    ListDocumentVersions: ssmDocumentByName,
    ModifyDocumentPermission: ssmDocumentByName,
    PutParameter: ssmParameterByName,
    PutResourcePolicy: ssmPolicyResource,
    RegisterTaskWithMaintenanceWindow: ssmTaskTargets,
    SendCommand: [m("OutputS3BucketName", "bucket")],
    StartChangeRequestExecution: [{ path: "Runbooks", kind: "instance", selector: true }],
    StartSession: [m("Target", "instance")],
    UnlabelParameterVersion: ssmParameterByName,
    UpdateAssociation: ssmAssociationTargets,
    UpdateAssociationStatus: ssmDocumentByName,
    UpdateDocument: ssmDocumentByName,
    UpdateDocumentDefaultVersion: ssmDocumentByName,
    UpdateDocumentMetadata: ssmDocumentByName,
    UpdateMaintenanceWindowTask: ssmTaskTargets,
  },
  s3: {
    DeleteObjects: [m("Delete.Objects[].Key", "key")],
    PutBucketAnalyticsConfiguration: [
      m("AnalyticsConfiguration.StorageClassAnalysis.DataExport.Destination.S3BucketDestination.Bucket", "destination", "BucketAccountId"),
    ],
    PutBucketInventoryConfiguration: [m("InventoryConfiguration.Destination.S3BucketDestination.Bucket", "destination", "AccountId")],
    PutBucketLogging: [m("BucketLoggingStatus.LoggingEnabled.TargetBucket", "destination")],
    PutBucketNotificationConfiguration: [
      m("NotificationConfiguration.TopicConfigurations[].TopicArn", "destination"),
      m("NotificationConfiguration.QueueConfigurations[].QueueArn", "destination"),
      m("NotificationConfiguration.LambdaFunctionConfigurations[].LambdaFunctionArn", "destination"),
    ],
    PutBucketReplication: [m("ReplicationConfiguration.Rules[].Destination.Bucket", "destination", "Account")],
  },
}

/** The members that carry targets on one operation. */
export const targetMembers = (service: ServiceModelName, operation: string): ReadonlyArray<TargetMember> => [
  ...serviceTargets[service],
  ...(operationTargets[service][operation] ?? []),
]

/** The services and resource types an ARN of each kind may name; `undefined` for any. */
const arnFits: Readonly<Record<AwsTargetKind, ReadonlyArray<readonly [service: string, resourceType: string | undefined]> | undefined>> = {
  bucket: [["s3", undefined]],
  command: [["ssm", undefined]],
  destination: undefined,
  document: [["ssm", "document"]],
  group: [["iam", "group"]],
  guardrail: [["bedrock", "guardrail"]],
  image: [["ec2", "image"]],
  instance: [
    ["ec2", "instance"],
    ["ssm", "managed-instance"],
  ],
  job: [["bedrock", undefined]],
  key: [],
  keyPair: [["ec2", "key-pair"]],
  logGroup: [["logs", "log-group"]],
  model: [
    ["bedrock", undefined],
    ["sagemaker", undefined],
  ],
  parameter: [["ssm", "parameter"]],
  policy: [["iam", "policy"]],
  provider: [
    ["iam", "oidc-provider"],
    ["iam", "saml-provider"],
    ["iam", "workload-identity-provider"],
    ["iam", "workload-identity-template"],
  ],
  resource: [["ec2", undefined]],
  role: [["iam", "role"]],
  secret: [["secretsmanager", "secret"]],
  securityGroup: [["ec2", "security-group"]],
  setting: [["ssm", "servicesetting"]],
  snapshot: [["ec2", "snapshot"]],
  subnet: [["ec2", "subnet"]],
  user: [["iam", "user"]],
  volume: [["ec2", "volume"]],
  vpc: [["ec2", "vpc"]],
  window: [["ssm", "maintenancewindow"]],
}

/** The resource type of an ARN's resource: before its first `/` or `:`. */
const resourceType = (resource: string): string => resource.split(/[/:]/, 1)[0] ?? resource

const fitsKind = (kind: AwsTargetKind, arn: Arn): boolean => {
  const fits = arnFits[kind]
  return (
    fits === undefined ||
    fits.some(([service, type]) => service === arn.service && (type === undefined || resourceType(arn.resource) === type))
  )
}

/** The name and IAM path an ARN's resource gives a target of `kind`; a secret ARN with no name is refused (spar-16 §2.1). */
const nameFromArn = (kind: AwsTargetKind, arn: Arn, where: string): { readonly name: string; readonly path?: string } => {
  const r = arn.resource
  switch (kind) {
    case "role":
    case "user":
    case "group":
    case "policy": {
      const rest = r.slice(r.indexOf("/") + 1)
      const last = rest.lastIndexOf("/")
      return last < 0 ? { name: rest, path: "/" } : { name: rest.slice(last + 1), path: `/${rest.slice(0, last + 1)}` }
    }
    case "secret": {
      const name = r.slice("secret:".length)
      if (name === "") throw new ClassifyRefusal("bad-arn", `${where}: a secret ARN that names no secret`)
      return { name }
    }
    case "parameter": {
      // `parameter/app/db` is `/app/db`; `parameter/db` is `db`.
      const rest = r.slice("parameter/".length)
      return { name: rest.includes("/") ? `/${rest}` : rest }
    }
    case "setting":
      return { name: r.slice("servicesetting".length) }
    case "logGroup":
      return { name: r.slice("log-group:".length).replace(/:\*$/, "") }
    case "bucket":
      return { name: r }
    default: {
      const cut = r.search(/[/:]/)
      return { name: cut < 0 ? r : r.slice(cut + 1) }
    }
  }
}

/** A bucket of an `s3://{bucket}/{key}` URI, refusing an empty bucket or one S3 reserves for access points. */
export const parseS3Uri = (uri: string, where: string): { readonly bucket: string; readonly key: string } => {
  const match = /^s3:\/\/([^/]+)\/(.*)$/s.exec(uri)
  const bucket = match?.[1]
  const key = match?.[2]
  if (bucket === undefined || key === undefined) throw new ClassifyRefusal("bad-s3-uri", `${where}: not s3://{bucket}/{key}`)
  if (reservedBucketSuffixes.some((s) => bucket.toLowerCase().endsWith(s))) {
    throw new ClassifyRefusal("bad-s3-uri", `${where}: a bucket name S3 reserves for access points and other bucket types`)
  }
  return { bucket, key }
}

/**
 * The target a member's value names. An ARN must be in the `aws` partition
 * and fit the member's kind; a name takes the credential's account and the
 * call's region (§3).
 */
export const toTarget = (
  member: TargetMember,
  value: string,
  where: string,
  region: string,
): AwsTarget | undefined => {
  // An object key is never an ARN, though it may start with `arn:`.
  const arn = member.kind === "key" ? undefined : parseArn(value)
  if (arn === undefined) {
    if (member.kind !== "key" && value.startsWith("arn:")) throw new ClassifyRefusal("bad-arn", `${where}: an ARN without its six parts`)
    if (member.arnOnly === true) return undefined
    if (member.kind === "bucket" && value.startsWith("s3://")) {
      return { name: parseS3Uri(value, where).bucket, account: { _tag: "Unknown" }, region, where }
    }
    // S3 bucket names are global, so a bucket by name has no account until an owner member names one.
    const account: TargetAccount = member.kind === "bucket" || member.kind === "destination" ? { _tag: "Unknown" } : { _tag: "Credential" }
    return { name: value, account, region, where }
  }
  if (arn.partition !== "aws") throw new ClassifyRefusal("arn-partition", `${where}: an ARN outside the aws partition`)
  if (!fitsKind(member.kind, arn)) {
    if (member.arnOnly === true) return undefined
    throw new ClassifyRefusal("arn-service", `${where}: an ARN whose service or resource type does not fit the member`)
  }
  // A destination outside S3 (a topic, queue or function) is named by its ARN.
  const { name, path } = member.kind === "destination" && arn.service !== "s3" ? { name: value, path: undefined } : nameFromArn(member.kind, arn, where)
  return {
    name,
    arn: value,
    ...(path === undefined ? {} : { path }),
    account:
      arn.account === ""
        ? { _tag: "Unknown" }
        : isAccountId(arn.account) || arn.account === "aws"
          ? { _tag: "Named", id: arn.account }
          : { _tag: "Unknown" },
    region: arn.region === "" ? region : arn.region,
    where,
  }
}
