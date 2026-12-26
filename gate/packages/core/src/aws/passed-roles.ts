/**
 * The PassRole member table (`gate/docs/design/aws-gate.md` §3, "Passed
 * roles"; glossary: passed role). The service reference says which operations
 * AWS authorizes as `iam:PassRole` but names no member, and botocore has no
 * PassRole trait, so this table maps each operation to the input members that
 * carry the role. The classifier adds `iam.pass_role` for each role it finds.
 *
 * `unplaced` names where a role sits that the gate cannot read, such as an SSM
 * document parameter. Then `iam.pass_role` asks with the role unknown.
 *
 * `passed-roles.test.ts` keeps it honest: every operation the service
 * reference marks PassRole has an entry, and every string input member whose
 * name contains `role` is in the table or in `notRoles`. The table takes the
 * union of the two sources where they disagree.
 */
import type { ServiceModelName } from "./model"

export interface PassedRoles {
  readonly roles: ReadonlyArray<string>
  readonly unplaced?: string
  /** Only emit `unplaced` when this member path is present in the request. */
  readonly whenPresent?: string
}

export const passedRoles: Readonly<Record<ServiceModelName, Readonly<Record<string, PassedRoles>>>> = {
  iam: {
    // The role an instance profile hands to EC2.
    AddRoleToInstanceProfile: { roles: ["RoleName"] },
  },
  sts: {},
  bedrock: {
    CreateCustomModel: { roles: ["roleArn"] },
    CreateEvaluationJob: { roles: ["roleArn"] },
    CreateMarketplaceModelEndpoint: { roles: ["endpointConfig.sageMaker.executionRole"] },
    CreateModelCustomizationJob: { roles: ["roleArn"] },
    CreateModelImportJob: { roles: ["roleArn"] },
    CreateModelInvocationJob: { roles: ["roleArn"] },
    PutModelInvocationLoggingConfiguration: { roles: ["loggingConfig.cloudWatchConfig.roleArn"] },
    UpdateMarketplaceModelEndpoint: { roles: ["endpointConfig.sageMaker.executionRole"] },
  },
  "bedrock-runtime": {},
  ec2: {
    AssociateEnclaveCertificateIamRole: { roles: ["RoleArn"] },
    AssociateIamInstanceProfile: { roles: [], unplaced: "the IAM role attached to IamInstanceProfile" },
    CreateFlowLogs: { roles: ["DeliverLogsPermissionArn", "DeliverCrossAccountRole"] },
    CreateLaunchTemplate: {
      roles: [],
      unplaced: "the IAM role attached to LaunchTemplateData.IamInstanceProfile",
      whenPresent: "LaunchTemplateData.IamInstanceProfile",
    },
    CreateLaunchTemplateVersion: {
      roles: [],
      unplaced: "the IAM role attached to LaunchTemplateData.IamInstanceProfile",
      whenPresent: "LaunchTemplateData.IamInstanceProfile",
    },
    ExportImage: { roles: ["RoleName"] },
    ImportImage: { roles: ["RoleName"] },
    ImportSnapshot: { roles: ["RoleName"] },
    ReplaceIamInstanceProfileAssociation: { roles: [], unplaced: "the IAM role attached to IamInstanceProfile" },
    RequestSpotFleet: {
      roles: ["SpotFleetRequestConfig.IamFleetRole"],
      unplaced: "the IAM role attached to LaunchSpecifications[].IamInstanceProfile",
      whenPresent: "SpotFleetRequestConfig.LaunchSpecifications[].IamInstanceProfile",
    },
    RequestSpotInstances: {
      roles: [],
      unplaced: "the IAM role attached to LaunchSpecification.IamInstanceProfile",
      whenPresent: "LaunchSpecification.IamInstanceProfile",
    },
    RunInstances: {
      roles: [],
      unplaced: "the IAM role attached to IamInstanceProfile",
      whenPresent: "IamInstanceProfile",
    },
    RunScheduledInstances: {
      roles: [],
      unplaced: "the IAM role attached to LaunchSpecification.IamInstanceProfile",
      whenPresent: "LaunchSpecification.IamInstanceProfile",
    },
  },
  servicequotas: {},
  secretsmanager: {
    // The role Secrets Manager assumes to replicate the secret to another account.
    AssociateCrossAccountReplica: { roles: ["ReplicationRoleARN"] },
    RotateSecret: { roles: ["ExternalSecretRotationRoleArn"] },
  },
  ssm: {
    CreateActivation: { roles: ["IamRole"] },
    CreateAssociation: { roles: ["AssociationDispatchAssumeRole", "TargetLocations[].ExecutionRoleName"] },
    CreateAssociationBatch: {
      roles: ["AssociationDispatchAssumeRole", "Entries[].TargetLocations[].ExecutionRoleName"],
    },
    CreateCloudConnector: { roles: ["RoleArn"] },
    CreateDocument: { roles: [], unplaced: "the document's assumeRole, inside Content" },
    // The service reference names iam:PassRole on these two reads; they pass no role.
    DescribeAutomationStepExecutions: { roles: [] },
    GetAutomationExecution: { roles: [] },
    // The role every EC2 instance in the account and Region gets for Systems Manager (DHMC).
    RegisterDefaultHostManagementConfiguration: { roles: ["RoleArn"] },
    RegisterTaskWithMaintenanceWindow: {
      roles: ["ServiceRoleArn", "TaskInvocationParameters.RunCommand.ServiceRoleArn"],
    },
    SendCommand: { roles: ["ServiceRoleArn"] },
    StartAutomationExecution: {
      roles: ["TargetLocations[].ExecutionRoleName"],
      unplaced: "the AutomationAssumeRole document parameter, inside Parameters",
    },
    StartChangeRequestExecution: {
      roles: ["Runbooks[].TargetLocations[].ExecutionRoleName"],
      unplaced: "each runbook's AutomationAssumeRole document parameter, inside Runbooks[].Parameters",
    },
    UpdateAssociation: { roles: ["AssociationDispatchAssumeRole", "TargetLocations[].ExecutionRoleName"] },
    UpdateDocument: { roles: [], unplaced: "the document's assumeRole, inside Content" },
    UpdateMaintenanceWindowTask: {
      roles: ["ServiceRoleArn", "TaskInvocationParameters.RunCommand.ServiceRoleArn"],
    },
    UpdateManagedInstanceRole: { roles: ["IamRole"] },
    UpdateServiceSetting: { roles: [], unplaced: "SettingValue, which names a role for some settings" },
  },
  s3: {
    // These three carry a role member but the service reference lists no PassRole for them.
    CreateBucketMetadataConfiguration: { roles: ["MetadataConfiguration.AnnotationTableConfiguration.Role"] },
    PutBucketNotification: { roles: ["NotificationConfiguration.CloudFunctionConfiguration.InvocationRole"] },
    PutBucketReplication: { roles: ["ReplicationConfiguration.Role"] },
    UpdateBucketMetadataAnnotationTableConfiguration: { roles: ["AnnotationTableConfiguration.Role"] },
  },
}

/** IAM's `RoleName` on the operations that manage a role: the target, not a role handed to a service. */
const managedRole = ["RoleName"]

/** String input members whose name contains `role`, reviewed as carrying no passed role. */
export const notRoles: Readonly<Record<ServiceModelName, Readonly<Record<string, ReadonlyArray<string>>>>> = {
  iam: {
    AttachRolePolicy: managedRole,
    // A trust policy document, not a role.
    CreateRole: ["AssumeRolePolicyDocument", "RoleName"],
    DeleteRole: managedRole,
    DeleteRolePermissionsBoundary: managedRole,
    DeleteRolePolicy: managedRole,
    DeleteServiceLinkedRole: managedRole,
    DetachRolePolicy: managedRole,
    GetRole: managedRole,
    GetRolePolicy: managedRole,
    ListAttachedRolePolicies: managedRole,
    ListInstanceProfilesForRole: managedRole,
    ListRolePolicies: managedRole,
    ListRoleTags: managedRole,
    PutRolePermissionsBoundary: managedRole,
    PutRolePolicy: managedRole,
    RemoveRoleFromInstanceProfile: managedRole,
    TagRole: managedRole,
    UntagRole: managedRole,
    UpdateAssumeRolePolicy: managedRole,
    UpdateRole: managedRole,
    UpdateRoleDescription: managedRole,
  },
  // The role the caller assumes, which `sts.credential_mint` names, and the session's name.
  sts: {
    AssumeRole: ["RoleArn", "RoleSessionName"],
    AssumeRoleWithSAML: ["RoleArn"],
    AssumeRoleWithWebIdentity: ["RoleArn", "RoleSessionName"],
    IssueWorkloadIdentityContext: ["TargetRoleArn"],
  },
  bedrock: {},
  // A message's author, `user` or `assistant`.
  "bedrock-runtime": {
    Converse: ["messages[].role"],
    ConverseStream: ["messages[].role"],
    CountTokens: ["input.converse.messages[].role"],
    InvokeGuardrailChecks: ["messages[].role"],
  },
  secretsmanager: {},
  ec2: {
    DescribeCapacityReservationBillingRequests: ["Role"],
    DisassociateEnclaveCertificateIamRole: ["RoleArn"],
  },
  servicequotas: {},
  ssm: {
    // A preview runs nothing, so it passes no role.
    StartExecutionPreview: ["ExecutionInputs.Automation.TargetLocations[].ExecutionRoleName"],
  },
  s3: {},
}
