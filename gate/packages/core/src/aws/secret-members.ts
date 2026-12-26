/**
 * The reviewed list of secret members (`gate/docs/design/aws-gate.md` §3,
 * "Secret members"; glossary: secret member). The `sensitive` flag of the
 * service models is not this list: it also marks names, descriptions, IP
 * addresses and KMS key ids.
 *
 * Paths start at the operation's input or output shape: `.` between members,
 * `[]` for a list member, `{}` for a map value. A path covers every member
 * under it. The generator fails on a path the pinned model lacks.
 *
 * Read by:
 * - the redaction of intents, facts and audit rows (5b step 8);
 * - the declared headers: a header member on this list is never declared, so
 *   the proxy process refuses a request carrying it (`shared-files.ts`);
 * - the mint guard markers: the output members of the locked rows on the IAM,
 *   STS and SSM hosts (`shared-files.ts`);
 * - `decisions.test.ts`, which fails on a `sensitive` member on neither list.
 */
import type { ServiceModelName } from "./model"

export interface SecretMembers {
  readonly input?: ReadonlyArray<string>
  readonly output?: ReadonlyArray<string>
}

const stsCredentials: SecretMembers = { output: ["Credentials.SecretAccessKey", "Credentials.SessionToken"] }

/**
 * The parameters and payloads a maintenance window task runs with. The rest
 * of `TaskInvocationParameters` names the task's role, output bucket and
 * topic, which a target, passed role or finding needs.
 */
const taskInvocationSecrets = [
  "TaskInvocationParameters.Automation.Parameters",
  "TaskInvocationParameters.Lambda.ClientContext",
  "TaskInvocationParameters.Lambda.Payload",
  "TaskInvocationParameters.RunCommand.Parameters",
  "TaskInvocationParameters.StepFunctions.Input",
]

/** SSE-C key headers, `x-amz-server-side-encryption-customer-*`. */
const sseC = ["SSECustomerAlgorithm", "SSECustomerKey", "SSECustomerKeyMD5"]
/** Their copy-source twins, `x-amz-copy-source-server-side-encryption-customer-*`. */
const copySourceSseC = ["CopySourceSSECustomerAlgorithm", "CopySourceSSECustomerKey", "CopySourceSSECustomerKeyMD5"]

export const secretMembers: Readonly<Record<ServiceModelName, Readonly<Record<string, SecretMembers>>>> = {
  iam: {
    ChangePassword: { input: ["NewPassword", "OldPassword"] },
    CreateAccessKey: { output: ["AccessKey.SecretAccessKey"] },
    CreateLoginProfile: { input: ["Password"] },
    CreateSAMLProvider: { input: ["AddPrivateKey"] },
    CreateServiceSpecificCredential: {
      output: ["ServiceSpecificCredential.ServiceCredentialSecret", "ServiceSpecificCredential.ServicePassword"],
    },
    CreateVirtualMFADevice: { output: ["VirtualMFADevice.Base32StringSeed", "VirtualMFADevice.QRCodePNG"] },
    // MFA one-time codes, as S3's `x-amz-mfa`.
    EnableMFADevice: { input: ["AuthenticationCode1", "AuthenticationCode2"] },
    ResetServiceSpecificCredential: {
      output: ["ServiceSpecificCredential.ServiceCredentialSecret", "ServiceSpecificCredential.ServicePassword"],
    },
    ResyncMFADevice: { input: ["AuthenticationCode1", "AuthenticationCode2"] },
    UpdateLoginProfile: { input: ["Password"] },
    UpdateSAMLProvider: { input: ["AddPrivateKey"] },
    UploadServerCertificate: { input: ["PrivateKey"] },
  },
  sts: {
    // An MFA one-time code, and a trusted context provider's signed assertion.
    AssumeRole: { input: ["ProvidedContexts[].ContextAssertion", "TokenCode"], ...stsCredentials },
    AssumeRoleWithSAML: { input: ["SAMLAssertion"], ...stsCredentials },
    AssumeRoleWithWebIdentity: { input: ["WebIdentityToken"], ...stsCredentials },
    AssumeRoot: stsCredentials,
    GetCertificate: { output: ["Certificate"] },
    GetDelegatedAccessToken: { input: ["TradeInToken"], ...stsCredentials },
    GetFederationToken: stsCredentials,
    GetScopedCredentials: stsCredentials,
    GetSessionToken: { input: ["TokenCode"], ...stsCredentials },
    GetWebIdentityToken: { output: ["WebIdentityToken"] },
    IssueWorkloadIdentityContext: { output: ["ProvidedContext.ContextAssertion"] },
  },
  bedrock: {
    // A token the provider takes to bind an application to the account; Bedrock says not to log it.
    StartTrustedAccessProgramAccountApplication: { output: ["result.providerHandoff.applicationToken"] },
    StartTrustedAccessProgramOrganizationApplication: { output: ["result.providerHandoff.applicationToken"] },
    StartTrustedAccessProgramProjectApplication: { output: ["result.providerHandoff.applicationToken"] },
  },
  "bedrock-runtime": {},
  ec2: {
    AttachVerifiedAccessTrustProvider: { output: ["VerifiedAccessTrustProvider.OidcOptions.ClientSecret"] },
    BundleInstance: {
      input: ["Storage.S3.UploadPolicy", "Storage.S3.UploadPolicySignature"],
      output: ["BundleTask.Storage.S3.UploadPolicy", "BundleTask.Storage.S3.UploadPolicySignature"],
    },
    CancelBundleTask: {
      output: ["BundleTask.Storage.S3.UploadPolicy", "BundleTask.Storage.S3.UploadPolicySignature"],
    },
    CopySnapshot: { input: ["PresignedUrl"] },
    CreateDelegateMacVolumeOwnershipTask: { input: ["MacCredentials"] },
    CreateFleet: {
      input: ["LaunchTemplateConfigs[].LaunchTemplateSpecification.LaunchTemplateSpecificationUserData"],
    },
    CreateKeyPair: { output: ["KeyMaterial"] },
    CreateLaunchTemplate: { input: ["LaunchTemplateData.UserData"] },
    CreateLaunchTemplateVersion: {
      input: ["LaunchTemplateData.UserData"],
      output: ["LaunchTemplateVersion.LaunchTemplateData.UserData"],
    },
    CreateMacSystemIntegrityProtectionModificationTask: { input: ["MacCredentials"] },
    CreateVerifiedAccessTrustProvider: {
      input: ["OidcOptions.ClientSecret", "NativeApplicationOidcOptions.ClientSecret"],
      output: ["VerifiedAccessTrustProvider.OidcOptions.ClientSecret"],
    },
    CreateVpnConnection: {
      input: ["Options.TunnelOptions[].PreSharedKey"],
      output: ["VpnConnection.Options.TunnelOptions[].PreSharedKey", "VpnConnection.CustomerGatewayConfiguration"],
    },
    DeleteVerifiedAccessTrustProvider: { output: ["VerifiedAccessTrustProvider.OidcOptions.ClientSecret"] },
    DescribeBundleTasks: {
      output: ["BundleTasks[].Storage.S3.UploadPolicy", "BundleTasks[].Storage.S3.UploadPolicySignature"],
    },
    DescribeConversionTasks: {
      output: [
        "ConversionTasks[].ImportInstance.Volumes[].Image.ImportManifestUrl",
        "ConversionTasks[].ImportVolume.Image.ImportManifestUrl",
      ],
    },
    DescribeImportImageTasks: { output: ["ImportImageTasks[].SnapshotDetails[].Url"] },
    DescribeImportSnapshotTasks: { output: ["ImportSnapshotTasks[].SnapshotTaskDetail.Url"] },
    DescribeLaunchTemplateVersions: { output: ["LaunchTemplateVersions[].LaunchTemplateData.UserData"] },
    DescribeSpotFleetRequests: {
      output: ["SpotFleetRequestConfigs[].SpotFleetRequestConfig.LaunchSpecifications[].UserData"],
    },
    DescribeSpotInstanceRequests: { output: ["SpotInstanceRequests[].LaunchSpecification.UserData"] },
    DescribeVerifiedAccessTrustProviders: {
      output: ["VerifiedAccessTrustProviders[].OidcOptions.ClientSecret"],
    },
    DescribeVpnConnections: {
      output: ["VpnConnections[].Options.TunnelOptions[].PreSharedKey", "VpnConnections[].CustomerGatewayConfiguration"],
    },
    DetachVerifiedAccessTrustProvider: { output: ["VerifiedAccessTrustProvider.OidcOptions.ClientSecret"] },
    ExportVerifiedAccessInstanceClientConfiguration: { output: ["UserTrustProvider.ClientSecret"] },
    GetInstanceUefiData: { output: ["UefiData"] },
    GetLaunchTemplateData: { output: ["LaunchTemplateData.UserData"] },
    GetPasswordData: { output: ["PasswordData"] },
    GetVpnConnectionDeviceSampleConfiguration: { output: ["VpnConnectionDeviceSampleConfiguration"] },
    ImportImage: { input: ["DiskContainers[].Url"], output: ["SnapshotDetails[].Url"] },
    ImportInstance: {
      input: ["LaunchSpecification.UserData", "DiskImages[].Image.ImportManifestUrl"],
      output: [
        "ConversionTask.ImportInstance.Volumes[].Image.ImportManifestUrl",
        "ConversionTask.ImportVolume.Image.ImportManifestUrl",
      ],
    },
    ImportSnapshot: { input: ["DiskContainer.Url"], output: ["SnapshotTaskDetail.Url"] },
    ImportVolume: {
      input: ["Image.ImportManifestUrl"],
      output: [
        "ConversionTask.ImportInstance.Volumes[].Image.ImportManifestUrl",
        "ConversionTask.ImportVolume.Image.ImportManifestUrl",
      ],
    },
    ModifyFleet: {
      input: ["LaunchTemplateConfigs[].LaunchTemplateSpecification.LaunchTemplateSpecificationUserData"],
    },
    ModifyInstanceAttribute: { input: ["Value", "UserData.Value"] },
    ModifyVerifiedAccessTrustProvider: {
      input: ["OidcOptions.ClientSecret", "NativeApplicationOidcOptions.ClientSecret"],
      output: ["VerifiedAccessTrustProvider.OidcOptions.ClientSecret"],
    },
    ModifyVpnConnection: {
      output: ["VpnConnection.Options.TunnelOptions[].PreSharedKey", "VpnConnection.CustomerGatewayConfiguration"],
    },
    ModifyVpnConnectionOptions: {
      output: ["VpnConnection.Options.TunnelOptions[].PreSharedKey", "VpnConnection.CustomerGatewayConfiguration"],
    },
    ModifyVpnTunnelCertificate: {
      output: ["VpnConnection.Options.TunnelOptions[].PreSharedKey", "VpnConnection.CustomerGatewayConfiguration"],
    },
    ModifyVpnTunnelOptions: {
      input: ["TunnelOptions"],
      output: ["VpnConnection.Options.TunnelOptions[].PreSharedKey", "VpnConnection.CustomerGatewayConfiguration"],
    },
    RequestSpotFleet: { input: ["SpotFleetRequestConfig.LaunchSpecifications[].UserData"] },
    RequestSpotInstances: {
      input: ["LaunchSpecification.UserData"],
      output: ["SpotInstanceRequests[].LaunchSpecification.UserData"],
    },
    RunInstances: { input: ["UserData"] },
    RunScheduledInstances: { input: ["LaunchSpecification.UserData"] },
  },
  servicequotas: {},
  secretsmanager: {
    BatchGetSecretValue: { output: ["SecretValues[].SecretBinary", "SecretValues[].SecretString"] },
    CreateSecret: { input: ["SecretBinary", "SecretString"] },
    GetRandomPassword: { output: ["RandomPassword"] },
    GetSecretValue: { output: ["SecretBinary", "SecretString"] },
    PutSecretValue: { input: ["RotationToken", "SecretBinary", "SecretString"] },
    UpdateSecret: { input: ["SecretBinary", "SecretString"] },
  },
  ssm: {
    CreateActivation: { output: ["ActivationCode"] },
    CreateAssociation: { input: ["Parameters"] },
    CreateAssociationBatch: { input: ["Entries[].Parameters"] },
    // A repository configuration can hold the repository's credentials.
    CreatePatchBaseline: { input: ["Sources[].Configuration"] },
    GetAccessToken: { output: ["Credentials.SecretAccessKey", "Credentials.SessionToken"] },
    GetDeployablePatchSnapshotForInstance: { input: ["BaselineOverride.Sources[].Configuration"] },
    GetParameter: { output: ["Parameter.Value"] },
    GetParameterHistory: { output: ["Parameters[].Value"] },
    GetParameters: { output: ["Parameters[].Value"] },
    GetParametersByPath: { output: ["Parameters[].Value"] },
    PutParameter: { input: ["Value"] },
    RegisterTaskWithMaintenanceWindow: { input: [...taskInvocationSecrets, "TaskParameters"] },
    // A session token opens the session's own stream, not AWS access: a secret
    // member, but no mint guard marker, since `ssm.session` is not locked.
    ResumeSession: { output: ["TokenValue"] },
    SendCommand: { input: ["Parameters"] },
    StartSession: { output: ["TokenValue"] },
    UpdateAssociation: { input: ["Parameters"] },
    UpdateMaintenanceWindowTask: { input: [...taskInvocationSecrets, "TaskParameters"] },
    UpdatePatchBaseline: { input: ["Sources[].Configuration"] },
  },
  s3: {
    CompleteMultipartUpload: { input: sseC },
    CopyObject: { input: [...sseC, ...copySourceSseC] },
    CreateMultipartUpload: { input: sseC },
    CreateSession: { output: ["Credentials.SecretAccessKey", "Credentials.SessionToken"] },
    // `x-amz-mfa`: a one-time code.
    DeleteObject: { input: ["MFA"] },
    DeleteObjects: { input: ["MFA"] },
    GetObject: { input: sseC },
    GetObjectAttributes: { input: sseC },
    HeadObject: { input: sseC },
    ListParts: { input: sseC },
    PutBucketVersioning: { input: ["MFA"] },
    // `x-amz-bucket-object-lock-token`: a token from AWS Support.
    PutBucketReplication: { input: ["Token"] },
    PutObject: { input: sseC },
    PutObjectLockConfiguration: { input: ["Token"] },
    SelectObjectContent: { input: sseC },
    UploadPart: { input: sseC },
    UploadPartCopy: { input: [...sseC, ...copySourceSseC] },
  },
}

/**
 * `sensitive` members reviewed as not secret. An entry covers every
 * occurrence of its shape, narrowed by `side` and `operation` when given.
 */
export interface NotSecret {
  readonly shape: string
  readonly side?: "input" | "output"
  readonly operation?: string
}

/**
 * Echoes in a response of an input that is a secret member. The gate never
 * reads a response, so they are not secret members; the input is redacted
 * where the agent sends it. The reads that return them are `ssm.data_read`
 * (C56), which the proxy process never fetches; the writes that echo their
 * own input sit in `ssm.run` or `write.other`, which ask.
 */
const ssmEchoes: ReadonlyArray<NotSecret> = [
  { shape: "Parameters", side: "output" },
  { shape: "MaintenanceWindowTaskParameters", side: "output" },
  { shape: "MaintenanceWindowTaskParametersList", side: "output" },
  { shape: "MaintenanceWindowExecutionTaskInvocationParameters", side: "output" },
  { shape: "MaintenanceWindowLambdaPayload", side: "output" },
  { shape: "MaintenanceWindowStepFunctionsInput", side: "output" },
  { shape: "PatchSourceConfiguration", side: "output" },
]

export const notSecret: Readonly<Record<ServiceModelName, ReadonlyArray<NotSecret>>> = {
  iam: [
    // Unverified that it returns seeds in practice (aws-gate.md "Unverified"); it stays `read`.
    { shape: "BootstrapDatum", operation: "ListVirtualMFADevices" },
  ],
  sts: [
    // The end user's identity and the identity provider's claims that STS set in the session: no credential.
    { shape: "TrustedIdentityPropagationContext", side: "output" },
  ],
  // Prompts, documents, policy texts, names and descriptions: the person's
  // data, never a credential.
  bedrock: [
    { shape: "AutomatedReasoningLogicStatementContent" },
    { shape: "AutomatedReasoningNaturalLanguageStatementContent" },
    { shape: "AutomatedReasoningPolicyAnnotationFeedbackNaturalLanguage" },
    { shape: "AutomatedReasoningPolicyAnnotationIngestContent" },
    { shape: "AutomatedReasoningPolicyAnnotationRuleNaturalLanguage" },
    { shape: "AutomatedReasoningPolicyBuildDocumentBlob" },
    { shape: "AutomatedReasoningPolicyBuildDocumentDescription" },
    { shape: "AutomatedReasoningPolicyBuildDocumentName" },
    { shape: "AutomatedReasoningPolicyBuildFeedback" },
    { shape: "AutomatedReasoningPolicyBuildResultAssetName" },
    { shape: "AutomatedReasoningPolicyDefinitionRuleAlternateExpression" },
    { shape: "AutomatedReasoningPolicyDefinitionRuleExpression" },
    { shape: "AutomatedReasoningPolicyDefinitionTypeDescription" },
    { shape: "AutomatedReasoningPolicyDefinitionTypeName" },
    { shape: "AutomatedReasoningPolicyDefinitionTypeValueDescription" },
    { shape: "AutomatedReasoningPolicyDefinitionVariableDescription" },
    { shape: "AutomatedReasoningPolicyDefinitionVariableName" },
    { shape: "AutomatedReasoningPolicyDescription" },
    { shape: "AutomatedReasoningPolicyJustificationText" },
    { shape: "AutomatedReasoningPolicyLineText" },
    { shape: "AutomatedReasoningPolicyName" },
    { shape: "AutomatedReasoningPolicyScenarioAlternateExpression" },
    { shape: "AutomatedReasoningPolicyScenarioExpression" },
    { shape: "AutomatedReasoningPolicyStatementText" },
    { shape: "AutomatedReasoningPolicyTestGuardContent" },
    { shape: "AutomatedReasoningPolicyTestQueryContent" },
    { shape: "ByteContentBlob" },
    { shape: "CustomMetricDefinition" },
    { shape: "EvaluationDatasetName" },
    { shape: "EvaluationJobDescription" },
    { shape: "EvaluationJobIdentifier" },
    { shape: "EvaluationMetricDescription" },
    { shape: "EvaluationMetricName" },
    { shape: "EvaluationModelInferenceParams" },
    { shape: "FieldsForReranking" },
    { shape: "GuardrailBlockedMessaging" },
    { shape: "GuardrailContentFilterAction" },
    { shape: "GuardrailContentFiltersTierName" },
    { shape: "GuardrailContextualGroundingAction" },
    { shape: "GuardrailContextualGroundingTierName" },
    { shape: "GuardrailDescription" },
    { shape: "GuardrailFailureRecommendation" },
    { shape: "GuardrailModality" },
    { shape: "GuardrailName" },
    { shape: "GuardrailStatusReason" },
    { shape: "GuardrailTopicAction" },
    { shape: "GuardrailTopicDefinition" },
    { shape: "GuardrailTopicExample" },
    { shape: "GuardrailTopicName" },
    { shape: "GuardrailTopicsTierName" },
    { shape: "GuardrailWordAction" },
    { shape: "HumanTaskInstructions" },
    { shape: "Identifier" },
    { shape: "InferenceProfileDescription" },
    { shape: "Message" },
    { shape: "MetadataAttributeSchema" },
    { shape: "ProjectName" },
    { shape: "PromptRouterDescription" },
    { shape: "RequestMetadataMap" },
    { shape: "RetrievalFilter" },
    { shape: "TextPromptTemplate" },
  ],
  // Model input and output: the person's data, never a credential.
  "bedrock-runtime": [
    { shape: "AsyncInvokeMessage" },
    { shape: "AudioSource" },
    { shape: "BidirectionalInputPayloadPart" },
    { shape: "BidirectionalOutputPayloadPart" },
    { shape: "Body" },
    { shape: "ErrorBlock" },
    { shape: "GuardrailAutomatedReasoningStatementLogicContent" },
    { shape: "GuardrailAutomatedReasoningStatementNaturalLanguageContent" },
    { shape: "GuardrailChecksTextContent" },
    { shape: "GuardrailConverseImageBlock" },
    { shape: "GuardrailImageBlock" },
    { shape: "ImageSource" },
    { shape: "ModelInputPayload" },
    { shape: "OutputFormatStructure" },
    { shape: "PayloadPart" },
    { shape: "PromptVariableMap" },
    { shape: "ReasoningContentBlock" },
    { shape: "ReasoningContentBlockDelta" },
    { shape: "RequestMetadata" },
    { shape: "RequestMetadataJson" },
  ],
  secretsmanager: [],
  ec2: [
    // NitroTPM public endorsement key, UEFI variable store input, plain status description,
    // and the scheduled launch spec container (whose UserData member is redacted in secretMembers).
    { shape: "EkPubKeyValue", side: "output" },
    { shape: "ImageUefiDataRequest", side: "input" },
    { shape: "ReportInstanceStatusRequestDescription", side: "input" },
    { shape: "ScheduledInstancesLaunchSpecification", side: "input" },
  ],
  servicequotas: [],
  ssm: [
    { shape: "IPAddress" },
    { shape: "IpAddress" },
    { shape: "MaintenanceWindowDescription" },
    { shape: "OwnerInformation" },
    ...ssmEchoes,
  ],
  // KMS key ids and encryption context: a cross-account finding needs them
  // (§3, "Targets, ARNs and accounts"), and the proxy's record shows the key
  // id as a declared header.
  s3: [{ shape: "NonEmptyKmsKeyArnString" }, { shape: "SSEKMSEncryptionContext" }, { shape: "SSEKMSKeyId" }],
}

/**
 * Operations whose output holds a secret member and that sit in `read`:
 * `GetRandomPassword` answers a fresh value, not a stored one (§2). The
 * proxy process never fetches them (`aws_floor.json`).
 */
export const secretOutputReads: Readonly<Partial<Record<ServiceModelName, ReadonlyArray<string>>>> = {
  secretsmanager: ["GetRandomPassword"],
}
