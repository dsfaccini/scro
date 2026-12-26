/**
 * The secret list (`docs/design/railway.md` §8.6): the selections whose
 * answer holds a secret or data that can carry one, and where the
 * classifier counts them (§8.2 step 7, R§1).
 *
 * - **At the root:** a `Query` coordinate on the list is the action on the
 *   targets its arguments name.
 * - **One hop down:** a coordinate on the list selected directly on the
 *   object a root returns, where `secretHops` lists that root for it: the
 *   root names the object by argument, so its targets are the object's.
 * - **Anywhere else** the classifier refuses it: through another object edge
 *   (`project`, `environments`, `sourceEnvironment`, `service`, `me`, a
 *   connection's `edges`), the object is not the one the root names; in a
 *   mutation's answer, no CLI document selects one. `InviteCode.code` is
 *   `access.grant`, locked, wherever it is selected.
 *
 * `reviewedOutputs` places every other output coordinate that
 * `decisions.test.ts` flags: one typed by a custom scalar or `JSON`, or
 * named like a secret.
 */
import type { RailwayActionName } from "./actions"

export interface SecretCoordinate {
  readonly action: Extract<RailwayActionName, "secret.read" | "data.read" | "access.grant">
  /**
   * Counts only when its `decryptVariables` argument is not `false`. Absent
   * counts as `true`, though Railway answered no value without it in the
   * dogfood (§8.6): the schema names no default.
   */
  readonly decrypt?: true
}

const secret: SecretCoordinate = { action: "secret.read" }
const decrypted: SecretCoordinate = { action: "secret.read", decrypt: true }
const data: SecretCoordinate = { action: "data.read" }

/** Every coordinate on the secret list (§8.6). */
export const secretCoordinates: Readonly<Record<string, SecretCoordinate>> = {
  "Query.variables": secret,
  "Query.variablesForServiceDeployment": secret,
  "Query.bucketS3Credentials": secret,
  "DeploymentSnapshot.variables": secret,
  "Environment.config": decrypted,
  "EnvironmentPatch.patch": decrypted,
  // A project token's is masked, its prefix and last four characters (the dogfood); an API token's
  // was not readable with a workspace token. Both stay on the list (§8.6).
  "ApiToken.displayToken": secret,
  "ProjectToken.displayToken": secret,
  "ProviderAuth.metadata": secret,
  // A webhook URL; a Slack or Discord one is a bearer credential (R§6).
  "NotificationChannel.config": secret,
  // A patch diff may hold variable values (R§6). The dogfood found none in audit log or event payloads,
  // and could not read history entries or operations with a workspace token. All stay on the list (§8.6).
  "AuditLog.payload": secret,
  "AuditLog.context": secret,
  "Event.payload": secret,
  "Event.activityPayload": secret,
  "NotificationInstance.payload": secret,
  "ProjectHistoryEntry.changes": secret,
  "ProjectHistoryEntry.payload": secret,
  "ProjectHistoryEntry.activityPayload": secret,
  "ProjectOperation.changes": secret,
  // Logs and traces: an app can print its variables; HTTP logs hold visitor addresses and paths.
  "Query.buildLogs": data,
  "Query.deploymentLogs": data,
  "Query.environmentLogs": data,
  "Query.httpLogs": data,
  "Query.dnsQueryLogs": data,
  "Query.networkFlowLogs": data,
  "Query.trace": data,
  "Query.traces": data,
  "Query.railqlQuery": data,
  // A cloud agent's output and prompts.
  "Query.cloudAgentTask": data,
  "Query.cloudAgentTasks": data,
  "CloudAgent.sessions": data,
  // An automatic diagnosis of a failed deployment, read from its logs.
  "Deployment.diagnosis": data,
  // A working invite link (R§6); the query may create one, as its mutation twin does.
  "InviteCode.code": { action: "access.grant" },
  "Query.projectInviteCode": { action: "access.grant" },
}

/**
 * The roots under which a coordinate of the list counts one hop down, the
 * root naming the object by its arguments. Every secret read the CLI makes
 * has one of these shapes or sits at the root.
 */
export const secretHops: Readonly<Record<string, ReadonlyArray<string>>> = {
  environment: ["Environment.config"],
  environmentStagedChanges: ["EnvironmentPatch.patch"],
  deploymentSnapshot: ["DeploymentSnapshot.variables"],
  deployment: ["Deployment.diagnosis"],
  cloudAgent: ["CloudAgent.sessions"],
  cloudAgents: ["CloudAgent.sessions"],
  myCloudAgents: ["CloudAgent.sessions"],
}

/** The words that flag an output coordinate for review by its name (§8.6). */
export const flaggedWords = /token|password|secret|privatekey|credentials|key|code|url|webhook|config|payload/i

/**
 * A flagged output coordinate off the secret list, placed:
 *
 * - `under`: its type is reached only from these root fields, each of which
 *   guards it (a secret or data root, or a mutation whose row is
 *   `secret.read`, `data.read`, locked or deny). `decisions.test.ts` checks
 *   the reach on the schema.
 * - `read`: reviewed, not a secret, and why.
 * - `dogfood`: read until the dogfood reads it with a token outside scro
 *   (§8.6, §10); a value found there moves it to the list.
 */
export type OutputReview = { readonly under: ReadonlyArray<string> } | { readonly read: string } | { readonly dogfood: string }

const read = (reason: string): OutputReview => ({ read: reason })
const under = (...roots: ReadonlyArray<string>): OutputReview => ({ under: roots })
const dogfood = (reason: string): OutputReview => ({ dogfood: reason })

const number = read("a number or a flag, named like a secret only by a word in it")
const publicUrl = read("a public or dashboard URL that grants nothing")
const publicKey = read("a public key")
const templateCode = read("a template's public code")
const dnsProof = read("a DNS proof a domain's owner publishes")
const uiState = read("canvas and UI state")
const iac = read("infrastructure-as-code bookkeeping: resource names and owners, no values")
const planLimit = read("plan limits")
const flag = read("a runtime flag's value or rule, which the person's apps read; not a credential (inference)")
const edge = read("edge rules and cache settings")
const dashboard = read("an observability dashboard's or monitor's settings")
const buildConfig = read("build and deploy configuration: commands, paths, files")
const bucketKeys = under("Query.bucketS3Credentials", "Mutation.bucketCredentialsReset")
const agentTask = under("Query.cloudAgentTask", "Query.cloudAgentTasks", "Mutation.cloudAgentTaskRecover")
const traceSpan = under("Query.trace")

/** Every flagged output coordinate off the secret list, placed (§8.6). */
export const reviewedOutputs: Readonly<Record<string, OutputReview>> = {
  "AdoptionInfo.numConfigFile": number,
  "AdoptionInfo.numIconConfig": number,
  "BucketS3CompatibleCredentials.accessKeyId": bucketKeys,
  "BucketS3CompatibleCredentials.secretAccessKey": bucketKeys,
  "BucketS3CompatibleCredentials.urlStyle": bucketKeys,
  "CanvasViewMergePreview.mutations": uiState,
  "CanvasViewMergePreview.state": uiState,
  "CertificatePublicData.keyType": read("a certificate's key algorithm"),
  "ChangelogEntry.previewImageUrl": publicUrl,
  "ChangelogEntry.url": publicUrl,
  "ChangeOperationResult.outputs": dogfood("an applied change's outputs: ids and domains (inference); `railway config apply` selects it"),
  "ChangeSetApplyResult.diagnostics": iac,
  "ChangeSetPreview.changeSet": under("Mutation.environmentPreviewChangeSet"),
  "ChangeSetPreview.diagnostics": under("Mutation.environmentPreviewChangeSet"),
  "ChangeSetPreview.effects": under("Mutation.environmentPreviewChangeSet"),
  "ClearanceTokenCreatePayload.clearanceToken": under("Mutation.clearanceTokenCreate"),
  "ClearanceTokenCreatePayload.token": under("Mutation.clearanceTokenCreate"),
  "CloudAgent.agentWsUrl": read("the harness socket's URL, which takes a harness token to open"),
  "CloudAgentGithubAccess.fixUrl": publicUrl,
  "CloudAgentOutputName.turnKey": read("the key of a chat message in the agent's history; an identifier, not a credential"),
  "CloudAgentTask.metadata": agentTask,
  "CloudAgentTask.structuredOutput": agentTask,
  "CloudAgentTaskAttachment.url": agentTask,
  "CloudAgentTaskHandle.dashboardRunUrl": publicUrl,
  "CloudAgentTaskInteraction.fields": agentTask,
  "CloudAgentTaskInteraction.summary": agentTask,
  "CloudAgentTaskProgress.todos": agentTask,
  "CloudAgentTaskPublish.fixUrl": publicUrl,
  "CloudAgentTaskResult.metadata": agentTask,
  "CloudAgentTaskResult.structuredOutput": agentTask,
  "CustomDomainStatus.verificationToken": dnsProof,
  "CustomerAddress.postalCode": read("the billing address"),
  "CustomerInvoice.hostedURL": read("an invoice's link: billing data, no access to Railway"),
  "CustomerInvoice.pdfURL": read("an invoice's link: billing data, no access to Railway"),
  "DatabasePasswordResetResponse.newPassword": under("Mutation.databasePasswordReset"),
  "DatabasePasswordResetResponse.updatedVariables": under("Mutation.databasePasswordReset"),
  "Deployment.meta": read("the deploy's manifest and commit, no variable value (the dogfood); `railway status`, `logs` and `down` select it"),
  "Deployment.staticUrl": publicUrl,
  "Deployment.url": publicUrl,
  "DeploymentEvent.payload": read("a deploy step's error, detail and reason"),
  "DeploymentInstanceExecution.deploymentMeta": dogfood("a cron run's deploy manifest, as Deployment.meta"),
  "DeploymentInstanceExecution.exitCode": number,
  "DnsQueryLog.rcode": under("Query.dnsQueryLogs"),
  "DockerComposeImport.patch": read("an echo of the compose file the request carried"),
  "EdgeConfig.edgeRules": edge,
  "EdgeConfig.overrides": edge,
  "EdgeConfig.purgeEpochByKind": edge,
  "EdgeRuleDiagnostic.code": read("a diagnostic's code"),
  "Environment.canvasGroupRefs": uiState,
  "Environment.configEtag": read("a hash of the environment's configuration"),
  "Environment.iacPartials": iac,
  "EnvironmentConfigPlanCommentUpsertResult.url": publicUrl,
  "EnvironmentMeta.skippedResourceIds": iac,
  "ExternalWorkspace.subscriptionPlanLimit": planLimit,
  "GitHubRepo.ownerAvatarUrl": publicUrl,
  "GitHubSshKey.key": publicKey,
  "HttpMetricsByStatusResult.statusCode": number,
  "IacPartialOwnershipResult.iacPartials": iac,
  "Incident.url": publicUrl,
  "LogAttribute.key": under("Query.buildLogs", "Query.deploymentLogs", "Query.environmentLogs"),
  "Maintenance.url": publicUrl,
  "MysqlPitrRestorableWindow.archiveConfigured": number,
  "ObservabilityDashboardItem.config": dashboard,
  "ObservabilityDashboardItemInstance.displayConfig": dashboard,
  "ObservabilityDashboardMonitor.config": dashboard,
  "PlanLimitOverride.config": planLimit,
  "Project.clearanceTokens": read("clearance tokens' names, environments and expiry; the token itself is only in clearanceTokenCreate's answer"),
  "Project.subscriptionPlanLimit": planLimit,
  "Query.apiToken": read("the workspaces the calling token reaches"),
  "Query.apiTokens": read("token names; ApiToken.displayToken is on the list"),
  "Query.databasePasswordRotationProgress": read("a rotation's progress"),
  "Query.gitHubSshKeys": publicKey,
  "Query.inviteCode": read("the invite a code the agent holds names; InviteCode.code is on the list"),
  "Query.passkeys": read("passkey names"),
  "Query.projectToken": read("the calling project token's project and environment; ProjectToken.displayToken is on the list"),
  "Query.projectTokens": read("token names; ProjectToken.displayToken is on the list"),
  "Query.serviceInstanceLimitOverride": planLimit,
  "Query.serviceInstanceLimits": planLimit,
  "Query.signalRollout": flag,
  "Query.sshPublicKeys": publicKey,
  "Query.workspaceApiTokens": read("token names; ApiToken.displayToken is on the list"),
  "Query.workspaceByCode": read("the workspace an invite code the agent holds names"),
  "RailqlDiagnostic.code": read("a diagnostic's code"),
  "RailqlDiagnostic.details": read("structured numbers behind a RailQL diagnostic, such as series counts per label"),
  "RailqlLabel.key": under("Query.railqlQuery"),
  "RailqlRow.values": under("Query.railqlQuery"),
  "RailqlSeries.values": under("Query.railqlQuery"),
  "RailqlValidation.keys": read("label names a validated RailQL query would produce, without running it"),
  "RailqlWarning.code": under("Query.railqlQuery"),
  "RailqlWarning.details": under("Query.railqlQuery"),
  "RecoveryCodes.recoveryCodes": under("Mutation.recoveryCodeGenerate", "Mutation.twoFactorInfoCreate"),
  "ReferralInfo.code": read("a referral code, which grants no access"),
  "ReferralUser.code": read("a referral code, which grants no access"),
  "ResolvedFileConfig.configFile": buildConfig,
  "ResolvedFileConfig.fileManifest": buildConfig,
  "ResolvedFileConfig.propertyFileMapping": buildConfig,
  "SandboxCheckpoint.key": read("a checkpoint's storage key, a name"),
  "SandboxExecResult.exitCode": number,
  "SandboxSessionRunState.exitCode": number,
  "Service.hasHiddenRegistryCredentialsFromTemplate": number,
  "ServiceInstance.edgeConfig": edge,
  "ServiceInstance.nixpacksPlan": dogfood("the build plan; a plan's variables could hold values"),
  "ServiceInstance.preDeployCommand": buildConfig,
  "ServiceInstance.railpackInfo": dogfood("the Railpack build's info, as nixpacksPlan"),
  "ServiceInstance.railwayConfigFile": buildConfig,
  "ServiceInstance.resolvedFileConfig": buildConfig,
  "ServiceInstance.upstreamUrl": publicUrl,
  "ServiceInstance.usesConfigAsCode": number,
  "ServiceTakedownAcknowledgment.noticeUrl": publicUrl,
  "Signal.default": flag,
  "Signal.rules": flag,
  "SignalChange.payload": flag,
  "SignalChange.prevState": flag,
  "SignalEvaluation.trace": flag,
  "SignalEvaluation.value": flag,
  "SimilarTemplate.code": templateCode,
  "SpendCommitment.features": planLimit,
  "SshPublicKey.publicKey": publicKey,
  "Team.apiTokenRateLimit": number,
  "Template.canvasConfig": uiState,
  "Template.code": templateCode,
  "Template.config": read("a template's legacy configuration; a generated template's held no variable value (the dogfood)"),
  "Template.metadata": read("a template's listing metadata"),
  "Template.serializedConfig": read("a template's configuration; templateGenerate kept a variable's name, not its value (the dogfood); `railway add --database` reads it"),
  "Template.supportHealthMetrics": read("a template's support metrics"),
  "TemplateSearchResult.code": templateCode,
  "TemplateService.config": dogfood("a template service's configuration, as Template.config"),
  "TraceSpan.resourceAttributes": traceSpan,
  "TraceSpan.spanAttributes": traceSpan,
  "TraceSpan.statusCode": traceSpan,
  "TraceSpanEvent.attributes": traceSpan,
  "TraceSummary.rootUrlPath": under("Query.traces"),
  "TrustedDomainVerificationData.token": dnsProof,
  "TwoFactorInfo.hasRecoveryCodes": number,
  "TwoFactorInfoSecret.secret": under("Mutation.twoFactorInfoSecret"),
  "User.apiTokenRateLimit": number,
  "User.hasPasskeys": number,
  "Workspace.apiTokenRateLimit": number,
  "Workspace.subscriptionPlanLimit": planLimit,
  "XAgentClaimInfo.previewUrl": publicUrl,
  "XAgentClaimResult.projectUrl": publicUrl,
}
