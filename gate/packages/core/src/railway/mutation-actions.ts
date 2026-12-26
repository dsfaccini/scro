/**
 * Where each root `Mutation` field lands (`docs/design/railway.md` §8.5):
 * its home row, how deep it reaches, which arguments name its targets
 * (§8.3), and the reader that splits it by argument or reads its content.
 * Every mutation of the vendored schema has a row; `decisions.test.ts`
 * checks it, so a field the schema adds fails the test until it gets one.
 * A field the vendored schema lacks fails validation, so it is denied.
 *
 * **Ids.** Each field reads, at the top level and inside `input`,
 * `workspaceId`, `projectId`, `environmentId`, `serviceId`,
 * `rootServiceId`, `deploymentId`, `volumeInstanceId`, `volumeId` and
 * `bucketId`; `ids` names the others, such as `id`, or drops a default
 * that names something else there (`templateVolumeUpdate`'s `serviceId`
 * names a template's service).
 */
import type { RailwayActionName } from "./actions"
import type { RailwayLevel } from "./classified"

/** What an argument names: a target, a lookup's subject, a resource `{kind}/{id}`, or nothing the gate reads. */
export type IdKind = "workspace" | "project" | "environment" | "service" | "deployment" | "volumeInstance" | "patch" | `resource:${string}` | "ignore"

/** A reader the classifier runs for one field: a split by argument or lookup, a finding, or content it reads (§8.4). */
export type MutationReader =
  | "variables"
  | "variable-delete"
  | "shared-variables"
  | "service-create"
  | "template-deploy"
  | "template-deploy-v2"
  | "template-revert"
  | "template-eject"
  | "compose"
  | "service-delete"
  | "environment-delete"
  | "environment-create"
  | "service-instance-update"
  | "project-update"
  | "patch-stage"
  | "patch-commit"
  | "patch-commit-staged"
  | "patch-restage"
  | "change-set"
  | "change-set-preview"
  | "shell-token"
  | "webhook-test"
  | "clearance"
  | "tcp-proxy"
  | "volume-instance-update"
  | "backup-restore"
  | "all-environments"
  | "sandbox-variables"
  | "agent-variables"
  | "signal"

export interface MutationRow {
  /** The home row (§8.5). */
  readonly action: RailwayActionName
  /** How deep the field reaches: the kinds below its level are `""`. */
  readonly level: RailwayLevel
  readonly ids?: Readonly<Record<string, IdKind>>
  /** With no `environmentId`, the field acts on every environment (R§8). */
  readonly everyEnvironment?: true
  /**
   * With no `serviceId`: `none`, the field names no service (the shared
   * variables, a volume left unattached); `every`, it acts on every service.
   */
  readonly noService?: "none" | "every"
  /** The ask shows the resource id alone (§8.3). */
  readonly idOnly?: true
  readonly reader?: MutationReader
}

type Options = Omit<MutationRow, "action" | "level">

const row = (action: RailwayActionName, level: RailwayLevel, options: Options = {}): MutationRow => ({ action, level, ...options })

/** The default arguments that name a target, at the top level and inside `input`. */
export const defaultIdArguments: Readonly<Record<string, IdKind>> = {
  workspaceId: "workspace",
  projectId: "project",
  environmentId: "environment",
  serviceId: "service",
  rootServiceId: "service",
  deploymentId: "deployment",
  volumeInstanceId: "volumeInstance",
  volumeId: "resource:volume",
  bucketId: "resource:bucket",
}

const byId = (kind: IdKind): Options => ({ ids: { id: kind } })
const agent = (arg: string): Options => ({ ids: { [arg]: "resource:agent" } })

/** Every root `Mutation` field of the vendored schema, with its row (§8.5). */
export const mutationRows: Readonly<Record<string, MutationRow>> = {
  // ---- read, telemetry.send, account.activity: allow
  egressGatewayHAMigrationPreview: row("read", "service"),
  cliEventTrack: row("telemetry.send", "account"),
  cliAuthEventTrack: row("telemetry.send", "account"),
  setupAgentEventTrack: row("telemetry.send", "account"),
  notificationDeliveriesMarkAsRead: row("account.activity", "account"),
  projectFavoriteSet: row("account.activity", "project"),

  // ---- secret.read, data.read
  environmentPreviewChangeSet: row("secret.read", "environment", { reader: "change-set-preview" }),
  cloudAgentTaskRecover: row("data.read", "environment", agent("cloudAgentId")),

  // ---- variable.write
  variableUpsert: row("variable.write", "service", { noService: "none", reader: "variables" }),
  variableCollectionUpsert: row("variable.write", "service", { noService: "none", reader: "variables" }),
  variableDelete: row("variable.write", "service", { noService: "none", reader: "variable-delete" }),
  sharedVariableConfigure: row("variable.write", "service", { noService: "none", reader: "shared-variables" }),

  // ---- service.create
  serviceCreate: row("service.create", "service", { reader: "service-create" }),
  serviceDuplicate: row("service.create", "service"),
  githubRepoDeploy: row("service.create", "service", { reader: "service-create" }),
  templateDeploy: row("service.create", "service", { reader: "template-deploy" }),
  templateDeployV2: row("service.create", "service", { ids: { "input.existingRootServiceId": "ignore" }, reader: "template-deploy-v2" }),
  dockerComposeImport: row("service.create", "service", { reader: "compose" }),

  // ---- service.deploy
  serviceInstanceDeploy: row("service.deploy", "service"),
  serviceInstanceDeployV2: row("service.deploy", "service"),
  serviceInstanceRedeploy: row("service.deploy", "service"),
  deploymentRedeploy: row("service.deploy", "service", byId("deployment")),
  deploymentRollback: row("service.deploy", "service", byId("deployment")),
  deploymentApprove: row("service.deploy", "service", byId("deployment")),
  environmentTriggersDeploy: row("service.deploy", "service"),
  environmentUnskipService: row("service.deploy", "service"),
  // Redeploys in every environment where the service has a deployment (R§5).
  serviceKindUpdate: row("service.deploy", "service", { everyEnvironment: true }),
  environmentPatchCommitStaged: row("service.deploy", "environment", { reader: "patch-commit-staged" }),

  // ---- deployment.control
  deploymentRestart: row("deployment.control", "service", byId("deployment")),
  deploymentStop: row("deployment.control", "service", byId("deployment")),
  deploymentSleep: row("deployment.control", "service", byId("deployment")),
  deploymentCancel: row("deployment.control", "service", byId("deployment")),
  deploymentRemove: row("deployment.control", "service", byId("deployment")),
  // No query names a service instance by id: unreviewable.
  deploymentInstanceExecutionCreate: row("deployment.control", "service", { ids: { "input.serviceInstanceId": "resource:service-instance" } }),

  // ---- service.source_write
  serviceConnect: row("service.source_write", "service", { ...byId("service"), everyEnvironment: true }),
  githubRepoUpdate: row("service.source_write", "service"),
  templateServiceSourceEject: row("service.source_write", "service", { everyEnvironment: true, reader: "template-eject" }),
  deploymentTriggerCreate: row("service.source_write", "service"),
  deploymentTriggerUpdate: row("service.source_write", "service", { ...byId("resource:trigger"), idOnly: true }),
  baseEnvironmentOverride: row("service.source_write", "environment", byId("environment")),

  // ---- service.settings_write
  serviceInstanceUpdate: row("service.settings_write", "service", { everyEnvironment: true, reader: "service-instance-update" }),
  serviceUpdate: row("service.settings_write", "service", { ...byId("service"), everyEnvironment: true }),
  serviceDisconnect: row("service.settings_write", "service", { ...byId("service"), everyEnvironment: true }),
  serviceRemoveUpstreamUrl: row("service.settings_write", "service", { ...byId("service"), everyEnvironment: true }),
  serviceFeatureFlagAdd: row("service.settings_write", "service", { everyEnvironment: true }),
  serviceFeatureFlagRemove: row("service.settings_write", "service", { everyEnvironment: true }),
  serviceInstanceLimitsUpdate: row("service.settings_write", "service"),
  serviceInstanceAutoDeployUpdate: row("service.settings_write", "service"),
  serviceInstanceAutoUpdateScheduleUpdate: row("service.settings_write", "service"),
  serviceInstanceAutoUpdateSnooze: row("service.settings_write", "service"),
  serviceInstanceAutoUpdateSnoozeClear: row("service.settings_write", "service"),
  deploymentTriggerDelete: row("service.settings_write", "service", { ...byId("resource:trigger"), idOnly: true }),

  // ---- service.delete
  serviceDelete: row("service.delete", "service", { ...byId("service"), everyEnvironment: true, reader: "service-delete" }),

  // ---- environment.write, and the patches that emit §8.4's actions instead
  environmentCreate: row("environment.write", "project", { reader: "environment-create" }),
  environmentRename: row("environment.write", "environment", byId("environment")),
  environmentIacPartialRelease: row("environment.write", "environment"),
  environmentIacPartialTransfer: row("environment.write", "environment"),
  environmentPatchDismissFailure: row("environment.write", "environment", { ids: { patchId: "patch" } }),
  canvasViewMerge: row("environment.write", "environment", { ids: { targetEnvironmentId: "environment" } }),
  environmentStageChanges: row("environment.write", "environment", { reader: "patch-stage" }),
  environmentPatchCommit: row("environment.write", "environment", { reader: "patch-commit" }),
  environmentPatchRestage: row("environment.write", "environment", { ids: { patchId: "patch" }, reader: "patch-restage" }),
  environmentApplyChangeSet: row("environment.write", "environment", { reader: "change-set" }),

  // ---- environment.delete
  environmentDelete: row("environment.delete", "environment", { ...byId("environment"), reader: "environment-delete" }),

  // ---- network.expose
  serviceDomainCreate: row("network.expose", "service"),
  customDomainCreate: row("network.expose", "service"),
  tcpProxyCreate: row("network.expose", "service", { reader: "tcp-proxy" }),
  databaseReadOnlyPublicUrlAdd: row("network.expose", "service"),
  serviceDomainUpdate: row("network.expose", "service", { ids: { "input.serviceDomainId": "resource:domain" } }),
  // Names its domain by id, as the domain deletes do; no lookup names its service.
  customDomainUpdate: row("network.expose", "service", { ...byId("resource:domain"), idOnly: true }),

  // ---- domain.write: by id, shown alone (§8.3)
  serviceDomainDelete: row("domain.write", "service", { ...byId("resource:domain"), idOnly: true }),
  customDomainDelete: row("domain.write", "service", { ...byId("resource:domain"), idOnly: true }),
  tcpProxyDelete: row("domain.write", "service", { ...byId("resource:proxy"), idOnly: true }),
  customDomainIssueCertificate: row("domain.write", "service", { ...byId("resource:domain"), idOnly: true }),

  // ---- network.write
  egressGatewayAssociationCreate: row("network.write", "service"),
  egressGatewayAssociationsClear: row("network.write", "service", { reader: "all-environments" }),
  egressGatewayUpgradeToHA: row("network.write", "service", { reader: "all-environments" }),
  egressGatewayRollbackFromHA: row("network.write", "service", { reader: "all-environments" }),
  privateNetworkEndpointRename: row("network.write", "environment", { ids: { id: "resource:endpoint", privateNetworkId: "ignore" } }),

  // ---- edge.cache_write, edge.security_write
  enableServiceCdn: row("edge.cache_write", "service"),
  disableServiceCdn: row("edge.cache_write", "service"),
  updateServiceEdgeConfig: row("edge.cache_write", "service"),
  purgeServiceCache: row("edge.cache_write", "service"),
  updateServiceEdgeRules: row("edge.security_write", "service"),
  setServiceUnderAttackMode: row("edge.security_write", "service"),
  serviceInstanceClearanceUpdate: row("edge.security_write", "service", { reader: "clearance" }),
  environmentClearanceDefaultUpdate: row("edge.security_write", "environment", { reader: "clearance" }),
  projectClearanceDefaultUpdate: row("edge.security_write", "project", { reader: "clearance" }),

  // ---- volumes and buckets
  volumeCreate: row("volume.write", "service", { everyEnvironment: true, noService: "none" }),
  volumeUpdate: row("volume.write", "project", { idOnly: true }),
  volumeInstanceUpdate: row("volume.write", "service", { everyEnvironment: true, noService: "none", idOnly: true, reader: "volume-instance-update" }),
  volumeInstanceBackupCreate: row("volume.write", "service"),
  volumeInstanceBackupLock: row("volume.write", "service", { ids: { volumeInstanceBackupId: "ignore" } }),
  volumeInstanceBackupScheduleUpdate: row("volume.write", "service"),
  cloudAgentTempVolumePromote: row("volume.write", "environment", { ids: { cloudAgentId: "resource:agent" } }),
  sandboxTempVolumePromote: row("volume.write", "environment", { ids: { sandboxId: "resource:sandbox" } }),
  bucketCreate: row("bucket.write", "environment", { everyEnvironment: true }),
  bucketUpdate: row("bucket.write", "environment", { ...byId("resource:bucket"), idOnly: true }),
  volumeInstanceBackupRestore: row("volume.restore", "service", { ids: { volumeInstanceBackupId: "ignore" }, reader: "backup-restore" }),
  volumeInstancePITRRestore: row("volume.restore", "service"),
  volumeInstanceBackupDelete: row("backup.delete", "service", { ids: { volumeInstanceBackupId: "ignore" } }),

  // ---- database.write
  enablePitrForHaCluster: row("database.write", "service"),
  disablePitrForHaCluster: row("database.write", "service"),
  cancelPitrHaWorkflow: row("database.write", "service"),
  clearPitrHaWorkflowProgress: row("database.write", "service"),
  templateRevert: row("database.write", "service", { ids: { "input.groupId": "ignore" }, reader: "template-revert" }),
  serviceInstanceVulnRemediationDismiss: row("database.write", "service"),
  serviceInstanceVulnRemediationPatchNow: row("database.write", "service"),

  // ---- projects
  projectCreate: row("project.write", "workspace"),
  projectUpdate: row("project.write", "project", { ...byId("project"), reader: "project-update" }),
  projectClaim: row("project.write", "project", byId("project")),
  cloudAgentScratchpadPromote: row("project.write", "workspace", byId("resource:agent")),
  xAgentProjectClaim: row("project.write", "workspace", { ids: { buildId: "ignore" } }),
  projectFeatureFlagAdd: row("project.write", "project"),
  projectFeatureFlagRemove: row("project.write", "project"),
  projectScheduleDeleteCancel: row("project.write", "project", byId("project")),
  projectScheduleDelete: row("project.delete", "project", byId("project")),

  // ---- templates
  templateClone: row("template.write", "workspace"),
  templateDelete: row("template.write", "workspace", byId("resource:template")),
  templateGenerate: row("template.write", "project"),
  templateUnpublish: row("template.write", "workspace", byId("resource:template")),
  templateVolumeUpdate: row("template.write", "workspace", { ids: { templateId: "resource:template", serviceId: "ignore", volumeId: "ignore" } }),
  templatePublish: row("template.publish", "workspace", { ids: { id: "resource:template", "input.demoProjectId": "ignore" } }),

  // ---- sandboxes
  sandboxCreate: row("sandbox.write", "environment", { ids: { "input.sourceSandboxId": "resource:sandbox" }, reader: "sandbox-variables" }),
  sandboxFork: row("sandbox.write", "environment", { ids: { "input.sandboxId": "resource:sandbox" } }),
  sandboxDestroy: row("sandbox.write", "environment", byId("resource:sandbox")),
  sandboxHeartbeat: row("sandbox.write", "environment", byId("resource:sandbox")),
  sandboxCheckpointCreate: row("sandbox.write", "environment", { ids: { sandboxId: "resource:sandbox" } }),
  sandboxCheckpointDelete: row("sandbox.write", "environment", byId("resource:checkpoint")),
  sandboxCheckpointRename: row("sandbox.write", "environment", byId("resource:checkpoint")),
  sandboxTemplateBuild: row("sandbox.write", "environment", { reader: "sandbox-variables" }),
  sandboxExec: row("sandbox.exec", "environment", byId("resource:sandbox")),
  generateShellToken: row("shell.service", "service", { ids: { "input.instanceId": "resource:instance" }, reader: "shell-token" }),

  // ---- cloud agents: no query names one by id alone, so a request that names no environment is unreviewable
  cloudAgentCreate: row("cloud_agent.write", "environment", { ids: { "input.cloudAgentCheckpointId": "ignore" }, reader: "agent-variables" }),
  cloudAgentScratchpadCreate: row("cloud_agent.write", "workspace"),
  cloudAgentDelete: row("cloud_agent.write", "environment", byId("resource:agent")),
  cloudAgentArchive: row("cloud_agent.write", "environment", byId("resource:agent")),
  cloudAgentUnarchive: row("cloud_agent.write", "environment", byId("resource:agent")),
  cloudAgentSleep: row("cloud_agent.write", "environment", byId("resource:agent")),
  cloudAgentWake: row("cloud_agent.write", "environment", byId("resource:agent")),
  cloudAgentCheckpointCreate: row("cloud_agent.write", "environment", byId("resource:agent")),
  cloudAgentCheckpointDelete: row("cloud_agent.write", "environment", byId("resource:checkpoint")),
  cloudAgentMarkSeen: row("cloud_agent.write", "environment", { ids: { cloudAgentId: "resource:agent", sessionId: "ignore" } }),
  cloudAgentOutputName: row("cloud_agent.write", "environment", { ids: { cloudAgentId: "resource:agent", sessionId: "ignore" } }),
  cloudAgentSessionRename: row("cloud_agent.write", "environment", { ids: { cloudAgentId: "resource:agent", sessionId: "ignore" } }),
  cloudAgentStateReport: row("cloud_agent.write", "environment", agent("input.cloudAgentId")),
  cloudAgentTaskCancel: row("cloud_agent.write", "environment", { ids: { taskId: "resource:task" } }),
  devNewLandingTargetSet: row("cloud_agent.write", "account", agent("cloudAgentId")),
  devNewLandingTargetClear: row("cloud_agent.write", "account"),
  cloudAgentTaskDispatch: row("cloud_agent.dispatch", "environment", { ids: { "input.cloudAgentId": "resource:agent", "input.sessionId": "ignore", "input.replyToTaskId": "ignore" } }),
  cloudAgentTaskRespond: row("cloud_agent.dispatch", "environment", { ids: { "input.taskId": "resource:task", "input.requestId": "ignore" } }),
  cloudAgentTaskPublish: row("cloud_agent.dispatch", "environment", { ids: { taskId: "resource:task" } }),
  cloudAgentDeploy: row("cloud_agent.dispatch", "environment", byId("resource:agent")),
  // Its prompt is the fork's first message: every fork dispatches (A3).
  cloudAgentFork: row("cloud_agent.dispatch", "environment", { ids: { id: "resource:agent", sessionId: "ignore" }, reader: "agent-variables" }),

  // ---- signals, observability, notifications
  signalCreate: row("signal.write", "project", { reader: "signal" }),
  signalDefaultSet: row("signal.write", "project", { reader: "signal" }),
  signalDelete: row("signal.write", "project", { reader: "signal" }),
  signalReplace: row("signal.write", "project", { reader: "signal" }),
  signalRollback: row("signal.write", "project", { reader: "signal" }),
  signalRuleSet: row("signal.write", "project", { ids: { "input.ruleId": "ignore" }, reader: "signal" }),
  signalRuleUnset: row("signal.write", "project", { ids: { "input.ruleId": "ignore" }, reader: "signal" }),
  observabilityDashboardCreate: row("observability.write", "environment"),
  observabilityDashboardUpdate: row("observability.write", "environment", { ids: { id: "resource:dashboard", "input.id": "ignore" } }),
  observabilityDashboardReset: row("observability.write", "environment", byId("resource:dashboard")),
  observabilityDashboardMonitorCreate: row("observability.write", "environment", { ids: { dashboardItemId: "resource:dashboard-item" } }),
  observabilityDashboardMonitorUpdate: row("observability.write", "environment", byId("resource:monitor")),
  observabilityDashboardMonitorRemove: row("observability.write", "environment", byId("resource:monitor")),
  notificationRuleCreate: row("notification.write", "workspace"),
  notificationRuleUpdate: row("notification.write", "workspace", { ...byId("resource:rule"), idOnly: true }),
  notificationRuleDelete: row("notification.write", "workspace", { ...byId("resource:rule"), idOnly: true }),
  webhookTest: row("notification.write", "workspace", { ids: { notificationRuleId: "resource:rule" }, idOnly: true, reader: "webhook-test" }),

  // ---- Railway domains
  railwayDomainDnsRecordCreate: row("dns.record_write", "workspace"),
  railwayDomainDnsRecordUpdate: row("dns.record_write", "workspace", { ids: { "input.recordId": "resource:dns-record" } }),
  railwayDomainDnsRecordDelete: row("dns.record_delete", "workspace", { ids: { "input.recordId": "resource:dns-record" } }),
  railwayDomainNameserversSet: row("dns.settings_write", "workspace", { ids: { "input.id": "resource:railway-domain" } }),
  railwayDomainUpdate: row("dns.settings_write", "workspace", { ids: { "input.id": "resource:railway-domain" } }),
  railwayDomainEmailForwardingRuleCreate: row("email.routing_write", "workspace"),
  railwayDomainEmailForwardingRuleUpdate: row("email.routing_write", "workspace"),
  railwayDomainEmailForwardingRuleDelete: row("email.routing_write", "workspace"),
  railwayDomainEmailForwardingRemoveAll: row("email.routing_write", "workspace"),
  railwayDomainEmailForwardingRuleSendTest: row("email.routing_write", "workspace"),

  // ---- workspaces, billing, the person's account
  workspaceUpdate: row("workspace.write", "workspace", byId("workspace")),
  workspacePolicyItemUpdate: row("workspace.policy_write", "workspace"),
  workspacePolicyDeploySourceAllowlistAdd: row("workspace.policy_write", "workspace", { ids: { sourceId: "ignore" } }),
  workspacePolicyDeploySourceAllowlistRemove: row("workspace.policy_write", "workspace", byId("resource:allowlist-entry")),
  workspaceTwoFactorEnforcementUpdate: row("workspace.policy_write", "workspace"),
  workspaceSetRestrictProjectVisibilityToGroups: row("workspace.policy_write", "workspace"),
  serviceTakedownAcknowledge: row("workspace.policy_write", "account", { ids: { "input.acknowledgmentId": "ignore" } }),
  usageLimitSet: row("billing.write", "account", { ids: { "input.customerId": "ignore" } }),
  usageLimitRemove: row("billing.write", "account", { ids: { "input.customerId": "ignore" } }),
  agentUsageLimitSet: row("billing.write", "workspace"),
  customerCreateFreePlanSubscription: row("billing.write", "account", byId("ignore")),
  customerTogglePayoutsToCredits: row("billing.write", "account", { ids: { customerId: "ignore" } }),
  userProfileUpdate: row("user.write", "account"),
  preferencesUpdate: row("user.write", "account"),
  referralInfoUpdate: row("user.write", "account"),
  userTermsUpdate: row("user.write", "account"),
  fairUseAgree: row("user.write", "account"),
  featureFlagAdd: row("user.write", "account"),
  featureFlagRemove: row("user.write", "account"),
  userFlagsSet: row("user.write", "account", { ids: { "input.userId": "ignore" } }),
  userFlagsRemove: row("user.write", "account", { ids: { "input.userId": "ignore" } }),
  userBetaLeave: row("user.write", "account"),
  userDiscordDisconnect: row("user.write", "account"),
  emailChangeCancel: row("user.write", "account"),
  twoFactorInfoValidate: row("user.write", "account"),
  recoveryCodeValidate: row("user.write", "account"),
  twoFactorInfoDelete: row("user.write", "account"),
  passkeyDelete: row("user.write", "account", byId("ignore")),
  providerAuthRemove: row("user.write", "account", byId("ignore")),
  loginSessionVerify: row("user.write", "account"),
  jobApplicationCreate: row("user.write", "account", { ids: { "input.jobId": "ignore" } }),

  // ---- credential.mint: locked
  apiTokenCreate: row("credential.mint", "workspace"),
  projectTokenCreate: row("credential.mint", "environment"),
  sshPublicKeyCreate: row("credential.mint", "workspace"),
  sshSignupApprove: row("credential.mint", "account"),
  clearanceTokenCreate: row("credential.mint", "environment"),
  bucketCredentialsReset: row("credential.mint", "environment"),
  databasePasswordReset: row("credential.mint", "service"),
  loginSessionCreate: row("credential.mint", "account"),
  loginSessionAuth: row("credential.mint", "account"),
  loginSessionConsume: row("credential.mint", "account"),
  twoFactorInfoSecret: row("credential.mint", "account"),
  twoFactorInfoCreate: row("credential.mint", "account"),
  recoveryCodeGenerate: row("credential.mint", "account"),
  cloudAgentHarnessToken: row("credential.mint", "environment", byId("resource:agent")),

  // ---- credential.revoke: no query names a token by id, so one of a project is unreviewable
  apiTokenDelete: row("credential.revoke", "account", byId("resource:token")),
  workspaceApiTokenDelete: row("credential.revoke", "workspace", byId("resource:token")),
  projectTokenDelete: row("credential.revoke", "project", byId("resource:token")),
  sshPublicKeyDelete: row("credential.revoke", "account", byId("resource:ssh-key")),
  clearanceTokenRevoke: row("credential.revoke", "project", byId("resource:clearance-token")),
  sessionDelete: row("credential.revoke", "account", byId("resource:session")),
  loginSessionCancel: row("credential.revoke", "account"),

  // ---- access.grant: locked
  projectMemberAdd: row("access.grant", "project", { ids: { "input.userId": "ignore" } }),
  projectMemberUpdate: row("access.grant", "project", { ids: { "input.userId": "ignore" } }),
  workspacePermissionChange: row("access.grant", "workspace", { ids: { "input.userId": "ignore" } }),
  accessGroupCreate: row("access.grant", "workspace"),
  accessGroupUpdate: row("access.grant", "workspace", byId("resource:access-group")),
  accessGroupMemberAdd: row("access.grant", "workspace", { ids: { "input.accessGroupId": "resource:access-group", "input.userId": "ignore" } }),
  accessGroupProjectAttach: row("access.grant", "project", { ids: { "input.accessGroupId": "resource:access-group" } }),
  workspaceUserInvite: row("access.grant", "workspace"),
  workspaceInviteCodeCreate: row("access.grant", "workspace"),
  projectInvitationCreate: row("access.grant", "project", byId("project")),
  projectInvitationResend: row("access.grant", "project", byId("resource:invitation")),
  projectInviteCodeCreate: row("access.grant", "project"),
  inviteCodeUse: row("access.grant", "account"),
  projectInvitationAccept: row("access.grant", "account"),
  workspaceInviteCodeUse: row("access.grant", "account"),
  trustedDomainCreate: row("access.grant", "workspace"),
  trustedDomainUpdate: row("access.grant", "workspace", { ids: { "input.id": "resource:trusted-domain" } }),
  trustedDomainRetriggerVerification: row("access.grant", "workspace", byId("resource:trusted-domain")),
  emailChangeInitiate: row("access.grant", "account"),
  emailChangeConfirm: row("access.grant", "account"),

  // ---- access.revoke
  projectMemberRemove: row("access.revoke", "project", { ids: { "input.userId": "ignore" } }),
  workspaceUserRemove: row("access.revoke", "workspace", { ids: { "input.userId": "ignore" } }),
  accessGroupDelete: row("access.revoke", "workspace", byId("resource:access-group")),
  accessGroupMemberRemove: row("access.revoke", "workspace", { ids: { "input.accessGroupId": "resource:access-group", "input.userId": "ignore" } }),
  accessGroupProjectDetach: row("access.revoke", "project", { ids: { "input.accessGroupId": "resource:access-group" } }),
  projectInvitationDelete: row("access.revoke", "project", byId("resource:invitation")),
  trustedDomainDelete: row("access.revoke", "workspace", byId("resource:trusted-domain")),
  projectLeave: row("access.revoke", "project", byId("project")),
  workspaceLeave: row("access.revoke", "workspace", byId("workspace")),
  botScopeBindingRemove: row("access.revoke", "account", byId("resource:bot-binding")),

  // ---- project.transfer, store.destroy: locked
  projectTransfer: row("project.transfer", "project"),
  projectTransferInitiate: row("project.transfer", "project", { ids: { "input.memberId": "ignore" } }),
  projectTransferConfirm: row("project.transfer", "project", { ids: { "input.ownershipTransferId": "ignore", "input.destinationWorkspaceId": "workspace" } }),
  projectTransferToTeam: row("project.transfer", "project", { ids: { id: "project", "input.teamId": "workspace" } }),
  projectDelete: row("store.destroy", "project", byId("project")),
  projectScheduleDeleteForce: row("store.destroy", "project", byId("project")),
  volumeDelete: row("store.destroy", "project"),
  workspaceDelete: row("store.destroy", "workspace", byId("workspace")),
  userDelete: row("store.destroy", "account"),

  // ---- write.other, keyed by field
  upsertSlackChannel: row("write.other", "workspace"),
  workspaceUpsertSlackChannel: row("write.other", "workspace", byId("workspace")),
  agentDashboardFeedbackCreate: row("write.other", "account", { ids: { "input.cloudAgentId": "ignore", "input.runId": "ignore" } }),
  cloudAgentExperienceReport: row("write.other", "account", { ids: { "input.cloudAgentId": "ignore" } }),
  cloudAgentFeedbackCreate: row("write.other", "account", { ids: { "input.cloudAgentId": "ignore", "input.reportId": "ignore", "input.runId": "ignore", "input.sessionId": "ignore" } }),
  environmentConfigPlanCommentUpsert: row("write.other", "environment"),
}

/** The fields whose ask shows the resource id alone (§8.3). */
export const idOnlyFields: ReadonlyArray<string> = Object.entries(mutationRows).flatMap(([name, r]) => (r.idOnly === true ? [name] : []))
