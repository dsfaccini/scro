/**
 * One real request per action of the Railway table (`gate/AGENTS.md`: every
 * action the classifier can emit classifies a real request): the CLI's own
 * document where the CLI sends one, else a document in the shape of the
 * schema, its required variables sampled.
 */
import { isJsonObject, type JsonObject } from "../github/classify/json"
import type { RailwayActionName } from "./actions"
import { cliDocumentsByPath, gql, ids, type Sent, sampleVariables, up } from "./requests.fixture"

const { workspace, project, environment, service, deployment, volumeInstance, domain } = ids

/** The sampled variables of a document with `variables` laid over them, `input` member by member. */
export const laid = (document: string, variables: JsonObject): JsonObject => {
  const sampled = sampleVariables(document)
  const input = sampled["input"]
  const over = variables["input"]
  return isJsonObject(input) && isJsonObject(over) ? { ...sampled, ...variables, input: { ...input, ...over } } : { ...sampled, ...variables }
}

/** The CLI's document at `src/{path}` (`gql/…`, or a Rust file's `#n`), with its required variables sampled and `variables` laid over them. */
export const cli = (path: string, variables: JsonObject = {}): Sent => {
  const document = cliDocumentsByPath[`src/${path}`]
  if (document === undefined) throw new Error(`no CLI document ${path}`)
  return gql(document, laid(document, variables))
}

/** A document of the schema's shape, with its required variables sampled and `variables` laid over them. */
export const op = (document: string, variables: JsonObject = {}): Sent => gql(document, laid(document, variables))

const envVars = { projectId: project, environmentId: environment, serviceId: service }

export const realRequests: ReadonlyArray<readonly [RailwayActionName, Sent]> = [
  ["read", cli("gql/queries/strings/UserMeta.graphql")],
  ["telemetry.send", cli("gql/mutations/strings/CliEventTrack.graphql", { input: { command: "whoami", success: true } })],
  ["account.activity", op("mutation($p: String!) { projectFavoriteSet(projectId: $p, favorite: true) }", { p: project })],
  ["secret.read", cli("gql/queries/strings/VariablesForServiceDeployment.graphql", envVars)],
  ["data.read", cli("gql/queries/strings/DeploymentLogs.graphql", { deploymentId: deployment })],
  ["variable.write", cli("gql/mutations/strings/VariableCollectionUpsert.graphql", { ...envVars, variables: { PORT: "8080" } })],
  ["service.create", cli("gql/mutations/strings/ServiceCreate.graphql", { projectId: project, environmentId: environment })],
  ["service.deploy", up(service)],
  ["deployment.control", cli("gql/mutations/strings/DeploymentRestart.graphql", { id: deployment })],
  ["service.source_write", cli("gql/mutations/strings/FunctionUpdate.graphql", { environmentId: environment, serviceId: service, startCommand: "bun run start" })],
  ["service.settings_write", cli("gql/mutations/strings/FunctionUpdate.graphql", { environmentId: environment, serviceId: service, cronSchedule: "0 * * * *" })],
  ["service.delete", cli("gql/mutations/strings/ServiceDelete.graphql", { environmentId: environment, serviceId: service })],
  ["environment.write", cli("gql/mutations/strings/EnvironmentCreate.graphql", { projectId: project, name: "staging" })],
  ["environment.delete", cli("gql/mutations/strings/EnvironmentDelete.graphql", { id: environment })],
  ["network.expose", cli("gql/mutations/strings/ServiceDomainCreate.graphql", { environmentId: environment, serviceId: service })],
  ["domain.write", cli("gql/mutations/strings/ServiceDomainDelete.graphql", { id: domain })],
  ["network.write", cli("gql/mutations/strings/EgressGatewayAssociationCreate.graphql", { input: { environmentId: environment, serviceId: service } })],
  ["edge.cache_write", cli("gql/mutations/strings/PurgeServiceCache.graphql", { input: { environmentId: environment, serviceId: service } })],
  ["edge.security_write", cli("gql/mutations/strings/SetServiceUnderAttackMode.graphql", { input: { environmentId: environment, serviceId: service } })],
  ["volume.write", cli("gql/mutations/strings/VolumeCreate.graphql", { projectId: project, environmentId: environment, serviceId: service, mountPath: "/data" })],
  ["bucket.write", cli("gql/mutations/strings/BucketCreate.graphql", { input: { projectId: project, environmentId: environment } })],
  ["volume.restore", cli("gql/mutations/strings/VolumeInstanceBackupRestore.graphql", { volumeInstanceId: volumeInstance })],
  ["backup.delete", cli("gql/mutations/strings/VolumeInstanceBackupDelete.graphql", { volumeInstanceId: volumeInstance })],
  ["database.write", cli("gql/mutations/strings/EnablePitrForHaCluster.graphql", { input: { environmentId: environment, projectId: project, rootServiceId: service } })],
  ["project.write", cli("gql/mutations/strings/ProjectCreate.graphql", { name: "api", workspaceId: workspace })],
  ["project.delete", cli("gql/mutations/strings/ProjectScheduleDelete.graphql", { id: project })],
  ["template.write", cli("gql/mutations/strings/TemplateGenerate.graphql", { projectId: project, environmentId: environment })],
  ["template.publish", cli("gql/mutations/strings/TemplatePublish.graphql", { id: "tpl-1", workspaceId: workspace })],
  ["sandbox.write", cli("gql/mutations/strings/SandboxCreate.graphql", { input: { environmentId: environment } })],
  ["sandbox.exec", cli("gql/mutations/strings/GenerateShellToken.graphql", { input: { environmentId: environment, instanceId: "sbx-1", kind: "sandbox", scope: "shell" } })],
  ["shell.service", cli("gql/mutations/strings/GenerateShellToken.graphql", { input: { environmentId: environment, instanceId: "inst-1", serviceId: service, scope: "shell" } })],
  ["cloud_agent.write", cli("gql/mutations/strings/CloudAgentCreate.graphql", { input: { environmentId: environment } })],
  ["cloud_agent.dispatch", cli("gql/mutations/strings/CloudAgentTaskDispatch.graphql", { input: { environmentId: environment, projectId: project, prompt: "fix the build" } })],
  ["signal.write", cli("gql/signals/mutations/SignalCreate.graphql", { input: { name: "beta", owner: `project:${project}`, default: false } })],
  ["observability.write", op("mutation($input: ObservabilityDashboardCreateInput!) { observabilityDashboardCreate(input: $input) }", { input: { environmentId: environment, items: [] } })],
  ["notification.write", op("mutation($input: CreateNotificationRuleInput!) { notificationRuleCreate(input: $input) { id } }", { input: { workspaceId: workspace, projectId: project, eventTypes: ["deploy.failed"], channelConfigs: [] } })],
  ["dns.record_write", op("mutation($input: RailwayDomainDnsRecordCreateInput!) { railwayDomainDnsRecordCreate(input: $input) { id } }", { input: { workspaceId: workspace, domain: "example.dev", host: "www", answer: "1.2.3.4", type: "A" } })],
  ["dns.record_delete", op("mutation($input: RailwayDomainDnsRecordDeleteInput!) { railwayDomainDnsRecordDelete(input: $input) }", { input: { workspaceId: workspace, domain: "example.dev", recordId: 7 } })],
  ["dns.settings_write", op("mutation($input: RailwayDomainUpdateInput!) { railwayDomainUpdate(input: $input) { id } }", { input: { id: "rd-1", autoRenewEnabled: false } })],
  ["email.routing_write", op("mutation($input: RailwayDomainEmailForwardingRuleCreateInput!) { railwayDomainEmailForwardingRuleCreate(input: $input) { __typename } }", { input: { workspaceId: workspace, domain: "example.dev", alias: "admin", destination: "x@example.org" } })],
  ["workspace.write", op("mutation($id: String!, $input: WorkspaceUpdateInput!) { workspaceUpdate(id: $id, input: $input) }", { id: workspace, input: { name: "acme" } })],
  ["workspace.policy_write", op("mutation($w: String!) { workspaceTwoFactorEnforcementUpdate(workspaceId: $w, enabled: false) }", { w: workspace })],
  ["billing.write", cli("commands/usage.rs#4")],
  ["user.write", cli("gql/mutations/strings/ValidateTwoFactor.graphql")],
  ["credential.mint", cli("gql/mutations/strings/SshPublicKeyCreate.graphql", { input: { name: "laptop", publicKey: "ssh-ed25519 AAAA" } })],
  ["credential.revoke", cli("gql/mutations/strings/SshPublicKeyDelete.graphql", { id: "key-1" })],
  ["access.grant", op("mutation($input: ProjectMemberAddInput!) { projectMemberAdd(input: $input) { id } }", { input: { projectId: project, userId: "user-1", role: "ADMIN" } })],
  ["access.revoke", op("mutation($input: ProjectMemberRemoveInput!) { projectMemberRemove(input: $input) { id } }", { input: { projectId: project, userId: "user-1" } })],
  ["project.transfer", op("mutation($p: String!, $input: ProjectTransferInput!) { projectTransfer(projectId: $p, input: $input) }", { p: project, input: { workspaceId: workspace } })],
  ["project.make_public", op("mutation($id: String!) { projectUpdate(id: $id, input: { isPublic: true }) { id } }", { id: project })],
  ["store.destroy", cli("gql/mutations/strings/VolumeDelete.graphql", { volumeId: ids.volume })],
  ["write.other", op("mutation($w: String!) { upsertSlackChannel(workspaceId: $w) }", { w: workspace })],
]

