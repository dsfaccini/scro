/**
 * Which operation lands in which action (`docs/design/fly.md` §6.4): every
 * Machines API operation by `operationId`, every GraphQL mutation by root
 * field, and the hand rows for the routes the models lack: flyctl's REST
 * calls on `api.fly.io` and the registry API on `registry.fly.io`.
 * `decisions.test.ts` checks that each table names every operation of the
 * pinned models, and that the sweep's hits sit where §6.2 says.
 */
import type { FlyActionName } from "./actions"

/**
 * A split: what the request shows that moves an operation to another row.
 * `show-secrets`: `show_secrets` other than `false` reads the values,
 * `secret.read`. `volume-snapshots`: a volume whose snapshots are off, or
 * unknown, is `store.destroy`. An `app.delete` needs no split: every one waits
 * for the `app-volumes` lookup, and an app that holds a volume, or whose
 * volumes are unknown, is `store.destroy`.
 */
export type FlySplit = "show-secrets" | "volume-snapshots"

export interface FlyRow {
  readonly action: FlyActionName
  readonly split?: FlySplit
}

const row = (action: FlyActionName, split?: FlySplit): FlyRow => (split === undefined ? { action } : { action, split })

/** Every Machines API operation of the pinned OpenAPI, by `operationId`. */
export const machinesRows: Readonly<Record<string, FlyRow>> = {
  Apps_list: row("read"),
  Apps_create: row("app.write"),
  Apps_delete: row("app.delete"),
  Apps_show: row("read"),
  App_Certificates_list: row("read"),
  App_Certificates_acme_create: row("network.write"),
  App_Certificates_custom_create: row("network.write"),
  App_Certificates_show: row("read"),
  App_Certificates_update: row("network.write"),
  App_Certificates_delete: row("network.write"),
  App_Certificates_acme_delete: row("network.write"),
  // Asks Fly to check the hostname's DNS again: it changes nothing.
  App_Certificates_check: row("read"),
  App_Certificates_custom_delete: row("network.write"),
  App_create_deploy_token: row("credential.mint"),
  App_IPAssignments_list: row("read"),
  App_IPAssignments_create: row("network.write"),
  App_IPAssignments_delete: row("network.write"),
  Machines_list: row("read"),
  Machines_create: row("machine.write"),
  Machines_show: row("read"),
  Machines_update: row("machine.write"),
  Machines_delete: row("machine.write"),
  Machines_cordon: row("machine.write"),
  Machines_list_events: row("read"),
  Machines_exec: row("machine.exec"),
  Machines_show_lease: row("read"),
  Machines_create_lease: row("machine.lease"),
  Machines_release_lease: row("machine.lease"),
  Machines_get_memory: row("read"),
  Machines_set_memory_limit: row("machine.write"),
  Machines_reclaim_memory: row("machine.write"),
  Machines_show_metadata: row("read"),
  Machines_update_metadata_deprecated: row("machine.write"),
  Machines_update_metadata: row("machine.write"),
  Machines_get_metadata_key: row("read"),
  Machines_upsert_metadata: row("machine.write"),
  Machines_delete_metadata: row("machine.write"),
  Machines_list_processes: row("read"),
  Machines_restart: row("machine.write"),
  Machines_signal: row("machine.write"),
  Machines_start: row("machine.write"),
  Machines_stop: row("machine.write"),
  Machines_suspend: row("machine.write"),
  Machines_uncordon: row("machine.write"),
  Machines_list_versions: row("read"),
  Machines_wait: row("machine.lease"),
  Secretkeys_list: row("read"),
  // A secret key's read answers its public key only (`SecretKey`).
  Secretkey_get: row("read"),
  Secretkey_set: row("secret.write"),
  Secretkey_delete: row("secret.write"),
  Secretkey_decrypt: row("secret.read"),
  Secretkey_encrypt: row("secretkey.use"),
  Secretkey_generate: row("secret.write"),
  Secretkey_sign: row("secretkey.use"),
  Secretkey_verify: row("secretkey.use"),
  Secrets_list: row("read", "show-secrets"),
  Secrets_update: row("secret.write"),
  Secret_get: row("read", "show-secrets"),
  Secret_create: row("secret.write"),
  Secret_create_only: row("secret.write"),
  Secret_delete: row("secret.write"),
  Volumes_list: row("read"),
  Volumes_create: row("volume.write"),
  Volumes_get_by_id: row("read"),
  Volumes_update: row("volume.write"),
  Volume_delete: row("volume.delete", "volume-snapshots"),
  Volumes_extend: row("volume.write"),
  Volumes_list_snapshots: row("read"),
  createVolumeSnapshot: row("volume.write"),
  Machines_org_list: row("read"),
  Volumes_org_list: row("read"),
  // Answers where Machines could be placed: it places nothing.
  Platform_placements_post: row("read"),
  Platform_regions_get: row("read"),
  Postgres_list: row("read"),
  Postgres_create: row("postgres.write"),
  Postgres_plans_list: row("read"),
  Postgres_show: row("read"),
  Postgres_delete: row("store.destroy"),
  Postgres_attachments_create: row("postgres.write"),
  Postgres_attachments_delete: row("postgres.write"),
  Postgres_backups_list: row("read"),
  Postgres_backups_create: row("postgres.write"),
  Postgres_databases_list: row("read"),
  Postgres_databases_create: row("postgres.write"),
  Postgres_databases_delete: row("store.destroy"),
  Postgres_extensions_list: row("read"),
  Postgres_extensions_enable: row("postgres.write"),
  Postgres_extensions_disable: row("postgres.write"),
  Postgres_databases_query: row("postgres.query"),
  Postgres_fork: row("postgres.write"),
  Postgres_maintenance_window_show: row("read"),
  Postgres_maintenance_window_update: row("postgres.write"),
  Postgres_queries_active: row("read"),
  Postgres_queries_slow: row("read"),
  Postgres_restore: row("postgres.restore"),
  Postgres_users_list: row("read"),
  // The password is generated, and read only from the credentials route.
  Postgres_users_create: row("postgres.write"),
  Postgres_users_delete: row("postgres.write"),
  Postgres_users_update_role: row("postgres.write"),
  Postgres_users_credentials: row("credential.mint"),
  Postgres_users_rotate_password: row("credential.mint"),
  // Verify a token header the request carries: they answer whether it is valid.
  Tokens_authenticate: row("read"),
  Tokens_authorize: row("read"),
  CurrentToken_show: row("read"),
  Tokens_request_Kms: row("credential.mint"),
  Tokens_request_OIDC: row("credential.mint"),
}

/** Every mutation of the pinned GraphQL schema, by root field. */
export const mutationRows: Readonly<Record<string, FlyActionName>> = {
  addAllowedReplaySourceOrgs: "access.grant",
  addCertificate: "network.write",
  addWireGuardPeer: "wireguard.connect",
  allocateEgressIpAddress: "network.write",
  allocateIpAddress: "network.write",
  // Its answer is a connection string with the new user's password.
  attachPostgresCluster: "credential.mint",
  cancelBuild: "app.write",
  // Asks Fly to check the hostname's DNS again: it changes nothing.
  checkCertificate: "read",
  createAddOn: "spend.commit",
  createApp: "app.write",
  createBuild: "machine.write",
  createCheckJob: "write.other",
  createCheckJobRun: "write.other",
  createDoctorReport: "write.other",
  createDoctorUrl: "write.other",
  createExtensionTosAgreement: "write.other",
  createLimitedAccessToken: "credential.mint",
  // Its answer carries a token for the new org (`CreateOrganizationPayload.token`).
  createOrganization: "credential.mint",
  createOrganizationInvitation: "access.grant",
  createPostgresClusterDatabase: "postgres.write",
  createPostgresClusterUser: "postgres.write",
  createRelease: "machine.write",
  createTemplateDeployment: "app.write",
  createThirdPartyConfiguration: "access.grant",
  deleteAddOn: "store.destroy",
  deleteApp: "app.delete",
  deleteCertificate: "network.write",
  deleteDeploymentSource: "app.write",
  deleteLimitedAccessToken: "credential.revoke",
  deleteOrganization: "store.destroy",
  deleteOrganizationInvitation: "credential.revoke",
  deleteOrganizationMembership: "credential.revoke",
  deleteRemoteBuilder: "app.write",
  deleteThirdPartyConfiguration: "credential.revoke",
  detachPostgresCluster: "postgres.write",
  dummyWireGuardPeer: "wireguard.connect",
  // Its answer is a Consul URL with its credential.
  enablePostgresConsul: "credential.mint",
  ensureDepotRemoteBuilder: "build.remote",
  ensureMachineRemoteBuilder: "build.remote",
  establishSshKey: "wireguard.connect",
  finishBuild: "machine.write",
  grantPostgresClusterUserAccess: "postgres.write",
  issueCertificate: "wireguard.connect",
  logOut: "user.write",
  // Another org's members gain the app.
  moveApp: "access.grant",
  releaseEgressIpAddress: "network.write",
  releaseIpAddress: "network.write",
  removeAllowedReplaySourceOrgs: "credential.revoke",
  removeWireGuardPeer: "credential.revoke",
  resetAddOnPassword: "credential.mint",
  revokePostgresClusterUserAccess: "postgres.write",
  // A repository whose pushes deploy the app.
  saveDeploymentSource: "machine.write",
  setAllowAllCrossNetworkReplays: "access.grant",
  setSecrets: "secret.write",
  startBuild: "machine.write",
  unsetSecrets: "secret.write",
  updateAddOn: "spend.commit",
  updateOrganizationMembership: "access.grant",
  updateRelease: "machine.write",
  // The image the org's remote builder runs, which builds every app.
  updateRemoteBuilder: "build.remote",
  updateThirdPartyConfiguration: "access.grant",
  // Answers which of the given peer addresses are valid: it changes nothing.
  validateWireGuardPeers: "read",
}

/**
 * Machines API operations whose answer the sweep flags, on a row that neither
 * reads nor mints a secret, each with its reason.
 */
export const reviewedSecretAnswers: Readonly<Record<string, string>> = {
  // The dogfood checked it (`docs/design/fly.md` §9): the answer holds only the secrets the request sets.
  Secrets_update: "the answer holds the values the request sets",
}

/**
 * The sweep's hits that are secrets (§6.2): a query that selects one is
 * `secret.read`, and so is a mutation whose answer does, beside its row.
 */
export const secretFields: ReadonlySet<string> = new Set([
  "AddOn.password",
  // A Redis URL with its password.
  "AddOn.publicUrl",
  "AddWireGuardPeerPayload.presharedKey",
  "App.key",
  "AttachPostgresClusterPayload.connectionString",
  "CreateOrganizationPayload.token",
  "DummyWireGuardPeerPayload.privkey",
  "EnablePostgresConsulPayload.consulUrl",
  "EnsureDepotRemoteBuilderPayload.buildToken",
  "EstablishSSHKeyPayload.certificate",
  "IssueCertificatePayload.certificate",
  "IssueCertificatePayload.key",
  "LimitedAccessToken.token",
  "LimitedAccessToken.tokenHeader",
])

/** The sweep's hits that hold no secret, each with its reason. */
export const reviewedFields: Readonly<Record<string, string>> = {
  "AddOnProvider.tosUrl": "a terms page",
  "App.appUrl": "the app's public URL",
  "Build.commitUrl": "a commit's page",
  "CheckJob.url": "the URL a check probes",
  "CheckJobRun.url": "the URL a check probed",
  "CreateDoctorUrlPayload.putUrl": "where createDoctorUrl uploads a doctor report, its own answer",
  "DeleteLimitedAccessTokenPayload.token": "the token the delete revoked",
  "DeploymentSource.repositoryUrl": "a repository's page",
  "GithubAppInstallation.editUrl": "a GitHub settings page",
  "GithubIntegration.installationUrl": "a GitHub install page",
  "LoggedCertificate.cert": "an issued SSH certificate, public without its key",
  "Macaroon.avatarUrl": "an avatar",
  "Organization.sshCertificate": "the org's SSH CA certificate, public",
  "User.avatarUrl": "an avatar",
}

/** A route the models lack (§6.2): a hand row, with its id `scro:{name}`. */
export interface HandRow {
  readonly host: "api.fly.io" | "fly.io" | "registry.fly.io"
  readonly methods: ReadonlyArray<string>
  /** `{name}` is one segment; a trailing `/` of the request is read away first on the registry. */
  readonly template: string
  readonly id: string
  readonly action: FlyActionName
  /** A stream route (§7): the proxy process streams the body after the gate decides. */
  readonly streamed?: boolean
}

const api = (methods: ReadonlyArray<string>, template: string, name: string, action: FlyActionName): HandRow => ({
  host: "api.fly.io",
  methods,
  template,
  id: `scro:${name}`,
  action,
})

const web = (methods: ReadonlyArray<string>, template: string, name: string, action: FlyActionName): HandRow => ({
  host: "fly.io",
  methods,
  template,
  id: `scro:${name}`,
  action,
})

const registry = (methods: ReadonlyArray<string>, template: string, name: string, action: FlyActionName, streamed = false): HandRow => ({
  host: "registry.fly.io",
  methods,
  template,
  id: `scro:registry-${name}`,
  action,
  ...(streamed ? { streamed: true } : {}),
})

/** Managed Postgres under one base: `/api/v1/postgres/{cluster}` or `/api/v1/postgresv2/{cluster}`. */
const postgresRows = (base: string, v: string): ReadonlyArray<HandRow> => [
  api(["GET"], `${base}`, `${v}-show`, "read"),
  api(["DELETE"], `${base}`, `${v}-delete`, "store.destroy"),
  api(["GET"], `${base}/attachments`, `${v}-attachments`, "read"),
  api(["POST"], `${base}/attachments`, `${v}-attach`, "postgres.write"),
  api(["DELETE"], `${base}/attachments/{app}`, `${v}-detach`, "postgres.write"),
  api(["GET"], `${base}/backups`, `${v}-backups`, "read"),
  api(["POST"], `${base}/backups`, `${v}-backup`, "postgres.write"),
  api(["GET"], `${base}/databases`, `${v}-databases`, "read"),
  api(["POST"], `${base}/databases`, `${v}-database-create`, "postgres.write"),
  api(["GET"], `${base}/databases/{database}/extensions`, `${v}-extensions`, "read"),
  api(["POST"], `${base}/databases/{database}/extensions`, `${v}-extension-enable`, "postgres.write"),
  api(["DELETE"], `${base}/databases/{database}/extensions/{extension}`, `${v}-extension-disable`, "postgres.write"),
  api(["POST"], `${base}/restore`, `${v}-restore`, "postgres.restore"),
  api(["GET"], `${base}/users`, `${v}-users`, "read"),
  api(["POST"], `${base}/users`, `${v}-user-create`, "postgres.write"),
  api(["PATCH", "DELETE"], `${base}/users/{user}`, `${v}-user`, "postgres.write"),
  api(["GET"], `${base}/users/{user}/credentials`, `${v}-user-credentials`, "credential.mint"),
]

/** flyctl's REST calls on `api.fly.io` (`internal/uiex`, `fly-go` `resource_logs.go`, `client.go`). */
export const restRows: ReadonlyArray<HandRow> = [
  api(["GET"], "/api/v1/apps/{app}/logs", "logs", "logs.read"),
  api(["GET"], "/api/v1/apps/{app}/releases", "app-releases", "read"),
  api(["GET"], "/api/v1/apps/{app}/releases/current", "app-release-current", "read"),
  api(["POST"], "/api/v1/apps/{app}/egress_ips/{ip}/promote", "egress-ip-promote", "network.write"),
  api(["POST"], "/api/v1/builds", "build-create", "machine.write"),
  api(["POST"], "/api/v1/builds/finish", "build-finish", "machine.write"),
  api(["POST"], "/api/v1/builds/depot_builder", "depot-builder", "build.remote"),
  api(["POST"], "/api/v1/feedback", "feedback", "write.other"),
  api(["GET"], "/api/v1/organizations", "organizations", "read"),
  api(["GET"], "/api/v1/organizations/{org}", "organization", "read"),
  api(["GET"], "/api/v1/organizations/{org}/launch-checks", "launch-checks", "read"),
  api(["POST"], "/api/v1/organizations/{org}/builders", "managed-builder", "build.remote"),
  api(["GET"], "/api/v1/organizations/{org}/postgres", "org-postgres", "read"),
  api(["POST"], "/api/v1/organizations/{org}/postgres", "org-postgres-create", "postgres.write"),
  api(["GET"], "/api/v1/organizations/{org}/postgres/deleted", "org-postgres-deleted", "read"),
  api(["GET"], "/api/v1/organizations/{org}/postgres/{cluster}", "org-postgres-show", "read"),
  api(["GET"], "/api/v1/organizations/{org}/postgresv2", "org-postgresv2", "read"),
  api(["POST"], "/api/v1/organizations/{org}/postgresv2", "org-postgresv2-create", "postgres.write"),
  api(["GET"], "/api/v1/organizations/{org}/postgresv2/regions", "org-postgresv2-regions", "read"),
  api(["GET"], "/api/v1/organizations/{org}/postgresv2/{cluster}", "org-postgresv2-show", "read"),
  ...postgresRows("/api/v1/postgres/{cluster}", "postgres"),
  ...postgresRows("/api/v1/postgresv2/{cluster}", "postgresv2"),
  api(["POST"], "/api/v1/releases", "release-create", "machine.write"),
  api(["GET"], "/api/v1/releases/all_current", "releases-current", "read"),
  api(["GET"], "/api/v1/releases/{release}", "release", "read"),
  // `machine.lease` when the body is only `status` and `metadata`, a deploy's progress (`classify.ts` `recordsReleaseStatus`).
  api(["PATCH"], "/api/v1/releases/{release}", "release-update", "machine.write"),
  // The logins answer an access token (`fly-go` `client.go`, flyctl `webauth`).
  api(["POST"], "/api/v1/sessions", "session", "credential.mint"),
  api(["GET", "POST"], "/api/v1/cli_sessions", "cli-session", "credential.mint"),
  api(["GET", "POST"], "/api/v1/cli_sessions/{session}", "cli-session-poll", "credential.mint"),
]

/** flyctl's read-only billing calls on `fly.io` (`internal/uiex/billing.go`). */
export const webRows: ReadonlyArray<HandRow> = [
  web(["GET"], "/api/v1/organizations/{org}/billing", "org-billing", "read"),
  web(["GET"], "/api/v1/organizations/{org}/billing/usage", "org-billing-usage", "read"),
  web(["GET"], "/api/v1/organizations/{org}/billing/spend_alert", "org-billing-spend-alert", "read"),
]

/** The registry API on `registry.fly.io` (§7), by app: `/v2/{app}/…`. */
export const registryRows: ReadonlyArray<HandRow> = [
  registry(["GET", "HEAD"], "/v2", "version", "read"),
  registry(["GET"], "/v2/_catalog", "catalog", "read"),
  registry(["GET"], "/v2/{app}/tags/list", "tags", "read"),
  registry(["GET", "HEAD"], "/v2/{app}/manifests/{reference}", "manifest", "read"),
  registry(["PUT"], "/v2/{app}/manifests/{reference}", "manifest-write", "machine.write"),
  registry(["DELETE"], "/v2/{app}/manifests/{reference}", "manifest-delete", "machine.write"),
  registry(["GET", "HEAD"], "/v2/{app}/blobs/{digest}", "blob", "read"),
  registry(["DELETE"], "/v2/{app}/blobs/{digest}", "blob-delete", "machine.write"),
  registry(["POST"], "/v2/{app}/blobs/uploads", "upload-start", "image.upload"),
  registry(["GET"], "/v2/{app}/blobs/uploads/{upload}", "upload-status", "read"),
  registry(["PATCH", "PUT"], "/v2/{app}/blobs/uploads/{upload}", "upload", "image.upload", true),
  registry(["DELETE"], "/v2/{app}/blobs/uploads/{upload}", "upload-cancel", "image.upload"),
]
