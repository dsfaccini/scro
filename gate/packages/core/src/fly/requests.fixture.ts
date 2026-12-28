/**
 * Fly.io requests as flyctl v0.5.21 sends them (`fly-go` flaps, `uiex`, the
 * GraphQL client), for the classifier's and the policy's tests: one real
 * request per action of the table, and the helper that builds a call.
 */
import { Base64Url } from "effect/encoding"
import { utf8 } from "../digest"
import type { FlyActionName } from "./actions"

export const M = "https://api.machines.dev/v1"
export const F = "https://api.fly.io"
export const R = "https://registry.fly.io"
export const app = "you-proxy"
export const machine = "e784079b449483"

export interface Sent {
  readonly method: string
  readonly url: string
  /** An object is sent as JSON with `Content-Type: application/json`. */
  readonly body?: string | object
  readonly headers?: Readonly<Record<string, string>>
  readonly truncated?: boolean
  readonly streamed?: boolean
}

export const call = (sent: Sent) => {
  const text = sent.body === undefined ? "" : typeof sent.body === "string" ? sent.body : JSON.stringify(sent.body)
  const json = sent.body !== undefined && typeof sent.body !== "string" ? { "content-type": "application/json" } : {}
  return {
    method: sent.method,
    url: sent.url,
    headers: { ...json, ...sent.headers },
    body_b64: Base64Url.encode(utf8(text)),
    body_truncated: sent.truncated ?? sent.streamed ?? false,
    ...(sent.streamed === true ? { body_streamed: true } : {}),
  }
}

/** A GraphQL request as `fly-go` sends one. */
export const gql = (query: string, variables: object = {}): Sent => ({ method: "POST", url: `${F}/graphql`, body: { query, variables } })

/** One real request per action, as flyctl sends it. */
export const realRequests: Readonly<Record<FlyActionName, Sent>> = {
  read: { method: "GET", url: `${M}/apps/${app}/machines?include_deleted=false` },
  "logs.read": { method: "GET", url: `${F}/api/v1/apps/${app}/logs?instance=&next_token=&region=` },
  "secret.read": { method: "GET", url: `${M}/apps/${app}/secrets?show_secrets=true` },
  "app.write": { method: "POST", url: `${M}/apps`, body: { name: app, org_slug: "personal", network: "", app_role_id: "" } },
  "app.delete": { method: "DELETE", url: `${M}/apps/${app}` },
  "machine.write": {
    method: "POST",
    url: `${M}/apps/${app}/machines/${machine}`,
    body: { config: { image: `registry.fly.io/${app}:deployment-01JDZ` } },
    headers: { "fly-machine-lease-nonce": "a1b2c3" },
  },
  "machine.lease": { method: "POST", url: `${M}/apps/${app}/machines/${machine}/lease`, body: { ttl: 60 } },
  "machine.exec": { method: "POST", url: `${M}/apps/${app}/machines/${machine}/exec`, body: { cmd: "/scro-proxy lock", timeout: 30 } },
  "image.upload": { method: "PATCH", url: `${R}/v2/${app}/blobs/uploads/3c1b1f9a-7d0e-4c55-9f53-8e1c2a0b7d11`, headers: { "content-range": "0-1048575" }, streamed: true },
  "secret.write": gql("mutation($input: SetSecretsInput!) { setSecrets(input: $input) { release { id } } }", {
    input: { appId: app, secrets: [{ key: "SCRO_PROXY_SEAM_SECRET", value: "x" }], replaceAll: false },
  }),
  "secretkey.use": { method: "POST", url: `${M}/apps/${app}/secretkeys/SIGNING/sign`, body: { plaintext: "aGk=" } },
  "volume.write": { method: "POST", url: `${M}/apps/${app}/volumes`, body: { name: "proxy_data", region: "fra", size_gb: 1 } },
  "volume.delete": { method: "DELETE", url: `${M}/apps/${app}/volumes/vol_4y5k2k9z7m3n6p8r` },
  "network.write": gql("mutation($input: AllocateIPAddressInput!) { allocateIpAddress(input: $input) { ipAddress { address } } }", {
    input: { appId: app, type: "v6" },
  }),
  "postgres.write": { method: "POST", url: `${F}/api/v1/postgres/mpg-123/databases`, body: { name: "app" } },
  "postgres.restore": { method: "POST", url: `${M}/postgres/mpg-123/restore`, body: { backup_id: "b1" } },
  "postgres.query": { method: "POST", url: `${M}/postgres/mpg-123/databases/app/query`, body: { query: "select 1" } },
  "build.remote": { method: "POST", url: `${F}/api/v1/builds/depot_builder`, body: { app_name: app, builder_scope: "org" } },
  "wireguard.connect": gql("mutation($input: AddWireGuardPeerInput!) { addWireGuardPeer(input: $input) { peerip } }", {
    input: { organizationId: "o1", region: "fra", name: "interactive-x", pubkey: "k" },
  }),
  "credential.mint": gql("mutation($input: CreateLimitedAccessTokenInput!) { createLimitedAccessToken(input: $input) { limitedAccessToken { tokenHeader } } }", {
    input: { name: "flyctl deploy token", organizationId: "o1", profile: "deploy", expiry: "24h" },
  }),
  "credential.revoke": gql("mutation($input: DeleteLimitedAccessTokenInput!) { deleteLimitedAccessToken(input: $input) { token } }", {
    input: { id: "t1" },
  }),
  "access.grant": gql("mutation($input: CreateOrganizationInvitationInput!) { createOrganizationInvitation(input: $input) { invitation { id } } }", {
    input: { organizationId: "o1", email: "a@example.com" },
  }),
  "store.destroy": { method: "DELETE", url: `${M}/postgres/mpg-123` },
  "spend.commit": gql("mutation($input: CreateAddOnInput!) { createAddOn(input: $input) { addOn { name } } }", {
    input: { organizationId: "o1", type: "upstash_redis", name: "cache" },
  }),
  "user.write": gql("mutation($input: LogOutInput!) { logOut(input: $input) { ok } }", { input: {} }),
  "write.other": gql("mutation($input: CreateDoctorReportInput!) { createDoctorReport(input: $input) { reportId } }", { input: { data: {} } }),
}
