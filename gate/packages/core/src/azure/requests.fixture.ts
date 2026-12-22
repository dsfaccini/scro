/** Azure requests for the gate's tests: authorize calls, one real request for each action, templates, and a fake Azure behind the lookups. */
import { Effect, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { AuthorizeRequest } from "../authorize-request"
import { utf8 } from "../digest"
import type { JsonObject, JsonValue } from "../github/classify/json"
import type { AzureActionName } from "./actions"
import { AzureLookupFailed, AzureResolver } from "./lookup"

export const sub = "11111111-2222-4333-8444-555555555555"
export const otherSub = "99999999-2222-4333-8444-555555555555"
export const principal = "aaaaaaaa-0000-4000-8000-000000000001"
export const reader = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
export const owner = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
/** A custom role that can assign roles, in `fakeAzure`. */
export const customAdmin = "cccccccc-0000-4000-8000-000000000001"

export const arm = "https://management.azure.com"
export const group = `/subscriptions/${sub}/resourceGroups/web`
const storage = `${group}/providers/Microsoft.Storage/storageAccounts/logs`
export const vaultUrl = "https://web-dev.vault.azure.net"

export interface Sent {
  readonly method: string
  readonly url: string
  readonly body?: JsonValue | string
  readonly headers?: Readonly<Record<string, string>>
  readonly truncated?: boolean
}

/** A Resource Manager request: a path, with an API version. */
export const armCall = (method: string, path: string, body?: JsonValue): Sent => ({ method, url: `${arm}${path}?api-version=2024-01-01`, ...(body === undefined ? {} : { body }) })
export const vaultCall = (method: string, path: string, body?: JsonValue): Sent => ({ method, url: `${vaultUrl}${path}?api-version=7.4`, ...(body === undefined ? {} : { body }) })

export const authorizeCall = (sent: Sent, credentials: ReadonlyArray<string> = ["azure-main"]): AuthorizeRequest =>
  Schema.decodeUnknownSync(AuthorizeRequest)({
    request_id: "req_0123456789abcdef012345",
    gate: "azure",
    agent_id: "laptop",
    agent_addr: "127.0.0.1",
    credential_ids: credentials,
    credential_stamps: Object.fromEntries(credentials.map((id) => [id, "0".repeat(32)])),
    method: sent.method,
    url: sent.url,
    headers: sent.headers ?? { "content-type": "application/json" },
    body_b64: Base64Url.encode(utf8(sent.body === undefined ? "" : typeof sent.body === "string" ? sent.body : JSON.stringify(sent.body))),
    body_truncated: sent.truncated ?? false,
    body_sha256: "0".repeat(64),
    signing: null,
  })

const roleId = (role: string) => `/subscriptions/${sub}/providers/Microsoft.Authorization/roleDefinitions/${role}`

export const assignment = (role: string, scope = group, name = "dddddddd-0000-4000-8000-000000000001"): Sent =>
  armCall("PUT", `${scope}/providers/Microsoft.Authorization/roleAssignments/${name}`, { properties: { roleDefinitionId: roleId(role), principalId: principal, principalType: "ServicePrincipal" } })

/** A template's role assignment on the group it deploys to. */
export const assignmentResource = (role: string): JsonObject => ({
  type: "Microsoft.Authorization/roleAssignments",
  apiVersion: "2022-04-01",
  name: "[guid(resourceGroup().id, 'x')]",
  properties: { roleDefinitionId: `[subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '${role}')]`, principalId: principal },
})

export const template = (resources: ReadonlyArray<JsonValue>, more: JsonObject = {}): JsonObject => ({
  $schema: "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  contentVersion: "1.0.0.0",
  resources: [...resources],
  ...more,
})

/** A nested deployment, as a Bicep module compiles to. */
export const nested = (inner: JsonObject, properties: JsonObject = {}, more: JsonObject = {}): JsonObject => ({
  type: "Microsoft.Resources/deployments",
  apiVersion: "2022-09-01",
  name: "module",
  properties: { mode: "Incremental", expressionEvaluationOptions: { scope: "inner" }, template: inner, ...properties },
  ...more,
})

export const deploy = (body: JsonObject, properties: JsonObject = {}, scope = group): Sent =>
  armCall("PUT", `${scope}/providers/Microsoft.Resources/deployments/main`, { properties: { mode: "Incremental", template: body, ...properties } })

/** One real request for each action; the first action it gives. */
export const realRequests: ReadonlyArray<readonly [AzureActionName, Sent]> = [
  ["read", armCall("GET", `/subscriptions/${sub}/resourceGroups`)],
  ["resource.write", armCall("PUT", storage, { location: "westeurope", sku: { name: "Standard_LRS" }, properties: { publicNetworkAccess: "Disabled" } })],
  ["compute.power", armCall("POST", `${group}/providers/Microsoft.Compute/virtualMachines/vm1/restart`)],
  ["template.deploy", deploy(template([]))],
  ["resource.delete", armCall("DELETE", storage)],
  ["group.delete", armCall("DELETE", group)],
  ["lock.delete", armCall("DELETE", `${storage}/providers/Microsoft.Authorization/locks/keep`)],
  ["secret.read", vaultCall("GET", "/secrets/db")],
  ["secret.export", vaultCall("POST", "/secrets/db/backup")],
  ["secret.write", vaultCall("PUT", "/secrets/db", { value: "x" })],
  ["secret.purge", vaultCall("DELETE", "/deletedsecrets/db")],
  ["key.use", vaultCall("POST", "/keys/sign/0123456789abcdef0123456789abcdef/sign", { alg: "RS256", value: "x" })],
  ["credential.read", armCall("POST", `${storage}/listKeys`)],
  ["credential.rotate", armCall("POST", `${storage}/regenerateKey`, { keyName: "key1" })],
  ["code.run", armCall("POST", `${group}/providers/Microsoft.Compute/virtualMachines/vm1/runCommand`, { commandId: "RunShellScript", script: ["id", "uname -a"] })],
  ["network.expose", armCall("PUT", `${group}/providers/Microsoft.Network/networkSecurityGroups/web/securityRules/ssh`, { properties: { access: "Allow", direction: "Inbound", sourceAddressPrefix: "*", destinationPortRange: "22" } })],
  ["vault.access_write", armCall("PUT", `${group}/providers/Microsoft.KeyVault/vaults/web-dev/accessPolicies/add`, { properties: { accessPolicies: [] } })],
  ["identity.use", armCall("PATCH", `${group}/providers/Microsoft.Web/sites/api`, { identity: { type: "SystemAssigned" } })],
  ["access.grant", assignment(reader)],
  ["access.revoke", armCall("DELETE", `${group}/providers/Microsoft.Authorization/roleAssignments/dddddddd-0000-4000-8000-000000000001`)],
  ["access.grant_broad", assignment(owner)],
  ["policy.write", armCall("PUT", `${group}/providers/Microsoft.Authorization/policyExemptions/skip`, { properties: { exemptionCategory: "Waiver" } })],
  ["spend.commit", armCall("POST", `/providers/Microsoft.Capacity/reservationOrders/${sub}/purchase`, { properties: {} })],
  ["subscription.cancel", armCall("POST", `/subscriptions/${sub}/providers/Microsoft.Subscription/cancel`)],
  ["shell.open", armCall("POST", `${group}/providers/Microsoft.ContainerInstance/containerGroups/app/containers/main/exec`, { command: "/bin/sh" })],
  ["write.other", armCall("PUT", `${group}/providers/Microsoft.Example/things/one`, { properties: {} })],
]

const roles: Readonly<Record<string, JsonValue>> = {
  [reader]: { properties: { roleName: "Reader", type: "BuiltInRole", permissions: [{ actions: ["*/read"], notActions: [] }] } },
  [customAdmin]: { properties: { roleName: "Deployer", type: "CustomRole", permissions: [{ actions: ["Microsoft.Authorization/*/Write"], notActions: [] }] } },
}

/** Azure behind the lookups: `answer` replaces a path's answer, or fails it with `null`. */
export const fakeAzure = (answer: Readonly<Record<string, JsonValue>> = {}) => {
  const seen: Array<string> = []
  const service: AzureResolver["Service"] = AzureResolver.of({
    fetch: (_credential, url) => {
      seen.push(url)
      const path = url.slice(arm.length).replace(/\?.*/, "")
      const role = path.split("/").at(-1) ?? ""
      const found: JsonValue | undefined =
        path in answer
          ? answer[path]
          : path.includes("/roleDefinitions/")
            ? roles[role]
            : path.endsWith("/resources")
              ? { value: [{ type: "Microsoft.Storage/storageAccounts", name: "logs" }, { type: "Microsoft.Web/sites", name: "api" }] }
              : { subscriptionId: sub, displayName: "Dev" }
      if (found === null) return Effect.fail(new AzureLookupFailed({ detail: "the proxy process refused" }))
      return Effect.succeed(found === undefined ? { status: 404, body: utf8("{}") } : { status: 200, body: utf8(JSON.stringify(found)) })
    },
  })
  return { service, seen }
}
