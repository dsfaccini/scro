/**
 * The Azure gate's classifier: an authorize call to Resource Manager or to
 * a Key Vault, as the actions it does. It reads only the request; a role
 * assignment's role is looked up after it (`lookup.ts`).
 *
 * Fails closed: what scro cannot read is refused or takes the stricter
 * action, and a value a template hides counts as the risk it could hold.
 */
import { Result } from "effect"
import {
  type AuthorizeRequest,
  authorizeRequestBody,
  effectiveBodyPreviewLimit,
  formatBodyPreviewLimit,
} from "../authorize-request"
import type { Unclassified } from "../gate-module"
import { isJsonObject, type JsonValue, parseStrictJson } from "../github/classify/json"
import type { AzureActionName } from "./actions"
import {
  admitsAnyAddress,
  deleteAction,
  deploymentStackType,
  deploymentType,
  holdsData,
  postAction,
  readAction,
  resourceGroupType,
  roleAssignmentType,
  setsConfidentialPolicy,
  setsFirstBoot,
  writeActions,
} from "./operations"
import { type ArmPath, type AzureRequestLine, type AzureScope, readArmPath, readAzureRequestLine, unclassified } from "./read"
import { administratorRoles, roleGuid } from "./roles"
import { type DeploymentMode, readTemplate, type TemplateRead, type TemplateResource } from "./template"
import { at, eachMember, isUnknown, lower, member, present, text } from "./values"
import { vaultOperation } from "./vault"

export const azureTargetKinds = ["subscription", "resourceGroup", "vault", "role", "principal"] as const
export type AzureTargetKind = (typeof azureTargetKinds)[number]
export type AzureTargets = Readonly<Partial<Record<AzureTargetKind, string>>>

export interface AzureAction {
  readonly action: AzureActionName
  /** Set on `write.other`: the RBAC operation in lower case, less its `/action`. */
  readonly operation?: string
  /** The operation as Azure's roles name it, in the request's spelling. */
  readonly rbacOperation: string
  readonly targets: AzureTargets
  /** The resource below its resource group, subscription or vault, in lower case; empty for that scope itself. */
  readonly resource: string
  /** The action reaches every resource under `resource`. */
  readonly resourceSet?: true
  /** The target kinds the request names but scro cannot read. */
  readonly unknown: ReadonlyArray<AzureTargetKind>
  /** The targets a failed lookup left out: the action is denied. */
  readonly unresolved: ReadonlyArray<AzureTargetKind>
  /** Why the action is refused, and what to do instead, when its name alone does not tell. */
  readonly refusal?: string
}

export type AzureFinding =
  | { readonly kind: "any-address" }
  | { readonly kind: "data-holder" }
  | { readonly kind: "first-boot" }
  | { readonly kind: "confidential-policy" }
  | { readonly kind: "complete-mode" }
  | { readonly kind: "stack-deletes" }
  | { readonly kind: "template-reads-keys"; readonly calls: ReadonlyArray<string> }

/** A role assignment whose role is not looked up yet. */
export interface PendingRole {
  readonly index: number
  readonly subscription: string
  readonly role: string
}

/** What an approval shows of the request beside its actions. */
export interface AzureDetail {
  readonly key: string
  readonly label: string
  readonly value: string
  readonly code: boolean
}

export interface AzureClassification {
  readonly url: string
  readonly actions: ReadonlyArray<AzureAction>
  readonly findings: ReadonlyArray<AzureFinding>
  readonly pendingRoles: ReadonlyArray<PendingRole>
  readonly details: ReadonlyArray<AzureDetail>
  /** The body members `details` or the targets show, as `name` or `properties.name`. */
  readonly shown: ReadonlyArray<string>
  /** The resource groups whose contents a delete or a Complete mode takes. */
  readonly emptiedGroups: ReadonlyArray<AzureScope>
}

const portal = "Ask the person to do it in the Azure portal."
const wideRole = "\nAssign the role on a resource group or a resource instead, or ask the person to assign it in the Azure portal."
const adminRole = "\nAssign a role that cannot assign roles, or ask the person to assign it in the Azure portal."

/** Turns an assignment of a role that can assign roles into the locked action. */
export const asAdministrator = (action: AzureAction, roleName: string): AzureAction => ({
  ...action,
  action: "access.grant_broad",
  refusal: `${roleName} can assign roles${adminRole}`,
})

/** The next step of a refusal that depends on the operation alone. */
const refusalOf = (action: AzureActionName, operation: string): string | undefined => {
  switch (action) {
    case "secret.purge":
      return "it cannot be undone\nLeave it: Azure deletes it by itself when its retention ends, 7 to 90 days after the delete."
    case "subscription.cancel":
      return `it stops everything in the subscription\n${portal}`
    case "shell.open":
      return operation.toLowerCase().includes("serialconsole")
        ? "scro cannot see what a shell does\nRun one command with az vm run-command invoke instead."
        : "scro cannot see what a shell does\nRead the output with az container logs instead."
    case "access.grant_broad":
      return `it changes who can give access, or lets an outside identity sign in as a managed identity\n${portal}`
    default:
      return undefined
  }
}

/** The most actions one approval lists. */
const maxActions = 150

class Collector {
  readonly actions: Array<AzureAction> = []
  readonly findings: Array<AzureFinding> = []
  readonly pendingRoles: Array<PendingRole> = []
  readonly details: Array<AzureDetail> = []
  readonly shown = new Set<string>()
  readonly emptiedGroups: Array<AzureScope> = []
  readonly #seen = new Set<string>()

  add(input: Omit<AzureAction, "unresolved" | "operation" | "unknown"> & { readonly unknown?: ReadonlyArray<AzureTargetKind> }): number {
    const refusal = input.refusal ?? refusalOf(input.action, input.rbacOperation)
    const action: AzureAction = {
      ...input,
      ...(input.action === "write.other" ? { operation: input.rbacOperation.toLowerCase().replace(/\/action$/, "") } : {}),
      unknown: input.unknown ?? [],
      unresolved: [],
      ...(refusal === undefined ? {} : { refusal }),
    }
    const key = JSON.stringify([action.action, action.rbacOperation.toLowerCase(), action.targets, action.resource, action.resourceSet, action.unknown])
    if (this.#seen.has(key)) return this.actions.length
    this.#seen.add(key)
    return this.actions.push(action) - 1
  }

  find(finding: AzureFinding): void {
    if (!this.findings.some((f) => f.kind === finding.kind)) this.findings.push(finding)
  }

  detail(key: string, label: string, value: JsonValue | undefined, code = false): void {
    if (typeof value === "string" || typeof value === "number") this.details.push({ key: `azure:${key}`, label, value: isUnknown(value) ? "(scro cannot tell)" : String(value), code })
  }
}

const scopeTargets = (scope: AzureScope): AzureTargets => ({
  ...(scope.subscription === undefined ? {} : { subscription: scope.subscription }),
  ...(scope.resourceGroup === undefined ? {} : { resourceGroup: scope.resourceGroup }),
})

/** One write, from a request or a template: what it lands on and its body. */
interface Write {
  readonly type: string
  readonly scope: AzureScope
  readonly unknown: ReadonlyArray<keyof AzureScope>
  readonly resource: string
  readonly named: boolean
  readonly body: JsonValue | undefined
  /** The end of a detail's key, for a template's resources. */
  readonly suffix: string
}

const roleAssignment = (out: Collector, write: Write): void => {
  const { scope, body, suffix } = write
  const written = at(body, "properties", "roleDefinitionId")
  const role = roleGuid(written)
  const principal = at(body, "properties", "principalId")
  const own = lower(at(body, "properties", "scope"))
  const wide = scope.subscription === undefined || scope.resourceGroup === undefined || (own !== undefined && !`${own}/`.startsWith(`/subscriptions/${scope.subscription}/resourcegroups/${scope.resourceGroup}/`))
  const administrator = role === undefined ? undefined : administratorRoles.get(role)
  const refusal =
    administrator !== undefined
      ? `${administrator} can assign roles${adminRole}`
      : wide
        ? `it reaches a whole subscription or more, or a scope scro cannot tell${wideRole}`
        : role === undefined
          ? "scro cannot tell which role it assigns\nName the role by its full id, /subscriptions/{id}/providers/Microsoft.Authorization/roleDefinitions/{role id}."
          : undefined
  const index = out.add({
    action: refusal === undefined ? "access.grant" : "access.grant_broad",
    rbacOperation: "Microsoft.Authorization/roleAssignments/write",
    targets: {
      ...scopeTargets(scope),
      ...(role === undefined ? {} : { role }),
      ...(text(principal) === undefined ? {} : { principal: String(principal).toLowerCase() }),
    },
    // The name is a fresh GUID on each try, so it says nothing of what is assigned.
    resource: write.resource.replace(/(roleassignments)\/[^/]*$/, "$1"),
    unknown: [...write.unknown, ...(role === undefined ? ["role" as const] : []), ...(text(principal) === undefined ? ["principal" as const] : [])],
    ...(refusal === undefined ? {} : { refusal }),
  })
  if (refusal === undefined && role !== undefined && scope.subscription !== undefined && index < out.actions.length) {
    out.pendingRoles.push({ index, subscription: scope.subscription, role })
  }
  out.detail(`principal-type${suffix}`, "Principal type, which the agent sets", at(body, "properties", "principalType"))
  out.detail(`condition${suffix}`, "Role condition", at(body, "properties", "condition"), true)
  for (const name of ["roleDefinitionId", "principalId", "principalType", "condition"]) out.shown.add(`properties.${name}`)
}

/** A script the request runs, in the member that holds it. */
const scripts: ReadonlyArray<readonly [ReadonlyArray<string>, string]> = [
  [["script"], "Script"],
  [["command"], "Command"],
  [["properties", "source", "script"], "Script"],
  [["properties", "source", "scriptUri"], "Script address"],
  [["properties", "source", "commandId"], "Command id"],
  [["properties", "scriptContent"], "Script"],
  [["properties", "primaryScriptUri"], "Script address"],
  [["properties", "arguments"], "Arguments"],
  [["properties", "settings", "commandToExecute"], "Command"],
  [["properties", "settings", "script"], "Script"],
  [["properties", "publisher"], "Extension publisher"],
  [["properties", "type"], "Extension type"],
  [["commandId"], "Command id"],
  [["properties", "settings", "fileUris"], "Script files"],
]

const runsCode = (out: Collector, body: JsonValue | undefined, suffix: string): void => {
  for (const [path, label] of scripts) {
    const value = at(body, ...path)
    const code = Array.isArray(value) ? value.map((line) => (typeof line === "string" ? line : "")).join("\n") : value
    if (typeof code !== "string" || code === "") continue
    out.detail(`script:${path.join(".")}${suffix}`, label, code, true)
    out.shown.add(path.join("."))
  }
}

const networkMembers: ReadonlySet<string> = new Set(
  ["access", "direction", "protocol", "priority", "sourceaddressprefix", "sourceaddressprefixes", "sourceportrange", "destinationaddressprefix", "destinationportrange", "destinationportranges", "startipaddress", "endipaddress", "publicnetworkaccess", "allowblobpublicaccess", "defaultaction"],
)

/** A network rule's terms, which decide who gets in. */
const networkRule = (out: Collector, body: JsonValue | undefined, suffix: string): void => {
  const lines: Array<string> = []
  eachMember(body, (name, value) => {
    if (!networkMembers.has(name)) return
    const shown = Array.isArray(value) ? value.filter((v) => typeof v === "string").join(", ") : value
    if (typeof shown !== "string" && typeof shown !== "number" && typeof shown !== "boolean") return
    lines.push(`${name}: ${typeof shown === "string" && isUnknown(shown) ? "(scro cannot tell)" : String(shown)}`)
  })
  if (lines.length === 0) return
  // `eachMember` walks last member first.
  out.detail(`network${suffix}`, "Network rule", lines.reverse().join("\n"), true)
  const properties = member(body, "properties")
  if (properties === undefined || !isJsonObject(properties)) return
  for (const [name, value] of Object.entries(properties)) if (networkMembers.has(name.toLowerCase()) && typeof value !== "object") out.shown.add(`properties.${name}`)
}

/** Who a vault's access policies let do what. */
const vaultAccess = (out: Collector, body: JsonValue | undefined, suffix: string): void => {
  const policies = at(body, "properties", "accessPolicies")
  if (!Array.isArray(policies) || policies.length === 0) return
  const lines = policies.map((policy) => {
    const permissions = member(policy, "permissions")
    const granted =
      permissions !== undefined && isJsonObject(permissions)
        ? Object.entries(permissions)
            .map(([kind, list]) => `${kind}: ${Array.isArray(list) ? list.filter((v) => typeof v === "string").join(", ") : "(scro cannot tell)"}`)
            .join("; ")
        : "(scro cannot tell)"
    const who = text(member(policy, "objectId")) ?? "(scro cannot tell who)"
    const application = text(member(policy, "applicationId"))
    return `${who}${application === undefined ? "" : ` through application ${application}`}: ${granted}`
  })
  out.detail(`vault-access${suffix}`, "Vault access", lines.join("\n"), true)
  out.shown.add("properties.accessPolicies")
}

const writes = (out: Collector, write: Write, verb = "write"): void => {
  const type = write.type.toLowerCase()
  if (type === roleAssignmentType) {
    roleAssignment(out, write)
    return
  }
  const actions = writeActions(type, write.body)
  for (const action of actions) {
    out.add({
      action,
      rbacOperation: `${write.type}/${verb}`,
      targets: scopeTargets(write.scope),
      resource: write.resource,
      ...(write.named ? {} : { resourceSet: true }),
      unknown: write.unknown,
    })
  }
  if (actions.includes("network.expose") && admitsAnyAddress(write.body)) out.find({ kind: "any-address" })
  if (actions.includes("code.run")) runsCode(out, write.body, write.suffix)
  if (actions.includes("network.expose")) networkRule(out, write.body, write.suffix)
  if (actions.includes("vault.access_write")) vaultAccess(out, write.body, write.suffix)
  if (setsFirstBoot(write.body)) out.find({ kind: "first-boot" })
  if (setsConfidentialPolicy(write.body)) out.find({ kind: "confidential-policy" })
}

/** The deletes a deployment does beside its resources. */
const modeActions = (out: Collector, mode: DeploymentMode, scope: AzureScope, unknown: ReadonlyArray<keyof AzureScope>, type: string): void => {
  const all = (action: AzureActionName) => out.add({ action, rbacOperation: `${type}/write`, targets: scopeTargets(scope), resource: "", resourceSet: true, unknown })
  if (mode.complete || mode.deletesResources) all("resource.delete")
  if (mode.deletesGroups) all("group.delete")
  if (mode.complete) out.find({ kind: "complete-mode" })
  if (mode.deletesResources || mode.deletesGroups) out.find({ kind: "stack-deletes" })
  if (mode.complete && !out.emptiedGroups.some((g) => g.subscription === scope.subscription && g.resourceGroup === scope.resourceGroup)) out.emptiedGroups.push(scope)
}

const deploys = (out: Collector, path: ArmPath, read: TemplateRead): void => {
  const target = { rbacOperation: `${path.type}/write`, targets: scopeTargets(path.scope), resource: path.resource }
  out.add({ action: "template.deploy", ...target })
  modeActions(out, read.mode, path.scope, [], path.type)
  if (read.listCalls.length > 0) {
    out.add({ action: "credential.read", ...target })
    out.find({ kind: "template-reads-keys", calls: read.listCalls })
  }
  for (const { vault, secret } of read.secrets) {
    out.add({
      action: "secret.read",
      rbacOperation: "Microsoft.KeyVault/vaults/secrets/getSecret/action",
      targets: vault === undefined ? {} : { vault },
      resource: secret === undefined ? "secrets/" : `secrets/${secret}`,
      ...(secret === undefined ? { resourceSet: true } : {}),
      unknown: vault === undefined ? ["vault"] : [],
    })
  }
  const line = (r: TemplateResource) => `${r.type} ${r.name ?? "(a name scro cannot tell)"}`
  if (read.resources.length > 0) out.detail("template-resources", "Resources in the template", read.resources.map(line).join("\n"))
  read.resources.forEach((resource, i) => {
    const suffix = `:${i + 1}`
    if (resource.deployment === undefined) {
      writes(out, { ...resource, suffix })
      return
    }
    out.add({
      action: "template.deploy",
      rbacOperation: `${resource.type}/write`,
      targets: scopeTargets(resource.scope),
      resource: resource.resource,
      ...(resource.named ? {} : { resourceSet: true }),
      unknown: resource.unknown,
    })
    modeActions(out, resource.deployment, resource.scope, resource.unknown, resource.type)
  })
}

/** A shared access signature's terms, as the operations that sign one take them. */
const signature = (out: Collector, body: JsonValue | undefined): void => {
  const terms: ReadonlyArray<readonly [string, string]> = [
    ["signedPermission", "Signature permissions"],
    ["signedServices", "Signature services"],
    ["signedResourceTypes", "Signature resource types"],
    ["signedResource", "Signature resource"],
    ["canonicalizedResource", "Signed resource"],
    ["signedStart", "Signature starts"],
    ["signedExpiry", "Signature expires"],
    ["access", "Signature access"],
    ["durationInSeconds", "Signature seconds"],
  ]
  for (const [name, label] of terms) {
    const value = member(body, name)
    if (typeof value !== "string" && typeof value !== "number") continue
    out.detail(`sas:${name}`, label, value, true)
    out.shown.add(name)
  }
}

const readBody = (call: AuthorizeRequest, deploys: boolean): Result.Result<JsonValue | undefined, Unclassified> => {
  if (call.body_streamed === true || call.body_truncated) {
    const cap = formatBodyPreviewLimit(effectiveBodyPreviewLimit(call))
    return Result.fail(
      deploys
        ? unclassified("body-truncated", `its body is longer than the ${cap} scro reads\nSplit the deployment into smaller ones and send each on its own.`)
        : unclassified("body-truncated", `its body is longer than the ${cap} scro reads\nSend it as several smaller requests.`),
    )
  }
  const bytes = authorizeRequestBody(call)
  if (bytes.length === 0) return Result.succeed(undefined)
  return Result.mapError(parseStrictJson(bytes), () => unclassified("body-not-json", "its body is not JSON scro can read\nSend it as JSON, with each member once."))
}

/** A deployment at the path Azure kept from before resource providers, or under one. */
const typeOf = (path: ArmPath): string => (/^microsoft\.resources\/subscriptions(?:\/resourcegroups)?\/deployments$/i.test(path.type) ? "Microsoft.Resources/deployments" : path.type)

const classifyArm = (call: AuthorizeRequest, line: AzureRequestLine): Result.Result<AzureClassification, Unclassified> => {
  const read = readArmPath(line.segments)
  if (Result.isFailure(read)) return Result.fail(read.failure)
  const path: ArmPath = { ...read.success, type: typeOf(read.success) }
  const { method, query } = line
  const out = new Collector()
  const targets = scopeTargets(path.scope)
  const done = (): Result.Result<AzureClassification, Unclassified> => {
    if (out.actions.length > maxActions) {
      return Result.fail(unclassified("template-size", "its template does more than one page shows\nSplit the deployment into smaller ones and send each on its own."))
    }
    return Result.succeed({
      url: line.url,
      actions: out.actions,
      findings: out.findings,
      pendingRoles: out.pendingRoles,
      details: out.details,
      shown: [...out.shown],
      emptiedGroups: out.emptiedGroups,
    })
  }
  const listed = path.tail === undefined ? path.type : `${path.type}/${path.tail}`

  // Resource Manager passes these on to the Functions host: its master key and its files.
  if (path.type.toLowerCase().startsWith("microsoft.web/") && line.segments.some((s) => s.toLowerCase() === "hostruntime")) {
    return Result.fail(unclassified("host-runtime", "scro does not read a function app's host runtime, which hands out its keys and files\nUse az functionapp keys list, or az functionapp deployment."))
  }

  if (method === "GET" || method === "HEAD") {
    out.add({ action: readAction(listed.toLowerCase()), rbacOperation: `${listed}/read`, targets, resource: path.resource })
    return done()
  }
  if (method === "POST") {
    const operation = path.tail === undefined ? path.type : listed
    const action = postAction(operation.toLowerCase())
    if (action !== "read") {
      const body = readBody(call, false)
      if (Result.isFailure(body)) return Result.fail(body.failure)
      if (action === "code.run") runsCode(out, body.success, "")
      if (action === "credential.read") signature(out, body.success)
    }
    out.add({ action, rbacOperation: `${operation}/action`, targets, resource: path.resource })
    if (action === "resource.delete" && holdsData(path.type.toLowerCase())) out.find({ kind: "data-holder" })
    return done()
  }
  if (method !== "PUT" && method !== "PATCH" && method !== "DELETE") {
    return Result.fail(unclassified("bad-method", `scro does not know the method ${method} on Azure\nUse GET, PUT, PATCH, POST or DELETE.`))
  }
  if (path.tail !== undefined) {
    return Result.fail(unclassified("no-resource", "its path names a collection, not one resource\nSend one request for each resource, with the resource's full id."))
  }
  const type = path.type.toLowerCase()
  if (method === "DELETE") {
    const action = deleteAction(type)
    out.add({ action, rbacOperation: `${path.type}/delete`, targets, resource: path.resource, ...(action === "group.delete" ? { resourceSet: true } : {}) })
    if (holdsData(type)) out.find({ kind: "data-holder" })
    if (type === deploymentStackType) {
      const removes = (name: string) => query.get(`unmanageaction.${name}`)?.toLowerCase() === "delete"
      modeActions(out, { complete: false, deletesResources: removes("resources"), deletesGroups: removes("resourcegroups") || removes("managementgroups") }, path.scope, [], path.type)
    }
    if (action === "group.delete") out.emptiedGroups.push(path.scope)
    return done()
  }
  const deployment = type === deploymentType || type === deploymentStackType
  const body = readBody(call, deployment)
  if (Result.isFailure(body)) return Result.fail(body.failure)
  if (deployment) {
    const template = readTemplate(body.success, type === deploymentStackType, path.scope)
    if (Result.isFailure(template)) return Result.fail(template.failure)
    out.detail("mode", "Deployment mode", at(body.success, "properties", "mode"))
    out.shown.add("properties.mode")
    deploys(out, path, template.success)
    return done()
  }
  out.detail("location", "Location", member(body.success, "location"))
  out.shown.add("location")
  writes(out, { type: path.type, scope: path.scope, unknown: [], resource: type === resourceGroupType ? "" : path.resource, named: true, body: body.success, suffix: "" })
  // A change to an existing vault's permission model, in either direction; a new vault only chooses one.
  if (method === "PATCH" && type === "microsoft.keyvault/vaults" && present(at(body.success, "properties", "enableRbacAuthorization")) && !out.actions.some((a) => a.action === "vault.access_write")) {
    out.add({ action: "vault.access_write", rbacOperation: `${path.type}/write`, targets, resource: path.resource })
  }
  return done()
}

const classifyVault = (line: AzureRequestLine, vault: string): Result.Result<AzureClassification, Unclassified> => {
  const operation = vaultOperation(
    line.method,
    line.segments.map((s) => s.toLowerCase()),
  )
  if (operation === undefined) {
    return Result.fail(unclassified("unknown-vault-path", "scro does not know this Key Vault operation\nUse the az keyvault command for the secret, key or certificate."))
  }
  const out = new Collector()
  out.add({ action: operation.action, rbacOperation: operation.operation, targets: { vault }, resource: operation.resource })
  return Result.succeed({ url: line.url, actions: out.actions, findings: [], pendingRoles: [], details: [], shown: [], emptiedGroups: [] })
}

export const classifyAzureCall = (call: AuthorizeRequest): Result.Result<AzureClassification, Unclassified> =>
  Result.flatMap(readAzureRequestLine(call), (line) => (line.vault === undefined ? classifyArm(call, line) : classifyVault(line, line.vault)))
