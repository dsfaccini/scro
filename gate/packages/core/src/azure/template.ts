/**
 * Reads what a deployment does: each resource its template declares, nested
 * templates included, with the scope it lands in and its values read
 * (`expressions.ts`). `classify.ts` turns each into the actions of a direct
 * request.
 *
 * Refused, each with the next step: a template or parameters behind a link,
 * a template spec, a deployment extension, a resource type or a nested
 * template built by an expression, and a template past the bounds.
 */
import { Result } from "effect"
import type { Unclassified } from "../gate-module"
import { isJsonObject, type JsonObject, type JsonValue } from "../github/classify/json"
import { type Budget, listCalls, newBudget, resolve, templateEnv, type TemplateEnv, TooMuchWork } from "./expressions"
import { deploymentStackType, deploymentType, resourceGroupType } from "./operations"
import { type AzureScope, readArmPath, unclassified } from "./read"
import { at, isUnknown, lower, member, present, text, unknownText } from "./values"

/** The most resources a template may declare: past it no page shows them all. */
export const maxTemplateResources = 100
const maxNesting = 12

/** One resource a template declares. */
export interface TemplateResource {
  /** The type as written, a child's with its parents'. */
  readonly type: string
  /** The name as Azure reads it; `undefined` when scro cannot tell it. */
  readonly name: string | undefined
  readonly scope: AzureScope
  /** The parts of the scope scro cannot tell. */
  readonly unknown: ReadonlyArray<keyof AzureScope>
  /** The resource below its scope, in lower case; without a name scro can tell, the type followed by `/`. */
  readonly resource: string
  readonly named: boolean
  readonly body: JsonObject
  /** The stack or nested deployment this resource is, with its mode. */
  readonly deployment?: DeploymentMode
}

/** What a deployment does beside its resources. */
export interface DeploymentMode {
  /** It deletes every resource of its group the template leaves out. */
  readonly complete: boolean
  /** A stack that deletes the resources, or the groups, it no longer manages. */
  readonly deletesResources: boolean
  readonly deletesGroups: boolean
}

/** A Key Vault secret the deployment reads into a parameter. */
export interface TemplateSecret {
  readonly vault: string | undefined
  readonly secret: string | undefined
}

export interface TemplateRead {
  readonly mode: DeploymentMode
  readonly resources: ReadonlyArray<TemplateResource>
  readonly secrets: ReadonlyArray<TemplateSecret>
  /** The `list*` functions its expressions call. */
  readonly listCalls: ReadonlyArray<string>
}

class Refused {
  readonly _tag = "Refused"
  constructor(readonly why: Unclassified) {}
}
const refuse = (code: string, message: string): never => {
  throw new Refused(unclassified(code, message))
}

const splitDeployment = "Split the deployment into smaller ones and send each on its own."

/** An id with each part scro cannot tell in words. */
const shownUnknown = (id: string): string => id.replaceAll(unknownText, "(unknown)")

/** A scope as a template names it: an id, a resource of the current scope, or `/` for the tenant. */
const namedScope = (value: JsonValue | undefined, scope: AzureScope): { readonly scope: AzureScope; readonly unknown: ReadonlyArray<keyof AzureScope>; readonly prefix: string } => {
  const id = lower(value)
  const own = { scope, unknown: [], prefix: "" }
  if (value === undefined || value === null) return own
  if (id === undefined || id.startsWith(unknownText)) return { scope: {}, unknown: ["subscription", "resourceGroup"], prefix: "" }
  if (id.startsWith("microsoft.management/managementgroups/") || id === "/") return { scope: {}, unknown: [], prefix: "" }
  if (!id.startsWith("/")) return { ...own, prefix: shownUnknown(id) }
  const path = readArmPath(shownUnknown(id.slice(1)).split("/"))
  const known = id.split("/")
  const hidden = known.findIndex((s) => s.includes(unknownText))
  if (Result.isFailure(path) || (hidden >= 0 && hidden <= 4)) {
    const subscription = Result.isSuccess(path) && hidden > 2 ? path.success.scope.subscription : undefined
    return { scope: subscription === undefined ? {} : { subscription }, unknown: subscription === undefined ? ["subscription", "resourceGroup"] : ["resourceGroup"], prefix: "" }
  }
  return { scope: path.success.scope, unknown: [], prefix: path.success.resource }
}

/** The scope a nested deployment runs in: `scope`, else its own subscription and resource group, else its parent's. */
const deploymentScope = (body: JsonObject, parent: AzureScope): { readonly scope: AzureScope; readonly unknown: ReadonlyArray<keyof AzureScope> } => {
  const named = member(body, "scope")
  if (named !== undefined && named !== null) {
    const { scope, unknown } = namedScope(named, {})
    return { scope, unknown }
  }
  const subscription = member(body, "subscriptionId")
  const group = member(body, "resourceGroup")
  const unknown: ReadonlyArray<keyof AzureScope> = [...(isUnknown(subscription) ? ["subscription" as const] : []), ...(isUnknown(group) ? ["resourceGroup" as const] : [])]
  const sub = subscription === undefined ? parent.subscription : text(subscription)?.toLowerCase()
  const rg = group === undefined ? (subscription === undefined ? parent.resourceGroup : undefined) : text(group)?.toLowerCase()
  return { scope: { ...(sub === undefined ? {} : { subscription: sub }), ...(rg === undefined ? {} : { resourceGroup: rg }) }, unknown }
}

/** `a.b/c/d` named `x/y` is `a.b/c/x/d/y`; `undefined` when the names do not fit. */
const resourcePath = (type: string, name: string | undefined): string | undefined => {
  if (name === undefined) return undefined
  const [namespace = "", ...types] = type.split("/")
  const names = name.split("/")
  return types.length === names.length ? [namespace, ...types.flatMap((t, i) => [t, names[i] ?? ""])].join("/").toLowerCase() : undefined
}

/** The provider an old-style extension type leaves in its name, by its last type part. */
const extensionProviders: Readonly<Record<string, string>> = {
  roleassignments: "Microsoft.Authorization/roleAssignments",
  locks: "Microsoft.Authorization/locks",
  policyassignments: "Microsoft.Authorization/policyAssignments",
  policyexemptions: "Microsoft.Authorization/policyExemptions",
  diagnosticsettings: "Microsoft.Insights/diagnosticSettings",
}

/** `Microsoft.Storage/storageAccounts/providers/roleAssignments` is a role assignment on the account. */
const extensionType = (type: string): string => {
  const at = type.toLowerCase().lastIndexOf("/providers/")
  if (at < 0) return type
  const rest = type.slice(at + "/providers/".length)
  return rest.split("/", 1)[0]?.includes(".") === true ? rest : (extensionProviders[rest.toLowerCase()] ?? `Unknown/${rest}`)
}

const modeOf = (properties: JsonValue | undefined, stack: boolean): DeploymentMode => {
  const mode = member(properties, "mode")
  const removes = (part: string) => {
    const value = at(properties, "actionOnUnmanage", part)
    return stack && value !== undefined && lower(value) !== "detach"
  }
  return { complete: mode !== undefined && mode !== null && lower(mode) !== "incremental", deletesResources: removes("resources"), deletesGroups: removes("resourceGroups") || removes("managementGroups") }
}

class Reader {
  readonly resources: Array<TemplateResource> = []
  readonly secrets: Array<TemplateSecret> = []

  /** The template of a deployment, once nothing in it hides behind a link. */
  template(properties: JsonValue | undefined): JsonObject {
    if (present(member(properties, "templateLink"))) {
      refuse("template-link", "its template is behind a link or a template spec, which scro does not read\nDeploy the file inline, as az deployment group create --template-file does.")
    }
    if (present(member(properties, "parametersLink"))) {
      refuse("parameters-link", "its parameters are behind a link, which scro does not read\nSend the parameters inline.")
    }
    if (present(member(properties, "onErrorDeployment"))) {
      refuse("on-error-deployment", "it reruns an earlier deployment when it fails, which scro does not read\nDeploy without --rollback-on-error.")
    }
    const template = member(properties, "template")
    if (template === undefined || !isJsonObject(template)) {
      return refuse("no-template", "it holds no template scro can read\nDeploy the file inline, as az deployment group create --template-file does.")
    }
    if (present(member(template, "imports")) || present(member(template, "extensions"))) {
      refuse("template-extension", "its template uses a deployment extension, such as Microsoft Graph, which scro does not read\nDeploy the Azure resources without the extension, and ask the person for the rest.")
    }
    return template
  }

  secretReferences(parameters: JsonValue | undefined): void {
    if (parameters === undefined || !isJsonObject(parameters)) return
    for (const parameter of Object.values(parameters)) {
      const reference = member(parameter, "reference")
      if (!present(reference)) continue
      const id = text(at(reference, "keyVault", "id"))
      this.secrets.push({ vault: id?.split("/").at(-1)?.toLowerCase(), secret: text(member(reference, "secretName"))?.toLowerCase() })
    }
  }

  walk(template: JsonObject, env: TemplateEnv, scope: AzureScope, hidden: ReadonlyArray<keyof AzureScope>, nesting: number): void {
    const resources = member(template, "resources")
    if (resources === undefined || resources === null) return
    if (typeof resources !== "object") refuse("template-shape", "its template builds its resources with an expression\nWrite the resources in the template.")
    const symbolic = isJsonObject(resources) && lower(member(template, "languageVersion"))?.startsWith("2.") === true
    this.list(resources, { env, scope, hidden, nesting, symbolic })
  }

  list(resources: JsonValue, context: Context, parent?: { readonly type: string; readonly name: string | undefined; readonly body: JsonObject }): void {
    const items = Array.isArray(resources) ? resources : isJsonObject(resources) ? Object.values(resources) : [resources]
    for (const item of items) {
      if (!isJsonObject(item)) refuse("template-shape", "its template builds a resource with an expression\nWrite the resource in the template.")
      else if (!(context.symbolic && member(item, "existing") === true)) this.resource(item, context, parent)
    }
  }

  resource(raw: JsonObject, context: Context, parent: { readonly type: string; readonly name: string | undefined; readonly body: JsonObject } | undefined): void {
    const { env } = context
    if (this.resources.length >= maxTemplateResources) refuse("template-size", `its template declares more than ${maxTemplateResources} resources, more than a page shows\n${splitDeployment}`)
    const written = member(raw, "type")
    if (typeof written !== "string" || !/^[\w./@-]+$/.test(written)) {
      return refuse("template-type", "its template names a resource type with an expression\nWrite each resource type as plain text.")
    }
    if (written.includes("@") || member(raw, "import") !== undefined || member(raw, "extension") !== undefined) {
      return refuse("template-extension", "its template uses a deployment extension, such as Microsoft Graph, which scro does not read\nDeploy the Azure resources without the extension, and ask the person for the rest.")
    }
    if (extensionType(written).startsWith("Unknown/")) {
      return refuse("template-type", "its template names an extension resource in the old form scro does not know\nWrite its own type, with the resource it extends in scope.")
    }
    const child = parent !== undefined && !(written.split("/", 1)[0] ?? "").includes(".")
    const type = child ? `${parent.type}/${written}` : written
    const deploys = [deploymentType, deploymentStackType].includes(type.toLowerCase())
    const left = new Set(deploys ? ["resources", "properties"] : ["resources"])
    const resolved = resolve(Object.fromEntries(Object.entries(raw).filter(([name]) => !left.has(name.toLowerCase()))), env)
    const body = isJsonObject(resolved) ? resolved : {}
    const own = text(member(body, "name"))
    const name = child ? (parent.name === undefined || own === undefined ? undefined : `${parent.name}/${own}`) : own

    if (deploys) {
      this.nested(type, name, member(raw, "properties"), body, context)
      return
    }
    const base = { scope: context.scope, unknown: context.hidden }
    const group = type.toLowerCase() === "microsoft.resources/resourcegroups"
    const extended = group || child ? { ...base, prefix: "" } : namedScope(member(body, "scope"), context.scope)
    const scope = { ...extended.scope, ...(group && name !== undefined ? { resourceGroup: name.toLowerCase() } : {}) }
    const unknown = extended.scope === context.scope ? context.hidden : extended.unknown
    const path = resourcePath(type, name)
    this.resources.push({
      type: group ? resourceGroupType : extensionType(type),
      name,
      scope,
      unknown: group && name === undefined ? [...unknown, "resourceGroup"] : unknown,
      resource: group ? "" : [...(extended.prefix === "" ? [] : [extended.prefix, "providers"]), path ?? `${type.toLowerCase()}/`].join("/"),
      named: group ? name !== undefined : path !== undefined,
      body,
    })
    const children = member(raw, "resources")
    if (children !== undefined && children !== null) this.list(children, context, { type, name, body })
  }

  nested(type: string, name: string | undefined, raw: JsonValue | undefined, body: JsonObject, context: Context): void {
    const { env, nesting } = context
    if (nesting >= maxNesting) refuse("template-depth", `its template nests deployments more than ${maxNesting} deep\n${splitDeployment}`)
    if (!isJsonObject(raw)) return refuse("template-shape", "its template builds a nested deployment with an expression\nWrite the deployment in the template.")
    const template = this.template(raw)
    const { scope, unknown } = deploymentScope(body, context.scope)
    const hidden = [...new Set([...unknown, ...(scope.subscription === context.scope.subscription && scope.resourceGroup === context.scope.resourceGroup ? context.hidden : [])])]
    const properties = resolve(Object.fromEntries(Object.entries(raw).filter(([key]) => key.toLowerCase() !== "template")), env)
    const given = member(properties, "parameters")
    this.secretReferences(given)
    this.resources.push({
      type,
      name,
      scope,
      unknown: hidden,
      resource: resourcePath(type, name) ?? `${type.toLowerCase()}/`,
      named: resourcePath(type, name) !== undefined,
      body,
      deployment: modeOf(properties, type.toLowerCase() === deploymentStackType),
    })
    const evaluation = at(properties, "expressionEvaluationOptions", "scope")
    if (evaluation !== undefined && evaluation !== null && !["inner", "outer"].includes(lower(evaluation) ?? "")) {
      refuse("template-shape", "scro cannot tell where a nested deployment reads its expressions\nWrite expressionEvaluationOptions.scope as inner or outer.")
    }
    const inner = type.toLowerCase() === deploymentStackType || lower(evaluation) === "inner"
    const next = inner ? templateEnv({ budget: env.budget, scope, template, given }) : env
    this.walk(template, next, scope, hidden, nesting + 1)
  }
}

interface Context {
  readonly env: TemplateEnv
  readonly scope: AzureScope
  readonly hidden: ReadonlyArray<keyof AzureScope>
  readonly nesting: number
  readonly symbolic: boolean
}

/** A value the request gives as it is; one that looks like an expression could be read as one, so scro does not tell it. */
const literal = (value: JsonValue): JsonValue => {
  if (typeof value === "string") return value.startsWith("[") ? unknownText : value
  if (Array.isArray(value)) return value.map(literal)
  return isJsonObject(value) ? Object.fromEntries(Object.entries(value).map(([name, item]) => [name, literal(item)])) : value
}

/** Reads the body of a `PUT` to a deployment, or to a deployment stack. */
export const readTemplate = (body: JsonValue | undefined, stack: boolean, scope: AzureScope): Result.Result<TemplateRead, Unclassified> => {
  try {
    const budget: Budget = newBudget()
    const reader = new Reader()
    const properties = member(body, "properties")
    const template = reader.template(properties)
    const parameters = member(properties, "parameters")
    reader.secretReferences(parameters)
    const target = stack ? namedScope(member(properties, "deploymentScope"), scope) : { scope, unknown: [] }
    const env = templateEnv({ budget, scope: target.scope, template, given: parameters === undefined ? undefined : literal(parameters) })
    reader.walk(template, env, target.scope, target.unknown, 0)
    return Result.succeed({ mode: modeOf(properties, stack), resources: reader.resources, secrets: reader.secrets, listCalls: listCalls(template) })
  } catch (error) {
    if (error instanceof Refused) return Result.fail(error.why)
    if (error instanceof TooMuchWork) return Result.fail(unclassified("template-work", `its template builds more values than scro reads\n${splitDeployment}`))
    throw error
  }
}
