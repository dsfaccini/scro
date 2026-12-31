/**
 * The Railway gate's GraphQL classifier (`docs/design/railway.md` §8.2
 * steps 3 to 9): one `/graphql/v2` request, already read as `query`,
 * `variables` and `operationName` (`read.ts`), to its actions.
 *
 * 3. **Document:** parsed under a token cap and validated against the
 *    vendored schema with every rule. Railway rejects what validation
 *    rejects, so a failure is a deny and costs nothing; a field the copy
 *    lacks is named.
 * 4. **Operations:** every operation is classified, whatever
 *    `operationName` says; several without one are refused, since Railway
 *    runs none. A subscription is refused.
 * 5. **The walk** mirrors GraphQL's `CollectFields`: a selection set's
 *    fields, through inline fragments and spreads, are collected once per
 *    selection set node and memoised, so a document that doubles a fragment
 *    at each level costs what its size does (R§9); expanded selections are
 *    capped. `@include` and `@skip` are ignored: a field that might run
 *    counts as running.
 * 6. **Mutations:** each root field, through fragments and aliases, takes
 *    its row (`mutation-actions.ts`) and its reader. At most 20 a request.
 * 7. **Secret fields** count only where `secrets.ts` says: at the root, or
 *    one hop under a root that names its object. Anywhere else, or in a
 *    mutation's answer, the request is refused (R§1).
 * 8. **Arguments** are coerced as Railway's executor coerces them: each
 *    variable from `variables`, else its declared default; then the
 *    schema's defaults for absent arguments and input fields, so
 *    `skipDeploys`, which defaults to `false`, reads as a redeploy (R§5).
 * 9. **JSON-typed inputs** the gate reads must be JSON objects: an
 *    `EnvironmentConfig`, `EnvironmentVariables` or `SerializedTemplateConfig`
 *    anywhere, and the `JSON` change sets and agent variables. Any other
 *    value is refused, never read as empty (R§3).
 */
import {
  type FieldNode,
  type FragmentDefinitionNode,
  getArgumentValues,
  getNamedType,
  getVariableValues,
  type GraphQLArgument,
  type GraphQLCompositeType,
  type GraphQLInputType,
  isCompositeType,
  isInputObjectType,
  isInterfaceType,
  isListType,
  isNonNullType,
  isObjectType,
  Kind,
  type OperationDefinitionNode,
  parse,
  type SelectionSetNode,
  validate,
  type VariableValues,
} from "graphql"
import { isJsonObject, type JsonObject, type JsonValue } from "../github/classify/json"
import { unshownArguments, unshownOfMutations } from "../unshown"
import { type RailwayActionName, railwayActions } from "./actions"
import {
  carriedTargets,
  checkedId,
  type NamedIds,
  type RailwayAction,
  type RailwayFinding,
  type RailwayLevel,
  type RailwayLookup,
  type RailwayReference,
  type RailwayTargetKind,
  refuse,
  type Targets,
  targetsOf,
} from "./classified"
import { defaultIdArguments, type IdKind, type MutationRow, mutationRows } from "./mutation-actions"
import { type PatchAction, patchServices, railwayChangeSetActions, railwayPatchActions, railwayTemplateActions, referencesIn } from "./patch"
import { railwayMutationType, railwayQueryType, railwaySchema } from "./schema"
import { secretCoordinates, secretHops } from "./secrets"

export interface RailwayGraphqlPayload {
  readonly query: string
  readonly variables?: JsonObject | null
  readonly operationName?: string | null
}

export interface RailwayGraphqlReading {
  readonly actions: ReadonlyArray<RailwayAction>
  readonly findings: ReadonlyArray<RailwayFinding>
  readonly unshown: ReadonlyArray<string>
}

/** Tokens one document may hold: the CLI's largest document holds a tenth of it. */
export const railwayMaxTokens = 15_000

/** Mutation fields one request may carry (§8.2 step 6). */
export const railwayMaxMutationFields = 20

/** Selections the walk may expand, fragments counted once per selection set (R§9). */
export const railwayMaxSelections = 50_000

/** Scalars whose value the gate reads as an object wherever they appear in a mutation's arguments (R§3). */
const objectScalars: ReadonlySet<string> = new Set(["EnvironmentConfig", "EnvironmentVariables", "SerializedTemplateConfig"])

/** The changes a reader asks a mutation's targets for. */
type TargetSpec = Pick<MutationRow, "level" | "ids" | "everyEnvironment" | "noService" | "idOnly">

/** How the query roots of the secret list, and those under which one counts one hop down, name their targets. */
const queryRootSpecs: Readonly<Record<string, TargetSpec>> = {
  variables: { level: "service", noService: "none" },
  variablesForServiceDeployment: { level: "service" },
  bucketS3Credentials: { level: "environment" },
  buildLogs: { level: "service" },
  deploymentLogs: { level: "service" },
  httpLogs: { level: "service" },
  environmentLogs: { level: "service", noService: "every" },
  dnsQueryLogs: { level: "service", noService: "every", ids: { deploymentInstanceId: "ignore" } },
  networkFlowLogs: { level: "service", noService: "every", ids: { deploymentInstanceId: "ignore" } },
  trace: { level: "service", noService: "every", ids: { traceId: "ignore" } },
  traces: { level: "service", noService: "every" },
  railqlQuery: { level: "service", noService: "every" },
  cloudAgentTask: { level: "environment", ids: { cloudAgentId: "resource:agent", sessionId: "ignore", taskId: "ignore" } },
  cloudAgentTasks: { level: "environment", ids: { cloudAgentId: "resource:agent", sessionId: "ignore" } },
  projectInviteCode: { level: "project" },
  environment: { level: "service", noService: "every", ids: { id: "environment" } },
  environmentStagedChanges: { level: "service", noService: "every" },
  deploymentSnapshot: { level: "service" },
  deployment: { level: "service", ids: { id: "deployment" } },
  cloudAgent: { level: "environment", ids: { id: "resource:agent" } },
  cloudAgents: { level: "environment" },
  myCloudAgents: { level: "environment" },
}

// ---------------------------------------------------------------- values

/** A coerced argument value as JSON; refused when it is not one. */
const toJson = (u: unknown, depth: number): JsonValue => {
  if (depth > 64) return refuse("bad-value", "an argument nests too deep")
  if (u === null || typeof u === "string" || typeof u === "boolean") return u
  if (typeof u === "number") return Number.isFinite(u) ? u : refuse("bad-value", "an argument is not a finite number")
  if (Array.isArray(u)) return u.map((x) => toJson(x, depth + 1))
  if (typeof u === "object") {
    const out: Record<string, JsonValue> = {}
    for (const [k, v] of Object.entries(u)) if (v !== undefined) out[k] = toJson(v, depth + 1)
    return out
  }
  return refuse("bad-value", "an argument is not JSON")
}

const argumentsOf = (field: FieldNode, definition: Parameters<typeof getArgumentValues>[0], variables: VariableValues): JsonObject => {
  let raw: unknown
  try {
    raw = getArgumentValues(definition, field, variables)
  } catch {
    return refuse("graphql-bad-variables", `the arguments of ${field.name.value} do not coerce to Railway's schema`)
  }
  const value = toJson(raw, 0)
  return isJsonObject(value) ? value : refuse("bad-value", "arguments that are not an object")
}

const member = (o: JsonValue | undefined, name: string): JsonValue | undefined => (isJsonObject(o) && Object.hasOwn(o, name) ? o[name] : undefined)

/** Refuses a value of an `objectScalars` type that is not an object (R§3), through lists and input objects. */
const checkObjectScalars = (type: GraphQLInputType, value: JsonValue | undefined, at: string): void => {
  if (value === undefined || value === null) return
  if (isNonNullType(type)) return checkObjectScalars(type.ofType, value, at)
  if (isListType(type)) {
    for (const item of Array.isArray(value) ? value : [value]) checkObjectScalars(type.ofType, item, `${at}[]`)
    return
  }
  const named = getNamedType(type)
  if (objectScalars.has(named.name) && !isJsonObject(value)) return refuse("bad-value", `${at} is an ${named.name} that is not a JSON object`)
  if (isInputObjectType(named) && isJsonObject(value)) {
    for (const [name, field] of Object.entries(named.getFields())) checkObjectScalars(field.type, value[name], `${at}.${name}`)
  }
}

const checkArguments = (args: ReadonlyArray<GraphQLArgument>, values: JsonObject, field: string): void => {
  for (const a of args) checkObjectScalars(a.type, values[a.name], `${field}(${a.name})`)
}

// ---------------------------------------------------------------- targets from arguments

const idOf = (value: JsonValue, what: string): string | undefined => {
  if (value === null) return undefined
  if (typeof value === "string") return checkedId(value, what)
  if (typeof value === "number" && Number.isSafeInteger(value)) return checkedId(String(value), what)
  return refuse("bad-value", `${what} is not an id`)
}

type MutableIds = { -readonly [K in keyof NamedIds]: NamedIds[K] }

const setId = (ids: MutableIds, key: keyof NamedIds, value: string, what: string): void => {
  const was = ids[key]
  if (was !== undefined && was !== value) refuse("bad-value", `${what} names another ${key} than the request names elsewhere`)
  ids[key] = value
}

/** The ids the arguments name (§8.3): the defaults at the top level and in `input`, and the spec's own. */
const namedIds = (args: JsonObject, spec: TargetSpec, field: string): MutableIds => {
  const ids: MutableIds = {}
  const apply = (path: string, name: string, value: JsonValue | undefined) => {
    if (value === undefined) return
    const kind: IdKind | undefined = spec.ids?.[path] ?? defaultIdArguments[name]
    if (kind === undefined || kind === "ignore") return
    const what = `${field}(${path})`
    const id = idOf(value, what)
    if (id === undefined) return
    if (kind.startsWith("resource:")) setId(ids, "resource", `${kind.slice("resource:".length)}/${id}`, what)
    else if (kind === "workspace" || kind === "project" || kind === "environment" || kind === "service" || kind === "deployment" || kind === "volumeInstance" || kind === "patch") setId(ids, kind, id, what)
  }
  for (const [k, v] of Object.entries(args)) if (k !== "input") apply(k, k, v)
  const input = args["input"]
  if (isJsonObject(input)) for (const [k, v] of Object.entries(input)) apply(`input.${k}`, k, v)
  if (spec.everyEnvironment === true && ids.environment === undefined) ids.environment = "*"
  if (spec.noService !== undefined && ids.service === undefined && ids.deployment === undefined && ids.volumeInstance === undefined) {
    ids.service = spec.noService === "none" ? "" : "*"
  }
  return ids
}

// ---------------------------------------------------------------- the walk

interface TypedField {
  readonly node: FieldNode
  readonly parent: GraphQLCompositeType
}

interface Hit {
  readonly coordinate: string
  readonly action: RailwayActionName
}

interface Walk {
  readonly fragments: ReadonlyMap<string, FragmentDefinitionNode>
  readonly variables: VariableValues
  readonly top: Map<SelectionSetNode, ReadonlyArray<TypedField>>
  readonly deep: Map<SelectionSetNode, ReadonlyArray<Hit>>
  expanded: number
}

const compositeNamed = (name: string): GraphQLCompositeType => {
  const type = railwaySchema.getType(name)
  return isCompositeType(type) ? type : refuse("graphql-invalid", `a fragment on ${name}, which is not an object type`)
}

/** The fields of a selection set, through inline fragments and spreads, each once, memoised per selection set node (`CollectFields`). */
const topFields = (w: Walk, set: SelectionSetNode, type: GraphQLCompositeType): ReadonlyArray<TypedField> => {
  const known = w.top.get(set)
  if (known !== undefined) return known
  const out: Array<TypedField> = []
  const seen = new Set<FieldNode>()
  const push = (f: TypedField) => {
    if (seen.has(f.node)) return
    seen.add(f.node)
    out.push(f)
    w.expanded++
    if (w.expanded > railwayMaxSelections) refuse("graphql-too-many-selections", `the document expands past ${railwayMaxSelections} selections`)
  }
  for (const s of set.selections) {
    switch (s.kind) {
      case Kind.FIELD:
        push({ node: s, parent: type })
        break
      case Kind.INLINE_FRAGMENT:
        for (const f of topFields(w, s.selectionSet, s.typeCondition === undefined ? type : compositeNamed(s.typeCondition.name.value))) push(f)
        break
      case Kind.FRAGMENT_SPREAD: {
        const fragment = w.fragments.get(s.name.value)
        if (fragment === undefined) return refuse("graphql-invalid", "a spread of an unknown fragment")
        for (const f of topFields(w, fragment.selectionSet, compositeNamed(fragment.typeCondition.name.value))) push(f)
        break
      }
    }
  }
  w.top.set(set, out)
  return out
}

const fieldDefinition = (f: TypedField) => {
  if (!isObjectType(f.parent) && !isInterfaceType(f.parent)) return undefined
  return f.parent.getFields()[f.node.name.value]
}

/** The secret-list hit a field is, after its `decryptVariables` argument (§8.6). */
const hitOf = (w: Walk, f: TypedField): Hit | undefined => {
  const coordinate = `${f.parent.name}.${f.node.name.value}`
  const entry = secretCoordinates[coordinate]
  if (entry === undefined) return undefined
  if (entry.decrypt === true) {
    const definition = fieldDefinition(f)
    if (definition !== undefined && argumentsOf(f.node, definition, w.variables)["decryptVariables"] === false) return undefined
  }
  return { coordinate, action: entry.action }
}

/** The return type's composite named type of a field, for its selection set. */
const selectionType = (f: TypedField): GraphQLCompositeType | undefined => {
  const definition = fieldDefinition(f)
  if (definition === undefined) return undefined
  const named = getNamedType(definition.type)
  return isCompositeType(named) ? named : undefined
}

/** Every secret-list hit in a selection set, at any depth, memoised per selection set node. */
const deepHits = (w: Walk, set: SelectionSetNode, type: GraphQLCompositeType): ReadonlyArray<Hit> => {
  const known = w.deep.get(set)
  if (known !== undefined) return known
  w.deep.set(set, [])
  const out = new Map<string, Hit>()
  for (const f of topFields(w, set, type)) {
    if (f.node.name.value.startsWith("__")) continue
    const hit = hitOf(w, f)
    if (hit !== undefined) out.set(hit.coordinate, hit)
    const sub = f.node.selectionSet
    const subType = selectionType(f)
    if (sub !== undefined && subType !== undefined) for (const h of deepHits(w, sub, subType)) out.set(h.coordinate, h)
  }
  const hits = [...out.values()]
  w.deep.set(set, hits)
  return hits
}

// ---------------------------------------------------------------- building actions

interface Builder {
  readonly actions: Array<RailwayAction>
  readonly findings: Array<RailwayFinding>
}

/** Whether the row's targets are carried as named, with no lookup: a locked row, which no rule loosens, or an `allow` row. */
const carries = (action: RailwayActionName): boolean => railwayActions[action].locked || railwayActions[action].defaultMode === "allow"

const targetsFor = (action: RailwayActionName, level: RailwayLevel, ids: NamedIds): Targets => (carries(action) ? carriedTargets(ids) : targetsOf(level, ids))

const push = (b: Builder, a: RailwayAction): void => {
  b.actions.push(a)
}

const build = (action: RailwayActionName, field: string, targets: Targets, extra: Partial<RailwayAction> = {}): RailwayAction => ({
  action,
  ...(action === "write.other" ? { operation: field.slice("Mutation.".length) } : {}),
  field,
  ...targets,
  ...extra,
})

const withUnresolved = (t: Targets, kinds: ReadonlyArray<RailwayTargetKind>, lookups: ReadonlyArray<RailwayLookup> = []): Targets => ({
  ...t,
  unresolved: [...new Set([...t.unresolved, ...kinds])],
  lookups: [...t.lookups, ...lookups],
})

const withUnknown = (t: Targets, kind: RailwayTargetKind): Targets => ({ ...t, unknown: [...new Set([...t.unknown, kind])] })

/** A `secret.read` on what a reference names, beside the write that holds it (R§2). */
const referenceAction = (field: string, base: Targets, reference: RailwayReference, member?: string): RailwayAction => {
  const at = member === undefined ? {} : { member }
  if (reference.service === "shared") return build("secret.read", field, { ...base, service: "" }, { reference, ...at })
  if (reference.service === undefined) {
    return build("secret.read", field, withUnknown({ ...base, service: undefined }, "service"), { reference, ...at })
  }
  return build("secret.read", field, withUnresolved({ ...base, service: undefined }, ["service"]), { reference, serviceName: reference.service, ...at })
}

const addReferences = (b: Builder, field: string, base: Targets, values: ReadonlyArray<string>): void => {
  for (const v of values) {
    for (const reference of referencesIn(v)) {
      push(b, referenceAction(field, base, reference))
      b.findings.push({ kind: "variable-reference", reference: reference.text })
    }
  }
}

/** The string values of a variables map, `{NAME: value}`. */
const mapValues = (value: JsonValue | undefined): ReadonlyArray<string> =>
  isJsonObject(value) ? Object.values(value).flatMap((v) => (typeof v === "string" ? [v] : isJsonObject(v) ? mapValues(v) : [])) : []

/** The variable names a write sets or deletes: `input.name`, else the keys of `input.variables`; never a value. */
const variableNames = (input: JsonValue | undefined): ReadonlyArray<string> => {
  const name = member(input, "name")
  if (typeof name === "string") return [name]
  const variables = member(input, "variables")
  return isJsonObject(variables) ? Object.keys(variables) : []
}

/** The actions of a patch member on the request's targets; the lookups run it on a staged patch (`lookup.ts`). */
export const patchAction = (field: string, base: Targets, p: PatchAction): RailwayAction => {
  if (p.reference !== undefined) return referenceAction(field, base, p.reference, p.member)
  const service: Targets = { ...base, service: p.service }
  const resource: Targets = p.resource === "" ? service : { ...service, resource: p.resource }
  const targets = p.stores === true ? withUnresolved(resource, ["stores"], [{ kind: "service", serviceId: p.service }]) : resource
  const extra: Partial<RailwayAction> = { member: p.member, ...(p.newService === true ? { newService: true } : {}) }
  if (p.base === true && base.environment !== undefined && base.environment !== "*" && base.environment !== "") {
    return build(p.action, field, withUnresolved({ ...targets, environment: undefined }, ["environment"], [{ kind: "base-environment", environmentId: base.environment }]), extra)
  }
  return build(p.action, field, targets, extra)
}

const addPatch = (b: Builder, field: string, base: Targets, reading: { readonly actions: ReadonlyArray<PatchAction>; readonly findings: ReadonlyArray<RailwayFinding> }): void => {
  for (const p of reading.actions) push(b, patchAction(field, base, p))
  b.findings.push(...reading.findings)
}

const deployEach = (b: Builder, field: string, base: Targets, services: ReadonlyArray<string>): void => {
  for (const s of services) push(b, build("service.deploy", field, { ...base, service: s }))
}

/** The placeholder a commit of a patch the gate cannot see carries: the lookup's patch replaces it (§8.4). */
const stagedPatch = (b: Builder, field: string, base: Targets, environmentId: string | undefined, skipDeploys: boolean): void => {
  if (environmentId === undefined) return refuse("bad-value", `${field} names no environment`)
  const lookup: RailwayLookup = { kind: "staged-patch", environmentId }
  push(b, build("environment.write", field, withUnresolved(base, ["patch"], [lookup]), { member: "" }))
  if (!skipDeploys) push(b, build("service.deploy", field, withUnresolved({ ...base, service: undefined }, ["service", "patch"], [lookup])))
}

const stringList = (value: JsonValue | undefined, what: string): ReadonlyArray<string> => {
  if (value === undefined || value === null) return []
  if (!Array.isArray(value)) return refuse("bad-value", `${what} is not a list`)
  return value.map((v) => (typeof v === "string" ? v : refuse("bad-value", `${what} holds a value that is not a string`)))
}

const sandboxTempVolumeForks = (
  value: JsonValue | undefined,
  what: string,
): ReadonlyArray<{ readonly volumeInstanceId: string; readonly mountPath: string }> => {
  if (value === undefined || value === null) return []
  if (!Array.isArray(value)) return refuse("bad-value", `${what} is not a list`)
  const out: Array<{ readonly volumeInstanceId: string; readonly mountPath: string }> = []
  for (const [i, item] of value.entries()) {
    if (!isJsonObject(item)) return refuse("bad-value", `${what}[${i}] is not an object`)
    const rawFork = member(item, "forkOfVolumeId")
    if (rawFork === undefined || rawFork === null) continue
    const volumeInstanceId = idOf(rawFork, `${what}[${i}].forkOfVolumeId`)
    if (volumeInstanceId === undefined) continue
    const rawMount = member(item, "mountPath")
    const mountPath = typeof rawMount === "string" && rawMount !== "" ? rawMount : refuse("bad-value", `${what}[${i}].mountPath is not a mount path`)
    out.push({ volumeInstanceId, mountPath })
  }
  return out
}

const sandboxPublicDomains = (
  value: JsonValue | undefined,
  what: string,
): ReadonlyArray<{ readonly port: number; readonly prefix?: string }> => {
  if (value === undefined || value === null) return []
  if (!Array.isArray(value)) return refuse("bad-value", `${what} is not a list`)
  return value.map((item) => {
    if (!isJsonObject(item)) return refuse("bad-value", `${what} holds an item that is not an object`)
    const port = member(item, "port")
    if (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535) {
      return refuse("bad-value", `${what} holds an invalid port`)
    }
    const prefix = member(item, "prefix")
    if (prefix !== undefined && prefix !== null && typeof prefix !== "string") {
      return refuse("bad-value", `${what} holds a prefix that is not a string`)
    }
    return typeof prefix === "string" ? { port, prefix } : { port }
  })
}

/** `workspace:{id}` or `project:{id}`, the owner a signal names. */
const signalOwner = (value: JsonValue | undefined): { readonly level: RailwayLevel; readonly ids: NamedIds } => {
  if (typeof value !== "string") return { level: "project", ids: {} }
  const m = /^(workspace|project):(.+)$/.exec(value)
  if (m === null) return refuse("bad-value", "a signal owner that is neither workspace: nor project:")
  const id = checkedId(m[2] ?? "", "the signal owner")
  return m[1] === "workspace" ? { level: "workspace", ids: { workspace: id } } : { level: "project", ids: { project: id } }
}

const serviceInstanceSourceMembers: ReadonlySet<string> = new Set([
  "source",
  "builder",
  "buildCommand",
  "startCommand",
  "preDeployCommand",
  "dockerfilePath",
  "rootDirectory",
  "railwayConfigFile",
  "nixpacksPlan",
  "healthcheckCommand",
  "registryCredentials",
])

/** One mutation field's actions. */
const mutationField = (b: Builder, name: string, row: MutationRow, args: JsonObject): void => {
  const field = `Mutation.${name}`
  const input = args["input"]
  const ids = namedIds(args, row, field)
  const base = targetsFor(row.action, row.level, ids)
  const idOnly: Partial<RailwayAction> = row.idOnly === true ? { idOnly: true } : {}
  const one = (action: RailwayActionName, targets: Targets = base, extra: Partial<RailwayAction> = {}) => push(b, build(action, field, targets, { ...idOnly, ...extra }))
  switch (row.reader) {
    case undefined:
      return one(row.action)
    case "variables": {
      one(row.action, base, { variables: variableNames(input) })
      if (member(input, "skipDeploys") !== true) b.findings.push({ kind: "redeploys" })
      if (member(input, "replace") === true) b.findings.push({ kind: "variables-replaced" })
      const value = member(input, "value")
      return addReferences(b, field, base, typeof value === "string" ? [value] : mapValues(member(input, "variables")))
    }
    case "variable-delete":
      return one(row.action, base, { variables: variableNames(input) })
    case "shared-variables": {
      one(row.action, base, { variables: variableNames(input) })
      const enabled = stringList(member(input, "enabledServiceIds"), `${field}(input.enabledServiceIds)`).map((s) => checkedId(s, `${field}(input.enabledServiceIds)`))
      if (enabled.length > 0) b.findings.push({ kind: "shared-variable-enabled", services: enabled })
      return
    }
    case "service-create": {
      // A service a request creates is new; with an environment that is not a fork it lands in every environment that is not one (A2).
      const created = targetsFor(row.action, row.level, { ...ids, service: "", environment: ids.environment ?? "*" })
      const targets = ids.environment === undefined ? created : withUnresolved(created, ["fork"])
      one("service.create", targets, { newService: true })
      return addReferences(b, field, targets, mapValues(member(input, "variables")))
    }
    case "template-deploy":
    case "template-deploy-v2": {
      const newProject = ids.project === undefined
      const created: NamedIds = newProject ? { ...ids, project: "", environment: "", service: "" } : { ...ids, environment: ids.environment ?? "*", service: "" }
      const targets = targetsFor(row.action, row.level, created)
      one("service.create", targets, { newService: true })
      if (row.reader === "template-deploy-v2") {
        addPatch(b, field, targets, railwayTemplateActions(member(input, "serializedConfig")))
        const root = member(input, "existingRootServiceId")
        if (root !== undefined && root !== null) {
          const service = idOf(root, `${field}(input.existingRootServiceId)`) ?? ""
          one("database.write", targetsFor("database.write", "service", { ...ids, service }))
        }
        return
      }
      const services = member(input, "services")
      for (const s of Array.isArray(services) ? services : []) {
        addReferences(b, field, targets, mapValues(member(s, "variables")))
        const opens = (k: string) => {
          const v = member(s, k)
          return v !== undefined && v !== null && !(Array.isArray(v) && v.length === 0)
        }
        if (member(s, "hasDomain") === true || opens("serviceDomainPorts")) one("network.expose", targets, { newService: true })
        if (opens("tcpProxyApplicationPort") || opens("tcpProxyApplicationPorts")) {
          one("network.expose", targets, { newService: true })
          b.findings.push({ kind: "tcp-proxy", service: undefined })
        }
        if (opens("volumes")) one("volume.write", targets, { newService: true })
      }
      return
    }
    case "template-revert":
      // Unstaged, it deletes the group at once, which the gate cannot see before it runs (A1).
      if (member(input, "stageOnly") !== true) return refuse("unstaged-revert", "templateRevert without stageOnly: true deletes the cluster's group before scro can show it")
      return one(row.action)
    case "template-eject":
      for (const s of stringList(member(input, "serviceIds"), `${field}(input.serviceIds)`)) {
        one(row.action, targetsFor(row.action, row.level, { ...ids, service: checkedId(s, `${field}(input.serviceIds)`) }))
      }
      return
    case "compose": {
      one("service.create", targetsFor(row.action, row.level, { ...ids, service: "" }), { newService: true })
      b.findings.push({ kind: "compose-unread" })
      return
    }
    case "service-delete":
      if (ids.service === undefined) return refuse("bad-value", `${field} names no service`)
      return one(row.action, withUnresolved(base, ["stores"], [{ kind: "service", serviceId: ids.service }]))
    case "environment-delete":
      return one(row.action, withUnresolved(base, ["stores"]))
    case "environment-create": {
      const source = member(input, "sourceEnvironmentId")
      const id = source === undefined ? undefined : idOf(source, `${field}(input.sourceEnvironmentId)`)
      if (id === undefined) return one(row.action, targetsFor(row.action, "environment", { ...ids, environment: "" }))
      one(row.action, targetsFor(row.action, "environment", { ...ids, environment: id }))
      b.findings.push({ kind: "environment-copied", source: id })
      return
    }
    case "service-instance-update": {
      const set = isJsonObject(input) ? Object.keys(input) : []
      const source = set.some((k) => serviceInstanceSourceMembers.has(k)) || member(input, "healthcheckType") === "EXEC"
      const settings = set.some((k) => !serviceInstanceSourceMembers.has(k) && !(k === "healthcheckType" && member(input, k) === "EXEC"))
      if (source) one("service.source_write")
      if (settings || !source) one("service.settings_write")
      return
    }
    case "project-update": {
      const set = isJsonObject(input) ? Object.keys(input) : []
      if (member(input, "isPublic") === true) one("project.make_public", targetsFor("project.make_public", row.level, ids))
      if (set.some((k) => k !== "isPublic") || member(input, "isPublic") !== true) one(row.action)
      const baseEnvironment = member(input, "baseEnvironmentId")
      if (member(input, "prDeploys") === true || member(input, "botPrEnvironments") === true || (baseEnvironment !== undefined && baseEnvironment !== null)) {
        b.findings.push({ kind: "pr-deploys" })
      }
      return
    }
    case "patch-stage": {
      const reading = railwayPatchActions(member(args, "input"))
      // A patch that names no member changes nothing scro can name: the home row.
      return reading.actions.length === 0 ? one(row.action) : addPatch(b, field, base, reading)
    }
    case "patch-commit": {
      const patch = member(args, "patch")
      const skip = member(args, "skipDeploys") === true
      // With no patch, what the commit applies is unverified: read it as the staged one.
      if (patch === undefined || patch === null) return stagedPatch(b, field, base, ids.environment, skip)
      const reading = railwayPatchActions(patch)
      if (reading.actions.length === 0) return one(row.action)
      addPatch(b, field, base, reading)
      if (!skip && isJsonObject(patch)) deployEach(b, field, base, patchServices(patch))
      return
    }
    case "patch-commit-staged":
      return stagedPatch(b, field, base, ids.environment, member(args, "skipDeploys") === true)
    case "patch-restage":
      return one(row.action, withUnresolved(base, ["patch"]), { member: "" })
    case "change-set": {
      const { actions, findings } = railwayChangeSetActions(member(args, "input"))
      if (actions.length === 0) return one(row.action)
      for (const c of actions) {
        const [type = "", ...rest] = c.address.split(".")
        const name = rest.join(".")
        const named = type === "volume" || type === "bucket" ? withUnknown({ ...base, resource: undefined }, "resource") : base
        if (c.reference !== undefined) {
          push(b, referenceAction(field, base, c.reference, c.address))
          continue
        }
        const targets = carries(c.action) || type === "volume" || type === "bucket" ? named : withUnresolved({ ...base, service: undefined }, ["service"])
        one(c.action, targets, { member: c.address, ...(type === "volume" || type === "bucket" || carries(c.action) ? {} : { serviceName: name }) })
      }
      if (actions.some((c) => !c.address.startsWith("volume.") && !c.address.startsWith("bucket."))) one("service.deploy", withUnresolved({ ...base, service: undefined }, ["service"]))
      b.findings.push(...findings)
      return
    }
    case "change-set-preview":
      if (!isJsonObject(member(args, "input"))) return refuse("bad-value", `${field}(input) is not a JSON object`)
      return one(row.action, targetsFor(row.action, row.level, { ...ids, service: "*" }))
    case "shell-token": {
      if (member(input, "kind") === "sandbox") {
        const sandbox = idOf(member(input, "instanceId") ?? null, `${field}(input.instanceId)`)
        return one("sandbox.exec", targetsFor("sandbox.exec", "environment", { ...ids, service: "", resource: sandbox === undefined ? "" : `sandbox/${sandbox}` }))
      }
      return one(row.action)
    }
    case "webhook-test":
      one(row.action)
      // It sends the rule's stored headers, which no read answers, to a URL the agent picks (§8.5).
      if (ids.resource !== undefined) one("secret.read")
      return
    case "clearance":
      one(row.action)
      if (member(input, "enabled") !== true) b.findings.push({ kind: "authentication-off" })
      return
    case "tcp-proxy":
      one(row.action)
      b.findings.push({ kind: "tcp-proxy", service: ids.service })
      return
    case "volume-instance-update": {
      const state = member(input, "state")
      // Whether a state can delete the volume is unverified (§15): the two that name a delete destroy.
      if (state === "DELETED" || state === "DELETING") return one("store.destroy", targetsFor("store.destroy", row.level, ids))
      one(row.action)
      const attached = ids.service
      if (attached !== undefined && attached !== "") b.findings.push({ kind: "volume-attached", service: attached })
      return
    }
    case "backup-restore": {
      // What wipeServiceIds wipes is unverified (R§5): a restore that wipes destroys until known.
      const wipe = stringList(member(args, "wipeServiceIds"), `${field}(wipeServiceIds)`)
      return wipe.length > 0 ? one("store.destroy", targetsFor("store.destroy", row.level, ids)) : one(row.action)
    }
    case "all-environments":
      return one(row.action, member(input, "allEnvironments") === true ? targetsFor(row.action, row.level, { ...ids, environment: "*" }) : base)
    case "sandbox-variables": {
      one(row.action)
      if (name === "sandboxCreate") {
        const domains = sandboxPublicDomains(member(input, "publicDomains"), `${field}(input.publicDomains)`)
        if (domains.length > 0) {
          one("network.expose", targetsFor("network.expose", row.level, { ...ids, service: "" }))
          b.findings.push({ kind: "sandbox-public-domains", domains })
        }
        const forks = sandboxTempVolumeForks(member(input, "tempVolumes"), `${field}(input.tempVolumes)`)
        for (const fork of forks) {
          const forkIds: NamedIds = {
            ...(ids.workspace === undefined ? {} : { workspace: ids.workspace }),
            ...(ids.project === undefined ? {} : { project: ids.project }),
            ...(ids.environment === undefined ? {} : { environment: ids.environment }),
            volumeInstance: fork.volumeInstanceId,
          }
          one("volume.write", targetsFor("volume.write", "service", forkIds))
          b.findings.push({ kind: "sandbox-volume-fork", volumeInstance: fork.volumeInstanceId, mountPath: fork.mountPath })
        }
      }
      return addReferences(b, field, { ...base, service: "" }, [...mapValues(member(input, "variables")), ...mapValues(member(member(input, "template"), "variables"))])
    }
    case "agent-variables": {
      one(row.action)
      const variables = name === "cloudAgentFork" ? member(args, "variables") : member(input, "variables")
      if (variables !== undefined && variables !== null && !isJsonObject(variables)) return refuse("bad-value", `${field}'s variables are not a JSON object`)
      return addReferences(b, field, { ...base, service: "" }, mapValues(variables))
    }
    case "signal": {
      const owner = signalOwner(member(input, "owner"))
      return one(row.action, targetsFor(row.action, owner.level, { ...ids, ...owner.ids }))
    }
  }
}

// ---------------------------------------------------------------- queries

const querySpecFor = (name: string, args: JsonObject, field: string): TargetSpec | undefined => {
  if (name !== "railqlQuery") return queryRootSpecs[name]
  const hasEnv = args["environmentId"] !== undefined && args["environmentId"] !== null
  const hasWs = args["workspaceId"] !== undefined && args["workspaceId"] !== null
  if (hasEnv && hasWs) return refuse("bad-value", `${field} takes environmentId or workspaceId, not both`)
  if (!hasEnv && !hasWs) return refuse("bad-value", `${field} requires environmentId or workspaceId`)
  return hasEnv ? { level: "service", noService: "every" } : { level: "workspace" }
}

const queryField = (w: Walk, b: Builder, root: TypedField): void => {
  const name = root.node.name.value
  const field = `Query.${name}`
  if (name.startsWith("__")) return push(b, build("read", field, carriedTargets({})))
  const definition = fieldDefinition(root)
  if (definition === undefined) return refuse("graphql-invalid", `Query has no field ${name}`)
  const args = argumentsOf(root.node, definition, w.variables)
  const spec = querySpecFor(name, args, field)
  const hit = (action: RailwayActionName, coordinate: string) => {
    if (carries(action)) return push(b, build(action, coordinate, carriedTargets(namedIds(args, spec ?? { level: "account" }, field))))
    if (spec === undefined) return refuse("unplaced", `${coordinate} under ${field} has no targets`)
    push(b, build(action, coordinate, targetsFor(action, spec.level, namedIds(args, spec, field))))
  }
  const rootHit = secretCoordinates[field]
  if (rootHit !== undefined) hit(rootHit.action, field)
  else push(b, build("read", field, carriedTargets(namedIds(args, { level: "account" }, field))))
  const set = root.node.selectionSet
  const type = selectionType(root)
  if (set === undefined || type === undefined) return
  for (const f of topFields(w, set, type)) {
    if (f.node.name.value.startsWith("__")) continue
    const h = hitOf(w, f)
    if (h !== undefined) {
      if (h.action === "access.grant" || (secretHops[name] ?? []).includes(h.coordinate)) hit(h.action, h.coordinate)
      else refuse("secret-through-edge", `${h.coordinate} under ${field}: a secret field counts only at the root or on the object the root names`)
    }
    const sub = f.node.selectionSet
    const subType = selectionType(f)
    if (sub === undefined || subType === undefined) continue
    for (const d of deepHits(w, sub, subType)) {
      if (d.action === "access.grant") hit(d.action, d.coordinate)
      else refuse("secret-through-edge", `${d.coordinate} under ${field}.${f.node.name.value}: a secret field reached through another object`)
    }
  }
}

// ---------------------------------------------------------------- the classifier

/** The field a validation message names, so the deny names the field the vendored schema lacks; never a value. */
const invalidMessage = (message: string): string => {
  const m = /^Cannot query field "([A-Za-z0-9_]+)" on type "([A-Za-z0-9_]+)"/.exec(message)
  return m === null ? "the document does not validate against Railway's schema" : `Railway's schema as scro knows it has no field ${m[2] ?? ""}.${m[1] ?? ""}`
}

const shownArgument = (row: MutationRow, actions: ReadonlyArray<RailwayAction>, path: string, name: string, value: JsonValue): boolean => {
  if (typeof value !== "string" && typeof value !== "number") return false
  const id = String(value)
  const kind = row.ids?.[path] ?? defaultIdArguments[name]
  switch (kind) {
    case "workspace":
    case "project":
    case "environment":
    case "service":
      return actions.some((a) => a[kind] === id)
    default:
      if (kind?.startsWith("resource:")) return actions.some((a) => a.resource === `${kind.slice("resource:".length)}/${id}`)
      return actions.some((a) => (name === "name" && a.serviceName === id) || (name === "name" && a.variables?.includes(id) === true))
  }
}

const createFields: ReadonlySet<string> = new Set(["serviceCreate", "environmentCreate"])

/** Whether the document is one create whose answer's `id` can only be the created resource's own (`answersCreatedId`). */
const answersCreatedId = (operations: ReadonlyArray<OperationDefinitionNode>): boolean => {
  const [operation, ...others] = operations
  if (operation === undefined || others.length > 0 || operation.operation !== "mutation") return false
  const [root, ...more] = operation.selectionSet.selections
  if (root === undefined || more.length > 0 || root.kind !== Kind.FIELD || root.alias !== undefined || !createFields.has(root.name.value)) return false
  if ((root.directives ?? []).length > 0) return false
  const picked = root.selectionSet?.selections ?? []
  const plain = picked.every((s) => s.kind === Kind.FIELD && s.alias === undefined && (s.directives ?? []).length === 0)
  return plain && picked.some((s) => s.kind === Kind.FIELD && s.name.value === "id")
}

/** Classifies one GraphQL body; throws a refusal. */
export const classifyRailwayGraphql = (payload: RailwayGraphqlPayload): RailwayGraphqlReading => {
  let document
  try {
    document = parse(payload.query, { maxTokens: railwayMaxTokens })
  } catch {
    return refuse("graphql-parse", `the document does not parse, or holds more than ${railwayMaxTokens} tokens`)
  }
  const errors = validate(railwaySchema, document)
  const first = errors[0]
  if (first !== undefined) return refuse("graphql-invalid", invalidMessage(first.message))
  const operations: Array<OperationDefinitionNode> = []
  const fragments = new Map<string, FragmentDefinitionNode>()
  for (const d of document.definitions) {
    if (d.kind === Kind.OPERATION_DEFINITION) operations.push(d)
    else if (d.kind === Kind.FRAGMENT_DEFINITION) fragments.set(d.name.value, d)
  }
  if (operations.length === 0) return refuse("graphql-no-operation", "the document has no operation")
  if (operations.length > 1 && (payload.operationName ?? undefined) === undefined) {
    return refuse("graphql-ambiguous-operation", "the document has several operations and no operationName")
  }
  const b: Builder = { actions: [], findings: [] }
  const unshown: Array<{ field: string; unshown: ReadonlyArray<string> }> = []
  const top = new Map<SelectionSetNode, ReadonlyArray<TypedField>>()
  let mutations = 0
  let expanded = 0
  for (const operation of operations) {
    if (operation.operation === "subscription") return refuse("graphql-subscription", "a subscription over POST: scro carries none")
    const coerced = getVariableValues(railwaySchema, operation.variableDefinitions ?? [], payload.variables ?? {}, { hideSuggestions: true })
    if (coerced.errors !== undefined) return refuse("graphql-bad-variables", "the variables do not coerce to the operation's variable types")
    const w: Walk = { fragments, variables: coerced.variableValues, top, deep: new Map(), expanded }
    const rootType = operation.operation === "query" ? railwayQueryType : railwayMutationType
    for (const root of topFields(w, operation.selectionSet, rootType)) {
      if (operation.operation === "query") {
        queryField(w, b, root)
        continue
      }
      const name = root.node.name.value
      if (name.startsWith("__")) continue
      mutations++
      if (mutations > railwayMaxMutationFields) return refuse("graphql-too-many-fields", `more than ${railwayMaxMutationFields} mutation fields in one request`)
      const row = mutationRows[name]
      const definition = fieldDefinition(root)
      if (row === undefined || definition === undefined) return refuse("unplaced", `Mutation.${name} has no row`)
      const args = argumentsOf(root.node, definition, w.variables)
      checkArguments(definition.args, args, `Mutation.${name}`)
      const start = b.actions.length
      mutationField(b, name, row, args)
      const actions = b.actions.slice(start)
      unshown.push({ field: name, unshown: unshownArguments(args, (path, key, value) => shownArgument(row, actions, path, key, value)) })
      const set = root.node.selectionSet
      const type = selectionType(root)
      if (set !== undefined && type !== undefined) {
        for (const h of deepHits(w, set, type)) {
          if (h.action === "access.grant") push(b, build("access.grant", h.coordinate, carriedTargets({})))
          else refuse("secret-in-mutation", `${h.coordinate} in the answer of Mutation.${name}`)
        }
      }
    }
    expanded = w.expanded
  }
  const [only, ...rest] = b.actions
  const actions: ReadonlyArray<RailwayAction> =
    only !== undefined && rest.length === 0 && answersCreatedId(operations) ? [{ ...only, answersCreatedId: true }] : b.actions
  return { actions, findings: b.findings, unshown: unshownOfMutations(unshown) }
}
