/**
 * The Fly gate's GraphQL classifier (`docs/design/fly.md` §2.1, §6.2): one
 * `POST https://api.fly.io/graphql` body to its actions.
 *
 * 1. **Body:** strict JSON, `{query, variables?, operationName?}`; no batch.
 * 2. **Document:** parsed under a token cap and validated against the
 *    vendored schema with every rule. Fly rejects what validation rejects,
 *    so a failure is a deny that costs nothing.
 * 3. **Operations:** every operation is classified, whatever `operationName`
 *    says; several without one are refused, since Fly runs none.
 * 4. **The walk** collects a selection set's fields through inline fragments
 *    and spreads, once per selection set node, memoised, with the expanded
 *    selections capped (the Railway classifier's walk). `@include` and
 *    `@skip` are ignored: a field that might run counts as running.
 * 5. **Mutations:** each root field, through fragments and aliases, takes its
 *    row (`mutationRows`). At most 20 a request. A field the table lacks is
 *    `write.other`, keyed by its name.
 * 6. **Secret fields** (`secretFields`): a query root whose selection reaches
 *    one is `secret.read`; a mutation whose answer does gets a `secret.read`
 *    beside its row.
 * 7. **Targets** come from the root field's coerced arguments, at the top
 *    and in `input`: `appId` or `appName` the app, `organizationSlug` the
 *    org; an `organizationId` leaves the org unknown.
 */
import {
  buildSchema,
  type FieldNode,
  type FragmentDefinitionNode,
  getArgumentValues,
  getNamedType,
  getVariableValues,
  type GraphQLCompositeType,
  type GraphQLObjectType,
  type GraphQLSchema,
  isCompositeType,
  isInterfaceType,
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
import type { FlyActionName } from "./actions"
import { appDeleteTargets, checkedName, type FlyAction, flyAction, type FlyFinding, targetsFor } from "./classified"
import { findingFits } from "./findings"
import { flyModel } from "./models.gen"
import { mutationRows, secretFields } from "./operation-actions"
import { refuse } from "./read"

/** Fly's GraphQL schema as graphql-js builds it from the vendored SDL. */
export const flySchema: GraphQLSchema = buildSchema(flyModel.sdl)

const root = (type: GraphQLObjectType | null | undefined, name: string): GraphQLObjectType => {
  if (type === null || type === undefined) throw new Error(`Fly's schema has no ${name} type`)
  return type
}

export const flyQueryType: GraphQLObjectType = root(flySchema.getQueryType(), "query")
export const flyMutationType: GraphQLObjectType = root(flySchema.getMutationType(), "mutation")

/** Tokens one document may hold: flyctl's largest holds a fraction of it. */
export const flyMaxTokens = 15_000

/** Mutation fields one request may carry. */
export const flyMaxMutationFields = 20

/** Selections the walk may expand, fragments counted once per selection set. */
export const flyMaxSelections = 50_000

export interface FlyGraphqlReading {
  readonly actions: ReadonlyArray<FlyAction>
  readonly findings: ReadonlyArray<FlyFinding>
  readonly unshown: ReadonlyArray<string>
}

// ---------------------------------------------------------------- the body

interface Payload {
  readonly query: string
  readonly variables: JsonObject | undefined
  readonly operationName: string | undefined
}

const payloadOf = (body: JsonValue): Payload => {
  if (!isJsonObject(body)) return refuse("graphql", "a GraphQL body that is not one JSON object")
  for (const k of Object.keys(body)) if (k !== "query" && k !== "variables" && k !== "operationName") refuse("unknown-member", `a GraphQL body member ${k}`)
  const query = body["query"]
  if (typeof query !== "string") return refuse("graphql", "a GraphQL body with no query")
  const variables = body["variables"]
  if (variables !== undefined && variables !== null && !isJsonObject(variables)) return refuse("graphql", "variables that are not an object")
  const name = body["operationName"]
  if (name !== undefined && name !== null && typeof name !== "string") return refuse("graphql", "an operationName that is not a string")
  return { query, variables: variables ?? undefined, operationName: typeof name === "string" && name !== "" ? name : undefined }
}

// ---------------------------------------------------------------- values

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

const argumentsOf = (field: FieldNode, parent: GraphQLCompositeType, variables: VariableValues): JsonObject => {
  if (!isObjectType(parent) && !isInterfaceType(parent)) return {}
  const definition = parent.getFields()[field.name.value]
  if (definition === undefined) return {}
  let raw: unknown
  try {
    raw = getArgumentValues(definition, field, variables)
  } catch {
    return refuse("graphql-bad-variables", `the arguments of ${field.name.value} do not coerce to Fly's schema`)
  }
  const value = toJson(raw, 0)
  return isJsonObject(value) ? value : refuse("bad-value", "arguments that are not an object")
}

const member = (o: JsonValue | undefined, name: string): JsonValue | undefined => (isJsonObject(o) && Object.hasOwn(o, name) ? o[name] : undefined)

/** An argument at the top or in `input`; refused when the two disagree. */
const named = (args: JsonObject, name: string): string | undefined => {
  const values = [args[name], member(args["input"], name)].flatMap((v) => (typeof v === "string" && v !== "" ? [v] : []))
  const [first, second] = values
  if (first !== undefined && second !== undefined && first !== second) return refuse("bad-value", `${name} names two values`)
  return first === undefined ? undefined : checkedName(first, name)
}

// ---------------------------------------------------------------- the walk

interface TypedField {
  readonly node: FieldNode
  readonly parent: GraphQLCompositeType
}

interface Walk {
  readonly fragments: ReadonlyMap<string, FragmentDefinitionNode>
  readonly top: Map<SelectionSetNode, ReadonlyArray<TypedField>>
  readonly deep: Map<SelectionSetNode, ReadonlyArray<string>>
  expanded: number
}

const compositeNamed = (name: string): GraphQLCompositeType => {
  const type = flySchema.getType(name)
  return isCompositeType(type) ? type : refuse("graphql", `a fragment on ${name}, which is not an object type`)
}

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
    if (w.expanded > flyMaxSelections) refuse("graphql-too-many-selections", `the document expands past ${flyMaxSelections} selections`)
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
        if (fragment === undefined) return refuse("graphql", "a spread of an unknown fragment")
        for (const f of topFields(w, fragment.selectionSet, compositeNamed(fragment.typeCondition.name.value))) push(f)
        break
      }
    }
  }
  w.top.set(set, out)
  return out
}

const selectionType = (f: TypedField): GraphQLCompositeType | undefined => {
  if (!isObjectType(f.parent) && !isInterfaceType(f.parent)) return undefined
  const definition = f.parent.getFields()[f.node.name.value]
  if (definition === undefined) return undefined
  const t = getNamedType(definition.type)
  return isCompositeType(t) ? t : undefined
}

/** Every secret field a selection set reaches, at any depth, memoised per selection set node. */
const deepSecrets = (w: Walk, set: SelectionSetNode, type: GraphQLCompositeType): ReadonlyArray<string> => {
  const known = w.deep.get(set)
  if (known !== undefined) return known
  w.deep.set(set, [])
  const out = new Set<string>()
  for (const f of topFields(w, set, type)) {
    const coordinate = `${f.parent.name}.${f.node.name.value}`
    if (secretFields.has(coordinate)) out.add(coordinate)
    const sub = f.node.selectionSet
    const subType = selectionType(f)
    if (sub !== undefined && subType !== undefined) for (const c of deepSecrets(w, sub, subType)) out.add(c)
  }
  const hits = [...out].toSorted()
  w.deep.set(set, hits)
  return hits
}

// ---------------------------------------------------------------- roots

/** The targets a query root's arguments name: `app(name|id)`, `organization(slug)`, `machine(machineId)`, `volume(id)`. */
const queryTargets = (fieldName: string, args: JsonObject) => {
  const app = named(args, "appName") ?? (fieldName === "app" ? (named(args, "name") ?? named(args, "id")) : named(args, "appId"))
  const org = fieldName === "organization" ? named(args, "slug") : named(args, "organizationSlug")
  const orgUnknown = fieldName === "organization" ? org === undefined && (named(args, "id") !== undefined || named(args, "name") !== undefined) : named(args, "organizationId") !== undefined
  const machine = fieldName === "machine" ? named(args, "machineId") : undefined
  const volume = fieldName === "volume" ? named(args, "id") : undefined
  const resource = machine !== undefined ? `machine/${machine}` : volume !== undefined ? `volume/${volume}` : undefined
  return { ...(org === undefined ? {} : { org }), ...(app === undefined ? {} : { app }), ...(resource === undefined ? {} : { resource }), orgUnknown }
}

/** The targets a mutation's arguments name. */
const mutationTargets = (fieldName: string, args: JsonObject) => {
  const app = named(args, "appId") ?? named(args, "appName") ?? (fieldName === "createApp" ? named(args, "name") : undefined)
  const org = named(args, "organizationSlug")
  const orgUnknown = org === undefined && named(args, "organizationId") !== undefined
  const machine = named(args, "machineId")
  return {
    ...(org === undefined ? {} : { org }),
    ...(app === undefined ? {} : { app }),
    ...(machine === undefined ? {} : { resource: `machine/${machine}` }),
    orgUnknown,
  }
}

const mutationFinding = (fieldName: string, input: JsonValue | undefined): FlyFinding | undefined => {
  if (fieldName === "deleteApp") return { kind: "app-snapshots" }
  if (fieldName === "setSecrets") {
    const secrets = member(input, "secrets")
    const names = Array.isArray(secrets) ? secrets.flatMap((s) => (typeof member(s, "key") === "string" ? [String(member(s, "key"))] : [])) : []
    return { kind: "secret-names", names }
  }
  if (fieldName === "unsetSecrets") {
    const keys = member(input, "keys")
    return { kind: "secret-names", names: Array.isArray(keys) ? keys.filter((k) => typeof k === "string") : [] }
  }
  if (fieldName === "allocateIpAddress") {
    const type = member(input, "type")
    if (type === "v4" || type === "v6" || type === "shared_v4") return { kind: "public-ip", type }
  }
  if (fieldName === "createRelease") {
    const image = member(input, "image")
    if (typeof image === "string") return { kind: "image", image }
  }
  return undefined
}

// ---------------------------------------------------------------- the reader

const operationsOf = (doc: ReturnType<typeof parse>, name: string | undefined): ReadonlyArray<OperationDefinitionNode> => {
  const ops = doc.definitions.flatMap((d) => (d.kind === Kind.OPERATION_DEFINITION ? [d] : []))
  if (ops.length === 0) return refuse("graphql", "a document with no operation")
  if (ops.length > 1 && name === undefined) return refuse("graphql", "several operations and no operationName")
  if (name !== undefined && !ops.some((o) => o.name?.value === name)) return refuse("graphql", "an operationName the document does not hold")
  return ops
}

/** A GraphQL body's actions and findings (§6.2). */
export const readFlyGraphql = (body: JsonValue): FlyGraphqlReading => {
  const payload = payloadOf(body)
  let doc: ReturnType<typeof parse>
  try {
    doc = parse(payload.query, { maxTokens: flyMaxTokens, noLocation: true })
  } catch {
    return refuse("graphql", "a GraphQL document that does not parse")
  }
  const errors = validate(flySchema, doc)
  if (errors.length > 0) return refuse("graphql-invalid", `a GraphQL document Fly's schema refuses: ${errors[0]?.message ?? ""}`.slice(0, 300))
  const fragments = new Map<string, FragmentDefinitionNode>()
  for (const d of doc.definitions) if (d.kind === Kind.FRAGMENT_DEFINITION) fragments.set(d.name.value, d)
  const w: Walk = { fragments, top: new Map(), deep: new Map(), expanded: 0 }
  const actions: Array<FlyAction> = []
  const findings: Array<FlyFinding> = []
  const mutations: Array<{ field: string; unshown: ReadonlyArray<string> }> = []
  let mutationFields = 0
  for (const op of operationsOf(doc, payload.operationName)) {
    if (op.operation === "subscription") return refuse("graphql", "a subscription")
    const coerced = getVariableValues(flySchema, op.variableDefinitions ?? [], payload.variables ?? {})
    if (coerced.errors !== undefined) return refuse("graphql-bad-variables", "variables that do not coerce to Fly's schema")
    const variables = coerced.variableValues
    const type = op.operation === "mutation" ? flyMutationType : flyQueryType
    for (const f of topFields(w, op.selectionSet, type)) {
      const name = f.node.name.value
      if (name.startsWith("__")) {
        actions.push(flyAction("read", `graphql:${name}`, targetsFor("read", {})))
        continue
      }
      const args = argumentsOf(f.node, type, variables)
      const secrets = f.node.selectionSet === undefined ? [] : deepSecrets(w, f.node.selectionSet, selectionType(f) ?? type)
      if (op.operation === "mutation") {
        mutationFields++
        if (mutationFields > flyMaxMutationFields) return refuse("graphql", `more than ${flyMaxMutationFields} mutation fields`)
        const action: FlyActionName = mutationRows[name] ?? "write.other"
        const targets = mutationTargets(name, args)
        const finding = mutationFinding(name, args["input"])
        if (finding !== undefined) findings.push(finding)
        const shownFinding = finding !== undefined && findingFits(finding) ? finding : undefined
        const requested = targetsFor(action, targets)
        const shown = action === "app.delete" ? appDeleteTargets(requested) : requested
        actions.push(flyAction(action, `graphql:${name}`, shown, { operation: name }))
        mutations.push({
          field: name,
          unshown: unshownArguments(args, (path, key, value) => {
            if (typeof value === "string") {
              if (key === "appId" || key === "appName" || (key === "name" && name === "createApp")) return value === shown.app
              if (key === "organizationSlug") return value === shown.org
              if (key === "machineId") return `machine/${value}` === shown.resource
              if (path === "input.image") return shownFinding?.kind === "image"
              if (path === "input.type") return shownFinding?.kind === "public-ip"
            }
            return path === "input.keys" && name === "unsetSecrets" && shownFinding?.kind === "secret-names" &&
              Array.isArray(value) && value.length === shownFinding.names.length
          }),
        })
        if (secrets.length > 0) actions.push(flyAction("secret.read", `graphql:${name}`, targetsFor("secret.read", targets)))
      } else {
        const action: FlyActionName = secrets.length > 0 ? "secret.read" : "read"
        actions.push(flyAction(action, `graphql:${name}`, targetsFor(action, queryTargets(name, args))))
      }
    }
  }
  return { actions, findings, unshown: unshownOfMutations(mutations) }
}
