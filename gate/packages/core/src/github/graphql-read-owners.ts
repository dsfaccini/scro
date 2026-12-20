/**
 * The owners a GraphQL query names, so a read goes out with the token of the
 * owner it reads (D183). For credential choice only: the policy still sees a
 * query as `read` with no repo (D78).
 *
 * Only the top-level fields of each query operation count, through fragment
 * spreads and inline fragments. `repository(owner:)`, `repositoryOwner(login:)`,
 * `organization(login:)` and `user(login:)` name an owner; `viewer`, `rateLimit`
 * and `__` fields name none. Any other field (`node`, `search`, …), or an owner
 * argument scro cannot read as a login, makes the answer `undefined`:
 * scro cannot tell. A wrong answer only sends a read with a token that sees
 * less, never more than the policy allows.
 */
import { type FragmentDefinitionNode, Kind, type OperationDefinitionNode, parse, type SelectionSetNode, type ValueNode } from "graphql"
import { Schema } from "effect"
import { Owner } from "./classified-action"

const isOwner = Schema.is(Owner)

const ownerArgument: Readonly<Record<string, string>> = {
  repository: "owner",
  repositoryOwner: "login",
  organization: "login",
  user: "login",
}

const ownerless: ReadonlySet<string> = new Set(["viewer", "rateLimit"])

const isRecord = (value: unknown): value is Readonly<Record<string, unknown>> =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const stringOf = (node: ValueNode, variables: Readonly<Record<string, unknown>>): string | undefined => {
  if (node.kind === Kind.STRING) return node.value
  if (node.kind !== Kind.VARIABLE) return undefined
  const value = variables[node.name.value]
  return typeof value === "string" ? value : undefined
}

/** The operation's variables: the request's values over the declared defaults. */
const operationVariables = (operation: OperationDefinitionNode, given: Readonly<Record<string, unknown>>) => {
  const variables: Record<string, unknown> = {}
  for (const definition of operation.variableDefinitions ?? []) {
    const name = definition.variable.name.value
    if (Object.hasOwn(given, name)) variables[name] = given[name]
    else if (definition.defaultValue?.kind === Kind.STRING) variables[name] = definition.defaultValue.value
  }
  return variables
}

/** The owners a `/graphql` request body's queries name, or `undefined` when scro cannot tell. */
export const graphqlReadOwners = (body: string): ReadonlyArray<Owner> | undefined => {
  let payload: unknown
  let document: ReturnType<typeof parse>
  try {
    payload = JSON.parse(body)
    document = parse(isRecord(payload) && typeof payload.query === "string" ? payload.query : "")
  } catch {
    return undefined
  }
  const given = isRecord(payload) && isRecord(payload.variables) ? payload.variables : {}
  const fragments = new Map<string, FragmentDefinitionNode>()
  for (const definition of document.definitions) {
    if (definition.kind === Kind.FRAGMENT_DEFINITION) fragments.set(definition.name.value, definition)
  }
  const owners = new Set<Owner>()

  const visit = (
    selectionSet: SelectionSetNode,
    variables: Readonly<Record<string, unknown>>,
    entered: ReadonlySet<string>,
  ): boolean => {
    for (const selection of selectionSet.selections) {
      if (selection.kind === Kind.INLINE_FRAGMENT) {
        if (!visit(selection.selectionSet, variables, entered)) return false
        continue
      }
      if (selection.kind === Kind.FRAGMENT_SPREAD) {
        const name = selection.name.value
        const fragment = fragments.get(name)
        if (fragment === undefined) return false
        if (!entered.has(name) && !visit(fragment.selectionSet, variables, new Set([...entered, name]))) return false
        continue
      }
      const field = selection.name.value
      if (field.startsWith("__") || ownerless.has(field)) continue
      const argument = Object.hasOwn(ownerArgument, field) ? ownerArgument[field] : undefined
      const value = selection.arguments?.find((a) => a.name.value === argument)?.value
      const owner = value === undefined ? undefined : stringOf(value, variables)?.toLowerCase()
      if (owner === undefined || !isOwner(owner)) return false
      owners.add(owner)
    }
    return true
  }

  for (const definition of document.definitions) {
    if (definition.kind !== Kind.OPERATION_DEFINITION || definition.operation !== "query") continue
    if (!visit(definition.selectionSet, operationVariables(definition, given), new Set())) return undefined
  }
  return [...owners].sort()
}
