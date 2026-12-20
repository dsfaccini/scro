/**
 * The GraphQL classifier: one `/graphql` request body in, its actions out.
 *
 * - The document is parsed with graphql-js and checked with the validation
 *   rules that need no schema. GitHub rejects what those rules reject, so a
 *   failure is `deny` (D3) and costs nothing.
 * - Every operation in the document is classified, whatever `operationName`
 *   says. A query is `read`; a subscription is denied; several operations
 *   without an `operationName` are denied, since GitHub would not run any.
 * - Every field on the root `Mutation` type is collected through fragment
 *   spreads and inline fragments, keyed by field name, not alias. `@include`
 *   and `@skip` are ignored: a field that might run counts as running.
 * - Argument values are read from the document, with each variable taken from
 *   `variables` or, when absent there, from its declared default.
 * - `mutationRules` turns each mutation field into actions; any other field is
 *   `write.other:{fieldName}` (D23).
 *
 * The caller has already parsed the JSON body strictly (D22) and rejects JSON
 * array batches.
 */
import { Effect, type Schema } from "effect"
import {
  ExecutableDefinitionsRule,
  type FieldNode,
  type FragmentDefinitionNode,
  GraphQLObjectType,
  GraphQLSchema,
  GraphQLString,
  Kind,
  KnownFragmentNamesRule,
  LoneAnonymousOperationRule,
  NoFragmentCyclesRule,
  NoUndefinedVariablesRule,
  NoUnusedFragmentsRule,
  type OperationDefinitionNode,
  parse,
  type SelectionSetNode,
  UniqueArgumentNamesRule,
  UniqueDirectivesPerLocationRule,
  UniqueFragmentNamesRule,
  UniqueInputFieldNamesRule,
  UniqueOperationNamesRule,
  UniqueVariableNamesRule,
  type ValueNode,
  validate,
} from "graphql"
import type { ClassifiedAction } from "../classified-action"
import type { Resolver } from "../resolver"
import {
  GraphqlClassifyError,
  get,
  isJsonObject,
  type Json,
  type JsonObject,
  mutationRules,
  writeOther,
} from "./graphql-mutations"

export { GraphqlClassifyError, mutationRules, writeOtherMutations } from "./graphql-mutations"
export type { Json as JsonValue } from "./graphql-mutations"

export interface GraphqlPayload {
  readonly query: string
  readonly variables?: Schema.JsonObject | null
  readonly operationName?: string | null
}

/** Mutation fields one request may carry. Each costs resolver lookups through the proxy process. */
export const maxMutationFields = 50

/** The schema-free rules; the schema below only satisfies `validate`'s signature. */
const documentRules = [
  ExecutableDefinitionsRule,
  UniqueOperationNamesRule,
  LoneAnonymousOperationRule,
  UniqueFragmentNamesRule,
  KnownFragmentNamesRule,
  NoUnusedFragmentsRule,
  NoFragmentCyclesRule,
  UniqueVariableNamesRule,
  NoUndefinedVariablesRule,
  UniqueArgumentNamesRule,
  UniqueInputFieldNamesRule,
  UniqueDirectivesPerLocationRule,
]

const placeholderSchema = new GraphQLSchema({
  query: new GraphQLObjectType({ name: "Query", fields: { placeholder: { type: GraphQLString } } }),
})

const fail = (reason: GraphqlClassifyError["reason"], message: string) =>
  Effect.fail(new GraphqlClassifyError({ reason, message }))

type Variables = ReadonlyMap<string, Json>

/** A literal or variable as JSON. `undefined` means absent: a variable with no value and no default. */
const valueOf = (node: ValueNode, variables: Variables): Json | undefined => {
  switch (node.kind) {
    case Kind.VARIABLE:
      return variables.get(node.name.value)
    case Kind.INT:
    case Kind.FLOAT:
      return Number(node.value)
    case Kind.STRING:
    case Kind.ENUM:
      return node.value
    case Kind.BOOLEAN:
      return node.value
    case Kind.NULL:
      return null
    case Kind.LIST:
      return node.values.map((v) => valueOf(v, variables) ?? null)
    case Kind.OBJECT: {
      const object: Record<string, Json> = {}
      for (const field of node.fields) {
        const value = valueOf(field.value, variables)
        if (value !== undefined) object[field.name.value] = value
      }
      return object
    }
  }
}

/** The operation's variables: the request's value, else the declared default. */
const operationVariables = (
  operation: OperationDefinitionNode,
  provided: JsonObject | null | undefined,
): Variables => {
  const variables = new Map<string, Json>()
  for (const definition of operation.variableDefinitions ?? []) {
    const name = definition.variable.name.value
    const value =
      provided !== null && provided !== undefined && Object.hasOwn(provided, name)
        ? get(provided, name)
        : definition.defaultValue === undefined
          ? undefined
          : valueOf(definition.defaultValue, new Map())
    if (value !== undefined) variables.set(name, value)
  }
  return variables
}

/**
 * Root fields of a selection set, through fragment spreads and inline fragments
 * whatever their type condition or directives. A field node reached twice runs
 * once, as GraphQL merges it by response key, so it is kept once. Each
 * fragment's fields are collected once, so nested spreads cannot blow up.
 */
const rootFields = (
  selectionSet: SelectionSetNode,
  fragments: ReadonlyMap<string, FragmentDefinitionNode>,
  memo: Map<string, ReadonlySet<FieldNode>>,
): ReadonlySet<FieldNode> => {
  const fields = new Set<FieldNode>()
  for (const selection of selectionSet.selections) {
    switch (selection.kind) {
      case Kind.FIELD:
        fields.add(selection)
        break
      case Kind.INLINE_FRAGMENT:
        for (const f of rootFields(selection.selectionSet, fragments, memo)) fields.add(f)
        break
      case Kind.FRAGMENT_SPREAD: {
        const name = selection.name.value
        let spread = memo.get(name)
        if (spread === undefined) {
          memo.set(name, new Set())
          const fragment = fragments.get(name)
          spread = fragment === undefined ? new Set() : rootFields(fragment.selectionSet, fragments, memo)
          memo.set(name, spread)
        }
        for (const f of spread) fields.add(f)
        break
      }
    }
  }
  return fields
}

const mutationField = (
  field: FieldNode,
  variables: Variables,
): Effect.Effect<ReadonlyArray<ClassifiedAction>, GraphqlClassifyError, Resolver> => {
  const name = field.name.value
  const rule = Object.hasOwn(mutationRules, name) ? mutationRules[name] : undefined
  if (rule === undefined) return Effect.succeed([writeOther(name)])
  const argument = field.arguments?.find((a) => a.name.value === "input")
  const input = argument === undefined ? undefined : valueOf(argument.value, variables)
  return rule.classify(isJsonObject(input) ? input : {}, name)
}

export interface MutationCall {
  readonly field: string
  readonly input: JsonObject
  readonly otherArguments?: ReadonlyArray<string>
}

/**
 * The document's mutation fields with their evaluated `input` objects, as
 * `classifyGraphql` reads them; none when the document does not parse.
 */
export const mutationCalls = (payload: GraphqlPayload): ReadonlyArray<MutationCall> => {
  let definitions: ReturnType<typeof parse>["definitions"]
  try {
    definitions = parse(payload.query).definitions
  } catch {
    return []
  }
  const fragments = new Map<string, FragmentDefinitionNode>()
  for (const definition of definitions) {
    if (definition.kind === Kind.FRAGMENT_DEFINITION) fragments.set(definition.name.value, definition)
  }
  const memo = new Map<string, ReadonlySet<FieldNode>>()
  const calls: Array<MutationCall> = []
  for (const definition of definitions) {
    if (definition.kind !== Kind.OPERATION_DEFINITION || definition.operation !== "mutation") continue
    const variables = operationVariables(definition, payload.variables)
    for (const field of rootFields(definition.selectionSet, fragments, memo)) {
      if (field.name.value.startsWith("__")) continue
      const argument = field.arguments?.find((a) => a.name.value === "input")
      const input = argument === undefined ? undefined : valueOf(argument.value, variables)
      const otherArguments = (field.arguments ?? []).flatMap((a) => a.name.value === "input" && isJsonObject(input) ? [] : [a.name.value])
      calls.push({ field: field.name.value, input: isJsonObject(input) ? input : {}, ...(otherArguments.length === 0 ? {} : { otherArguments }) })
    }
  }
  return calls
}

/** The document's mutation fields, as `classifyGraphql` collects them; none when it does not parse. */
export const mutationFieldNames = (query: string): ReadonlyArray<string> =>
  mutationCalls({ query }).map((call) => call.field)

/** Classifies one GraphQL request body. Fails with `GraphqlClassifyError`, which the caller turns into `deny`. */
export const classifyGraphql = (
  payload: GraphqlPayload,
): Effect.Effect<ReadonlyArray<ClassifiedAction>, GraphqlClassifyError, Resolver> =>
  Effect.gen(function* () {
    const document = yield* Effect.try({
      try: () => parse(payload.query),
      catch: (error) =>
        new GraphqlClassifyError({
          reason: "unparseable",
          message: `GraphQL document does not parse: ${error instanceof Error ? error.message : "unknown error"}`,
        }),
    })
    const errors = validate(placeholderSchema, document, documentRules)
    const firstError = errors[0]
    if (firstError !== undefined) {
      return yield* fail("invalid", `GraphQL document is invalid: ${firstError.message}`)
    }

    const operations: Array<OperationDefinitionNode> = []
    const fragments = new Map<string, FragmentDefinitionNode>()
    for (const definition of document.definitions) {
      if (definition.kind === Kind.OPERATION_DEFINITION) operations.push(definition)
      else if (definition.kind === Kind.FRAGMENT_DEFINITION) fragments.set(definition.name.value, definition)
    }
    if (operations.length === 0) return yield* fail("no-operation", "GraphQL document has no operation")
    if (operations.length > 1 && (payload.operationName ?? undefined) === undefined) {
      return yield* fail(
        "ambiguous-operation",
        "GraphQL document has several operations and no operationName",
      )
    }

    const memo = new Map<string, ReadonlySet<FieldNode>>()
    const reads: Array<ClassifiedAction> = []
    const mutations: Array<{ readonly field: FieldNode; readonly variables: Variables }> = []
    for (const operation of operations) {
      switch (operation.operation) {
        case "query":
          reads.push({ action: "read", targets: {}, unresolved: [] })
          break
        case "subscription":
          return yield* fail("subscription", "GraphQL subscriptions are not allowed")
        case "mutation": {
          const variables = operationVariables(operation, payload.variables)
          for (const field of rootFields(operation.selectionSet, fragments, memo)) {
            if (!field.name.value.startsWith("__")) mutations.push({ field, variables })
          }
          break
        }
      }
    }
    if (mutations.length > maxMutationFields) {
      return yield* fail(
        "too-many-fields",
        `GraphQL document has ${mutations.length} mutation fields; at most ${maxMutationFields} are allowed`,
      )
    }

    const classified = yield* Effect.forEach(mutations, ({ field, variables }) =>
      mutationField(field, variables),
    )
    return [...reads, ...classified.flat()]
  })
