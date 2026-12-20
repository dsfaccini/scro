/**
 * Regenerates `src/github/classify/rest-routes.gen.ts`, the REST route table, from
 * GitHub's OpenAPI description of api.github.com
 * (https://github.com/github/rest-api-description).
 *
 *   bun run --filter @scro/core generate:rest-routes [commit]
 *
 * `commit` defaults to `pinnedCommit`. Bump it on purpose: a new description
 * can add operations under a locked category, and `locked-category.test.ts`
 * then fails until each one is decided (D23).
 */
import { Effect, Result, Schema } from "effect"

declare const fetch: (url: string) => Promise<{
  readonly ok: boolean
  readonly status: number
  json(): Promise<unknown>
}>
declare const Bun: {
  readonly argv: ReadonlyArray<string>
  write(path: string, data: string): Promise<number>
}
declare const console: { log(message: string): void }

export const pinnedCommit = "755ee33b4a81d51f6f07a902cce26cbec3b822f2"
const outPath = "src/github/classify/rest-routes.gen.ts"

const httpMethods = ["get", "put", "post", "patch", "delete"] as const

const Ref = Schema.Struct({ $ref: Schema.String })
const Parameter = Schema.Struct({
  name: Schema.String,
  in: Schema.String,
  schema: Schema.optionalKey(Schema.Unknown),
})
const RequestBody = Schema.Struct({
  content: Schema.Record(Schema.String, Schema.Unknown),
})
const Operation = Schema.Struct({
  operationId: Schema.String,
  summary: Schema.String,
  parameters: Schema.optionalKey(Schema.Array(Schema.Union([Ref, Parameter]))),
  requestBody: Schema.optionalKey(Schema.Union([Ref, RequestBody])),
  servers: Schema.optionalKey(Schema.Array(Schema.Struct({ url: Schema.String }))),
  "x-github": Schema.Struct({ category: Schema.String, subcategory: Schema.String }),
})
const PathItem = Schema.Struct({
  parameters: Schema.optionalKey(Schema.Array(Schema.Union([Ref, Parameter]))),
  get: Schema.optionalKey(Operation),
  put: Schema.optionalKey(Operation),
  post: Schema.optionalKey(Operation),
  patch: Schema.optionalKey(Operation),
  delete: Schema.optionalKey(Operation),
})
const Description = Schema.Struct({
  paths: Schema.Record(Schema.String, PathItem),
  components: Schema.Struct({
    parameters: Schema.Record(Schema.String, Parameter),
    requestBodies: Schema.optionalKey(Schema.Record(Schema.String, RequestBody)),
    schemas: Schema.Record(Schema.String, Schema.Unknown),
  }),
})
type Description = typeof Description.Type

const SchemaType = Schema.Struct({ type: Schema.optionalKey(Schema.String) })

const refName = (ref: string, prefix: string): string => {
  if (!ref.startsWith(prefix)) throw new Error(`unexpected $ref ${ref}`)
  return ref.slice(prefix.length)
}

const parameterOf = (
  description: Description,
  p: typeof Ref.Type | typeof Parameter.Type,
): typeof Parameter.Type => {
  if ("$ref" in p) {
    const found = description.components.parameters[refName(p.$ref, "#/components/parameters/")]
    if (found === undefined) throw new Error(`missing parameter ${p.$ref}`)
    return found
  }
  return p
}

const schemaTypeOf = (description: Description, schema: unknown): string | undefined => {
  const ref = Schema.decodeUnknownOption(Ref)(schema)
  if (ref._tag === "Some") {
    return schemaTypeOf(
      description,
      description.components.schemas[refName(ref.value.$ref, "#/components/schemas/")],
    )
  }
  const typed = Schema.decodeUnknownOption(SchemaType)(schema)
  return typed._tag === "Some" ? typed.value.type : undefined
}

interface Row {
  readonly method: string
  readonly path: string
  readonly operationId: string
  readonly category: string
  readonly host?: string
  readonly summary?: string
  readonly query?: ReadonlyArray<string>
  readonly body?: ReadonlyArray<string>
}

const build = (description: Description) => {
  const rows: Array<Row> = []
  const paramTypes = new Map<string, Set<string>>()
  for (const [path, item] of Object.entries(description.paths)) {
    for (const segment of path.split("/")) {
      if (segment.includes("{") && !/^\{\w+\}$/.test(segment)) {
        throw new Error(`template segment is not a whole parameter: ${path}`)
      }
    }
    for (const method of httpMethods) {
      const op = item[method]
      if (op === undefined) continue
      const params = [...(item.parameters ?? []), ...(op.parameters ?? [])].map((p) =>
        parameterOf(description, p),
      )
      for (const p of params.filter((p) => p.in === "path")) {
        const types = paramTypes.get(p.name) ?? new Set<string>()
        types.add(schemaTypeOf(description, p.schema) ?? "unknown")
        paramTypes.set(p.name, types)
      }
      const write = method !== "get"
      const body =
        op.requestBody === undefined
          ? []
          : Object.keys(
              "$ref" in op.requestBody
                ? (description.components.requestBodies?.[
                    refName(op.requestBody.$ref, "#/components/requestBodies/")
                  ]?.content ?? {})
                : op.requestBody.content,
            ).sort()
      const server = op.servers?.[0]?.url
      rows.push({
        method: method.toUpperCase(),
        path,
        operationId: op.operationId,
        category: `${op["x-github"].category}/${op["x-github"].subcategory}`,
        ...(server === undefined || server === "https://api.github.com"
          ? {}
          : { host: server.replace(/^https:\/\//, "") }),
        ...(write
          ? {
              summary: op.summary,
              query: params
                .filter((p) => p.in === "query")
                .map((p) => p.name)
                .sort(),
              body,
            }
          : {}),
      })
    }
  }
  rows.sort((a, b) =>
    a.path === b.path ? a.method.localeCompare(b.method) : a.path < b.path ? -1 : 1,
  )
  const integerParams = [...paramTypes]
    .filter(([, types]) => types.size === 1 && types.has("integer"))
    .map(([name]) => name)
    .sort()
  return { rows, integerParams }
}

const render = (commit: string, built: ReturnType<typeof build>): string => {
  const lines = [
    `// Generated by scripts/generate-rest-routes.ts from`,
    `// github/rest-api-description@${commit}, descriptions/api.github.com/api.github.com.json.`,
    `// Do not edit. Regenerate with \`bun run --filter @scro/core generate:rest-routes\`.`,
    ``,
    `export interface RestOperation {`,
    `  readonly method: "GET" | "PUT" | "POST" | "PATCH" | "DELETE"`,
    `  /** OpenAPI path template. */`,
    `  readonly path: string`,
    `  readonly operationId: string`,
    `  /** \`x-github\` category and subcategory. */`,
    `  readonly category: string`,
    `  /** Set when the operation is served from another host than api.github.com. */`,
    `  readonly host?: string`,
    `  /** GitHub OpenAPI summary. Writes only. */`,
    `  readonly summary?: string`,
    `  /** Declared query parameters. Writes only. */`,
    `  readonly query?: ReadonlyArray<string>`,
    `  /** Declared request body media types. Writes only. */`,
    `  readonly body?: ReadonlyArray<string>`,
    `}`,
    ``,
    `export const descriptionCommit = ${JSON.stringify(commit)}`,
    ``,
    `/** Path parameters whose schema is an integer in every operation. */`,
    `export const integerPathParams: ReadonlyArray<string> = ${JSON.stringify(built.integerParams)}`,
    ``,
    `export const restOperations: ReadonlyArray<RestOperation> = [`,
    ...built.rows.map((row) => `  ${JSON.stringify(row)},`),
    `]`,
    ``,
  ]
  return lines.join("\n").replaceAll(/"(\w+)":/g, "$1:")
}

const main = Effect.gen(function* () {
  const commit = Bun.argv[2] ?? pinnedCommit
  if (!/^[0-9a-f]{40}$/.test(commit)) return yield* Effect.die(new Error("commit must be a full SHA"))
  const url = `https://raw.githubusercontent.com/github/rest-api-description/${commit}/descriptions/api.github.com/api.github.com.json`
  const json = yield* Effect.promise(async () => {
    const response = await fetch(url)
    if (!response.ok) throw new Error(`GET ${url}: ${response.status}`)
    return response.json()
  })
  const description = yield* Effect.fromResult(
    Result.mapError(Schema.decodeUnknownResult(Description)(json), (e) => new Error(e.message)),
  )
  const built = build(description)
  yield* Effect.promise(() => Bun.write(outPath, render(commit, built)))
  console.log(`wrote ${built.rows.length} operations to ${outPath}`)
})

Effect.runPromise(main)
