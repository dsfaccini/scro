/**
 * Regenerates the Railway gate's model data (`docs/design/railway.md` §8.1):
 * `src/railway/models.gen.ts`, the normalised SDL of Railway's public GraphQL
 * schema and the member table of its `EnvironmentConfig` JSON Schema, each
 * pinned by date and SHA-256 in `vendor/railway/pin.json`.
 *
 *   bun run --filter @scro/core generate:railway-models
 *       Regenerate from the vendored copies in `vendor/railway/`. Throws when
 *       a copy's hash is not its pin's. Byte-identical to the committed file.
 *   bun run --filter @scro/core generate:railway-models --introspect
 *       First introspect `https://backboard.railway.com/graphql/v2` with no
 *       token and fetch `https://backboard.railway.com/schema/environment.schema.json`,
 *       vendor both with today's date, then regenerate.
 *   bun run --filter @scro/core generate:railway-models --vendor <introspection.json> --environment-schema <environment.schema.json> --date <YYYY-MM-DD>
 *       The same from saved answers.
 *   bun run --filter @scro/core generate:railway-models --diff --report <path>
 *       Write nothing in the tree. Introspect and fetch as `--introspect`
 *       does, normalise in memory, compare with `models.gen.ts`, and write a
 *       Markdown report to <path> when a mutation, a query, a secret-bearing
 *       field or a patch member changed, or a check of `decisions.test.ts`
 *       fails on the live model (`upkeepReport`). Used by the weekly model
 *       job, `.github/workflows/railway-models.md`.
 *   bun run --filter @scro/core generate:railway-models --cli <railway-cli> --release <vX.Y.Z> --commit <sha>
 *       Vendor the GraphQL documents a Railway CLI checkout sends, into
 *       `vendor/railway/cli-documents.json`, for `decisions.test.ts`.
 *       Reads the checkout as data and runs nothing in it.
 *
 * Normalisation (R§16): the introspection asks for directives and for
 * deprecated arguments and input fields; the SDL keeps only the specified
 * directives (`@include`, `@skip`, `@deprecated`, `@specifiedBy`, `@oneOf`),
 * so a document that uses any other directive fails validation; it drops
 * `@deprecated` on an implementation field whose interface field is not
 * deprecated, which graphql-js 17 refuses (`Team.id` at the first pin); and it
 * sorts the schema, so a pin bump diffs by field. `validateSchema` must then
 * be empty.
 */
import {
  buildClientSchema,
  buildSchema,
  getIntrospectionQuery,
  getNamedType,
  type GraphQLArgument,
  type GraphQLInputField,
  type GraphQLInputType,
  type GraphQLNamedType,
  type GraphQLObjectType,
  type GraphQLOutputType,
  GraphQLSchema,
  type IntrospectionQuery,
  isEnumType,
  isInputObjectType,
  isInterfaceType,
  isObjectType,
  isScalarType,
  isSpecifiedScalarType,
  isUnionType,
  Kind,
  lexicographicSortSchema,
  parse,
  print,
  printSchema,
  specifiedDirectives,
  validate,
  validateSchema,
  visit,
} from "graphql"
import { type PatchMember, patchMembersOf, type RailwayModel, type RailwayPin, railwayEnvironmentSchemaUrl, railwaySchemaUrl } from "../src/railway/model"
import { railwayModel } from "../src/railway/models.gen"
import { mutationRows } from "../src/railway/mutation-actions"
import { type PatchRow, patchRows } from "../src/railway/patch"
import { flaggedWords, reviewedOutputs, secretCoordinates, secretHops } from "../src/railway/secrets"
import cliDocuments from "../vendor/railway/cli-documents.json"

declare const fetch: (
  url: string,
  init?: { readonly method?: string; readonly headers?: Readonly<Record<string, string>>; readonly body?: string },
) => Promise<{ readonly ok: boolean; readonly status: number; text(): Promise<string> }>
declare const Bun: {
  readonly argv: ReadonlyArray<string>
  write(path: string, data: string): Promise<number>
  file(path: string): { text(): Promise<string> }
  readonly CryptoHasher: new (algorithm: "sha256") => { update(data: string): void; digest(encoding: "hex"): string }
  readonly Glob: new (pattern: string) => { scanSync(options: { readonly cwd: string }): Iterable<string> }
}
declare const console: { log(message: string): void }
declare global {
  interface ImportMeta {
    /** Bun: whether this module is the entry point. */
    readonly main?: boolean
  }
}

const vendorDir = "vendor/railway"
const schemaOut = `${vendorDir}/schema.graphql`
const environmentSchemaOut = `${vendorDir}/environment.schema.json`
const pinOut = `${vendorDir}/pin.json`
const cliOut = `${vendorDir}/cli-documents.json`
const modelsOut = "src/railway/models.gen.ts"

type Node = Readonly<Record<string, unknown>>
const isNode = (u: unknown): u is Node => typeof u === "object" && u !== null && !Array.isArray(u)
const text = (u: unknown): string | undefined => (typeof u === "string" ? u : undefined)

const sha256 = (data: string): string => {
  const h = new Bun.CryptoHasher("sha256")
  h.update(data)
  return h.digest("hex")
}

const argument = (flag: string): string | undefined => {
  const at = Bun.argv.indexOf(flag)
  if (at < 0) return undefined
  const v = Bun.argv[at + 1]
  if (v === undefined || v.startsWith("--")) throw new Error(`${flag} needs a value`)
  return v
}

const isDate = (s: string): boolean => /^\d{4}-\d{2}-\d{2}$/.test(s)

// ---------------------------------------------------------------- the schema

const introspectionQuery = getIntrospectionQuery({
  descriptions: true,
  specifiedByUrl: true,
  directiveIsRepeatable: true,
  schemaDescription: true,
  inputValueDeprecation: true,
  oneOf: true,
})

/**
 * The fields to drop `@deprecated` from: an implementation field whose
 * interface field is not deprecated, as `Type.field`.
 */
const deprecationsToDrop = (schema: GraphQLSchema): ReadonlySet<string> => {
  const out = new Set<string>()
  for (const type of Object.values(schema.getTypeMap())) {
    if (!isObjectType(type) && !isInterfaceType(type)) continue
    for (const iface of type.getInterfaces()) {
      for (const [name, field] of Object.entries(type.getFields())) {
        const other = iface.getFields()[name]
        if (other !== undefined && field.deprecationReason !== undefined && field.deprecationReason !== null && (other.deprecationReason ?? undefined) === undefined) {
          out.add(`${type.name}.${name}`)
        }
      }
    }
  }
  return out
}

/** Whether an answer has the introspection's shape: `__schema` with its root types and its types. graphql-js checks the rest as it builds. */
const isIntrospection = (u: unknown): u is IntrospectionQuery => {
  if (!isNode(u)) return false
  const schema = u["__schema"]
  return isNode(schema) && isNode(schema["queryType"]) && Array.isArray(schema["types"]) && Array.isArray(schema["directives"])
}

/**
 * The normalised SDL of an introspection answer (`{data: {__schema}}` or
 * `{__schema}`), and what `validateSchema` finds wrong with it: `--vendor`
 * throws on that, `--diff` reports it.
 */
const normalisedSdl = (
  answer: unknown,
): { readonly sdl: string; readonly dropped: ReadonlyArray<string>; readonly directives: ReadonlyArray<string>; readonly errors: ReadonlyArray<string> } => {
  const data = isNode(answer) && isNode(answer["data"]) ? answer["data"] : answer
  if (!isIntrospection(data)) throw new Error("not an introspection answer with its directives")
  const client = buildClientSchema(data, { assumeValid: true })
  const directives = client.getDirectives().map((d) => d.name)
  const config = client.toConfig()
  const specified = new GraphQLSchema({ ...config, directives: specifiedDirectives, assumeValid: true })
  const drop = deprecationsToDrop(specified)
  const document = parse(printSchema(lexicographicSortSchema(specified)))
  let parent = ""
  const edited = visit(document, {
    ObjectTypeDefinition: { enter: (n) => void (parent = n.name.value) },
    InterfaceTypeDefinition: { enter: (n) => void (parent = n.name.value) },
    FieldDefinition: (n) =>
      drop.has(`${parent}.${n.name.value}`) ? { ...n, directives: (n.directives ?? []).filter((d) => d.name.value !== "deprecated") } : undefined,
  })
  const sdl = `${print(edited)}\n`
  const errors = validateSchema(buildSchema(sdl)).map((e) => e.message)
  return { sdl, dropped: [...drop].toSorted(), directives: directives.filter((d) => !specifiedDirectives.some((s) => s.name === d)), errors }
}

const introspect = async (): Promise<unknown> => {
  const response = await fetch(railwaySchemaUrl, {
    method: "POST",
    headers: { "content-type": "application/json", "user-agent": "scro-railway-models" },
    body: JSON.stringify({ query: introspectionQuery }),
  })
  if (!response.ok) throw new Error(`${railwaySchemaUrl}: HTTP ${response.status}`)
  const answer: unknown = JSON.parse(await response.text())
  if (isNode(answer) && Array.isArray(answer["errors"]) && answer["errors"].length > 0) throw new Error(`${railwaySchemaUrl}: ${JSON.stringify(answer["errors"])}`)
  return answer
}

const fetchEnvironmentSchema = async (): Promise<unknown> => {
  const response = await fetch(railwayEnvironmentSchemaUrl, { headers: { "user-agent": "scro-railway-models" } })
  if (!response.ok) throw new Error(`${railwayEnvironmentSchemaUrl}: HTTP ${response.status}`)
  return JSON.parse(await response.text())
}

/** The bytes the environment schema is vendored and pinned as. */
const environmentSchemaText = (environmentSchema: unknown): string => `${JSON.stringify(environmentSchema, null, 2)}\n`

// ---------------------------------------------------------------- the pin

interface Pins {
  readonly schema: RailwayPin
  readonly environmentSchema: RailwayPin
}

const pinOf = (u: unknown, what: string): RailwayPin => {
  const url = isNode(u) ? text(u["url"]) : undefined
  const date = isNode(u) ? text(u["date"]) : undefined
  const hash = isNode(u) ? text(u["sha256"]) : undefined
  if (url === undefined || date === undefined || hash === undefined || !isDate(date) || !/^[0-9a-f]{64}$/.test(hash)) throw new Error(`${pinOut}: ${what} is not a pin`)
  return { url, date, sha256: hash }
}

const renderPins = (pins: Pins): string => `${JSON.stringify(pins, null, 2)}\n`

// ---------------------------------------------------------------- the CLI documents

/**
 * Operations the CLI sends to `/graphql/internal`, out of scope (§6, A4):
 * the agent bootstraps (`src/controllers/agent_bootstrap.rs` `internal_url`)
 * and the automation read of the cloud agent TUI
 * (`src/commands/cloud_agent/tui/mod.rs`). A document all of whose
 * operations are on this list is left out.
 */
const internalOperations: ReadonlySet<string> = new Set(["AgentBootstraps", "AgentBootstrap", "AgentBootstrapSave", "CliAutomation"])

const isInternal = (document: string): boolean => {
  const names = parse(document).definitions.flatMap((d) => (d.kind === Kind.OPERATION_DEFINITION ? [d.name?.value ?? ""] : []))
  return names.length > 0 && names.every((n) => internalOperations.has(n))
}

/**
 * The executable documents a Rust file holds in a raw string literal
 * `r#"…"#`, or in a one-line `const NAME: &str = "…";`.
 */
const inlineDocuments = (source: string): ReadonlyArray<string> =>
  [
    ...[...source.matchAll(/r#"([\s\S]*?)"#/g)].map((m) => m[1] ?? ""),
    ...[...source.matchAll(/const [A-Z_]+: &str = "((?:[^"\\\n]|\\.)*)";/g)].map((m) => (m[1] ?? "").replaceAll(/\\(.)/g, "$1")),
  ].flatMap((raw) => {
    const body = raw.trim()
    if (!/^(query|mutation|subscription|fragment)\b/.test(body)) return []
    try {
      return parse(body).definitions.every((d) => d.kind === Kind.OPERATION_DEFINITION || d.kind === Kind.FRAGMENT_DEFINITION) ? [body] : []
    } catch {
      return []
    }
  })

const vendorCli = async (root: string, release: string, commit: string): Promise<void> => {
  const all: Record<string, string> = {}
  const graphqlFiles = [...new Bun.Glob("src/gql/**/*.graphql").scanSync({ cwd: root })].filter((p) => !p.endsWith("schema.graphql")).toSorted()
  for (const path of graphqlFiles) all[path] = await Bun.file(`${root}/${path}`).text()
  for (const path of [...new Bun.Glob("src/**/*.rs").scanSync({ cwd: root })].toSorted()) {
    inlineDocuments(await Bun.file(`${root}/${path}`).text()).forEach((doc, i) => {
      all[`${path}#${i}`] = doc
    })
  }
  const internal = Object.keys(all).filter((k) => isInternal(all[k] ?? ""))
  const documents = Object.fromEntries(Object.entries(all).filter(([k]) => !internal.includes(k)))
  const out = { release, commit, internal, documents }
  await Bun.write(cliOut, `${JSON.stringify(out, null, 2)}\n`)
  console.log(`wrote ${cliOut}: ${Object.keys(documents).length} documents of the Railway CLI ${release}`)
}

// ---------------------------------------------------------------- models.gen.ts

const renderModels = (model: RailwayModel): string =>
  [
    "// Generated by scripts/generate-railway-models.ts from vendor/railway/.",
    "// Do not edit. Regenerate with `bun run --filter @scro/core generate:railway-models`.",
    "",
    'import type { RailwayModel } from "./model"',
    "",
    "export const railwayModel: RailwayModel = {",
    `  schema: ${JSON.stringify(model.schema)},`,
    `  environmentSchema: ${JSON.stringify(model.environmentSchema)},`,
    "  sdl: [",
    ...model.sdl
      .slice(0, -1)
      .split("\n")
      .map((line) => `    ${JSON.stringify(line)},`),
    '  ].join("\\n") + "\\n",',
    "  patchMembers: [",
    ...model.patchMembers.map((m) => `    ${JSON.stringify(m)},`),
    "  ],",
    "}",
    "",
  ].join("\n")

// ---------------------------------------------------------------- the diff

/** A model as the diff reads it: the schema its SDL builds, and its patch member table. */
export interface RailwayModelView {
  readonly schema: GraphQLSchema
  readonly patchMembers: ReadonlyArray<PatchMember>
}

/** The live model, the SHA-256 `--introspect` would pin each copy with, and what keeps it from standing in for the vendored copies. */
export interface LiveRailwayModel extends RailwayModelView {
  readonly schemaSha256: string
  readonly environmentSchemaSha256: string
  readonly problems: ReadonlyArray<string>
}

/** The live model, normalised as `--introspect` vendors it. When its environment schema yields no member table, the pinned table stands in and a problem says so. */
const liveModel = (answer: unknown, environmentSchema: unknown, pinnedMembers: ReadonlyArray<PatchMember>): LiveRailwayModel => {
  const { sdl, errors } = normalisedSdl(answer)
  const problems = errors.map((e) => `the normalised schema: ${e}`)
  let patchMembers = pinnedMembers
  try {
    patchMembers = patchMembersOf(environmentSchema)
  } catch (e) {
    problems.push(`the environment schema, whose members are not compared: ${e instanceof Error ? e.message : String(e)}`)
  }
  return {
    schema: buildSchema(sdl),
    patchMembers,
    schemaSha256: sha256(sdl),
    environmentSchemaSha256: sha256(environmentSchemaText(environmentSchema)),
    problems,
  }
}

/** A code span. The names come from Railway's answers, so a character outside printable ASCII, or a backtick, cannot leave it. */
const code = (s: string): string => `\`${s.replaceAll(/[^\x20-\x7e]/g, "?").replaceAll("`", "'")}\``

const sorted = (xs: Iterable<string>): ReadonlyArray<string> => [...new Set(xs)].toSorted()

/** A field as the diff reads it: a root field, or an output field of another type. */
interface FieldView {
  readonly type: GraphQLOutputType
  readonly args: ReadonlyArray<GraphQLArgument>
}

/** A type as SDL writes it, and an enum's values after it, since a reader may split on a value. */
const typeText = (type: GraphQLInputType | GraphQLOutputType): string => {
  const named = getNamedType(type)
  return isEnumType(named) ? `${String(type)} (${named.getValues().map((v) => v.name).join(" | ")})` : String(type)
}

const valueText = (value: GraphQLArgument | GraphQLInputField): string => {
  const d = value.default
  const shown = d === undefined ? "" : d.literal === undefined ? ` = ${JSON.stringify(d.value)}` : ` = ${print(d.literal)}`
  return `${typeText(value.type)}${shown}`
}

/**
 * What a field takes and answers: the type of its answer, and of each
 * argument and each input field under one, by path (`input.source.image`).
 * An input type expands once per path. Descriptions and deprecations are no
 * part of it: neither changes what a document does.
 */
interface Signature {
  readonly answer: string
  readonly inputs: ReadonlyMap<string, string>
}

const signatureOf = (field: FieldView): Signature => {
  const inputs = new Map<string, string>()
  const walk = (path: string, value: GraphQLArgument | GraphQLInputField, chain: ReadonlyArray<string>): void => {
    inputs.set(path, valueText(value))
    const named = getNamedType(value.type)
    if (!isInputObjectType(named) || chain.includes(named.name)) return
    for (const [name, f] of Object.entries(named.getFields())) walk(`${path}.${name}`, f, [...chain, named.name])
  }
  for (const arg of field.args) walk(arg.name, arg, [])
  return { answer: typeText(field.type), inputs }
}

const describeSignature = (s: Signature): ReadonlyArray<string> => [`- Answer: ${code(s.answer)}`, ...[...s.inputs].map(([path, t]) => `- ${code(`${path}: ${t}`)}`)]

const signatureChanges = (was: Signature, now: Signature): ReadonlyArray<string> => [
  ...(was.answer === now.answer ? [] : [`- Answer: ${code(now.answer)}, was ${code(was.answer)}`]),
  ...sorted([...was.inputs.keys(), ...now.inputs.keys()]).flatMap((path) => {
    const before = was.inputs.get(path)
    const after = now.inputs.get(path)
    if (before === after) return []
    if (before === undefined) return [`- Added ${code(`${path}: ${after ?? ""}`)}`]
    if (after === undefined) return [`- Removed ${code(`${path}: ${before}`)}`]
    return [`- Changed ${code(path)}: ${code(after)}, was ${code(before)}`]
  }),
]

const fieldsOf = (type: GraphQLObjectType | null | undefined): ReadonlyMap<string, FieldView> => new Map(Object.entries(type?.getFields() ?? {}))

const outputField = (schema: GraphQLSchema, coordinate: string): FieldView | undefined => {
  const [type = "", field = ""] = coordinate.split(".")
  const t = schema.getType(type)
  return isObjectType(t) || isInterfaceType(t) ? t.getFields()[field] : undefined
}

/** Every output coordinate typed by a custom scalar or `JSON`, or named like a secret (§8.6), but the root types' own fields of `Mutation` and `Subscription`. */
const flaggedCoordinates = (schema: GraphQLSchema): ReadonlyArray<string> =>
  Object.values(schema.getTypeMap()).flatMap((t) => {
    if ((!isObjectType(t) && !isInterfaceType(t)) || t.name.startsWith("__") || t.name === "Mutation" || t.name === "Subscription") return []
    return Object.values(t.getFields()).flatMap((f) => {
      const named = getNamedType(f.type)
      const opaque = isScalarType(named) && !isSpecifiedScalarType(named) && named.name !== "DateTime" && named.name !== "BigInt"
      return opaque || flaggedWords.test(f.name) ? [`${t.name}.${f.name}`] : []
    })
  })

/** The root fields from which each composite type is reached, as `Query.x` and `Mutation.x`. */
const reachingRoots = (schema: GraphQLSchema): ReadonlyMap<string, ReadonlySet<string>> => {
  const out = new Map<string, Set<string>>()
  const children = (t: GraphQLNamedType): ReadonlyArray<GraphQLNamedType> => {
    if (isObjectType(t) || isInterfaceType(t)) {
      const fields = Object.values(t.getFields()).map((f) => getNamedType(f.type))
      return isInterfaceType(t) ? [...fields, ...schema.getPossibleTypes(t)] : fields
    }
    return isUnionType(t) ? t.getTypes() : []
  }
  for (const root of [schema.getQueryType(), schema.getMutationType()]) {
    if (root === null || root === undefined) continue
    for (const [name, field] of Object.entries(root.getFields())) {
      const coordinate = `${root.name}.${name}`
      const seen = new Set<string>()
      const stack: Array<GraphQLNamedType> = [getNamedType(field.type)]
      for (let t = stack.pop(); t !== undefined; t = stack.pop()) {
        if (seen.has(t.name)) continue
        seen.add(t.name)
        out.set(t.name, (out.get(t.name) ?? new Set()).add(coordinate))
        stack.push(...children(t))
      }
    }
  }
  return out
}

/** Row kinds that read every member under them themselves. */
const wholeRows: ReadonlySet<PatchRow["kind"]> = new Set(["action", "denied", "domain", "volume", "bucket-deleted", "bucket-expiry", "stop", "healthcheck", "created", "deleted"])

/** The row a patch member sits under: its own, or the nearest above it that reads every member under it. */
const patchRowOf = (path: string): { readonly at: string; readonly row: PatchRow } | undefined => {
  const parts = path.split(".")
  for (let i = parts.length; i > 0; i--) {
    const at = parts.slice(0, i).join(".").replace(/\[\]$/, "")
    const row = patchRows[at]
    if (row !== undefined) return i === parts.length || wholeRows.has(row.kind) ? { at, row } : undefined
  }
  return undefined
}

/** A check of `decisions.test.ts` over a model: its findings, none when it passes. */
type Check = (model: RailwayModelView) => ReadonlyArray<string>

/**
 * The checks of `decisions.test.ts` that read the model, as functions of it,
 * so the report runs them on the live model. Each names the test it mirrors.
 */
export const checks: Readonly<Record<string, Check>> = {
  // "gives every mutation of the schema exactly one row, and no row to a field the schema lacks"
  mutationsWithoutRow: ({ schema }) => [...fieldsOf(schema.getMutationType()).keys()].filter((name) => mutationRows[name] === undefined).toSorted(),
  rowsWithoutMutation: ({ schema }) => {
    const fields = fieldsOf(schema.getMutationType())
    return Object.keys(mutationRows).filter((name) => !fields.has(name)).toSorted()
  },
  // "reads only arguments each field takes"
  rowArgumentsMissing: ({ schema }) => {
    const fields = fieldsOf(schema.getMutationType())
    return Object.entries(mutationRows).flatMap(([name, row]) => {
      const field = fields.get(name)
      if (field === undefined) return []
      return Object.keys(row.ids ?? {}).flatMap((path) => {
        const [first = "", second] = path.split(".")
        const arg = field.args.find((a) => a.name === first)
        if (arg === undefined) return [`${name}(${path})`]
        if (second === undefined) return []
        const input = getNamedType(arg.type)
        return isInputObjectType(input) && Object.hasOwn(input.getFields(), second) ? [] : [`${name}(${path})`]
      })
    })
  },
  // "places every flagged output coordinate on the list or the reviewed list, once"
  unplacedSecretFields: ({ schema }) => flaggedCoordinates(schema).filter((c) => secretCoordinates[c] === undefined && reviewedOutputs[c] === undefined),
  // "names only coordinates the schema has"
  missingSecretCoordinates: ({ schema }) => [
    ...sorted([...Object.keys(secretCoordinates), ...Object.keys(reviewedOutputs), ...Object.values(secretHops).flat()]).filter((c) => outputField(schema, c) === undefined),
    ...Object.keys(secretHops)
      .filter((root) => !fieldsOf(schema.getQueryType()).has(root))
      .map((root) => `Query.${root}, a root of secretHops`),
  ],
  // "reaches each reviewed `under` coordinate only from the roots it names"
  widerSecretReach: ({ schema }) => {
    const reach = reachingRoots(schema)
    return Object.entries(reviewedOutputs).flatMap(([coordinate, review]) => {
      if (!("under" in review)) return []
      const roots = [...(reach.get(coordinate.split(".")[0] ?? "") ?? [])]
      return roots.filter((r) => !review.under.includes(r)).map((r) => `${coordinate}: reached from ${r}`)
    })
  },
  // "place every member of the environment schema"
  unplacedPatchMembers: ({ patchMembers }) => patchMembers.flatMap(([path]) => (patchRowOf(path) === undefined ? [path] : [])),
  // "name only members the environment schema has"
  patchRowsWithoutMember: ({ patchMembers }) => {
    const members = new Set(patchMembers.map(([path]) => path))
    return Object.keys(patchRows).filter((p) => p !== "" && !members.has(p))
  },
  // "sends only documents that validate against the vendored schema (A4)"
  invalidCliDocuments: ({ schema }) =>
    Object.entries(cliDocuments.documents).flatMap(([path, document]) => {
      const errors = validate(schema, parse(document))
      return errors.length === 0 ? [] : [`${path}: ${errors[0]?.message ?? ""}`]
    }),
}

const runCheck = (check: Check, model: RailwayModelView): ReadonlyArray<string> => {
  try {
    return check(model)
  } catch (e) {
    return [`threw: ${e instanceof Error ? e.message : String(e)}`]
  }
}

// ---------------------------------------------------------------- the report

/** One section of the report: its entries and how many fields are new, changed and removed. */
interface Section {
  readonly lines: ReadonlyArray<string>
  readonly added: number
  readonly changed: number
  readonly removed: number
}

/** The fields one side has and the other lacks, and those whose signature changed, each with where it lands. */
const fieldSection = (input: {
  readonly pinned: ReadonlyMap<string, FieldView>
  readonly live: ReadonlyMap<string, FieldView>
  readonly label: (name: string) => string
  readonly lands: (name: string, side: "pinned" | "live") => string
}): Section => {
  const lines: Array<string> = []
  let added = 0
  let changed = 0
  let removed = 0
  for (const name of sorted([...input.pinned.keys(), ...input.live.keys()])) {
    const was = input.pinned.get(name)
    const now = input.live.get(name)
    if (was === undefined && now !== undefined) {
      added++
      lines.push(`#### New: ${code(input.label(name))}`, "", input.lands(name, "live"), ...describeSignature(signatureOf(now)), "")
    } else if (was !== undefined && now === undefined) {
      removed++
      lines.push(`#### Removed: ${code(input.label(name))}`, "", input.lands(name, "pinned"), `- Answer at the pin: ${code(typeText(was.type))}`, "")
    } else if (was !== undefined && now !== undefined) {
      const changes = signatureChanges(signatureOf(was), signatureOf(now))
      if (changes.length === 0) continue
      changed++
      lines.push(`#### Changed: ${code(input.label(name))}`, "", input.lands(name, "live"), ...changes, "")
    }
  }
  return { lines, added, changed, removed }
}

const mutationRowText = (name: string): string => {
  const row = mutationRows[name]
  if (row === undefined) return "- Row: none (denied)"
  return row.reader === undefined ? `- Row: ${code(row.action)}` : `- Row: ${code(row.action)}, reader ${code(row.reader)}`
}

/** Where an output coordinate lands: on the secret list, on the reviewed list, `read`, or unplaced when the test flags it. */
const placementText = (coordinate: string, flagged: ReadonlySet<string>): string => {
  const listed = secretCoordinates[coordinate]
  if (listed !== undefined) return `- Action: ${code(listed.action)}, on the secret list${listed.decrypt === true ? ", unless `decryptVariables` is `false`" : ""}`
  const review = reviewedOutputs[coordinate]
  if (review !== undefined) {
    if ("under" in review) return `- Action: reviewed, reached only under ${review.under.map(code).join(", ")}`
    if ("read" in review) return `- Action: \`read\`, reviewed: ${review.read}`
    return `- Action: \`read\` until the dogfood: ${review.dogfood}`
  }
  return flagged.has(coordinate) ? "- Action: unplaced; the test flags it, so `decisions.test.ts` fails until the secret list or the reviewed list places it" : "- Action: `read`"
}

const patchRowText = (path: string): string => {
  const found = patchRowOf(path)
  if (found === undefined) return "unplaced"
  const what = found.row.kind === "action" ? code(found.row.action) : `kind ${code(found.row.kind)}`
  return found.at === path ? `row ${code(found.at)}, ${what}` : `under row ${code(found.at)}, ${what}`
}

const patchSection = (pinned: ReadonlyArray<PatchMember>, live: ReadonlyArray<PatchMember>): Section => {
  const was = new Map(pinned)
  const now = new Map(live)
  const added = live.flatMap(([path, shape]) => (was.has(path) ? [] : [`- ${code(path)} (${shape}): ${patchRowText(path)}`]))
  const changed = live.flatMap(([path, shape]) => {
    const before = was.get(path)
    return before === undefined || before === shape ? [] : [`- ${code(path)}: ${shape}, was ${before}; ${patchRowText(path)}`]
  })
  const removed = pinned.flatMap(([path, shape]) => (now.has(path) ? [] : [`- ${code(path)} (${shape}): ${patchRowText(path)}`]))
  const part = (title: string, xs: ReadonlyArray<string>): ReadonlyArray<string> => (xs.length === 0 ? [] : [`#### ${title}`, "", ...xs, ""])
  return { lines: [...part("New", added), ...part("Changed", changed), ...part("Removed", removed)], added: added.length, changed: changed.length, removed: removed.length }
}

const counts = (s: Section): string => `${s.added} new, ${s.changed} changed, ${s.removed} removed`

/**
 * The weekly model job's report: the mutations, queries, secret-bearing
 * fields and patch members the live model adds, removes or changes, each with
 * where it lands now, then the normalisation's problems and every check of
 * `decisions.test.ts` that fails on the live model. A secret-bearing field is
 * an output field off `Query` that the test flags or a list names. Its first
 * line names the pin and the live copies' hashes; the job takes the issue
 * title from it. `undefined` when nothing of that changed and every check
 * passes, as when only descriptions changed.
 */
export const upkeepReport = (input: { readonly pin: RailwayPin; readonly pinned: RailwayModelView; readonly live: LiveRailwayModel }): string | undefined => {
  const { pinned, live } = input
  const mutations = fieldSection({
    pinned: fieldsOf(pinned.schema.getMutationType()),
    live: fieldsOf(live.schema.getMutationType()),
    label: (name) => name,
    lands: mutationRowText,
  })
  const flaggedPinned = new Set(flaggedCoordinates(pinned.schema))
  const flaggedLive = new Set(flaggedCoordinates(live.schema))
  const lands = (coordinate: string, side: "pinned" | "live") => placementText(coordinate, side === "live" ? flaggedLive : flaggedPinned)
  const queries = fieldSection({
    pinned: fieldsOf(pinned.schema.getQueryType()),
    live: fieldsOf(live.schema.getQueryType()),
    label: (name) => `Query.${name}`,
    lands: (name, side) => lands(`Query.${name}`, side),
  })
  const secretBearing = sorted([...flaggedPinned, ...flaggedLive, ...Object.keys(secretCoordinates), ...Object.keys(reviewedOutputs)]).filter((c) => !c.startsWith("Query."))
  const outputs = (schema: GraphQLSchema): ReadonlyMap<string, FieldView> =>
    new Map(
      secretBearing.flatMap((c): ReadonlyArray<readonly [string, FieldView]> => {
        const field = outputField(schema, c)
        return field === undefined ? [] : [[c, field]]
      }),
    )
  const secrets = fieldSection({ pinned: outputs(pinned.schema), live: outputs(live.schema), label: (c) => c, lands })
  const patch = patchSection(pinned.patchMembers, live.patchMembers)

  const results: ReadonlyArray<readonly [string, ReadonlyArray<string>]> = [
    ["normalisation", live.problems],
    ...Object.entries(checks).map(([name, check]): readonly [string, ReadonlyArray<string>] => [name, runCheck(check, live)]),
  ]
  const failing = results.flatMap(([name, found]) => (found.length === 0 ? [] : [`- ${code(name)}:`, ...found.map((f) => `  - ${code(f)}`)]))
  const sections: ReadonlyArray<readonly [string, Section]> = [
    ["Mutations", mutations],
    ["Queries", queries],
    ["Secret-bearing fields", secrets],
    ["Patch members", patch],
  ]
  if (failing.length === 0 && sections.every(([, s]) => s.lines.length === 0)) return undefined
  const short = (hash: string): string => hash.slice(0, 8)
  return [
    `## Railway schema: pin ${input.pin.date} to schema ${short(live.schemaSha256)}, environment schema ${short(live.environmentSchemaSha256)}`,
    "",
    `Written by \`gate/packages/core/scripts/generate-railway-models.ts --diff\` from the live schema of \`${railwaySchemaUrl}\`, introspected with no token and normalised as the vendored copy is (SHA-256 \`${live.schemaSha256}\`), and the live \`${railwayEnvironmentSchemaUrl}\` (SHA-256 \`${live.environmentSchemaSha256}\`), against the pin of ${input.pin.date} in \`vendor/railway/pin.json\`. Until the pin bump the gate denies every field, argument and patch member the vendored copies lack. Each entry names where it lands after the bump, by \`mutation-actions.ts\`, \`secrets.ts\` and \`patch.ts\` as they are now.`,
    "",
    sections.map(([title, s]) => `${title}: ${counts(s)}.`).join(" "),
    "",
    ...sections.flatMap(([title, s]) => (s.lines.length === 0 ? [] : [`### ${title}`, "", ...s.lines])),
    "### Checks of `decisions.test.ts` on the live model",
    "",
    ...(failing.length === 0 ? ["All pass."] : ["These fail until the pin bump decides them:", "", ...failing]),
    "",
  ].join("\n")
}

// ---------------------------------------------------------------- main

const main = async (): Promise<void> => {
  if (Bun.argv.includes("--diff")) {
    const reportPath = argument("--report")
    if (reportPath === undefined) throw new Error("--diff needs --report <path>")
    const [answer, environmentSchema] = await Promise.all([introspect(), fetchEnvironmentSchema()])
    const live = liveModel(answer, environmentSchema, railwayModel.patchMembers)
    const report = upkeepReport({ pin: railwayModel.schema, pinned: { schema: buildSchema(railwayModel.sdl), patchMembers: railwayModel.patchMembers }, live })
    if (report === undefined) {
      console.log(`the live Railway schema changes nothing the gate reads since the pin of ${railwayModel.schema.date}`)
      return
    }
    await Bun.write(reportPath, report)
    console.log(`wrote ${reportPath}`)
    return
  }

  const cli = argument("--cli")
  if (cli !== undefined) {
    const release = argument("--release")
    const commit = argument("--commit")
    if (release === undefined || !/^v\d+\.\d+\.\d+$/.test(release) || commit === undefined || !/^[0-9a-f]{40}$/.test(commit)) {
      throw new Error("--cli needs --release vX.Y.Z and --commit with the full commit")
    }
    await vendorCli(cli, release, commit)
    return
  }

  const vendor = argument("--vendor")
  if (Bun.argv.includes("--introspect") || vendor !== undefined) {
    const envPath = argument("--environment-schema")
    const date = vendor === undefined ? new Date().toISOString().slice(0, 10) : argument("--date")
    if (date === undefined || !isDate(date)) throw new Error("--vendor needs --date YYYY-MM-DD")
    if (vendor !== undefined && envPath === undefined) throw new Error("--vendor needs --environment-schema <path>")
    const answer: unknown = vendor === undefined ? await introspect() : JSON.parse(await Bun.file(vendor).text())
    const environmentSchema: unknown = envPath === undefined ? await fetchEnvironmentSchema() : JSON.parse(await Bun.file(envPath).text())
    const { sdl, dropped, directives, errors } = normalisedSdl(answer)
    if (errors.length > 0) throw new Error(`the normalised schema is invalid:\n${errors.join("\n")}`)
    const envText = environmentSchemaText(environmentSchema)
    patchMembersOf(environmentSchema)
    await Bun.write(schemaOut, sdl)
    await Bun.write(environmentSchemaOut, envText)
    await Bun.write(
      pinOut,
      renderPins({
        schema: { url: railwaySchemaUrl, date, sha256: sha256(sdl) },
        environmentSchema: { url: railwayEnvironmentSchemaUrl, date, sha256: sha256(envText) },
      }),
    )
    console.log(`vendored the schema of ${date}: dropped @deprecated on ${dropped.join(", ") || "nothing"}; dropped the directives ${directives.join(", ") || "none"}`)
  }

  const pinsRaw: unknown = JSON.parse(await Bun.file(pinOut).text())
  const pins: Pins = { schema: pinOf(isNode(pinsRaw) ? pinsRaw["schema"] : undefined, "schema"), environmentSchema: pinOf(isNode(pinsRaw) ? pinsRaw["environmentSchema"] : undefined, "environmentSchema") }
  const sdl = await Bun.file(schemaOut).text()
  const envText = await Bun.file(environmentSchemaOut).text()
  if (sha256(sdl) !== pins.schema.sha256) throw new Error(`${schemaOut} does not match its pin`)
  if (sha256(envText) !== pins.environmentSchema.sha256) throw new Error(`${environmentSchemaOut} does not match its pin`)
  if (!sdl.endsWith("\n")) throw new Error(`${schemaOut} does not end in a line break`)
  const patchMembers: ReadonlyArray<PatchMember> = patchMembersOf(JSON.parse(envText))
  await Bun.write(modelsOut, renderModels({ schema: pins.schema, environmentSchema: pins.environmentSchema, sdl, patchMembers }))
  console.log(`wrote ${modelsOut}: the schema of ${pins.schema.date}, ${patchMembers.length} patch members`)
}

// Run as a script, not when a test imports the report.
if (import.meta.main === true) await main()
