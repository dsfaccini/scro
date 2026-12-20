/**
 * Regenerates the Fly gate's model data (`docs/design/fly.md` §6.1):
 * `src/fly/models.gen.ts`, the normalised SDL of Fly's GraphQL schema and the
 * Machines API's operations trimmed from its OpenAPI, each pinned by date and
 * SHA-256 in `vendor/fly/pin.json`.
 *
 *   bun run --filter @scro/core generate:fly-models
 *       Regenerate from the vendored copies in `vendor/fly/`. Throws when a
 *       copy's hash is not its pin's. Byte-identical to the committed file.
 *   bun run --filter @scro/core generate:fly-models --introspect
 *       First introspect `https://api.fly.io/graphql` with no token and fetch
 *       the Machines OpenAPI, vendor both with today's date, then regenerate.
 *   bun run --filter @scro/core generate:fly-models --flyctl <flyctl> --fly-go <fly-go> --release <vX.Y.Z> --commit <sha>
 *       Vendor the GraphQL documents a flyctl checkout and its `fly-go` send,
 *       into `vendor/fly/flyctl-documents.json`, for `decisions.test.ts`.
 *   bun run --filter @scro/core generate:fly-models --diff --report <path>
 *       The weekly model job's diff (`.github/workflows/fly-models.md`):
 *       introspect and fetch as `--introspect` does, vendor nothing, and write
 *       a Markdown report to <path> when the live schema or Machines API
 *       differs from the pin in what the gate reads. Writes no file when
 *       nothing differs.
 *
 * The SDL is normalised as the Railway generator's (R§16): only the
 * specified directives, `@deprecated` dropped where graphql-js 17 refuses it,
 * the schema sorted, `validateSchema` empty. The OpenAPI is trimmed to one
 * line per operation, sorted by template and method, so a pin bump diffs by
 * operation.
 */
import {
  buildClientSchema,
  buildSchema,
  getNamedType,
  type GraphQLField,
  getIntrospectionQuery,
  GraphQLSchema,
  type IntrospectionQuery,
  isInterfaceType,
  isObjectType,
  lexicographicSortSchema,
  parse,
  print,
  printSchema,
  specifiedDirectives,
  validateSchema,
  visit,
} from "graphql"
import { type FlyMethod, flyMethods, type FlyModel, type FlyOperation, type FlyPin, flyGraphqlUrl, flyMachinesSpecUrl, flySecretFieldPattern, flySecretMemberNames } from "../src/fly/model"
import { machinesRows, mutationRows, reviewedFields, reviewedSecretAnswers, secretFields } from "../src/fly/operation-actions"

declare const fetch: (
  url: string,
  init?: { readonly method?: string; readonly headers?: Readonly<Record<string, string>>; readonly body?: string },
) => Promise<{ readonly ok: boolean; readonly status: number; text(): Promise<string> }>
declare const Bun: {
  write(path: string, data: string): Promise<number>
  file(path: string): { text(): Promise<string> }
  readonly argv: ReadonlyArray<string>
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

const vendorDir = "vendor/fly"
const schemaOut = `${vendorDir}/schema.graphql`
const machinesOut = `${vendorDir}/machines.json`
const pinOut = `${vendorDir}/pin.json`
const documentsOut = `${vendorDir}/flyctl-documents.json`
const modelsOut = "src/fly/models.gen.ts"

type Node = Readonly<Record<string, unknown>>
const isNode = (u: unknown): u is Node => typeof u === "object" && u !== null && !Array.isArray(u)
const text = (u: unknown): string | undefined => (typeof u === "string" ? u : undefined)
const isDate = (s: string): boolean => /^\d{4}-\d{2}-\d{2}$/.test(s)

const sha256 = (data: string): string => {
  const h = new Bun.CryptoHasher("sha256")
  h.update(data)
  return h.digest("hex")
}

// ---------------------------------------------------------------- the schema

const introspectionQuery = getIntrospectionQuery({
  descriptions: true,
  specifiedByUrl: true,
  directiveIsRepeatable: true,
  schemaDescription: true,
  inputValueDeprecation: true,
  oneOf: true,
})

/** The fields to drop `@deprecated` from: an implementation field whose interface field is not deprecated. */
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

const isIntrospection = (u: unknown): u is IntrospectionQuery => {
  if (!isNode(u)) return false
  const schema = u["__schema"]
  return isNode(schema) && isNode(schema["queryType"]) && Array.isArray(schema["types"]) && Array.isArray(schema["directives"])
}

const normalisedSdl = (answer: unknown): { readonly sdl: string; readonly errors: ReadonlyArray<string> } => {
  const data = isNode(answer) && isNode(answer["data"]) ? answer["data"] : answer
  if (!isIntrospection(data)) throw new Error("not an introspection answer with its directives")
  const client = buildClientSchema(data, { assumeValid: true })
  const specified = new GraphQLSchema({ ...client.toConfig(), directives: specifiedDirectives, assumeValid: true })
  const drop = deprecationsToDrop(specified)
  let parent = ""
  const edited = visit(parse(printSchema(lexicographicSortSchema(specified))), {
    ObjectTypeDefinition: { enter: (n) => void (parent = n.name.value) },
    InterfaceTypeDefinition: { enter: (n) => void (parent = n.name.value) },
    FieldDefinition: (n) =>
      drop.has(`${parent}.${n.name.value}`) ? { ...n, directives: (n.directives ?? []).filter((d) => d.name.value !== "deprecated") } : undefined,
  })
  const sdl = `${print(edited)}\n`
  return { sdl, errors: validateSchema(buildSchema(sdl)).map((e) => e.message) }
}

const introspect = async (): Promise<unknown> => {
  const response = await fetch(flyGraphqlUrl, {
    method: "POST",
    headers: { "content-type": "application/json", "user-agent": "scro-fly-models" },
    body: JSON.stringify({ query: introspectionQuery }),
  })
  if (!response.ok) throw new Error(`${flyGraphqlUrl}: HTTP ${response.status}`)
  const answer: unknown = JSON.parse(await response.text())
  if (isNode(answer) && Array.isArray(answer["errors"]) && answer["errors"].length > 0) throw new Error(`${flyGraphqlUrl}: ${JSON.stringify(answer["errors"])}`)
  return answer
}

// ---------------------------------------------------------------- the Machines OpenAPI

const isMethod = (m: string): m is FlyMethod => flyMethods.some((x) => x === m)

/** A schema with its `$ref` followed, within the document. */
const deref = (u: unknown, doc: Node, depth = 0): Node | undefined => {
  if (!isNode(u) || depth > 32) return undefined
  const ref = text(u["$ref"])
  if (ref === undefined) return u
  if (!ref.startsWith("#/")) throw new Error(`a $ref outside the document: ${ref}`)
  let target: unknown = doc
  for (const part of ref.slice(2).split("/")) target = isNode(target) ? target[part] : undefined
  return deref(target, doc, depth + 1)
}

/** The sweep (§6.2): each member of a 2xx answer that holds a credential or a secret's plaintext. */
const secretMembers = (schema: unknown, doc: Node, at: string, parent: string, seen: ReadonlySet<string>, out: Set<string>): void => {
  const ref = isNode(schema) ? text(schema["$ref"]) : undefined
  if (ref !== undefined && seen.has(ref)) return
  const nextSeen = ref === undefined ? seen : new Set([...seen, ref])
  const s = deref(schema, doc)
  if (s === undefined) return
  const named = ref?.split("/").at(-1) ?? ""
  for (const key of ["allOf", "anyOf", "oneOf"]) {
    const branches = s[key]
    if (Array.isArray(branches)) for (const b of branches) secretMembers(b, doc, at, parent, nextSeen, out)
  }
  if (s["type"] === "string" && at === "") out.add(".")
  const items = s["items"]
  if (items !== undefined) secretMembers(items, doc, `${at}[]`, parent, nextSeen, out)
  const properties = s["properties"]
  if (!isNode(properties)) return
  for (const [name, member] of Object.entries(properties)) {
    const m = deref(member, doc)
    if (m?.["writeOnly"] === true) continue
    const path = `${at}.${name}`
    const plaintext = name === "value" && (named === "AppSecret" || parent === "secrets")
    if (flySecretMemberNames.has(name) || plaintext) out.add(path)
    secretMembers(member, doc, path, name, nextSeen, out)
  }
}

const sortedNames = (xs: Iterable<string>): ReadonlyArray<string> => [...new Set(xs)].toSorted()

const trimMachines = (doc: unknown): ReadonlyArray<FlyOperation> => {
  if (!isNode(doc) || !isNode(doc["paths"])) throw new Error("not an OpenAPI document")
  const out: Array<FlyOperation> = []
  for (const [template, item] of Object.entries(doc["paths"])) {
    if (!isNode(item)) continue
    for (const [lower, op] of Object.entries(item)) {
      const method = lower.toUpperCase()
      if (!isMethod(method) || !isNode(op)) continue
      const id = text(op["operationId"])
      if (id === undefined) throw new Error(`${method} ${template} has no operationId`)
      const params = [...(Array.isArray(item["parameters"]) ? item["parameters"] : []), ...(Array.isArray(op["parameters"]) ? op["parameters"] : [])].flatMap((p) => {
        const q = deref(p, doc)
        return q === undefined ? [] : [q]
      })
      const named = (where: string) => sortedNames(params.filter((p) => p["in"] === where).flatMap((p) => (typeof p["name"] === "string" ? [p["name"]] : [])))
      const query = named("query")
      const headers = named("header").map((h) => h.toLowerCase())
      const body = deref(op["requestBody"], doc)
      const content = isNode(body?.["content"]) ? body["content"] : undefined
      const json = content === undefined ? undefined : deref(content["application/json"], doc)
      const bodySchema = json === undefined ? undefined : deref(json["schema"], doc)
      const requestMembers = content === undefined ? undefined : sortedNames(isNode(bodySchema?.["properties"]) ? Object.keys(bodySchema["properties"]) : [])
      const secrets = new Set<string>()
      if (isNode(op["responses"])) {
        for (const [code, response] of Object.entries(op["responses"])) {
          if (!code.startsWith("2")) continue
          const r = deref(response, doc)
          const types = isNode(r?.["content"]) ? r["content"] : {}
          for (const t of Object.values(types)) if (isNode(t)) secretMembers(t["schema"], doc, "", "", new Set(), secrets)
        }
      }
      out.push({
        id,
        method,
        template,
        ...(query.length > 0 ? { query } : {}),
        ...(headers.length > 0 ? { headers } : {}),
        ...(requestMembers === undefined ? {} : { requestMembers }),
        ...(secrets.size > 0 ? { secretMembers: sortedNames(secrets) } : {}),
      })
    }
  }
  const ids = new Set(out.map((o) => o.id))
  if (ids.size !== out.length) throw new Error("the OpenAPI repeats an operationId")
  return out.toSorted((a, b) => (a.template === b.template ? a.method.localeCompare(b.method) : a.template.localeCompare(b.template)))
}

const machinesText = (operations: ReadonlyArray<FlyOperation>): string => `[\n${operations.map((o) => `  ${JSON.stringify(o)}`).join(",\n")}\n]\n`

// ---------------------------------------------------------------- flyctl's documents

/**
 * The executable documents flyctl sends: `gql/genqclient.graphql`, and each
 * Go raw string in flyctl and `fly-go` that parses as one, skipping tests and
 * generated code. Reads the checkouts as data and runs nothing in them.
 */
const vendorDocuments = async (flyctl: string, flyGo: string, release: string, commit: string): Promise<void> => {
  const documents: Record<string, string> = {}
  documents["flyctl/gql/genqclient.graphql"] = await Bun.file(`${flyctl}/gql/genqclient.graphql`).text()
  for (const { name, root } of [
    { name: "flyctl", root: flyctl },
    { name: "fly-go", root: flyGo },
  ]) {
    for (const path of [...new Bun.Glob("**/*.go").scanSync({ cwd: root })].toSorted()) {
      if (path.endsWith("_test.go") || path.includes("generated")) continue
      const source = await Bun.file(`${root}/${path}`).text()
      let i = 0
      for (const m of source.matchAll(/`\s*((?:query|mutation|fragment)\b[\s\S]*?)`/g)) {
        const body = (m[1] ?? "").trim()
        try {
          parse(body)
        } catch {
          continue
        }
        documents[`${name}/${path}#${i++}`] = body
      }
    }
  }
  await Bun.write(documentsOut, `${JSON.stringify({ release, commit, documents }, null, 2)}\n`)
  console.log(`wrote ${documentsOut}: ${Object.keys(documents).length} documents of flyctl ${release}`)
}

// ---------------------------------------------------------------- the weekly diff

/** A root field's signature: its arguments and its type, as the SDL prints them. */
const signature = (f: GraphQLField<unknown, unknown>): string =>
  `${f.name}(${f.args.map((a) => `${a.name}: ${String(a.type)}`).join(", ")}): ${String(f.type)}`

const rootFields = (schema: GraphQLSchema, root: "query" | "mutation"): ReadonlyMap<string, string> => {
  const type = root === "query" ? schema.getQueryType() : schema.getMutationType()
  return new Map(Object.values(type?.getFields() ?? {}).map((f) => [f.name, signature(f)]))
}

/** The sweep's hits (`decisions.test.ts`): each String or ID field outside the roots whose name the secret pattern matches. */
const sweepHits = (schema: GraphQLSchema): ReadonlySet<string> => {
  const hits = new Set<string>()
  const roots = new Set([schema.getQueryType()?.name, schema.getMutationType()?.name])
  for (const t of Object.values(schema.getTypeMap())) {
    if (!isObjectType(t) || t.name.startsWith("__") || roots.has(t.name)) continue
    for (const f of Object.values(t.getFields())) {
      const n = getNamedType(f.type).name
      if (flySecretFieldPattern.test(f.name) && (n === "String" || n === "ID")) hits.add(`${t.name}.${f.name}`)
    }
  }
  return hits
}

interface Changes {
  readonly added: ReadonlyArray<string>
  readonly removed: ReadonlyArray<string>
  readonly changed: ReadonlyArray<string>
}

const compare = (pinned: ReadonlyMap<string, string>, live: ReadonlyMap<string, string>): Changes => ({
  added: [...live.keys()].filter((k) => !pinned.has(k)).toSorted(),
  removed: [...pinned.keys()].filter((k) => !live.has(k)).toSorted(),
  changed: [...live.keys()].filter((k) => pinned.has(k) && pinned.get(k) !== live.get(k)).toSorted(),
})

const empty = (c: Changes) => c.added.length + c.removed.length + c.changed.length === 0

/** Where a Machines API operation lands now: its row's action, or none. */
const machinesLanding = (id: string): string => {
  const row = machinesRows[id]
  return row === undefined ? "no row: `decisions.test.ts` fails until `machinesRows` names it" : `\`${row.action}\`${row.split === undefined ? "" : ` (split ${row.split})`}`
}

/** Where a mutation lands now: its row's action, or none. */
const mutationLanding = (field: string): string => {
  const row = mutationRows[field]
  return row === undefined ? "no row: `decisions.test.ts` fails until `mutationRows` names it" : `\`${row}\``
}

const section = (title: string, c: Changes, line: (kind: "new" | "removed" | "changed", key: string) => string): ReadonlyArray<string> =>
  empty(c)
    ? []
    : [
        `### ${title}: ${c.added.length} new, ${c.changed.length} changed, ${c.removed.length} removed`,
        "",
        ...c.added.map((k) => line("new", k)),
        ...c.changed.map((k) => line("changed", k)),
        ...c.removed.map((k) => line("removed", k)),
        "",
      ]

/**
 * The weekly model job's report, or `undefined` when the live models change
 * nothing the gate reads: the Machines API operations, the mutations, the
 * queries and the sweep's hits, each new, changed or removed one with where
 * it lands now.
 */
const upkeepReport = (input: {
  readonly pins: Pins
  readonly pinned: { readonly schema: GraphQLSchema; readonly operations: ReadonlyArray<FlyOperation> }
  readonly live: { readonly schema: GraphQLSchema; readonly operations: ReadonlyArray<FlyOperation>; readonly schemaSha256: string; readonly machinesSha256: string }
}): string | undefined => {
  const { pins, pinned, live } = input
  const ops = (list: ReadonlyArray<FlyOperation>) => new Map(list.map((o) => [o.id, JSON.stringify(o)]))
  const machines = compare(ops(pinned.operations), ops(live.operations))
  const mutations = compare(rootFields(pinned.schema, "mutation"), rootFields(live.schema, "mutation"))
  const queries = compare(rootFields(pinned.schema, "query"), rootFields(live.schema, "query"))
  const liveHits = sweepHits(live.schema)
  const pinnedHits = sweepHits(pinned.schema)
  const unplaced = [...liveHits].filter((h) => !secretFields.has(h) && !Object.hasOwn(reviewedFields, h)).toSorted()
  const goneHits = [...pinnedHits].filter((h) => !liveHits.has(h)).toSorted()
  const newSecretAnswers = live.operations
    .filter((o) => (o.secretMembers ?? []).length > 0)
    .filter((o) => {
      const row = machinesRows[o.id]
      return !(row?.action === "secret.read" || row?.action === "credential.mint" || row?.split === "show-secrets" || Object.hasOwn(reviewedSecretAnswers, o.id))
    })
  if (empty(machines) && empty(mutations) && empty(queries) && unplaced.length === 0 && goneHits.length === 0 && newSecretAnswers.length === 0) return undefined
  const liveOp = new Map(live.operations.map((o) => [o.id, o]))
  const pinnedOp = new Map(pinned.operations.map((o) => [o.id, o]))
  const liveMutations = rootFields(live.schema, "mutation")
  const pinnedMutations = rootFields(pinned.schema, "mutation")
  const liveQueries = rootFields(live.schema, "query")
  const pinnedQueries = rootFields(pinned.schema, "query")
  const op = (o: FlyOperation | undefined) => (o === undefined ? "" : `\`${o.method} ${o.template}\``)
  return [
    `## Fly models: pin ${pins.schema.date} to schema ${live.schemaSha256.slice(0, 8)}, Machines API ${live.machinesSha256.slice(0, 8)}`,
    "",
    `Written by \`gate/packages/core/scripts/generate-fly-models.ts --diff\` from the live schema of \`${flyGraphqlUrl}\`, introspected with no token and normalised as the vendored copy is, and the live \`${flyMachinesSpecUrl}\`, trimmed as \`vendor/fly/machines.json\` is, against the pin of ${pins.schema.date} in \`vendor/fly/pin.json\`. Until the pin bump the gate refuses every field and argument the vendored schema lacks, and reads every Machines API route by the vendored operations. Each entry names where it lands after the bump, by \`operation-actions.ts\` as it is now.`,
    "",
    ...section("Machines API operations", machines, (kind, id) =>
      kind === "removed"
        ? `- removed \`${id}\` ${op(pinnedOp.get(id))}: its row in \`machinesRows\` names no operation, and \`decisions.test.ts\` fails`
        : `- ${kind} \`${id}\` ${op(liveOp.get(id))}: ${machinesLanding(id)}${kind === "changed" ? `\n  - was \`${JSON.stringify(pinnedOp.get(id))}\`\n  - now \`${JSON.stringify(liveOp.get(id))}\`` : ""}`,
    ),
    ...section("Mutations", mutations, (kind, f) =>
      kind === "removed"
        ? `- removed \`${pinnedMutations.get(f) ?? f}\`: its row in \`mutationRows\` names no mutation, and \`decisions.test.ts\` fails`
        : `- ${kind} \`${liveMutations.get(f) ?? f}\`: ${mutationLanding(f)}${kind === "changed" ? `\n  - was \`${pinnedMutations.get(f) ?? ""}\`` : ""}`,
    ),
    ...section("Queries", queries, (kind, f) =>
      kind === "removed"
        ? `- removed \`${pinnedQueries.get(f) ?? f}\``
        : `- ${kind} \`${liveQueries.get(f) ?? f}\`: \`read\`, or \`secret.read\` where its selection reaches a secret field${kind === "changed" ? `\n  - was \`${pinnedQueries.get(f) ?? ""}\`` : ""}`,
    ),
    ...(unplaced.length === 0
      ? []
      : [`### Sweep hits placed nowhere: ${unplaced.length}`, "", ...unplaced.map((h) => `- \`${h}\`: neither in \`secretFields\` nor in \`reviewedFields\`; \`decisions.test.ts\` fails`), ""]),
    ...(goneHits.length === 0 ? [] : [`### Sweep hits gone: ${goneHits.length}`, "", ...goneHits.map((h) => `- \`${h}\`: listed, but no longer in the schema`), ""]),
    ...(newSecretAnswers.length === 0
      ? []
      : [
          `### Machines API answers the sweep flags off a secret row: ${newSecretAnswers.length}`,
          "",
          ...newSecretAnswers.map((o) => `- \`${o.id}\` answers ${(o.secretMembers ?? []).map((m) => `\`${m}\``).join(", ")}: ${machinesLanding(o.id)}`),
          "",
        ]),
  ].join("\n")
}

/** The live schema and Machines API, normalised and trimmed as the vendored copies are. */
const fetchLive = async (): Promise<{ readonly sdl: string; readonly machines: string }> => {
  const { sdl, errors } = normalisedSdl(await introspect())
  if (errors.length > 0) throw new Error(`the normalised schema is invalid:\n${errors.join("\n")}`)
  const response = await fetch(flyMachinesSpecUrl, { headers: { "user-agent": "scro-fly-models" } })
  if (!response.ok) throw new Error(`${flyMachinesSpecUrl}: HTTP ${response.status}`)
  return { sdl, machines: machinesText(trimMachines(JSON.parse(await response.text()))) }
}

// ---------------------------------------------------------------- the pin and models.gen.ts

interface Pins {
  readonly schema: FlyPin
  readonly machines: FlyPin
}

const pinOf = (u: unknown, what: string): FlyPin => {
  const url = isNode(u) ? text(u["url"]) : undefined
  const date = isNode(u) ? text(u["date"]) : undefined
  const hash = isNode(u) ? text(u["sha256"]) : undefined
  if (url === undefined || date === undefined || hash === undefined || !isDate(date) || !/^[0-9a-f]{64}$/.test(hash)) throw new Error(`${pinOut}: ${what} is not a pin`)
  return { url, date, sha256: hash }
}

const renderModels = (model: FlyModel): string =>
  [
    "// Generated by scripts/generate-fly-models.ts from vendor/fly/.",
    "// Do not edit. Regenerate with `bun run --filter @scro/core generate:fly-models`.",
    "",
    'import type { FlyModel } from "./model"',
    "",
    "export const flyModel: FlyModel = {",
    `  schema: ${JSON.stringify(model.schema)},`,
    `  machines: ${JSON.stringify(model.machines)},`,
    "  sdl: [",
    ...model.sdl
      .slice(0, -1)
      .split("\n")
      .map((line) => `    ${JSON.stringify(line)},`),
    '  ].join("\\n") + "\\n",',
    "  operations: [",
    ...model.operations.map((o) => `    ${JSON.stringify(o)},`),
    "  ],",
    "}",
    "",
  ].join("\n")

const isOperation = (u: unknown): u is FlyOperation =>
  isNode(u) && typeof u["id"] === "string" && typeof u["template"] === "string" && typeof u["method"] === "string" && isMethod(u["method"])

const readPins = async (): Promise<Pins> => {
  const raw: unknown = JSON.parse(await Bun.file(pinOut).text())
  return { schema: pinOf(isNode(raw) ? raw["schema"] : undefined, "schema"), machines: pinOf(isNode(raw) ? raw["machines"] : undefined, "machines") }
}

const parseOperations = (machines: string): ReadonlyArray<FlyOperation> => {
  const parsed: unknown = JSON.parse(machines)
  if (!Array.isArray(parsed) || !parsed.every(isOperation)) throw new Error(`${machinesOut} is not a list of operations`)
  return parsed
}

const argument = (flag: string): string | undefined => {
  const at = Bun.argv.indexOf(flag)
  if (at < 0) return undefined
  const v = Bun.argv[at + 1]
  if (v === undefined || v.startsWith("--")) throw new Error(`${flag} needs a value`)
  return v
}

const main = async (): Promise<void> => {
  const flyctl = argument("--flyctl")
  if (flyctl !== undefined) {
    const flyGo = argument("--fly-go")
    const release = argument("--release")
    const commit = argument("--commit")
    if (flyGo === undefined || release === undefined || !/^v\d+\.\d+\.\d+$/.test(release) || commit === undefined || !/^[0-9a-f]{40}$/.test(commit)) {
      throw new Error("--flyctl needs --fly-go <checkout>, --release vX.Y.Z and --commit with the full commit")
    }
    await vendorDocuments(flyctl, flyGo, release, commit)
    return
  }
  if (Bun.argv.includes("--diff")) {
    const reportPath = argument("--report")
    if (reportPath === undefined) throw new Error("--diff needs --report <path>")
    const pins = await readPins()
    const live = await fetchLive()
    const pinnedOps = parseOperations(await Bun.file(machinesOut).text())
    const report = upkeepReport({
      pins,
      pinned: { schema: buildSchema(await Bun.file(schemaOut).text()), operations: pinnedOps },
      live: { schema: buildSchema(live.sdl), operations: parseOperations(live.machines), schemaSha256: sha256(live.sdl), machinesSha256: sha256(live.machines) },
    })
    if (report === undefined) {
      console.log(`the live models change nothing the gate reads since the pin of ${pins.schema.date}`)
      return
    }
    await Bun.write(reportPath, `${report}\n`)
    console.log(`wrote ${reportPath}`)
    return
  }
  if (Bun.argv.includes("--introspect")) {
    const date = new Date().toISOString().slice(0, 10)
    const { sdl, machines } = await fetchLive()
    await Bun.write(schemaOut, sdl)
    await Bun.write(machinesOut, machines)
    const pins: Pins = {
      schema: { url: flyGraphqlUrl, date, sha256: sha256(sdl) },
      machines: { url: flyMachinesSpecUrl, date, sha256: sha256(machines) },
    }
    await Bun.write(pinOut, `${JSON.stringify(pins, null, 2)}\n`)
    console.log(`vendored the schema and the Machines API of ${date}`)
  }

  const pins = await readPins()
  const sdl = await Bun.file(schemaOut).text()
  const machines = await Bun.file(machinesOut).text()
  if (sha256(sdl) !== pins.schema.sha256) throw new Error(`${schemaOut} does not match its pin`)
  if (sha256(machines) !== pins.machines.sha256) throw new Error(`${machinesOut} does not match its pin`)
  const parsed = parseOperations(machines)
  await Bun.write(modelsOut, renderModels({ schema: pins.schema, machines: pins.machines, sdl, operations: parsed }))
  console.log(`wrote ${modelsOut}: the schema of ${pins.schema.date}, ${parsed.length} Machines API operations`)
}

if (import.meta.main === true) await main()
