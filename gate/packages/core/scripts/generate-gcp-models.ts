/**
 * Regenerates the Google Cloud gate's model data (`docs/design/google-cloud.md`
 * §4.1): `src/gcp/models.gen.ts`, per method its id, HTTP method, path
 * template, media paths, request members, whether the request names a
 * service account, and the credential markers its response holds.
 *
 *   bun run --filter @scro/core generate:gcp-models
 *       Regenerate from the vendored copies in `vendor/gcp/`. Byte-identical
 *       to the committed file.
 *   bun run --filter @scro/core generate:gcp-models --vendor <dir>
 *       First trim the discovery documents in <dir>, `{api}.{version}.json`
 *       as Google serves them, into `vendor/gcp/`, then regenerate.
 *
 * A vendored copy keeps only what the generator reads: the header, each
 * method flattened out of `resources` with its path parameters' patterns,
 * and of the schemas the members that lead to a marker of `model.ts`, plus
 * every top-level member of a request schema. Each copy's `revision` is the
 * pin. A new pin makes `src/gcp/decisions.test.ts` fail until every new
 * method is decided.
 */
import type { GcpApi, GcpDocument, GcpDocumentName, GcpMediaPath, GcpMethod } from "../src/gcp/model"
import { gcpDocumentNames, responseMarkers, serviceAccountMembers } from "../src/gcp/model"

declare const Bun: {
  readonly argv: ReadonlyArray<string>
  write(path: string, data: string): Promise<number>
  file(path: string): { text(): Promise<string>; exists(): Promise<boolean> }
}
declare const console: { log(message: string): void }

const vendorDir = "vendor/gcp"
const modelsOut = "src/gcp/models.gen.ts"

type Node = Readonly<Record<string, unknown>>

const isNode = (u: unknown): u is Node => typeof u === "object" && u !== null && !Array.isArray(u)
const node = (u: unknown): Node => (isNode(u) ? u : {})
const text = (u: unknown): string | undefined => (typeof u === "string" ? u : undefined)
const required = (u: unknown, what: string): string => {
  const t = text(u)
  if (t === undefined) throw new Error(`${what} is not a string`)
  return t
}
const entries = (u: unknown): ReadonlyArray<readonly [string, unknown]> => Object.entries(node(u)).toSorted(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))

const apiOf = (name: string): GcpApi => {
  const api = name.split(".", 1)[0]
  if (api === "aiplatform" || api === "speech" || api === "storage" || api === "iam" || api === "cloudresourcemanager") return api
  throw new Error(`${name}: not an API of the Google host table`)
}

// ---------------------------------------------------------------- trimming

const markerNames: ReadonlySet<string> = new Set([...responseMarkers, ...serviceAccountMembers])

/** Every method of a document, depth first through `resources`. */
const allMethods = (doc: Node): ReadonlyArray<Node> => {
  const out: Array<Node> = []
  const visit = (r: Node) => {
    for (const [, m] of entries(r["methods"])) out.push(node(m))
    for (const [, c] of entries(r["resources"])) visit(node(c))
  }
  visit(doc)
  return out
}

/** The schemas whose members reach a marker name, as a fixpoint over `$ref`s. */
const reachingSchemas = (schemas: Node): ReadonlySet<string> => {
  const reach = new Set<string>()
  const reaches = (n: Node): boolean => {
    const ref = text(n["$ref"])
    if (ref !== undefined) return reach.has(ref)
    if (isNode(n["items"]) && reaches(n["items"])) return true
    if (isNode(n["additionalProperties"]) && reaches(n["additionalProperties"])) return true
    return entries(n["properties"]).some(([name, p]) => markerNames.has(name) || reaches(node(p)))
  }
  for (let changed = true; changed; ) {
    changed = false
    for (const [id, s] of entries(schemas)) {
      if (!reach.has(id) && reaches(node(s))) {
        reach.add(id)
        changed = true
      }
    }
  }
  return reach
}

/** A schema node with only the members that lead to a marker; with `allMembers`, every top-level member too. */
const trimNode = (n: Node, reach: ReadonlySet<string>, allMembers: boolean): Node => {
  const ref = text(n["$ref"])
  if (ref !== undefined) return { $ref: ref }
  const leads = (p: Node): boolean => {
    const r = text(p["$ref"])
    if (r !== undefined) return reach.has(r)
    return Object.keys(trimNode(p, reach, false)).length > 0
  }
  const out: Record<string, unknown> = {}
  if (isNode(n["items"]) && leads(n["items"])) out["items"] = trimNode(n["items"], reach, false)
  if (isNode(n["additionalProperties"]) && leads(n["additionalProperties"])) {
    out["additionalProperties"] = trimNode(n["additionalProperties"], reach, false)
  }
  const properties: Record<string, unknown> = {}
  for (const [name, p] of entries(n["properties"])) {
    const keep = markerNames.has(name) || leads(node(p))
    if (keep || allMembers) properties[name] = keep ? trimNode(node(p), reach, false) : {}
  }
  if (Object.keys(properties).length > 0 || allMembers) out["properties"] = properties
  return out
}

/** The vendored copy of a full discovery document. */
const trimDocument = (doc: Node): Node => {
  const schemas = node(doc["schemas"])
  const reach = reachingSchemas(schemas)
  const methods = allMethods(doc)
  const requestRoots = new Set(methods.flatMap((m) => text(node(m["request"])["$ref"]) ?? []))
  const trimmedSchemas: Record<string, unknown> = {}
  for (const [id, s] of entries(schemas)) {
    const trimmed = trimNode(node(s), reach, requestRoots.has(id))
    if (reach.has(id) || requestRoots.has(id)) trimmedSchemas[id] = trimmed
  }
  const trimmedMethods = methods
    .map((m) => {
      const params: Record<string, string | null> = {}
      for (const [name, p] of entries(m["parameters"])) if (node(p)["location"] === "path") params[name] = text(node(p)["pattern"]) ?? null
      const protocols = node(node(m["mediaUpload"])["protocols"])
      const upload: Record<string, string> = {}
      for (const kind of ["simple", "resumable"]) {
        const path = text(node(protocols[kind])["path"])
        if (path !== undefined) upload[kind] = path
      }
      const request = text(node(m["request"])["$ref"])
      const response = text(node(m["response"])["$ref"])
      const flatPath = text(m["flatPath"])
      // The path only where there is no flatPath, and the patterns only where a media path needs flattening.
      return {
        id: required(m["id"], "a method id"),
        httpMethod: required(m["httpMethod"], "an httpMethod"),
        ...(flatPath === undefined ? { path: required(m["path"], "a method path") } : { flatPath }),
        ...(Object.keys(upload).length === 0 ? {} : { parameters: params }),
        ...(request === undefined ? {} : { request }),
        ...(response === undefined ? {} : { response }),
        ...(Object.keys(upload).length === 0 ? {} : { mediaUpload: upload }),
        ...(m["useMediaDownloadService"] === true ? { useMediaDownloadService: true } : {}),
      }
    })
    .toSorted((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
  return {
    name: required(doc["name"], "name"),
    version: required(doc["version"], "version"),
    revision: required(doc["revision"], "revision"),
    rootUrl: required(doc["rootUrl"], "rootUrl"),
    servicePath: required(doc["servicePath"], "servicePath"),
    methods: trimmedMethods,
    schemas: trimmedSchemas,
  }
}

// ---------------------------------------------------------------- the model data

/** A `{+name}` parameter's pattern as flat path segments, as `flatPath` writes them: `projects/{projectsId}/…`. */
const flatPattern = (pattern: string | null, what: string): string => {
  // `[^/]+` holds a `/`, so it is one segment before the pattern splits.
  const parts = pattern === null ? undefined : /^\^(.*)\$$/.exec(pattern)?.[1]?.replaceAll("[^/]+", "\u0000").split("/")
  if (parts === undefined) throw new Error(`${what}: no flat pattern`)
  return parts
    .map((part, i) => {
      if (/^[A-Za-z0-9_.-]+$/.test(part)) return part
      const before = parts[i - 1]
      if (part === "\u0000" && before !== undefined && /^[A-Za-z0-9_.-]+$/.test(before)) return `{${before}Id}`
      throw new Error(`${what}: pattern ${pattern} is not flat`)
    })
    .join("/")
}

/** A media path with each `{+name}` flattened through its parameter's pattern. */
const flatMediaPath = (path: string, params: Node, what: string): string =>
  path.replace(/\{\+([A-Za-z0-9_]+)\}/g, (_, name: string) => flatPattern(text(params[name]) ?? null, `${what} {+${name}}`))

/** Each `{schema}.{member}` under `root` whose member name is in `names`, at any depth. */
const membersNamed = (schemas: Node, root: string, names: ReadonlyArray<string>): ReadonlyArray<string> => {
  const found = new Set<string>()
  const seen = new Set<string>()
  const walk = (n: Node, owner: string): void => {
    const ref = text(n["$ref"])
    if (ref !== undefined) {
      if (seen.has(ref)) return
      seen.add(ref)
      walk(node(schemas[ref]), ref)
      return
    }
    if (isNode(n["items"])) walk(n["items"], owner)
    if (isNode(n["additionalProperties"])) walk(n["additionalProperties"], owner)
    for (const [name, p] of entries(n["properties"])) {
      if (names.includes(name)) found.add(`${owner}.${name}`)
      walk(node(p), owner)
    }
  }
  walk({ $ref: root }, root)
  return [...found].sort()
}

/** Each `mediaUpload.protocols` member, and the media path kind it serves. */
const uploadKinds: ReadonlyArray<readonly [string, GcpMediaPath["kind"]]> = [
  ["simple", "upload"],
  ["resumable", "resumable"],
]

const modelOf = (name: GcpDocumentName, doc: Node): GcpDocument => {
  const schemas = node(doc["schemas"])
  const servicePath = `/${required(doc["servicePath"], "servicePath")}`
  const methods = (Array.isArray(doc["methods"]) ? doc["methods"] : []).map((raw): GcpMethod => {
    const m = node(raw)
    const id = required(m["id"], "a method id")
    const params = node(m["parameters"])
    const template = `${servicePath}${text(m["flatPath"]) ?? required(m["path"], `${id} path`)}`
    if (template.includes("{+")) throw new Error(`${id}: ${template} has a multi-segment parameter`)
    const upload = node(m["mediaUpload"])
    const media: Array<GcpMediaPath> = []
    for (const [key, kind] of uploadKinds) {
      const path = text(upload[key])
      if (path !== undefined) media.push({ kind, template: flatMediaPath(path, params, id) })
    }
    if (m["useMediaDownloadService"] === true) media.push({ kind: "download", template: `/download${template}` })
    const request = text(m["request"])
    const response = text(m["response"])
    const members = request === undefined ? undefined : entries(node(schemas[request])["properties"]).map(([k]) => k)
    const markers = response === undefined ? [] : membersNamed(schemas, response, responseMarkers)
    const accounts = request === undefined ? [] : membersNamed(schemas, request, serviceAccountMembers)
    return {
      id,
      httpMethod: required(m["httpMethod"], `${id} httpMethod`),
      template,
      ...(media.length === 0 ? {} : { media }),
      ...(members === undefined ? {} : { requestMembers: members }),
      ...(accounts.length === 0 ? {} : { serviceAccountMembers: true }),
      ...(markers.length === 0 ? {} : { responseMarkers: markers }),
    }
  })
  return {
    name,
    api: apiOf(name),
    version: required(doc["version"], "version"),
    revision: required(doc["revision"], "revision"),
    methods,
  }
}

const renderModels = (docs: ReadonlyArray<GcpDocument>): string => {
  const lines = [
    "// Generated by scripts/generate-gcp-models.ts from the discovery documents in vendor/gcp/.",
    "// Do not edit. Regenerate with `bun run --filter @scro/core generate:gcp-models`.",
    "",
    'import type { GcpDocument } from "./model"',
    "",
    "export const gcpDocuments: ReadonlyArray<GcpDocument> = [",
  ]
  for (const { methods, ...head } of docs) {
    lines.push("  {")
    for (const [k, v] of Object.entries(head)) lines.push(`    ${JSON.stringify(k)}: ${JSON.stringify(v)},`)
    lines.push('    "methods": [')
    for (const m of methods) lines.push(`      ${JSON.stringify(m)},`)
    lines.push("    ],")
    lines.push("  },")
  }
  lines.push("]", "")
  return lines.join("\n")
}

/** A vendored copy as JSON: the header pretty, one line per method and per schema, so a pin bump diffs by method. */
const vendoredJson = (doc: Node): string => {
  const lines = ["{"]
  for (const [k, v] of Object.entries(doc)) {
    if (k === "methods" && Array.isArray(v)) {
      lines.push(`  "methods": [`, v.map((m) => `    ${JSON.stringify(m)}`).join(",\n"), "  ],")
    } else if (k === "schemas") {
      lines.push(`  "schemas": {`, entries(v).map(([id, schema]) => `    ${JSON.stringify(id)}: ${JSON.stringify(schema)}`).join(",\n"), "  }")
    } else lines.push(`  ${JSON.stringify(k)}: ${JSON.stringify(v)},`)
  }
  lines.push("}", "")
  return lines.join("\n")
}

const main = async (): Promise<void> => {
  const at = Bun.argv.indexOf("--vendor")
  const source = at < 0 ? undefined : Bun.argv[at + 1]
  if (at >= 0 && source === undefined) throw new Error("--vendor needs the directory of the full discovery documents")
  if (source !== undefined) {
    let vendored = 0
    for (const name of gcpDocumentNames) {
      const file = Bun.file(`${source}/${name}.json`)
      if (!(await file.exists())) continue
      const full: unknown = JSON.parse(await file.text())
      await Bun.write(`${vendorDir}/${name}.json`, vendoredJson(trimDocument(node(full))))
      vendored += 1
    }
    if (vendored === 0) throw new Error(`no discovery documents found in ${source}`)
  }
  const docs: Array<GcpDocument> = []
  for (const name of gcpDocumentNames) {
    const vendored: unknown = JSON.parse(await Bun.file(`${vendorDir}/${name}.json`).text())
    docs.push(modelOf(name, node(vendored)))
  }
  await Bun.write(modelsOut, renderModels(docs))
  console.log(`wrote ${modelsOut}: ${docs.map((d) => `${d.name}@${d.revision} ${d.methods.length}`).join(", ")}`)
}

await main()
