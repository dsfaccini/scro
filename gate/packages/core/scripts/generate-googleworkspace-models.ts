/**
 * Regenerates the Google Workspace gate's model data:
 * `src/googleworkspace/models.gen.ts`, per method its id, HTTP method, path
 * template, upload paths, request schema and the credential markers its
 * response holds.
 *
 *   bun run --filter @scro/core generate:googleworkspace-models
 *       Regenerate from the vendored copies in `vendor/googleworkspace/`.
 *       Byte-identical to the committed file.
 *   bun run --filter @scro/core generate:googleworkspace-models --vendor <dir>
 *       First trim the discovery documents in <dir>, `{api}.{version}.json`
 *       as Google serves them, into `vendor/googleworkspace/`, then
 *       regenerate.
 *
 * Google serves the documents, with no credential, at
 * `https://gmail.googleapis.com/$discovery/rest?version=v1` and
 * `https://www.googleapis.com/discovery/v1/apis/{api}/{version}/rest`.
 *
 * A vendored copy keeps the header and one line per method, so a pin bump
 * diffs by method. A new pin makes `src/googleworkspace/decisions.test.ts`
 * fail until every new method is decided.
 */
import { responseMarkers, type WorkspaceDocument, type WorkspaceMethod, type WorkspaceUploadPath, workspaceDocumentNames } from "../src/googleworkspace/model"

declare const Bun: {
  readonly argv: ReadonlyArray<string>
  write(path: string, data: string): Promise<number>
  file(path: string): { text(): Promise<string> }
}
declare const console: { log(message: string): void }

const vendorDir = "vendor/googleworkspace"
const modelsOut = "src/googleworkspace/models.gen.ts"

type Node = Readonly<Record<string, unknown>>

const isNode = (u: unknown): u is Node => typeof u === "object" && u !== null && !Array.isArray(u)
const node = (u: unknown): Node => (isNode(u) ? u : {})
const text = (u: unknown): string | undefined => (typeof u === "string" ? u : undefined)
const required = (u: unknown, what: string): string => {
  const t = text(u)
  if (t === undefined) throw new Error(`${what} is not a string`)
  return t
}
const byName = ([a]: readonly [string, unknown], [b]: readonly [string, unknown]) => (a < b ? -1 : a > b ? 1 : 0)
const entries = (u: unknown): ReadonlyArray<readonly [string, unknown]> => Object.entries(node(u)).toSorted(byName)

/** Every method of a document, depth first through `resources`. */
const allMethods = (resource: Node): ReadonlyArray<Node> => [
  ...entries(resource["methods"]).map(([, m]) => node(m)),
  ...entries(resource["resources"]).flatMap(([, r]) => allMethods(node(r))),
]

/** Each `{schema}.{member}` under the schema `root` whose member name is a marker, at any depth. */
const markersUnder = (schemas: Node, root: string): ReadonlyArray<string> => {
  const names: ReadonlySet<string> = new Set(responseMarkers)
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
    walkIf(n["items"], owner)
    walkIf(n["additionalProperties"], owner)
    for (const [name, p] of entries(n["properties"])) {
      if (names.has(name)) found.add(`${owner}.${name}`)
      walk(node(p), owner)
    }
  }
  const walkIf = (u: unknown, owner: string): void => {
    if (isNode(u)) walk(u, owner)
  }
  walk({ $ref: root }, root)
  return [...found].sort()
}

const uploadKinds: ReadonlyArray<readonly [string, WorkspaceUploadPath["kind"]]> = [
  ["simple", "upload"],
  ["resumable", "resumable"],
]

/** The vendored copy of a full discovery document. */
const trimDocument = (doc: Node): Node => ({
  revision: required(doc["revision"], "revision"),
  rootUrl: required(doc["rootUrl"], "rootUrl"),
  methods: allMethods(doc)
    .map((m) => {
      const id = required(m["id"], "a method id")
      const path = `/${required(doc["servicePath"], "servicePath")}${text(m["flatPath"]) ?? required(m["path"], `${id} path`)}`
      if (path.includes("{+")) throw new Error(`${id}: ${path} has a multi-segment parameter`)
      const protocols = node(node(m["mediaUpload"])["protocols"])
      const uploads = uploadKinds.flatMap(([key, kind]) => {
        const template = text(node(protocols[key])["path"])
        return template === undefined ? [] : [{ kind, template }]
      })
      const request = text(node(m["request"])["$ref"])
      const response = text(node(m["response"])["$ref"])
      const markers = response === undefined ? [] : markersUnder(node(doc["schemas"]), response)
      return {
        id,
        httpMethod: required(m["httpMethod"], `${id} httpMethod`),
        template: path,
        ...(uploads.length === 0 ? {} : { uploads }),
        ...(request === undefined ? {} : { request }),
        ...(markers.length === 0 ? {} : { responseMarkers: markers }),
      } satisfies WorkspaceMethod
    })
    .toSorted((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
})

const vendoredJson = (doc: Node): string => {
  const { methods, ...head } = doc
  return [
    "{",
    ...Object.entries(head).map(([k, v]) => `  ${JSON.stringify(k)}: ${JSON.stringify(v)},`),
    '  "methods": [',
    (Array.isArray(methods) ? methods : []).map((m) => `    ${JSON.stringify(m)}`).join(",\n"),
    "  ]",
    "}",
    "",
  ].join("\n")
}

const uploadsOf = (u: unknown): ReadonlyArray<WorkspaceUploadPath> =>
  (Array.isArray(u) ? u : []).map(node).flatMap((p) => uploadKinds.flatMap(([, kind]) => (p["kind"] === kind ? [{ kind, template: required(p["template"], "an upload template") }] : [])))

const methodOf = (u: unknown): WorkspaceMethod => {
  const m = node(u)
  const uploads = uploadsOf(m["uploads"])
  const request = text(m["request"])
  const markers = (Array.isArray(m["responseMarkers"]) ? m["responseMarkers"] : []).map((x) => required(x, "a marker"))
  return {
    id: required(m["id"], "a method id"),
    httpMethod: required(m["httpMethod"], "an httpMethod"),
    template: required(m["template"], "a template"),
    ...(uploads.length === 0 ? {} : { uploads }),
    ...(request === undefined ? {} : { request }),
    ...(markers.length === 0 ? {} : { responseMarkers: markers }),
  }
}

const hostOf = (rootUrl: string): string => {
  const host = /^https:\/\/([a-z.]+)\/$/.exec(rootUrl)?.[1]
  if (host === undefined) throw new Error(`${rootUrl} is not a host's root`)
  return host
}

const renderModels = (docs: ReadonlyArray<WorkspaceDocument>): string =>
  [
    "// Generated by scripts/generate-googleworkspace-models.ts from the discovery documents in vendor/googleworkspace/.",
    "// Do not edit. Regenerate with `bun run --filter @scro/core generate:googleworkspace-models`.",
    "",
    'import type { WorkspaceDocument } from "./model"',
    "",
    "export const workspaceDocuments: ReadonlyArray<WorkspaceDocument> = [",
    ...docs.flatMap(({ methods, ...head }) => [
      "  {",
      ...Object.entries(head).map(([k, v]) => `    ${JSON.stringify(k)}: ${JSON.stringify(v)},`),
      '    "methods": [',
      ...methods.map((m) => `      ${JSON.stringify(m)},`),
      "    ],",
      "  },",
    ]),
    "]",
    "",
  ].join("\n")

const main = async (): Promise<void> => {
  const at = Bun.argv.indexOf("--vendor")
  const source = at < 0 ? undefined : Bun.argv[at + 1]
  if (at >= 0 && source === undefined) throw new Error("--vendor needs the directory of the full discovery documents")
  if (source !== undefined) {
    for (const name of workspaceDocumentNames) {
      const full: unknown = JSON.parse(await Bun.file(`${source}/${name}.json`).text())
      await Bun.write(`${vendorDir}/${name}.json`, vendoredJson(trimDocument(node(full))))
    }
  }
  const docs: Array<WorkspaceDocument> = []
  for (const name of workspaceDocumentNames) {
    const parsed: unknown = JSON.parse(await Bun.file(`${vendorDir}/${name}.json`).text())
    const doc = node(parsed)
    docs.push({
      name,
      host: hostOf(required(doc["rootUrl"], "rootUrl")),
      revision: required(doc["revision"], "revision"),
      methods: (Array.isArray(doc["methods"]) ? doc["methods"] : []).map(methodOf),
    })
  }
  await Bun.write(modelsOut, renderModels(docs))
  console.log(`wrote ${modelsOut}: ${docs.map((d) => `${d.name}@${d.revision} ${d.methods.length}`).join(", ")}`)
}

await main()
