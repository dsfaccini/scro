/**
 * Regenerates the Cloudflare gate's model data (`docs/design/cloudflare.md`
 * §8.1): `src/cloudflare/models.gen.ts`, per operation its id, method, path
 * template, query and header parameters, token groups, security, request
 * members and the secret sweep's hits.
 *
 *   bun run --filter @scro/core generate:cloudflare-models
 *       Regenerate from the vendored copy, `vendor/cloudflare/operations.json`.
 *       Byte-identical to the committed file.
 *   bun run --filter @scro/core generate:cloudflare-models --vendor <openapi.json> --commit <sha>
 *       First trim Cloudflare's `openapi.json` from `cloudflare/api-schemas`
 *       at <sha> into the vendored copy, then regenerate.
 *   bun run --filter @scro/core generate:cloudflare-models --diff <sha> --report <path>
 *       Write nothing in the tree. Fetch `openapi.json` at <sha>, trim it in
 *       memory, compare it with `models.gen.ts`, and write a Markdown report
 *       to <path> when anything changed (`src/cloudflare/upkeep.ts`). Used by
 *       the weekly model job, `.github/workflows/cloudflare-models.md`.
 *
 * The trim drops the 138 generated `/{account_or_zone}/{account_or_zone_id}/…`
 * operations, each of which has a literal `/accounts/…` or `/zones/…` twin
 * (a problem on one without), and rewrites the `greedyTemplates` parameters to
 * `{name+}` (a problem when one is missing). `--vendor` throws on a problem;
 * `--diff` reports it.
 */
import setupLines from "../../../../proxy/docs/testdata/setup_lines.json"
import type { CloudflareMethod, CloudflareModel, CloudflareOperation } from "../src/cloudflare/model"
import { cloudflareMethods, greedyTemplates, secretMemberNames, secretMembersUnder } from "../src/cloudflare/model"
import { cloudflareModel } from "../src/cloudflare/models.gen"
import { floorRules, upkeepReport } from "../src/cloudflare/upkeep"

declare const fetch: (url: string) => Promise<{
  readonly ok: boolean
  readonly status: number
  json(): Promise<unknown>
}>
declare const Bun: {
  readonly argv: ReadonlyArray<string>
  write(path: string, data: string): Promise<number>
  file(path: string): { text(): Promise<string> }
}
declare const console: { log(message: string): void }

const vendored = "vendor/cloudflare/operations.json"
const modelsOut = "src/cloudflare/models.gen.ts"

type Node = Readonly<Record<string, unknown>>

const isNode = (u: unknown): u is Node => typeof u === "object" && u !== null && !Array.isArray(u)
const node = (u: unknown): Node => (isNode(u) ? u : {})
const list = (u: unknown): ReadonlyArray<unknown> => (Array.isArray(u) ? u : [])
const text = (u: unknown): string | undefined => (typeof u === "string" ? u : undefined)
const strings = (u: unknown): ReadonlyArray<string> => list(u).flatMap((x) => (typeof x === "string" ? [x] : []))
const sorted = (xs: Iterable<string>): ReadonlyArray<string> => [...new Set(xs)].toSorted()

// ---------------------------------------------------------------- trimming

const generatedPrefix = "/{account_or_zone}/{account_or_zone_id}"

/** A trimmer over one document: `$ref` resolution and the walks that need it. */
const trimmer = (doc: Node) => {
  /** The node a `$ref` names, or the node itself; `undefined` on a cycle. */
  const resolve = (u: unknown, seen: ReadonlySet<string>): { readonly at: Node; readonly seen: ReadonlySet<string> } | undefined => {
    let at = node(u)
    let s = seen
    for (;;) {
      const ref = text(at["$ref"])
      if (ref === undefined) return { at, seen: s }
      if (s.has(ref) || !ref.startsWith("#/")) return undefined
      s = new Set([...s, ref])
      let target: unknown = doc
      for (const part of ref.slice(2).split("/")) target = node(target)[part.replaceAll("~1", "/").replaceAll("~0", "~")]
      at = node(target)
    }
  }
  const variants = (at: Node): ReadonlyArray<unknown> => [...list(at["allOf"]), ...list(at["anyOf"]), ...list(at["oneOf"])]

  /** A schema's top-level property names, through `allOf`, `anyOf` and `oneOf`. */
  const members = (u: unknown, seen: ReadonlySet<string> = new Set()): ReadonlyArray<string> => {
    const r = resolve(u, seen)
    if (r === undefined) return []
    return [...Object.keys(node(r.at["properties"])), ...variants(r.at).flatMap((v) => members(v, r.seen))]
  }

  const flagged: ReadonlySet<string> = new Set(secretMemberNames)
  /** The secret sweep over one answer schema: each flagged member's path, and `.result` for a string result. */
  const sweep = (u: unknown): ReadonlyArray<string> => {
    const out = new Set<string>()
    const walk = (v: unknown, path: string, parent: string, seen: ReadonlySet<string>, depth: number): void => {
      if (depth > 12) return
      const r = resolve(v, seen)
      if (r === undefined) return
      if (r.at["writeOnly"] === true) return
      for (const x of variants(r.at)) walk(x, path, parent, r.seen, depth + 1)
      if (r.at["items"] !== undefined) walk(r.at["items"], `${path}[]`, parent, r.seen, depth + 1)
      for (const [name, child] of Object.entries(node(r.at["properties"]))) {
        const c = resolve(child, r.seen)
        if (c === undefined || c.at["writeOnly"] === true) continue
        const under = secretMembersUnder[name]
        // A boolean or a number named `secret` says whether something is secret, not what it is.
        const scalar = c.at["type"] === "boolean" || c.at["type"] === "number" || c.at["type"] === "integer"
        if (!scalar && (flagged.has(name) || (under !== undefined && under === parent))) out.add(`${path}.${name}`)
        // A bare-string result, typed so itself: the generic envelopes' `anyOf` of object, array and string does not count.
        if (path === "" && name === "result" && c.at["type"] === "string") out.add(".result")
        walk(child, `${path}.${name}`, name, r.seen, depth + 1)
      }
    }
    walk(u, "", "", new Set(), 0)
    return sorted(out)
  }
  return { resolve, members, sweep }
}

const security = (u: unknown): ReadonlyArray<string> | undefined =>
  Array.isArray(u) ? u.map((req) => Object.keys(node(req)).toSorted().join("+")) : undefined

/** The template with its parameters' names replaced, to compare templates whatever they call a parameter. */
const shape = (template: string): string => template.replaceAll(/\{[^}]+\}/g, "{}")

/** The trimmed operations, and the problems that keep the trim from standing in for the document. */
const trimDocument = (doc: Node): { readonly operations: ReadonlyArray<CloudflareOperation>; readonly problems: ReadonlyArray<string> } => {
  const t = trimmer(doc)
  const out: Array<CloudflareOperation> = []
  const problems: Array<string> = []
  const literal = new Set<string>()
  const generated: Array<string> = []
  const greedyFound = new Set<string>()
  for (const [path, itemRaw] of Object.entries(node(doc["paths"])).toSorted(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    const item = node(itemRaw)
    for (const method of cloudflareMethods) {
      const op = node(item[method.toLowerCase()])
      const id = text(op["operationId"])
      if (id === undefined) continue
      if (path.startsWith(generatedPrefix)) {
        generated.push(`${method} ${path.slice(generatedPrefix.length)}`)
        continue
      }
      literal.add(`${method} ${shape(path)}`)
      const params = [...list(item["parameters"]), ...list(op["parameters"])].flatMap((p) => {
        const r = t.resolve(p, new Set())
        const name = r === undefined ? undefined : text(r.at["name"])
        const where = r === undefined ? undefined : text(r.at["in"])
        return name === undefined || where === undefined ? [] : [{ name, where }]
      })
      const body = t.resolve(op["requestBody"], new Set())?.at
      const content = node(body?.["content"])
      const json = content["application/json"]
      const answers = Object.entries(node(op["responses"])).flatMap(([code, r]) =>
        code.startsWith("2") ? Object.values(node(t.resolve(r, new Set())?.at["content"])).map((c) => node(c)["schema"]) : [],
      )
      const greedy = greedyTemplates[path]
      if (greedy !== undefined) greedyFound.add(path)
      const query = sorted(params.filter((p) => p.where === "query").map((p) => p.name))
      const headers = sorted(params.filter((p) => p.where === "header").map((p) => p.name.toLowerCase()))
      const tokenGroups = strings(op["x-api-token-group"])
      const sec = security(op["security"])
      const requestTypes = sorted(Object.keys(content))
      const requestMembers = json === undefined ? [] : sorted(t.members(node(json)["schema"]))
      const secretMembers = sorted(answers.flatMap((a) => t.sweep(a)))
      out.push({
        id,
        method,
        template: greedy === undefined ? path : path.replace(`{${greedy}}`, `{${greedy}+}`),
        ...(query.length > 0 ? { query } : {}),
        ...(headers.length > 0 ? { headers } : {}),
        ...(tokenGroups.length > 0 ? { tokenGroups } : {}),
        ...(sec === undefined ? {} : { security: sec }),
        ...(requestTypes.length > 0 ? { requestTypes } : {}),
        ...(requestMembers.length > 0 ? { requestMembers } : {}),
        ...(secretMembers.length > 0 ? { secretMembers } : {}),
      })
    }
  }
  for (const g of generated) {
    const [method, rest] = g.split(" ")
    const twins = [`${method} /accounts/{}${shape(rest ?? "")}`, `${method} /zones/{}${shape(rest ?? "")}`]
    if (!twins.some((x) => literal.has(x))) problems.push(`${g}: a generated operation with no literal twin`)
  }
  for (const path of Object.keys(greedyTemplates)) {
    if (!greedyFound.has(path)) problems.push(`${path}: a greedy template the document no longer has`)
  }
  return { operations: out, problems }
}

// ---------------------------------------------------------------- the vendored copy

const isMethod = (m: string | undefined): m is CloudflareMethod => cloudflareMethods.some((x) => x === m)

const optionalStrings = (o: Node, key: string): ReadonlyArray<string> | undefined => (Array.isArray(o[key]) ? strings(o[key]) : undefined)

const operationOf = (u: unknown): CloudflareOperation => {
  const o = node(u)
  const id = text(o["id"])
  const method = text(o["method"])
  const template = text(o["template"])
  if (id === undefined || template === undefined || !isMethod(method)) throw new Error(`a vendored operation without an id, method or template: ${JSON.stringify(o)}`)
  const pick = (key: string) => {
    const v = optionalStrings(o, key)
    return v === undefined ? {} : { [key]: v }
  }
  return {
    id,
    method,
    template,
    ...pick("query"),
    ...pick("headers"),
    ...pick("tokenGroups"),
    ...pick("security"),
    ...pick("requestTypes"),
    ...pick("requestMembers"),
    ...pick("secretMembers"),
  }
}

/** The vendored copy as JSON: the pin first, then one line per operation, so a pin bump diffs by operation. */
const vendoredJson = (model: CloudflareModel): string =>
  ["{", `  "commit": ${JSON.stringify(model.commit)},`, `  "operations": [`, model.operations.map((op) => `    ${JSON.stringify(op)}`).join(",\n"), "  ]", "}", ""].join("\n")

const renderModels = (model: CloudflareModel): string =>
  [
    "// Generated by scripts/generate-cloudflare-models.ts from vendor/cloudflare/operations.json.",
    "// Do not edit. Regenerate with `bun run --filter @scro/core generate:cloudflare-models`.",
    "",
    'import type { CloudflareModel } from "./model"',
    "",
    "export const cloudflareModel: CloudflareModel = {",
    `  commit: ${JSON.stringify(model.commit)},`,
    "  operations: [",
    ...model.operations.map((op) => `    ${JSON.stringify(op)},`),
    "  ],",
    "}",
    "",
  ].join("\n")

const argument = (flag: string): string | undefined => {
  const at = Bun.argv.indexOf(flag)
  if (at < 0) return undefined
  const v = Bun.argv[at + 1]
  if (v === undefined) throw new Error(`${flag} needs a value`)
  return v
}

const fullCommit = /^[0-9a-f]{40}$/

const main = async (): Promise<void> => {
  const diffCommit = argument("--diff")
  if (diffCommit !== undefined) {
    const reportPath = argument("--report")
    if (reportPath === undefined) throw new Error("--diff needs --report <path>")
    if (!fullCommit.test(diffCommit)) throw new Error("--diff needs the full cloudflare/api-schemas commit")
    const url = `https://raw.githubusercontent.com/cloudflare/api-schemas/${diffCommit}/openapi.json`
    const response = await fetch(url)
    if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`)
    const trimmed = trimDocument(node(await response.json()))
    const deny = setupLines.presets.find((p) => p.name === "cloudflare")?.deny ?? []
    const report = upkeepReport({
      before: cloudflareModel,
      after: { commit: diffCommit, operations: trimmed.operations },
      floor: floorRules(deny),
      trimProblems: trimmed.problems,
    })
    if (report === undefined) {
      console.log(`no change beyond token groups between cloudflare/api-schemas ${cloudflareModel.commit} and ${diffCommit}`)
      return
    }
    await Bun.write(reportPath, report)
    console.log(`wrote ${reportPath}`)
    return
  }

  const source = argument("--vendor")
  if (source !== undefined) {
    const commit = argument("--commit")
    if (commit === undefined || !fullCommit.test(commit)) throw new Error("--vendor needs --commit with the full cloudflare/api-schemas commit")
    const full: unknown = JSON.parse(await Bun.file(source).text())
    const trimmed = trimDocument(node(full))
    if (trimmed.problems.length > 0) throw new Error(trimmed.problems.join("\n"))
    await Bun.write(vendored, vendoredJson({ commit, operations: trimmed.operations }))
  }
  const copy = node(JSON.parse(await Bun.file(vendored).text()))
  const commit = text(copy["commit"])
  if (commit === undefined) throw new Error(`${vendored} names no commit`)
  const model: CloudflareModel = { commit, operations: list(copy["operations"]).map(operationOf) }
  await Bun.write(modelsOut, renderModels(model))
  console.log(`wrote ${modelsOut}: ${model.operations.length} operations at ${commit}`)
}

await main()
