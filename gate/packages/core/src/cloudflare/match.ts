/**
 * How the Cloudflare gate reads an authorize call's path
 * (`docs/design/cloudflare.md` §7.7, §8.2): the one operation of the
 * vendored OpenAPI or a hand row whose template matches.
 *
 * - The path starts `/client/v4/`; the rest is decoded segment by segment as
 *   the proxy's allowlist decodes it (`pathSegments`, after `decodeSegment`):
 *   no empty or dot segment, no encoded `\`, `.` or `%`, no control
 *   character. An encoded `/` stays only in a `{key_name}` value
 *   (`encodedSlashParams`), never at its edge or twice in a row.
 * - A template's `{name}` takes one decoded segment, `{name+}` the rest of the
 *   path joined with `/`, and a literal must equal the decoded segment. A
 *   segment that mixes them, `{scan_id}.png`, matches as a pattern.
 * - At each depth the walk tries a literal, then a pattern, then a
 *   parameter.
 * - Where two templates match, the one with a literal at the first segment
 *   where they differ wins: the walk tries a literal before a parameter at
 *   each depth, and backtracks.
 */
import { Result } from "effect"
import type { Unclassified } from "../gate-module"
import { Refusal } from "../aws/read/refusal"
import { pathSegments } from "../aws/read/url"
import { handRows, type HandRow } from "./hand-rows"
import { type CloudflareOperation, encodedSlashParams } from "./model"
import { cloudflareModel } from "./models.gen"

export const unclassified = (code: string, message: string): Unclassified => ({ code, message })

/** The API's prefix on `api.cloudflare.com`. */
export const apiPrefix = "/client/v4"

/**
 * One template segment: a literal, a `{name}` or `{name+}`, or a pattern that
 * mixes them, such as `{scan_id}.png`, whose parameters each take at least
 * one character.
 */
type Segment =
  | { readonly literal: string }
  | { readonly param: string; readonly greedy: boolean }
  | { readonly pattern: string; readonly regex: RegExp; readonly params: ReadonlyArray<string> }

const escapeRegex = (s: string): string => s.replaceAll(/[.*+?^${}()|[\]\\]/g, "\\$&")

const parseSegment = (s: string): Segment => {
  const whole = /^\{([A-Za-z0-9_-]+)(\+?)\}$/.exec(s)
  if (whole !== null) return { param: whole[1] ?? "", greedy: whole[2] === "+" }
  if (!s.includes("{")) return { literal: s }
  const params: Array<string> = []
  const source = s.split(/(\{[A-Za-z0-9_-]+\})/).map((part) => {
    const p = /^\{([A-Za-z0-9_-]+)\}$/.exec(part)?.[1]
    if (p === undefined) return escapeRegex(part)
    params.push(p)
    return "(.+?)"
  })
  return { pattern: s, regex: new RegExp(`^${source.join("")}$`), params }
}

const parseTemplate = (template: string): ReadonlyArray<Segment> => template.slice(1).split("/").map(parseSegment)

/** One node of the template trie: its literal children, its parameter child, and the operations that end here, by method. */
interface TrieNode {
  readonly literals: Map<string, TrieNode>
  readonly patterns: Map<string, { readonly regex: RegExp; readonly node: TrieNode }>
  param: { readonly name: string; readonly node: TrieNode } | undefined
  greedy: { readonly name: string; readonly operations: Map<string, HandRow | CloudflareOperation> } | undefined
  readonly operations: Map<string, HandRow | CloudflareOperation>
}

const emptyNode = (): TrieNode => ({ literals: new Map(), patterns: new Map(), param: undefined, greedy: undefined, operations: new Map() })

/** Every operation the matcher knows: the vendored OpenAPI's and the hand rows. */
export const cloudflareOperations: ReadonlyArray<HandRow | CloudflareOperation> = [...cloudflareModel.operations, ...handRows]

/** Why the trie could not take an operation: two at one method and template, or one parameter name at a node another names otherwise. */
export const trieProblems: Array<string> = []

const root = emptyNode()
for (const op of cloudflareOperations) {
  let at = root
  const segments = parseTemplate(op.template)
  for (const [i, s] of segments.entries()) {
    if ("literal" in s) {
      const next = at.literals.get(s.literal) ?? emptyNode()
      at.literals.set(s.literal, next)
      at = next
    } else if ("pattern" in s) {
      const next = at.patterns.get(s.pattern) ?? { regex: s.regex, node: emptyNode() }
      at.patterns.set(s.pattern, next)
      at = next.node
    } else if (s.greedy) {
      if (i !== segments.length - 1) trieProblems.push(`${op.id}: {${s.param}+} is not the last segment`)
      at.greedy ??= { name: s.param, operations: new Map() }
      if (at.greedy.name !== s.param) trieProblems.push(`${op.id}: {${s.param}+} where another template names {${at.greedy.name}+}`)
      if (at.greedy.operations.has(op.method)) trieProblems.push(`${op.id}: a second ${op.method} at ${op.template}`)
      at.greedy.operations.set(op.method, op)
      at = emptyNode()
    } else {
      // Two templates may name the parameter at one place differently, such as
      // {zone_id} and {zone_identifier}: the node keeps the first name, and the
      // match reads each value under its own template's name.
      at.param ??= { name: s.param, node: emptyNode() }
      at = at.param.node
    }
  }
  if (!segments.some((s) => "greedy" in s && s.greedy)) {
    if (at.operations.has(op.method)) trieProblems.push(`${op.id}: a second ${op.method} at ${op.template}`)
    at.operations.set(op.method, op)
  }
}

/** What a matched path reads: the operation and each parameter's decoded value under the operation's own names. */
export interface CloudflareMatch {
  readonly operation: HandRow | CloudflareOperation
  readonly params: Readonly<Record<string, string>>
}

/** The values the walk took, in template order: one segment each, or the greedy rest. */
const walk = (at: TrieNode, method: string, segments: ReadonlyArray<string>, i: number, taken: ReadonlyArray<string>): { op: HandRow | CloudflareOperation; values: ReadonlyArray<string> } | undefined => {
  if (i === segments.length) {
    const op = at.operations.get(method)
    return op === undefined ? undefined : { op, values: taken }
  }
  const segment = segments[i] ?? ""
  const literal = at.literals.get(segment)
  if (literal !== undefined) {
    const found = walk(literal, method, segments, i + 1, taken)
    if (found !== undefined) return found
  }
  for (const { regex, node } of at.patterns.values()) {
    const m = regex.exec(segment)
    if (m === null) continue
    const found = walk(node, method, segments, i + 1, [...taken, ...m.slice(1)])
    if (found !== undefined) return found
  }
  if (at.param !== undefined) {
    const found = walk(at.param.node, method, segments, i + 1, [...taken, segment])
    if (found !== undefined) return found
  }
  if (at.greedy !== undefined) {
    const op = at.greedy.operations.get(method)
    if (op !== undefined) return { op, values: [...taken, segments.slice(i).join("/")] }
  }
  return undefined
}

const paramNames = (template: string): ReadonlyArray<string> =>
  parseTemplate(template).flatMap((s) => ("param" in s ? [s.param] : "params" in s ? s.params : []))

/**
 * The operation `method` and the raw `path` name, the path as the URL
 * carries it, `/client/v4` included; `Unclassified` when none does, or when
 * the path decodes as the proxy refuses.
 */
export const matchCloudflarePath = (method: string, path: string): Result.Result<CloudflareMatch, Unclassified> => {
  if (path !== apiPrefix && !path.startsWith(`${apiPrefix}/`)) return Result.fail(unclassified("bad-url", "the path is outside /client/v4"))
  let segments: ReadonlyArray<string>
  try {
    segments = pathSegments(path.slice(apiPrefix.length) || "/", true)
  } catch (error) {
    if (error instanceof Refusal) return Result.fail(unclassified(error.code, error.message))
    throw error
  }
  const found = walk(root, method, segments, 0, [])
  if (found === undefined) return Result.fail(unclassified("no-operation", `no Cloudflare operation is ${method} at this path`))
  const names = paramNames(found.op.template)
  const params: Record<string, string> = {}
  for (const [i, name] of names.entries()) {
    const value = found.values[i] ?? ""
    const greedy = i === names.length - 1 && found.op.template.endsWith("+}")
    if (!greedy && value.includes("/") && !encodedSlashParams.has(name)) {
      return Result.fail(unclassified("bad-encoding", `an encoded / in {${name}}, which takes one segment`))
    }
    params[name] = value
  }
  return Result.succeed({ operation: found.op, params })
}
