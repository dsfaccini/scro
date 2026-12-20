/**
 * What rest-json and rest-xml share (`botocore/serialize.py`
 * `BaseRestSerializer`): an operation's `requestUri` as a path template and
 * literal query keys, and its members at `uri`, `querystring`, `header` and
 * `headers`.
 */
import type { AwsMemberRef, AwsOperation, AwsServiceModel, AwsShape } from "../model"
import { refuse } from "./refusal"
import type { QueryPair } from "./url"
import { type AwsValue, memberByWireName, record, scalarFromText, shapeOf } from "./values"

const noMembers: AwsShape = { type: "structure" }

export type TemplateSegment =
  | { readonly _tag: "Literal"; readonly text: string }
  | { readonly _tag: "Label"; readonly name: string; readonly greedy: boolean }

/** A literal query key of a `requestUri`: `?acl` is bare, `?list-type=2` carries its value. */
export interface LiteralKey {
  readonly name: string
  readonly value: string | undefined
}

export interface RequestTemplate {
  readonly segments: ReadonlyArray<TemplateSegment>
  readonly literals: ReadonlyArray<LiteralKey>
}

export const parseTemplate = (requestUri: string): RequestTemplate => {
  const [path = "/", query] = requestUri.split("?", 2)
  const segments = path === "/" ? [] : path.slice(1).split("/")
  return {
    segments: segments.map((s): TemplateSegment => {
      const label = /^\{([A-Za-z0-9_]+)(\+?)\}$/.exec(s)
      return label === null
        ? { _tag: "Literal", text: s }
        : { _tag: "Label", name: label[1] ?? "", greedy: label[2] === "+" }
    }),
    literals: (query ?? "")
      .split("&")
      .filter((k) => k !== "")
      .map((k) => {
        const eq = k.indexOf("=")
        return eq < 0 ? { name: k, value: undefined } : { name: k.slice(0, eq), value: k.slice(eq + 1) }
      }),
  }
}

/**
 * The labels when `segments` fit the template, else `undefined`. A literal
 * matches its decoded segment exactly; a label takes one segment, a greedy
 * one the rest joined by `/`.
 */
export const matchTemplate = (
  template: RequestTemplate,
  segments: ReadonlyArray<string>,
): ReadonlyMap<string, string> | undefined => {
  const labels = new Map<string, string>()
  let i = 0
  for (const [n, t] of template.segments.entries()) {
    if (t._tag === "Label" && t.greedy) {
      if (n !== template.segments.length - 1 || i >= segments.length) return undefined
      labels.set(t.name, segments.slice(i).join("/"))
      return labels
    }
    const s = segments[i]
    if (s === undefined) return undefined
    if (t._tag === "Literal" ? s !== t.text : s === "") return undefined
    if (t._tag === "Label") labels.set(t.name, s)
    i++
  }
  return i === segments.length ? labels : undefined
}

/** Whether `pairs` carry every literal key: bare when the template's is, else with its exact value. */
export const hasLiterals = (template: RequestTemplate, pairs: ReadonlyArray<QueryPair>): boolean =>
  template.literals.every((l) =>
    pairs.some((p) => p.name === l.name && (l.value === undefined ? p.bare : !p.bare && p.value === l.value)),
  )

export const inputShape = (model: AwsServiceModel, op: AwsOperation): AwsShape | undefined =>
  op.input === undefined ? undefined : shapeOf(model, op.input.shape)

export const membersAt = (
  shape: AwsShape | undefined,
  location: string,
): ReadonlyArray<readonly [string, AwsMemberRef]> =>
  Object.entries(shape?.members ?? {}).filter(([, ref]) => ref.location === location)

/** A header member's value: a list is comma-separated, with no quoted item. */
const headerValue = (model: AwsServiceModel, ref: AwsMemberRef, value: string, where: string): AwsValue => {
  const shape = shapeOf(model, ref.shape)
  if (shape.type !== "list") return scalarFromText(model, ref, value, where)
  const member = shape.member
  if (member === undefined || value.includes('"')) return refuse("bad-value", `${where}: a quoted header list item`)
  return value.split(",").map((item, i) => scalarFromText(model, member, item, `${where}[${i}]`))
}

/**
 * The members at `uri`, `querystring`, `header` and `headers`. Every query
 * key is a literal key, a `querystring` member in its exact case, or, with
 * `xId`, S3's `x-id`. Headers are the forwarded and declared set. A declared
 * header that names no member of `op` is refused, since the proxy signs it
 * and AWS may act on it unread; `x-amz-checksum-*` beside a
 * `ChecksumAlgorithm` member is the exception, which botocore adds to the
 * S3 configuration writes. A forwarded header that names no member is not
 * read here.
 */
export const locatedMembers = (
  model: AwsServiceModel,
  op: AwsOperation,
  template: RequestTemplate,
  labels: ReadonlyMap<string, string>,
  pairs: ReadonlyArray<QueryPair>,
  headers: Readonly<Record<string, string>>,
  xId: boolean,
  declared: (name: string) => boolean,
): ReadonlyArray<readonly [string, AwsValue]> => {
  const shape = inputShape(model, op)
  const where = op.name
  const out: Array<readonly [string, AwsValue]> = []
  for (const [label, value] of labels) {
    const [member, ref] = memberByWireName(
      shape ?? noMembers,
      label,
      (m, r) => (r.location === "uri" ? (r.locationName ?? m) : undefined),
      where,
    )
    out.push([member, scalarFromText(model, ref, value, `${where}.${member}`)])
  }
  for (const pair of pairs) {
    if (template.literals.some((l) => l.name === pair.name) || (xId && pair.name === "x-id")) continue
    const [member, ref] = memberByWireName(
      shape ?? noMembers,
      pair.name,
      (m, r) => (r.location === "querystring" ? (r.locationName ?? m) : undefined),
      where,
    )
    if (pair.bare) refuse("bad-value", `${where}.${member}: a query member with no =`)
    out.push([member, scalarFromText(model, ref, pair.value, `${where}.${member}`)])
  }
  for (const [member, ref] of membersAt(shape, "header")) {
    const value = headers[(ref.locationName ?? member).toLowerCase()]
    if (value !== undefined) out.push([member, headerValue(model, ref, value, `${where}.${member}`)])
  }
  for (const [member, ref] of membersAt(shape, "headers")) {
    const prefix = (ref.locationName ?? "").toLowerCase()
    const valueRef = shapeOf(model, ref.shape).value
    if (prefix === "" || valueRef === undefined) return refuse("bad-value", `${where}.${member}: a header map without a prefix`)
    const entries: Array<readonly [string, AwsValue]> = []
    for (const [name, value] of Object.entries(headers)) {
      if (!name.startsWith(prefix)) continue
      const key = name.slice(prefix.length)
      if (key === "") refuse("bad-value", `${where}.${member}: a header that is only the prefix`)
      entries.push([key, scalarFromText(model, valueRef, value, `${where}.${member}{}`)])
    }
    if (entries.length > 0) out.push([member, record(entries)])
  }
  const own = headerMemberNames(model, op)
  const prefixes = membersAt(shape, "headers").map(([, ref]) => (ref.locationName ?? "").toLowerCase())
  const checksums = shape?.members?.["ChecksumAlgorithm"] !== undefined
  for (const raw of Object.keys(headers)) {
    const name = raw.toLowerCase()
    if (!declared(name) || own.has(name) || prefixes.some((p) => p !== "" && name.startsWith(p))) continue
    if (checksums && name.startsWith("x-amz-checksum-")) continue
    refuse("unknown-member", `${where}: the declared header ${name} is not a member of the operation`)
  }
  return out
}

/** The header names of `op`'s header members, lower case. */
export const headerMemberNames = (model: AwsServiceModel, op: AwsOperation): ReadonlySet<string> =>
  new Set(membersAt(inputShape(model, op), "header").map(([m, r]) => (r.locationName ?? m).toLowerCase()))
