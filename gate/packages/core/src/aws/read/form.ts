/**
 * The query protocol's form body (`botocore/serialize.py` `QuerySerializer`):
 * `&`-separated `name=value`, each half percent-decoded once with `+` as a
 * space, names dotted into structures, `.member.N` lists and `.entry.N` maps
 * (§3, "Form bodies").
 */
import { fold } from "../../fold"
import { decodeUtf8 } from "../../github/classify/json"
import type { AwsMemberRef, AwsServiceModel } from "../model"
import { refuse } from "./refusal"
import { type AwsStruct, type AwsValue, checkUnion, memberByWireName, record, scalarFromText, shapeOf } from "./values"

const hexValue = (c: number): number =>
  c >= 0x30 && c <= 0x39 ? c - 0x30 : c >= 0x41 && c <= 0x46 ? c - 0x37 : c >= 0x61 && c <= 0x66 ? c - 0x57 : -1

/**
 * One half of a form pair: `+` is a space and `%XX` one byte, decoded once,
 * then strict UTF-8. A raw byte outside printable ASCII, and a raw `;`, which
 * a server might split a pair on, are refused: botocore percent-encodes every
 * one. Parameter names also refuse decoded CTLs and space; values refuse NUL
 * while keeping `%0A`, `%0D` and `%09` for policy documents and tags.
 */
export const decodeFormComponent = (raw: string, isName = false): string => {
  const bytes: Array<number> = []
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i)
    if (c === 0x2b) {
      if (isName) return refuse("bad-encoding", "a space in a form parameter name")
      bytes.push(0x20)
    } else if (c === 0x25) {
      const hi = hexValue(raw.charCodeAt(i + 1))
      const lo = hexValue(raw.charCodeAt(i + 2))
      if (hi < 0 || lo < 0) return refuse("bad-encoding", "a % not followed by two hex digits")
      const b = hi * 16 + lo
      if (isName && (b <= 0x20 || b === 0x7f)) return refuse("bad-encoding", "a control byte or space in a form parameter name")
      if (!isName && b === 0x00) return refuse("bad-encoding", "a NUL byte in a form parameter value")
      bytes.push(b)
      i += 2
    } else if (c > 0x20 && c < 0x7f && c !== 0x3b) bytes.push(c)
    else return refuse("bad-encoding", "a raw byte outside printable ASCII, or a raw ;")
  }
  const text = decodeUtf8(Uint8Array.from(bytes))
  return text === undefined ? refuse("bad-encoding", "invalid UTF-8 after percent-decoding") : text
}

/** The pairs of a form body in order, each name taken once and never in two cases. */
export const parseForm = (body: Uint8Array): ReadonlyArray<readonly [string, string]> => {
  const text = decodeUtf8(body)
  if (text === undefined) return refuse("bad-encoding", "the form body is not UTF-8")
  if (text === "") return []
  const seen = new Set<string>()
  const foldedSeen = new Set<string>()
  return text.split("&").map((pair) => {
    const eq = pair.indexOf("=")
    if (eq <= 0) return refuse("bad-encoding", "a form pair without a name and =")
    const name = decodeFormComponent(pair.slice(0, eq), true)
    const value = decodeFormComponent(pair.slice(eq + 1), false)
    if (seen.has(name)) refuse("repeated-name", "a form parameter appears twice")
    const folded = fold(name)
    if (foldedSeen.has(folded)) refuse("case-variant", "a form parameter appears in two cases")
    seen.add(name)
    foldedSeen.add(folded)
    return [name, value] as const
  })
}

/** Form names split on `.` into a tree; a node holds a value or children, never both. */
export interface FormNode {
  value: string | undefined
  readonly children: Map<string, FormNode>
}

const emptyNode = (): FormNode => ({ value: undefined, children: new Map() })

export const formTree = (pairs: ReadonlyArray<readonly [string, string]>): FormNode => {
  const root = emptyNode()
  for (const [name, value] of pairs) {
    let node = root
    for (const part of name.split(".")) {
      if (part === "") refuse("bad-encoding", "a form name has an empty part")
      if (node.value !== undefined) refuse("bad-value", "a form name nests under a value")
      let next = node.children.get(part)
      if (next === undefined) {
        next = emptyNode()
        node.children.set(part, next)
      }
      node = next
    }
    if (node.children.size > 0) refuse("bad-value", "a form name is both a value and a structure")
    node.value = value
  }
  return root
}

/** The query key of a structure member: its `locationName`, or a flattened list's member name (`QuerySerializer`). */
const formWireName = (model: AwsServiceModel) => (member: string, ref: AwsMemberRef): string => {
  const shape = model.shapes[ref.shape]
  if (shape?.type === "list" && shape.flattened === true && shape.member?.locationName !== undefined) {
    return shape.member.locationName
  }
  return ref.locationName ?? member
}

/** The query key of a structure member under the `ec2` protocol (`EC2Serializer._get_serialized_name`). */
const ec2WireName = (member: string, ref: AwsMemberRef): string => {
  if (ref.queryName !== undefined) return ref.queryName
  if (ref.locationName !== undefined) return ref.locationName.charAt(0).toUpperCase() + ref.locationName.slice(1)
  return member
}

/** `1` to `n` with no gap and no leading zero: the elements in order. */
const indexed = (node: FormNode, where: string): ReadonlyArray<FormNode> => {
  const out: Array<FormNode> = []
  for (let i = 1; i <= node.children.size; i++) {
    const child = node.children.get(String(i))
    if (child === undefined) return refuse("bad-value", `${where}: list indexes are not 1 to ${node.children.size}`)
    out.push(child)
  }
  return out
}

/** The only child, named exactly `name`. */
const only = (node: FormNode, name: string, where: string): FormNode => {
  const child = node.children.get(name)
  if (child === undefined || node.children.size !== 1 || node.value !== undefined) {
    return refuse("unknown-member", `${where}: expected only .${name}`)
  }
  return child
}

const fromForm = (model: AwsServiceModel, ref: AwsMemberRef, node: FormNode, where: string, ec2: boolean): AwsValue => {
  const shape = shapeOf(model, ref.shape)
  switch (shape.type) {
    case "structure":
      return structFromForm(model, ref.shape, node, where, ec2)
    case "list": {
      const member = shape.member
      if (member === undefined) return refuse("bad-value", where)
      if (node.value !== undefined) {
        return !ec2 && node.value === "" ? [] : refuse("bad-value", `${where}: a list given a value`)
      }
      const items = ec2 || shape.flattened === true ? node : only(node, member.locationName ?? "member", where)
      return indexed(items, where).map((item, i) => fromForm(model, member, item, `${where}[${i + 1}]`, ec2))
    }
    case "map": {
      const key = shape.key
      const value = shape.value
      if (key === undefined || value === undefined || node.value !== undefined) return refuse("bad-value", `${where}: not a map`)
      const entries = shape.flattened === true ? node : only(node, "entry", where)
      const keyName = key.locationName ?? "key"
      const valueName = value.locationName ?? "value"
      const seen = new Set<string>()
      return record(
        indexed(entries, where).map((entry, i) => {
          const k = entry.children.get(keyName)
          const v = entry.children.get(valueName)
          if (k?.value === undefined || v === undefined || entry.children.size !== 2) {
            return refuse("unknown-member", `${where}: entry ${i + 1} is not .${keyName} and .${valueName}`)
          }
          if (seen.has(k.value)) refuse("repeated-name", `${where}: a map key appears twice`)
          seen.add(k.value)
          return [k.value, fromForm(model, value, v, `${where}{}`, ec2)] as const
        }),
      )
    }
    default:
      return node.value === undefined
        ? refuse("bad-value", `${where}: a scalar given members`)
        : scalarFromText(model, ref, node.value, where)
  }
}

/** A form node read as the structure `shapeName`. */
export const structFromForm = (
  model: AwsServiceModel,
  shapeName: string,
  node: FormNode,
  where: string,
  ec2 = false,
): AwsStruct => {
  const shape = shapeOf(model, shapeName)
  if (node.value !== undefined) return refuse("bad-value", `${where}: a structure given a value`)
  checkUnion(shape, node.children.size, where)
  const wire = ec2 ? ec2WireName : formWireName(model)
  return record(
    [...node.children].map(([name, child]) => {
      const [member, ref] = memberByWireName(shape, name, wire, where)
      return [member, fromForm(model, ref, child, `${where}.${member}`, ec2)] as const
    }),
  )
}
