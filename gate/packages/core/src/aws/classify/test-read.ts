/**
 * Reads built from the pinned models for the classifier's tests, as the
 * protocol readers return them: each operation's required members only, or
 * every member with two items per list, and a value planted at a member path.
 */
import { utf8 } from "../../digest"
import type { AwsOperation, AwsServiceModel } from "../model"
import { AwsDocument, type AwsReadCall, type AwsStruct, type AwsValue } from "../read"
import { record } from "../read/values"

/** Values a member must hold to read as its kind: a copy source is `{bucket}/{key}`, a rename's in the same bucket. */
const samples: Readonly<Record<string, string>> = { Bucket: "x", CopySource: "src-bucket/k", RenameSource: "x/k", uri: "s3://b/k" }

/** JSON that names an S3 object, for a blob or a document of the full read. */
const namingS3 = { s3Location: { uri: "s3://b/k" } }

export interface Fill {
  /** Every member, two items per list and one entry per map; else required members, empty lists and maps. */
  readonly full: boolean
  /** The text of a string member that has no sample. */
  readonly text: (member: string) => string
}

/** Required members with `x` for each string; for the full read, a distinct string per member. */
export const requiredFill: Fill = { full: false, text: () => "x" }
export const fullFill = (): Fill => {
  let n = 0
  return { full: true, text: () => `x${n++}` }
}

/** A structure with its members by `fill`, or a union's first member. */
export const structOf = (model: AwsServiceModel, shapeName: string, fill: Fill, depth = 0): AwsStruct => {
  const shape = model.shapes[shapeName]
  const members = shape?.members ?? {}
  const all = Object.keys(members)
  const names = shape?.union === true ? all.slice(0, 1) : fill.full ? all : (shape?.required ?? [])
  return record(
    depth > (fill.full ? 6 : 8)
      ? []
      : names.flatMap((name) => {
          const ref = members[name]
          return ref === undefined ? [] : [[name, valueOf(model, ref.shape, name, fill, depth + 1)] as const]
        }),
  )
}

export const valueOf = (model: AwsServiceModel, shapeName: string, member: string, fill: Fill, depth: number): AwsValue => {
  const shape = model.shapes[shapeName]
  if (shape?.document === true) return new AwsDocument(fill.full ? namingS3 : {})
  switch (shape?.type) {
    case "structure":
      return structOf(model, shapeName, fill, depth)
    case "list": {
      const item = shape.member
      return fill.full && item !== undefined ? [0, 1].map(() => valueOf(model, item.shape, member, fill, depth + 1)) : []
    }
    case "map": {
      const value = shape.value
      return record(fill.full && value !== undefined ? [["k", valueOf(model, value.shape, member, fill, depth + 1)]] : [])
    }
    case "integer":
    case "long":
    case "float":
    case "double":
      return 1
    case "boolean":
      return true
    case "timestamp":
      return "2026-01-01T00:00:00Z"
    case "blob":
      return fill.full ? utf8(JSON.stringify(namingS3)) : new Uint8Array()
    default:
      return samples[member] ?? fill.text(member)
  }
}

export const readOf = (model: AwsServiceModel, op: AwsOperation, fill: Fill, bodyTruncated: boolean): AwsReadCall => ({
  serviceModel: model.serviceModel,
  operation: op,
  members: op.input === undefined ? record([]) : structOf(model, op.input.shape, fill),
  bodyTruncated,
})

const isStruct = (v: AwsValue): v is AwsStruct =>
  typeof v === "object" && !Array.isArray(v) && !(v instanceof Uint8Array) && !(v instanceof AwsDocument)

/** A value of `shapeName` whose every leaf is `leaf`. */
const plantedValue = (model: AwsServiceModel, shapeName: string, leaf: string, depth: number): AwsValue => {
  const shape = model.shapes[shapeName]
  if (shape?.document === true) return new AwsDocument({ value: leaf })
  switch (shape?.type) {
    case "structure": {
      const members = Object.entries(shape.members ?? {})
      const picked = shape.union === true ? members.slice(0, 1) : members
      return record(depth > 6 ? [] : picked.map(([name, ref]) => [name, plantedValue(model, ref.shape, leaf, depth + 1)] as const))
    }
    case "list":
      return shape.member === undefined ? [] : [plantedValue(model, shape.member.shape, leaf, depth + 1)]
    case "map":
      return record(shape.value === undefined ? [] : [["k", plantedValue(model, shape.value.shape, leaf, depth + 1)]])
    case "integer":
    case "long":
    case "float":
    case "double":
      return 1
    case "boolean":
      return true
    case "blob":
      return utf8(leaf)
    default:
      return leaf
  }
}

/**
 * `members` of the structure `shapeName` with `leaf` planted at `path`
 * (`secret-members.ts` paths: `.` between members, `[]` for a list member,
 * `{}` for a map value), creating what lies between.
 */
export const planted = (model: AwsServiceModel, shapeName: string, members: AwsStruct, path: string, leaf: string): AwsStruct => {
  const [head = "", ...rest] = path.split(".")
  const name = head.replace(/(\[\]|\{\})+$/, "")
  const wraps = head.slice(name.length).match(/\[\]|\{\}/g) ?? []
  const ref = model.shapes[shapeName]?.members?.[name]
  if (ref === undefined) throw new Error(`no member ${name} on ${shapeName}`)
  let shape = ref.shape
  for (const w of wraps) {
    const s = model.shapes[shape]
    const next = w === "[]" ? s?.member?.shape : s?.value?.shape
    if (next === undefined) throw new Error(`${path}: ${shape} is not a ${w === "[]" ? "list" : "map"}`)
    shape = next
  }
  const existing = members[name]
  const within = wraps.length === 0 && existing !== undefined && isStruct(existing) ? existing : record([])
  const inner = rest.length === 0 ? plantedValue(model, shape, leaf, 0) : planted(model, shape, within, rest.join("."), leaf)
  const wrapped = wraps.reduceRight<AwsValue>((v, w) => (w === "[]" ? [v] : record([["k", v]])), inner)
  return record([...Object.entries(members).filter(([k]) => k !== name), [name, wrapped]])
}
