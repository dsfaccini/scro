/**
 * Member values as the protocol readers return them, typed by their shape
 * whatever the encoding: a form parameter, a header, a label, an XML element
 * or a JSON value of an `integer` member all read as a number. Structures and
 * maps are records keyed by member name, never by wire name.
 */
import { fold } from "../../fold"
import { isJsonObject, type JsonValue } from "../../github/classify/json"
import type { AwsMemberRef, AwsServiceModel, AwsShape } from "../model"
import { refuse } from "./refusal"

/** A `document` member's JSON, opaque: it holds no target (§3, "JSON bodies"). */
export class AwsDocument {
  readonly _tag = "AwsDocument"
  constructor(readonly value: JsonValue) {}
}

export type AwsValue = string | number | boolean | Uint8Array | AwsDocument | AwsList | AwsStruct
export interface AwsList extends ReadonlyArray<AwsValue> {}
export interface AwsStruct {
  readonly [name: string]: AwsValue
}

export const shapeOf = (model: AwsServiceModel, name: string): AwsShape => {
  const shape = model.shapes[name]
  return shape === undefined ? refuse("bad-value", `the model has no shape ${name}`) : shape
}

/** A record with no prototype, so a map key such as `__proto__` is a plain entry. */
export const record = (entries: Iterable<readonly [string, AwsValue]>): AwsStruct => {
  const out: Record<string, AwsValue> = Object.create(null)
  for (const [k, v] of entries) out[k] = v
  return out
}

/**
 * The member of `shape` whose wire name, by `wireName`, is exactly `name`.
 * A name equal to a member's only through `fold` is a case variant.
 */
export const memberByWireName = (
  shape: AwsShape,
  name: string,
  wireName: (member: string, ref: AwsMemberRef) => string | undefined,
  where: string,
): readonly [string, AwsMemberRef] => {
  let variant = false
  for (const [member, ref] of Object.entries(shape.members ?? {})) {
    const wire = wireName(member, ref)
    if (wire === undefined) continue
    if (wire === name) return [member, ref]
    if (fold(wire) === fold(name)) variant = true
  }
  return variant
    ? refuse("case-variant", `${where}: a name differs from a member's only in case`)
    : refuse("unknown-member", `${where}: a name is not a member of the input shape`)
}

/** A union takes exactly one member (botocore's validator). */
export const checkUnion = (shape: AwsShape, count: number, where: string): void => {
  if (shape.union === true && count !== 1) refuse("bad-value", `${where}: a union takes exactly one member`)
}

const integerText = /^-?(?:0|[1-9][0-9]*)$/
const floatText = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$/
const base64Text = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/
const specialFloats: Readonly<Record<string, number>> = { NaN: Number.NaN, Infinity: Infinity, "-Infinity": -Infinity }

/** A scalar member from text: a form parameter, a header, a label, a query value, XML text. */
export const scalarFromText = (model: AwsServiceModel, ref: AwsMemberRef, text: string, where: string): AwsValue => {
  const shape = shapeOf(model, ref.shape)
  switch (shape.type) {
    case "string":
      return text
    case "integer":
    case "long": {
      const n = Number(text)
      return integerText.test(text) && Number.isSafeInteger(n) ? n : refuse("bad-value", `${where}: not an integer`)
    }
    case "float":
    case "double": {
      const special = specialFloats[text]
      if (special !== undefined) return special
      const n = Number(text)
      return floatText.test(text) && Number.isFinite(n) ? n : refuse("bad-value", `${where}: not a number`)
    }
    case "boolean":
      return text === "true" ? true : text === "false" ? false : refuse("bad-value", `${where}: not true or false`)
    case "timestamp":
      return text === "" ? refuse("bad-value", `${where}: an empty timestamp`) : text
    case "blob":
      return base64Text.test(text) ? text : refuse("bad-value", `${where}: not base64`)
    default:
      return refuse("bad-value", `${where}: a ${shape.type} where a scalar belongs`)
  }
}

/** The JSON key of a body member: its `locationName`, else its name. Located members have none. */
export const jsonWireName = (member: string, ref: AwsMemberRef): string | undefined =>
  ref.location === undefined ? (ref.locationName ?? member) : undefined

/** A JSON value read against `ref`'s shape, strictly: no null, no member the shape lacks, every scalar its type. */
export const fromJson = (model: AwsServiceModel, ref: AwsMemberRef, value: JsonValue, where: string): AwsValue => {
  const shape = shapeOf(model, ref.shape)
  if (shape.document === true) return new AwsDocument(value)
  if (value === null) return refuse("bad-value", `${where}: null`)
  switch (shape.type) {
    case "structure":
      return isJsonObject(value) ? structFromJson(model, ref.shape, value, where) : refuse("bad-value", `${where}: not an object`)
    case "list": {
      const member = shape.member
      if (!Array.isArray(value) || member === undefined) return refuse("bad-value", `${where}: not a list`)
      return value.map((item, i) => fromJson(model, member, item, `${where}[${i}]`))
    }
    case "map": {
      const valueRef = shape.value
      if (!isJsonObject(value) || valueRef === undefined) return refuse("bad-value", `${where}: not a map`)
      return record(Object.entries(value).map(([k, v]) => [k, fromJson(model, valueRef, v, `${where}{}`)] as const))
    }
    case "string":
    case "blob":
      return typeof value === "string" ? scalarFromText(model, ref, value, where) : refuse("bad-value", `${where}: not a string`)
    case "boolean":
      return typeof value === "boolean" ? value : refuse("bad-value", `${where}: not a boolean`)
    case "integer":
    case "long":
      return typeof value === "number" && Number.isSafeInteger(value) ? value : refuse("bad-value", `${where}: not an integer`)
    case "float":
    case "double":
      if (typeof value === "number") return value
      return typeof value === "string" && specialFloats[value] !== undefined
        ? scalarFromText(model, ref, value, where)
        : refuse("bad-value", `${where}: not a number`)
    case "timestamp":
      return typeof value === "number" || (typeof value === "string" && value !== "")
        ? value
        : refuse("bad-value", `${where}: not a timestamp`)
    default:
      return refuse("bad-value", `${where}: a ${shape.type} shape`)
  }
}

/**
 * A JSON object read as the structure `shapeName`: each key a member's JSON
 * key in its exact case, among the members `include` admits.
 */
export const structFromJson = (
  model: AwsServiceModel,
  shapeName: string,
  value: { readonly [key: string]: JsonValue },
  where: string,
  include: (ref: AwsMemberRef) => boolean = () => true,
): AwsStruct => {
  const shape = shapeOf(model, shapeName)
  const keys = Object.keys(value)
  checkUnion(shape, keys.length, where)
  return record(
    keys.map((key) => {
      const [member, ref] = memberByWireName(
        shape,
        key,
        (m, r) => (include(r) ? jsonWireName(m, r) : undefined),
        where,
      )
      const v = value[key]
      return [member, v === undefined ? refuse("bad-value", where) : fromJson(model, ref, v, `${where}.${member}`)] as const
    }),
  )
}

/** Every required member of `shapeName` but `skip`, a payload never read, present, and a string one non-empty. */
export const checkRequired = (
  model: AwsServiceModel,
  shapeName: string,
  members: AwsStruct,
  where: string,
  skip?: string,
): void => {
  const shape = shapeOf(model, shapeName)
  for (const name of shape.required ?? []) {
    if (name === skip) continue
    const v = members[name]
    if (v === undefined || v === "") refuse("missing-member", `${where}: the required member ${name} is missing or empty`)
  }
}
