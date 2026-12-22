/**
 * JSON values as Azure reads them, and values a template builds that scro
 * cannot tell. Azure reads member names in any case, and strict JSON refuses
 * two members that differ only in case, so `member` finds the one spelling.
 *
 * `unknownText` stands for a value scro cannot tell: a string that holds it
 * is known only around it. A check that looks for a risk counts an unknown
 * value as the risk.
 */
import { isJsonObject, type JsonObject, type JsonValue } from "../github/classify/json"

/** A character no JSON a client sends can mean by itself: `\u0000`. */
export const unknownText = "\u0000"

export const isUnknown = (value: JsonValue | undefined): boolean => typeof value === "string" && value.includes(unknownText)

/** The member `name` of `value` in any case; unknown when `value` is. */
export const member = (value: JsonValue | undefined, name: string): JsonValue | undefined => {
  if (isUnknown(value)) return unknownText
  if (value === undefined || !isJsonObject(value)) return undefined
  if (Object.hasOwn(value, name)) return value[name]
  const wanted = name.toLowerCase()
  const key = Object.keys(value).find((k) => k.toLowerCase() === wanted)
  return key === undefined ? undefined : value[key]
}

/** The value at a path of members. */
export const at = (value: JsonValue | undefined, ...path: ReadonlyArray<string>): JsonValue | undefined => path.reduce(member, value)

/** Every member at any depth, with its name in lower case and the object that holds it. */
export const eachMember = (value: JsonValue | undefined, visit: (name: string, value: JsonValue, holder: JsonObject) => void): void => {
  const open: Array<JsonValue> = value === undefined ? [] : [value]
  for (let next = open.pop(); next !== undefined; next = open.pop()) {
    if (Array.isArray(next)) open.push(...next)
    else if (isJsonObject(next)) {
      for (const [name, item] of Object.entries(next)) {
        visit(name.toLowerCase(), item, next)
        open.push(item)
      }
    }
  }
}

/** A string in lower case, or `undefined` for any other value. */
export const lower = (value: JsonValue | undefined): string | undefined => (typeof value === "string" ? value.toLowerCase() : undefined)

/** A known, nonempty string. */
export const text = (value: JsonValue | undefined): string | undefined => (typeof value === "string" && value !== "" && !isUnknown(value) ? value : undefined)

/** Whether a member is there and holds something: not `null`, an empty array or an empty object. */
export const present = (value: JsonValue | undefined): boolean =>
  value !== undefined && value !== null && value !== "" && !(Array.isArray(value) && value.length === 0) && !(isJsonObject(value) && Object.keys(value).length === 0)
