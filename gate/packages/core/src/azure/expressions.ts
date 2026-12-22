/**
 * The small part of the ARM template language the gate reads: parameters,
 * variables, string building and resource ids. Every other function, and
 * every value that is not in the request, is unknown (`values.ts`), so a
 * name, scope or role a template hides reads as unknown and never as safe.
 */
import type { JsonValue } from "../github/classify/json"
import { isJsonObject } from "../github/classify/json"
import type { AzureScope } from "./read"
import { eachMember, isUnknown, member, unknownText } from "./values"

/** The values a template builds may take more room than the body: past this many characters and members scro stops reading. */
const maxWork = 4_000_000
const maxDepth = 24

/** The template takes more work to read than `maxWork`. */
export class TooMuchWork {
  readonly _tag = "TooMuchWork"
}

export interface Budget {
  left: number
}
export const newBudget = (): Budget => ({ left: maxWork })

const spend = (budget: Budget, amount: number): void => {
  budget.left -= amount
  if (budget.left < 0) throw new TooMuchWork()
}

/** What an expression reads: the deployment's parameters and variables, and the scope it deploys to. */
export interface TemplateEnv {
  readonly budget: Budget
  readonly scope: AzureScope
  /** A parameter's value by its name in lower case, or `undefined` when the request gives none. */
  readonly parameter: (name: string) => JsonValue | undefined
  readonly variables: JsonValue | undefined
}

/** Whether a string is an expression: `[…]`, but not `[[…`, which is text. */
export const isExpression = (value: string): boolean => value.startsWith("[") && value.endsWith("]") && !value.startsWith("[[")

class Parser {
  pos = 0
  constructor(
    readonly source: string,
    readonly env: TemplateEnv,
    readonly depth: number,
  ) {}

  space(): void {
    while (/\s/.test(this.source.charAt(this.pos))) this.pos++
  }

  take(char: string): boolean {
    this.space()
    if (this.source.charAt(this.pos) !== char) return false
    this.pos++
    return true
  }

  /** One value with its `.name` and `[index]` parts; `undefined`: the text is not one scro reads. */
  expression(nesting: number): JsonValue | undefined {
    if (nesting > maxDepth) return undefined
    this.space()
    const char = this.source.charAt(this.pos)
    if (char === "'") return this.string()
    const number = /^-?\d+/.exec(this.source.slice(this.pos, this.pos + 24))?.[0]
    if (number !== undefined) {
      this.pos += number.length
      // ARM keeps 64-bit integers; one past what a number holds would read as another.
      return Number.isSafeInteger(Number(number)) ? Number(number) : unknownText
    }
    const name = /^[A-Za-z_][\w.]*/.exec(this.source.slice(this.pos, this.pos + 256))?.[0]
    if (name === undefined) return undefined
    this.pos += name.length
    if (!this.take("(")) return undefined
    const args: Array<JsonValue> = []
    if (!this.take(")")) {
      do {
        const arg = this.expression(nesting + 1)
        if (arg === undefined) return undefined
        args.push(arg)
      } while (this.take(","))
      if (!this.take(")")) return undefined
    }
    return this.parts(call(name.toLowerCase(), args, this.env, this.depth), nesting)
  }

  parts(start: JsonValue, nesting: number): JsonValue | undefined {
    let value = start
    for (;;) {
      if (this.take(".")) {
        const optional = this.take("?")
        const name = /^\w+/.exec(this.source.slice(this.pos, this.pos + 256))?.[0]
        if (name === undefined) return undefined
        this.pos += name.length
        value = optional ? unknownText : (member(value, name) ?? unknownText)
      } else if (this.take("[")) {
        const key = this.expression(nesting + 1)
        if (key === undefined || !this.take("]")) return undefined
        value = typeof key === "number" && Array.isArray(value) ? (value[key] ?? unknownText) : typeof key === "string" && !isUnknown(key) ? (member(value, key) ?? unknownText) : unknownText
      } else return value
    }
  }

  string(): string | undefined {
    let out = ""
    this.pos++
    for (;;) {
      const end = this.source.indexOf("'", this.pos)
      if (end < 0) return undefined
      out += this.source.slice(this.pos, end)
      this.pos = end + 1
      if (this.source.charAt(this.pos) !== "'") return out
      out += "'"
      this.pos++
    }
  }
}

/** A value as Azure writes it in a string; a boolean or a fraction it writes another way is unknown. */
const words = (value: JsonValue): string => (typeof value === "string" ? value : typeof value === "number" && Number.isSafeInteger(value) ? String(value) : unknownText)

/** `text` in another case, unknown past ASCII, where Azure's mapping and this one differ. */
const recased = (text: string, change: (ascii: string) => string): string => ([...text].every((c) => c.charCodeAt(0) < 128) ? change(text) : unknownText)

/**
 * ARM's `format` takes .NET's format strings. scro reads plain `{n}` items
 * only: an escaped brace, an alignment or a style reads as unknown, never as
 * another string than Azure builds.
 */
const format = (pattern: string, values: ReadonlyArray<string>): string => {
  if (/[{}]/.test(pattern.replace(/\{\d+\}/g, ""))) return unknownText
  return pattern.replace(/\{(\d+)\}/g, (_, i: string) => values[Number(i)] ?? unknownText)
}

const scopeId = (scope: AzureScope, part: "subscription" | "resourceGroup"): string => {
  const subscription = `/subscriptions/${scope.subscription ?? unknownText}`
  return part === "subscription" ? subscription : `${subscription}/resourceGroups/${scope.resourceGroup ?? unknownText}`
}

/** `{prefix}/providers/{type}/{names}`: each type part with its name. */
const providerId = (prefix: string, args: ReadonlyArray<string>): string => {
  const [type = unknownText, ...names] = args
  const [namespace = "", ...types] = type.split("/")
  return types.length !== names.length || isUnknown(type)
    ? `${prefix}/providers/${unknownText}`
    : `${prefix}/providers/${namespace}/${types.map((t, i) => `${t}/${names[i] ?? unknownText}`).join("/")}`
}

/** `resourceId([subscription], [resource group], type, names…)`: the first argument with a `/` is the type. */
const resourceId = (args: ReadonlyArray<string>, scope: AzureScope): string => {
  const at = args.findIndex((a) => a.includes("/"))
  if (at < 0 || at > 2 || args.slice(0, at).some(isUnknown)) return unknownText
  const subscription = at === 2 ? args[0] : undefined
  const group = at === 2 ? args[1] : at === 1 ? args[0] : undefined
  const target: AzureScope = {
    ...scope,
    ...(subscription === undefined ? {} : { subscription }),
    ...(group === undefined ? {} : { resourceGroup: group }),
  }
  return providerId(scopeId(target, target.resourceGroup === undefined ? "subscription" : "resourceGroup"), args.slice(at))
}

const call = (name: string, args: ReadonlyArray<JsonValue>, env: TemplateEnv, depth: number): JsonValue => {
  spend(env.budget, 8)
  const [first = unknownText] = args
  const texts = args.map(words)
  switch (name) {
    case "parameters":
      return typeof first === "string" && !isUnknown(first) ? (env.parameter(first.toLowerCase()) ?? unknownText) : unknownText
    case "variables": {
      const value = typeof first === "string" && !isUnknown(first) ? member(env.variables, first) : undefined
      return value === undefined ? unknownText : resolve(value, env, depth + 1)
    }
    case "concat": {
      if (args.some((a) => typeof a !== "string")) return unknownText
      const joined = texts.join("")
      spend(env.budget, joined.length)
      return joined
    }
    case "format": {
      const filled = format(texts[0] ?? unknownText, texts.slice(1))
      spend(env.budget, filled.length)
      return filled
    }
    case "tolower":
      return recased(texts[0] ?? unknownText, (ascii) => ascii.toLowerCase())
    case "toupper":
      return recased(texts[0] ?? unknownText, (ascii) => ascii.toUpperCase())
    case "string":
      return texts[0] ?? unknownText
    case "true":
      return true
    case "false":
      return false
    case "null":
      return null
    case "if": {
      const [when, then = unknownText, otherwise = unknownText] = args
      return when === true ? then : when === false ? otherwise : unknownText
    }
    case "subscription":
      return { id: scopeId(env.scope, "subscription"), subscriptionId: env.scope.subscription ?? unknownText }
    case "resourcegroup":
      return { id: scopeId(env.scope, "resourceGroup"), name: env.scope.resourceGroup ?? unknownText }
    case "resourceid":
      return resourceId(texts, env.scope)
    case "subscriptionresourceid": {
      const own = texts[0]?.includes("/") === true
      return providerId(own ? scopeId(env.scope, "subscription") : `/subscriptions/${texts[0] ?? unknownText}`, own ? texts : texts.slice(1))
    }
    case "tenantresourceid":
      return providerId("", texts)
    case "extensionresourceid":
      return providerId(texts[0] ?? unknownText, texts.slice(1))
    default:
      return unknownText
  }
}

const evaluate = (source: string, env: TemplateEnv, depth: number): JsonValue => {
  const parser = new Parser(source.slice(1, -1), env, depth)
  const value = parser.expression(0)
  parser.space()
  return value === undefined || parser.pos !== parser.source.length ? unknownText : value
}

/** `copy: [{name, input}]` inside an object writes the member `name`: read as one entry of it. */
const copied = (value: JsonValue): ReadonlyArray<readonly [string, JsonValue]> =>
  Array.isArray(value)
    ? value.flatMap((entry) => {
        const name = member(entry, "name")
        return typeof name === "string" ? [[name, [member(entry, "input") ?? unknownText]] as const] : []
      })
    : []

/** `value` with every expression in it read, each one scro cannot tell replaced by `unknownText`. */
export const resolve = (value: JsonValue, env: TemplateEnv, depth = 0): JsonValue => {
  spend(env.budget, typeof value === "string" ? value.length + 1 : 1)
  if (depth > maxDepth * 3) return unknownText
  if (typeof value === "string") return isExpression(value) ? evaluate(value, env, depth) : value.startsWith("[[") ? value.slice(1) : value
  if (Array.isArray(value)) return value.map((item) => resolve(item, env, depth + 1))
  if (!isJsonObject(value)) return value
  const out: Record<string, JsonValue> = {}
  const keys = new Map<string, string>()
  // Two members that resolve to one name could be read either way, so scro reads neither.
  const put = (name: string, item: JsonValue): void => {
    const known = keys.get(name.toLowerCase())
    if (known === undefined) keys.set(name.toLowerCase(), name)
    out[known ?? name] = known === undefined ? item : unknownText
  }
  for (const [name, item] of Object.entries(value)) {
    if (name.toLowerCase() === "copy" && Array.isArray(item)) {
      for (const [key, made] of copied(item)) put(key, resolve(made, env, depth + 1))
    } else {
      const key = isExpression(name) ? evaluate(name, env, depth) : name
      put(typeof key === "string" && !isUnknown(key) ? key : name, resolve(item, env, depth + 1))
    }
  }
  return out
}

/** The parameters a deployment runs with: the values it is given, then the template's defaults. */
export const templateEnv = (input: {
  readonly budget: Budget
  readonly scope: AzureScope
  readonly template: JsonValue
  /** `{name: {value}}`, already read in the deployment that gives them. */
  readonly given: JsonValue | undefined
}): TemplateEnv => {
  const declared = member(input.template, "parameters")
  const open = new Set<string>()
  const env: TemplateEnv = {
    budget: input.budget,
    scope: input.scope,
    variables: member(input.template, "variables"),
    parameter: (name) => {
      const entry = member(input.given, name)
      if (entry !== undefined) return member(entry, "value")
      const fallback = member(member(declared, name), "defaultValue")
      if (fallback === undefined || open.has(name)) return undefined
      open.add(name)
      try {
        return resolve(fallback, env, 1)
      } finally {
        open.delete(name)
      }
    },
  }
  return env
}

/** Whether an expression anywhere in `value` calls a `list*` function, which reads a resource's keys. */
export const listCalls = (value: JsonValue | undefined): ReadonlyArray<string> => {
  const calls = new Set<string>()
  const look = (item: JsonValue): void => {
    if (typeof item === "string" && isExpression(item)) for (const [, name] of item.matchAll(/\b(list[A-Za-z]*)\s*\(/gi)) if (name !== undefined) calls.add(name)
    if (Array.isArray(item)) item.forEach(look)
  }
  if (value !== undefined) look(value)
  eachMember(value, (_, item) => look(item))
  return [...calls]
}
