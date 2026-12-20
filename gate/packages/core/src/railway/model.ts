/**
 * The model data the Railway gate reads (`docs/design/railway.md` §8.1).
 * `scripts/generate-railway-models.ts` introspects Railway's public GraphQL
 * schema and fetches the `EnvironmentConfig` JSON Schema into
 * `vendor/railway/`, pinned by date and SHA-256, and writes `models.gen.ts`
 * from those copies. Railway publishes no schema repository, so the pin is
 * the copy's date and hash, not a commit.
 */

/** The endpoint the schema is introspected from, with no token. */
export const railwaySchemaUrl = "https://backboard.railway.com/graphql/v2"

/** The JSON Schema of the `EnvironmentConfig` scalar, which its description names. */
export const railwayEnvironmentSchemaUrl = "https://backboard.railway.com/schema/environment.schema.json"

/** One vendored copy: where it came from, when, and the SHA-256 of the vendored bytes. */
export interface RailwayPin {
  readonly url: string
  /** `YYYY-MM-DD`. */
  readonly date: string
  /** Lower-case hex SHA-256 of the vendored file. */
  readonly sha256: string
}

/**
 * What a member of an `EnvironmentConfig` holds, by its JSON Schema:
 * `object` lists its members, `map` takes any key, `array` holds items,
 * `value` is a scalar or a list of scalars, and `any` takes any JSON.
 */
export type PatchShape = "object" | "map" | "array" | "value" | "any"

/**
 * One member path of the `EnvironmentConfig` JSON Schema: `services`,
 * `services.*` for a map entry, `services.*.deploy.startCommand`, and `[]`
 * for an array's items (`stopServices[]`).
 */
export type PatchMember = readonly [path: string, shape: PatchShape]

export interface RailwayModel {
  readonly schema: RailwayPin
  readonly environmentSchema: RailwayPin
  /** The normalised SDL of `vendor/railway/schema.graphql`, byte for byte. */
  readonly sdl: string
  /** Every member path of the `EnvironmentConfig` JSON Schema (`patchMembersOf`). */
  readonly patchMembers: ReadonlyArray<PatchMember>
}

// ---------------------------------------------------------------- the patch member table

type Node = Readonly<Record<string, unknown>>

const isNode = (u: unknown): u is Node => typeof u === "object" && u !== null && !Array.isArray(u)

/** The schemas a schema stands for: itself, or each `anyOf` or `oneOf` branch, `null` left out. */
const branches = (u: unknown, root: Node, depth: number): ReadonlyArray<Node> => {
  if (!isNode(u) || depth > 16) return []
  const ref = u["$ref"]
  if (typeof ref === "string") {
    if (!ref.startsWith("#/")) throw new Error(`a $ref outside the document: ${ref}`)
    let target: unknown = root
    for (const part of ref.slice(2).split("/")) target = isNode(target) ? target[part.replaceAll("~1", "/").replaceAll("~0", "~")] : undefined
    return branches(target, root, depth + 1)
  }
  const anyOf = u["anyOf"] ?? u["oneOf"]
  if (Array.isArray(anyOf)) return anyOf.flatMap((b) => branches(b, root, depth + 1))
  return u["type"] === "null" ? [] : [u]
}

const shapeOf = (b: Node): PatchShape => {
  if (b["type"] === "array") return "array"
  if (b["type"] === "object" || isNode(b["properties"])) {
    if (isNode(b["properties"])) return "object"
    return isNode(b["additionalProperties"]) && Object.keys(b["additionalProperties"]).length > 0 ? "map" : b["additionalProperties"] === false ? "object" : "any"
  }
  return typeof b["type"] === "string" || b["const"] !== undefined || Array.isArray(b["enum"]) ? "value" : "any"
}

/**
 * The member table of the `EnvironmentConfig` JSON Schema: each path once,
 * sorted. A member whose branches disagree takes the widest shape the
 * branches allow: an object or a map and anything else is `any`, a value
 * and an array of values (`deploy.preDeployCommand`) is `value`.
 */
export const patchMembersOf = (schema: unknown): ReadonlyArray<PatchMember> => {
  if (!isNode(schema)) throw new Error("the environment schema is not a JSON object")
  const out = new Map<string, PatchShape>()
  const walk = (u: unknown, path: string, depth: number): void => {
    if (depth > 24) throw new Error(`${path}: the environment schema nests too deep`)
    const bs = branches(u, schema, 0)
    const shapes = new Set(bs.map(shapeOf))
    const containers = [...shapes].filter((s) => s === "object" || s === "map")
    const shape: PatchShape =
      shapes.size === 0 ? "any" : shapes.size === 1 ? (bs[0] === undefined ? "any" : shapeOf(bs[0])) : containers.length > 0 || shapes.has("any") ? "any" : "value"
    if (path !== "") out.set(path, shape)
    if (shape === "any") return
    for (const b of bs) {
      const s = shapeOf(b)
      const at = (name: string) => (path === "" ? name : `${path}.${name}`)
      if (s === "object" && isNode(b["properties"])) for (const [name, child] of Object.entries(b["properties"])) walk(child, at(name), depth + 1)
      else if (s === "map") walk(b["additionalProperties"], at("*"), depth + 1)
      else if (s === "array" && shape === "array") walk(b["items"], `${path}[]`, depth + 1)
    }
  }
  walk(schema, "", 0)
  return [...out.entries()].toSorted(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
}
