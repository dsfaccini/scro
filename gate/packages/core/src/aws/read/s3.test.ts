/**
 * The S3 operation matcher (`gate/docs/design/aws-gate.md` §3, "S3 operation
 * matcher"): every operation's own request, then every pair of the 13 groups
 * in both directions, each with the other's required members added, emptied
 * and in another case, and every subresource key in another case or with a
 * value.
 */
import { assert, describe, it } from "@effect/vitest"
import type { AwsOperation } from "../model"
import { awsModels } from "../models.gen"
import { Refusal } from "./refusal"
import { inputShape, membersAt, parseTemplate } from "./rest"
import { matchS3, s3Aliases, s3OffTable, s3Routes, type S3Target } from "./s3"
import type { QueryPair } from "./url"

const s3 = awsModels.find((m) => m.serviceModel === "s3")
if (s3 === undefined) throw new Error("no S3 model")
const model = s3

interface Wire {
  readonly target: S3Target
  readonly pairs: ReadonlyArray<QueryPair>
  readonly headers: Readonly<Record<string, string>>
}

const sample = (shape: string): string => {
  switch (model.shapes[shape]?.type) {
    case "integer":
    case "long":
      return "1"
    case "boolean":
      return "true"
    case "timestamp":
      return "2026-01-01T00:00:00Z"
    default:
      return "v"
  }
}

/** The members an operation requires besides its labels: query keys and header names, with sample values. */
const extras = (op: AwsOperation) => {
  const shape = inputShape(model, op)
  const required = new Set(shape?.required ?? [])
  return {
    query: membersAt(shape, "querystring")
      .filter(([m]) => required.has(m))
      .map(([m, r]) => [r.locationName ?? m, sample(r.shape)] as const),
    headers: membersAt(shape, "header")
      .filter(([m]) => required.has(m))
      .map(([m, r]) => [(r.locationName ?? m).toLowerCase(), sample(r.shape)] as const),
  }
}

/** The request botocore would send with only the required members. */
const minimal = (op: AwsOperation): Wire => {
  const template = parseTemplate(op.http.requestUri)
  const segments = template.segments.map((s) => (s._tag === "Literal" ? s.text : s.name === "Bucket" ? "my-bucket" : "k"))
  const e = extras(op)
  return {
    target: { bucket: segments.length > 0 ? "my-bucket" : undefined, segments },
    pairs: [
      ...template.literals.map((l) => ({ name: l.name, value: l.value ?? "", bare: l.value === undefined })),
      ...e.query.map(([name, value]) => ({ name, value, bare: false })),
    ],
    headers: Object.fromEntries(e.headers),
  }
}

const with_ = (wire: Wire, op: AwsOperation, value: (v: string) => string, name: (n: string) => string = (n) => n): Wire => {
  const e = extras(op)
  const have = new Set(wire.pairs.map((p) => p.name))
  return {
    target: wire.target,
    pairs: [...wire.pairs, ...e.query.filter(([n]) => !have.has(n)).map(([n, v]) => ({ name: name(n), value: value(v), bare: false }))],
    headers: { ...Object.fromEntries(e.headers.map(([n, v]) => [n, value(v)])), ...wire.headers },
  }
}

const match = (method: string, wire: Wire): string => {
  try {
    return matchS3(model, method, wire.target, wire.pairs, wire.headers).operation.name
  } catch (error) {
    if (error instanceof Refusal) return error.code
    throw error
  }
}

/** What an operation's own request reads as: an alias as its current operation, `ListDirectoryBuckets` as `ListBuckets`. */
const expected = (name: string): string => s3Aliases[name] ?? (name === "ListDirectoryBuckets" ? "ListBuckets" : name)

const groupKey = (op: AwsOperation): string => {
  const [path, query] = op.http.requestUri.split("?")
  const keys = (query ?? "")
    .split("&")
    .filter((k) => k !== "" && !k.startsWith("x-id"))
    .sort()
  return `${op.http.method} ${path} ?${keys.join("&")}`
}

const groups = [...Map.groupBy(model.operations, groupKey).values()].filter((g) => g.length > 1)

const extrasKey = (op: AwsOperation): string => {
  const e = extras(op)
  return [...e.query.map(([n]) => `q:${n}`), ...e.headers.map(([n]) => `h:${n}`)].sort().join(",")
}

describe("S3 operation matcher", () => {
  it("groups S3's operations into the 13 of two or more", () => {
    assert.deepStrictEqual(
      groups.map((g) => g.map((o) => o.name).sort().join(",")).sort(),
      [
        "AbortMultipartUpload,DeleteObject",
        "CopyObject,PutObject,UploadPart,UploadPartCopy",
        "GetBucketAnalyticsConfiguration,ListBucketAnalyticsConfigurations",
        "GetBucketIntelligentTieringConfiguration,ListBucketIntelligentTieringConfigurations",
        "GetBucketInventoryConfiguration,ListBucketInventoryConfigurations",
        "GetBucketLifecycle,GetBucketLifecycleConfiguration",
        "GetBucketMetricsConfiguration,ListBucketMetricsConfigurations",
        "GetBucketNotification,GetBucketNotificationConfiguration",
        "GetObject,ListParts",
        "GetObjectAnnotation,ListObjectAnnotations",
        "ListBuckets,ListDirectoryBuckets",
        "PutBucketLifecycle,PutBucketLifecycleConfiguration",
        "PutBucketNotification,PutBucketNotificationConfiguration",
      ],
    )
  })

  it("leaves out the aliases, the directory-bucket operations and the hostPrefix ones", () => {
    const routed = new Set(s3Routes(model).map((r) => r.operation.name))
    assert.deepStrictEqual(
      model.operations.filter((o) => o.deprecated === true).map((o) => o.name).sort(),
      Object.keys(s3Aliases).sort(),
    )
    for (const name of [...Object.keys(s3Aliases), ...s3OffTable, "WriteGetObjectResponse"]) assert.isFalse(routed.has(name), name)
    for (const current of Object.values(s3Aliases)) assert.isTrue(routed.has(current), current)
  })

  it.each(model.operations.map((o) => [o.name, o] as const))("%s: its own request", (name, op) => {
    if (op.hostPrefix !== undefined || name === "CreateSession") return
    assert.strictEqual(match(op.http.method, minimal(op)), expected(name))
  })

  const pairs = groups.flatMap((g) => g.flatMap((a) => g.filter((b) => b !== a).map((b) => [a.name, b.name, a, b, g] as const)))

  it.each(pairs)("%s with %s's required members", (_, __, a, b, g) => {
    const union = new Set([...extrasKey(a).split(","), ...extrasKey(b).split(",")].filter((k) => k !== ""))
    const target = g.find((o) => extrasKey(o) === [...union].sort().join(","))
    assert.strictEqual(match(a.http.method, with_(minimal(a), b, (v) => v)), target === undefined ? "no-s3-operation" : expected(target.name))
  })

  it.each(pairs)("%s with %s's required members empty", (_, __, a, b) => {
    const added = extrasKey(b)
      .split(",")
      .filter((k) => k !== "" && !extrasKey(a).split(",").includes(k))
    if (added.length === 0) return
    const wire = minimal(a)
    const e = extras(b)
    const have = new Set(wire.pairs.map((p) => p.name))
    const emptied: Wire = {
      target: wire.target,
      pairs: [...wire.pairs, ...e.query.filter(([n]) => !have.has(n)).map(([name]) => ({ name, value: "", bare: false }))],
      headers: { ...Object.fromEntries(e.headers.filter(([n]) => wire.headers[n] === undefined).map(([n]) => [n, ""])), ...wire.headers },
    }
    assert.strictEqual(match(a.http.method, emptied), "no-s3-operation")
    const bare: Wire = { ...emptied, pairs: emptied.pairs.map((p) => (have.has(p.name) ? p : { ...p, bare: true })) }
    assert.strictEqual(match(a.http.method, bare), "no-s3-operation")
  })

  it.each(pairs)("%s with %s's required query keys in another case", (_, __, a, b) => {
    const have = new Set(minimal(a).pairs.map((p) => p.name))
    if (extras(b).query.every(([n]) => have.has(n))) return
    const upper = (n: string) => n.charAt(0).toUpperCase() + n.slice(1)
    const wire = with_({ ...minimal(a), headers: {} }, b, (v) => v, upper)
    assert.strictEqual(match(a.http.method, { ...wire, headers: minimal(a).headers }), "no-s3-operation")
  })

  it.each(s3Routes(model).filter((r) => r.template.literals.length > 0).map((r) => [r.operation.name, r] as const))(
    "%s: a subresource key in another case or with a value never reads as it",
    (name, route) => {
      const wire = minimal(route.operation)
      const literals = new Set(route.template.literals.map((l) => l.name))
      const upper: Wire = { ...wire, pairs: wire.pairs.map((p) => (literals.has(p.name) ? { ...p, name: p.name.toUpperCase() } : p)) }
      assert.strictEqual(match(route.operation.http.method, upper), "no-s3-operation", name)
      const valued: Wire = {
        ...wire,
        pairs: wire.pairs.map((p) => (literals.has(p.name) ? (p.bare ? { ...p, bare: false, value: "x" } : { ...p, value: `${p.value}x` }) : p)),
      }
      assert.strictEqual(match(route.operation.http.method, valued), "no-s3-operation", name)
    },
  )
})
