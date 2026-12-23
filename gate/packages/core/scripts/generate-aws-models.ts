/**
 * Regenerates the AWS gate's model data (`gate/docs/design/aws-gate.md` §3,
 * "Model data"):
 *
 * - `src/aws/models.gen.ts`, the trimmed service models, from botocore's
 *   `service-2.json` at `pinnedBotocore` and the vendored service reference;
 * - `proxy/docs/testdata/aws_headers.json`, the AWS gate's declared headers;
 * - `proxy/docs/testdata/aws_floor.json`, the mint guard markers and the
 *   never-fetch operations.
 *
 *   bun run --filter @scro/core generate:aws-models
 *       Regenerate at the pin from the vendored service reference. Byte-identical
 *       to the committed files unless a hand-kept list changed.
 *   bun run --filter @scro/core generate:aws-models --refresh-service-reference
 *       Also fetch the live service reference and rewrite its vendored copy.
 *   bun run --filter @scro/core generate:aws-models --diff <botocore version> --report <path>
 *       Write nothing in the tree. Build the models at that version with the
 *       live service reference, compare them with `models.gen.ts`, and write a
 *       Markdown report to <path> when anything in scope changed. Used by the
 *       weekly model job (C34).
 *
 * Bump `pinnedBotocore` on purpose: `src/aws/decisions.test.ts` then fails
 * until each new or changed operation is decided.
 */
import { Effect, Result, Schema } from "effect"
import type {
  AccessLevel,
  AwsMemberRef,
  AwsOperation,
  AwsServiceModel,
  AwsShape,
  SensitiveMembers,
  ServiceModelName,
} from "../src/aws/model"
import { serviceModelNames } from "../src/aws/model"
import { awsModels } from "../src/aws/models.gen"
import { declaredHeaders, floor } from "../src/aws/shared-files"
import { secretMembers } from "../src/aws/secret-members"
import { upkeepReport } from "../src/aws/upkeep"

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

export const pinnedBotocore = "1.44.15"

/** Each service model's directory under `botocore/data/`. */
const apiVersions: Readonly<Record<ServiceModelName, string>> = {
  iam: "2010-05-08",
  sts: "2011-06-15",
  bedrock: "2023-04-20",
  "bedrock-runtime": "2023-09-30",
  secretsmanager: "2017-10-17",
  ssm: "2014-11-06",
  ec2: "2016-11-15",
  servicequotas: "2019-06-24",
  s3: "2006-03-01",
}

/** botocore's directory and boto3 client name when it differs from `endpointPrefix`. */
const botocoreName = (model: ServiceModelName): string => (model === "servicequotas" ? "service-quotas" : model)

/** The service reference file that holds each service model's operations. */
const referenceService = (model: ServiceModelName): string => (model === "bedrock-runtime" ? "bedrock" : model)

const modelsOut = "src/aws/models.gen.ts"
const referenceOut = "vendor/aws/service-reference.json"
const headersOut = "../../../proxy/docs/testdata/aws_headers.json"
const floorOut = "../../../proxy/docs/testdata/aws_floor.json"

// botocore service-2.json, the members the generator reads.

const RawRef = Schema.Struct({
  shape: Schema.String,
  location: Schema.optionalKey(Schema.String),
  locationName: Schema.optionalKey(Schema.String),
  queryName: Schema.optionalKey(Schema.String),
  idempotencyToken: Schema.optionalKey(Schema.Boolean),
  flattened: Schema.optionalKey(Schema.Boolean),
  xmlAttribute: Schema.optionalKey(Schema.Boolean),
  xmlNamespace: Schema.optionalKey(Schema.Struct({ uri: Schema.String })),
  streaming: Schema.optionalKey(Schema.Boolean),
  eventpayload: Schema.optionalKey(Schema.Boolean),
  hostLabel: Schema.optionalKey(Schema.Boolean),
  jsonvalue: Schema.optionalKey(Schema.Boolean),
  deprecated: Schema.optionalKey(Schema.Boolean),
})
type RawRef = typeof RawRef.Type

const RawShape = Schema.Struct({
  type: Schema.String,
  members: Schema.optionalKey(Schema.Record(Schema.String, RawRef)),
  required: Schema.optionalKey(Schema.Array(Schema.String)),
  member: Schema.optionalKey(RawRef),
  key: Schema.optionalKey(RawRef),
  value: Schema.optionalKey(RawRef),
  payload: Schema.optionalKey(Schema.String),
  sensitive: Schema.optionalKey(Schema.Boolean),
  document: Schema.optionalKey(Schema.Boolean),
  union: Schema.optionalKey(Schema.Boolean),
  flattened: Schema.optionalKey(Schema.Boolean),
  event: Schema.optionalKey(Schema.Boolean),
  eventstream: Schema.optionalKey(Schema.Boolean),
  streaming: Schema.optionalKey(Schema.Boolean),
  locationName: Schema.optionalKey(Schema.String),
  xmlNamespace: Schema.optionalKey(Schema.Struct({ uri: Schema.String })),
})
type RawShape = typeof RawShape.Type

const RawOperation = Schema.Struct({
  name: Schema.String,
  http: Schema.Struct({
    method: Schema.String,
    requestUri: Schema.String,
    responseCode: Schema.optionalKey(Schema.Number),
  }),
  input: Schema.optionalKey(
    Schema.Struct({
      shape: Schema.String,
      locationName: Schema.optionalKey(Schema.String),
      xmlNamespace: Schema.optionalKey(Schema.Struct({ uri: Schema.String })),
    }),
  ),
  output: Schema.optionalKey(Schema.Struct({ shape: Schema.String })),
  authtype: Schema.optionalKey(Schema.String),
  endpoint: Schema.optionalKey(Schema.Struct({ hostPrefix: Schema.String })),
  deprecated: Schema.optionalKey(Schema.Boolean),
})

const RawModel = Schema.Struct({
  metadata: Schema.Struct({
    apiVersion: Schema.String,
    endpointPrefix: Schema.String,
    protocols: Schema.Array(Schema.String),
    jsonVersion: Schema.optionalKey(Schema.String),
    targetPrefix: Schema.optionalKey(Schema.String),
    signingName: Schema.optionalKey(Schema.String),
    xmlNamespace: Schema.optionalKey(Schema.String),
    globalEndpoint: Schema.optionalKey(Schema.String),
  }),
  operations: Schema.Record(Schema.String, RawOperation),
  shapes: Schema.Record(Schema.String, RawShape),
})
type RawModel = typeof RawModel.Type

// The service reference, the members the generator reads.

const RawReference = Schema.Struct({
  Name: Schema.String,
  Version: Schema.String,
  Actions: Schema.Array(
    Schema.Struct({
      Name: Schema.String,
      Annotations: Schema.optionalKey(
        Schema.Struct({ Properties: Schema.Record(Schema.String, Schema.Boolean) }),
      ),
    }),
  ),
  Operations: Schema.optionalKey(Schema.Array(
    Schema.Struct({
      Name: Schema.String,
      AuthorizedActions: Schema.optionalKey(Schema.Array(Schema.Struct({ Name: Schema.String, Service: Schema.String }))),
      SDK: Schema.optionalKey(
        Schema.Array(Schema.Struct({ Name: Schema.String, Method: Schema.String, Package: Schema.String })),
      ),
    }),
  )),
})
type RawReference = typeof RawReference.Type

const AccessLevelSchema = Schema.Literals(["List", "Read", "Write", "Permissions management", "Tagging"])

/** The vendored, trimmed service reference: per service model, operation to IAM actions with access levels. */
const VendoredReference = Schema.Struct({
  description: Schema.String,
  versions: Schema.Record(Schema.String, Schema.String),
  operations: Schema.Record(
    Schema.String,
    Schema.Record(
      Schema.String,
      Schema.Array(Schema.Struct({ service: Schema.String, action: Schema.String, accessLevel: AccessLevelSchema })),
    ),
  ),
})
type VendoredReference = typeof VendoredReference.Type

const decode = <T>(schema: Schema.Decoder<T>, value: unknown, what: string) =>
  Effect.fromResult(
    Result.mapError(
      Schema.decodeUnknownResult(schema)(value),
      (e) => new Error(`${what}: ${e.message}`),
    ),
  )

const getJson = (url: string) =>
  Effect.promise(async () => {
    const response = await fetch(url)
    if (!response.ok) throw new Error(`GET ${url}: ${response.status}`)
    return response.json()
  })

const accessLevelOf = (properties: Readonly<Record<string, boolean>> | undefined): AccessLevel => {
  const p = properties ?? {}
  if (p["IsPermissionManagement"] === true) return "Permissions management"
  if (p["IsTaggingOnly"] === true) return "Tagging"
  if (p["IsWrite"] === true) return "Write"
  if (p["IsList"] === true) return "List"
  return "Read"
}

/** botocore's `xform_name`, which the service reference's boto3 `Method` follows. */
const snakeCase = (name: string): string =>
  name
    .replace(/(.)([A-Z][a-z]+)/g, "$1_$2")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()

const fetchReference = (service: string) =>
  Effect.flatMap(
    getJson(`https://servicereference.us-east-1.amazonaws.com/v1/${service}/${service}.json`),
    (json) => decode(RawReference, json, `service reference ${service}`),
  )

/** Fetches the live service reference and joins it to the models by each operation's boto3 client and method. */
const liveReference = (models: Readonly<Record<ServiceModelName, RawModel>>) =>
  Effect.gen(function* () {
    const files = new Map<string, RawReference>()
    for (const model of serviceModelNames) {
      const service = referenceService(model)
      if (!files.has(service)) files.set(service, yield* fetchReference(service))
    }
    const operations: Record<string, Record<string, Array<{ service: string; action: string; accessLevel: AccessLevel }>>> = {}
    const pending: Array<{ model: string; operation: string; actions: ReadonlyArray<{ Name: string; Service: string }> }> = []
    for (const model of serviceModelNames) {
      const file = files.get(referenceService(model))
      if (file === undefined) return yield* Effect.die(new Error(`no service reference for ${model}`))
      const byMethod = new Map<string, ReadonlyArray<{ Name: string; Service: string }>>()
      const boto = botocoreName(model)
      for (const op of file.Operations ?? []) {
        for (const sdk of op.SDK ?? []) {
          if (sdk.Package !== "Boto3" || sdk.Name !== boto) continue
          if (byMethod.has(sdk.Method)) return yield* Effect.die(new Error(`two operations for ${model}.${sdk.Method}`))
          byMethod.set(sdk.Method, op.AuthorizedActions ?? [])
        }
      }
      for (const name of Object.keys(models[model].operations).sort()) {
        pending.push({ model, operation: name, actions: byMethod.get(snakeCase(name)) ?? [] })
      }
    }
    // Authorized actions may name another service (iam:PassRole, s3tables:PutTablePolicy).
    for (const p of pending) {
      for (const a of p.actions) {
        if (!files.has(a.Service)) files.set(a.Service, yield* fetchReference(a.Service))
      }
    }
    const levels = new Map<string, AccessLevel>()
    for (const [service, file] of files) {
      for (const action of file.Actions) levels.set(`${service}:${action.Name}`, accessLevelOf(action.Annotations?.Properties))
    }
    for (const p of pending) {
      const row = (operations[p.model] ??= {})
      row[p.operation] = p.actions
        .map((a) => {
          const level = levels.get(`${a.Service}:${a.Name}`)
          if (level === undefined) throw new Error(`no access level for ${a.Service}:${a.Name}`)
          return { service: a.Service, action: a.Name, accessLevel: level }
        })
        .sort((x, y) => (`${x.service}:${x.action}` < `${y.service}:${y.action}` ? -1 : 1))
    }
    const versions: Record<string, string> = {}
    for (const service of [...files.keys()].sort()) {
      const file = files.get(service)
      if (file !== undefined) versions[service] = file.Version
    }
    const reference: VendoredReference = {
      description:
        "The AWS service reference (https://servicereference.us-east-1.amazonaws.com), joined to the botocore service models by each operation's boto3 client and method, trimmed to the authorized actions and their access levels. Written by gate/packages/core/scripts/generate-aws-models.ts --refresh-service-reference.",
      versions,
      operations,
    }
    return reference
  })

const trimRef = (ref: RawRef): AwsMemberRef => ({
  shape: ref.shape,
  ...(ref.location === undefined ? {} : { location: ref.location }),
  ...(ref.locationName === undefined ? {} : { locationName: ref.locationName }),
  ...(ref.queryName === undefined ? {} : { queryName: ref.queryName }),
  ...(ref.idempotencyToken === true ? { idempotencyToken: true } : {}),
  ...(ref.flattened === true ? { flattened: true } : {}),
  ...(ref.xmlAttribute === true ? { xmlAttribute: true } : {}),
  ...(ref.xmlNamespace === undefined ? {} : { xmlNamespace: ref.xmlNamespace.uri }),
  ...(ref.streaming === true ? { streaming: true } : {}),
  ...(ref.eventpayload === true ? { eventpayload: true } : {}),
  ...(ref.hostLabel === true ? { hostLabel: true } : {}),
  ...(ref.jsonvalue === true ? { jsonvalue: true } : {}),
  ...(ref.deprecated === true ? { deprecated: true } : {}),
})

const trimShape = (shape: RawShape): AwsShape => ({
  type: shape.type,
  ...(shape.members === undefined
    ? {}
    : { members: Object.fromEntries(Object.entries(shape.members).map(([k, v]) => [k, trimRef(v)])) }),
  ...(shape.required === undefined ? {} : { required: shape.required }),
  ...(shape.member === undefined ? {} : { member: trimRef(shape.member) }),
  ...(shape.key === undefined ? {} : { key: trimRef(shape.key) }),
  ...(shape.value === undefined ? {} : { value: trimRef(shape.value) }),
  ...(shape.payload === undefined ? {} : { payload: shape.payload }),
  ...(shape.sensitive === true ? { sensitive: true } : {}),
  ...(shape.document === true ? { document: true } : {}),
  ...(shape.union === true ? { union: true } : {}),
  ...(shape.flattened === true ? { flattened: true } : {}),
  ...(shape.event === true ? { event: true } : {}),
  ...(shape.eventstream === true ? { eventstream: true } : {}),
  ...(shape.streaming === true ? { streaming: true } : {}),
  ...(shape.locationName === undefined ? {} : { locationName: shape.locationName }),
  ...(shape.xmlNamespace === undefined ? {} : { xmlNamespace: shape.xmlNamespace.uri }),
})

const shapeOf = (raw: RawModel, name: string): RawShape => {
  const shape = raw.shapes[name]
  if (shape === undefined) throw new Error(`missing shape ${name}`)
  return shape
}

const childRefs = (shape: RawShape): ReadonlyArray<readonly [string, RawRef]> => [
  ...Object.entries(shape.members ?? {}).map(([k, v]): readonly [string, RawRef] => [`.${k}`, v]),
  ...(shape.member === undefined ? [] : [["[]", shape.member] as const]),
  ...(shape.key === undefined ? [] : [["{key}", shape.key] as const]),
  ...(shape.value === undefined ? [] : [["{}", shape.value] as const]),
]

/** The sensitive members under a root shape. A sensitive shape is one occurrence; the walk stops there. */
const sensitiveUnder = (raw: RawModel, root: string): SensitiveMembers => {
  const out: Record<string, Array<string>> = {}
  const walk = (name: string, path: string, seen: ReadonlySet<string>): void => {
    const shape = shapeOf(raw, name)
    if (shape.sensitive === true) {
      ;(out[name] ??= []).push(path)
      return
    }
    if (seen.has(name)) return
    const next = new Set(seen).add(name)
    for (const [step, ref] of childRefs(shape)) walk(ref.shape, (path + step).replace(/^\./, ""), next)
  }
  walk(root, "", new Set())
  return Object.fromEntries(Object.entries(out).sort(([a], [b]) => (a < b ? -1 : 1)))
}

/** Every member path under a root shape, for checking the hand-kept lists. */
export const memberPaths = (raw: RawModel, root: string): ReadonlySet<string> => {
  const out = new Set<string>()
  const walk = (name: string, path: string, seen: ReadonlySet<string>): void => {
    if (seen.has(name)) return
    const next = new Set(seen).add(name)
    for (const [step, ref] of childRefs(shapeOf(raw, name))) {
      const p = (path + step).replace(/^\./, "")
      out.add(p)
      walk(ref.shape, p, next)
    }
  }
  walk(root, "", new Set())
  return out
}

const reachable = (raw: RawModel, roots: ReadonlyArray<string>): ReadonlyArray<string> => {
  const seen = new Set<string>()
  const stack = [...roots]
  while (stack.length > 0) {
    const name = stack.pop()
    if (name === undefined || seen.has(name)) continue
    seen.add(name)
    for (const [, ref] of childRefs(shapeOf(raw, name))) stack.push(ref.shape)
  }
  return [...seen].sort()
}

const buildModel = (
  model: ServiceModelName,
  raw: RawModel,
  reference: VendoredReference,
): AwsServiceModel => {
  const joined = reference.operations[model] ?? {}
  const accessLevels: Record<string, AccessLevel> = {}
  const operations: Array<AwsOperation> = Object.keys(raw.operations)
    .sort()
    .map((name) => {
      const op = raw.operations[name]
      if (op === undefined || op.name !== name) throw new Error(`${model}.${name}: name mismatch`)
      const joinedActions = joined[name] ?? []
      for (const a of joinedActions) accessLevels[`${a.service}:${a.action}`] = a.accessLevel
      const iamActions = joinedActions.map((a) => `${a.service}:${a.action}`)
      return {
        name,
        http: {
          method: op.http.method,
          requestUri: op.http.requestUri,
          ...(op.http.responseCode === undefined ? {} : { responseCode: op.http.responseCode }),
        },
        ...(op.input === undefined
          ? {}
          : {
              input: {
                shape: op.input.shape,
                ...(op.input.locationName === undefined ? {} : { locationName: op.input.locationName }),
                ...(op.input.xmlNamespace === undefined ? {} : { xmlNamespace: op.input.xmlNamespace.uri }),
              },
            }),
        ...(op.authtype === undefined ? {} : { authtype: op.authtype }),
        ...(op.endpoint === undefined ? {} : { hostPrefix: op.endpoint.hostPrefix }),
        ...(op.deprecated === true ? { deprecated: true } : {}),
        iamActions,
        passRole: iamActions.includes("iam:PassRole"),
        sensitive: {
          input: op.input === undefined ? {} : sensitiveUnder(raw, op.input.shape),
          output: op.output === undefined ? {} : sensitiveUnder(raw, op.output.shape),
        },
      }
    })
  const inputs = operations.flatMap((o) => (o.input === undefined ? [] : [o.input.shape]))
  const shapes = Object.fromEntries(reachable(raw, inputs).map((name) => [name, trimShape(shapeOf(raw, name))]))
  const m = raw.metadata
  return {
    serviceModel: model,
    apiVersion: m.apiVersion,
    protocols: m.protocols,
    ...(m.jsonVersion === undefined ? {} : { jsonVersion: m.jsonVersion }),
    ...(m.targetPrefix === undefined ? {} : { targetPrefix: m.targetPrefix }),
    signingName: m.signingName ?? m.endpointPrefix,
    ...(m.xmlNamespace === undefined ? {} : { xmlNamespace: m.xmlNamespace }),
    ...(m.globalEndpoint === undefined ? {} : { globalEndpoint: m.globalEndpoint }),
    accessLevels: Object.fromEntries(Object.entries(accessLevels).sort(([a], [b]) => (a < b ? -1 : 1))),
    operations,
    shapes,
  }
}

/** Every path on the secret-member list must exist in the model, or the list is stale. */
const checkSecretPaths = (models: Readonly<Record<ServiceModelName, RawModel>>): ReadonlyArray<string> => {
  const problems: Array<string> = []
  for (const model of serviceModelNames) {
    const raw = models[model]
    for (const [name, sides] of Object.entries(secretMembers[model])) {
      const op = raw.operations[name]
      if (op === undefined) {
        problems.push(`${model}.${name}: not an operation`)
        continue
      }
      for (const [side, root] of [
        ["input", op.input?.shape],
        ["output", op.output?.shape],
      ] as const) {
        const paths = side === "input" ? sides.input : sides.output
        if (paths === undefined) continue
        const known = root === undefined ? new Set<string>() : memberPaths(raw, root)
        for (const path of paths) if (!known.has(path)) problems.push(`${model}.${name} ${side} ${path}: no such member`)
      }
    }
  }
  return problems
}

const json = (value: unknown): string => `${JSON.stringify(value, null, 2)}\n`

const renderModels = (version: string, models: ReadonlyArray<AwsServiceModel>): string => {
  const lines = [
    `// Generated by scripts/generate-aws-models.ts from boto/botocore@${version}`,
    `// botocore/data/{service}/{version}/service-2.json and vendor/aws/service-reference.json.`,
    `// Do not edit. Regenerate with \`bun run --filter @scro/core generate:aws-models\`.`,
    ``,
    `import type { AwsServiceModel } from "./model"`,
    ``,
    `export const botocoreVersion = ${JSON.stringify(version)}`,
    ``,
    `export const awsModels: ReadonlyArray<AwsServiceModel> = [`,
  ]
  for (const model of models) {
    const { operations, shapes, ...head } = model
    lines.push(`  {`)
    for (const [k, v] of Object.entries(head)) lines.push(`    ${JSON.stringify(k)}: ${JSON.stringify(v)},`)
    lines.push(`    "operations": [`)
    for (const op of operations) lines.push(`      ${JSON.stringify(op)},`)
    lines.push(`    ],`)
    lines.push(`    "shapes": {`)
    for (const [name, shape] of Object.entries(shapes)) lines.push(`      ${JSON.stringify(name)}: ${JSON.stringify(shape)},`)
    lines.push(`    },`)
    lines.push(`  },`)
  }
  lines.push(`]`, ``)
  return lines.join("\n")
}

const fetchModels = (version: string) =>
  Effect.gen(function* () {
    const out: Partial<Record<ServiceModelName, RawModel>> = {}
    for (const model of serviceModelNames) {
      const url = `https://raw.githubusercontent.com/boto/botocore/${version}/botocore/data/${botocoreName(model)}/${apiVersions[model]}/service-2.json`
      out[model] = yield* decode(RawModel, yield* getJson(url), url)
    }
    const all: Record<ServiceModelName, RawModel> = {
      iam: yield* present(out.iam),
      sts: yield* present(out.sts),
      bedrock: yield* present(out.bedrock),
      "bedrock-runtime": yield* present(out["bedrock-runtime"]),
      secretsmanager: yield* present(out.secretsmanager),
      ssm: yield* present(out.ssm),
      ec2: yield* present(out.ec2),
      servicequotas: yield* present(out.servicequotas),
      s3: yield* present(out.s3),
    }
    return all
  })

const present = <A>(value: A | undefined) =>
  value === undefined ? Effect.die(new Error("missing service model")) : Effect.succeed(value)

const argValue = (flag: string): string | undefined => {
  const i = Bun.argv.indexOf(flag)
  return i === -1 ? undefined : Bun.argv[i + 1]
}

const main = Effect.gen(function* () {
  const diffVersion = argValue("--diff")
  if (diffVersion !== undefined) {
    const reportPath = argValue("--report")
    if (reportPath === undefined) return yield* Effect.die(new Error("--diff needs --report <path>"))
    if (!/^\d+\.\d+\.\d+$/.test(diffVersion)) return yield* Effect.die(new Error("version must be x.y.z"))
    const raw = yield* fetchModels(diffVersion)
    const reference = yield* liveReference(raw)
    const next = serviceModelNames.map((m) => buildModel(m, raw[m], reference))
    const report = upkeepReport({ pinned: pinnedBotocore, latest: diffVersion, before: awsModels, after: next })
    if (report === undefined) {
      console.log(`no change in scope between botocore ${pinnedBotocore} and ${diffVersion}`)
      return
    }
    yield* Effect.promise(() => Bun.write(reportPath, report))
    console.log(`wrote ${reportPath}`)
    return
  }

  const raw = yield* fetchModels(pinnedBotocore)
  const reference = Bun.argv.includes("--refresh-service-reference")
    ? yield* liveReference(raw)
    : yield* decode(
        VendoredReference,
        JSON.parse(yield* Effect.promise(() => Bun.file(referenceOut).text())),
        referenceOut,
      )
  const problems = checkSecretPaths(raw)
  if (problems.length > 0) return yield* Effect.die(new Error(`secret-members.ts:\n${problems.join("\n")}`))
  const models = serviceModelNames.map((m) => buildModel(m, raw[m], reference))
  yield* Effect.promise(() => Bun.write(referenceOut, json(reference)))
  yield* Effect.promise(() => Bun.write(modelsOut, renderModels(pinnedBotocore, models)))
  yield* Effect.promise(() => Bun.write(headersOut, json(declaredHeaders(pinnedBotocore, models))))
  yield* Effect.promise(() => Bun.write(floorOut, json(floor(pinnedBotocore, models))))
  console.log(`wrote ${models.reduce((n, m) => n + m.operations.length, 0)} operations to ${modelsOut}`)
})

Effect.runPromise(main)
