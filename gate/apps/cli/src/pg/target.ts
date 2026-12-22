/**
 * Declarative `pg.target.v1` enrollment helper for `scro pg target put --file <path>`.
 */
import { createHash } from "node:crypto"
import { existsSync, readFileSync } from "node:fs"
import { request as httpRequest } from "node:http"
import { join } from "node:path"
import { hasDuplicateJsonKeys } from "@scro/core"
import { Effect, Schema, type SchemaAST } from "effect"
import { openProxyTunnel } from "../gateway/server"
import { AgentMachine } from "../intake/source"
import { UsageError } from "../operations"

const Sha256Hex = Schema.String.check(Schema.isPattern(/^[0-9a-f]{64}$/))
const strict: SchemaAST.ParseOptions = { onExcessProperty: "error" }

const PgTargetObjectSchema = Schema.Struct({
  kind: Schema.Literals(["view", "function"]),
  schema: Schema.String.check(Schema.isMinLength(1)),
  name: Schema.String.check(Schema.isMinLength(1)),
  arg_types: Schema.optionalKey(Schema.Array(Schema.String.check(Schema.isMinLength(1)))),
  expected_owner: Schema.String.check(Schema.isMinLength(1)),
  require_security_definer: Schema.optionalKey(Schema.Boolean),
  expected_search_path: Schema.optionalKey(Schema.String.check(Schema.isMinLength(1))),
  expected_object_sha256: Sha256Hex,
})

const PgPreflightSchema = Schema.Struct({
  read_operation_id: Schema.String.check(Schema.isMinLength(1)),
  key_map: Schema.Record(Schema.String, Schema.String.check(Schema.isMinLength(1))),
  require_row: Schema.Boolean,
  revision_column: Schema.optionalKey(Schema.String.check(Schema.isMinLength(1))),
  expected_revision_arg: Schema.optionalKey(Schema.String.check(Schema.isMinLength(1))),
  equals: Schema.optionalKey(Schema.Record(Schema.String, Schema.String)),
  lt_columns: Schema.optionalKey(Schema.Array(Schema.Tuple([Schema.String.check(Schema.isMinLength(1)), Schema.String.check(Schema.isMinLength(1))]))),
})

const PgIdempotencySchema = Schema.Struct({
  lookup_sql: Schema.String.check(Schema.isMinLength(1)),
  lookup_view: Schema.Struct({
    schema: Schema.String.check(Schema.isMinLength(1)),
    name: Schema.String.check(Schema.isMinLength(1)),
    expected_owner: Schema.String.check(Schema.isMinLength(1)),
    expected_object_sha256: Sha256Hex,
  }),
})

const PgApprovalCardSchema = Schema.Struct({
  resource_type: Schema.String.check(Schema.isMinLength(1)),
  resource_id_arg: Schema.String.check(Schema.isMinLength(1)),
  headline_template: Schema.String.check(Schema.isMinLength(1)),
})

const PgInputFieldSchema = Schema.Struct({
  name: Schema.String.check(Schema.isMinLength(1)),
  type: Schema.Literals(["int64", "int32", "text", "token", "bool"]),
  min: Schema.optionalKey(Schema.Int),
  max: Schema.optionalKey(Schema.Int),
  min_len: Schema.optionalKey(Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))),
  max_len: Schema.optionalKey(Schema.Int.check(Schema.isGreaterThanOrEqualTo(1))),
  optional_client_token: Schema.optionalKey(Schema.Boolean),
})

const PgOutputColumnSchema = Schema.Struct({
  name: Schema.String.check(Schema.isMinLength(1)),
  type: Schema.Literals(["int64", "int32", "text", "bool"]),
  max_len: Schema.optionalKey(Schema.Int.check(Schema.isGreaterThanOrEqualTo(1))),
})

export const PgOperationManifest = Schema.Struct({
  operation_id: Schema.String.check(Schema.isMinLength(1)),
  mcp_tool_name: Schema.String.check(Schema.isMinLength(1)),
  kind: Schema.Literals(["read", "mutation"]),
  description: Schema.String.check(Schema.isMinLength(1)),
  sql_revision: Schema.String.check(Schema.isMinLength(1)),
  target_object: PgTargetObjectSchema,
  preflight: Schema.optionalKey(PgPreflightSchema),
  idempotency: Schema.optionalKey(PgIdempotencySchema),
  approval_card: Schema.optionalKey(PgApprovalCardSchema),
  sql_template: Schema.String.check(Schema.isMinLength(1)),
  param_order: Schema.Array(Schema.String.check(Schema.isMinLength(1))),
  input_schema: Schema.Struct({
    fields: Schema.Array(PgInputFieldSchema),
  }),
  output_schema: Schema.Struct({
    cardinality: Schema.Literals(["zero_or_one", "exact_one", "bounded_list"]),
    status_column: Schema.optionalKey(Schema.String.check(Schema.isMinLength(1))),
    conflict_values: Schema.optionalKey(Schema.Array(Schema.String.check(Schema.isMinLength(1)))),
    new_revision_column: Schema.optionalKey(Schema.String.check(Schema.isMinLength(1))),
    columns: Schema.Array(PgOutputColumnSchema).check(Schema.isMinLength(1)),
  }),
  limits: Schema.Struct({
    max_rows: Schema.Int.check(Schema.isGreaterThanOrEqualTo(1)),
    max_bytes: Schema.Int.check(Schema.isGreaterThanOrEqualTo(1)),
    timeout_ms: Schema.Int.check(Schema.isGreaterThanOrEqualTo(1)),
    rate_per_minute: Schema.optionalKey(Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))),
    rate_burst: Schema.optionalKey(Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))),
  }),
})

export const PgTargetManifest = Schema.Struct({
  schema: Schema.Literal("pg.target.v1"),
  target_id: Schema.String.check(Schema.isPattern(/^[a-z][a-z0-9-]{1,47}$/)),
  target_revision: Schema.Int.check(Schema.isGreaterThanOrEqualTo(1)),
  environment: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(32)),
  endpoint: Schema.Struct({
    host: Schema.String.check(Schema.isMinLength(1)),
    port: Schema.Int.check(Schema.isGreaterThanOrEqualTo(1), Schema.isLessThanOrEqualTo(65535)),
    database: Schema.String.check(Schema.isMinLength(1)),
    allow_private_endpoint: Schema.Boolean,
  }),
  tls: Schema.Struct({
    mode: Schema.Literal("verify-full"),
    server_name: Schema.String.check(Schema.isMinLength(1)),
    ca_pem: Schema.String.check(Schema.isMinLength(1)),
    ca_sha256: Sha256Hex,
  }),
  auth: Schema.Struct({
    method: Schema.Literal("scram-sha-256"),
    channel_binding: Schema.Literal("require"),
  }),
  principals: Schema.Struct({
    read_credential_id: Schema.String.check(Schema.isMinLength(1)),
    read_db_user: Schema.String.check(Schema.isMinLength(1)),
    exec_credential_id: Schema.String.check(Schema.isMinLength(1)),
    exec_db_user: Schema.String.check(Schema.isMinLength(1)),
  }),
  tenant_by_agent: Schema.Record(
    Schema.String,
    Schema.Struct({
      tenant_id: Schema.String.check(Schema.isMinLength(1)),
      display_name: Schema.String.check(Schema.isMinLength(1)),
    }),
  ),
  operations: Schema.Array(PgOperationManifest).check(Schema.isMinLength(1), Schema.isMaxLength(64)),
})
export type PgTargetManifest = typeof PgTargetManifest.Type

export const PgTargetOfferReceipt = Schema.Struct({
  offer_id: Schema.String,
  code: Schema.String,
  contract_sha256: Sha256Hex,
  expires_at: Schema.String,
  review_url: Schema.optionalKey(Schema.String),
})
export type PgTargetOfferReceipt = typeof PgTargetOfferReceipt.Type

const parseJsonUnknown = (text: string): unknown => JSON.parse(text)

/** Validates a raw `pg.target.v1` JSON string locally before any network I/O. */
export const validatePgTargetManifestText = (raw: string) =>
  Effect.gen(function* () {
    if (hasDuplicateJsonKeys(raw)) {
      return yield* new UsageError({ message: "target manifest contains duplicate JSON keys" })
    }
    const parsed = yield* Effect.try({
      try: () => parseJsonUnknown(raw),
      catch: () => new UsageError({ message: "target manifest is not valid JSON" }),
    })
    const manifest = yield* Schema.decodeUnknownEffect(PgTargetManifest, strict)(parsed).pipe(
      Effect.mapError((err) => new UsageError({ message: `invalid pg.target.v1 manifest: ${err.message}` })),
    )
    if (manifest.principals.read_credential_id === manifest.principals.exec_credential_id) {
      return yield* new UsageError({ message: "principals.read_credential_id and exec_credential_id must differ" })
    }
    if (manifest.principals.read_db_user === manifest.principals.exec_db_user) {
      return yield* new UsageError({ message: "principals.read_db_user and exec_db_user must differ" })
    }
    const actualCaSha = createHash("sha256").update(manifest.tls.ca_pem, "utf8").digest("hex")
    if (actualCaSha !== manifest.tls.ca_sha256) {
      return yield* new UsageError({ message: `tls.ca_sha256 mismatch (got ${actualCaSha}, manifest declares ${manifest.tls.ca_sha256})` })
    }
    const placeholderRe = /\$([0-9]+)/g
    for (const op of manifest.operations) {
      const cols = new Map(op.output_schema.columns.map((c) => [c.name, c.type]))
      if (op.output_schema.status_column !== undefined && !cols.has(op.output_schema.status_column)) {
        return yield* new UsageError({ message: `operation ${op.operation_id}: output_schema.status_column ${op.output_schema.status_column} not in output_schema.columns` })
      }
      if (op.output_schema.new_revision_column !== undefined && !cols.has(op.output_schema.new_revision_column)) {
        return yield* new UsageError({ message: `operation ${op.operation_id}: output_schema.new_revision_column ${op.output_schema.new_revision_column} not in output_schema.columns` })
      }
      if (op.idempotency !== undefined) {
        if (op.kind !== "mutation") {
          return yield* new UsageError({ message: `operation ${op.operation_id}: idempotency is only valid for mutations` })
        }
        const seen = new Set<number>()
        for (const m of op.idempotency.lookup_sql.matchAll(placeholderRe)) {
          const idx = Number(m[1])
          if (!Number.isInteger(idx) || idx < 1 || idx > 3) {
            return yield* new UsageError({ message: `operation ${op.operation_id}: idempotency.lookup_sql placeholder $${m[1] ?? ""} out of range; expected $1, $2, and $3` })
          }
          seen.add(idx)
        }
        if (!seen.has(1) || !seen.has(2) || !seen.has(3)) {
          return yield* new UsageError({ message: `operation ${op.operation_id}: idempotency.lookup_sql must reference placeholders $1, $2, and $3` })
        }
      }
      if (op.kind === "mutation") {
        if (op.output_schema.cardinality !== "exact_one") {
          return yield* new UsageError({ message: `operation ${op.operation_id}: mutation output_schema.cardinality must be "exact_one"` })
        }
        const statusCol = op.output_schema.status_column
        if (statusCol === undefined || statusCol === "") {
          return yield* new UsageError({ message: `operation ${op.operation_id}: mutation output_schema.status_column must be non-empty` })
        }
        if (cols.get(statusCol) !== "text") {
          return yield* new UsageError({ message: `operation ${op.operation_id}: mutation output_schema.status_column ${statusCol} must have type "text"` })
        }
        if (op.output_schema.conflict_values === undefined || op.output_schema.conflict_values.length === 0) {
          return yield* new UsageError({ message: `operation ${op.operation_id}: mutation output_schema.conflict_values must be non-empty` })
        }
        const expectedRevArg = op.preflight?.expected_revision_arg
        if (expectedRevArg !== undefined && expectedRevArg !== "") {
          if (!op.param_order.includes(expectedRevArg)) {
            return yield* new UsageError({ message: `operation ${op.operation_id}: param_order must contain preflight.expected_revision_arg ${expectedRevArg}` })
          }
          const newRevCol = op.output_schema.new_revision_column ?? "new_revision"
          const newRevType = cols.get(newRevCol)
          if (newRevType !== "int64" && newRevType !== "int32") {
            return yield* new UsageError({ message: `operation ${op.operation_id}: mutation output_schema column ${newRevCol} must exist with type "int64" or "int32"` })
          }
        }
      }
    }
    return manifest
  })

export const putPgTargetOffer = (filePath: string) =>
  Effect.gen(function* () {
    const raw = yield* Effect.try({
      try: () => readFileSync(filePath, "utf8"),
      catch: () => new UsageError({ message: `cannot read target manifest: ${filePath}` }),
    })
    const manifest = yield* validatePgTargetManifestText(raw)
    const canonicalBody = JSON.stringify(manifest)
    const machine = yield* AgentMachine
    const proxyRaw = process.env["HTTPS_PROXY"] ?? process.env["https_proxy"]
    if (proxyRaw === undefined || proxyRaw === "") {
      return yield* new UsageError({ message: "HTTPS_PROXY is not set; run inside scro run or load the machine env file" })
    }
    const proxyUrl = new URL(proxyRaw)
    const defaultCaPath = join(machine.home, ".config", "scro", "ca.pem")
    const caPath = existsSync(defaultCaPath) ? defaultCaPath : (process.env["SSL_CERT_FILE"] ?? defaultCaPath)
    const caPem = yield* Effect.try({
      try: () => readFileSync(caPath, "utf8"),
      catch: () => new UsageError({ message: `missing scro CA certificate (${caPath})` }),
    })
    const opened = yield* Effect.promise(() => openProxyTunnel(proxyUrl, "scro.agent", 443, caPem))
    if (opened._tag !== "Connected") {
      return yield* new UsageError({ message: opened.reason })
    }
    const reply = yield* Effect.tryPromise({
      try: () =>
        new Promise<{ readonly status: number; readonly body: string }>((resolve, reject) => {
          const req = httpRequest(
            {
              host: "scro.agent",
              port: 443,
              path: "/v1/pg-target-offers",
              method: "POST",
              headers: {
                Host: "scro.agent",
                "Content-Type": "application/json",
                "Content-Length": Buffer.byteLength(canonicalBody, "utf8"),
                Connection: "close",
              },
              createConnection: () => opened.socket,
            },
            (res) => {
              const chunks: Array<Buffer> = []
              res.on("data", (c: Buffer) => chunks.push(c))
              res.on("end", () =>
                resolve({ status: res.statusCode ?? 502, body: Buffer.concat(chunks).toString("utf8") }),
              )
            },
          )
          req.on("error", reject)
          req.write(canonicalBody)
          req.end()
        }),
      catch: (cause) => new UsageError({ message: cause instanceof Error ? cause.message : "offer upload failed" }),
    })
    if (reply.status !== 200) {
      return yield* new UsageError({ message: `scro.agent returned HTTP ${reply.status}: ${reply.body}` })
    }
    const receipt = yield* Schema.decodeUnknownEffect(Schema.fromJsonString(PgTargetOfferReceipt))(reply.body).pipe(
      Effect.mapError(() => new UsageError({ message: "unexpected reply from /v1/pg-target-offers" })),
    )
    return receipt
  })
