/**
 * Public sanitized contract corpus and strict parsers for Cloudflare API
 * shapes and Wrangler 4.169.0 dashboard-drift behavior.
 *
 * Each contract records:
 * - provenance (public Cloudflare API doc URL or pinned client version)
 * - verification date and client version
 * - label: "example" | "observation" | "synthetic-negative"
 * - method, path template, query constraints, status, error codes, envelope
 *
 * Three independent checks:
 * 1. Validate local fakes (`FakeCloudflare`) against these independent contracts.
 * 2. Feed examples AND mutated negative controls directly to the strict parsers
 *    and require every negative control to fail (never stay green on broken shapes).
 * 3. Drive real pinned Wrangler (`4.169.0`) through scro and verify emitted
 *    requests, classifications, and state transitions.
 */
import { Result, Schema } from "effect"

export type ContractEntryKind = "example" | "observation" | "synthetic-negative"

export interface ContractMetadata {
  readonly id: string
  readonly provenance: string
  readonly verifiedDate: string
  readonly clientVersion: string
  readonly kind: ContractEntryKind
  readonly preconditions: string
  readonly method: string
  readonly pathTemplate: string
  readonly queryConstraints?: Readonly<Record<string, string>>
  readonly expectedStatus: number
  readonly expectedErrorCode?: number
}

// ---------------------------------------------------------------------------
// 1. Workers Schedules GET: result is `{ schedules: [...] }`, NEVER an array
// ---------------------------------------------------------------------------

const ScheduleItem = Schema.Struct({
  cron: Schema.String,
  created_on: Schema.optionalKey(Schema.String),
  modified_on: Schema.optionalKey(Schema.String),
})

const SchedulesEnvelope = Schema.Struct({
  success: Schema.Literal(true),
  errors: Schema.Array(Schema.Unknown),
  messages: Schema.Array(Schema.Unknown),
  result: Schema.Struct({
    schedules: Schema.Array(ScheduleItem),
  }),
})

export type SchedulesResponse = typeof SchedulesEnvelope.Type

export const parseSchedulesResponse = (raw: unknown): Result.Result<SchedulesResponse, string> =>
  Result.mapError(Schema.decodeUnknownResult(SchedulesEnvelope)(raw), (err) => `invalid schedules envelope: ${err.message}`)

export const schedulesContracts: ReadonlyArray<{ readonly meta: ContractMetadata; readonly payload: unknown; readonly expectValid: boolean }> = [
  {
    meta: {
      id: "cf-schedules-empty",
      provenance: "https://developers.cloudflare.com/api/workers/scripts/schedules/methods/get/",
      verifiedDate: "2026-12-19",
      clientVersion: "wrangler@4.169.0",
      kind: "example",
      preconditions: "Existing Worker with zero cron triggers",
      method: "GET",
      pathTemplate: "/client/v4/accounts/{account_id}/workers/scripts/{script_name}/schedules",
      expectedStatus: 200,
    },
    payload: { success: true, errors: [], messages: [], result: { schedules: [] } },
    expectValid: true,
  },
  {
    meta: {
      id: "cf-schedules-nonempty",
      provenance: "https://developers.cloudflare.com/api/workers/scripts/schedules/methods/get/",
      verifiedDate: "2026-12-19",
      clientVersion: "wrangler@4.169.0",
      kind: "example",
      preconditions: "Existing Worker with one cron trigger",
      method: "GET",
      pathTemplate: "/client/v4/accounts/{account_id}/workers/scripts/{script_name}/schedules",
      expectedStatus: 200,
    },
    payload: {
      success: true,
      errors: [],
      messages: [],
      result: { schedules: [{ cron: "*/15 * * * *", created_on: "2026-11-01T00:00:00Z", modified_on: "2026-11-01T00:00:00Z" }] },
    },
    expectValid: true,
  },
  {
    meta: {
      id: "cf-schedules-neg-array-result",
      provenance: "synthetic negative control: bare array at result instead of {schedules: []}",
      verifiedDate: "2026-12-19",
      clientVersion: "wrangler@4.169.0",
      kind: "synthetic-negative",
      preconditions: "Mutated envelope where result is an array",
      method: "GET",
      pathTemplate: "/client/v4/accounts/{account_id}/workers/scripts/{script_name}/schedules",
      expectedStatus: 200,
    },
    payload: { success: true, errors: [], messages: [], result: [] },
    expectValid: false,
  },
  {
    meta: {
      id: "cf-schedules-neg-malformed",
      provenance: "synthetic negative control: schedule entry missing cron field",
      verifiedDate: "2026-12-19",
      clientVersion: "wrangler@4.169.0",
      kind: "synthetic-negative",
      preconditions: "Malformed schedules entry",
      method: "GET",
      pathTemplate: "/client/v4/accounts/{account_id}/workers/scripts/{script_name}/schedules",
      expectedStatus: 200,
    },
    payload: { success: true, errors: [], messages: [], result: { schedules: [{ bad: 123 }] } },
    expectValid: false,
  },
]

// ---------------------------------------------------------------------------
// 2. Workers Secrets List: entries carry `name` and `type: "secret_text"`
// ---------------------------------------------------------------------------

const SecretListItem = Schema.Struct({
  name: Schema.String,
  type: Schema.Literal("secret_text"),
})

const SecretsListEnvelope = Schema.Struct({
  success: Schema.Literal(true),
  errors: Schema.Array(Schema.Unknown),
  messages: Schema.Array(Schema.Unknown),
  result: Schema.Array(SecretListItem),
})

export type SecretsListResponse = typeof SecretsListEnvelope.Type

export const parseSecretsListResponse = (raw: unknown): Result.Result<SecretsListResponse, string> =>
  Result.mapError(Schema.decodeUnknownResult(SecretsListEnvelope)(raw), (err) => `invalid secrets list envelope: ${err.message}`)

export const verifySecretAttachment = (raw: unknown, expectedName: string): Result.Result<boolean, string> => {
  const parsed = parseSecretsListResponse(raw)
  if (Result.isFailure(parsed)) return Result.fail(parsed.failure)
  const found = parsed.success.result.some((item) => item.name === expectedName && item.type === "secret_text")
  return found ? Result.succeed(true) : Result.fail(`secret ${expectedName} (type=secret_text) not attached`)
}

export const secretsContracts: ReadonlyArray<{
  readonly meta: ContractMetadata
  readonly payload: unknown
  readonly expectedSecretName: string
  readonly expectValid: boolean
}> = [
  {
    meta: {
      id: "cf-secrets-secret-text",
      provenance: "https://developers.cloudflare.com/api/workers/secrets/methods/list/",
      verifiedDate: "2026-12-19",
      clientVersion: "wrangler@4.169.0",
      kind: "example",
      preconditions: "Worker has one text secret binding",
      method: "GET",
      pathTemplate: "/client/v4/accounts/{account_id}/workers/scripts/{script_name}/secrets",
      expectedStatus: 200,
    },
    payload: { success: true, errors: [], messages: [], result: [{ name: "APP_SECRET", type: "secret_text" }] },
    expectedSecretName: "APP_SECRET",
    expectValid: true,
  },
  {
    meta: {
      id: "cf-secrets-neg-wrong-type",
      provenance: "synthetic negative control: legacy type 'secret' instead of 'secret_text'",
      verifiedDate: "2026-12-19",
      clientVersion: "wrangler@4.169.0",
      kind: "synthetic-negative",
      preconditions: "Mutated secret type value",
      method: "GET",
      pathTemplate: "/client/v4/accounts/{account_id}/workers/scripts/{script_name}/secrets",
      expectedStatus: 200,
    },
    payload: { success: true, errors: [], messages: [], result: [{ name: "APP_SECRET", type: "secret" }] },
    expectedSecretName: "APP_SECRET",
    expectValid: false,
  },
  {
    meta: {
      id: "cf-secrets-neg-wrong-name",
      provenance: "synthetic negative control: different secret name",
      verifiedDate: "2026-12-19",
      clientVersion: "wrangler@4.169.0",
      kind: "synthetic-negative",
      preconditions: "Secret list lacks expected secret name",
      method: "GET",
      pathTemplate: "/client/v4/accounts/{account_id}/workers/scripts/{script_name}/secrets",
      expectedStatus: 200,
    },
    payload: { success: true, errors: [], messages: [], result: [{ name: "OTHER_SECRET", type: "secret_text" }] },
    expectedSecretName: "APP_SECRET",
    expectValid: false,
  },
]

// ---------------------------------------------------------------------------
// 3. KV Keys List: `limit=1` -> 400 code 10028, `limit=10` + cursor succeeds,
//    malformed success body fails instead of counting as empty list
// ---------------------------------------------------------------------------

const KvKeyEntry = Schema.Struct({
  name: Schema.String,
  expiration: Schema.optionalKey(Schema.Number),
})

const KvKeysEnvelope = Schema.Struct({
  success: Schema.Literal(true),
  errors: Schema.Array(Schema.Unknown),
  messages: Schema.Array(Schema.Unknown),
  result: Schema.Array(KvKeyEntry),
  result_info: Schema.Struct({
    count: Schema.Int,
    cursor: Schema.String,
  }),
})

export type KvKeysResponse = typeof KvKeysEnvelope.Type

export const parseKvKeysResponse = (raw: unknown): Result.Result<KvKeysResponse, string> =>
  Result.mapError(Schema.decodeUnknownResult(KvKeysEnvelope)(raw), (err) => `invalid KV keys envelope: ${err.message}`)

export const kvKeysContracts: ReadonlyArray<{ readonly meta: ContractMetadata; readonly payload: unknown; readonly expectValid: boolean }> = [
  {
    meta: {
      id: "cf-kv-keys-limit-10-page-1",
      provenance: "https://developers.cloudflare.com/api/kv/keys/methods/list/",
      verifiedDate: "2026-12-19",
      clientVersion: "wrangler@4.169.0",
      kind: "example",
      preconditions: "KV namespace has >10 keys; page 1 returns cursor",
      method: "GET",
      pathTemplate: "/client/v4/accounts/{account_id}/storage/kv/namespaces/{namespace_id}/keys",
      queryConstraints: { limit: "10" },
      expectedStatus: 200,
    },
    payload: {
      success: true,
      errors: [],
      messages: [],
      result: [{ name: "key-01" }, { name: "key-02" }],
      result_info: { count: 2, cursor: "cursor-page-2" },
    },
    expectValid: true,
  },
  {
    meta: {
      id: "cf-kv-keys-neg-malformed-body",
      provenance: "synthetic negative control: malformed success body must fail instead of counting as empty",
      verifiedDate: "2026-12-19",
      clientVersion: "wrangler@4.169.0",
      kind: "synthetic-negative",
      preconditions: "Malformed result field (object instead of array)",
      method: "GET",
      pathTemplate: "/client/v4/accounts/{account_id}/storage/kv/namespaces/{namespace_id}/keys",
      queryConstraints: { limit: "10" },
      expectedStatus: 200,
    },
    payload: { success: true, errors: [], messages: [], result: { keys: [] }, result_info: { count: 0, cursor: "" } },
    expectValid: false,
  },
]

// ---------------------------------------------------------------------------
// 4. Dashboard-drift required read set & negative-control checker
// ---------------------------------------------------------------------------

export interface ObservedCloudflareCall {
  readonly method: string
  readonly path: string
  readonly query: string
}

/**
 * Checks that a `last_deployed_from: "dash"` Worker deploy triggered the full
 * unordered set of dashboard-drift reads before upload, with query intact.
 */
export const verifyDashboardDriftReads = (input: {
  readonly accountId: string
  readonly scriptName: string
  readonly calls: ReadonlyArray<ObservedCloudflareCall>
  readonly requireRoutesWithZoneName: boolean
}): { readonly ok: boolean; readonly missing: ReadonlyArray<string> } => {
  const base = `/client/v4/accounts/${input.accountId}/workers`
  const envBase = `${base}/services/${input.scriptName}/environments/production`
  const checks: Array<{ readonly label: string; readonly match: (c: ObservedCloudflareCall) => boolean }> = [
    { label: "bare service environment", match: (c) => c.method === "GET" && c.path === envBase },
    { label: "environment /bindings", match: (c) => c.method === "GET" && c.path === `${envBase}/bindings` },
    { label: "environment /subdomain", match: (c) => c.method === "GET" && c.path === `${envBase}/subdomain` },
    { label: "script /schedules", match: (c) => c.method === "GET" && c.path === `${base}/scripts/${input.scriptName}/schedules` },
  ]
  if (input.requireRoutesWithZoneName) {
    checks.push({
      label: "environment /routes?show_zonename=true",
      match: (c) => c.method === "GET" && c.path === `${envBase}/routes` && new URLSearchParams(c.query).get("show_zonename") === "true",
    })
  }
  const missing = checks.filter((chk) => !input.calls.some(chk.match)).map((chk) => chk.label)
  return { ok: missing.length === 0, missing }
}

/** Runs all parser & negative-control self-checks over the public Cloudflare contract corpus. */
export const verifyCloudflareContractCorpus = (): { readonly ok: boolean; readonly failures: ReadonlyArray<string> } => {
  const failures: Array<string> = []

  for (const entry of schedulesContracts) {
    const res = parseSchedulesResponse(entry.payload)
    if (Result.isSuccess(res) !== entry.expectValid) {
      failures.push(`${entry.meta.id}: expected valid=${entry.expectValid}, got ${Result.isSuccess(res)}`)
    }
  }

  for (const entry of secretsContracts) {
    const res = verifySecretAttachment(entry.payload, entry.expectedSecretName)
    if (Result.isSuccess(res) !== entry.expectValid) {
      failures.push(`${entry.meta.id}: expected valid=${entry.expectValid}, got ${Result.isSuccess(res)}`)
    }
  }

  for (const entry of kvKeysContracts) {
    const res = parseKvKeysResponse(entry.payload)
    if (Result.isSuccess(res) !== entry.expectValid) {
      failures.push(`${entry.meta.id}: expected valid=${entry.expectValid}, got ${Result.isSuccess(res)}`)
    }
  }

  // Negative control: suppressing the dashboard branch (api-only reads) must fail verifyDashboardDriftReads.
  const suppressed = verifyDashboardDriftReads({
    accountId: "acc1",
    scriptName: "demo",
    calls: [{ method: "GET", path: "/client/v4/accounts/acc1/workers/services/demo", query: "" }],
    requireRoutesWithZoneName: true,
  })
  if (suppressed.ok || suppressed.missing.length !== 5) {
    failures.push(`dashboard-drift-neg-suppressed: expected 5 missing reads, got ${suppressed.missing.length}`)
  }

  // Positive control: full dashboard read set passes regardless of order.
  const full = verifyDashboardDriftReads({
    accountId: "acc1",
    scriptName: "demo",
    calls: [
      { method: "GET", path: "/client/v4/accounts/acc1/workers/scripts/demo/schedules", query: "" },
      { method: "GET", path: "/client/v4/accounts/acc1/workers/services/demo/environments/production/subdomain", query: "" },
      { method: "GET", path: "/client/v4/accounts/acc1/workers/services/demo/environments/production/routes", query: "show_zonename=true" },
      { method: "GET", path: "/client/v4/accounts/acc1/workers/services/demo/environments/production/bindings", query: "" },
      { method: "GET", path: "/client/v4/accounts/acc1/workers/services/demo/environments/production", query: "" },
    ],
    requireRoutesWithZoneName: true,
  })
  if (!full.ok) {
    failures.push(`dashboard-drift-pos-full: unexpected missing reads: ${full.missing.join(", ")}`)
  }

  return { ok: failures.length === 0, failures }
}
