/**
 * Strict Effect Schema definitions for arbitrary UI preview fixtures.
 *
 * Supports:
 * - `approval`: any of the 16 gates (`github`, `aws`, `gcp`, `googleworkspace`,
 *   `azure`, `cloudflare`, `railway`, `fly`, `hetzner`, `slack`, `ssbroker`,
 *   `polar`, `llm`, `mcp`, `pg`, `route`), provided either as a direct canonical intent JSON object or
 *   as a raw `/v1/authorize` (or `/v1/authorize-action`) call payload with
 *   optional fetch mocks and policy overrides.
 * - `credential-offer`: Vault credential offer / key-replace fixtures with
 *   configurable key-check outcomes, widening rules, unknown `--for` machines,
 *   stored credentials, and optional simulated action failures.
 * - `credential-request`: Vault credential request fixtures with preset
 *   warnings, placeholder names, and stored-credential shortcuts.
 */
import { Schema } from "effect"

export const ALL_GATE_IDS = [
  "github",
  "aws",
  "gcp",
  "googleworkspace",
  "azure",
  "cloudflare",
  "railway",
  "fly",
  "hetzner",
  "slack",
  "ssbroker",
  "polar",
  "llm",
  "mcp",
  "pg",
  "ssh",
  "route",
] as const

export type GateId = (typeof ALL_GATE_IDS)[number]

export const GateIdSchema = Schema.Literals(ALL_GATE_IDS)

export const SurfaceSchema = Schema.Literals(["gate", "vault"])
export type PreviewSurface = typeof SurfaceSchema.Type

export const FixtureIdSchema = Schema.String.check(Schema.isPattern(/^[a-z0-9][a-z0-9._-]{0,79}$/))

const JsonObjectSchema = Schema.Record(Schema.String, Schema.Unknown)

export const FetchMockSchema = Schema.Struct({
  urlIncludes: Schema.NonEmptyString,
  method: Schema.optionalKey(Schema.String),
  status: Schema.Int,
  body: Schema.Unknown,
  credentialStamp: Schema.optionalKey(Schema.String),
})
export type FetchMock = typeof FetchMockSchema.Type

export const ChosenGrantSchema = Schema.Struct({
  width: Schema.NonEmptyString,
  minutes: Schema.Int,
  uses: Schema.optionalKey(Schema.Int),
  audience: Schema.optionalKey(Schema.Literals(["group", "agent"])),
  prefix: Schema.optionalKey(Schema.String),
})
export type ChosenGrant = typeof ChosenGrantSchema.Type

export const ApprovalFixtureSchema = Schema.Struct({
  kind: Schema.Literal("approval"),
  id: FixtureIdSchema,
  title: Schema.NonEmptyString,
  gate: GateIdSchema,
  surfaces: Schema.optionalKey(Schema.Array(SurfaceSchema)),
  agentId: Schema.optionalKey(Schema.NonEmptyString),
  agentAddr: Schema.optionalKey(Schema.String),
  viewerAddr: Schema.optionalKey(Schema.String),
  held: Schema.optionalKey(Schema.Boolean),
  subject: Schema.optionalKey(Schema.String),
  intent: Schema.optionalKey(JsonObjectSchema),
  authorize: Schema.optionalKey(JsonObjectSchema),
  authorizeEndpoint: Schema.optionalKey(Schema.Literals(["/v1/authorize", "/v1/authorize-action"])),
  fetchMocks: Schema.optionalKey(Schema.Array(FetchMockSchema)),
  sshTargets: Schema.optionalKey(Schema.Array(JsonObjectSchema)),
  policyOverride: Schema.optionalKey(JsonObjectSchema),
  chosen: Schema.optionalKey(ChosenGrantSchema),
  previousIntent: Schema.optionalKey(JsonObjectSchema),
  requestHeaders: Schema.optionalKey(Schema.Record(Schema.String, Schema.String)),
  checkDenyScreen: Schema.optionalKey(Schema.Boolean),
}).check(
  Schema.makeFilter((fixture) =>
    fixture.intent === undefined && fixture.authorize === undefined
      ? "approval fixture must provide either `intent` or `authorize`"
      : undefined,
  ),
)
export type ApprovalFixture = typeof ApprovalFixtureSchema.Type

export const AllowlistRuleSchema = Schema.Struct({
  host: Schema.String,
  methods: Schema.Array(Schema.String),
  path: Schema.String,
})
export type AllowlistRule = typeof AllowlistRuleSchema.Type

export const InjectionSchema = Schema.Struct({
  host: Schema.String,
  scheme: Schema.String,
  name: Schema.optionalKey(Schema.String),
})
export type Injection = typeof InjectionSchema.Type

export const StoredCredentialSchema = Schema.Struct({
  id: Schema.NonEmptyString,
  label: Schema.optionalKey(Schema.String),
  folder: Schema.optionalKey(Schema.String),
  gate: Schema.optionalKey(Schema.String),
  group: Schema.optionalKey(Schema.String),
  env: Schema.optionalKey(Schema.Array(Schema.String)),
  placeholder: Schema.optionalKey(Schema.String),
  allow: Schema.optionalKey(Schema.Array(AllowlistRuleSchema)),
  deny: Schema.optionalKey(Schema.Array(AllowlistRuleSchema)),
  inject: Schema.optionalKey(Schema.Array(InjectionSchema)),
  updated_at: Schema.optionalKey(Schema.String),
})
export type StoredCredentialFixture = typeof StoredCredentialSchema.Type

export const VaultTokenSchema = Schema.Struct({
  id: Schema.NonEmptyString,
  agent_id: Schema.NonEmptyString,
  label: Schema.optionalKey(Schema.String),
  credentials: Schema.Array(Schema.String),
  created_at: Schema.optionalKey(Schema.String),
  expires_at: Schema.optionalKey(Schema.String),
})
export type VaultTokenFixture = typeof VaultTokenSchema.Type

export const KeyCheckResultSchema = Schema.Struct({
  status: Schema.Literals(["ok", "failed", "not_checked"]),
  summary: Schema.String,
})
export type KeyCheckResult = typeof KeyCheckResultSchema.Type

export const ActionFailureSchema = Schema.Struct({
  status: Schema.optionalKey(Schema.Int),
  error: Schema.NonEmptyString,
  message: Schema.NonEmptyString,
})
export type ActionFailureFixture = typeof ActionFailureSchema.Type

export const PresetDefinitionSchema = Schema.Struct({
  name: Schema.NonEmptyString,
  title: Schema.NonEmptyString,
  allow: Schema.Array(AllowlistRuleSchema),
  ask: Schema.optionalKey(Schema.Array(AllowlistRuleSchema)),
  deny: Schema.Array(AllowlistRuleSchema),
  inject: Schema.Array(InjectionSchema),
  env: Schema.Array(Schema.String),
  placeholder: Schema.optionalKey(Schema.String),
  setup: Schema.optionalKey(Schema.Array(Schema.String)),
  host_env: Schema.optionalKey(Schema.Array(Schema.String)),
  gate: Schema.optionalKey(Schema.String),
  secret_page: Schema.optionalKey(Schema.String),
  host_params: Schema.optionalKey(Schema.Record(Schema.String, Schema.String)),
})
export type PresetDefinition = typeof PresetDefinitionSchema.Type

export const CredentialOfferSpecSchema = Schema.Struct({
  preset: Schema.NonEmptyString,
  title: Schema.optionalKey(Schema.String),
  label: Schema.optionalKey(Schema.String),
  folder: Schema.optionalKey(Schema.String),
  for: Schema.optionalKey(Schema.Array(Schema.String)),
  regions: Schema.optionalKey(Schema.Array(Schema.String)),
  allow: Schema.optionalKey(Schema.Array(AllowlistRuleSchema)),
  drop_deny: Schema.optionalKey(Schema.Array(AllowlistRuleSchema)),
  hosts: Schema.optionalKey(Schema.Array(Schema.String)),
  deny: Schema.optionalKey(Schema.Array(AllowlistRuleSchema)),
  inject: Schema.optionalKey(Schema.Array(InjectionSchema)),
  env: Schema.optionalKey(Schema.Array(Schema.String)),
  gate: Schema.optionalKey(Schema.String),
  replaces: Schema.optionalKey(Schema.String),
  agent_id: Schema.optionalKey(Schema.String),
  token_label: Schema.optionalKey(Schema.String),
  agent_addr: Schema.optionalKey(Schema.String),
  length: Schema.optionalKey(Schema.Int),
  google_root: Schema.optionalKey(JsonObjectSchema),
  azure_root: Schema.optionalKey(JsonObjectSchema),
  mcp_oauth: Schema.optionalKey(JsonObjectSchema),
})
export type CredentialOfferSpec = typeof CredentialOfferSpecSchema.Type

export const CredentialOfferFixtureSchema = Schema.Struct({
  kind: Schema.Literal("credential-offer"),
  id: FixtureIdSchema,
  title: Schema.NonEmptyString,
  surfaces: Schema.optionalKey(Schema.Array(SurfaceSchema)),
  offer: CredentialOfferSpecSchema,
  storedCredentials: Schema.optionalKey(Schema.Array(StoredCredentialSchema)),
  tokens: Schema.optionalKey(Schema.Array(VaultTokenSchema)),
  keyCheck: Schema.optionalKey(KeyCheckResultSchema),
  actionFailure: Schema.optionalKey(ActionFailureSchema),
  presets: Schema.optionalKey(Schema.Array(PresetDefinitionSchema)),
})
export type CredentialOfferFixture = typeof CredentialOfferFixtureSchema.Type

export const CredentialRequestSpecSchema = Schema.Struct({
  preset: Schema.NonEmptyString,
  title: Schema.optionalKey(Schema.String),
  secret_page: Schema.optionalKey(Schema.String),
  env: Schema.optionalKey(Schema.Array(Schema.String)),
  agent_id: Schema.optionalKey(Schema.String),
  token_id: Schema.optionalKey(Schema.String),
  token_label: Schema.optionalKey(Schema.String),
  agent_addr: Schema.optionalKey(Schema.String),
})
export type CredentialRequestSpec = typeof CredentialRequestSpecSchema.Type

export const CredentialRequestFixtureSchema = Schema.Struct({
  kind: Schema.Literal("credential-request"),
  id: FixtureIdSchema,
  title: Schema.NonEmptyString,
  surfaces: Schema.optionalKey(Schema.Array(SurfaceSchema)),
  request: CredentialRequestSpecSchema,
  storedCredentials: Schema.optionalKey(Schema.Array(StoredCredentialSchema)),
  tokens: Schema.optionalKey(Schema.Array(VaultTokenSchema)),
  presets: Schema.optionalKey(Schema.Array(PresetDefinitionSchema)),
})
export type CredentialRequestFixture = typeof CredentialRequestFixtureSchema.Type

export const PreviewFixtureSchema = Schema.Union([
  ApprovalFixtureSchema,
  CredentialOfferFixtureSchema,
  CredentialRequestFixtureSchema,
])
export type PreviewFixture = typeof PreviewFixtureSchema.Type

const FixturePackSchema = Schema.Struct({
  fixtures: Schema.Array(PreviewFixtureSchema),
})

const FixtureInputSchema = Schema.Union([
  PreviewFixtureSchema,
  Schema.Array(PreviewFixtureSchema),
  FixturePackSchema,
])

/**
 * Decodes a fixture file containing either a single fixture object, an array
 * of fixtures, or `{ fixtures: [...] }`, ensuring unique fixture IDs.
 */
export const decodeFixtureInput = (raw: unknown): ReadonlyArray<PreviewFixture> => {
  const decoded = Schema.decodeUnknownSync(FixtureInputSchema)(raw)
  const list: ReadonlyArray<PreviewFixture> = Array.isArray(decoded)
    ? decoded
    : "fixtures" in decoded
      ? decoded.fixtures
      : [decoded]
  const seen = new Set<string>()
  for (const item of list) {
    if (seen.has(item.id)) {
      throw new Error(`duplicate fixture id: ${item.id}`)
    }
    seen.add(item.id)
  }
  return list
}

export const parseFixtureJson = (text: string, sourceLabel: string): ReadonlyArray<PreviewFixture> => {
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error)
    throw new Error(`invalid JSON in ${sourceLabel}: ${detail}`)
  }
  return decodeFixtureInput(parsed)
}
