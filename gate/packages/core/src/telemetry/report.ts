/**
 * The weekly telemetry report (`docs/design/telemetry.md` §2, §4.3): the
 * closed schema every report passes before it is logged or sent. Every member
 * is a literal key, and every value a bucket, a flag, a version or a value of
 * a closed list, so no text a person or an agent wrote can be in one.
 */
import { Result, Schema, type SchemaAST } from "effect"
import { canonicalJson } from "../intent"
import {
  agentRoutes,
  approvalOutcomes,
  approvalReaches,
  arches,
  auditExportStatuses,
  awsMappingProposalOutcomes,
  batchOfferOutcomes,
  branchFreezeKinds,
  ceremonyRefusals,
  countedGates,
  credentialGates,
  credentialRequestKinds,
  denyReasons,
  deployments,
  gateActions,
  fieldPlacements,
  googleScopes,
  grantWidths,
  hours,
  incidentKinds,
  jwtProfiles,
  keyTiers,
  lockReasons,
  machineOfferOutcomes,
  networks,
  passkeyKinds,
  presetNames,
  previewOverrideKeys,
  proposalInputs,
  proposalOutcomes,
  proxyRefusalKinds,
  recoveryTransitions,
  relayFailures,
  seamReads,
  searchConsoleModes,
  textSizeKeys,
  vaultChangeNames,
  waits,
  windows,
} from "./lists"
import { closedMap } from "./proxy-counters"

export const reportSchemaVersion = 1
export const maxReportBytes = 32 * 1024

const powers = [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16_384, 32_768, 65_536] as const

/** A count as a report carries it: 0, or the largest power of two at most it, capped at 65536. */
export const Bucket = Schema.Literals([0, ...powers])
export type Bucket = typeof Bucket.Type
/** A bucket in a map, which leaves its zero entries out. */
const Entry = Schema.Literals(powers)

export const bucketOf = (count: number): Bucket => powers.findLast((power) => power <= count) ?? 0

/** A release tag, or `dev`. Three digits a part leave no room for a commit or a date. */
export const releaseVersion = /^v\d{1,3}\.\d{1,3}\.\d{1,3}$/
export const Version = Schema.String.check(Schema.isPattern(/^(?:v\d{1,3}\.\d{1,3}\.\d{1,3}|dev)$/))

export const maxCliVersions = 8

const buckets = (keys: ReadonlyArray<string>) => Schema.optionalKey(closedMap(keys, Entry))
const byGate = (keys: ReadonlyArray<string>, gates: ReadonlyArray<string> = countedGates) => Schema.optionalKey(closedMap(gates, closedMap(keys, Entry)))
/** Gate, then one of that gate's own actions, then `keys`. */
const byAction = (keys: ReadonlyArray<string>) =>
  Schema.optionalKey(
    Schema.Struct(
      Object.fromEntries(
        Object.entries(gateActions).map(([gate, actions]) => [gate, Schema.optionalKey(closedMap(actions, closedMap(keys, Entry)))]),
      ),
    ),
  )
const bucket = Schema.optionalKey(Bucket)
const flag = Schema.optionalKey(Schema.Boolean)

/** A `cli_versions` key: the CLI versions that called, at most `maxCliVersions`, and `other`. */
const CliVersions = Schema.Record(Schema.String.check(Schema.isPattern(/^(?:v\d{1,3}\.\d{1,3}\.\d{1,3}|dev|other)$/)), Entry).check(
  Schema.makeFilter((map) => (Object.keys(map).filter((key) => key !== "other").length <= maxCliVersions ? undefined : `more than ${maxCliVersions} versions`)),
)

export const TelemetryReport = Schema.Struct({
  schema: Schema.Literal(reportSchemaVersion),
  install_id: Schema.String.check(Schema.isPattern(/^[0-9a-f]{32}$/)),
  week: Schema.String.check(Schema.isPattern(/^\d{4}-W(?:0[1-9]|[1-4]\d|5[0-3])$/)),

  // §2.2 Install
  version: Version,
  ahead: Schema.Boolean,
  arch: Schema.Literals(arches),
  deployment: Schema.Literals(deployments),
  network: Schema.Literals(networks),
  proxy_mount_wait: flag,
  proxy_seam_secret_file: flag,
  proxy_body_preview_overrides: Schema.optionalKey(closedMap(previewOverrideKeys, Schema.Boolean)),
  gate_seam_secret_file: Schema.Boolean,
  gate_uds_seam: flag,
  gate_cookie_free_session: flag,

  // §2.3 Inventory
  credentials: bucket,
  credentials_by_gate: buckets([...credentialGates, "none"]),
  credentials_skipping_gate: buckets(credentialGates),
  credentials_by_preset: buckets(presetNames),
  credential_field_placements: buckets(fieldPlacements),
  google_workspace_access: buckets(googleScopes),
  tokens: bucket,
  tokens_by_key_tier: buckets(keyTiers),
  tokens_wide: bucket,
  tokens_with_alerts: bucket,
  jwt_trusts: bucket,
  jwt_trusts_by_profile: buckets(jwtProfiles),
  passkeys: buckets(passkeyKinds),
  push_devices: bucket,
  apns_devices: bucket,
  ntfy: Schema.Boolean,
  ntfy_token: Schema.Boolean,
  policy_versions: buckets(credentialGates),
  rules: buckets(credentialGates),
  listed_owners: bucket,
  chatops_word_repos: bucket,
  grant_durations_set: Schema.optionalKey(closedMap(credentialGates, Schema.Boolean)),
  grants_active: buckets(grantWidths),
  frozen_branches: bucket,
  machines_with_canaries: bucket,

  // §2.4 Activity in the week
  agents: bucket,
  decisions: byAction(["allow", "deny"]),
  approvals: byAction(approvalOutcomes),
  longer_word_approvals: buckets(approvalOutcomes),
  approval_reach: byGate(approvalReaches),
  approval_wait: buckets(waits),
  standing_denies: bucket,
  agent_blocks: bucket,
  group_blocks: bucket,
  instance_blocks: bucket,
  grants_created: buckets(grantWidths),
  group_grants: bucket,
  grants_several: bucket,
  grant_hours: buckets(hours),
  grants_revoked: bucket,
  policy_signed: buckets(credentialGates),
  store_choices: buckets(credentialGates),
  proposals: byGate(proposalOutcomes, credentialGates),
  proposals_by_input: buckets(proposalInputs),
  aws_mapping_proposals: buckets(awsMappingProposalOutcomes),
  branch_freezes: buckets(branchFreezeKinds),
  sign_ins: bucket,
  agent_api: buckets(agentRoutes),
  audit_exports: buckets(auditExportStatuses),
  cli_versions: Schema.optionalKey(CliVersions),
  vault_changes: buckets(vaultChangeNames),
  recovery_roles: buckets(recoveryTransitions),
  unlock_windows: buckets(windows),
  credential_requests: buckets(credentialRequestKinds),
  batch_offers: buckets(batchOfferOutcomes),
  machine_offers: buckets(machineOfferOutcomes),
  read_taps: bucket,
  locks: buckets(lockReasons),
  text_sizes: buckets(textSizeKeys),
  carried_sockets: buckets(presetNames),
  own_login_requests: buckets(presetNames),
  public_github_release_redirects: bucket,
  mcp_oauth_enrollments: bucket,
  mcp_oauth_refreshes: bucket,
  mcp_stdio_authorizes: bucket,
  google_search_console_tokens: buckets(searchConsoleModes),
  security_incidents_total: buckets(incidentKinds),

  // §2.5 Errors
  deny_reasons: byGate([...denyReasons, "other"]),
  ceremony_refusals: buckets(ceremonyRefusals),
  proxy_refusals: buckets(proxyRefusalKinds),
  seam_failures: buckets(seamReads),
  push_relay_failures: buckets(relayFailures),
})
export type TelemetryReport = typeof TelemetryReport.Type

const strict: SchemaAST.ParseOptions = { onExcessProperty: "error" }
const decode = Schema.decodeUnknownResult(TelemetryReport, strict)

export class ReportRefused extends Schema.TaggedError<ReportRefused>()("ReportRefused", { why: Schema.Literals(["schema", "size"]) }) {}

/**
 * The exact bytes of a report: canonical JSON, once every member is one the
 * schema holds. The refusal names no member or value, since what failed is
 * not known to be safe to log. Every member is ASCII, so a character is a byte.
 */
export const encodeReport = (report: unknown): Result.Result<string, ReportRefused> =>
  Result.gen(function* () {
    const checked = yield* Result.mapError(decode(report), () => new ReportRefused({ why: "schema" }))
    const body = yield* Result.mapError(canonicalJson(checked), () => new ReportRefused({ why: "schema" }))
    if (body.length > maxReportBytes) return yield* Result.fail(new ReportRefused({ why: "size" }))
    return body
  })
