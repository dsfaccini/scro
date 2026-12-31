/**
 * The proxy process's answer to the counter read, `GET /v1/counters`
 * (`proxy/docs/seam.md`, "Counter read"): exact counts under closed keys. Decode it with
 * `onExcessProperty: "error"`, so a member or key the lists lack fails it.
 */
import { Schema } from "effect"
import {
  batchOfferOutcomes,
  credentialGates,
  credentialRequestKinds,
  fieldPlacements,
  googleScopes,
  incidentKinds,
  jwtProfiles,
  keyTiers,
  machineOfferOutcomes,
  passkeyKinds,
  presetNames,
  previewOverrideKeys,
  proxyRefusalKinds,
  recoveryTransitions,
  searchConsoleModes,
  vaultChangeNames,
  windows,
} from "./lists"

/** A map whose keys are `keys` and no others, each optional. */
export const closedMap = <V extends Schema.Constraint>(keys: ReadonlyArray<string>, value: V) =>
  Schema.Struct(Object.fromEntries(keys.map((key) => [key, Schema.optionalKey(value)])))

const Count = Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))
const counts = (keys: ReadonlyArray<string>) => closedMap(keys, Count)

export const ProxyInventory = Schema.Struct({
  credentials: Count,
  credentials_by_gate: counts([...credentialGates, "none"]),
  credentials_skipping_gate: counts(credentialGates),
  credentials_by_preset: counts(presetNames),
  credential_field_placements: counts(fieldPlacements),
  google_workspace_access: counts(googleScopes),
  tokens: Count,
  tokens_by_key_tier: counts(keyTiers),
  tokens_wide: Count,
  tokens_with_alerts: Count,
  jwt_trusts: Count,
  jwt_trusts_by_profile: counts(jwtProfiles),
  passkeys: counts(passkeyKinds),
})
export type ProxyInventory = typeof ProxyInventory.Type

export const ProxySettings = Schema.Struct({
  proxy_mount_wait: Schema.Boolean,
  proxy_seam_secret_file: Schema.Boolean,
  proxy_body_preview_overrides: closedMap(previewOverrideKeys, Schema.Boolean),
})
export type ProxySettings = typeof ProxySettings.Type

/** The counts since `started_at`, in the proxy process's memory. */
const live = {
  refusals: counts(proxyRefusalKinds),
  carried_sockets: counts(presetNames),
  own_login_requests: counts(presetNames),
  public_github_release_redirects: Count,
  mcp_oauth_enrollments: Count,
  mcp_oauth_refreshes: Count,
  google_search_console_tokens: counts(searchConsoleModes),
  recovery_roles: counts(recoveryTransitions),
  credential_requests: counts(credentialRequestKinds),
  batch_offers: counts(batchOfferOutcomes),
  machine_offers: counts(machineOfferOutcomes),
  read_taps: Count,
}

/** The part of the read that starts over when the proxy process does. */
export const ProxyLiveCounts = Schema.Struct(live)

/** The counts over `[since, until)`, from the vault audit log and the incidents file. */
const ranged = {
  vault_changes: counts(vaultChangeNames),
  unlock_windows: counts(windows),
  security_incidents_total: counts(incidentKinds),
}

export const ProxyCounterRead = Schema.Struct({
  /** `null` while the vault is locked. */
  inventory: Schema.NullOr(ProxyInventory),
  machines_with_canaries: Count,
  settings: ProxySettings,
  ...ranged,
  ...live,
  started_at: Schema.String.check(Schema.isPattern(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/)),
})
export type ProxyCounterRead = typeof ProxyCounterRead.Type
