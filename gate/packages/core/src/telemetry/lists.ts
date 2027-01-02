/**
 * The closed lists of the counter list (`docs/design/telemetry.md` §2). Every
 * key a telemetry report may carry is here or a name a gate module publishes;
 * nothing the person or an agent chose can be one.
 */
import { awsActionNames, AwsGrantWidth } from "../aws"
import { azureActionNames, AzureGrantWidth } from "../azure"
import { cloudflareActionNames, cloudflareGrantWidths } from "../cloudflare"
import { flyActionNames, flyGrantWidths } from "../fly"
import { gcpActionNames, GcpGrantWidth } from "../gcp"
import { actionNames as githubActionNames, GrantWidth as GithubGrantWidth } from "../github"
import { workspaceActionNames, WorkspaceGrantWidth } from "../googleworkspace"
import { hetznerActionNames, hetznerGrantWidths } from "../hetzner"
import { llmActionNames, llmGrantWidths } from "../llm"
import { mcpActionNames, mcpGrantWidths } from "../mcp"
import { polarActionNames, polarGrantWidths } from "../polar"
import { railwayActionNames, railwayGrantWidths } from "../railway"
import { RouteActionName, routeGrantWidths } from "../route"
import { slackActionNames, slackGrantWidths } from "../slack"
import { sshActionNames } from "../ssh"
import { ssbrokerActionNames, ssbrokerGrantWidths } from "../ssbroker"

/** Each counted gate's actions. The `pg` gate is left out while its broker is off by default (§2.6). */
export const gateActions = {
  github: githubActionNames,
  aws: awsActionNames,
  gcp: gcpActionNames,
  googleworkspace: workspaceActionNames,
  azure: azureActionNames,
  cloudflare: cloudflareActionNames,
  railway: railwayActionNames,
  fly: flyActionNames,
  hetzner: hetznerActionNames,
  slack: slackActionNames,
  ssbroker: ssbrokerActionNames,
  polar: polarActionNames,
  llm: llmActionNames,
  mcp: mcpActionNames,
  ssh: sshActionNames,
  route: [RouteActionName.literal],
} satisfies Readonly<Record<string, ReadonlyArray<string>>>

/** The gates a report counts, the generic gate `route` included. */
export const countedGates: ReadonlyArray<string> = Object.keys(gateActions)
/** The gates a credential can name: `route` has no credentials of its own. */
export const credentialGates: ReadonlyArray<string> = countedGates.filter((gate) => gate !== "route")

/** Every width a grant can have, on any gate. */
export const grantWidths: ReadonlyArray<string> = [
  ...new Set<string>([
    ...GithubGrantWidth.literals,
    ...AwsGrantWidth.literals,
    ...GcpGrantWidth.literals,
    ...WorkspaceGrantWidth.literals,
    ...AzureGrantWidth.literals,
    ...cloudflareGrantWidths,
    ...railwayGrantWidths,
    ...flyGrantWidths,
    ...hetznerGrantWidths,
    ...slackGrantWidths,
    ...ssbrokerGrantWidths,
    ...polarGrantWidths,
    ...llmGrantWidths,
    ...mcpGrantWidths,
    ...routeGrantWidths,
  ]),
]

/** Why the gate denied a request: the `reason` of a deny `decision` record. The authorize flow can set no other. */
export const denyReasons = [
  "abandoned",
  "account-mismatch",
  "blocked",
  "changed",
  "credential",
  "denied-by-person",
  "expired",
  "freeze-lookup",
  "frozen",
  "internal",
  "malformed",
  "no-gate",
  "no-seam-secret",
  "pending-cap",
  "policy",
  "settled",
  "start-over-uncertain",
  "unapprovable",
  "unclassified",
  "unreviewable",
  "used",
  "waiting",
  "withdrawn",
] as const
export type DenyReasonCode = (typeof denyReasons)[number]

export const windows = ["15m", "1h", "4h", "12h", "24h", "3d", "7d", "longer"] as const
export const waits = ["30s", "90s", "10m", "1h", "longer"] as const
export const hours = ["15m", "1h", "4h", "8h", "24h", "other"] as const

export const arches = ["x64", "arm64", "other"] as const
export const deployments = ["host-kit", "compose", "fly", "railway", "laptop", "other"] as const
export const networks = ["public", "tailnet", "unknown"] as const

/** The built-in presets, as `proxy/internal/presets` names them, and `custom` for every other credential. */
export const presetNames = [
  "github",
  "aws",
  "gcp",
  "google-workspace",
  "google-search-console",
  "azure",
  "openai",
  "anthropic",
  "claude-code",
  "gemini",
  "groq",
  "mistral",
  "cohere",
  "openrouter",
  "huggingface",
  "deepseek",
  "cerebras",
  "fireworks",
  "together",
  "deepinfra",
  "moonshotai",
  "xai",
  "zai",
  "zai-coding-plan",
  "minimax",
  "typesafe",
  "pydantic-ai-gateway",
  "refuseless",
  "orcarouter",
  "meta",
  "logfire",
  "logfire-read",
  "tavily",
  "tinify",
  "pinecone",
  "elevenlabs",
  "fishaudio",
  "cloudflare",
  "cloudflare-r2",
  "hetzner-cloud",
  "scaleway",
  "tailscale",
  "railway",
  "railway-project",
  "fly",
  "slack",
  "slack-user",
  "vultr",
  "e2b",
  "polar",
  "polar-sandbox",
  "fal",
  "vercel",
  "planetscale",
  "scrapecreators",
  "agent37",
  "npm",
  "pypi",
  "testpypi",
  "crates-io",
  "mcp",
  "ss-broker",
  "custom",
] as const

export const googleScopes = ["gmail.readonly", "gmail.modify", "gmail.send", "drive.readonly", "drive.file", "drive", "calendar.readonly", "calendar.events"] as const
/** Where a credential's fields go in a request. */
export const fieldPlacements = ["header", "basic", "query"] as const
export const keyTiers = ["secure_enclave", "tpm2", "forwarder", "bearer"] as const
export const jwtProfiles = ["oidc", "wag", "github-actions", "claude-tag"] as const
export const passkeyKinds = ["unlocks", "approves only"] as const
export const incidentKinds = ["anomaly.key_proof", "anomaly.source_cidr", "canary.forwarder_token", "canary.proxy_token", "canary.placeholder"] as const
export const recoveryTransitions = ["started", "activated", "cancelled", "revoked"] as const
export const credentialRequestKinds = ["plain", "secret_page", "named", "change", "names", "rules", "release", "custom", "delete"] as const
export const batchOfferOutcomes = ["stored", "rejected", "closed"] as const
export const machineOfferOutcomes = ["accepted", "dismissed"] as const
export const searchConsoleModes = ["webmasters.readonly", "webmasters", "authorized_user"] as const
/** `default`, `route` and each gate id but `ssh`, which takes no HTTP request: whose body preview limit differs from the built-in one. */
export const previewOverrideKeys: ReadonlyArray<string> = ["default", ...countedGates.filter((gate) => gate !== "ssh")]
export const vaultChangeNames = [
  "block.lift",
  "block.start",
  "ca.replace",
  "canary.ack_incident",
  "canary.rotate_remote",
  "credential.add",
  "credential.add_many",
  "credential.delete",
  "credential.put",
  "credential.put_many",
  "credential.replace",
  "credential.set_env",
  "credential.set_folder",
  "credential.set_label",
  "credential.set_rules",
  "credential.set_tokens",
  "device.attempt.refresh_number",
  "device.enroll.confirm",
  "device.enroll.initial_start",
  "device.enroll.recover",
  "device.enroll.start",
  "device.enroll.stop",
  "device.forget",
  "device.review.read",
  "device.ui_key.rebind",
  "intake.cancel",
  "intake.open",
  "jwt_trust.exchange",
  "jwt_trust.put",
  "jwt_trust.remove",
  "passkey.add",
  "passkey.recovery_disable",
  "passkey.recovery_enable",
  "passkey.remove",
  "pg_target.put",
  "pg_target.remove",
  "security.cancel",
  "security.finish",
  "security.start",
  "session.end_all",
  "ssh_key.generate",
  "ssh_target.delete",
  "ssh_target.put",
  "token.mint",
  "token.release_credentials",
  "token.renew",
  "token.replace",
  "token.revoke",
  "token.set_alerts",
  "token.set_canary_policy",
  "token.set_cidrs",
  "token.set_credentials",
  "token.set_label",
  "vault.extend",
  "vault.lock",
  "vault.reset_enroll",
  "vault.setup",
  "vault.unlock",
] as const
export const proxyRefusalKinds = [
  "agent_encoding",
  "agent_path",
  "agent_unavailable",
  "aws_chunked",
  "aws_credentials",
  "aws_protocol",
  "azure_auxiliary",
  "azure_bearer",
  "azure_content_encoding",
  "azure_exchange",
  "azure_mint_guard",
  "azure_query",
  "azure_query_auth",
  "azure_real_secret",
  "azure_root_refused",
  "azure_scope",
  "azure_token",
  "azure_unnamed_vault",
  "blocked",
  "body_budget",
  "body_stalled",
  "body_too_large",
  "cloudflare_content_encoding",
  "cloudflare_header",
  "cloudflare_r2_body_too_large",
  "cloudflare_r2_credential",
  "cloudflare_r2_digest",
  "cloudflare_r2_key",
  "content_encoding",
  "credential_changed",
  "credential_unavailable",
  "deny_rule",
  "duplicate_header",
  "e2b_sandbox_create",
  "enroll_auth",
  "enroll_rate_limit",
  "ephemeral_ended",
  "ephemeral_locked",
  "ephemeral_person_locked",
  "ephemeral_restarting",
  "exchange_auth",
  "exchange_rate_limit",
  "expect",
  "first_use_locked",
  "gate_not_configured",
  "gate_unavailable",
  "github_release_body",
  "github_release_redirect",
  "github_token_permission",
  "google_bearer",
  "google_content_encoding",
  "google_encryption_key",
  "google_exchange",
  "google_grpc",
  "google_query",
  "google_query_auth",
  "google_real_refresh",
  "google_root_refused",
  "google_token",
  "google_unlisted_host",
  "google_unnamed_host",
  "header_name",
  "header_too_large",
  "host_mismatch",
  "injection_failed",
  "key_proof",
  "length_and_chunked",
  "lifetime_cap",
  "malformed_body",
  "malformed_request",
  "method",
  "method_override",
  "mint_guard",
  "mint_guard_partial",
  "mint_guard_too_large",
  "no_canonical_form",
  "no_injection",
  "no_rule",
  "not_aws_credential",
  "not_azure_credential",
  "not_google_credential",
  "not_search_console_credential",
  "not_workspace_credential",
  "query_auth",
  "query_string",
  "railway_credentials",
  "range_or_conditional",
  "reserved_bucket",
  "restarting",
  "search_console_bearer",
  "server_name",
  "several_credentials",
  "sip_call",
  "socket_ask",
  "socket_bad_answer",
  "socket_changed",
  "socket_gated",
  "socket_host",
  "socket_key_position",
  "socket_limit",
  "socket_malformed",
  "socket_route",
  "target_form",
  "target_not_exact",
  "token_address",
  "token_expired",
  "token_unknown",
  "tunnel_host",
  "tunnel_rate_limit",
  "undeclared_header",
  "upstream_encoding",
  "upstream_failed",
  "vault_locked",
  "vault_person_locked",
  "vault_reopened",
  "vault_restarted",
  "vault_window_ended",
  "workspace_batch",
  "workspace_bearer",
  "workspace_body_too_large",
  "workspace_drive_v2",
  "workspace_legacy_token",
  "workspace_mail",
  "workspace_path",
  "workspace_resumable_mail",
  "workspace_root_refused",
] as const

export const approvalOutcomes = ["asked", "approved", "denied", "expired", "settled", "withdrawn"] as const
export const approvalReaches = ["once", "group", "grant", "stop_asking"] as const
export const proposalOutcomes = ["created", "signed", "signed_in_part", "rejected", "withdrawn"] as const
export const awsMappingProposalOutcomes = ["created", "signed", "rejected", "withdrawn"] as const
export const auditExportStatuses = ["pending", "approved", "denied", "collected", "expired", "withdrawn"] as const
export const branchFreezeKinds = ["frozen", "lifted"] as const
export const lockReasons = ["start", "upgrade", "setup", "passkey", "local", "window", "error"] as const

/** Each route of `/v1/agent/*`; `bundles` is every route of grant bundles. */
export const agentRoutes = [
  "whoami",
  "actions",
  "policy",
  "can",
  "proposals.list",
  "proposals.create",
  "proposals.withdraw",
  "approvals.list",
  "approval",
  "approvals.withdraw",
  "grants",
  "blocks",
  "unfreeze_requests.create",
  "audit_exports.create",
  "audit_exports.get",
  "audit_exports.withdraw",
  "audit_exports.data",
  "mcp.authorize",
  "bundles",
] as const
export type AgentRoute = (typeof agentRoutes)[number]
export const seamReads = ["passkeys", "vault_state", "credentials", "token_expiries", "counters"] as const
export const textSizeKeys = ["small", "default", "large", "larger"] as const
export const proposalInputs = ["edits", "policy_json"] as const
export const relayFailures = ["unregistered", "expired", "rate_limited", "unreachable", "other"] as const
/** The codes a vault page call is refused with (`vaultErrorCodes` in the gate's `vault/http.ts`). */
export const ceremonyRefusals = [
  "bad_request",
  "unauthorized",
  "device_proof_required",
  "assertion_refused",
  "unlocks_required",
  "device_proof_invalid",
  "device_confirmation_required",
  "device_not_known",
  "passkey_removed",
  "ceremony_mac_invalid",
  "ui_key_bind_required",
  "ui_bind_nonce_mismatch",
  "gate_key_mismatch",
  "permit_purpose_mismatch",
  "permit_commit_mismatch",
  "not_found",
  "not_pending",
  "intent_version",
  "intent_changed",
  "not_one_group",
  "grant_refused",
  "stale_policy",
  "stale_proposal",
  "closed_proposal",
  "standing_deny",
  "loosening_unconfirmed",
  "high_impact_unconfirmed",
  "escalation_unconfirmed",
  "approval_in_flight",
  "replacement_conflict",
  "stale_bundle",
  "template_stale",
  "policy_floor_failed",
  "policy_changed",
  "already_allowed",
  "not_blocked",
  "not_frozen",
  "device_revoked",
  "enforcement_generation_mismatch",
  "fence_mismatch",
  "staged_row_superseded",
  "ceremony_gone",
  "passkeys_unavailable",
  "fence_uncertain",
  "internal",
] as const
