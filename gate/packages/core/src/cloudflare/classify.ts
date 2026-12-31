/**
 * The Cloudflare gate's classifier (`docs/design/cloudflare.md` §8.2 to
 * §8.6): one authorize call to its operation (`read.ts`, `match.ts`), its
 * row (`operation-actions.ts`), the split its row names, and the targets,
 * findings and lookups the request shows. Pure: what a lookup would tell is
 * a lookup the call still needs, never a guess.
 *
 * - **Targets** come from the path, the declared headers and the body:
 *   `account_id`; `zone_id`, whose name and account a zone lookup reads; the
 *   resource `{kind}/{name}` of §8.4 from the first collection in the path
 *   that names one (`resourceCollections`), an R2 bucket as
 *   `bucket/{jurisdiction}/{name}` with `cf-r2-jurisdiction`, `default` when
 *   absent; a DNS record's name and type from the body. A create or attach
 *   whose path names nothing takes the body's name: `access/{name}` of a new
 *   Access app, `worker/{service}` of a custom domain (`namedInBody`).
 * - **Unresolved** names what a lookup fills before a rule can match:
 *   `zone` on every zone route; `record` on every DNS record write, whose
 *   name takes the zone's suffix and, by id, the record's state before;
 *   `resource` on a Workers v2 route by id; `secretBindings` on a deploy
 *   that keeps the live Worker's bindings; `durableObjects` on a Worker
 *   delete. **Unknown** names what neither the request nor a lookup can
 *   tell, such as a body past the 64 KiB the call carries: the policy reads
 *   it as doubt (§8.4).
 * - **Splits** (`CloudflareSplit`): a purge of everything, hosts or prefixes
 *   is `cache.purge_broad`; a body with `tunnel_secret` and a SaaS Access
 *   app are `credential.mint`; `force` on a Worker or Secrets Store delete,
 *   and migrations that delete Durable Object classes, are `store.destroy`;
 *   each zone setting picks `security.write` or `zone.settings_write`, a
 *   setting the gate does not know the first; each DNS batch and scan
 *   review item is its own write or delete; a GraphQL mutation or
 *   subscription is `Unclassified`.
 * - **Truncation** (§8.3): a body cut at 64 KiB that decides an `allow` row,
 *   a GraphQL operation or a lock (`tunnel_secret`, a SaaS app) is
 *   `Unclassified`; on any other row that reads it, the action asks with
 *   the finding `body-not-read` and what the body would name unknown.
 * - **Worker uploads:** the one `metadata` part of a multipart form (the
 *   `settings` part of a settings `PATCH`), or a Workers v2 JSON body: its
 *   bindings, `keep_bindings` and `migrations`. A metadata part the cut hides
 *   leaves them unknown, and one seen before the cut is `partial`, since a
 *   second part could follow: never "none".
 * - **KV bulk** is one action with the key count and the first ten keys.
 * - A DNS batch or scan review that names more than 50 records by id is
 *   `Unclassified`: send several smaller requests.
 */
import {
  type DocumentNode,
  type FragmentDefinitionNode,
  Kind,
  type OperationDefinitionNode,
  OperationTypeNode,
  parse,
  type SelectionSetNode,
  type ValueNode,
} from "graphql"
import { Result } from "effect"
import { bodyPreviewLimitOf, formatBodyPreviewLimit } from "../authorize-request"
import type { ClassifiedCall, Unclassified } from "../gate-module"
import { isJsonObject, type JsonValue, parseStrictJson } from "../github/classify/json"
import { type CloudflareActionName, cloudflareActions } from "./actions"
import { isValidCloudflareModel } from "./ai-model"
import type { HandRow } from "./hand-rows"
import type { CloudflareMatch } from "./match"
import type { CloudflareOperation } from "./model"
import { type CloudflareSplit, operationAction } from "./operation-actions"
import {
  arrayMember,
  booleanMember,
  type CloudflareCall,
  type CloudflareRequest,
  caught,
  jsonOf,
  member,
  queryValue,
  readForm,
  readRequest,
  refuse,
  stringMember,
} from "./read"
import { classifyR2S3, isR2S3Url, type R2S3Upload } from "./r2-s3"
import { isCloudflareWorker } from "./workers"

export type { CloudflareCall } from "./read"

export const cloudflareTargetKinds = ["account", "zone", "resource", "record", "secretBindings", "durableObjects"] as const
export type CloudflareTargetKind = (typeof cloudflareTargetKinds)[number]

/** A DNS record as the body sets it, or the id a write names it by. */
export interface CloudflareRecord {
  /** By id: a lookup reads the record before the write. */
  readonly id?: string
  /** Lower case, no trailing dot, as sent: `@`, a relative name or a full one; the zone lookup qualifies it. */
  readonly name?: string
  /** Upper case. */
  readonly type?: string
  readonly content?: string
  readonly proxied?: boolean
}

/** One binding a Worker upload names. */
export interface CloudflareBinding {
  readonly type: string
  readonly name: string
}

/** What a Worker upload gives its code (§8.3). */
export interface CloudflareWorkerCode {
  /**
   * `read`: the metadata whole; `partial`: whole before the cut, which a
   * second metadata part past it could override; `unread`: the cut hides it.
   */
  readonly metadata: "read" | "partial" | "unread"
  readonly bindings: ReadonlyArray<CloudflareBinding>
  /** The binding types kept from the live Worker (`keep_bindings`); `all` on an upload that sets none, such as a content-only one. */
  readonly keeps: "all" | ReadonlyArray<string>
  /** The Durable Object classes the migrations delete. */
  readonly deletedClasses: ReadonlyArray<string>
  /** Whether the new code can read a secret: `undefined` while a lookup, or nothing, can tell. */
  readonly secretBindings: boolean | undefined
}

/** A KV bulk request's keys: how many, and the first ten. */
export interface CloudflareKeys {
  readonly count: number
  readonly first: ReadonlyArray<string>
}

/** A read-through fetch the gate needs before a rule can match (§8.4). Lookups are built in step 3. */
export type CloudflareLookup =
  /** `GET /zones/{zone_id}`: the zone's name and account. */
  | { readonly kind: "zone"; readonly zoneId: string }
  /** `GET /zones/{zone_id}/dns_records/{dns_record_id}`: the record before the write. */
  | { readonly kind: "dns-record"; readonly zoneId: string; readonly recordId: string }
  /** `GET /accounts/{account_id}/workers/workers/{worker_id}`: a Workers v2 Worker's name. */
  | { readonly kind: "worker"; readonly account: string; readonly workerId: string }
  /**
   * `GET …/scripts/{script_name}/settings`: the bindings a deploy keeps, or
   * whether a deleted Worker implements Durable Objects. `worker` is the
   * name its resource carries (`api`, `{namespace}/{script}`); a legacy
   * service environment's upload names its `environment`, whose settings
   * are its own; a Workers v2 route names `workerId` instead.
   */
  | { readonly kind: "worker-settings"; readonly account: string; readonly worker: string; readonly environment?: string }
  | { readonly kind: "worker-settings"; readonly account: string; readonly workerId: string }

/** One action of one call, as the policy and grants read it. */
export interface CloudflareAction {
  readonly action: CloudflareActionName
  /** Set exactly on `write.other`: the operation id it is keyed by. */
  readonly operation?: string
  /** The OpenAPI `operationId`, or the hand row's `scro:` id. */
  readonly operationId: string
  readonly account: string | undefined
  readonly zoneId: string | undefined
  /** The zone's name, where the request names it (a zone create); else the zone lookup gives it. */
  readonly zone: string | undefined
  /** `{kind}/{name}` (§8.4); `""` when the operation names none; `undefined` while unresolved or unknown. */
  readonly resource: string | undefined
  /** An R2 object's key. */
  readonly object?: string
  /** The multipart upload id of an R2 upload request that names one (§7.8). */
  readonly upload?: string
  /** A KV value's key. */
  readonly key?: string
  readonly keys?: CloudflareKeys
  readonly record?: CloudflareRecord
  readonly worker?: CloudflareWorkerCode
  /** Claimed zone names and route hostnames from an account-level route body, cross-checked against the zone lookup. */
  readonly routeZoneNames?: ReadonlyArray<string>
  readonly routeHosts?: ReadonlyArray<string>
  /** What the request may name but no one can read: doubt (§8.4). */
  readonly unknown: ReadonlyArray<CloudflareTargetKind>
  /** What `lookups` fill. The evaluator denies an action with any left. */
  readonly unresolved: ReadonlyArray<CloudflareTargetKind>
  readonly lookups: ReadonlyArray<CloudflareLookup>
}

/** A fact the request shows, which the approval signs (§8.6). */
export type CloudflareFinding =
  /** A body the row reads runs past the 64 KiB the call carries. */
  | { readonly kind: "body-not-read" }
  /** A Worker upload's metadata the gate could not read whole. */
  | { readonly kind: "bindings-not-read" }
  /** A binding through which the new code reads a secret. */
  | { readonly kind: "secret-binding"; readonly name: string; readonly type: string }
  /** A binding to one of the person's stores. */
  | { readonly kind: "store-binding"; readonly name: string; readonly type: string }
  /** An `NS`, `MX` or `CAA` record: a subdomain's nameservers, the domain's mail, who may issue certificates. */
  | { readonly kind: "dns-record-type"; readonly type: string; readonly name?: string }
  /** A record at the zone apex, sent as `@`. */
  | { readonly kind: "dns-apex" }
  /** A wildcard record. */
  | { readonly kind: "dns-wildcard"; readonly name: string }
  /** `proxied` turned off: the record shows the origin's address. */
  | { readonly kind: "dns-unproxied"; readonly name?: string }
  /** A proxied `A`, `AAAA` or `CNAME` with content: traffic for the name goes there. */
  | { readonly kind: "dns-traffic"; readonly content: string; readonly name?: string }
  /** An R2 lifecycle rule that deletes objects. */
  | { readonly kind: "r2-lifecycle-delete"; readonly rule?: string }
  /** R2 public access turned on. */
  | { readonly kind: "r2-public" }
  /** A D1 time travel restore, which overwrites the database. */
  | { readonly kind: "d1-restore" }
  /** A broad Access include: `everyone`, `email_domain`, `ip` or `any_valid_service_token`. */
  | { readonly kind: "access-include"; readonly include: string }
  /** `settings.enforce_twofactor` turned off for the account. */
  | { readonly kind: "twofactor-off" }
  /** A Logpush destination: its scheme and host, never its path or query, which carry keys. */
  | { readonly kind: "logpush-destination"; readonly scheme: string; readonly host: string }
  /** An address an email forward sends to. */
  | { readonly kind: "email-forward"; readonly address: string }
  /** A tunnel ingress: the hostname and the internal service it reaches. */
  | { readonly kind: "tunnel-ingress"; readonly service: string; readonly hostname?: string }
  /** A Worker route pattern whose host starts with `*` and whose path is all of it. */
  | { readonly kind: "route-whole-zone"; readonly pattern: string }

export interface CloudflareClassification extends ClassifiedCall<CloudflareAction> {
  readonly operationId: string
  readonly findings: ReadonlyArray<CloudflareFinding>
  /** Every action's lookups, each once. */
  readonly lookups: ReadonlyArray<CloudflareLookup>
  /** What a call on an R2 S3 host uploads. */
  readonly upload?: R2S3Upload
}

// ---------------------------------------------------------------- tables

/** The by-id records one call may look up (§8.4). */
export const cloudflareRecordLookupCap = 50

/** The zone settings that turn a protection on or off (§8.3): `security.write`. */
export const cloudflareSecuritySettings: ReadonlySet<string> = new Set([
  "advanced_ddos",
  "always_use_https",
  "automatic_https_rewrites",
  "browser_check",
  "challenge_ttl",
  "ciphers",
  "email_obfuscation",
  "hotlink_protection",
  "min_tls_version",
  "opportunistic_encryption",
  "origin_tls_compliance_modes",
  "privacy_pass",
  "replace_insecure_js",
  "security_header",
  "security_level",
  "server_side_exclude",
  "sha1_support",
  "ssl",
  "ssl_automatic_mode",
  "tls_1_2_only",
  "tls_client_auth",
  "waf",
])

/**
 * The other zone settings at the pin: the bulk edit's ids and the settings
 * with a route of their own. `zone.settings_write`; a setting on neither
 * list is `security.write`, the stricter row.
 */
export const cloudflareOtherSettings: ReadonlySet<string> = new Set([
  "0rtt",
  "aegis",
  "always_online",
  "auto_origin_tls_kex",
  "automatic_platform_optimization",
  "avif",
  "binary_ast",
  "brotli",
  "browser_cache_ttl",
  "cache_level",
  "china_network_enabled",
  "cname_flattening",
  "content_converter",
  "csam_scanner_third_party",
  "development_mode",
  "early_hints",
  "edge_cache_ttl",
  "fonts",
  "google-tag-gateway",
  "h2_prioritization",
  "http2",
  "http3",
  "image_resizing",
  "ip_geolocation",
  "ipv6",
  "max_upload",
  "mirage",
  "nel",
  "ohttp-gateway",
  "opportunistic_onion",
  "orange_to_orange",
  "origin_error_page_pass_thru",
  "origin_h2_max_streams",
  "origin_max_http_version",
  "polish",
  "pre_render",
  "prefetch_preload",
  "proxy_read_timeout",
  "pseudo_ipv4",
  "redirects_for_ai_training",
  "response_buffering",
  "rocket_loader",
  "rum",
  "search_for_agents",
  "sort_query_string_for_cache",
  "speed_brain",
  "ssl_recommender",
  "tls_1_3",
  "transformations_allowed_origins",
  "transformations_c2pa",
  "transformations_config",
  "true_client_ip_header",
  "webmcp_enabled",
  "webmcp_mcp_url",
  "webmcp_packs",
  "webp",
  "websockets",
])

const settingAction = (id: string): CloudflareActionName => (cloudflareOtherSettings.has(id) ? "zone.settings_write" : "security.write")

/** Binding types through which code reads a secret or a credential. */
export const cloudflareSecretBindingTypes: ReadonlySet<string> = new Set(["secret_text", "secret_key", "secrets_store_secret", "mtls_certificate", "oidc_token"])

/** Binding types that reach one of the person's stores. */
export const cloudflareStoreBindingTypes: ReadonlySet<string> = new Set([
  "agent_memory",
  "ai_search",
  "ai_search_namespace",
  "analytics",
  "analytics_engine",
  "artifacts",
  "d1",
  "durable_object_namespace",
  "hyperdrive",
  "images",
  "k2",
  "kv_namespace",
  "media",
  "pipelines",
  "queue",
  "r2_bucket",
  "stream",
  "vectorize",
  "workflow",
])

/** Binding types that reach neither a secret nor a store. Any type on no list, and `inherit`, is doubt. */
export const cloudflarePlainBindingTypes: ReadonlySet<string> = new Set([
  "ai",
  "assets",
  "browser",
  "data_blob",
  "dispatch_namespace",
  "flagship",
  "json",
  "logfwdr",
  "plain_text",
  "ratelimit",
  "realtimekit",
  "send_email",
  "service",
  "text_blob",
  "version_metadata",
  "vpc_network",
  "vpc_service",
  "wasm_module",
  "worker_loader",
])

/** A DNS record's members (`dns-records-for-a-zone-create-dns-record`), which batch and scan review items share. */
const recordMembers: ReadonlyArray<string> = ["comment", "content", "data", "name", "priority", "private_routing", "proxied", "settings", "tags", "ttl", "type"]

/** A bulk settings item's members (`zone-settings-edit-zone-settings-info`). */
const settingItemMembers: ReadonlyArray<string> = ["editable", "enabled", "id", "modified_on", "time_remaining", "value"]

/** A KV bulk write item's members (`workers-kv-namespace-write-multiple-key-value-pairs`). */
const kvItemMembers: ReadonlyArray<string> = ["base64", "expiration", "expiration_ttl", "key", "metadata", "value"]

/** A GraphQL request's members (proxy D40). */
const graphqlMembers: ReadonlyArray<string> = ["operationName", "query", "variables"]

const broadAccessIncludes: ReadonlyArray<string> = ["everyone", "email_domain", "ip", "any_valid_service_token"]

// ---------------------------------------------------------------- targets from the path

type Params = Readonly<Record<string, string>>
const param = (p: Params, name: string): string => p[name] ?? ""

/** The collections whose parameter names a rule's resource (§8.4). Where several match, the first in the path wins. */
const resourceCollections: ReadonlyArray<readonly [RegExp, (p: Params, jurisdiction: string) => string | undefined]> = [
  [/\/workers\/dispatch\/namespaces\/\{dispatch_namespace\}\/scripts\/\{script_name\}/, (p) => `worker/${param(p, "dispatch_namespace")}/${param(p, "script_name")}`],
  [/\/(workers\/scripts|triggers|builds\/workers)\/\{script_name\}/, (p) => `worker/${param(p, "script_name")}`],
  [/\/workers\/services\/\{service_name\}/, (p) => `worker/${param(p, "service_name")}`],
  [/\/workers\/routes\/\{route_id\}/, (p) => `route/${param(p, "route_id")}`],
  [/\/workers\/domains\/records\/\{record_id\}/, (p) => `domain/${param(p, "record_id")}`],
  [/\/workers\/domains\/\{domain_id\}/, (p) => `domain/${param(p, "domain_id")}`],
  [/\/(r2\/buckets|event_notifications\/r2|r2-catalog|basin-catalog)\/\{bucket_name\}/, (p, j) => `bucket/${j}/${param(p, "bucket_name")}`],
  [/\/storage\/kv\/namespaces\/\{namespace_id\}/, (p) => `kv/${param(p, "namespace_id")}`],
  [/\/d1\/database\/\{database_id\}/, (p) => `d1/${param(p, "database_id")}`],
  [/\/pages\/projects\/\{project_name\}/, (p) => `project/${param(p, "project_name")}`],
  [/\/queues\/\{queue_id\}/, (p) => `queue/${param(p, "queue_id")}`],
  [/\/(cfd_tunnel|warp_connector|warp|tunnels)\/\{tunnel_id\}/, (p) => `tunnel/${param(p, "tunnel_id")}`],
  [/\/access\/apps\/\{app_id\}/, (p) => `app/${param(p, "app_id")}`],
  [/\/access\/policies\/\{policy_id\}/, (p) => `access-policy/${param(p, "policy_id")}`],
  [/\/access\/service_tokens\/\{service_token_id\}/, (p) => `service-token/${param(p, "service_token_id")}`],
  [/\/access\/bookmarks\/\{bookmark_id\}/, (p) => `access-bookmark/${param(p, "bookmark_id")}`],
  [/\/access\/tags\/\{tag_name\}/, (p) => `access-tag/${param(p, "tag_name")}`],
  [/\/access\/custom_pages\/\{custom_page_id\}/, (p) => `access-page/${param(p, "custom_page_id")}`],
  [/\/secrets_store\/stores\/\{store_id\}/, (p) => `store/${param(p, "store_id")}`],
  [
    /\/ai\/run\/\{model_name\+\}/,
    (p) => {
      const raw = param(p, "model_name")
      return isValidCloudflareModel(raw) ? `model/${raw}` : undefined
    },
  ],
  [/\/containers\/applications\/\{application_id\}/, (p) => `container/${param(p, "application_id")}`],
  [/\/containers\/registries\/\{domain\}/, (p) => `registry/${param(p, "domain")}`],
  [/\/rulesets\/phases\/\{ruleset_phase\}/, (p) => `ruleset-phase/${param(p, "ruleset_phase")}`],
  [/\/rulesets\/\{ruleset_id\}\/rules\/\{rule_id\}/, (p) => `ruleset-rule/${param(p, "ruleset_id")}/${param(p, "rule_id")}`],
  [/\/rulesets\/\{ruleset_id\}\/versions\/\{ruleset_version\}/, (p) => `ruleset-version/${param(p, "ruleset_id")}/${param(p, "ruleset_version")}`],
  [/\/rulesets\/\{ruleset_id\}/, (p) => `ruleset/${param(p, "ruleset_id")}`],
  [/\/snippets\/\{snippet_name\}/, (p) => `snippet/${param(p, "snippet_name")}`],
  [/\/logpush\/jobs\/\{job_id\}/, (p) => `logpush/${param(p, "job_id")}`],
  [/\/logpush\/transformers\/\{transformer_id\}/, (p) => `logpush-transformer/${param(p, "transformer_id")}`],
  [/\/logpush\/datasets\/\{dataset_id\}/, (p) => `logpush-dataset/${param(p, "dataset_id")}`],
  [
    /\/custom_hostnames\/\{custom_hostname_id\}\/certificate_pack\/\{certificate_pack_id\}\/certificates\/\{certificate_id\}/,
    (p) => `custom-hostname/${param(p, "custom_hostname_id")}/${param(p, "certificate_pack_id")}/${param(p, "certificate_id")}`,
  ],
  [/\/custom_hostnames\/\{custom_hostname_id\}/, (p) => `custom-hostname/${param(p, "custom_hostname_id")}`],
  [/\/gateway\/rules\/\{rule_id\}/, (p) => `gateway-rule/${param(p, "rule_id")}`],
  [/\/gateway\/lists\/\{list_id\}/, (p) => `gateway-list/${param(p, "list_id")}`],
  [/\/gateway\/locations\/\{location_id\}/, (p) => `gateway-location/${param(p, "location_id")}`],
  [/\/firewall\/(?:access_rules\/rules|rules)\/\{rule_id\}/, (p) => `firewall-rule/${param(p, "rule_id")}`],
  [/\/firewall\/lockdowns\/\{lock_downs_id\}/, (p) => `firewall-rule/${param(p, "lock_downs_id")}`],
  [/\/firewall\/ua_rules\/\{ua_rule_id\}/, (p) => `firewall-rule/${param(p, "ua_rule_id")}`],
  [/\/firewall\/waf\/overrides\/\{overrides_id\}/, (p) => `waf-override/${param(p, "overrides_id")}`],
  [/\/firewall\/waf\/packages\/\{package_id\}\/groups\/\{group_id\}/, (p) => `waf-group/${param(p, "package_id")}/${param(p, "group_id")}`],
  [/\/firewall\/waf\/packages\/\{package_id\}\/rules\/\{rule_id\}/, (p) => `waf-rule/${param(p, "package_id")}/${param(p, "rule_id")}`],
  [/\/firewall\/waf\/packages\/\{package_id\}/, (p) => `waf-package/${param(p, "package_id")}`],
  [/\/rate_limits\/\{rate_limit_id\}/, (p) => `rate-limit/${param(p, "rate_limit_id")}`],
  [/\/pagerules\/\{pagerule_id\}/, (p) => `pagerule/${param(p, "pagerule_id")}`],
  [/\/load_balancers\/pools\/\{pool_id\}/, (p) => `lb-pool/${param(p, "pool_id")}`],
  [/\/load_balancers\/monitors\/\{monitor_id\}/, (p) => `lb-monitor/${param(p, "monitor_id")}`],
  [/\/load_balancers\/monitor_groups\/\{monitor_group_id\}/, (p) => `lb-monitor-group/${param(p, "monitor_group_id")}`],
  [/\/load_balancers\/\{load_balancer_id\}/, (p) => `load-balancer/${param(p, "load_balancer_id")}`],
  [/\/waiting_rooms\/\{waiting_room_id\}\/events\/\{event_id\}/, (p) => `waiting-room/${param(p, "waiting_room_id")}/events/${param(p, "event_id")}`],
  [/\/waiting_rooms\/\{waiting_room_id\}\/rules\/\{rule_id\}/, (p) => `waiting-room/${param(p, "waiting_room_id")}/rules/${param(p, "rule_id")}`],
  [/\/waiting_rooms\/\{waiting_room_id\}/, (p) => `waiting-room/${param(p, "waiting_room_id")}`],
  [/\/rules\/lists\/\{list_id\}/, (p) => `list/${param(p, "list_id")}`],
  [/\/spectrum\/apps\/\{app_id\}/, (p) => `spectrum-app/${param(p, "app_id")}`],
  [/\/email\/routing\/rules\/\{rule_identifier\}/, (p) => `email-rule/${param(p, "rule_identifier")}`],
  [/\/email\/routing\/addresses\/\{destination_address_identifier\}/, (p) => `email-address/${param(p, "destination_address_identifier")}`],
  [/\/custom_pages\/assets\/\{asset_name\}/, (p) => `custom-page-asset/${param(p, "asset_name")}`],
  [/\/custom_pages\/\{identifier\}/, (p) => `custom-page/${param(p, "identifier")}`],
  [/\/custom_certificates\/\{custom_certificate_id\}/, (p) => `certificate/${param(p, "custom_certificate_id")}`],
  [/\/client_certificates\/\{client_certificate_id\}/, (p) => `certificate/${param(p, "client_certificate_id")}`],
  [/\/keyless_certificates\/\{keyless_certificate_id\}/, (p) => `certificate/${param(p, "keyless_certificate_id")}`],
  [/\/mtls_certificates\/\{mtls_certificate_id\}/, (p) => `certificate/${param(p, "mtls_certificate_id")}`],
  [/\/ssl\/(?:certificate_packs|verification)\/\{certificate_pack_id\}/, (p) => `certificate/${param(p, "certificate_pack_id")}`],
  [/\/origin_tls_client_auth(?:\/hostnames\/certificates)?\/\{certificate_id\}/, (p) => `certificate/${param(p, "certificate_id")}`],
  [/\/acm\/custom_trust_store\/\{custom_origin_trust_store_id\}/, (p) => `certificate/${param(p, "custom_origin_trust_store_id")}`],
  [/^\/certificates\/\{certificate_id\}/, (p) => `certificate/${param(p, "certificate_id")}`],
  [/\/tokens\/\{token_id\}/, (p) => `token/${param(p, "token_id")}`],
  [/\/challenges\/widgets\/\{sitekey\}/, (p) => `widget/${param(p, "sitekey")}`],
  [
    /\/builds\/triggers\/\{trigger_uuid\}\/environment_variables\/\{environment_variable_key\}/,
    (p) => `build-trigger/${param(p, "trigger_uuid")}/${param(p, "environment_variable_key")}`,
  ],
  [/\/builds\/triggers\/\{trigger_uuid\}/, (p) => `build-trigger/${param(p, "trigger_uuid")}`],
  [
    /\/workflows\/\{workflow_name\}\/instances\/\{instance_id\}\/events\/\{event_type\}/,
    (p) => `workflow/${param(p, "workflow_name")}/${param(p, "instance_id")}/${param(p, "event_type")}`,
  ],
  [/\/workflows\/\{workflow_name\}\/instances\/\{instance_id\}/, (p) => `workflow/${param(p, "workflow_name")}/${param(p, "instance_id")}`],
  [/\/workflows\/\{workflow_name\}/, (p) => `workflow/${param(p, "workflow_name")}`],
  [/\/vectorize\/(?:v2\/)?indexes\/\{index_name\}/, (p) => `vectorize/${param(p, "index_name")}`],
]

/**
 * Fallback resource for any path template that carries path parameters beyond
 * `{account_id}` and `{zone_id}` and matched no explicit `resourceCollections`
 * entry: pins every extra path parameter in template order under a normalized
 * kind derived from its preceding literal segments (never `"model"`, which is
 * reserved for Workers AI models).
 */
const fallbackPathResource = (template: string, params: Params): string | undefined => {
  const segments = template.slice(1).split("/")
  const parts: Array<string> = []
  let kind: string | undefined
  const literals: Array<string> = []
  let between: Array<string> = []
  const kindFromLiterals = (): string =>
    literals
      .slice(-2)
      .join("-")
      .toLowerCase()
      .replaceAll(/[^a-z0-9-]+/g, "-")
      .replaceAll(/-+/g, "-")
      .replace(/^-|-$/g, "")
  const pushParam = (name: string): void => {
    if (kind === undefined) {
      kind = kindFromLiterals()
    } else if (between.length > 0) {
      parts.push(...between)
    }
    between = []
    parts.push(param(params, name))
  }
  for (const seg of segments) {
    const whole = /^\{([A-Za-z0-9_-]+)\+?\}$/.exec(seg)
    if (whole !== null) {
      const name = whole[1] ?? ""
      if (name === "account_id" || name === "zone_id") continue
      pushParam(name)
      continue
    }
    if (seg.includes("{")) {
      const mixed = [...seg.matchAll(/\{([A-Za-z0-9_-]+)\}/g)].map((m) => m[1] ?? "")
      for (const name of mixed) pushParam(name)
      continue
    }
    if (kind === undefined) {
      if (seg !== "accounts" && seg !== "zones") literals.push(seg)
    } else {
      between.push(seg)
    }
  }
  if (parts.length === 0) return undefined
  const safeKind = kind === undefined || kind === "" || kind === "model" ? "path" : kind
  return `${safeKind}/${parts.join("/")}`
}

const workersV2 = /^\/accounts\/\{account_id\}\/workers\/workers\/\{worker_id\}(\/|$)/

/** What the path names of every action of the call. */
interface PathTargets {
  readonly account: string | undefined
  readonly zoneId: string | undefined
  readonly resource: string | undefined
  readonly unknown: ReadonlyArray<CloudflareTargetKind>
  readonly unresolved: ReadonlyArray<CloudflareTargetKind>
  readonly lookups: ReadonlyArray<CloudflareLookup>
}

const pathTargets = (match: CloudflareMatch, jurisdiction: string): PathTargets => {
  const { template } = match.operation
  const p = match.params
  const account = template.startsWith("/accounts/{account_id}") ? p["account_id"] : undefined
  const zoneId = template.startsWith("/zones/{zone_id}") ? p["zone_id"] : undefined
  const unresolved: Array<CloudflareTargetKind> = []
  const lookups: Array<CloudflareLookup> = []
  if (zoneId !== undefined) {
    unresolved.push("zone")
    lookups.push({ kind: "zone", zoneId })
  }
  let first: { readonly at: number; readonly resource: string | undefined } | undefined
  for (const [pattern, name] of resourceCollections) {
    const m = pattern.exec(template)
    if (m !== null && (first === undefined || m.index < first.at)) first = { at: m.index, resource: name(p, jurisdiction) }
  }
  const workerId = p["worker_id"]
  if (first === undefined && account !== undefined && workerId !== undefined && workersV2.test(template)) {
    return { account, zoneId, resource: undefined, unknown: [], unresolved: [...unresolved, "resource"], lookups: [...lookups, { kind: "worker", account, workerId }] }
  }
  if (first !== undefined && first.resource === undefined) {
    return { account, zoneId, resource: undefined, unknown: ["resource"], unresolved, lookups }
  }
  const resource = first?.resource ?? fallbackPathResource(template, p) ?? ""
  return { account, zoneId, resource, unknown: [], unresolved, lookups }
}

/** `cf-r2-jurisdiction`, read into the bucket target (§7.6); `default` when absent. */
const jurisdictionOf = (headers: ReadonlyMap<string, string>): string => {
  const value = headers.get("cf-r2-jurisdiction")
  if (value === undefined) return "default"
  return /^[a-z][a-z0-9-]{0,31}$/.test(value) ? value : refuse("bad-value", "cf-r2-jurisdiction is not a jurisdiction name")
}

// ---------------------------------------------------------------- building actions

interface Builder {
  readonly op: HandRow | CloudflareOperation
  /** The row's action before any split. */
  readonly base: CloudflareActionName
  readonly match: CloudflareMatch
  readonly request: CloudflareRequest
  readonly previewLimit: number
  readonly path: PathTargets
  readonly actions: Array<CloudflareAction>
  readonly findings: Array<CloudflareFinding>
}

/** What one action names beyond the path, or in its place. */
interface Extra {
  /** Present to replace the path's resource; `undefined` with `unknown` or `unresolved` naming why. */
  readonly resource?: string | undefined
  readonly account?: string
  readonly zoneId?: string
  readonly zone?: string
  readonly object?: string
  readonly key?: string
  readonly keys?: CloudflareKeys
  readonly record?: CloudflareRecord
  readonly worker?: CloudflareWorkerCode
  readonly routeZoneNames?: ReadonlyArray<string>
  readonly routeHosts?: ReadonlyArray<string>
  readonly unknown?: ReadonlyArray<CloudflareTargetKind>
  readonly unresolved?: ReadonlyArray<CloudflareTargetKind>
  readonly lookups?: ReadonlyArray<CloudflareLookup>
}

const distinct = <T>(items: ReadonlyArray<T>): ReadonlyArray<T> => {
  const seen = new Set<string>()
  return items.filter((item) => {
    const key = JSON.stringify(item)
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
}

const add = (b: Builder, action: CloudflareActionName, extra: Extra = {}): void => {
  const a: CloudflareAction = {
    action,
    ...(action === "write.other" ? { operation: b.op.id } : {}),
    operationId: b.op.id,
    account: extra.account ?? b.path.account,
    zoneId: extra.zoneId ?? b.path.zoneId,
    zone: extra.zone,
    resource: "resource" in extra ? extra.resource : b.path.resource,
    ...(extra.object === undefined ? {} : { object: extra.object }),
    ...(extra.key === undefined ? {} : { key: extra.key }),
    ...(extra.keys === undefined ? {} : { keys: extra.keys }),
    ...(extra.record === undefined ? {} : { record: extra.record }),
    ...(extra.worker === undefined ? {} : { worker: extra.worker }),
    ...(extra.routeZoneNames === undefined ? {} : { routeZoneNames: extra.routeZoneNames }),
    ...(extra.routeHosts === undefined ? {} : { routeHosts: extra.routeHosts }),
    unknown: distinct([...b.path.unknown, ...(extra.unknown ?? [])]),
    unresolved: distinct([...b.path.unresolved, ...(extra.unresolved ?? [])]),
    lookups: distinct([...b.path.lookups, ...(extra.lookups ?? [])]),
  }
  const key = JSON.stringify(a)
  if (!b.actions.some((x) => JSON.stringify(x) === key)) b.actions.push(a)
}

const note = (b: Builder, finding: CloudflareFinding): void => {
  b.findings.push(finding)
}

/**
 * Whether the body the row reads is cut at 64 KiB. On an `allow` row, or
 * where the cut could hide what makes the call `Unclassified` or locked
 * (`decides`), it refuses; elsewhere the call asks with the finding.
 */
const cutBody = (b: Builder, decides: boolean): boolean => {
  if (b.request.body._tag !== "Cut") return false
  if (decides || cloudflareActions[b.base].defaultMode === "allow") {
    refuse("body-truncated", `the body runs past the ${formatBodyPreviewLimit(b.previewLimit)} scro reads, and what decides the call may lie there`)
  }
  note(b, { kind: "body-not-read" })
  return true
}

const json = (b: Builder): JsonValue | undefined => jsonOf(b.request.body)

/** The items of a JSON array, refused when the value is not one. */
const items = (value: JsonValue | undefined, what: string): ReadonlyArray<JsonValue> =>
  value === undefined ? [] : Array.isArray(value) ? value : refuse("bad-value", `${what} is not an array`)

/** Refuses a member of `value` outside `members`. */
const onlyMembers = (value: JsonValue, members: ReadonlyArray<string>, what: string): void => {
  if (!isJsonObject(value)) refuse("bad-value", `${what} is not a JSON object`)
  else for (const k of Object.keys(value)) if (!members.includes(k)) refuse("unknown-member", `${what} takes no member ${k}`)
}

const strings = (values: ReadonlyArray<JsonValue>, what: string): ReadonlyArray<string> =>
  values.map((v) => (typeof v === "string" ? v : refuse("bad-value", `${what} holds a value that is not a string`)))

// ---------------------------------------------------------------- DNS

/**
 * A DNS name as Cloudflare stores it (§8.3): ASCII lower case, no trailing
 * dot. The API takes names in Punycode, so any other name is refused rather
 * than converted by a second IDNA implementation.
 */
const dnsName = (raw: string, what: string): string => {
  if (!/^[\x21-\x7e]+$/.test(raw)) refuse("bad-value", `${what} is not printable ASCII: send it in Punycode`)
  const name = raw.toLowerCase().replace(/\.$/, "")
  return name === "" ? refuse("bad-value", `${what} is empty`) : name
}

const recordOf = (item: JsonValue, id: string | undefined): CloudflareRecord => {
  const name = stringMember(item, "name")
  const type = stringMember(item, "type")
  const content = stringMember(item, "content")
  const proxied = booleanMember(item, "proxied")
  if (type !== undefined && !/^[A-Za-z0-9]{1,16}$/.test(type)) refuse("bad-value", "a DNS record type that is not a type name")
  return {
    ...(id === undefined ? {} : { id }),
    ...(name === undefined ? {} : { name: dnsName(name, "a DNS record name") }),
    ...(type === undefined ? {} : { type: type.toUpperCase() }),
    ...(content === undefined ? {} : { content }),
    ...(proxied === undefined ? {} : { proxied }),
  }
}

/** The findings of §8.6 a record write shows. */
const recordFindings = (b: Builder, r: CloudflareRecord): void => {
  const named = r.name === undefined ? {} : { name: r.name }
  if (r.type === "NS" || r.type === "MX" || r.type === "CAA") note(b, { kind: "dns-record-type", type: r.type, ...named })
  if (r.name === "@") note(b, { kind: "dns-apex" })
  if (r.name !== undefined && (r.name === "*" || r.name.startsWith("*."))) note(b, { kind: "dns-wildcard", name: r.name })
  if (r.proxied === false) note(b, { kind: "dns-unproxied", ...named })
  if (r.proxied === true && r.content !== undefined && (r.type === "A" || r.type === "AAAA" || r.type === "CNAME")) {
    note(b, { kind: "dns-traffic", content: r.content, ...named })
  }
}

const recordLookup = (b: Builder, recordId: string): CloudflareLookup => ({ kind: "dns-record", zoneId: b.path.zoneId ?? "", recordId })

const recordId = (item: JsonValue, what: string): string => stringMember(item, "id") ?? refuse("missing-member", `${what} without an id`)

/** One record write or delete; by id it also looks the record up. */
const addRecord = (b: Builder, action: "dns.record_write" | "dns.record_delete", record: CloudflareRecord | undefined): void => {
  const byId = record?.id === undefined ? [] : [recordLookup(b, record.id)]
  if (record === undefined) add(b, action, { resource: undefined, unknown: ["record"], unresolved: ["record"] })
  else {
    add(b, action, { resource: undefined, record, unresolved: ["record"], lookups: byId })
    if (action === "dns.record_write") recordFindings(b, record)
  }
}

const dnsRecordRoute = /^\/zones\/\{zone_id\}\/dns_records(\/\{dns_record_id\})?$/

const dnsWrite = (b: Builder): boolean => {
  if (!dnsRecordRoute.test(b.op.template) || b.op.method === "GET") return false
  const id = b.match.params["dns_record_id"]
  if (b.op.method === "DELETE") {
    addRecord(b, "dns.record_delete", id === undefined ? undefined : { id })
    return true
  }
  if (cutBody(b, false)) {
    add(b, "dns.record_write", { resource: undefined, unknown: ["record"], unresolved: ["record"], lookups: id === undefined ? [] : [recordLookup(b, id)] })
    return true
  }
  addRecord(b, "dns.record_write", recordOf(json(b) ?? {}, id))
  return true
}

/** Each item of a DNS batch or a scan review (§8.3), at most `cloudflareRecordLookupCap` of them by id. */
const recordItems = (b: Builder, writes: ReadonlyArray<CloudflareRecord>, deletes: ReadonlyArray<CloudflareRecord>): void => {
  const ids = new Set([...writes, ...deletes].flatMap((r) => (r.id === undefined ? [] : [r.id])))
  if (ids.size > cloudflareRecordLookupCap) {
    refuse("too-many-lookups", `the call names ${ids.size} DNS records by id, more than the ${cloudflareRecordLookupCap} scro looks up: send several smaller requests`)
  }
  if (writes.length + deletes.length === 0) refuse("missing-member", "the call names no DNS record")
  for (const r of writes) addRecord(b, "dns.record_write", r)
  for (const r of deletes) addRecord(b, "dns.record_delete", r)
}

const unreadRecords = (b: Builder): void => {
  addRecord(b, "dns.record_write", undefined)
  addRecord(b, "dns.record_delete", undefined)
}

const dnsBatch = (b: Builder): void => {
  if (cutBody(b, false)) return unreadRecords(b)
  const body = json(b)
  const written = (name: string, byId: boolean) =>
    items(member(body, name), name).map((item) => {
      onlyMembers(item, byId ? [...recordMembers, "id"] : recordMembers, `a batch ${name} item`)
      return recordOf(item, byId ? recordId(item, `a batch ${name} item`) : undefined)
    })
  const deletes = items(member(body, "deletes"), "deletes").map((item) => {
    onlyMembers(item, ["id"], "a batch deletes item")
    return { id: recordId(item, "a batch deletes item") }
  })
  recordItems(b, [...written("posts", false), ...written("patches", true), ...written("puts", true)], deletes)
}

const scanReview = (b: Builder): void => {
  if (cutBody(b, false)) return unreadRecords(b)
  const body = json(b)
  const accepts = items(member(body, "accepts"), "accepts").map((item) => {
    onlyMembers(item, recordMembers, "an accepts item")
    return recordOf(item, undefined)
  })
  const rejects = items(member(body, "rejects"), "rejects").map((item) => {
    onlyMembers(item, ["id"], "a rejects item")
    return { id: recordId(item, "a rejects item") }
  })
  recordItems(b, accepts, rejects)
}

const smartShieldPaidMembers: ReadonlySet<string> = new Set(["smart_routing", "cache_reserve"])

const smartShield = (b: Builder): void => {
  if (cutBody(b, false)) {
    add(b, "security.write")
    add(b, "spend.commit")
    return
  }
  const body = json(b)
  if (body === undefined || !isJsonObject(body)) {
    add(b, "security.write")
    add(b, "spend.commit")
    return
  }
  const keys = Object.keys(body)
  const paid = keys.some((k) => smartShieldPaidMembers.has(k))
  const other = keys.some((k) => !smartShieldPaidMembers.has(k))
  if (paid) add(b, "spend.commit")
  if (other || !paid) add(b, "security.write")
}

// ---------------------------------------------------------------- a zone's plan

/** A zone edit: one that names a plan, or whose body is not read, also commits spend. */
const zoneEdit = (b: Builder): void => {
  const body = cutBody(b, false) ? undefined : json(b)
  add(b, "zone.write")
  if (body === undefined || !isJsonObject(body) || Object.hasOwn(body, "plan")) add(b, "spend.commit")
}

// ---------------------------------------------------------------- zone settings

const bulkSettings = "/zones/{zone_id}/settings"

const zoneSettings = (b: Builder): void => {
  if (b.op.template !== bulkSettings) {
    // The single-setting PATCH names it as {setting_id}; the others as the path's segment after settings.
    const id = b.match.params["setting_id"] ?? b.op.template.split("/")[4] ?? ""
    return add(b, settingAction(id), { resource: `setting/${id}` })
  }
  if (cutBody(b, false)) return add(b, "security.write", { resource: undefined, unknown: ["resource"] })
  const body = json(b)
  if (body === undefined) return refuse("missing-member", "a bulk settings edit without a body")
  onlyMembers(body, ["items"], "a bulk settings edit")
  const list = items(member(body, "items"), "items")
  if (list.length === 0) refuse("missing-member", "a bulk settings edit names no setting")
  for (const item of list) {
    onlyMembers(item, settingItemMembers, "a setting item")
    const id = stringMember(item, "id") ?? refuse("missing-member", "a setting item without an id")
    add(b, settingAction(id), { resource: `setting/${id}` })
  }
}

// ---------------------------------------------------------------- KV bulk

const kvBulk = /\/storage\/kv\/namespaces\/\{namespace_id\}\/bulk(\/get|\/delete)?$/

const kvKeys = (b: Builder, action: CloudflareActionName): void => {
  if (cutBody(b, false)) return add(b, action)
  const body = json(b)
  const keys = b.op.template.endsWith("/bulk/get")
    ? strings(arrayMember(body, "keys"), "keys")
    : b.op.method === "PUT"
      ? items(body, "a KV bulk write").map((item) => {
          onlyMembers(item, kvItemMembers, "a KV bulk write item")
          return stringMember(item, "key") ?? refuse("missing-member", "a KV bulk write item without a key")
        })
      : strings(items(body, "a KV bulk delete"), "a KV bulk delete")
  add(b, action, { keys: { count: keys.length, first: keys.slice(0, 10) } })
}

// ---------------------------------------------------------------- Worker uploads

const S = "\\{[^}]+\\}"
/** The uploads whose multipart `metadata` part names bindings and migrations; `content` keeps every live binding. */
const metadataUploads = new RegExp(
  `^/accounts/\\{account_id\\}/workers/((dispatch/namespaces/${S}/)?scripts/${S}(/content|/versions|/edge-preview)?|services/${S}/environments/${S}/content|workers/${S}/previews/${S}/deployments)$`,
)
const settingsUploads = new RegExp(`^/accounts/\\{account_id\\}/workers/(dispatch/namespaces/${S}/)?scripts/${S}/settings$`)
/** The Workers v2 JSON bodies that carry bindings and migrations. */
const jsonVersions = new RegExp(`^/accounts/\\{account_id\\}/workers/workers/${S}/(versions(/latest)?|previews/${S}/deployments(/latest)?)$`)

/** Which part of a Worker upload names its bindings, or `undefined` when the call uploads no code. */
const workerUploadPart = (op: HandRow | CloudflareOperation): "metadata" | "settings" | undefined => {
  if (op.method === "GET" || op.method === "DELETE") return undefined
  if (settingsUploads.test(op.template) && op.method === "PATCH") return "settings"
  return metadataUploads.test(op.template) || jsonVersions.test(op.template) ? "metadata" : undefined
}

/** The metadata of a Worker upload, and how far the gate read it. */
const workerMetadata = (b: Builder, part: "metadata" | "settings"): { readonly state: CloudflareWorkerCode["metadata"]; readonly value: JsonValue | undefined } => {
  const body = b.request.body
  switch (body._tag) {
    case "Json":
      return { state: "read", value: body.value }
    case "Cut":
      return { state: "unread", value: undefined }
    case "Form": {
      const form = readForm(body)
      const named = form.parts.filter((p) => p.name === part)
      if (named.length > 1) refuse("multipart", `a second ${part} part`)
      const [found] = named
      if (found === undefined) return form.cut ? { state: "unread", value: undefined } : refuse("missing-member", `a Worker upload without a ${part} part`)
      if (found.cut) return { state: "unread", value: undefined }
      const parsed = parseStrictJson(found.bytes)
      if (Result.isFailure(parsed)) return refuse("bad-json", `the ${part} part is not strict JSON: ${parsed.failure.reason}`)
      return { state: form.cut ? "partial" : "read", value: parsed.success }
    }
    case "None":
    case "Opaque":
      // A raw script, or no body: the live bindings stay.
      return { state: "read", value: undefined }
  }
}

const workerSettingsLookup = (b: Builder): CloudflareLookup | undefined => {
  const account = b.path.account
  if (account === undefined) return undefined
  const workerId = b.match.params["worker_id"]
  if (workerId !== undefined) return { kind: "worker-settings", account, workerId }
  const r = b.path.resource
  const environment = b.match.params["environment_name"]
  if (r?.startsWith("worker/") !== true) return undefined
  const worker = r.slice("worker/".length)
  return environment === undefined ? { kind: "worker-settings", account, worker } : { kind: "worker-settings", account, worker, environment }
}

const workerUpload = (b: Builder, base: CloudflareActionName, split: CloudflareSplit | undefined, part: "metadata" | "settings"): void => {
  const { state, value } = workerMetadata(b, part)
  if (value !== undefined && !isJsonObject(value)) refuse("bad-value", `the ${part} is not a JSON object`)
  const bindings = arrayMember(value, "bindings").map((item): CloudflareBinding => {
    const type = stringMember(item, "type") ?? refuse("missing-member", "a binding without a type")
    return { type, name: stringMember(item, "name") ?? "" }
  })
  const setsBindings = member(value, "bindings") !== undefined
  const keepList = strings(arrayMember(value, "keep_bindings"), "keep_bindings")
  // A content-only upload, a PATCH that sets no bindings, and a raw script keep every live binding.
  const keeps: CloudflareWorkerCode["keeps"] =
    b.op.template.endsWith("/content") || value === undefined || (b.op.method === "PATCH" && !setsBindings) ? "all" : keepList
  const migrations = member(value, "migrations")
  const deletedClasses = [
    ...strings(arrayMember(migrations, "deleted_classes"), "deleted_classes"),
    ...arrayMember(migrations, "steps").flatMap((step) => strings(arrayMember(step, "deleted_classes"), "deleted_classes")),
  ]
  for (const x of bindings) {
    if (cloudflareSecretBindingTypes.has(x.type)) note(b, { kind: "secret-binding", name: x.name, type: x.type })
    else if (cloudflareStoreBindingTypes.has(x.type)) note(b, { kind: "store-binding", name: x.name, type: x.type })
  }
  if (state !== "read") note(b, { kind: "bindings-not-read" })
  const known = (t: string) => cloudflareSecretBindingTypes.has(t) || cloudflareStoreBindingTypes.has(t) || cloudflarePlainBindingTypes.has(t)
  const settings = workerSettingsLookup(b)
  // Whether the new code can read a secret, and what would tell: the live
  // Worker's settings tell what a kept or inherited binding is; nothing tells
  // what an unread metadata part or a binding type scro does not know holds.
  const doubt: Extra =
    state !== "read" || bindings.some((x) => x.type !== "inherit" && !known(x.type))
      ? { unknown: ["secretBindings"] }
      : (keeps === "all" || keeps.some((t) => !cloudflareStoreBindingTypes.has(t) && !cloudflarePlainBindingTypes.has(t)) || bindings.some((x) => x.type === "inherit"))
        ? settings === undefined
          ? { unknown: ["secretBindings"] }
          : { unresolved: ["secretBindings"], lookups: [settings] }
        : {}
  const reads = state !== "unread" && bindings.some((x) => cloudflareSecretBindingTypes.has(x.type))
  const secretBindings = reads ? true : doubt.unknown === undefined && doubt.unresolved === undefined ? false : undefined
  const worker: CloudflareWorkerCode = { metadata: state, bindings, keeps, deletedClasses, secretBindings }
  const action = split === "deleted-classes" && deletedClasses.length > 0 ? "store.destroy" : base
  add(b, action, { worker, ...(reads ? {} : doubt) })
}

// ---------------------------------------------------------------- deletes, tunnels, Access, purges, GraphQL

const forceDelete = (b: Builder, base: CloudflareActionName): void => {
  const force = queryValue(b.request.query, "force")
  if (force !== undefined && force !== "false") return add(b, "store.destroy")
  const settings = base === "worker.delete" ? workerSettingsLookup(b) : undefined
  add(b, base, settings === undefined ? {} : { unresolved: ["durableObjects"], lookups: [settings] })
}

const tunnelSecret = (b: Builder, base: CloudflareActionName): void => {
  if (!(b.op.requestMembers ?? []).includes("tunnel_secret")) return add(b, base)
  cutBody(b, true)
  add(b, member(json(b), "tunnel_secret") === undefined ? base : "credential.mint")
}

/**
 * The resource the body names where the path names none. An absent or empty
 * name leaves the path's (none); a name `resource` refuses is unknown, so no
 * grant covers it and a rule reads it as doubt.
 */
const namedInBody = (name: string | undefined, resource: (value: string) => string | undefined): Extra => {
  if (name === undefined || name === "") return {}
  const named = resource(name)
  return named === undefined ? { resource: undefined, unknown: ["resource"] } : { resource: named }
}

const accountAccessApps = "/accounts/{account_id}/access/apps"

/** An Access app's name as a resource names it: what a policy glob can hold (`../pattern.ts`), with no path separator. */
const accessAppName = /^(?!\s)[^*/\\\p{C}\p{Zl}\p{Zp}]{1,255}(?<!\s)$/u

const accessSaas = (b: Builder, base: CloudflareActionName): void => {
  if (!(b.op.requestMembers ?? []).includes("saas_app")) return add(b, base)
  cutBody(b, true)
  const body = json(b)
  const saas = stringMember(body, "type") === "saas" || (member(body, "saas_app") ?? null) !== null
  if (saas) return add(b, "credential.mint")
  if (b.op.method !== "POST" || b.op.template !== accountAccessApps) return add(b, base)
  add(b, base, namedInBody(stringMember(body, "name"), (name) => (accessAppName.test(name) ? `access/${name}` : undefined)))
}

const purge = (b: Builder, base: CloudflareActionName): void => {
  cutBody(b, true)
  const body = json(b)
  const everything = member(body, "purge_everything")
  const named = (name: string) => (member(body, name) ?? null) !== null
  const broad = (everything !== undefined && everything !== null && everything !== false) || named("hosts") || named("prefixes")
  add(b, broad ? "cache.purge_broad" : base)
}

const parseDocument = (query: string): DocumentNode => {
  try {
    return parse(query, { noLocation: true, maxTokens: 15_000 })
  } catch {
    return refuse("graphql", "the GraphQL document does not parse")
  }
}

/** Canonical lowercase 32-hex Cloudflare account/zone tag (matching `cloudflareAccountId` in `store-choice.ts`). */
const graphqlTagPattern = /^[0-9a-f]{32}$/
const maxGraphqlDepth = 64

type GraphqlValue =
  | string
  | number
  | boolean
  | null
  | ReadonlyArray<GraphqlValue>
  | ReadonlyMap<string, GraphqlValue>

type GraphqlLevel = "root" | "viewer" | "account" | "zone"

/** Strictly non-zone account-level GraphQL fields allowed to omit `"zone"` from `unknown` (enabling timed grants). */
const pureAccountAnalyticsFields: ReadonlySet<string> = new Set([
  "accountTag",
  "__typename",
  "d1QueriesAdaptiveGroups",
  "d1AnalyticsAdaptiveGroups",
  "d1StorageAdaptiveGroups",
])

interface GraphqlTargets {
  readonly account?: string
  readonly zoneId?: string
  /** True when any direct selection under `accounts` is outside `pureAccountAnalyticsFields`. */
  readonly zoneUnknown?: true
}

const jsonToGraphqlValue = (value: JsonValue, depth = 0): GraphqlValue | undefined => {
  if (depth > maxGraphqlDepth) return undefined
  if (value === null || typeof value === "string" || typeof value === "number" || typeof value === "boolean") return value
  if (Array.isArray(value)) {
    const out: Array<GraphqlValue> = []
    for (const item of value) {
      const converted = jsonToGraphqlValue(item, depth + 1)
      if (converted === undefined) return undefined
      out.push(converted)
    }
    return out
  }
  const out = new Map<string, GraphqlValue>()
  for (const [k, v] of Object.entries(value)) {
    const converted = jsonToGraphqlValue(v, depth + 1)
    if (converted === undefined) return undefined
    out.set(k, converted)
  }
  return out
}

/** Resolves an AST value using `variables`. Returns `undefined` on unresolved variable, enum literal, duplicate object field, or excessive nesting. */
const resolveGraphqlValue = (node: ValueNode, variables: ReadonlyMap<string, GraphqlValue>, depth = 0): GraphqlValue | undefined => {
  if (depth > maxGraphqlDepth) return undefined
  switch (node.kind) {
    case Kind.VARIABLE:
      return variables.get(node.name.value)
    case Kind.STRING:
      return node.value
    case Kind.ENUM:
      return undefined
    case Kind.INT:
    case Kind.FLOAT:
      return Number(node.value)
    case Kind.BOOLEAN:
      return node.value
    case Kind.NULL:
      return null
    case Kind.LIST: {
      const out: Array<GraphqlValue> = []
      for (const item of node.values) {
        const resolved = resolveGraphqlValue(item, variables, depth + 1)
        if (resolved === undefined) return undefined
        out.push(resolved)
      }
      return out
    }
    case Kind.OBJECT: {
      const out = new Map<string, GraphqlValue>()
      for (const field of node.fields) {
        if (out.has(field.name.value)) return undefined
        const resolved = resolveGraphqlValue(field.value, variables, depth + 1)
        if (resolved === undefined) return undefined
        out.set(field.name.value, resolved)
      }
      return out
    }
  }
}

/** Reads the single statically known tag from a `filter` value for `accounts` or `zones`, or `undefined` if ambiguous/dynamic/unsupported. */
const readGraphqlTagFilter = (filter: GraphqlValue | undefined, field: "accounts" | "zones"): string | undefined => {
  if (!(filter instanceof Map)) return undefined
  const exactKey = field === "accounts" ? "accountTag" : "zoneTag"
  const inKey = field === "accounts" ? "accountTag_in" : "zoneTag_in"
  const tags = new Set<string>()
  for (const [k, v] of filter.entries()) {
    if (k === exactKey) {
      if (typeof v !== "string" || !graphqlTagPattern.test(v)) return undefined
      tags.add(v)
    } else if (k === inKey) {
      if (!Array.isArray(v) || v.length === 0) return undefined
      for (const item of v) {
        if (typeof item !== "string" || !graphqlTagPattern.test(item)) return undefined
        tags.add(item)
      }
    } else {
      return undefined
    }
  }
  if (tags.size !== 1) return undefined
  const [only] = tags
  return only
}

const operationVariablesOf = (
  operation: OperationDefinitionNode,
  provided: Readonly<Record<string, JsonValue>>,
): ReadonlyMap<string, GraphqlValue> | undefined => {
  const seen = new Set<string>()
  const out = new Map<string, GraphqlValue>()
  const empty = new Map<string, GraphqlValue>()
  for (const def of operation.variableDefinitions ?? []) {
    const name = def.variable.name.value
    if (seen.has(name)) return undefined
    seen.add(name)
    if (Object.hasOwn(provided, name)) {
      const v = provided[name]
      if (v !== undefined) {
        const converted = jsonToGraphqlValue(v)
        if (converted !== undefined) out.set(name, converted)
      }
    } else if (def.defaultValue !== undefined) {
      const resolved = resolveGraphqlValue(def.defaultValue, empty)
      if (resolved !== undefined) out.set(name, resolved)
    }
  }
  return out
}

/**
 * Extracts a single statically resolvable canonical `accountTag` or `zoneTag`
 * from the executed GraphQL query operation. Returns `undefined` (fail closed,
 * leaving `account` and `zone` unknown) on any ambiguous operation, mixed
 * anonymous and named operations, fragment cycle/unknown/duplicate, unknown
 * root or viewer field, nested `zones`/`accounts` inside `accounts` or `zones`,
 * missing/dynamic/negated/OR/AND filter, non-canonical tag, multiple distinct
 * tags, or mixed `accounts` + `zones` scopes. For `accounts`, any direct field
 * outside `pureAccountAnalyticsFields` sets `zoneUnknown: true` so
 * `zone`-scoped `deny`/`ask` rules still match and timed grants stay disabled.
 */
const extractGraphqlTargets = (
  doc: DocumentNode,
  operationName: string | undefined,
  provided: Readonly<Record<string, JsonValue>>,
): GraphqlTargets | undefined => {
  const operations: Array<OperationDefinitionNode> = []
  const fragments = new Map<string, FragmentDefinitionNode>()
  for (const def of doc.definitions) {
    if (def.kind === Kind.OPERATION_DEFINITION) {
      operations.push(def)
    } else if (def.kind === Kind.FRAGMENT_DEFINITION) {
      if (fragments.has(def.name.value)) return undefined
      fragments.set(def.name.value, def)
    } else {
      return undefined
    }
  }
  if (operations.length > 1 && operations.some((o) => o.name === undefined)) return undefined
  const executed =
    operationName === undefined
      ? operations.length === 1
        ? operations[0]
        : undefined
      : (() => {
          if (operationName === "") return undefined
          const matches = operations.filter((o) => o.name?.value === operationName)
          return matches.length === 1 ? matches[0] : undefined
        })()
  if (executed === undefined) return undefined
  const variables = operationVariablesOf(executed, provided)
  if (variables === undefined) return undefined

  const accountTags = new Set<string>()
  const zoneTags = new Set<string>()
  const visiting = new Set<string>()
  const memo = new Set<string>()
  let zoneUnknown = false

  const walk = (selectionSet: SelectionSetNode, level: GraphqlLevel, depth = 0): boolean => {
    if (depth > maxGraphqlDepth) return false
    for (const sel of selectionSet.selections) {
      if (sel.kind === Kind.INLINE_FRAGMENT) {
        if (!walk(sel.selectionSet, level, depth + 1)) return false
        continue
      }
      if (sel.kind === Kind.FRAGMENT_SPREAD) {
        const name = sel.name.value
        const key = `${level}:${name}`
        if (visiting.has(key)) return false
        if (memo.has(key)) continue
        const frag = fragments.get(name)
        if (frag === undefined) return false
        visiting.add(key)
        const ok = walk(frag.selectionSet, level, depth + 1)
        visiting.delete(key)
        if (!ok) return false
        memo.add(key)
        continue
      }
      const fieldName = sel.name.value
      if (level === "account") {
        if (fieldName === "zones" || fieldName === "accounts") return false
        if (!pureAccountAnalyticsFields.has(fieldName)) zoneUnknown = true
        continue
      }
      if (level === "zone") {
        if (fieldName === "accounts" || fieldName === "zones") return false
        continue
      }
      if (fieldName === "__typename") continue
      if (level === "root" && fieldName === "viewer") {
        if ((sel.arguments?.length ?? 0) > 0 || sel.selectionSet === undefined) return false
        if (!walk(sel.selectionSet, "viewer", depth + 1)) return false
        continue
      }
      if (fieldName === "accounts" || fieldName === "zones") {
        if (sel.selectionSet === undefined) return false
        const args = sel.arguments ?? []
        if (args.length !== 1) return false
        const [arg] = args
        if (arg === undefined || arg.name.value !== "filter") return false
        const filter = resolveGraphqlValue(arg.value, variables)
        const tag = readGraphqlTagFilter(filter, fieldName)
        if (tag === undefined) return false
        if (fieldName === "accounts") {
          accountTags.add(tag)
          if (!walk(sel.selectionSet, "account", depth + 1)) return false
        } else {
          zoneTags.add(tag)
          if (!walk(sel.selectionSet, "zone", depth + 1)) return false
        }
        continue
      }
      return false
    }
    return true
  }

  if (!walk(executed.selectionSet, "root")) return undefined
  if (accountTags.size === 1 && zoneTags.size === 0) {
    const [account] = accountTags
    return account === undefined ? undefined : zoneUnknown ? { account, zoneUnknown: true } : { account }
  }
  if (zoneTags.size === 1 && accountTags.size === 0) {
    const [zoneId] = zoneTags
    return zoneId === undefined ? undefined : { zoneId }
  }
  return undefined
}

const graphql = (b: Builder, base: CloudflareActionName): void => {
  cutBody(b, true)
  const body = json(b)
  if (body === undefined) refuse("missing-member", "a GraphQL request without a body")
  else onlyMembers(body, graphqlMembers, "a GraphQL request")
  const query = stringMember(body, "query") ?? refuse("missing-member", "a GraphQL request without a query")
  const rawOperationName = member(body, "operationName")
  const operationName =
    rawOperationName === undefined || rawOperationName === null
      ? undefined
      : typeof rawOperationName === "string"
        ? rawOperationName
        : refuse("bad-value", "a GraphQL operationName must be a string")
  const rawVariables = member(body, "variables")
  const variables =
    rawVariables === undefined || rawVariables === null
      ? {}
      : isJsonObject(rawVariables)
        ? rawVariables
        : refuse("bad-value", "a GraphQL variables member must be an object")
  const doc = parseDocument(query)
  const operations = doc.definitions.flatMap((d) => (d.kind === Kind.OPERATION_DEFINITION ? [d] : []))
  if (operations.length === 0) refuse("graphql", "the GraphQL document has no operation")
  for (const o of operations) if (o.operation !== OperationTypeNode.QUERY) refuse("graphql", `a GraphQL ${o.operation}: the Analytics API through scro only answers queries`)
  const targets = extractGraphqlTargets(doc, operationName, variables)
  if (targets?.account !== undefined) {
    add(b, base, { account: targets.account, ...(targets.zoneUnknown === true ? { unknown: ["zone"] } : {}) })
  } else if (targets?.zoneId !== undefined) {
    add(b, base, { zoneId: targets.zoneId, unresolved: ["zone"], lookups: [{ kind: "zone", zoneId: targets.zoneId }] })
  } else {
    add(b, base, { unknown: ["account", "zone"] })
  }
}

// ---------------------------------------------------------------- targets from the body

const zoneCreate = (b: Builder): void => {
  if (cutBody(b, false)) return add(b, "zone.write", { unknown: ["zone", "account"] })
  const body = json(b)
  const name = stringMember(body, "name")
  const account = stringMember(member(body, "account"), "id")
  add(b, "zone.write", {
    ...(name === undefined ? { unknown: ["zone"] } : { zone: dnsName(name, "the zone name") }),
    ...(account === undefined ? {} : { account }),
  })
}

/** A target the body names: an R2 bucket create's name, a Workflow's script. */
const bodyResource = (b: Builder, base: CloudflareActionName, name: string, resource: (value: string) => string): void => {
  if (cutBody(b, false)) return add(b, base, { resource: undefined, unknown: ["resource"] })
  const value = stringMember(json(b), name)
  add(b, base, value === undefined || value === "" ? { resource: undefined, unknown: ["resource"] } : { resource: resource(value) })
}

const zoneRoutes = /^\/zones\/\{zone_id\}\/workers\/routes(\/\{route_id\})?$/

const accountDomainUpdate = /^\/accounts\/\{account_id\}\/workers\/domains$/
const accountDomainsBody = /^\/accounts\/\{account_id\}\/workers\/scripts\/\{script_name\}\/domains\/(changeset|records)$/
const accountScriptRoutes = /^\/accounts\/\{account_id\}\/workers\/scripts\/\{script_name\}\/routes$/
const zoneIdPattern = /^[A-Za-z0-9_-]{1,255}$/
const maxDnsName = 253
const maxRoutePattern = 1024

interface AccountRouteEntry {
  readonly zoneId: string | undefined
  readonly zoneName: string | undefined
  readonly host: string | undefined
  readonly valid: boolean
}

const safeDnsName = (raw: string): string | undefined => {
  if (raw.length === 0 || raw.length > maxDnsName || !/^[\x21-\x7e]+$/.test(raw)) return undefined
  const name = raw.toLowerCase().replace(/\.$/, "")
  return name === "" || name.includes("/") || name.includes("?") || name.includes("#") || name.includes("@") || name.includes(":") ? undefined : name
}

const safeRouteHost = (raw: string, allowWildcard: boolean): string | undefined => {
  const limit = allowWildcard ? maxRoutePattern : maxDnsName
  if (raw.length === 0 || raw.length > limit || !/^[\x21-\x7e]+$/.test(raw)) return undefined
  const bare = allowWildcard ? raw.replace(/^https?:\/\//i, "") : raw
  const slash = allowWildcard ? bare.indexOf("/") : -1
  if (!allowWildcard && bare.includes("/")) return undefined
  const authority = (slash < 0 ? bare : bare.slice(0, slash)).toLowerCase().replace(/\.$/, "")
  if (authority === "" || authority.length > maxDnsName || /[?#@:]/.test(authority)) return undefined
  const host = allowWildcard && authority.startsWith("*.") ? authority.slice(2) : authority
  return host === "" || host.includes("*") ? undefined : host
}

const readRouteEntry = (item: JsonValue, kind: "domain" | "route"): AccountRouteEntry => {
  if (typeof item === "string") {
    if (kind !== "route") refuse("bad-value", "a domain entry is not a JSON object")
    const host = safeRouteHost(item, true)
    if (host === undefined) refuse("bad-value", "a route pattern is empty or invalid")
    return { zoneId: undefined, zoneName: undefined, host, valid: true }
  }
  if (!isJsonObject(item)) refuse("bad-value", "a route entry is not a JSON object")
  const rawZoneId = stringMember(item, "zone_id")
  const rawZoneName = stringMember(item, "zone_name")
  const rawHost = kind === "route" ? stringMember(item, "pattern") : stringMember(item, "hostname")
  const zoneId = rawZoneId === undefined ? undefined : zoneIdPattern.test(rawZoneId) ? rawZoneId : undefined
  const zoneName = rawZoneName === undefined ? undefined : safeDnsName(rawZoneName)
  const host = rawHost === undefined ? undefined : safeRouteHost(rawHost, kind === "route")
  if (rawZoneId !== undefined && zoneId === undefined) refuse("bad-value", "a route zone_id is empty or invalid")
  if (rawZoneName !== undefined && zoneName === undefined) refuse("bad-value", "a route zone_name is empty or invalid")
  if (rawHost !== undefined && host === undefined) refuse("bad-value", `a route ${kind === "route" ? "pattern" : "hostname"} is empty or invalid`)
  return { zoneId, zoneName, host, valid: true }
}

const accountRouteEntries = (b: Builder, body: JsonValue): ReadonlyArray<AccountRouteEntry> | undefined => {
  if (accountDomainUpdate.test(b.op.template)) return [readRouteEntry(body, "domain")]
  if (accountDomainsBody.test(b.op.template)) {
    if (!isJsonObject(body)) return undefined
    const origins = arrayMember(body, "origins")
    return origins.length === 0 ? undefined : origins.map((item) => readRouteEntry(item, "domain"))
  }
  if (accountScriptRoutes.test(b.op.template)) {
    const routes = items(body, "the routes")
    return routes.length === 0 ? undefined : routes.map((item) => readRouteEntry(item, "route"))
  }
  return undefined
}

/** The Worker a custom domain attaches to: the body's `service`. */
const attachedWorker = (body: JsonValue): Extra =>
  namedInBody(stringMember(body, "service"), (service) => (isCloudflareWorker(`worker/${service}`) ? `worker/${service}` : undefined))

export const hostInZone = (host: string, zoneName: string): boolean => host === zoneName || host.endsWith(`.${zoneName}`)

/**
 * Worker routes and custom domains on an account route may carry `zone_id`,
 * `zone_name`, `hostname` or `pattern` in the body. Empty or malformed route
 * fields, conflicting `zone_id`s, conflicting `zone_name`s, and out-of-zone
 * hosts fail closed with `bad-value` instead of downgrading to an unknown zone
 * that could match a `zone: "(unknown)"` grant. When every entry agrees on one
 * valid `zone_id`, look the zone up authoritatively on Cloudflare and verify
 * any claimed `zone_name` or host against the lookup result. An unverified
 * `zone_name` without `zone_id` is kept only as display text while leaving
 * `zone` in `unknown` so policy, re-checks and stop-asking fail closed.
 */
const accountRoute = (b: Builder, base: CloudflareActionName): void => {
  if (b.path.zoneId !== undefined) return add(b, base, {})
  const attach = accountDomainUpdate.test(b.op.template)
  if (cutBody(b, false)) return add(b, base, attach ? { resource: undefined, unknown: ["zone", "resource"] } : { unknown: ["zone"] })
  const body = json(b)
  if (body === undefined) return add(b, base, { unknown: ["zone"] })
  const worker = attach ? attachedWorker(body) : {}
  const zoneUnknown: Extra = { ...worker, unknown: ["zone", ...(worker.unknown ?? [])] }
  const entries = accountRouteEntries(b, body)
  if (entries === undefined || entries.length === 0) return add(b, base, zoneUnknown)
  if (entries.some((e) => !e.valid)) refuse("bad-value", "a route entry has an empty or invalid zone or host field")
  for (const e of entries) {
    if (e.zoneName !== undefined && e.host !== undefined && !hostInZone(e.host, e.zoneName)) {
      refuse("bad-value", "a route hostname or pattern does not belong to its zone_name")
    }
  }
  const zoneIds = new Set(entries.map((e) => e.zoneId))
  const [singleZoneId] = zoneIds
  if (zoneIds.size === 1 && singleZoneId !== undefined) {
    const routeZoneNames = distinct(entries.flatMap((e) => (e.zoneName === undefined ? [] : [e.zoneName])))
    if (routeZoneNames.length > 1) refuse("bad-value", "route entries disagree on zone_name")
    const routeHosts = distinct(entries.flatMap((e) => (e.host === undefined ? [] : [e.host])))
    return add(b, base, {
      ...worker,
      zoneId: singleZoneId,
      unresolved: ["zone"],
      lookups: [{ kind: "zone", zoneId: singleZoneId }],
      ...(routeZoneNames.length === 0 ? {} : { routeZoneNames }),
      ...(routeHosts.length === 0 ? {} : { routeHosts }),
    })
  }
  if (entries.some((e) => e.zoneId !== undefined)) {
    refuse("bad-value", "route entries must all name the same zone_id")
  }
  const zoneNames = new Set(entries.map((e) => e.zoneName))
  const [singleZoneName] = zoneNames
  if (zoneNames.size === 1 && singleZoneName !== undefined && entries.every((e) => e.host !== undefined && hostInZone(e.host, singleZoneName))) {
    return add(b, base, { ...zoneUnknown, zone: singleZoneName })
  }
  add(b, base, zoneUnknown)
}

// ---------------------------------------------------------------- findings from the body

/** `scheme://host` of a URL-like destination; never its userinfo, path or query. */
const schemeAndHost = (value: string): { readonly scheme: string; readonly host: string } => {
  const m = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]*)/.exec(value)
  if (m === null) return { scheme: "", host: "" }
  const authority = m[2] ?? ""
  return { scheme: (m[1] ?? "").toLowerCase(), host: authority.slice(authority.lastIndexOf("@") + 1) }
}

const routeFindings = (b: Builder, patterns: ReadonlyArray<string>): void => {
  for (const pattern of patterns) {
    const bare = pattern.replace(/^https?:\/\//i, "")
    const slash = bare.indexOf("/")
    const host = slash < 0 ? bare : bare.slice(0, slash)
    const path = slash < 0 ? "" : bare.slice(slash)
    if (host.startsWith("*") && (path === "" || path === "/*")) note(b, { kind: "route-whole-zone", pattern })
  }
}

const includes = (b: Builder, policy: JsonValue): void => {
  for (const rule of arrayMember(policy, "include")) {
    for (const name of broadAccessIncludes) if (member(rule, name) !== undefined) note(b, { kind: "access-include", include: name })
  }
}

type Methods = ReadonlyArray<CloudflareOperation["method"]>
const A = "^/accounts/\\{account_id\\}"
const Z = "^/zones/\\{zone_id\\}"

/** The §8.6 findings each body shows, by method and template. */
const findingReaders: ReadonlyArray<{ readonly methods: Methods; readonly path: RegExp; readonly read: (b: Builder, body: JsonValue | undefined) => void }> = [
  {
    methods: ["POST", "PUT"],
    path: new RegExp(`(${A}|${Z})/logpush/(jobs(/${S})?|validate/destination(/exists)?|ownership(/validate)?)$`),
    read: (b, body) => {
      const destination = stringMember(body, "destination_conf")
      if (destination !== undefined) note(b, { kind: "logpush-destination", ...schemeAndHost(destination) })
    },
  },
  {
    methods: ["POST", "PUT"],
    path: new RegExp(`${Z}/email/routing/rules(/${S}|/catch_all)?$`),
    read: (b, body) => {
      for (const action of arrayMember(body, "actions")) {
        if (stringMember(action, "type") !== "forward") continue
        for (const address of strings(arrayMember(action, "value"), "a forward's value")) note(b, { kind: "email-forward", address })
      }
    },
  },
  {
    methods: ["POST"],
    path: new RegExp(`${A}/email/routing/addresses$`),
    read: (b, body) => {
      const address = stringMember(body, "email")
      if (address !== undefined) note(b, { kind: "email-forward", address })
    },
  },
  {
    methods: ["PUT"],
    path: new RegExp(`${A}/(cfd_tunnel|warp_connector)/${S}/configurations$`),
    read: (b, body) => {
      for (const rule of arrayMember(member(body, "config"), "ingress")) {
        const service = stringMember(rule, "service")
        const hostname = stringMember(rule, "hostname")
        if (service === undefined || service.startsWith("http_status:")) continue
        // A service with userinfo shows only its scheme and host.
        const shown = service.includes("@") ? Object.values(schemeAndHost(service)).join("://") : service
        note(b, { kind: "tunnel-ingress", service: shown, ...(hostname === undefined ? {} : { hostname }) })
      }
    },
  },
  {
    methods: ["PUT"],
    path: new RegExp(`${A}$`),
    read: (b, body) => {
      if (booleanMember(member(body, "settings"), "enforce_twofactor") === false) note(b, { kind: "twofactor-off" })
    },
  },
  {
    methods: ["PUT"],
    path: new RegExp(`${A}/r2/buckets/${S}/lifecycle$`),
    read: (b, body) => {
      for (const rule of arrayMember(body, "rules")) {
        if (booleanMember(rule, "enabled") === false || (member(rule, "deleteObjectsTransition") ?? null) === null) continue
        const id = stringMember(rule, "id")
        note(b, { kind: "r2-lifecycle-delete", ...(id === undefined ? {} : { rule: id }) })
      }
    },
  },
  {
    methods: ["POST", "PUT"],
    path: new RegExp(`${A}/r2/buckets/${S}/(domains/managed|domains/custom(/${S})?|custom_domains)$`),
    read: (b, body) => {
      if (booleanMember(body, "enabled") !== false) note(b, { kind: "r2-public" })
    },
  },
  {
    methods: ["POST", "PUT"],
    path: new RegExp(`(${A}|${Z})/access/(apps(/${S})?|apps/${S}/policies(/${S})?|policies(/${S})?)$`),
    read: (b, body) => {
      if (body === undefined) return
      includes(b, body)
      for (const policy of arrayMember(body, "policies")) if (isJsonObject(policy)) includes(b, policy)
    },
  },
  {
    methods: ["POST", "PUT"],
    path: new RegExp(`${Z}/workers/routes(/${S})?$`),
    read: (b, body) => {
      const pattern = stringMember(body, "pattern")
      if (pattern !== undefined) routeFindings(b, [pattern])
    },
  },
  {
    methods: ["PUT"],
    path: new RegExp(`${A}/workers/scripts/${S}/routes$`),
    read: (b, body) =>
      routeFindings(
        b,
        items(body, "the routes").map((route) => (typeof route === "string" ? route : (stringMember(route, "pattern") ?? refuse("missing-member", "a route without a pattern")))),
      ),
  },
]

const bodyFindings = (b: Builder): void => {
  if (b.op.method === "POST" && b.op.template.endsWith("/d1/database/{database_id}/time_travel/restore")) note(b, { kind: "d1-restore" })
  for (const reader of findingReaders) {
    if (!reader.methods.includes(b.op.method) || !reader.path.test(b.op.template)) continue
    if (!cutBody(b, false)) reader.read(b, json(b))
  }
}

// ---------------------------------------------------------------- the classifier

const isPassRoute = (op: HandRow | CloudflareOperation): boolean =>
  ("pass" in op && op.pass === true) || (op.security ?? []).some((s) => s === "assets_jwt" || s === "pages_upload_token")

const dnsRoute = /^\/zones\/\{zone_id\}\/dns_records(\/|$)/

const aiBodyModelOperations: ReadonlySet<string> = new Set([
  "workers-ai-post-run-generic",
  "workers-ai-post-openai-chat",
  "workers-ai-post-openai-embeddings",
  "workers-ai-post-anthropic-messages",
  "workers-ai-post-openai-response",
])

/**
 * Extracts and validates `body.model` for Workers AI routes whose model lives
 * in the JSON body (`/ai/run`, `/ai/v1/chat/completions`, `/ai/v1/embeddings`,
 * `/ai/v1/messages`, `/ai/v1/responses`).
 * Fails closed with `resource = undefined` and `unknown: ["resource"]` on cut
 * bodies, empty/non-object bodies, missing/non-string `model`, or invalid syntax.
 */
const aiBodyModel = (b: Builder, base: CloudflareActionName): void => {
  if (b.request.body._tag === "Cut") {
    note(b, { kind: "body-not-read" })
    return add(b, base, { resource: undefined, unknown: ["resource"] })
  }
  const body = json(b)
  if (body === undefined || !isJsonObject(body)) return add(b, base, { resource: undefined, unknown: ["resource"] })
  const raw = member(body, "model")
  if (typeof raw !== "string" || !isValidCloudflareModel(raw)) {
    return add(b, base, { resource: undefined, unknown: ["resource"] })
  }
  return add(b, base, { resource: `model/${raw}` })
}

/** The primary actions: the row, its split, and the targets the body names. */
const primary = (b: Builder, base: CloudflareActionName, split: CloudflareSplit | undefined): void => {
  const { op } = b
  if (dnsWrite(b)) return
  const part = workerUploadPart(op)
  if (part !== undefined && (base === "worker.deploy" || base === "worker.preview" || base === "worker.settings_write")) return workerUpload(b, base, split, part)
  switch (split) {
    case "graphql":
      return graphql(b, base)
    case "purge":
      return purge(b, base)
    case "zone-settings":
      return zoneSettings(b)
    case "zone-plan":
      return zoneEdit(b)
    case "smart-shield":
      return smartShield(b)
    case "dns-batch":
      return dnsBatch(b)
    case "dns-scan-review":
      return scanReview(b)
    case "force-delete":
      return forceDelete(b, base)
    case "tunnel-secret":
      return tunnelSecret(b, base)
    case "access-saas":
      return accessSaas(b, base)
    case "deleted-classes":
    case undefined:
      break
  }
  if (kvBulk.test(op.template) && op.method !== "GET") return kvKeys(b, base)
  if (op.method === "POST" && op.template === "/zones") return zoneCreate(b)
  if (op.method === "POST" && op.template === "/accounts/{account_id}/r2/buckets") {
    return bodyResource(b, base, "name", (name) => `bucket/${jurisdictionOf(b.request.headers)}/${name}`)
  }
  if (op.method === "PUT" && op.template === "/accounts/{account_id}/workflows/{workflow_name}") return bodyResource(b, base, "script_name", (s) => `worker/${s}`)
  if ((op.method === "POST" || op.method === "PUT") && zoneRoutes.test(op.template)) {
    if (cutBody(b, false)) return add(b, base, { resource: undefined, unknown: ["resource"] })
    const script = stringMember(json(b), "script")
    return add(b, base, { resource: script === undefined || script === "" ? b.path.resource : `worker/${script}` })
  }
  if (base === "worker.route_write") return accountRoute(b, base)
  if (aiBodyModelOperations.has(op.id)) return aiBodyModel(b, base)
  if (base === "dns.record_write" || base === "dns.record_delete") {
    // A zone file import, a scan trigger: which records they write the request does not show.
    return add(b, base, dnsRoute.test(op.template) ? { resource: undefined, unknown: ["record"] } : {})
  }
  const object = b.match.params["object_key"]
  const key = b.match.params["key_name"]
  add(b, base, { ...(object === undefined ? {} : { object }), ...(key === undefined ? {} : { key }) })
}

const classify = (call: CloudflareCall): CloudflareClassification => {
  const request = readRequest(call)
  const { match } = request
  const op = match.operation
  if (isPassRoute(op)) refuse("pass-route", "an upload-token route, which the proxy forwards with the client's own Authorization")
  const { action: base, split } = operationAction(op)
  const b: Builder = {
    op,
    base,
    match,
    request,
    previewLimit: call.body_preview_limit ?? bodyPreviewLimitOf("cloudflare"),
    path: pathTargets(match, jurisdictionOf(request.headers)),
    actions: [],
    findings: [],
  }
  primary(b, base, split)
  bodyFindings(b)
  return {
    url: call.url,
    actions: b.actions,
    operationId: op.id,
    findings: distinct(b.findings),
    lookups: distinct(b.actions.flatMap((a) => a.lookups)),
  }
}

/** Classifies one call: its operation, its actions with their targets, the findings and the lookups it needs, or why the gate cannot. */
export const classifyCloudflareCall = (call: CloudflareCall): Result.Result<CloudflareClassification, Unclassified> => 
  caught(() => (isR2S3Url(call.url) ? classifyR2S3(call) : classify(call)))
