/**
 * Cloudflare's token page, prefilled with permission groups, for
 * `scro cloudflare token-url` and `scro request-key cloudflare --permission`.
 * The proxy process builds a credential request's page the same way
 * (`cloudflareTokenPage` in `proxy/internal/presets/cloudflare.go`); both
 * sides are pinned to `proxy/docs/testdata/cloudflare_token.json`. Source:
 * "API token template URLs",
 * https://developers.cloudflare.com/fundamentals/api/how-to/account-owned-token-template/
 */

export const cloudflareTemplateSource = "https://developers.cloudflare.com/fundamentals/api/how-to/account-owned-token-template/"

export const cloudflareTokenPage: {
  readonly name: string
  readonly types: ReadonlyArray<string>
  readonly maxPermissions: number
} = {
  name: "scro",
  types: ["read", "edit", "revoke", "run", "purge"],
  maxPermissions: 32,
}

/** The short keys the template page's "Permission reference" documents, account, zone and Access, as of 2026-11-28. */
export const cloudflareShortKeys: ReadonlyArray<string> = [
  "account_analytics",
  "account_api_tokens",
  "account_settings",
  "billing",
  "workers_scripts",
  "workers_kv_storage",
  "workers_routes",
  "workers_r2",
  "d1",
  "queues",
  "page",
  "stream",
  "images",
  "account_logs",
  "dns",
  "zone",
  "zone_settings",
  "analytics",
  "firewall_services",
  "page_rules",
  "cache",
  "ssl_and_certificates",
  "logs",
  "access",
  "access_acct",
  "access_audit_log",
  "access_custom_page",
  "teams",
]

/** One entry of `permissionGroupKeys`: a short key or a permission group's id, and a type, which Cloudflare ignores for an id. */
export interface CloudflarePermission {
  readonly key: string
  readonly type: string
}

const shortKey = /^[a-z][a-z0-9_]{0,63}$/
const groupId = /^[0-9a-f]{32}$/

export type Permissions =
  | { readonly _tag: "Permissions"; readonly permissions: ReadonlyArray<CloudflarePermission>; readonly warnings: ReadonlyArray<string> }
  | { readonly _tag: "Refused"; readonly reason: string }

const refused = (reason: string): Permissions => ({ _tag: "Refused", reason })

/**
 * The `--permission` flags as entries: `KEY:TYPE`, or a permission group's
 * 32-hex id, alone or with a type. An id's type defaults to `read`, since
 * Cloudflare ignores it. A user token takes short keys only. A short key the
 * template page does not document gets a warning, not a refusal: Cloudflare
 * adds groups faster than its page lists them.
 */
export const parsePermissions = (flags: ReadonlyArray<string>, user: boolean): Permissions => {
  if (flags.length > cloudflareTokenPage.maxPermissions) return refused(`name at most ${cloudflareTokenPage.maxPermissions} permissions`)
  const permissions: Array<CloudflarePermission> = []
  const warnings: Array<string> = []
  for (const flag of flags) {
    const [key = "", type, ...rest] = flag.split(":")
    const id = groupId.test(key)
    if (rest.length > 0 || (!id && !shortKey.test(key)) || (!id && type === undefined)) {
      return refused(`--permission ${JSON.stringify(flag)} is not KEY:TYPE, such as dns:edit, or a 32-hex permission group id`)
    }
    if (type !== undefined && !cloudflareTokenPage.types.includes(type)) {
      return refused(`--permission ${JSON.stringify(flag)}: the type is one of ${cloudflareTokenPage.types.join(", ")}`)
    }
    if (id && user) return refused(`--permission ${key}: a user token takes short keys only; drop --user to make an account token, which takes ids`)
    if (!id && !cloudflareShortKeys.includes(key)) {
      warnings.push(
        user
          ? `${key} is not a short key Cloudflare documents (${cloudflareTemplateSource}). If it matches no permission group, Cloudflare drops it without a word.`
          : `${key} is not a short key Cloudflare documents (${cloudflareTemplateSource}). If it matches no permission group, the token page leaves it out and names it in a notice. A permission group id is exact.`,
      )
    }
    permissions.push({ key, type: type ?? "read" })
  }
  return { _tag: "Permissions", permissions, warnings }
}

/** The account token page, or with `user` the user token page, with `permissions` preselected and `name` filled in. */
export const cloudflareTokenUrl = (permissions: ReadonlyArray<CloudflarePermission>, options: { readonly user: boolean; readonly name: string }): string => {
  const keys = encodeURIComponent(JSON.stringify(permissions.map(({ key, type }) => ({ key, type }))))
  const name = encodeURIComponent(options.name)
  return options.user
    ? `https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=${keys}&accountId=%2A&zoneId=all&name=${name}`
    : `https://dash.cloudflare.com/?to=/:account/api-tokens&permissionGroupKeys=${keys}&name=${name}`
}

/**
 * What the person sets on the page itself, since no URL parameter sets it. It
 * never holds the addresses: agents run this command (C-vault-egress-ips).
 */
export const cloudflarePageSteps =
  "Open it where you are signed in to Cloudflare. On the page, pick the zones and under Client IP Address Filtering allow every vault egress IP, IPv4 and IPv6, that the vault page shows on its Cloudflare preset. Then create the token and store it there."
