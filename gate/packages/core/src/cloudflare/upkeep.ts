/**
 * Upkeep of the Cloudflare model data (`docs/design/cloudflare.md` §8.1,
 * §8.8): the checks of where operations land, pure over the operations and
 * the floor, and the weekly model job's report, which runs them on the
 * newest `cloudflare/api-schemas` commit. `upkeep.test.ts` runs each check at
 * the pin. Each check returns its findings; an empty list passes.
 */
import { type CloudflareActionName, cloudflareActionNames, cloudflareActions } from "./actions"
import { cloudflareOtherSettings, cloudflareSecuritySettings } from "./classify"
import { handRows } from "./hand-rows"
import type { CloudflareModel, CloudflareOperation } from "./model"
import { type CloudflareSplit, operationAction, reviewedSecretAnswer } from "./operation-actions"
import { r2S3Actions } from "./r2-s3"

type Operations = ReadonlyArray<CloudflareOperation>

/** One deny rule of the preset `cloudflare`, the floor (§7.2): its methods and its path's segments after `/client/v4`. */
export interface FloorRule {
  readonly methods: ReadonlyArray<string>
  readonly segments: ReadonlyArray<string>
}

/** The floor from the preset's deny rules (`proxy/docs/testdata/setup_lines.json`). */
export const floorRules = (deny: ReadonlyArray<{ readonly methods: ReadonlyArray<string>; readonly path: string }>): ReadonlyArray<FloorRule> =>
  deny.map((d) => ({ methods: d.methods, segments: d.path.replace(/^\/client\/v4/, "").slice(1).split("/") }))

/** Whether a floor rule's glob matches the template, each `{param}` taken as one opaque segment. */
export const floorMatches = (rule: FloorRule, method: string, template: string): boolean => {
  if (!rule.methods.includes("*") && !rule.methods.includes(method)) return false
  const segs = template.slice(1).split("/")
  for (const [i, g] of rule.segments.entries()) {
    if (g === "**" && i === rule.segments.length - 1) return true
    const s = segs[i]
    if (s === undefined) return false
    if (g !== "*" && g !== s) return false
  }
  return segs.length === rule.segments.length
}

const key = (op: Pick<CloudflareOperation, "method" | "template">): string => `${op.method} ${op.template}`

const isUploadToken = (op: CloudflareOperation): boolean =>
  op.security?.some((s) => s === "assets_jwt" || s === "pages_upload_token") ?? false

const hasSecret = (op: CloudflareOperation): boolean => (op.secretMembers?.length ?? 0) > 0

/** The action a split moves a request to when it fires (§8.3). */
const splitTargets: Readonly<Record<CloudflareSplit, CloudflareActionName | undefined>> = {
  purge: "cache.purge_broad",
  "tunnel-secret": "credential.mint",
  "force-delete": "store.destroy",
  "deleted-classes": "store.destroy",
  "zone-settings": "security.write",
  "smart-shield": "spend.commit",
  "zone-plan": "spend.commit",
  "dns-batch": "dns.record_delete",
  "dns-scan-review": "dns.record_delete",
  "access-saas": "credential.mint",
  graphql: undefined,
}

/** The rows that guard an answer's secret (§8.6). */
const guarding: ReadonlySet<CloudflareActionName> = new Set(["credential.mint", "secret.read", "app.secret_mint", "data.read", "assets.upload"])

const lockedOrDeny = (action: CloudflareActionName): boolean =>
  cloudflareActions[action].locked || cloudflareActions[action].defaultMode === "deny"

/** Each secret sweep hit sits in a guarding, locked or deny row, or on the reviewed list (§8.6). */
export const unplacedSecretHits = (ops: Operations): ReadonlyArray<string> =>
  ops.flatMap((op) => {
    if (!hasSecret(op) || isUploadToken(op)) return []
    const { action, split } = operationAction(op)
    const ok = guarding.has(action) || lockedOrDeny(action) || split === "access-saas" || reviewedSecretAnswer(op) !== undefined
    return ok ? [] : [`${key(op)} in ${action}`]
  })

/** A flagged `GET` lands in `secret.read` or another row, never `read`, unless the reviewed list names it (§8.6). */
export const flaggedReads = (ops: Operations): ReadonlyArray<string> =>
  ops.filter((op) => op.method === "GET" && hasSecret(op) && reviewedSecretAnswer(op) === undefined && operationAction(op).action === "read").map(key)

/** The pass routes (§7.3): the operations whose security is an upload token, and Wrangler's single-asset hand row. */
export const uploadTokenRoutes: ReadonlyArray<string> = [
  "POST /accounts/{account_id}/workers/assets/upload",
  "POST /accounts/{account_id}/workers/assets/upload/{hash}",
  "POST /pages/assets/check-missing",
  "POST /pages/assets/upload",
  "POST /pages/assets/upsert-hashes",
]

/** The upload-token operations are exactly the pass routes. */
export const uploadTokenChanges = (ops: Operations): ReadonlyArray<string> => {
  const now = [...ops.filter(isUploadToken), ...handRows.filter((h) => h.pass === true)].map(key)
  return [
    ...now.filter((k) => !uploadTokenRoutes.includes(k)).map((k) => `${k}: takes an upload token, not a pass route`),
    ...uploadTokenRoutes.filter((k) => !now.includes(k)).map((k) => `${k}: a pass route no upload-token operation names`),
  ]
}

// A write here mints, grants or revokes: a rule must place it (§8.8).
const guardedPrefix = /\/(tokens?|keys|credentials|psk|override_codes|ca|certificates|members|iam)(\/|$)|\/access\//
// Members of a threat intelligence or an issue group, not of the account.
const notAccountMembers = /\/(cloudforce-one\/events\/dataset\/-\/groups|workers\/observability\/issues\/groups)\/\{[^}]+\}\/members(\/|$)/

/** A write under a locked row's prefix never falls to `write.other` (§8.8). */
export const lockedPrefixWrites = (ops: Operations): ReadonlyArray<string> =>
  ops
    .filter((op) => op.method !== "GET" && guardedPrefix.test(op.template) && !notAccountMembers.test(op.template))
    .filter((op) => operationAction(op).action === "write.other")
    .map(key)

/** The reviewed `POST` reads and `GET` writes (§8.2), where each was placed. */
export const reviewedReads: Readonly<Record<string, CloudflareActionName>> = {
  "POST /accounts/{account_id}/registrar/domain-check": "read",
  "POST /accounts/{account_id}/cloudforce-one/v2/search": "read",
  "POST /accounts/{account_id}/logs/explorer/query/sql": "data.read",
  "POST /zones/{zone_id}/logs/explorer/query/sql": "data.read",
  "POST /accounts/{account_id}/analytics/query/{dataset}/summary": "analytics.query",
  "POST /analytics/sql": "analytics.query",
  "GET /accounts/{account_id}/alerting/v3/destinations/pagerduty/connect/{token_id}": "account.write",
  // An active probe from Cloudflare's network stays a write.
  "POST /accounts/{account_id}/diagnostics/traceroute": "write.other",
}

/** Each reviewed read or write is still an operation and lands where it was placed. */
export const movedReviewedReads = (ops: Operations): ReadonlyArray<string> =>
  Object.entries(reviewedReads).flatMap(([k, placed]) => {
    const op = ops.find((o) => key(o) === k)
    if (op === undefined) return [`${k}: no longer an operation`]
    const { action } = operationAction(op)
    return action === placed ? [] : [`${k}: lands in ${action}, placed in ${placed}`]
  })

/** Every action is reached through an operation, a hand row or a split. */
export const unreachedActions = (ops: Operations): ReadonlyArray<string> => {
  const reached = new Set<CloudflareActionName>()
  for (const op of [...ops, ...handRows]) {
    const { action, split } = operationAction(op)
    reached.add(action)
    const target = split === undefined ? undefined : splitTargets[split]
    if (target !== undefined) reached.add(target)
  }
  for (const action of r2S3Actions) reached.add(action)
  return cloudflareActionNames.filter((a) => !reached.has(a))
}

/** Each operation the floor denies lands in a locked or deny row (§7.2). */
export const floorStrays = (ops: Operations, floor: ReadonlyArray<FloorRule>): ReadonlyArray<string> =>
  ops.flatMap((op) => {
    if (!floor.some((rule) => floorMatches(rule, op.method, op.template))) return []
    const { action } = operationAction(op)
    return lockedOrDeny(action) ? [] : [`${key(op)} in ${action}`]
  })

// Body splits (tunnel_secret, SaaS apps) cannot be a path rule; these creates
// answer a token beside the repository they make (§7.2).
const gateOnlyMints = /\/(artifacts\/namespaces\/\{[^}]+\}\/repos|managed-defense\/vulnerability-discovery\/repos)(\/|$)/

/** The floor denies every `credential.mint` the path names, but those §7.2 leaves to the gate. */
export const mintsOffFloor = (ops: Operations, floor: ReadonlyArray<FloorRule>): ReadonlyArray<string> =>
  ops
    .filter((op) => operationAction(op).action === "credential.mint" && !gateOnlyMints.test(op.template))
    .filter((op) => !floor.some((rule) => floorMatches(rule, op.method, op.template)))
    .map(key)

const shape = (template: string): string => template.replaceAll(/\{[^}]+\}/g, "{}")

/** No hand row names a route the OpenAPI has (§8.2): that row goes. */
export const handRowsInModel = (ops: Operations): ReadonlyArray<string> => {
  const vendored = new Set(ops.map((op) => `${op.method} ${shape(op.template)}`))
  return handRows.filter((h) => vendored.has(`${h.method} ${shape(h.template)}`)).map((h) => h.id)
}

/** Every zone setting with a write route of its own is on exactly one settings list of `classify.ts` (§8.3). */
export const unlistedZoneSettings = (ops: Operations): ReadonlyArray<string> => {
  const named = new Set(
    ops.flatMap((op) => {
      const m = /^\/zones\/\{zone_id\}\/settings\/([^/{]+)/.exec(op.template)
      return m?.[1] === undefined || m[1] === "zaraz" || op.method === "GET" ? [] : [m[1]]
    }),
  )
  return [...named].filter((id) => cloudflareSecuritySettings.has(id) === cloudflareOtherSettings.has(id))
}

export const checks = {
  unplacedSecretHits,
  flaggedReads,
  uploadTokenChanges,
  lockedPrefixWrites,
  movedReviewedReads,
  unreachedActions,
  floorStrays,
  mintsOffFloor,
  handRowsInModel,
  unlistedZoneSettings,
} satisfies Record<string, (ops: Operations, floor: ReadonlyArray<FloorRule>) => ReadonlyArray<string>>

// ---------------------------------------------------------------- the report

type ListField = "query" | "headers" | "security" | "tokenGroups" | "requestTypes" | "requestMembers" | "secretMembers"

const fields: ReadonlyArray<readonly [ListField, string]> = [
  ["query", "Query"],
  ["headers", "Headers"],
  ["security", "Security"],
  ["tokenGroups", "Token groups"],
  ["requestTypes", "Request types"],
  ["requestMembers", "Request members"],
  ["secretMembers", "Secret sweep hits"],
]

// `""` is the empty security requirement, which takes no credential.
const code = (s: string): string => (s === "" ? "(none)" : `\`${s}\``)
const codes = (xs: ReadonlyArray<string>): string => xs.map(code).join(", ")

const actionText = (op: CloudflareOperation): string => {
  const { action, split } = operationAction(op)
  return split === undefined ? code(action) : `${code(action)}, split ${code(split)}`
}

const describe = (op: CloudflareOperation): ReadonlyArray<string> => [
  `- ${code(key(op))}`,
  `- Action: ${actionText(op)}`,
  ...fields.flatMap(([field, label]) => {
    const xs = op[field] ?? []
    return xs.length === 0 ? [] : [`- ${label}: ${codes(xs)}`]
  }),
]

/** One list of an operation that changed: what it added and removed. Its order is not a change. */
interface ListChange {
  readonly field: ListField
  readonly label: string
  readonly text: string
}

const listChanges = (old: CloudflareOperation, op: CloudflareOperation): ReadonlyArray<ListChange> =>
  fields.flatMap(([field, label]) => {
    const before = old[field] ?? []
    const now = op[field] ?? []
    const added = now.filter((x) => !before.includes(x))
    const removed = before.filter((x) => !now.includes(x))
    const parts = [...(added.length === 0 ? [] : [`added ${codes(added)}`]), ...(removed.length === 0 ? [] : [`removed ${codes(removed)}`])]
    return parts.length === 0 ? [] : [{ field, label, text: parts.join("; ") }]
  })

const short = (commit: string): string => commit.slice(0, 8)

/**
 * The weekly model job's report: the operations a newer
 * `cloudflare/api-schemas` commit adds, removes or changes, each with the
 * action `operationAction` gives it now, then the trim's problems and every
 * upkeep check that fails on the newer model. A change of token groups alone
 * moves no operation, so those are one line each at the end. `undefined` when
 * nothing changed but token groups, since no gate code reads them.
 */
export const upkeepReport = (input: {
  readonly before: CloudflareModel
  readonly after: CloudflareModel
  readonly floor: ReadonlyArray<FloorRule>
  readonly trimProblems: ReadonlyArray<string>
}): string | undefined => {
  const pinned = new Map(input.before.operations.map((op) => [op.id, op]))
  const newer = new Set(input.after.operations.map((op) => op.id))
  const lines: Array<string> = []
  const groupsOnly: Array<string> = []
  let added = 0
  let changed = 0
  for (const op of input.after.operations) {
    const old = pinned.get(op.id)
    if (old === undefined) {
      added++
      lines.push(`#### New: ${code(op.id)}`, "", ...describe(op), "")
      continue
    }
    const moved = key(old) !== key(op)
    const lists = listChanges(old, op)
    if (!moved && lists.length === 0) continue
    changed++
    if (!moved && lists.every((c) => c.field === "tokenGroups")) {
      groupsOnly.push(`- ${code(op.id)}, ${code(key(op))}: ${lists.map((c) => c.text).join("; ")}`)
      continue
    }
    const was = actionText(old)
    const now = actionText(op)
    lines.push(
      `#### Changed: ${code(op.id)}`,
      "",
      moved ? `- ${code(key(op))}, was ${code(key(old))}` : `- ${code(key(op))}`,
      was === now ? `- Action: ${now}` : `- Action: ${now}, was ${was}`,
      ...lists.map((c) => `- ${c.label}: ${c.text}`),
      "",
    )
  }
  const removed = input.before.operations.filter((op) => !newer.has(op.id))
  for (const op of removed) lines.push(`#### Removed: ${code(op.id)}`, "", `- ${code(key(op))}`, `- Action at the pin: ${actionText(op)}`, "")
  if (lines.length === 0 && input.trimProblems.length === 0) return undefined
  if (groupsOnly.length > 0) lines.push("#### Token groups only", "", ...groupsOnly, "")

  const results: ReadonlyArray<readonly [string, ReadonlyArray<string>]> = [
    ["trim", input.trimProblems],
    ...Object.entries(checks).map(
      ([name, check]): readonly [string, ReadonlyArray<string>] => [name, check(input.after.operations, input.floor)],
    ),
  ]
  const failing = results.flatMap(([name, found]) => (found.length === 0 ? [] : [`- ${code(name)}:`, ...found.map((f) => `  - ${f}`)]))
  return [
    `## Cloudflare OpenAPI: api-schemas ${short(input.before.commit)} to ${short(input.after.commit)}`,
    "",
    `Written by \`gate/packages/core/scripts/generate-cloudflare-models.ts --diff\` from \`openapi.json\` of \`cloudflare/api-schemas\` at \`${input.after.commit}\`, trimmed as the vendored copy is. Each operation names the action \`operationAction\` gives it now.`,
    "",
    `${added} new, ${changed} changed (${groupsOnly.length} in token groups only), ${removed.length} removed.`,
    "",
    ...lines,
    "### Upkeep checks on the newer model",
    "",
    ...(failing.length === 0
      ? ["All pass."]
      : ["These checks fail until the pin bump decides them:", "", ...failing]),
    "",
  ].join("\n")
}
