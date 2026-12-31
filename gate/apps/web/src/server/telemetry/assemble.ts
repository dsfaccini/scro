/**
 * Builds a week's report from its counts (`docs/design/telemetry.md` §2).
 * Pure. It makes every bucket and leaves out what is zero; it does not check
 * keys, since the closed schema (`encodeReport`) refuses a report with one
 * its lists lack.
 */
import { bucketOf, countedGates, denyReasons, maxCliVersions, ProxyInventory, ProxySettings, reportSchemaVersion } from "@scro/core/telemetry"
import { Redacted, Schema } from "effect"
import type { WebConfig } from "../config"
import { type GateActivity, GateInventory } from "./gather"

const Counts = Schema.Record(Schema.String, Schema.Number)

/** A week's row: what the hourly step adds up until the report is made. */
export const WeekCounts = Schema.Struct({
  /** Counts by report member, then key: the gate's in-memory counts and the proxy process's. */
  tallies: Schema.Record(Schema.String, Counts),
  /** Single counts by report member. */
  totals: Counts,
  /** The latest of each state read in the week; `proxy` is absent while every read found the vault locked. */
  gate: Schema.optionalKey(GateInventory),
  proxy: Schema.optionalKey(ProxyInventory),
  settings: Schema.optionalKey(ProxySettings),
  machinesWithCanaries: Schema.optionalKey(Schema.Int),
  /** The proxy process's counts over the week itself, from its latest read. */
  ranged: Schema.Record(Schema.String, Counts),
})
/** The part of a week's row every release reads alike: the counts, without the snapshots a new counter changes. */
export const WeekCountsOnly = Schema.Struct({ tallies: WeekCounts.fields.tallies, totals: WeekCounts.fields.totals, ranged: WeekCounts.fields.ranged })
export type WeekCounts = typeof WeekCounts.Type
export const emptyWeek: WeekCounts = { tallies: {}, totals: {}, ranged: {} }

type Tree = { readonly [key: string]: number | Tree | undefined }
type Bucketed = { readonly [key: string]: number | Bucketed }

/** Every number of `tree` as its bucket, without zeros and the maps they leave empty. */
const bucketed = (tree: Tree): Bucketed => {
  const out: Record<string, number | Bucketed> = {}
  for (const [key, value] of Object.entries(tree)) {
    if (value === undefined) continue
    if (typeof value === "number") {
      if (value > 0) out[key] = bucketOf(value)
    } else {
      const inner = bucketed(value)
      if (Object.keys(inner).length > 0) out[key] = inner
    }
  }
  return out
}

const single = (counts: Readonly<Record<string, number | undefined>>) =>
  Object.fromEntries(Object.entries(counts).flatMap(([key, n]) => (n === undefined ? [] : [[key, bucketOf(n)] as const])))

/** The most used CLI versions, and every other caller under `other`. */
export const topVersions = (versions: Readonly<Record<string, number>>): Readonly<Record<string, number>> => {
  const { other = 0, ...named } = versions
  const ranked = Object.entries(named).toSorted(([a, x], [b, y]) => y - x || (a < b ? -1 : 1))
  const rest = ranked.slice(maxCliVersions).reduce((sum, [, n]) => sum + n, other)
  return { ...Object.fromEntries(ranked.slice(0, maxCliVersions)), other: rest }
}

/** The tag `described` names, `dev` when it names none, and whether commits follow the tag. */
export const releaseOf = (described: string): { readonly version: string; readonly ahead: boolean } => {
  const match = /^(v\d{1,3}\.\d{1,3}\.\d{1,3})(-\d+-g[0-9a-f]+)?$/.exec(described)
  return match?.[1] === undefined ? { version: "dev", ahead: false } : { version: match[1], ahead: match[2] !== undefined }
}

const archOf = (arch: string) => (arch === "x64" || arch === "arm64" ? arch : "other")

const known = new Set(countedGates)
/** Without the gates telemetry leaves out, such as `pg`. */
const ofCounted = <A>(byGate: Readonly<Record<string, A>>) => Object.fromEntries(Object.entries(byGate).filter(([gate]) => known.has(gate)))

const denied = new Set<string>(denyReasons)
const closedReasons = (counts: Readonly<Record<string, number>>) => {
  const out: Record<string, number> = {}
  for (const [reason, n] of Object.entries(counts)) {
    const key = denied.has(reason) ? reason : "other"
    out[key] = (out[key] ?? 0) + n
  }
  return out
}

export interface ReportInput {
  readonly installId: string
  readonly week: string
  readonly described: string
  readonly arch: string
  readonly config: WebConfig["Service"]
  readonly counts: WeekCounts
  readonly activity: GateActivity
}

/** The report, still to be checked by the closed schema. */
export const assembleReport = ({ installId, week, described, arch, config, counts, activity }: ReportInput) => {
  const { credentials, tokens, tokens_wide, tokens_with_alerts, jwt_trusts, ...proxyMaps } = counts.proxy ?? {}
  const { policy_versions, rules, grants_active, grant_durations_set = {}, ...gateSingles } = counts.gate ?? {}
  const { cli_versions = {}, ...tallies } = counts.tallies
  const { deny_reasons = {}, ...byGate } = activity.byGate
  const reasons = Object.fromEntries(Object.entries(ofCounted(deny_reasons)).map(([gate, map]) => [gate, closedReasons(map)]))
  return {
    schema: reportSchemaVersion,
    install_id: installId,
    week,
    ...releaseOf(described),
    arch: archOf(arch),
    deployment: config.deployment ?? "other",
    network: config.hostNetwork ?? "unknown",
    gate_seam_secret_file: config.seamSecretFromFile ?? false,
    ...(config.seamSocket !== undefined ? { gate_uds_seam: true } : {}),
    ...(config.cookieFreeSession === true ? { gate_cookie_free_session: true } : {}),
    ...counts.settings,
    ntfy: config.ntfyUrl !== undefined,
    ntfy_token: config.ntfyToken !== undefined && Redacted.value(config.ntfyToken) !== "",
    ...single({ credentials, tokens, tokens_wide, tokens_with_alerts, jwt_trusts, machines_with_canaries: counts.machinesWithCanaries }),
    ...single(gateSingles),
    ...(Object.keys(grant_durations_set).length === 0 ? {} : { grant_durations_set }),
    ...single(counts.totals),
    ...single(activity.totals),
    ...bucketed({
      ...proxyMaps,
      policy_versions,
      rules,
      grants_active,
      ...counts.ranged,
      ...tallies,
      cli_versions: topVersions(cli_versions),
      ...activity.tallies,
      decisions: ofCounted(activity.decisions),
      approvals: ofCounted(activity.approvals),
      deny_reasons: reasons,
      ...Object.fromEntries(Object.entries(byGate).map(([member, gates]) => [member, ofCounted(gates)])),
    }),
  }
}
