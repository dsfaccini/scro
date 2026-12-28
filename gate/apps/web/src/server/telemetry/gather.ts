/**
 * What telemetry counts of the gate's own records
 * (`docs/design/telemetry.md` §2). Each query returns counts under names the
 * gate wrote itself: gate ids, action names, statuses and widths. No query
 * returns an id, a target or a text; `report.ts` in `@scro/core/telemetry`
 * refuses any key its closed lists lack.
 */
import { countedGates, credentialGates, type waits } from "@scro/core/telemetry"
import { Effect, Schema } from "effect"
import { SqlClient } from "effect/sql"
import type { Tallies } from "./usage"
import type { Week } from "./week"

const One = Schema.Tuple([Schema.Struct({ n: Schema.Int })])
const strings = Schema.fromJsonString(Schema.Array(Schema.NullOr(Schema.String)))

/** Counts by up to three keys, such as gate, action and outcome. */
export type Nested = Readonly<Record<string, Readonly<Record<string, Readonly<Record<string, number>>>>>>

class Tally {
  readonly #counts = new Map<string, Map<string, Map<string, number>>>()
  add(a: string, b: string, c: string, n = 1) {
    const bs = this.#counts.get(a) ?? new Map<string, Map<string, number>>()
    this.#counts.set(a, bs)
    const cs = bs.get(b) ?? new Map<string, number>()
    bs.set(b, cs)
    cs.set(c, (cs.get(c) ?? 0) + n)
  }
  get value(): Nested {
    return Object.fromEntries([...this.#counts].map(([a, bs]) => [a, Object.fromEntries([...bs].map(([b, cs]) => [b, Object.fromEntries(cs)]))]))
  }
}

const increment = (counts: Record<string, number>, key: string) => {
  counts[key] = (counts[key] ?? 0) + 1
}

/** The gate's state now, as the week's row keeps it. */
export const GateInventory = Schema.Struct({
  push_devices: Schema.Int,
  apns_devices: Schema.Int,
  policy_versions: Schema.Record(Schema.String, Schema.Int),
  rules: Schema.Record(Schema.String, Schema.Int),
  listed_owners: Schema.Int,
  chatops_word_repos: Schema.Int,
  grant_durations_set: Schema.Record(Schema.String, Schema.Boolean),
  grants_active: Schema.Record(Schema.String, Schema.Int),
  frozen_branches: Schema.Int,
})
export type GateInventory = typeof GateInventory.Type

const GrantRow = Schema.Struct({
  gate: Schema.String,
  width: Schema.NullOr(Schema.String),
  whole_repo: Schema.NullOr(Schema.Int),
  any_commit: Schema.NullOr(Schema.Int),
  any_workflow: Schema.NullOr(Schema.Int),
  any_ref: Schema.NullOr(Schema.Int),
  drops_pr: Schema.Int,
  minutes: Schema.NullOr(Schema.Int),
  grouped: Schema.Int,
  several: Schema.Int,
})

/** A grant's width (`GLOSSARY.md`, "grant width"): its scope names it, or, for the GitHub gate, holds it as flags. */
const widthOf = (row: typeof GrantRow.Type): string => {
  if (row.width !== null) return row.width
  if (row.whole_repo === 1) return "wholeRepo"
  if (row.any_workflow === 1) return "anyWorkflow"
  if (row.any_ref === 1) return "anyRef"
  if (row.any_commit === 1) return "anyCommit"
  return row.drops_pr === 1 ? "anyPr" : "exact"
}

const chips: ReadonlyMap<number, string> = new Map([
  [15, "15m"],
  [60, "1h"],
  [240, "4h"],
  [480, "8h"],
  [1440, "24h"],
])

const waitOf = (millis: number): (typeof waits)[number] => {
  if (millis <= 30_000) return "30s"
  if (millis <= 90_000) return "90s"
  if (millis <= 600_000) return "10m"
  return millis <= 3_600_000 ? "1h" : "longer"
}

const ApprovalRow = Schema.Struct({
  gate: Schema.String,
  actions: strings,
  longer_word: Schema.Int,
  created_at: Schema.Int,
  approved_at: Schema.NullOr(Schema.Int),
  ended_at: Schema.NullOr(Schema.Int),
  ended: Schema.NullOr(Schema.Literals(["denied", "expired", "settled", "withdrawn"])),
  standing: Schema.Int,
})

const PolicyRow = Schema.Struct({ gate: Schema.String, versions: Schema.Int, rules: Schema.Int, owners: Schema.Int, word_repos: Schema.Int, durations: Schema.Int })
const DecisionRow = Schema.Struct({ gate: Schema.String, action: Schema.String, decision: Schema.String, n: Schema.Int })
const PairRow = Schema.Struct({ gate: Schema.String, name: Schema.String, n: Schema.Int })

const grantColumns = `
  g.gate AS gate,
  json_extract(g.scope, '$.width') AS width,
  json_extract(g.scope, '$.wholeRepo') AS whole_repo,
  json_extract(g.scope, '$.anyCommit') AS any_commit,
  json_extract(g.scope, '$.anyWorkflow') AS any_workflow,
  json_extract(g.scope, '$.anyRef') AS any_ref,
  json_extract(g.scope, '$.limit.minutes') AS minutes,
  g.group_id IS NOT NULL AS grouped,
  coalesce(json_type(g.scope, '$.resources') = 'array', 0) AS several,
  json_extract(g.scope, '$.targets.pr') IS NULL AND EXISTS (
    SELECT 1 FROM approvals a, json_each(a.intent, '$.actions') x
    WHERE a.id = g.approval_id
      AND json_extract(x.value, '$.action') = json_extract(g.scope, '$.action')
      AND json_extract(x.value, '$.targets.pr') IS NOT NULL
  ) AS drops_pr`

const counted = new Set(credentialGates)
const countedAll = new Set(countedGates)
/** A map from gate id, without the gates telemetry leaves out. */
const perGate = (rows: ReadonlyArray<readonly [string, number]>) => Object.fromEntries(rows.filter(([gate, n]) => counted.has(gate) && n > 0))

const all = <A>(row: Schema.Decoder<A>, query: Effect.Effect<ReadonlyArray<unknown>, unknown>) =>
  query.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(row))), Effect.orDie)
const one = (query: Effect.Effect<ReadonlyArray<unknown>, unknown>) =>
  query.pipe(
    Effect.flatMap(Schema.decodeUnknownEffect(One)),
    Effect.map(([row]) => row.n),
    Effect.orDie,
  )

export const gatherInventory = (now: number): Effect.Effect<GateInventory, never, SqlClient.SqlClient> =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const policies = yield* all(
      PolicyRow,
      sql`SELECT p.gate, p.version AS versions, coalesce(json_array_length(p.policy, '$.rules'), 0) AS rules,
            coalesce(json_array_length(p.policy, '$.owners'), 0) AS owners,
            (SELECT coalesce(sum(coalesce(json_array_length(c.value, '$.wordRepos'), 0)), 0) FROM json_each(p.policy, '$.chatops') c) AS word_repos,
            json_extract(p.policy, '$.grantDurations') IS NOT NULL AS durations
          FROM policy_versions p WHERE p.version = (SELECT max(version) FROM policy_versions WHERE gate = p.gate)`,
    )
    const github = policies.find((p) => p.gate === "github")
    const grants = yield* all(
      GrantRow,
      sql`SELECT ${sql.literal(grantColumns)} FROM grants g WHERE g.expires_at > ${now} AND g.revoked_at IS NULL AND g.used < g.uses`,
    )
    const active: Record<string, number> = {}
    for (const grant of grants) if (counted.has(grant.gate)) increment(active, widthOf(grant))
    return {
      push_devices: yield* one(sql`SELECT count(*) AS n FROM push_subscriptions WHERE endpoint IS NOT NULL AND status = 'active'`),
      apns_devices: yield* one(
        sql`SELECT count(*) AS n FROM push_subscriptions WHERE device_key IS NOT NULL AND status = 'active' AND relay_expires_at * 1000 > ${now}`,
      ),
      policy_versions: perGate(policies.map((p) => [p.gate, p.versions])),
      rules: perGate(policies.map((p) => [p.gate, p.rules])),
      listed_owners: github?.owners ?? 0,
      chatops_word_repos: github?.word_repos ?? 0,
      grant_durations_set: Object.fromEntries(policies.filter((p) => counted.has(p.gate)).map((p) => [p.gate, p.durations === 1])),
      grants_active: active,
      frozen_branches: yield* one(sql`SELECT count(*) AS n FROM frozen_branches`),
    }
  })

export interface GateActivity {
  /** Single counts, by report member. */
  readonly totals: Readonly<Record<string, number>>
  /** Counts by one key. */
  readonly tallies: Tallies
  /** Gate, action, `allow` or `deny`. */
  readonly decisions: Nested
  /** Gate, action, outcome. */
  readonly approvals: Nested
  /** Report member, gate, key. */
  readonly byGate: Nested
}

/** What happened in `week`, from the audit log and the stores. */
export const gatherActivity = ({ start, end }: Week): Effect.Effect<GateActivity, never, SqlClient.SqlClient> =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const during = sql`at >= ${start} AND at < ${end}`

    const decisions = new Tally()
    for (const row of yield* all(
      DecisionRow,
      sql`SELECT gate, x.value AS action, json_extract(data, '$.decision') AS decision, count(*) AS n
          FROM audit, json_each(data, '$.actionNames') x
          WHERE kind = 'decision' AND gate IS NOT NULL AND ${during} GROUP BY 1, 2, 3`,
    )) {
      decisions.add(row.gate, row.action, row.decision, row.n)
    }

    const byGate = new Tally()
    for (const row of yield* all(
      PairRow,
      sql`SELECT gate, coalesce(json_extract(data, '$.reason'), 'other') AS name, count(*) AS n FROM audit
          WHERE kind = 'decision' AND gate IS NOT NULL AND json_extract(data, '$.decision') = 'deny' AND ${during} GROUP BY 1, 2`,
    )) {
      byGate.add("deny_reasons", row.gate, row.name, row.n)
    }

    const approvals = new Tally()
    const longerWord: Record<string, number> = {}
    const wait: Record<string, number> = {}
    let standingDenies = 0
    const inWeek = (at: number | null) => at !== null && at >= start && at < end
    for (const row of yield* all(
      ApprovalRow,
      sql`SELECT * FROM (
            SELECT gate, created_at, approved_at, denied_until IS NOT NULL AS standing,
              (SELECT json_group_array(DISTINCT json_extract(value, '$.action')) FROM json_each(intent, '$.actions')) AS actions,
              EXISTS (SELECT 1 FROM json_each(intent, '$.facts') WHERE json_extract(value, '$.name') = 'longer-word') AS longer_word,
              coalesce(json_extract(state, '$.deniedAt'), json_extract(state, '$.expiredAt'), json_extract(state, '$.settledAt'), json_extract(state, '$.withdrawnAt')) AS ended_at,
              CASE WHEN status IN ('denied', 'expired', 'settled', 'withdrawn') THEN status END AS ended
            FROM approvals
          ) WHERE (created_at >= ${start} AND created_at < ${end}) OR (approved_at >= ${start} AND approved_at < ${end}) OR (ended_at >= ${start} AND ended_at < ${end})`,
    )) {
      if (!countedAll.has(row.gate)) continue
      const outcomes: Array<string> = []
      if (inWeek(row.created_at)) outcomes.push("asked")
      if (inWeek(row.approved_at)) outcomes.push("approved")
      if (row.ended !== null && inWeek(row.ended_at)) outcomes.push(row.ended)
      for (const outcome of outcomes) {
        for (const action of row.actions) if (action !== null) approvals.add(row.gate, action, outcome)
        if (row.longer_word === 1 && row.gate === "github") increment(longerWord, outcome)
      }
      const decided = row.approved_at ?? row.ended_at
      if (decided !== null && inWeek(decided)) increment(wait, waitOf(decided - row.created_at))
      if (row.ended === "denied" && row.standing === 1 && inWeek(row.ended_at)) standingDenies += 1
    }

    for (const row of yield* all(
      PairRow,
      sql`SELECT gate, CASE
            WHEN kind = 'approval.settle' THEN 'stop_asking'
            WHEN json_extract(data, '$.group') IS NOT NULL THEN 'group'
            WHEN coalesce(json_extract(data, '$.grantScope'), 'null') <> 'null' THEN 'grant'
            ELSE 'once' END AS name, count(*) AS n FROM audit
          WHERE gate IS NOT NULL AND ${during}
            AND (kind = 'approval.approve' OR (kind = 'approval.settle' AND json_extract(data, '$.version') IS NOT NULL))
          GROUP BY 1, 2`,
    )) {
      byGate.add("approval_reach", row.gate, row.name, row.n)
    }

    const created: Record<string, number> = {}
    const hours: Record<string, number> = {}
    let grouped = 0
    let several = 0
    for (const grant of yield* all(
      GrantRow,
      sql`SELECT ${sql.literal(grantColumns)} FROM grants g WHERE g.created_at >= ${start} AND g.created_at < ${end}`,
    )) {
      if (!counted.has(grant.gate)) continue
      increment(created, widthOf(grant))
      increment(hours, chips.get(grant.minutes ?? 0) ?? "other")
      grouped += grant.grouped
      several += grant.several
    }

    for (const row of yield* all(
      PairRow,
      sql`SELECT gate, 'created' AS name, count(*) AS n FROM proposals WHERE created_at >= ${start} AND created_at < ${end} GROUP BY 1
          UNION ALL
          SELECT gate, CASE WHEN status <> 'applied' THEN status WHEN applied_edits IS NULL THEN 'signed' ELSE 'signed_in_part' END, count(*)
          FROM proposals WHERE closed_at >= ${start} AND closed_at < ${end} GROUP BY 1, 2`,
    )) {
      byGate.add("proposals", row.gate, row.name, row.n)
    }

    const awsMappingProposals = yield* all(
      PairRow,
      sql`SELECT '' AS gate, 'created' AS name, count(*) AS n FROM proposals
          WHERE gate = 'aws' AND json_array_length(edits) = 1 AND json_extract(edits, '$[0]._tag') = 'MapCredential'
            AND created_at >= ${start} AND created_at < ${end}
          HAVING count(*) > 0
          UNION ALL
          SELECT '' AS gate, CASE WHEN status = 'applied' THEN 'signed' ELSE status END AS name, count(*) AS n FROM proposals
          WHERE gate = 'aws' AND json_array_length(edits) = 1 AND json_extract(edits, '$[0]._tag') = 'MapCredential'
            AND closed_at >= ${start} AND closed_at < ${end}
          GROUP BY 2`,
    )
    const signed = yield* all(
      PairRow,
      sql`SELECT gate, 'signed' AS name, count(*) AS n FROM policy_versions WHERE created_at >= ${start} AND created_at < ${end} GROUP BY 1`,
    )
    const exports = yield* all(
      PairRow,
      sql`SELECT '' AS gate, status AS name, count(*) AS n FROM audit_exports WHERE created_at >= ${start} AND created_at < ${end} GROUP BY 2`,
    )
    const freezes = yield* all(
      PairRow,
      sql`SELECT '' AS gate, CASE kind WHEN 'branch.freeze' THEN 'frozen' ELSE 'lifted' END AS name, count(*) AS n FROM audit
          WHERE (kind = 'branch.freeze' OR (kind = 'branch.unfreeze' AND signature IS NOT NULL)) AND ${during} GROUP BY 2`,
    )
    const ofKind = (kind: string) => one(sql`SELECT count(*) AS n FROM audit WHERE kind = ${kind} AND ${during}`)
    const instanceBlocks = (group: boolean) =>
      one(sql`SELECT count(*) AS n FROM audit WHERE kind = 'instance.block' AND ${during}
              AND (substr(json_extract(data, '$.instanceId'), -2) = '/*') = ${group ? 1 : 0}`)
    const named = (rows: ReadonlyArray<typeof PairRow.Type>) => Object.fromEntries(rows.map((row) => [row.name, row.n]))

    return {
      totals: {
        agents: yield* one(sql`SELECT count(DISTINCT agent_id) AS n FROM audit WHERE kind = 'decision' AND ${during}`),
        standing_denies: standingDenies,
        agent_blocks: yield* ofKind("agent.block"),
        group_blocks: yield* instanceBlocks(true),
        instance_blocks: yield* instanceBlocks(false),
        group_grants: grouped,
        grants_several: several,
        grants_revoked: yield* ofKind("grant.revoke"),
        sign_ins: yield* ofKind("session.start"),
        mcp_stdio_authorizes: yield* one(
          sql`SELECT count(*) AS n FROM audit WHERE kind = 'decision' AND gate = 'mcp' AND ${during}
              AND substr(json_extract(data, '$.displayHint'), 1, 6) = 'stdio:'`,
        ),
      },
      tallies: {
        longer_word_approvals: longerWord,
        approval_wait: wait,
        grants_created: created,
        grant_hours: hours,
        policy_signed: perGate(signed.map((row) => [row.gate, row.n])),
        aws_mapping_proposals: named(awsMappingProposals),
        audit_exports: named(exports),
        branch_freezes: named(freezes),
      },
      decisions: decisions.value,
      approvals: approvals.value,
      byGate: byGate.value,
    }
  })
