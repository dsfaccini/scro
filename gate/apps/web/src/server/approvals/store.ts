import {
  type ApprovalEventOf,
  type ApprovalStateOf,
  approvalDeadline,
  type CanonicalJsonError,
  type DeadlinePassed,
  GrantAudience,
  type IllegalTransition,
  transition,
} from "@scro/core"
import { ApprovalState, type GrantScope, type Intent, parseIntent } from "@scro/core/github"
import { Context, Effect, Layer, Option, type Result, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import type { ApprovalRecordOf } from "../authorize/served-gate"
import { EndReason } from "../../lib/now-api"
import { randomBase64Url } from "../crypto"

/** A GitHub approval. */
export type ApprovalRecord = ApprovalRecordOf<Intent, GrantScope>

/** The passkey assertion that approved, stored with the approval. */
export interface ApprovalSignature {
  readonly signedBy: string
  /** `signerRecord` of the signer: its credential id, public key and algorithm. */
  readonly signerKey: string
  /** base64url. */
  readonly nonce: string
  /** Canonical grant scope JSON; `null` for approve once. */
  readonly grantScope: string
  /** The assertion JSON. */
  readonly signature: string
  /** The canonical intent the person signed, which the approval keeps from now on. */
  readonly intentText: string
}

export class ApprovalNotFound extends Schema.TaggedError<ApprovalNotFound>()("ApprovalNotFound", {
  id: Schema.String,
}) {}

/** Another request changed the approval between the read and the write. */
export class ApprovalConflict extends Schema.TaggedError<ApprovalConflict>()("ApprovalConflict", {
  id: Schema.String,
}) {}

export type ApprovalStatus = "pending" | "approved" | "denied" | "expired" | "settled" | "withdrawn" | "consumed"

export const statusOf = <G>(state: ApprovalStateOf<G>): ApprovalStatus => {
  switch (state._tag) {
    case "Pending":
      return "pending"
    case "Approved":
      return "approved"
    case "Denied":
      return "denied"
    case "Expired":
      return "expired"
    case "Settled":
      return "settled"
    case "Withdrawn":
      return "withdrawn"
    case "Consumed":
      return "consumed"
  }
}

/** One gate's approvals, for its intent `I` and grant scope `G`. */
export interface ApprovalStoreOf<I, G> {
  create(input: {
    readonly agentId: string
    readonly instanceId?: string | null
    readonly displayHint?: string | null
    readonly fingerprint: string
    /** The module's `standingDenyKey` of the agent and the intent's actions. */
    readonly denyKey: string
    readonly subject: string
    readonly intentText: string
    readonly intent: I
    readonly requestId: string
    readonly agentAddr?: string
    readonly now: number
  }): Effect.Effect<ApprovalRecordOf<I, G>>
  /** The approval with this id, when it is this gate's. */
  find(id: string): Effect.Effect<Option.Option<ApprovalRecordOf<I, G>>>
  /** The pending approval for a fingerprint. */
  findPending(fingerprint: string): Effect.Effect<Option.Option<ApprovalRecordOf<I, G>>>
  /** The latest approved approval for a fingerprint whose retry window is open at `now`. */
  findApproved(fingerprint: string, now: number): Effect.Effect<Option.Option<ApprovalRecordOf<I, G>>>
  /**
   * Names `requestId` as the pending approval's latest request, which a
   * retry joining it made, and stores `intentText`, the intent with that
   * request's body hash (C21, C34), and that request's `fingerprint`. A
   * request whose bytes differ but whose intent reads the same joins with a
   * fingerprint of its own, so only that request's retry uses the approval
   * (C226). One write sets all three, so they always name one request.
   */
  joined(id: string, requestId: string, intentText: string, fingerprint: string): Effect.Effect<void>
  /**
   * The newest approval with this standing deny key, other than `excludeId`,
   * that the person approved from `since` to `until` and whose request never
   * went through: approved and unused, or expired unused, not ended (C226,
   * in-force-now §4.1.3).
   */
  unusedApproval(denyKey: string, since: number, until: number, excludeId: string): Effect.Effect<Option.Option<ApprovalRecordOf<I, G>>>
  /**
   * The newest approval with this standing deny key, other than `excludeId`,
   * asked from `since` to `until`, that the person denied (in-force-now §3.2).
   */
  personDenied(denyKey: string, since: number, until: number, excludeId: string): Effect.Effect<Option.Option<ApprovalRecordOf<I, G>>>
  /** The ids of one agent's pending approvals on every gate: an agent's bound counts them all (C74). */
  pendingIds(agentId: string): Effect.Effect<ReadonlyArray<string>>
  /**
   * The denied approval whose deny still stands at `now` for a request with
   * this fingerprint or this standing deny key: the same request, however
   * it is worded.
   */
  findDenied(fingerprint: string, denyKey: string, now: number): Effect.Effect<Option.Option<ApprovalRecordOf<I, G>>>
  /**
   * Records what the person told the agent with their deny of a denied
   * approval, and makes the deny stand until `until`; `null` for a deny of
   * this request only.
   */
  recordDenial(id: string, until: number | null, reason: string | null): Effect.Effect<void>
  /** Stores the grant option the person picked on the approval page while it is pending; `null` for approve once. */
  choose(
    id: string,
    chosen: {
      readonly width: string
      readonly minutes: number
      readonly uses?: number | undefined
      readonly audience?: GrantAudience | undefined
      readonly prefix?: string | undefined
      readonly selected?: ReadonlyArray<string> | undefined
    } | null,
  ): Effect.Effect<void>
  /** Every pending approval, oldest first. */
  readonly listPending: Effect.Effect<ReadonlyArray<ApprovalRecordOf<I, G>>>
  /** Every approved approval whose request the agent has not sent and may still send at `now`, oldest first. */
  listApproved(now: number): Effect.Effect<ReadonlyArray<ApprovalRecordOf<I, G>>>
  /**
   * Every unused approved approval approved before `at` whose deadline had not
   * passed at `at`, oldest first: candidates for the one-time Q9 retry-window
   * reset after a restart lock.
   */
  listApprovedBefore(at: number): Effect.Effect<ReadonlyArray<ApprovalRecordOf<I, G>>>
  /** Every denied approval whose deny stands at `now`, oldest first. */
  listStanding(now: number): Effect.Effect<ReadonlyArray<ApprovalRecordOf<I, G>>>
  /** Records why an approved approval ended before the agent sent its request. */
  markEnded(id: string, reason: EndReason): Effect.Effect<void>
  /** Ends a standing deny at `now`, so the request asks again; whether one stood. */
  endDenial(id: string, now: number): Effect.Effect<boolean>
  /** Every agent's approvals, newest first, at most `limit`. */
  listRecent(limit: number): Effect.Effect<ReadonlyArray<ApprovalRecordOf<I, G>>>
  /**
   * One agent's approvals, newest first, all or only those with `status`.
   * With `instanceId`, only that instance's, or with `null` only those
   * without an instance id; without it, every instance's.
   */
  listByAgent(
    agentId: string,
    status: ApprovalStatus | null,
    instanceId?: string | null,
    filter?: {
      readonly since?: number
      readonly until?: number
      readonly before?: { readonly at: number; readonly id: string }
      readonly limit?: number
    },
  ): Effect.Effect<ReadonlyArray<ApprovalRecordOf<I, G>>>
  /** The most recently approved approval with this agent and subject, other than `excludeId`. */
  lastApproved(agentId: string, subject: string, excludeId: string): Effect.Effect<Option.Option<ApprovalRecordOf<I, G>>>
  /** Whether the agent opened an approval on any gate before `before`. */
  askedBefore(agentId: string, before: number): Effect.Effect<boolean>
  /** Ids of pending and approved approvals whose deadline is at or before `now`. */
  overdue(now: number): Effect.Effect<ReadonlyArray<string>>
  /** Applies one event through the state machine. */
  apply(
    id: string,
    event: ApprovalEventOf<G>,
    signature?: ApprovalSignature,
  ): Effect.Effect<ApprovalRecordOf<I, G>, ApprovalNotFound | ApprovalConflict | IllegalTransition | DeadlinePassed>
}

/** What one gate's approval store reads its records with. */
export interface ApprovalCodecs<I, G> {
  /** The canonical intent text, as the module's intent schema reads it. */
  readonly intent: (text: string) => Result.Result<I, CanonicalJsonError>
  /** The approval state JSON over the module's grant scope (`approvalSchemas`). */
  readonly state: Schema.Codec<ApprovalStateOf<G>, string>
}

const ApprovalRow = Schema.Struct({
  id: Schema.String,
  agent_id: Schema.String,
  instance_id: Schema.NullOr(Schema.String),
  display_hint: Schema.NullOr(Schema.String),
  fingerprint: Schema.String,
  deny_key: Schema.NullOr(Schema.String),
  subject: Schema.String,
  intent: Schema.String,
  request_id: Schema.String,
  agent_addr: Schema.NullOr(Schema.String),
  state: Schema.String,
  approved_at: Schema.NullOr(Schema.Number),
  denied_until: Schema.NullOr(Schema.Number),
  deny_reason: Schema.NullOr(Schema.String),
  denied_by_person: Schema.NullOr(Schema.Number),
  chosen: Schema.NullOr(
    Schema.fromJsonString(
      Schema.Struct({
        width: Schema.String,
        minutes: Schema.Int,
        uses: Schema.optionalKey(Schema.Int),
        audience: Schema.optionalKey(GrantAudience),
        prefix: Schema.optionalKey(Schema.String),
        selected: Schema.optionalKey(Schema.Array(Schema.String)),
      }),
    ),
  ),
  ended_by: Schema.NullOr(EndReason),
})

const columns =
  "id, agent_id, instance_id, display_hint, fingerprint, deny_key, subject, intent, request_id, agent_addr, state, approved_at, denied_until, deny_reason, denied_by_person, chosen, ended_by"

/**
 * The approvals of gate `gate` in SQLite, one table for every gate. Every
 * state change goes through core's `transition` and is written as a
 * compare-and-set on the status, so of two requests racing to consume one
 * approval exactly one wins (D27). A row that no longer decodes with the
 * gate's codecs is a defect.
 */
export const makeApprovalStore = <I, G>(gate: string, codecs: ApprovalCodecs<I, G>) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient

    const toRecord = (row: typeof ApprovalRow.Type): Effect.Effect<ApprovalRecordOf<I, G>> =>
      Effect.gen(function* () {
        const intent = yield* Effect.fromResult(codecs.intent(row.intent))
        const state = yield* Schema.decodeEffect(codecs.state)(row.state)
        const record: ApprovalRecordOf<I, G> = {
          id: row.id,
          agentId: row.agent_id.toLowerCase(),
          instanceId: row.instance_id,
          displayHint: row.display_hint,
          fingerprint: row.fingerprint,
          denyKey: row.deny_key,
          subject: row.subject,
          intentText: row.intent,
          intent,
          requestId: row.request_id,
          agentAddr: row.agent_addr,
          state,
          approvedAt: row.approved_at,
          deniedUntil: row.denied_until,
          denyReason: row.deny_reason,
          deniedByPerson: row.denied_by_person === 1,
          chosen: row.chosen,
          endedBy: row.ended_by,
        }
        return record
      }).pipe(Effect.orDie)

    const one = (statement: Effect.Effect<ReadonlyArray<unknown>, unknown>) =>
      statement.pipe(
        Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(ApprovalRow))),
        Effect.flatMap((rows) => (rows[0] === undefined ? Effect.succeedNone : Effect.asSome(toRecord(rows[0])))),
        Effect.orDie,
      )

    const many = (statement: Effect.Effect<ReadonlyArray<unknown>, unknown>) =>
      statement.pipe(
        Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(ApprovalRow))),
        Effect.flatMap((rows) => Effect.forEach(rows, toRecord)),
        Effect.orDie,
      )

    const encodeState = (state: ApprovalStateOf<G>) => Schema.encodeEffect(codecs.state)(state).pipe(Effect.orDie)

    const find = (id: string) => one(sql`SELECT ${sql.literal(columns)} FROM approvals WHERE id = ${id} AND gate = ${gate}`)

    const pendingIds = SqlSchema.findAll({
      Request: Schema.String,
      Result: Schema.Struct({ id: Schema.String }),
      execute: (agentId) => sql`SELECT id FROM approvals WHERE agent_id = ${agentId} AND status = 'pending'`,
    })

    const exists = (statement: Effect.Effect<ReadonlyArray<unknown>, unknown>) =>
      statement.pipe(
        Effect.flatMap(Schema.decodeUnknownEffect(Schema.Tuple([Schema.Struct({ found: Schema.Number })]))),
        Effect.map(([row]) => row.found === 1),
        Effect.orDie,
      )

    const ids = SqlSchema.findAll({
      Request: Schema.Number,
      Result: Schema.Struct({ id: Schema.String }),
      execute: (now) =>
        sql`SELECT id FROM approvals
            WHERE gate = ${gate} AND status IN ('pending', 'approved') AND deadline <= ${now} ORDER BY created_at`,
    })

    const store: ApprovalStoreOf<I, G> = {
      create: (input) =>
        Effect.gen(function* () {
          const id = `apr_${yield* randomBase64Url(12)}`
          const state: ApprovalStateOf<G> = { _tag: "Pending", createdAt: input.now }
          yield* sql`INSERT INTO approvals ${sql.insert({
            id,
            gate,
            agent_id: input.agentId.toLowerCase(),
            instance_id: input.instanceId ?? null,
            display_hint: input.displayHint ?? null,
            fingerprint: input.fingerprint,
            deny_key: input.denyKey,
            subject: input.subject,
            intent: input.intentText,
            request_id: input.requestId,
            agent_addr: input.agentAddr ?? null,
            status: statusOf(state),
            state: yield* encodeState(state),
            deadline: approvalDeadline(state) ?? null,
            created_at: input.now,
          })}`
          const record: ApprovalRecordOf<I, G> = {
            id,
            agentId: input.agentId.toLowerCase(),
            instanceId: input.instanceId ?? null,
            displayHint: input.displayHint ?? null,
            fingerprint: input.fingerprint,
            denyKey: input.denyKey,
            subject: input.subject,
            intentText: input.intentText,
            intent: input.intent,
            requestId: input.requestId,
            agentAddr: input.agentAddr ?? null,
            state,
            approvedAt: null,
            deniedUntil: null,
            denyReason: null,
            deniedByPerson: false,
            chosen: null,
            endedBy: null,
          }
          return record
        }).pipe(Effect.orDie),

      find,

      findPending: (fingerprint) =>
        one(sql`SELECT ${sql.literal(columns)} FROM approvals
                WHERE gate = ${gate} AND fingerprint = ${fingerprint} AND status = 'pending'`),

      findApproved: (fingerprint, now) =>
        one(sql`SELECT ${sql.literal(columns)} FROM approvals
                WHERE gate = ${gate} AND fingerprint = ${fingerprint} AND status = 'approved' AND deadline > ${now}
                ORDER BY approved_at DESC LIMIT 1`),

      joined: (id, requestId, intentText, fingerprint) =>
        // Atomically refuse to rebind a pending approval's fingerprint/intent/request_id while
        // Gate is paused/fenced or the approval has an active Class 1 reservation in `pending_commits`.
        sql`UPDATE approvals SET request_id = ${requestId}, intent = ${intentText}, fingerprint = ${fingerprint}
            WHERE id = ${id} AND gate = ${gate} AND status = 'pending'
              AND NOT EXISTS (
                SELECT 1 FROM gate_meta WHERE id = 1 AND enforcement_mode IN ('reset_pending', 'fenced')
              )
              AND NOT EXISTS (
                SELECT 1 FROM pending_commits
                WHERE state IN ('prepared', 'staged_unpublished')
                  AND (
                    approval_id = ${id}
                    OR target_scope = ${`approval:${id}`}
                    OR (target_scope LIKE 'approvals:%' AND instr(',' || substr(target_scope, 11) || ',', ',' || ${id} || ',') > 0)
                    OR (
                      op_kind IN ('bundle_template.finish', 'bundle_activate.finish')
                      AND (
                        json_valid(payload_json) = 0
                        OR EXISTS (
                          SELECT 1 FROM json_each(payload_json, '$.replaces_approval_ids')
                          WHERE value = ${id}
                        )
                      )
                    )
                  )
              )`.pipe(Effect.asVoid, Effect.orDie),

      unusedApproval: (denyKey, since, until, excludeId) =>
        one(sql`SELECT ${sql.literal(columns)} FROM approvals
                WHERE gate = ${gate} AND deny_key = ${denyKey} AND id != ${excludeId} AND approved_at >= ${since} AND approved_at <= ${until}
                  AND status IN ('approved', 'expired') AND ended_by IS NULL
                ORDER BY approved_at DESC LIMIT 1`),

      personDenied: (denyKey, since, until, excludeId) =>
        one(sql`SELECT ${sql.literal(columns)} FROM approvals
                WHERE gate = ${gate} AND deny_key = ${denyKey} AND id != ${excludeId} AND created_at >= ${since} AND created_at <= ${until}
                  AND status = 'denied' AND denied_by_person = 1
                ORDER BY created_at DESC LIMIT 1`),

      pendingIds: (agentId) => pendingIds(agentId.toLowerCase()).pipe(Effect.map((rows) => rows.map((row) => row.id)), Effect.orDie),

      findDenied: (fingerprint, denyKey, now) =>
        one(sql`SELECT ${sql.literal(columns)} FROM approvals
                WHERE gate = ${gate} AND (fingerprint = ${fingerprint} OR deny_key = ${denyKey})
                  AND status = 'denied' AND denied_until > ${now}
                ORDER BY denied_until DESC LIMIT 1`),

      choose: (id, chosen) =>
        sql`UPDATE approvals SET chosen = ${
          chosen === null
            ? null
            : JSON.stringify({
                width: chosen.width,
                minutes: chosen.minutes,
                ...(chosen.uses === undefined ? {} : { uses: chosen.uses }),
                ...(chosen.audience === undefined ? {} : { audience: chosen.audience }),
                ...(chosen.prefix === undefined ? {} : { prefix: chosen.prefix }),
                ...(chosen.selected === undefined ? {} : { selected: chosen.selected }),
              })
        }
            WHERE id = ${id} AND gate = ${gate} AND status = 'pending'`.pipe(Effect.asVoid, Effect.orDie),

      recordDenial: (id, until, reason) =>
        sql`UPDATE approvals SET denied_until = ${until}, deny_reason = ${reason}, denied_by_person = 1
            WHERE id = ${id} AND gate = ${gate} AND status = 'denied'`.pipe(Effect.asVoid, Effect.orDie),

      listPending: many(
        sql`SELECT ${sql.literal(columns)} FROM approvals WHERE gate = ${gate} AND status = 'pending' ORDER BY created_at, rowid`,
      ),

      listApproved: (now) =>
        many(sql`SELECT ${sql.literal(columns)} FROM approvals
                 WHERE gate = ${gate} AND status = 'approved' AND deadline > ${now} ORDER BY approved_at, rowid`),

      listApprovedBefore: (at) =>
        many(sql`SELECT ${sql.literal(columns)} FROM approvals
                 WHERE gate = ${gate} AND status = 'approved' AND approved_at < ${at} AND deadline > ${at} ORDER BY approved_at, rowid`),

      listStanding: (now) =>
        many(sql`SELECT ${sql.literal(columns)} FROM approvals
                 WHERE gate = ${gate} AND status = 'denied' AND denied_until > ${now} ORDER BY denied_until, rowid`),

      markEnded: (id, reason) =>
        sql`UPDATE approvals SET ended_by = ${reason} WHERE id = ${id} AND gate = ${gate}`.pipe(Effect.asVoid, Effect.orDie),

      endDenial: (id, now) =>
        sql`UPDATE approvals SET denied_until = ${now}
            WHERE id = ${id} AND gate = ${gate} AND status = 'denied' AND denied_until > ${now}
            RETURNING id`.pipe(
          Effect.map((rows) => rows.length === 1),
          Effect.orDie,
        ),

      listRecent: (limit) =>
        many(sql`SELECT ${sql.literal(columns)} FROM approvals WHERE gate = ${gate}
                 ORDER BY created_at DESC, rowid DESC LIMIT ${limit}`),

      listByAgent: (agentId, status, instanceId, filter) =>
        many(sql`SELECT ${sql.literal(columns)} FROM approvals
                 WHERE gate = ${gate} AND agent_id = ${agentId.toLowerCase()} AND (${status} IS NULL OR status = ${status})
                   AND (${instanceId === undefined ? 1 : 0} = 1 OR instance_id IS ${instanceId ?? null})
                   AND (${filter?.since ?? null} IS NULL OR created_at >= ${filter?.since ?? null})
                   AND (${filter?.until ?? null} IS NULL OR created_at <= ${filter?.until ?? null})
                   AND (${filter?.before === undefined ? 1 : 0} = 1 OR created_at < ${filter?.before?.at ?? 0} OR (created_at = ${filter?.before?.at ?? 0} AND id < ${filter?.before?.id ?? ""}))
                 ORDER BY created_at DESC, id DESC LIMIT ${filter?.limit ?? 100}`),

      lastApproved: (agentId, subject, excludeId) =>
        one(sql`SELECT ${sql.literal(columns)} FROM approvals
                WHERE gate = ${gate} AND agent_id = ${agentId.toLowerCase()} AND subject = ${subject} AND id != ${excludeId}
                  AND approved_at IS NOT NULL
                ORDER BY approved_at DESC LIMIT 1`),

      askedBefore: (agentId, before) =>
        exists(sql`SELECT EXISTS (
                     SELECT 1 FROM approvals WHERE agent_id = ${agentId.toLowerCase()} AND created_at < ${before}
                   ) AS found`),

      overdue: (now) => ids(now).pipe(Effect.map((rows) => rows.map((row) => row.id)), Effect.orDie),

      apply: (id, event, signature) =>
        Effect.gen(function* () {
          const current = yield* find(id)
          if (Option.isNone(current)) return yield* new ApprovalNotFound({ id })
          const record = current.value
          const next = yield* Effect.fromResult(transition(record.state, event))
          const encoded = yield* encodeState(next)
          const approvedAt = next._tag === "Approved" ? next.approvedAt : null
          const updated = yield* sql`
            UPDATE approvals
            SET status = ${statusOf(next)},
                state = ${encoded},
                deadline = ${approvalDeadline(next) ?? null},
                approved_at = coalesce(${approvedAt}, approved_at),
                signed_by = coalesce(${signature?.signedBy ?? null}, signed_by),
                nonce = coalesce(${signature?.nonce ?? null}, nonce),
                grant_scope = coalesce(${signature?.grantScope ?? null}, grant_scope),
                signature = coalesce(${signature?.signature ?? null}, signature),
                signer_key = coalesce(${signature?.signerKey ?? null}, signer_key),
                intent = coalesce(${signature?.intentText ?? null}, intent)
            WHERE id = ${id} AND gate = ${gate} AND status = ${statusOf(record.state)}
            RETURNING id
          `.pipe(Effect.orDie)
          if (updated.length === 0) return yield* new ApprovalConflict({ id })
          const signed =
            signature === undefined
              ? { intentText: record.intentText, intent: record.intent }
              : { intentText: signature.intentText, intent: yield* Effect.orDie(Effect.fromResult(codecs.intent(signature.intentText))) }
          const applied: ApprovalRecordOf<I, G> = { ...record, ...signed, state: next, approvedAt: approvedAt ?? record.approvedAt }
          return applied
        }),
    }
    return store
  })

/** GitHub's approvals, with the query only its pages ask. */
/** Whether the person ever approved a request, of any gate, once or with a grant. */
export const approvedOnce = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const rows = yield* sql`SELECT EXISTS (SELECT 1 FROM approvals WHERE approved_at IS NOT NULL) AS found`
  return yield* Schema.decodeUnknownEffect(Schema.Tuple([Schema.Struct({ found: Schema.Number })]))(rows)
}).pipe(
  Effect.map(([row]) => row.found === 1),
  Effect.orDie,
)

export interface GithubApprovalStore extends ApprovalStoreOf<Intent, GrantScope> {
  /** Whether the person approved an approval other than `excludeId` with an action on `repo`. */
  approvedRepo(repo: string, excludeId: string): Effect.Effect<boolean>
}

/** GitHub's approvals (`makeApprovalStore` for the gate `github`). */
export class ApprovalStore extends Context.Service<ApprovalStore, GithubApprovalStore>()(
  "@scro/web/server/approvals/store/ApprovalStore",
) {
  static readonly layer = Layer.effect(
    ApprovalStore,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const store = yield* makeApprovalStore("github", { intent: parseIntent, state: Schema.fromJsonString(ApprovalState) })
      return ApprovalStore.of({
        ...store,
        approvedRepo: (repo, excludeId) =>
          sql`SELECT EXISTS (
                SELECT 1 FROM approvals, json_each(approvals.intent, '$.actions') AS action
                WHERE approvals.gate = 'github' AND approvals.approved_at IS NOT NULL AND approvals.id != ${excludeId}
                  AND json_extract(action.value, '$.targets.repo') = ${repo}
              ) AS found`.pipe(
            Effect.flatMap(Schema.decodeUnknownEffect(Schema.Tuple([Schema.Struct({ found: Schema.Number })]))),
            Effect.map(([row]) => row.found === 1),
            Effect.orDie,
          ),
      })
    }),
  )
}
