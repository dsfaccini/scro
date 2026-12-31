import { canonicalJson, type ProposalState } from "@scro/core"
import { Policy, type PolicyEdit, ProposalChange } from "@scro/core/github"
import { Context, Effect, Layer, Option, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { canonicalPolicy, stripLegacyNoneGrantCaps } from "./store"

/** One gate's proposal, over its policy `P` and edit `E`. */
export interface StoredProposalOf<P, E> {
  readonly id: string
  readonly agentId: string
  /** Proxy-verified immutable instance identity under `agentId`, if any. */
  readonly instanceId: string | null
  /** Agent-written, invisible characters stripped. */
  readonly reason: string
  readonly edits: ReadonlyArray<E>
  /** The edits applied to the policy version in `state.base`. */
  readonly policy: P
  readonly state: ProposalState
}

/** A GitHub proposal. */
export type StoredProposal = StoredProposalOf<Policy, PolicyEdit>

const ProposalRow = Schema.Struct({
  id: Schema.String,
  agent_id: Schema.String,
  instance_id: Schema.NullOr(Schema.String),
  reason: Schema.String,
  edits: Schema.String,
  policy: Schema.String,
  base: Schema.NullOr(Schema.Int),
  status: Schema.Literals(["open", "applied", "rejected", "withdrawn"]),
  version: Schema.NullOr(Schema.Int),
  created_at: Schema.Int,
  closed_at: Schema.NullOr(Schema.Int),
  reject_reason: Schema.NullOr(Schema.String),
  applied_edits: Schema.NullOr(Schema.fromJsonString(Schema.Array(Schema.Int))),
})

const stateOf = (row: typeof ProposalRow.Type): ProposalState => {
  const createdAt = row.created_at
  const closedAt = row.closed_at ?? createdAt
  switch (row.status) {
    case "open":
      return { _tag: "Open", createdAt, base: row.base }
    case "applied":
      return {
        _tag: "Applied",
        createdAt,
        appliedAt: closedAt,
        version: row.version ?? 0,
        ...(row.applied_edits === null ? {} : { edits: row.applied_edits }),
      }
    case "rejected":
      return {
        _tag: "Rejected",
        createdAt,
        rejectedAt: closedAt,
        ...(row.reject_reason === null ? {} : { reason: row.reject_reason }),
      }
    case "withdrawn":
      return {
        _tag: "Withdrawn",
        createdAt,
        withdrawnAt: closedAt,
      }
  }
}

const Count = Schema.Struct({ n: Schema.Int })

/** One gate's proposals. Writers run inside the caller's transaction. */
export interface ProposalStoreOf<P, E> {
  insert(proposal: StoredProposalOf<P, E>): Effect.Effect<void>
  /** The proposal with this id, when it is this gate's. */
  find(id: string): Effect.Effect<Option.Option<StoredProposalOf<P, E>>>
  /** The newest proposals first. */
  readonly list: Effect.Effect<ReadonlyArray<StoredProposalOf<P, E>>>
  /** One agent's proposals, newest first; when `instanceId` is provided, scoped to that instance (or `null` for non-instance tokens). */
  listByAgent(agentId: string, instanceId?: string | null): Effect.Effect<ReadonlyArray<StoredProposalOf<P, E>>>
  /** One agent's open proposals on every gate: its limits count them all (C74). */
  countOpen(agentId: string): Effect.Effect<number>
  /** The proposals one agent made after `since` on every gate. */
  countSince(agentId: string, since: number): Effect.Effect<number>
  /** Atomically transitions an open proposal to `state` (and stores `policy`). Returns `false` if no longer open. */
  update(id: string, state: ProposalState, policy: P): Effect.Effect<boolean>
}

/**
 * The proposals of gate `gate`, read with the gate's policy and edits
 * schemas (JSON). Each names a policy version of its own gate.
 */
export const makeProposalStore = <P, E>(
  gate: string,
  codecs: { readonly policy: Schema.Codec<P, string>; readonly edits: Schema.Codec<ReadonlyArray<E>, string> },
  decodeRawPolicy: (raw: string) => string = (raw) => raw,
) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient

    const toProposal = (row: typeof ProposalRow.Type) =>
      Effect.gen(function* () {
        const proposal: StoredProposalOf<P, E> = {
          id: row.id,
          agentId: row.agent_id.toLowerCase(),
          instanceId: row.instance_id,
          reason: row.reason,
          edits: yield* Schema.decodeEffect(codecs.edits)(row.edits),
          policy: yield* Schema.decodeEffect(codecs.policy)(decodeRawPolicy(row.policy)),
          state: stateOf(row),
        }
        return proposal
      }).pipe(Effect.orDie)

    const columns = (state: ProposalState) => {
      switch (state._tag) {
        case "Open":
          return { status: "open", base: state.base, version: null, closed_at: null, reject_reason: null, applied_edits: null }
        case "Applied":
          return {
            status: "applied",
            version: state.version,
            closed_at: state.appliedAt,
            reject_reason: null,
            applied_edits: state.edits === undefined ? null : JSON.stringify(state.edits),
          }
        case "Rejected":
          return {
            status: "rejected",
            version: null,
            closed_at: state.rejectedAt,
            reject_reason: state.reason ?? null,
            applied_edits: null,
          }
        case "Withdrawn":
          return {
            status: "withdrawn",
            version: null,
            closed_at: state.withdrawnAt,
            reject_reason: null,
            applied_edits: null,
          }
      }
    }

    const insert = (proposal: StoredProposalOf<P, E>) =>
      Effect.gen(function* () {
        yield* sql`INSERT INTO proposals ${sql.insert({
          id: proposal.id,
          gate,
          agent_id: proposal.agentId.toLowerCase(),
          instance_id: proposal.instanceId,
          reason: proposal.reason,
          edits: yield* Effect.fromResult(canonicalJson(proposal.edits)),
          policy: yield* canonicalPolicy(proposal.policy),
          base: proposal.state._tag === "Open" ? proposal.state.base : null,
          created_at: proposal.state.createdAt,
          ...columns(proposal.state),
        })}`
      }).pipe(Effect.orDie)

    const findRow = SqlSchema.findOneOption({
      Request: Schema.String,
      Result: ProposalRow,
      execute: (id) => sql`SELECT * FROM proposals WHERE id = ${id} AND gate = ${gate}`,
    })
    const find = (id: string) =>
      findRow(id).pipe(
        Effect.orDie,
        Effect.flatMap(Option.match({ onNone: () => Effect.succeedNone, onSome: (row) => Effect.asSome(toProposal(row)) })),
      )

    const list = SqlSchema.findAll({
      Request: Schema.Void,
      Result: ProposalRow,
      execute: () => sql`SELECT * FROM proposals WHERE gate = ${gate} ORDER BY created_at DESC, rowid DESC LIMIT 200`,
    })().pipe(Effect.orDie, Effect.flatMap((rows) => Effect.forEach(rows, toProposal)))

    const byAgent = SqlSchema.findAll({
      Request: Schema.String,
      Result: ProposalRow,
      execute: (agentId) =>
        sql`SELECT * FROM proposals WHERE gate = ${gate} AND agent_id = ${agentId} ORDER BY created_at DESC, rowid DESC LIMIT 100`,
    })
    const byAgentAndInstance = SqlSchema.findAll({
      Request: Schema.Struct({ agentId: Schema.String, instanceId: Schema.NullOr(Schema.String) }),
      Result: ProposalRow,
      execute: ({ agentId, instanceId }) =>
        sql`SELECT * FROM proposals WHERE gate = ${gate} AND agent_id = ${agentId} AND instance_id IS ${instanceId} ORDER BY created_at DESC, rowid DESC LIMIT 100`,
    })
    const listByAgent = (agentId: string, instanceId?: string | null) =>
      (instanceId === undefined
        ? byAgent(agentId.toLowerCase())
        : byAgentAndInstance({ agentId: agentId.toLowerCase(), instanceId })
      ).pipe(
        Effect.orDie,
        Effect.flatMap((rows) => Effect.forEach(rows, toProposal)),
      )

    const openCount = SqlSchema.findOne({
      Request: Schema.String,
      Result: Count,
      execute: (agentId) => sql`SELECT count(*) AS n FROM proposals WHERE agent_id = ${agentId} AND status = 'open'`,
    })
    const countOpen = (agentId: string) =>
      openCount(agentId.toLowerCase()).pipe(
        Effect.map(({ n }) => n),
        Effect.orDie,
      )

    const sinceCount = SqlSchema.findOne({
      Request: Schema.Struct({ agentId: Schema.String, since: Schema.Number }),
      Result: Count,
      execute: ({ agentId, since }) =>
        sql`SELECT count(*) AS n FROM proposals WHERE agent_id = ${agentId} AND created_at > ${since}`,
    })
    const countSince = (agentId: string, since: number) =>
      sinceCount({ agentId: agentId.toLowerCase(), since }).pipe(
        Effect.map(({ n }) => n),
        Effect.orDie,
      )

    const update = (id: string, state: ProposalState, policy: P) =>
      Effect.gen(function* () {
        const rows = yield* sql`UPDATE proposals SET ${sql.update({ ...columns(state), policy: yield* canonicalPolicy(policy) })}
                   WHERE id = ${id} AND gate = ${gate} AND status = 'open'
                   RETURNING id`
        return rows.length > 0
      }).pipe(Effect.orDie)

    const store: ProposalStoreOf<P, E> = { insert, find, list, listByAgent, countOpen, countSince, update }
    return store
  })

/** GitHub's proposals (`makeProposalStore` for the gate `github`). */
export class ProposalStore extends Context.Service<ProposalStore, ProposalStoreOf<Policy, PolicyEdit>>()(
  "@scro/web/server/policy/proposal-store/ProposalStore",
) {
  static readonly layer = Layer.effect(
    ProposalStore,
    makeProposalStore(
      "github",
      { policy: Schema.fromJsonString(Policy), edits: Schema.fromJsonString(ProposalChange) },
      stripLegacyNoneGrantCaps,
    ),
  )
}
