import { Clock, Context, Effect, Layer, Option, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { randomBase64Url } from "../crypto"
import { canonicalPolicy } from "./store"
import { countUsage } from "../telemetry/usage"

/** A draft lives this long for the vault page to sign it. */
export const draftTtlMillis = 24 * 60 * 60 * 1000

/**
 * What a gate verified outside the policy for a proposal's edits
 * (`PolicyPages.proposalEvidence`): the `signed` record the passkey signs
 * with the policy, and the `lines` that say what the edits change in effect.
 */
export const ProposalEvidence = Schema.Struct({
  signed: Schema.Record(Schema.String, Schema.Json),
  lines: Schema.Array(Schema.String),
})
export type ProposalEvidence = typeof ProposalEvidence.Type

/** The proposal a draft applies: its id, the indexes of the edits the person accepted, and what its gate verified for them. */
export const DraftProposal = Schema.Struct({
  id: Schema.String,
  edits: Schema.Array(Schema.Int),
  all: Schema.Boolean,
  evidence: Schema.optionalKey(ProposalEvidence),
})
export type DraftProposal = typeof DraftProposal.Type

/** What the UI origin hands the vault page to sign, by id (`proxy/docs/vault-relay.md` §3). */
export interface PolicyDraft {
  /** base64url of 16 random bytes: a read capability for this draft only. */
  readonly id: string
  /** The gate whose policy the draft is. */
  readonly gate: string
  /** The version of that gate's policy the draft replaces, `null` before the first. */
  readonly base: number | null
  /** The policy's canonical JSON, which the vault page's begin reads with the gate's policy schema. */
  readonly policy: string
  readonly proposal: DraftProposal | null
}

const ChoiceRow = Schema.Array(Schema.Struct({ gate: Schema.String }))

const Row = Schema.Struct({
  id: Schema.String,
  gate: Schema.String,
  base: Schema.NullOr(Schema.Int),
  policy: Schema.String,
  proposal: Schema.NullOr(Schema.fromJsonString(DraftProposal)),
})

/** Policy drafts the UI origin stored for the vault page. The person's session made each; none applies on its own. */
export class PolicyDrafts extends Context.Service<
  PolicyDrafts,
  {
    /** Stores `policy`, any gate's, as canonical JSON. */
    create(draft: Omit<PolicyDraft, "id" | "policy"> & { readonly policy: unknown; readonly storeChoice?: true }): Effect.Effect<string>
    /** The draft, or none when it is unknown or older than `draftTtlMillis`. */
    find(id: string): Effect.Effect<Option.Option<PolicyDraft>>
    /** Drops a draft the person signed. */
    signed(id: string): Effect.Effect<void>
  }
>()("@scro/web/server/policy/drafts/PolicyDrafts") {
  static readonly layer = Layer.effect(
    PolicyDrafts,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const findRow = SqlSchema.findOneOption({
        Request: Schema.Struct({ id: Schema.String, now: Schema.Number }),
        Result: Row,
        execute: ({ id, now }) => sql`SELECT id, gate, base, policy, proposal FROM policy_drafts WHERE id = ${id} AND expires_at > ${now}`,
      })
      return PolicyDrafts.of({
        create: (draft) =>
          Effect.gen(function* () {
            const id = yield* randomBase64Url(16)
            const now = yield* Clock.currentTimeMillis
            yield* sql`DELETE FROM policy_drafts WHERE expires_at <= ${now}`
            yield* sql`INSERT INTO policy_drafts ${sql.insert({
              id,
              gate: draft.gate,
              base: draft.base,
              policy: yield* canonicalPolicy(draft.policy),
              proposal: draft.proposal === null ? null : JSON.stringify(draft.proposal),
              created_at: now,
              expires_at: now + draftTtlMillis,
              store_choice: draft.storeChoice === true ? 1 : 0,
            })}`
            return id
          }).pipe(Effect.orDie),
        find: (id) =>
          Clock.currentTimeMillis.pipe(
            Effect.flatMap((now) => findRow({ id, now })),
            Effect.map(Option.map((row): PolicyDraft => ({ id: row.id, gate: row.gate, base: row.base, policy: row.policy, proposal: row.proposal }))),
            Effect.orDie,
          ),
        signed: (id) =>
          Effect.gen(function* () {
            const choices = yield* sql`SELECT gate FROM policy_drafts WHERE id = ${id} AND store_choice = 1`.pipe(
              Effect.flatMap(Schema.decodeUnknownEffect(ChoiceRow)),
            )
            yield* sql`DELETE FROM policy_drafts WHERE id = ${id}`
            for (const choice of choices) yield* countUsage("store_choices", choice.gate)
          }).pipe(Effect.orDie),
      })
    }),
  )
}
