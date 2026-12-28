/**
 * The evidence of a proposal's edits (`PolicyPages.proposalEvidence`): what
 * the gate verified outside the policy, such as the account AWS STS gives a
 * key pair. The draft keeps it, the passkey signs it with the policy, and the
 * finish call gathers it again and refuses any difference, so a version never
 * rests on facts that changed since the person read them.
 */
import { canonicalJson, type GateTypes } from "@scro/core"
import { Effect, Option, Result, Schema } from "effect"
import type { ServedGate } from "../authorize/served-gate"
import type { DraftProposal, ProposalEvidence } from "./drafts"
import type { StoredProposalOf } from "./proposal-store"

/** The gate could not verify what the edits need. `message` says why, for the agent and the person. */
export class EvidenceRefused extends Schema.TaggedError<EvidenceRefused>()("EvidenceRefused", { message: Schema.String }) {}

/** The evidence of `edits` proposed by `agentId` over `inForce`, now; `undefined` for edits that need none. */
export const gatherEvidence = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  input: { readonly agentId: string; readonly inForce: T["policy"]; readonly edits: ReadonlyArray<T["edit"]> },
) => gate.policyPages.proposalEvidence?.(input) ?? Effect.succeed(undefined)

/** The proposal's edits at `chosen`, in order. */
export const chosenEdits = <P, E>(proposal: StoredProposalOf<P, E>, chosen: ReadonlyArray<number>): ReadonlyArray<E> =>
  chosen.flatMap((index) => {
    const edit = proposal.edits[index]
    return edit === undefined ? [] : [edit]
  })

const signedText = (evidence: ProposalEvidence | undefined): string | undefined =>
  evidence === undefined ? undefined : Result.getOrUndefined(canonicalJson(evidence.signed))

/**
 * Fails unless the evidence of the edits `signed` accepts, gathered now, is
 * the evidence the person signed. It reads the network, so it runs before the
 * transaction that stores the version, which rechecks the base itself.
 */
export const recheckEvidence = <T extends GateTypes, R>(gate: ServedGate<T, R>, inForce: T["policy"], signed: DraftProposal) =>
  Effect.gen(function* () {
    const found = yield* (yield* gate.proposals).find(signed.id)
    if (Option.isNone(found)) return yield* new EvidenceRefused({ message: "the proposal is gone" })
    const { agentId } = found.value
    const now = yield* gatherEvidence(gate, { agentId, inForce, edits: chosenEdits(found.value, signed.edits) })
    if (now === undefined && signed.evidence === undefined) return
    const text = signedText(now)
    if (text === undefined || text !== signedText(signed.evidence)) {
      return yield* new EvidenceRefused({
        message: "what scro verified changed since you opened this page. Open the proposal again to read what it changes now",
      })
    }
  })
