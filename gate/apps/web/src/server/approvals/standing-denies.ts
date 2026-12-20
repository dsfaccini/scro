/**
 * A deny wins over a policy change (C273). A deny the person made to stand
 * for an hour holds against a policy version that would allow its request:
 * such a version cannot be signed while the deny holds. The policy review
 * lists each, with Ask me again, which ends it (`askAgain`); once none is left,
 * signing works. The authorizer reads a standing deny before the policy's
 * allow too (`decideOnce` in `flow.ts`), so a request under one stays denied
 * until the deny ends or is lifted, whatever version is in force.
 */
import type { GateTypes } from "@scro/core"
import { Clock, Effect } from "effect"
import type { StandingDeny } from "../../lib/api"
import type { ServedGate } from "../authorize/served-gate"
import { ApiError } from "../http"
import { vaultError } from "../vault/http"
import { requestReachOf } from "./replace"

/** The standing denies whose request `policy` would let through, oldest end first. */
export const standingDeniesAgainst = <T extends GateTypes, R>(gate: ServedGate<T, R>, policy: T["policy"]) =>
  Effect.gen(function* () {
    const now = yield* Clock.currentTimeMillis
    return (yield* (yield* gate.approvals).listStanding(now))
      .filter((record) => gate.pages.letsThrough(policy, record.intent, [], now))
      .map(
        (record): StandingDeny => ({
          approvalId: record.id,
          agentId: record.agentId,
          reach: requestReachOf(gate, record),
          until: record.deniedUntil ?? now,
        }),
      )
  })

const heldMessage = (denies: ReadonlyArray<StandingDeny>) =>
  `This version would let through ${denies.length === 1 ? "a request" : `${denies.length} requests`} you denied for an hour: ${denies
    .map((d) => `${d.agentId}'s ${d.reach}`)
    .join("; ")}. A deny wins over a policy change: tap Ask me again on ${denies.length === 1 ? "it" : "each"} in the review, then sign.`

/** Refuses a draft of `policy` while a standing deny holds against it (the gate app's routes). */
export const refuseHeldDraft = <T extends GateTypes, R>(gate: ServedGate<T, R>, policy: T["policy"]) =>
  Effect.gen(function* () {
    const held = yield* standingDeniesAgainst(gate, policy)
    if (held.length > 0) return yield* new ApiError({ status: 409, message: heldMessage(held) })
  })

/** Refuses to sign `policy` while a standing deny holds against it (the vault page). */
export const refuseHeldVersion = <T extends GateTypes, R>(gate: ServedGate<T, R>, policy: T["policy"]) =>
  Effect.gen(function* () {
    const held = yield* standingDeniesAgainst(gate, policy)
    if (held.length > 0) return yield* vaultError("standing_deny", heldMessage(held))
  })
