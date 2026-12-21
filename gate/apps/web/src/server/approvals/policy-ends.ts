/**
 * A yes and the policy (in-force-now §4.4, C246). A policy version ends each
 * yes it makes pointless or no longer permits, judged on the request the yes
 * was made for (`pages.policyEnds`): a grant or an approved request not sent
 * yet ends as `policy` when the version allows that request, and as
 * `forbidden` when it denies it or caps the grant below its time or uses.
 * The vault page names each before the tap; `storePolicyVersion` ends them
 * in the transaction that stores the version. A deny that stands for an
 * hour never ends here: it holds the version back (`standing-denies.ts`).
 */
import { contextLine, type ContextLine, type GateTypes, grantExpiresAt } from "@scro/core"
import { Effect, Option } from "effect"
import { Audit } from "../audit"
import type { ApprovalRecordOf, ServedGate } from "../authorize/served-gate"
import { utc } from "../notify/lock-alerts"
import { endApproved } from "./approvals"
import type { LiveGrantOf } from "./grant-store"
import { requestReachOf } from "./replace"

type Reason = "policy" | "forbidden"

/** What a policy version would end. */
export interface PolicyEnds<T extends GateTypes> {
  readonly grants: ReadonlyArray<{ readonly yes: LiveGrantOf<T["grantScope"]>; readonly reason: Reason }>
  readonly once: ReadonlyArray<{ readonly record: ApprovalRecordOf<T["intent"], T["grantScope"]>; readonly reason: Reason }>
}

/** The yeses of every agent that `policy` would end at `now`. */
export const policyEnds = <T extends GateTypes, R>(gate: ServedGate<T, R>, input: { readonly policy: T["policy"]; readonly now: number }) =>
  Effect.gen(function* () {
    const { policy, now } = input
    const approvals = yield* gate.approvals
    const grants: Array<PolicyEnds<T>["grants"][number]> = []
    for (const yes of yield* (yield* gate.grants).live(now)) {
      const madeFor = yield* approvals.find(yes.approvalId)
      if (Option.isNone(madeFor)) continue
      const reason = gate.pages.policyEnds(policy, madeFor.value.intent, yes.grant, now)
      if (reason !== null) grants.push({ yes, reason })
    }
    const once = (yield* approvals.listApproved(now)).flatMap((record) => {
      const reason = gate.pages.policyEnds(policy, record.intent, null, now)
      return reason === null ? [] : [{ record, reason }]
    })
    const ends: PolicyEnds<T> = { grants, once }
    return ends
  })

const endsLabel: Record<Reason, string> = {
  policy: "Ends, because the policy then decides it",
  forbidden: "Ends, because the policy no longer permits it",
}

/** The vault page's lines for what a policy version would end, at most `room`. */
export const policyEndsLines = <T extends GateTypes, R>(gate: ServedGate<T, R>, ends: PolicyEnds<T>, room: number): ReadonlyArray<ContextLine> =>
  [
    ...ends.grants.map(({ yes: { grant }, reason }) =>
      contextLine(endsLabel[reason], `${grant.scope.agentId.toLowerCase()} may ${gate.pages.grantReach(grant.scope)} until ${utc(grantExpiresAt(grant))}`, "info"),
    ),
    ...ends.once.map(({ record, reason }) => contextLine(endsLabel[reason], `${record.agentId} may ${requestReachOf(gate, record)}, once`, "info")),
  ].slice(0, Math.max(0, room))

/**
 * Ends what `policyEnds` found for `version`, each audited with the version,
 * inside the caller's transaction.
 */
export const endForPolicy = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  ends: PolicyEnds<T>,
  input: { readonly version: number; readonly now: number },
) =>
  Effect.gen(function* () {
    const audit = yield* Audit
    const grants = yield* gate.grants
    for (const { yes, reason } of ends.grants) {
      if (Option.isNone(yield* grants.revoke(yes.grant.id, input.now, reason))) continue
      yield* audit.record({
        kind: "grant.revoke",
        gate: gate.module.id,
        agentId: yes.grant.scope.agentId.toLowerCase(),
        grantId: yes.grant.id,
        data: { reason, version: input.version },
      })
    }
    for (const { record, reason } of ends.once) yield* endApproved(gate, record, reason, null)
  })
