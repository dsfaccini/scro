/**
 * A yes inside a wider yes (in-force-now §4.2, C243). A new grant ends every
 * yes of the same agent that it contains, in the transaction that stores it:
 * the agent's grants whose every request it covers, and its approved
 * requests not sent yet that it lets through. Each ends for `replaced`, so
 * one agent never holds two rows on the Now page where one is inside the
 * other. It ends a contained yes that would have lasted longer too, which
 * fails closed: one more ask later at worst. The vault page names each
 * before the tap ("Replaces"); `replaceContained` in `approvals.ts` ends them.
 */
import { contextLine, type ContextLine, type GateTypes, type GrantOf, grantExpiresAt } from "@scro/core"
import { Effect } from "effect"
import type { ApprovalRecordOf, ServedGate } from "../authorize/served-gate"
import { utc } from "../notify/lock-alerts"
import type { LiveGrantOf } from "./grant-store"

/** What a yes the person signs would replace: the agent's grants and approved requests it contains. */
export interface Contained<T extends GateTypes> {
  readonly grants: ReadonlyArray<LiveGrantOf<T["grantScope"]>>
  readonly once: ReadonlyArray<ApprovalRecordOf<T["intent"], T["grantScope"]>>
}

/** The yeses `grant` overlaps (or contains, on gates without `grantOverlaps`), excluding the approval it comes from and itself. */
export const containedYeses = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  input: {
    readonly grant: GrantOf<T["grantScope"]>
    readonly policy: T["policy"]
    readonly approvalId: string
    readonly now: number
  },
) =>
  Effect.gen(function* () {
    const { grant, now } = input
    const overlaps = gate.pages.grantOverlaps ?? gate.pages.grantContains
    const grants = (yield* (yield* gate.grants).live(now)).filter(
      (live) => live.grant.id !== grant.id && overlaps(grant.scope, live.grant.scope),
    )
    const once = (yield* (yield* gate.approvals).listApproved(now)).filter(
      (record) =>
        record.id !== input.approvalId &&
        record.agentId.toLowerCase() === grant.scope.agentId.toLowerCase() &&
        gate.pages.letsThrough(input.policy, record.intent, [grant], now),
    )
    const contained: Contained<T> = { grants, once }
    return contained
  })

/** What the request of `record` does, after "may", in the gate's words, else its summary. */
export const requestReachOf = <T extends GateTypes, R>(gate: ServedGate<T, R>, record: ApprovalRecordOf<T["intent"], T["grantScope"]>) =>
  gate.pages.requestReach(record.intent) ?? `send ${gate.module.intentSummary(record.intent)}`

/** The vault page's "Replaces" lines for what a yes would replace, at most `room`. */
export const replacesLines = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  contained: Contained<T>,
  room: number,
): ReadonlyArray<ContextLine> =>
  [
    ...contained.grants.map(({ grant }) =>
      contextLine("Replaces", `${grant.scope.agentId.toLowerCase()} may ${gate.pages.grantReach(grant.scope)} until ${utc(grantExpiresAt(grant))}`, "info"),
    ),
    ...contained.once.map((record) => contextLine("Replaces", `${record.agentId} may ${requestReachOf(gate, record)}, once`, "info")),
  ].slice(0, Math.max(0, room))

/**
 * A yes and a no (in-force-now §4.3): the agent's denies that stand for an
 * hour whose request `grant` would let through. A deny is checked before
 * any yes (`ask` in `flow.ts`), so each stays; the vault page says so
 * before the tap ("Stays denied until …").
 */
export const staysDenied = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  input: { readonly grant: GrantOf<T["grantScope"]>; readonly policy: T["policy"]; readonly now: number },
) =>
  Effect.gen(function* () {
    const { grant, now } = input
    // Standing denies are machine-wide (matched before any grant in flow.ts),
    // so check them against a machine-wide view of the grant scope.
    const machineGrant: GrantOf<T["grantScope"]> =
      grant.scope.groupId === undefined
        ? grant
        : { ...grant, scope: { ...grant.scope, groupId: undefined } }
    return (yield* (yield* gate.approvals).listStanding(now)).filter(
      (record) =>
        record.agentId.toLowerCase() === grant.scope.agentId.toLowerCase() &&
        gate.pages.letsThrough(input.policy, record.intent, [machineGrant], now),
    )
  })

/** The vault page's "Stays denied" lines, at most `room`. */
export const staysDeniedLines = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  denies: ReadonlyArray<ApprovalRecordOf<T["intent"], T["grantScope"]>>,
  room: number,
): ReadonlyArray<ContextLine> =>
  denies
    .map((record) =>
      contextLine(
        record.deniedUntil === null ? "Stays denied" : `Stays denied until ${utc(record.deniedUntil)}`,
        `${record.agentId}'s ${requestReachOf(gate, record)}`,
        "info",
      ),
    )
    .slice(0, Math.max(0, room))
