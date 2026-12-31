/**
 * The counts telemetry keeps in the gate's memory (`docs/design/telemetry.md`
 * §2, **New count**): each is one closed list's keys. `telemetry/service.ts`
 * adds them to the week's row every hour and at stop. A count nobody collects
 * is dropped, so nothing gathers while telemetry is off.
 */
import type { AgentRoute, ceremonyRefusals, proposalInputs, relayFailures, seamReads, textSizeKeys } from "@scro/core/telemetry"
import { Context, Effect, Layer, Option } from "effect"

/** One count's name and the keys it takes. A `string` key is checked against its closed list when the report is built. */
export interface UsageKeys {
  readonly agent_api: AgentRoute
  readonly cli_versions: string
  readonly ceremony_refusals: (typeof ceremonyRefusals)[number]
  readonly locks: string
  readonly proposals_by_input: (typeof proposalInputs)[number]
  readonly push_relay_failures: (typeof relayFailures)[number]
  readonly seam_failures: (typeof seamReads)[number]
  readonly store_choices: string
  readonly text_sizes: (typeof textSizeKeys)[number]
}
export type UsageName = keyof UsageKeys

/** Counts by name, then key. */
export type Tallies = Readonly<Record<string, Readonly<Record<string, number>>>>

/** `into` with `more` added; a key that comes to zero or less is left out. */
export const addTallies = (into: Tallies, more: Tallies): Tallies => {
  const out: Record<string, Record<string, number>> = {}
  for (const tallies of [into, more]) {
    for (const [name, keys] of Object.entries(tallies)) {
      const sums = (out[name] ??= {})
      for (const [key, n] of Object.entries(keys)) sums[key] = (sums[key] ?? 0) + n
    }
  }
  return Object.fromEntries(
    Object.entries(out)
      .map(([name, keys]) => [name, Object.fromEntries(Object.entries(keys).filter(([, n]) => n > 0))] as const)
      .filter(([, keys]) => Object.keys(keys).length > 0),
  )
}

/** More keys than any closed list has: a spoofed `user-agent` cannot fill memory. */
const maxKeys = 64

export class UsageCounts extends Context.Service<
  UsageCounts,
  {
    count<N extends UsageName>(name: N, key: UsageKeys[N]): Effect.Effect<void>
    /** Counts a signed-in session once a week, under the last text size it sent. */
    session(id: string, size: UsageKeys["text_sizes"]): Effect.Effect<void>
    /** The counts since the last take, and starts over from none. */
    readonly take: Effect.Effect<Tallies>
    /** Starts a new week's sessions, or drops everything when `on` turns false. */
    collect(on: boolean): Effect.Effect<void>
    readonly newWeek: Effect.Effect<void>
  }
>()("@scro/web/server/telemetry/usage/UsageCounts") {
  static readonly layer = Layer.sync(UsageCounts, () => {
    let on = false
    const tallies = new Map<string, Map<string, number>>()
    const sessions = new Map<string, UsageKeys["text_sizes"]>()
    const add = (name: UsageName, key: string, n: number) => {
      if (!on) return
      const keys = tallies.get(name) ?? new Map<string, number>()
      tallies.set(name, keys)
      const kept = keys.has(key) || keys.size < maxKeys ? key : "other"
      keys.set(kept, (keys.get(kept) ?? 0) + n)
    }
    return UsageCounts.of({
      count: (name, key) => Effect.sync(() => add(name, key, 1)),
      session: (id, size) =>
        Effect.sync(() => {
          const last = sessions.get(id)
          if (!on || last === size) return
          if (last !== undefined) add("text_sizes", last, -1)
          sessions.set(id, size)
          add("text_sizes", size, 1)
        }),
      take: Effect.sync(() => {
        const taken = Object.fromEntries([...tallies].map(([name, keys]) => [name, Object.fromEntries(keys)]))
        tallies.clear()
        return taken
      }),
      collect: (next) =>
        Effect.sync(() => {
          on = next
          if (on) return
          tallies.clear()
          sessions.clear()
        }),
      newWeek: Effect.sync(() => sessions.clear()),
    })
  })
}

/** Counts one use, when the running gate counts. */
export const countUsage = <N extends UsageName>(name: N, key: UsageKeys[N]): Effect.Effect<void> =>
  Effect.serviceOption(UsageCounts).pipe(Effect.flatMap(Option.match({ onNone: () => Effect.void, onSome: (counts) => counts.count(name, key) })))

/** Counts a signed-in session by its text size, when the running gate counts. */
export const countSession = (id: string, size: UsageKeys["text_sizes"]): Effect.Effect<void> =>
  Effect.serviceOption(UsageCounts).pipe(Effect.flatMap(Option.match({ onNone: () => Effect.void, onSome: (counts) => counts.session(id, size) })))
