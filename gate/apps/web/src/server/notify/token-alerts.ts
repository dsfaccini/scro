/**
 * Expiry alerts (C179): the gate process polls the token expiry read every
 * minute and notifies every device when a capability token reaches one of its
 * alerts, with a link to that token's Renew on the vault page.
 * `nextTokenAlerts` decides from one poll with no I/O; `tokenAlertPoller`
 * polls and sends.
 */
import { Clock, Effect, Layer, Option, Ref, Result, Schedule } from "effect"
import { waitingId } from "../../lib/waiting-api"
import { WebConfig } from "../config"
import { ProxyReads } from "../proxy-reads"
import type { TokenExpiry } from "../proxy-token-expiries"
import { pollEvery, utc } from "./lock-alerts"
import { type Notice, Notifier } from "./notifier"

/** What the alerts remember between polls, in this process only. */
export interface TokenAlertMemory {
  /** Whether a read has succeeded since the gate process started. */
  readonly started: boolean
  /**
   * Per token id: the expiry and alerts last read, and the shortest alert,
   * in seconds, already sent or already passed when they were read.
   */
  readonly tokens: ReadonlyMap<string, { readonly read: string; readonly handled: number | null }>
}

export const initialTokenMemory: TokenAlertMemory = { started: false, tokens: new Map() }

/** A notice before the poller adds its link, the token's Renew. */
export type TokenAlert = Omit<Notice, "url" | "kind"> & { readonly tokenId: string }

export interface TokenAlertStep {
  readonly alerts: ReadonlyArray<TokenAlert>
  readonly memory: TokenAlertMemory
}

/** `45 min`, `4 h`, `3 d`: the time left, rounded as a person says it. */
const timeLeft = (millis: number) => {
  const minutes = Math.max(1, Math.ceil(millis / 60_000))
  if (minutes < 120) return `${minutes} min`
  const hours = Math.round(minutes / 60)
  return hours < 48 ? `${hours} h` : `${Math.round(hours / 24)} d`
}

const alertFor = (token: TokenExpiry, end: number, now: number, stage: number): TokenAlert => ({
  tokenId: token.id,
  waits: [waitingId.token(token, stage)],
  title: `The token ${token.label === "" ? "" : `"${token.label}" `}for ${token.agent_id} expires in ${timeLeft(end - now)}`,
  body: `At ${utc(end)}. Renew it on the vault page.`,
})

/**
 * The alerts one poll sends, and the memory after it. `poll` is the decoded
 * token list, or `None` for a failed poll, a locked vault included; `now` is
 * in milliseconds. A token whose time reached an alert notifies once, for the
 * shortest alert it reached. An expiry or alerts read for the first time
 * since the gate's first read, after a mint, a renewal or an edit of the
 * alerts, notify nothing for an alert already passed then, so a renewal to a
 * lifetime shorter than an alert is not announced. At the gate's first read
 * each token's reached alert notifies, so a restart may repeat one.
 */
export const nextTokenAlerts = (memory: TokenAlertMemory, poll: Option.Option<ReadonlyArray<TokenExpiry>>, now: number): TokenAlertStep => {
  if (Option.isNone(poll)) return { alerts: [], memory }
  const alerts: Array<TokenAlert> = []
  const tokens = new Map<string, { readonly read: string; readonly handled: number | null }>()
  for (const token of poll.value) {
    const end = Date.parse(token.expires_at)
    const reached = end > now ? token.alerts_s.filter((s) => s * 1000 >= end - now) : []
    const due = reached.length === 0 ? null : Math.min(...reached)
    const read = `${token.expires_at} ${token.alerts_s.join(",")}`
    const last = memory.tokens.get(token.id)
    const known = last !== undefined && last.read === read
    const fresh = known ? due !== null && (last.handled === null || due < last.handled) : !memory.started && due !== null
    if (fresh && due !== null) alerts.push(alertFor(token, end, now, due))
    tokens.set(token.id, { read, handled: known && !fresh ? last.handled : due })
  }
  return { alerts, memory: { started: true, tokens } }
}

/**
 * The vault page's link to token id's Renew (`proxy/docs/testdata/link_fragments.json`),
 * or the UI origin when no vault page is set.
 */
export const renewLink = (vaultOrigin: string | undefined, uiOrigin: string, tokenId: string) =>
  vaultOrigin === undefined ? uiOrigin : `${vaultOrigin}/#renew=${tokenId}`

/**
 * Production only: polls the token expiry read every minute, from the gate's
 * start, and sends each alert to every device. The memory lives in this
 * process, so a restart may repeat one notice per token.
 */
export const tokenAlertPoller = Layer.effectDiscard(
  Effect.gen(function* () {
    const reads = yield* ProxyReads
    const notifier = yield* Notifier
    const config = yield* WebConfig
    const memory = yield* Ref.make(initialTokenMemory)
    const poll = Effect.gen(function* () {
      const read = Result.getSuccess(yield* reads.tokens.fresh)
      const step = nextTokenAlerts(yield* Ref.get(memory), read, yield* Clock.currentTimeMillis)
      yield* Ref.set(memory, step.memory)
      yield* Effect.forEach(
        step.alerts,
        ({ tokenId, ...notice }) => notifier.notify({ ...notice, kind: "token", url: renewLink(config.vault?.origin, config.origin, tokenId) }),
        { discard: true },
      )
    })
    yield* Effect.forkScoped(poll.pipe(Effect.repeat(Schedule.spaced(pollEvery))))
  }),
)
