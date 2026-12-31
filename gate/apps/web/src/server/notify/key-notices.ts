/**
 * Key notices (`docs/design/key-onboarding.md` §4.5, §6.4): the gate process
 * polls the notice read every 3 s, since the person waits at the computer
 * for the phone, and notifies every device of each new credential offer and
 * credential request, with a link to it on the vault page. An agent notifies
 * at most once a `noticeWindowMillis`: an item held back
 * goes out, on its own, at a poll once its agent's window is over, if the
 * read still lists it. A passkey offer, which no agent sends, notifies as
 * its own kind with no window: the proxy process holds one offer at a time,
 * for 10 minutes unless the person adds it or the vault locks. `nextKeyNotices` decides from one poll with no I/O;
 * `keyNoticePoller` polls through `ProxyReads`, whose latest answer the
 * waiting list in every push names, so a device closes the key notices of
 * items that no longer wait (C263).
 */
import { offerNoun, withArticle } from "@scro/core"
import { Clock, Duration, Effect, Layer, Option, Ref, Schedule } from "effect"
import { WebConfig } from "../config"
import type { NoticeKind } from "../../lib/approval-api"
import { batchPreset, type KeyNotice, type ProxyNotice } from "../proxy-notices"
import { listedNotices, ProxyReads } from "../proxy-reads"
import { noticeWindowMillis } from "./approval-notices"
import { waitingId } from "../../lib/waiting-api"
import { type Notice, Notifier } from "./notifier"

export const keyNoticePollEvery = Duration.seconds(3)

/** What the key notices remember between polls, in this process only. */
export interface KeyNoticeMemory {
  /** The ids of the listed items already announced. An item the read no longer lists is forgotten. */
  readonly announced: ReadonlySet<string>
  /** When each agent last notified, in milliseconds. */
  readonly lastSent: ReadonlyMap<string, number>
}

export const initialKeyNoticeMemory: KeyNoticeMemory = { announced: new Set(), lastSent: new Map() }

/** A key notice before the poller adds its link. */
export type KeyNoticeAlert = Omit<Notice, "url" | "kind"> & { readonly item: ProxyNotice }

export interface KeyNoticeStep {
  readonly notices: ReadonlyArray<KeyNoticeAlert>
  readonly memory: KeyNoticeMemory
}

/** The sender a notice names: the token label, else the agent id. */
const sender = (item: KeyNotice) => (item.token_label === "" ? item.agent_id : item.token_label)

/**
 * A notice's texts: the preset's title, the sender and, for an offer, its
 * code, which tells it apart from another; nothing an agent wrote, so no
 * passkey offer's name.
 */
export const keyNoticeText = (item: ProxyNotice): Pick<Notice, "title" | "body"> => {
  switch (item.kind) {
    case "credential_offer": {
      const batch = item.preset === batchPreset
      const noun = offerNoun({ title: item.title, batch })
      return {
        title: `${noun.charAt(0).toUpperCase()}${noun.slice(1)} from ${sender(item)} ${batch ? "wait" : "waits"}`,
        body: `Code ${item.code}. Store ${batch ? "them" : "it"} on the vault page.`,
      }
    }
    case "credential_request":
      if ("add" in item) {
        if (item.add === 0) {
          return {
            title: `${sender(item)} asks to release ${item.remove === 1 ? "a credential" : `${item.remove} credentials`}`,
            body: "Review it on the vault page.",
          }
        }
        const parts: Array<string> = []
        if (item.add > 0) parts.push(`Add ${item.add}`)
        if (item.remove > 0) parts.push(`remove ${item.remove}`)
        const summary = parts.join(", ") || "Change credentials"
        return { title: `${sender(item)} asks to change its credentials`, body: `${summary} on the vault page.` }
      }
      if (item.rules === true) {
        return { title: `${sender(item)} asks to change its ${item.title} key's rules`, body: "Review the rules on the vault page." }
      }
      if (item.delete === true) {
        return { title: `${sender(item)} asks to delete ${withArticle(item.title)} key`, body: "Review it on the vault page." }
      }
      return item.names === true
        ? { title: `${sender(item)} asks to rename its ${item.title} key's names`, body: "Review the names on the vault page." }
        : { title: `${sender(item)} asks for ${withArticle(item.title)} key`, body: "Add it on the vault page." }
    case "passkey_offer":
      return { title: "A passkey offer waits", body: `Code ${item.code}. Add it on the vault page if the offer printed this code.` }
    case "machine_offer":
      return { title: "A machine enrollment waits", body: `Code ${item.code}. Review it on the vault page if scro setup printed this code.` }
  }
}

/** The kind a device mutes it by. */
export const keyNoticeKind = (item: ProxyNotice): NoticeKind =>
  item.kind === "passkey_offer" ? "passkey_offer" : item.kind === "machine_offer" ? "token" : "key"

const waitsOf = (item: ProxyNotice) => {
  switch (item.kind) {
    case "credential_offer":
      return waitingId.offer(item.id)
    case "credential_request":
      return waitingId.request(item.id)
    case "passkey_offer":
      return waitingId.passkeyOffer(item.id)
    case "machine_offer":
      return waitingId.machineOffer(item.id)
  }
}

/**
 * The notices one poll sends, and the memory after it. `poll` is the decoded
 * list, or `None` for a failed poll; `now` is in milliseconds. Each listed
 * item not yet announced notifies once, at most one per agent per window,
 * the earliest listed first. A failed poll sends nothing and keeps the
 * memory. At the gate's start every listed item is new, so a restart may
 * repeat a notice.
 */
export const nextKeyNotices = (memory: KeyNoticeMemory, poll: Option.Option<ReadonlyArray<ProxyNotice>>, now: number): KeyNoticeStep => {
  if (Option.isNone(poll)) return { notices: [], memory }
  const listed = new Set(poll.value.map((item) => item.id))
  const announced = new Set([...memory.announced].filter((id) => listed.has(id)))
  const lastSent = new Map(memory.lastSent)
  const notices: Array<KeyNoticeAlert> = []
  for (const item of poll.value) {
    if (announced.has(item.id)) continue
    if (item.kind !== "passkey_offer") {
      const bucket = item.kind === "machine_offer" ? "_machine_offer" : item.agent_id
      const last = lastSent.get(bucket)
      if (last !== undefined && now - last < noticeWindowMillis) continue
      lastSent.set(bucket, now)
    }
    announced.add(item.id)
    notices.push({ ...keyNoticeText(item), waits: [waitsOf(item)], item })
  }
  return { notices, memory: { announced, lastSent } }
}

/**
 * The vault page's link to an offer or a request (`proxy/docs/testdata/link_fragments.json`),
 * or its Passkeys view, which lists a passkey offer; the UI origin when no vault page is set.
 */
export const keyNoticeLink = (vaultOrigin: string | undefined, uiOrigin: string, item: Pick<ProxyNotice, "kind" | "id">) =>
  vaultOrigin === undefined
    ? uiOrigin
    : item.kind === "passkey_offer"
      ? `${vaultOrigin}/#passkeys`
      : item.kind === "machine_offer"
        ? `${vaultOrigin}/#machine-offer=${item.id}`
        : `${vaultOrigin}/#${item.kind === "credential_offer" ? "offer" : "request"}=${item.id}`

/**
 * Production only: polls the notice read every 3 s, from the gate's start,
 * and sends each notice to every device. The memory lives in this process.
 */
export const keyNoticePoller = Layer.effectDiscard(
  Effect.gen(function* () {
    const reads = yield* ProxyReads
    const notifier = yield* Notifier
    const config = yield* WebConfig
    const memory = yield* Ref.make(initialKeyNoticeMemory)
    const poll = Effect.gen(function* () {
      // A lock closed every offer and request, so a locked vault's read lists none.
      const listed = listedNotices(yield* reads.notices.fresh)
      const step = nextKeyNotices(yield* Ref.get(memory), listed, yield* Clock.currentTimeMillis)
      yield* Ref.set(memory, step.memory)
      yield* Effect.forEach(
        step.notices,
        ({ item, ...notice }) =>
          notifier.notify({ ...notice, kind: keyNoticeKind(item), url: keyNoticeLink(config.vault?.origin, config.origin, item) }),
        { discard: true },
      )
    })
    yield* Effect.forkScoped(poll.pipe(Effect.repeat(Schedule.spaced(keyNoticePollEvery))))
  }),
)
