import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { Context, Effect, Layer, Option } from "effect"
import { TestClock } from "effect/testing"
import { WebConfig } from "../config"
import type { KeyNotice, OfferNotice, PasskeyOfferNotice, ProxyNotice } from "../proxy-notices"
import { listedNotices, ProxyReads } from "../proxy-reads"
import { noticeWindowMillis } from "./approval-notices"
import { initialKeyNoticeMemory, keyNoticeLink, keyNoticePoller, keyNoticeText, nextKeyNotices } from "./key-notices"
import { type Notice, Notifier } from "./notifier"

const offer = (id: string, more: Partial<typeof OfferNotice.Type> = {}): KeyNotice => ({
  kind: "credential_offer",
  id: id.padEnd(22, "A"),
  preset: "typesafe",
  title: "TypeSafe",
  agent_id: "zeppelin-claude",
  token_label: "Mac",
  code: "4821 9930",
  expires_at: "2026-11-26T12:14:00Z",
  ...more,
})

const request = (id: string, agent = "buildbox"): KeyNotice => ({
  kind: "credential_request",
  id: id.padEnd(22, "A"),
  preset: "deepseek",
  title: "DeepSeek",
  agent_id: agent,
  token_label: "",
  expires_at: "2026-11-26T13:14:00Z",
})

const passkeyOffer = (id: string): PasskeyOfferNotice => ({ kind: "passkey_offer", id: id.padEnd(22, "A"), code: "0584 9215", expires_at: "2026-11-26T12:14:00Z" })

const ids = (step: ReturnType<typeof nextKeyNotices>) => step.notices.map((n) => n.item.id)

describe("key notices, from one poll", () => {
  it("notify each new item once, and a repeat poll sends nothing", () => {
    const first = nextKeyNotices(initialKeyNoticeMemory, Option.some([offer("O1"), request("R1")]), 0)
    assert.deepStrictEqual(ids(first), [offer("O1").id, request("R1").id])
    const again = nextKeyNotices(first.memory, Option.some([offer("O1"), request("R1")]), 3000)
    assert.deepStrictEqual(again.notices, [])
  })

  it("hold an agent's next item until its window is over, then send it if it still waits; another agent is not held", () => {
    const a = nextKeyNotices(initialKeyNoticeMemory, Option.some([offer("O1"), offer("O2"), request("R1")]), 0)
    assert.deepStrictEqual(ids(a), [offer("O1").id, request("R1").id])
    const b = nextKeyNotices(a.memory, Option.some([offer("O1"), offer("O2"), offer("O3"), request("R1"), request("R2", "ci")]), noticeWindowMillis - 1)
    assert.deepStrictEqual(ids(b), [request("R2", "ci").id])
    const c = nextKeyNotices(b.memory, Option.some([offer("O1"), offer("O2"), offer("O3")]), noticeWindowMillis)
    assert.deepStrictEqual(ids(c), [offer("O2").id])
    // O3 was stored before its window came: nothing is sent for it.
    const d = nextKeyNotices(c.memory, Option.some([offer("O1"), offer("O2")]), 2 * noticeWindowMillis)
    assert.deepStrictEqual(d.notices, [])
  })

  it("send a passkey offer, which no agent sent, outside every agent's window", () => {
    const a = nextKeyNotices(initialKeyNoticeMemory, Option.some([offer("O1")]), 0)
    const b = nextKeyNotices(a.memory, Option.some([passkeyOffer("P1"), offer("O1"), offer("O2")]), 1000)
    assert.deepStrictEqual(ids(b), [passkeyOffer("P1").id])
    assert.deepStrictEqual(b.notices[0]?.waits, [`passkey-offer:${passkeyOffer("P1").id}`])
  })

  it("a failed poll sends nothing and keeps the memory; an item the read no longer lists is forgotten", () => {
    const a = nextKeyNotices(initialKeyNoticeMemory, Option.some([offer("O1")]), 0)
    const failed = nextKeyNotices(a.memory, Option.none(), 5000)
    assert.deepStrictEqual(failed, { notices: [], memory: a.memory })
    const gone = nextKeyNotices(a.memory, Option.some([]), 6000)
    assert.isFalse(gone.memory.announced.has(offer("O1").id))
  })

  it("name the preset's title, the token label or else the machine name, and an offer's code; nothing else", () => {
    assert.deepStrictEqual(keyNoticeText(offer("O1")), { title: "A TypeSafe key from Mac waits", body: "Code 4821 9930. Store it on the vault page." })
    assert.deepStrictEqual(keyNoticeText(offer("O2", { preset: "anthropic", title: "Anthropic" })), {
      title: "An Anthropic key from Mac waits",
      body: "Code 4821 9930. Store it on the vault page.",
    })
    assert.deepStrictEqual(keyNoticeText(offer("O1", { token_label: "" })), {
      title: "A TypeSafe key from zeppelin-claude waits",
      body: "Code 4821 9930. Store it on the vault page.",
    })
    assert.deepStrictEqual(keyNoticeText(offer("O3", { preset: "batch", title: "3 credentials" })), {
      title: "3 credentials from Mac wait",
      body: "Code 4821 9930. Store them on the vault page.",
    })
    assert.deepStrictEqual(keyNoticeText(request("R1")), { title: "buildbox asks for a DeepSeek key", body: "Add it on the vault page." })
    const named: KeyNotice = { kind: "credential_request", id: "R2".padEnd(22, "A"), preset: "deepseek", title: "DeepSeek", agent_id: "buildbox", token_label: "", expires_at: "2026-11-26T13:14:00Z", names: true }
    assert.deepStrictEqual(keyNoticeText(named), {
      title: "buildbox asks to rename its DeepSeek key's names",
      body: "Review the names on the vault page.",
    })
    const rulesReq: KeyNotice = { kind: "credential_request", id: "R4".padEnd(22, "A"), preset: "custom", title: "custom", agent_id: "buildbox", token_label: "", expires_at: "2026-11-26T13:14:00Z", rules: true }
    assert.deepStrictEqual(keyNoticeText(rulesReq), {
      title: "buildbox asks to change its custom key's rules",
      body: "Review the rules on the vault page.",
    })
    const change: KeyNotice = { kind: "credential_request", id: "R3".padEnd(22, "A"), add: 3, remove: 2, agent_id: "buildbox", token_label: "Mac", expires_at: "2026-11-26T13:14:00Z" }
    assert.deepStrictEqual(keyNoticeText(change), {
      title: "Mac asks to change its credentials",
      body: "Add 3, remove 2 on the vault page.",
    })
    assert.deepStrictEqual(keyNoticeText({ ...change, add: 0, remove: 1 }), { title: "Mac asks to release a credential", body: "Review it on the vault page." })
    assert.deepStrictEqual(keyNoticeText({ ...change, add: 0, remove: 2 }), { title: "Mac asks to release 2 credentials", body: "Review it on the vault page." })
    const deletion: KeyNotice = { kind: "credential_request", id: "R5".padEnd(22, "A"), preset: "deepseek", title: "DeepSeek", agent_id: "buildbox", token_label: "", expires_at: "2026-11-26T13:14:00Z", delete: true }
    assert.deepStrictEqual(keyNoticeText(deletion), { title: "buildbox asks to delete a DeepSeek key", body: "Review it on the vault page." })
    assert.deepStrictEqual(keyNoticeText(passkeyOffer("P1")), {
      title: "A passkey offer waits",
      body: "Code 0584 9215. Add it on the vault page if the offer printed this code.",
    })
  })

  it("link each offer and request of link_fragments.json, which the vault page reads back", () => {
    const links: {
      offer: ReadonlyArray<{ vault_origin: string; offer_id: string; url: string }>
      request: ReadonlyArray<{ vault_origin: string; request_id: string; url: string }>
    } = JSON.parse(readFileSync(new URL("../../../../../../proxy/docs/testdata/link_fragments.json", import.meta.url), "utf8"))
    assert.isAbove(links.offer.length, 0)
    assert.isAbove(links.request.length, 0)
    for (const link of links.offer) assert.strictEqual(keyNoticeLink(link.vault_origin, "https://scro.example.com", { kind: "credential_offer", id: link.offer_id }), link.url)
    for (const link of links.request) {
      assert.strictEqual(keyNoticeLink(link.vault_origin, "https://scro.example.com", { kind: "credential_request", id: link.request_id }), link.url)
    }
    assert.strictEqual(keyNoticeLink(undefined, "https://scro.example.com", offer("O1")), "https://scro.example.com")
    assert.strictEqual(keyNoticeLink("https://vault.example.com", "https://scro.example.com", passkeyOffer("P1")), "https://vault.example.com/#passkeys")
  })
})

/**
 * The poller over notices the test sets (`None` for a failed read,
 * `"locked"` for the locked vault's 503), a notifier that records each
 * notice, and the key notice list it writes. The first poll runs at time 0;
 * then one every 3 s.
 */
const poller = (first: Option.Option<ReadonlyArray<ProxyNotice>> | "locked") =>
  Effect.gen(function* () {
    const sent: Array<Notice> = []
    const proxy: { notices: Option.Option<ReadonlyArray<ProxyNotice>> | "locked" } = { notices: first }
    const context = yield* Layer.build(
      keyNoticePoller.pipe(
        Layer.provideMerge(
          Layer.mergeAll(
            ProxyReads.layerFixed({ notices: () => proxy.notices }),
            Layer.succeed(Notifier, Notifier.of({ notify: (notice) => Effect.sync(() => void sent.push(notice)), notifyDevice: () => Effect.void })),
            Layer.effect(WebConfig, WebConfig.make({ origin: "https://scro.example.com", databasePath: ":memory:", vaultUrl: "https://vault.example.com/" })),
          ),
        ),
      ),
    )
    yield* TestClock.adjust(0)
    // The ids the latest read listed, as every push's waiting list names them.
    const list = Effect.map(Context.get(context, ProxyReads).notices.latest, (answer) =>
      Option.map(Option.flatMap(answer, (a) => listedNotices(a.result)), (items) => items.map((item) => item.id)),
    )
    return {
      set: (notices: Option.Option<ReadonlyArray<ProxyNotice>> | "locked") => {
        proxy.notices = notices
      },
      after: (millis: number) => TestClock.adjust(millis),
      sent,
      list,
    }
  })

describe("the key notice poller", () => {
  it.effect("sends each new item once with its vault page link and waiting id, keeps the listed ids, and a locked vault's read lists none", () =>
    Effect.gen(function* () {
      const notices = yield* poller(Option.some([offer("O1")]))
      assert.deepStrictEqual(notices.sent, [
        {
          kind: "key",
          title: "A TypeSafe key from Mac waits",
          body: "Code 4821 9930. Store it on the vault page.",
          waits: [`offer:${offer("O1").id}`],
          url: `https://vault.example.com/#offer=${offer("O1").id}`,
        },
      ])
      assert.deepStrictEqual(yield* notices.list, Option.some([offer("O1").id]))
      notices.set(Option.some([offer("O1"), request("R1")]))
      yield* notices.after(3000)
      assert.deepStrictEqual(
        notices.sent.map((n) => n.url),
        [`https://vault.example.com/#offer=${offer("O1").id}`, `https://vault.example.com/#request=${request("R1").id}`],
      )
      // A passkey offer notifies as its own kind, which a device mutes apart, with the vault page's Passkeys view.
      notices.set(Option.some([passkeyOffer("P1"), offer("O1"), request("R1")]))
      yield* notices.after(3000)
      assert.deepStrictEqual(notices.sent.at(-1), {
        kind: "passkey_offer",
        title: "A passkey offer waits",
        body: "Code 0584 9215. Add it on the vault page if the offer printed this code.",
        waits: [`passkey-offer:${passkeyOffer("P1").id}`],
        url: "https://vault.example.com/#passkeys",
      })
      notices.sent.pop()
      // A failed read sends nothing, and a push then names no list, so the sweep keeps every key notice.
      notices.set(Option.none())
      yield* notices.after(3000)
      assert.lengthOf(notices.sent, 2)
      assert.deepStrictEqual(yield* notices.list, Option.none())
      // A lock closed every offer and request.
      notices.set("locked")
      yield* notices.after(3000)
      assert.deepStrictEqual(yield* notices.list, Option.some([]))
      assert.lengthOf(notices.sent, 2)
    }),
  )

  it.effect("before a read succeeds the list is unknown, so pushes carry none", () =>
    Effect.gen(function* () {
      const notices = yield* poller(Option.none())
      assert.deepStrictEqual(yield* notices.list, Option.none())
      assert.lengthOf(notices.sent, 0)
    }),
  )
})
