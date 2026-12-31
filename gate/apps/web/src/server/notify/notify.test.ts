import { createDecipheriv, createECDH, hkdfSync, randomBytes } from "node:crypto"
import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { pendingTtlMs } from "@scro/core"
import { Clock, Effect, Fiber, Layer, Option, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import {
  approvalDetail,
  approve,
  brokerCall,
  decode,
  newAuthenticator,
  holding,
  enroll,
  ntfyUrl,
  pendingApprovals,
  runOutHold,
  setUp,
  setUpPhone,
  signPolicy,
  signIn,
  TestBrowser,
  TestVault,
  TestWorld,
  unlist,
  worldLayer,
} from "../../../test/harness"
import { agentPaths, defaultPolicy, ProposalCreated } from "@scro/core/github"
import { TestAgent } from "../../../test/agent"
import { logout, logoutEverywhere, sessionStatus } from "../session-routes"
import { defaultSessionIdleMillis, sessionMaxMillis } from "../config"
import { PushDeviceList, PushKey } from "../../lib/approval-api"
import { PushWaiting, WaitingReply } from "../../lib/waiting-api"
import { denyApprovalRoute } from "../approvals/handlers"
import { sqliteLayer } from "../db/sqlite"
import { listPushDevices, pushKey, pushMute, pushSubscribe, pushUnsubscribe, stopPushDevice } from "./handlers"
import { passkeyGoneAlertsMillis, pushSubscriptionIdleMillis } from "./push-subscriptions"
import { ProxyReads } from "../proxy-reads"
import { pushIds, pushWaitingIdsBytes, waitingSummary } from "../waiting"
import { getWaiting } from "../waiting-handlers"
import { lapseNoticeMillis, lapseNotices } from "./lapse-notices"
import { Notifier, ntfyTitle } from "./notifier"
import { ApprovalNotices } from "./approval-notices"
import { startNotices } from "./start-notices"
import { VapidKeys } from "./vapid"

const subscription = (endpoint = "https://push.example/send/abc") => ({
  endpoint,
  keys: {
    p256dh: createECDH("prime256v1").generateKeys().toString("base64url"),
    auth: randomBytes(16).toString("base64url"),
  },
})

/**
 * A device's push subscription with its keys, and `read`, which decrypts a
 * push body sent to it (aes128gcm, RFC 8291) and parses the notice.
 */
const device = (endpoint = "https://push.example/send/abc") => {
  const ecdh = createECDH("prime256v1")
  const publicKey = ecdh.generateKeys()
  const auth = randomBytes(16)
  const read = (body: string): unknown => {
    const data = Buffer.from(body, "base64")
    const salt = data.subarray(0, 16)
    const keyEnd = 21 + data.readUInt8(20)
    const serverKey = data.subarray(21, keyEnd)
    const sealed = data.subarray(keyEnd)
    const info = Buffer.concat([Buffer.from("WebPush: info\0"), publicKey, serverKey])
    const ikm = Buffer.from(hkdfSync("sha256", ecdh.computeSecret(serverKey), auth, info, 32))
    const key = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0"), 16))
    const nonce = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0"), 12))
    const decipher = createDecipheriv("aes-128-gcm", key, nonce)
    decipher.setAuthTag(sealed.subarray(sealed.length - 16))
    const padded = Buffer.concat([decipher.update(sealed.subarray(0, sealed.length - 16)), decipher.final()])
    return JSON.parse(padded.subarray(0, padded.lastIndexOf(2)).toString("utf8"))
  }
  return { subscription: { endpoint, keys: { p256dh: publicKey.toString("base64url"), auth: auth.toString("base64url") } }, read }
}

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

const prWorld = () => {
  const world = new TestWorld()
  world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: "a".repeat(40), title: "t", labels: [] })
  return world
}

const merge = {
  method: "PUT",
  url: "https://api.github.com/repos/octo/hello/pulls/12/merge",
  body: JSON.stringify({ sha: "a".repeat(40) }),
}

describe("VAPID keys", () => {
  it.effect("are generated on first boot and kept across restarts", () =>
    Effect.gen(function* () {
      const file = join(mkdtempSync(join(tmpdir(), "scro-")), "scro.db")
      const boot = Effect.gen(function* () {
        return (yield* VapidKeys).publicKey
      }).pipe(Effect.provide(Layer.fresh(VapidKeys.layer.pipe(Layer.provide(sqliteLayer(file))))))
      const first = yield* boot
      assert.match(first, /^[A-Za-z0-9_-]{87}$/)
      assert.strictEqual(yield* boot, first)
    }),
  )
})

describe("ntfy", () => {
  it("sends a title with a character outside printable ASCII as an RFC 2047 encoded word, and a plain one as it is", () => {
    const title = `The token "David’s Mac" for buildbox expires in 24 h`
    const encoded = ntfyTitle(title)
    assert.strictEqual(encoded, `=?UTF-8?B?${Buffer.from(title).toString("base64")}?=`)
    assert.strictEqual(new Headers({ Title: encoded }).get("title"), encoded)
    assert.throws(() => new Headers({ Title: title }))
    assert.strictEqual(ntfyTitle("scro: approval needed"), "scro: approval needed")
  })

  it.effect("a new approval POSTs its summary to the ntfy topic, with the title, the approval's page and a tag as headers", () => {
    const world = prWorld()
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.deepStrictEqual(
        world.sent.filter((r) => r.url === ntfyUrl),
        [
          {
            url: ntfyUrl,
            method: "POST",
            headers: { title: "scro: approval needed", click: `http://localhost:3000/approvals/${id}`, tags: "lock" },
            body: `Merge a pull request: "pr.merge octo/hello#12 base main"`,
          },
        ],
      )
      yield* runOutHold()
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("a notice with its own ntfy text posts that text to the topic (C289)", () => {
    const world = prWorld()
    return Effect.gen(function* () {
      yield* signedIn
      yield* (yield* Notifier).notify({
        kind: "lock",
        title: "iPhone started removing passkey YubiKey",
        body: "It can finish after 2026-11-28 09:00 UTC.",
        url: "https://vault.example",
        ntfy: { title: "A security change is waiting on your vault", body: "It can finish after 2026-11-28 09:00 UTC." },
      })
      const post = world.sent.filter((r) => r.url === ntfyUrl).at(-1)
      assert.strictEqual(post?.headers.title, "A security change is waiting on your vault")
      assert.strictEqual(post?.body, "It can finish after 2026-11-28 09:00 UTC.")
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("quotes supplied names and reveals invisible characters in approval notifications", () => {
    const world = prWorld()
    return Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id: "apr_fixture",
        agentId: "laptop",
        holdMillis: 90_000,
        summary: 'delete Hetzner server sample "name"\u202e\nsecond line',
        view: [{ title: "Delete a Hetzner server", items: [] }],
      })
      assert.deepStrictEqual(world.sent.filter((request) => request.url === ntfyUrl).map((request) => request.body), [
        `Delete a Hetzner server: "delete Hetzner server sample \\"name\\"⟨U+202E⟩\\nsecond line"`,
      ])
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("with SCRO_GATE_NTFY_TOKEN, each post carries it as Authorization: Bearer", () => {
    const world = prWorld()
    world.ntfyToken = "tk_AgQdq7mVBoFD37zQVN29RhuMzNIz2"
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(brokerCall(merge))
      yield* pendingApprovals(browser)
      const posts = world.sent.filter((r) => r.url === ntfyUrl)
      assert.deepStrictEqual(
        posts.map((r) => r.headers.authorization),
        ["Bearer tk_AgQdq7mVBoFD37zQVN29RhuMzNIz2"],
      )
      yield* runOutHold()
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(world)))
  })
})

describe("Web Push", () => {
  it.effect("subscribing needs a session and an https endpoint", () =>
    Effect.gen(function* () {
      assert.strictEqual((yield* new TestBrowser().post(pushSubscribe, "/api/push/subscribe", subscription())).status, 401)
      const { browser } = yield* signedIn
      assert.strictEqual(
        (yield* browser.post(pushSubscribe, "/api/push/subscribe", subscription("http://push.example/x"))).status,
        400,
      )
      assert.strictEqual((yield* browser.post(pushSubscribe, "/api/push/subscribe", subscription())).status, 200)
      const key = yield* browser.get(pushKey, "/api/push/key").pipe(Effect.flatMap(decode(PushKey)))
      assert.strictEqual(key.publicKey, (yield* VapidKeys).publicKey)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("a new approval pushes an encrypted, VAPID-signed message to every subscription", () => {
    const world = prWorld()
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      yield* browser.post(pushSubscribe, "/api/push/subscribe", subscription())
      const held = yield* Effect.forkChild(brokerCall(merge))
      yield* holding(1)
      const pushes = world.sent.filter((r) => r.url === "https://push.example/send/abc")
      assert.strictEqual(pushes.length, 1)
      const headers = pushes[0]?.headers ?? {}
      assert.strictEqual(headers["content-encoding"], "aes128gcm")
      assert.match(headers.authorization ?? "", new RegExp(`^vapid t=[\\w-]+\\.[\\w-]+\\.[\\w-]+, k=${(yield* VapidKeys).publicKey}$`))
      assert.notMatch(pushes[0]?.body ?? "", /pr\.merge/)
      assert.deepStrictEqual(world.notices, [`Merge a pull request: "pr.merge octo/hello#12 base main"`])
      yield* runOutHold()
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("a subscription the push service reports gone is removed", () => {
    const world = prWorld()
    world.pushStatus = 410
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      yield* browser.post(pushSubscribe, "/api/push/subscribe", subscription())
      const held = yield* Effect.forkChild(brokerCall(merge))
      yield* holding(1)
      const sql = yield* SqlClient.SqlClient
      assert.deepStrictEqual(yield* sql`SELECT endpoint FROM push_subscriptions`, [])
      yield* runOutHold()
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("unsubscribing stops the pushes", () => {
    const world = prWorld()
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const sub = subscription()
      yield* browser.post(pushSubscribe, "/api/push/subscribe", sub)
      yield* browser.post(pushUnsubscribe, "/api/push/unsubscribe", { endpoint: sub.endpoint })
      const held = yield* Effect.forkChild(brokerCall(merge))
      yield* holding(1)
      assert.strictEqual(world.sent.filter((r) => r.url === sub.endpoint).length, 0)
      yield* runOutHold()
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(world)))
  })
})

describe("a push subscription's lifetime (spar-08 §4b)", () => {
  const prsWorld = () => {
    const world = new TestWorld()
    for (let number = 1; number <= 9; number++) {
      world.setPullRequest({ repo: "octo/hello", number, base: "main", headSha: "a".repeat(40), title: "t", labels: [] })
    }
    return world
  }

  let pr = 0

  /** Whether a new approval, on a PR of its own, pushes to `endpoint`. Moves the clock past the agent's notice window. */
  const pushesTo = (world: TestWorld, endpoint: string) =>
    Effect.gen(function* () {
      const before = world.sent.filter((r) => r.url === endpoint).length
      pr = (pr % 9) + 1
      const held = yield* Effect.forkChild(
        brokerCall({ ...merge, url: `https://api.github.com/repos/octo/hello/pulls/${pr}/merge` }),
      )
      yield* holding(1)
      const pushed = world.sent.filter((r) => r.url === endpoint).length > before
      yield* runOutHold()
      yield* Fiber.join(held)
      return pushed
    })

  const endpointsStored = Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const rows = yield* sql<{ readonly endpoint: string }>`SELECT endpoint FROM push_subscriptions ORDER BY endpoint`
    return rows.map((row) => row.endpoint)
  }).pipe(Effect.orDie)

  const hour = 60 * 60 * 1000

  it.effect("outlives the idle and the 7-day end of the session that registered it", () => {
    const world = prsWorld()
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const sub = subscription()
      yield* browser.post(pushSubscribe, "/api/push/subscribe", sub)
      yield* TestClock.adjust(defaultSessionIdleMillis)
      assert.deepStrictEqual((yield* browser.get(sessionStatus, "/api/session")).body, {
        setupRequired: false,
        passkeysAvailable: true,
        vault: "unlocked",
        signedIn: false,
        vaultUrl: "https://vault.example/",
      })
      assert.isTrue(yield* pushesTo(world, sub.endpoint))
      yield* TestClock.adjust(sessionMaxMillis)
      assert.isTrue(yield* pushesTo(world, sub.endpoint))
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("ends 30 days after the device's last signed-in visit; each visit and each sign-in renew it", () => {
    const world = prsWorld()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const sub = subscription()
      yield* browser.post(pushSubscribe, "/api/push/subscribe", sub)

      // A request of the session that registered it is a visit.
      yield* TestClock.adjust(11 * hour)
      yield* browser.get(sessionStatus, "/api/session")
      yield* TestClock.adjust(pushSubscriptionIdleMillis - hour)
      assert.isTrue(yield* pushesTo(world, sub.endpoint))

      // So is a sign-in that registers the device again, after the session ended.
      assert.strictEqual((yield* signIn(browser, phone)).status, 200)
      assert.strictEqual((yield* browser.post(pushSubscribe, "/api/push/subscribe", sub)).status, 200)
      yield* TestClock.adjust(pushSubscriptionIdleMillis - hour)
      assert.isTrue(yield* pushesTo(world, sub.endpoint))

      yield* TestClock.adjust(hour)
      assert.isFalse(yield* pushesTo(world, sub.endpoint))
      assert.deepStrictEqual(yield* endpointsStored, [])
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("ends at logout, also once the session ended on its own; the device registers again with the next session", () => {
    const world = prsWorld()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const sub = subscription()
      yield* browser.post(pushSubscribe, "/api/push/subscribe", sub)
      assert.isTrue(yield* pushesTo(world, sub.endpoint))

      assert.strictEqual((yield* browser.post(logout, "/api/logout", {})).status, 200)
      assert.deepStrictEqual(yield* endpointsStored, [])
      assert.isFalse(yield* pushesTo(world, sub.endpoint))

      assert.strictEqual((yield* signIn(browser, phone)).status, 200)
      assert.strictEqual((yield* browser.post(pushSubscribe, "/api/push/subscribe", sub)).status, 200)
      assert.isTrue(yield* pushesTo(world, sub.endpoint))

      yield* TestClock.adjust(defaultSessionIdleMillis)
      assert.strictEqual((yield* browser.post(logout, "/api/logout", {})).status, 200)
      assert.deepStrictEqual(yield* endpointsStored, [])
      assert.isFalse(yield* pushesTo(world, sub.endpoint))
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("a session's logout stops its own endpoint; signing out everywhere stops none (C272)", () => {
    const world = prsWorld()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const mine = subscription("https://push.example/send/mine")
      const theirs = subscription("https://push.example/send/theirs")
      yield* browser.post(pushSubscribe, "/api/push/subscribe", mine)

      const thief = new TestBrowser()
      assert.strictEqual((yield* signIn(thief, phone)).status, 200)
      yield* thief.post(pushSubscribe, "/api/push/subscribe", theirs)
      assert.strictEqual((yield* thief.post(logout, "/api/logout", {})).status, 200)
      assert.deepStrictEqual(yield* endpointsStored, [mine.endpoint])
      assert.isFalse(yield* pushesTo(world, theirs.endpoint))

      assert.strictEqual((yield* signIn(thief, phone)).status, 200)
      yield* thief.post(pushSubscribe, "/api/push/subscribe", theirs)
      yield* TestClock.adjust(defaultSessionIdleMillis)
      assert.deepStrictEqual(yield* endpointsStored, [mine.endpoint, theirs.endpoint])
      assert.strictEqual((yield* signIn(browser, phone)).status, 200)
      assert.strictEqual((yield* browser.post(logoutEverywhere, "/api/logout-everywhere", {})).status, 200)
      // A thief's session cannot silence the person's other devices this way, so neither can the person's.
      assert.deepStrictEqual(yield* endpointsStored, [mine.endpoint, theirs.endpoint])
      assert.isTrue(yield* pushesTo(world, mine.endpoint))
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("a removed passkey's device gets lock alerts only, for a day, then ends (C272)", () => {
    const world = prsWorld()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const laptop = newAuthenticator()
      yield* enroll(laptop, "approves only")
      const laptopBrowser = new TestBrowser()
      assert.strictEqual((yield* signIn(laptopBrowser, laptop)).status, 200)
      const onPhone = subscription("https://push.example/send/phone")
      const onLaptop = subscription("https://push.example/send/laptop")
      yield* browser.post(pushSubscribe, "/api/push/subscribe", onPhone)
      yield* laptopBrowser.post(pushSubscribe, "/api/push/subscribe", onLaptop)
      yield* TestClock.adjust(defaultSessionIdleMillis)

      // The vault page removes the laptop's passkey; the gate sees it at its next passkey read.
      yield* unlist(laptop.credentialIds[0] ?? "")
      assert.strictEqual((yield* signIn(browser, phone)).status, 200)
      const goneAt = yield* Clock.currentTimeMillis
      assert.isFalse(yield* pushesTo(world, onLaptop.endpoint))
      const lockAlert = Effect.gen(function* () {
        const before = world.sent.filter((r) => r.url === onLaptop.endpoint).length
        yield* (yield* Notifier).notify({ kind: "lock", title: "The vault locked", body: "Locked.", url: "https://vault.example" })
        return world.sent.filter((r) => r.url === onLaptop.endpoint).length > before
      })
      yield* TestClock.setTime(goneAt + passkeyGoneAlertsMillis - 1)
      assert.isTrue(yield* lockAlert)
      yield* TestClock.adjust(1)
      assert.isFalse(yield* lockAlert)
      assert.deepStrictEqual(yield* endpointsStored, [onPhone.endpoint])
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("another session can neither re-key nor unsubscribe a device's endpoint", () => {
    const world = prsWorld()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const sub = subscription()
      yield* browser.post(pushSubscribe, "/api/push/subscribe", sub)
      const [registered] = yield* browser.get(listPushDevices, "/api/push/devices").pipe(
        Effect.flatMap(decode(PushDeviceList)),
        Effect.map((r) => r.devices),
      )
      const thief = new TestBrowser()
      yield* signIn(thief, phone)

      assert.strictEqual((yield* thief.post(pushSubscribe, "/api/push/subscribe", subscription(sub.endpoint))).status, 409)
      assert.strictEqual((yield* thief.post(pushUnsubscribe, "/api/push/unsubscribe", { endpoint: sub.endpoint })).status, 200)
      const sql = yield* SqlClient.SqlClient
      assert.deepStrictEqual(yield* sql`SELECT p256dh, auth FROM push_subscriptions`, [sub.keys])
      assert.isTrue(yield* pushesTo(world, sub.endpoint))

      // The same keys are the same browser: it may move the endpoint to its new session.
      assert.strictEqual((yield* thief.post(pushSubscribe, "/api/push/subscribe", sub)).status, 200)
      const staleStop = yield* browser.post(stopPushDevice, "/api/push/devices/stop", { id: registered?.id })
      assert.strictEqual(staleStop.status, 403)
      assert.isTrue(yield* pushesTo(world, sub.endpoint))
      assert.deepStrictEqual(yield* sql`SELECT data FROM audit WHERE kind = 'push.stop'`, [])
    }).pipe(Effect.provide(worldLayer(world)))
  })
})

describe("spar-10 §3: notification devices on the passkeys page", () => {
  const hour = 60 * 60 * 1000
  const iphone =
    "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1"
  const linux = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
  const devices = (browser: TestBrowser) =>
    browser.get(listPushDevices, "/api/push/devices").pipe(Effect.flatMap(decode(PushDeviceList)), Effect.map((r) => r.devices))

  it.effect("lists each device with its browser, passkey, when it turned on and its last visit; a session stops only its own (C272)", () => {
    const world = prWorld()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const mine = subscription("https://push.example/send/mine")
      const theirs = subscription("https://push.example/send/theirs")
      yield* browser.post(pushSubscribe, "/api/push/subscribe", mine, { "user-agent": iphone })
      const thief = new TestBrowser()
      assert.strictEqual((yield* signIn(thief, phone)).status, 200)
      yield* TestClock.adjust(hour)
      yield* thief.post(pushSubscribe, "/api/push/subscribe", theirs, { "user-agent": linux })

      // The thief's session runs out 24 h after its last request; the person's stays signed in.
      yield* TestClock.adjust(22 * hour)
      yield* browser.get(sessionStatus, "/api/session")
      yield* TestClock.adjust(3 * hour)
      const listed = yield* devices(browser)
      assert.deepStrictEqual(
        listed.map((d) => [d.name, d.passkey, d.registeredAt, d.seenAt, d.signedIn, d.thisBrowser, d.lockAlertsUntil]),
        [
          ["Safari on iPhone", phone.credentialIds[0], 0, 26 * hour, true, true, null],
          ["Chrome on Linux", phone.credentialIds[0], hour, hour, false, false, null],
        ],
      )
      assert.notInclude(JSON.stringify(listed), "push.example")

      const [own, other] = listed
      assert.strictEqual((yield* new TestBrowser().get(listPushDevices, "/api/push/devices")).status, 401)
      assert.strictEqual((yield* new TestBrowser().post(stopPushDevice, "/api/push/devices/stop", { id: other?.id })).status, 401)
      // No session silences another device: a phone thief's session cannot stop the laptop's notifications.
      const refused = yield* browser.post(stopPushDevice, "/api/push/devices/stop", { id: other?.id })
      assert.strictEqual(refused.status, 403)
      assert.include(JSON.stringify(refused.body), "remove its passkey")
      assert.strictEqual((yield* browser.post(stopPushDevice, "/api/push/devices/stop", { id: own?.id })).status, 200)
      assert.deepStrictEqual((yield* devices(browser)).map((d) => d.name), ["Chrome on Linux"])
      assert.strictEqual((yield* browser.post(stopPushDevice, "/api/push/devices/stop", { id: own?.id })).status, 404)

      // Only the other device gets the next notice.
      const held = yield* Effect.forkChild(brokerCall(merge))
      yield* holding(1)
      assert.strictEqual(world.sent.filter((r) => r.url === theirs.endpoint).length, 1)
      assert.strictEqual(world.sent.filter((r) => r.url === mine.endpoint).length, 0)
      yield* runOutHold()
      yield* Fiber.join(held)

      const sql = yield* SqlClient.SqlClient
      assert.deepStrictEqual(yield* sql`SELECT kind, data FROM audit WHERE kind = 'push.stop'`, [
        { kind: "push.stop", data: '{"device":"Safari on iPhone"}' },
      ])
    }).pipe(Effect.provide(worldLayer(world)))
  })
})

describe("lapse notices (C272)", () => {
  const day = 24 * 60 * 60 * 1000

  it.effect("a device gets one notice a week before its notifications lapse, naming the date; a visit puts it out again", () => {
    const world = prWorld()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const handset = device()
      yield* browser.post(pushSubscribe, "/api/push/subscribe", handset.subscription)
      const notices = () => world.sent.filter((r) => r.url === handset.subscription.endpoint).map((r) => handset.read(r.body))

      yield* TestClock.adjust(pushSubscriptionIdleMillis - lapseNoticeMillis - 1)
      yield* lapseNotices
      assert.lengthOf(notices(), 0)
      yield* TestClock.adjust(1)
      yield* lapseNotices
      yield* lapseNotices
      assert.deepStrictEqual(notices(), [
        {
          title: "scro notifications on this device end soon",
          body: "They end 1970-01-31 00:00 UTC. Open scro on this device before then to keep them.",
          url: "http://localhost:3000/passkeys",
          waiting: { count: 0, ids: [], unread: ["vault", "keys", "tokens"], partial: false },
        },
      ])

      // A signed-in visit a day later renews it, and the next lapse gets its own notice.
      yield* TestClock.adjust(day)
      yield* signIn(browser, phone)
      yield* browser.post(pushSubscribe, "/api/push/subscribe", handset.subscription)
      yield* TestClock.adjust(pushSubscriptionIdleMillis - lapseNoticeMillis)
      yield* lapseNotices
      assert.lengthOf(notices(), 2)
      assert.include(JSON.stringify(notices()[1]), "They end 1970-02-24 00:00 UTC")
      yield* TestClock.adjust(lapseNoticeMillis + day)
      yield* lapseNotices
      assert.lengthOf(notices(), 2)
    }).pipe(Effect.provide(worldLayer(world)))
  })
})

describe("the waiting list in every push", () => {
  /** The notices pushed to `phone` so far, decrypted. */
  const pushed = (world: TestWorld, phone: ReturnType<typeof device>) =>
    world.sent.filter((r) => r.url === phone.subscription.endpoint).map((r) => phone.read(r.body))

  /** The pending approvals' ids, oldest first, as the waiting list names them. */
  const pendingNow = (browser: TestBrowser) =>
    browser.get(getWaiting, "/api/waiting").pipe(
      Effect.flatMap(decode(WaitingReply)),
      Effect.map((list) => list.items.flatMap((item) => (item.kind === "approval" ? [item.approval.id] : []))),
    )
  /** No poller ran, so a push knows none of the proxy process's reads. */
  const noProxyRead = ["vault", "keys", "tokens"]

  it.effect("every push names the waiting ids it announces, and the list's count and ids; a lock alert of the person's names its lock", () => {
    const world = prWorld()
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const phone = device()
      yield* browser.post(pushSubscribe, "/api/push/subscribe", phone.subscription)
      const held = yield* Effect.forkChild(brokerCall(merge))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.deepStrictEqual(pushed(world, phone), [
        {
          title: "scro: approval needed",
          body: `Merge a pull request: "pr.merge octo/hello#12 base main"`,
          url: `http://localhost:3000/approvals/${id}`,
          waits: [`approval:${id}`],
          waiting: { count: 1, ids: [`approval:${id}`], unread: noProxyRead, partial: false },
        },
      ])

      assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: id })).status, 200)
      yield* Fiber.join(held)
      yield* (yield* Notifier).notify({ kind: "lock", title: "The vault was locked with a passkey", body: "Locked at 03:00 UTC.", url: "https://vault.example", waits: ["vault:locked@x"] })
      assert.deepStrictEqual(pushed(world, phone).at(-1), {
        title: "The vault was locked with a passkey",
        body: "Locked at 03:00 UTC.",
        url: "https://vault.example",
        waits: ["vault:locked@x"],
        waiting: { count: 0, ids: [], unread: noProxyRead, partial: false },
      })
      // The ntfy topic gets the text only.
      assert.deepStrictEqual(world.notices, [`Merge a pull request: "pr.merge octo/hello#12 base main"`, "Locked at 03:00 UTC."])
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("once a notice read listed offers and requests, every push names them, from the reads the pollers last made", () => {
    const world = prWorld()
    const offer = {
      kind: "credential_offer",
      id: "AAECAwQFBgcICQoLDA0ODw",
      preset: "typesafe",
      title: "TypeSafe",
      agent_id: "laptop",
      token_label: "Mac",
      code: "4821 9930",
      expires_at: "2026-11-26T12:14:00Z",
    } as const
    return Effect.gen(function* () {
      yield* TestClock.setTime(Date.parse("2026-11-26T12:05:00Z"))
      const { browser } = yield* signedIn
      const phone = device()
      yield* browser.post(pushSubscribe, "/api/push/subscribe", phone.subscription)
      const vault = yield* TestVault
      vault.notices = Option.some([offer])
      yield* (yield* ProxyReads).notices.fresh
      yield* (yield* Notifier).notify({
        kind: "key",
        title: "A TypeSafe key from Mac waits",
        body: "Code 4821 9930. Store it on the vault page.",
        url: "https://vault.example/#offer=AAECAwQFBgcICQoLDA0ODw",
        waits: ["offer:AAECAwQFBgcICQoLDA0ODw"],
      })
      assert.deepStrictEqual(pushed(world, phone).at(-1), {
        title: "A TypeSafe key from Mac waits",
        body: "Code 4821 9930. Store it on the vault page.",
        url: "https://vault.example/#offer=AAECAwQFBgcICQoLDA0ODw",
        waits: ["offer:AAECAwQFBgcICQoLDA0ODw"],
        waiting: { count: 1, ids: ["offer:AAECAwQFBgcICQoLDA0ODw"], unread: ["vault", "tokens"], partial: false },
      })
      // The ntfy topic gets the text only.
      assert.strictEqual(world.notices.at(-1), "Code 4821 9930. Store it on the vault page.")
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("an agent's notice at its window's end announces every approval of the agent that is pending then", () => {
    const world = prWorld()
    world.setPullRequest({ repo: "octo/hello", number: 13, base: "main", headSha: "b".repeat(40), title: "u", labels: [] })
    world.setPullRequest({ repo: "octo/hello", number: 14, base: "main", headSha: "c".repeat(40), title: "v", labels: [] })
    const mergeOf = (pr: number, sha: string) => ({ ...merge, url: merge.url.replace("/12/", `/${pr}/`), body: JSON.stringify({ sha }) })
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const phone = device()
      yield* browser.post(pushSubscribe, "/api/push/subscribe", phone.subscription)
      const calls = yield* Effect.forkChild(
        Effect.all([brokerCall(merge), brokerCall(mergeOf(13, "b".repeat(40))), brokerCall(mergeOf(14, "c".repeat(40)))], {
          concurrency: "unbounded",
        }),
      )
      yield* holding(3)
      const ids = yield* pendingNow(browser)
      assert.strictEqual(ids.length, 3)
      yield* runOutHold(3)
      yield* Fiber.join(calls)
      const last = Schema.decodeUnknownSync(Schema.Struct({ body: Schema.String, waits: Schema.Array(Schema.String) }))(pushed(world, phone).at(-1))
      assert.strictEqual(last.body, "machine laptop has 3 requests to decide")
      assert.sameMembers([...last.waits], ids.map((id) => `approval:${id}`))
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("a start announces each agent's pending approvals that no notice named, once (C264)", () => {
    const world = prWorld()
    world.setPullRequest({ repo: "octo/hello", number: 13, base: "main", headSha: "b".repeat(40), title: "u", labels: [] })
    const other = { ...merge, url: merge.url.replace("/12/", "/13/"), body: JSON.stringify({ sha: "b".repeat(40) }) }
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const phone = device()
      yield* browser.post(pushSubscribe, "/api/push/subscribe", phone.subscription)
      const calls = yield* Effect.forkChild(Effect.all([brokerCall(merge), brokerCall(other)], { concurrency: "unbounded" }))
      yield* holding(2)
      const ids = (yield* pendingNow(browser)).map((id) => `approval:${id}`)
      // The first notified at once; the other waits for the agent's window to end, which a stop loses.
      const [announced] = pushed(world, phone)
      const notified = Schema.decodeUnknownSync(Schema.Struct({ waits: Schema.Array(Schema.String) }))(announced).waits
      const unnotified = ids.find((id) => !notified.includes(id)) ?? ""
      yield* startNotices
      const [started, ...more] = pushed(world, phone).slice(1)
      assert.lengthOf(more, 0)
      const { waiting, ...shown } = Schema.decodeUnknownSync(
        Schema.Struct({ title: Schema.String, body: Schema.String, url: Schema.String, waits: Schema.Array(Schema.String), waiting: PushWaiting }),
      )(started)
      assert.deepStrictEqual(shown, {
        title: "scro: approval needed",
        body: "machine laptop has 1 request to decide",
        url: `http://localhost:3000/approvals/${unnotified.slice("approval:".length)}`,
        waits: [unnotified],
      })
      assert.strictEqual(waiting.count, 2)
      assert.sameMembers([...waiting.ids], ids)
      yield* startNotices
      assert.lengthOf(pushed(world, phone), 2)
      yield* runOutHold(2)
      yield* Fiber.join(calls)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("the list counts every pending approval, none denied or past its deadline", () => {
    const world = prWorld()
    world.setPullRequest({ repo: "octo/hello", number: 13, base: "main", headSha: "b".repeat(40), title: "u", labels: [] })
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      assert.deepStrictEqual(yield* pendingNow(browser), [])
      const first = yield* Effect.forkChild(brokerCall(merge))
      const [firstId = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(first)
      yield* TestClock.adjust(pendingTtlMs / 2)
      const second = yield* Effect.forkChild(
        brokerCall({ ...merge, url: merge.url.replace("/12/", "/13/"), body: JSON.stringify({ sha: "b".repeat(40) }) }),
      )
      yield* holding(1)
      const both = yield* pendingNow(browser)
      assert.strictEqual(both.length, 2)
      assert.strictEqual(both[0], firstId)
      const secondId = both[1] ?? ""

      assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: secondId })).status, 200)
      yield* Fiber.join(second)
      assert.deepStrictEqual(yield* pendingNow(browser), [firstId])
      assert.strictEqual((yield* waitingSummary).count, 1)
      yield* TestClock.adjust(pendingTtlMs / 2)
      assert.deepStrictEqual(yield* pendingNow(browser), [])
      assert.strictEqual((yield* waitingSummary).count, 0)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("an approval a grant settled no longer waits", () => {
    const world = prWorld()
    world.setPullRequest({ repo: "octo/hello", number: 13, base: "main", headSha: "a".repeat(40), title: "t", labels: [] })
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const first = yield* Effect.forkChild(brokerCall(merge))
      const [chosen = ""] = yield* pendingApprovals(browser)
      const second = yield* Effect.forkChild(brokerCall({ ...merge, url: merge.url.replace("/12/", "/13/") }))
      yield* holding(2)
      const other = (yield* pendingNow(browser)).find((id) => id !== chosen) ?? ""
      assert.strictEqual((yield* approve(browser, phone, chosen, { minutes: 240, uses: 100, width: "anyPr" })).status, 200)
      yield* Fiber.join(first)
      yield* Fiber.join(second)
      assert.strictEqual((yield* approvalDetail(browser, other)).status, "settled")
      assert.deepStrictEqual(yield* pendingNow(browser), [])
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it(`a push names the waiting ids that fit ${pushWaitingIdsBytes} bytes and counts them all, within the 3993 bytes an aes128gcm push holds`, () => {
    const all = Array.from({ length: 300 }, (_, i) => `unfreeze:${"o".repeat(39)}/${"r".repeat(60)}#${i}@1795753452631`)
    const cut = pushIds(all)
    assert.isTrue(cut.partial)
    assert.isAtMost(Buffer.byteLength(JSON.stringify(cut.ids)), pushWaitingIdsBytes)
    assert.deepStrictEqual(pushIds(all.slice(0, 3)), { ids: all.slice(0, 3), partial: false })
    const notice = {
      title: "scro: approval needed",
      body: `git.push octo/${"r".repeat(100)} ${"b".repeat(255)}`,
      url: `https://scro.example.com/approvals/apr_${"x".repeat(16)}`,
      waits: [`approval:apr_${"x".repeat(16)}`],
      waiting: { count: all.length, ...cut, unread: ["vault", "keys", "tokens"] },
    }
    // RFC 8030 §7.2: 4096 bytes, less the aes128gcm header (86), the padding delimiter and the tag (17).
    assert.isBelow(Buffer.byteLength(JSON.stringify(notice)), 4096 - 86 - 17)
  })
})

describe("proposal notices", () => {
  const laptop = new TestAgent("laptop")
  const labelRule = (repo: string) => [{ _tag: "AddRule", rule: { action: "label.manage", repo, mode: "allow" } }]
  const pushedTo = (world: TestWorld, phone: ReturnType<typeof device>) =>
    world.sent.filter((r) => r.url === phone.subscription.endpoint).map((r) => phone.read(r.body))

  /** A signed-in phone with a device that gets notifications, and policy version 1 for octo. */
  const ready = Effect.gen(function* () {
    const { browser, phone } = yield* setUpPhone
    assert.deepStrictEqual((yield* signPolicy(browser, phone, { base: null, policy: defaultPolicy(["octo"]), confirmLoosening: true })).body, {
      version: 1,
    })
    const handset = device()
    assert.strictEqual((yield* browser.post(pushSubscribe, "/api/push/subscribe", handset.subscription)).status, 200)
    return { browser, handset }
  })

  const propose = (repo: string, edits = labelRule(repo)) =>
    laptop.post(agentPaths.proposals, { edits, reason: `Manage labels on ${repo}` }).pipe(Effect.flatMap(decode(ProposalCreated)))

  it.effect("an agent's proposal notifies with its page; its next ones in the window come in one notice; one that changes nothing stays silent", () => {
    const world = new TestWorld()
    return Effect.gen(function* () {
      const { handset } = yield* ready
      const first = yield* propose("octo/web")
      assert.deepStrictEqual(pushedTo(world, handset), [
        {
          title: "scro: proposal to review",
          body: "machine laptop proposes a change to the github policy",
          url: `http://localhost:3000/proposals/${first.id}`,
          waits: [`proposal:${first.id}`],
          waiting: { count: 1, ids: [`proposal:${first.id}`], unread: ["vault", "keys", "tokens"], partial: false },
        },
      ])
      const second = yield* propose("octo/api")
      assert.lengthOf(pushedTo(world, handset), 1)
      yield* TestClock.adjust("60 seconds")
      assert.deepStrictEqual(pushedTo(world, handset).at(-1), {
        title: "scro: proposals to review",
        body: "machine laptop proposes a policy change",
        url: `http://localhost:3000/proposals/${second.id}`,
        waits: [`proposal:${second.id}`],
        waiting: { count: 2, ids: [`proposal:${first.id}`, `proposal:${second.id}`], unread: ["vault", "keys", "tokens"], partial: false },
      })
      yield* TestClock.adjust("60 seconds")
      const noEffect = yield* propose("octo/web", [{ _tag: "AddRule", rule: { action: "*", repo: "octo/*", mode: "allow" } }])
      assert.lengthOf(noEffect.noEffect, 1)
      assert.lengthOf(pushedTo(world, handset), 2)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("a start announces each agent's open proposals that no notice named, and none that changes nothing (C264)", () => {
    const world = new TestWorld()
    return Effect.gen(function* () {
      const { handset } = yield* ready
      const first = yield* propose("octo/web")
      const second = yield* propose("octo/api")
      const silent = yield* propose("octo/web", [{ _tag: "AddRule", rule: { action: "*", repo: "octo/*", mode: "allow" } }])
      assert.lengthOf(silent.noEffect, 1)
      assert.lengthOf(pushedTo(world, handset), 1)
      yield* startNotices
      assert.deepStrictEqual(pushedTo(world, handset).slice(1), [
        {
          title: "scro: proposal to review",
          body: "machine laptop proposes a policy change",
          url: `http://localhost:3000/proposals/${second.id}`,
          waits: [`proposal:${second.id}`],
          waiting: {
            count: 3,
            ids: [first.id, second.id, silent.id].map((id) => `proposal:${id}`),
            unread: ["vault", "keys", "tokens"],
            partial: false,
          },
        },
      ])
      yield* startNotices
      assert.lengthOf(pushedTo(world, handset), 2)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("a device that mutes a kind gets no push of it, and only its own session can mute it", () => {
    const world = new TestWorld()
    return Effect.gen(function* () {
      const { browser, handset } = yield* ready
      const endpoint = handset.subscription.endpoint
      const stranger = new TestBrowser()
      yield* setUp(stranger, newAuthenticator())
      assert.strictEqual((yield* stranger.post(pushMute, "/api/push/muted", { endpoint, muted: ["proposal"] })).status, 404)
      const muted = yield* browser.post(pushMute, "/api/push/muted", { endpoint, muted: ["proposal"] })
      assert.deepStrictEqual(muted.body, { ok: true, muted: ["proposal"] })
      // The subscription names what it mutes when the page registers it again.
      assert.deepStrictEqual((yield* browser.post(pushSubscribe, "/api/push/subscribe", handset.subscription)).body, {
        ok: true,
        muted: ["proposal"],
      })
      yield* propose("octo/web")
      assert.lengthOf(pushedTo(world, handset), 0)
      yield* (yield* Notifier).notify({ kind: "lock", title: "The vault locked", body: "Locked.", url: "https://vault.example" })
      assert.lengthOf(pushedTo(world, handset), 1)
      // The ntfy topic gets every kind.
      assert.include(world.notices, "machine laptop proposes a change to the github policy")
      // A security notice reaches every device, whatever it mutes (C289).
      yield* browser.post(pushMute, "/api/push/muted", { endpoint, muted: ["lock"] })
      yield* (yield* Notifier).notify({ kind: "lock", title: "The vault locked", body: "Locked.", url: "https://vault.example" })
      assert.lengthOf(pushedTo(world, handset), 1)
      yield* (yield* Notifier).notify({ kind: "lock", title: "iPhone started removing passkey YubiKey", body: "…", url: "https://vault.example", everyDevice: true })
      assert.lengthOf(pushedTo(world, handset), 2)
    }).pipe(Effect.provide(worldLayer(world)))
  })
})
