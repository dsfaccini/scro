// The service worker, `public/sw.js`, run in a VM context with a fake `self`: what a push shows, what a tap opens (C118), what a sweep closes and badges (C263), and R21 ES384 sweep proofs + safe-skip invariants.
import { readFileSync } from "node:fs"
import { runInNewContext } from "node:vm"
import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"
import { Ok, SessionStatus } from "../../lib/api"
import {
  StaleSessionError,
  clearSessionBinding,
  finishBoundSignIn,
  getJson,
  handOff,
  prefetchVaultUrl,
  startBoundSignIn,
} from "../../lib/client"
import { EnforcementDowngradeError, loadSignInTx, saveSignInTx } from "../../lib/device-proof"

const source = readFileSync(new URL("../../../public/sw.js", import.meta.url), "utf8")
const uiOrigin = "https://scro.example.com"
const ShownData = Schema.Struct({ url: Schema.String })
const ProofEnvelope = Schema.Struct({
  alg: Schema.Literal("ES384"),
  device_id: Schema.String,
  device_revocation_version: Schema.String,
  enforcement_generation: Schema.String,
  format: Schema.Literal("http_v1"),
  global_signout_epoch: Schema.String,
  key_id: Schema.String,
  purpose: Schema.Literal("gate.read"),
  request_nonce: Schema.String,
  session_binding_id: Schema.String,
  signature: Schema.String,
  timestamp_s: Schema.String,
  v: Schema.Literal(1),
})

interface Shown {
  readonly title: unknown
  readonly options: Record<string, unknown>
  closed: boolean
}

interface MockUiKey {
  readonly version: 1
  readonly alg: "ES384"
  readonly uiDeviceId: string
  readonly privateKey: CryptoKey
}

const makeMockIndexedDb = (record: MockUiKey | null, sessionToken?: string | null) => {
  const entries = new Map<string, unknown>()
  if (record !== null) entries.set("primary", record)
  if (sessionToken !== undefined && sessionToken !== null) {
    entries.set("cookie-free-session-token", sessionToken)
  }
  return {
    open: () => {
      const req: {
        result: unknown
        onsuccess: (() => void) | null
        onerror: (() => void) | null
        onupgradeneeded: (() => void) | null
      } = { result: null, onsuccess: null, onerror: null, onupgradeneeded: null }
      queueMicrotask(() => {
        const db = {
          objectStoreNames: { contains: () => true },
          createObjectStore: () => undefined,
          close: () => undefined,
          transaction: () => ({
            objectStore: () => ({
              get: (key: string) => {
                const getReq: { result: unknown; onsuccess: (() => void) | null; onerror: (() => void) | null } = {
                  result: entries.get(key) ?? undefined,
                  onsuccess: null,
                  onerror: null,
                }
                queueMicrotask(() => getReq.onsuccess?.())
                return getReq
              },
            }),
          }),
        }
        req.result = db
        req.onsuccess?.()
      })
      return req
    },
  }
}

/**
 * Runs the worker on the UI origin, where `GET /api/session` answers
 * `session` and `GET /api/waiting` answers what `setWaiting` last set, or
 * `waitingStatus` (default 401) before. Each event resolves once its
 * `waitUntil` promises settle.
 */
const worker = (
  session: unknown,
  options: {
    readonly uiKey?: MockUiKey | null
    readonly origin?: string
    readonly sessionToken?: string | null
  } = {},
) => {
  const listeners = new Map<string, (event: unknown) => void>()
  const shown: Array<Shown> = []
  const opened: Array<unknown> = []
  const badges: Array<number | "cleared"> = []
  const posted: Array<unknown> = []
  const sessionHeaders: Array<Record<string, string>> = []
  const waitingHeaders: Array<Record<string, string>> = []
  let waiting: unknown = null
  let waitingStatus = 401
  const waits: Array<Promise<unknown>> = []
  const waitUntil = (promise: Promise<unknown>) => {
    waits.push(promise)
  }
  const dispatch = async (type: string, event: object) => {
    listeners.get(type)?.({ ...event, waitUntil })
    await Promise.all(waits.splice(0))
  }
  const self = {
    location: { origin: options.origin ?? uiOrigin },
    addEventListener: (type: string, listener: (event: unknown) => void) => listeners.set(type, listener),
    skipWaiting: () => undefined,
    navigator: {
      setAppBadge: async (count: number) => void badges.push(count),
      clearAppBadge: async () => void badges.push("cleared"),
    },
    registration: {
      showNotification: async (title: unknown, opts: Record<string, unknown>) => void shown.push({ title, options: opts, closed: false }),
      getNotifications: async () =>
        shown
          .filter((n) => !n.closed)
          .map((n) => ({
            data: n.options["data"],
            close: () => {
              n.closed = true
            },
          })),
    },
    clients: {
      openWindow: async (url: unknown) => void opened.push(url),
      matchAll: async () => [{ postMessage: (message: unknown) => void posted.push(message) }],
    },
  }
  const fetch = async (path: unknown, init?: { readonly headers?: Record<string, string> }) => {
    if (path === "/api/session") {
      sessionHeaders.push(init?.headers ?? {})
      return new Response(JSON.stringify(session))
    }
    if (path === "/api/waiting") {
      waitingHeaders.push(init?.headers ?? {})
      return waiting === null ? new Response(null, { status: waitingStatus }) : new Response(JSON.stringify(waiting))
    }
    return new Response(null, { status: 404 })
  }
  const context: Record<string, unknown> = {
    self,
    fetch,
    URL,
    Response,
    TextEncoder,
    Uint8Array,
    btoa,
    crypto: globalThis.crypto,
  }
  if (options.uiKey !== undefined || options.sessionToken !== undefined) {
    context["indexedDB"] = makeMockIndexedDb(options.uiKey ?? null, options.sessionToken)
  }
  runInNewContext(source, context)
  return {
    shown,
    opened,
    badges,
    posted,
    sessionHeaders,
    waitingHeaders,
    /** The titles of the notifications still shown. */
    open: () => shown.filter((n) => !n.closed).map((n) => n.title),
    setWaiting: (answer: unknown, status: number = 401) => {
      waiting = answer
      waitingStatus = status
    },
    push: (payload: unknown) => dispatch("push", { data: { json: () => payload } }),
    message: (data: unknown) => dispatch("message", { data }),
    tap: (n: Shown) => dispatch("notificationclick", { notification: { close: () => undefined, data: n.options["data"] } }),
  }
}

/** Delivers one push with `payload`, taps the notification it shows, and resolves with the page it keeps and the pages the tap opened. */
const pushAndTap = async (session: unknown, payload: unknown) => {
  const sw = worker(session)
  await sw.push(payload)
  assert.lengthOf(sw.shown, 1)
  const [first] = sw.shown
  if (first === undefined) throw new Error("no notification")
  await sw.tap(first)
  return { kept: Schema.decodeUnknownSync(ShownData)(first.options["data"]).url, opened: sw.opened }
}

/** A push's waiting list: `ids`, `count` of them, every proxy read made. */
const listing = (ids: ReadonlyArray<string>, count = ids.length) => ({ count, ids, unread: [], partial: false })

const approvalNotice = (id: string, waiting: ReadonlyArray<string>) => ({
  title: `approval ${id}`,
  body: "pr.merge",
  url: `${uiOrigin}/approvals/${id}`,
  waits: [`approval:${id}`],
  waiting: listing(waiting.map((w) => `approval:${w}`)),
})

const vaultUrl = "https://vault.example.com"

const makeES384TestKey = async (): Promise<MockUiKey> => {
  const pair = await globalThis.crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, false, ["sign", "verify"])
  const pubRaw = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", pair.publicKey))
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", pubRaw))
  let bin = ""
  for (const b of digest) bin += String.fromCharCode(b)
  const uiDeviceId = btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
  return { version: 1, alg: "ES384", uiDeviceId, privateKey: pair.privateKey }
}

describe("the service worker", () => {
  const session = { signedIn: true, vaultUrl: `${vaultUrl}/`, vault: "unlocked" }

  it("opens a lock alert's vault page on a tap, the vault page the UI origin's own session names", async () => {
    const tapped = await pushAndTap(session, { title: "scro: vault locked", body: "locked at 03:00 UTC", url: vaultUrl })
    assert.deepStrictEqual(tapped, { kept: `${vaultUrl}/`, opened: [`${vaultUrl}/`] })
  })

  it("opens a page of the UI origin, an approval marked as opened from a notification, and the approvals page for any other origin", async () => {
    assert.deepStrictEqual(await pushAndTap(session, { title: "scro: approval needed", body: "pr.merge", url: `${uiOrigin}/approvals/apr_x` }), {
      kept: `${uiOrigin}/approvals/apr_x`,
      opened: [`${uiOrigin}/approvals/apr_x?from=notification`],
    })
    assert.deepStrictEqual(await pushAndTap(session, { title: "scro", body: "2 waiting", url: `${uiOrigin}/approvals` }), {
      kept: `${uiOrigin}/approvals`,
      opened: [`${uiOrigin}/approvals`],
    })
    for (const url of ["https://evil.example/approvals", "https://vault.example.com.evil.example/", "javascript:alert(1)"]) {
      assert.deepStrictEqual(await pushAndTap(session, { title: "scro", body: "x", url }), { kept: "/approvals", opened: ["/approvals"] }, url)
    }
    const noVault = await pushAndTap({ signedIn: false, vaultUrl: null }, { title: "scro", body: "x", url: vaultUrl })
    assert.deepStrictEqual(noVault, { kept: "/approvals", opened: ["/approvals"] })
  })

  it("shows a notification with no actions, so nothing can be approved from it (spar 3.1)", async () => {
    const sw = worker(session)
    await sw.push({ ...approvalNotice("apr_a", ["apr_a"]), actions: [{ action: "approve", title: "Approve" }] })
    assert.deepStrictEqual(Object.keys(sw.shown[0]?.options ?? {}).toSorted(), ["body", "data", "tag"])
  })

  it("honors notice.tag for R21 security notices, omits waiting sweep, and routes #device-review to pinned vault origin", async () => {
    const sw = worker(session)
    await sw.push(approvalNotice("apr_a", ["apr_a"]))
    await sw.push({
      title: "New device sign-in waiting",
      body: "Started 2026-12-14 00:00 UTC. Open scro to review or stop it.",
      url: `${vaultUrl}/#device-review=YXR0ZW1wdC1icm93c2VyMQ`,
      tag: "scro-sec:ZXZ0LW9wZW5lZC0wMDAwMQ",
      waits: [],
    })
    const sec = sw.shown[1]
    assert.isDefined(sec)
    if (sec === undefined) return
    assert.strictEqual(sec.options["tag"], "scro-sec:ZXZ0LW9wZW5lZC0wMDAwMQ")
    assert.deepStrictEqual(Object.keys(sec.options).toSorted(), ["body", "data", "tag"])
    // Omitted `waiting` leaves prior badge and approval notification untouched.
    assert.deepStrictEqual(sw.badges, [1])
    assert.deepStrictEqual(sw.open(), ["approval apr_a", "New device sign-in waiting"])
    await sw.tap(sec)
    assert.deepStrictEqual(sw.opened, [`${vaultUrl}/#device-review=YXR0ZW1wdC1icm93c2VyMQ`])
  })

  it("a push badges the waiting count and closes the notifications whose waiting ids the list no longer names; a scan's stays", async () => {
    const sw = worker(session)
    await sw.push({ title: "Scan found 2 secrets", body: "x", url: `${uiOrigin}/scan`, waiting: listing([]) })
    await sw.push(approvalNotice("apr_a", ["apr_a"]))
    await sw.push({
      title: "scro: approvals needed",
      body: "machine laptop has 2 requests to decide",
      url: `${uiOrigin}/approvals`,
      waits: ["approval:apr_b", "approval:apr_c"],
      waiting: listing(["approval:apr_a", "approval:apr_b", "approval:apr_c"]),
    })
    assert.deepStrictEqual(sw.badges, ["cleared", 1, 3])
    assert.lengthOf(sw.open(), 3)
    assert.deepStrictEqual(sw.shown[1]?.options["data"], { url: `${uiOrigin}/approvals/apr_a`, waits: ["approval:apr_a"] })

    // apr_a and apr_b were decided elsewhere; apr_c still waits, so the agent's notice stays.
    await sw.push(approvalNotice("apr_d", ["apr_c", "apr_d"]))
    assert.deepStrictEqual(sw.open(), ["Scan found 2 secrets", "scro: approvals needed", "approval apr_d"])
    assert.strictEqual(sw.badges.at(-1), 2)

    // A list cut to fit the push closes nothing, and still badges the count.
    await sw.push({ ...approvalNotice("apr_e", ["apr_e"]), waiting: { ...listing(["approval:apr_e"], 2), partial: true } })
    assert.lengthOf(sw.open(), 4)
    assert.strictEqual(sw.badges.at(-1), 2)

    // A push without a list, as an older gate sends, sweeps nothing.
    await sw.push({ title: "scro", body: "x", url: `${uiOrigin}/approvals` })
    assert.lengthOf(sw.open(), 5)
    assert.lengthOf(sw.badges, 5)
    // Each push tells the open pages to read the list again.
    assert.deepStrictEqual(sw.posted, ["waiting", "waiting", "waiting", "waiting", "waiting", "waiting"])
  })

  it("a notice from a proxy read stays while that read fails, and closes once a read leaves its id out", async () => {
    const sw = worker(session)
    await sw.push({ title: "key r1", body: "x", url: `${vaultUrl}/#request=r1`, waits: ["request:r1"], waiting: listing(["request:r1"]) })
    await sw.push({ title: "passkey p1", body: "x", url: `${vaultUrl}/#passkeys`, waits: ["passkey-offer:p1"], waiting: listing(["passkey-offer:p1", "request:r1"]) })
    await sw.push({ title: "locks soon", body: "x", url: vaultUrl, waits: ["vault:window@w"], waiting: listing(["vault:window@w", "passkey-offer:p1", "request:r1"]) })
    await sw.push({
      title: "token",
      body: "x",
      url: `${vaultUrl}/#renew=t`,
      waits: ["token:t@x:86400"],
      waiting: listing(["vault:window@w", "passkey-offer:p1", "request:r1", "token:t@x:86400"]),
    })
    // The token's stage was viewed; the notice read and the vault state read failed.
    await sw.push({ ...approvalNotice("apr_a", ["apr_a"]), waiting: { ...listing(["approval:apr_a"]), unread: ["vault", "keys"] } })
    assert.deepStrictEqual(sw.open(), ["key r1", "passkey p1", "locks soon", "approval apr_a"])

    // The reads came back without them.
    await sw.push(approvalNotice("apr_b", ["apr_a", "apr_b"]))
    assert.deepStrictEqual(sw.open(), ["approval apr_a", "approval apr_b"])
  })

  it("a page's sweep reads the waiting list, closes what it no longer names, keeps what holds, and clears the badge at zero", async () => {
    const sw = worker({ ...session, vault: "locked" })
    await sw.push(approvalNotice("apr_a", ["apr_a"]))
    // The person's own lock holds without counting.
    const lock = { title: "The vault was locked with a passkey", body: "x", url: vaultUrl, waits: ["vault:locked@l"] }
    await sw.push({ ...lock, waiting: listing(["approval:apr_a", "vault:locked@l"], 1) })
    const token = { title: "The token expires in 4 h", body: "x", url: `${vaultUrl}/#renew=t`, waits: ["token:t@x:14400"] }
    await sw.push({ ...token, waiting: listing(["approval:apr_a", "token:t@x:14400", "vault:locked@l"], 2) })

    // Signed out: no list to read, and the session says the vault is still locked.
    await sw.message("sweep")
    assert.lengthOf(sw.open(), 3)
    assert.deepStrictEqual(sw.badges, [1, 1, 2])

    // The token's row was viewed.
    sw.setWaiting({ count: 1, items: [{ kind: "approval", id: "approval:apr_a" }], unread: [], holding: ["vault:locked@l"] })
    await sw.message("sweep")
    assert.deepStrictEqual(sw.open(), ["approval apr_a", "The vault was locked with a passkey"])
    assert.strictEqual(sw.badges.at(-1), 1)

    // apr_a was decided.
    sw.setWaiting({ count: 0, items: [], unread: [], holding: ["vault:locked@l"] })
    await sw.message("sweep")
    assert.deepStrictEqual(sw.open(), ["The vault was locked with a passkey"])
    assert.strictEqual(sw.badges.at(-1), "cleared")

    sw.setWaiting({ count: 0, items: [], unread: [], holding: [] })
    await sw.message("sweep")
    assert.deepStrictEqual(sw.open(), [])

    await sw.message("anything else")
    assert.lengthOf(sw.badges, 6)
  })

  it("signs GET /api/waiting with ES384 K_ui in R21 enforced mode and safe-skips on missing K_ui or 401/403/409/503 refusals", async () => {
    const uiKey = await makeES384TestKey()
    const enforcedSession = {
      ...session,
      enforcementMode: "enforced",
      sessionBinding: {
        gate_binding_id: "Z2JpbmQta25vd24tMDAwMQ",
        vault_id: "1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216",
        device_id: "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo",
        ui_device_id: uiKey.uiDeviceId,
        enforcement_generation: "1",
        device_revocation_version: "1",
        global_signout_epoch: "1",
      },
    }

    // 1. Authorized sweep sends valid ES384 http_v1 X-Scro-Device-Proof and sweeps cleanly.
    const swAuthed = worker(enforcedSession, { uiKey })
    await swAuthed.push(approvalNotice("apr_a", ["apr_a"]))
    swAuthed.setWaiting({ count: 0, items: [], unread: [], holding: [] })
    await swAuthed.message("sweep")
    assert.lengthOf(swAuthed.waitingHeaders, 1)
    const rawProof = swAuthed.waitingHeaders[0]?.["X-Scro-Device-Proof"]
    assert.isDefined(rawProof)
    if (rawProof !== undefined) {
      const padded = rawProof.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (rawProof.length % 4)) % 4)
      const decoded = Schema.decodeUnknownSync(ProofEnvelope)(JSON.parse(Buffer.from(padded, "base64").toString("utf8")))
      assert.strictEqual(decoded.key_id, uiKey.uiDeviceId)
      assert.strictEqual(decoded.session_binding_id, "Z2JpbmQta25vd24tMDAwMQ")
    }
    assert.deepStrictEqual(swAuthed.open(), [])
    assert.strictEqual(swAuthed.badges.at(-1), "cleared")

    // 2. Missing K_ui safe-skips without calling /api/waiting or clearing existing badge/notices.
    const swMissingKey = worker(enforcedSession, { uiKey: null })
    await swMissingKey.push(approvalNotice("apr_a", ["apr_a"]))
    await swMissingKey.message("sweep")
    assert.lengthOf(swMissingKey.waitingHeaders, 0)
    assert.deepStrictEqual(swMissingKey.open(), ["approval apr_a"])
    assert.deepStrictEqual(swMissingKey.badges, [1])

    // 3. Refusals (401/403/409/503) safe-skip and preserve current display and badge.
    for (const status of [401, 403, 409, 503]) {
      const swRefused = worker(enforcedSession, { uiKey })
      await swRefused.push(approvalNotice("apr_a", ["apr_a"]))
      swRefused.setWaiting(null, status)
      await swRefused.message("sweep")
      assert.deepStrictEqual(swRefused.open(), ["approval apr_a"], `status ${status} must preserve open notifications`)
      assert.deepStrictEqual(swRefused.badges, [1], `status ${status} must preserve badge`)
    }
  })

  it("sends X-Scro-Session on cookie-free MagicDNS origins and safe-skips when signed out", async () => {
    const magicOrigin = "http://scro-gate.localhost:8444"
    const uiKey = await makeES384TestKey()
    const token = "v2.magic.session.token"
    const enforcedSession = {
      ...session,
      sessionTransport: "header",
      enforcementMode: "enforced",
      sessionBinding: {
        gate_binding_id: "Z2JpbmQta25vd24tMDAwMQ",
        vault_id: "1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216",
        device_id: "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo",
        ui_device_id: uiKey.uiDeviceId,
        enforcement_generation: "1",
        device_revocation_version: "1",
        global_signout_epoch: "1",
      },
    }

    const swAuthed = worker(enforcedSession, {
      origin: magicOrigin,
      uiKey,
      sessionToken: token,
    })
    await swAuthed.push(approvalNotice("apr_m1", ["apr_m1"]))
    swAuthed.setWaiting({ count: 0, items: [], unread: [], holding: [] })
    await swAuthed.message("sweep")
    assert.isAtLeast(swAuthed.sessionHeaders.length, 1)
    for (const hdrs of swAuthed.sessionHeaders) {
      assert.deepStrictEqual(hdrs, { "X-Scro-Session": token })
    }
    assert.lengthOf(swAuthed.waitingHeaders, 1)
    assert.strictEqual(swAuthed.waitingHeaders[0]?.["X-Scro-Session"], token)
    assert.isDefined(swAuthed.waitingHeaders[0]?.["X-Scro-Device-Proof"])
    assert.deepStrictEqual(swAuthed.open(), [])
    assert.strictEqual(swAuthed.badges.at(-1), "cleared")

    const swSignedOut = worker(
      {
        ...session,
        signedIn: false,
        vault: "unlocked",
        sessionTransport: "header",
        enforcementMode: "enforced",
        sessionBinding: null,
      },
      {
        origin: magicOrigin,
        uiKey,
        sessionToken: null,
      },
    )
    await swSignedOut.push(approvalNotice("apr_m2", ["apr_m2"]))
    await swSignedOut.push({ title: "locked", waits: ["vault:locked@1"], body: "x", url: vaultUrl })
    await swSignedOut.message("sweep")
    assert.isAtLeast(swSignedOut.sessionHeaders.length, 1)
    for (const hdrs of swSignedOut.sessionHeaders) {
      assert.deepStrictEqual(hdrs, {})
    }
    assert.lengthOf(swSignedOut.waitingHeaders, 0)
    assert.deepStrictEqual(swSignedOut.open(), ["approval apr_m2"])
    assert.deepStrictEqual(swSignedOut.badges, [1])
  })

  it("signed out, a sweep closes the vault's notices once the session names another state, and keeps them while the read fails", async () => {
    for (const [vault, open] of [
      [null, ["locks soon", "locked", "unreachable", "both"]],
      ["unlocked", ["locks soon"]],
      ["locked", ["locked"]],
      ["uninitialized", []],
    ] as const) {
      const sw = worker({ ...session, signedIn: false, vault })
      await sw.push({ title: "locks soon", waits: ["vault:window@w"], body: "x", url: vaultUrl })
      await sw.push({ title: "locked", waits: ["vault:locked@l"], body: "x", url: vaultUrl })
      await sw.push({ title: "unreachable", waits: ["vault:unreachable@1"], body: "x", url: vaultUrl })
      // A notice that also names an approval needs the list.
      await sw.push({ title: "both", waits: ["vault:locked@l", "approval:apr_a"], body: "x", url: vaultUrl })
      await sw.message("sweep")
      assert.deepStrictEqual(sw.open(), vault === null ? [...open] : [...open, "both"], String(vault))
    }
  })
})

const withPatchedGlobals = async (
  patches: Readonly<Record<string, unknown>>,
  body: () => Promise<void>,
): Promise<void> => {
  const saved = new Map<string, PropertyDescriptor | undefined>()
  for (const [key, value] of Object.entries(patches)) {
    saved.set(key, Object.getOwnPropertyDescriptor(globalThis, key))
    Object.defineProperty(globalThis, key, { value, configurable: true, writable: true })
  }
  try {
    await body()
  } finally {
    clearSessionBinding()
    for (const [key, desc] of saved) {
      if (desc === undefined) {
        Reflect.deleteProperty(globalThis, key)
      } else {
        Object.defineProperty(globalThis, key, desc)
      }
    }
  }
}

const makeMemoryStorage = (): Storage => {
  const store = new Map<string, string>()
  return {
    get length() {
      return store.size
    },
    clear: () => store.clear(),
    getItem: (key: string) => store.get(key) ?? null,
    key: (index: number) => Array.from(store.keys())[index] ?? null,
    removeItem: (key: string) => void store.delete(key),
    setItem: (key: string, value: string) => void store.set(key, String(value)),
  }
}

const makeFullUiKeyRecord = async (): Promise<{
  readonly version: 1
  readonly alg: "ES384"
  readonly uiDeviceId: string
  readonly publicKeyB97: string
  readonly publicKeyRaw: Uint8Array
  readonly privateKey: CryptoKey
  readonly publicKey: CryptoKey
  readonly createdAt: string
}> => {
  const pair = await globalThis.crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, false, ["sign", "verify"])
  const publicKeyRaw = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", pair.publicKey))
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", publicKeyRaw))
  const enc = (bytes: Uint8Array) => {
    let bin = ""
    for (const b of bytes) bin += String.fromCharCode(b)
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
  }
  return {
    version: 1,
    alg: "ES384",
    uiDeviceId: enc(digest),
    publicKeyB97: enc(publicKeyRaw),
    publicKeyRaw,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    createdAt: "2026-12-14T00:00:00Z",
  }
}

describe("Gate browser client single-epoch session fencing", () => {
  it("refuses to publish a held finishBoundSignIn after session invalidation and refuses to dispatch a held protected proof after session change", async () => {
    const uiKey = await makeFullUiKeyRecord()
    const storage = makeMemoryStorage()
    const ceremonyId = "Y2VyZW1vbnktZmluaXNoMQ"
    const vaultId = "1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216"
    const binding = {
      gate_binding_id: "Z2JpbmQta25vd24tMDAwMQ",
      vault_id: vaultId,
      device_id: "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo",
      ui_device_id: uiKey.uiDeviceId,
      enforcement_generation: "1",
      device_revocation_version: "1",
      global_signout_epoch: "1",
    }

    const hooks: {
      releaseFinishFetch: (() => void) | null
      finishFetchStarted: (() => void) | null
      releaseKeyLoad: (() => void) | null
      keyLoadStarted: (() => void) | null
      holdNextKeyLoad: boolean
    } = {
      releaseFinishFetch: null,
      finishFetchStarted: null,
      releaseKeyLoad: null,
      keyLoadStarted: null,
      holdNextKeyLoad: false,
    }
    const finishFetchPromise = new Promise<void>((resolve) => {
      hooks.finishFetchStarted = resolve
    })
    const protectedFetches: Array<string> = []

    const indexedDBStub = {
      open: () => {
        const req: {
          result: unknown
          onsuccess: (() => void) | null
          onerror: (() => void) | null
          onupgradeneeded: (() => void) | null
        } = { result: null, onsuccess: null, onerror: null, onupgradeneeded: null }
        queueMicrotask(() => {
          req.result = {
            objectStoreNames: { contains: () => true },
            createObjectStore: () => undefined,
            close: () => undefined,
            transaction: () => ({
              objectStore: () => ({
                get: () => {
                  const getReq: { result: unknown; onsuccess: (() => void) | null; onerror: (() => void) | null } = {
                    result: uiKey,
                    onsuccess: null,
                    onerror: null,
                  }
                  if (hooks.holdNextKeyLoad) {
                    hooks.holdNextKeyLoad = false
                    hooks.keyLoadStarted?.()
                    hooks.releaseKeyLoad = () => getReq.onsuccess?.()
                  } else {
                    queueMicrotask(() => getReq.onsuccess?.())
                  }
                  return getReq
                },
              }),
            }),
          }
          req.onsuccess?.()
        })
        return req
      },
    }

    const fakeFetch = async (input: unknown): Promise<Response> => {
      const path = String(input)
      if (path === "/api/signin/finish") {
        hooks.finishFetchStarted?.()
        await new Promise<void>((resolve) => {
          hooks.releaseFinishFetch = resolve
        })
        return new Response(JSON.stringify({ ok: true, sessionBinding: binding }), { status: 200 })
      }
      if (path === "/api/session") {
        return new Response(
          JSON.stringify({
            signedIn: true,
            vaultUrl: `${vaultUrl}/`,
            vaultId,
            enforcementMode: "enforced",
            enforcementGeneration: "1",
            sessionBinding: binding,
          }),
          { status: 200 },
        )
      }
      protectedFetches.push(path)
      return new Response(JSON.stringify({ ok: true }), { status: 200 })
    }

    await withPatchedGlobals(
      {
        window: { location: { origin: uiOrigin } },
        sessionStorage: storage,
        localStorage: makeMemoryStorage(),
        indexedDB: indexedDBStub,
        fetch: fakeFetch,
      },
      async () => {
        clearSessionBinding()
        // 1. Held finishBoundSignIn invalidated by clearSessionBinding() MUST reject and NOT publish or retire tx.
        saveSignInTx({
          ceremony_id: ceremonyId,
          signin_tx_binding_id: "dHgtYmluZGluZy0wMDAwMQ",
          ui_bind_nonce_hash: "",
          vault_id: vaultId,
          enforcement_generation: "1",
          vault_origin: vaultUrl,
        })
        const finishPending = finishBoundSignIn(ceremonyId, "signin-code-1")
        await finishFetchPromise
        clearSessionBinding()
        hooks.releaseFinishFetch?.()
        let finishErr: unknown = null
        try {
          await finishPending
        } catch (cause) {
          finishErr = cause
        }
        assert.isTrue(finishErr instanceof StaleSessionError)
        assert.isNotNull(loadSignInTx(ceremonyId))

        // 2. Protected getJson whose key load is held across clearSessionBinding() MUST abort before dispatching fetch.
        const keyHoldReady = new Promise<void>((resolve) => {
          hooks.keyLoadStarted = resolve
        })
        hooks.holdNextKeyLoad = true
        const readPending = getJson("/api/waiting", Ok)
        await keyHoldReady
        clearSessionBinding()
        hooks.releaseKeyLoad?.()
        let readErr: unknown = null
        try {
          await readPending
        } catch (cause) {
          readErr = cause
        }
        assert.isTrue(readErr instanceof StaleSessionError)
        assert.deepStrictEqual(protectedFetches, [])

        // 3. Actual /api/session refresh: identical refresh stays stable; owner replacement, vault-origin change, and sign-out invalidate held proofs.
        const bindingB = {
          ...binding,
          gate_binding_id: "Z2JpbmQta25vd24tMDAwMg",
          device_id: "Q000uxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZp",
        }
        const StartBody = Schema.Struct({
          ceremony_id: Schema.optionalKey(Schema.String),
        })
        const decodeStartBody = Schema.decodeUnknownOption(StartBody)
        const sessionPayload = (
          signedIn: boolean,
          nextBinding: typeof binding | null,
          nextVaultUrl: string | null = `${vaultUrl}/`,
        ) => ({
          setupRequired: false,
          passkeysAvailable: true,
          vault: "unlocked",
          signedIn,
          vaultUrl: nextVaultUrl,
          vaultId,
          enforcementMode: "enforced",
          enforcementGeneration: "1",
          sessionBinding: nextBinding,
        })
        const sessionState: {
          body: Record<string, unknown>
          holdNextSession: boolean
          sessionStarted: (() => void) | null
          releaseSession: (() => void) | null
          holdNextSessionJson: boolean
          sessionJsonStarted: (() => void) | null
          releaseSessionJson: (() => void) | null
          holdNextStartFetch: boolean
          startFetchStarted: (() => void) | null
          releaseStartFetch: (() => void) | null
          startCeremonyIds: Array<string>
          protectedCalls: Array<{ readonly path: string; readonly hasProof: boolean }>
        } = {
          body: sessionPayload(true, binding),
          holdNextSession: false,
          sessionStarted: null,
          releaseSession: null,
          holdNextSessionJson: false,
          sessionJsonStarted: null,
          releaseSessionJson: null,
          holdNextStartFetch: false,
          startFetchStarted: null,
          releaseStartFetch: null,
          startCeremonyIds: [],
          protectedCalls: [],
        }

        await withPatchedGlobals(
          {
            fetch: async (input: unknown, init?: RequestInit): Promise<Response> => {
              const path = String(input)
              if (path === "/api/session") {
                const reply = JSON.stringify(sessionState.body)
                if (sessionState.holdNextSession) {
                  sessionState.holdNextSession = false
                  sessionState.sessionStarted?.()
                  await new Promise<void>((resolve) => {
                    sessionState.releaseSession = resolve
                  })
                }
                const resp = new Response(reply, { status: 200 })
                if (sessionState.holdNextSessionJson) {
                  sessionState.holdNextSessionJson = false
                  const parsedBody: unknown = JSON.parse(reply)
                  resp.json = () =>
                    new Promise<unknown>((resolve) => {
                      sessionState.sessionJsonStarted?.()
                      sessionState.releaseSessionJson = () => resolve(parsedBody)
                    })
                }
                return resp
              }
              if (path === "/api/signin/start") {
                const raw = typeof init?.body === "string" ? init.body : "{}"
                const parsed: unknown = JSON.parse(raw)
                const decoded = decodeStartBody(parsed)
                const cid =
                  decoded._tag === "Some" && decoded.value.ceremony_id !== undefined
                    ? decoded.value.ceremony_id
                    : "Y2VyZW1vbnktZGVmYXVsdA"
                sessionState.startCeremonyIds.push(cid)
                if (sessionState.holdNextStartFetch) {
                  sessionState.holdNextStartFetch = false
                  sessionState.startFetchStarted?.()
                  await new Promise<void>((resolve) => {
                    sessionState.releaseStartFetch = resolve
                  })
                }
                return new Response(
                  JSON.stringify({
                    nonce: `nonce-${sessionState.startCeremonyIds.length}`,
                    vaultUrl: `${vaultUrl}/`,
                    ceremony_id: cid,
                    gate_ceremony_mac: "bWFjLTAwMDE",
                    vault_id: vaultId,
                    enforcement_generation: "1",
                  }),
                  { status: 200 },
                )
              }
              const hdrs = init?.headers
              const hasProof =
                hdrs !== undefined &&
                typeof hdrs === "object" &&
                !(hdrs instanceof Headers) &&
                !Array.isArray(hdrs) &&
                typeof hdrs["X-Scro-Device-Proof"] === "string"
              sessionState.protectedCalls.push({ path, hasProof })
              return new Response(JSON.stringify({ ok: true }), { status: 200 })
            },
          },
          async () => {
            // 3a. Identical /api/session refresh while proof key load is held MUST stay stable and dispatch.
            clearSessionBinding()
            sessionState.body = sessionPayload(true, binding)
            await getJson("/api/session", SessionStatus)
            const stableHold = new Promise<void>((resolve) => {
              hooks.keyLoadStarted = resolve
            })
            hooks.holdNextKeyLoad = true
            const stableRead = getJson("/api/waiting", Ok)
            await stableHold
            await getJson("/api/session", SessionStatus)
            hooks.releaseKeyLoad?.()
            const stableRes = await stableRead
            assert.strictEqual(stableRes.ok, true)
            assert.strictEqual(sessionState.protectedCalls.length, 1)
            assert.strictEqual(sessionState.protectedCalls[0]?.hasProof, true)

            // 3b. /api/session returning a different binding while proof key load is held MUST abort before dispatch.
            sessionState.protectedCalls.length = 0
            const replaceHold = new Promise<void>((resolve) => {
              hooks.keyLoadStarted = resolve
            })
            hooks.holdNextKeyLoad = true
            const replaceRead = getJson("/api/waiting", Ok)
            await replaceHold
            sessionState.body = sessionPayload(true, bindingB)
            await getJson("/api/session", SessionStatus)
            hooks.releaseKeyLoad?.()
            let replaceErr: unknown = null
            try {
              await replaceRead
            } catch (cause) {
              replaceErr = cause
            }
            assert.isTrue(replaceErr instanceof StaleSessionError)
            assert.deepStrictEqual(sessionState.protectedCalls, [])

            // 3c. /api/session changing vaultUrl origin while proof key load is held MUST abort before dispatch.
            const originHold = new Promise<void>((resolve) => {
              hooks.keyLoadStarted = resolve
            })
            hooks.holdNextKeyLoad = true
            const originRead = getJson("/api/waiting", Ok)
            await originHold
            sessionState.body = sessionPayload(true, bindingB, "https://vault-other.example.com/")
            await getJson("/api/session", SessionStatus)
            hooks.releaseKeyLoad?.()
            let originErr: unknown = null
            try {
              await originRead
            } catch (cause) {
              originErr = cause
            }
            assert.isTrue(originErr instanceof StaleSessionError)
            assert.deepStrictEqual(sessionState.protectedCalls, [])

            // 3d. /api/session returning signedIn: false while proof key load is held MUST abort before dispatch.
            const signoutHold = new Promise<void>((resolve) => {
              hooks.keyLoadStarted = resolve
            })
            hooks.holdNextKeyLoad = true
            const signoutRead = getJson("/api/waiting", Ok)
            await signoutHold
            sessionState.body = sessionPayload(false, null)
            await getJson("/api/session", SessionStatus)
            hooks.releaseKeyLoad?.()
            let signoutErr: unknown = null
            try {
              await signoutRead
            } catch (cause) {
              signoutErr = cause
            }
            assert.isTrue(signoutErr instanceof StaleSessionError)
            assert.deepStrictEqual(sessionState.protectedCalls, [])

            // 3e. Held lazy /api/session bootstrap superseded by a newer /api/session MUST NOT adopt the new binding.
            clearSessionBinding()
            sessionState.body = sessionPayload(true, binding)
            const bootHold = new Promise<void>((resolve) => {
              sessionState.sessionStarted = resolve
            })
            sessionState.holdNextSession = true
            const bootRead = getJson("/api/waiting", Ok)
            await bootHold
            sessionState.body = sessionPayload(true, bindingB)
            await getJson("/api/session", SessionStatus)
            sessionState.releaseSession?.()
            let bootErr: unknown = null
            try {
              await bootRead
            } catch (cause) {
              bootErr = cause
            }
            assert.isTrue(bootErr instanceof StaleSessionError)
            assert.deepStrictEqual(sessionState.protectedCalls, [])

            // 3e2. Held lazy /api/session bootstrap superseded by clearSessionBinding() MUST abort before dispatch.
            clearSessionBinding()
            sessionState.body = sessionPayload(true, binding)
            const bootClearHold = new Promise<void>((resolve) => {
              sessionState.sessionStarted = resolve
            })
            sessionState.holdNextSession = true
            const bootClearRead = getJson("/api/waiting", Ok)
            await bootClearHold
            clearSessionBinding()
            sessionState.releaseSession?.()
            let bootClearErr: unknown = null
            try {
              await bootClearRead
            } catch (cause) {
              bootClearErr = cause
            }
            assert.isTrue(bootClearErr instanceof StaleSessionError)
            assert.deepStrictEqual(sessionState.protectedCalls, [])

            // 3f. Overlapping startBoundSignIn: first start held at key load MUST abort before dispatch and tx save.
            const start1Hold = new Promise<void>((resolve) => {
              hooks.keyLoadStarted = resolve
            })
            hooks.holdNextKeyLoad = true
            const start1 = startBoundSignIn(`${vaultUrl}/`, "bind-nonce-1")
            await start1Hold
            const start2Res = await startBoundSignIn(`${vaultUrl}/`, "bind-nonce-2")
            assert.strictEqual(sessionState.startCeremonyIds.length, 1)
            const start2Cid = sessionState.startCeremonyIds[0] ?? ""
            assert.isTrue(start2Res.fragment.includes(`ceremony=${start2Cid}`))
            assert.isNotNull(loadSignInTx(start2Cid))
            hooks.releaseKeyLoad?.()
            let start1Err: unknown = null
            try {
              await start1
            } catch (cause) {
              start1Err = cause
            }
            assert.isTrue(start1Err instanceof StaleSessionError)
            assert.strictEqual(sessionState.startCeremonyIds.length, 1)

            // 3g. Held startBoundSignIn HTTP response superseded by clearSessionBinding() MUST abort before saving tx.
            const start3Hold = new Promise<void>((resolve) => {
              sessionState.startFetchStarted = resolve
            })
            sessionState.holdNextStartFetch = true
            const start3 = startBoundSignIn(`${vaultUrl}/`, "bind-nonce-3")
            await start3Hold
            const start3Cid = sessionState.startCeremonyIds[1] ?? ""
            clearSessionBinding()
            sessionState.releaseStartFetch?.()
            let start3Err: unknown = null
            try {
              await start3
            } catch (cause) {
              start3Err = cause
            }
            assert.isTrue(start3Err instanceof StaleSessionError)
            assert.isNull(loadSignInTx(start3Cid))

            // 3h. Held direct /api/session arriving after a newer /api/session changed owner/origin MUST reject
            //     before delivering stale data and MUST NOT supply the next handOff URL.
            const assignedHrefs: Array<string> = []
            await withPatchedGlobals(
              {
                window: {
                  location: {
                    origin: uiOrigin,
                    assign: (href: string) => {
                      assignedHrefs.push(href)
                    },
                  },
                },
              },
              async () => {
                clearSessionBinding()
                const oldVault = "https://vault-old.example.com/"
                const newVault = "https://vault-new.example.com/"
                sessionState.body = sessionPayload(true, binding, oldVault)
                const staleHold = new Promise<void>((resolve) => {
                  sessionState.sessionStarted = resolve
                })
                sessionState.holdNextSession = true
                const staleSessionRead = getJson("/api/session", SessionStatus)
                await staleHold
                sessionState.body = sessionPayload(true, bindingB, newVault)
                const freshSession = await getJson("/api/session", SessionStatus)
                assert.strictEqual(freshSession.vaultUrl, newVault)
                sessionState.releaseSession?.()
                let staleSessionErr: unknown = null
                try {
                  await staleSessionRead
                } catch (cause) {
                  staleSessionErr = cause
                }
                assert.isTrue(staleSessionErr instanceof StaleSessionError)
                await handOff("approval=apr_fresh")
                assert.deepStrictEqual(assignedHrefs, [`${newVault}#approval=apr_fresh`])

                // 3i. Same-tuple idempotency: overlapping direct /api/session with identical authority tuple succeeds.
                const idemHold = new Promise<void>((resolve) => {
                  sessionState.sessionStarted = resolve
                })
                sessionState.holdNextSession = true
                const idemFirst = getJson("/api/session", SessionStatus)
                await idemHold
                const idemSecond = await getJson("/api/session", SessionStatus)
                assert.strictEqual(idemSecond.vaultUrl, newVault)
                sessionState.releaseSession?.()
                const idemFirstRes = await idemFirst
                assert.strictEqual(idemFirstRes.vaultUrl, newVault)

                // 3j. Previously prefetched Vault URL is retired when /api/session replaces or clears vaultUrl.
                assignedHrefs.length = 0
                clearSessionBinding()
                sessionState.body = sessionPayload(true, binding, oldVault)
                prefetchVaultUrl()
                await handOff("approval=apr_old")
                assert.deepStrictEqual(assignedHrefs, [`${oldVault}#approval=apr_old`])

                const replacedVault = "https://vault-replaced.example.com/"
                sessionState.body = sessionPayload(true, bindingB, replacedVault)
                await getJson("/api/session", SessionStatus)
                await handOff("approval=apr_replaced")
                assert.deepStrictEqual(assignedHrefs, [
                  `${oldVault}#approval=apr_old`,
                  `${replacedVault}#approval=apr_replaced`,
                ])

                sessionState.body = sessionPayload(false, null, null)
                await getJson("/api/session", SessionStatus)
                let removedErr: unknown = null
                try {
                  await handOff("approval=apr_removed")
                } catch (cause) {
                  removedErr = cause
                }
                assert.isTrue(removedErr instanceof Error)
                assert.strictEqual(assignedHrefs.length, 2)

                // 3k. In-flight handOff already awaiting its Vault URL when /api/session replaces authority
                //     MUST reject without navigating to the stale URL; subsequent handOff uses the current URL.
                assignedHrefs.length = 0
                clearSessionBinding()
                const staleHandoffVault = "https://vault-inflight-stale.example.com/"
                const currentHandoffVault = "https://vault-inflight-current.example.com/"
                sessionState.body = sessionPayload(true, binding, staleHandoffVault)
                const handoffHold = new Promise<void>((resolve) => {
                  sessionState.sessionStarted = resolve
                })
                sessionState.holdNextSession = true
                const inflightHandoff = handOff("approval=apr_inflight")
                await handoffHold
                sessionState.body = sessionPayload(true, bindingB, currentHandoffVault)
                const updatedSession = await getJson("/api/session", SessionStatus)
                assert.strictEqual(updatedSession.vaultUrl, currentHandoffVault)
                sessionState.releaseSession?.()
                let inflightErr: unknown = null
                try {
                  await inflightHandoff
                } catch (cause) {
                  inflightErr = cause
                }
                assert.isTrue(inflightErr instanceof StaleSessionError)
                assert.deepStrictEqual(assignedHrefs, [])
                await handOff("approval=apr_current")
                assert.deepStrictEqual(assignedHrefs, [`${currentHandoffVault}#approval=apr_current`])

                // Helper: release a held /api/session response.json() and invoke handOff() one microtask
                // later (while the prior authority snapshot is still live so vaultUrl() resolves to it,
                // then /api/session commits the new authority strictly BEFORE handOff() resumes its
                // post-resolution guard).
                const runHandoffAcrossSessionCommit = async (
                  nextBody: Record<string, unknown>,
                  fragment: string,
                ): Promise<{ readonly session: SessionStatus; readonly handoffErr: unknown }> => {
                  const jsonReady = new Promise<void>((resolve) => {
                    sessionState.sessionJsonStarted = resolve
                  })
                  sessionState.body = nextBody
                  sessionState.holdNextSessionJson = true
                  const sessionReq = getJson("/api/session", SessionStatus)
                  await jsonReady
                  const pending: { promise: Promise<unknown> | null } = { promise: null }
                  sessionState.releaseSessionJson?.()
                  queueMicrotask(() => {
                    pending.promise = handOff(fragment).then(
                      () => null,
                      (cause: unknown) => cause,
                    )
                  })
                  const session = await sessionReq
                  if (pending.promise === null) {
                    throw new Error("expected queued handOff to start before session settled")
                  }
                  const handoffErr = await pending.promise
                  return { session, handoffErr }
                }

                // 3l. Held AFTER URL resolution (direct handOff post-resolution guard):
                //     replacement binding at the EXACT SAME Vault URL MUST reject with zero navigation.
                assignedHrefs.length = 0
                clearSessionBinding()
                const sameUrl = "https://vault-same.example.com/v1/"
                sessionState.body = sessionPayload(true, binding, sameUrl)
                await getJson("/api/session", SessionStatus)
                const sameUrlOut = await runHandoffAcrossSessionCommit(
                  sessionPayload(true, bindingB, sameUrl),
                  "approval=apr_same_url_replace",
                )
                assert.strictEqual(sameUrlOut.session.vaultUrl, sameUrl)
                assert.isTrue(sameUrlOut.handoffErr instanceof StaleSessionError)
                assert.deepStrictEqual(assignedHrefs, [])

                // 3m. Held AFTER URL resolution: same-origin URL path change (same binding) MUST reject with zero navigation.
                const nextPathUrl = "https://vault-same.example.com/v2/"
                const pathChangeOut = await runHandoffAcrossSessionCommit(
                  sessionPayload(true, bindingB, nextPathUrl),
                  "approval=apr_path_change",
                )
                assert.strictEqual(pathChangeOut.session.vaultUrl, nextPathUrl)
                assert.isTrue(pathChangeOut.handoffErr instanceof StaleSessionError)
                assert.deepStrictEqual(assignedHrefs, [])

                // 3n. Held AFTER URL resolution: identical-tuple control succeeds and navigates cleanly.
                const idemOut = await runHandoffAcrossSessionCommit(
                  sessionPayload(true, bindingB, nextPathUrl),
                  "approval=apr_idem_after_resolve",
                )
                assert.strictEqual(idemOut.session.vaultUrl, nextPathUrl)
                assert.isNull(idemOut.handoffErr)
                assert.deepStrictEqual(assignedHrefs, [`${nextPathUrl}#approval=apr_idem_after_resolve`])

                // 3o. Held AFTER URL resolution: URL withdrawal (vaultUrl: null) MUST reject with zero navigation.
                assignedHrefs.length = 0
                const withdrawOut = await runHandoffAcrossSessionCommit(
                  sessionPayload(false, null, null),
                  "approval=apr_withdraw",
                )
                assert.isNull(withdrawOut.session.vaultUrl)
                assert.isTrue(withdrawOut.handoffErr instanceof StaleSessionError)
                assert.deepStrictEqual(assignedHrefs, [])

                // 3p. Cold handOff control: cold /api/session read establishes its own current snapshot and navigates cleanly.
                clearSessionBinding()
                const coldVault = "https://vault-cold.example.com/"
                sessionState.body = sessionPayload(true, binding, coldVault)
                await handOff("approval=apr_cold")
                assert.deepStrictEqual(assignedHrefs, [`${coldVault}#approval=apr_cold`])

                // 3q. Cold concurrent mount: direct /api/session, lazy bootstrap (/api/waiting), and
                //     handOff() racing on identical authority succeed in BOTH completion orders, in both
                //     enforced and staged modes.
                const stagedSessionPayload = (signedIn: boolean, nextVaultUrl: string | null) => ({
                  setupRequired: false,
                  passkeysAvailable: true,
                  vault: "unlocked",
                  signedIn,
                  vaultUrl: nextVaultUrl,
                })
                const modes: ReadonlyArray<"enforced" | "staged"> = ["enforced", "staged"]
                const orders: ReadonlyArray<"session-first" | "bootstrap-first"> = ["session-first", "bootstrap-first"]
                for (const mode of modes) {
                  const payload =
                    mode === "enforced"
                      ? sessionPayload(true, binding, coldVault)
                      : stagedSessionPayload(true, coldVault)
                  for (const order of orders) {
                    const queued: Array<{ readonly release: () => void }> = []
                    let arrived = 0
                    const waiters: Array<{ readonly target: number; readonly resolve: () => void }> = []
                    const waitForSessions = (target: number) =>
                      arrived >= target
                        ? Promise.resolve()
                        : new Promise<void>((resolve) => {
                            waiters.push({ target, resolve })
                          })
                    const calls: Array<{ readonly path: string; readonly hasProof: boolean }> = []
                    assignedHrefs.length = 0
                    await withPatchedGlobals(
                      {
                        fetch: async (input: unknown, init?: RequestInit): Promise<Response> => {
                          const path = String(input)
                          if (path === "/api/session") {
                            const bodyText = JSON.stringify(payload)
                            arrived += 1
                            for (const w of waiters) {
                              if (arrived >= w.target) w.resolve()
                            }
                            await new Promise<void>((resolve) => {
                              queued.push({ release: resolve })
                            })
                            return new Response(bodyText, { status: 200 })
                          }
                          const hdrs = init?.headers
                          const hasProof =
                            hdrs !== undefined &&
                            typeof hdrs === "object" &&
                            !(hdrs instanceof Headers) &&
                            !Array.isArray(hdrs) &&
                            typeof hdrs["X-Scro-Device-Proof"] === "string"
                          calls.push({ path, hasProof })
                          return new Response(JSON.stringify({ ok: true }), { status: 200 })
                        },
                      },
                      async () => {
                        clearSessionBinding()
                        const sessionReq = getJson("/api/session", SessionStatus)
                        await waitForSessions(1)
                        const protectedReq = getJson("/api/waiting", Ok)
                        await waitForSessions(2)
                        const handoffReq = handOff(`approval=apr_${mode}_${order}`)
                        await waitForSessions(3)
                        if (order === "session-first") {
                          queued[0]?.release()
                          await sessionReq
                          queued[1]?.release()
                          queued[2]?.release()
                        } else {
                          queued[1]?.release()
                          await protectedReq
                          queued[0]?.release()
                          queued[2]?.release()
                        }
                        const [sess, prot] = await Promise.all([sessionReq, protectedReq, handoffReq])
                        assert.strictEqual(sess.vaultUrl, coldVault)
                        assert.strictEqual(prot.ok, true)
                        assert.strictEqual(calls.length, 1)
                        assert.strictEqual(calls[0]?.hasProof, mode === "enforced")
                        assert.deepStrictEqual(assignedHrefs, [`${coldVault}#approval=apr_${mode}_${order}`])
                      },
                    )
                  }
                }

                // 3r. Cold concurrent staged-mode signedIn mismatch MUST reject the stale cold read.
                clearSessionBinding()
                sessionState.body = stagedSessionPayload(false, coldVault)
                const stagedMismatchHold = new Promise<void>((resolve) => {
                  sessionState.sessionStarted = resolve
                })
                sessionState.holdNextSession = true
                const staleSignedOutRead = getJson("/api/session", SessionStatus)
                await stagedMismatchHold
                sessionState.body = stagedSessionPayload(true, coldVault)
                const liveSignedIn = await getJson("/api/session", SessionStatus)
                assert.strictEqual(liveSignedIn.signedIn, true)
                sessionState.releaseSession?.()
                let stagedMismatchErr: unknown = null
                try {
                  await staleSignedOutRead
                } catch (cause) {
                  stagedMismatchErr = cause
                }
                assert.isTrue(stagedMismatchErr instanceof StaleSessionError)

                // 3s. Cold concurrent A -> B -> A oscillation MUST still reject the held cold read
                //     because an intervening authority replacement advanced authorityResetEpoch.
                clearSessionBinding()
                sessionState.body = sessionPayload(true, binding, coldVault)
                const abaHold = new Promise<void>((resolve) => {
                  sessionState.sessionStarted = resolve
                })
                sessionState.holdNextSession = true
                const heldColdA = getJson("/api/session", SessionStatus)
                await abaHold
                await getJson("/api/session", SessionStatus)
                sessionState.body = sessionPayload(true, bindingB, coldVault)
                await getJson("/api/session", SessionStatus)
                sessionState.body = sessionPayload(true, binding, coldVault)
                await getJson("/api/session", SessionStatus)
                sessionState.releaseSession?.()
                let abaErr: unknown = null
                try {
                  await heldColdA
                } catch (cause) {
                  abaErr = cause
                }
                assert.isTrue(abaErr instanceof StaleSessionError)

                // 3t. Post-finishBoundSignIn: concurrent /api/session hydrating vaultUrl for the exact
                //     same (binding, vaultOrigin) preserves an in-flight enforced protected call, while
                //     a disagreeing binding still aborts it with StaleSessionError before dispatch.
                const finishHydrate = async (nextSessionBody: Record<string, unknown>) => {
                  const dispatched: Array<string> = []
                  let resultErr: unknown = null
                  await withPatchedGlobals(
                    {
                      fetch: async (input: unknown): Promise<Response> => {
                        const path = String(input)
                        if (path === "/api/signin/finish") {
                          return new Response(JSON.stringify({ ok: true, sessionBinding: binding }), { status: 200 })
                        }
                        if (path === "/api/session") {
                          return new Response(JSON.stringify(nextSessionBody), { status: 200 })
                        }
                        dispatched.push(path)
                        return new Response(JSON.stringify({ ok: true }), { status: 200 })
                      },
                    },
                    async () => {
                      clearSessionBinding()
                      saveSignInTx({
                        ceremony_id: ceremonyId,
                        signin_tx_binding_id: "dHgtYmluZGluZy0wMDAwMg",
                        ui_bind_nonce_hash: "",
                        vault_id: vaultId,
                        enforcement_generation: "1",
                        vault_origin: vaultUrl,
                      })
                      await finishBoundSignIn(ceremonyId, "signin-code-hydrate")
                      const holdKey = new Promise<void>((resolve) => {
                        hooks.keyLoadStarted = resolve
                      })
                      hooks.holdNextKeyLoad = true
                      const protectedReq = getJson("/api/waiting", Ok)
                      await holdKey
                      await getJson("/api/session", SessionStatus)
                      hooks.releaseKeyLoad?.()
                      try {
                        await protectedReq
                      } catch (cause) {
                        resultErr = cause
                      }
                    },
                  )
                  return { dispatched, resultErr }
                }
                const hydrateOk = await finishHydrate(sessionPayload(true, binding, `${vaultUrl}/`))
                assert.isNull(hydrateOk.resultErr)
                assert.deepStrictEqual(hydrateOk.dispatched, ["/api/waiting"])
                const hydrateDisagree = await finishHydrate(sessionPayload(true, bindingB, `${vaultUrl}/`))
                assert.isTrue(hydrateDisagree.resultErr instanceof StaleSessionError)
                assert.deepStrictEqual(hydrateDisagree.dispatched, [])
                const hydrateModeDisagree = await finishHydrate({
                  ...sessionPayload(true, binding, `${vaultUrl}/`),
                  enforcementMode: "fenced",
                })
                assert.isTrue(hydrateModeDisagree.resultErr instanceof StaleSessionError)
                assert.deepStrictEqual(hydrateModeDisagree.dispatched, [])
                const hydrateAbsentEnvelope = await finishHydrate({
                  ...stagedSessionPayload(true, `${vaultUrl}/`),
                  sessionBinding: binding,
                })
                assert.isTrue(hydrateAbsentEnvelope.resultErr instanceof StaleSessionError)
                assert.deepStrictEqual(hydrateAbsentEnvelope.dispatched, [])

                // 3u. Signed-out (null binding, same URL) synthetic envelope-authority controls:
                //     differing Vault ID, enforcement mode, enforcement generation, or explicit R21 vs
                //     absent legacy staged gen-0 MUST fail closed in both orderings across direct
                //     /api/session, handOff() (readWithSnapshot), ensureSessionBootstrap(), and warm
                //     replacements; identical signed-out explicit R21 cold reads still succeed.
                const signedOutR21 = (
                  vId: string | null,
                  mode: "uninitialized" | "staged" | "enforced" | "fenced" | "reset_pending",
                  gen: string,
                ): Record<string, unknown> => ({
                  setupRequired: false,
                  passkeysAvailable: true,
                  vault: "unlocked",
                  signedIn: false,
                  vaultUrl: coldVault,
                  vaultId: vId,
                  enforcementMode: mode,
                  enforcementGeneration: gen,
                  sessionBinding: null,
                })
                const signedOutLegacy = (): Record<string, unknown> => stagedSessionPayload(false, coldVault)
                const synthVaultA = "a".repeat(64)
                const synthVaultB = "b".repeat(64)
                const synthVaultMode = "c".repeat(64)
                const synthVaultLegacy = "e".repeat(64)
                const synthVaultWarm = "f".repeat(64)

                const assertSignedOutColdMismatch = async (
                  makeBodies: (caller: "session" | "handoff" | "bootstrap") => {
                    readonly heldBody: Record<string, unknown>
                    readonly winningBody: Record<string, unknown>
                  },
                  expectDowngrade = false,
                ): Promise<void> => {
                  const callers: ReadonlyArray<"session" | "handoff" | "bootstrap"> = ["session", "handoff", "bootstrap"]
                  for (const caller of callers) {
                    const { heldBody, winningBody } = makeBodies(caller)
                    clearSessionBinding()
                    assignedHrefs.length = 0
                    sessionState.protectedCalls.length = 0
                    sessionState.body = heldBody
                    const hold = new Promise<void>((resolve) => {
                      sessionState.sessionStarted = resolve
                    })
                    sessionState.holdNextSession = true
                    const pending: Promise<unknown> =
                      caller === "session"
                        ? getJson("/api/session", SessionStatus)
                        : caller === "handoff"
                          ? handOff("approval=apr_signedout_mismatch")
                          : getJson("/api/waiting", Ok)
                    await hold
                    sessionState.body = winningBody
                    const winner = await getJson("/api/session", SessionStatus)
                    assert.strictEqual(winner.vaultUrl, coldVault)
                    sessionState.releaseSession?.()
                    let err: unknown = null
                    try {
                      await pending
                    } catch (cause) {
                      err = cause
                    }
                    if (expectDowngrade) {
                      assert.isTrue(err instanceof EnforcementDowngradeError)
                    } else {
                      assert.isTrue(err instanceof StaleSessionError)
                    }
                    assert.deepStrictEqual(assignedHrefs, [])
                    assert.deepStrictEqual(sessionState.protectedCalls, [])
                  }
                }

                // Legacy staged gen-0 (absent fields) vs explicit R21 enforced in BOTH orderings
                await assertSignedOutColdMismatch(() => ({
                  heldBody: signedOutLegacy(),
                  winningBody: signedOutR21(synthVaultLegacy, "enforced", "1"),
                }))
                await assertSignedOutColdMismatch(() => ({
                  heldBody: signedOutR21(synthVaultLegacy, "enforced", "1"),
                  winningBody: signedOutLegacy(),
                }))

                // Legacy absent vs explicit uninitialized gen-0 in BOTH orderings
                await assertSignedOutColdMismatch(() => ({
                  heldBody: signedOutLegacy(),
                  winningBody: signedOutR21(null, "uninitialized", "0"),
                }))
                await assertSignedOutColdMismatch(() => ({
                  heldBody: signedOutR21(null, "uninitialized", "0"),
                  winningBody: signedOutLegacy(),
                }))

                // Distinct Vault IDs (same URL, signed-out null binding, both enforced gen 1) in BOTH orderings
                await assertSignedOutColdMismatch(() => ({
                  heldBody: signedOutR21(synthVaultA, "enforced", "1"),
                  winningBody: signedOutR21(synthVaultB, "enforced", "1"),
                }))
                await assertSignedOutColdMismatch(() => ({
                  heldBody: signedOutR21(synthVaultB, "enforced", "1"),
                  winningBody: signedOutR21(synthVaultA, "enforced", "1"),
                }))

                // Distinct enforcement modes (enforced vs fenced, same Vault ID and gen) in BOTH orderings
                await assertSignedOutColdMismatch(() => ({
                  heldBody: signedOutR21(synthVaultMode, "fenced", "1"),
                  winningBody: signedOutR21(synthVaultMode, "enforced", "1"),
                }))
                await assertSignedOutColdMismatch(() => ({
                  heldBody: signedOutR21(synthVaultMode, "enforced", "1"),
                  winningBody: signedOutR21(synthVaultMode, "fenced", "1"),
                }))

                // Distinct enforcement generations (gen 1 vs gen 2, same Vault ID, both enforced):
                // gen 1 winning then held gen 2 rejects as StaleSessionError; gen 2 winning then held
                // gen 1 rejects with EnforcementDowngradeError (preserving downgrade floor refusal).
                const synthGenVaultId = (tag: string, caller: string) =>
                  `${"d".repeat(60)}${tag}${caller === "session" ? "01" : caller === "handoff" ? "02" : "03"}`
                await assertSignedOutColdMismatch((caller) => {
                  const id = synthGenVaultId("12", caller)
                  return {
                    heldBody: signedOutR21(id, "enforced", "2"),
                    winningBody: signedOutR21(id, "enforced", "1"),
                  }
                }, false)
                await assertSignedOutColdMismatch((caller) => {
                  const id = synthGenVaultId("21", caller)
                  return {
                    heldBody: signedOutR21(id, "enforced", "1"),
                    winningBody: signedOutR21(id, "enforced", "2"),
                  }
                }, true)

                // Warm signed-out replacement (same URL, null binding): explicit <-> legacy and Vault ID change
                // MUST advance authorityResetEpoch and abort a held post-resolution handOff.
                const warmTransitions: ReadonlyArray<readonly [Record<string, unknown>, Record<string, unknown>]> = [
                  [signedOutLegacy(), signedOutR21(synthVaultWarm, "enforced", "1")],
                  [signedOutR21(synthVaultWarm, "enforced", "1"), signedOutLegacy()],
                  [signedOutR21(synthVaultA, "enforced", "1"), signedOutR21(synthVaultB, "enforced", "1")],
                  [signedOutR21(synthVaultMode, "enforced", "1"), signedOutR21(synthVaultMode, "fenced", "1")],
                ]
                for (const [initialBody, replacementBody] of warmTransitions) {
                  assignedHrefs.length = 0
                  clearSessionBinding()
                  sessionState.body = initialBody
                  await getJson("/api/session", SessionStatus)
                  const replacedOut = await runHandoffAcrossSessionCommit(replacementBody, "approval=apr_warm_signedout")
                  assert.strictEqual(replacedOut.session.vaultUrl, coldVault)
                  assert.isTrue(replacedOut.handoffErr instanceof StaleSessionError)
                  assert.deepStrictEqual(assignedHrefs, [])
                }

                // Positive signed-out control: identical cold concurrent explicit R21 reads succeed cleanly.
                clearSessionBinding()
                sessionState.body = signedOutR21(synthVaultA, "enforced", "1")
                const signedOutSameHold = new Promise<void>((resolve) => {
                  sessionState.sessionStarted = resolve
                })
                sessionState.holdNextSession = true
                const signedOutFirst = getJson("/api/session", SessionStatus)
                await signedOutSameHold
                const signedOutSecond = await getJson("/api/session", SessionStatus)
                assert.strictEqual(signedOutSecond.vaultUrl, coldVault)
                sessionState.releaseSession?.()
                const signedOutFirstRes = await signedOutFirst
                assert.strictEqual(signedOutFirstRes.vaultUrl, coldVault)

                // 3v. Zero authority-publication side effect from rejected late cold candidates:
                //     (a) held late same-Vault gen-2 candidate rejected against live gen-1 MUST NOT raise
                //         localStorage or in-memory seenEnforcedGen (subsequent gen-1 read still succeeds);
                //     (b) held late distinct-Vault gen-2 candidate rejected against live Vault MUST NOT
                //         persist any enforcement floor for that late Vault (subsequent gen-1 read succeeds).
                const synthPureSame = `${"1".repeat(60)}0001`
                const synthPureLive = `${"1".repeat(60)}0002`
                const synthPureLate = `${"1".repeat(60)}0003`
                await assertSignedOutColdMismatch(() => ({
                  heldBody: signedOutR21(synthPureSame, "enforced", "2"),
                  winningBody: signedOutR21(synthPureSame, "enforced", "1"),
                }))
                assert.strictEqual(localStorage.getItem(`scro.r21.enforced_gen.${synthPureSame}`), "1")
                clearSessionBinding()
                sessionState.body = signedOutR21(synthPureSame, "enforced", "1")
                const pureSameFollowup = await getJson("/api/session", SessionStatus)
                assert.strictEqual(pureSameFollowup.vaultUrl, coldVault)

                await assertSignedOutColdMismatch(() => ({
                  heldBody: signedOutR21(synthPureLate, "enforced", "2"),
                  winningBody: signedOutR21(synthPureLive, "enforced", "1"),
                }))
                assert.isNull(localStorage.getItem(`scro.r21.enforced_gen.${synthPureLate}`))
                clearSessionBinding()
                sessionState.body = signedOutR21(synthPureLate, "enforced", "1")
                const pureLateFollowup = await getJson("/api/session", SessionStatus)
                assert.strictEqual(pureLateFollowup.vaultUrl, coldVault)
              },
            )
          },
        )

        // 4. EnforcementDowngradeError during lazy /api/session bootstrap MUST propagate and block protected fetch!
        const downgradeStorage = makeMemoryStorage()
        downgradeStorage.setItem(`scro.r21.enforced_gen.${vaultId}`, "2")
        const downgradedFetches: Array<string> = []
        await withPatchedGlobals(
          {
            localStorage: downgradeStorage,
            fetch: async (input: unknown): Promise<Response> => {
              const path = String(input)
              if (path === "/api/session") {
                return new Response(
                  JSON.stringify({
                    signedIn: true,
                    vaultUrl: `${vaultUrl}/`,
                    vaultId,
                    enforcementMode: "staged",
                    enforcementGeneration: "0",
                    sessionBinding: null,
                  }),
                  { status: 200 },
                )
              }
              downgradedFetches.push(path)
              return new Response(JSON.stringify({ ok: true }), { status: 200 })
            },
          },
          async () => {
            clearSessionBinding()
            let dgErr: unknown = null
            try {
              await getJson("/api/waiting", Ok)
            } catch (cause) {
              dgErr = cause
            }
            assert.isTrue(dgErr instanceof EnforcementDowngradeError)
            if (dgErr instanceof EnforcementDowngradeError) {
              assert.strictEqual(dgErr.code, "enforcement_downgrade_refused")
            }
            assert.deepStrictEqual(downgradedFetches, [])
          },
        )
      },
    )
  })
})
