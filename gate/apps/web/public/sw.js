// scro service worker: shows every notice, opens its page on a tap, shows on
// the app's icon how many items wait for the person, of every kind, and
// closes each notification whose waiting items no longer wait (C263). A
// notification carries no actions, so nothing can be approved from it (spar
// 3.1). On iOS, close() leaves a notification younger than 30 s open, so a
// later sweep closes it.
//
// R21 known-device sweep: GET /api/waiting is protected (`purpose: "gate.read"`).
// When GET /api/session reports `sessionBinding`, the worker loads the
// non-extractable ES384 `K_ui` key from UI-origin IndexedDB to sign the sweep.
// Safe-skip invariant: if `K_ui` or owner state is missing, or GET /api/waiting
// returns 401/403/409/503, the sweep skips without altering the app badge or
// closing ordinary waiting notifications.

const UI_KEY_DB_NAME = "scro-ui-device-keys"
const UI_KEY_STORE_NAME = "keys"
const UI_KEY_RECORD_ID = "primary"
const SESSION_TOKEN_RECORD_ID = "cookie-free-session-token"
const EMPTY_BODY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
const swUtf8 = new TextEncoder()

const isCookieFreeOrigin = () => {
  try {
    const url = new URL(self.location.origin)
    return url.protocol === "http:" && url.hostname.toLowerCase() === "scro-gate.localhost"
  } catch {
    return false
  }
}

const swB64u = (bytes) => {
  let bin = ""
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

const swHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")

const swNulJoin = (parts) => {
  const encoded = parts.map((p) => swUtf8.encode(String(p)))
  const total = encoded.reduce((n, b) => n + b.length, 0) + Math.max(0, encoded.length - 1)
  const out = new Uint8Array(total)
  let at = 0
  for (let i = 0; i < encoded.length; i++) {
    if (i > 0) out[at++] = 0
    out.set(encoded[i], at)
    at += encoded[i].length
  }
  return out
}

const swCanonical = (obj) =>
  `{${Object.keys(obj)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${JSON.stringify(obj[k])}`)
    .join(",")}}`

const loadUiKeyFromIdb = () =>
  new Promise((resolve) => {
    if (typeof indexedDB === "undefined") return resolve(null)
    try {
      const openReq = indexedDB.open(UI_KEY_DB_NAME, 1)
      openReq.onupgradeneeded = () => {
        const db = openReq.result
        if (!db.objectStoreNames.contains(UI_KEY_STORE_NAME)) db.createObjectStore(UI_KEY_STORE_NAME)
      }
      openReq.onerror = () => resolve(null)
      openReq.onsuccess = () => {
        const db = openReq.result
        try {
          const tx = db.transaction(UI_KEY_STORE_NAME, "readonly")
          const getReq = tx.objectStore(UI_KEY_STORE_NAME).get(UI_KEY_RECORD_ID)
          getReq.onerror = () => {
            db.close()
            resolve(null)
          }
          getReq.onsuccess = () => {
            const rec = getReq.result
            db.close()
            if (!rec || rec.alg !== "ES384" || !rec.privateKey || !rec.uiDeviceId) return resolve(null)
            resolve(rec)
          }
        } catch {
          db.close()
          resolve(null)
        }
      }
    } catch {
      resolve(null)
    }
  })

const loadCookieFreeSessionTokenFromIdb = () =>
  new Promise((resolve) => {
    if (typeof indexedDB === "undefined") return resolve(null)
    try {
      const openReq = indexedDB.open(UI_KEY_DB_NAME, 1)
      openReq.onupgradeneeded = () => {
        const db = openReq.result
        if (!db.objectStoreNames.contains(UI_KEY_STORE_NAME)) db.createObjectStore(UI_KEY_STORE_NAME)
      }
      openReq.onerror = () => resolve(null)
      openReq.onsuccess = () => {
        const db = openReq.result
        try {
          const tx = db.transaction(UI_KEY_STORE_NAME, "readonly")
          const getReq = tx.objectStore(UI_KEY_STORE_NAME).get(SESSION_TOKEN_RECORD_ID)
          getReq.onerror = () => {
            db.close()
            resolve(null)
          }
          getReq.onsuccess = () => {
            const token = getReq.result
            db.close()
            resolve(typeof token === "string" && token.length > 0 ? token : null)
          }
        } catch {
          db.close()
          resolve(null)
        }
      }
    } catch {
      resolve(null)
    }
  })

const readSessionHeaders = async () => {
  if (!isCookieFreeOrigin()) return undefined
  const token = await loadCookieFreeSessionTokenFromIdb()
  return token === null ? undefined : { "X-Scro-Session": token }
}

let pinnedVaultOrigin = null

const rememberPinnedVaultOrigin = (vaultUrl) => {
  if (typeof vaultUrl !== "string") return null
  try {
    pinnedVaultOrigin = new URL(vaultUrl).origin
    return pinnedVaultOrigin
  } catch {
    return null
  }
}

const buildGateWaitingProof = async (session) => {
  try {
    const binding = session?.sessionBinding
    if (!binding || typeof session.vaultUrl !== "string") return null
    if (typeof crypto === "undefined" || !crypto.subtle) return null
    const key = await loadUiKeyFromIdb()
    if (!key) return null
    const vaultOrigin = rememberPinnedVaultOrigin(session.vaultUrl)
    if (vaultOrigin === null) return null
    const reqDigest = swHex(
      new Uint8Array(await crypto.subtle.digest("SHA-256", swNulJoin(["scro/v1/http-request", "GET", "/api/waiting", EMPTY_BODY_SHA256]))),
    )
    const nonceBytes = new Uint8Array(16)
    crypto.getRandomValues(nonceBytes)
    const requestNonce = swB64u(nonceBytes)
    const timestampS = String(Math.floor(Date.now() / 1000))
    const msg = swNulJoin([
      "scro/v1/device-proof",
      "ES384",
      "gate.read",
      self.location.origin,
      vaultOrigin,
      binding.vault_id,
      binding.enforcement_generation,
      binding.device_revocation_version,
      binding.global_signout_epoch,
      binding.gate_binding_id,
      reqDigest,
      key.uiDeviceId,
      timestampS,
      requestNonce,
    ])
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-384" }, key.privateKey, msg))
    if (sig.length !== 96) return null
    const envelope = swCanonical({
      alg: "ES384",
      device_id: binding.device_id,
      device_revocation_version: binding.device_revocation_version,
      enforcement_generation: binding.enforcement_generation,
      format: "http_v1",
      global_signout_epoch: binding.global_signout_epoch,
      key_id: key.uiDeviceId,
      purpose: "gate.read",
      request_nonce: requestNonce,
      session_binding_id: binding.gate_binding_id,
      signature: swB64u(sig),
      timestamp_s: timestampS,
      v: 1,
    })
    return swB64u(swUtf8.encode(envelope))
  } catch {
    return null
  }
}

const sameOrigin = (url) => {
  try {
    const parsed = new URL(url, self.location.origin)
    return parsed.origin === self.location.origin ? parsed.href : null
  } catch {
    return null
  }
}

// The one other origin a notification may open: the vault page, as this
// origin's own GET /api/session names it, for lock alerts and R21 security
// notices (C117). A push payload alone never picks a cross-origin page.
const vaultPage = async (url) => {
  try {
    const target = new URL(url)
    const sessionHeaders = await readSessionHeaders()
    const response = await fetch("/api/session", sessionHeaders ? { headers: sessionHeaders } : undefined).catch(() => null)
    if (response && response.ok) {
      const session = await response.json().catch(() => null)
      const origin = rememberPinnedVaultOrigin(session?.vaultUrl)
      if (origin !== null) return origin === target.origin ? target.href : null
      return null
    }
    return pinnedVaultOrigin !== null && pinnedVaultOrigin === target.origin ? target.href : null
  } catch {
    return null
  }
}

const strings = (value) => (Array.isArray(value) ? value.filter((item) => typeof item === "string") : [])

// The waiting list as a push or GET /api/waiting names it (C263): how many
// items wait, their waiting ids, the proxy reads that failed, and whether the
// ids were cut. Anything else is null.
const waitingOf = (value) => {
  if (typeof value !== "object" || value === null) return null
  const { count, ids, unread, partial } = value
  if (!Number.isInteger(count) || count < 0) return null
  const items = Array.isArray(value.items) ? strings(value.items.map((item) => item?.id)) : null
  const named = Array.isArray(ids) ? strings(ids) : items
  if (named === null) return null
  // The page's read names the states that hold without waiting apart.
  return { count, ids: [...named, ...strings(value.holding)], unread: strings(unread), partial: partial === true }
}

// The proxy read a waiting id comes from; null for the gate's own.
const sourceOf = (id) =>
  id.startsWith("vault:")
    ? "vault"
    : id.startsWith("offer:") || id.startsWith("request:") || id.startsWith("passkey-offer:")
      ? "keys"
      : id.startsWith("token:")
        ? "tokens"
        : null

// Closes every shown notification `stale` picks.
const closeShown = async (stale) => {
  for (const shown of await self.registration.getNotifications()) if (stale(strings((shown.data ?? {}).waits))) shown.close()
}

// The one sweep: the waiting list's count on the app's icon, cleared at
// zero, and every notification closed whose waiting ids the list no longer
// names, unless the list was cut or the read of an id's source failed. A
// notice of nothing that waits names no id and stays.
const sweep = async (waiting) => {
  if (waiting === null) return
  try {
    if (waiting.count === 0) await self.navigator.clearAppBadge?.()
    else await self.navigator.setAppBadge?.(waiting.count)
  } catch {
    // No badge on this device.
  }
  if (waiting.partial) return
  const listed = new Set(waiting.ids)
  const unread = new Set(waiting.unread)
  await closeShown((waits) => waits.length > 0 && !waits.some((id) => listed.has(id) || unread.has(sourceOf(id))))
}

// Signed out, the vault's notices close by GET /api/session, which needs no
// session: each vault id names the state its notice holds in. `vault` is
// null when the gate could not read it.
const vaultStateOf = (id) =>
  id.startsWith("vault:locked@") ? "locked" : id.startsWith("vault:window@") ? "unlocked" : id.startsWith("vault:unreachable@") ? "unreachable" : null
const sweepVault = async (vault) => {
  if (typeof vault !== "string") return
  await closeShown((waits) => waits.some((id) => vaultStateOf(id) !== null) && waits.every((id) => vaultStateOf(id) !== null && vaultStateOf(id) !== vault))
}

const readJson = async (path, init) => {
  try {
    const response = init === undefined ? await fetch(path) : await fetch(path, init)
    return response.ok ? await response.json() : null
  } catch {
    return null
  }
}

// It holds no cache, so a new version takes over at once.
self.addEventListener("install", () => self.skipWaiting())

self.addEventListener("push", (event) => {
  let notice = { title: "scro", body: "An agent is waiting for your decision.", url: "/approvals" }
  try {
    notice = { ...notice, ...event.data.json() }
  } catch {
    // Show the generic notice.
  }
  event.waitUntil(
    (async () => {
      const url = sameOrigin(notice.url) ?? (await vaultPage(notice.url)) ?? "/approvals"
      const tag = typeof notice.tag === "string" && notice.tag.length > 0 ? notice.tag : String(notice.url)
      await self.registration.showNotification(String(notice.title), {
        body: String(notice.body),
        tag,
        data: { url, waits: strings(notice.waits) },
      })
      await sweep(waitingOf(notice.waiting))
      // An open page reads the list again, so its count and rows move with the push.
      for (const client of await self.clients.matchAll({ type: "window" })) client.postMessage("waiting")
    })(),
  )
})

// A page asks for a sweep when it opens, comes back into view or leaves it.
// In R21 enforced mode, GET /api/waiting requires a valid ES384 K_ui proof
// bound to `sessionBinding`. Missing K_ui or any 401/403/409/503 refusal
// safe-skips without clearing the badge or closing ordinary waiting notices.
self.addEventListener("message", (event) => {
  if (typeof event.data === "object" && event.data !== null && event.data.type === "sweep-result") {
    event.waitUntil(sweep(waitingOf(event.data.waiting)))
    return
  }
  if (event.data !== "sweep") return
  event.waitUntil(
    (async () => {
      const sessionHeaders = await readSessionHeaders()
      const session = await readJson("/api/session", sessionHeaders ? { headers: sessionHeaders } : undefined)
      if (session?.sessionBinding) {
        const proof = await buildGateWaitingProof(session)
        if (proof === null) return
        const headers = sessionHeaders ? { ...sessionHeaders, "X-Scro-Device-Proof": proof } : { "X-Scro-Device-Proof": proof }
        const waiting = waitingOf(await readJson("/api/waiting", { headers }))
        if (waiting !== null) await sweep(waiting)
        return
      }
      if (session?.enforcementMode === "enforced" || session?.enforcementMode === "fenced" || session?.enforcementMode === "reset_pending") {
        // Enforced/fenced with no live sessionBinding: never treat missing owner
        // as an empty Waiting list; only close signed-out vault notices if explicitly signed out.
        if (session?.signedIn === false) await sweepVault(session?.vault)
        return
      }
      const waiting = waitingOf(await readJson("/api/waiting", sessionHeaders ? { headers: sessionHeaders } : undefined))
      if (waiting !== null) return sweep(waiting)
      await sweepVault(session?.vault)
    })(),
  )
})

// An approval opened from a notification starts with the normal opening
// choice, "This request only" or the grant the gate preselects (C351), even in
// the tab of a home-screen app that kept another pick for it
// (C-approval-page-return): the mark tells the page.
const opening = (url) => {
  const page = sameOrigin(url)
  if (page === null) return url
  const parsed = new URL(page)
  if (!/^\/approvals\/apr_[A-Za-z0-9_-]+$/.test(parsed.pathname)) return url
  parsed.searchParams.set("from", "notification")
  return parsed.href
}

self.addEventListener("notificationclick", (event) => {
  event.notification.close()
  event.waitUntil(self.clients.openWindow(opening(event.notification.data.url)))
})
