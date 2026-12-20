// The enforced sign-in handoff chain, executed end to end on the JavaScript
// side: the real fragment builder (client.ts), the real vault-page parser and
// finish-body block (proxy/internal/admin/assets/app.js, extracted verbatim),
// producing the exact body the proxy's ceremony-MAC verification consumes
// (pinned Go-side in proxy/internal/admin/devices_test.go). Regression: the
// fragment dropped `expires` and the finish body never sent `expires_at_s`
// or `ui_device_id`, so every enforced browser sign-in refused
// `ceremony_mac_invalid` at the proxy.
import { assert, describe, it } from "@effect/vitest"
import { readFileSync } from "node:fs"
import { signInFragment } from "./client"
import type { R21SignInStarted } from "./device-proof"

const appJs = readFileSync(new URL("../../../../../proxy/internal/admin/assets/app.js", import.meta.url), "utf8")

const extract = (startMarker: string, endMarker: string): string => {
  const start = appJs.indexOf(startMarker)
  assert.isAbove(start, -1, `app.js lost ${startMarker}`)
  const end = appJs.indexOf(endMarker, start)
  assert.isAbove(end, -1, `app.js lost the end of ${startMarker}`)
  return appJs.slice(start, end + endMarker.length)
}

type Handoff = {
  readonly kind?: string
  readonly invalid?: boolean
  readonly ceremonyId?: string
  readonly gateCeremonyMac?: string
  readonly expiresAtS?: string
}
type Ceremony = { readonly v?: { readonly change?: Record<string, unknown> } }

const parseHandoff: (fragment: string) => Handoff | null = new Function(
  `${extract("function parseR21SigninHandoff", "\n}\n")}; return parseR21SigninHandoff`,
)()
const finishBlock = extract('if (ho0.kind === "signin" && ho0.gateCeremonyMac) {', "\n  }\n")
const applyFinishBody = (ho0: Handoff, c: Ceremony, body: Record<string, unknown>): void => {
  new Function("ho0", "c", "body", finishBlock)(ho0, c, body)
}

const started: R21SignInStarted = {
  nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAA",
  vaultUrl: "https://vault.example.com",
  ceremony_id: "AAECAwQFBgcICQoLDA0ODw",
  gate_ceremony_mac: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  expires_at_s: "1797739200",
}

const finishBody = (change: Record<string, unknown>): Record<string, unknown> => {
  const ho0 = parseHandoff(`#${signInFragment(started)}`)
  assert.isNotNull(ho0)
  const body: Record<string, unknown> = { ceremony_id: ho0?.ceremonyId, assertion: {} }
  applyFinishBody(ho0 ?? {}, { v: { change } }, body)
  return body
}

describe("the enforced sign-in handoff chain (fragment -> vault parse -> finish body)", () => {
  it("first bind: the fragment's expiry and the change's device id and bind hash reach the finish body", () => {
    const ho0 = parseHandoff(`#${signInFragment(started)}`)
    assert.deepStrictEqual(
      { ceremonyId: ho0?.ceremonyId, gateCeremonyMac: ho0?.gateCeremonyMac, expiresAtS: ho0?.expiresAtS },
      {
        ceremonyId: "AAECAwQFBgcICQoLDA0ODw",
        gateCeremonyMac: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        expiresAtS: "1797739200",
      },
    )
    assert.deepStrictEqual(finishBody({ uiDeviceId: "dev-bind-1", uiBindNonceHash: "bindhash123" }), {
      ceremony_id: "AAECAwQFBgcICQoLDA0ODw",
      assertion: {},
      gate_ceremony_mac: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      expires_at_s: "1797739200",
      ui_bind_nonce_hash: "bindhash123",
      ui_device_id: "dev-bind-1",
    })
  })

  it("already bound: the empty bind hash is sent empty, beside the same expiry and device id", () => {
    assert.deepStrictEqual(finishBody({ uiDeviceId: "dev-bind-1", uiBindNonceHash: "" }), {
      ceremony_id: "AAECAwQFBgcICQoLDA0ODw",
      assertion: {},
      gate_ceremony_mac: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      expires_at_s: "1797739200",
      ui_bind_nonce_hash: "",
      ui_device_id: "dev-bind-1",
    })
  })

  it("refuses a MAC handoff whose expiry is missing or not digits (the tampered-fragment negative)", () => {
    const withoutExpires = signInFragment(started).replace("&expires=1797739200", "")
    assert.deepStrictEqual(parseHandoff(`#${withoutExpires}`), { kind: "signin", invalid: true })
    const tampered = signInFragment(started).replace("expires=1797739200", "expires=soon")
    assert.deepStrictEqual(parseHandoff(`#${tampered}`), { kind: "signin", invalid: true })
  })
})

describe("readJSON attaches the vault.read proof with the real method (app.js)", () => {
  type AttachFn = (
    headers: Record<string, string>,
    method: string,
    path: string,
    rawBody: string,
  ) => Promise<void>
  type FetchFn = (
    path: string,
    init: unknown,
  ) => Promise<{ readonly status: number; readonly ok: boolean; readonly json: () => Promise<unknown> }>
  type RefusalCtor = new (message: string, code?: string | null) => Error & { readonly code: string | null }
  type Rm = { readonly refusalMessage: (data: unknown) => string | null }

  const makeReadJSON = (
    attachVaultReadProof: AttachFn,
    fetchFn: FetchFn,
    Refusal: RefusalCtor,
    rm: Rm,
  ): (method: string, path: string, body?: unknown) => Promise<unknown> =>
    new Function(
      "attachVaultReadProof",
      "fetch",
      "Refusal",
      "rm",
      `${extract("function isProtectedVaultPath", "\n}\n")}; ${extract("async function readJSON", "\n}\n")}; return readJSON`,
    )(attachVaultReadProof, fetchFn, Refusal, rm)

  it("passes the method through: POST check-key attaches, POST passkey-offers does not, GET passkey-offers attaches", async () => {
    const calls: Array<{ method: string; path: string; rawBody: string }> = []
    const attach: AttachFn = async (_headers, method, path, rawBody) => {
      calls.push({ method, path, rawBody })
    }
    const fetchFn: FetchFn = async () => ({ status: 200, ok: true, json: async () => ({ ok: true }) })
    class Refusal extends Error {
      readonly code: string | null
      constructor(message: string, code: string | null = null) {
        super(message)
        this.code = code
      }
    }
    const readJSON = makeReadJSON(attach, fetchFn, Refusal, { refusalMessage: () => null })

    assert.deepStrictEqual(await readJSON("POST", "/v1/check-key", { x: 1 }), { ok: true })
    assert.deepStrictEqual(calls, [{ method: "POST", path: "/v1/check-key", rawBody: '{"x":1}' }])

    calls.length = 0
    assert.deepStrictEqual(await readJSON("POST", "/v1/passkey-offers", { x: 1 }), { ok: true })
    assert.deepStrictEqual(calls, [])

    assert.deepStrictEqual(await readJSON("GET", "/v1/passkey-offers"), { ok: true })
    assert.deepStrictEqual(calls, [{ method: "GET", path: "/v1/passkey-offers", rawBody: "" }])
  })
})
