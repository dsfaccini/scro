import { createHash } from "node:crypto"
import { readFileSync, writeFileSync } from "node:fs"
import { createServer, request } from "node:http"
import { join } from "node:path"
import { Schema } from "effect"
import { expect, it } from "vitest"
import { SignInStarted } from "../../apps/web/src/lib/api"
import { ApprovalQueue } from "../../apps/web/src/lib/approval-api"
import { VaultPage } from "./approver"
import { fixturePhoneOffer, nativeVaultFixture } from "./native-vault-fixture"
import { waitFor } from "./processes"
import { Stack, waitForStagedWitnessReady } from "./stack"
import { Ok, VaultActions } from "./vault-actions"

const manifestPath = process.env["SCRO_NATIVE_FIXTURE_MANIFEST"]
const nativeStack = { adjustableClock: true, passkeyOffers: true, gateOrigin: "https://gate.test" }
const Session = Schema.Struct({ gate: Schema.String, vault: Schema.String })
const Waiting = Schema.Struct({ ids: Schema.Tuple([Schema.String, Schema.String]) })
const Begin = Schema.Struct({ model: Schema.Struct({ request_id: Schema.String }) })
const SignInBegin = Schema.Struct({ ceremony_id: Schema.String, model: Schema.Struct({ signed: Schema.Struct({ change: Schema.String }) }) })
const SignInCode = Schema.Struct({ code: Schema.String })
const Issued = Schema.Struct({ nonce: Schema.String, challenge: Schema.String })
const Events = Schema.Array(Schema.Struct({ event: Schema.String, route: Schema.optionalKey(Schema.String), status: Schema.optionalKey(Schema.Int) }))

it.runIf(manifestPath !== undefined)("serves an isolated native pairing fixture until stopped", async () => {
  if (manifestPath === undefined) throw new Error("native fixture manifest path is missing")
  const stack = await Stack.start(nativeStack)
  try {
    const fixture = await nativeVaultFixture(stack)
    try {
      writeFileSync(manifestPath, `${JSON.stringify(fixture.manifest)}\n`, { flag: "wx", mode: 0o600 })
      await fixture.stopped
    } finally {
      await fixture.close()
    }
  } finally {
    await stack.stop(false)
  }
}, 30 * 60_000)

it("drives the real approval reads, response faults and cold Vault through the native fixture", async () => {
  const healthHeld = Promise.withResolvers<void>()
  const releaseHealth = Promise.withResolvers<void>()
  let holdNextHealth = false
  let approvalBegins = 0
  const stack = await Stack.start({
    ...nativeStack,
    async gateSeam(gateUrl) {
      const server = createServer((req, res) => {
        const path = req.url ?? "/"
        if (path === "/v1/vault/approval.begin") approvalBegins++
        const upstream = request(new URL(path, gateUrl), { method: req.method, headers: req.headers }, (response) => {
          const forward = () => {
            res.writeHead(response.statusCode ?? 502, response.headers)
            response.pipe(res)
          }
          if (holdNextHealth && path === "/api/health") {
            holdNextHealth = false
            healthHeld.resolve()
            void releaseHealth.promise.then(forward)
          } else {
            forward()
          }
        })
        upstream.on("error", () => res.destroy())
        req.pipe(upstream)
      })
      await new Promise<void>((resolve, reject) => {
        server.once("error", reject)
        server.listen(0, "127.0.0.1", resolve)
      })
      const address = server.address()
      if (address === null || typeof address === "string") throw new Error("no private Gate seam port")
      return {
        port: address.port,
        close: () => new Promise<void>((resolve) => {
          releaseHealth.resolve()
          server.close(() => resolve())
          server.closeAllConnections()
        }),
      }
    },
  })
  try {
    const fixture = await nativeVaultFixture(stack)
    try {
      const { controlURL, controlToken, vaultURL, vaultOrigin, gateURL, gateOrigin } = fixture.manifest
      expect(gateOrigin).toBe("https://gate.test")
      expect(vaultOrigin).toBe("https://vault.test")
      const control = async <T>(command: unknown, schema: Schema.Decoder<T>) => {
        const response = await fetch(controlURL, { method: "POST", headers: { authorization: `Bearer ${controlToken}` }, body: JSON.stringify(command) })
        const text = await response.text()
        expect(response.status, text).toBe(200)
        return Schema.decodeUnknownSync(Schema.fromJsonString(schema))(text)
      }
      const ok = Schema.Struct({ ok: Schema.Literal(true) })
      const { ids } = await control({ op: "waiting" }, Waiting)
      const approvalId = ids[0]
      const session = await control({ op: "session" }, Session)
      const client = new VaultPage(vaultURL, vaultOrigin, stack.waitForStagedWitnessReady)
      client.restoreReadCookie(session.vault)
      const gatePost = (path: string, body: unknown, cookie = "") => fetch(`${gateURL}${path}`, {
        method: "POST", headers: { origin: gateOrigin, "content-type": "application/json", cookie }, body: JSON.stringify(body),
      })
      const prepareSignIn = async () => {
        const started = await gatePost("/api/signin/start", {})
        expect(started.status).toBe(200)
        const cookie = started.headers.getSetCookie()[0]?.split(";")[0] ?? ""
        expect(/^__Host-scro-signin=.+/.test(cookie)).toBe(true)
        const { nonce } = Schema.decodeUnknownSync(SignInStarted)(await started.json())
        const signIn = await client.relay("signin.begin", { nonce }, SignInBegin)
        const digest = createHash("sha256").update(signIn.model.signed.change).digest("base64url")
        const assertion = await client.tap(stack.phone, digest)
        const { code } = await client.relay("signin.finish", { ceremony_id: signIn.ceremony_id, assertion }, SignInCode)
        return { code, cookie }
      }
      const finishSignIn = ({ code, cookie }: { code: string; cookie: string }) => gatePost("/api/signin/finish", { code }, cookie)
      const sessionCookie = (response: Response) => {
        expect(response.status).toBe(200)
        const cookies = response.headers.getSetCookie()
        expect(cookies.length).toBe(2)
        const [session = "", cleared = ""] = cookies
        expect(/^__Host-scro-session=.+;.*; Secure$/.test(session)).toBe(true)
        expect(/^__Host-scro-signin=;.*Max-Age=0; Secure$/.test(cleared)).toBe(true)
        return session.split(";")[0] ?? ""
      }
      const signedOut = await new VaultPage(vaultURL, vaultOrigin).call("GET", "/v1/status")
      const bootstrap = await signedOut.json()
      expect(bootstrap).toMatchObject({ passkey_offer_status_v1: true, ui_origin: gateOrigin })
      expect(bootstrap).not.toHaveProperty("passkey_offers")
      expect(bootstrap).not.toHaveProperty("security_changes")
      const signedIn = await client.call("GET", "/v1/status")
      expect(await signedIn.json()).toMatchObject({ passkey_offers: true })
      const beginPath = "/v1/relay/approval.begin"
      const begin = () => client.call("POST", beginPath, { approval_id: approvalId })
      const arm = (method: string, path: string, mode: string, side = "vault") => control({ op: "arm", side, method, path, mode }, ok)
      const waitForHold = (route: string) => waitFor(`the ${route} response to be held`, 5000, async () =>
        (await control({ op: "events" }, Events)).some((e) => e.event === "hold" && e.route === route && e.status === 200) || undefined)
      await arm("POST", beginPath, "stale")
      const staleBegin = await begin()
      expect(staleBegin.status).toBe(401)
      expect(await staleBegin.json()).toMatchObject({ error: "read_tap_needed" })

      await stack.waitForStagedWitnessReady()
      const before = approvalBegins
      holdNextHealth = true
      const staleWitness = begin()
      const readyHealthHeld = Promise.withResolvers<void>()
      const releaseReadyHealth = Promise.withResolvers<void>()
      let probes = 0
      const { vault_id: vaultId } = await stack.vaultState()
      if (vaultId === null || vaultId === undefined) throw new Error("missing fixture Vault identity")
      const ready = waitForStagedWitnessReady(
        stack.browser.baseUrl, join(stack.dir, "fence", "fence.json"), vaultId,
        readFileSync(join(stack.dir, "admission.key")),
        async (url, init) => {
          const response = await fetch(url, init)
          if (++probes === 1) {
            readyHealthHeld.resolve()
            await releaseReadyHealth.promise
          }
          return response
        },
      )
      try {
        await Promise.all([
          Promise.race([
            healthHeld.promise,
            staleWitness.then(() => { throw new Error("relay completed without its held health response") }),
          ]),
          Promise.race([
            readyHealthHeld.promise,
            ready.then(() => { throw new Error("readiness completed without its held health response") }),
          ]),
        ])
        await new VaultActions(stack).act({ kind: "vault.extend", duration_s: 3600 }, Ok)
      } finally {
        releaseHealth.resolve()
        releaseReadyHealth.resolve()
      }
      const refused = await staleWitness
      expect(refused.status).toBe(502)
      expect(await refused.json()).toMatchObject({ error: "gate_incompatible", message: "gate staged witness does not match live Fence" })
      expect(approvalBegins).toBe(before)
      await ready
      expect(probes).toBeGreaterThan(1)
      const begun = await begin()
      expect(begun.status).toBe(200)
      expect(approvalBegins).toBe(before + 1)
      const { model } = Schema.decodeUnknownSync(Begin)(await begun.json())
      const record = `/v1/requests/${model.request_id}`
      await arm("GET", record, "stale")
      const staleRecord = await client.call("GET", record)
      expect(staleRecord.status).toBe(401)
      expect(await staleRecord.json()).toMatchObject({ error: "read_tap_needed" })
      expect((await fetch(`${gateURL}/api/approval?id=${approvalId}`, { headers: { cookie: session.gate } })).status).toBe(200)

      // A real read action commits before its response and Set-Cookie are held.
      const action = { kind: "vault.read" }
      const offered = await client.call("POST", "/v1/challenges", { action })
      const issued = Schema.decodeUnknownSync(Issued)(await offered.json())
      const cred = await client.tap(stack.phone, issued.challenge)
      await arm("POST", "/v1/actions", "hold")
      const heldRead = client.call("POST", "/v1/actions", { action, nonce: issued.nonce, assertion: {
        credential_id: cred.rawId, client_data_json: cred.response.clientDataJSON,
        authenticator_data: cred.response.authenticatorData, signature: cred.response.signature,
      } })
      await waitForHold("/v1/actions")
      const switched = sessionCookie(await finishSignIn(await prepareSignIn()))
      expect(switched !== session.gate).toBe(true)
      const gateSession = await fetch(`${gateURL}/api/session`, { headers: { cookie: switched, origin: gateOrigin } })
      expect(gateSession.status).toBe(200)
      expect(await gateSession.json()).toMatchObject({ signedIn: true })
      await control({ op: "release" }, ok)
      const readCookies = (await heldRead).headers.getSetCookie()
      expect(readCookies.length).toBe(1)
      expect(/^__Host-scro-read=.+;.*; Secure(?:;|$)/.test(readCookies[0] ?? "")).toBe(true)

      const waiting = async (cookie: string) => {
        const response = await fetch(`${gateURL}/api/approvals`, { headers: { cookie, origin: gateOrigin } })
        expect(response.status).toBe(200)
        const queue = Schema.decodeUnknownSync(ApprovalQueue)(await response.json())
        return queue.agents.flatMap((agent) => agent.approvals.map(({ id }) => id)).sort()
      }
      const signIn = await prepareSignIn()
      await arm("POST", "/api/signin/finish", "hold", "gate")
      const heldSignIn = finishSignIn(signIn)
      await waitForHold("/api/signin/finish")
      expect((await waiting(switched)).includes(approvalId)).toBe(true)
      const otherSession = sessionCookie(await finishSignIn(await prepareSignIn()))
      await control({ op: "release" }, ok)
      const latest = sessionCookie(await heldSignIn)
      expect(latest !== otherSession).toBe(true)

      expect(await waiting(latest)).toEqual([...ids].sort())
      await control({ op: "deny-waiting", id: approvalId }, ok)
      expect(await waiting(latest)).toEqual(ids.filter((id) => id !== approvalId))
      const events = await control({ op: "events" }, Schema.Array(Schema.Unknown))
      expect(events).toContainEqual({ event: "forwarded", side: "gate", method: "POST", route: "/api/approvals/deny", status: 200 })

      await arm("GET", record, "redirect")
      const redirected = await fetch(`${vaultURL}${record}`, { redirect: "manual" })
      expect(redirected.status).toBe(307)
      expect((await control({ op: "events" }, Events)).some((e) => e.event === "redirect-target")).toBe(false)

      await control({ op: "add-admin" }, ok)
      const native = new VaultPage(vaultURL, vaultOrigin)
      const template = "/v1/passkey-offers/{id}/possession"
      await arm("POST", template, "drop")
      const offer = await fixturePhoneOffer(native, "Fixture native pairing")
      const possession = `/v1/passkey-offers/${offer.id}/possession`
      const malformed = await native.call("POST", "/v1/passkey-offers/not-an-offer-id/possession", { possession: offer.possession })
      expect(malformed.ok).toBe(false)
      await expect(native.call("POST", possession, { possession: offer.possession })).rejects.toThrow()
      const retried = await native.call("POST", possession, { possession: offer.possession })
      expect(retried.status).toBe(409)
      expect(await retried.json()).toMatchObject({ error: "offer_not_pending" })
      const possessionEvents = await control({ op: "events" }, Events)
      expect(possessionEvents.filter((e) => e.event === "drop")).toEqual([{ event: "drop", route: template, status: 200 }])
      expect(possessionEvents).toContainEqual({ event: "forwarded", route: template, status: 409 })
      expect(JSON.stringify(possessionEvents).includes(offer.id)).toBe(false)
      const { pending } = await control({ op: "add-offer" }, Schema.Struct({ pending: Schema.Struct({ id: Schema.String }) }))
      await control({ op: "advance", seconds: 601 }, Schema.Struct({ offset: Schema.Int }))
      await control({ op: "restart" }, ok)
      expect(await (await client.call("GET", "/v1/status")).json()).toMatchObject({ passkeys_verified: false, ui_origin: gateOrigin })
      const offerStatus = () => native.call("POST", "/v1/passkey-offers/status", {
        offer_id: offer.id, status_key: offer.statusKey.toString("base64url"),
      })
      expect((await offerStatus()).status).toBe(404)
      await control({ op: "unlock" }, ok)
      expect(await (await offerStatus()).json()).toMatchObject({ state: "waiting" })
      await control({ op: "advance", seconds: 86400 }, Schema.Struct({ offset: Schema.Int }))
      await control({ op: "unlock" }, ok)
      await control({ op: "finish-change", id: pending.id }, ok)
      expect(await (await offerStatus()).json()).toEqual({ state: "admitted" })
    } finally {
      await fixture.close()
    }
  } finally {
    await stack.stop(false)
  }
})
