import { createECDH, createHash, randomBytes } from "node:crypto"
import { renameSync, writeFileSync } from "node:fs"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import { join } from "node:path"
import { Schema } from "effect"
import { SoftwareAuthenticator } from "../../apps/web/test/software-authenticator"
import * as page from "../../../proxy/internal/admin/assets/vault.js"
import { denyApproval, RequestFailed, signIn, waitForNewApproval } from "./approver"
import { pullRequests, repo } from "./fake-github/world"
import type { Stack } from "./stack"
import { Ok, VaultActions } from "./vault-actions"

const Side = Schema.Literals(["gate", "vault"])
const Mode = Schema.Literals(["hold", "drop", "redirect", "stale"])
const possessionPath = "/v1/passkey-offers/{id}/possession"
// An offer ID is a canonical unpadded base64url encoding of 16 bytes.
const possessionRoute = /^\/v1\/passkey-offers\/[A-Za-z0-9_-]{21}[AQgw]\/possession$/
const Control = Schema.Union([
  Schema.Struct({ op: Schema.Literal("arm"), side: Side, method: Schema.Literals(["GET", "POST"]), path: Schema.String, mode: Mode }),
  Schema.Struct({ op: Schema.Literal("release") }),
  Schema.Struct({ op: Schema.Literal("advance"), seconds: Schema.Int }),
  Schema.Struct({ op: Schema.Literal("restart") }),
  Schema.Struct({ op: Schema.Literal("unlock") }),
  Schema.Struct({ op: Schema.Literal("session") }),
  Schema.Struct({ op: Schema.Literal("rotate-session") }),
  Schema.Struct({ op: Schema.Literal("waiting") }),
  Schema.Struct({ op: Schema.Literal("deny-waiting"), id: Schema.String }),
  Schema.Struct({ op: Schema.Literal("add-admin") }),
  Schema.Struct({ op: Schema.Literal("add-offer") }),
  Schema.Struct({ op: Schema.Literal("finish-change"), id: Schema.String }),
  Schema.Struct({ op: Schema.Literal("events") }),
  Schema.Struct({ op: Schema.Literal("stop") }),
])
type Fault = Extract<typeof Control.Type, { readonly op: "arm" }>
const Refusal = Schema.fromJsonString(Schema.Struct({
  error: Schema.String.check(Schema.isPattern(/^[a-z][a-z0-9_]{0,47}$/)),
}))
const BootstrapOffer = Schema.Struct({ offer_id: Schema.String, challenge: Schema.String })
const Offers = Schema.Struct({ offers: Schema.Array(Schema.Struct({ offer_id: Schema.String, credential_id: Schema.String,
  name: Schema.String, public_key: Schema.String, alg: Schema.Int, unwrap_key: Schema.String })) })
const ActionResult = Schema.Struct({ ok: Schema.Literal(true), pending: Schema.optionalKey(Schema.Struct({ id: Schema.String })) })

/** Register an offered test credential and prepare its scoped possession. */
export async function fixturePhoneOffer(vault: Stack["browser"]["vault"], name: string) {
  const phone = new SoftwareAuthenticator({ origin: vault.origin })
  const created = await phone.create({ challenge: randomBytes(32).toString("base64url"), rp: { id: vault.rpId, name: "Fixture" },
    user: { id: randomBytes(16).toString("base64url"), name, displayName: name },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }] })
  const unwrap = createECDH("prime256v1").generateKeys().toString("base64url")
  const statusKey = randomBytes(32)
  const commitment = createHash("sha256").update(statusKey).digest()
  const response = await vault.call("POST", "/v1/passkey-offers", {
    name, unwrap_key: unwrap, status_key_sha256: commitment.toString("base64url"),
    registration: { credential_id: created.rawId, client_data_json: created.response.clientDataJSON,
      authenticator_data: created.response.authenticatorData, public_key: created.response.publicKey, alg: -7 },
  })
  if (!response.ok) throw new Error(`fixture offer answered ${response.status}`)
  const offer = Schema.decodeUnknownSync(BootstrapOffer)(await response.json())
  const challenge = createHash("sha256").update("scro/v1/passkey-offer-status\x00")
    .update(Buffer.from(offer.challenge, "base64url")).update(commitment).digest("base64url")
  const proof = await vault.tap(phone, challenge)
  return { id: offer.offer_id, statusKey, possession: {
    credential_id: proof.rawId, client_data_json: proof.response.clientDataJSON,
    authenticator_data: proof.response.authenticatorData, signature: proof.response.signature,
  } }
}

async function body(req: IncomingMessage, limit: number): Promise<Uint8Array<ArrayBuffer>> {
  const chunks: Buffer[] = []
  let size = 0
  for await (const chunk of req) {
    if (!Buffer.isBuffer(chunk) || (size += chunk.length) > limit) throw new Error("fixture request body too large")
    chunks.push(chunk)
  }
  return new Uint8Array(Buffer.concat(chunks))
}

const json = (res: ServerResponse, payload: unknown, status = 200): void => {
  res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" })
  res.end(JSON.stringify(payload))
}

/** A disposable bridge for the native transport harness. Only Stack's
 * loopback listeners and the inert redirect sink receive forwarded data. */
export async function nativeVaultFixture(stack: Stack) {
  const controlToken = randomBytes(24).toString("base64url")
  const vault = stack.browser.vault
  const actions = new VaultActions(stack)
  let fault: Fault | undefined
  let held: (() => void) | undefined
  let offset = 0
  const events: { event: string; side?: string; method?: string; route?: string; status?: number }[] = []
  const waitingIDs = new Set<string>()
  const { promise: stopped, resolve: signalStop } = Promise.withResolvers<void>()
  // Capture a genuine v1-format cookie before any fault or clock change.
  const stale = vault.previousReadCookie(join(stack.dir, "proxy-data", "read-cookie.key"))

  async function addOffer() {
    const { offers } = await actions.call("GET", "/v1/passkey-offers", Offers)
    const offer = offers[0]
    if (offer === undefined) throw new Error("no possessed native fixture offer")
    const key = await actions.readVaultKey()
    try {
      const wrapped = await page.sealAppVaultKey(Buffer.from(offer.unwrap_key, "base64url"), offer.credential_id, key)
      return await actions.act({ kind: "passkey.add", offer: offer.offer_id, credential_id: offer.credential_id,
        name: offer.name, public_key: offer.public_key, alg: offer.alg, unwrap_key: offer.unwrap_key,
        wrapped_vault_key: Buffer.from(wrapped).toString("base64url") }, ActionResult)
    } finally {
      key.fill(0)
    }
  }

  async function addAdmin() {
    const offer = await fixturePhoneOffer(vault, "Fixture admin")
    offer.statusKey.fill(0)
    await actions.call("POST", `/v1/passkey-offers/${offer.id}/possession`, Ok, { possession: offer.possession })
    return addOffer()
  }

  async function control(req: IncomingMessage, res: ServerResponse) {
    if (req.method !== "POST" || req.headers.authorization !== `Bearer ${controlToken}`) return json(res, { error: "fixture_control_required" }, 403)
    const input = Schema.decodeUnknownSync(Schema.fromJsonString(Control))(Buffer.from(await body(req, 4096)).toString())
    try {
      await handleControl(input, res)
    } catch (error) {
      if (res.headersSent) return res.destroy()
      if (error instanceof RequestFailed) {
        const refusal = Schema.decodeUnknownOption(Refusal)(error.body)
        return json(res, {
          op: input.op,
          error: refusal._tag === "Some" ? refusal.value.error : "fixture_http_error",
          status: error.status,
        }, 502)
      }
      return json(res, { op: input.op, error: "fixture_failed" }, 502)
    }
  }

  async function handleControl(input: typeof Control.Type, res: ServerResponse) {
    switch (input.op) {
      case "arm":
        if (fault || held) return json(res, { error: "fixture_busy" }, 409)
        if (input.path === possessionPath && (input.side !== "vault" || input.method !== "POST" ||
          (input.mode !== "hold" && input.mode !== "drop"))) return json(res, { error: "invalid_fixture_arm" }, 400)
        fault = input
        return json(res, { ok: true })
      case "release":
        held?.()
        held = undefined
        return json(res, { ok: true })
      case "advance": {
        if (input.seconds <= 0 || offset + input.seconds > 60 * 86400) return json(res, { error: "invalid_fixture_time" }, 400)
        offset += input.seconds
        const clock = join(stack.dir, "proxy-clock-seconds")
        writeFileSync(`${clock}.next`, `${offset}\n`, { mode: 0o600 })
        renameSync(`${clock}.next`, clock)
        await vault.call("GET", "/v1/status")
        return json(res, { offset })
      }
      case "restart": await stack.restartProxy(); return json(res, { ok: true })
      case "unlock":
        await actions.unlockVault()
        return json(res, { ok: true })
      case "rotate-session": await signIn(stack.browser, stack.phone); return json(res, { gate: stack.browser.sessionCookies() })
      case "session": return json(res, { gate: stack.browser.sessionCookies(), vault: vault.readCookieHeader() })
      case "waiting": {
        const ids = new Set<string>()
        for (const pr of [pullRequests.heldMerge, pullRequests.lateMerge]) {
          void stack.agent.gh(["pr", "merge", String(pr.number), "-R", repo, "--merge", "--match-head-commit", pr.headRefOid]).catch(() => undefined)
          const { id } = await waitForNewApproval(stack.browser, waitingIDs)
          ids.add(id)
          waitingIDs.add(id)
        }
        return json(res, { ids: [...ids] })
      }
      case "deny-waiting": {
        if (!waitingIDs.has(input.id)) return json(res, { error: "unknown_fixture_waiting" }, 404)
        const event = { event: "forwarded", side: "gate", method: "POST", route: "/api/approvals/deny" }
        try {
          await denyApproval(stack.browser, input.id)
        } catch (error) {
          if (error instanceof RequestFailed) events.push({ ...event, status: error.status })
          throw error
        }
        waitingIDs.delete(input.id)
        events.push({ ...event, status: 200 })
        return json(res, { ok: true })
      }
      case "add-admin":
      case "add-offer":
        return json(res, input.op === "add-admin" ? await addAdmin() : await addOffer())
      case "finish-change":
        return json(res, await actions.act({ kind: "security.finish", id: input.id }, Ok))
      case "events": return json(res, events)
      case "stop": json(res, { ok: true }); signalStop(); return
    }
  }

  async function serve(req: IncomingMessage, res: ServerResponse) {
    const path = req.url ?? "/"
    if (path === "/control") return control(req, res)
    if (path === "/redirect-target") {
      events.push({ event: "redirect-target", method: req.method ?? "GET" })
      req.resume()
      return json(res, { error: "inert_redirect_target" }, 404)
    }
    const side = path.startsWith("/vault/") ? "vault" : path.startsWith("/gate/") ? "gate" : undefined
    if (!side) return json(res, { error: "fixture_route" }, 404)
    const endpoint = path.slice(side.length + 1)
    const method = req.method ?? "GET"
    const armed = fault?.side === side && fault.method === method &&
      (fault.path === possessionPath ? possessionRoute.test(endpoint) : fault.path === endpoint) ? fault : undefined
    if (armed) fault = undefined
    const pathname = endpoint.split("?")[0] ?? ""
    const route = /^\/v1\/requests\/[^/]+$/.test(pathname) ? "/v1/requests/{id}"
      : /^\/v1\/passkey-offers\/[^/]+\/possession$/.test(pathname) ? possessionPath
      : /^\/(?:v1\/(?:actions|challenges|status|passkey-offers(?:\/status)?|relay\/(?:signin|approval)\.(?:begin|finish))|api\/(?:session|approval|approvals(?:\/deny)?|signin\/(?:start|finish)))$/.test(pathname) ? pathname
      : "other"
    if (armed?.mode === "redirect") {
      events.push({ event: "redirected", side, method, route })
      req.resume()
      res.writeHead(307, { location: `${base}/redirect-target` })
      return res.end()
    }
    const headers = new Headers()
    for (const name of ["cookie", "content-type", "origin"]) {
      const value = req.headers[name]
      if (typeof value === "string") headers.set(name, value)
    }
    if (armed?.mode === "stale") headers.set("cookie", stale)
    const data = method === "GET" || method === "HEAD" ? undefined : await body(req, 256 * 1024)
    const from = side === "vault" ? vault.baseUrl : stack.browser.baseUrl
    const response = await fetch(`${from}${endpoint}`, { method, headers, ...(data === undefined ? {} : { body: data }), redirect: "manual" })
    const payload = Buffer.from(await response.arrayBuffer())
    if (armed?.mode === "hold" && response.ok) {
      const { promise, resolve } = Promise.withResolvers<void>()
      held = resolve
      events.push({ event: "hold", side, method, route, status: response.status })
      await promise
    } else {
      events.push({ event: armed?.mode === "stale" || (armed?.mode === "drop" && response.ok) ? armed.mode : "forwarded",
        side, method, route, status: response.status })
    }
    if (armed?.mode === "drop" && response.ok) return res.destroy()
    const type = response.headers.get("content-type")
    if (type) res.setHeader("content-type", type)
    const cookies = response.headers.getSetCookie()
    if (cookies.length > 0) res.setHeader("set-cookie", cookies)
    res.writeHead(response.status, { "cache-control": "no-store" })
    res.end(payload)
  }

  const server = createServer((req, res) => {
    void serve(req, res).catch(() => {
      if (!res.headersSent) json(res, { error: "fixture_failed" }, 502)
      else res.destroy()
    })
  })
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject)
    server.listen(0, "127.0.0.1", resolve)
  })
  const address = server.address()
  if (!address || typeof address === "string") throw new Error("native fixture has no loopback port")
  const base = `http://127.0.0.1:${address.port}`
  return {
    manifest: { gateOrigin: stack.browser.origin, vaultOrigin: vault.origin, gateURL: `${base}/gate`, vaultURL: `${base}/vault`,
      controlURL: `${base}/control`, controlToken },
    stopped,
    async close() {
      held?.()
      await new Promise<void>((resolve) => {
        server.close(() => resolve())
        server.closeAllConnections()
      })
    },
  }
}
