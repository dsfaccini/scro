/**
 * The approver device: a browser on the person's phone. On the UI origin it
 * drives the same API calls the pages make; every passkey tap it hands off to
 * the vault page, which it plays here against the proxy process's real vault
 * listener: the relay (`proxy/docs/vault-relay.md`) and the request record
 * check of rendering §2, with a passkey from the test's software
 * authenticator on the proxy process's list.
 */
import { createHash, createHmac } from "node:crypto"
import { readFileSync, writeFileSync } from "node:fs"
import { challengeDigest, defaultPolicy, parseCanonicalJson, type Policy } from "@scro/core/github"
import { Effect, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { DraftCreated, Ok, SignInStarted } from "../../apps/web/src/lib/api"
import { SoftwareAuthenticator } from "../../apps/web/test/software-authenticator"
import { type ApprovalDetail as Detail, ApprovalDetail, ApprovalQueue } from "../../apps/web/src/lib/approval-api"
import type {
  AuthenticationResponseJSON,
  CreationOptionsJSON,
  RegistrationResponseJSON,
  RequestOptionsJSON,
} from "../../apps/web/src/lib/webauthn-json"
import * as renderModel from "../../../proxy/internal/admin/assets/render-model.js"
import { waitFor } from "./processes"

/** What a platform authenticator answers; `apps/web/test/software-authenticator.ts` in the scenarios. */
export interface Authenticator {
  create(options: CreationOptionsJSON): Promise<RegistrationResponseJSON>
  get(options: RequestOptionsJSON): Promise<AuthenticationResponseJSON>
}

export class RequestFailed extends Error {
  constructor(
    readonly status: number,
    readonly body: string,
    path: string,
  ) {
    super(`${path} answered ${status}: ${body}`)
  }
}

const read = async <T>(response: Response, path: string, schema: Schema.Decoder<T>): Promise<T> => {
  const text = await response.text()
  if (!response.ok) throw new RequestFailed(response.status, text, path)
  return Schema.decodeUnknownSync(Schema.fromJsonString(schema))(text)
}

/** The proxy process's record of one authorize call (`proxy/docs/seam.md` §5); the page reads only what it checks. */
const RequestRecord = Schema.Struct({
  gate: Schema.String,
  agent_id: Schema.String,
  credential_ids: Schema.Array(Schema.String),
  method: Schema.String,
  url: Schema.String,
  body_hmac: Schema.String,
  body_truncated: Schema.Boolean,
})
type RequestRecord = typeof RequestRecord.Type

/**
 * The vault page as the e2e plays it: the proxy process's vault listener at
 * `baseUrl`, whose origin is `origin` and whose host is the RP ID.
 */
export class VaultPage {
  #readCookie: string | undefined

  constructor(
    /** Where the vault listener listens, e.g. `http://127.0.0.1:8081`. */
    readonly baseUrl: string,
    /** `SCRO_PROXY_VAULT_ORIGIN`, e.g. `https://vault.test`: what the authenticator reports. */
    readonly origin: string,
    private readonly beforeRelay?: () => Promise<void>,
  ) {}

  get rpId(): string {
    return new URL(this.origin).hostname
  }

  restoreReadCookie(value: string): void {
    this.#readCookie = value
  }

  readCookieHeader(): string | undefined {
    return this.#readCookie
  }

  /** Rebuild the pre-upgrade MAC over the issued test cookie's ID and lifetime. */
  previousReadCookie(keyPath: string): string {
    const [credential, expires] = this.#readCookie?.slice("__Host-scro-read=".length).split(".") ?? []
    if (credential === undefined || expires === undefined) throw new Error("the test vault has issued no read cookie")
    const end = Buffer.alloc(8)
    end.writeBigUInt64BE(BigInt(expires))
    const mac = createHmac("sha256", readFileSync(keyPath))
      .update("scro/v1/read-cookie\x00")
      .update(end)
      .update(Buffer.from(credential, "base64url"))
      .digest("base64url")
    return `__Host-scro-read=${credential}.${expires}.${mac}`
  }

  async call(method: string, path: string, body?: unknown): Promise<Response> {
    const headers = new Headers()
    if (body !== undefined) headers.set("content-type", "application/json")
    if (this.#readCookie !== undefined) headers.set("cookie", this.#readCookie)
    const response = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    })
    const set = response.headers.getSetCookie().find((cookie) => cookie.startsWith("__Host-scro-read="))
    if (set !== undefined) this.#readCookie = set.split(";")[0]
    return response
  }

  async relay<T>(name: string, body: unknown, schema: Schema.Decoder<T>): Promise<T> {
    await this.beforeRelay?.()
    const path = `/v1/relay/${name}`
    return read(await this.call("POST", path, body), path, schema)
  }

  requestRecord(requestId: string): Promise<RequestRecord> {
    const path = `/v1/requests/${requestId}`
    return this.call("GET", path).then((response) => read(response, path, RequestRecord))
  }

  /** The tap: options the page builds itself from its own digest and the vault host. */
  tap(authenticator: Authenticator, challenge: string): Promise<AuthenticationResponseJSON> {
    return authenticator.get({ challenge, rpId: this.rpId, userVerification: "required" })
  }
}

/** The `scro-proxy-testkit` state file: the vault listener, the vault origin and the passkey it registered (`softpasskey.Saved`). */
const TestkitState = Schema.Struct({
  admin: Schema.String,
  origin: Schema.String,
  passkey: Schema.Struct({ id: Schema.String, alg: Schema.Literal(-7), sign_count: Schema.Int, private_key: Schema.String }),
})

/**
 * The vault page and a software authenticator holding the passkey
 * `scro-proxy-testkit bootstrap` registered on the proxy process's list, read
 * from its state file. Test material only.
 */
export const testkitApprover = (statePath: string, beforeRelay?: () => Promise<void>) => {
  const state = Schema.decodeUnknownSync(Schema.fromJsonString(TestkitState))(readFileSync(statePath, "utf8"))
  const vault = new VaultPage(state.admin, state.origin, beforeRelay)
  const phone = new SoftwareAuthenticator({ origin: state.origin })
  phone.adopt({
    credentialId: state.passkey.id,
    privateKey: state.passkey.private_key,
    rpId: vault.rpId,
    userHandle: state.passkey.id,
    signCount: state.passkey.sign_count,
  })
  /**
   * Writes the passkey's signature counter back to the state file and keeps
   * every other field. The proxy process refuses a count that did not go up,
   * so a second run against the same proxy process needs it.
   */
  const saveSignCount = () => {
    const count = phone.signCount(state.passkey.id) ?? state.passkey.sign_count
    const saved: unknown = JSON.parse(readFileSync(statePath, "utf8"), (key, value: unknown) =>
      key === "sign_count" ? count : value,
    )
    writeFileSync(statePath, `${JSON.stringify(saved, null, 2)}\n`)
  }
  return { vault, phone, saveSignCount }
}

const Begun = Schema.Struct({
  ceremony_id: Schema.String,
  model: Schema.Struct({
    gate: Schema.NullOr(Schema.String),
    signed: Schema.Struct({ change: Schema.String, nonce: Schema.String }),
    request_id: Schema.optionalKey(Schema.String),
    context: Schema.Array(Schema.Struct({ label: Schema.String, text: Schema.String, tone: Schema.String })),
  }),
})

const SignInCode = Schema.Struct({ code: Schema.String })
const PolicyVersion = Schema.Struct({ ok: Schema.Literal(true), version: Schema.Int })

const digestOf = (change: string) => createHash("sha256").update(change).digest("base64url")

/** One cookie jar on the UI origin, and the vault page it hands off to. */
export class ApproverBrowser {
  readonly #cookies = new Map<string, string>()

  constructor(
    /** Where the gate process listens. */
    readonly baseUrl: string,
    /** `SCRO_GATE_ORIGIN`: what the page's requests carry as `Origin`. */
    readonly origin: string,
    readonly vault: VaultPage,
  ) {}

  get<T>(path: string, schema: Schema.Decoder<T>): Promise<T> {
    return this.#send(path, { method: "GET" }, schema)
  }

  post<T>(path: string, body: unknown, schema: Schema.Decoder<T>): Promise<T> {
    return this.#send(
      path,
      { method: "POST", headers: { origin: this.origin, "content-type": "application/json" }, body: JSON.stringify(body) },
      schema,
    )
  }

  async #send<T>(path: string, init: RequestInit, schema: Schema.Decoder<T>): Promise<T> {
    const headers = new Headers(init.headers)
    if (this.#cookies.size > 0) headers.set("cookie", [...this.#cookies].map(([k, v]) => `${k}=${v}`).join("; "))
    const response = await fetch(`${this.baseUrl}${path}`, { ...init, headers, redirect: "manual" })
    for (const setCookie of response.headers.getSetCookie()) {
      const [pair = ""] = setCookie.split(";")
      const at = pair.indexOf("=")
      if (/Max-Age=0(;|$)/i.test(setCookie)) this.#cookies.delete(pair.slice(0, at))
      else this.#cookies.set(pair.slice(0, at), pair.slice(at + 1))
    }
    return read(response, path, schema)
  }

  /** The session header for the synthetic client's transport. */
  sessionCookies(): string {
    return [...this.#cookies].map(([k, v]) => `${k}=${v}`).join("; ")
  }
}

/** Signs in through the vault page (C18): start on the UI origin, tap `ui.session`, trade the code with this browser's cookie. */
export const signIn = async (browser: ApproverBrowser, authenticator: Authenticator) => {
  const started = await browser.post("/api/signin/start", {}, SignInStarted)
  const begun = await browser.vault.relay("signin.begin", { nonce: started.nonce }, Begun)
  const { origin } = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ origin: Schema.String })))(
    begun.model.signed.change,
  )
  if (origin !== browser.origin) throw new Error(`the sign-in signs ${origin}, not the UI origin ${browser.origin}`)
  const assertion = await browser.vault.tap(authenticator, digestOf(begun.model.signed.change))
  const { code } = await browser.vault.relay("signin.finish", { ceremony_id: begun.ceremony_id, assertion }, SignInCode)
  await browser.post("/api/signin/finish", { code }, Ok)
}

/**
 * Signs `policy` as the version after `base` on the vault page, confirming any
 * loosening. Returns the new version. `draft` names another gate's policy,
 * and for AWS the region each new credential map entry is checked in.
 */
export const signPolicy = async (
  browser: ApproverBrowser,
  authenticator: Authenticator,
  base: number | null,
  policy: unknown,
  draft: { readonly gate?: string; readonly regions?: Readonly<Record<string, string>> } = {},
) => {
  const created = await browser.post("/api/policy/drafts", { ...draft, base, policy }, DraftCreated)
  const begun = await browser.vault.relay("policy.begin", { draft_id: created.draftId }, Begun)
  const assertion = await browser.vault.tap(authenticator, digestOf(begun.model.signed.change))
  const signed = await browser.vault.relay(
    "policy.finish",
    { ceremony_id: begun.ceremony_id, confirm_loosening: true, assertion },
    PolicyVersion,
  )
  return signed.version
}

/** Signs version 1, the default policy listing `owners`, the way onboarding does. */
export const signFirstPolicy = (
  browser: ApproverBrowser,
  authenticator: Authenticator,
  owners: ReadonlyArray<string>,
  /** Fields over `defaultPolicy(owners)`, such as the credential map. */
  extra: Partial<Policy> = {},
) => signPolicy(browser, authenticator, null, { ...defaultPolicy(owners), ...extra })

/** Capabilities the Vault page declares on `approval.begin` (matching `proxy/internal/admin/assets/app.js`). */
const vaultClientCapabilities = ["choice_cap_v1", "teardown_v1", "grant_durations_v1", "grant_group_v1"] as const

/** Begins an approval on the vault page and leaves the ceremony: the request it names and the intent text it serves. */
export const beginApproval = async (browser: ApproverBrowser, approvalId: string) => {
  const begun = await browser.vault.relay("approval.begin", { approval_id: approvalId, client_capabilities: vaultClientCapabilities }, Begun)
  return { ceremonyId: begun.ceremony_id, requestId: begun.model.request_id, intent: begun.model.signed.change, context: begun.model.context }
}

export const approvalDetail = (browser: ApproverBrowser, id: string): Promise<Detail> =>
  browser.get(`/api/approval?id=${encodeURIComponent(id)}`, ApprovalDetail)

/** Waits until a pending approval other than those in `seen` appears, and returns its detail. */
export const waitForNewApproval = async (
  browser: ApproverBrowser,
  seen: ReadonlySet<string>,
  timeoutMs = 60_000,
): Promise<Detail> => {
  const id = await waitFor("a new pending approval", timeoutMs, async () => {
    const queue = await browser.get("/api/approvals", ApprovalQueue)
    return queue.agents.flatMap((agent) => agent.approvals).find((approval) => !seen.has(approval.id))?.id
  })
  return approvalDetail(browser, id)
}

const SignedIntent = Schema.Struct({
  agentId: Schema.String,
  credential: Schema.Struct({ id: Schema.String }),
  request: Schema.Struct({
    method: Schema.String,
    sentUrl: Schema.String,
    bodyHmac: Schema.String,
    bodyTruncated: Schema.Boolean,
  }),
})

/** A grant the person picks on the vault page: one offered width, with the limit they set under its cap. */
export interface GrantPick {
  readonly width: string
  readonly limit: { readonly minutes: number; readonly uses: number }
  readonly audience?: "group" | "machine"
}

/** The begin's reply as the page reads it: the model whole, for the page's own validator. */
const BegunWhole = Schema.Struct({ ceremony_id: Schema.String, model: Schema.Unknown })

/**
 * Approves once on the vault page: begins, checks the signed intent against
 * the proxy process's request record as the page does (rendering §2, intent
 * v3's `sentUrl` byte for byte), computes the D50 challenge itself and signs
 * it. The page's own module, `proxy/internal/admin/assets/render-model.js`,
 * validates the model and builds the grant (`proxy/docs/vault-relay.md`
 * §5.2): with `grant`, the offered choice of that width with the limit added.
 * Resolves with the request the page checked and the intent text it signed.
 */
export const approveOnce = async (browser: ApproverBrowser, authenticator: Authenticator, approvalId: string, grant?: GrantPick) => {
  const whole = await browser.vault.relay("approval.begin", { approval_id: approvalId, client_capabilities: vaultClientCapabilities }, BegunWhole)
  const begun = Schema.decodeUnknownSync(Begun)(whole)
  const requestId = begun.model.request_id
  if (requestId === undefined) throw new Error("the approval model names no request")
  const record = await browser.vault.requestRecord(requestId)
  const intent = Schema.decodeUnknownSync(Schema.fromJsonString(SignedIntent))(begun.model.signed.change)
  const mismatches = [
    record.gate === begun.model.gate ? null : "gate",
    record.agent_id === intent.agentId ? null : "agent",
    record.method === intent.request.method ? null : "method",
    record.url === intent.request.sentUrl ? null : "URL",
    record.body_hmac === intent.request.bodyHmac ? null : "body",
    record.body_truncated === intent.request.bodyTruncated ? null : "truncation",
    record.credential_ids.includes(intent.credential.id) ? null : "credential",
  ].filter((m) => m !== null)
  if (mismatches.length > 0) throw new Error(`the intent differs from the proxy process's record: ${mismatches.join(", ")}`)
  const { choices } = renderModel.validateModel(whole.model)
  let grantText: string | null = null
  if (grant !== undefined) {
    const offered = choices.find((c) => c.width === grant.width)
    if (offered === undefined) throw new Error(`the approval offers no grant of width ${grant.width}`)
    grantText = Schema.decodeUnknownSync(Schema.String)(renderModel.grantText(whole.model, offered, grant.limit, grant.audience))
  }
  const digest = await Effect.runPromise(
    challengeDigest({
      intent: Result.getOrThrow(parseCanonicalJson(begun.model.signed.change)),
      grantScope: grantText === null ? null : Result.getOrThrow(parseCanonicalJson(grantText)),
      nonce: Result.getOrThrow(Base64Url.decode(begun.model.signed.nonce)),
    }),
  )
  const assertion = await browser.vault.tap(authenticator, Base64Url.encode(digest))
  await browser.vault.relay("approval.finish", { ceremony_id: begun.ceremony_id, grant: grantText, assertion }, Ok)
  return { requestId, intent: begun.model.signed.change }
}

export const denyApproval = (browser: ApproverBrowser, approvalId: string) =>
  browser.post("/api/approvals/deny", { approvalId }, Ok)
