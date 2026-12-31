/**
 * The built web app for the browser tests: the production server over a fresh
 * database, the vault page's half of each hand-off played from Node with a
 * software passkey (C3), and calls as the proxy process sends them.
 * agent_docs/browser.md explains the browser.
 */
import { type ChildProcess, spawn } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import { appendFileSync } from "node:fs"
import { createServer as createHttpServer } from "node:http"
import { createServer } from "node:net"
import { join } from "node:path"
import { DatabaseSync } from "node:sqlite"
import { canonicalJson, challengeDigest, parseCanonicalJson } from "@scro/core/github"
import { Effect, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import type { BrowserContext, Page } from "playwright-core"
import { captured } from "../../../packages/core/src/aws/read/test-call"
import { agentSignature } from "../src/server/agent/signature"
import { sha256Base64Url } from "../src/server/crypto"
import { commitChainGenesis } from "../src/server/device-proof"
import type { ProxyPasskey } from "../src/server/proxy-passkeys"
import { nextSecond } from "../test/next-second"
import { SoftwareAuthenticator } from "../test/software-authenticator"
import { clearRoute, setRoute } from "./route"

export const secret = "browser-test-authorizer-secret-0123456789"
export const webDir = join(import.meta.dirname, "..")
/** The agent's address the proxy process reports; never the page's. */
const agentAddr = "192.0.2.10"

export const freePort = () =>
  new Promise<number>((resolve, reject) => {
    const server = createServer()
    server.listen(0, "127.0.0.1", () => {
      const address = server.address()
      server.close(() => (address !== null && typeof address === "object" ? resolve(address.port) : reject(new Error("no port"))))
    })
  })

/** The vault origin the server hands off to. The browser context serves it a blank page (`serveVault`). */
export const vaultOrigin = "https://vault.test"

const serverEnv = (port: number, database: string, fetchUrl: string) => ({
  PATH: process.env["PATH"] ?? "",
  HOST: "127.0.0.1",
  PORT: String(port),
  SCRO_GATE_DATABASE: database,
  SCRO_GATE_ORIGIN: `http://localhost:${port}`,
  SCRO_GATE_SEAM_SECRET: secret,
  SCRO_GATE_PROXY_CREDENTIAL_ID: "github-main",
  SCRO_GATE_VAULT_URL: vaultOrigin,
  SCRO_GATE_PROXY_FETCH_URL: fetchUrl,
})

/**
 * The vault as the fake fetch listener reports it: its state, what locked it,
 * and whether the passkey list is verified, which it is not from a proxy
 * process start until the first unlock (`proxy/docs/seam.md` §4); the open
 * window's end; the notice read's offers and requests and the token expiry
 * read's tokens, served while unlocked (§9, §10); the blocks in force (§7);
 * and whether the vault state read fails, as when the proxy process is out of reach.
 */
export interface ProxyFake {
  vault: "locked" | "unlocked"
  lockedBy: "start" | "window" | "passkey" | null
  verified: boolean
  windowEndsAt: number
  notices: ReadonlyArray<object>
  tokens: ReadonlyArray<object>
  blocks: ReadonlyArray<object>
  unreachable: boolean
}

/** RFC 3339 in UTC in whole seconds, as the proxy process writes its times. */
export const proxyTime = (millis: number) => new Date(millis).toISOString().replace(/\.\d{3}Z$/, "Z")

/** The account STS names for `aws-main`, signed with `awsStamp`, as the fake fetch listener answers `GetCallerIdentity`. */
export const awsAccount = "123456789012"
/** The credential stamp of `aws-main`: `awsAuthorizeCall` sends it, and the fake fetch listener signs with it. */
const awsStamp = "5a".repeat(16)

/** The fake fetch answer to a `GetCallerIdentity` envelope (`proxy/docs/seam.md` §2), so an AWS credential map entry checks and maps. */
const callerIdentityAnswer = (envelope: string): string | undefined => {
  const body = /"body_b64":"([^"]*)"/.exec(envelope)?.[1]
  if (body === undefined || !Buffer.from(body, "base64url").toString().includes("Action=GetCallerIdentity")) return undefined
  const xml = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::${awsAccount}:user/ada</Arn><UserId>AIDAEXAMPLE</UserId><Account>${awsAccount}</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`
  return JSON.stringify({ status: 200, headers: {}, body_b64: Buffer.from(xml).toString("base64url"), credential_stamp: awsStamp })
}

/** The fake fetch answer to GitHub's `GET /repos/{owner}/{name}`: the repo with its default branch, `main`. */
const repoAnswer = (envelope: string): string | undefined => {
  const repo = /"method":"GET","url":"https:\/\/api\.github\.com\/repos\/([A-Za-z0-9-]+\/[A-Za-z0-9._-]+)"/.exec(envelope)?.[1]
  if (repo === undefined) return undefined
  const body = JSON.stringify({ full_name: repo, default_branch: "main" })
  return JSON.stringify({ status: 200, headers: {}, body_b64: Buffer.from(body).toString("base64url"), credential_stamp: "1".repeat(32) })
}

export const variableValue = `https://old.example.com/${"package-cache-".repeat(9)}`

const variableAnswer = (envelope: string): string | undefined => {
  const name = /"method":"GET","url":"https:\/\/api\.github\.com\/repos\/acme\/widgets\/actions\/variables\/([A-Z_]+)"/.exec(envelope)?.[1]
  if (name !== "PACKAGE_CACHE" && name !== "NEW_FLAG") return undefined
  const status = name === "PACKAGE_CACHE" ? 200 : 404
  const body = status === 200 ? { name, value: variableValue, created_at: "2026-01-01T00:00:00Z" } : { message: "Not Found" }
  return JSON.stringify({ status, headers: {}, body_b64: Buffer.from(JSON.stringify(body)).toString("base64url"), credential_stamp: "1".repeat(32) })
}

/** The account `cloudflare-main`'s token reaches, as the fake fetch listener answers `GET /accounts`. */
export const cloudflareAccount = { id: "023e105f4ecef8ad9ca31a8372d0c353", name: "Ops" }

/** The fake fetch answer to Cloudflare's `GET /accounts` with `cloudflare-main`: one account. */
const cloudflareAccountsAnswer = (envelope: string): string | undefined => {
  if (!envelope.includes('"credential_id":"cloudflare-main","method":"GET","url":"https://api.cloudflare.com/client/v4/accounts"')) return undefined
  const body = JSON.stringify({ success: true, errors: [], messages: [], result: [cloudflareAccount] })
  return JSON.stringify({ status: 200, headers: {}, body_b64: Buffer.from(body).toString("base64url"), credential_stamp: "c1".repeat(16) })
}

const slackChannel = { is_im: false, is_mpim: false, is_private: false, is_general: false, is_ext_shared: false, is_pending_ext_shared: false, num_members: 214 }
const slackBodies: ReadonlyArray<readonly [string, unknown]> = [
  ["auth.test", { ok: true, team: "Acme", team_id: "T0EXAMPLE", user_id: "U0BOT00001", bot_id: "B0BOT0001" }],
  ["conversations.info?channel=C0RELEASE1&", { ok: true, channel: { ...slackChannel, id: "C0RELEASE1", name: "release-notes" } }],
  ["conversations.info?channel=C0SHARED01&", { ok: true, channel: { ...slackChannel, id: "C0SHARED01", name: "ext-acme-launch", is_ext_shared: true } }],
]

/** The fake fetch answer to the Slack gate's lookups: a public channel and one shared with another company. */
const slackAnswer = (envelope: string): string | undefined => {
  const body = slackBodies.find(([call]) => envelope.includes(`"url":"https://slack.com/api/${call}`))?.[1]
  return body === undefined
    ? undefined
    : JSON.stringify({ status: 200, headers: {}, body_b64: Buffer.from(JSON.stringify(body)).toString("base64url"), credential_stamp: "5a".repeat(16) })
}

const polarCustomer = { id: "00000000-0000-4000-8000-000000000005", name: "Ada Example", email: "ada@example.com" }
const polarProductId = "00000000-0000-4000-8000-000000000006"
/** Polar's answers by path: an order, a subscription and the plan it moves to. */
const polarBodies: ReadonlyArray<readonly [string, unknown]> = [
  [
    "orders/00000000-0000-4000-8000-000000000001",
    {
      id: "00000000-0000-4000-8000-000000000001", status: "partially_refunded", total_amount: 6000, due_amount: 0, refunded_amount: 1000, refundable_amount: 4000, currency: "usd",
      created_at: "2026-12-01T10:00:00Z", customer_id: polarCustomer.id, product_id: polarProductId, subscription_id: "00000000-0000-4000-8000-000000000004", customer: polarCustomer, product: { name: "Pro plan" },
    },
  ],
  [
    "subscriptions/00000000-0000-4000-8000-000000000004",
    {
      id: "00000000-0000-4000-8000-000000000004", status: "active", customer_id: polarCustomer.id, product_id: polarProductId, amount: 1900, currency: "usd", recurring_interval: "month",
      current_period_end: "2027-01-15T00:00:00Z", seats: 5, customer: polarCustomer, product: { name: "Pro plan" },
    },
  ],
  ["products/00000000-0000-4000-8000-000000000007", { id: "00000000-0000-4000-8000-000000000007", name: "Team plan", prices: [{ amount_type: "fixed", price_amount: 9900, price_currency: "usd" }] }],
]

/** The fake fetch answer to the Polar gate's lookups. */
const polarAnswer = (envelope: string): string | undefined => {
  const body = polarBodies.find(([path]) => envelope.includes(`"url":"https://api.polar.sh/v1/${path}"`))?.[1]
  return body === undefined
    ? undefined
    : JSON.stringify({ status: 200, headers: {}, body_b64: Buffer.from(JSON.stringify(body)).toString("base64url"), credential_stamp: "5b".repeat(16) })
}

/** The Drive file the fake fetch listener knows, with the Google credential `workspace-me`. */
const workspaceAnswer = (envelope: string): string | undefined => {
  if (!envelope.includes('"credential_id":"workspace-me","method":"GET"')) return undefined
  if (!envelope.includes("/drive/v3/files/file-budget")) return undefined
  const body = JSON.stringify({ name: "Budget 2027", mimeType: "application/vnd.google-apps.spreadsheet" })
  return JSON.stringify({ status: 200, headers: {}, body_b64: Buffer.from(body).toString("base64url"), credential_stamp: "1".repeat(32) })
}

/**
 * The proxy process's fetch listener as the gate process reads it here:
 * `GET /v1/passkeys` answers `passkeys` while `proxy` is verified, else 503;
 * `GET /v1/vault-state` answers `proxy`'s state; `GET /v1/credentials` one
 * GitHub credential labelled `octo bot` and one Cloudflare credential; a
 * fetch of a GitHub repo its default branch, `main`, variable lookups for
 * the approval fixtures, and of the Cloudflare
 * credential's accounts `cloudflareAccount`; of one Drive file its name and
 * type; every other read answers 502,
 * as when GitHub is out of reach.
 */
const browserVaultId = "1".repeat(64)
const browserStagedWitness = "2".repeat(64)

const startFetchListener = (passkeys: ReadonlyArray<ProxyPasskey>, proxy: ProxyFake) =>
  new Promise<string>((resolve) => {
    let lastBlocksJson = JSON.stringify(proxy.blocks)
    let blocksRev = 0
    const server = createHttpServer((request, response) => {
      const listed = request.method === "GET" && request.url === "/v1/passkeys"
      const authorized = request.headers.authorization === `Bearer ${secret}`
      if (request.method === "GET" && request.url === "/v1/vault-state" && authorized && !proxy.unreachable) {
        const curBlocksJson = JSON.stringify(proxy.blocks)
        if (curBlocksJson !== lastBlocksJson) {
          lastBlocksJson = curBlocksJson
          blocksRev += 1
        }
        const since = "2026-11-26T09:30:00Z"
        const stagedFields = {
          state_seq: 1,
          audit_records: 1,
          vault_id: browserVaultId,
          enforcement_mode: "staged",
          enforcement_generation: "0",
          global_signout_epoch: "1",
          fence_seq: "1",
          blocks_rev: String(blocksRev),
          blocks: proxy.blocks,
        }
        response.writeHead(200, { "content-type": "application/json" })
        response.end(
          JSON.stringify(
            proxy.vault === "unlocked"
              ? { vault: "unlocked", since, window_ends_at: proxyTime(proxy.windowEndsAt), locked_by: null, ...stagedFields }
              : { vault: "locked", since, window_ends_at: null, locked_by: proxy.lockedBy, ...stagedFields },
          ),
        )
        return
      }
      if (request.method === "POST" && request.url === "/v1/devices/commit-reconcile" && authorized && !proxy.unreachable) {
        response.writeHead(200, { "content-type": "application/json" })
        response.end(
          JSON.stringify({
            ok: true,
            vault_id: browserVaultId,
            enforcement_mode: "staged",
            enforcement_generation: "0",
            global_signout_epoch: "1",
            fence_seq: "1",
            fence_witness_hash: browserStagedWitness,
            next_commit_seq: "1",
            gc_floor_commit_seq: "0",
            gc_floor_digest_chain: commitChainGenesis(browserVaultId),
            contiguous_acked_commit_seq: "0",
            unacked_class1_redos: [],
            unacked_terminal_gaps: [],
            retired_class2_entries: [],
            generation_boundaries: [],
            pending_acks: [],
            all_acks_recorded: true,
          }),
        )
        return
      }
      for (const [path, member] of [["/v1/notices", "notices"], ["/v1/token-expiries", "tokens"]] as const) {
        if (request.method === "GET" && request.url === path && authorized) {
          const open = proxy.vault === "unlocked"
          response.writeHead(open ? 200 : 503, { "content-type": "application/json" })
          response.end(JSON.stringify(open ? { [member]: proxy[member] } : { error: "vault locked" }))
          return
        }
      }
      if (listed && authorized && !proxy.verified) {
        response.writeHead(503, { "content-type": "application/json" })
        response.end(JSON.stringify({ error: "passkey list not verified since the proxy process started; unlock the vault" }))
        return
      }
      if (request.method === "POST" && request.url === "/v1/fetch" && authorized) {
        let envelope = ""
        request.on("data", (chunk: Buffer) => {
          envelope += chunk.toString()
        })
        request.on("end", () => {
          const answer = callerIdentityAnswer(envelope) ?? repoAnswer(envelope) ?? variableAnswer(envelope) ?? cloudflareAccountsAnswer(envelope) ?? slackAnswer(envelope) ?? polarAnswer(envelope) ?? workspaceAnswer(envelope)
          response.writeHead(answer === undefined ? 502 : 200, { "content-type": "application/json" })
          response.end(answer ?? "{}")
        })
        return
      }
      if (request.method === "GET" && request.url === "/v1/credentials" && authorized) {
        response.writeHead(200, { "content-type": "application/json" })
        response.end(
          JSON.stringify({
            credentials: [
              { id: "github-main", gate: "github", group: "github", label: "octo bot" },
              { id: "cloudflare-main", gate: "cloudflare", group: "cloudflare", label: "" },
              { id: "aws-ops", gate: "aws", group: "", label: "", sts_regions: ["us-east-1"], stamp: awsStamp, agents: ["ci", "laptop-claude"] },
            ],
          }),
        )
        return
      }
      response.writeHead(listed && authorized ? 200 : listed ? 401 : 502, { "content-type": "application/json" })
      response.end(listed && authorized ? JSON.stringify({ passkeys }) : "{}")
    })
    server.unref()
    server.listen(0, "127.0.0.1", () => {
      const address = server.address()
      resolve(address !== null && typeof address === "object" ? `http://127.0.0.1:${address.port}` : "")
    })
  })

/** A hand-off fragment's kind, object and return path, `#policy=<draft id>&return=/policy`. */
export const handoffOf = (fragment: string): { readonly kind: string; readonly id: string; readonly returnPath: string | undefined } => {
  const m = /^#?([a-z-]+)=([^&]*)(?:&return=(.*))?$/.exec(fragment)
  return { kind: m?.[1] ?? "", id: m?.[2] ?? "", returnPath: m?.[3] }
}

const Begun = Schema.Struct({
  ceremony_id: Schema.String,
  model: Schema.Struct({
    signed: Schema.Struct({ change: Schema.String, nonce: Schema.String }),
    grant: Schema.optionalKey(
      Schema.NullOr(
        Schema.Struct({
          cap: Schema.Struct({ minutes: Schema.Number, uses: Schema.Number }),
          choices: Schema.Array(Schema.Struct({ width: Schema.String, scope: Schema.String })),
        }),
      ),
    ),
  }),
})
const Code = Schema.Struct({ code: Schema.String })
const JsonObject = Schema.Record(Schema.String, Schema.Unknown)

/**
 * The vault page's half of each hand-off, played from Node: the relay call as
 * the proxy process forwards it to the gate process's `/v1/vault/{name}`, and
 * a tap with a software passkey on the proxy process's list. The browser
 * itself never calls WebAuthn on the UI origin.
 */
export class VaultPlayer {
  readonly phone = new SoftwareAuthenticator({ origin: vaultOrigin })
  readonly #passkeys: Array<ProxyPasskey>
  /** The vault as the proxy process holds it; it starts unlocked. */
  readonly proxy: ProxyFake = {
    vault: "unlocked",
    lockedBy: null,
    verified: true,
    windowEndsAt: Math.floor(Date.now() / 1000) * 1000 + 8 * 60 * 60_000,
    notices: [],
    tokens: [],
    blocks: [],
    unreachable: false,
  }

  constructor(
    /** Where the gate process listens. */
    readonly gate: string,
    passkeys: Array<ProxyPasskey>,
  ) {
    this.#passkeys = passkeys
  }

  /** Locks the vault as a proxy process start does: the passkey list unverified until the next unlock. */
  lockSinceStart(): void {
    Object.assign(this.proxy, { vault: "locked", lockedBy: "start", verified: false })
  }

  /** Locks the vault as a window's end does: the passkey list stays verified. */
  lockByWindow(): void {
    Object.assign(this.proxy, { vault: "locked", lockedBy: "window" })
  }

  /** Locks the vault as a passkey's Lock does. */
  lockByPasskey(): void {
    Object.assign(this.proxy, { vault: "locked", lockedBy: "passkey" })
  }

  /** Unlocks the vault, as the vault page's unlock tap does, which verifies the passkey list. */
  unlock(): void {
    Object.assign(this.proxy, { vault: "unlocked", lockedBy: null, verified: true })
  }

  /** Registers the software passkey on the list, as `vault.setup` does. */
  async enroll(): Promise<void> {
    const created = await this.phone.create({
      rp: { id: new URL(vaultOrigin).hostname, name: "scro" },
      user: { id: "Y3JhbQ", name: "scro", displayName: "scro" },
      challenge: "ZW5yb2xs",
      pubKeyCredParams: [{ alg: -7, type: "public-key" }],
    })
    const publicKey = created.response.publicKey
    if (publicKey === undefined) throw new Error("the authenticator gave no public key")
    this.#passkeys.push({ credential_id: created.id, name: "phone", public_key: publicKey, alg: -7, kind: "unlocks", created_at: "2026-11-01T09:30:00Z" })
  }

  async call<T>(name: string, body: unknown, schema: Schema.Decoder<T>): Promise<T> {
    const response = await fetch(`${this.gate}/v1/vault/${name}`, {
      method: "POST",
      headers: { authorization: `Bearer ${secret}`, "x-scro-vault-origin": vaultOrigin, "content-type": "application/json" },
      body: JSON.stringify(body),
    })
    const text = await response.text()
    if (!response.ok) throw new Error(`${name}: ${response.status} ${text}`)
    return Schema.decodeUnknownSync(Schema.fromJsonString(schema))(text)
  }

  #tap(challenge: string) {
    return this.phone.get({ challenge, rpId: new URL(vaultOrigin).hostname, userVerification: "required" })
  }

  async #signChange(name: string, beginBody: unknown, extra: Record<string, unknown> = {}): Promise<unknown> {
    const begun = await this.call(`${name}.begin`, beginBody, Begun)
    const assertion = await this.#tap(sha256Base64Url(begun.model.signed.change))
    return this.call(`${name}.finish`, { ceremony_id: begun.ceremony_id, ...extra, assertion }, Schema.Unknown)
  }

  async #approve(approvalId: string, width: string | undefined): Promise<void> {
    const { ceremony_id, model } = await this.call("approval.begin", { approval_id: approvalId }, Begun)
    const choice = width === undefined ? undefined : model.grant?.choices.find((c) => c.width === width)
    if (width !== undefined && choice === undefined) throw new Error(`approval ${approvalId} offers no ${width} grant`)
    const limit = { minutes: Math.min(60, model.grant?.cap.minutes ?? 60), uses: Math.min(10, model.grant?.cap.uses ?? 10) }
    const grant =
      choice === undefined
        ? null
        : Result.getOrThrow(
            canonicalJson({ ...Schema.decodeUnknownSync(JsonObject)(Result.getOrThrow(parseCanonicalJson(choice.scope))), limit }),
          )
    const digest = await Effect.runPromise(
      challengeDigest({
        intent: Result.getOrThrow(parseCanonicalJson(model.signed.change)),
        grantScope: grant === null ? null : Result.getOrThrow(parseCanonicalJson(grant)),
        nonce: Result.getOrThrow(Base64Url.decode(model.signed.nonce)),
      }),
    )
    const assertion = await this.#tap(Base64Url.encode(digest))
    await this.call("approval.finish", { ceremony_id, grant, assertion }, Schema.Unknown)
  }

  /**
   * Plays the ceremony a hand-off's fragment names, `#approval=apr_…` and so
   * on, as the vault page would after the person's tap, without the page:
   * the way a home-screen app's sheet runs it over a page that stays. A
   * sign-in resolves with its one-time code. While the passkey list is
   * unverified the vault page unlocks first, and so does this.
   */
  async play(fragment: string, options: { readonly grant?: string } = {}): Promise<string | undefined> {
    const { kind, id } = handoffOf(fragment)
    if (!this.proxy.verified) this.unlock()
    switch (kind) {
      case "signin": {
        const begun = await this.call("signin.begin", { nonce: id }, Begun)
        const assertion = await this.#tap(sha256Base64Url(begun.model.signed.change))
        return (await this.call("signin.finish", { ceremony_id: begun.ceremony_id, assertion }, Code)).code
      }
      case "policy":
        await this.#signChange("policy", { draft_id: id }, { confirm_loosening: true })
        return undefined
      case "bundle-template":
        await this.#signChange("bundle_template", { proposal_id: id }, { confirm_loosening: true, confirm_high_impact: true })
        return undefined
      case "bundle-activate":
        await this.#signChange("bundle_activate", { activation_id: id }, { confirm_high_impact: true })
        return undefined
      case "bundle-remove":
        await this.#signChange("bundle_remove", { removal_id: id })
        return undefined
      case "approval":
        await this.#approve(id, options.grant)
        return undefined
      case "machine":
        // The vault page lifts the machine's block with the proxy process alone.
        this.proxy.blocks = []
        return undefined
      case "unfreeze": {
        // `<pr repo>/<pr>/<frozen at>`, the repo `owner/name`.
        const [owner, name, pr, frozenAt] = id.split("/")
        await this.#signChange("unfreeze", { pr_repo: `${owner}/${name}`, pr: Number(pr), frozen_at: Number(frozenAt) })
        return undefined
      }
      default:
        throw new Error(`no ceremony for the hand-off ${fragment}`)
    }
  }

  /**
   * Waits for `page` to hand off to the vault page, plays the ceremony its
   * fragment names, and goes back to `back` on the UI origin; a sign-in goes
   * back to `/signin#code=…` instead, and an unlock to its return path, as
   * the vault page sends them. `grant` names the grant width an approval
   * keeps. Resolves with the hand-off's fragment.
   */
  async complete(page: Page, back: string, options: { readonly grant?: string } = {}): Promise<string> {
    await page.waitForURL((url) => url.origin === vaultOrigin)
    const ui = new URL(this.gate.replace("127.0.0.1", "localhost")).origin
    const fragment = new URL(page.url()).hash
    const { kind, id } = handoffOf(fragment)
    if (kind === "unlock") {
      this.unlock()
      await page.goto(`${ui}${id}`)
      return fragment
    }
    const code = await this.play(fragment, options)
    await page.goto(kind === "signin" ? `${ui}/signin#code=${code ?? ""}` : `${ui}${back}`)
    return fragment
  }
}

/** A move of a UI flow, as its root element shows it in `data-state` and `data-event` (docs/design/ui-states.md §5.3). */
export const FlowMove = Schema.Struct({ flow: Schema.String, from: Schema.String, event: Schema.String, to: Schema.String })
export type FlowMove = typeof FlowMove.Type

/**
 * Logs every move of a UI flow on every page of `context` to `file`, one
 * JSON line each: a MutationObserver reads each root's `data-state` and
 * `data-event` changes in order, so moves faster than a render are logged
 * too. `flow-coverage.ts` compares the log with the flows' tables.
 */
export const recordFlowMoves = async (context: BrowserContext, file: string): Promise<void> => {
  await context.exposeBinding("scroFlowMove", (_source, move: unknown) => {
    appendFileSync(file, `${JSON.stringify(Schema.decodeUnknownSync(FlowMove)(move))}\n`)
  })
  await context.addInitScript(() => {
    // Each move sets data-event, then data-state. A data-state record's new
    // value, and the event that made it, are the old values of the next
    // records of each attribute on that root, else the attributes as they are.
    new MutationObserver((records) => {
      records.forEach((record, i) => {
        const root = record.target
        if (record.attributeName !== "data-state" || record.oldValue === null || !(root instanceof HTMLElement)) return
        const after = (name: string) => records.slice(i + 1).find((r) => r.target === root && r.attributeName === name)
        const report = Reflect.get(window, "scroFlowMove")
        if (typeof report !== "function") return
        report({
          flow: root.dataset["flow"] ?? "",
          from: record.oldValue,
          event: after("data-event")?.oldValue ?? root.dataset["event"] ?? "",
          to: after("data-state")?.oldValue ?? root.dataset["state"] ?? "",
        })
      })
    }).observe(document, { subtree: true, attributes: true, attributeFilter: ["data-state", "data-event"], attributeOldValue: true })
  })
}

/**
 * Signs `page` in on the UI origin through the vault page, as the login page
 * does, from `/login?next=<next>` when given, and resolves with the path the
 * sign-in lands on.
 */
export const signIn = async (page: Page, origin: string, vault: VaultPlayer, next?: string): Promise<string> => {
  await serveVault(page.context())
  await page.goto(`${origin}/login${next === undefined ? "" : `?next=${encodeURIComponent(next)}`}`)
  await page.getByRole("button", { name: "Sign in on the vault page" }).click()
  await vault.complete(page, "/")
  await page.waitForURL((url) => url.origin === origin && url.pathname !== "/signin")
  return new URL(page.url()).pathname
}

/** Serves the vault origin a blank page in `context`, so a hand-off lands and its fragment can be read. */
export const serveVault = (context: BrowserContext) =>
  setRoute(context, `${vaultOrigin}/**`, (route) =>
    route.fulfill({ status: 200, contentType: "text/html", body: "<!doctype html><html lang=en><title>vault</title></html>" }),
  )

/**
 * The vault page in a sheet over an iPhone home-screen app (ui-states §4.1):
 * `tap` sets off for the vault page, whose navigation goes nowhere, and the
 * page hides as the sheet opens over it, as WebKit bug 329593 logs.
 * `closeSheet` shows it again. Both dispatch `visibilitychange`.
 */
export const openSheet = async (page: Page, tap: () => Promise<void>): Promise<void> => {
  await setRoute(page, `${vaultOrigin}/**`, (route) => route.abort("aborted"))
  try {
    const leaving = page.waitForEvent("requestfailed", (request) => request.url().startsWith(vaultOrigin))
    await tap()
    await leaving
  } finally {
    await clearRoute(page, `${vaultOrigin}/**`)
  }
  await page.evaluate(() => {
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "hidden" })
    document.dispatchEvent(new Event("visibilitychange"))
  })
}

export const closeSheet = (page: Page): Promise<void> =>
  page.evaluate(() => {
    Reflect.deleteProperty(document, "visibilityState")
    document.dispatchEvent(new Event("visibilitychange"))
  })

/**
 * Starts the production build over a fresh database, with a fetch listener
 * whose passkey list holds the vault player's passkey, and resolves once it
 * listens: from then on it stops on a signal. A server that fails to start is
 * killed; one left running when the test process exits is killed then.
 * `settings` are further variables of its environment.
 */
export const startServer = async (port: number, database: string, settings: Readonly<Record<string, string>> = {}) => {
  const passkeys: Array<ProxyPasskey> = []
  const vault = new VaultPlayer(`http://127.0.0.1:${port}`, passkeys)
  await vault.enroll()
  const fetchUrl = await startFetchListener(passkeys, vault.proxy)
  const started = await new Promise<{ readonly server: ChildProcess; readonly vault: VaultPlayer }>((resolve, reject) => {
    const server = spawn("node", ["node_modules/.bin/srvx", "--prod", "dist/server/server.js"], {
      cwd: webDir,
      env: { ...serverEnv(port, database, fetchUrl), ...settings },
      stdio: ["ignore", "pipe", "pipe"],
    })
    const killOnExit = () => server.kill("SIGKILL")
    process.once("exit", killOnExit)
    server.once("exit", () => process.removeListener("exit", killOnExit))
    let log = ""
    const timer = setTimeout(() => {
      server.kill("SIGKILL")
      reject(new Error(`not listening within 30 s:\n${log}`))
    }, 30_000)
    const read = (chunk: Buffer) => {
      log += chunk.toString()
      if (log.includes("Listening on")) {
        clearTimeout(timer)
        resolve({ server, vault })
      }
    }
    server.stdout.on("data", read)
    server.stderr.on("data", read)
    server.on("exit", (code) => reject(new Error(`the server exited with ${code}:\n${log}`)))
  })
  // Trigger runtime boot + migrations, then bind the browser harness DB to the fake staged Vault
  // so production `GateFence` §2.1a posture enforcement is active without any production bypass.
  await fetch(`http://127.0.0.1:${port}/api/session`)
  const db = new DatabaseSync(database)
  try {
    db.exec("PRAGMA busy_timeout = 5000")
    db.prepare(
      `UPDATE gate_meta
       SET vault_id = ?, enforcement_mode = 'staged', enforcement_generation = 0,
           global_signout_epoch = 1, last_fence_seq = 1, last_rev_seq = 0,
           pending_reconcile_vault_id = NULL, pending_reconcile_generation = 0,
           pending_initial_setup_genesis = 0, initial_genesis_fence_witness = NULL
       WHERE id = 1`,
    ).run(browserVaultId)
    db.prepare(
      `INSERT INTO vault_witness (id, state_seq, audit_records, vault_id)
       VALUES (1, 1, 1, ?)
       ON CONFLICT (id) DO UPDATE SET state_seq = 1, audit_records = 1, vault_id = excluded.vault_id`,
    ).run(browserVaultId)
    db.prepare(
      `UPDATE poll_watermark
       SET vault_id = ?, enforcement_generation = 0, legacy_authority_observed = 1,
           fence_seq = 1, global_signout_epoch = 1, state_seq = 1, audit_records = 1,
           blocks_applied_fence_seq = 1, blocks_applied_global_signout_epoch = 1,
           blocks_applied_state_seq = 1, blocks_applied_audit_records = 1,
           blocks_applied_rev = '0', blocks_observed_rev = '0'
       WHERE id = 1`,
    ).run(browserVaultId)
  } finally {
    db.close()
  }
  await nextSecond()
  return started
}

/**
 * Sends `signal` and waits up to `withinMillis` for the server to exit, then
 * kills it. Resolves with its exit code, `null` when it had to be killed.
 */
export const stopServer = (server: ChildProcess, signal: NodeJS.Signals = "SIGTERM", withinMillis = 10_000) =>
  new Promise<number | null>((resolve) => {
    if (server.exitCode !== null || server.signalCode !== null) return resolve(server.exitCode)
    const timer = setTimeout(() => {
      server.removeListener("exit", exited)
      server.once("exit", () => resolve(null))
      server.kill("SIGKILL")
    }, withinMillis)
    const exited = (code: number | null) => {
      clearTimeout(timer)
      resolve(code)
    }
    server.once("exit", exited)
    server.kill(signal)
  })

/** An authorize call as the proxy process sends it, from an address that is not the page's. */
export const authorizeCall = (agentId: string, method: string, url: string, body: string, credential = "github-main") => {
  const bytes = Buffer.from(body, "utf8")
  return {
    // `^req_[A-Za-z0-9_-]{22}$`, as the proxy process draws it (`proxy/docs/seam.md` §5).
    request_id: `req_${randomBytes(16).toString("base64url").slice(0, 22)}`,
    gate: "github",
    agent_id: agentId,
    agent_addr: agentAddr,
    credential_ids: [credential],
    credential_stamps: { [credential]: "1".repeat(32) },
    method,
    url,
    headers: {
      accept: "application/vnd.github+json",
      "content-type": "application/json; charset=utf-8",
      "user-agent": "GitHub CLI 2.62.0",
      "x-github-api-version": "2022-11-28",
    },
    body_b64: bytes.toString("base64url"),
    body_truncated: false,
    body_sha256: createHash("sha256").update(bytes).digest("hex"),
    signing: null,
  }
}

/** The proxy process's authorize call for a `git push` of a new branch `branch` to `repo`, as git sends it. */
export const gitPushCall = (agentId: string, repo: string, branch: string) => {
  const pkt = (line: string) => `${(Buffer.byteLength(line) + 4).toString(16).padStart(4, "0")}${line}`
  const body = `${pkt(`${"0".repeat(40)} ${"a".repeat(40)} refs/heads/${branch}\0 report-status side-band-64k object-format=sha1\n`)}0000PACK`
  const call = authorizeCall(agentId, "POST", `https://github.com/${repo}.git/git-receive-pack`, body)
  return { ...call, headers: { "content-type": "application/x-git-receive-pack-request", "user-agent": "git/2.47.0" } }
}

/** The proxy process's authorize call for a Worker upload on `cloudflareAccount`, from `agentId`, as Wrangler sends it. */
export const workerDeployCall = (agentId: string, script: string) => {
  const boundary = "----scro"
  const part = (disposition: string, type: string, text: string) => `--${boundary}\r\nContent-Disposition: form-data; ${disposition}\r\nContent-Type: ${type}\r\n\r\n${text}\r\n`
  const metadata = part('name="metadata"', "application/json", JSON.stringify({ main_module: "index.js", bindings: [] }))
  const module = part('name="index.js"; filename="index.js"', "application/javascript+module", "export default {}")
  const url = `https://api.cloudflare.com/client/v4/accounts/${cloudflareAccount.id}/workers/scripts/${script}`
  return {
    ...authorizeCall(agentId, "PUT", url, `${metadata}${module}--${boundary}--\r\n`),
    gate: "cloudflare",
    credential_ids: ["cloudflare-main"],
    credential_stamps: { "cloudflare-main": "1".repeat(32) },
    headers: { "content-type": `multipart/form-data; boundary=${boundary}`, "user-agent": "wrangler/4.50.0" },
  }
}

/** The proxy process's authorize call for the botocore capture `name`, from `agentId` with the AWS credential `aws-main`. */
export const awsAuthorizeCall = (agentId: string, name: string) => {
  const call = captured(name)
  const bytes = Buffer.from(call.body_b64, "base64url")
  return {
    ...call,
    request_id: `req_${randomBytes(16).toString("base64url").slice(0, 22)}`,
    gate: "aws",
    agent_id: agentId,
    agent_addr: agentAddr,
    credential_ids: ["aws-main"],
    credential_stamps: { "aws-main": awsStamp },
    body_sha256: createHash("sha256").update(bytes).digest("hex"),
  }
}

/**
 * The proxy process's authorize call for a Gmail send with an attachment, to
 * a colleague and, in Bcc, to an outsider: the message as its preview.
 */
export const workspaceSendCall = (agentId: string, bcc: ReadonlyArray<{ readonly address: string }> = [{ address: "eve@evil.example" }]) => ({
  ...authorizeCall(agentId, "POST", "https://gmail.googleapis.com/gmail/v1/users/me/messages/send", "", "workspace-me"),
  gate: "googleworkspace",
  headers: { "content-type": "application/json", "user-agent": "gws/1.0" },
  body_truncated: true,
  google_account: "me@example.com",
  mail: {
    label_ids: [],
    message: {
      from: [],
      to: [{ name: "Ana Ruiz", address: "ana@example.com" }],
      cc: [],
      bcc,
      reply_to: [],
      subject: "Budget for 2027",
      text: "Hi Ana,\n\nthe budget for 2027 is attached. Please check the travel line before Friday.\n\nBest,\nMaya",
      text_truncated: false,
      html_truncated: false,
      link_hosts: [],
      attachments: [{ name: "budget-2027.pdf", type: "application/pdf", bytes: 48_213, sha256: "b".repeat(64) }],
    },
    fingerprint: "a".repeat(64),
  },
})

/** The proxy process's authorize call for a new event with one guest, as Calendar takes it. */
export const workspaceInviteCall = (agentId: string) => ({
  ...authorizeCall(
    agentId,
    "POST",
    "https://www.googleapis.com/calendar/v3/calendars/primary/events?sendUpdates=all",
    JSON.stringify({
      summary: "Budget review",
      start: { dateTime: "2027-01-12T09:00:00Z" },
      end: { dateTime: "2027-01-12T09:30:00Z" },
      location: "Room 2",
      description: "We go through the travel line.\nPlease bring your numbers.",
      attendees: [{ email: "bo@other.example" }],
    }),
    "workspace-me",
  ),
  gate: "googleworkspace",
  headers: { "content-type": "application/json", "user-agent": "gws/1.0" },
  google_account: "me@example.com",
})

/** The proxy process's authorize call for a permanent delete of the Drive file the fake fetch listener names. */
export const workspaceDeleteCall = (agentId: string) => ({
  ...authorizeCall(agentId, "DELETE", "https://www.googleapis.com/drive/v3/files/file-budget", "", "workspace-me"),
  gate: "googleworkspace",
  headers: { "user-agent": "gws/1.0" },
  google_account: "me@example.com",
})

/**
 * Maps `aws-main` to `awsAccount` on the AWS policy page in `page`: adds the
 * credential map entry to the draft, reviews it, names the region its
 * account check asks STS in, and signs it through `vault`. An AWS ask opens
 * an approval only for a mapped credential.
 */
export const mapAwsCredential = async (page: Page, origin: string, vault: VaultPlayer, extraRules: ReadonlyArray<object> = []) => {
  await page.goto(`${origin}/policy?gate=aws`)
  await page.getByRole("button", { name: "Edit the AWS policy" }).click()
  const json = page.locator("textarea.policy-json")
  const text = await json.inputValue()
  const policy = Schema.decodeUnknownSync(Schema.fromJsonString(JsonObject))(text)
  const { rules } = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ rules: Schema.Array(Schema.Unknown) })))(text)
  await json.fill(JSON.stringify({ ...policy, rules: [...rules, ...extraRules], credentials: [{ credential: "aws-main", account: awsAccount }] }, null, 2))
  await page.getByRole("button", { name: "Review changes" }).click()
  await page.getByLabel("Region to check aws-main in").fill("us-east-1")
  await page.getByRole("button", { name: "Sign on the vault page" }).click()
  await vault.complete(page, "/policy?gate=aws")
}

/** Sends an AWS authorize call, which never holds, and resolves with the approval id its ask refusal names. */
export const awsAsk = async (origin: string, call: ReturnType<typeof awsAuthorizeCall>): Promise<string> => {
  const response = await fetch(`${origin}/v1/authorize`, {
    method: "POST",
    headers: { authorization: `Bearer ${secret}`, "content-type": "application/json" },
    body: JSON.stringify(call),
  })
  const text = await response.text()
  const id = /approval (apr_[A-Za-z0-9_-]{16})/.exec(text)?.[1]
  if (id === undefined) throw new Error(`no ask refusal: ${text}`)
  return id
}

const PendingApprovalList = Schema.Struct({
  approvals: Schema.Array(Schema.Struct({ id: Schema.String })),
})

let pendingPollSeq = 0

/**
 * Sends an authorize call and waits until the gate persists the resulting
 * pending approval, resolving with its approval id while keeping the
 * authorize request held open until `signal` aborts or the person decides.
 */
export const holdAuthorize = async (
  origin: string,
  call: { readonly agent_id: string; readonly instance_id?: string | null },
  signal: AbortSignal,
): Promise<string> => {
  const instanceId = call.instance_id ?? undefined
  const listPending = async (): Promise<ReadonlyArray<string>> => {
    const reply = await agentCall(
      origin,
      call.agent_id,
      "GET",
      `/v1/agent/approvals?status=pending&limit=200&_=${++pendingPollSeq}`,
      undefined,
      instanceId,
    )
    return Schema.decodeUnknownSync(PendingApprovalList)(reply).approvals.map((a) => a.id)
  }
  const before = new Set(await listPending())
  let earlySettlement: string | undefined
  void fetch(`${origin}/v1/authorize`, {
    method: "POST",
    headers: { authorization: `Bearer ${secret}`, "content-type": "application/json" },
    body: JSON.stringify(call),
    signal,
  })
    .then(async (response) => {
      earlySettlement = `${response.status} ${await response.text().catch(() => "")}`
    })
    .catch((cause: unknown) => {
      if (!signal.aborted) earlySettlement = cause instanceof Error ? cause.message : String(cause)
    })
  const deadline = Date.now() + 15_000
  while (Date.now() < deadline) {
    if (signal.aborted) throw new Error(`holdAuthorize aborted before pending approval persisted for ${call.agent_id}`)
    const ids = await listPending()
    const created = ids.find((id) => !before.has(id))
    if (created !== undefined) return created
    if (earlySettlement !== undefined) {
      throw new Error(`holdAuthorize settled before creating a pending approval for ${call.agent_id}: ${earlySettlement}`)
    }
    await new Promise<void>((resolve) => setTimeout(resolve, 40))
  }
  throw new Error(`holdAuthorize timed out waiting for pending approval for ${call.agent_id}`)
}

/** Calls the agent API the way the proxy process's agent host forwards an agent's call. */
export const agentCall = async (
  origin: string,
  agentId: string,
  method: string,
  path: string,
  body?: unknown,
  instanceId?: string,
) => {
  const bytes = body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body), "utf8")
  const timestamp = String(Math.floor(Date.now() / 1000))
  const response = await fetch(`${origin}${path}`, {
    method,
    headers: {
      ...(body === undefined ? {} : { "content-type": "application/json" }),
      "x-scro-agent-id": agentId,
      ...(instanceId === undefined ? {} : { "x-scro-instance-id": instanceId }),
      "x-scro-agent-addr": agentAddr,
      "x-scro-agent-credentials": "github:github-main",
      "x-scro-timestamp": timestamp,
      "x-scro-signature": agentSignature(secret, {
        agentId,
        ...(instanceId === undefined ? {} : { instanceId }),
        agentAddr,
        agentCredentials: "github:github-main",
        timestamp,
        method,
        pathAndQuery: path,
        body: bytes,
      }),
    },
    ...(body === undefined ? {} : { body: bytes }),
  })
  if (!response.ok) throw new Error(`${method} ${path}: ${response.status} ${await response.text()}`)
  const reply: unknown = await response.json()
  return reply
}

/**
 * Freezes `branch` of `repo` for the PR `repo#pr` in the gate's database, as
 * an allowed auto-merge would; when it froze. The fake fetch listener answers
 * no PR read, so the gate cannot check the freeze, and keeps it.
 */
export const seedFreeze = (database: string, repo: string, pr: number, branch: string, agentId: string): number => {
  const db = new DatabaseSync(database)
  try {
    db.exec("PRAGMA busy_timeout = 5000")
    const frozenAt = Date.now()
    db.prepare("INSERT INTO frozen_branches (pr_repo, pr, repo, branch, head_sha, agent_id, frozen_at) VALUES (?, ?, ?, ?, ?, ?, ?)").run(
      repo,
      pr,
      repo,
      branch,
      "a".repeat(40),
      agentId,
      frozenAt,
    )
    return frozenAt
  } finally {
    db.close()
  }
}
