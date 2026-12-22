/**
 * The fake Slack (`slack.com`, `files.slack.com`) for the cross-process
 * tests: one HTTPS listener over a small workspace a test changes. It takes
 * only the vaulted token, in the `Authorization` header, answers errors with
 * HTTP 200 as Slack does, and records each call without a header's value.
 */
import { randomBytes } from "node:crypto"
import { mkdirSync, readFileSync } from "node:fs"
import type { IncomingMessage, ServerResponse } from "node:http"
import { createServer, type Server } from "node:https"
import { Option, Schema } from "effect"
import { makeUpstreamCertificates } from "./fake-github/certs"

export const slackHosts = ["slack.com", "files.slack.com"] as const

export interface SlackRequest {
  readonly host: string
  readonly httpMethod: string
  /** The Web API method, or the path on `files.slack.com`. */
  readonly method: string
  readonly args: Readonly<Record<string, unknown>>
  readonly authorized: boolean
}

interface Channel {
  readonly id: string
  readonly name: string
  is_private: boolean
  is_general: boolean
  is_ext_shared: boolean
  is_pending_ext_shared: boolean
}

const channel = (id: string, name: string): Channel => ({ id, name, is_private: false, is_general: false, is_ext_shared: false, is_pending_ext_shared: false })

const JsonArguments = Schema.fromJsonString(Schema.Record(Schema.String, Schema.Unknown))
const decodeJson = Schema.decodeUnknownOption(JsonArguments)

export class FakeSlack {
  readonly requests: Array<SlackRequest> = []
  readonly channels: { readonly release: Channel; readonly random: Channel; readonly general: Channel } = {
    release: channel("C0RELEASE1", "release-notes"),
    random: channel("C0PUBLIC02", "random"),
    general: { ...channel("C0GENERAL1", "general"), is_general: true },
  }
  /** Each uploaded file's bytes, by its ID. */
  readonly uploads = new Map<string, string>()

  private constructor(
    /** The vaulted bot token, the only one the fake takes. */
    readonly token: string,
    private readonly server: Server,
    /** `host=127.0.0.1:port` for each host, for `SCRO_PROXY_TEST_UPSTREAM`. */
    readonly testUpstream: string,
    readonly caPem: string,
  ) {}

  static async start(input: { readonly dir: string }): Promise<FakeSlack> {
    mkdirSync(input.dir, { recursive: true, mode: 0o700 })
    const certs = await makeUpstreamCertificates(input.dir, [...slackHosts])
    const token = ["xoxb", "000000000000", randomBytes(12).toString("hex")].join("-")
    let fake: FakeSlack | undefined
    const server = createServer({ cert: readFileSync(certs.certPem), key: readFileSync(certs.keyPem) }, (request, response) => {
      void fake?.handle(request, response)
    })
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
    const address = server.address()
    if (typeof address !== "object" || address === null) throw new Error("the fake Slack has no address")
    fake = new FakeSlack(token, server, slackHosts.map((host) => `${host}=127.0.0.1:${address.port}`).join(","), certs.caPem)
    return fake
  }

  calls(method: string, mark = 0): ReadonlyArray<SlackRequest> {
    return this.requests.slice(mark).filter((r) => r.method === method)
  }

  private answer(method: string, args: Readonly<Record<string, unknown>>): Record<string, unknown> {
    const named = Object.values(this.channels).find((c) => c.id === args["channel"])
    switch (method) {
      case "auth.test":
        return { ok: true, url: "https://acme.slack.com/", team: "Acme", team_id: "T0EXAMPLE", user: "e2e-bot", user_id: "U0BOT00001", bot_id: "B0BOT0001" }
      case "conversations.list":
        return { ok: true, channels: Object.values(this.channels), response_metadata: { next_cursor: "" } }
      case "conversations.info":
        return named === undefined ? { ok: false, error: "channel_not_found" } : { ok: true, channel: { ...named, is_im: false, is_mpim: false, num_members: 214 } }
      case "conversations.history":
        return named === undefined ? { ok: false, error: "channel_not_found" } : { ok: true, messages: [{ type: "message", text: "fixture history line", ts: "1.0001" }], has_more: false }
      case "files.info":
        return { ok: true, file: { id: args["file"], name: "report.txt", pretty_type: "Plain Text", size: 12, channels: [], groups: [], ims: [] } }
      case "files.getUploadURLExternal":
        return { ok: true, upload_url: "https://files.slack.com/upload/v1/e2eupload", file_id: "F0UPLOAD01" }
      case "files.completeUploadExternal":
        return { ok: true, files: [{ id: "F0UPLOAD01", title: "report.txt" }] }
      case "chat.postMessage":
      case "chat.update":
        return named === undefined ? { ok: false, error: "channel_not_found" } : { ok: true, channel: named.id, ts: "1.0002", message: { text: args["text"] ?? "" } }
      default:
        return { ok: false, error: "unknown_method" }
    }
  }

  private async handle(request: IncomingMessage, response: ServerResponse) {
    const chunks: Array<Buffer> = []
    for await (const chunk of request) chunks.push(Buffer.from(chunk))
    const body = Buffer.concat(chunks).toString("utf8")
    const host = (request.headers.host ?? "").replace(/:\d+$/, "")
    const url = new URL(request.url ?? "/", `https://${host}`)
    const type = (request.headers["content-type"] ?? "").split(";")[0]?.trim()
    const args =
      type === "application/json"
        ? Option.getOrElse(decodeJson(body), () => ({}))
        : { ...Object.fromEntries(url.searchParams), ...(type === "application/x-www-form-urlencoded" ? Object.fromEntries(new URLSearchParams(body)) : {}) }
    const authorized = request.headers.authorization === `Bearer ${this.token}`
    const onFiles = host === "files.slack.com"
    const method = onFiles ? url.pathname : url.pathname.replace(/^\/api\//, "")
    this.requests.push({ host, httpMethod: request.method ?? "", method, args, authorized })
    if (onFiles && url.pathname.startsWith("/upload/v1/")) {
      this.uploads.set("F0UPLOAD01", body)
      response.writeHead(200, { "content-type": "text/plain" }).end(`OK - ${body.length}`)
      return
    }
    const answer = authorized ? this.answer(method, args) : { ok: false, error: "invalid_auth" }
    response.writeHead(200, { "content-type": "application/json; charset=utf-8" }).end(JSON.stringify(answer))
  }

  close(): Promise<void> {
    this.server.closeAllConnections()
    return new Promise((resolve) => this.server.close(() => resolve()))
  }
}
