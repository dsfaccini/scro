/**
 * Slack's own clients through the proxy process and the gate `slack` to the
 * fake Slack: `curl`, the Node SDK and the Python SDK, each installed for the
 * run at a pinned version, with the preset `slack` and the setup lines the
 * vault page gives.
 */
import { createHash, X509Certificate } from "node:crypto"
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { createServer, type Server } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { connect as connectTls } from "node:tls"
import { Schema } from "effect"
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest"
import { approveOnce, denyApproval, waitForNewApproval } from "./approver"
import type { FakeSlack } from "./fake-slack"
import { scroBinary, toolPath } from "./paths"
import { run, type RunResult } from "./processes"
import { Stack } from "./stack"
import { Ok, VaultActions } from "./vault-actions"

const nodeSdk = "@slack/web-api@8.10.0"
const pythonSdk = "slack-sdk==3.53.0"
const agentName = "e2e-slack-agent"

const Minted = Schema.Struct({ token: Schema.String, id: Schema.String })
const Preselected = Schema.Struct({
  options: Schema.NullOr(
    Schema.Struct({
      forAWhile: Schema.NullOr(
        Schema.Struct({ preselected: Schema.NullOr(Schema.Struct({ key: Schema.String, minutes: Schema.Int, uses: Schema.optionalKey(Schema.Int) })) }),
      ),
    }),
  ),
})

const output = (result: RunResult) => `${result.stdout}${result.stderr}`

const filesUnder = (dir: string): ReadonlyArray<string> =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name)
    return e.isDirectory() ? filesUnder(path) : e.isFile() ? [path] : []
  })

describe("Slack's clients through the proxy process and the gate slack to the fake Slack", () => {
  let stack: Stack
  let fake: FakeSlack
  let page: VaultActions
  let failed = false
  let clients = ""
  let home = ""
  let proxyLine = ""
  /** A plain-HTTP way to the proxy process, as the token forwarder gives a machine. */
  let forwarder: Server | undefined
  let forwarded = ""
  const printed: Array<string> = []
  const seen = new Set<string>()
  /** When the gate last read the granted channel. */
  let lastRead = 0

  beforeAll(async () => {
    clients = mkdtempSync(join(tmpdir(), "scro-e2e-slack-clients-"))
    const env = { PATH: toolPath("bun", "uv", "node"), HOME: clients }
    writeFileSync(join(clients, "package.json"), JSON.stringify({ private: true, type: "module" }))
    const [started] = await Promise.all([
      Stack.start({ slack: true }),
      run("bun", ["add", "--exact", nodeSdk], { env, cwd: clients, timeoutMs: 300_000 }),
      run("uv", ["venv", "--quiet", join(clients, "venv")], { env, timeoutMs: 300_000 }).then(() =>
        run("uv", ["pip", "install", "--quiet", "--python", join(clients, "venv", "bin", "python"), pythonSdk], { env, timeoutMs: 300_000 }),
      ),
    ])
    stack = started
    if (stack.fakeSlack === undefined) throw new Error("the stack started no fake Slack")
    fake = stack.fakeSlack
    page = new VaultActions(stack)

    const preset = await page.preset("slack")
    expect(preset.gate).toBe("slack")
    const secret = new TextEncoder().encode(fake.token)
    const added = await page.add(preset, { allow: preset.allow, deny: preset.deny, inject: preset.inject }, secret, [])
    secret.fill(0)
    expect(added.placeholder).toMatch(/^xoxb-scro/)

    const minted = await page.act({ kind: "token.mint", agent_id: agentName, credentials: [added.id], ttl_s: 3600, source_cidrs: ["127.0.0.1/32"] }, Minted)
    home = join(stack.agent.home, agentName)
    mkdirSync(home, { recursive: true, mode: 0o700 })
    const proxyPort = Number(new URL(stack.agent.boot.https_proxy).port)
    // Node refuses a TLS proxy named by an IP address.
    proxyLine = `https://${agentName}:${minted.token}@localhost:${proxyPort}`
    const pem = readFileSync(stack.agent.boot.ca_pem_path)
    const ca = createHash("sha256").update(new X509Certificate(pem).raw).digest("hex")
    const setup = await agentRun(["setup", "env", "--connect", "--stdin"], `${proxyLine} ca-sha256=${ca}\n`)
    expect(setup.code, output(setup)).toBe(0)
    expect(readFileSync(join(home, ".config", "scro", "env"), "utf8").split("\n")).toContain(`export SLACK_BOT_TOKEN=${added.placeholder}`)

    const relay = createServer((socket) => {
      const upstream = connectTls({ host: "127.0.0.1", port: proxyPort, ca: pem })
      socket.on("error", () => upstream.destroy())
      upstream.on("error", () => socket.destroy())
      socket.pipe(upstream).pipe(socket)
    })
    forwarder = relay
    await new Promise<void>((resolve) => relay.listen(0, "127.0.0.1", resolve))
    const address = relay.address()
    if (typeof address !== "object" || address === null) throw new Error("the relay has no address")
    forwarded = `http://${agentName}:${minted.token}@127.0.0.1:${address.port}`
  })

  afterEach((context) => {
    if (context.task.result?.state !== "fail") return
    failed = true
    console.error(`scratch directory: ${stack.dir}\n${stack.logTail()}`)
  })

  afterAll(async () => {
    forwarder?.close()
    await stack?.stop(failed || process.env["E2E_KEEP"] === "1")
    if (clients !== "") rmSync(clients, { recursive: true, force: true })
  })

  async function agentRun(args: ReadonlyArray<string>, stdin?: string) {
    const env = {
      ...stack.agent.env,
      PATH: toolPath("node", "curl"),
      HOME: home,
      XDG_CONFIG_HOME: join(home, ".config"),
      XDG_CACHE_HOME: join(home, ".cache"),
      XDG_STATE_HOME: join(home, ".state"),
      XDG_DATA_HOME: join(home, ".data"),
    }
    const result = await run(scroBinary, args, { env, cwd: home, allowFailure: true, timeoutMs: 170_000, ...(stdin === undefined ? {} : { stdin }) })
    printed.push(output(result))
    if (process.env["E2E_VERBOSE"] === "1") console.log(`$ scro ${args.join(" ")}\nexit ${result.code}\n${output(result)}`)
    return result
  }

  /** One Web API call with `curl`, as a form. */
  const curl = (method: string, args: Readonly<Record<string, string>>) =>
    agentRun([
      "run",
      "--",
      "bash",
      "-c",
      'm=$1; shift; exec curl -sS -w "\\n%{http_code}" -H "Authorization: Bearer $SLACK_BOT_TOKEN" "$@" "https://slack.com/api/$m"',
      "curl",
      method,
      ...Object.entries(args).flatMap(([k, v]) => ["--data-urlencode", `${k}=${v}`]),
    ])

  /** A script that has the Node SDK's `slack` client. */
  const node = (script: string) => {
    const file = join(clients, `script-${printed.length}.mjs`)
    writeFileSync(
      file,
      `import { WebClient } from "@slack/web-api"\nconst slack = new WebClient(process.env.SLACK_BOT_TOKEN, { retryConfig: { retries: 0 } })\n${script}\n`,
    )
    return agentRun(["run", "--", "node", file])
  }

  /** A script that has the Python SDK's `slack` client, reaching the proxy process at `line`. */
  const python = (script: string, line = forwarded) =>
    agentRun([
      "run",
      "--",
      "/usr/bin/env",
      `HTTPS_PROXY=${line}`,
      join(clients, "venv", "bin", "python"),
      "-I",
      "-c",
      `import os\nfrom slack_sdk import WebClient\nfrom slack_sdk.errors import SlackApiError\nslack = WebClient(token=os.environ["SLACK_BOT_TOKEN"])\n${script}`,
    ])

  const nextApproval = async () => {
    const detail = await waitForNewApproval(stack.browser, seen)
    seen.add(detail.id)
    expect([detail.gate, detail.agentId]).toEqual(["slack", agentName])
    return detail
  }

  it("a. curl reads a channel the bot is in, allowed with the vaulted token", async () => {
    const result = await curl("conversations.history", { channel: "C0RELEASE1" })
    expect(result.stdout, output(result)).toContain("fixture history line")
    expect(fake.calls("conversations.history").map((r) => r.authorized)).toEqual([true])
  })

  it("b. the Node SDK's post is held; the page opens with once, and with a grant for the channel picked, later posts there go out under the grant", async () => {
    const posting = node('const r = await slack.chat.postMessage({ channel: "C0RELEASE1", text: "Released" })\nconsole.log("sent", r.ts)')
    const detail = await nextApproval()
    expect(detail.waiting).toBe(true)
    expect(fake.calls("chat.postMessage")).toEqual([])
    const { options } = await stack.browser.get(`/api/approval?id=${encodeURIComponent(detail.id)}`, Preselected)
    expect(options?.forAWhile?.preselected).toBeNull()
    await stack.browser.post("/api/approvals/choose", { approvalId: detail.id, chosen: { width: "conversation", minutes: 60, uses: 20 } }, Ok)
    await approveOnce(stack.browser, stack.phone, detail.id, { width: "conversation", limit: { minutes: 60, uses: 20 } })
    const result = await posting
    expect(result.stdout, output(result)).toContain("sent 1.0002")

    const again = await curl("chat.postMessage", { channel: "C0RELEASE1", text: "Again" })
    expect(again.stdout).toContain('"ok":true')
    expect(fake.calls("chat.postMessage").map((r) => [r.args["channel"], r.args["text"], r.authorized])).toEqual([
      ["C0RELEASE1", "Released", true],
      ["C0RELEASE1", "Again", true],
    ])
    lastRead = Date.now()
  })

  it("c. the Python SDK gets the ask refusal before it gives up, and its retry goes through once approved", async () => {
    const post = `
try:
    print("sent", slack.chat_postMessage(channel="C0PUBLIC02", text="From Python")["ts"])
except SlackApiError as e:
    print("refused", e.response["error"], e.response["response_metadata"]["messages"][0])`
    const first = python(post)
    const detail = await nextApproval()
    const refused = await first
    expect(refused.stdout, output(refused)).toContain("refused scro_approval_pending [ERROR] scro: message.post to #random is waiting for approval")
    expect(refused.stdout).toContain(`Run scro approval wait ${detail.id}, then send the same request again within 15 minutes.`)
    await approveOnce(stack.browser, stack.phone, detail.id)
    const second = await python(post)
    expect(second.stdout, output(second)).toContain("sent 1.0002")
  })

  it("d. the Python SDK uploads a file: the bytes pass without a token, and sharing it asks", async () => {
    const uploading = python('print(slack.files_upload_v2(channel="C0PUBLIC02", content="hello upload", filename="report.txt", title="Report")["ok"])')
    const detail = await nextApproval()
    expect(fake.uploads.get("F0UPLOAD01")).toContain("hello upload")
    await approveOnce(stack.browser, stack.phone, detail.id)
    const result = await uploading
    expect(result.stdout, output(result)).toContain("True")
    expect(fake.requests.filter((r) => r.host === "files.slack.com").map((r) => r.authorized)).toEqual([false])
    expect(fake.calls("files.completeUploadExternal").length).toBe(1)
  })

  it("e. what Slack would read another way is refused, and never reaches it", async () => {
    const mark = fake.requests.length
    const token = await curl("chat.postMessage", { channel: "C0RELEASE1", text: "hi", token: "x" })
    expect(token.stdout).toContain("send the placeholder in the Authorization header, not as the token argument.")
    const socket = await node('try { await slack.apps.connections.open({}) } catch (e) { console.log("refused", e.message) }')
    expect(socket.stdout, output(socket)).toContain("refused An API error occurred: scro_denied")
    expect(fake.requests.slice(mark)).toEqual([])
  })

  it("f. Python's standard library cannot speak TLS to the proxy, so its SDK needs the forwarder's plain address", async () => {
    const mark = fake.requests.length
    const result = await python('slack.auth_test()\nprint("reached")', proxyLine)
    expect(result.code).not.toBe(0)
    expect(result.stdout).not.toContain("reached")
    expect(fake.requests.slice(mark)).toEqual([])
  })

  it("g. the grant stops covering the channel within a minute of it being shared with another company", async () => {
    fake.channels.release.is_ext_shared = true
    // A grant may use the gate's last read of the channel for up to a minute.
    await new Promise((resolve) => setTimeout(resolve, Math.max(0, lastRead + 61_000 - Date.now())))
    const mark = fake.requests.length
    const posting = curl("chat.postMessage", { channel: "C0RELEASE1", text: "Shared" })
    const detail = await nextApproval()
    expect(detail.intent).toContain("external")
    await denyApproval(stack.browser, detail.id)
    const denied = await posting
    expect(denied.stdout).toContain('"error":"scro_denied"')
    expect(denied.stdout.trim().split("\n").at(-1)).toBe("200")
    expect(fake.calls("chat.postMessage", mark)).toEqual([])
  })

  it("h. the vaulted token is nowhere on the agent's machine, in what its clients printed, or in a log", () => {
    const logs = ["gate.log", "proxy.log"].map((log) => readFileSync(join(stack.dir, log), "utf8"))
    const held = [...filesUnder(home).map((path) => readFileSync(path, "latin1")), ...printed, ...logs]
    expect(held.filter((text) => text.includes(fake.token)).length).toBe(0)
  })
})
