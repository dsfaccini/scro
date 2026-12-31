/**
 * The gate cloudflare end to end (`docs/design/cloudflare.md` §10): the real
 * `cf` and Wrangler, pinned in `e2e/cloudflare-clients`, on the agent machine
 * → the proxy process (test build), which attaches the vaulted API token
 * after the gate allows, and forwards the upload routes with the client's own
 * upload token → the gate process `/v1/authorize` → the fake Cloudflare
 * (`fake-cloudflare.ts`), which takes only that API token on the API and only
 * its own upload tokens on the upload routes. No API token ever reaches the
 * agent machine.
 *
 * The person pastes the fake's API token into the vault page's credential
 * form and mints a capability token for it; the agent machine runs the vault
 * page's setup line (`scro setup env`), and every client runs under `scro
 * run`. One stack and one fake for the file; the scenarios run in order, each
 * with the decision its row of §8.5 gives under the default policy.
 */
import { createHash, randomBytes, X509Certificate } from "node:crypto"
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { Schema } from "effect"
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest"
import { approveOnce, denyApproval, waitForNewApproval } from "./approver"
import { toolEnv } from "./build"
import { cloudflareWorld, type FakeCloudflare } from "./fake-cloudflare"
import { repoRoot, scroBinary } from "./paths"
import { run, type RunResult } from "./processes"
import { Stack } from "./stack"
import { Ok, VaultActions } from "./vault-actions"

/** The agent whose capability token holds the Cloudflare credential. */
const cfAgent = "e2e-cf-agent"
/** `cf` and Wrangler, installed for the run only at the versions `package.json` pins. */
const clients = join(repoRoot, "e2e", "cloudflare-clients")
const bin = (name: string) => join(clients, "node_modules", ".bin", name)
type Client = "wrangler" | "cf"
/** Where Cloudflare takes a bug report for each client. */
const issueTracker: Record<Client, string> = {
  wrangler: "https://github.com/cloudflare/workers-sdk/issues",
  cf: "https://github.com/cloudflare/cf/issues",
}
const PackageVersion = Schema.Struct({ version: Schema.String })
const clientVersion = (name: Client) =>
  Schema.decodeUnknownSync(Schema.fromJsonString(PackageVersion))(readFileSync(join(clients, "node_modules", name, "package.json"), "utf8")).version
/** The Node preload that records each TCP connection a client opens. */
const connectionsPreload = join(repoRoot, "e2e", "src", "connections.js")
const loopback = new Set(["localhost", "127.0.0.1", "::1"])
/** The hosts of the `host:port` lines that are not on this machine. */
const offMachine = (lines: ReadonlyArray<string>) => [...new Set(lines.map((line) => line.slice(0, line.lastIndexOf(":"))).filter((host) => !loopback.has(host)))]
/** What to do when a client connected around the proxy process. */
const aroundProxy = (name: Client, args: ReadonlyArray<string>, hosts: ReadonlyArray<string>) => {
  const version = clientVersion(name)
  return [
    `${name} ${version} connected to ${hosts.join(", ")} itself, around HTTPS_PROXY, during \`${name} ${args.join(" ")}\`.`,
    "On a machine that call reaches Cloudflare with the scro placeholder, and Cloudflare refuses it with code 9106.",
    `Keep ${name} in e2e/cloudflare-clients/package.json at the last version that passes this file, and keep repos that deploy through scro off ${version}.`,
    `Then reproduce it without scro: point HTTPS_PROXY at any proxy on this machine, run \`${name} ${args.join(" ")}\`, and record the hosts it connects to.`,
    `When ${name} ${version} still connects around the proxy, file it with Cloudflare at ${issueTracker[name]}, with the version, the command and that record.`,
  ].join(" ")
}
/** boto3, in the uv environment of the fake AWS. */
const botoProject = join(repoRoot, "..", "proxy", "e2e", "fake-aws")
const { account, zone, record, kvNamespace, bucket, database, pagesProject, widget } = cloudflareWorld

const Minted = Schema.Struct({ token: Schema.String, id: Schema.String })
const Audit = Schema.Struct({ entries: Schema.Array(Schema.Struct({ kind: Schema.String, agentId: Schema.NullOr(Schema.String), text: Schema.String })) })
/** The width an approval page opens with picked, at the cap (C351, C386). */
const Preselected = Schema.Struct({
  options: Schema.NullOr(
    Schema.Struct({
      forAWhile: Schema.NullOr(
        Schema.Struct({
          widths: Schema.Array(Schema.Struct({ key: Schema.String })),
          durations: Schema.Array(Schema.Int),
          uses: Schema.Int,
          preselected: Schema.NullOr(Schema.Struct({ key: Schema.String, minutes: Schema.Int })),
        }),
      ),
    }),
  ),
})
/** What the vault page's approval begin carries about the grant the approval page picked. */
const GrantModel = Schema.Struct({
  model: Schema.Struct({
    grant: Schema.NullOr(Schema.Struct({ action: Schema.String, cap: Schema.Struct({ minutes: Schema.Int, uses: Schema.Int }), chosen: Schema.NullOr(Schema.Struct({ width: Schema.String, minutes: Schema.Int })) })),
  }),
})
/** One line of the proxy process log, the members the scenarios read. */
const LogLine = Schema.Struct({
  msg: Schema.String,
  host: Schema.optionalKey(Schema.String),
  path: Schema.optionalKey(Schema.String),
  status: Schema.optionalKey(Schema.Int),
  decision: Schema.optionalKey(Schema.String),
  reason: Schema.optionalKey(Schema.String),
})

const output = (result: RunResult) => `${result.stdout}${result.stderr}`

/** Every file under `dir`, recursively. */
const filesUnder = (dir: string): ReadonlyArray<string> =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name)
    return e.isDirectory() ? filesUnder(path) : e.isFile() ? [path] : []
  })

/** Each running process that carries `marker` in its environment: its pid, command line and environment. */
const processesWith = (marker: string) =>
  readdirSync("/proc").flatMap((pid) => {
    if (!/^\d+$/.test(pid)) return []
    try {
      const environ = readFileSync(`/proc/${pid}/environ`, "latin1")
      return environ.includes(marker) ? [{ pid, cmdline: readFileSync(`/proc/${pid}/cmdline`, "latin1"), environ }] : []
    } catch {
      return []
    }
  })

describe("cf and Wrangler through the proxy process and the gate cloudflare to the fake Cloudflare", () => {
  let stack: Stack
  let fake: FakeCloudflare
  let page: VaultActions
  let failed = false
  let placeholder = ""
  let r2Placeholder = ""
  /** The agent's capability token line, which marks its processes. */
  let proxyLine = ""
  /** Everything every agent command printed. */
  const printed: Array<string> = []
  /** The request each approval named, whose record the vault page reads. */
  const requestIds: Array<string> = []
  /** The intents the vault page signed. */
  const intents: Array<string> = []
  /** What the agent's processes held while a call was held: command lines and environments. */
  const heldProcesses: Array<{ readonly cmdline: string; readonly environ: string }> = []
  const work = () => join(stack.agent.home, "work")

  beforeAll(async () => {
    // The clients install beside the stack's start; neither waits on the other.
    const [started] = await Promise.all([
      Stack.start({ cloudflare: true }),
      run("bun", ["install", "--frozen-lockfile"], { env: toolEnv(), cwd: clients, timeoutMs: 300_000 }),
      run("uv", ["sync", "--locked", "--directory", botoProject], { env: toolEnv(), timeoutMs: 300_000 }),
    ])
    stack = started
    if (stack.fakeCloudflare === undefined) throw new Error("the stack started no fake Cloudflare")
    fake = stack.fakeCloudflare
    page = new VaultActions(stack)

    // The person pastes the API token into the vault page's credential form,
    // then mints a capability token for the agent that holds only it.
    const cloudflare = await page.preset("cloudflare")
    expect(cloudflare.gate).toBe("cloudflare")
    const secret = new TextEncoder().encode(fake.apiToken)
    let credential = ""
    try {
      const added = await page.add(cloudflare, { allow: cloudflare.allow, deny: cloudflare.deny, inject: cloudflare.inject }, secret, [])
      credential = added.id
      placeholder = added.placeholder
    } finally {
      secret.fill(0)
    }
    // Beside it, the R2 API token's S3 key pair, for the one account.
    const r2 = await page.preset("cloudflare-r2")
    expect(r2.gate).toBe("cloudflare")
    const pair = new TextEncoder().encode(`${fake.r2.accessKeyId}:${fake.r2.secretAccessKey}`)
    let r2Credential = ""
    try {
      const added = await page.add(r2, page.fillAccount(r2, account.id), pair, [])
      r2Credential = added.id
      r2Placeholder = added.placeholder
    } finally {
      pair.fill(0)
    }
    const minted = await page.act({ kind: "token.mint", agent_id: cfAgent, credentials: [credential, r2Credential].toSorted(), ttl_s: 3600, source_cidrs: ["127.0.0.1/32"] }, Minted)
    // A host name: Node's fetch refuses a proxy whose host is an IP address, since it sends the host as the TLS server name.
    proxyLine = `https://${cfAgent}:${minted.token}@localhost:${new URL(stack.agent.boot.https_proxy).port}`

    // The agent machine runs the vault page's setup line.
    const ca = createHash("sha256").update(new X509Certificate(readFileSync(stack.agent.boot.ca_pem_path)).raw).digest("hex")
    const env = await agentRun(["setup", "env", "--connect", "--stdin"], {}, stack.agent.home, `${proxyLine} ca-sha256=${ca}\n`)
    expect(env.code, output(env)).toBe(0)
    const envFile = readFileSync(join(stack.agent.home, ".config", "scro", "env"), "utf8").split("\n")
    expect(envFile).toEqual(expect.arrayContaining([`export CLOUDFLARE_API_TOKEN=${placeholder}`, `export CF_API_TOKEN=${placeholder}`, `export R2_ACCESS_KEY_ID=${r2Placeholder}`, `export R2_SECRET_ACCESS_KEY=${r2Placeholder}`, `export R2_ACCOUNT_ID=${account.id}`]))

    // The Worker: service-worker format, so its wasm module goes in a part before the
    // metadata; static assets; a route on the zone. The Pages site. An object for R2.
    const site = join(work(), "site")
    mkdirSync(join(site, "public"), { recursive: true })
    mkdirSync(join(work(), "pages"), { recursive: true })
    writeFileSync(join(site, "empty.wasm"), Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]))
    writeFileSync(join(site, "worker.js"), 'addEventListener("fetch", (event) => event.respondWith(WebAssembly.instantiate(EMPTY).then(() => new Response("hello"))))\n')
    writeFileSync(join(site, "public", "index.html"), "<h1>scro e2e</h1>\n")
    writeFileSync(join(site, "public", "app.css"), "body { margin: 0 }\n")
    writeFileSync(join(work(), "pages", "index.html"), "<h1>scro e2e pages</h1>\n")
    writeFileSync(join(work(), "object.txt"), "an object under a nested key\n")
    writeFileSync(
      join(site, "wrangler.json"),
      JSON.stringify({
        name: "scro-e2e-worker",
        main: "worker.js",
        compatibility_date: "2026-11-01",
        account_id: account.id,
        workers_dev: false,
        wasm_modules: { EMPTY: "empty.wasm" },
        assets: { directory: "public" },
        routes: [{ pattern: `app.${zone.name}/*`, zone_name: zone.name }],
        d1_databases: [{ binding: "DB", database_name: database.name, database_id: database.uuid }],
      }),
    )
  })

  afterEach((context) => {
    if (context.task.result?.state !== "fail") return
    failed = true
    console.error(`scratch directory: ${stack.dir}\n${stack.logTail()}`)
  })

  afterAll(async () => {
    await stack?.stop(failed || process.env["E2E_KEEP"] === "1")
  })

  /** The built `scro` with the agent's environment, Node on its PATH, and `extra` over it. */
  async function agentRun(args: ReadonlyArray<string>, extra: Readonly<Record<string, string>> = {}, cwd = stack.agent.home, stdin?: string) {
    const env = {
      ...stack.agent.env,
      PATH: `${dirname(process.execPath)}:/usr/bin:/bin`,
      // No telemetry and no update check at the banner.
      WRANGLER_SEND_METRICS: "false",
      WRANGLER_HIDE_BANNER: "true",
      CF_SEND_TELEMETRY: "false",
      ...extra,
    }
    const result = await run(scroBinary, args, { env, cwd, allowFailure: true, timeoutMs: 170_000, ...(stdin === undefined ? {} : { stdin }) })
    printed.push(output(result))
    if (process.env["E2E_VERBOSE"] === "1") console.log(`$ scro ${args.join(" ")}\nexit ${result.code}\n${output(result)}`)
    return result
  }

  let clientCalls = 0
  /**
   * `name …` under `scro run` with the preload that records its connections.
   * It fails when the client connected anywhere but this machine, which is
   * around the proxy process, or recorded no connection at all.
   */
  async function client(name: Client, args: ReadonlyArray<string>, extra: Readonly<Record<string, string>>, cwd: string) {
    clientCalls += 1
    const log = join(stack.dir, `connections-${clientCalls}.log`)
    writeFileSync(log, "")
    const result = await agentRun(["run", "--", bin(name), ...args], { ...extra, NODE_OPTIONS: `--import ${connectionsPreload}`, E2E_CONNECTIONS_LOG: log }, cwd)
    const lines = readFileSync(log, "utf8").split("\n").filter((line) => line !== "")
    if (lines.length === 0) throw new Error(`the preload recorded no connection of \`${name} ${args.join(" ")}\`: NODE_OPTIONS did not reach it`)
    const hosts = offMachine(lines)
    if (hosts.length > 0) throw new Error(aroundProxy(name, args, hosts))
    return result
  }

  /** `wrangler …` under `scro run`, in the Worker's folder, with the account id as its local setting. */
  const wrangler = (args: ReadonlyArray<string>, extra: Readonly<Record<string, string>> = { CLOUDFLARE_ACCOUNT_ID: account.id }) =>
    client("wrangler", args, extra, join(work(), "site"))
  /** `cf …` under `scro run`. */
  const cf = (args: ReadonlyArray<string>) => client("cf", args, { CLOUDFLARE_ACCOUNT_ID: account.id }, work())

  /** The gate's audit decisions of the agent. */
  const decisions = async () =>
    (await stack.browser.get(`/api/audit?show=all&agent=${cfAgent}`, Audit)).entries.filter((e) => e.kind === "decision").map((e) => e.text)

  /** The proxy process log's request lines from line `from` on. */
  const proxyLines = () =>
    readFileSync(join(stack.dir, "proxy.log"), "utf8")
      .split("\n")
      .filter((line) => line.startsWith("{") && line.endsWith("}"))
  const proxyRequests = (from: number) =>
    proxyLines()
      .slice(from)
      .map((line) => Schema.decodeUnknownSync(Schema.fromJsonString(LogLine))(line))
      .filter((l) => l.msg === "request")

  /** The first pending approval not in `seen`, once the held call opened it; records the agent's processes while it holds. */
  const seen = new Set<string>()
  const nextApproval = async () => {
    const detail = await waitForNewApproval(stack.browser, seen)
    seen.add(detail.id)
    heldProcesses.push(...processesWith(`HTTPS_PROXY=${proxyLine}`))
    return detail
  }

  /**
   * The grant the approval page opens with picked, which it stores when the
   * person keeps it and taps Review; the vault page then shows that grant (C287, C386).
   */
  const preselected = async (approvalId: string) => {
    const { options } = await stack.browser.get(`/api/approval?id=${encodeURIComponent(approvalId)}`, Preselected)
    const picked = options?.forAWhile?.preselected ?? null
    await stack.browser.post("/api/approvals/choose", { approvalId, chosen: picked === null ? null : { width: picked.key, minutes: picked.minutes } }, Ok)
    return Schema.decodeUnknownSync(GrantModel)(await stack.browser.vault.relay("approval.begin", { approval_id: approvalId }, Schema.Unknown)).model.grant
  }

  /** Approves on the vault page, with `grant` when given, and keeps what the page checked. */
  const approve = async (approvalId: string, grant?: { readonly width: string; readonly limit: { readonly minutes: number; readonly uses: number } }) => {
    const approved = await approveOnce(stack.browser, stack.phone, approvalId, grant)
    requestIds.push(approved.requestId)
    intents.push(approved.intent)
    return approved
  }

  it("a. wrangler whoami with no account id reads the user, the token and the accounts, each allowed with the vaulted token", async () => {
    const mark = fake.requests.length
    const result = await wrangler(["whoami"], {})
    expect(result.code, output(result)).toBe(0)
    expect(result.stdout).toContain(account.id)
    const calls = fake.since(mark)
    expect(calls.map((r) => r.kind)).toEqual(expect.arrayContaining(["token.verify", "user.read", "accounts.list"]))
    expect(calls.every((r) => r.credential === "api-token" && r.status === 200)).toBe(true)
  })

  it("b. cf dns records list is allowed as read", async () => {
    const mark = fake.requests.length
    const result = await cf(["dns", "records", "list", "--zone", zone.id])
    expect(result.code, output(result)).toBe(0)
    expect(result.stdout).toContain(record.name)
    // The gate looked the zone up on the way, with the vaulted token too.
    expect(fake.kinds("dns.list", mark).map((r) => r.credential)).toEqual(["api-token"])
    expect(fake.since(mark).every((r) => r.credential === "api-token")).toBe(true)
    expect(await decisions()).toEqual(expect.arrayContaining([expect.stringMatching(/^allow GET "\/client\/v4\/zones\/[0-9a-f]{32}\/dns_records" \("read/)]))
  })

  it("c. cf dns records create asks as dns.record_write on the record by name; approved while held, it goes out once", async () => {
    const mark = fake.requests.length
    const creating = cf(["dns", "records", "create", "--zone", zone.id, "--body", JSON.stringify({ type: "A", name: `api.${zone.name}`, content: "192.0.2.20", proxied: true, ttl: 1 })])
    const detail = await nextApproval()
    expect([detail.gate, detail.agentId, detail.waiting]).toEqual(["cloudflare", cfAgent, true])
    expect(detail.intent).toContain("dns.record_write")
    expect(detail.intent).toContain(`record/api.${zone.name}`)
    expect(fake.kinds("dns.create", mark)).toEqual([])
    await approve(detail.id)
    const result = await creating
    expect(result.code, output(result)).toBe(0)
    expect(result.stdout).toContain("192.0.2.20")
    expect(fake.kinds("dns.create", mark).length).toBe(1)
  })

  it("d. cf dns records delete asks as dns.record_delete with the record looked up; denied while held, cf prints scro's deny in Cloudflare's envelope", async () => {
    const mark = fake.requests.length
    const deleting = cf(["dns", "records", "delete", record.id, "--zone", zone.id, "--force"])
    const detail = await nextApproval()
    expect(detail.intent).toContain("dns.record_delete")
    expect(detail.intent).toContain(`record/${record.name}`)
    await denyApproval(stack.browser, detail.id)
    const result = await deleting
    expect(result.code, output(result)).not.toBe(0)
    expect(output(result)).toContain("9403")
    expect(output(result)).toMatch(/scro: .*denied/)
    expect(fake.kinds("dns.delete", mark)).toEqual([])
    expect(fake.records.has(record.id)).toBe(true)
  })

  it("e. wrangler kv key put of a key with a / asks as kv.write; approved, the key reaches the fake encoded in one segment", async () => {
    const mark = fake.requests.length
    const putting = wrangler(["kv", "key", "put", "--namespace-id", kvNamespace, "config/prod", "hello kv", "--remote"])
    const detail = await nextApproval()
    expect(detail.intent).toContain("kv.write")
    expect(detail.intent).toContain(`kv/${kvNamespace}`)
    await approve(detail.id)
    const result = await putting
    expect(result.code, output(result)).toBe(0)
    expect(fake.kinds("kv.put", mark).map((r) => r.path)).toEqual([`/client/v4/accounts/${account.id}/storage/kv/namespaces/${kvNamespace}/values/config%2Fprod`])
    expect(fake.kv.get("config/prod")).toBe("hello kv")
  })

  it("f. wrangler kv key get asks as data.read; approved while held, it prints the value", async () => {
    const mark = fake.requests.length
    const getting = wrangler(["kv", "key", "get", "--namespace-id", kvNamespace, "config/prod", "--remote"])
    const detail = await nextApproval()
    expect(detail.intent).toContain("data.read")
    expect(fake.kinds("kv.get", mark)).toEqual([])
    await approve(detail.id)
    const result = await getting
    expect(result.code, output(result)).toBe(0)
    expect(result.stdout).toContain("hello kv")
    expect(fake.kinds("kv.get", mark).length).toBe(1)
  })

  it("g. wrangler r2 object put with a nested key and --jurisdiction eu asks as r2.object_write on the EU bucket; approved, the object lands there", async () => {
    const mark = fake.requests.length
    const putting = wrangler(["r2", "object", "put", `${bucket}/nested/dir/object.txt`, "--file", join(work(), "object.txt"), "--jurisdiction", "eu", "--remote"])
    const detail = await nextApproval()
    expect(detail.intent).toContain("r2.object_write")
    expect(detail.intent).toContain(`bucket/eu/${bucket}`)
    await approve(detail.id)
    const result = await putting
    expect(result.code, output(result)).toBe(0)
    expect(fake.kinds("r2.put", mark).map((r) => [r.path, r.jurisdiction])).toEqual([[`/client/v4/accounts/${account.id}/r2/buckets/${bucket}/objects/nested/dir/object.txt`, "eu"]])
    expect(fake.objects.get(`eu/${bucket}/nested/dir/object.txt`)).toBe("an object under a nested key\n")
  })

  it("h. wrangler d1 execute --remote asks as d1.query and, not approved within the 50 s hold, gets the ask refusal naming its approval, which scro approvals lists; approved, scro wait returns and the retry prints the rows", async () => {
    const mark = fake.requests.length
    const first = await wrangler(["d1", "execute", database.name, "--remote", "--command", "SELECT * FROM notes"])
    expect(first.code, output(first)).not.toBe(0)
    const approval = /\(approval (apr_[A-Za-z0-9_-]{16})\); run scro approval wait apr_[A-Za-z0-9_-]{16}, then send the request again \[code: 9428\]/.exec(output(first))?.[1]
    if (approval === undefined) throw new Error(`no ask refusal: ${output(first)}`)
    seen.add(approval)
    expect(fake.kinds("d1.query", mark)).toEqual([])
    const pending = await agentRun(["run", "--", scroBinary, "approvals", "--pending"])
    expect(pending.code, output(pending)).toBe(0)
    expect(pending.stdout).toContain(approval)
    await approve(approval)
    const waited = await agentRun(["run", "--", scroBinary, "wait", approval])
    expect(waited.code, output(waited)).toBe(0)
    const second = await wrangler(["d1", "execute", database.name, "--remote", "--command", "SELECT * FROM notes"])
    expect(second.code, output(second)).toBe(0)
    expect(second.stdout).toContain("hello from d1")
    expect(fake.kinds("d1.query", mark).length).toBe(1)
  })

  it("i. wrangler d1 export asks as data.read with an exact grant preselected; approved with it, the poll goes out under the grant and the dump downloads", async () => {
    const mark = fake.requests.length
    const exporting = wrangler(["d1", "export", database.name, "--remote", "--output", join(work(), "dump.sql")])
    const detail = await nextApproval()
    expect(detail.intent).toContain("data.read")
    const grant = await preselected(detail.id)
    expect(grant?.chosen?.width).toBe("exact")
    await approve(detail.id, { width: "exact", limit: { minutes: grant?.chosen?.minutes ?? 1, uses: grant?.cap.uses ?? 1 } })
    const result = await exporting
    expect(result.code, output(result)).toBe(0)
    expect(fake.since(mark).map((r) => r.kind)).toEqual(["d1.export-start", "d1.export-poll"])
    expect(readFileSync(join(work(), "dump.sql"), "utf8")).toBe(cloudflareWorld.sql)
  })

  it("j. wrangler d1 insights sends a GraphQL query, which asks as analytics.query with an exact 8h/200 timed grant; approved, it goes out", async () => {
    const mark = fake.requests.length
    const querying = wrangler(["d1", "insights", database.name])
    const detail = await nextApproval()
    expect(detail.intent).toContain("analytics.query")
    expect(detail.intent).toContain(account.id)
    const { options } = await stack.browser.get(`/api/approval?id=${encodeURIComponent(detail.id)}`, Preselected)
    expect(options?.forAWhile?.widths.map((w) => w.key)).toEqual(["exact"])
    expect(options?.forAWhile?.durations).toContain(480)
    expect(options?.forAWhile?.uses).toBe(200)
    await approve(detail.id)
    const result = await querying
    expect(result.code, output(result)).toBe(0)
    expect(fake.kinds("graphql", mark).length).toBe(1)
  })

  it("k. wrangler deploy with a wasm module, static assets and a route: the asset upload passes with its session JWT, never the API token; the upload, the subdomain and the routes ask", async () => {
    const mark = fake.requests.length
    const deploying = wrangler(["deploy"])
    const upload = await nextApproval()
    expect(upload.intent).toContain("worker.deploy")
    expect(upload.intent).toContain("worker/scro-e2e-worker")
    const grant = await preselected(upload.id)
    expect([grant?.action, grant?.chosen?.width]).toEqual(["worker.deploy", "anyOperation"])
    // The assets went up before the Worker's upload asked.
    expect(fake.kinds("assets.upload", mark).map((r) => [r.credential, r.status])).toEqual([["assets-session", 201]])
    await approve(upload.id, { width: "anyOperation", limit: { minutes: grant?.chosen?.minutes ?? 1, uses: grant?.cap.uses ?? 1 } })
    const subdomain = await nextApproval()
    expect(subdomain.intent).toContain("worker.settings_write")
    await approve(subdomain.id)
    const routes = await nextApproval()
    expect(routes.intent).toContain("worker.route_write")
    await approve(routes.id)
    const result = await deploying
    expect(result.code, output(result)).toBe(0)
    expect(output(result)).toContain(`app.${zone.name}/*`)
    const worker = fake.workers.get("scro-e2e-worker")
    expect(worker?.parts.indexOf("EMPTY")).toBeLessThan(worker?.parts.indexOf("metadata") ?? -1)
    expect(worker?.assetsJwt).toBeDefined()
    expect(fake.routes.get("scro-e2e-worker")).toEqual([`app.${zone.name}/*`])
    // Every API call carried the vaulted token, and only the upload the session's JWT.
    expect(fake.since(mark).filter((r) => r.credential !== "api-token").map((r) => [r.kind, r.credential])).toEqual([["assets.upload", "assets-session"]])
    expect(fake.kinds("unauthorized", mark)).toEqual([])
  })

  it("l. wrangler pages deploy: the upload token is allowed, the three asset routes pass with it, and the deployment asks as pages.deploy", async () => {
    const mark = fake.requests.length
    const deploying = wrangler(["pages", "deploy", join(work(), "pages"), "--project-name", pagesProject, "--branch", "main", "--commit-dirty=true"])
    const detail = await nextApproval()
    expect(detail.intent).toContain("pages.deploy")
    expect(fake.since(mark).filter((r) => r.credential === "pages-upload").map((r) => r.kind)).toEqual(["pages.check-missing", "pages.upload", "pages.upsert-hashes"])
    await approve(detail.id)
    const result = await deploying
    expect(result.code, output(result)).toBe(0)
    expect(fake.pagesDeployments.length).toBe(1)
    expect(fake.kinds("pages.upload-token", mark).length).toBeGreaterThan(0)
    expect(fake.kinds("unauthorized", mark)).toEqual([])
  })

  it("m. cf turnstile widgets get, whose answer holds the widget's secret, asks as secret.read; denied while held, the secret reaches no one", async () => {
    const mark = fake.requests.length
    const reading = cf(["turnstile", "widgets", "get", widget.sitekey])
    const detail = await nextApproval()
    expect(detail.intent).toContain("secret.read")
    await denyApproval(stack.browser, detail.id)
    const result = await reading
    expect(result.code, output(result)).not.toBe(0)
    expect(output(result)).toContain("9403")
    expect(output(result)).not.toContain(widget.secret)
    expect(fake.kinds("turnstile.read", mark)).toEqual([])
  })

  it("n. cf zero-trust access policies create asks as access.app_write; approved, the policy is created", async () => {
    const mark = fake.requests.length
    const creating = cf([
      "zero-trust",
      "access",
      "policies",
      "create",
      "--body",
      JSON.stringify({ name: "e2e staff", decision: "allow", include: [{ email_domain: { domain: zone.name } }] }),
    ])
    const detail = await nextApproval()
    expect(detail.intent).toContain("access.app_write")
    await approve(detail.id)
    const result = await creating
    expect(result.code, output(result)).toBe(0)
    expect(fake.kinds("access.policy-create", mark).length).toBe(1)
  })

  it("o. cf user tokens create is refused by the floor in Cloudflare's envelope before the gate is asked; nothing reaches the fake", async () => {
    const mark = fake.requests.length
    const logMark = proxyLines().length
    const before = await decisions()
    const result = await cf(["user", "tokens", "create", "--body", JSON.stringify({ name: "e2e", policies: [] })])
    expect(result.code, output(result)).not.toBe(0)
    expect(output(result)).toContain("9403")
    expect(output(result)).toContain("scro: ")
    expect(fake.since(mark)).toEqual([])
    expect(proxyRequests(logMark).filter((l) => l.path === "/client/v4/user/tokens").map((l) => [l.status, l.decision])).toEqual([[403, "deny"]])
    expect(await decisions()).toEqual(before)
  })

  /** A boto3 script under `scro run`, with `s3`, a client of the account's R2 S3 host that sends each body's SHA-256. */
  const boto3 = (script: string) =>
    agentRun([
      "run",
      "--",
      join(botoProject, ".venv", "bin", "python"),
      "-I",
      "-c",
      `import boto3, os
from botocore.config import Config
from botocore.exceptions import ClientError
s3 = boto3.client("s3", region_name="auto", endpoint_url="https://" + os.environ["R2_ACCOUNT_ID"] + ".r2.cloudflarestorage.com",
    aws_access_key_id=os.environ["R2_ACCESS_KEY_ID"], aws_secret_access_key=os.environ["R2_SECRET_ACCESS_KEY"],
    config=Config(read_timeout=150, retries={"total_max_attempts": 1}, s3={"payload_signing_enabled": True, "addressing_style": "path"}))
B = ${JSON.stringify(bucket)}
${script}`,
    ])
  const mib = 1024 * 1024
  const bigFile = () => join(work(), "big.bin")

  it("p. boto3 puts an object over 64 MiB on the R2 S3 host as three parts: the start asks, one grant covers the parts of that upload, the completion asks; each body streams with its SHA-256 and the proxy process signs", async () => {
    const mark = fake.requests.length
    const bytes = randomBytes(145 * mib)
    writeFileSync(bigFile(), bytes)
    const uploading = boto3(
      `at = dict(Bucket=B, Key="nested/big.bin")
at["UploadId"] = s3.create_multipart_upload(**at)["UploadId"]
parts = []
with open(${JSON.stringify(bigFile())}, "rb") as f:
    while chunk := f.read(${70 * mib}):
        n = len(parts) + 1
        parts.append({"PartNumber": n, "ETag": s3.upload_part(**at, PartNumber=n, Body=chunk)["ETag"]})
s3.complete_multipart_upload(**at, MultipartUpload={"Parts": parts}, IfNoneMatch="*", MpuObjectSize=${145 * mib})`,
    )
    const start = await nextApproval()
    expect(start.intent).toContain("r2.upload_start")
    expect(start.intent).toContain(`bucket/default/${bucket}`)
    expect(start.intent).toContain("nested/big.bin")
    expect(await preselected(start.id)).toBe(null)
    await approve(start.id)
    const part = await nextApproval()
    expect(part.intent).toContain("r2.upload_part")
    expect(part.intent).toContain(fake.r2.openUploads[0] ?? "no upload")
    expect(part.intent).toContain(createHash("sha256").update(bytes.subarray(0, 70 * mib)).digest("hex"))
    const grant = await preselected(part.id)
    expect([grant?.action, grant?.chosen?.width, grant?.cap]).toEqual(["r2.upload_part", "exact", { minutes: 60, uses: 1000 }])
    await approve(part.id, { width: "exact", limit: { minutes: grant?.chosen?.minutes ?? 1, uses: grant?.cap.uses ?? 1 } })
    const complete = await nextApproval()
    expect(complete.intent).toContain("r2.object_create")
    await approve(complete.id)
    const result = await uploading
    expect(result.code, output(result)).toBe(0)
    expect(fake.since(mark).map((r) => [r.kind, r.credential])).toEqual([
      ["r2s3.start", "r2-key"],
      ["r2s3.part", "r2-key"],
      ["r2s3.part", "r2-key"],
      ["r2s3.part", "r2-key"],
      ["r2s3.complete", "r2-key"],
    ])
    expect(fake.r2.objects.get(`${bucket}/nested/big.bin`)?.equals(bytes)).toBe(true)
  })

  it("q. one PutObject over 64 MiB streams on one approval, and a second at the same key is refused by R2, not replaced", async () => {
    const put = `s3.put_object(Bucket=B, Key="one.bin", Body=open(${JSON.stringify(bigFile())}, "rb"), IfNoneMatch="*")`
    const putting = boto3(put)
    const first = await nextApproval()
    expect(first.intent).toContain("r2.object_create")
    await approve(first.id)
    const result = await putting
    expect(result.code, output(result)).toBe(0)
    expect(fake.r2.objects.get(`${bucket}/one.bin`)?.length).toBe(145 * mib)
    const again = boto3(put.replace("big.bin", "object.txt"))
    await approve((await nextApproval()).id)
    const refused = await again
    expect(output(refused)).toContain("PreconditionFailed")
    expect(fake.r2.objects.get(`${bucket}/one.bin`)?.length).toBe(145 * mib)
  })

  it("r. bytes other than the approved digest never become a part or an object, and the upload's abort asks for its own id", async () => {
    const started = boto3(`print(s3.create_multipart_upload(Bucket=B, Key="bad.bin")["UploadId"])`)
    await approve((await nextApproval()).id)
    const id = (await started).stdout.trim()
    expect(fake.r2.openUploads).toEqual([id])
    const mark = fake.requests.length
    const cut = fake.cutShort
    // curl sends the digest it is told to, over a body with one other byte.
    const bytes = readFileSync(bigFile())
    const sum = createHash("sha256").update(bytes).digest("hex")
    bytes.writeUInt8(bytes.readUInt8(bytes.length - 1) ^ 1, bytes.length - 1)
    writeFileSync(bigFile(), bytes)
    const sending = agentRun([
      "run", "--", "bash", "-c",
      `curl -sS --http1.1 -T "$1" -H "x-amz-content-sha256: $2" -H "authorization: AWS4-HMAC-SHA256 Credential=$R2_ACCESS_KEY_ID/20260101/auto/s3/aws4_request, SignedHeaders=host, Signature=${"0".repeat(64)}" -w '\n%{http_code}\n' "https://$R2_ACCOUNT_ID.r2.cloudflarestorage.com/${bucket}/bad.bin?partNumber=1&uploadId=$3"`,
      "curl", bigFile(), sum, id,
    ])
    const detail = await nextApproval()
    expect(detail.intent).toContain(sum)
    await approve(detail.id)
    const sent = await sending
    expect(output(sent)).toMatch(/<Error><Code>.*sha-?256/i)
    expect(output(sent)).toContain("\n400\n")
    expect(fake.r2.partSizes(id)).toEqual([])
    expect(fake.cutShort).toBe(cut + 1)
    expect(fake.since(mark).filter((r) => r.status === 200)).toEqual([])
    const aborting = boto3(`s3.abort_multipart_upload(Bucket=B, Key="bad.bin", UploadId=${JSON.stringify(id)})`)
    const abort = await nextApproval()
    expect(abort.intent).toContain("r2.upload_abort")
    expect(abort.intent).toContain(id)
    await approve(abort.id)
    const aborted = await aborting
    expect(aborted.code, output(aborted)).toBe(0)
    expect(fake.r2.openUploads).toEqual([])
  })

  it("s. a create without If-None-Match, an object delete, a list and a raw R2 key header are refused in S3's error shape; nothing reaches R2", async () => {
    const mark = fake.requests.length
    const result = await boto3(
      `for call in (lambda: s3.put_object(Bucket=B, Key="x", Body=b"x"), lambda: s3.delete_object(Bucket=B, Key="one.bin"), lambda: s3.list_objects_v2(Bucket=B)):
    try:
        call()
        print("ALLOWED")
    except ClientError as e:
        print(e.response["Error"]["Code"], e.response["Error"]["Message"])
def raw_key(request, **_):
    request.headers["R2-Secret-Access-Key"] = "${"b".repeat(64)}"
s3.meta.events.register("before-send.s3.PutObject", raw_key)
try:
    s3.put_object(Bucket=B, Key="x", Body=b"x", IfNoneMatch="*")
    print("ALLOWED")
except ClientError as e:
    print(e.response["Error"]["Code"], e.response["Error"]["Message"])`,
    )
    expect(result.code, output(result)).toBe(0)
    expect(result.stdout).toContain("needs the header If-None-Match: *")
    expect(result.stdout).toContain("this deletes an object")
    expect(result.stdout).toContain("it names no object")
    expect(result.stdout).toContain("the request carries an R2 access key header")
    expect(result.stdout).not.toContain("ALLOWED")
    expect(fake.since(mark)).toEqual([])
  })

  it("t. no API token on the agent side: not in its env file, any file under its home, its processes' environments or command lines, what it printed, a request record, a signed intent or a log", async () => {
    const token = fake.apiToken
    const files = filesUnder(stack.agent.home)
    expect(files.length).toBeGreaterThan(0)
    // Names and counts only, so a failure prints no value.
    expect(files.filter((f) => readFileSync(f, "latin1").includes(token))).toEqual([])
    expect(heldProcesses.length).toBeGreaterThan(0)
    expect(heldProcesses.filter((p) => p.cmdline.includes(token) || p.environ.includes(token)).length).toBe(0)
    expect(heldProcesses.every((p) => p.environ.includes(`CLOUDFLARE_API_TOKEN=${placeholder}`))).toBe(true)
    expect(printed.filter((text) => text.includes(token)).length).toBe(0)
    expect(requestIds.length).toBeGreaterThan(0)
    const records = await Promise.all(requestIds.map(async (id) => (await stack.browser.vault.call("GET", `/v1/requests/${id}`)).text()))
    expect(records.filter((r) => r.includes(token)).length).toBe(0)
    expect(intents.filter((i) => i.includes(token)).length).toBe(0)
    const logs = ["proxy.log", "gate.log"].map((f) => readFileSync(join(stack.dir, f), "utf8"))
    expect(logs.filter((log) => log.includes(token)).length).toBe(0)
    // Nor either half of the R2 key pair.
    for (const half of [fake.r2.accessKeyId, fake.r2.secretAccessKey]) {
      expect(files.filter((f) => readFileSync(f, "latin1").includes(half))).toEqual([])
      expect(heldProcesses.filter((p) => p.cmdline.includes(half) || p.environ.includes(half)).length).toBe(0)
      expect([...printed, ...records, ...intents, ...logs].filter((text) => text.includes(half)).length).toBe(0)
    }
    // Every request the fake saw on the API carried the vaulted token; the placeholder never got there.
    expect(fake.kinds("unauthorized")).toEqual([])
  })
})
