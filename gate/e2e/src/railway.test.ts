/**
 * The gate railway end to end (`docs/design/railway.md` §10): the real
 * Railway CLI, pinned at `v5.76.2` and downloaded from its GitHub release for
 * the run only, on the agent machine → the proxy process (test build), which
 * attaches the vaulted token after the gate allows → the gate process
 * `/v1/authorize` → the fake Railway (`fake-railway.ts`), which takes only
 * the vaulted tokens, each in the header its preset injects. No token ever
 * reaches the agent machine.
 *
 * The person pastes an account token and a workspace token into the vault
 * page's credential form with the preset `railway`, and a project token with
 * `railway-project`, and mints one capability token for each. The account
 * token runs the CLI's commands that send the `me` query, which Railway
 * refuses to a workspace token (§3). One more capability token holds a
 * workspace token and an account token side by side, the account token under
 * `RAILWAY_ACCOUNT_API_TOKEN`: the placeholder a request carries picks the
 * token (§7.1). Each agent machine runs the vault page's setup line
 * (`scro setup env`), whose setup lines turn the CLI's telemetry off, and
 * every CLI call runs under `scro run`. The policy is the default; each
 * command gets the decision its row of §8.5 gives.
 *
 * Every connection goes through the proxy process. On Linux each CLI call
 * runs under `strace -f -e trace=connect`, and a call that dials anything
 * but the proxy process fails. Where strace is missing, as on macOS, that
 * check is skipped and says so; the proxy process's log still shows every
 * host the agents' tunnels named, which must be Railway's API and the agent
 * host alone. The CLI's update and skills checks (`api.github.com`) are off
 * with `RAILWAY_NO_AUTO_UPDATE`, so the run reaches nothing outside this
 * machine.
 *
 * The CLI is code downloaded at run time: it lives in a directory of its
 * own, its archive's SHA-256 is pinned here, and it runs only with the
 * agent's environment, built from scratch.
 */
import { createHash, X509Certificate } from "node:crypto"
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Schema } from "effect"
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest"
import { approveOnce, denyApproval, waitForNewApproval } from "./approver"
import { type FakeRailway, railwayWorld } from "./fake-railway"
import { scroBinary, toolPath } from "./paths"
import { freePort, run, type RunResult } from "./processes"
import { Stack } from "./stack"
import { Ok, VaultActions } from "./vault-actions"

/**
 * The CLI release the run pins, and each archive's SHA-256. The release
 * publishes no checksum file; these are GitHub's digests of its assets,
 * read 2026-12-01. Linux takes the static musl build.
 */
const cliRelease = "v5.76.2"
const cliArchives: Readonly<Record<string, { readonly target: string; readonly sha256: string }>> = {
  "darwin-arm64": { target: "aarch64-apple-darwin", sha256: "9b1ab6a044f6e87ed23649218dad10ed9e7c52e0dce789056e2fd543479b64d9" },
  "darwin-x64": { target: "x86_64-apple-darwin", sha256: "a862b95d16d6c9f8e95f4fc722a8f7212f787d9b5e28a4bf85fb26e49603ed65" },
  "linux-x64": { target: "x86_64-unknown-linux-musl", sha256: "b27ff2743f95b261f7c78124e0b6423b68f296e807bed18675adcfa59e047556" },
  "linux-arm64": { target: "aarch64-unknown-linux-musl", sha256: "0425624881377a1498f4ace96d5e747469b8ec74ae2b3588dcf74c27765ef606" },
}

/** Downloads the pinned CLI into `dir`, checks its archive's SHA-256, and returns the binary's path. */
const downloadCli = async (dir: string): Promise<string> => {
  const archive = cliArchives[`${process.platform}-${process.arch}`]
  if (archive === undefined) throw new Error(`no Railway CLI ${cliRelease} archive is pinned for ${process.platform}-${process.arch}`)
  const url = `https://github.com/railwayapp/cli/releases/download/${cliRelease}/railway-${cliRelease}-${archive.target}.tar.gz`
  const response = await fetch(url)
  if (!response.ok) throw new Error(`${url} answered ${response.status}`)
  const bytes = Buffer.from(await response.arrayBuffer())
  const sha256 = createHash("sha256").update(bytes).digest("hex")
  if (sha256 !== archive.sha256) throw new Error(`${url} has SHA-256 ${sha256}, not the pinned ${archive.sha256}`)
  const tarball = join(dir, "railway.tar.gz")
  writeFileSync(tarball, bytes)
  // The archive holds the one binary; extract only it.
  await run("tar", ["-xzf", tarball, "-C", dir, "railway"], { env: { PATH: "/usr/bin:/bin" } })
  rmSync(tarball)
  return join(dir, "railway")
}

/** strace on Linux, where it traces the CLI's `connect` calls; `undefined` elsewhere. */
const straceBinary = (): string | undefined => {
  if (process.platform !== "linux") return undefined
  const dir = toolPath("strace").split(":").find((d) => existsSync(join(d, "strace")))
  if (dir === undefined) throw new Error("strace is not on PATH: install it (apt-get install strace) to run the Railway e2e on Linux")
  return join(dir, "strace")
}

const loopback = (host: string) => host.startsWith("127.") || host === "::1" || host.startsWith("::ffff:127.")

/** Each `connect` call of an strace log: its address family, host and port. A call strace splits at `<unfinished ...>` carries its address on the first line. */
const tracedConnects = (log: string) =>
  log.split("\n").flatMap((line) => {
    const call = /connect\(\d+, \{sa_family=(AF_\w+)([^}]*)\}/.exec(line)
    if (call?.[1] === undefined) return []
    const rest = call[2] ?? ""
    const host = /inet_addr\("([^"]+)"\)/.exec(rest)?.[1] ?? /inet_pton\(AF_INET6, "([^"]+)"/.exec(rest)?.[1] ?? /sun_path=([^,]*)/.exec(rest)?.[1] ?? ""
    return [{ family: call[1], host, port: Number(/sin6?_port=htons\((\d+)\)/.exec(rest)?.[1] ?? "0") }]
  })

/** The agents: three with one Railway credential each, and one with a workspace and an account token (§7.1). */
const accountAgent = "e2e-rw-account-agent"
const workspaceAgent = "e2e-rw-workspace-agent"
const projectAgent = "e2e-rw-project-agent"
const bothAgent = "e2e-rw-both-agent"
type RailwayAgent = typeof accountAgent | typeof workspaceAgent | typeof projectAgent | typeof bothAgent

const { workspace, project, environment, service, emptyProject, emptyEnvironment, variables } = railwayWorld

const Minted = Schema.Struct({ token: Schema.String, id: Schema.String })
const Audit = Schema.Struct({ entries: Schema.Array(Schema.Struct({ kind: Schema.String, agentId: Schema.NullOr(Schema.String), text: Schema.String })) })
/** The width an approval page opens with picked, at the cap (C351, C386). */
const Preselected = Schema.Struct({
  options: Schema.NullOr(
    Schema.Struct({ forAWhile: Schema.NullOr(Schema.Struct({ preselected: Schema.NullOr(Schema.Struct({ key: Schema.String, minutes: Schema.Int })) })) }),
  ),
})
/** What the vault page's approval begin carries about the grant the approval page picked. */
const GrantModel = Schema.Struct({
  model: Schema.Struct({
    grant: Schema.NullOr(Schema.Struct({ action: Schema.String, cap: Schema.Struct({ minutes: Schema.Int, uses: Schema.Int }), chosen: Schema.NullOr(Schema.Struct({ width: Schema.String, minutes: Schema.Int })) })),
  }),
})
/** One line of the proxy process log, the members the run reads. */
const LogLine = Schema.Struct({
  msg: Schema.String,
  host: Schema.optionalKey(Schema.String),
  agent: Schema.optionalKey(Schema.String),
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

/** Each running process that carries `marker` in its environment, from `/proc`: its command line and environment. None where `/proc` is missing. */
const processesWith = (marker: string) =>
  existsSync("/proc")
    ? readdirSync("/proc").flatMap((pid) => {
        if (!/^\d+$/.test(pid)) return []
        try {
          const environ = readFileSync(`/proc/${pid}/environ`, "latin1")
          return environ.includes(marker) ? [{ cmdline: readFileSync(`/proc/${pid}/cmdline`, "latin1"), environ }] : []
        } catch {
          return []
        }
      })
    : []

describe("the Railway CLI through the proxy process and the gate railway to the fake Railway", () => {
  let stack: Stack
  let fake: FakeRailway
  let page: VaultActions
  let failed = false
  /** The directory the CLI was downloaded into, removed after the run. */
  let cliDir = ""
  let railwayBin = ""
  let strace: string | undefined
  /** Each agent's HOME, capability token line and placeholder. */
  const agents = new Map<RailwayAgent, { readonly home: string; readonly proxyLine: string; readonly placeholder: string }>()
  /** Everything every agent command printed. */
  const printed: Array<string> = []
  /** The request each approval named, whose record the vault page reads. */
  const requestIds: Array<string> = []
  /** The intents the vault page signed. */
  const intents: Array<string> = []
  /** What the agents' processes held while a call was held: command lines and environments. */
  const heldProcesses: Array<{ readonly cmdline: string; readonly environ: string }> = []
  let traces = 0

  const agent = (name: RailwayAgent) => {
    const a = agents.get(name)
    if (a === undefined) throw new Error(`no agent ${name}`)
    return a
  }
  const work = (name: RailwayAgent, dir: string) => join(agent(name).home, "work", dir)

  beforeAll(async () => {
    strace = straceBinary()
    cliDir = mkdtempSync(join(tmpdir(), "scro-e2e-railway-cli-"))
    const [started, binary] = await Promise.all([Stack.start({ railway: true }), downloadCli(cliDir)])
    stack = started
    railwayBin = binary
    if (stack.fakeRailway === undefined) throw new Error("the stack started no fake Railway")
    fake = stack.fakeRailway
    page = new VaultActions(stack)
    const ca = createHash("sha256").update(new X509Certificate(readFileSync(stack.agent.boot.ca_pem_path)).raw).digest("hex")

    /** The person pastes `token` into the vault page's credential form with the preset `presetName`, under the placeholder names `names` or the preset's. */
    const addKey = async (presetName: string, token: string, names?: ReadonlyArray<string>) => {
      const preset = await page.preset(presetName)
      expect(preset.gate).toBe("railway")
      const secret = new TextEncoder().encode(token)
      try {
        return await page.add(preset, { allow: preset.allow, deny: preset.deny, inject: preset.inject }, secret, [], names)
      } finally {
        secret.fill(0)
      }
    }
    /** Mints `name` a capability token that holds `credentials`, and runs the vault page's setup line on its machine: its env file's lines. */
    const mintAgent = async (name: RailwayAgent, credentials: ReadonlyArray<string>, placeholder: string) => {
      const minted = await page.act({ kind: "token.mint", agent_id: name, credentials, ttl_s: 3600, source_cidrs: ["127.0.0.1/32"] }, Minted)
      const home = join(stack.agent.home, name)
      mkdirSync(join(home, "work"), { recursive: true, mode: 0o700 })
      agents.set(name, { home, proxyLine: `https://${name}:${minted.token}@127.0.0.1:${new URL(stack.agent.boot.https_proxy).port}`, placeholder })
      const setup = await agentRun(name, ["setup", "env", "--connect", "--stdin"], undefined, `${agent(name).proxyLine} ca-sha256=${ca}\n`)
      expect(setup.code, output(setup)).toBe(0)
      return readFileSync(join(home, ".config", "scro", "env"), "utf8").split("\n")
    }

    // The person mints a capability token for each agent that holds only its token.
    const credentials: ReadonlyArray<{ readonly name: RailwayAgent; readonly presetName: string; readonly token: string }> = [
      { name: accountAgent, presetName: "railway", token: fake.accountToken },
      { name: workspaceAgent, presetName: "railway", token: fake.workspaceToken },
      { name: projectAgent, presetName: "railway-project", token: fake.projectToken },
    ]
    for (const { name, presetName, token } of credentials) {
      const added = await addKey(presetName, token)
      expect(await mintAgent(name, [added.id], added.placeholder)).toEqual(
        expect.arrayContaining([
          `export ${presetName === "railway" ? "RAILWAY_API_TOKEN" : "RAILWAY_TOKEN"}=${added.placeholder}`,
          "export RAILWAY_NO_TELEMETRY=1",
          "export RAILWAY_HTTP_TIMEOUT=300",
        ]),
      )
    }
    // And one capability token that holds a workspace token and an account token, the account token under a name of its own.
    const bothWorkspace = await addKey("railway", fake.workspaceToken)
    const bothAccount = await addKey("railway", fake.accountToken, ["RAILWAY_ACCOUNT_API_TOKEN"])
    expect(await mintAgent(bothAgent, [bothWorkspace.id, bothAccount.id], bothWorkspace.placeholder)).toEqual(
      expect.arrayContaining([`export RAILWAY_API_TOKEN=${bothWorkspace.placeholder}`, `export RAILWAY_ACCOUNT_API_TOKEN=${bothAccount.placeholder}`]),
    )

    // The app `railway up` uploads, in a folder per project.
    for (const dir of ["shop", "empty", "new", "project-token"]) {
      const app = work(dir === "project-token" ? projectAgent : accountAgent, dir)
      mkdirSync(app, { recursive: true })
      writeFileSync(join(app, "package.json"), JSON.stringify({ name: "scro-e2e-app", scripts: { start: "node index.js" } }))
      writeFileSync(join(app, "index.js"), 'require("node:http").createServer((_, res) => res.end("ok")).listen(process.env.PORT)\n')
    }
  })

  afterEach((context) => {
    if (context.task.result?.state !== "fail") return
    failed = true
    console.error(`scratch directory: ${stack.dir}\n${stack.logTail()}`)
  })

  afterAll(async () => {
    await stack?.stop(failed || process.env["E2E_KEEP"] === "1")
    if (cliDir !== "") rmSync(cliDir, { recursive: true, force: true })
  })

  /**
   * The built `scro` as `name`'s agent machine runs it: the agent's
   * environment with its own HOME, no telemetry opt-out of its own (the
   * preset's setup lines turn the CLI's off), and the CLI's update check off.
   */
  async function agentRun(name: RailwayAgent, args: ReadonlyArray<string>, cwd?: string, stdin?: string) {
    const home = agent(name).home
    const env = {
      ...Object.fromEntries(Object.entries(stack.agent.env).filter(([key]) => key !== "DO_NOT_TRACK")),
      PATH: "/usr/bin:/bin",
      HOME: home,
      XDG_CONFIG_HOME: join(home, ".config"),
      XDG_CACHE_HOME: join(home, ".cache"),
      XDG_STATE_HOME: join(home, ".state"),
      XDG_DATA_HOME: join(home, ".data"),
      RAILWAY_NO_AUTO_UPDATE: "1",
    }
    const result = await run(scroBinary, args, { env, cwd: cwd ?? home, allowFailure: true, timeoutMs: 170_000, ...(stdin === undefined ? {} : { stdin }) })
    printed.push(output(result))
    if (process.env["E2E_VERBOSE"] === "1") console.log(`$ [${name}] scro ${args.join(" ")}\nexit ${result.code}\n${output(result)}`)
    return result
  }

  /**
   * `railway …` under `scro run` as `name`, in `cwd`, with `overrides` over
   * the env file. On Linux under strace: the call fails when the CLI dialed
   * anything but the proxy process.
   */
  async function railway(name: RailwayAgent, args: ReadonlyArray<string>, cwd = agent(name).home, overrides: Readonly<Record<string, string>> = {}) {
    const over = Object.keys(overrides).length === 0 ? [] : ["/usr/bin/env", ...Object.entries(overrides).map(([k, v]) => `${k}=${v}`)]
    if (strace === undefined) return agentRun(name, ["run", "--", ...over, railwayBin, ...args], cwd)
    traces += 1
    const log = join(stack.dir, `connect-${traces}.log`)
    const result = await agentRun(name, ["run", "--", ...over, strace, "-f", "-qq", "-e", "trace=connect", "-o", log, railwayBin, ...args], cwd)
    const calls = tracedConnects(readFileSync(log, "utf8"))
    if (calls.length === 0) throw new Error(`strace recorded no connect call of \`railway ${args.join(" ")}\``)
    const proxyPort = Number(new URL(agent(name).proxyLine).port)
    const around = calls.filter((c) => c.family !== "AF_UNSPEC" && !((c.family === "AF_INET" || c.family === "AF_INET6") && loopback(c.host) && c.port === proxyPort))
    if (around.length > 0) {
      throw new Error(
        `railway ${cliRelease} dialed ${around.map((c) => `${c.family} ${c.host}:${c.port}`).join(", ")} itself during \`railway ${args.join(" ")}\`, around HTTPS_PROXY. ` +
          "On a machine that connection carries no scro check. Keep the CLI pin at the last release that passes this file, " +
          "reproduce it without scro (HTTPS_PROXY at any proxy, strace -f -e trace=connect), and report it at https://github.com/railwayapp/cli/issues.",
      )
    }
    return result
  }

  /** The gate's audit decisions of `name`. */
  const decisions = async (name: RailwayAgent) =>
    (await stack.browser.get(`/api/audit?show=all&agent=${name}`, Audit)).entries.filter((e) => e.kind === "decision").map((e) => e.text)

  /** The proxy process log's lines. */
  const proxyLines = () =>
    readFileSync(join(stack.dir, "proxy.log"), "utf8")
      .split("\n")
      .filter((line) => line.startsWith("{") && line.endsWith("}"))
      .map((line) => Schema.decodeUnknownSync(Schema.fromJsonString(LogLine))(line))

  /** The first pending approval not in `seen`, once the held call opened it; records the agents' processes while it holds. */
  const seen = new Set<string>()
  const nextApproval = async () => {
    const detail = await waitForNewApproval(stack.browser, seen)
    seen.add(detail.id)
    for (const a of agents.values()) heldProcesses.push(...processesWith(`HTTPS_PROXY=${a.proxyLine}`))
    return detail
  }

  /** The grant the approval page opens with picked, which it stores when the person keeps it (C287, C386). */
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

  /** The ask refusal's approval id in what the CLI printed. */
  const askRefusal = (text: string) => /\(approval (apr_[A-Za-z0-9_-]{16})\); run scro approval wait apr_[A-Za-z0-9_-]{16}/.exec(text)?.[1]

  it("a. railway whoami reads the person with the vaulted account token, allowed", async () => {
    const mark = fake.requests.length
    const result = await railway(accountAgent, ["whoami"])
    expect(result.code, output(result)).toBe(0)
    expect(result.stdout).toContain(railwayWorld.user.email)
    expect(fake.calls("me", mark).map((r) => [r.credential, r.kind])).toEqual([["account-token", "graphql"]])
    expect(await decisions(accountAgent)).toContain('allow POST "/graphql/v2" ("read (Query.me)"): the policy')
  })

  it("b. railway link and railway status read the project, allowed", async () => {
    const mark = fake.requests.length
    const linked = await railway(accountAgent, ["link", "--project", project.id, "--environment", environment.name, "--service", service.name], work(accountAgent, "shop"))
    expect(linked.code, output(linked)).toBe(0)
    expect(output(linked)).toContain(project.name)
    const status = await railway(accountAgent, ["status"], work(accountAgent, "shop"))
    expect(status.code, output(status)).toBe(0)
    expect(status.stdout).toContain(project.name)
    expect(status.stdout).toContain(service.name)
    expect(fake.since(mark).every((r) => r.credential === "account-token" && r.operation === "query")).toBe(true)
  })

  it("c. railway variables asks as secret.read; approved while held, it prints the values", async () => {
    const mark = fake.requests.length
    const listing = railway(accountAgent, ["variables", "--kv"], work(accountAgent, "shop"))
    const detail = await nextApproval()
    expect([detail.gate, detail.agentId, detail.waiting]).toEqual(["railway", accountAgent, true])
    expect(detail.intent).toContain("secret.read")
    expect(fake.calls("variablesForServiceDeployment", mark)).toEqual([])
    await approve(detail.id)
    const result = await listing
    expect(result.code, output(result)).toBe(0)
    expect(result.stdout).toContain(`DATABASE_URL=${variables.DATABASE_URL}`)
    expect(fake.calls("variablesForServiceDeployment", mark).length).toBe(1)
  })

  it("d. railway variable delete reads, then deletes: two asks, both approved within one command's 120 s", async () => {
    const mark = fake.requests.length
    const started = Date.now()
    const deleting = railway(accountAgent, ["variable", "delete", "OLD_FLAG"], work(accountAgent, "shop"))
    const read = await nextApproval()
    expect(read.intent).toContain("secret.read")
    await approve(read.id)
    const write = await nextApproval()
    expect(write.intent).toContain("variable.write")
    expect(write.intent).toContain("OLD_FLAG")
    expect(fake.calls("variableDelete", mark)).toEqual([])
    await approve(write.id)
    const result = await deleting
    expect(result.code, output(result)).toBe(0)
    expect(Date.now() - started).toBeLessThan(120_000)
    expect(fake.calls("variableDelete", mark).length).toBe(1)
    expect(fake.serviceVariables().has("OLD_FLAG")).toBe(false)
  })

  it("e. railway logs --lines asks as data.read; approved while held, it prints the deployment's lines", async () => {
    const mark = fake.requests.length
    const reading = railway(accountAgent, ["logs", "--lines", "5"], work(accountAgent, "shop"))
    const detail = await nextApproval()
    expect(detail.intent).toContain("data.read")
    await approve(detail.id)
    const result = await reading
    expect(result.code, output(result)).toBe(0)
    for (const line of railwayWorld.logs) expect(result.stdout).toContain(line)
    expect(fake.calls("deploymentLogs", mark).length).toBe(1)
  })

  it("f. railway domain asks as network.expose; denied while held, the CLI prints scro's deny and nothing is created", async () => {
    const mark = fake.requests.length
    const creating = railway(accountAgent, ["domain"], work(accountAgent, "shop"))
    const detail = await nextApproval()
    expect(detail.intent).toContain("network.expose")
    await denyApproval(stack.browser, detail.id)
    const result = await creating
    expect(result.code, output(result)).not.toBe(0)
    expect(output(result)).toMatch(/scro: .*denied/)
    expect(fake.calls("serviceDomainCreate", mark)).toEqual([])
    expect(fake.domains.size).toBe(0)
  })

  it("g. railway up, not approved within the 50 s hold, prints the ask refusal; approved then with the grant it opens with, scro wait returns and the rerun of changed code goes out under the grant", async () => {
    const mark = fake.requests.length
    const first = await railway(accountAgent, ["up", "--detach"], work(accountAgent, "shop"))
    expect(first.code, output(first)).not.toBe(0)
    const approval = askRefusal(output(first))
    if (approval === undefined) throw new Error(`no ask refusal: ${output(first)}`)
    expect(output(first)).toContain(`scro: `)
    expect(output(first)).toContain(`run scro approval wait ${approval}, then run railway up again`)
    seen.add(approval)
    expect(fake.kinds("up", mark)).toEqual([])
    const pending = await agentRun(accountAgent, ["run", "--", scroBinary, "approvals", "--pending"])
    expect(pending.code, output(pending)).toBe(0)
    expect(pending.stdout).toContain(approval)
    // The up approval opens with a grant on the service picked (§8.7, R§12).
    const grant = await preselected(approval)
    expect([grant?.action, grant?.chosen?.width]).toEqual(["service.deploy", "exact"])
    await approve(approval, { width: "exact", limit: { minutes: grant?.chosen?.minutes ?? 1, uses: grant?.cap.uses ?? 1 } })
    const waited = await agentRun(accountAgent, ["run", "--", scroBinary, "wait", approval])
    expect(waited.code, output(waited)).toBe(0)
    // The agent changed the code meanwhile, so the rerun's tarball differs from the approved one: the grant lets it through.
    writeFileSync(join(work(accountAgent, "shop"), "index.js"), "// rerun\n", { flag: "a" })
    const again = await railway(accountAgent, ["up", "--detach"], work(accountAgent, "shop"))
    expect(again.code, output(again)).toBe(0)
    expect(fake.kinds("up", mark).map((r) => [r.path, new URLSearchParams(r.query).get("serviceId"), r.credential])).toEqual([
      [`/project/${project.id}/environment/${environment.id}/up`, service.id, "account-token"],
    ])
  })

  it("h. railway up in a project with no service sends serviceId empty: it asks as service.create and service.deploy, and approved, Railway creates the service", async () => {
    const dir = work(accountAgent, "empty")
    const linked = await railway(accountAgent, ["link", "--project", emptyProject.id, "--environment", emptyEnvironment.name], dir)
    expect(linked.code, output(linked)).toBe(0)
    const mark = fake.requests.length
    const deploying = railway(accountAgent, ["up", "--detach"], dir)
    const detail = await nextApproval()
    expect(detail.intent).toContain("service.create")
    expect(detail.intent).toContain("service.deploy")
    await approve(detail.id)
    const result = await deploying
    expect(result.code, output(result)).toBe(0)
    const ups = fake.kinds("up", mark)
    expect(ups.map((r) => [r.path, r.query.split("&").find((p) => p.startsWith("serviceId="))])).toEqual([
      [`/project/${emptyProject.id}/environment/${emptyEnvironment.id}/up`, "serviceId="],
    ])
    expect(fake.projects.get(emptyProject.id)?.services.length).toBe(1)
  })

  it("i. the up route's refusals print their scro: message: the person's deny, and the proxy process's own when the vault locks before the upload", async () => {
    const dir = work(accountAgent, "empty")
    const args = ["up", "--detach", "--service", `${emptyProject.name}-app`]
    const mark = fake.requests.length
    const denying = railway(accountAgent, args, dir)
    const denial = await nextApproval()
    expect(denial.intent).toContain("service.deploy")
    await denyApproval(stack.browser, denial.id)
    const denied = await denying
    expect(denied.code, output(denied)).not.toBe(0)
    expect(output(denied)).toMatch(/scro: the person denied service\.deploy/)
    expect(output(denied)).not.toContain("Failed to upload code with status code")

    // The person locks the vault after the CLI read the project and before it uploads: the proxy process refuses the up route itself.
    const logMark = proxyLines().length
    const read = fake.pause("Project")
    const locking = railway(accountAgent, args, dir)
    await read.arrived
    await page.lockVault()
    try {
      read.release()
      const locked = await locking
      expect(locked.code, output(locked)).not.toBe(0)
      expect(output(locked)).toContain("scro: vault locked")
      expect(output(locked)).not.toContain("Failed to upload code with status code")
    } finally {
      await page.unlockVault()
    }
    expect(
      proxyLines()
        .slice(logMark)
        .filter((l) => l.msg === "request" && l.path?.endsWith("/up") === true)
        .map((l) => [l.decision, l.reason?.startsWith("scro: vault locked")]),
    ).toEqual([["deny", true]])
    expect(fake.kinds("up", mark)).toEqual([])
  })

  it("j. railway add --database postgres: the template read the CLI sends without a token goes out with the one credential, allowed; the deploy asks as service.create and, approved, adds the database", async () => {
    const mark = fake.requests.length
    const adding = railway(accountAgent, ["add", "--database", "postgres"], work(accountAgent, "shop"))
    const detail = await nextApproval()
    expect(detail.intent).toContain("service.create")
    // The CLI sent the template read with no credential header (`post_graphql_public`); the proxy process attached the one Railway credential (C93).
    expect(fake.calls("template", mark).map((r) => [r.credential, r.kind])).toEqual([["account-token", "graphql"]])
    expect(fake.calls("templateDeployV2", mark)).toEqual([])
    await approve(detail.id)
    const result = await adding
    expect(result.code, output(result)).toBe(0)
    expect(fake.calls("templateDeployV2", mark).length).toBe(1)
    expect(fake.projects.get(project.id)?.services.map((s) => s.name)).toContain("Postgres")
  })

  it("k. railway init asks as project.write and railway delete as project.delete; each approved, the project is created and then scheduled for deletion", async () => {
    const dir = work(accountAgent, "new")
    const mark = fake.requests.length
    const creating = railway(accountAgent, ["init", "--name", "scro-e2e-new", "--workspace", workspace.id], dir)
    const created = await nextApproval()
    expect(created.intent).toContain("project.write")
    await approve(created.id)
    const init = await creating
    expect(init.code, output(init)).toBe(0)
    expect(fake.calls("projectCreate", mark).length).toBe(1)
    const fresh = [...fake.projects.values()].find((p) => p.name === "scro-e2e-new")
    if (fresh === undefined) throw new Error("railway init created no project")

    const deleting = railway(accountAgent, ["delete", "--project", fresh.id, "--yes"], dir)
    const deletion = await nextApproval()
    expect(deletion.intent).toContain("project.delete")
    expect(deletion.grantCap).toBeNull()
    await approve(deletion.id)
    const deleted = await deleting
    expect(deleted.code, output(deleted)).toBe(0)
    expect(fresh.deletedAt).not.toBeNull()
  })

  it("l. with the project preset: railway status is allowed, railway variables asks as secret.read and railway up as service.deploy, each with the project token in project-access-token", async () => {
    const dir = work(projectAgent, "project-token")
    const mark = fake.requests.length
    const status = await railway(projectAgent, ["status"], dir)
    expect(status.code, output(status)).toBe(0)
    expect(status.stdout).toContain(project.name)

    const listing = railway(projectAgent, ["variables", "--kv", "--service", service.name], dir)
    const read = await nextApproval()
    expect([read.agentId, read.gate]).toEqual([projectAgent, "railway"])
    expect(read.intent).toContain("secret.read")
    await approve(read.id)
    const listed = await listing
    expect(listed.code, output(listed)).toBe(0)
    expect(listed.stdout).toContain(`API_SECRET=${variables.API_SECRET}`)

    const deploying = railway(projectAgent, ["up", "--detach", "--service", service.name], dir)
    const deploy = await nextApproval()
    expect(deploy.intent).toContain("service.deploy")
    await approve(deploy.id)
    const deployed = await deploying
    expect(deployed.code, output(deployed)).toBe(0)
    expect(fake.kinds("up", mark).map((r) => [new URLSearchParams(r.query).get("serviceId"), r.credential])).toEqual([[service.id, "project-token"]])
    // Every request of this agent, the gate's lookups included, carried the project token alone.
    expect(fake.since(mark).every((r) => r.credential === "project-token")).toBe(true)
  })

  it("m. with a workspace token, railway whoami gets Railway's Not Authorized; railway status reads the project RAILWAY_PROJECT_ID and RAILWAY_ENVIRONMENT_ID name, allowed", async () => {
    const mark = fake.requests.length
    const whoami = await railway(workspaceAgent, ["whoami"])
    expect(whoami.code, output(whoami)).not.toBe(0)
    expect(output(whoami)).toContain("Unauthorized")
    expect(fake.calls("me", mark).map((r) => [r.credential, r.errors])).toEqual([["workspace-token", ["Not Authorized"]]])
    expect(await decisions(workspaceAgent)).toEqual(['allow POST "/graphql/v2" ("read (Query.me)"): the policy'])
    const byId = fake.requests.length
    const status = await railway(workspaceAgent, ["status"], undefined, { RAILWAY_PROJECT_ID: project.id, RAILWAY_ENVIRONMENT_ID: environment.id })
    expect(status.code, output(status)).toBe(0)
    expect(status.stdout).toContain(project.name)
    expect(fake.since(byId).every((r) => r.credential === "workspace-token" && r.operation === "query" && r.errors.length === 0)).toBe(true)
  })

  it("n. with a workspace and an account token on one capability token, each request goes out with the token whose placeholder it carries: whoami run as the skill says, with the account token's in RAILWAY_API_TOKEN, status with the workspace token's; railway add --database's template read, with no token, goes out with the one under RAILWAY_API_TOKEN and the gate decides it", async () => {
    const mark = fake.requests.length
    // The skill's form: the variable expands inside `scro run`, and a RAILWAY_TOKEN set before is unset.
    const skillForm = `unset RAILWAY_TOKEN; RAILWAY_API_TOKEN="$RAILWAY_ACCOUNT_API_TOKEN" exec "${railwayBin}" whoami`
    const whoami = await agentRun(bothAgent, ["run", "--", "/usr/bin/env", "RAILWAY_TOKEN=not-a-placeholder", "sh", "-c", skillForm], agent(bothAgent).home)
    expect(whoami.code, output(whoami)).toBe(0)
    expect(whoami.stdout).toContain(railwayWorld.user.email)
    expect(fake.calls("me", mark).map((r) => [r.credential, r.kind])).toEqual([["account-token", "graphql"]])
    const byId = fake.requests.length
    const ids = { RAILWAY_PROJECT_ID: project.id, RAILWAY_ENVIRONMENT_ID: environment.id }
    const status = await railway(bothAgent, ["status"], undefined, ids)
    expect(status.code, output(status)).toBe(0)
    expect(status.stdout).toContain(project.name)
    expect(fake.since(byId).every((r) => r.credential === "workspace-token" && r.errors.length === 0)).toBe(true)
    const adding = fake.requests.length
    const add = railway(bothAgent, ["add", "--database", "postgres"], undefined, ids)
    const detail = await nextApproval()
    expect(detail.intent).toContain("service.create")
    // The CLI sent the template read with no credential header (`post_graphql_public`): of two Railway credentials, the proxy process attached the one under RAILWAY_API_TOKEN, and the gate allowed it.
    expect(fake.calls("template", adding).map((r) => [r.credential, r.kind])).toEqual([["workspace-token", "graphql"]])
    await denyApproval(stack.browser, detail.id)
    const result = await add
    expect(result.code, output(result)).not.toBe(0)
    expect(fake.calls("templateDeployV2", adding)).toEqual([])
  })

  it("o. the CLI's telemetry stayed off, Railway answered every request without an error but m's refused me, and every tunnel the agents opened named Railway's API or the agent host", async () => {
    expect(fake.calls("cliEventTrack")).toEqual([])
    // A document the schema refuses or an object the world lacks would show here, the gate's lookups included;
    // m's refused me is Railway's own answer to a workspace token.
    expect(fake.requests.filter((r) => r.errors.length > 0 && !(r.credential === "workspace-token" && r.fields.includes("me") && r.errors.join() === "Not Authorized")).map((r) => [r.operationName, r.errors])).toEqual([])
    const tunnels = proxyLines().filter((l) => l.msg === "connect" && [...agents.keys()].some((a) => a === l.agent))
    expect(tunnels.length).toBeGreaterThan(0)
    expect([...new Set(tunnels.map((l) => l.host))].filter((h) => h !== "backboard.railway.com:443" && h !== "scro.agent:443")).toEqual([])
    if (strace === undefined) {
      console.warn(
        `strace is missing on ${process.platform}: the Railway CLI's own connect calls were not traced, so a dial around HTTPS_PROXY would go unnoticed here. ` +
          "The proxy process's log above still shows every host the CLI's tunnels named; run this file on Linux for the full check.",
      )
    } else {
      expect(traces).toBeGreaterThan(0)
      // The check itself: the CLI sent to a loopback port that is not the proxy process's is caught.
      const decoy = await freePort()
      await expect(railway(accountAgent, ["whoami"], undefined, { HTTPS_PROXY: `http://127.0.0.1:${decoy}` })).rejects.toThrow(`dialed AF_INET 127.0.0.1:${decoy} itself`)
    }
  })

  it("p. no Railway token on the agent side: not in an env file, any file under the agents' homes, their processes, what they printed, a request record, a signed intent or a log", async () => {
    const tokens = [fake.accountToken, fake.workspaceToken, fake.projectToken]
    const files = [...agents.values()].flatMap((a) => filesUnder(a.home))
    expect(files.length).toBeGreaterThan(0)
    // Names and counts only, so a failure prints no value.
    expect(files.filter((f) => tokens.some((t) => readFileSync(f, "latin1").includes(t)))).toEqual([])
    if (existsSync("/proc")) {
      expect(heldProcesses.length).toBeGreaterThan(0)
      expect(heldProcesses.filter((p) => tokens.some((t) => p.cmdline.includes(t) || p.environ.includes(t))).length).toBe(0)
      expect(heldProcesses.every((p) => [...agents.values()].some((a) => p.environ.includes(a.placeholder)))).toBe(true)
    }
    expect(printed.filter((text) => tokens.some((t) => text.includes(t))).length).toBe(0)
    expect(requestIds.length).toBeGreaterThan(0)
    const records = await Promise.all(requestIds.map(async (id) => (await stack.browser.vault.call("GET", `/v1/requests/${id}`)).text()))
    expect(records.filter((r) => tokens.some((t) => r.includes(t))).length).toBe(0)
    expect(intents.filter((i) => tokens.some((t) => i.includes(t))).length).toBe(0)
    const logs = ["proxy.log", "gate.log"].map((f) => readFileSync(join(stack.dir, f), "utf8"))
    expect(logs.filter((log) => tokens.some((t) => log.includes(t))).length).toBe(0)
    // Every request that reached the fake carried a vaulted token; the placeholder never got there.
    expect(fake.kinds("unauthorized")).toEqual([])
  })
})
