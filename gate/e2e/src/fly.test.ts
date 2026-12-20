/**
 * The gate fly end to end (`docs/design/fly.md` §9): the real flyctl,
 * pinned at `v0.5.21` and downloaded from its GitHub release for the run
 * only, on the agent machine → the proxy process (test build), which
 * attaches the vaulted Fly token after the gate allows → the gate process
 * `/v1/authorize` → the fake Fly.io (`fake-fly.ts`), which takes only the
 * vaulted token: `FlyV1` on the API hosts, the password of user `x` on the
 * registry. No token ever reaches the agent machine.
 *
 * The person pastes an org token into the vault page's credential form
 * with the preset `fly` and mints a capability token that holds only it.
 * The agent machine runs the vault page's setup line (`scro setup env`),
 * whose setup lines turn flyctl's metrics and update check off, and every
 * flyctl call runs under `scro run`. The policy is the default; each
 * command gets the decision its row of §6.4 gives. The registry push is a
 * plain client, curl, with a layer past the proxy's 64 MiB cap (§7).
 *
 * Every connection goes through the proxy process. flyctl is Go, so the Node
 * connection recorder does not load; on Linux each call runs under
 * `strace -f -e trace=connect`, and a call that dials anything but the proxy
 * process fails. Where strace is missing, as on macOS, that check is
 * skipped and says so; the proxy process's log still shows every host the
 * agent's tunnels named. Two hosts flyctl always reaches go through the
 * proxy as blind tunnels with no token: LaunchDarkly's flag endpoint, which
 * `deploy` reads, and Sentry, where flyctl reports an error. Each command
 * runs with `--dns-checks=false` where it takes it: deploy's DNS check
 * resolves the app's host itself, outside any proxy.
 *
 * One export goes around the proxy: flyctl sends its traces over plain HTTP
 * to `fly-otel-collector-prod.fly.dev:4318` with the token it holds in
 * `authorization` (`internal/tracing/tracing.go`), and `HTTPS_PROXY` does
 * not cover plain HTTP. The run points that export at a recorder on
 * `127.0.0.1:4318` with `FLY_TRACE_COLLECTOR_URL`, which strace allows, and
 * checks that it carried only the placeholder.
 *
 * flyctl is code downloaded at run time: it lives in a directory of its
 * own, its archive's SHA-256 is pinned here, and it runs only with the
 * agent's environment, built from scratch.
 */
import { createHash, X509Certificate } from "node:crypto"
import { createServer, type Server } from "node:http"
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Schema } from "effect"
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest"
import { approveOnce, denyApproval, waitForNewApproval } from "./approver"
import { type FakeFly, flyHosts, flyWorld } from "./fake-fly"
import { repoRoot, scroBinary, toolPath } from "./paths"
import { freePort, run, type RunResult } from "./processes"
import { Stack } from "./stack"
import { Ok, VaultActions } from "./vault-actions"

/**
 * The flyctl release the run pins, and each archive's SHA-256 from the
 * release's `flyctl_0.5.21_checksums.txt`, read 2026-12-02.
 */
const flyctlRelease = "0.5.21"
const flyctlArchives: Readonly<Record<string, { readonly name: string; readonly sha256: string }>> = {
  "darwin-arm64": { name: "macOS_arm64", sha256: "fa1d84a70f2bb12b47d3aa50086f05c4527ec44d328b45065870e1a88b889126" },
  "darwin-x64": { name: "macOS_x86_64", sha256: "b513e620f2917fcc5eba9127b3a8602a089646046040d1a7907aef7c567acfb9" },
  "linux-x64": { name: "Linux_x86_64", sha256: "1b7fa3d71e0c40aa1a1d0c17313b1cbf26ee8577aa2886f4182f5d8bed346c6d" },
  "linux-arm64": { name: "Linux_arm64", sha256: "b63cf9a85f24e6290ce2318b27eac3210565b31b7f276240444b64461b5264f7" },
}

/** Downloads the pinned flyctl into `dir`, checks its archive's SHA-256, and returns the binary's path. */
const downloadFlyctl = async (dir: string): Promise<string> => {
  const archive = flyctlArchives[`${process.platform}-${process.arch}`]
  if (archive === undefined) throw new Error(`no flyctl ${flyctlRelease} archive is pinned for ${process.platform}-${process.arch}`)
  const url = `https://github.com/superfly/flyctl/releases/download/v${flyctlRelease}/flyctl_${flyctlRelease}_${archive.name}.tar.gz`
  const response = await fetch(url)
  if (!response.ok) throw new Error(`${url} answered ${response.status}`)
  const bytes = Buffer.from(await response.arrayBuffer())
  const sha256 = createHash("sha256").update(bytes).digest("hex")
  if (sha256 !== archive.sha256) throw new Error(`${url} has SHA-256 ${sha256}, not the pinned ${archive.sha256}`)
  const tarball = join(dir, "flyctl.tar.gz")
  writeFileSync(tarball, bytes)
  // The archive holds the one binary; extract only it.
  await run("tar", ["-xzf", tarball, "-C", dir, "flyctl"], { env: { PATH: "/usr/bin:/bin" } })
  rmSync(tarball)
  return join(dir, "flyctl")
}

/** strace on Linux, where it traces flyctl's `connect` calls; `undefined` elsewhere. */
const straceBinary = (): string | undefined => {
  if (process.platform !== "linux") return undefined
  const dir = toolPath("strace").split(":").find((d) => existsSync(join(d, "strace")))
  if (dir === undefined) throw new Error("strace is not on PATH: install it (apt-get install strace) to run the Fly e2e on Linux")
  return join(dir, "strace")
}

const loopback = (host: string) => host.startsWith("127.") || host === "::1" || host.startsWith("::ffff:127.")

/** Each `connect` call of an strace log: its address family, host and port. */
const tracedConnects = (log: string) =>
  log.split("\n").flatMap((line) => {
    const call = /connect\(\d+, \{sa_family=(AF_\w+)([^}]*)\}/.exec(line)
    if (call?.[1] === undefined) return []
    const rest = call[2] ?? ""
    const host = /inet_addr\("([^"]+)"\)/.exec(rest)?.[1] ?? /inet_pton\(AF_INET6, "([^"]+)"/.exec(rest)?.[1] ?? /sun_path=([^,]*)/.exec(rest)?.[1] ?? ""
    return [{ family: call[1], host, port: Number(/sin6?_port=htons\((\d+)\)/.exec(rest)?.[1] ?? "0") }]
  })

/** The hosts flyctl reaches with no token, which the proxy passes as blind tunnels: deploy's feature flags, and Sentry's error reports. */
const phoneHome = ["clientsdk.launchdarkly.com:443", "sentry.io:443"]

const flyAgent = "e2e-fly-agent"
const appName = "scro-e2e-app"
const image = `registry.fly.io/${appName}:deployment-e2e`

/** The app's `fly.toml`: one HTTP service and the volume `fly volumes create` makes. */
const flyToml = `app = "${appName}"
primary_region = "${flyWorld.region}"

[http_service]
  internal_port = 8080
  force_https = true

[mounts]
  source = "data"
  destination = "/data"
`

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

/** Where flyctl sends its traces in the run: `FLY_TRACE_COLLECTOR_URL`, to which it appends `:4318`. */
const traceCollector = { host: "127.0.0.1", port: 4318 }

/** A stand-in for flyctl's trace collector: it records the `authorization` of each export and answers it as OTLP/HTTP does. */
const startTraceRecorder = async () => {
  const authorizations: Array<string> = []
  const server: Server = createServer((request, response) => {
    authorizations.push(request.headers.authorization ?? "")
    request.resume()
    request.on("end", () => {
      response.writeHead(200, { "content-type": "application/x-protobuf" })
      response.end()
    })
  })
  await new Promise<void>((resolve, reject) => {
    server.once("error", (error) => reject(new Error(`the trace recorder needs ${traceCollector.host}:${traceCollector.port}, which is taken: ${String(error)}`)))
    server.listen(traceCollector.port, traceCollector.host, resolve)
  })
  return { authorizations, close: () => new Promise<void>((resolve) => server.close(() => resolve())) }
}

/** The plain registry client: curl pushing one layer, a config and a manifest (`fly-push.sh`). */
const pushScript = join(repoRoot, "e2e", "src", "fly-push.sh")

describe("flyctl through the proxy process and the gate fly to the fake Fly.io", () => {
  let stack: Stack
  let fake: FakeFly
  let page: VaultActions
  let failed = false
  /** The directory flyctl was downloaded into, removed after the run. */
  let flyctlDir = ""
  let flyctl = ""
  let strace: string | undefined
  let home = ""
  let proxyLine = ""
  let placeholder = ""
  /** flyctl's agent socket: the default under HOME is past the 103-byte socket path limit on macOS. */
  let agentSocketDir = ""
  let traceExports: Awaited<ReturnType<typeof startTraceRecorder>> | undefined
  /** Everything every agent command printed. */
  const printed: Array<string> = []
  /** The request each approval named, whose record the vault page reads. */
  const requestIds: Array<string> = []
  /** The intents the vault page signed. */
  const intents: Array<string> = []
  /** What the agent's processes held while a call was held: command lines and environments. */
  const heldProcesses: Array<{ readonly cmdline: string; readonly environ: string }> = []
  let traces = 0
  const work = () => join(home, "work")

  beforeAll(async () => {
    strace = straceBinary()
    flyctlDir = mkdtempSync(join(tmpdir(), "scro-e2e-flyctl-"))
    agentSocketDir = mkdtempSync("/tmp/sfa-")
    traceExports = await startTraceRecorder()
    const [started, binary] = await Promise.all([Stack.start({ fly: true }), downloadFlyctl(flyctlDir)])
    stack = started
    flyctl = binary
    if (stack.fakeFly === undefined) throw new Error("the stack started no fake Fly.io")
    fake = stack.fakeFly
    page = new VaultActions(stack)
    const ca = createHash("sha256").update(new X509Certificate(readFileSync(stack.agent.boot.ca_pem_path)).raw).digest("hex")

    // The person pastes the org token into the vault page's credential form,
    // as `fly tokens create org` prints it, then mints a capability token that holds only it.
    const preset = await page.preset("fly")
    expect(preset.gate).toBe("fly")
    const secret = new TextEncoder().encode(fake.token)
    let credential = ""
    try {
      const added = await page.add(preset, { allow: preset.allow, deny: preset.deny, inject: preset.inject }, secret, [])
      credential = added.id
      placeholder = added.placeholder
    } finally {
      secret.fill(0)
    }
    const minted = await page.act({ kind: "token.mint", agent_id: flyAgent, credentials: [credential], ttl_s: 3600, source_cidrs: ["127.0.0.1/32"] }, Minted)
    home = join(stack.agent.home, flyAgent)
    mkdirSync(work(), { recursive: true, mode: 0o700 })
    proxyLine = `https://${flyAgent}:${minted.token}@127.0.0.1:${new URL(stack.agent.boot.https_proxy).port}`

    // The agent machine runs the vault page's setup line.
    const env = await agentRun(["setup", "env", "--connect", "--stdin"], undefined, `${proxyLine} ca-sha256=${ca}\n`)
    expect(env.code, output(env)).toBe(0)
    const envFile = readFileSync(join(home, ".config", "scro", "env"), "utf8").split("\n")
    expect(envFile).toEqual(
      expect.arrayContaining([`export FLY_ACCESS_TOKEN=${placeholder}`, `export FLY_API_TOKEN=${placeholder}`, "export FLY_SEND_METRICS=0", "export FLY_NO_UPDATE_CHECK=1"]),
    )
    writeFileSync(join(work(), "fly.toml"), flyToml)
    writeFileSync(join(work(), "Dockerfile"), "FROM scratch\nCOPY fly.toml /\n")
  })

  afterEach((context) => {
    if (context.task.result?.state !== "fail") return
    failed = true
    console.error(`scratch directory: ${stack.dir}\n${stack.logTail()}`)
  })

  afterAll(async () => {
    if (flyctl !== "" && home !== "") await fly(["agent", "stop"], {}, false).catch(() => undefined)
    await stack?.stop(failed || process.env["E2E_KEEP"] === "1")
    if (flyctlDir !== "") rmSync(flyctlDir, { recursive: true, force: true })
    if (agentSocketDir !== "") rmSync(agentSocketDir, { recursive: true, force: true })
    await traceExports?.close()
  })

  /** The built `scro` as the agent machine runs it: the agent's environment with its own HOME. */
  async function agentRun(args: ReadonlyArray<string>, cwd?: string, stdin?: string) {
    const env = {
      ...Object.fromEntries(Object.entries(stack.agent.env).filter(([key]) => key !== "DO_NOT_TRACK")),
      PATH: toolPath("curl", "shasum", "sha256sum", "gzip"),
      HOME: home,
      XDG_CONFIG_HOME: join(home, ".config"),
      XDG_CACHE_HOME: join(home, ".cache"),
      XDG_STATE_HOME: join(home, ".state"),
      XDG_DATA_HOME: join(home, ".data"),
      FLY_AGENT_SOCKET_PATH: join(agentSocketDir, "agent.sock"),
      FLY_TRACE_COLLECTOR_URL: traceCollector.host,
    }
    const result = await run(scroBinary, args, { env, cwd: cwd ?? home, allowFailure: true, timeoutMs: 170_000, ...(stdin === undefined ? {} : { stdin }) })
    printed.push(output(result))
    if (process.env["E2E_VERBOSE"] === "1") console.log(`$ scro ${args.join(" ")}\nexit ${result.code}\n${output(result)}`)
    return result
  }

  /**
   * `flyctl …` under `scro run` in the app's folder, with `overrides` over
   * the env file. On Linux under strace: the call fails when flyctl dialed
   * anything but the proxy process.
   */
  async function fly(args: ReadonlyArray<string>, overrides: Readonly<Record<string, string>> = {}, traced = true) {
    const over = Object.keys(overrides).length === 0 ? [] : ["/usr/bin/env", ...Object.entries(overrides).map(([k, v]) => `${k}=${v}`)]
    if (strace === undefined || !traced) return agentRun(["run", "--", ...over, flyctl, ...args], work())
    traces += 1
    const log = join(stack.dir, `connect-${traces}.log`)
    const result = await agentRun(["run", "--", ...over, strace, "-f", "-qq", "-e", "trace=connect", "-o", log, flyctl, ...args], work())
    const calls = tracedConnects(readFileSync(log, "utf8"))
    if (calls.length === 0) throw new Error(`strace recorded no connect call of \`${args.join(" ")}\``)
    const proxyPort = Number(new URL(proxyLine).port)
    const around = calls.filter(
      (c) =>
        c.family !== "AF_UNSPEC" &&
        c.family !== "AF_UNIX" &&
        !((c.family === "AF_INET" || c.family === "AF_INET6") && loopback(c.host) && c.port === proxyPort) &&
        // The trace export the run points at its recorder; scenario l checks what it carried.
        !(c.family === "AF_INET" && c.host === traceCollector.host && c.port === traceCollector.port),
    )
    if (around.length > 0) {
      throw new Error(
        `flyctl ${flyctlRelease} dialed ${around.map((c) => `${c.family} ${c.host}:${c.port}`).join(", ")} itself during \`fly ${args.join(" ")}\`, around HTTPS_PROXY. ` +
          "On a machine that connection carries no scro check. Keep the flyctl pin at the last release that passes this file, " +
          "reproduce it without scro (HTTPS_PROXY at any proxy, strace -f -e trace=connect), and report it at https://github.com/superfly/flyctl/issues.",
      )
    }
    return result
  }

  /** The gate's audit decisions of the agent. */
  const decisions = async () => (await stack.browser.get(`/api/audit?show=all&agent=${flyAgent}`, Audit)).entries.filter((e) => e.kind === "decision").map((e) => e.text)

  /** The proxy process log's lines. */
  const proxyLines = () =>
    readFileSync(join(stack.dir, "proxy.log"), "utf8")
      .split("\n")
      .filter((line) => line.startsWith("{") && line.endsWith("}"))
      .map((line) => Schema.decodeUnknownSync(Schema.fromJsonString(LogLine))(line))

  /** The first pending approval not in `seen`, once the held call opened it; records the agent's processes while it holds. */
  const seen = new Set<string>()
  const nextApproval = async () => {
    const detail = await waitForNewApproval(stack.browser, seen)
    seen.add(detail.id)
    heldProcesses.push(...processesWith(`HTTPS_PROXY=${proxyLine}`))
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

  /** The ask refusal's approval id in what flyctl printed. */
  const askRefusal = (text: string) => /\(approval (apr_[A-Za-z0-9_-]{16})\); run scro approval wait apr_[A-Za-z0-9_-]{16}/.exec(text)?.[1]

  /** Runs `args` and approves the one ask it holds on, which must name `action`. */
  const approvedWhileHeld = async (args: ReadonlyArray<string>, action: string, grant?: "preselected") => {
    const running = fly(args)
    const detail = await nextApproval()
    expect([detail.gate, detail.agentId, detail.waiting]).toEqual(["fly", flyAgent, true])
    expect(detail.intent).toContain(action)
    if (grant === undefined) await approve(detail.id)
    else {
      const picked = await preselected(detail.id)
      if (picked?.chosen === null || picked?.chosen === undefined) throw new Error(`${action}: the approval page picked no grant`)
      await approve(detail.id, { width: picked.chosen.width, limit: { minutes: picked.chosen.minutes, uses: picked.cap.uses } })
    }
    const result = await running
    expect(result.code, output(result)).toBe(0)
    return { detail, result }
  }

  it("a. fly apps create reads the orgs, then asks as app.write; approved while held, the app exists", async () => {
    const mark = fake.requests.length
    await approvedWhileHeld(["apps", "create", appName, "--org", flyWorld.org.slug], "app.write")
    expect(fake.app(appName)).toBeDefined()
    expect(fake.kinds("rest.organizations", mark).length).toBe(1)
    expect(fake.kinds("machines.app-create", mark).map((r) => [r.query, r.credential])).toEqual([["wait=true", "flyv1"]])
  })

  it("b. fly secrets set asks as secret.write; approved, the secret is set and its value is in no signed intent", async () => {
    await approvedWhileHeld(["secrets", "set", "DATABASE_URL=postgres://app:e2e-db-password@db.internal/app", "-a", appName], "secret.write")
    expect([...(fake.app(appName)?.secrets.keys() ?? [])]).toEqual(["DATABASE_URL"])
    expect(intents.filter((i) => i.includes("e2e-db-password"))).toEqual([])
  })

  it("c. fly volumes create asks as volume.write, and fly ips allocate-v6 as network.write; each approved", async () => {
    const volume = await approvedWhileHeld(["volumes", "create", "data", "-a", appName, "-r", flyWorld.region, "-s", "1", "-y"], "volume.write")
    expect(volume.result.stdout).toContain("vol_")
    const ip = await approvedWhileHeld(["ips", "allocate-v6", "-a", appName], "network.write")
    expect(ip.result.stdout).toContain("v6")
    expect(fake.app(appName)?.ips.map((i) => i.type)).toEqual(["v6"])
  })

  it("d. a registry push with a 70 MiB layer: the blob uploads stream past the 64 MiB cap, allowed; the manifest asks as machine.write, approved once", async () => {
    const mark = fake.requests.length
    const pushing = agentRun(["run", "--", pushScript, appName, "deployment-e2e", "70"], work())
    const manifest = await nextApproval()
    expect(manifest.intent).toContain("machine.write")
    expect(manifest.intent).toContain("scro:registry-manifest-write")
    await approve(manifest.id)
    const pushed = await pushing
    expect(pushed.code, output(pushed)).toBe(0)
    const patches = fake.kinds("registry.blob-patch", mark)
    expect(patches.length).toBe(2)
    expect(Math.max(...patches.map((r) => r.bytes))).toBeGreaterThan(64 * 1024 * 1024)
    expect(fake.since(mark).every((r) => r.credential === "basic")).toBe(true)
    expect(fake.manifests.has(`${appName}:deployment-e2e`)).toBe(true)
  })

  it("e. a manifest push the person denies while held: curl prints the registry's error envelope with scro's message, and nothing is pushed", async () => {
    const mark = fake.requests.length
    const pushing = agentRun(["run", "--", pushScript, appName, "denied-e2e", "1"], work())
    const detail = await nextApproval()
    await denyApproval(stack.browser, detail.id)
    const pushed = await pushing
    expect(pushed.code).not.toBe(0)
    expect(output(pushed)).toContain('"code":"DENIED"')
    expect(output(pushed)).toContain("scro: ")
    expect(fake.kinds("registry.manifest-put", mark)).toEqual([])
    expect(fake.manifests.has(`${appName}:denied-e2e`)).toBe(false)
  })

  it("f. fly deploy --image asks once, as machine.write with the whole app preselected; approved with it, the build record, release and Machine go out under the grant", async () => {
    const mark = fake.requests.length
    const { detail, result } = await approvedWhileHeld(["deploy", "--image", image, "-a", appName, "-y", "--dns-checks=false"], "machine.write", "preselected")
    expect(detail.intent).toContain(appName)
    expect(result.stdout + result.stderr).toContain("Machine")
    expect(fake.kinds("machines.create", mark).length).toBe(1)
    expect(fake.kinds("rest.release-create", mark).length).toBe(1)
    // One tap: no other approval opened while the deploy ran.
    const queue = await stack.browser.get("/api/approvals", Schema.Struct({ agents: Schema.Array(Schema.Struct({ approvals: Schema.Array(Schema.Struct({ id: Schema.String })) })) }))
    expect(queue.agents.flatMap((a) => a.approvals)).toEqual([])
    const [machine] = [...fake.machines.values()]
    expect(machine?.config["image"]).toBe(image)
  })

  it("g. fly status and fly logs --no-tail read, allowed", async () => {
    const status = await fly(["status", "-a", appName])
    expect(status.code, output(status)).toBe(0)
    expect(status.stdout).toContain(appName)
    const logs = await fly(["logs", "-a", appName, "--no-tail"])
    expect(logs.code, output(logs)).toBe(0)
    for (const line of flyWorld.logs) expect(logs.stdout).toContain(line)
  })

  it("h. fly machine exec, not approved within the 90 s hold, prints the ask refusal; approved then with the grant it opens with, scro wait returns and the rerun runs", async () => {
    const machine = [...fake.machines.values()][0]
    if (machine === undefined) throw new Error("no Machine to exec on")
    const first = await fly(["machine", "exec", machine.id, "/scro-e2e check", "-a", appName])
    expect(first.code, output(first)).not.toBe(0)
    const approval = askRefusal(output(first))
    if (approval === undefined) throw new Error(`no ask refusal: ${output(first)}`)
    seen.add(approval)
    expect(fake.execs).toEqual([])
    const pending = await agentRun(["run", "--", scroBinary, "approvals", "--pending"])
    expect(pending.code, output(pending)).toBe(0)
    expect(pending.stdout).toContain(approval)
    const grant = await preselected(approval)
    expect([grant?.action, grant?.chosen?.width]).toEqual(["machine.exec", "anyOperation"])
    await approve(approval, { width: "anyOperation", limit: { minutes: grant?.chosen?.minutes ?? 1, uses: grant?.cap.uses ?? 1 } })
    const waited = await agentRun(["run", "--", scroBinary, "wait", approval])
    expect(waited.code, output(waited)).toBe(0)
    const again = await fly(["machine", "exec", machine.id, "/scro-e2e check", "-a", appName])
    expect(again.code, output(again)).toBe(0)
    expect(again.stdout).toContain(flyWorld.exec.stdout.trim())
    expect(fake.execs.map((e) => [e.machine, e.command.join(" ")])).toEqual([[machine.id, "/scro-e2e check"]])
  }, 240_000)

  it("i. fly tokens create deploy is locked: flyctl prints GraphQL's scro: error, and no token is minted", async () => {
    const mark = fake.requests.length
    const result = await fly(["tokens", "create", "deploy", "-a", appName])
    expect(result.code).not.toBe(0)
    expect(output(result)).toContain("scro: denied credential.mint")
    expect(output(result)).toContain("the action is locked and no policy can allow it")
    expect(fake.calls("createLimitedAccessToken", mark)).toEqual([])
  })

  it("j. fly wireguard create and fly ssh console are locked at the peer they need: each prints scro's message, and no peer is added", async () => {
    const mark = fake.requests.length
    const peer = await fly(["wireguard", "create", flyWorld.org.slug, flyWorld.region, "e2e-peer", "stdout"])
    expect(peer.code).not.toBe(0)
    expect(output(peer)).toContain("scro: denied wireguard.connect")
    expect(output(peer)).toContain("fly machine exec")
    // Not under strace: flyctl starts its agent as a daemon that outlives the call, and strace -f waits for it.
    const ssh = await fly(["ssh", "console", "-a", appName, "-C", "uptime"], {}, false)
    await fly(["agent", "stop"], {}, false)
    expect(ssh.code).not.toBe(0)
    expect(output(ssh)).toContain("scro: denied wireguard.connect")
    expect(fake.calls("addWireGuardPeer", mark)).toEqual([])
    expect(fake.calls("issueCertificate", mark)).toEqual([])
  })

  it("k. fly deploy with Depot is denied at the builder: flyctl prints the REST deny with the --local-only step, and no builder is asked for", async () => {
    const mark = fake.requests.length
    const result = await fly(["deploy", "-a", appName, "-y", "--depot", "--dns-checks=false"])
    expect(result.code).not.toBe(0)
    expect(output(result)).toContain("scro: denied build.remote")
    expect(output(result)).toContain("--local-only")
    expect(fake.kinds("rest.depot-builder", mark)).toEqual([])
  })

  it("l. Fly.io answered every request without an error, and every tunnel the agent opened named Fly's hosts, the agent host or flyctl's two tokenless hosts", async () => {
    expect(fake.requests.filter((r) => r.errors.length > 0).map((r) => [r.operationName, r.errors])).toEqual([])
    expect(fake.kinds("no-route")).toEqual([])
    const tunnels = proxyLines().filter((l) => l.msg === "connect" && l.agent === flyAgent)
    expect(tunnels.length).toBeGreaterThan(0)
    const known = [...flyHosts.map((h) => `${h}:443`), "scro.agent:443", ...phoneHome]
    expect([...new Set(tunnels.map((l) => l.host))].filter((h) => h !== undefined && !known.includes(h))).toEqual([])
    // flyctl's trace export, around the proxy, carried the placeholder and never the vaulted token.
    const exported = traceExports?.authorizations ?? []
    expect(exported.length).toBeGreaterThan(0)
    expect(exported.filter((a) => !a.includes(placeholder) || a.includes(fake.token))).toEqual([])
    // The record of §9: every route flyctl sent, and the gate's decision on each.
    console.log(`Routes the fake Fly.io answered:\n${fake.requests.map((r) => `${r.status} ${r.method} ${r.host}${r.path}${r.fields.length === 0 ? "" : ` ${r.fields.join(",")}`}`).join("\n")}`)
    console.log(`The gate's decisions:\n${(await decisions()).join("\n")}`)
    if (strace === undefined) {
      console.warn(
        `strace is missing on ${process.platform}: flyctl's own connect calls were not traced, so a dial around HTTPS_PROXY would go unnoticed here. ` +
          "The proxy process's log above still shows every host flyctl's tunnels named; run this file on Linux for the full check.",
      )
    } else {
      expect(traces).toBeGreaterThan(0)
      // The check itself: flyctl sent to a loopback port that is not the proxy process's is caught.
      const decoy = await freePort()
      await expect(fly(["status", "-a", appName], { HTTPS_PROXY: `http://127.0.0.1:${decoy}` })).rejects.toThrow(`dialed AF_INET 127.0.0.1:${decoy} itself`)
    }
  })

  it("m. no Fly token on the agent side: not in an env file, any file under the agent's home, its processes, what it printed, a request record, a signed intent or a log", async () => {
    const token = fake.token
    const parts = token.split(",")
    const holds = (text: string) => text.includes(token) || parts.some((p) => text.includes(p))
    const files = filesUnder(home)
    expect(files.length).toBeGreaterThan(0)
    expect(files.filter((f) => holds(readFileSync(f, "latin1")))).toEqual([])
    if (existsSync("/proc")) {
      expect(heldProcesses.length).toBeGreaterThan(0)
      expect(heldProcesses.filter((p) => holds(p.cmdline) || holds(p.environ)).length).toBe(0)
      expect(heldProcesses.every((p) => p.environ.includes(placeholder))).toBe(true)
    }
    expect(printed.filter(holds).length).toBe(0)
    expect(requestIds.length).toBeGreaterThan(0)
    const records = await Promise.all(requestIds.map(async (id) => (await stack.browser.vault.call("GET", `/v1/requests/${id}`)).text()))
    expect(records.filter(holds).length).toBe(0)
    expect(intents.filter(holds).length).toBe(0)
    const logs = ["proxy.log", "gate.log"].map((f) => readFileSync(join(stack.dir, f), "utf8"))
    expect(logs.filter(holds).length).toBe(0)
    // Every request that reached the fake carried the vaulted token; the placeholder never got there.
    expect(fake.kinds("unauthorized")).toEqual([])
    expect([...new Set(fake.requests.map((r) => r.credential))].sort()).toEqual(["basic", "flyv1"])
  })
})
