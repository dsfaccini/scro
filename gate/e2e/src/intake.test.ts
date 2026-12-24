/**
 * The intake end to end (`proxy/docs/intake.md`): `scro import`, the compiled
 * CLI, reads credentials on the agent machine and reaches the proxy process's
 * agent host through `HTTPS_PROXY` and the proxy CA; the vault page opens the
 * intake, opens the upload and seals what the person keeps. The page is
 * played with the testkit's passkey and the page's own modules,
 * `proxy/internal/admin/assets/vault.js` (the WebCrypto key pair, the HPKE
 * open, the plaintext checks and `putManyAction`) and `dotenv.js` (the AWS
 * key pair's join, the regions its profile's setting entry prefills, and the
 * fill of the preset aws's host templates). Which
 * entries to seal is the test's choice, where the page has its review. Its
 * own stack.
 *
 * Expiry stays out: the intake's 10 minutes have no test-build override.
 * `proxy/internal/intake/box_test.go` covers it.
 */
import { randomBytes } from "node:crypto"
import { chmodSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs"
import { connect, createServer, type Socket } from "node:net"
import { join } from "node:path"
import { connect as tlsConnect } from "node:tls"
import { Effect, Layer, Redacted, Schema } from "effect"
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest"
import { WebConfig } from "../../apps/web/src/server/config"
import { ProxyCredentials } from "../../apps/web/src/server/proxy-credentials"
import { ProxyTokenExpiries } from "../../apps/web/src/server/proxy-token-expiries"
import { ProxyVaultState } from "../../apps/web/src/server/proxy-vault-state"
import { scroBinary } from "./paths"
import { run, type RunResult, waitFor } from "./processes"
import { agentId, githubCredentialId, Stack } from "./stack"
import { Credentials, IntakeRecord, type Kept, Ok, type PageIntake, type Preset, VaultActions } from "./vault-actions"

const Minted = Schema.Struct({ token: Schema.String, id: Schema.String })
const IntakeState = Schema.Literals(["open", "uploaded", "sealed"])
const SealedEntry = Schema.Struct({
  index: Schema.Int,
  credential_id: Schema.String,
  env_name: Schema.String,
  placeholder: Schema.String,
})
const IntakeResult = Schema.Struct({ state: IntakeState, entries: Schema.Array(SealedEntry), setup: Schema.Array(Schema.String) })
const Refusal = Schema.Struct({ error: Schema.String, message: Schema.String })
/** One line of the proxy process log, the members the scenarios read. */
const LogLine = Schema.Struct({
  time: Schema.String,
  msg: Schema.String,
  host: Schema.optionalKey(Schema.String),
  path: Schema.optionalKey(Schema.String),
  status: Schema.optionalKey(Schema.Int),
  decision: Schema.optionalKey(Schema.String),
  agent: Schema.optionalKey(Schema.String),
  route: Schema.optionalKey(Schema.String),
})

/** The line numbers where `actual` differs from `expected`, so a failure prints no value. */
const differingLines = (actual: string, expected: string) => {
  const a = actual.split("\n")
  const e = expected.split("\n")
  return Array.from({ length: Math.max(a.length, e.length) }, (_, i) => i + 1).filter((n) => a[n - 1] !== e[n - 1])
}

const modeOf = (path: string) => statSync(path).mode & 0o777

/** A fake credential value, fresh per run. */
const fake = (prefix: string) => `${prefix}${randomBytes(12).toString("hex")}`

/** Crockford base32, the code's alphabet. */
const codeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

/** The `n`-th code that is not `code`, for `n` below 31: its last character moved on by `n` + 1. */
const wrongCode = (code: string, n: number) =>
  code.slice(0, -1) + (codeAlphabet[(codeAlphabet.indexOf(code.slice(-1)) + n + 1) % codeAlphabet.length] ?? "0")

/** `scro import`'s ending when an intake closes before its seal (`apps/cli/src/intake/flow.ts`). */
const closedLine =
  "The intake is closed: cancelled on the vault page, expired, five wrong codes, the vault locked, or the proxy process restarted. Nothing rewritten."
const lockedLine = "scro: vault locked: the person locked the vault; stop work through scro and tell the person"
const wrongCodeLine =
  "scro: no intake has this code; check the code on the vault page. Each wrong code counts toward five, after which the intake closes"

const lines = (result: RunResult) => [...result.stdout.split("\n"), ...result.stderr.split("\n")]

interface Link {
  readonly client: Socket
  readonly upstream: Socket
  /** Open when `hold` was called, so `lose` acts on it. */
  tracked: boolean
  held: Array<Buffer>
  /** Send the next client bytes on, then lose what comes back. */
  loseNext: boolean
  losing: boolean
}

/**
 * A TCP relay in front of the proxy listener, which `scro import` can take as
 * its HTTPS_PROXY, to lose one answer in transit. `hold` holds what the
 * connections open then send; `lose` sends that on, or the next request, and
 * drops the first bytes that come back, closing the connection. The CLI keeps
 * one tunnel for all its calls, so what is lost is the answer to its first
 * call after `lose`.
 */
class Relay {
  lost = 0
  #holding = false
  readonly #links = new Set<Link>()
  readonly #server = createServer((client) => this.#accept(client))

  constructor(readonly targetPort: number) {}

  listen(): Promise<number> {
    return new Promise((resolve, reject) => {
      this.#server.once("error", reject)
      this.#server.listen(0, "127.0.0.1", () => {
        const address = this.#server.address()
        resolve(typeof address === "object" && address !== null ? address.port : 0)
      })
    })
  }

  hold(): void {
    this.#holding = true
    for (const link of this.#links) link.tracked = true
  }

  lose(): void {
    this.#holding = false
    for (const link of this.#links) {
      if (!link.tracked) continue
      if (link.held.length === 0) {
        link.loseNext = true
        continue
      }
      link.losing = true
      for (const chunk of link.held.splice(0)) link.upstream.write(chunk)
    }
  }

  close(): Promise<void> {
    for (const link of this.#links) link.client.destroy()
    return new Promise((resolve) => this.#server.close(() => resolve()))
  }

  #accept(client: Socket) {
    const upstream = connect(this.targetPort, "127.0.0.1")
    const link: Link = { client, upstream, tracked: false, held: [], loseNext: false, losing: false }
    this.#links.add(link)
    const drop = () => {
      client.destroy()
      upstream.destroy()
      this.#links.delete(link)
    }
    for (const socket of [client, upstream]) {
      socket.on("error", drop)
      socket.on("close", drop)
    }
    client.on("data", (chunk: Buffer) => {
      if (link.tracked && this.#holding) {
        link.held.push(chunk)
        return
      }
      if (link.loseNext) {
        link.loseNext = false
        link.losing = true
      }
      upstream.write(chunk)
    })
    upstream.on("data", (chunk: Buffer) => {
      if (!link.losing) {
        client.write(chunk)
        return
      }
      this.lost++
      for (const other of this.#links) {
        other.tracked = false
        other.loseNext = false
        other.losing = false
      }
      drop()
    })
  }
}

describe("scro import seals what the person keeps through an intake, and rewrites only that", () => {
  let stack: Stack
  let page: VaultActions
  let failed = false
  /** Every intake code the scenarios typed, right or wrong, which no log or request path may hold. */
  const codes = new Set<string>()
  /** Every fake credential value on the agent machine, which no log may hold. */
  const values = new Set<string>()
  /** Everything every `scro import` printed. */
  const printed: Array<string> = []

  let project: string
  const files = { dotenv: "", local: "", aws: "" }
  const expected = { dotenv: "", local: "", aws: "" }
  /** Scenario 1's intake, sealed, which scenario 2 reads again. */
  let sealedIntake: PageIntake | undefined
  /** The relay scenario 1's CLI reached the proxy listener through. */
  let lossy: Relay | undefined
  /** The proxy log's length once scenario 1's seal committed. */
  let sealedAt = 0

  beforeAll(async () => {
    stack = await Stack.start()
    page = new VaultActions(stack)
    const home = stack.agent.home
    project = join(home, "project")
    mkdirSync(project, { mode: 0o700 })
    mkdirSync(join(home, ".aws"), { mode: 0o700 })
    const v = {
      openai: fake("sk-e2e-"),
      hf: fake("hf_e2e"),
      anthropic: fake("sk-ant-e2e-"),
      tavily: fake("tvly-e2e-"),
      groq: fake("gsk_e2e"),
      awsId: `AKIAE2E${randomBytes(6).toString("hex").toUpperCase()}`,
      awsSecret: `e2e/${randomBytes(15).toString("base64url")}`,
    }
    for (const value of Object.values(v)) values.add(value)
    const write = (key: keyof typeof files, path: string, mode: number, now: string, then: string) => {
      files[key] = path
      writeFileSync(path, now, { mode })
      chmodSync(path, mode)
      expected[key] = then
    }
    write(
      "dotenv",
      join(project, ".env"),
      0o600,
      `# fake keys for the e2e\nOPENAI_API_KEY=${v.openai}\nexport HF_TOKEN="${v.hf}"  # read only\nANTHROPIC_API_KEY=${v.anthropic}\nLOG_LEVEL=debug\n`,
      `# fake keys for the e2e\nOPENAI_API_KEY=scro\nexport HF_TOKEN=hf_scro  # read only\nANTHROPIC_API_KEY=${v.anthropic}\nLOG_LEVEL=debug\n`,
    )
    write(
      "local",
      join(project, ".env.local"),
      0o400,
      `TAVILY_API_KEY=${v.tavily}\nGROQ_API_KEY=${v.groq}\n`,
      `TAVILY_API_KEY=scro\nGROQ_API_KEY=${v.groq}\n`,
    )
    write(
      "aws",
      join(home, ".aws", "credentials"),
      0o600,
      `# fake keys for the e2e\n[default]\naws_access_key_id = ${v.awsId}\naws_secret_access_key = ${v.awsSecret}\nregion = us-east-1\n`,
      `# fake keys for the e2e\n[default]\naws_access_key_id = scro\naws_secret_access_key = scro\nregion = us-east-1\n`,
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

  // ---- the vault page ----

  const vault = <T>(method: string, path: string, schema: Schema.Decoder<T>, body?: unknown) => page.call(method, path, schema, body)
  const act = <T>(action: unknown, schema: Schema.Decoder<T>, extra: Readonly<Record<string, unknown>> = {}) =>
    page.act(action, schema, extra)
  const lockVault = () => page.lockVault()
  const unlockVault = () => page.unlockVault()
  /** Runs `read` with the gate process's own seam clients, over this stack's fetch listener. */
  const seamRead = <A, E>(read: Effect.Effect<A, E, ProxyVaultState | ProxyCredentials | ProxyTokenExpiries>) => {
    const topology = readFileSync(join(stack.dir, "topology.sh"), "utf8")
    const exported = (name: string) => {
      const value = new RegExp(`^export ${name}=(\\S+)$`, "m").exec(topology)?.[1]
      if (value === undefined) throw new Error(`topology.sh names no ${name}`)
      return value
    }
    const config = WebConfig.make({
      origin: stack.origin,
      databasePath: ":memory:",
      seamSecret: Redacted.make(exported("SCRO_GATE_SEAM_SECRET")),
      brokerFetchUrl: exported("PROXY_FETCH_URL"),
    })
    return Effect.runPromise(
      read.pipe(
        Effect.provide(
          Layer.mergeAll(ProxyVaultState.layer, ProxyCredentials.layer, ProxyTokenExpiries.layer).pipe(Layer.provide(Layer.effect(WebConfig, config))),
        ),
      ),
    )
  }
  /** The vault state as the gate process's lock alerts read it (`proxy/docs/seam.md` §7). */
  const vaultState = () =>
    seamRead(
      Effect.gen(function* () {
        return yield* (yield* ProxyVaultState).read
      }),
    )
  /** The credentials with a gate as the gate process reads them (`proxy/docs/seam.md` §8), or why it could not. */
  const heldCredentials = () =>
    seamRead(
      Effect.gen(function* () {
        return yield* Effect.match((yield* ProxyCredentials).list, { onFailure: (e) => e._tag, onSuccess: (list) => list })
      }),
    )
  /** The tokens with expiry alerts as the gate process's expiry alerts read them (`proxy/docs/seam.md` §9), or why it could not. */
  const tokenExpiries = () =>
    seamRead(
      Effect.gen(function* () {
        return yield* Effect.match((yield* ProxyTokenExpiries).read, { onFailure: (e) => e._tag, onSuccess: (list) => list })
      }),
    )
  const openIntake = async (): Promise<PageIntake> => {
    const intake = await page.openIntake()
    codes.add(intake.code)
    return intake
  }
  const cancelIntake = (intake: PageIntake) => page.cancelIntake(intake)
  const intakeStatus = (intake: PageIntake) => page.intakeStatus(intake)
  const waitForUpload = (intake: PageIntake) => page.waitForUpload(intake)
  const reviewUpload = (intake: PageIntake, record: IntakeRecord) => page.reviewUpload(intake, record)
  const prefilledRegions = (intake: PageIntake, record: IntakeRecord, aws: Preset, profile: string) =>
    page.prefilledRegions(intake, record, aws, profile)
  const preset = (name: string) => page.preset(name)
  const presetRules = (name: string) => page.presetRules(name)
  const seal = (intake: PageIntake, record: IntakeRecord, kept: ReadonlyArray<Kept>) => page.seal(intake, record, kept)

  // ---- the agent machine ----

  /** `scro import` in the project directory, with the agent's environment and `env` over it; `undefined` unsets a variable. */
  const scroImport = async (
    args: ReadonlyArray<string>,
    env: Readonly<Record<string, string | undefined>> = {},
  ): Promise<RunResult> => {
    const result = await run(scroBinary, ["import", ...args], {
      env: Object.fromEntries(
        Object.entries({ ...stack.agent.env, ...env }).filter((e): e is [string, string] => e[1] !== undefined),
      ),
      cwd: project,
      allowFailure: true,
      timeoutMs: 120_000,
    })
    printed.push(result.stdout, result.stderr)
    return result
  }

  /** `HTTPS_PROXY` with another capability token or none, or at another port. */
  const proxyUrl = (change: { readonly token?: string | null; readonly agent?: string; readonly port?: number }) => {
    const url = new URL(stack.agent.boot.https_proxy)
    if (change.token === null) {
      url.username = ""
      url.password = ""
    } else if (change.token !== undefined) url.password = change.token
    if (change.agent !== undefined) url.username = change.agent
    if (change.port !== undefined) url.port = String(change.port)
    return url.toString()
  }

  const onDisk = () => ({
    dotenv: readFileSync(files.dotenv, "utf8"),
    local: readFileSync(files.local, "utf8"),
    aws: readFileSync(files.aws, "utf8"),
  })

  /** The agent machine's files that differ from `then`, by name, so a failure prints no value. */
  const changedSince = (then: ReturnType<typeof onDisk>) => {
    const now = onDisk()
    const keys: ReadonlyArray<keyof typeof files> = ["dotenv", "local", "aws"]
    return keys.filter((key) => now[key] !== then[key])
  }

  /**
   * One POST on the agent host, as an agent sends it outside the CLI: a
   * CONNECT through the proxy listener with the capability token, then TLS to
   * scro.agent under the proxy CA. The POST is written by hand: from Node
   * 24.24.0 on, Node's http client refuses a TLS socket over a connected
   * tunnel (https://github.com/nodejs/node/issues/68144). The agent host
   * answers with a Content-Length.
   */
  const agentHostPost = (path: string, body: unknown) =>
    new Promise<{ readonly status: number; readonly text: string }>((resolve, reject) => {
      const proxy = new URL(stack.agent.boot.https_proxy)
      const ca = readFileSync(stack.agent.boot.ca_pem_path)
      const outer = tlsConnect({ host: proxy.hostname, port: Number(proxy.port), ca })
      outer.once("error", reject)
      outer.once("secureConnect", () => {
        const auth = Buffer.from(`${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`).toString("base64")
        outer.write(`CONNECT scro.agent:443 HTTP/1.1\r\nHost: scro.agent:443\r\nProxy-Authorization: Basic ${auth}\r\n\r\n`)
        outer.once("data", (head: Buffer) => {
          const status = head.toString("latin1").split("\r\n")[0] ?? ""
          if (!status.startsWith("HTTP/1.1 200 ")) {
            outer.destroy()
            reject(new Error(`the proxy listener answered the CONNECT with ${status}`))
            return
          }
          const inner = tlsConnect({ socket: outer, servername: "scro.agent", ca })
          inner.once("error", reject)
          inner.once("end", () => reject(new Error("the agent host closed the connection before its answer ended")))
          inner.once("secureConnect", () => {
            const payload = Buffer.from(JSON.stringify(body))
            inner.write(
              `POST ${path} HTTP/1.1\r\nHost: scro.agent\r\nContent-Type: application/json\r\nContent-Length: ${payload.length}\r\nConnection: close\r\n\r\n`,
            )
            inner.write(payload)
          })
          let received = Buffer.alloc(0)
          inner.on("data", (chunk: Buffer) => {
            received = Buffer.concat([received, chunk])
            const end = received.indexOf("\r\n\r\n")
            if (end < 0) return
            const lines = received.subarray(0, end).toString("latin1").split("\r\n")
            const length = Number(lines.find((line) => /^content-length:/i.test(line))?.split(":")[1])
            const text = received.subarray(end + 4)
            if (!(text.length >= length)) return
            outer.destroy()
            resolve({ status: Number(lines[0]?.split(" ")[1]), text: text.toString("utf8") })
          })
        })
      })
    })

  /** The proxy process log's whole lines from line `from` on. */
  const proxyLog = (from = 0) =>
    readFileSync(join(stack.dir, "proxy.log"), "utf8")
      .split("\n")
      .filter((line) => line.startsWith("{") && line.endsWith("}"))
      .slice(from)
      .map((line) => Schema.decodeUnknownSync(Schema.fromJsonString(LogLine))(line))

  /** The requests on the intake routes the proxy process logged from line `from` on. */
  const intakeRequests = (from = 0) =>
    proxyLog(from).filter((l) => l.msg === "request" && l.path?.startsWith("/v1/intake/") === true)

  const statusesOf = (path: string, from: number) =>
    intakeRequests(from)
      .filter((l) => l.path === `/v1/intake/${path}`)
      .map((l) => l.status)

  it("1. a partial seal: the compiled CLI uploads through the proxy listener, and exactly the sealed entries are rewritten, each file keeping its mode", async () => {
    // Without the proxy CA the CLI does not get past the proxy listener's TLS.
    const before = proxyLog().length
    const untrusted = await scroImport(["--source", "env", "--code", "ABCDE12345", "--yes"], { SSL_CERT_FILE: undefined })
    expect(untrusted.code).toBe(1)
    expect(lines(untrusted).some((l) => l.startsWith("Could not reach scro at https://scro.agent: "))).toBe(true)
    expect(proxyLog(before).filter((l) => l.msg === "request")).toEqual([])

    const mark = proxyLog().length
    // The CLI reaches the proxy listener through a relay that loses one answer in transit (scenario 2 checks it).
    const relay = new Relay(Number(new URL(stack.agent.boot.https_proxy).port))
    lossy = relay
    const port = await relay.listen()
    const intake = await openIntake()
    const importing = scroImport(["--source", "env", "--source", "aws", "--code", intake.code, "--yes"], {
      HTTPS_PROXY: proxyUrl({ port }),
    })
    const record = await waitForUpload(intake)
    expect(record.agent_id).toBe(agentId)
    expect(record.agent_addr).toBe("127.0.0.1")
    expect(await reviewUpload(intake, record)).toEqual([
      [0, "~/project/.env", "OPENAI_API_KEY"],
      [1, "~/project/.env", "HF_TOKEN"],
      [2, "~/project/.env", "ANTHROPIC_API_KEY"],
      [3, "~/project/.env", "LOG_LEVEL"],
      [4, "~/project/.env.local", "TAVILY_API_KEY"],
      [5, "~/project/.env.local", "GROQ_API_KEY"],
      [6, "~/.aws/credentials", "[default] aws_access_key_id"],
      [7, "~/.aws/credentials", "[default] aws_secret_access_key"],
      [8, "~/.aws/credentials", "[default] region"],
    ])
    relay.hold()
    // The preset aws's host templates, filled as the vault page fills them for the region the
    // profile's setting entry prefills.
    const aws = await preset("aws")
    expect(aws.gate).toBe("aws")
    const regions = await prefilledRegions(intake, record, aws, "default")
    expect(regions).toEqual(["us-east-1"])
    const awsRules = page.fillPreset(aws, regions)
    await seal(intake, record, [
      { id: "openai", rules: await presetRules("openai"), env: ["OPENAI_API_KEY"], entries: [{ name: "OPENAI_API_KEY", envName: "OPENAI_API_KEY" }] },
      { id: "hf", rules: await presetRules("huggingface"), env: ["HF_TOKEN"], entries: [{ name: "HF_TOKEN", envName: "HF_TOKEN" }] },
      { id: "tavily", rules: await presetRules("tavily"), env: ["TAVILY_API_KEY"], entries: [{ name: "TAVILY_API_KEY", envName: "TAVILY_API_KEY" }] },
      {
        // An AWS profile's two keys joined into one credential of the preset aws, with its gate
        // (C31), each key with its own placeholder name.
        id: "aws-default",
        rules: awsRules,
        gate: "aws",
        env: ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"],
        entries: [
          { name: "[default] aws_access_key_id", envName: "AWS_ACCESS_KEY_ID" },
          { name: "[default] aws_secret_access_key", envName: "AWS_SECRET_ACCESS_KEY" },
        ],
        keyPair: true,
      },
    ])
    sealedAt = proxyLog().length
    relay.lose()
    const result = await importing
    await relay.close()
    expect(result.code, result.stderr).toBe(0)

    const disk = onDisk()
    expect(differingLines(disk.dotenv, expected.dotenv)).toEqual([])
    expect(differingLines(disk.local, expected.local)).toEqual([])
    expect(differingLines(disk.aws, expected.aws)).toEqual([])
    expect([modeOf(files.dotenv), modeOf(files.local), modeOf(files.aws)]).toEqual([0o600, 0o400, 0o600])

    const out = lines(result)
    expect(out).toContain("Sealed 5 of 9:")
    expect(out).toContain("  ~/project/.env:2  OPENAI_API_KEY → openai as OPENAI_API_KEY: replaced with its placeholder")
    expect(out).toContain("  ~/project/.env:3  HF_TOKEN → hf as HF_TOKEN: replaced with its placeholder")
    expect(out).toContain("  ~/project/.env.local:1  TAVILY_API_KEY → tavily as TAVILY_API_KEY: replaced with its placeholder")
    expect(out).toContain(
      "  ~/.aws/credentials:3  [default] aws_access_key_id → aws-default as AWS_ACCESS_KEY_ID: replaced with its placeholder",
    )
    expect(out).toContain(
      "  ~/.aws/credentials:4  [default] aws_secret_access_key → aws-default as AWS_SECRET_ACCESS_KEY: replaced with its placeholder",
    )
    const left = out.indexOf("Not sealed, so left on disk as they are:")
    expect(out.slice(left + 1, left + 4)).toEqual([
      "  ~/project/.env:4  ANTHROPIC_API_KEY",
      "  ~/project/.env:5  LOG_LEVEL",
      "  ~/project/.env.local:2  GROQ_API_KEY",
    ])
    const setup = out.indexOf(
      "Setup lines for the sealed credentials. Add them to the shell profile or the agent's environment on this machine:",
    )
    expect(out.slice(setup + 1, setup + 14)).toEqual([
      "  export HF_HUB_DISABLE_XET=1",
      '  export AWS_CA_BUNDLE="$SSL_CERT_FILE"',
      "  export AWS_DEFAULT_REGION=us-east-1",
      "  export AWS_REGION=us-east-1",
      "  export AWS_REQUEST_CHECKSUM_CALCULATION=when_required",
      "  export AWS_STS_REGIONAL_ENDPOINTS=regional",
      "  export OPENAI_API_KEY=scro",
      "  export HF_TOKEN=hf_scro",
      "  export TAVILY_API_KEY=scro",
      "  export AWS_ACCESS_KEY_ID=scro",
      "  export AWS_SECRET_ACCESS_KEY=scro",
      "  # S3: scro setup aws writes addressing_style = path under s3 in ~/.aws/config; without it, add that by hand or each bucket's host to the credential",
      "",
    ])

    // The AWS pair is stored from the preset aws: gate aws, sigv4 on each us-east-1 host, the global S3 host among them.
    const stored = (await vault("GET", "/v1/credentials", Credentials)).credentials.find((c) => c.id === "aws-default")
    expect(stored?.gate).toBe("aws")
    expect(stored?.env).toEqual(["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"])
    expect(stored?.inject.map((i) => [i.host, i.scheme])).toEqual(
      [
        "bedrock-runtime.us-east-1.amazonaws.com",
        "bedrock.us-east-1.amazonaws.com",
        "iam.amazonaws.com",
        "sts.us-east-1.amazonaws.com",
        "secretsmanager.us-east-1.amazonaws.com",
        "ssm.us-east-1.amazonaws.com",
        "ec2.us-east-1.amazonaws.com",
        "servicequotas.us-east-1.amazonaws.com",
        "s3.us-east-1.amazonaws.com",
        "s3.amazonaws.com",
      ].map((host) => [host, "sigv4"]),
    )

    // The calls went through the proxy listener to its agent host, which served them itself.
    const log = proxyLog(mark)
    expect(log.filter((l) => l.msg === "connect" && l.host === "scro.agent:443" && l.status === 200)).not.toHaveLength(0)
    expect(log.filter((l) => l.msg === "connect" && l.host === "scro.agent:443" && l.status === 200).every((l) => l.route === "agent")).toBe(true)
    expect(intakeRequests(mark).map((l) => [l.path, l.agent, l.decision])).toEqual(
      expect.arrayContaining([
        ["/v1/intake/key", agentId, "intake"],
        ["/v1/intake/upload", agentId, "intake"],
        ["/v1/intake/result", agentId, "intake"],
      ]),
    )
    expect(readFileSync(join(stack.dir, "gate.log"), "utf8")).not.toContain("/v1/intake")
    sealedIntake = intake
  })

  it("2. the sealed result reads the same again: a read lost in transit is read again, and closing the intake ends it", async () => {
    const intake = sealedIntake
    if (intake === undefined) throw new Error("scenario 1 left no sealed intake")
    // The relay lost the answer to the CLI's first read after the seal; the proxy process answered it, and the CLI read again.
    expect(lossy?.lost).toBe(1)
    const afterSeal = intakeRequests(sealedAt).filter((l) => l.path === "/v1/intake/result")
    expect(afterSeal.map((l) => l.status)).toEqual([200, 200])
    const [lost, again] = afterSeal.map((l) => Date.parse(l.time))
    // Read again on the CLI's next poll, 2 s on, not by a retry inside fetch.
    expect((again ?? 0) - (lost ?? 0)).toBeGreaterThanOrEqual(1500)

    const mapping = [
      { index: 0, credential_id: "openai", env_name: "OPENAI_API_KEY", placeholder: "scro" },
      { index: 1, credential_id: "hf", env_name: "HF_TOKEN", placeholder: "hf_scro" },
      { index: 4, credential_id: "tavily", env_name: "TAVILY_API_KEY", placeholder: "scro" },
      { index: 6, credential_id: "aws-default", env_name: "AWS_ACCESS_KEY_ID", placeholder: "scro" },
      { index: 7, credential_id: "aws-default", env_name: "AWS_SECRET_ACCESS_KEY", placeholder: "scro" },
    ]
    const setup = [
      "export HF_HUB_DISABLE_XET=1",
      'export AWS_CA_BUNDLE="$SSL_CERT_FILE"',
      "export AWS_DEFAULT_REGION=us-east-1",
      "export AWS_REGION=us-east-1",
      "export AWS_REQUEST_CHECKSUM_CALCULATION=when_required",
      "export AWS_STS_REGIONAL_ENDPOINTS=regional",
      "export OPENAI_API_KEY=scro",
      "export HF_TOKEN=hf_scro",
      "export TAVILY_API_KEY=scro",
      "export AWS_ACCESS_KEY_ID=scro",
      "export AWS_SECRET_ACCESS_KEY=scro",
    ]
    const reads = [
      await agentHostPost("/v1/intake/result", { code: intake.code }),
      await agentHostPost("/v1/intake/result", { code: intake.code }),
    ]
    for (const read of reads) {
      expect(read.status).toBe(200)
      expect(Schema.decodeUnknownSync(Schema.fromJsonString(IntakeResult))(read.text)).toEqual({ state: "sealed", entries: mapping, setup })
    }
    expect((await vault("GET", `/v1/intakes/${intake.id}`, IntakeRecord)).state).toBe("sealed")

    await cancelIntake(intake)
    expect(await intakeStatus(intake)).toBe(404)
    const closed = await agentHostPost("/v1/intake/result", { code: intake.code })
    expect(closed.status).toBe(404)
    expect(Schema.decodeUnknownSync(Schema.fromJsonString(Refusal))(closed.text).error).toBe("not_found")
  })

  it("3. five wrong codes close the intake, and its own code then gets the same 404", async () => {
    const disk = onDisk()
    const intake = await openIntake()
    for (const n of [0, 1, 2, 3, 4]) {
      expect(await intakeStatus(intake)).toBe(200)
      const wrong = wrongCode(intake.code, n)
      codes.add(wrong)
      const result = await scroImport(["--source", "env", "--code", wrong, "--yes"])
      expect(result.code).toBe(1)
      expect(lines(result)).toContain(wrongCodeLine)
      expect(lines(result)).toContain("Nothing changed on disk.")
    }
    expect(await intakeStatus(intake)).toBe(404)
    const right = await scroImport(["--source", "env", "--code", intake.code, "--yes"])
    expect(right.code).toBe(1)
    expect(lines(right)).toContain(wrongCodeLine)
    expect(changedSince(disk)).toEqual([])
  })

  it("4. a second upload gets 409 already_uploaded, and a cancel during the CLI's wait changes nothing on disk", async () => {
    const disk = onDisk()
    const intake = await openIntake()
    const mark = proxyLog().length
    const waiting = scroImport(["--source", "env", "--code", intake.code, "--yes"])
    await waitForUpload(intake)

    const second = await scroImport(["--source", "env", "--code", intake.code, "--yes"])
    expect(second.code).toBe(1)
    expect(lines(second)).toContain(
      "scro: this intake has its upload already; cancel the intake on the vault page, check the machine name it shows, and open a new one",
    )
    expect(lines(second)).toContain(
      "Something already uploaded to this intake. Cancel the intake on the vault page, check the machine name it shows, open a new intake and run scro key import again.",
    )
    expect(statusesOf("upload", mark)).toEqual([202, 409])

    await waitFor("the CLI to read the uploaded state", 10_000, () => (statusesOf("result", mark).length > 0 ? true : undefined))
    await cancelIntake(intake)
    const first = await waiting
    expect(first.code).toBe(1)
    expect(lines(first)).toContain(wrongCodeLine)
    expect(lines(first)).toContain(closedLine)
    expect(changedSince(disk)).toEqual([])
  })

  it("5. a vault lock during the CLI's wait ends it after one read with nothing changed on disk, and the CLI prints the locked vault's refusal; the vault state read says a passkey locked it, and the credential read and the token expiry read serve only while unlocked", async () => {
    const disk = onDisk()
    const intake = await openIntake()
    const waiting = scroImport(["--source", "env", "--code", intake.code, "--yes"])
    await waitForUpload(intake)
    const mark = proxyLog().length
    await lockVault()
    expect(await vaultState()).toMatchObject({ vault: "locked", window_ends_at: null, locked_by: "passkey" })
    // C149: a locked vault serves no credential list; C179: nor its tokens' expiry alerts.
    expect(await heldCredentials()).toBe("CredentialsUnavailable")
    expect(await tokenExpiries()).toBe("TokenExpiriesUnavailable")
    // The lock closed the intake, so the CLI stops at its first 503 vault_locked read.
    const first = await waiting
    expect(first.code).toBe(1)
    expect(lines(first)).toContain(lockedLine)
    expect(lines(first)).toContain("The vault locked, which closed the intake and dropped its upload. Nothing rewritten.")
    expect(statusesOf("result", mark).filter((s) => s !== 200)).toEqual([503])

    const locked = await scroImport(["--source", "env", "--code", intake.code, "--yes"])
    expect(locked.code).toBe(1)
    expect(lines(locked)).toContain(lockedLine)
    expect(lines(locked)).toContain(
      "The vault is locked, and a vault lock closes the intake. Unlock the vault on the vault page, open a new intake there and run scro key import again.",
    )
    expect(lines(locked)).toContain("Nothing changed on disk.")
    expect(statusesOf("key", mark)).toEqual([503])

    await unlockVault()
    expect(await intakeStatus(intake)).toBe(404)
    expect(changedSince(disk)).toEqual([])
    expect(await vaultState()).toMatchObject({ vault: "unlocked", window_ends_at: expect.any(String), locked_by: null })
    // Unlocked, it names the GitHub credential the gate process reads with, and nothing a record holds besides.
    expect(await heldCredentials()).toContainEqual({ id: githubCredentialId, gate: "github", group: "", label: "" })
    // C179: a token minted with alerts is read back with them, and nothing a token record holds besides.
    const alerted = await act(
      { kind: "token.mint", agent_id: "e2e-alerts", credentials: [], ttl_s: 86400, source_cidrs: ["127.0.0.1/32"], label: "E2E", alerts_s: [3600] },
      Minted,
    )
    const read = await tokenExpiries()
    expect(read).toContainEqual({ id: alerted.id, agent_id: "e2e-alerts", label: "E2E", expires_at: expect.stringMatching(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/), alerts_s: [3600] })
    await act({ kind: "token.revoke", id: alerted.id }, Ok)
  })

  it("6. without a machine token the CLI prints the proxy listener's 407, and with one revoked during its wait the 403", async () => {
    const disk = onDisk()
    const missing = await scroImport(["--source", "env", "--code", "ABCDE12345", "--yes"], { HTTPS_PROXY: proxyUrl({ token: null }) })
    expect(missing.code).toBe(1)
    // The listener's own reason, which the CLI reads with a CONNECT of its own (C450).
    expect(lines(missing)).toContain(
      "scro: machine token missing, unknown or expired; if it is an ephemeral token, exchange a new JWT at POST /v1/oidc/exchange (proxy password oidc:JWT)",
    )
    expect(lines(missing)).toContain(
      "Could not reach scro at https://scro.agent: Proxy refused to open a tunnel: 407 Proxy Authentication Required",
    )
    expect(lines(missing)).toContain(
      "Set HTTPS_PROXY to the proxy process (with your machine token) and SSL_CERT_FILE or NODE_EXTRA_CA_CERTS to the proxy CA.",
    )

    const importer = "e2e-importer"
    const minted = await act(
      { kind: "token.mint", agent_id: importer, credentials: [githubCredentialId], ttl_s: 3600, source_cidrs: ["127.0.0.1/32"] },
      Minted,
    )
    const intake = await openIntake()
    const mark = proxyLog().length
    const waiting = scroImport(["--source", "env", "--code", intake.code, "--yes"], {
      HTTPS_PROXY: proxyUrl({ agent: importer, token: minted.token }),
    })
    const record = await waitForUpload(intake)
    expect(record.agent_id).toBe(importer)
    await act({ kind: "token.revoke", id: minted.id }, Ok)
    const revoked = await waiting
    expect(revoked.code).toBe(1)
    expect(lines(revoked)).toContain("scro: machine token expired or revoked; ask the person to renew it or mint a new one")
    expect(statusesOf("result", mark).at(-1)).toBe(403)
    expect(changedSince(disk)).toEqual([])
    await cancelIntake(intake)
  })

  it("7. gh's login is left behind: scro import uploads no gh token, names the gh it ran and the logout that revokes nothing", async () => {
    const ghConfig = stack.agent.env["GH_CONFIG_DIR"] ?? ""
    const token = fake("gho_e2e")
    values.add(token)
    mkdirSync(ghConfig, { recursive: true, mode: 0o700 })
    const hosts = `github.com:\n    oauth_token: ${token}\n    user: e2e-person\n    git_protocol: https\n`
    writeFileSync(join(ghConfig, "hosts.yml"), hosts, { mode: 0o600 })

    const mark = proxyLog().length
    const result = await scroImport(["--source", "gh", "--code", "ABCDE12345", "--yes"])
    expect(result.code).toBe(0)
    const out = lines(result)
    expect(out.filter((l) => /^ {2}gh auth token {2}\/\S+\/gh: gh's own login for github\.com, which scro never stores: .*\/gh auth logout --no-revoke --hostname github\.com,/.test(l))).toHaveLength(1)
    expect(out).toContain("Nothing to import.")
    expect(out.some((l) => l.includes(token))).toBe(false)
    expect(intakeRequests(mark)).toEqual([])
    expect(differingLines(readFileSync(join(ghConfig, "hosts.yml"), "utf8"), hosts)).toEqual([])
  })

  it("8. no intake code reaches a request path, a process log or the CLI's output, and no credential value a log", () => {
    const requests = intakeRequests()
    expect(requests.length).toBeGreaterThan(0)
    // The proxy process refuses a query string on these routes with 400; none came.
    expect(requests.some((l) => l.status === 400)).toBe(false)
    const logs = [readFileSync(join(stack.dir, "proxy.log"), "utf8"), readFileSync(join(stack.dir, "gate.log"), "utf8")]
    const github = stack.github.requests.map((r) => `${r.path}?${r.query}`)
    const shown = [...codes].flatMap((code) => [code, `${code.slice(0, 5)} ${code.slice(5)}`, `${code.slice(0, 5)}-${code.slice(5)}`])
    // Counts only, so a failure prints no code and no value.
    expect(shown.filter((c) => requests.some((l) => l.path?.includes(c) === true) || github.some((p) => p.includes(c))).length).toBe(0)
    expect(shown.filter((c) => logs.some((log) => log.includes(c))).length).toBe(0)
    expect(shown.filter((c) => printed.some((text) => text.includes(c))).length).toBe(0)
    expect([...values].filter((v) => logs.some((log) => log.includes(v)) || printed.some((text) => text.includes(v))).length).toBe(0)
  })
})
