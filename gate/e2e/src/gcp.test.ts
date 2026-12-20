/**
 * The gate gcp end to end (`docs/design/google-cloud.md` §6): google-genai,
 * httpx and, when installed, gcloud on the agent machine → the proxy process
 * (test build), which answers the token endpoint itself and attaches a Google
 * access token it got from the vaulted Google root → the gate process
 * `/v1/authorize` → the fake Google (`proxy/e2e/fake-google`), which mints
 * tokens only for the root and takes only a token it minted. No Google root
 * and no Google access token ever reaches the agent machine.
 *
 * The person stores the fake's root from the vault page's credential form
 * and mints a capability token for it; the agent machine runs the vault
 * page's setup line (`scro setup env`) and `scro setup gcloud`, and every
 * client runs under `scro run`. One stack and one fake for the file; the
 * scenarios run in order.
 */
import { createHash, X509Certificate } from "node:crypto"
import { accessSync, constants, readdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { Schema } from "effect"
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest"
import { approveOnce, denyApproval, waitForNewApproval } from "./approver"
import { type FakeGoogle, mintedTokenPrefix } from "./fake-google"
import { scroBinary } from "./paths"
import { run, type RunResult } from "./processes"
import { Stack } from "./stack"
import { VaultActions } from "./vault-actions"

/** The agent whose capability token holds the gcp credential. */
const gcpAgent = "e2e-gcp-agent"
const notes = "gs://scro-e2e-data/notes.txt"
/** A service account of the world's project, whose key create is locked. */
const serviceAccount = "agent@scro-e2e.iam.gserviceaccount.com"

const Minted = Schema.Struct({ token: Schema.String, id: Schema.String })
const Audit = Schema.Struct({ entries: Schema.Array(Schema.Struct({ kind: Schema.String, agentId: Schema.NullOr(Schema.String), text: Schema.String })) })
/** One line of the proxy process log, the members the scenarios read. */
const LogLine = Schema.Struct({
  msg: Schema.String,
  host: Schema.optionalKey(Schema.String),
  path: Schema.optionalKey(Schema.String),
  status: Schema.optionalKey(Schema.Int),
  decision: Schema.optionalKey(Schema.String),
  credential: Schema.optionalKey(Schema.String),
  reason: Schema.optionalKey(Schema.String),
})
/** What a script prints of an HTTP answer: its status and its JSON or text body. */
const Answer = Schema.Struct({ status: Schema.Int, body: Schema.Unknown })
/** Google's error body as scro writes it (§3 item 7). */
const GoogleError = Schema.Struct({
  error: Schema.Struct({
    code: Schema.Int,
    message: Schema.String,
    status: Schema.String,
    details: Schema.Array(
      Schema.Struct({ "@type": Schema.String, reason: Schema.String, domain: Schema.String, metadata: Schema.optionalKey(Schema.Struct({ approval: Schema.String })) }),
    ),
  }),
})
/** What the google-genai script prints: the reply's text, or the APIError's code and Google's error body. */
const GenaiResult = Schema.Union([
  Schema.Struct({ text: Schema.String }),
  Schema.Struct({ code: Schema.Int, details: Schema.Unknown }),
])

const output = (result: RunResult) => `${result.stdout}${result.stderr}`
const lastLine = (result: RunResult) => result.stdout.trim().split("\n").at(-1) ?? ""

/** The first executable `gcloud` on the runner's PATH; CI installs none. */
const gcloud = (process.env["PATH"] ?? "")
  .split(":")
  .filter((dir) => dir !== "")
  .map((dir) => join(dir, "gcloud"))
  .find((path) => {
    try {
      accessSync(path, constants.X_OK)
      return true
    } catch {
      return false
    }
  })

/** Every file under `dir`, recursively. */
const filesUnder = (dir: string): ReadonlyArray<string> =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name)
    return e.isDirectory() ? filesUnder(path) : e.isFile() ? [path] : []
  })

describe("google-genai, httpx and gcloud through the proxy process and the gate gcp to the fake Google", () => {
  let stack: Stack
  let fake: FakeGoogle
  let page: VaultActions
  let failed = false
  /** The gcp credential's id and placeholder. */
  let credential = ""
  let placeholder = ""
  /** Everything every agent command printed. */
  const printed: Array<string> = []

  beforeAll(async () => {
    stack = await Stack.start({ google: true })
    if (stack.fakeGoogle === undefined) throw new Error("the stack started no fake Google")
    fake = stack.fakeGoogle
    page = new VaultActions(stack)
    const { world } = fake

    // The person pastes the Google root into the vault page's credential form, with the world's location picked,
    // then mints a capability token for the agent that holds only it.
    const gcp = await page.preset("gcp")
    const root = new TextEncoder().encode(JSON.stringify(world.root))
    try {
      const added = await page.add(gcp, page.fillLocations(gcp, [world.location]), root, [])
      credential = added.id
      placeholder = added.placeholder
    } finally {
      root.fill(0)
    }
    expect(placeholder).toBe(`scro-${credential}`)
    const minted = await page.act({ kind: "token.mint", agent_id: gcpAgent, credentials: [credential], ttl_s: 3600, source_cidrs: ["127.0.0.1/32"] }, Minted)
    const proxy = `https://${gcpAgent}:${minted.token}@${new URL(stack.agent.boot.https_proxy).host}`

    // The agent machine runs the vault page's setup line, then scro setup gcloud.
    const ca = createHash("sha256").update(new X509Certificate(readFileSync(stack.agent.boot.ca_pem_path)).raw).digest("hex")
    const env = await agentRun(["setup", "env", "--connect", "--stdin"], {}, `${proxy} ca-sha256=${ca}\n`)
    expect(env.code, output(env)).toBe(0)
    const envFile = readFileSync(join(stack.agent.home, ".config", "scro", "env"), "utf8").split("\n")
    expect(envFile).toEqual(
      expect.arrayContaining([
        `export GOOGLE_OAUTH_ACCESS_TOKEN=${placeholder}`,
        `export CLOUDSDK_AUTH_ACCESS_TOKEN=${placeholder}`,
        'export CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE="$SSL_CERT_FILE"',
      ]),
    )
    const setup = await agentRun(["setup", "gcloud", "--project", world.project])
    expect(setup.code, output(setup)).toBe(0)
    const adc = readFileSync(join(stack.agent.home, ".config", "gcloud", "application_default_credentials.json"), "utf8")
    expect(JSON.parse(adc)).toEqual({ type: "authorized_user", client_id: "scro", client_secret: "scro", refresh_token: placeholder, quota_project_id: world.project })
  })

  afterEach((context) => {
    if (context.task.result?.state !== "fail") return
    failed = true
    console.error(`scratch directory: ${stack.dir}\n${stack.logTail()}`)
  })

  afterAll(async () => {
    await stack?.stop(failed || process.env["E2E_KEEP"] === "1")
  })

  /** The built `scro` with the agent's environment and `extra` over it. */
  async function agentRun(args: ReadonlyArray<string>, extra: Readonly<Record<string, string>> = {}, stdin?: string) {
    const result = await run(scroBinary, args, { env: { ...stack.agent.env, ...extra }, cwd: stack.agent.home, allowFailure: true, timeoutMs: 170_000, ...(stdin === undefined ? {} : { stdin }) })
    printed.push(output(result))
    if (process.env["E2E_VERBOSE"] === "1") console.log(`$ scro ${args.join(" ")}\nexit ${result.code}\n${output(result)}`)
    return result
  }

  /** A script run by the fake's environment's Python, in isolated mode, under `scro run`: the env file loaded. */
  const python = (script: string) => agentRun(["run", "--", join(fake.bin, "python"), "-I", "-c", script])

  /** A google-genai script: `client` is a Vertex AI client of the world's project and location. Prints `GenaiResult`. */
  const genai = async (call: string) => {
    const { world } = fake
    const result = await python(`
import json
from google import genai
from google.genai import errors, types
client = genai.Client(vertexai=True, project=${JSON.stringify(world.project)}, location=${JSON.stringify(world.location)})
model = ${JSON.stringify(world.model)}
try:
    print(json.dumps({"text": ${call}}))
except errors.APIError as e:
    print(json.dumps({"code": e.code, "details": e.details}))
`)
    return { result, outcome: Schema.decodeUnknownSync(Schema.fromJsonString(GenaiResult))(lastLine(result)) }
  }

  /** One httpx request through the proxy process, as `request(client)`: prints its status and body. */
  const httpx = async (request: string) => {
    const result = await python(`
import json, os, httpx
bearer = {"authorization": "Bearer " + os.environ["GOOGLE_OAUTH_ACCESS_TOKEN"]}
with httpx.Client(timeout=150) as client:
    r = ${request}
    try:
        body = r.json()
    except ValueError:
        body = r.text
    print(json.dumps({"status": r.status_code, "body": body}))
`)
    expect(result.code, output(result)).toBe(0)
    return Schema.decodeUnknownSync(Schema.fromJsonString(Answer))(lastLine(result))
  }

  /** The API requests since `mark`: every request but the token host's. */
  const apiCalls = (mark: number) => fake.since(mark).filter((r) => r.host !== "oauth2.googleapis.com")

  /** The reason and approval of Google's error body. */
  const reasonOf = (body: unknown) => {
    const { error } = Schema.decodeUnknownSync(GoogleError)(body)
    return { code: error.code, status: error.status, reason: error.details[0]?.reason, approval: error.details[0]?.metadata?.approval, message: error.message }
  }

  /** The gate's audit decisions of the gcp agent. */
  const decisions = async () =>
    (await stack.browser.get(`/api/audit?show=all&agent=${gcpAgent}`, Audit)).entries.filter((e) => e.kind === "decision").map((e) => e.text)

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

  /** The first pending approval not in `seen`, once the held call opened it. */
  const seen = new Set<string>()
  const nextApproval = async () => {
    const detail = await waitForNewApproval(stack.browser, seen)
    seen.add(detail.id)
    return detail
  }

  it("a. generate_content refreshes the placeholder ADC file at the proxy, which gets one token from the root; vertex.invoke is allowed", async () => {
    const { world } = fake
    const mark = fake.requests.length
    const { result, outcome } = await genai(`client.models.generate_content(model=model, contents="Hi").text`)
    expect(result.code, output(result)).toBe(0)
    expect(outcome).toEqual({ text: world.reply_text })
    // The agent's refresh never reached Google; the proxy's exchange of the root did, once.
    expect(fake.kinds("minted").length).toBe(1)
    expect(fake.kinds("not-the-root")).toEqual([])
    expect(apiCalls(mark).map((r) => [r.host, r.kind, r.authorized])).toEqual([[`${world.location}-aiplatform.googleapis.com`, "vertex.generateContent", true]])
    expect(await decisions()).toEqual(expect.arrayContaining([expect.stringMatching(/^allow POST "\/v1beta1\/projects\/scro-e2e\/[^"\n]+:generateContent" \("vertex\.invoke/)]))
  })

  it("b. generate_content_stream and count_tokens are allowed and reach the fake with the minted token", async () => {
    const { world } = fake
    const mark = fake.requests.length
    const stream = await genai(`"".join(c.text for c in client.models.generate_content_stream(model=model, contents="Hi"))`)
    expect(stream.result.code, output(stream.result)).toBe(0)
    expect(stream.outcome).toEqual({ text: `${world.reply_text} ` })
    const count = await genai(`str(client.models.count_tokens(model=model, contents="Hi").total_tokens)`)
    expect(count.result.code, output(count.result)).toBe(0)
    expect(count.outcome).toEqual({ text: "3" })
    expect(apiCalls(mark).map((r) => [r.kind, r.authorized])).toEqual([
      ["vertex.streamGenerateContent", true],
      ["vertex.countTokens", true],
    ])
    expect(fake.kinds("minted").length).toBe(1)
  })

  const withFile = `client.models.generate_content(model=model, contents=[types.Part.from_uri(file_uri=${JSON.stringify(notes)}, mime_type="text/plain"), "Summarize"]).text`

  it("c1. a gs:// fileUri asks as object.read and holds; approved while held, the call completes", async () => {
    const { world } = fake
    const mark = fake.requests.length
    const calling = genai(withFile)
    const detail = await nextApproval()
    expect([detail.gate, detail.agentId, detail.waiting]).toEqual(["gcp", gcpAgent, true])
    expect(detail.intent).toContain("object.read")
    expect(detail.intent).toContain("scro-e2e-data")
    expect(apiCalls(mark)).toEqual([])
    await approveOnce(stack.browser, stack.phone, detail.id)
    const { result, outcome } = await calling
    expect(result.code, output(result)).toBe(0)
    expect(outcome).toEqual({ text: world.reply_text })
    expect(apiCalls(mark).map((r) => [r.kind, r.authorized])).toEqual([["vertex.generateContent", true]])
  })

  it("c2. the same call unapproved gets 403 SCRO_APPROVAL_PENDING after the 90 s hold, naming its approval", async () => {
    const mark = fake.requests.length
    const { result, outcome } = await genai(withFile)
    expect(result.code, output(result)).toBe(0)
    if (!("code" in outcome)) throw new Error(`the held call went out: ${output(result)}`)
    const denied = reasonOf(outcome.details)
    expect([outcome.code, denied.code, denied.status, denied.reason]).toEqual([403, 403, "PERMISSION_DENIED", "SCRO_APPROVAL_PENDING"])
    expect(denied.approval).toMatch(/^apr_/)
    expect(denied.message).toContain(`Run scro approval wait ${denied.approval}, then send the same request again.`)
    expect(apiCalls(mark)).toEqual([])
    if (denied.approval !== undefined) {
      seen.add(denied.approval)
      await denyApproval(stack.browser, denied.approval)
    }
  })

  it("d. an IAM service account key create is locked: 403 SCRO_LOCKED, and the fake sees no IAM request", async () => {
    const mark = fake.requests.length
    const answer = await httpx(`client.post(${JSON.stringify(`https://iam.googleapis.com/v1/projects/scro-e2e/serviceAccounts/${serviceAccount}/keys`)}, headers=bearer, json={})`)
    expect(answer.status).toBe(403)
    const denied = reasonOf(answer.body)
    expect([denied.code, denied.reason]).toEqual([403, "SCRO_LOCKED"])
    expect(denied.message).toContain("iam.credential_write")
    expect(fake.since(mark).filter((r) => r.host === "iam.googleapis.com")).toEqual([])
  })

  it("e. a Storage media download asks and, approved, returns the object; an anonymous public read goes out with no gate call and no Authorization", async () => {
    const { world } = fake
    const mark = fake.requests.length
    const downloading = httpx(`client.get("https://storage.googleapis.com/storage/v1/b/scro-e2e-data/o/notes.txt", params={"alt": "media"}, headers=bearer)`)
    const detail = await nextApproval()
    expect(detail.intent).toContain("object.read")
    expect(fake.since(mark)).toEqual([])
    await approveOnce(stack.browser, stack.phone, detail.id)
    expect(await downloading).toEqual({ status: 200, body: world.objects["scro-e2e-data/notes.txt"] })
    expect(fake.since(mark).map((r) => [r.kind, r.authorized])).toEqual([["storage.objects.media", true]])

    const publicMark = fake.requests.length
    const logMark = proxyLines().length
    const before = await decisions()
    expect(await httpx(`client.get("https://storage.googleapis.com/public-artifacts/tool.zip")`)).toEqual({ status: 200, body: world.objects["public-artifacts/tool.zip"] })
    expect(fake.since(publicMark).map((r) => [r.path, r.kind, r.has_authorization])).toEqual([["/public-artifacts/tool.zip", "storage.public", false]])
    expect(proxyRequests(logMark).filter((l) => l.host === "storage.googleapis.com:443").map((l) => [l.decision, l.reason, l.credential])).toEqual([["allow", "no credential", ""]])
    expect(await decisions()).toEqual(before)
  })

  it("f. a token-endpoint refresh of a refresh token that is no placeholder is refused 400 in OAuth's error shape, and never forwarded", async () => {
    const mark = fake.requests.length
    const answer = await httpx(
      `client.post("https://oauth2.googleapis.com/token", data={"grant_type": "refresh_token", "client_id": "e2e", "client_secret": "e2e", "refresh_token": "1//e2e-not-a-placeholder"})`,
    )
    expect(answer.status).toBe(400)
    const body = Schema.decodeUnknownSync(Schema.Struct({ error: Schema.String, error_description: Schema.String }))(answer.body)
    expect(body.error).toBe("invalid_request")
    expect(body.error_description).toMatch(/^scro: the token request refreshes a Google credential that is not a scro placeholder/)
    expect(fake.since(mark)).toEqual([])
  })

  it.skipIf(gcloud === undefined)("gcloud storage cat asks as object.read; approved while held, it prints the object", async () => {
    const { world } = fake
    const mark = fake.requests.length
    const catting = agentRun(["run", "--", gcloud ?? "gcloud", "storage", "cat", notes], {
      CLOUDSDK_CORE_DISABLE_PROMPTS: "1",
      CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK: "1",
      CLOUDSDK_CORE_DISABLE_USAGE_REPORTING: "1",
    })
    const detail = await nextApproval()
    expect(detail.intent).toContain("object.read")
    await approveOnce(stack.browser, stack.phone, detail.id)
    const result = await catting
    expect(result.code, output(result)).toBe(0)
    expect(result.stdout).toContain(world.objects["scro-e2e-data/notes.txt"])
    expect(fake.since(mark).every((r) => r.authorized)).toBe(true)
    expect(fake.since(mark).map((r) => r.kind)).toContain("storage.objects.media")
  })

  it("g. no root member and no access token on the agent side: not in what it printed, not in any file under its home, not in a log", () => {
    const { root } = fake.world
    const secrets = [root.client_secret, root.refresh_token, mintedTokenPrefix]
    const files = filesUnder(stack.agent.home)
    expect(files.length).toBeGreaterThan(0)
    // Counts and names only, so a failure prints no value.
    expect(secrets.filter((s) => printed.some((text) => text.includes(s))).length).toBe(0)
    expect(files.filter((f) => secrets.some((s) => readFileSync(f, "latin1").includes(s)))).toEqual([])
    const logs = ["proxy.log", "gate.log"].map((f) => readFileSync(join(stack.dir, f), "utf8"))
    expect(secrets.filter((s) => logs.some((log) => log.includes(s))).length).toBe(0)
    // The whole run took one token from the root.
    expect(fake.kinds("minted").length).toBe(1)
    expect(fake.kinds("not-the-root")).toEqual([])
  })
})
