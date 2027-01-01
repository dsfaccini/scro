import { spawnSync } from "node:child_process"
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { createServer as createHttpServer, request as httpRequest } from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { createServer as createTlsServer, TLSSocket } from "node:tls"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Layer, Option, Schema, Stream } from "effect"
import { TestClock, TestConsole } from "effect/testing"
import {
  cliConfigPath,
  readCliConfig,
  resolveHoldTimeout,
  resolveReplyTimeout,
  resolveWaitTimeout,
  validateAgentNote,
  validateReplyMessage,
} from "./cli-config"
import { ClientError, ScroClient } from "./client"
import {
  approvalReplyExitCode,
  bundleReplyExitCode,
  CommsApprovals,
  formatApprovalReplyOutcome,
  replyToApproval,
  waitForApprovalComms,
  waitForBundleComms,
} from "./comms"
import { applyLabelToProxyUrl } from "./confinement/env-extract"
import { secretShape } from "./doctor"
import { formatApprovals, formatApprovalsTable } from "./format"
import { startForwarderServer } from "./forwarder/server"
import {
  applyUsernameSuffixToProxyUrl,
  encodeDirectRequestOptionsSuffix,
  isForwarderSessionUrl,
  parseForwarderProxyUrl,
  registerForwarderRequestContext,
  setForwarderStandingDefaults,
  stripUsernameSuffixFromProxyUrl,
} from "./forwarder/session-client"
import { hashForwarderSecret } from "./forwarder/store"
import { AgentMachine } from "./intake/source"
import { isCapabilityTokenUrl, isForwarderUrl, proxyAgentId } from "./keys/env-file"
import { testProxyCA } from "./keys/test-proxy-listener"
import { ScroToolkit, toolHandlers } from "./mcp"
import { formatQuestionPendingRefusal, refusalIn } from "./proxy-refusal"
import { runCli, scriptedKeys } from "./run-cli"
import { SelfCommand } from "./run"

const execCli = async (
  env: { readonly url: string; readonly machine?: Layer.Layer<AgentMachine>; readonly keys?: Layer.Layer<import("./keys/key-input").KeyInput> },
  ...args: ReadonlyArray<string>
): Promise<{ readonly code: number; readonly stdout: string; readonly stderr: string }> => {
  const res = await Effect.runPromise(runCli(env, ...args).pipe(Effect.provide(TestConsole.layer)))
  return { code: res.code, stdout: res.out.join("\n"), stderr: res.err.join("\n") }
}

const withTempDir = async <A>(fn: (dir: string) => Promise<A> | A): Promise<A> => {
  const dir = mkdtempSync(join(tmpdir(), "scro-comms-test-"))
  try {
    return await fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const makeMachine = (home: string, env: Readonly<Record<string, string>> = {}) =>
  Layer.succeed(AgentMachine, AgentMachine.of({ cwd: home, home, etc: "/etc", env: { HOME: home, PATH: "/usr/bin:/bin", ...env } }))

/** Starts a local HTTP server mimicking the gate agent API and records received requests. */
const startMockGate = async (
  handler: (req: {
    readonly method: string
    readonly url: string
    readonly path: string
    readonly query: URLSearchParams
    readonly body: unknown
  }) => { readonly status?: number; readonly json: unknown },
) => {
  const seen: Array<{ readonly method: string; readonly path: string; readonly query: Record<string, string>; readonly body: unknown }> = []
  const server = createHttpServer((req, res) => {
    const chunks: Array<Buffer> = []
    req.on("data", (c: Buffer) => chunks.push(c))
    req.on("end", () => {
      const parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1")
      let body: unknown
      const raw = Buffer.concat(chunks).toString("utf8")
      if (raw !== "") {
        try {
          body = JSON.parse(raw)
        } catch {
          body = raw
        }
      }
      const queryObj: Record<string, string> = {}
      for (const [k, v] of parsedUrl.searchParams) {
        if (k !== "nonce") queryObj[k] = v
      }
      seen.push({ method: req.method ?? "GET", path: parsedUrl.pathname, query: queryObj, body })
      const out = handler({
        method: req.method ?? "GET",
        url: req.url ?? "/",
        path: parsedUrl.pathname,
        query: parsedUrl.searchParams,
        body,
      })
      res.writeHead(out.status ?? 200, { "content-type": "application/json" })
      res.end(JSON.stringify(out.json))
    })
  })
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
  const addr = server.address()
  if (addr === null || typeof addr === "string") throw new Error("mock gate did not bind a TCP port")
  return {
    url: `http://127.0.0.1:${addr.port}`,
    seen,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  }
}

describe("CLI config (~/.config/scro/cli.json) & 4-level timeout precedence", () => {
  it("writes mode 0600 atomically, supports get/set/unset, and fails closed on symlink/bad modes", async () => {
    await withTempDir(async (home) => {
      const machine = makeMachine(home)
      const setWait = await execCli({ url: "http://127.0.0.1:9", machine }, "config", "set", "wait-timeout", "5m")
      assert.strictEqual(setWait.code, 0, setWait.stderr)
      const mode = statSync(cliConfigPath(home)).mode & 0o777
      assert.strictEqual(mode, 0o600)

      await execCli({ url: "http://127.0.0.1:9", machine }, "config", "set", "hold-timeout", "0s")
      await execCli({ url: "http://127.0.0.1:9", machine }, "config", "set", "reply-timeout", "45s")

      const getAll = await execCli({ url: "http://127.0.0.1:9", machine }, "--json", "config", "get")
      assert.strictEqual(getAll.code, 0, getAll.stderr)
      assert.deepStrictEqual(JSON.parse(getAll.stdout), {
        version: 1,
        waitTimeout: "5m",
        holdTimeout: "0s",
        replyTimeout: "45s",
      })

      const unset = await execCli({ url: "http://127.0.0.1:9", machine }, "config", "unset", "hold-timeout")
      assert.strictEqual(unset.code, 0)
      const after = await readCliConfig(home)
      assert.isUndefined(after.config.holdTimeout)
      assert.strictEqual(after.config.waitTimeout, "5m")

      // Out-of-bounds rejected.
      const badHold = await execCli({ url: "http://127.0.0.1:9", machine }, "config", "set", "hold-timeout", "91s")
      assert.notStrictEqual(badHold.code, 0)
      const badReply = await execCli({ url: "http://127.0.0.1:9", machine }, "config", "set", "reply-timeout", "16m")
      assert.notStrictEqual(badReply.code, 0)

      // Group/world-writable fails closed.
      chmodSync(cliConfigPath(home), 0o664)
      let failed = false
      try {
        await readCliConfig(home)
      } catch {
        failed = true
      }
      assert.isTrue(failed, "group/world-writable check must fail closed")

      // Symlink fails closed.
      const target = join(home, "real.json")
      writeFileSync(target, JSON.stringify({ version: 1 }), { mode: 0o600 })
      rmSync(cliConfigPath(home))
      symlinkSync(target, cliConfigPath(home))
      let symlinkFailed = false
      try {
        await readCliConfig(home)
      } catch {
        symlinkFailed = true
      }
      assert.isTrue(symlinkFailed, "symlink cli.json must fail closed")
    })
  })

  it.effect("enforces flag > SCRO_* env > cli.json > default and clamps safely", () =>
    Effect.gen(function* () {
      assert.strictEqual(yield* resolveWaitTimeout({ flag: "10s", env: "20s", file: "30s" }), 10_000)
      assert.strictEqual(yield* resolveWaitTimeout({ env: "20s", file: "30s" }), 20_000)
      assert.strictEqual(yield* resolveWaitTimeout({ file: "30s" }), 30_000)
      assert.strictEqual(yield* resolveWaitTimeout({}), 90_000)
      assert.strictEqual(yield* resolveWaitTimeout({ flag: "0s" }), 0)
      assert.strictEqual(yield* resolveWaitTimeout({ env: "0s" }), 1_000)
      assert.strictEqual(yield* resolveWaitTimeout({ flag: "5h" }), 3_600_000)

      assert.strictEqual(yield* resolveHoldTimeout({ flag: "0s", env: "20s", file: "30s" }), 0)
      assert.strictEqual(yield* resolveHoldTimeout({ flag: "default", env: "20s" }), undefined)
      assert.strictEqual(yield* resolveHoldTimeout({ flag: "120s" }), 90_000)
      assert.strictEqual(yield* resolveHoldTimeout({ env: "15s", file: "30s" }), 15_000)
      assert.strictEqual(yield* resolveHoldTimeout({ file: "30s" }), 30_000)
      assert.strictEqual(yield* resolveHoldTimeout({}), undefined)

      assert.strictEqual(yield* resolveReplyTimeout({ flag: "0s", env: "2m" }), 0)
      assert.strictEqual(yield* resolveReplyTimeout({ flag: "30m" }), 900_000)
      assert.strictEqual(yield* resolveReplyTimeout({ env: "2m", file: "45s" }), 120_000)
      assert.strictEqual(yield* resolveReplyTimeout({ file: "45s" }), 45_000)
      assert.strictEqual(yield* resolveReplyTimeout({}), undefined)
    }),
  )
})

describe("secretShape, agent note, and reply message validation", () => {
  it("catches credential shapes and banned URLs/schemes/fragments while allowing PR #412", () => {
    assert.isDefined(secretShape("token is ghp_1234567890abcdefghijklmnop"))
    assert.isDefined(secretShape("sk-ant-api03-12345678901234567890"))
    assert.isDefined(secretShape("AKIAIOSFODNN7EXAMPLE"))
    assert.isDefined(secretShape("https://hooks.slack.com/services/T00/B00/XXXX"))
    assert.isDefined(secretShape("fm2_12345678901234567890"))
    assert.isDefined(secretShape("scro_12345678901234567890"))
    assert.isDefined(secretShape("Bearer abcdefghijklmnopqrstuvwxyz12345"))
    assert.isDefined(secretShape("-----BEGIN OPENSSH PRIVATE KEY-----"))
    assert.isUndefined(secretShape("Empty preview fork from merged PR #412."))
    assert.isUndefined(secretShape("task-12345678901234567890 is done"))

    assert.isUndefined(validateAgentNote("Deleting merged preview fork from PR #412."))
    assert.isUndefined(validateAgentNote("x".repeat(2000), 2000))
    assert.isDefined(validateAgentNote("x".repeat(2001), 2000))
    assert.isDefined(validateAgentNote("disabled", 0))
    assert.isDefined(validateAgentNote("x".repeat(501), 500))
    assert.isDefined(validateAgentNote("See https://example.com/pr/412"))
    assert.isDefined(validateAgentNote("See //evil.com/phish"))
    assert.isDefined(validateAgentNote("Click scro:open#approval=1"))
    assert.isDefined(validateAgentNote("Open evil.com"))
    assert.isDefined(validateAgentNote("ｈｔｔｐｓ：／／evil.com"))
    assert.isDefined(validateAgentNote("Paste ghp_1234567890abcdefghijklmnop"))
    assert.isDefined(validateAgentNote("hidden\u202ebidi"))
    assert.isDefined(validateAgentNote("line\u2028sep"))
    assert.isDefined(validateAgentNote("c1\u0085char"))
    assert.isDefined(validateAgentNote("cgj\u034fmark"))
    assert.isDefined(validateAgentNote("vs\ufe0fmark"))
    assert.isDefined(secretShape("token=scro_12345678901234567890"))
    assert.isDefined(secretShape("tok:fm2_12345678901234567890"))
    assert.isDefined(secretShape("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk1234"))
    assert.isDefined(secretShape(["sk", "live", "1234567890abcdefghijklmnop"].join("_")))
    assert.isDefined(secretShape("-----BEGIN PGP PRIVATE KEY BLOCK-----"))
    assert.isDefined(secretShape('{"api_key":"supersecretvalue12345"}'))

    assert.isUndefined(validateReplyMessage("Verified staging table has 0 rows."))
    assert.isDefined(validateReplyMessage("a".repeat(281)))
    assert.isDefined(validateReplyMessage("   "))
    assert.isDefined(validateReplyMessage("javascript:alert(1)"))
  })
})

describe("scro approval reply, ack, wait exit 5, and list", () => {
  it("handles reply exit codes (0/1/2/4/5), --no-wait, ack, wait exit 5, and list display", async () => {
    await withTempDir(async (home) => {
      const machine = makeMachine(home)
      let mode: "approve" | "deny" | "pending" | "restart" | "question" | "ack" | "list" = "approve"
      const gate = await startMockGate(({ method, path }) => {
        if (method === "POST" && path === "/v1/agent/approvals/apr_1/reply") {
          if (mode === "approve") {
            return {
              json: {
                id: "apr_1",
                status: "approved",
                turn_state: "replied",
                retryNow: true,
                remainingApprovedSeconds: 890,
                sessionPendingIds: ["apr_1", "apr_2", "apr_3"],
              },
            }
          }
          if (mode === "deny") return { json: { id: "apr_1", status: "denied", denyReason: "no deletes today" } }
          if (mode === "pending") return { json: { id: "apr_1", status: "pending", turn_state: "replied" } }
          if (mode === "restart") return { json: { id: "apr_1", status: "expired", expiredBy: "restart" } }
          return {
            json: {
              id: "apr_1",
              status: "pending",
              turn_state: "waiting_for_agent",
              question: { text: "What branch?" },
              sessionPendingIds: ["apr_1", "apr_2"],
            },
          }
        }
        if (method === "POST" && path === "/v1/agent/approvals/apr_1/ack") {
          return {
            json: {
              ok: true,
              turn_state: "waiting_for_agent",
              turnState: "waiting_for_agent",
              turn_deadline: 1_700_000_000_000,
              turnDeadline: 1_700_000_000_000,
              timeoutSeconds: 120,
            },
          }
        }
        if (method === "GET" && path === "/v1/agent/approvals/apr_1") {
          if (mode === "pending") {
            return {
              json: {
                id: "apr_1",
                gate: "github",
                status: "pending",
                turn_state: "replied",
                summary: "repo.delete acme/old",
                actions: [],
                createdAt: 0,
                deadline: 3_600_000,
                grant: null,
                url: "https://scro.test/approvals/apr_1",
                message: "still waiting for review",
              },
            }
          }
          return {
            json: {
              id: "apr_1",
              gate: "github",
              status: "pending",
              turn_state: "waiting_for_agent",
              question: "Is staging empty?",
              sessionPendingIds: ["apr_1", "apr_2"],
              summary: "repo.delete acme/old",
              actions: [],
              createdAt: 0,
              deadline: 3_600_000,
              grant: null,
              url: "https://scro.test/approvals/apr_1",
              message: "question pending",
            },
          }
        }
        if (method === "GET" && path === "/v1/agent/approvals/apr_2") {
          return {
            json: {
              id: "apr_2",
              gate: "github",
              status: "pending",
              turn_state: "waiting_for_person",
              summary: "pr.merge acme/web#12",
              actions: [],
              createdAt: 0,
              deadline: 3_600_000,
              grant: null,
              url: "https://scro.test/approvals/apr_2",
              message: "waiting",
            },
          }
        }
        if (method === "GET" && path === "/v1/agent/approvals") {
          return {
            json: {
              approvals: [
                {
                  id: "apr_1",
                  gate: "github",
                  status: "pending",
                  turn_state: "waiting_for_agent",
                  summary: "repo.delete acme/old",
                  actions: [],
                  createdAt: 0,
                  deadline: 3_600_000,
                  grant: null,
                  url: "https://scro.test/approvals/apr_1",
                  message: "answer the question",
                },
                {
                  id: "apr_2",
                  gate: "github",
                  status: "approved",
                  remainingApprovedSeconds: 420,
                  summary: "pr.merge acme/web#12",
                  actions: [],
                  createdAt: 0,
                  deadline: 900_000,
                  grant: null,
                  url: "https://scro.test/approvals/apr_2",
                  message: "re-run now",
                },
              ],
            },
          }
        }
        return { status: 404, json: { error: "not found" } }
      })
      try {
        // Exit 0 approved with retry instruction & siblings.
        mode = "approve"
        const approved = await execCli({ url: gate.url, machine }, "approval", "reply", "apr_1", "Empty fork from PR #412.")
        assert.strictEqual(approved.code, 0, approved.stderr)
        assert.include(approved.stdout, "Re-run the original command now")
        assert.include(approved.stdout, "apr_2 apr_3")
        const postBody = gate.seen.find((r) => r.method === "POST" && r.path.endsWith("/reply"))?.body
        assert.isTrue(typeof postBody === "object" && postBody !== null)
        if (typeof postBody === "object" && postBody !== null) {
          assert.isString(Reflect.get(postBody, "replyId"))
          assert.strictEqual(Reflect.get(postBody, "message"), "Empty fork from PR #412.")
        }

        // Exit 1 denied.
        mode = "deny"
        const denied = await execCli({ url: gate.url, machine }, "approval", "reply", "apr_1", "Because cleanup.")
        assert.strictEqual(denied.code, 1)
        assert.include(denied.stdout, "no deletes today")

        // Exit 2 still pending (with continuation command).
        mode = "pending"
        const pending = await execCli({ url: gate.url, machine }, "approval", "reply", "apr_1", "Still valid.", "--timeout", "0s")
        assert.strictEqual(pending.code, 2)
        assert.include(pending.stdout, "scro approval wait apr_1")

        // --no-wait exits 0 immediately even if still pending.
        const noWait = await execCli({ url: gate.url, machine }, "approval", "reply", "apr_1", "Async reply.", "--no-wait")
        assert.strictEqual(noWait.code, 0)

        // Exit 4 restart re-ask.
        mode = "restart"
        const restart = await execCli({ url: gate.url, machine }, "approval", "reply", "apr_1", "Checking.")
        assert.strictEqual(restart.code, 4)

        // Exit 5 follow-up question.
        mode = "question"
        const followup = await execCli({ url: gate.url, machine }, "approval", "reply", "apr_1", "Checking.")
        assert.strictEqual(followup.code, 5)
        assert.include(followup.stdout, "What branch?")

        // Ack preserves PR #394 fields in --json.
        mode = "ack"
        const ack = await execCli({ url: gate.url, machine }, "--json", "approval", "ack", "apr_1", "--timeout", "2m")
        assert.strictEqual(ack.code, 0)
        const ackJson = JSON.parse(ack.stdout)
        assert.strictEqual(Reflect.get(ackJson, "ok"), true)
        assert.strictEqual(Reflect.get(ackJson, "turnState"), "waiting_for_agent")
        assert.strictEqual(Reflect.get(ackJson, "turn_deadline"), 1_700_000_000_000)
        const ackReq = gate.seen.find((r) => r.path.endsWith("/ack"))
        assert.deepStrictEqual(ackReq?.body, { timeoutSeconds: 120 })

        // Ack clamps > 15m to 900s.
        const ackClamped = await execCli({ url: gate.url, machine }, "approval", "ack", "apr_1", "--timeout", "30m")
        assert.strictEqual(ackClamped.code, 0)
        assert.deepStrictEqual(gate.seen.filter((r) => r.path.endsWith("/ack")).at(-1)?.body, { timeoutSeconds: 900 })

        // Wait wakes immediately with exit 5 on question_pending.
        mode = "question"
        const waited = await execCli({ url: gate.url, machine }, "approval", "wait", "apr_1", "--timeout", "5s")
        assert.strictEqual(waited.code, 5)
        assert.include(waited.stdout, "Is staging empty?")
        assert.include(waited.stdout, "scro approval reply apr_1")
        assert.include(waited.stdout, "apr_2")

        // Multi-ID wait accepts multiple approval IDs and surfaces question_pending exit 5.
        const multiWait = await execCli({ url: gate.url, machine }, "approval", "wait", "apr_1", "apr_2", "--timeout", "5s")
        assert.strictEqual(multiWait.code, 5)
        assert.include(multiWait.stdout, "scro approval reply apr_1")

        // List prints turn_state and remainingApprovedSeconds, rendering "-" for TURN on decided rows.
        mode = "list"
        const listed = await execCli({ url: gate.url, machine }, "approval", "list")
        assert.strictEqual(listed.code, 0)
        assert.include(listed.stdout, "[waiting_for_agent]")
        assert.include(listed.stdout, "(420s left)")

        const listedTable = await execCli({ url: gate.url, machine }, "--table", "approval", "list")
        assert.strictEqual(listedTable.code, 0)
        assert.include(listedTable.stdout, "TURN")
        assert.include(listedTable.stdout, "waiting_for_agent")
        assert.include(listedTable.stdout, "approved (420s left)")
        const decidedRow = listedTable.stdout.split("\n").find((l) => l.startsWith("apr_2")) ?? ""
        assert.include(decidedRow, "  -  ")
      } finally {
        await gate.close()
      }
    })
  })

  it.effect("reconnects GET ?wait=60 across transient 503 outages after initial POST reply", () => {
    let calls = 0
    const layer = Layer.succeed(
      ScroClient,
      ScroClient.of({
        url: "https://scro.agent",
        call: <A>(method: "GET" | "POST", path: string, schema: Schema.Decoder<A>, options?: { readonly query?: Readonly<Record<string, string>> }) =>
          Effect.suspend(() => {
            calls += 1
            if (calls === 1) {
              assert.strictEqual(method, "POST")
              assert.strictEqual(path, "/v1/agent/approvals/apr_1/reply")
              assert.strictEqual(options?.query?.wait, "60")
              return Schema.decodeUnknownEffect(schema)({ id: "apr_1", status: "pending", turn_state: "replied" }).pipe(Effect.orDie)
            }
            if (calls === 2) {
              return Effect.fail(new ClientError({ message: "restarting", status: 503 }))
            }
            return Schema.decodeUnknownEffect(schema)({ id: "apr_1", status: "approved", retryNow: true }).pipe(Effect.orDie)
          }),
      }),
    )
    return Effect.gen(function* () {
      const fiber = yield* Effect.forkChild(replyToApproval({ id: "apr_1", message: "Safe to run.", wait: true, timeoutMillis: 120_000 }))
      for (let i = 0; i < 10 && fiber.pollUnsafe() === undefined; i++) {
        yield* TestClock.adjust(5_000)
      }
      const exit = yield* Fiber.await(fiber)
      assert.strictEqual(exit._tag, "Success")
      if (exit._tag === "Success") assert.strictEqual(approvalReplyExitCode(exit.value), 0)
      assert.strictEqual(calls, 3)
    }).pipe(Effect.provide(layer))
  })
})

describe("scro bundle reply, ack, and ?wait=60 long-poll", () => {
  it("supports bundle reply (exit 0 and 5), ack, and request --wait long-poll", async () => {
    await withTempDir(async (home) => {
      const bda1 = `bda_${"A".repeat(22)}`
      const bda2 = `bda_${"B".repeat(22)}`
      const bdp1 = `bdp_${"C".repeat(22)}`
      const machine = makeMachine(home)
      const gate = await startMockGate(({ method, path, query }) => {
        if (method === "POST" && path === `/v1/agent/bundles/activations/${bda1}/reply`) {
          return { json: { id: bda1, status: "active", turn_state: "replied" } }
        }
        if (method === "POST" && path === `/v1/agent/bundles/proposals/${bdp1}/ack`) {
          return { json: { status: "pending", turn_state: "waiting_for_agent", timeoutSeconds: 60 } }
        }
        if (method === "POST" && path === "/v1/agent/bundles/deploy/requests") {
          return { json: { id: bda2, url: `https://scro.test/bundles/${bda2}` } }
        }
        if (method === "GET" && path === `/v1/agent/bundles/activations/${bda2}`) {
          assert.isTrue(query.has("wait"))
          return {
            json: {
              id: bda2,
              status: "pending",
              turn_state: "waiting_for_agent",
              question: "Why secrets.write?",
            },
          }
        }
        return { status: 404, json: { error: "not found" } }
      })
      try {
        const rep = await execCli({ url: gate.url, machine }, "bundle", "reply", bda1, "Only needed for deploy.")
        assert.strictEqual(rep.code, 0, rep.stderr)
        assert.include(rep.stdout, `active bundle: ${bda1}`)

        const ack = await execCli({ url: gate.url, machine }, "bundle", "ack", bdp1, "--timeout", "1m")
        assert.strictEqual(ack.code, 0, ack.stderr)

        const req = await execCli({ url: gate.url, machine }, "bundle", "request", "deploy", "--wait", "--timeout", "5s")
        assert.strictEqual(req.code, 5)
        assert.include(req.stdout, "Why secrets.write?")
        assert.include(req.stdout, `scro bundle reply ${bda2}`)

        // Dedicated `scro bundle wait` wakes with exit 5 on question_pending.
        const waited = await execCli({ url: gate.url, machine }, "bundle", "wait", bda2, "--timeout", "5s")
        assert.strictEqual(waited.code, 5)
        assert.include(waited.stdout, "Why secrets.write?")
      } finally {
        await gate.close()
      }
    })
  })

  it.effect("exports bundleReplyExitCode and formatApprovalReplyOutcome consistently", () =>
    Effect.sync(() => {
      assert.strictEqual(bundleReplyExitCode("proposals", { status: "signed" }), 0)
      assert.strictEqual(bundleReplyExitCode("proposals", { status: "pending", turn_state: "waiting_for_agent" }), 5)
      assert.strictEqual(bundleReplyExitCode("proposals", { status: "rejected" }), 1)
      const lines = formatApprovalReplyOutcome("apr_x", {
        status: "pending",
        turn_state: "waiting_for_agent",
        question: "Confirm?",
        sessionPendingIds: ["apr_x", "apr_y"],
      })
      assert.include(lines.join("\n"), 'scro approval reply apr_x "<your plain-text answer>"')
      assert.include(lines.join("\n"), "apr_y")
    }),
  )
})

describe("proxy-refusal question_pending & MCP reply_to_approval", () => {
  it("surfaces question_pending (both shapes) with exact reply command and sanitized text", () => {
    const body = JSON.stringify({
      error: "question_pending",
      approval_id: "apr_abc123",
      question: "Why delete old-fork?\u0085\u202e",
    })
    const raw = Buffer.from(`HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`)
    const parsed = refusalIn(raw)
    assert.isString(parsed)
    assert.include(parsed ?? "", "question_pending (apr_abc123)")
    assert.include(parsed ?? "", "Why delete old-fork?")
    assert.notInclude(parsed ?? "", "\u202e")
    assert.include(parsed ?? "", 'scro approval reply apr_abc123 "<your plain-text answer>"')

    // PR #394 refusal shape with ID inside message + sessionPendingIds + bundle ID.
    const bundleRefusal = formatQuestionPendingRefusal(
      JSON.stringify({
        turn_state: "waiting_for_agent",
        message: "question pending on bda_ABCDEFGHIJKLMNOPQRSTUV",
        question: { text: "Why include secrets.write?" },
        sessionPendingIds: ["bda_ABCDEFGHIJKLMNOPQRSTUV", "apr_sib1"],
      }),
    )
    assert.include(bundleRefusal ?? "", 'scro bundle reply bda_ABCDEFGHIJKLMNOPQRSTUV "<your plain-text answer>"')
    assert.include(bundleRefusal ?? "", "apr_sib1")
    assert.isUndefined(formatQuestionPendingRefusal("scro: ordinary error"))
  })

  it.effect("MCP reply_to_approval and wait_for_approval invoke handlers and wake on waiting_for_agent", () => {
    const seen: Array<{ method: string; path: string; wait?: string | undefined }> = []
    const layer = Layer.succeed(
      ScroClient,
      ScroClient.of({
        url: "https://scro.agent",
        call: <A>(method: "GET" | "POST", path: string, schema: Schema.Decoder<A>, options?: { readonly query?: Readonly<Record<string, string>> }) =>
          Effect.suspend(() => {
            seen.push({ method, path, wait: options?.query?.wait })
            if (method === "POST") {
              return Schema.decodeUnknownEffect(schema)({
                id: "apr_m1",
                status: "approved",
                turn_state: "replied",
                retryNow: true,
              }).pipe(Effect.orDie)
            }
            return Schema.decodeUnknownEffect(schema)({
              id: "apr_m2",
              gate: "github",
              status: "pending",
              turn_state: "waiting_for_agent",
              question: "Is fork empty?",
              summary: "repo.delete acme/old",
              actions: [],
              createdAt: 0,
              deadline: 3_600_000,
              grant: null,
              url: "https://scro.test/approvals/apr_m2",
              message: "question pending",
            }).pipe(Effect.orDie)
          }),
      }),
    )
    return Effect.gen(function* () {
      const built = yield* ScroToolkit.pipe(Effect.provide(toolHandlers.pipe(Layer.provide(layer))))
      const replyStream = yield* built.handle("reply_to_approval", { id: "apr_m1", message: "Fork is empty." })
      const replyRes = yield* Stream.runLast(replyStream)
      assert.isTrue(Option.isSome(replyRes))
      if (Option.isSome(replyRes)) {
        assert.isFalse(replyRes.value.isFailure)
        const r = replyRes.value.result
        assert.strictEqual("status" in r ? r.status : undefined, "approved")
        assert.strictEqual("retryNow" in r ? r.retryNow : undefined, true)
      }
      const waitStream = yield* built.handle("wait_for_approval", { id: "apr_m2", timeout_seconds: 5 })
      const waitRes = yield* Stream.runLast(waitStream)
      assert.isTrue(Option.isSome(waitRes))
      if (Option.isSome(waitRes)) {
        assert.isFalse(waitRes.value.isFailure)
        const w = waitRes.value.result
        assert.strictEqual("turn_state" in w ? w.turn_state : undefined, "waiting_for_agent")
        assert.strictEqual("question" in w ? w.question : undefined, "Is fork empty?")
      }
      assert.strictEqual(seen[0]?.method, "POST")
      assert.strictEqual(seen[0]?.path, "/v1/agent/approvals/apr_m1/reply")
      assert.strictEqual(seen[0]?.wait, "60")
      assert.strictEqual(seen[1]?.method, "GET")
      assert.strictEqual(seen[1]?.path, "/v1/agent/approvals/apr_m2")
    })
  })
})

describe("forwarder request-context plumbing & run.ts env preservation", () => {
  it("parses ~<suffix> without +label across all URL helpers", () => {
    const fwRoot = "http://box1~ctx_abc123:scrofw_rootsecret@localhost:47200"
    const fwSess = "http://box1~ctx_abc123:scrofw_s_sesssecret@localhost:47200"
    const direct = "https://box1~h=0,r=45000,n=ntk_abc:scro_tok@proxy.example.com:8080"
    assert.isTrue(isForwarderUrl(fwRoot))
    assert.isTrue(isForwarderUrl(fwSess))
    assert.isTrue(isForwarderSessionUrl(fwSess))
    assert.isFalse(isForwarderSessionUrl(fwRoot))
    assert.isTrue(isCapabilityTokenUrl(direct))
    assert.strictEqual(proxyAgentId(fwRoot), "box1")
    assert.strictEqual(proxyAgentId(fwSess), "box1")
    assert.strictEqual(proxyAgentId(direct), "box1")
    assert.strictEqual(parseForwarderProxyUrl(fwSess)?.agentId, "box1")
    assert.strictEqual(parseForwarderProxyUrl(fwSess)?.isSession, true)
    assert.strictEqual(stripUsernameSuffixFromProxyUrl(fwSess), "http://box1:scrofw_s_sesssecret@localhost:47200")
  })

  it("stores standing defaults via control API (no root cli.json), isolates per-principal eviction, and encodes non-key-bound timers", async () => {
    await withTempDir(async (dir) => {
      const storeDir = join(dir, "store")
      mkdirSync(storeDir, { recursive: true })

      const seenConnectHeaders: Array<Record<string, string>> = []
      const upstreamCa = testProxyCA(["IP:127.0.0.1"])
      const leaf = upstreamCa.leaves[0]
      if (leaf === undefined) throw new Error("missing test CA leaf")
      const upstream = createTlsServer({ key: leaf.key, cert: leaf.cert }, (sock) => {
        let buf = ""
        sock.on("data", (chunk: Buffer) => {
          buf += chunk.toString("latin1")
          const end = buf.indexOf("\r\n\r\n")
          if (end < 0) return
          const headers: Record<string, string> = {}
          for (const line of buf.slice(0, end).split("\r\n").slice(1)) {
            const idx = line.indexOf(":")
            if (idx > 0) headers[line.slice(0, idx).toLowerCase().trim()] = line.slice(idx + 1).trim()
          }
          seenConnectHeaders.push(headers)
          sock.write("HTTP/1.1 200 Connection Established\r\n\r\n")
          sock.end()
        })
      })
      await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve))
      const upstreamAddr = upstream.address()
      if (upstreamAddr === null || typeof upstreamAddr === "string") throw new Error("upstream failed")

      const secret = "scrofw_testsecret_0123456789abcdef"
      const otherSecret = "scrofw_othersecret_0123456789abcde"
      writeFileSync(
        join(storeDir, "box1.json"),
        JSON.stringify({
          agent_id: "box1",
          user: "tester",
          proxy_host: "127.0.0.1",
          proxy_port: upstreamAddr.port,
          token: "scro_upstream_token",
          ca_pem: upstreamCa.pem,
          secret_sha256: hashForwarderSecret(secret),
        }),
        { mode: 0o600 },
      )
      writeFileSync(
        join(storeDir, "box2.json"),
        JSON.stringify({
          agent_id: "box2",
          user: "tester",
          proxy_host: "127.0.0.1",
          proxy_port: upstreamAddr.port,
          token: "scro_upstream_token_2",
          ca_pem: upstreamCa.pem,
          secret_sha256: hashForwarderSecret(otherSecret),
        }),
        { mode: 0o600 },
      )

      const fw = await startForwarderServer({
        port: 0,
        storeDir,
        ipv4Only: true,
        lookupPeerUid: async () => undefined,
        resolveUserUid: async () => process.geteuid?.(),
      })
      try {
        const endpoint = { host: "127.0.0.1", port: fw.port, agentId: "box1", secret, isSession: false }
        const otherEndpoint = { host: "127.0.0.1", port: fw.port, agentId: "box2", secret: otherSecret, isSession: false }

        const created = await registerForwarderRequestContext(endpoint, {
          hold_millis: 0,
          reply_timeout_millis: 45_000,
          agent_note: "Deleting old fork",
        })
        assert.match(created.ctxId, /^ctx_/)

        // Standing defaults registered via control API (no root cli.json read).
        await setForwarderStandingDefaults(endpoint, { hold_millis: 12_000, reply_timeout_millis: 30_000 })

        // Flood 70 contexts from box2 — must NEVER evict box1's ctxId.
        for (let i = 0; i < 70; i += 1) {
          await registerForwarderRequestContext(otherEndpoint, { hold_millis: i })
        }

        const sendConnect = (user: string, pass: string): Promise<string> =>
          new Promise((resolve, reject) => {
            const req = httpRequest({
              host: "127.0.0.1",
              port: fw.port,
              method: "CONNECT",
              path: "api.github.com:443",
              headers: {
                Host: "api.github.com:443",
                "Proxy-Authorization": `Basic ${Buffer.from(`${user}:${pass}`).toString("base64")}`,
              },
            })
            req.on("connect", (res) => resolve(`${res.statusCode}`))
            req.on("response", (res) => resolve(`${res.statusCode}`))
            req.on("error", reject)
            req.end()
          })

        // 1. box1's ctxId survived box2's flood; non-key-bound forwarder encodes ~h=0,r=45000 in upstream auth.
        const okStatus = await sendConnect(`box1+ios~${created.ctxId}`, secret)
        assert.strictEqual(okStatus, "200")
        const decodedUpstreamAuth = Buffer.from(
          (seenConnectHeaders.at(-1)?.["proxy-authorization"] ?? "").replace(/^Basic\s+/i, ""),
          "base64",
        ).toString("utf8")
        assert.strictEqual(decodedUpstreamAuth, "box1+ios~h=0,r=45000:scro_upstream_token")

        // 2. Another agent presenting box1's ctxId fails closed with 403.
        const crossStatus = await sendConnect(`box2~${created.ctxId}`, otherSecret)
        assert.strictEqual(crossStatus, "403")

        // 3. No ~ctxId applies standing defaults registered via control API.
        const defStatus = await sendConnect("box1", secret)
        assert.strictEqual(defStatus, "200")
        const defAuth = Buffer.from(
          (seenConnectHeaders.at(-1)?.["proxy-authorization"] ?? "").replace(/^Basic\s+/i, ""),
          "base64",
        ).toString("utf8")
        assert.strictEqual(defAuth, "box1~h=12000,r=30000:scro_upstream_token")

        // 4. Reject control characters in /_scro/v1/request-context.
        let rejectedCtrl = false
        try {
          await registerForwarderRequestContext(endpoint, { agent_note: "bad\u007fnote" })
        } catch {
          rejectedCtrl = true
        }
        assert.isTrue(rejectedCtrl)

        // URL helpers preserve +label and ~ctx.
        assert.strictEqual(
          applyUsernameSuffixToProxyUrl("http://box1+ios:scrofw_x@localhost:8080", "ctx_123"),
          "http://box1+ios~ctx_123:scrofw_x@localhost:8080",
        )
        assert.strictEqual(
          applyLabelToProxyUrl("http://box1+old~ctx_123:scrofw_x@localhost:8080", "new"),
          "http://box1+new~ctx_123:scrofw_x@localhost:8080",
        )
        assert.strictEqual(parseForwarderProxyUrl("http://box1+new~ctx_123:scrofw_x@localhost:8080")?.agentId, "box1")
        assert.strictEqual(
          encodeDirectRequestOptionsSuffix({ holdMillis: 0, replyTimeoutMillis: 45_000, noteToken: "ntk_abc" }),
          "h=0,r=45000,n=ntk_abc",
        )
        let badTokenFailed = false
        try {
          encodeDirectRequestOptionsSuffix({ noteToken: "evil@host" })
        } catch {
          badTokenFailed = true
        }
        assert.isTrue(badTokenFailed)
      } finally {
        await fw.close()
        await new Promise<void>((resolve) => upstream.close(() => resolve()))
      }
    })
  })

  it("preserves parent SCRO_* timeout/note env vars across env-file load, stages direct note token, and exits 2 on bad --note", async () => {
    await withTempDir(async (home) => {
      const scroDir = join(home, ".config", "scro")
      mkdirSync(scroDir, { recursive: true, mode: 0o700 })
      const ca = testProxyCA(["IP:127.0.0.1,DNS:scro.agent"])
      const leaf = ca.leaves[0]
      if (leaf === undefined) throw new Error("missing test CA leaf")
      writeFileSync(join(scroDir, "ca.pem"), ca.pem, { mode: 0o600 })

      let stagedBody: unknown
      const mockProxy = createTlsServer({ key: leaf.key, cert: leaf.cert }, (outer) => {
        let buf = ""
        outer.on("data", (chunk: Buffer) => {
          buf += chunk.toString("latin1")
          if (!buf.includes("\r\n\r\n")) return
          if (buf.startsWith("CONNECT ")) {
            outer.removeAllListeners("data")
            outer.write("HTTP/1.1 200 Connection Established\r\n\r\n")
            const tlsSock = new TLSSocket(outer, { isServer: true, key: leaf.key, cert: leaf.cert })
            tlsSock.on("error", () => undefined)
            let reqBuf = ""
            tlsSock.on("data", (d: Buffer) => {
              reqBuf += d.toString("utf8")
              const split = reqBuf.indexOf("\r\n\r\n")
              if (split < 0) return
              const clMatch = /content-length:\s*(\d+)/i.exec(reqBuf.slice(0, split))
              const cl = clMatch?.[1] === undefined ? 0 : Number(clMatch[1])
              const body = reqBuf.slice(split + 4)
              if (body.length < cl) return
              stagedBody = JSON.parse(body.slice(0, cl))
              assert.include(reqBuf.slice(0, split), "nonce=")
              const resp = JSON.stringify({ token: "ntk_staged123" })
              tlsSock.write(`HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n${Buffer.byteLength(resp).toString(16)}\r\n${resp}\r\n0\r\n\r\n`)
              tlsSock.end()
            })
          }
        })
      })
      await new Promise<void>((resolve) => mockProxy.listen(0, "127.0.0.1", resolve))
      const proxyAddr = mockProxy.address()
      if (proxyAddr === null || typeof proxyAddr === "string") throw new Error("mock proxy failed")

      const envFile = join(scroDir, "env")
      writeFileSync(
        envFile,
        [
          `export HTTPS_PROXY=https://box1:scro_dummy@127.0.0.1:${proxyAddr.port}`,
          "export SCRO_NOTE=from-env-file",
          "export SCRO_HOLD_TIMEOUT=90s",
          "export SCRO_REPLY_TIMEOUT=5m",
          "export SCRO_WAIT_TIMEOUT=30s",
        ].join("\n") + "\n",
        { mode: 0o600 },
      )
      try {
        // Pre-check that invalid --note exits 2 immediately.
        const machineBad = makeMachine(home)
        const badNote = await execCli(
          { url: "http://127.0.0.1:9", machine: machineBad, keys: scriptedKeys({ isTTY: false }).layer },
          "run",
          "--note",
          "bad https://evil.example/x",
          "--",
          "true",
        )
        assert.strictEqual(badNote.code, 2, badNote.stderr)

        const selfStub = join(home, "scro-stub")
        writeFileSync(selfStub, "#!/bin/sh\nexit 0\n", { mode: 0o755 })
        const machine = makeMachine(home, {
          SCRO_NOTE: "outer note",
          SCRO_HOLD_TIMEOUT: "0s",
          SCRO_REPLY_TIMEOUT: "15s",
          SCRO_WAIT_TIMEOUT: "10m",
        })
        const selfLayer = Layer.succeed(SelfCommand, SelfCommand.of({ argv: [selfStub] }))
        const outFile = join(home, "captured.json")
        const res = await Effect.runPromise(
          Effect.gen(function* () {
            const { runWithEnvFile } = yield* Effect.promise(() => import("./run"))
            return yield* runWithEnvFile([
              process.execPath,
              "-e",
              `require("node:fs").writeFileSync(${JSON.stringify(outFile)}, JSON.stringify({ note: process.env.SCRO_NOTE, hold: process.env.SCRO_HOLD_TIMEOUT, reply: process.env.SCRO_REPLY_TIMEOUT, wait: process.env.SCRO_WAIT_TIMEOUT, proxy: process.env.HTTPS_PROXY }))`,
            ])
          }).pipe(Effect.provide(machine), Effect.provide(selfLayer)),
        )
        assert.deepStrictEqual(res, { _tag: "Exited", code: 0 })
        assert.deepStrictEqual(stagedBody, { note: "outer note" })
        const captured = JSON.parse(readFileSync(outFile, "utf8"))
        assert.strictEqual(Reflect.get(captured, "note"), "outer note")
        assert.strictEqual(Reflect.get(captured, "hold"), "0s")
        assert.strictEqual(Reflect.get(captured, "reply"), "15s")
        assert.strictEqual(Reflect.get(captured, "wait"), "10m")
        assert.include(String(Reflect.get(captured, "proxy")), "box1~h=0,r=15000,n=ntk_staged123:scro_dummy@")
        const decoded = Schema.decodeUnknownSync(CommsApprovals)({ approvals: [] })
        assert.deepStrictEqual(decoded.approvals, [])
        assert.isFunction(waitForApprovalComms)
        assert.isFunction(waitForBundleComms)
        assert.isFunction(formatApprovals)
        assert.isFunction(formatApprovalsTable)
        assert.strictEqual(spawnSync("/bin/sh", ["-n", envFile]).status, 0)
      } finally {
        await new Promise<void>((resolve) => mockProxy.close(() => resolve()))
      }
    })
  })

  it.effect("waitForApprovalComms uses shared outage reporting text", () =>
    Effect.gen(function* () {
      let calls = 0
      const said: string[] = []
      const clientLayer = Layer.succeed(
        ScroClient,
        ScroClient.of({
          url: "https://scro.agent",
          call: <A>(_method: "GET" | "POST", _path: string, schema: Schema.Decoder<A>) =>
            Effect.suspend(() => {
              calls += 1
              if (calls === 1) {
                return Effect.fail(new ClientError({ status: 503, message: "scro: the proxy process is restarting" }))
              }
              if (calls === 2) {
                return Effect.fail(new ClientError({ status: 503, message: "scro: still restarting" }))
              }
              return Schema.decodeUnknownEffect(schema)({
                id: "apr_restart1",
                gate: "github",
                status: "expired",
                expiredBy: "restart",
                summary: "merge PR",
                actions: [],
                createdAt: 0,
                deadline: 3_600_000,
                grant: null,
                url: "https://scro.test/approvals/apr_restart1",
                message: "expired: scro restarted before the person decided",
              }).pipe(Effect.orDie)
            }),
        }),
      )
      const fiber = yield* Effect.forkChild(
        waitForApprovalComms("apr_restart1", 60_000, (line) =>
          Effect.sync(() => {
            said.push(line)
          }),
        ).pipe(Effect.provide(clientLayer)),
      )
      yield* Effect.yieldNow
      yield* TestClock.adjust("5 seconds")
      yield* Effect.yieldNow
      yield* TestClock.adjust("5 seconds")
      const res = yield* Fiber.join(fiber)
      assert.strictEqual(res.expiredBy, "restart")
      assert.strictEqual(said.length, 1)
      assert.include(said[0] ?? "", "scro vault wait waits for it")
    }),
  )
})
