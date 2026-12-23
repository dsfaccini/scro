import { createHash } from "node:crypto"
import { PassThrough } from "node:stream"
import { Effect, Schema } from "effect"
import { assert, describe, expect, it } from "vitest"
import { validatePgTargetManifestText } from "../pg/target"
import { runRemoteMcpBridge, validatePgTargetUrl } from "./remote-bridge"
import { buildWrappedChildEnv } from "./wrap"

const collectLines = async (
  url: string,
  frames: ReadonlyArray<string>,
  deps: Parameters<typeof runRemoteMcpBridge>[0]["deps"],
) => {
  const stdin = new PassThrough()
  const stdout = new PassThrough()
  let rawOut = ""
  stdout.setEncoding("utf8")
  stdout.on("data", (chunk: string) => {
    rawOut += chunk
  })
  const done = runRemoteMcpBridge({
    url,
    proxyUrl: new URL("http://127.0.0.1:1"),
    home: "/tmp/nonexistent",
    stdin,
    stdout,
    ...(deps === undefined ? {} : { deps }),
  })
  for (const frame of frames) {
    stdin.write(`${frame}\n`)
  }
  stdin.end()
  const code = await done
  assert.strictEqual(code, 0)
  return rawOut
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((line) => line)
}

describe("buildWrappedChildEnv PostgreSQL credential scrubbing", () => {
  it("strips ambient PG* and DB URL secrets while keeping scro- placeholders", () => {
    const out = buildWrappedChildEnv(
      {
        PGPASSWORD: "real-secret-password",
        PGPASSFILE: "/home/user/.pgpass",
        PGSERVICEFILE: "/home/user/.pg_service.conf",
        DATABASE_URL: "postgres://user:secret@db.internal/app",
        POSTGRES_URL: "postgres://scro-placeholder@localhost/app",
        PATH: "/usr/bin",
      },
      "/tmp/scro-test-home",
    )
    assert.isUndefined(out["PGPASSWORD"])
    assert.isUndefined(out["PGPASSFILE"])
    assert.isUndefined(out["PGSERVICEFILE"])
    assert.isUndefined(out["DATABASE_URL"])
    assert.strictEqual(out["POSTGRES_URL"], "postgres://scro-placeholder@localhost/app")
    assert.strictEqual(out["PATH"], "/usr/bin")
  })
})

describe("remote MCP bridge host guard and SEP-2848 tasks/get replay", () => {
  it("strictly permits only https://pg.scro.agent/mcp/<target_id>", () => {
    const ok = validatePgTargetUrl("https://pg.scro.agent/mcp/jobs-prod")
    assert.strictEqual(ok.pathname, "/mcp/jobs-prod")
    for (const bad of [
      "http://pg.scro.agent/mcp/jobs-prod",
      "https://evil.example/mcp/jobs-prod",
      "https://pg.scro.agent:8443/mcp/jobs-prod",
      "https://pg.scro.agent/mcp/",
      "https://pg.scro.agent/mcp/a",
      "https://pg.scro.agent/mcp/jobs-prod/extra",
      "https://pg.scro.agent/mcp/jobs-prod?foo=bar",
      "https://user:pass@pg.scro.agent/mcp/jobs-prod",
    ]) {
      assert.throws(() => validatePgTargetUrl(bad), /^scro mcp wrap --url/, bad)
    }
  })

  it("defers pending approvals into tasks/get and replays once approved", async () => {
    let callCount = 0
    let pollCount = 0
    const lines = await collectLines(
      "https://pg.scro.agent/mcp/jobs-prod",
      [
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-11-25",
            capabilities: {
              "io.modelcontextprotocol/tasks": {},
              "io.modelcontextprotocol/actionable-denials": {},
            },
            clientInfo: { name: "test", version: "1.0" },
          },
        }),
        JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "job_retry", arguments: { job_id: 742, expected_revision: 2 } },
        }),
        JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tasks/get",
          params: { taskId: "apr_test_1" },
        }),
        JSON.stringify({
          jsonrpc: "2.0",
          id: 4,
          method: "tasks/get",
          params: { taskId: "apr_test_1" },
        }),
      ],
      {
        postTarget: async (_url, body) => {
          if (body.includes('"initialize"')) {
            return {
              status: 200,
              headers: {},
              body: JSON.stringify({ jsonrpc: "2.0", id: 1, result: { protocolVersion: "2025-11-25" } }),
            }
          }
          callCount++
          if (callCount === 1) {
            return {
              status: 200,
              headers: {
                "scro-approval-id": "apr_test_1",
                "scro-approval-url": "https://gate.example/approvals/apr_test_1",
              },
              body: JSON.stringify({
                jsonrpc: "2.0",
                id: 2,
                result: { isError: true, content: [{ type: "text", text: "pending" }] },
              }),
            }
          }
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({
              jsonrpc: "2.0",
              id: 2,
              result: {
                isError: false,
                structuredContent: { new_attempt: 3, new_revision: 3 },
                content: [{ type: "text", text: '{"new_attempt":3,"new_revision":3}' }],
              },
            }),
          }
        },
        getApprovalStatus: async () => {
          pollCount++
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({ status: pollCount === 1 ? "pending" : "approved" }),
          }
        },
      },
    )

    assert.strictEqual(lines.length, 4)
    const TaskStatus = Schema.fromJsonString(
      Schema.Struct({ result: Schema.Struct({ status: Schema.String }) }),
    )
    const line1 = lines[1]
    const line2 = lines[2]
    const line3 = lines[3]
    if (line1 === undefined || line2 === undefined || line3 === undefined) {
      throw new Error(`expected 4 output lines, got ${lines.length}`)
    }
    const deferred = Schema.decodeUnknownSync(TaskStatus)(line1)
    assert.strictEqual(deferred.result.status, "working")
    const working = Schema.decodeUnknownSync(TaskStatus)(line2)
    assert.strictEqual(working.result.status, "working")
    const completed = Schema.decodeUnknownSync(TaskStatus)(line3)
    assert.strictEqual(completed.result.status, "completed")
    assert.strictEqual(callCount, 2)

    // Denied approval returns completed error task without replaying tools/call.
    let deniedCalls = 0
    const deniedLines = await collectLines(
      "https://pg.scro.agent/mcp/jobs-prod",
      [
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-11-25",
            capabilities: {
              "io.modelcontextprotocol/tasks": {},
              "io.modelcontextprotocol/actionable-denials": {},
            },
            clientInfo: { name: "test", version: "1.0" },
          },
        }),
        JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "job_retry", arguments: { job_id: 742, expected_revision: 2 } },
        }),
        JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tasks/get",
          params: { taskId: "apr_denied_1" },
        }),
      ],
      {
        postTarget: async (_url, body) => {
          if (body.includes('"initialize"')) {
            return {
              status: 200,
              headers: {},
              body: JSON.stringify({ jsonrpc: "2.0", id: 1, result: { protocolVersion: "2025-11-25" } }),
            }
          }
          deniedCalls++
          return {
            status: 200,
            headers: {
              "scro-approval-id": "apr_denied_1",
              "scro-approval-url": "https://gate.example/approvals/apr_denied_1",
            },
            body: JSON.stringify({ jsonrpc: "2.0", id: 2, result: { isError: true, content: [{ type: "text", text: "pending" }] } }),
          }
        },
        getApprovalStatus: async () => ({
          status: 200,
          headers: {},
          body: JSON.stringify({ status: "denied", message: "denied by person" }),
        }),
      },
    )
    const DeniedResult = Schema.fromJsonString(
      Schema.Struct({ result: Schema.Struct({ status: Schema.String, isError: Schema.Boolean }) }),
    )
    const deniedLine = deniedLines[2]
    if (deniedLine === undefined) {
      throw new Error(`expected 3 output lines, got ${deniedLines.length}`)
    }
    const deniedDone = Schema.decodeUnknownSync(DeniedResult)(deniedLine)
    assert.strictEqual(deniedDone.result.status, "completed")
    assert.strictEqual(deniedDone.result.isError, true)
    assert.strictEqual(deniedCalls, 1)
  })

  it("deduplicates concurrent tasks/get replays and rejects oversized newline-less stdin", async () => {
    const stdin = new PassThrough()
    const stdout = new PassThrough()
    let rawOut = ""
    stdout.setEncoding("utf8")
    stdout.on("data", (chunk: string) => {
      rawOut += chunk
    })
    let pollCalls = 0
    let replayCalls = 0
    const done = runRemoteMcpBridge({
      url: "https://pg.scro.agent/mcp/jobs-prod",
      proxyUrl: new URL("http://127.0.0.1:1"),
      home: "/tmp/nonexistent",
      stdin,
      stdout,
      deps: {
        postTarget: async (_url, body) => {
          if (body.includes('"initialize"')) {
            return { status: 200, headers: {}, body: JSON.stringify({ jsonrpc: "2.0", id: 1, result: { protocolVersion: "2025-11-25" } }) }
          }
          replayCalls++
          if (replayCalls === 1) {
            return {
              status: 200,
              headers: {
                "scro-approval-id": "apr_dup_1",
                "scro-approval-url": "https://gate.example/approvals/apr_dup_1",
              },
              body: JSON.stringify({ jsonrpc: "2.0", id: 2, result: { isError: true, content: [{ type: "text", text: "pending" }] } }),
            }
          }
          await new Promise((r) => setTimeout(r, 25))
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({ jsonrpc: "2.0", id: 2, result: { isError: false, content: [{ type: "text", text: "ok" }] } }),
          }
        },
        getApprovalStatus: async () => {
          pollCalls++
          await new Promise((r) => setTimeout(r, 25))
          return { status: 200, headers: {}, body: JSON.stringify({ status: "approved" }) }
        },
      },
    })
    stdin.write(`${JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-11-25",
        capabilities: { "io.modelcontextprotocol/tasks": {}, "io.modelcontextprotocol/actionable-denials": {} },
        clientInfo: { name: "test", version: "1.0" },
      },
    })}\n`)
    stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "job_retry", arguments: {} } })}\n`)
    stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tasks/get", params: { taskId: "apr_dup_1" } })}\n`)
    stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tasks/get", params: { taskId: "apr_dup_1" } })}\n`)
    stdin.write("x".repeat(140_000))
    stdin.end()
    await done
    assert.strictEqual(pollCalls, 1)
    assert.strictEqual(replayCalls, 2)
    assert.include(rawOut, "request exceeds 64 KiB limit")
  })
})

describe("scro pg target put local manifest validation", () => {
  const caPem = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"
  const caSha = createHash("sha256").update(caPem, "utf8").digest("hex")
  const validManifest = {
    schema: "pg.target.v1",
    target_id: "jobs-prod",
    target_revision: 1,
    environment: "production",
    endpoint: { host: "198.51.100.10", port: 5432, database: "appdb", allow_private_endpoint: false },
    tls: { mode: "verify-full", server_name: "db.example", ca_pem: caPem, ca_sha256: caSha },
    auth: { method: "scram-sha-256", channel_binding: "require" },
    principals: {
      read_credential_id: "pg-read",
      read_db_user: "scro_reader",
      exec_credential_id: "pg-exec",
      exec_db_user: "scro_exec",
    },
    tenant_by_agent: { laptop: { tenant_id: "acme", display_name: "Acme" } },
    operations: [
      {
        operation_id: "job.status",
        mcp_tool_name: "job_status",
        kind: "read",
        description: "Read status",
        sql_revision: "2026-12-22.1",
        target_object: {
          kind: "view",
          schema: "app_scro",
          name: "v_status",
          expected_owner: "app_owner",
          expected_object_sha256: "a".repeat(64),
        },
        sql_template: "SELECT job_id FROM app_scro.v_status WHERE tenant_id = $1",
        param_order: ["$tenant_id"],
        input_schema: { fields: [] },
        output_schema: { cardinality: "zero_or_one", columns: [{ name: "job_id", type: "int64" }] },
        limits: { max_rows: 1, max_bytes: 1024, timeout_ms: 2000 },
      },
    ],
  }

  it("rejects duplicate keys, matching principals, and bad ca_sha256", async () => {
    const ok = await Effect.runPromise(validatePgTargetManifestText(JSON.stringify(validManifest)))
    assert.strictEqual(ok.target_id, "jobs-prod")

    await expect(
      Effect.runPromise(validatePgTargetManifestText('{"schema":"pg.target.v1","schema":"pg.target.v1"}')),
    ).rejects.toThrow(/duplicate/)

    const sameCred = {
      ...validManifest,
      principals: { ...validManifest.principals, exec_credential_id: "pg-read" },
    }
    await expect(
      Effect.runPromise(validatePgTargetManifestText(JSON.stringify(sameCred))),
    ).rejects.toThrow(/exec_credential_id/)

    const sameUser = {
      ...validManifest,
      principals: { ...validManifest.principals, exec_db_user: "scro_reader" },
    }
    await expect(
      Effect.runPromise(validatePgTargetManifestText(JSON.stringify(sameUser))),
    ).rejects.toThrow(/exec_db_user/)

    const badSha = {
      ...validManifest,
      tls: { ...validManifest.tls, ca_sha256: "0".repeat(64) },
    }
    await expect(
      Effect.runPromise(validatePgTargetManifestText(JSON.stringify(badSha))),
    ).rejects.toThrow(/ca_sha256 mismatch/)

    const boundedList = {
      ...validManifest,
      operations: [
        {
          ...validManifest.operations[0],
          output_schema: { cardinality: "bounded_list", columns: [{ name: "job_id", type: "int64" }] },
        },
      ],
    }
    const okList = await Effect.runPromise(validatePgTargetManifestText(JSON.stringify(boundedList)))
    assert.strictEqual(okList.operations[0]?.output_schema.cardinality, "bounded_list")

    const badCard = {
      ...validManifest,
      operations: [
        {
          ...validManifest.operations[0],
          output_schema: { cardinality: "many", columns: [{ name: "job_id", type: "int64" }] },
        },
      ],
    }
    await expect(
      Effect.runPromise(validatePgTargetManifestText(JSON.stringify(badCard))),
    ).rejects.toThrow(/invalid pg\.target\.v1/)

    const badPrefer = {
      ...validManifest,
      auth: { method: "scram-sha-256", channel_binding: "prefer" },
    }
    await expect(
      Effect.runPromise(validatePgTargetManifestText(JSON.stringify(badPrefer))),
    ).rejects.toThrow(/invalid pg\.target\.v1/)
  })
})
