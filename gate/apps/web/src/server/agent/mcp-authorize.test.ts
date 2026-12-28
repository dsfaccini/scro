import { assert, describe, it } from "@effect/vitest"
import { agentPaths } from "@scro/core/github"
import { McpAgentAuthorizeResponse } from "@scro/core/mcp"
import { Effect } from "effect"
import { SqlClient } from "effect/sql"
import { TestAgent } from "../../../test/agent"
import { decode, newAuthenticator, setUp, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { AgentBlocks } from "../approvals/agent-blocks"
import { stdioCredentialId } from "./mcp-authorize"

describe("POST /v1/agent/mcp/authorize", () => {
  it("normalizes stdio server names to valid non-colliding CredentialIds matching Go", () => {
    assert.strictEqual(stdioCredentialId("fs"), "stdio-fs")
    assert.strictEqual(stdioCredentialId("foo."), "stdio-foo-0bda519d")
    assert.strictEqual(stdioCredentialId("foo_"), "stdio-foo-f4064b31")
    assert.strictEqual(stdioCredentialId("_foo_"), "stdio-foo-307067d9")
    assert.strictEqual(stdioCredentialId("My Server/Prod"), "stdio-my-server-prod-1ddf77c6")
    const c = stdioCredentialId("my server prod")
    assert.match(c, /^[a-z0-9][a-z0-9._-]{0,63}$/)
    assert.notStrictEqual(stdioCredentialId("My Server/Prod"), c)
  })

  it.effect("allows tools/list and refuses batch arrays fail-closed through the mcp gate", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      assert.strictEqual((yield* setUp(browser, newAuthenticator())).status, 200)
      const laptop = new TestAgent("laptop")

      const listReply = yield* laptop.post(agentPaths.mcpAuthorize, {
        serverName: "local-fs",
        rawJsonRpcBody: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      })
      assert.strictEqual(listReply.status, 200, JSON.stringify(listReply.body))
      const listDecoded = yield* decode(McpAgentAuthorizeResponse)(listReply)
      assert.strictEqual(listDecoded.decision, "allow")
      const [row] = yield* (yield* SqlClient.SqlClient)`SELECT json_array_length(data, '$.actionNames') AS names FROM audit WHERE kind = 'decision'`
      assert.deepStrictEqual({ ...row }, { names: 1 }, "the decision record names its action, which telemetry counts")

      const batchReply = yield* laptop.post(agentPaths.mcpAuthorize, {
        serverName: "local-fs",
        rawJsonRpcBody: JSON.stringify([{ jsonrpc: "2.0", id: 1, method: "tools/list" }]),
      })
      assert.strictEqual(batchReply.status, 200)
      const batchDecoded = yield* decode(McpAgentAuthorizeResponse)(batchReply)
      assert.strictEqual(batchDecoded.decision, "deny")
      if (batchDecoded.decision === "deny") {
        assert.include(batchDecoded.jsonRpcResponse, "batch")
      }
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("rejects unauthorized remote credentialId claims", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      assert.strictEqual((yield* setUp(browser, newAuthenticator())).status, 200)
      const laptop = new TestAgent("laptop", "mcp:my-own-cred")

      const res = yield* laptop.post(agentPaths.mcpAuthorize, {
        serverName: "local-fs",
        credentialId: "other-mcp-cred",
        rawJsonRpcBody: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      })
      assert.strictEqual(res.status, 403)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("denies requests when the machine or instance is blocked before or during authorize", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      assert.strictEqual((yield* setUp(browser, newAuthenticator())).status, 200)
      const blocks = yield* AgentBlocks
      const laptop = new TestAgent("laptop")
      const until = Date.now() + 3_600_000

      // Machine block before authorize.
      yield* blocks.replace([{ agentId: "laptop", instanceId: null, until }], Date.now())
      const preRes = yield* laptop.post(agentPaths.mcpAuthorize, {
        serverName: "local-fs",
        rawJsonRpcBody: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/list" }),
      })
      assert.strictEqual(preRes.status, 200)
      const preDecoded = yield* decode(McpAgentAuthorizeResponse)(preRes)
      assert.strictEqual(preDecoded.decision, "deny")
      if (preDecoded.decision === "deny") {
        assert.include(preDecoded.jsonRpcResponse, "blocked your requests until")
        assert.include(preDecoded.jsonRpcResponse, new Date(until).toISOString())
      }

      // Instance block.
      const inst = new TestAgent("laptop", undefined, "run-123")
      yield* blocks.replace([{ agentId: "laptop", instanceId: "run-123", until }], Date.now())
      const instRes = yield* inst.post(agentPaths.mcpAuthorize, {
        serverName: "local-fs",
        rawJsonRpcBody: JSON.stringify({ jsonrpc: "2.0", id: 10, method: "tools/list" }),
      })
      assert.strictEqual(instRes.status, 200)
      const instDecoded = yield* decode(McpAgentAuthorizeResponse)(instRes)
      assert.strictEqual(instDecoded.decision, "deny")
      if (instDecoded.decision === "deny") {
        assert.include(instDecoded.jsonRpcResponse, "blocked your requests until")
      }
      // Unblocked instance on same machine still succeeds.
      const otherInst = new TestAgent("laptop", undefined, "run-456")
      const okRes = yield* otherInst.post(agentPaths.mcpAuthorize, {
        serverName: "local-fs",
        rawJsonRpcBody: JSON.stringify({ jsonrpc: "2.0", id: 11, method: "tools/list" }),
      })
      assert.strictEqual(okRes.status, 200)
      assert.strictEqual((yield* decode(McpAgentAuthorizeResponse)(okRes)).decision, "allow")

      // Block added mid-call (while tools/list evaluates) still prevents allow.
      yield* blocks.replace([], Date.now())
      const origBlockedUntil = blocks.blockedUntil
      let checks = 0
      const saved = { blockedUntil: origBlockedUntil }
      Object.assign(blocks, {
        blockedUntil: (id: string, now: number) =>
          Effect.gen(function* () {
            checks++
            if (checks >= 2) {
              yield* blocks.replace([{ agentId: id, instanceId: null, until }], now)
            }
            return yield* saved.blockedUntil(id, now)
          }),
      })
      const midRes = yield* laptop.post(agentPaths.mcpAuthorize, {
        serverName: "local-fs",
        rawJsonRpcBody: JSON.stringify({ jsonrpc: "2.0", id: 12, method: "tools/list" }),
      }).pipe(Effect.ensuring(Effect.sync(() => Object.assign(blocks, saved))))
      assert.strictEqual(midRes.status, 200)
      const midDecoded = yield* decode(McpAgentAuthorizeResponse)(midRes)
      assert.strictEqual(midDecoded.decision, "deny")
      if (midDecoded.decision === "deny") {
        assert.include(midDecoded.jsonRpcResponse, "blocked your requests until")
      }
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )
})
