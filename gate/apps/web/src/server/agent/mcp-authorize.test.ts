import { assert, describe, it } from "@effect/vitest"
import { agentPaths } from "@scro/core/github"
import { McpAgentAuthorizeResponse } from "@scro/core/mcp"
import { Effect } from "effect"
import { TestAgent } from "../../../test/agent"
import { decode, newAuthenticator, setUp, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { stdioCredentialId } from "./mcp-authorize"

describe("POST /v1/agent/mcp/authorize", () => {
  it("normalizes stdio server names to valid non-colliding CredentialIds", () => {
    const a = stdioCredentialId("fs")
    const b = stdioCredentialId("My Server/Prod")
    const c = stdioCredentialId("my server prod")
    assert.strictEqual(a, "stdio-fs")
    assert.match(b, /^[a-z0-9][a-z0-9._-]{0,63}$/)
    assert.match(c, /^[a-z0-9][a-z0-9._-]{0,63}$/)
    assert.notStrictEqual(b, c)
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
})
