import { readFileSync } from "node:fs"
import { AgentBlocks } from "@scro/web/src/server/approvals/agent-blocks"
import { GrantStore } from "@scro/web/src/server/approvals/grant-store"
import { FrozenBranches } from "@scro/web/src/server/github/frozen-branches"
import { serveAgentApi } from "@scro/web/test/agent"
import {
  brokerCall,
  pendingApprovals,
  runOutHold,
  setUpPhone,
  TestWorld,
  testLayer,
  worldLayer,
} from "@scro/web/test/harness"
import { assert, describe, it } from "@effect/vitest"
import { Clock, ConfigProvider, Effect, Fiber, Layer, Queue, Schema, Sink, Stdio, Stream } from "effect"
import { ScroClient } from "./client"
import { asToolWords, instructions, mcpServer, skillUri } from "./mcp"
import { referenceFiles } from "./setup/skill-files"

const JsonRpcReply = Schema.Struct({
  id: Schema.optionalKey(Schema.Union([Schema.Number, Schema.String, Schema.Null])),
  result: Schema.optionalKey(Schema.Unknown),
  error: Schema.optionalKey(Schema.Unknown),
})

const ToolList = Schema.Struct({
  tools: Schema.Array(Schema.Struct({ name: Schema.String, description: Schema.String })),
})

const ToolResult = Schema.Struct({
  isError: Schema.optionalKey(Schema.Boolean),
  content: Schema.Array(Schema.Struct({ type: Schema.String, text: Schema.String })),
  structuredContent: Schema.optionalKey(Schema.Unknown),
})

/**
 * Runs `scro mcp` against `url` with stdin and stdout in memory, and
 * returns the initialize result and a function that sends one JSON-RPC
 * request and waits for its reply.
 */
const mcpSession = (url: string, protocolVersion = "2025-06-18") =>
  Effect.gen(function* () {
    const stdin = yield* Queue.unbounded<Uint8Array>()
    const replies = yield* Queue.unbounded<typeof JsonRpcReply.Type>()
    const encoder = new TextEncoder()
    const decoder = new TextDecoder()
    let pending = ""
    const stdout = Sink.forEach((chunk: string | Uint8Array) =>
      Effect.gen(function* () {
        pending += typeof chunk === "string" ? chunk : decoder.decode(chunk)
        const lines = pending.split("\n")
        pending = lines.pop() ?? ""
        for (const line of lines.filter((l) => l.trim() !== "")) {
          yield* Queue.offer(replies, yield* Schema.decodeUnknownEffect(Schema.fromJsonString(JsonRpcReply))(line).pipe(Effect.orDie))
        }
      }),
    )
    const io = Stdio.layerTest({ stdin: Stream.fromQueue(stdin), stdout: () => stdout })
    const client = ScroClient.layer.pipe(
      Layer.provide(ConfigProvider.layer(ConfigProvider.fromEnv({ env: { SCRO_GATE_URL: url } }))),
    )
    yield* Effect.forkScoped(mcpServer.pipe(Effect.provide(Layer.merge(io, client))))
    let nextId = 1
    const send = (message: object) => Queue.offer(stdin, encoder.encode(`${JSON.stringify({ jsonrpc: "2.0", ...message })}\n`))
    const request = (method: string, params: object) =>
      Effect.gen(function* () {
        const id = nextId++
        yield* send({ id, method, params })
        while (true) {
          const reply = yield* Queue.take(replies)
          if (reply.id === id) return reply
        }
      })
    const init = yield* request("initialize", {
      protocolVersion,
      capabilities: {},
      clientInfo: { name: "test", version: "1" },
    })
    assert.isDefined(init.result)
    yield* send({ method: "notifications/initialized" })
    return { request, init: init.result }
  })

const callTool = (request: Effect.Success<ReturnType<typeof mcpSession>>["request"], name: string, args: object = {}) =>
  request("tools/call", { name, arguments: args }).pipe(
    Effect.flatMap((reply) => Schema.decodeUnknownEffect(ToolResult)(reply.result)),
    Effect.orDie,
  )

const worldWithPr = () => {
  const world = new TestWorld()
  world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: "a".repeat(40), title: "Fix typo", labels: [] })
  return world
}

describe("scro mcp", () => {
  it("names the tools where scro names CLI commands", () => {
    assert.strictEqual(
      asToolWords("Tell them to approve it at https://x/approvals/apr_1, then run scro wait apr_1."),
      "Tell them to approve it at https://x/approvals/apr_1, then call wait_for_approval with id apr_1.",
    )
    assert.strictEqual(
      asToolWords("run scro approvals --pending; scro actions --json marks them; scro propose --help shows each edit kind"),
      "run the approvals tool with pending: true; the actions tool marks them; the propose_policy_change tool's description shows each edit kind",
    )
    assert.strictEqual(
      asToolWords("Run scro grant list or scro block list."),
      "Run the grants tool or the blocks tool.",
    )
  })

  it.effect("serves the agent skill as a resource of the Skills extension, which its instructions name with AWS and GitHub (C252)", () =>
    Effect.gen(function* () {
      const { request, init } = yield* mcpSession(yield* serveAgentApi("laptop-claude"), "2025-11-25")
      const started = yield* Schema.decodeUnknownEffect(
        Schema.Struct({
          instructions: Schema.String,
          capabilities: Schema.Struct({ resources: Schema.Unknown, extensions: Schema.Record(Schema.String, Schema.Unknown) }),
        }),
      )(init).pipe(Effect.orDie)
      assert.strictEqual(started.instructions, instructions)
      for (const word of ["GitHub", "AWS", skillUri]) assert.include(started.instructions, word)
      assert.isBelow(started.instructions.length, 4096)
      assert.property(started.capabilities.extensions, "io.modelcontextprotocol/skills")
      const listed = yield* request("resources/list", {}).pipe(
        Effect.flatMap((reply) => Schema.decodeUnknownEffect(Schema.Struct({ resources: Schema.Array(Schema.Struct({ uri: Schema.String })) }))(reply.result)),
        Effect.orDie,
      )
      const paths = ["SKILL.md", ...Object.keys(referenceFiles)]
      assert.deepStrictEqual(listed.resources.map((r) => r.uri).sort(), paths.map((path) => `skill://scro/${path}`).sort())
      for (const path of paths) {
        const read = yield* request("resources/read", { uri: `skill://scro/${path}` }).pipe(
          Effect.flatMap((reply) => Schema.decodeUnknownEffect(Schema.Struct({ contents: Schema.Array(Schema.Struct({ uri: Schema.String, text: Schema.String })) }))(reply.result)),
          Effect.orDie,
        )
        assert.strictEqual(read.contents[0]?.text, readFileSync(new URL(`../../../skills/scro/${path}`, import.meta.url), "utf8"), path)
      }
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("lists every tool with a description for the agent", () =>
    Effect.gen(function* () {
      const { request } = yield* mcpSession(yield* serveAgentApi("laptop-claude"))
      const listed = yield* request("tools/list", {}).pipe(
        Effect.flatMap((reply) => Schema.decodeUnknownEffect(ToolList)(reply.result)),
        Effect.orDie,
      )
      assert.deepStrictEqual(
        listed.tools.map((t) => t.name).sort(),
        [
          "actions",
          "approvals",
          "blocks",
          "can",
          "can_request",
          "collect_audit_export",
          "grants",
          "policy",
          "proposals",
          "propose_policy_change",
          "reply_to_approval",
          "request_audit_export",
          "wait_for_approval",
          "whoami",
          "withdraw_approval",
          "withdraw_audit_export",
          "withdraw_proposal",
        ],
      )
      for (const tool of listed.tools) assert.isAbove(tool.description.length, 40, tool.name)
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("each tool calls scro through the proxy process", () =>
    Effect.gen(function* () {
      const { request } = yield* mcpSession(yield* serveAgentApi("laptop-claude"))
      const text = (result: typeof ToolResult.Type) => result.content.map((c) => c.text).join("\n")

      const me = yield* callTool(request, "whoami")
      assert.include(text(me), '"agentId":"laptop-claude"')
      assert.include(text(me), '"policyVersions":{')
      assert.include(text(me), '"aws":null')
      assert.include(text(yield* callTool(request, "actions")), '"name":"pr.merge"')
      const policy = text(yield* callTool(request, "policy"))
      assert.include(policy, '"rules"')
      assert.include(policy, '"loopholes":[{"rule":')

      const merge = yield* callTool(request, "can", { action: "pr.merge", target: "acme/web#12" })
      assert.include(text(merge), '"mode":"ask"')
      // persona-03 §7: the answer names the MCP tool, not the CLI command.
      assert.include(text(merge), "call wait_for_approval with id <approval id>")
      assert.notInclude(text(merge), "scro wait")
      const raw = yield* callTool(request, "can_request", {
        method: "PUT",
        url: "https://api.github.com/repos/acme/web/pulls/12/merge",
        body: "{}",
      })
      assert.include(text(raw), "--match-head-commit")

      const proposed = yield* callTool(request, "propose_policy_change", {
        edits: [{ _tag: "AddRule", rule: { action: "label.manage", repo: "acme/web", mode: "allow" } }],
        reason: "Manage labels on acme/web without asking",
      })
      assert.include(text(proposed), "http://localhost:3000/proposals/")
      assert.include(text(yield* callTool(request, "proposals")), "Manage labels on acme/web without asking")

      const unknown = yield* callTool(request, "can", { action: "pr.nope" })
      assert.isTrue(unknown.isError)
      assert.include(text(unknown), "Unknown action pr.nope. The actions tool lists them.")
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("actions, policy and propose_policy_change take another gate than GitHub's", () =>
    Effect.gen(function* () {
      const { request } = yield* mcpSession(yield* serveAgentApi("laptop-claude"))
      const text = (result: typeof ToolResult.Type) => result.content.map((c) => c.text).join("\n")
      const actions = text(yield* callTool(request, "actions", { gate: "hetzner" }))
      assert.include(actions, '"gate":"hetzner"')
      assert.include(actions, '"name":"server.delete"')
      assert.include(text(yield* callTool(request, "policy", { gate: "hetzner" })), '{"action":"server.delete","mode":"ask"}')
      const proposed = yield* callTool(request, "propose_policy_change", {
        gate: "hetzner",
        edits: [{ _tag: "AddRule", rule: { action: "server.delete", server: "ci-*", mode: "allow" } }],
        reason: "Delete the CI servers without asking",
      })
      assert.isFalse(proposed.isError, text(proposed))
      assert.include(text(proposed), "http://localhost:3000/proposals/")
      assert.include(text(yield* callTool(request, "proposals")), '"gate":"hetzner"')
      const hzOnly = text(yield* callTool(request, "proposals", { gate: "hetzner" }))
      assert.include(hzOnly, '"gate":"hetzner"')
      assert.include(hzOnly, "Delete the CI servers without asking")
      const awsOnly = text(yield* callTool(request, "proposals", { gate: "aws" }))
      assert.include(awsOnly, '"gate":"aws"')
      assert.include(awsOnly, '"proposals":[]')
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("grants and blocks tools return caller-scoped active grants, blocks, and frozen branches", () =>
    Effect.gen(function* () {
      const sha = "a".repeat(40)
      const { browser } = yield* setUpPhone
      const held = yield* Effect.forkChild(
        brokerCall({
          method: "PUT",
          url: "https://api.github.com/repos/octo/hello/pulls/12/merge",
          body: JSON.stringify({ sha, merge_method: "squash" }),
        }),
      )
      const [approvalId = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(held)

      const now = yield* Clock.currentTimeMillis
      yield* (yield* GrantStore).create({
        approvalId,
        scope: {
          agentId: "laptop-claude",
          action: "git.push",
          repo: "acme/web",
          wholeRepo: false,
          targets: { branch: "dev" },
          limit: { minutes: 20, uses: 3 },
        },
        now,
      })
      yield* (yield* GrantStore).create({
        approvalId,
        scope: {
          agentId: "other-box",
          action: "pr.merge",
          repo: "acme/secret",
          wholeRepo: true,
          targets: {},
          limit: { minutes: 20, uses: 3 },
        },
        now,
      })
      yield* (yield* AgentBlocks).replace([{ agentId: "laptop-claude", instanceId: null, until: now + 3_600_000 }], now)
      yield* (yield* FrozenBranches).freeze(
        [{ prRepo: "acme/web", pr: 9, repo: "acme/web", branch: "dev", headSha: "d".repeat(40) }],
        "laptop-claude",
        now,
      )
      const { request } = yield* mcpSession(yield* serveAgentApi("laptop-claude"))
      const text = (result: typeof ToolResult.Type) => result.content.map((c) => c.text).join("\n")

      const grants = text(yield* callTool(request, "grants"))
      assert.include(grants, '"action":"git.push"')
      assert.notInclude(grants, "other-box")
      assert.notInclude(grants, "acme/secret")

      const awsGrants = text(yield* callTool(request, "grants", { gate: "aws" }))
      assert.include(awsGrants, '"grants":[]')

      const blocks = text(yield* callTool(request, "blocks"))
      assert.include(blocks, '"until":')
      assert.include(blocks, '"branch":"dev"')
      assert.include(blocks, '"pr":9')
    }).pipe(Effect.scoped, Effect.provide(worldLayer(worldWithPr()))),
  )

  it.effect("propose_policy_change accepts desired policy JSON and withdraw_proposal withdraws own open proposals", () =>
    Effect.gen(function* () {
      const { request } = yield* mcpSession(yield* serveAgentApi("laptop-claude"))
      const text = (result: typeof ToolResult.Type) => result.content.map((c) => c.text).join("\n")

      const currentPolicy = yield* callTool(request, "policy", { gate: "aws" })
      const parsedPolicy = Schema.decodeUnknownSync(
        Schema.fromJsonString(
          Schema.Struct({
            version: Schema.NullOr(Schema.Int),
            policy: Schema.Struct({
              rules: Schema.Array(Schema.Record(Schema.String, Schema.Unknown)),
              grantCaps: Schema.Array(Schema.Unknown),
            }),
          }),
        ),
      )(text(currentPolicy))

      const desired = {
        ...parsedPolicy.policy,
        rules: [
          ...parsedPolicy.policy.rules,
          { action: "object.read", resource: "arn:aws:s3:::mcp-bucket/*", mode: "allow" },
        ],
      }
      const proposed = yield* callTool(request, "propose_policy_change", {
        gate: "aws",
        base_version: parsedPolicy.version,
        policy: desired,
        reason: "Read mcp-bucket via desired policy JSON",
      })
      assert.isFalse(proposed.isError, text(proposed))
      const created = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ id: Schema.String })))(text(proposed))

      // Missing base_version or supplying both edits and policy fails cleanly.
      const missingBase = yield* callTool(request, "propose_policy_change", {
        gate: "aws",
        policy: desired,
        reason: "missing base",
      })
      assert.isTrue(missingBase.isError)
      assert.include(text(missingBase), "base_version")

      const staleBase = yield* callTool(request, "propose_policy_change", {
        gate: "aws",
        base_version: 99,
        policy: desired,
        reason: "stale base",
      })
      assert.isTrue(staleBase.isError)
      assert.include(text(staleBase), "Stale baseVersion")

      const both = yield* callTool(request, "propose_policy_change", {
        gate: "aws",
        edits: [],
        policy: desired,
        base_version: null,
        reason: "both",
      })
      assert.isTrue(both.isError)

      const withdrawn = yield* callTool(request, "withdraw_proposal", { id: created.id })
      assert.isFalse(withdrawn.isError, text(withdrawn))
      assert.include(text(withdrawn), '"_tag":"Withdrawn"')

      const listed = text(yield* callTool(request, "proposals"))
      assert.include(listed, created.id)
      assert.include(listed, '"_tag":"Withdrawn"')
      assert.strictEqual(asToolWords(`Run scro policy withdraw ${created.id}.`), `Run withdraw_proposal with id ${created.id}.`)
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("approvals and wait_for_approval report what the person must decide", () =>
    Effect.gen(function* () {
      const sha = "a".repeat(40)
      const { browser } = yield* setUpPhone
      const { request } = yield* mcpSession(yield* serveAgentApi("laptop"))
      const held = yield* Effect.forkChild(
        brokerCall({
          method: "PUT",
          url: "https://api.github.com/repos/octo/hello/pulls/12/merge",
          body: JSON.stringify({ sha, merge_method: "squash" }),
        }),
      )
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(held)
      const text = (result: typeof ToolResult.Type) => result.content.map((c) => c.text).join("\n")
      const listed = yield* callTool(request, "approvals", { pending: true })
      assert.include(text(listed), `"id":"${id}"`)
      assert.include(text(listed), `then call wait_for_approval with id ${id}.`)
      const waited = yield* callTool(request, "wait_for_approval", { id, timeout_seconds: 0 })
      assert.include(text(waited), '"status":"pending"')
      assert.notInclude(text(waited), "scro wait")
      const withdrawn = yield* callTool(request, "withdraw_approval", { id })
      assert.include(text(withdrawn), '"status":"withdrawn"')
      assert.strictEqual(asToolWords(`Run scro withdraw ${id}.`), `Run withdraw_approval with id ${id}.`)
      assert.include(instructions, "Cloudflare")
      assert.include(instructions, "Hetzner Cloud")
      assert.include(instructions, "generic gate")
      assert.include(instructions, "approver device")
      assert.notInclude(instructions, "on their phone")
    }).pipe(
      Effect.scoped,
      Effect.provide(worldLayer(worldWithPr())),
    ),
  )

  it.effect("a tool reports a call that skipped the proxy process as an error with the fix", () =>
    Effect.gen(function* () {
      const { request } = yield* mcpSession(yield* serveAgentApi(null))
      const result = yield* callTool(request, "whoami")
      assert.isTrue(result.isError)
      assert.include(result.content[0]?.text ?? "", "which skips the proxy process: unset it")
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )
})
