// `GET /v1/agent/actions?gate=…` for each gate: what an agent reads before it
// proposes a change to that gate's policy, and the examples it copies.
import { GateActionsReply } from "@scro/core"
import { ActionsReply, agentPaths } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Schema } from "effect"
import { TestAgent } from "../../../test/agent"
import { decode, newAuthenticator, setUp, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { policyInForceOf } from "../../lib/api"
import { getPolicy } from "../policy/handlers"

const laptop = new TestAgent("laptop")

describe("the actions of a gate", () => {
  it.effect("lists every gate's actions and edit kinds, and each AddRule example proposes", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      assert.strictEqual((yield* setUp(browser, newAuthenticator())).status, 200)
      const { gates } = yield* browser.get(getPolicy, "/api/policy").pipe(Effect.flatMap(decode(policyInForceOf(Schema.Unknown))))
      const others = gates.filter((g) => g !== "github" && g !== "pg")
      assert.isAbove(others.length, 0)
      for (const gate of others) {
        const reply = yield* laptop.get(`${agentPaths.actions}?gate=${gate}`)
        assert.strictEqual(reply.status, 200, `${gate}: ${JSON.stringify(reply.body)}`)
        const actions = yield* decode(GateActionsReply)(reply)
        assert.strictEqual(actions.gate, gate)
        assert.isAbove(actions.actions.length, 0, gate)
        assert.deepStrictEqual(
          actions.edits.map((e) => e.kind),
          ["AddRule", "RemoveRule", "SetGrantCap", "RemoveGrantCap", ...(gate === "aws" ? ["MapCredential"] : [])],
          gate,
        )
        // The summaries name the gate as the CLI's --gate takes it.
        assert.include(actions.edits[0]?.summary, `--gate ${gate} `, gate)
        const addRule = actions.edits[0]?.example
        // An agent of its own per gate: one agent may hold 5 open proposals.
        const created = yield* new TestAgent(`laptop-${gate}`).post(agentPaths.proposals, { gate, reason: "Copy the example", edits: [addRule] })
        assert.strictEqual(created.status, 201, `${gate}: ${JSON.stringify(created.body)}`)
      }
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("gives GitHub's actions with their modes for gate github, in any case, as without a gate", () =>
    Effect.gen(function* () {
      const github = yield* laptop.get(`${agentPaths.actions}?gate=github`).pipe(Effect.flatMap(decode(ActionsReply)))
      const capitalized = yield* laptop.get(`${agentPaths.actions}?gate=GitHub`).pipe(Effect.flatMap(decode(ActionsReply)))
      const plain = yield* laptop.get(agentPaths.actions).pipe(Effect.flatMap(decode(ActionsReply)))
      assert.deepStrictEqual(github, plain)
      assert.deepStrictEqual(capitalized, plain)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("refuses an edit with a key the gate's edits lack, rather than drop it and widen the rule", () =>
    Effect.gen(function* () {
      const rule = { action: "server.delete", repo: "acme/web", mode: "allow" }
      const reply = yield* laptop.post(agentPaths.proposals, { gate: "hetzner", reason: "Copied GitHub's shape", edits: [{ _tag: "AddRule", rule }] })
      assert.strictEqual(reply.status, 400, JSON.stringify(reply.body))
      assert.include(JSON.stringify(reply.body), "repo")
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("refuses a gate scro does not serve, or one without a policy, and names the gates with one", () =>
    Effect.gen(function* () {
      const refusals = [
        { gate: "nope", said: "scro serves no gate nope" },
        { gate: "route", said: "gate route has no policy" },
        { gate: "a%20b", said: "scro serves no such gate" },
      ]
      for (const { gate, said } of refusals) {
        const reply = yield* laptop.get(`${agentPaths.actions}?gate=${gate}`)
        assert.strictEqual(reply.status, 404, gate)
        assert.include(JSON.stringify(reply.body), `${said}. Name one of the gates with a policy: github, aws, gcp, googleworkspace, azure, cloudflare, railway, fly, hetzner, slack, ssbroker, polar, llm, mcp`)
      }
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )
})
