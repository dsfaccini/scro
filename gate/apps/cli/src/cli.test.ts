import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { createServer } from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import {
  ActionsReply,
  AgentApproval,
  AgentApprovals,
  AgentBlocksReply,
  AgentFrozenBranch,
  AgentGrants,
  AgentProposal,
  AgentProposals,
  actions as actionMeta,
  CanAnswer,
  defaultPolicy,
  editGuide,
  loopholeText,
  pendingTtlMs,
  type Policy,
  PolicyReply,
  ProposalCreated,
  UnfreezeRequested,
  Whoami,
} from "@scro/core/github"
import { AgentBlocks } from "@scro/web/src/server/approvals/agent-blocks"
import { GrantStore } from "@scro/web/src/server/approvals/grant-store"
import { denyApprovalRoute } from "@scro/web/src/server/approvals/handlers"
import { findApprovalOn } from "@scro/web/src/server/approvals/approvals"
import { restartCheck } from "@scro/web/src/server/approvals/restart-check"
import { ApprovalSignals } from "@scro/web/src/server/approvals/signals"
import { FrozenBranches } from "@scro/web/src/server/github/frozen-branches"
import { createPolicyDraft } from "@scro/web/src/server/policy/handlers"
import { serveAgentApi } from "@scro/web/test/agent"
import {
  approve,
  brokerCall,
  holding,
  pendingApprovals,
  runOutHold,
  settle,
  setUpPhone,
  signDraft,
  signPolicy,
  type TestBrowser,
  TestVault,
  TestWorld,
  testLayer,
  worldLayer,
} from "@scro/web/test/harness"
import { GateActionsReply, GatePolicyReply } from "@scro/core"
import { cloudflareDefaultPolicy, type CloudflareRule } from "@scro/core/cloudflare"
import { assert, describe, it } from "@effect/vitest"
import { Clock, Deferred, Effect, Fiber, Layer, Option, Result, Schema } from "effect"
import type { Command } from "effect/cli"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import { scro, version } from "./cli"
import {
  buildConfinedChildEnv,
  buildWholeAgentChildEnv,
  CONFINEMENT_AGENT_ID_ENV,
  CONFINEMENT_PROFILE_ENV,
  CONFINEMENT_RO_BINDS_ENV,
  SANDBOX_TEMP_DIR_ENV,
} from "./confinement"
import { formatActions, formatCan, formatProposals } from "./format"
import { ForwarderSystem } from "./forwarder/setup"
import { defaultForwarderPaths, writeJsonAtomically, writeTextAtomically } from "./forwarder/store"
import { fixture } from "./intake/fixtures"
import { AgentMachine } from "./intake/source"
import { TokenReply } from "./keys/wire"
import { WhoamiOutput } from "./operations"
import { type Run, runCli, scriptedKeys } from "./run-cli"
import { defaultLaptopPaths } from "./system-services"
import { escapeTerminal, terminalJson } from "./terminal"

/** Runs `scro ...args` against `url` and returns its exit code and what it printed. */
const run = (url: string, ...args: Array<string>) => runCli({ url }, ...args)

const json =
  <T>(schema: Schema.Decoder<T>) =>
  (result: Run) =>
    Schema.decodeUnknownEffect(Schema.fromJsonString(schema))(result.out.join("\n")).pipe(Effect.orDie)

const tempFile = (name: string, content: string) => {
  const path = join(mkdtempSync(join(tmpdir(), "scro-cli-")), name)
  writeFileSync(path, content)
  return path
}

describe("scro", () => {
  it.effect("--version prints the package version", () =>
    Effect.gen(function* () {
      const result = yield* run("http://127.0.0.1:1", "--version")
      assert.include(result.out[0] ?? "", version)
    }),
  )

  it.effect("whoami names the agent the proxy process signed, plain and as JSON", () =>
    Effect.gen(function* () {
      const url = yield* serveAgentApi("laptop-claude")
      const plain = yield* run(url, "whoami")
      assert.strictEqual(plain.code, 0)
      assert.deepStrictEqual(plain.out, [
        "machine laptop-claude",
        "the default policy (no signed version yet)",
        "approvals and proposals: http://localhost:3000",
        "GitHub lookups:",
        "  read credential: github-main (from config, vault unreadable)",
      ])
      const asJson = yield* run(url, "whoami", "--json").pipe(Effect.flatMap(json(Whoami)))
      assert.strictEqual(asJson.agentId, "laptop-claude")
      assert.strictEqual(asJson.github?.lookups.credential, "github-main")
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("whoami merges /v1/token, shows 401 wording and lookup mismatch", () =>
    Effect.gen(function* () {
      const world = new TestWorld("signed")
      world.proxyCredentials = Option.some([{ id: "github-a1b2c3d4", gate: "github", group: "github", label: "work" }])
      yield* Effect.gen(function* () {
        const { browser, phone } = yield* setUpPhone
        yield* signPolicy(browser, phone, {
          base: null,
          policy: { ...defaultPolicy(["acme"]), readCredential: "github-e5f6g7h8" },
          confirmLoosening: true,
        })
        const url = yield* serveAgentApi("laptop-claude", {
          agentCredentials: "github:github-a1b2c3d4",
          token: {
            token: {
              id: "tok-1",
              agent_id: "laptop-claude",
              label: "laptop",
              expires_at: "2027-01-01T00:00:00Z",
              bound_at: "2026-12-06T00:00:00Z",
            },
            credentials: [
              {
                id: "github-a1b2c3d4",
                status: "stored",
                preset: "github",
                gate: "github",
                group: "github",
                label: "work",
                env: ["GH_TOKEN", "GITHUB_TOKEN"],
                placeholder: "scro-github-a1b2c3d4",
                hosts: ["api.github.com", "github.com"],
                updated_at: "2026-12-05T00:00:00Z",
                upstream: { last_status: 401, last_at: "2026-12-06T12:00:00Z", last_401_at: "2026-12-06T12:00:00Z" },
              },
              {
                id: "elevenlabs-raaniivf",
                status: "stored",
                preset: "elevenlabs",
                label: "restricted",
                env: ["ELEVENLABS_API_KEY"],
                placeholder: "scro-elevenlabs-raaniivf",
                hosts: ["api.elevenlabs.io"],
                updated_at: "2026-12-05T00:00:00Z",
                upstream: {
                  last_status: 200,
                  last_at: "2026-12-06T12:05:00Z",
                  last_401_at: "2026-12-06T12:00:00Z",
                  last_401_missing_permission: "models_read",
                },
              },
              {
                id: "elevenlabs-restrict2",
                status: "stored",
                preset: "elevenlabs",
                label: "tts-only",
                env: ["ELEVENLABS_TTS_API_KEY"],
                placeholder: "scro-elevenlabs-restrict2",
                hosts: ["api.elevenlabs.io"],
                updated_at: "2026-12-05T00:00:00Z",
                upstream: {
                  last_status: 401,
                  last_at: "2026-12-06T12:06:00Z",
                  last_401_at: "2026-12-06T12:06:00Z",
                  last_401_missing_permission: "models_read",
                },
              },
              {
                id: "openai-w1s2k3t4",
                status: "stored",
                preset: "openai",
                label: "realtime",
                upstream: { last_status: 101, last_at: "2026-12-06T12:10:00Z", last_401_at: "2026-12-06T12:07:00Z" },
              },
              {
                id: "openai-r5t6y7u8",
                status: "stored",
                preset: "openai",
                label: "socket",
                upstream: { last_status: 101, last_at: "2026-12-06T12:11:00Z", last_401_at: null },
              },
              { id: "github-e5f6g7h8", status: "deleted" },
            ],
          },
        })
        const plain = yield* run(url, "whoami")
        assert.strictEqual(plain.code, 0)
        assert.include(plain.out, "Token:")
        assert.include(plain.out, "  id: tok-1")
        assert.include(plain.out, "Credentials:")
        const linesAfter = (id: string) => {
          const at = plain.out.findIndex((line) => line.startsWith(`  ${id}`))
          const next = plain.out.findIndex((line, i) => i > at && !line.startsWith("    "))
          return plain.out.slice(at + 1, next)
        }
        assert.deepStrictEqual(linesAfter("github-a1b2c3d4"), [
          "    last upstream: 401 at 2026-12-06T12:00:00Z: the provider refused the key on that request (revoked, expired, or missing a permission for that route)",
        ])
        assert.deepStrictEqual(linesAfter("elevenlabs-raaniivf"), [
          "    last upstream: 200 at 2026-12-06T12:05:00Z",
          "    last 401 at 2026-12-06T12:00:00Z (restricted key missing permission models_read), later requests succeeded",
        ])
        assert.deepStrictEqual(linesAfter("elevenlabs-restrict2"), [
          "    last upstream: 401 at 2026-12-06T12:06:00Z: restricted key missing permission models_read (key is valid)",
        ])
        assert.deepStrictEqual(linesAfter("openai-w1s2k3t4"), [
          "    last upstream: 101 at 2026-12-06T12:10:00Z",
          "    last 401 at 2026-12-06T12:07:00Z, later requests succeeded",
        ])
        assert.deepStrictEqual(linesAfter("openai-r5t6y7u8"), ["    last upstream: 101 at 2026-12-06T12:11:00Z"])
        assert.include(plain.out, "  github-e5f6g7h8 (deleted)")
        assert.notInclude(plain.out.join("\n"), "revoked or expired?")
        assert.include(plain.out, "GitHub lookups:")
        assert.include(plain.out, "  read credential: github-e5f6g7h8 (from policy.readCredential, not in the vault)")
        assert.include(plain.out, "  your token offers github-a1b2c3d4; lookups read with github-e5f6g7h8, which the vault does not hold")
        const asJson = yield* run(url, "whoami", "--json").pipe(Effect.flatMap(json(WhoamiOutput)))
        assert.strictEqual(asJson.token?.id, "tok-1")
        assert.strictEqual(asJson.credentials?.length, 6)
        assert.deepStrictEqual(asJson.credentials?.[2]?.upstream, {
          last_status: 401,
          last_at: "2026-12-06T12:06:00Z",
          last_401_at: "2026-12-06T12:06:00Z",
          last_401_missing_permission: "models_read",
        })
        assert.deepStrictEqual(asJson.credentials?.[3]?.upstream, {
          last_status: 101,
          last_at: "2026-12-06T12:10:00Z",
          last_401_at: "2026-12-06T12:07:00Z",
        })
        assert.strictEqual(asJson.github?.lookups.held, false)
        assert.deepStrictEqual(asJson.github?.tokenCredentials, ["github-a1b2c3d4"])
      }).pipe(Effect.scoped, Effect.provide(worldLayer(world)))
    }),
  )

  it.effect("persona-03 §10: whoami names the person's block on this agent and its end", () =>
    Effect.gen(function* () {
      const url = yield* serveAgentApi("laptop-claude")
      yield* (yield* AgentBlocks).replace([{ agentId: "laptop-claude", instanceId: null, until: 60 * 60_000 }], 0)
      const plain = yield* run(url, "whoami")
      assert.strictEqual(
        plain.out[3],
        "blocked: the person blocked every request from this agent until 01:00 UTC (in 60 min); only they can lift it early, at http://localhost:3000/approvals",
      )
      const asJson = yield* run(url, "whoami", "--json").pipe(Effect.flatMap(json(Whoami)))
      assert.strictEqual(asJson.block?.until, 60 * 60_000)
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("whoami names the person's block on this instance alone", () =>
    Effect.gen(function* () {
      const url = yield* serveAgentApi("ci", { instanceId: "jwt:ci:repo:acme/web:push" })
      yield* (yield* AgentBlocks).replace([{ agentId: "ci", instanceId: "jwt:ci:repo:acme/web:push", until: 60 * 60_000 }], 0)
      const plain = yield* run(url, "whoami")
      assert.strictEqual(
        plain.out[3],
        "blocked: the person blocked every request from instance jwt:ci:repo:acme/web:push until 01:00 UTC (in 60 min); only they can lift it early, at http://localhost:3000/approvals",
      )
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("actions and policy show the policy in force", () =>
    Effect.gen(function* () {
      const url = yield* serveAgentApi("laptop-claude")
      const actions = yield* run(url, "actions")
      assert.strictEqual(actions.code, 0)
      assert.isTrue(actions.out.some((line) => /^pr\.merge\s+ask\s+— Merge a PR/.test(line)))
      assert.isTrue(actions.out.some((line) => /^credential\.write\s+deny \(locked\)/.test(line)))
      const policy = yield* run(url, "policy")
      assert.strictEqual(policy.out[0], "the default policy (no signed version yet)")
      assert.include(policy.out, "  1. allow read on *")
      const push = policy.out.findIndex((line) => /^ {2}\d+\. allow git\.push on \*$/.test(line))
      const pushLoophole = actionMeta["git.push"].loophole
      assert.isDefined(pushLoophole)
      if (pushLoophole !== undefined) assert.strictEqual(policy.out[push + 1], `     loophole warning, git.push: ${loopholeText(pushLoophole)}`)
      const decoded = yield* run(url, "policy", "--json").pipe(Effect.flatMap(json(PolicyReply)))
      assert.strictEqual(decoded.version, null)
      assert.includeMembers(decoded.loopholes.map((l) => l.action), ["git.push"])
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it("formatCan prints structured lookup failure lines and action-form note", () => {
    const lines = formatCan({
      mode: "deny",
      decidedBy: "policy",
      message: "deny: git.push on acme/web branch main: rule 1 needs default branch",
      actions: [{ action: "git.push", targets: { repo: "acme/web", branch: "main" }, mode: "deny", reason: "lookup failed" }],
      lookups: [
        {
          lookup: "defaultBranch",
          key: "acme/web",
          status: "failed",
          reason: "unavailable",
          attempts: [
            {
              credential: "github-deadbeef",
              from: "read",
              method: "GET",
              path: "/repos/acme/web",
              proxyStatus: 403,
              proxyCode: "credential_retired",
              reason: "unavailable",
              retryable: false,
            },
          ],
          next: "Tell the person; the read credential is set on the policy page (GitHub tokens).",
        },
      ],
      note: "Action-form can skips request lookups (such as GraphQL node ids); run scro can --request to check a raw request.",
    })
    assert.include(lines, "  lookup defaultBranch acme/web: GET /repos/acme/web")
    assert.include(lines, "    with github-deadbeef (policy read credential, not in the vault) → proxy 403 credential_retired")
    assert.include(lines, "  next: Tell the person; the read credential is set on the policy page (GitHub tokens).")
    assert.include(lines, "Action-form can skips request lookups (such as GraphQL node ids); run scro can --request to check a raw request.")
  })

  it.effect("can exits 0 on allow, 2 on ask, 3 on deny", () =>
    Effect.gen(function* () {
      const url = yield* serveAgentApi("laptop-claude")
      const read = yield* run(url, "can", "read", "acme/web")
      assert.deepStrictEqual([read.code, read.out[0]], [0, "allow: the policy allows it"])
      const merge = yield* run(url, "can", "pr.merge", "acme/web#12")
      assert.strictEqual(merge.code, 2)
      assert.match(merge.out[0] ?? "", /^ask: a person must approve pr\.merge on acme\/web#12\./)
      const key = yield* run(url, "can", "credential.write")
      assert.strictEqual(key.code, 3)
      assert.match(key.out[0] ?? "", /^deny: credential\.write: locked/)
      const raw = yield* run(url, "can", "--request", "GET", "https://api.github.com/repos/acme/web/pulls", "--json")
      assert.strictEqual(raw.code, 0)
      assert.strictEqual((yield* json(CanAnswer)(raw)).actions[0]?.action, "read")
      assert.include(merge.out, "Action-form can skips request lookups (such as GraphQL node ids); run scro policy check --request to check a raw request.")
      const body = tempFile("merge.json", "{}")
      const unpinned = yield* run(
        url,
        "can",
        "--request",
        "PUT",
        "https://api.github.com/repos/acme/web/pulls/12/merge",
        "--body",
        body,
      )
      assert.strictEqual(unpinned.code, 3)
      assert.include(unpinned.out[0] ?? "", "--match-head-commit")
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("can rejects an unknown action before it calls scro", () =>
    Effect.gen(function* () {
      const result = yield* run("http://127.0.0.1:1", "can", "pr.nope", "acme/web")
      assert.strictEqual(result.code, 1)
      assert.include(result.err[0] ?? "", "Unknown action pr.nope")
    }),
  )

  it.effect("can bot.invoke takes --bot and --command: the one command a rule allows goes through, any other asks", () => {
    const base = defaultPolicy(["acme"])
    const policy: Policy = {
      ...base,
      rules: [...base.rules, { action: "bot.invoke", repo: "acme/web", when: { bot: "@coderabbitai", command: "review" }, mode: "allow" }],
    }
    return Effect.gen(function* () {
      const url = yield* serveAgentApi("laptop-claude")
      const can = (bot: string, command: string) => run(url, "can", "bot.invoke", "acme/web#12", "--bot", bot, "--command", command)
      const review = yield* can("@coderabbitai", "review")
      assert.deepStrictEqual([review.code, review.out[0]], [0, "allow: the policy allows it"])
      const approve = yield* can("@coderabbitai", "approve")
      assert.strictEqual(approve.code, 2)
      assert.match(approve.out[0] ?? "", /^ask: a person must approve bot\.invoke on acme\/web#12 bot @coderabbitai command approve\./)
      assert.strictEqual((yield* can("@claude", "review")).code, 2)
    }).pipe(Effect.scoped, Effect.provide(worldLayer(new TestWorld(policy))))
  })

  it.effect("an agent-written branch name prints escaped", () =>
    Effect.gen(function* () {
      const url = yield* serveAgentApi("laptop-claude")
      const result = yield* run(url, "can", "git.push", "acme/web", "--branch", "main\u001b[2J\u202e")
      const printed = result.out.join("\n")
      assert.notInclude(printed, "\u001b")
      assert.notInclude(printed, "\u202e")
      assert.include(printed, "main⟨U+001B⟩[2J⟨U+202E⟩")
      const asJson = (yield* run(url, "can", "git.push", "acme/web", "--branch", "x\u202e", "--json")).out.join("\n")
      assert.notInclude(asJson, "\u202e")
      assert.include(asJson, "x\\u202E")
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("--gate reads and proposes another gate's policy than GitHub's", () =>
    Effect.gen(function* () {
      const url = yield* serveAgentApi("laptop-claude")
      const actions = yield* run(url, "policy", "actions", "--gate", "hetzner")
      assert.strictEqual(actions.code, 0, actions.err.join("\n"))
      assert.strictEqual(
        actions.out[0],
        "hetzner: the default policy (no signed version yet); the rules set each action's mode: scro policy show --gate hetzner",
      )
      assert.match(actions.out.join("\n"), /^server\.delete +high impact +— /m)
      const json = yield* run(url, "policy", "actions", "--gate", "hetzner", "--json")
      const reply = Schema.decodeUnknownSync(Schema.fromJsonString(GateActionsReply))(json.out.join("\n"))
      assert.deepStrictEqual(
        reply.edits.map((edit) => edit.kind),
        ["AddRule", "RemoveRule", "SetGrantCap", "RemoveGrantCap"],
      )
      const shown = yield* run(url, "policy", "show", "--gate", "hetzner")
      assert.strictEqual(shown.out[0], "hetzner: the default policy (no signed version yet)")
      assert.include(shown.out, '  2. {"action":"server.delete","mode":"ask"}')
      const edits = tempFile("hetzner.json", JSON.stringify([reply.edits[0]?.example]))
      const created = yield* run(url, "policy", "propose", edits, "--gate", "hetzner", "--reason", "Delete the CI servers")
      assert.strictEqual(created.code, 0, created.err.join("\n"))
      const listed = yield* run(url, "policy", "proposals")
      assert.match(listed.out[0] ?? "", /^\S+ {2}hetzner {2}open {2}Delete the CI servers$/)
      const github = tempFile("github.json", JSON.stringify([{ _tag: "AddOwner", owner: "acme" }]))
      const refused = yield* run(url, "policy", "propose", github, "--gate", "hetzner", "--reason", "Wrong gate")
      assert.strictEqual(refused.code, 1)
      assert.include(refused.err.join("\n"), "Invalid request body")
      const unknown = yield* run(url, "policy", "actions", "--gate", "nope")
      assert.strictEqual(unknown.code, 1)
      assert.include(unknown.err.join("\n"), "Name one of the gates with a policy: github, aws")
      const capitalized = yield* run(url, "policy", "actions", "--gate", "GitHub", "--json")
      assert.strictEqual(capitalized.code, 0, capitalized.err.join("\n"))
      // A key the gate's rule lacks, such as GitHub's repo, is refused rather than dropped, which would widen the rule.
      const copied = tempFile("copied.json", JSON.stringify([{ _tag: "AddRule", rule: { action: "server.delete", repo: "acme/web", mode: "allow" } }]))
      const widened = yield* run(url, "policy", "propose", copied, "--gate", "hetzner", "--reason", "Copied GitHub's shape")
      assert.strictEqual(widened.code, 1)
      assert.include(widened.err.join("\n"), "repo")
      const named = yield* run(url, "policy", "actions", "--gate", "github")
      assert.match(named.out[0] ?? "", /^GitHub: /)
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("propose opens a proposal and proposals lists it", () =>
    Effect.gen(function* () {
      const url = yield* serveAgentApi("laptop-claude")
      const edits = tempFile(
        "edits.json",
        JSON.stringify([{ _tag: "AddRule", rule: { action: "label.manage", repo: "acme/web", mode: "allow" } }]),
      )
      const created = yield* run(url, "propose", edits, "--reason", "Manage labels on acme/web")
      assert.strictEqual(created.code, 0)
      assert.match(created.out[0] ?? "", /^proposal \S+ is open\. Nothing changes until the person signs it at$/)
      assert.match(created.out[1] ?? "", /^ {2}http:\/\/localhost:3000\/proposals\/\S+$/)
      const listed = yield* run(url, "proposals")
      assert.match(listed.out[0] ?? "", /^\S+ {2}github {2}open {2}Manage labels on acme\/web$/)
      const invalid = yield* run(url, "propose", tempFile("bad.json", "[]"), "--reason", "nothing")
      assert.strictEqual(invalid.code, 1)
      assert.include(invalid.err[0] ?? "", "not a valid proposal")
      const extra = tempFile("extra.json", JSON.stringify([{ _tag: "AddRule", rule: { action: "label.manage", repo: "acme/web", server: "ci", mode: "allow" } }]))
      const unknownKey = yield* run(url, "propose", extra, "--reason", "A key GitHub's rule lacks")
      assert.strictEqual(unknownKey.code, 1)
      assert.include(unknownKey.err.join("\n"), "server")
      const merges = tempFile(
        "merges.json",
        JSON.stringify([{ _tag: "AddRule", rule: { action: "pr.merge", repo: "acme/web", mode: "allow" } }]),
      )
      const mergeProposal = yield* run(url, "propose", merges, "--reason", "Saves you twenty taps")
      assert.strictEqual(mergeProposal.code, 0)
      assert.match(mergeProposal.out[0] ?? "", /^proposal \S+ is open\. Nothing changes until the person signs it at$/)
      // A single high-impact chatops edit opens too (reviewed in red), while bundling a high-impact edit with another is refused.
      const deploy = tempFile("deploy.json", JSON.stringify([{ _tag: "SetChatopsMatch", command: "/deploy", match: "word" }]))
      assert.strictEqual((yield* run(url, "propose", deploy, "--reason", "docs links ask")).code, 0)
      const bundled = tempFile(
        "bundled.json",
        JSON.stringify([
          { _tag: "AddRule", rule: { action: "label.manage", repo: "acme/web", mode: "allow" } },
          { _tag: "AddRule", rule: { action: "pr.merge", repo: "acme/web", mode: "allow" } },
        ]),
      )
      const refused = yield* run(url, "propose", bundled, "--reason", "Bundle labels and merges")
      assert.strictEqual(refused.code, 1)
      assert.include(refused.err.join("\n"), "A proposal with a high-impact change may carry only that one edit")
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("policy propose --json-file (file and stdin) and policy withdraw round-trip", () =>
    Effect.gen(function* () {
      const url = yield* serveAgentApi("laptop-claude")

      // Read GitHub policy JSON envelope, add a rule, and submit via --json-file.
      const shown = yield* run(url, "policy", "show", "--json")
      assert.strictEqual(shown.code, 0)
      const env = yield* json(PolicyReply)(shown)
      const editedEnvelope = {
        ...env,
        policy: {
          ...env.policy,
          rules: [...env.policy.rules, { action: "label.manage", repo: "acme/web", mode: "allow" }],
        },
      }
      const policyFile = tempFile("desired-policy.json", JSON.stringify(editedEnvelope))
      const createdRes = yield* run(
        url,
        "policy",
        "propose",
        "--json-file",
        policyFile,
        "--reason",
        "Allow labels via desired JSON file",
        "--json",
      )
      assert.strictEqual(createdRes.code, 0, createdRes.err.join("\n"))
      const created = yield* json(ProposalCreated)(createdRes)

      assert.match(created.id, /^prp_[A-Za-z0-9_-]{22}$/)

      // Withdraw via `scro policy withdraw <id>` and confirm `proposals` prints withdrawn.
      const withdrewRes = yield* run(url, "policy", "withdraw", created.id)
      assert.strictEqual(withdrewRes.code, 0, withdrewRes.err.join("\n"))
      assert.strictEqual(withdrewRes.out[0], `withdrawn proposal ${created.id} (github)`)

      const withdrewJson = yield* run(url, "policy", "withdraw", created.id, "--json")
      assert.strictEqual(withdrewJson.code, 0)
      assert.strictEqual((yield* json(AgentProposal)(withdrewJson)).state._tag, "Withdrawn")

      const listed = yield* run(url, "policy", "proposals")
      assert.include(listed.out.join("\n"), `${created.id}  github  withdrawn`)

      // Stdin (`--json-file -`) with `--gate aws` and `--base-version null` for a raw policy body.
      const awsShown = yield* run(url, "policy", "show", "--gate", "aws", "--json")
      assert.strictEqual(awsShown.code, 0)
      const awsEnv = Schema.decodeUnknownSync(
        Schema.fromJsonString(
          Schema.Struct({
            gate: Schema.String,
            version: Schema.NullOr(Schema.Int),
            policy: Schema.Struct({
              rules: Schema.Array(Schema.Record(Schema.String, Schema.Unknown)),
              grantCaps: Schema.Array(Schema.Unknown),
            }),
          }),
        ),
      )(awsShown.out.join("\n"))
      const rawAwsPolicy = {
        ...awsEnv.policy,
        rules: [
          ...awsEnv.policy.rules,
          { action: "object.read", resource: "arn:aws:s3:::stdin-bucket/*", mode: "allow" },
        ],
      }
      const stdinRes = yield* runCli(
        { url, keys: scriptedKeys({ stdin: JSON.stringify(rawAwsPolicy) }).layer },
        "policy",
        "propose",
        "--gate",
        "aws",
        "--json-file",
        "-",
        "--base-version",
        "null",
        "--reason",
        "Allow S3 read from stdin",
        "--json",
      )
      assert.strictEqual(stdinRes.code, 0, stdinRes.err.join("\n"))
      const awsCreated = yield* json(ProposalCreated)(stdinRes)
      assert.strictEqual(awsCreated.base, null)

      // Refuses supplying both edits file and --json-file, or neither.
      const dummyEdits = tempFile("e.json", JSON.stringify([{ _tag: "AddOwner", owner: "acme" }]))
      assert.strictEqual((yield* run(url, "policy", "propose", dummyEdits, "--json-file", policyFile, "--reason", "both")).code, 1)
      assert.strictEqual((yield* run(url, "policy", "propose", "--reason", "neither")).code, 1)
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("#158: policy show and propose print incomparable shadow warnings and round-trip --json-file with shadowWarnings", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* setUpPhone
      const account = "0123456789abcdef0123456789abcdef"
      const denyRule: CloudflareRule = { action: "read", mode: "deny", account: "*", resource: "*", when: { agent: "laptop-claude" } }
      const losingAllow: CloudflareRule = { action: "read", mode: "allow", account, when: { agent: "laptop-claude" } }
      const v1 = { ...cloudflareDefaultPolicy, rules: [...cloudflareDefaultPolicy.rules, denyRule] }
      const d1 = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "cloudflare", base: null, policy: v1 })
      assert.strictEqual(d1.status, 200)
      assert.strictEqual((yield* signDraft(phone, d1, true)).status, 200)

      const url = yield* serveAgentApi("laptop-claude")

      // Proposing the losing allow prints a shadow warning naming the deny rule and "resource": "*".
      const editsFile = tempFile("cf-losing.json", JSON.stringify([{ _tag: "AddRule", rule: losingAllow }]))
      const proposed = yield* run(url, "policy", "propose", "--gate", "cloudflare", editsFile, "--reason", "Read my account")
      assert.strictEqual(proposed.code, 0, proposed.err.join("\n"))
      const proposedOut = proposed.out.join("\n")
      assert.include(proposedOut, "Never takes effect")
      assert.include(proposedOut, '"resource": "*"')

      // Sign a version holding the losing allow, then confirm `scro policy show --gate cloudflare` prints the warning
      // and its `--json` output round-trips back into `scro policy propose --json-file` without rejecting `shadowWarnings`.
      const v2 = { ...v1, rules: [...v1.rules, losingAllow] }
      const d2 = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "cloudflare", base: 1, policy: v2 })
      assert.strictEqual(d2.status, 200)
      assert.strictEqual((yield* signDraft(phone, d2, false)).status, 200)

      const shownText = yield* run(url, "policy", "show", "--gate", "cloudflare")
      assert.strictEqual(shownText.code, 0, shownText.err.join("\n"))
      assert.include(shownText.out.join("\n"), "shadow warning: Never takes effect")
      assert.include(shownText.out.join("\n"), '"resource": "*"')

      const shownJson = yield* run(url, "policy", "show", "--gate", "cloudflare", "--json")
      assert.strictEqual(shownJson.code, 0, shownJson.err.join("\n"))
      const decoded = yield* json(GatePolicyReply)(shownJson)
      assert.lengthOf(decoded.shadowWarnings ?? [], 1)

      const fixedEnv = {
        ...decoded,
        policy: {
          ...v1,
          rules: [...v1.rules, { ...losingAllow, resource: "*" }],
        },
      }
      const fixedFile = tempFile("cf-fixed.json", JSON.stringify(fixedEnv))
      const fixedRes = yield* run(
        url,
        "policy",
        "propose",
        "--gate",
        "cloudflare",
        "--json-file",
        fixedFile,
        "--reason",
        "Add resource wildcard so allow wins",
        "--json",
      )
      assert.strictEqual(fixedRes.code, 0, fixedRes.err.join("\n"))
      const fixedCreated = yield* json(ProposalCreated)(fixedRes)
      assert.isUndefined(fixedCreated.shadowWarnings)
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("propose names the edit that does not decode and prints a valid edit of its kind", () =>
    Effect.gen(function* () {
      const url = yield* serveAgentApi("laptop-claude")
      const edits = tempFile(
        "edits.json",
        JSON.stringify([
          { _tag: "AddOwner", owner: "acme" },
          { _tag: "SetGrantCap", action: "pr.merge", cap: { minutes: 15, uses: 1 } },
        ]),
      )
      const result = yield* run(url, "propose", edits, "--reason", "shorter merge grants")
      assert.strictEqual(result.code, 1)
      assert.include(result.err[0] ?? "", "The edits are not a valid proposal: edit 2 (SetGrantCap):")
      assert.include(
        result.err.join("\n"),
        `A valid SetGrantCap: {"_tag":"SetGrantCap","override":{"action":"pr.merge","cap":{"minutes":15,"uses":1}}}`,
      )
      const unknown = yield* run(url, "propose", tempFile("u.json", JSON.stringify([{ _tag: "AllowAll" }])), "--reason", "x")
      assert.include(unknown.err[0] ?? "", "edit 1 has no known _tag; it is one of AddRule, RemoveRule,")
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("propose --help shows one example of every edit kind and the condition tokens", () =>
    Effect.gen(function* () {
      const help = (yield* run("http://127.0.0.1:1", "propose", "--help")).out.join("\n")
      for (const guide of editGuide) assert.include(help, JSON.stringify(guide.example))
      assert.include(help, "~DEFAULT_BRANCH (base, branch, ref: the repo's default branch)")
    }),
  )

  it.effect("run --help and setup env --help say which env file each token has (C426)", () =>
    Effect.gen(function* () {
      const runHelp = (yield* run("http://127.0.0.1:1", "run", "--help")).out.join("\n")
      assert.include(runHelp, "--agent")
      assert.include(runHelp, "scro run --agent provision -- ./provision.sh")
      const setupHelp = (yield* run("http://127.0.0.1:1", "setup", "env", "--help")).out.join("\n")
      assert.include(setupHelp, "~/.config/scro/env.AGENT")
      const rootHelp = (yield* run("http://127.0.0.1:1", "--help")).out.join("\n")
      for (const visible of ["whoami", "key", "approval", "grant", "block", "vault", "policy", "branch", "token", "setup", "github", "cloudflare", "run", "doctor", "skill", "mcp"]) {
        assert.include(rootHelp, visible)
      }
      for (const hidden of [
        "add-key",
        "request-key",
        "request-names",
        "release-key",
        "request-unfreeze",
        "mint-request",
      ]) {
        assert.notInclude(rootHelp, hidden)
      }
      // Every hidden alias stays out of root help's SUBCOMMANDS list.
      const subcommandsSection = rootHelp.split("SUBCOMMANDS")[1] ?? ""
      for (const hidden of [
        "actions",
        "can",
        "propose",
        "proposals",
        "approvals",
        "wait",
        "withdraw",
        "import",
        "add-key",
        "release-key",
        "request-key",
        "request-names",
        "request-unfreeze",
        "mint-request",
      ]) {
        assert.notMatch(subcommandsSection, new RegExp(`^\\s+(?:-\\s+)?${hidden}\\b`, "m"))
      }
      const keyHelp = (yield* run("http://127.0.0.1:1", "key", "--help")).out.join("\n")
      for (const sub of ["list", "add", "replace", "request", "names", "release", "import"]) assert.include(keyHelp, sub)
      const approvalHelp = (yield* run("http://127.0.0.1:1", "approval", "--help")).out.join("\n")
      for (const sub of ["list", "wait", "withdraw"]) assert.include(approvalHelp, sub)
      const vaultHelp = (yield* run("http://127.0.0.1:1", "vault", "--help")).out.join("\n")
      assert.include(vaultHelp, "wait")
      const policyHelp = (yield* run("http://127.0.0.1:1", "policy", "--help")).out.join("\n")
      for (const sub of ["show", "actions", "check", "propose", "proposals", "withdraw"]) assert.include(policyHelp, sub)
      const branchHelp = (yield* run("http://127.0.0.1:1", "branch", "--help")).out.join("\n")
      assert.include(branchHelp, "list")
      assert.include(branchHelp, "unfreeze")
      const grantHelp = (yield* run("http://127.0.0.1:1", "grant", "--help")).out.join("\n")
      assert.include(grantHelp, "list")
      const blockHelp = (yield* run("http://127.0.0.1:1", "block", "--help")).out.join("\n")
      assert.include(blockHelp, "list")
      const tokenHelp = (yield* run("http://127.0.0.1:1", "token", "--help")).out.join("\n")
      assert.include(tokenHelp, "request")
      const replaceHelp = (yield* run("http://127.0.0.1:1", "key", "replace", "--help")).out.join("\n")
      assert.include(replaceHelp, "credential-id")
      for (const flag of ["--label", "--for", "--env", "--host", "--allow", "--region", "--folder"]) {
        assert.notInclude(replaceHelp, flag)
      }
    }),
  )

  it.effect("scro key list prints this token's keys (plain, --table, --json) and refuses older proxies", () =>
    Effect.gen(function* () {
      const url = yield* serveAgentApi("laptop-claude", {
        token: {
          token: {
            id: "tok-1",
            agent_id: "laptop-claude",
            label: "laptop",
            expires_at: "2027-01-01T00:00:00Z",
            bound_at: "2026-12-06T00:00:00Z",
          },
          credentials: [
            {
              id: "github-a1b2c3d4",
              status: "stored",
              preset: "github",
              gate: "github",
              group: "github",
              label: "work",
              env: ["GH_TOKEN", "GITHUB_TOKEN"],
              placeholder: "scro-github-a1b2c3d4",
              hosts: ["api.github.com", "github.com"],
            },
            {
              id: "custom-k3n9x2ab",
              status: "stored",
              label: "team",
              env: ["TEAM_API_KEY"],
              placeholder: "scro-custom-k3n9x2ab",
              hosts: ["team.example.com"],
            },
            { id: "github-e5f6g7h8", status: "deleted" },
          ],
        },
      })
      const plain = yield* run(url, "key", "list")
      assert.deepStrictEqual(
        [plain.code, plain.out],
        [
          0,
          [
            "github-a1b2c3d4  github   work  GH_TOKEN, GITHUB_TOKEN",
            "custom-k3n9x2ab  custom   team  TEAM_API_KEY",
            "github-e5f6g7h8  deleted",
          ],
        ],
      )
      const table = yield* run(url, "key", "list", "--table")
      assert.deepStrictEqual(
        [table.code, table.out],
        [
          0,
          [
            "ID               SERVICE  LABEL  ENV",
            "---------------  -------  -----  ----------------------",
            "github-a1b2c3d4  github   work   GH_TOKEN, GITHUB_TOKEN",
            "custom-k3n9x2ab  custom   team   TEAM_API_KEY",
            "github-e5f6g7h8  deleted  -      -",
          ],
        ],
      )
      const asJson = yield* run(url, "key", "list", "--json").pipe(Effect.flatMap(json(TokenReply)))
      assert.strictEqual(asJson.credentials.length, 3)

      const emptyUrl = yield* serveAgentApi("laptop-claude", {
        token: {
          token: { id: "tok-2", agent_id: "laptop-claude", label: "", expires_at: "2027-01-01T00:00:00Z", bound_at: null },
          credentials: [],
        },
      })
      assert.deepStrictEqual((yield* run(emptyUrl, "key", "list")).out, ["no keys on this token"])
      assert.deepStrictEqual((yield* run(emptyUrl, "key", "list", "--table")).out, ["no keys on this token"])

      // Older proxy that does not serve GET /v1/token (returns 404 or 403 refAgentPath).
      const olderUrl = yield* serveAgentApi("laptop-claude")
      const older = yield* run(olderUrl, "key", "list")
      assert.deepStrictEqual(
        [older.code, older.err],
        [1, ["scro key list: this proxy process is older than the CLI; upgrade scro on the scro VM."]],
      )
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("noun-verb commands work beside hidden aliases and --table formats all four list commands", () =>
    Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const url = yield* serveAgentApi("laptop", {
        token: {
          token: { id: "tok-1", agent_id: "laptop", label: "", expires_at: "2027-01-01T00:00:00Z", bound_at: null },
          credentials: [{ id: "github-a1b2c3d4", status: "stored", preset: "github", label: "work", env: ["GH_TOKEN"] }],
        },
      })
      const id = yield* opened(browser, merge)
      const edits = tempFile("edits.json", JSON.stringify([{ _tag: "AddRule", rule: { action: "label.manage", repo: "octo/hello", mode: "allow" } }]))
      assert.strictEqual((yield* run(url, "policy", "propose", edits, "--reason", "Manage labels")).code, 0)

      // Bare `scro policy` and `scro policy show` produce the same policy output.
      const barePolicy = yield* run(url, "policy")
      const showPolicy = yield* run(url, "policy", "show")
      assert.deepStrictEqual([barePolicy.code, barePolicy.out], [0, showPolicy.out])

      // `policy check`, `vault wait`, `approval list/wait/withdraw`, `branch unfreeze`, `token request`.
      assert.strictEqual((yield* run(url, "policy", "check", "pr.merge", "octo/hello#12")).code, 2)
      assert.strictEqual((yield* run(url, "vault", "wait")).code, 0)
      assert.strictEqual((yield* run(url, "approval", "wait", id, "--timeout", "0s")).code, 2)
      const approvalTable = yield* run(url, "approval", "list", "--pending", "--table")
      assert.strictEqual(approvalTable.code, 0)
      assert.match(approvalTable.out[0] ?? "", /^ID\s+STATUS\s+TURN\s+SUMMARY\s+URL$/)
      assert.include(approvalTable.out[2] ?? "", id)

      const actionsTable = yield* run(url, "policy", "actions", "--table")
      assert.strictEqual(actionsTable.code, 0)
      assert.match(actionsTable.out[0] ?? "", /^ACTION\s+MODE\s+DESCRIPTION$/)
      assert.isTrue(actionsTable.out.some((line) => line.startsWith("pr.merge")))

      const proposalsTable = yield* run(url, "policy", "proposals", "--table")
      assert.strictEqual(proposalsTable.code, 0)
      assert.match(proposalsTable.out[0] ?? "", /^ID\s+GATE\s+STATE\s+REASON$/)
      assert.include(proposalsTable.out[2] ?? "", "Manage labels")

      // `--json --table` and `--table` on non-list commands are refused cleanly.
      const both = yield* run(url, "key", "list", "--json", "--table")
      assert.strictEqual(both.code, 1)
      assert.include(both.err.join("\n"), "--json and --table cannot be used together")
      const nonList = yield* run(url, "whoami", "--table")
      assert.strictEqual(nonList.code, 1)
      assert.include(nonList.err.join("\n"), "--table is for list replies")
      const doctorTable = yield* run(url, "doctor", "--table")
      assert.strictEqual(doctorTable.code, 1)
      assert.include(doctorTable.err.join("\n"), "--table is for list replies")

      assert.strictEqual((yield* run(url, "approval", "withdraw", id)).code, 0)
      const freeze = { repo: "octo/hello", branch: "feature-12", prRepo: "octo/hello", pr: 12, headSha: "a".repeat(40) }
      yield* (yield* FrozenBranches).freeze([freeze], "laptop", yield* Clock.currentTimeMillis)
      assert.strictEqual((yield* run(url, "branch", "unfreeze", "octo/hello#12")).code, 0)
      assert.strictEqual((yield* run(url, "token", "request", "--agent", "laptop", "--vault-host", "vault.example.com")).code, 0)
    }).pipe(Effect.scoped, Effect.provide(worldLayer(world()))),
  )

  it("proposals shows the reason the person gave for a reject", () => {
    const lines = formatProposals({
      policyVersion: 1,
      proposals: [
        {
          id: "p1",
          gate: "github",
          reason: "merge on acme/web",
          state: { _tag: "Rejected", createdAt: 0, rejectedAt: 1, reason: "Only develop, not main" },
          stale: false,
          url: "http://localhost:3000/proposals/p1",
        },
      ],
    })
    assert.deepStrictEqual(lines, ["p1  github  rejected; the person says: Only develop, not main  merge on acme/web"])
  })

  it("persona-02 §5: proposals names the edits the person applied when not all", () => {
    const lines = formatProposals({
      policyVersion: 2,
      proposals: [
        {
          id: "p2",
          gate: "github",
          reason: "sensible permissions",
          state: { _tag: "Applied", createdAt: 0, appliedAt: 1, version: 2, edits: [0, 2] },
          stale: false,
          url: "http://localhost:3000/proposals/p2",
        },
      ],
    })
    assert.deepStrictEqual(lines, [
      "p2  github  applied as version 2, edits 1, 3 only; the person left the others out  sensible permissions",
    ])
  })

  it("persona-03 §6: actions says writes on other owners are denied while no token covers them", () => {
    const lines = formatActions({
      policyVersion: 1,
      actions: [
        {
          name: "comment.create",
          description: "Create a comment",
          locked: false,
          highImpact: false,
          grantCap: "none",
          builtInGrantCap: "none",
          conditions: ["repo"],
          modes: { _tag: "ByOwner", listed: [{ owner: "acme", mode: "allow" }], other: "deny", otherWithToken: "ask" },
        },
      ],
      edits: editGuide,
      conditionTokens: [],
    })
    assert.include(lines[1] ?? "", "acme allow, other owners deny (no token covers them; ask once one does)")
  })

  it.effect("persona-03 §10: a call that skips the proxy process through SCRO_GATE_URL says to unset it", () =>
    Effect.gen(function* () {
      const url = yield* serveAgentApi(null)
      const result = yield* run(url, "whoami")
      assert.strictEqual(result.code, 1)
      assert.include(result.err[0] ?? "", "scro answered 401")
      assert.strictEqual(
        result.err[1],
        `scro trusts only calls the proxy process signs. SCRO_GATE_URL is set to ${url}, which skips the proxy process: unset it, and the CLI calls https://scro.agent through the proxy process.`,
      )
      const unreachable = yield* run("http://127.0.0.1:1", "whoami")
      assert.strictEqual(unreachable.code, 1)
      assert.include(unreachable.err[0] ?? "", "Could not reach scro")
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )
})

const sha = "a".repeat(40)
const world = () => {
  const w = new TestWorld()
  w.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: sha, title: "Fix typo", labels: [] })
  return w
}
const merge = {
  method: "PUT",
  url: "https://api.github.com/repos/octo/hello/pulls/12/merge",
  body: JSON.stringify({ sha, merge_method: "squash" }),
}

/** The proxy process's refusal while a restart keeps the vault locked, as `proxy/internal/proxy/refusal.go` words it. */
const restartLock =
  "scro: vault locked: scro restarted, which locks the vault, and the person was told; run scro wait, which returns once it is unlocked, then send the same request again"

/** An agent host that answers every call with the proxy's outage reply. */
const serveOutage = (body: { message: string; error?: string }) => Effect.gen(function* () {
  const server = createServer((_req, res) => {
    res.writeHead(503, { "content-type": "application/json" })
    res.end(`${JSON.stringify(body)}\n`)
  })
  yield* Effect.acquireRelease(
    Effect.callback<void>((resume) => {
      server.listen(0, "127.0.0.1", () => resume(Effect.void))
    }),
    () =>
      Effect.callback<void>((resume) => {
        server.closeAllConnections()
        server.close(() => resume(Effect.void))
      }),
  )
  const address = server.address()
  if (address === null || typeof address === "string") return yield* Effect.die("server has no port")
  return `http://127.0.0.1:${address.port}`
})

/** Opens an approval for `request`, runs out its hold and returns its id. */
const opened = (browser: TestBrowser, request: typeof merge) =>
  Effect.gen(function* () {
    const held = yield* Effect.forkChild(brokerCall(request))
    const [id = ""] = yield* pendingApprovals(browser)
    yield* runOutHold()
    yield* Fiber.join(held)
    return id
  })

describe("scro policy withdraw with an id from before the prp_ prefix", () => {
  // The second id reads as a long flag, the first as a cluster of short ones that holds -v.
  for (const legacyId of ["-X6HfTvTIVb9nicjZ2NezA", "--6HfTvTIVb9nicjZ2NezA"]) {
    it.effect(`withdraws ${legacyId}, with and without --, and with flags on either side`, () =>
      Effect.gen(function* () {
        const url = yield* serveAgentApi("laptop")
        const sql = yield* SqlClient.SqlClient
        const edits = tempFile("edits.json", JSON.stringify([{ _tag: "AddRule", rule: { action: "label.manage", repo: "octo/hello", mode: "allow" } }]))
        const created = yield* json(ProposalCreated)(yield* run(url, "policy", "propose", edits, "--reason", "Manage labels", "--json"))
        yield* sql`UPDATE proposals SET id = ${legacyId} WHERE id = ${created.id}`

        const plain = yield* run(url, "policy", "withdraw", legacyId)
        assert.strictEqual(plain.code, 0, plain.err.join("\n"))
        assert.deepStrictEqual(plain.out, [`withdrawn proposal ${legacyId} (github)`])
        for (const args of [
          ["policy", "withdraw", "--", legacyId],
          ["policy", "withdraw", legacyId, "--json"],
          ["--json", "policy", "withdraw", legacyId],
          ["--log-level", "error", "policy", "withdraw", "--json", legacyId],
        ]) {
          const again = yield* run(url, ...args)
          assert.strictEqual(again.code, 0, args.join(" "))
          assert.include(again.out.join("\n"), legacyId)
        }
      }).pipe(Effect.scoped, Effect.provide(testLayer)),
    )
  }

  it.effect("still prints the version and the help for flags, and rejects duplicate leading-dash ids", () =>
    Effect.gen(function* () {
      const versioned = yield* run("http://127.0.0.1:1", "policy", "withdraw", "-v")
      assert.include(versioned.out.join("\n"), version)
      const help = yield* run("http://127.0.0.1:1", "policy", "withdraw", "--help")
      assert.include(help.out.join("\n"), "proposal-id")
      const dup = yield* run("http://127.0.0.1:1", "policy", "withdraw", "-X6HfTvTIVb9nicjZ2NezA", "-X6HfTvTIVb9nicjZ2NezA")
      assert.notStrictEqual(dup.code, 0)
      assert.notInclude(dup.out.join("\n"), version)
    }),
  )
})

describe("scro bundle propose --wait", () => {
  it.effect("prints the id and the link before it waits, and keeps --json's stdout one document", () =>
    Effect.gen(function* () {
      yield* setUpPhone
      const url = yield* serveAgentApi("laptop")
      const member = JSON.stringify({
        gate: "github",
        scope: { action: "pr.merge", repo: "octo/hello", wholeRepo: false, targets: { base: "main", fork: false, sensitive: false } },
      })
      const waited = yield* run(url, "bundle", "propose", "demo", "--minutes", "15", "--uses", "3", "--member", member, "--wait", "--timeout", "0s", "--json")
      assert.strictEqual(waited.code, 2)
      assert.match(waited.err[0] ?? "", /^proposal: bdp_/)
      assert.strictEqual(waited.err[1], "review on scro: http://localhost:3000/approvals")
      const reply = yield* json(Schema.Struct({ proposal: Schema.Struct({ status: Schema.String }) }))(waited)
      assert.strictEqual(reply.proposal.status, "pending")
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )
})

describe("scro approvals and wait", () => {

  it.effect("approvals lists what the person must decide and wait follows the decision", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* setUpPhone
      const url = yield* serveAgentApi("laptop")
      const held = yield* Effect.forkChild(brokerCall(merge))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(held)

      const listed = yield* run(url, "approvals", "--pending")
      assert.deepStrictEqual(listed.out, [
        `${id}  pending  pr.merge octo/hello#12 base main  http://localhost:3000/approvals/${id}`,
        `  pending: the person has not decided. Tell them to approve pr.merge octo/hello#12 base main at http://localhost:3000/approvals/${id}, then run scro approval wait ${id}.`,
      ])

      const timingOut = yield* Effect.forkChild(run(url, "wait", id, "--timeout", "5s"))
      yield* holding(1)
      yield* settle
      yield* TestClock.adjust(5_000)
      const pending = yield* Fiber.join(timingOut)
      assert.strictEqual(pending.code, 2)
      assert.match(pending.out[0] ?? "", /^pending: the person has not decided/)

      const waiting = yield* Effect.forkChild(run(url, "wait", id))
      yield* holding(1)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      const approved = yield* Fiber.join(waiting)
      assert.strictEqual(approved.code, 0)
      assert.match(approved.out[0] ?? "", /^approved: send the same request again before \d\d:\d\d UTC \(in 15 min\)/)
      // persona-03 §8: after a killed command, the list says the next step too.
      const after = yield* run(url, "approvals")
      assert.match(after.out[1] ?? "", /^ {2}approved: send the same request again before /)

      assert.strictEqual((yield* run(url, "wait", "../x")).code, 1)
      assert.strictEqual((yield* run(url, "wait", id, "--timeout", "soon")).code, 1)
    }).pipe(Effect.scoped, Effect.provide(worldLayer(world()))),
  )

  it.effect("wait exits 3 on a denied approval and on an expired one", () => {
    const w = world()
    w.setPullRequest({ repo: "octo/hello", number: 13, base: "main", headSha: sha, title: "Fix another typo", labels: [] })
    return Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const url = yield* serveAgentApi("laptop")
      const deniedId = yield* opened(browser, merge)
      assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: deniedId })).status, 200)
      const denied = yield* run(url, "wait", deniedId)
      assert.strictEqual(denied.code, 3)
      assert.match(denied.out[0] ?? "", /^denied: the person denied pr\.merge octo\/hello#12/)

      const expiredId = yield* opened(browser, { ...merge, url: "https://api.github.com/repos/octo/hello/pulls/13/merge" })
      yield* TestClock.adjust(pendingTtlMs)
      const expired = yield* run(url, "wait", expiredId)
      assert.strictEqual(expired.code, 3)
      assert.match(expired.out[0] ?? "", /^expired: nobody approved pr\.merge octo\/hello#13/)

      const withdrawnId = yield* opened(browser, { ...merge, url: "https://api.github.com/repos/octo/hello/pulls/13/merge" })
      const withdrew = yield* run(url, "withdraw", withdrawnId)
      assert.strictEqual(withdrew.code, 0)
      assert.match(withdrew.out[0] ?? "", /^withdrawn: this agent withdrew this approval request/)
      const waited = yield* run(url, "wait", withdrawnId)
      assert.strictEqual(waited.code, 3)
      assert.strictEqual((yield* run(url, "withdraw", withdrawnId)).code, 1)
      assert.strictEqual((yield* run(url, "withdraw", "../x")).code, 1)
    }).pipe(Effect.scoped, Effect.provide(worldLayer(w)))
  })

  it.effect("wait exits 4 on an approval the restart check ended, since scro restarted before the person decided", () =>
    Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const url = yield* serveAgentApi("laptop")
      const id = yield* opened(browser, merge)
      const requestId = yield* findApprovalOn(id, (_gate, record) => Effect.succeed(record.requestId))
      ;(yield* TestVault).recordsGone = Option.some(new Set(Option.toArray(requestId)))
      assert.deepStrictEqual(yield* restartCheck, [id])
      const ended = yield* run(url, "wait", id)
      assert.strictEqual(ended.code, 4)
      assert.strictEqual(
        ended.out[0],
        "expired: scro restarted before the person decided, so this approval ended. Send the same request again: it asks the person again.",
      )
    }).pipe(Effect.scoped, Effect.provide(worldLayer(world()))),
  )

  it.effect("wait with no id returns once scro answers; either form exits 2 when scro still does not answer at its timeout", () =>
    Effect.gen(function* () {
      const url = yield* serveAgentApi("laptop")
      const up = yield* run(url, "wait")
      assert.deepStrictEqual([up.code, up.out[0]], [0, "machine laptop"])
      const down = yield* serveOutage({ message: restartLock })
      for (const [args, cmd] of [
        [["wait"], "scro vault wait"],
        [["wait", "apr_x1y2z3"], "scro approval wait"],
      ] as const) {
        const still = yield* run(down, ...args, "--timeout", "0s")
        assert.strictEqual(still.code, 2)
        assert.deepStrictEqual(still.err, [restartLock, `scro still does not answer. Run ${cmd} again.`])
      }
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("wait reports the update version and an update-specific timeout", () =>
    Effect.gen(function* () {
      const message = "scro is updating to v0.10.1. It will answer again shortly. Run scro vault wait."
      const down = yield* serveOutage({ message, error: "updating" })
      const result = yield* run(down, "vault", "wait", "--timeout", "0s")
      assert.strictEqual(result.code, 2)
      assert.deepStrictEqual(result.err, [message, "The update is still in progress. Run scro vault wait again."])
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("wait waits 90 s by default, then exits 2 while the approval is pending", () =>
    Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const url = yield* serveAgentApi("laptop")
      const id = yield* opened(browser, merge)
      const signals = yield* ApprovalSignals
      const waiting = yield* Effect.forkChild(run(url, "wait", id))
      yield* holding(1)
      const readAgain = yield* signals.nextListen
      yield* settle
      // The agent API holds a read 60 s at most, so the CLI reads again for the 30 s left.
      yield* TestClock.adjust(60_000)
      const next = yield* Effect.raceFirst(
        Deferred.await(readAgain).pipe(Effect.as("read again")),
        Fiber.join(waiting).pipe(Effect.as("done")),
      )
      assert.strictEqual(next, "read again")
      yield* settle
      yield* TestClock.adjust(29_999)
      yield* settle
      assert.strictEqual(yield* signals.listening, 1, "the second read still waits at 89.999 s")
      yield* TestClock.adjust(1)
      yield* settle
      assert.strictEqual(yield* signals.listening, 0, "no read waits past 90 s")
      const pending = yield* Fiber.join(waiting)
      assert.strictEqual(pending.code, 2)
      assert.match(pending.out[0] ?? "", /^pending: the person has not decided/)
    }).pipe(Effect.scoped, Effect.provide(worldLayer(world()))),
  )
})

/** Every command's path under `scro`, such as `whoami` and `setup aws`. */
const leafCommands = (command: Command.Command.Any, path: ReadonlyArray<string> = []): ReadonlyArray<string> => {
  const children = command.subcommands.flatMap((group) => group.commands)
  return children.length === 0 ? [path.join(" ")] : children.flatMap((child) => leafCommands(child, [...path, child.name]))
}

describe("scro --json", () => {
  it.effect("prints the reply of every command that has one as JSON", () =>
    Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const url = yield* serveAgentApi("laptop", {
        token: {
          token: { id: "tok-1", agent_id: "laptop", label: "", expires_at: "2027-01-01T00:00:00Z", bound_at: null },
          credentials: [{ id: "github-a1b2c3d4", status: "stored", preset: "github", label: "work", env: ["GH_TOKEN"] }],
        },
      })
      const id = yield* opened(browser, merge)
      const held2 = yield* Effect.forkChild(brokerCall({ ...merge, url: "https://api.github.com/repos/octo/hello/pulls/13/merge" }))
      yield* settle
      yield* runOutHold()
      yield* Fiber.join(held2)
      const id2 = (yield* pendingApprovals(browser)).find((p) => p !== id) ?? ""
      const edits = tempFile("edits.json", JSON.stringify([{ _tag: "AddRule", rule: { action: "label.manage", repo: "octo/hello", mode: "allow" } }]))
      const toWithdraw = yield* json(ProposalCreated)(
        yield* run(url, "policy", "propose", edits, "--reason", "To withdraw in json test", "--json"),
      )
      const machine = fixture()
      chmodSync(machine.home, 0o700)
      machine.gh(undefined)
      const freeze = { repo: "octo/hello", branch: "feature-12", prRepo: "octo/hello", pr: 12, headSha: "a".repeat(40) }
      yield* (yield* FrozenBranches).freeze([freeze], "laptop", yield* Clock.currentTimeMillis)
      const table: ReadonlyArray<readonly [string, ReadonlyArray<string>, Schema.Decoder<unknown>]> = [
        ["whoami", [], Whoami],
        ["key list", [], TokenReply],
        ["key presets", [], Schema.Struct({ presets: Schema.Array(Schema.String) })],
        ["approval list", ["--pending"], AgentApprovals],
        ["approval wait", [id, "--timeout", "0s"], AgentApproval],
        ["approval withdraw", [id], AgentApproval],
        ["grant list", [], AgentGrants],
        ["block list", [], AgentBlocksReply],
        ["vault wait", ["--timeout", "0s"], Whoami],
        ["policy show", [], PolicyReply],
        ["policy actions", [], ActionsReply],
        ["policy check", ["pr.merge", "octo/hello#12"], CanAnswer],
        ["policy propose", [edits, "--reason", "Manage labels on octo/hello"], ProposalCreated],
        ["policy proposals", [], AgentProposals],
        ["policy withdraw", [toWithdraw.id], AgentProposal],
        ["bundle list", [], Schema.Struct({ templates: Schema.Array(Schema.Unknown), proposals: Schema.Array(Schema.Unknown), activations: Schema.Array(Schema.Unknown) })],
        ["branch list", [], Schema.Struct({ frozenBranches: Schema.Array(AgentFrozenBranch) })],
        ["branch unfreeze", ["octo/hello#12"], UnfreezeRequested],
        ["token request", ["--agent", "laptop", "--vault-host", "vault.example.com"], Schema.Struct({ url: Schema.String, agentId: Schema.String })],
        ["github token-url", [], Schema.Struct({ url: Schema.String })],
        ["cloudflare token-url", ["--permission", "dns:edit"], Schema.Struct({ url: Schema.String, warnings: Schema.Array(Schema.String) })],
        ["doctor", [], Schema.Struct({ findings: Schema.Array(Schema.Unknown), skills: Schema.Array(Schema.Unknown) })],
        ["setup cloudflare", ["--remove"], Schema.Struct({ action: Schema.String, path: Schema.String, cfShim: Schema.Literal("withheld") })],
        ["setup e2b", ["--remove"], Schema.Struct({ action: Schema.String, path: Schema.String })],
        ["setup fly", ["--remove"], Schema.Struct({ action: Schema.String, path: Schema.String, flyctlPath: Schema.String })],
        ["setup gh", ["--remove"], Schema.Struct({ action: Schema.String, path: Schema.String })],
        ["setup hcloud", ["--remove"], Schema.Struct({ action: Schema.String, path: Schema.String })],
        ["setup railway", ["--remove"], Schema.Struct({ action: Schema.String, path: Schema.String })],
        ["setup gateway", ["--remove"], Schema.Struct({ action: Schema.String, gatewayFile: Schema.String })],
        ["setup ssh", ["--remove"], Schema.Struct({ action: Schema.String, changed: Schema.Boolean, lifeline: Schema.Boolean })],
        ["ssh status", [], Schema.Struct({ installed: Schema.Boolean, set_up: Schema.Boolean, lifeline: Schema.Boolean, gaps: Schema.Array(Schema.String), agent: Schema.NullOr(Schema.Unknown) })],
        ["setup skill", [], Schema.Struct({ skills: Schema.Array(Schema.Unknown) })],
        // Hidden top-level aliases kept for one release
        ["actions", [], ActionsReply],
        ["can", ["pr.merge", "octo/hello#12"], CanAnswer],
        ["propose", [edits, "--reason", "Manage labels on octo/hello"], ProposalCreated],
        ["proposals", [], AgentProposals],
        ["approvals", ["--pending"], AgentApprovals],
        ["wait", [id2, "--timeout", "0s"], AgentApproval],
        ["withdraw", [id2], AgentApproval],
        ["request-unfreeze", ["octo/hello#12"], UnfreezeRequested],
        ["mint-request", ["--agent", "laptop", "--vault-host", "vault.example.com"], Schema.Struct({ url: Schema.String, agentId: Schema.String })],
        [
          "forwarder confinement status",
          [],
          Schema.Struct({
            mode: Schema.Literals(["none", "sandbox"]),
            source: Schema.String,
            backend: Schema.String,
            network_boundary: Schema.String,
            ready: Schema.Boolean,
          }),
        ],
        [
          "forwarder confinement check",
          [],
          Schema.Struct({
            ok: Schema.Boolean,
            backend: Schema.String,
            network_boundary: Schema.String,
          }),
        ],
        [
          "forwarder confinement set",
          ["none"],
          Schema.Struct({
            mode: Schema.Literals(["none", "sandbox"]),
            version: Schema.Literal(1),
            updated_at: Schema.String,
            path: Schema.String,
          }),
        ],
        [
          "forwarder confinement why",
          ["/etc/hosts"],
          Schema.Struct({
            allowed: Schema.Boolean,
            kind: Schema.Literals(["path", "host"]),
            target: Schema.String,
            resolved: Schema.String,
            backend: Schema.String,
            network_boundary: Schema.String,
            category: Schema.String,
            reason: Schema.String,
          }),
        ],
      ]
      // run hands --json to the command it runs, mcp speaks MCP's JSON-RPC, and the rest print text.
      const noReply = [
        "add-key",
        "approval ack",
        "approval reply",
        "audit export wait",
        "audit export withdraw",
        "bundle ack",
        "bundle delete withdraw",
        "bundle propose withdraw",
        "bundle reply",
        "bundle request",
        "bundle revoke",
        "bundle show",
        "bundle wait",
        "config get",
        "config set",
        "config unset",
        "gateway",
        "import",
        "key add",
        "key add-batch",
        "key delete",
        "key import",
        "key names",
        "key release",
        "key replace",
        "key request",
        "key rules propose",
        "mcp adopt",
        "mcp wrap",
        "pg target put",
        "release-key",
        "request-key",
        "request-names",
        "run",
        "session end",
        "session fork",
        "session init",
        "session list",
        "session spawn",
        "setup aws",
        "setup azure",
        "setup env",
        "setup forwarder",
        "setup gcloud",
        "setup google-workspace",
        "setup laptop",
        "skill",
        "ssh agent",
        "ssh dial",
        "ssh key create",
        "ssh key import",
        "ssh target add",
        "ssh target put",
      ]
      // ssh/commands.test.ts reads these from a fake SSH broker, which this gate server is not.
      const sshLists = ["ssh key list", "ssh key pubkey", "ssh target list"]
      // The attestation JSON test in attest.test.ts supplies a pinned fixture signing key.
      // self upgrade JSON output is tested in self-upgrade.test.ts (it does not call the gate server).
      assert.deepStrictEqual([...table.map(([name]) => name), "attest", "self upgrade", ...sshLists, ...noReply].toSorted(), leafCommands(scro).toSorted())
      for (const [name, args, reply] of table) {
        const result = yield* runCli({ url, machine: machine.layer() }, ...name.split(" "), "--json", ...args)
        const printed = result.out.join("\n")
        assert.isTrue(Result.isSuccess(Schema.decodeUnknownResult(Schema.fromJsonString(reply))(printed)), `${name}: ${printed}`)
      }
    }).pipe(
      Effect.scoped,
      Effect.provide(
        worldLayer(
          (() => {
            const w = world()
            w.setPullRequest({ repo: "octo/hello", number: 13, base: "main", headSha: sha, title: "Fix another typo", labels: [] })
            return w
          })(),
        ),
      ),
    ),
  )
})

describe("terminal output", () => {
  it("shows control, bidi and separator characters as code points", () => {
    assert.strictEqual(
      escapeTerminal("a\u001b[31mb\u0007\u009b\u202e\u2028\u200bc\n"),
      "a⟨U+001B⟩[31mb⟨U+0007⟩⟨U+009B⟩⟨U+202E⟩⟨U+2028⟩⟨U+200B⟩c⟨U+000A⟩",
    )
  })

  it("keeps JSON valid while escaping what a terminal acts on", () => {
    const value = { s: "a\u001b\u007f\u009b\u202e\u{E0001}b" }
    const text = terminalJson(value)
    // Pretty JSON keeps its own line breaks; no other C0, C1 or bidi character remains.
    const unsafe = Array.from(text).filter((c) => c !== "\n" && /[\p{Cc}\p{Cf}]/u.test(c))
    assert.deepStrictEqual(unsafe, [])
    assert.deepStrictEqual(JSON.parse(text), value)
  })
})

describe("scro state reads (whoami policyVersions, grant list, block list, branch list, policy proposals --gate)", () => {
  it.effect("whoami shows per-gate policyVersions in text and JSON when non-GitHub gates are signed", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* setUpPhone
      yield* signPolicy(browser, phone, { base: null, policy: defaultPolicy(["acme"]), confirmLoosening: true })
      const url = yield* serveAgentApi("laptop-claude")
      const hetznerJson = yield* run(url, "policy", "show", "--gate", "hetzner", "--json")
      const hetznerPolicy = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ policy: Schema.Unknown })))(hetznerJson.out.join("\n"))
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "hetzner", base: null, policy: hetznerPolicy.policy })
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)

      const plain = yield* run(url, "whoami")
      assert.strictEqual(plain.code, 0)
      assert.include(plain.out, "Policy versions:")
      assert.include(plain.out, "  github: v1")
      assert.include(plain.out, "  hetzner: v1")

      const asJson = yield* run(url, "whoami", "--json").pipe(Effect.flatMap(json(Whoami)))
      assert.strictEqual(asJson.policyVersion, 1)
      assert.strictEqual(asJson.policyVersions?.github, 1)
      assert.strictEqual(asJson.policyVersions?.hetzner, 1)
      assert.strictEqual(asJson.policyVersions?.aws, null)
    }).pipe(Effect.scoped, Effect.provide(testLayer)),
  )

  it.effect("grant list, block list, branch list, and policy proposals --gate print plain, table and JSON", () =>
    Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const url = yield* serveAgentApi("laptop")
      const now = yield* Clock.currentTimeMillis
      // Empty states
      assert.deepStrictEqual((yield* run(url, "grant", "list")).out, ["no active grants"])
      assert.deepStrictEqual((yield* run(url, "block", "list")).out, ["no active blocks, standing denies or frozen branches"])
      assert.deepStrictEqual((yield* run(url, "branch", "list")).out, ["no frozen branches"])

      const approvalId = yield* opened(browser, merge)

      // Seed active grant, block, frozen branch, and two-gate proposals.
      yield* (yield* GrantStore).create({
        approvalId,
        scope: {
          agentId: "laptop",
          action: "git.push",
          repo: "acme/web",
          wholeRepo: false,
          targets: { branch: "feat" },
          limit: { minutes: 30, uses: 4 },
        },
        now,
      })
      yield* (yield* AgentBlocks).replace([{ agentId: "laptop", instanceId: null, until: now + 3_600_000 }], now)
      yield* (yield* FrozenBranches).freeze(
        [{ prRepo: "acme/web", pr: 7, repo: "acme/web", branch: "feat", headSha: "c".repeat(40) }],
        "laptop",
        now,
      )

      const grantsPlain = yield* run(url, "grant", "list")
      assert.strictEqual(grantsPlain.code, 0)
      assert.include(grantsPlain.out.join("\n"), "git.push")
      assert.include(grantsPlain.out.join("\n"), "0/4 uses")
      const grantsTable = yield* run(url, "grant", "list", "--table")
      assert.match(grantsTable.out[0] ?? "", /^ID\s+GATE\s+ACTION\s+USES\s+EXPIRES\s+REACH$/)
      const grantsAws = yield* run(url, "grant", "list", "--gate", "aws")
      assert.deepStrictEqual(grantsAws.out, ["no active grants"])

      const blocksPlain = yield* run(url, "block", "list")
      assert.strictEqual(blocksPlain.code, 0)
      assert.include(blocksPlain.out.join("\n"), "blocked: the person blocked every request from this agent")
      assert.include(blocksPlain.out.join("\n"), "Frozen branches:")
      assert.include(blocksPlain.out.join("\n"), "acme/web#7")

      const branchTable = yield* run(url, "branch", "list", "--table")
      assert.match(branchTable.out[0] ?? "", /^PR\s+BRANCH\s+HEAD\s+TRIGGER\s+UNFREEZE ASKED$/)
      assert.include(branchTable.out.join("\n"), "acme/web#7")

      const ghEdits = tempFile("gh-edits.json", JSON.stringify([{ _tag: "AddRule", rule: { action: "label.manage", repo: "acme/web", mode: "allow" } }]))
      const hzEdits = tempFile("hz-edits.json", JSON.stringify([{ _tag: "AddRule", rule: { action: "server.delete", server: "ci-*", mode: "allow" } }]))
      assert.strictEqual((yield* run(url, "policy", "propose", ghEdits, "--reason", "GH labels")).code, 0)
      assert.strictEqual((yield* run(url, "policy", "propose", "--gate", "hetzner", hzEdits, "--reason", "HZ servers")).code, 0)

      const hzProposals = yield* run(url, "policy", "proposals", "--gate", "hetzner", "--json").pipe(Effect.flatMap(json(AgentProposals)))
      assert.strictEqual(hzProposals.gate, "hetzner")
      assert.deepStrictEqual(hzProposals.proposals.map((p) => p.gate), ["hetzner"])
    }).pipe(Effect.scoped, Effect.provide(worldLayer(world()))),
  )

  it.effect("forwarder confinement why explains path and host rules in plain text and JSON", () =>
    Effect.gen(function* () {
      const url = yield* serveAgentApi("laptop")
      const machine = fixture()
      chmodSync(machine.home, 0o700)
      const scroDir = join(machine.home, ".config", "scro")
      const { mkdirSync } = yield* Effect.promise(() => import("node:fs"))
      mkdirSync(scroDir, { recursive: true, mode: 0o700 })
      writeFileSync(join(scroDir, "ca.pem"), "ca\n", { mode: 0o644 })
      writeFileSync(join(scroDir, "env"), "export HTTPS_PROXY=http://laptop:scrofw_root@localhost:49050\n", { mode: 0o600 })

      const envPlain = yield* runCli(
        { url, machine: machine.layer() },
        "forwarder",
        "confinement",
        "why",
        join(scroDir, "env"),
      )
      assert.strictEqual(envPlain.code, 0, envPlain.err.join("\n"))
      assert.include(envPlain.out, "Allowed: no")
      assert.include(envPlain.out, "Kind: path")
      assert.include(envPlain.out, "Operation: read")
      assert.include(envPlain.out, "Category: scro-secrets")

      const WhyReply = Schema.Struct({
        allowed: Schema.Boolean,
        kind: Schema.Literals(["path", "host"]),
        profile: Schema.optionalKey(Schema.Literals(["command", "whole-agent"])),
        target: Schema.String,
        resolved: Schema.String,
        op: Schema.optionalKey(Schema.Literals(["read", "write"])),
        namespace: Schema.optionalKey(Schema.Literals(["host", "sandbox"])),
        context: Schema.optionalKey(Schema.Literals(["active-session", "prospective"])),
        backend: Schema.String,
        network_boundary: Schema.String,
        category: Schema.String,
        reason: Schema.String,
      })

      const caJson = yield* runCli(
        { url, machine: machine.layer() },
        "forwarder",
        "confinement",
        "why",
        join(scroDir, "ca.pem"),
        "--op",
        "read",
        "--json",
      )
      assert.strictEqual(caJson.code, 0, caJson.err.join("\n"))
      const parsedCa = yield* json(WhyReply)(caJson)
      assert.strictEqual(parsedCa.allowed, true)
      assert.strictEqual(parsedCa.category, "scro-ca")

      // nonexistent relative paths containing '/' auto-detect as path (not host)
      const relPathJson = yield* runCli(
        { url, machine: machine.layer() },
        "forwarder",
        "confinement",
        "why",
        "src/new-file.ts",
        "--op",
        "write",
        "--json",
      )
      assert.strictEqual(relPathJson.code, 0, relPathJson.err.join("\n"))
      const parsedRel = yield* json(WhyReply)(relPathJson)
      assert.strictEqual(parsedRel.kind, "path")

      const badAgent = yield* runCli(
        { url, machine: machine.layer() },
        "forwarder",
        "confinement",
        "why",
        "localhost:49050",
        "--agent",
        "../bad",
      )
      assert.strictEqual(badAgent.code, 1)

      const hostJson = yield* runCli(
        { url, machine: machine.layer() },
        "forwarder",
        "confinement",
        "why",
        "localhost:49050",
        "--kind",
        "host",
        "--json",
      )
      assert.strictEqual(hostJson.code, 0, hostJson.err.join("\n"))
      const parsedHost = yield* json(WhyReply)(hostJson)
      assert.strictEqual(parsedHost.kind, "host")
      assert.strictEqual(parsedHost.resolved, "localhost:49050")

      const waFlagJson = yield* runCli(
        { url, machine: machine.layer() },
        "forwarder",
        "confinement",
        "why",
        "https://api.github.com",
        "--profile",
        "whole-agent",
        "--json",
      )
      assert.strictEqual(waFlagJson.code, 0, waFlagJson.err.join("\n"))
      const parsedWa = yield* json(WhyReply)(waFlagJson)
      assert.strictEqual(parsedWa.kind, "host")
      assert.strictEqual(parsedWa.context, "prospective")
      if (parsedWa.backend === "linux-bwrap") {
        assert.strictEqual(parsedWa.allowed, false)
        assert.strictEqual(parsedWa.network_boundary, "isolated-uds-bridge")
      }

      // Linux whole-agent distinguishes host vs in-namespace sandbox loopback.
      const hostLoopback = yield* runCli(
        { url, machine: machine.layer() },
        "forwarder",
        "confinement",
        "why",
        "127.0.0.1:8444",
        "--kind",
        "host",
        "--profile",
        "whole-agent",
        "--json",
      )
      assert.strictEqual(hostLoopback.code, 0, hostLoopback.err.join("\n"))
      const parsedHostLoop = yield* json(WhyReply)(hostLoopback)
      assert.strictEqual(parsedHostLoop.allowed, false)
      assert.strictEqual(parsedHostLoop.context, "prospective")
      if (parsedHostLoop.backend === "linux-bwrap") {
        assert.strictEqual(parsedHostLoop.namespace, "host")
        assert.include(parsedHostLoop.reason, "--namespace sandbox")
      }

      const sandboxLoopback = yield* runCli(
        { url, machine: machine.layer() },
        "forwarder",
        "confinement",
        "why",
        "127.0.0.1:3000",
        "--kind",
        "host",
        "--profile",
        "whole-agent",
        "--namespace",
        "sandbox",
        "--json",
      )
      assert.strictEqual(sandboxLoopback.code, 0, sandboxLoopback.err.join("\n"))
      const parsedSandboxLoop = yield* json(WhyReply)(sandboxLoopback)
      if (parsedSandboxLoop.backend === "linux-bwrap") {
        assert.strictEqual(parsedSandboxLoop.allowed, true)
        assert.strictEqual(parsedSandboxLoop.namespace, "sandbox")
        assert.strictEqual(parsedSandboxLoop.category, "loopback-port")
      }

      // Plain-text prospective context explains ephemeral assignment.
      const prospectivePlain = yield* runCli(
        { url, machine: machine.layer() },
        "forwarder",
        "confinement",
        "why",
        "127.0.0.1:8444",
        "--kind",
        "host",
        "--profile",
        "whole-agent",
      )
      assert.strictEqual(prospectivePlain.code, 0, prospectivePlain.err.join("\n"))
      assert.include(prospectivePlain.out.join("\n"), "Context: prospective")

      // Active-session relocated HOME, TMPDIR, omitted --profile default, runtime-bound launcher,
      // and Linux host-vs-sandbox bridge port namespace parity.
      const activeRoot = mkdtempSync(join(tmpdir(), "scro-why-active-"))
      const hostToolsRoot = mkdtempSync(join(tmpdir(), "scro-why-host-tools-"))
      const activeHome = join(activeRoot, "home")
      const activeTmp = join(activeRoot, "tmp")
      const activeRepo = join(activeRoot, "repo")
      const boundLauncherDir = join(hostToolsRoot, "node_modules", "mycli", "bin")
      const boundLauncherFile = join(boundLauncherDir, "launcher.mjs")
      mkdirSync(activeHome, { recursive: true, mode: 0o700 })
      mkdirSync(activeTmp, { recursive: true, mode: 0o700 })
      mkdirSync(activeRepo, { recursive: true, mode: 0o700 })
      mkdirSync(boundLauncherDir, { recursive: true, mode: 0o755 })
      writeFileSync(boundLauncherFile, "export {}\n", { mode: 0o755 })
      const roBindRoot = join(hostToolsRoot, "node_modules")
      const activeLayer = Layer.succeed(
        AgentMachine,
        AgentMachine.of({
          home: activeHome,
          cwd: activeRepo,
          etc: "/etc",
          env: {
            HOME: activeHome,
            TMPDIR: activeTmp,
            SCRO_CONFINEMENT_ACTIVE: "1",
            SCRO_CONFINEMENT_PROFILE: "whole-agent",
            SCRO_SANDBOX_TEMP_DIR: activeRoot,
            SCRO_CONFINEMENT_RO_BINDS: JSON.stringify([roBindRoot]),
            HTTPS_PROXY: "http://laptop:scrofw_s_tok@localhost:49101",
            PATH: "/usr/bin:/bin",
          },
        }),
      )
      // 1. Omitting --profile inside active whole-agent session defaults to whole-agent + active-session.
      const omittedProfileHost = yield* runCli(
        { url, machine: activeLayer },
        "forwarder",
        "confinement",
        "why",
        "https://api.github.com",
        "--kind",
        "host",
        "--json",
      )
      // 2. Explicitly requesting --profile command inside active whole-agent session is prospective.
      const explicitCommandProfile = yield* runCli(
        { url, machine: activeLayer },
        "forwarder",
        "confinement",
        "why",
        "https://api.github.com",
        "--kind",
        "host",
        "--profile",
        "command",
        "--json",
      )
      // 3. Rewritten bridge port queried in host vs sandbox namespace.
      const activeBridgeHostNs = yield* runCli(
        { url, machine: activeLayer },
        "forwarder",
        "confinement",
        "why",
        "localhost:49101",
        "--kind",
        "host",
        "--json",
      )
      const activeBridgeSandboxNs = yield* runCli(
        { url, machine: activeLayer },
        "forwarder",
        "confinement",
        "why",
        "localhost:49101",
        "--kind",
        "host",
        "--namespace",
        "sandbox",
        "--json",
      )
      // 4. Runtime-bound launcher reported allowed (read) and denied (write) without --profile.
      const activeLauncherRead = yield* runCli(
        { url, machine: activeLayer },
        "forwarder",
        "confinement",
        "why",
        boundLauncherFile,
        "--op",
        "read",
        "--json",
      )
      const activeLauncherWrite = yield* runCli(
        { url, machine: activeLayer },
        "forwarder",
        "confinement",
        "why",
        boundLauncherFile,
        "--op",
        "write",
        "--json",
      )
      const activeHomeCheck = yield* runCli(
        { url, machine: activeLayer },
        "forwarder",
        "confinement",
        "why",
        join(activeHome, ".cache", "tool"),
        "--op",
        "write",
        "--json",
      )
      const activeTmpCheck = yield* runCli(
        { url, machine: activeLayer },
        "forwarder",
        "confinement",
        "why",
        join(activeTmp, "scratch.txt"),
        "--op",
        "write",
        "--json",
      )
      const activeSkillCheck = yield* runCli(
        { url, machine: activeLayer },
        "forwarder",
        "confinement",
        "why",
        join(activeHome, ".claude", "skills", "scro", "SKILL.md"),
        "--op",
        "read",
        "--json",
      )
      rmSync(activeRoot, { recursive: true, force: true })
      rmSync(hostToolsRoot, { recursive: true, force: true })
      for (const r of [
        omittedProfileHost,
        explicitCommandProfile,
        activeBridgeHostNs,
        activeBridgeSandboxNs,
        activeLauncherRead,
        activeLauncherWrite,
        activeHomeCheck,
        activeTmpCheck,
        activeSkillCheck,
      ]) {
        assert.strictEqual(r.code, 0, r.err.join("\n"))
      }
      const parsedOmitted = yield* json(WhyReply)(omittedProfileHost)
      assert.strictEqual(parsedOmitted.profile, "whole-agent")
      assert.strictEqual(parsedOmitted.context, "active-session")
      assert.strictEqual(parsedOmitted.allowed, false)

      const parsedExplicitCmd = yield* json(WhyReply)(explicitCommandProfile)
      assert.strictEqual(parsedExplicitCmd.profile, "command")
      assert.strictEqual(parsedExplicitCmd.context, "prospective")

      // Inside a command-mode active session (SCRO_CONFINEMENT_ACTIVE=1 without SCRO_CONFINEMENT_PROFILE),
      // querying --profile whole-agent must report prospective rather than active-session.
      const cmdActiveLayer = Layer.succeed(
        AgentMachine,
        AgentMachine.of({
          home: activeHome,
          cwd: activeRepo,
          etc: "/etc",
          env: {
            HOME: activeHome,
            SCRO_CONFINEMENT_ACTIVE: "1",
            HTTPS_PROXY: "http://laptop:scrofw_s_tok@localhost:49101",
            PATH: "/usr/bin:/bin",
          },
        }),
      )
      const cmdAskingWa = yield* runCli(
        { url, machine: cmdActiveLayer },
        "forwarder",
        "confinement",
        "why",
        "localhost:49101",
        "--kind",
        "host",
        "--profile",
        "whole-agent",
        "--json",
      )
      assert.strictEqual(cmdAskingWa.code, 0, cmdAskingWa.err.join("\n"))
      const parsedCmdAskingWa = yield* json(WhyReply)(cmdAskingWa)
      assert.strictEqual(parsedCmdAskingWa.profile, "whole-agent")
      assert.strictEqual(parsedCmdAskingWa.context, "prospective")

      const parsedBridgeHost = yield* json(WhyReply)(activeBridgeHostNs)
      const parsedBridgeSandbox = yield* json(WhyReply)(activeBridgeSandboxNs)
      assert.strictEqual(parsedBridgeHost.profile, "whole-agent")
      assert.strictEqual(parsedBridgeHost.context, "active-session")
      if (parsedBridgeHost.backend === "linux-bwrap") {
        // Under --unshare-net, host loopback port 49101 is NOT host-namespace reachable;
        // sandbox namespace owns the active inner bridge listener.
        assert.strictEqual(parsedBridgeHost.allowed, false)
        assert.strictEqual(parsedBridgeHost.namespace, "host")
        assert.strictEqual(parsedBridgeSandbox.allowed, true)
        assert.strictEqual(parsedBridgeSandbox.namespace, "sandbox")
        assert.strictEqual(parsedBridgeSandbox.category, "leased-endpoint")
      } else if (parsedBridgeHost.backend === "darwin-seatbelt") {
        assert.strictEqual(parsedBridgeHost.allowed, true)
        assert.strictEqual(parsedBridgeHost.category, "leased-endpoint")
      }

      const parsedLauncherRead = yield* json(WhyReply)(activeLauncherRead)
      const parsedLauncherWrite = yield* json(WhyReply)(activeLauncherWrite)
      assert.strictEqual(parsedLauncherRead.profile, "whole-agent")
      assert.strictEqual(parsedLauncherRead.context, "active-session")
      assert.strictEqual(parsedLauncherRead.allowed, true)
      assert.strictEqual(parsedLauncherWrite.allowed, false)

      const parsedActiveHome = yield* json(WhyReply)(activeHomeCheck)
      const parsedActiveTmp = yield* json(WhyReply)(activeTmpCheck)
      const parsedActiveSkill = yield* json(WhyReply)(activeSkillCheck)
      assert.strictEqual(parsedActiveHome.profile, "whole-agent")
      assert.strictEqual(parsedActiveHome.context, "active-session")
      assert.strictEqual(parsedActiveTmp.context, "active-session")
      assert.strictEqual(parsedActiveSkill.context, "active-session")
      if (parsedActiveHome.backend === "darwin-seatbelt") {
        assert.strictEqual(parsedActiveHome.allowed, true)
        assert.strictEqual(parsedActiveTmp.allowed, true)
        assert.strictEqual(parsedActiveSkill.allowed, true)
      }
    }).pipe(Effect.scoped, Effect.provide(worldLayer(world()))),
  )

  it.effect("matches SCRO_CONFINEMENT_AGENT_ID and SCRO_CONFINEMENT_PROFILE across both Darwin and Linux ForwarderSystem fixtures", () =>
    Effect.gen(function* () {
      const { mkdirSync } = yield* Effect.promise(() => import("node:fs"))
      const url = yield* serveAgentApi("laptop-claude")
      const WhyReply = Schema.Struct({
        allowed: Schema.Boolean,
        kind: Schema.String,
        profile: Schema.String,
        context: Schema.String,
        backend: Schema.String,
        category: Schema.String,
        namespace: Schema.optionalKey(Schema.String),
      })

      const extracted = {
        proxyUrl: "http://box-a:scrofw_s_tok@localhost:49101",
        caVars: {},
        placeholders: {},
      }
      // Launching a new command-mode or whole-agent session sets SCRO_CONFINEMENT_AGENT_ID
      // and strips inherited stale profile/agent/bind/temp values.
      const staleParentEnv = {
        PATH: "/usr/bin:/bin",
        SCRO_CONFINEMENT_ACTIVE: "1",
        SCRO_CONFINEMENT_PROFILE: "whole-agent",
        SCRO_CONFINEMENT_AGENT_ID: "stale-agent",
        SCRO_CONFINEMENT_RO_BINDS: '["/tmp/stale-bind"]',
        SCRO_SANDBOX_TEMP_DIR: "/tmp/stale-temp",
      }
      const cmdChild = buildConfinedChildEnv({
        parentEnv: staleParentEnv,
        extracted,
        sessionProxyUrl: "http://box-b:scrofw_s_new@localhost:49102",
        home: "/tmp/home-b",
        caBundlePath: "/tmp/home-b/.config/scro/ca-bundle.pem",
        agentId: "box-b",
        isLinuxBwrap: true,
      })
      assert.strictEqual(cmdChild[CONFINEMENT_PROFILE_ENV], "command")
      assert.strictEqual(cmdChild[CONFINEMENT_AGENT_ID_ENV], "box-b")
      assert.isUndefined(cmdChild[CONFINEMENT_RO_BINDS_ENV])
      assert.isUndefined(cmdChild[SANDBOX_TEMP_DIR_ENV])

      const waChild = buildWholeAgentChildEnv({
        parentEnv: staleParentEnv,
        extracted,
        sessionProxyUrl: "http://box-c:scrofw_s_new@localhost:49103",
        realHome: "/tmp/home-c",
        realCwd: tmpdir(),
        caBundlePath: "/tmp/home-c/.config/scro/ca-bundle.pem",
        agentId: "box-c",
      })
      assert.strictEqual(waChild[CONFINEMENT_PROFILE_ENV], "whole-agent")
      assert.strictEqual(waChild[CONFINEMENT_AGENT_ID_ENV], "box-c")
      assert.isUndefined(waChild[CONFINEMENT_RO_BINDS_ENV])
      assert.isUndefined(waChild[SANDBOX_TEMP_DIR_ENV])

      const makeForwarderFixture = (platform: "darwin" | "linux", root: string) =>
        Layer.succeed(
          ForwarderSystem,
          ForwarderSystem.of({
            platform,
            paths: {
              ...defaultForwarderPaths(platform),
              baseDir: join(root, "fw-base"),
              storeDir: join(root, "fw-store"),
              statusPath: join(root, "fw-status.json"),
            },
            laptopPaths: defaultLaptopPaths(platform),
            uid: () => 1000,
            execPath: () => "/usr/local/bin/scro",
            isCompiledBinary: () => true,
            run: () => Effect.succeed({ code: 0, stdout: "", stderr: "" }),
            lookupUser: () => Effect.succeed(undefined),
            checkRootPath: () => Effect.succeed(undefined),
            checkProtectedStore: () => Effect.succeed(undefined),
            listPrivateRecords: () => Effect.succeed([]),
            checkSourceBinary: () => Effect.succeed(undefined),
            ensureRootDir: () => Effect.void,
            copyBinary: () => Effect.succeed(false),
            writeStoreJson: writeJsonAtomically,
            writeRootFile: writeTextAtomically,
            runUserHome: () => Effect.fail({ outcome: "refused", message: "unused" }),
            chown: () => Effect.void,
            chmod: () => Effect.void,
            isServiceRunning: () => Effect.succeed(false),
            waitForStart: () => Effect.succeed({ started: true }),
            fetchSetupLines: () => Effect.succeed(undefined),
            sudoUser: () => undefined,
            readSystemFile: () => Effect.succeed(undefined),
            tokenStatus: () => Effect.succeed("unknown"),
          }),
        )

      for (const platform of ["darwin", "linux"] as const) {
        const root = mkdtempSync(join(tmpdir(), `scro-why-agent-${platform}-`))
        try {
          const hostHome = join(root, "host-home")
          const sandboxTemp = join(root, "sandbox")
          const activeTmp = join(sandboxTemp, "tmp")
          const activeRepo = join(root, "repo")
          const roBindRoot = join(hostHome, ".npm-global", "lib", "node_modules")
          const boundDir = join(roBindRoot, "mycli", "bin")
          const boundFile = join(boundDir, "launcher.mjs")
          mkdirSync(hostHome, { recursive: true, mode: 0o700 })
          mkdirSync(join(sandboxTemp, "home"), { recursive: true, mode: 0o700 })
          mkdirSync(activeTmp, { recursive: true, mode: 0o700 })
          mkdirSync(activeRepo, { recursive: true, mode: 0o700 })
          mkdirSync(boundDir, { recursive: true, mode: 0o755 })
          writeFileSync(boundFile, "export {}\n", { mode: 0o755 })

          const machineLayer = Layer.succeed(
            AgentMachine,
            AgentMachine.of({
              home: hostHome,
              cwd: activeRepo,
              etc: "/etc",
              env: {
                HOME: hostHome,
                TMPDIR: activeTmp,
                SCRO_CONFINEMENT_ACTIVE: "1",
                SCRO_CONFINEMENT_PROFILE: "whole-agent",
                SCRO_CONFINEMENT_AGENT_ID: "box-a",
                SCRO_SANDBOX_TEMP_DIR: sandboxTemp,
                SCRO_CONFINEMENT_RO_BINDS: JSON.stringify([roBindRoot]),
                HTTPS_PROXY: "http://box-a:scrofw_s_tok@localhost:49101",
                PATH: "/usr/bin:/bin",
              },
            }),
          )
          const fwLayer = makeForwarderFixture(platform, root)
          const hostArgs = platform === "linux" ? ["--namespace", "sandbox"] : []

          // Case 1: active with no --agent -> active-session, preserves live endpoint and RO binds.
          const noAgentHost = yield* runCli(
            { url, machine: machineLayer, forwarderSystem: fwLayer },
            "forwarder", "confinement", "why", "localhost:49101", "--kind", "host", ...hostArgs, "--json",
          )
          const noAgentBind = yield* runCli(
            { url, machine: machineLayer, forwarderSystem: fwLayer },
            "forwarder", "confinement", "why", boundFile, "--op", "read", "--json",
          )
          assert.strictEqual(noAgentHost.code, 0, noAgentHost.err.join("\n"))
          assert.strictEqual(noAgentBind.code, 0, noAgentBind.err.join("\n"))
          const p1Host = yield* json(WhyReply)(noAgentHost)
          const p1Bind = yield* json(WhyReply)(noAgentBind)
          assert.strictEqual(p1Host.context, "active-session")
          assert.strictEqual(p1Host.profile, "whole-agent")
          assert.strictEqual(p1Host.allowed, true)
          assert.strictEqual(p1Host.category, "leased-endpoint")
          assert.strictEqual(p1Bind.context, "active-session")
          assert.strictEqual(p1Bind.allowed, true)

          // Case 2: active with matching --agent box-a -> active-session, preserves live endpoint and RO binds.
          const sameAgentHost = yield* runCli(
            { url, machine: machineLayer, forwarderSystem: fwLayer },
            "forwarder", "confinement", "why", "localhost:49101", "--kind", "host", "--agent", "box-a", ...hostArgs, "--json",
          )
          const sameAgentBind = yield* runCli(
            { url, machine: machineLayer, forwarderSystem: fwLayer },
            "forwarder", "confinement", "why", boundFile, "--op", "read", "--agent", "box-a", "--json",
          )
          assert.strictEqual(sameAgentHost.code, 0, sameAgentHost.err.join("\n"))
          assert.strictEqual(sameAgentBind.code, 0, sameAgentBind.err.join("\n"))
          const p2Host = yield* json(WhyReply)(sameAgentHost)
          const p2Bind = yield* json(WhyReply)(sameAgentBind)
          assert.strictEqual(p2Host.context, "active-session")
          assert.strictEqual(p2Host.profile, "whole-agent")
          assert.strictEqual(p2Host.allowed, true)
          assert.strictEqual(p2Host.category, "leased-endpoint")
          assert.strictEqual(p2Bind.context, "active-session")
          assert.strictEqual(p2Bind.allowed, true)

          // Case 3: active with different --agent box-b -> prospective, omits active endpoint and RO binds.
          const diffAgentHost = yield* runCli(
            { url, machine: machineLayer, forwarderSystem: fwLayer },
            "forwarder", "confinement", "why", "localhost:49101", "--kind", "host", "--agent", "box-b", ...hostArgs, "--json",
          )
          const diffAgentBind = yield* runCli(
            { url, machine: machineLayer, forwarderSystem: fwLayer },
            "forwarder", "confinement", "why", boundFile, "--op", "read", "--agent", "box-b", "--json",
          )
          assert.strictEqual(diffAgentHost.code, 0, diffAgentHost.err.join("\n"))
          assert.strictEqual(diffAgentBind.code, 0, diffAgentBind.err.join("\n"))
          const p3Host = yield* json(WhyReply)(diffAgentHost)
          const p3Bind = yield* json(WhyReply)(diffAgentBind)
          assert.strictEqual(p3Host.context, "prospective")
          assert.strictEqual(p3Host.profile, "whole-agent")
          assert.notStrictEqual(p3Host.category, "leased-endpoint")
          if (platform === "darwin") {
            assert.strictEqual(p3Host.allowed, false)
          }
          assert.strictEqual(p3Bind.context, "prospective")
          assert.strictEqual(p3Bind.allowed, false)

          // Case 4: active with different --profile command -> prospective, omits active endpoint and RO binds.
          const diffProfileHost = yield* runCli(
            { url, machine: machineLayer, forwarderSystem: fwLayer },
            "forwarder", "confinement", "why", "localhost:49101", "--kind", "host", "--profile", "command", "--json",
          )
          const diffProfileBind = yield* runCli(
            { url, machine: machineLayer, forwarderSystem: fwLayer },
            "forwarder", "confinement", "why", boundFile, "--op", "read", "--profile", "command", "--json",
          )
          assert.strictEqual(diffProfileHost.code, 0, diffProfileHost.err.join("\n"))
          assert.strictEqual(diffProfileBind.code, 0, diffProfileBind.err.join("\n"))
          const p4Host = yield* json(WhyReply)(diffProfileHost)
          const p4Bind = yield* json(WhyReply)(diffProfileBind)
          assert.strictEqual(p4Host.context, "prospective")
          assert.strictEqual(p4Host.profile, "command")
          assert.notStrictEqual(p4Host.category, "leased-endpoint")
          assert.strictEqual(p4Bind.context, "prospective")
        } finally {
          rmSync(root, { recursive: true, force: true })
        }
      }
    }).pipe(Effect.scoped, Effect.provide(worldLayer(world()))),
  )
})
