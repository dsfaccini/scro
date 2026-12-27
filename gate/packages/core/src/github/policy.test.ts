import { assert, describe, it } from "@effect/vitest"
import { Result, Schema } from "effect"
import { type ActionName, actionNames, actions } from "./actions"
import type { ClassifiedAction, Targets } from "./classified-action"
import {
  type ChatopsCommand,
  chatopsCommandsIn,
  chatopsLongerWord,
  defaultChatops,
  defaultPolicy,
  evaluate,
  evaluateAction,
  grantCapFor,
  longerWordSide,
  Policy,
  Rule,
} from "./policy"

const act = (action: ActionName, targets: Targets = {}, operation?: string): ClassifiedAction => ({
  action,
  targets,
  unresolved: [],
  ...(operation === undefined ? {} : { operation }),
})

const base = defaultPolicy(["acme"])
const withRules = (...rules: ReadonlyArray<Rule>): Policy => ({
  ...base,
  rules: [...base.rules, ...rules],
})
const mode = (policy: Policy, action: ClassifiedAction, agentId = "laptop") =>
  evaluateAction(policy, agentId, action).mode

/** Targets that satisfy every condition key an action has, on a listed owner. */
const fullTargets = (name: ActionName): Targets => {
  const keys = actions[name].conditions
  return {
    ...(keys.includes("repo") ? { repo: "acme/web" } : {}),
    ...(keys.includes("owner") ? { owner: "acme" } : {}),
    ...(keys.includes("base") ? { base: "feature", defaultBranch: "main" } : {}),
    ...(keys.includes("branch") ? { branch: "feature", defaultBranch: "main" } : {}),
    // A dispatch's default mode is on the default branch; off it, it is `deny` (D178).
    ...(keys.includes("ref") ? { ref: "main", defaultBranch: "main" } : {}),
    ...(keys.includes("tag") ? { tag: "v1" } : {}),
    ...(keys.includes("label") ? { label: "bug" } : {}),
    ...(keys.includes("environment") ? { environment: "prod" } : {}),
    ...(keys.includes("workflow") ? { workflow: "ci.yml" } : {}),
    ...(keys.includes("event") ? { event: "push" } : {}),
    ...(keys.includes("context") ? { context: "ci" } : {}),
    ...(keys.includes("secret") ? { secret: "TOKEN" } : {}),
  }
}

describe("defaultPolicy", () => {
  it("is a valid policy", () => {
    assert.isTrue(Result.isSuccess(Schema.decodeUnknownResult(Policy)(base)))
  })

  it("gives every action its default mode on a listed owner", () => {
    for (const name of actionNames) {
      const action = act(name, fullTargets(name), name === "write.other" ? "op" : undefined)
      assert.strictEqual(mode(base, action), actions[name].defaultMode, name)
    }
  })

  it("asks for pushes and deletes on the default branch and release/* (D16)", () => {
    for (const name of ["git.push", "branch.delete"] as const) {
      const on = (branch: string) => mode(base, act(name, { repo: "acme/web", branch, defaultBranch: "main" }))
      assert.strictEqual(on("feature/x"), "allow")
      assert.strictEqual(on("main"), "ask")
      assert.strictEqual(on("release/1.0"), "ask")
    }
  })

  it("spar-05 §4 (D123): reruns a pull_request run without asking and asks for any other event", () => {
    const rerun = (event: string | undefined, repo = "acme/web"): ClassifiedAction =>
      act("workflow.rerun", { repo, workflow: "ci.yml", ...(event === undefined ? {} : { event }) })
    assert.strictEqual(mode(base, rerun("pull_request")), "allow")
    for (const event of ["pull_request_target", "push", "workflow_dispatch", "release", "schedule", "repository_dispatch"]) {
      assert.strictEqual(mode(base, rerun(event)), "ask", event)
    }
    assert.strictEqual(mode(base, rerun("pull_request", "other/web")), "ask")
    assert.strictEqual(mode(base, rerun(undefined)), "deny")
    assert.strictEqual(mode(base, { ...rerun(undefined), unresolved: ["event"] }), "deny")
  })

  it("D178: asks for a workflow dispatch on the default branch and denies any other ref no rule names", () => {
    const dispatch = (ref?: string) =>
      act("workflow.dispatch", { repo: "acme/web", workflow: "deploy.yml", defaultBranch: "main", ...(ref === undefined ? {} : { ref }) })
    assert.strictEqual(mode(base, dispatch("main")), "ask")
    assert.strictEqual(mode(base, dispatch("feature-41")), "deny")
    assert.strictEqual(mode(base, dispatch("refs/tags/v1")), "deny")
    // A bot command (`bors try`) names no ref.
    assert.strictEqual(mode(base, dispatch()), "deny")
    const staging = withRules({ action: "workflow.dispatch", repo: "acme/web", when: { ref: "staging" }, mode: "ask" })
    assert.strictEqual(mode(staging, dispatch("staging")), "ask")
    assert.strictEqual(mode(staging, dispatch("feature-41")), "deny")
    const releases = withRules({ action: "workflow.dispatch", repo: "*", when: { ref: "release/*" }, mode: "allow" })
    assert.strictEqual(mode(releases, dispatch("release/1.2")), "allow")
    // A rule that does not name the ref ties with the default deny, and deny wins.
    const repoWide = withRules({ action: "workflow.dispatch", repo: "acme/web", mode: "allow" })
    assert.strictEqual(mode(repoWide, dispatch("feature-41")), "deny")
    assert.strictEqual(mode(repoWide, dispatch("main")), "ask")
  })

  it("D178: a variable rule names the variable in GitHub's upper-case spelling", () => {
    const write = (variable: string) =>
      act("variable.write", { repo: "acme/web", variableStore: "actions", variable, value: "x" })
    const flags = withRules({ action: "variable.write", repo: "acme/web", when: { variable: "FLAG_*" }, mode: "allow" })
    assert.strictEqual(mode(flags, write("FLAG_BETA")), "allow")
    assert.strictEqual(mode(flags, write("DEPLOY_HOST")), "ask")
    assert.strictEqual(grantCapFor(base, "variable.write"), "none")
    assert.isTrue(
      Result.isFailure(
        Schema.decodeUnknownResult(Rule)({ action: "variable.write", repo: "*", when: { variable: "flag_*" }, mode: "allow" }),
      ),
    )
  })

  it("asks to retarget a PR onto the default branch (D19)", () => {
    const retarget = (base: string) =>
      mode(defaultPolicy(["acme"]), act("pr.retarget", { repo: "acme/web", base, defaultBranch: "main" }))
    assert.strictEqual(retarget("dev"), "allow")
    assert.strictEqual(retarget("main"), "ask")
  })

  it("asks for gate labels, case-insensitively", () => {
    const label = (name: ActionName, label: string) => mode(base, act(name, { repo: "acme/web", label }))
    assert.strictEqual(label("label.add", "bug"), "allow")
    assert.strictEqual(label("label.add", "LGTM"), "ask")
    assert.strictEqual(label("label.remove", "deploy-prod"), "ask")
  })

  it("asks for allow-by-default writes on owners the person did not list (D25)", () => {
    assert.strictEqual(mode(base, act("pr.create", { repo: "acme/web", base: "main" })), "allow")
    assert.strictEqual(mode(base, act("pr.create", { repo: "other/web", base: "main" })), "ask")
    assert.strictEqual(mode(base, act("comment.create", { repo: "other/web" })), "ask")
    assert.strictEqual(mode(base, act("read", { repo: "other/web" })), "allow")
    assert.strictEqual(mode(base, act("repo.settings", { repo: "other/web" })), "deny")
  })
})

describe("evaluate", () => {
  it("denies locked actions whatever the rules say", () => {
    const loose = withRules({ action: "*", repo: "*", mode: "allow" })
    for (const name of actionNames.filter((n) => actions[n].locked)) {
      const decision = evaluateAction(loose, "laptop", act(name, fullTargets(name)))
      assert.strictEqual(decision.mode, "deny", name)
      assert.strictEqual(decision.because._tag, "Locked")
    }
  })

  it("denies an action with unresolved targets", () => {
    const decision = evaluateAction(base, "laptop", {
      action: "pr.merge",
      targets: { nodeId: "PR_1" },
      unresolved: ["repo", "base"],
    })
    assert.strictEqual(decision.mode, "deny")
    assert.deepStrictEqual(decision.because, { _tag: "Unresolved", keys: ["repo", "base"] })
  })

  it("denies when a rule needs a target the action lacks", () => {
    const decision = evaluateAction(base, "laptop", act("git.push", { repo: "acme/web", branch: "main" }))
    assert.strictEqual(decision.mode, "deny")
    assert.strictEqual(decision.because._tag, "Indeterminate")
    const noBranch = evaluateAction(base, "laptop", act("git.push", { repo: "acme/web" }))
    assert.strictEqual(noBranch.mode, "deny")
  })

  it("asks when no rule matches", () => {
    const empty: Policy = { ...base, rules: [] }
    const decision = evaluateAction(empty, "laptop", act("read", { repo: "acme/web" }))
    assert.strictEqual(decision.mode, "ask")
    assert.strictEqual(decision.because._tag, "NoRule")
  })

  it("lets the more specific rule win", () => {
    const policy = withRules({ action: "pr.merge", repo: "acme/sandbox", mode: "allow" })
    assert.strictEqual(mode(policy, act("pr.merge", { repo: "acme/sandbox", base: "main" })), "allow")
    assert.strictEqual(mode(policy, act("pr.merge", { repo: "acme/web", base: "main" })), "ask")
  })

  it("ranks longer repo prefixes above shorter ones", () => {
    const policy = withRules(
      { action: "pr.merge", repo: "acme/*", mode: "deny" },
      { action: "pr.merge", repo: "acme/sand*", mode: "allow" },
    )
    assert.strictEqual(mode(policy, act("pr.merge", { repo: "acme/sandbox", base: "main" })), "allow")
    assert.strictEqual(mode(policy, act("pr.merge", { repo: "acme/web", base: "main" })), "deny")
  })

  it("ranks exact actions above segment wildcards", () => {
    const policy = withRules(
      { action: "pr.*", repo: "acme/web", mode: "deny" },
      { action: "pr.create", repo: "acme/web", mode: "allow" },
    )
    assert.strictEqual(mode(policy, act("pr.create", { repo: "acme/web", base: "main" })), "allow")
    assert.strictEqual(mode(policy, act("pr.close", { repo: "acme/web" })), "deny")
  })

  it("breaks ties toward the strictest mode", () => {
    const policy = withRules(
      { action: "pr.close", repo: "acme/web", mode: "allow" },
      { action: "pr.close", repo: "acme/web", mode: "deny" },
    )
    assert.strictEqual(mode(policy, act("pr.close", { repo: "acme/web" })), "deny")
  })

  it("treats rules narrower in different dimensions as a tie", () => {
    const policy = withRules({ action: "*", repo: "acme/prod", mode: "deny" })
    assert.strictEqual(mode(policy, act("pr.create", { repo: "acme/prod", base: "main" })), "deny")
    const loose = withRules({ action: "*", repo: "acme/sandbox", mode: "allow" })
    assert.strictEqual(mode(loose, act("pr.merge", { repo: "acme/sandbox", base: "main" })), "ask")
  })

  it("needs a branch condition to override a default-branch rule", () => {
    const broad = withRules({ action: "git.push", repo: "acme/web", mode: "allow" })
    const main = act("git.push", { repo: "acme/web", branch: "main", defaultBranch: "main" })
    assert.strictEqual(mode(broad, main), "ask")
    const exact = withRules({
      action: "git.push",
      repo: "acme/web",
      when: { branch: "~DEFAULT_BRANCH" },
      mode: "allow",
    })
    assert.strictEqual(mode(exact, main), "allow")
  })

  it("matches agent conditions", () => {
    const policy = withRules({
      action: "pr.merge",
      repo: "acme/web",
      when: { agent: "ci-*" },
      mode: "allow",
    })
    const merge = act("pr.merge", { repo: "acme/web", base: "main" })
    assert.strictEqual(mode(policy, merge, "ci-bot"), "allow")
    assert.strictEqual(mode(policy, merge, "laptop"), "ask")
  })

  it("keys write.other rules by operation id", () => {
    const policy = withRules({
      action: "write.other:repos/create-dispatch-event",
      repo: "acme/web",
      mode: "allow",
    })
    const op = (operation: string) => mode(policy, act("write.other", { repo: "acme/web" }, operation))
    assert.strictEqual(op("repos/create-dispatch-event"), "allow")
    assert.strictEqual(op("repos/update-something"), "ask")
  })

  it("takes the strictest mode over a request's actions", () => {
    const decision = evaluate(base, {
      agentId: "laptop",
      actions: [act("read", { repo: "acme/web" }), act("pr.merge", { repo: "acme/web", base: "main" })],
    })
    assert.strictEqual(decision.mode, "ask")
    assert.deepStrictEqual(
      decision.actions.map((a) => a.mode),
      ["allow", "ask"],
    )
  })

  it("denies a request with no actions", () => {
    assert.strictEqual(evaluate(base, { agentId: "laptop", actions: [] }).mode, "deny")
  })
})

describe("Policy schema", () => {
  const decodes = (policy: unknown) => Result.isSuccess(Schema.decodeUnknownResult(Policy)(policy))
  const withRule = (rule: unknown) => ({ ...base, rules: [rule] })

  it("rejects a rule that loosens a locked action", () => {
    assert.isFalse(decodes(withRule({ action: "credential.write", repo: "*", mode: "allow" })))
    assert.isTrue(decodes(withRule({ action: "credential.write", repo: "*", mode: "deny" })))
  })

  it("rejects malformed patterns", () => {
    for (const rule of [
      { action: "pr.mrge", repo: "*", mode: "allow" },
      { action: "foo.*", repo: "*", mode: "allow" },
      { action: "write.other:", repo: "*", mode: "allow" },
      { action: "pr.merge", repo: "acme*/web", mode: "allow" },
      { action: "pr.merge", repo: "Acme/web", mode: "allow" },
      { action: "pr.merge", repo: "acme/w*b", mode: "allow" },
      { action: "git.push", repo: "*", when: { branch: "re*lease" }, mode: "allow" },
      { action: "git.push", repo: "*", when: { branch: "~GATE_LABEL" }, mode: "allow" },
    ]) {
      assert.isFalse(decodes(withRule(rule)), JSON.stringify(rule))
    }
  })

  it("spar-03 §1: rejects patterns and gate labels with characters that are not printable", () => {
    const hidden = ["\u{10FFFF}", "\uFFFE", "\uFDD0", "\u200B", "\u202E", "\u0007", "\uE000", "\uD800"]
    for (const c of hidden) {
      for (const when of [{ agent: c }, { base: `release/${c}` }, { label: `${c}*` }, { environment: `prod${c}` }]) {
        const rule = { action: "*", repo: "*", when, mode: "ask" }
        assert.isFalse(decodes(withRule(rule)), JSON.stringify(rule))
      }
      assert.isFalse(decodes({ ...base, gateLabels: [`lgtm${c}`] }), JSON.stringify(c))
    }
    assert.isTrue(decodes(withRule({ action: "pr.merge", repo: "*", when: { base: "relé/ß 😀*" }, mode: "ask" })))
    assert.isTrue(decodes({ ...base, gateLabels: ["needs review", "äpproved*"] }))
  })

  it("spar-06 small item 2: rejects line and paragraph separators and spaces at either end", () => {
    for (const pattern of ["main ", "ma in", "main ", " main", "main ", "　main", "main\t*"]) {
      const rule = { action: "git.push", repo: "*", when: { branch: pattern }, mode: "ask" }
      assert.isFalse(decodes(withRule(rule)), JSON.stringify(rule))
      assert.isFalse(decodes({ ...base, gateLabels: [pattern] }), JSON.stringify(pattern))
    }
    for (const command of ["/deploy now", "bors r+", "/merge "]) {
      assert.isFalse(decodes({ ...base, chatops: [{ command, action: "pr.merge" }] }), JSON.stringify(command))
    }
    assert.isTrue(decodes({ ...base, gateLabels: ["safe to test", "safe *"] }))
  })

  it("spar-06 §2: two chatops commands that fold to one are a duplicate", () => {
    assert.isFalse(
      decodes({
        ...base,
        chatops: [
          { command: "bors r+", action: "pr.merge" },
          { command: "BORſ R+", action: "pr.merge" },
        ],
      }),
    )
  })

  it("rejects a condition the named action does not have", () => {
    assert.isFalse(decodes(withRule({ action: "pr.create", repo: "*", when: { label: "x" }, mode: "ask" })))
    assert.isTrue(decodes(withRule({ action: "pr.*", repo: "*", when: { label: "x" }, mode: "ask" })))
  })

  it("rejects grant cap overrides that loosen or repeat", () => {
    assert.isFalse(decodes({ ...base, grantCaps: [{ action: "pr.merge", cap: { minutes: 1441, uses: 1 } }] }))
    assert.isFalse(decodes({ ...base, grantCaps: [{ action: "release.publish", cap: { minutes: 1, uses: 1 } }] }))
    assert.isFalse(
      decodes({
        ...base,
        grantCaps: [
          { action: "pr.merge", cap: "none" },
          { action: "pr.merge", cap: "none" },
        ],
      }),
    )
    assert.isTrue(decodes({ ...base, grantCaps: [{ action: "pr.merge", cap: { minutes: 10, uses: 5 } }] }))
  })
})

describe("chatops commands", () => {
  const actionsIn = (body: string) => chatopsCommandsIn(defaultChatops, body).map((c) => c.action)
  const decodes = (chatops: unknown) =>
    Result.isSuccess(Schema.decodeUnknownResult(Policy)({ ...base, chatops }))

  it("rejects blank, multi-line, invisible and repeated commands", () => {
    for (const command of [
      "",
      " bors r+",
      "bors r+ ",
      "bors\nr+",
      "\u200bbors r+",
      "x".repeat(101),
      "/deploy\u{10FFFF}",
      "/de\u{E000}ploy",
      "/deploy\uFFFE",
    ]) {
      assert.isFalse(decodes([{ command, action: "pr.merge" }]), JSON.stringify(command))
    }
    assert.isFalse(
      decodes([
        { command: "bors r+", action: "pr.merge" },
        { command: "BORS R+", action: "pr.auto_merge" },
      ]),
    )
    assert.isTrue(decodes(defaultChatops))
  })

  it("matches a command, ignoring case, indent and format characters", () => {
    assert.deepStrictEqual(actionsIn("Looks good.\n  Bors R+"), ["pr.merge"])
    // A merge command also carries the bot's bare mention (spar-07 H5).
    assert.deepStrictEqual(actionsIn("\u200b@dependabot merge"), ["pr.merge", "bot.invoke"])
    assert.deepStrictEqual(actionsIn("/deploy staging\r\n@mergifyio queue"), [
      "deployment.create",
      "pr.auto_merge",
      "bot.invoke",
    ])
    assert.deepStrictEqual(actionsIn("no command here"), [])
  })

  it("spar-07 H5: AI agents and review bots are mentions that ask, and their approve commands approve", () => {
    for (const mention of ["@claude", "@Copilot", "@codex", "@sourcery-ai", "@gemini-code-assist", "@devin-ai-integration", "@cursor", "@renovate"]) {
      assert.deepStrictEqual(actionsIn(`${mention} please fix the build`), ["bot.invoke"], mention)
    }
    assert.deepStrictEqual(actionsIn("/gemini review"), ["bot.invoke"])
    assert.deepStrictEqual(actionsIn("@coderabbitai approve"), ["review.approve", "bot.invoke"])
    assert.deepStrictEqual(actionsIn("@coderabbitai summary"), ["bot.invoke"])
    assert.deepStrictEqual(actionsIn("thanks to claude and copilot"), [])
    for (const action of ["bot.invoke", "review.approve"] as const) {
      const decision = evaluate(base, {
        agentId: "laptop",
        actions: [{ action, targets: { repo: "acme/web", pr: 1, base: "main", command: "@claude" }, unresolved: [] }],
      })
      assert.strictEqual(decision.mode, "ask", action)
    }
  })

  it("spar-03 §2: matches a command anywhere in the comment, quoted lines included", () => {
    assert.deepStrictEqual(actionsIn("ok, /deploy now"), ["deployment.create"])
    assert.deepStrictEqual(actionsIn("> bors r+"), ["pr.merge"])
    assert.deepStrictEqual(actionsIn("we could bors r+ this later"), ["pr.merge"])
    assert.deepStrictEqual(actionsIn("bors\tr+"), ["pr.merge"])
    assert.deepStrictEqual(actionsIn("bors\u200b \u00a0r+"), ["pr.merge"])
    assert.deepStrictEqual(actionsIn("> @Dependabot  merge"), ["pr.merge", "bot.invoke"])
  })
})

describe("chatops match (C187, docs/design/chatops-matching.md)", () => {
  const commandsIn = (body: string) => chatopsCommandsIn(defaultChatops, body).map((c) => c.command)

  it("makes /gemini the one word command of the default policy", () => {
    assert.deepStrictEqual(
      defaultChatops.filter((c) => c.match !== undefined),
      [{ command: "/gemini", action: "bot.invoke", match: "word" }],
    )
  })

  it("passes the design's cases table", () => {
    const cases: ReadonlyArray<readonly [string, ReadonlyArray<string>]> = [
      ["See https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/model-versions#gemini-models", []],
      ["See https://ai.google.dev/gemini-api/docs/models", []],
      ["Model id `gemini-2.5-flash`, path `models/gemini-2.5-flash`", []],
      ["openrouter:google/gemini-3-pro-preview", []],
      ["See https://aistudio.google.com/docs/deprecations#gemini-2.5-pro-models", []],
      ["See https://vercel.com/docs/deployments", ["/deploy"]],
      ["see https://example.com/gemini", []],
      ["see https://gemini.google.com/app", []],
      ["/gemini review", ["/gemini"]],
      ["please /gemini summary", ["/gemini"]],
      ["> /gemini review", ["/gemini"]],
      ["Run `/gemini review` on the PR", ["/gemini"]],
      ["```\n/gemini review\n```", ["/gemini"]],
      ["(/gemini review)", ["/gemini"]],
      ["/gemini.", ["/gemini"]],
      ["/Gemini\u200b review", ["/gemini"]],
      ["ok, /deploy now", ["/deploy"]],
      ["x/deploy", ["/deploy"]],
      ["mail noreply@claude.ai", ["@claude"]],
      ["bors r=alice", ["bors r="]],
    ]
    for (const [body, commands] of cases) assert.deepStrictEqual(commandsIn(body), commands, JSON.stringify(body))
  })

  it("still asks for every anywhere default command glued inside a longer word", () => {
    for (const { command } of defaultChatops.filter((c) => c.match !== "word")) {
      assert.include(commandsIn(`x${command}x`), command, command)
    }
    assert.deepStrictEqual(commandsIn("x/geminix"), [])
  })

  it("treats a format character as an edge, so an invisible character cannot glue a word command to a word", () => {
    assert.deepStrictEqual(commandsIn("/gemini\u200breview"), ["/gemini"])
    assert.deepStrictEqual(commandsIn("see /gemini\u2060-api"), ["/gemini"])
    assert.deepStrictEqual(commandsIn("x\u200b/gemini"), ["/gemini"])
    // A format character inside the command still folds away, together with one beside it.
    assert.deepStrictEqual(commandsIn("/gem\u200bini review"), ["/gemini"])
    assert.deepStrictEqual(commandsIn("/GEM\u0130N\u0130 review"), ["/gemini"])
    for (const body of ["/gem\u200bini\u200breview", "x\u200b/gem\u200bini review", "/gem\u00adini\ufeffreview"]) {
      assert.isNotEmpty(commandsIn(body), JSON.stringify(body))
    }
    // An invisible combining mark is an edge too; an accent stays part of its letter.
    assert.deepStrictEqual(commandsIn("/gemini\u034freview"), ["/gemini"])
    assert.deepStrictEqual(commandsIn("/gemini\ufe0freview"), ["/gemini"])
    assert.deepStrictEqual(commandsIn("/gémini review"), ["/gemini"])
    assert.deepStrictEqual(commandsIn("/geminié"), [])
  })

  it("finds a word command at any of its places, and reads its text literally", () => {
    assert.deepStrictEqual(commandsIn("https://ai.google.dev/gemini-api, then /gemini review"), ["/gemini"])
    const bors = [{ command: "bors r+", action: "pr.merge", match: "word" }] as const
    assert.lengthOf(chatopsCommandsIn(bors, "please bors r+ now"), 1)
    assert.lengthOf(chatopsCommandsIn(bors, "bors r+x"), 0)
    assert.lengthOf(chatopsCommandsIn(bors, "bors rr"), 0)
    assert.lengthOf(chatopsCommandsIn(bors, "ok\u200b bors\u200b \u200b\tr\u200b+\u200b"), 1)
  })

  it("C445: names the longer word an anywhere command sits inside wherever it appears", () => {
    const deploy = { command: "/deploy", action: "deployment.create" } as const
    const word = (body: string, command: ChatopsCommand = deploy) => chatopsLongerWord(command, body)
    assert.strictEqual(word("See gate/docs/deploy/vm.md for the VM guide."), "gate/docs/deploy/vm")
    assert.strictEqual(word("See https://Vercel.com/Docs/Deployments"), "com/docs/deployments")
    assert.strictEqual(word("mail noreply@claude.ai", { command: "@claude", action: "bot.invoke" }), "noreply@claude")
    assert.strictEqual(word("gate/docs/deploy/vm.md and docs/deploy/fly.md"), "gate/docs/deploy/vm")
    // On its own anywhere in the body, the command is no longer word.
    assert.isUndefined(word("See gate/docs/deploy/vm.md, then /deploy staging"))
    assert.isUndefined(word("/deploy staging, as gate/docs/deploy/vm.md says"))
    // Glue on the right alone can be the command's argument, a longer login of the same bot, or another command.
    assert.isUndefined(word("bors r=alice", { command: "bors r=", action: "pr.merge" }))
    assert.isUndefined(word("@copilot-swe-agent please fix", { command: "@copilot", action: "bot.invoke" }))
    assert.isUndefined(word("/deploy-staging now"))
    // A format character on the left is an edge, so it never earns the note.
    assert.isUndefined(word("x​/deploy"))
    assert.strictEqual(word("docs/de​ploy/vm"), "docs/deploy/vm")
    assert.isUndefined(word("no command here"))
    assert.isUndefined(word("x/gemini", { command: "/gemini", action: "bot.invoke", match: "word" }))
  })

  it("C445: cuts a longer word to its part next to the command", () => {
    const deploy = { command: "/deploy", action: "deployment.create" } as const
    const secret = "k".repeat(40)
    assert.strictEqual(
      chatopsLongerWord(deploy, `https://hooks.example.com/${secret}/deploy/${secret}?x=1`),
      `…${"k".repeat(longerWordSide)}/deploy/${"k".repeat(longerWordSide - 1)}…`,
    )
    const exact = "a".repeat(longerWordSide)
    assert.strictEqual(chatopsLongerWord(deploy, `${exact}/deploy`), `${exact}/deploy`)
    // Characters outside the BMP count once.
    const astral = "\u{10428}".repeat(longerWordSide + 3)
    assert.strictEqual(chatopsLongerWord(deploy, `${astral}/deploy`), `…${"\u{10428}".repeat(longerWordSide)}/deploy`)
  })

  it("decodes anywhere and word, and nothing else", () => {
    const decodes = (match: unknown) =>
      Result.isSuccess(Schema.decodeUnknownResult(Policy)({ ...base, chatops: [{ command: "/ship", action: "pr.merge", match }] }))
    assert.isTrue(decodes("anywhere"))
    assert.isTrue(decodes("word"))
    assert.isFalse(decodes("starts"))
    assert.isFalse(decodes("Word"))
  })

  it("C-chatops-word-repos: per-repo whole-word /deploy skips paths, URLs and inline code only in listed repos", () => {
    const scoped: ReadonlyArray<ChatopsCommand> = defaultChatops.map((c) =>
      c.command === "/deploy" ? { ...c, wordRepos: ["acme/docs"] } : c,
    )
    const commandsInRepo = (body: string, repo?: string) =>
      chatopsCommandsIn(scoped, body, repo).map((c) => c.command)

    // All 4 rows in a scoped repo:
    assert.deepStrictEqual(commandsInRepo("See gate/docs/deploy/vm.md", "acme/docs"), [])
    assert.deepStrictEqual(commandsInRepo("See https://vercel.com/docs/deployments", "acme/docs"), [])
    assert.deepStrictEqual(commandsInRepo("Run `/deploy` to ship", "acme/docs"), [])
    assert.deepStrictEqual(commandsInRepo("/deploy", "acme/docs"), ["/deploy"])

    // Additional scoped-repo edge cases: standalone, double-backtick inline span, unclosed/escaped backticks, fenced block, adjacent text.
    assert.deepStrictEqual(commandsInRepo("please /deploy now", "acme/docs"), ["/deploy"])
    assert.deepStrictEqual(commandsInRepo("Run `` `/deploy` `` to ship", "acme/docs"), [])
    assert.deepStrictEqual(commandsInRepo("`unclosed /deploy", "acme/docs"), ["/deploy"])
    assert.deepStrictEqual(commandsInRepo("\\`/deploy\\`", "acme/docs"), ["/deploy"])
    assert.deepStrictEqual(commandsInRepo("```\n/deploy\n```", "acme/docs"), ["/deploy"])
    assert.deepStrictEqual(commandsInRepo("```sh\necho `/deploy`\n```", "acme/docs"), ["/deploy"])
    assert.deepStrictEqual(commandsInRepo("`first line\n/deploy\nthird line`", "acme/docs"), ["/deploy"])
    assert.deepStrictEqual(commandsInRepo("`first line\x0b/deploy\x0bthird line`", "acme/docs"), ["/deploy"])
    assert.deepStrictEqual(commandsInRepo("`first line\x85/deploy\x85third line`", "acme/docs"), ["/deploy"])
    assert.deepStrictEqual(commandsInRepo("`first line\f/deploy\x1cthird line`", "acme/docs"), ["/deploy"])
    assert.deepStrictEqual(commandsInRepo("x`foo`/deploy", "acme/docs"), ["/deploy"])
    assert.deepStrictEqual(commandsInRepo("`/deploy` and /deploy", "acme/docs"), ["/deploy"])
    assert.deepStrictEqual(commandsInRepo("/dep\u200bloy", "acme/docs"), ["/deploy"])

    // Non-scoped repos and requests without a repo keep `anywhere` (fail closed).
    for (const repo of ["acme/other", undefined] as const) {
      assert.deepStrictEqual(commandsInRepo("See gate/docs/deploy/vm.md", repo), ["/deploy"])
      assert.deepStrictEqual(commandsInRepo("See https://vercel.com/docs/deployments", repo), ["/deploy"])
      assert.deepStrictEqual(commandsInRepo("Run `/deploy` to ship", repo), ["/deploy"])
      assert.deepStrictEqual(commandsInRepo("/deploy", repo), ["/deploy"])
    }

    // Longer-word note applies on non-scoped repos, not on scoped ones.
    const deploy = scoped.find((c) => c.command === "/deploy")
    assert.isDefined(deploy)
    if (deploy === undefined) return
    assert.isUndefined(chatopsLongerWord(deploy, "See gate/docs/deploy/vm.md", "acme/docs"))
    assert.strictEqual(chatopsLongerWord(deploy, "See gate/docs/deploy/vm.md", "acme/other"), "gate/docs/deploy/vm")
    assert.strictEqual(chatopsLongerWord(deploy, "See gate/docs/deploy/vm.md"), "gate/docs/deploy/vm")

    // Schema rejects duplicate or non-exact repo entries in wordRepos.
    const decodesWordRepos = (wordRepos: unknown) =>
      Result.isSuccess(
        Schema.decodeUnknownResult(Policy)({
          ...base,
          chatops: [{ command: "/deploy", action: "deployment.create", wordRepos }],
        }),
      )
    assert.isTrue(decodesWordRepos(["acme/docs"]))
    assert.isFalse(decodesWordRepos(["acme/*"]))
    assert.isFalse(decodesWordRepos(["Acme/Docs"]))
    assert.isFalse(decodesWordRepos(["acme/docs", "acme/docs"]))
  })
})

describe("grantCapFor", () => {
  it("applies owner overrides within the 24 h ceiling and keeps locked actions none (C-owner-raised-grant-caps)", () => {
    assert.deepStrictEqual(grantCapFor(base, "pr.merge"), { minutes: 1440, uses: 100 })
    const tight: Policy = { ...base, grantCaps: [{ action: "pr.merge", cap: { minutes: 10, uses: 100 } }] }
    assert.deepStrictEqual(grantCapFor(tight, "pr.merge"), { minutes: 10, uses: 100 })
    const raised = Schema.decodeUnknownResult(Policy)({
      ...base,
      grantCaps: [{ action: "review.approve", cap: { minutes: 1440, uses: 250 } }],
    })
    assert.isTrue(Result.isSuccess(raised))
    assert.deepStrictEqual(grantCapFor(Result.getOrThrow(raised), "review.approve"), { minutes: 1440, uses: 250 })
    assert.isTrue(
      Result.isFailure(
        Schema.decodeUnknownResult(Policy)({
          ...base,
          grantCaps: [{ action: "review.approve", cap: { minutes: 1441, uses: 20 } }],
        }),
      ),
    )
    assert.strictEqual(grantCapFor({ ...base, grantCaps: [{ action: "pr.merge", cap: "none" }] }, "pr.merge"), "none")
    assert.strictEqual(grantCapFor(base, "credential.write"), "none")
  })
})

describe("approval-options §6.5: exclusion conditions", () => {
  const push = (facts: { readonly forced?: boolean; readonly sensitive?: boolean }, branch = "main") =>
    act("git.push", { repo: "acme/web", branch, defaultBranch: "main", sha: "a".repeat(40), ...facts })
  const pushesToMain = withRules({
    action: "git.push",
    repo: "acme/web",
    when: { branch: "~DEFAULT_BRANCH", forced: false, sensitive: false },
    mode: "allow",
  })

  it("a rule that keeps out force pushes and sensitive paths allows the rest and leaves those to the broader ask", () => {
    assert.strictEqual(mode(pushesToMain, push({ forced: false, sensitive: false })), "allow")
    assert.strictEqual(mode(pushesToMain, push({ forced: true, sensitive: false })), "ask")
    assert.strictEqual(mode(pushesToMain, push({ forced: false, sensitive: true })), "ask")
  })

  it("a fact the gate could not read makes the rule ask: it never allows, and never denies", () => {
    assert.strictEqual(mode(pushesToMain, push({ sensitive: false })), "ask")
    assert.strictEqual(mode(pushesToMain, push({ forced: false })), "ask")
    const forceDenied = withRules({ action: "git.push", repo: "*", when: { forced: true }, mode: "deny" })
    assert.strictEqual(mode(forceDenied, push({ forced: true }, "feature")), "deny")
    assert.strictEqual(mode(forceDenied, push({ forced: false }, "feature")), "allow")
    assert.strictEqual(mode(forceDenied, push({}, "feature")), "ask")
  })

  it("a fork condition reads the PR's head repo; an action without the condition never matches it", () => {
    const merge = (headRepo?: string) =>
      act("pr.merge", { repo: "acme/web", pr: 12, base: "main", headSha: "a".repeat(40), sensitive: false, ...(headRepo === undefined ? {} : { headRepo }) })
    const merges = withRules({ action: "pr.merge", repo: "acme/web", when: { fork: false, sensitive: false }, mode: "allow" })
    assert.strictEqual(mode(merges, merge("acme/web")), "allow")
    assert.strictEqual(mode(merges, merge("ada/web")), "ask")
    assert.strictEqual(mode(merges, merge()), "ask")
    assert.isFalse(Schema.is(Rule)({ action: "git.push", repo: "*", when: { fork: false }, mode: "allow" }))
    assert.isFalse(Schema.is(Rule)({ action: "pr.create", repo: "*", when: { forced: false }, mode: "allow" }))
    assert.isTrue(Schema.is(Rule)({ action: "git.push", repo: "*", when: { forced: false, sensitive: false }, mode: "allow" }))
  })
})
