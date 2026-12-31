import { assert, describe, it } from "@effect/vitest"
import { Result, Schema } from "effect"
import { type ActionName, actionNames, actions, highImpactActions, isHighImpact } from "./actions"
import type { ClassifiedAction } from "./classified-action"
import { type Mode, strictestMode } from "../mode"
import { agentWordCommands, type ChatopsCommand, defaultPolicy, evaluate, Policy, type Rule } from "./policy"
import {
  type AgentProposalIssue,
  agentProposalIssue,
  changeCovers,
  diffCell,
  diffChatops,
  diffGrantCaps,
  diffLoosens,
  diffPolicies,
  editsWithoutEffect,
  type ModeChange,
  policyDiff,
} from "./proposal-diff"
import { applyEdits, type PolicyEdit } from "./proposal"

const base = defaultPolicy(["acme"])

/** The mode changes, which these small diffs always compare within the budget. */
const modes = (before: Policy, after: Policy) => {
  const changes = diffPolicies(before, after)
  assert.isDefined(changes)
  return changes ?? []
}
const plus = (...rules: ReadonlyArray<Rule>): Policy => ({ ...base, rules: [...base.rules, ...rules] })

describe("diffPolicies", () => {
  it("is empty for the same policy", () => {
    assert.deepStrictEqual(modes(base, base), [])
  })

  it("reports one cell for a repo-specific allow", () => {
    assert.deepStrictEqual(modes(base, plus({ action: "pr.merge", repo: "acme/web", mode: "allow" })), [
      { action: "pr.merge", repo: "acme/web", when: {}, before: "ask", after: "allow", loosens: true },
    ])
  })

  it("shows a narrow rule that outranks a deny (spar 2.2)", () => {
    const changes = modes(
      base,
      plus({ action: "repo.settings", repo: "acme/web", when: { agent: "laptop" }, mode: "allow" }),
    )
    assert.deepStrictEqual(changes, [
      {
        action: "repo.settings",
        repo: "acme/web",
        when: { agent: "laptop" },
        before: "deny",
        after: "allow",
        loosens: true,
      },
    ])
  })

  it("shows default-branch pushes it loosens", () => {
    const changes = modes(
      base,
      plus({ action: "git.push", repo: "acme/web", when: { branch: "~DEFAULT_BRANCH" }, mode: "allow" }),
    )
    assert.deepStrictEqual(changes, [
      {
        action: "git.push",
        repo: "acme/web",
        when: { branch: "*", defaultBranch: "yes" },
        before: "ask",
        after: "allow",
        loosens: true,
      },
    ])
  })

  it("finds the cell where a rule ties and does not loosen", () => {
    const tie = plus({ action: "git.push", repo: "*", when: { branch: "~DEFAULT_BRANCH" }, mode: "allow" })
    assert.deepStrictEqual(modes(base, tie), [])
  })

  it("shows the writes a newly listed owner loosens (D25)", () => {
    const changes = modes(base, defaultPolicy(["acme", "other"]))
    const prCreate = changes.find((c) => c.action === "pr.create")
    assert.deepStrictEqual(prCreate, {
      action: "pr.create",
      repo: "other/*",
      when: {},
      before: "ask",
      after: "allow",
      loosens: true,
    })
    assert.isTrue(changes.every((c) => c.loosens && c.repo === "other/*"))
    assert.isUndefined(changes.find((c) => c.action === "read"))
  })

  it("shows a gate label taken off the list", () => {
    const after: Policy = { ...base, gateLabels: base.gateLabels.filter((l) => l !== "lgtm") }
    assert.deepStrictEqual(
      modes(base, after).map((c) => [c.action, c.repo, c.when, c.before, c.after]),
      [
        ["label.add", "(no repo)", { label: "lgtm" }, "ask", "allow"],
        ["label.add", "acme/*", { label: "lgtm" }, "ask", "allow"],
        ["label.remove", "(no repo)", { label: "lgtm" }, "ask", "allow"],
        ["label.remove", "acme/*", { label: "lgtm" }, "ask", "allow"],
      ],
    )
  })

  it("lists loosening changes before tightening ones, deny→allow first", () => {
    const changes = modes(
      base,
      plus(
        { action: "pr.create", repo: "acme/web", mode: "deny" },
        { action: "pr.merge", repo: "acme/web", mode: "allow" },
        { action: "repo.settings", repo: "acme/web", mode: "allow" },
        { action: "pr.close", repo: "acme/web", mode: "ask" },
      ),
    )
    assert.deepStrictEqual(
      changes.map((c) => [c.action, c.before, c.after, c.loosens]),
      [
        ["repo.settings", "deny", "allow", true],
        ["pr.merge", "ask", "allow", true],
        ["pr.close", "allow", "ask", false],
        ["pr.create", "allow", "deny", false],
      ],
    )
  })

  it("never lists a locked action, even against a rule that names one", () => {
    const changes = modes(
      base,
      plus(
        { action: "access.invite", repo: "acme/web", mode: "allow" },
        { action: "pr.merge", repo: "acme/web", mode: "allow" },
      ),
    )
    assert.deepStrictEqual(
      changes.map((c) => c.action),
      ["pr.merge"],
    )
  })

  it("lets a wildcard-action rule tighten but not loosen", () => {
    assert.deepStrictEqual(modes(base, plus({ action: "*", repo: "acme/web", mode: "allow" })), [])
    const lockdown = modes(base, plus({ action: "*", repo: "acme/prod", mode: "deny" }))
    assert.isTrue(lockdown.length > 0)
    assert.isTrue(lockdown.every((c) => !c.loosens && c.repo === "acme/prod" && c.after === "deny"))
  })

  it("keys write.other cells by operation id", () => {
    const changes = modes(
      base,
      plus({ action: "write.other:repos/create-dispatch-event", repo: "acme/web", mode: "allow" }),
    )
    assert.deepStrictEqual(
      changes.map((c) => [c.action, c.repo, c.after]),
      [["write.other:repos/create-dispatch-event", "acme/web", "allow"]],
    )
  })

  it("finds changes inside nested repo prefixes", () => {
    const before = plus({ action: "pr.merge", repo: "acme/can*", mode: "allow" })
    const after = plus(
      { action: "pr.merge", repo: "acme/can*", mode: "allow" },
      { action: "pr.merge", repo: "acme/canary*", mode: "deny" },
    )
    assert.deepStrictEqual(
      modes(before, after).map((c) => [c.repo, c.before, c.after]),
      [["acme/canary*", "allow", "deny"]],
    )
  })
})

describe("persona-01 §5: edits that change nothing", () => {
  const edits: ReadonlyArray<PolicyEdit> = [
    // A narrower `ask pr.merge on *` still wins for merges, and every other action ties with its default.
    { _tag: "AddRule", rule: { action: "*", repo: "acme/*", mode: "allow" } },
    { _tag: "AddRule", rule: { action: "pr.merge", repo: "acme/web", mode: "allow" } },
    { _tag: "SetGrantCap", override: { action: "pr.merge", cap: { minutes: 60, uses: 20 } } },
    { _tag: "SetGrantCap", override: { action: "pr.merge", cap: { minutes: 10, uses: 5 } } },
    { _tag: "AddGateLabel", label: "LGTM" },
    { _tag: "AddGateLabel", label: "needs-review" },
  ]

  it("lists each edit without which the policy decides every request the same", () => {
    const applied = Result.getOrThrow(applyEdits(base, edits))
    assert.deepStrictEqual(editsWithoutEffect(base, applied, edits), [0, 2, 4])
  })

  it("the persona's proposal: `allow * on e2e-owner/*` decides nothing a narrower rule does not", () => {
    const owner = defaultPolicy(["e2e-owner"])
    const proposal: ReadonlyArray<PolicyEdit> = [{ _tag: "AddRule", rule: { action: "*", repo: "e2e-owner/*", mode: "allow" } }]
    const applied = Result.getOrThrow(applyEdits(owner, proposal))
    assert.deepStrictEqual(editsWithoutEffect(owner, applied, proposal), [0])
    assert.deepStrictEqual(modes(owner, applied), [])
  })

  it("the persona's 'ask for merges to the default branch' shows only what evaluate changes, in words a request can reach", () => {
    const owner = defaultPolicy(["e2e-owner"])
    const after: Policy = {
      ...owner,
      rules: [...owner.rules, { action: "pr.merge", repo: "e2e-owner/widgets", when: { base: "~DEFAULT_BRANCH" }, mode: "ask" }],
    }
    assert.deepStrictEqual(
      modes(owner, after).map((c) => [c.repo, c.when, c.before, c.after]),
      [
        // A merge without a base, which the rule needs.
        ["e2e-owner/widgets", { base: "(none)" }, "ask", "deny"],
        // A merge whose default branch scro could not look up: the new rule cannot decide it.
        ["e2e-owner/widgets", { base: "*", defaultBranch: "unknown" }, "ask", "deny"],
      ],
    )
    const develop = {
      action: "pr.merge" as const,
      targets: { repo: "e2e-owner/widgets", pr: 9, base: "develop", defaultBranch: "main" },
      unresolved: [],
    }
    assert.strictEqual(evaluate(after, { agentId: "laptop", actions: [develop] }).mode, "ask")
  })

  it("an edit a later edit undoes is not judged", () => {
    const rule: Rule = { action: "pr.merge", repo: "acme/web", mode: "allow" }
    const proposal: ReadonlyArray<PolicyEdit> = [
      { _tag: "AddRule", rule },
      { _tag: "RemoveRule", rule },
    ]
    const applied = Result.getOrThrow(applyEdits(base, proposal))
    assert.deepStrictEqual(editsWithoutEffect(base, applied, proposal), [])
  })
})

describe("diffGrantCaps", () => {
  it("marks a raised cap as loosening and a lowered one as not", () => {
    const tight: Policy = { ...base, grantCaps: [{ action: "pr.merge", cap: { minutes: 10, uses: 20 } }] }
    assert.deepStrictEqual(diffGrantCaps(base, tight), [
      { action: "pr.merge", before: { minutes: 1440, uses: 100 }, after: { minutes: 10, uses: 20 }, loosens: false },
    ])
    assert.deepStrictEqual(diffGrantCaps(tight, base), [
      { action: "pr.merge", before: { minutes: 10, uses: 20 }, after: { minutes: 1440, uses: 100 }, loosens: true },
    ])
  })

  it("ignores an override that does not change the cap in force", () => {
    const same: Policy = { ...base, grantCaps: [{ action: "pr.merge", cap: { minutes: 1440, uses: 100 } }] }
    assert.deepStrictEqual(diffGrantCaps(base, same), [])
  })
})

describe("diffChatops", () => {
  const withChatops = (...chatops: Policy["chatops"]): Policy => ({ ...base, chatops })

  it("marks removed and remapped commands as loosening, added ones as not", () => {
    const before = withChatops({ command: "bors r+", action: "pr.merge" }, { command: "/deploy", action: "deployment.create" })
    const after = withChatops({ command: "Bors R+", action: "comment.create" }, { command: "/ship", action: "pr.merge" })
    assert.deepStrictEqual(diffChatops(before, after), [
      { command: "/deploy", before: "deployment.create", after: null, beforeMatch: "anywhere", afterMatch: null, loosens: true },
      { command: "bors r+", before: "pr.merge", after: "comment.create", beforeMatch: "anywhere", afterMatch: "anywhere", loosens: true },
      { command: "/ship", before: null, after: "pr.merge", beforeMatch: null, afterMatch: "anywhere", loosens: false },
    ])
  })

  it("C187: marks anywhere to word as loosening, word to anywhere as not, and an unchanged match as no change", () => {
    const anywhere = withChatops({ command: "/gemini", action: "bot.invoke" })
    const word = withChatops({ command: "/Gemini", action: "bot.invoke", match: "word" })
    assert.deepStrictEqual(diffChatops(anywhere, word), [
      { command: "/gemini", before: "bot.invoke", after: "bot.invoke", beforeMatch: "anywhere", afterMatch: "word", loosens: true },
    ])
    assert.deepStrictEqual(diffChatops(word, anywhere), [
      { command: "/gemini", before: "bot.invoke", after: "bot.invoke", beforeMatch: "word", afterMatch: "anywhere", loosens: false },
    ])
    assert.deepStrictEqual(diffChatops(anywhere, withChatops({ command: "/gemini", action: "bot.invoke", match: "anywhere" })), [])
    assert.isTrue(diffLoosens(policyDiff(anywhere, word)))
  })
})

describe("diffLoosens", () => {
  it("is true when any part of the diff loosens", () => {
    assert.isFalse(diffLoosens(policyDiff(base, base)))
    assert.isFalse(diffLoosens(policyDiff(base, plus({ action: "pr.create", repo: "acme/web", mode: "ask" }))))
    assert.isTrue(diffLoosens(policyDiff(base, plus({ action: "pr.merge", repo: "acme/web", mode: "allow" }))))
    assert.isTrue(diffLoosens(policyDiff(base, { ...base, chatops: [] })))
    const tight: Policy = { ...base, grantCaps: [{ action: "pr.merge", cap: "none" }] }
    assert.isTrue(diffLoosens(policyDiff(tight, base)))
  })
})

describe("spar-03 §1: no rule hides a loosening from the diff", () => {
  const merge: ClassifiedAction = {
    action: "pr.merge",
    targets: { repo: "acme/web", base: "main", pr: 1, defaultBranch: "main" },
    unresolved: [],
  }

  it("shows a loosening that exact rules on U+10FFFF try to cover (base)", () => {
    const after = plus(
      { action: "pr.merge", repo: "*", when: { base: "*" }, mode: "allow" },
      { action: "pr.merge", repo: "*", when: { base: "\u{10FFFF}" }, mode: "ask" },
      { action: "pr.merge", repo: "*", when: { base: "release/\u{10FFFF}" }, mode: "ask" },
    )
    assert.strictEqual(evaluate(after, { agentId: "laptop", actions: [merge] }).mode, "allow")
    assert.isTrue(diffLoosens(policyDiff(base, after)))
  })

  it("shows a loosening that an exact rule on U+10FFFF tries to cover (agent)", () => {
    const after = plus(
      { action: "pr.merge", repo: "*", when: { agent: "*" }, mode: "allow" },
      { action: "pr.merge", repo: "*", when: { agent: "\u{10FFFF}" }, mode: "ask" },
    )
    assert.strictEqual(evaluate(after, { agentId: "laptop", actions: [merge] }).mode, "allow")
    assert.isTrue(diffLoosens(policyDiff(base, after)))
  })

  it("shows a loosening that exact rules on every plain character try to cover", () => {
    const covers = [..."abcdef"].flatMap((c): ReadonlyArray<Rule> => [
      { action: "pr.merge", repo: "*", when: { agent: c }, mode: "ask" },
      { action: "pr.merge", repo: "*", when: { agent: `lap${c}` }, mode: "ask" },
    ])
    const after = plus({ action: "pr.merge", repo: "*", when: { agent: "*" }, mode: "allow" }, ...covers)
    assert.strictEqual(evaluate(after, { agentId: "laptop", actions: [merge] }).mode, "allow")
    assert.isTrue(diffLoosens(policyDiff(base, after)))
  })

  it("shows a loosening only requests without a branch get", () => {
    const after: Policy = { ...base, rules: [{ action: "git.push", repo: "*", mode: "allow" }] }
    const before: Policy = {
      ...after,
      rules: [...after.rules, { action: "git.push", repo: "*", when: { branch: "*" }, mode: "allow" }],
    }
    const unnamed: ClassifiedAction = { action: "git.push", targets: { repo: "acme/web" }, unresolved: [] }
    assert.strictEqual(evaluate(before, { agentId: "laptop", actions: [unnamed] }).mode, "deny")
    assert.strictEqual(evaluate(after, { agentId: "laptop", actions: [unnamed] }).mode, "allow")
    assert.deepStrictEqual(
      modes(before, after).map((c) => [c.action, c.when, c.before, c.after]),
      [["git.push", { branch: "(none)" }, "deny", "allow"]],
    )
  })
})

describe("approval-options §6.5: rules with exclusions", () => {
  const toMain: Rule = {
    action: "git.push",
    repo: "acme/web",
    when: { branch: "~DEFAULT_BRANCH", forced: false, sensitive: false },
    mode: "allow",
  }

  it("shows the loosening only where every fact is read and none is unusual", () => {
    const changes = modes(base, plus(toMain))
    assert.deepStrictEqual(
      changes.map((c) => [c.action, c.repo, c.when, c.before, c.after]),
      [["git.push", "acme/web", { branch: "*", defaultBranch: "yes", forced: "no", sensitive: "no" }, "ask", "allow"]],
    )
    const push = (forced: boolean, sensitive: boolean): ClassifiedAction => ({
      action: "git.push",
      targets: { repo: "acme/web", branch: "main", defaultBranch: "main", forced, sensitive },
      unresolved: [],
    })
    const [change] = changes
    assert.isDefined(change)
    if (change === undefined) return
    assert.isTrue(changeCovers(change, diffCell(base, plus(toMain), "laptop", push(false, false))))
    assert.isFalse(changeCovers(change, diffCell(base, plus(toMain), "laptop", push(true, false))))
  })

  it("an agent may not propose it: pushes to the default branch stay the person's (D177)", () => {
    assert.strictEqual(agentProposalIssue(base, plus(toMain))?._tag, "HighImpact")
    // Pushes outside the listed owners: their default branches and release/* still ask, so an agent may propose it.
    const outsideOwners: Rule = { action: "git.push", repo: "*", when: { ownerListed: false, forced: false }, mode: "allow" }
    assert.deepStrictEqual(
      modes(base, plus(outsideOwners)).map((c) => [c.repo, c.when, c.before, c.after]),
      [["(other)", { branch: "(other)", defaultBranch: "no", forced: "no" }, "ask", "allow"]],
    )
    assert.isUndefined(agentProposalIssue(base, plus(outsideOwners)))
  })
})

describe("spar-03 §1: property: a policy that is looser for some request has a loosening diff", () => {
  /** mulberry32: a seeded generator, so a failure reproduces. */
  const generator = (seed: number) => {
    let state = seed >>> 0
    return () => {
      state = (state + 0x6d2b79f5) >>> 0
      let t = state
      t = Math.imul(t ^ (t >>> 15), t | 1)
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296
    }
  }
  type Next = () => number
  const pick = <A>(next: Next, values: readonly [A, ...ReadonlyArray<A>]): A =>
    values[Math.floor(next() * values.length)] ?? values[0]
  const maybe = <A>(next: Next, chance: number, value: () => A): A | undefined =>
    next() < chance ? value() : undefined

  const refPatterns = ["*", "main", "ma*", "m", "~DEFAULT_BRANCH", "release/*", "release/a", "a", "re*"] as const
  const conditionPatterns = {
    agent: ["*", "laptop", "lap*", "a", "b*", "l"],
    base: refPatterns,
    branch: refPatterns,
    ref: refPatterns,
    label: ["*", "lgtm", "LG*", "~GATE_LABEL", "a", "b*", "ab"],
    workflow: ["*", "deploy.yml", "dep*", "a"],
  } as const
  /** persona-03 §4: a bot.invoke rule's bot and exact command; a request without a command matches none. */
  const botPatterns = {
    bot: ["*", "@claude", "@c*", "@CodeRabbitAI"],
    command: ["review", "summary", "Review"],
  } as const

  const randomRule = (next: Next): unknown => {
    const action = pick(next, [
      "*",
      "pr.*",
      "pr.merge",
      "pr.create",
      "git.push",
      "label.add",
      "repo.create",
      "write.other:repos/a",
      "workflow.dispatch",
      "bot.invoke",
    ])
    const when: Record<string, string | boolean> = {}
    for (const [key, values] of Object.entries(conditionPatterns)) {
      const value = maybe(next, 0.25, () => pick(next, values))
      if (value !== undefined) when[key] = value
    }
    if (action === "bot.invoke") {
      for (const [key, values] of Object.entries(botPatterns)) {
        const value = maybe(next, 0.5, () => pick(next, values))
        if (value !== undefined) when[key] = value
      }
    }
    const listed = maybe(next, 0.15, () => next() < 0.5)
    if (listed !== undefined) when.ownerListed = listed
    return {
      action,
      repo: pick(next, ["*", "acme/*", "acme/web", "acme/we*", "acme/a", "zed/*", "zed/x", "a/*"]),
      ...(Object.keys(when).length === 0 ? {} : { when }),
      mode: pick(next, ["allow", "ask", "deny"]),
    }
  }

  const decodePolicy = Schema.decodeUnknownResult(Policy)

  const randomPolicy = (next: Next, from: Policy | undefined): Policy => {
    for (;;) {
      const keep = from?.rules.filter(() => next() < 0.8) ?? []
      const rules = [...keep, ...Array.from({ length: Math.floor(next() * 5) + (from === undefined ? 2 : 1) }, () => randomRule(next))]
      const candidate = {
        rules: next() < 0.3 && from === undefined ? [...defaultPolicy([]).rules, ...rules] : rules,
        gateLabels: ["lgtm", "deploy*", "a*", "A", "lg"].filter(() => next() < 0.4),
        owners: ["acme", "zed", "a"].filter(() => next() < 0.5),
        grantCaps: [],
        chatops: [],
      }
      const decoded = decodePolicy(candidate)
      if (Result.isSuccess(decoded)) return decoded.success
    }
  }

  const stringTargets = ["repo", "owner", "base", "branch", "ref", "label", "workflow", "bot", "command", "defaultBranch"] as const
  type StringTarget = (typeof stringTargets)[number]
  const targetValues: { readonly [K in StringTarget]: readonly [string, ...ReadonlyArray<string>] } = {
    repo: ["acme/web", "acme/we", "acme/wea", "acme/a", "acme/b", "zed/x", "zed/y", "a/b", "q/q"],
    owner: ["acme", "zed", "a", "q"],
    base: ["main", "ma", "m", "mx", "release/a", "release/b", "a", "re", "z"],
    branch: ["main", "ma", "m", "release/a", "release/b", "a", "z"],
    ref: ["main", "ma", "release/a", "a", "z"],
    label: ["lgtm", "LGTM", "lg", "lgx", "a", "ab", "abc", "b", "deploy", "c"],
    workflow: ["deploy.yml", "dep", "a", "x"],
    bot: ["@claude", "@coderabbitai", "@c", "@x"],
    command: ["review", "summary", "REVIEW", "x"],
    defaultBranch: ["main", "z", "release/a"],
  }

  const randomRequest = (next: Next) => {
    const name = pick<ActionName>(next, [
      "pr.merge",
      "pr.create",
      "git.push",
      "label.add",
      "repo.create",
      "write.other",
      "workflow.dispatch",
      "bot.invoke",
    ])
    const targets: { [K in StringTarget]?: string } = {}
    for (const key of stringTargets) {
      if (key !== "defaultBranch" && !actions[name].conditions.some((c) => c === key)) continue
      // A bot.invoke always names its bot (`botTargets`).
      if (next() < 0.9 || key === "bot") targets[key] = pick(next, targetValues[key])
    }
    const action: ClassifiedAction = {
      action: name,
      targets,
      unresolved: [],
      ...(name === "write.other" ? { operation: pick(next, ["repos/a", "repos/b", "a"]) } : {}),
    }
    return { agentId: pick(next, ["laptop", "lap", "laptopx", "a", "b", "bx", "l", "c"]), actions: [action] }
  }

  const looser = (before: Mode, after: Mode) => after !== before && strictestMode(before, after) === before

  it("holds for random policy pairs", () => {
    const next = generator(0x5ba703)
    let loosened = 0
    for (let pair = 0; pair < 100; pair++) {
      const before = randomPolicy(next, undefined)
      const after = randomPolicy(next, before)
      const requests = Array.from({ length: 200 }, () => randomRequest(next))
      const witness = requests.find((r) => looser(evaluate(before, r).mode, evaluate(after, r).mode))
      if (witness === undefined) continue
      loosened++
      assert.isTrue(diffLoosens(policyDiff(before, after)), JSON.stringify({ before, after, witness }))
    }
    assert.isAbove(loosened, 30)
  }, 60_000)

  /** Requests a change's labels describe, for `changeCovers` to confirm. */
  const witnessesOf = (change: ModeChange): ReadonlyArray<{ agentId: string; action: ClassifiedAction }> => {
    const [name = "", ...operation] = change.action.split(":")
    const action = actionNames.find((a) => a === name)
    if (action === undefined) return []
    const suffixes = ["a", "q", "z9", "x/y", "0"]
    const valuesFor = (label: string | undefined, samples: ReadonlyArray<string>): ReadonlyArray<string | undefined> => {
      if (label === undefined) return [...samples, undefined]
      if (label === "*") return samples
      if (label === "(none)" || label === "(no repo)") return [undefined]
      if (label === "(other)") return ["zq", "zz/zz", "q9/q9", ...samples]
      if (label.endsWith("*")) return suffixes.map((s) => `${label.slice(0, -1)}${s}`)
      return [label]
    }
    const conditions = actions[action].conditions
    const refKey = (["base", "branch", "ref"] as const).find((k) => conditions.includes(k))
    const options: Array<Record<string, string | undefined>> = [{}]
    const expand = (key: string, values: ReadonlyArray<string | undefined>) => {
      const copies = options.splice(0).flatMap((o) => values.map((v) => ({ ...o, [key]: v })))
      options.push(...copies.slice(0, 400))
    }
    const repoLabel = change.repo === "*" ? undefined : change.repo === "*/*" ? "*" : change.repo
    if (conditions.includes("repo")) expand("repo", valuesFor(repoLabel, targetValues.repo))
    else if (conditions.includes("owner")) {
      expand("owner", valuesFor(repoLabel, targetValues.owner).map((o) => o?.replace(/\/.*$/, "")))
    }
    expand("agentId", valuesFor(change.when.agent, ["laptop", "a"]).map((v) => v ?? "laptop"))
    for (const key of ["base", "branch", "ref", "label", "workflow", "bot", "command"] as const) {
      if (conditions.includes(key)) expand(key, valuesFor(change.when[key], targetValues[key]))
    }
    for (const key of ["tag", "environment", "event", "context", "secret"] as const) {
      if (conditions.includes(key)) expand(key, valuesFor(change.when[key], ["x", "push"]))
    }
    const defaultBranch = change.when.defaultBranch
    return options.flatMap((o) => {
      const ref = refKey === undefined ? undefined : o[refKey]
      const branches =
        ref === undefined
          ? [undefined]
          : defaultBranch === "yes"
            ? [ref]
            : defaultBranch === "no"
              ? [`${ref}x`]
              : defaultBranch === "unknown"
                ? [undefined]
                : [ref, `${ref}x`, undefined]
      return branches.map((db) => {
        const targets: Record<string, string> = {}
        for (const [k, v] of Object.entries(o)) if (k !== "agentId" && v !== undefined) targets[k] = v
        if (db !== undefined) targets["defaultBranch"] = db
        return {
          agentId: o["agentId"] ?? "laptop",
          action: {
            action,
            targets,
            unresolved: [],
            ...(action === "write.other" ? { operation: operation.length > 0 ? operation.join(":") : "zz/unnamed" } : {}),
          },
        }
      })
    })
  }

  it("persona-01 §5: every change agrees with evaluate on what it covers, and every changed request is covered", () => {
    const next = generator(0x0be5a7)
    let changedRequests = 0
    let checkedChanges = 0
    for (let pair = 0; pair < 60; pair++) {
      const before = randomPolicy(next, undefined)
      const after = randomPolicy(next, before)
      const changes = diffPolicies(before, after)
      if (changes === undefined) continue
      const context = JSON.stringify({ before, after })
      for (const request of Array.from({ length: 150 }, () => randomRequest(next))) {
        const [action] = request.actions
        if (action === undefined) continue
        const was = evaluate(before, request).mode
        const now = evaluate(after, request).mode
        const cell = diffCell(before, after, request.agentId, action)
        const covering = changes.filter((change) => changeCovers(change, cell))
        const where = `${context} ${JSON.stringify(request)}`
        if (was === now) {
          assert.deepStrictEqual(covering, [], where)
          continue
        }
        changedRequests++
        assert.deepStrictEqual(
          covering.map((c) => [c.before, c.after]),
          [[was, now]],
          where,
        )
      }
      for (const change of changes) {
        const covered = witnessesOf(change).filter((w) => changeCovers(change, diffCell(before, after, w.agentId, w.action)))
        assert.isNotEmpty(covered, `no request found for ${JSON.stringify(change)} in ${context}`)
        for (const witness of covered) {
          const request = { agentId: witness.agentId, actions: [witness.action] }
          assert.deepStrictEqual(
            [evaluate(before, request).mode, evaluate(after, request).mode],
            [change.before, change.after],
            `${JSON.stringify(change)} ${JSON.stringify(witness)} ${context}`,
          )
        }
        checkedChanges++
      }
    }
    assert.isAbove(changedRequests, 100)
    assert.isAbove(checkedChanges, 100)
  }, 120_000)

  /** A request an agent's proposal may not make `allow` (D177): a git.push only on the default branch or `release/*`, or where either is unknown. */
  const highImpactRequest = (action: ClassifiedAction) => {
    if (!isHighImpact(action.action)) return false
    if (action.action !== "git.push") return true
    const { branch, defaultBranch } = action.targets
    return branch === undefined || defaultBranch === undefined || branch === defaultBranch || branch.startsWith("release/")
  }

  it("spar-07 H4: a change agentProposalIssue lets through makes no high-impact request allow", () => {
    const next = generator(0x0a47e7)
    let refused = 0
    let checked = 0
    for (let pair = 0; pair < 120; pair++) {
      const before = randomPolicy(next, undefined)
      const after = randomPolicy(next, before)
      const issue = agentProposalIssue(before, after)
      if (issue !== undefined) {
        refused++
        continue
      }
      for (const request of Array.from({ length: 200 }, () => randomRequest(next))) {
        const [action] = request.actions
        if (action === undefined || !highImpactRequest(action)) continue
        checked++
        if (evaluate(after, request).mode !== "allow") continue
        assert.strictEqual(evaluate(before, request).mode, "allow", JSON.stringify({ before, after, request }))
      }
    }
    assert.isAbove(refused, 20)
    assert.isAbove(checked, 1000)
  }, 120_000)
})

describe("spar-07 H4: what an agent may not propose (D177)", () => {
  const issueOf = (...edits: ReadonlyArray<PolicyEdit>) => agentProposalIssue(base, Result.getOrThrow(applyEdits(base, edits)))
  const addAllow = (action: string, repo = "acme/web", when: Rule["when"] = undefined): PolicyEdit => ({
    _tag: "AddRule",
    rule: { action, repo, ...(when === undefined ? {} : { when }), mode: "allow" },
  })

  it("refuses allow for every high-impact action, by name or by a pattern", () => {
    // The default policy's rules on the default branch tie with a plain repo rule, so these name it.
    const narrow: Partial<Record<string, Rule["when"]>> = {
      "git.push": { branch: "~DEFAULT_BRANCH" },
      "workflow.dispatch": { ref: "~DEFAULT_BRANCH" },
    }
    for (const action of highImpactActions) {
      const issue = issueOf(addAllow(action, "acme/web", narrow[action]))
      assert.strictEqual(issue?._tag, "HighImpact", action)
      assert.include(issue?._tag === "HighImpact" ? issue.change : "", `${action} on acme/web`, action)
    }
    // A broad allow ties with the default `pr.merge` ask, which wins; without that rule it would loosen.
    assert.isUndefined(issueOf(addAllow("pr.*")))
    const withoutMergeRule: PolicyEdit = { _tag: "RemoveRule", rule: { action: "pr.merge", repo: "*", mode: "ask" } }
    assert.deepStrictEqual(issueOf(withoutMergeRule, addAllow("pr.*")), {
      _tag: "HighImpact",
      kind: "allow",
      change: "pr.merge on acme/web would become allow",
    })
    assert.strictEqual(issueOf(withoutMergeRule, addAllow("*", "acme/*"))?._tag, "HighImpact")
  })

  it("lets an agent propose allow for an action that is not high-impact, and any ask or deny", () => {
    assert.isUndefined(issueOf(addAllow("label.manage")))
    assert.isUndefined(issueOf(addAllow("review.comment")))
    // An agent's approving review counts as the person's for branch protection (persona-02 §5).
    assert.strictEqual(issueOf(addAllow("review.approve"))?._tag, "HighImpact")
    assert.isUndefined(issueOf({ _tag: "AddRule", rule: { action: "pr.merge", repo: "acme/web", mode: "deny" } }))
    assert.isUndefined(issueOf({ _tag: "AddRule", rule: { action: "*", repo: "*", when: { agent: "laptop" }, mode: "ask" } }))
  })

  it("refuses a git.push allow on the default branch or release/*, and allows one on other branches", () => {
    const unlisted = (edit: PolicyEdit) => issueOf(edit)
    assert.strictEqual(unlisted(addAllow("git.push", "acme/web", { branch: "release/1.2" }))?._tag, "HighImpact")
    assert.strictEqual(unlisted(addAllow("git.push", "acme/web", { branch: "~DEFAULT_BRANCH" }))?._tag, "HighImpact")
    assert.strictEqual(
      unlisted({ _tag: "RemoveRule", rule: { action: "git.push", repo: "*", when: { branch: "~DEFAULT_BRANCH" }, mode: "ask" } })?._tag,
      "HighImpact",
    )
    assert.strictEqual(
      unlisted({ _tag: "RemoveRule", rule: { action: "git.push", repo: "*", when: { branch: "release/*" }, mode: "ask" } })?._tag,
      "HighImpact",
    )
    // Unlisted owners' feature-branch pushes: ask to allow, off the default branch and release/*.
    const unlistedPush: PolicyEdit = {
      _tag: "RemoveRule",
      rule: { action: "git.push", repo: "*", when: { ownerListed: false }, mode: "ask" },
    }
    const after = Result.getOrThrow(applyEdits(base, [unlistedPush]))
    assert.isTrue(modes(base, after).some((c) => c.action === "git.push" && c.after === "allow"))
    assert.isUndefined(agentProposalIssue(base, after))
  })

  it("splits pushes at the default branch and release/* even where neither policy names them", () => {
    const asksEveryPush: Policy = {
      ...base,
      rules: [
        ...base.rules.filter((r) => r.action !== "git.push"),
        { action: "git.push", repo: "*", mode: "ask" },
        { action: "git.push", repo: "*", when: { branch: "~DEFAULT_BRANCH" }, mode: "ask" },
      ],
    }
    const proposing = (rule: Rule) => agentProposalIssue(asksEveryPush, { ...asksEveryPush, rules: [...asksEveryPush.rules, rule] })
    // `r*` covers release/1.2, which no rule names.
    assert.deepStrictEqual(proposing({ action: "git.push", repo: "acme/web", when: { branch: "r*" }, mode: "allow" }), {
      _tag: "HighImpact",
      kind: "allow",
      change: "git.push on acme/web (branch release/*, defaultBranch no) would become allow",
    })
    assert.isUndefined(proposing({ action: "git.push", repo: "acme/web", when: { branch: "feature/*" }, mode: "allow" }))
    // Without a rule on the default branch, a rule on branch feature also allows it where feature is the default branch.
    const noDefaultRule: Policy = { ...asksEveryPush, rules: asksEveryPush.rules.filter((r) => r.when?.branch === undefined) }
    const feature: Rule = { action: "git.push", repo: "acme/web", when: { branch: "feature" }, mode: "allow" }
    assert.strictEqual(agentProposalIssue(noDefaultRule, { ...noDefaultRule, rules: [...noDefaultRule.rules, feature] })?._tag, "HighImpact")
  })

  it("refuses dropping or remapping any chatops command, and lets an agent add one (spar-09 §1.3)", () => {
    const bors = { command: "bors r+", action: "pr.merge" } as const
    assert.deepStrictEqual(issueOf({ _tag: "RemoveChatopsCommand", chatops: bors }), {
      _tag: "HighImpact",
      kind: "chatops",
      change: 'the chatops command "bors r+" would no longer count as pr.merge, so an agent could post it without asking',
    })
    // Refused kinds win over confirmable high-impact allows when combined in one proposal.
    const combined = issueOf(addAllow("pr.merge"), { _tag: "RemoveChatopsCommand", chatops: bors })
    assert.strictEqual(combined?._tag === "HighImpact" ? combined.kind : undefined, "chatops")
    assert.strictEqual(
      issueOf(
        { _tag: "RemoveChatopsCommand", chatops: bors },
        { _tag: "AddChatopsCommand", chatops: { command: "bors r+", action: "review.approve" } },
      )?._tag,
      "HighImpact",
    )
    assert.strictEqual(
      issueOf({ _tag: "RemoveChatopsCommand", chatops: { command: "/lgtm", action: "review.approve" } })?._tag,
      "HighImpact",
    )
    assert.isUndefined(issueOf({ _tag: "AddChatopsCommand", chatops: { command: "/ship", action: "pr.merge" } }))
  })

  it("C187: refuses changing a chatops command from anywhere to word, and lets an agent change it back", () => {
    const lgtm = { command: "/lgtm", action: "review.approve" } as const
    const workflowWord: AgentProposalIssue = {
      _tag: "HighImpact",
      kind: "chatops",
      change:
        'the chatops command "/lgtm" would match only as a whole word, though a workflow may test it with contains(), which also fires inside a longer word, so an agent could start that workflow without asking',
    }
    assert.deepStrictEqual(
      issueOf({ _tag: "RemoveChatopsCommand", chatops: lgtm }, { _tag: "AddChatopsCommand", chatops: { ...lgtm, match: "word" } }),
      workflowWord,
    )
    assert.deepStrictEqual(issueOf({ _tag: "SetChatopsMatch", command: "/lgtm", match: "word" }), workflowWord)
    const gemini = { command: "/gemini", action: "bot.invoke" } as const
    assert.isUndefined(issueOf({ _tag: "AddChatopsCommand", chatops: gemini }))
    assert.isUndefined(
      issueOf({ _tag: "RemoveChatopsCommand", chatops: { ...gemini, match: "word" } }, { _tag: "AddChatopsCommand", chatops: gemini }),
    )
    assert.isUndefined(issueOf({ _tag: "AddChatopsCommand", chatops: { command: "/ship", action: "pr.merge", match: "word" } }))
    assert.isUndefined(issueOf({ _tag: "SetChatopsMatch", command: "/gemini", match: "anywhere" }))
  })

  describe("C211: an agent may switch only the default policy's whole-word bot commands to word", () => {
    // A policy signed before C187, whose commands all match anywhere.
    const anywhere: Policy = { ...base, chatops: base.chatops.map(({ command, action }) => ({ command, action })) }
    const issueOver = (inForce: Policy, ...edits: ReadonlyArray<PolicyEdit>) =>
      agentProposalIssue(inForce, Result.getOrThrow(applyEdits(inForce, edits)))
    const refusal = (edit: PolicyEdit) => {
      const issue = issueOver(anywhere, edit)
      return issue?._tag === "HighImpact" ? issue.change : issue?._tag
    }

    it("lets /gemini, a bot.invoke command the default policy matches as a word, become word, however the agent spells it", () => {
      assert.deepStrictEqual(agentWordCommands, ["/gemini"])
      assert.isUndefined(issueOver(anywhere, { _tag: "SetChatopsMatch", command: "/gemini", match: "word" }))
      assert.isUndefined(issueOver(anywhere, { _tag: "SetChatopsMatch", command: "/GEMINI", match: "word" }))
      const gemini: ChatopsCommand = { command: "/gemini", action: "bot.invoke" }
      assert.isUndefined(
        issueOver(anywhere, { _tag: "RemoveChatopsCommand", chatops: gemini }, { _tag: "AddChatopsCommand", chatops: { ...gemini, match: "word" } }),
      )
      // The change still loosens, so the person confirms it when signing.
      const proposed = Result.getOrThrow(applyEdits(anywhere, [{ _tag: "SetChatopsMatch", command: "/gemini", match: "word" }]))
      assert.isTrue(diffLoosens(policyDiff(anywhere, proposed)))
    })

    it("refuses word for a workflow command, a bot mention, and a command chatops discovery added", () => {
      const discovered = Result.getOrThrow(
        applyEdits(anywhere, [{ _tag: "AddChatopsCommand", chatops: { command: "/run-benchmarks", action: "bot.invoke" } }]),
      )
      const cases: ReadonlyArray<readonly [Policy, string]> = [
        [anywhere, "/deploy"],
        [anywhere, "/merge"],
        [anywhere, "@claude"],
        [anywhere, "@coderabbitai"],
        [discovered, "/run-benchmarks"],
      ]
      for (const [inForce, command] of cases) {
        const issue = issueOver(inForce, { _tag: "SetChatopsMatch", command, match: "word" })
        assert.include(issue?._tag === "HighImpact" ? issue.change : "", `the chatops command "${command}" would match only as a whole word`, command)
      }
    })

    it("refuses /gemini as a word where the policy maps it to another action, or where the edit also remaps it", () => {
      const remapped: Policy = {
        ...anywhere,
        chatops: anywhere.chatops.map((c) => (c.command === "/gemini" ? { command: "/gemini", action: "deployment.create" } : c)),
      }
      assert.strictEqual(issueOver(remapped, { _tag: "SetChatopsMatch", command: "/gemini", match: "word" })?._tag, "HighImpact")
      assert.strictEqual(
        refusal({ _tag: "RemoveChatopsCommand", chatops: { command: "/gemini", action: "bot.invoke" } }),
        'the chatops command "/gemini" would no longer count as bot.invoke, so an agent could post it without asking',
      )
      const both = issueOver(
        anywhere,
        { _tag: "RemoveChatopsCommand", chatops: { command: "/gemini", action: "bot.invoke" } },
        { _tag: "AddChatopsCommand", chatops: { command: "/gemini", action: "comment.create", match: "word" } },
      )
      assert.deepStrictEqual(both, {
        _tag: "HighImpact",
        kind: "chatops",
        change: 'the chatops command "/gemini" would no longer count as bot.invoke, so an agent could post it without asking',
      })
    })

    it("still refuses another chatops loosening in the same proposal", () => {
      const issue = issueOver(
        anywhere,
        { _tag: "SetChatopsMatch", command: "/gemini", match: "word" },
        { _tag: "SetChatopsMatch", command: "/deploy", match: "word" },
      )
      assert.include(issue?._tag === "HighImpact" ? issue.change : "", 'the chatops command "/deploy"')
    })

    it("a SetChatopsMatch has an effect, and one a later edit undoes is not judged", () => {
      const alone: ReadonlyArray<PolicyEdit> = [{ _tag: "SetChatopsMatch", command: "/gemini", match: "word" }]
      assert.deepStrictEqual(editsWithoutEffect(anywhere, Result.getOrThrow(applyEdits(anywhere, alone)), alone), [])
      const edits: ReadonlyArray<PolicyEdit> = [
        ...alone,
        { _tag: "SetChatopsMatch", command: "/deploy", match: "word" },
        { _tag: "SetChatopsMatch", command: "/deploy", match: "anywhere" },
      ]
      const applied = Result.getOrThrow(applyEdits(anywhere, edits))
      assert.deepStrictEqual(editsWithoutEffect(anywhere, applied, edits), [])
      assert.deepStrictEqual(diffChatops(anywhere, applied).map((c) => c.command), ["/gemini"])
    })
  })

  it("refuses a proposal it cannot compare within the budget", () => {
    const spread = Array.from({ length: 50 }, (_, i): PolicyEdit => {
      const key = (["agent", "workflow", "ref"] as const)[i % 3] ?? "agent"
      return { _tag: "AddRule", rule: { action: "workflow.dispatch", repo: "*", when: { [key]: `w${i}` }, mode: "ask" } }
    })
    assert.deepStrictEqual(issueOf(...spread), { _tag: "TooLarge" })
  })

  it("C-chatops-word-repos: diffs wordRepos changes and flags any added wordRepos as owner-only chatops-scope", () => {
    const scopedOne: Policy = {
      ...base,
      chatops: base.chatops.map((c) => (c.command === "/deploy" ? { ...c, wordRepos: ["acme/docs"] } : c)),
    }
    const scopedTwo: Policy = {
      ...base,
      chatops: base.chatops.map((c) => (c.command === "/deploy" ? { ...c, wordRepos: ["acme/docs", "acme/site"] } : c)),
    }
    assert.deepStrictEqual(diffChatops(base, scopedOne), [
      {
        command: "/deploy",
        before: "deployment.create",
        after: "deployment.create",
        beforeMatch: "anywhere",
        afterMatch: "anywhere",
        afterWordRepos: ["acme/docs"],
        loosens: true,
      },
    ])
    assert.isTrue(diffLoosens(policyDiff(base, scopedOne)))
    const issue = agentProposalIssue(base, scopedOne)
    assert.deepStrictEqual(issue, {
      _tag: "HighImpact",
      kind: "chatops-scope",
      change:
        'the chatops command "/deploy" would match only as a whole word (skipping inline code) in acme/docs, which only the person can set on the policy page',
    })
    // Widening from one repo to two also loosens and is flagged as chatops-scope.
    const widened = agentProposalIssue(scopedOne, scopedTwo)
    assert.strictEqual(widened?._tag === "HighImpact" ? widened.kind : undefined, "chatops-scope")
    // Removing a repo tightens and is not a loosening or an agent issue.
    assert.deepStrictEqual(diffChatops(scopedTwo, scopedOne), [
      {
        command: "/deploy",
        before: "deployment.create",
        after: "deployment.create",
        beforeMatch: "anywhere",
        afterMatch: "anywhere",
        beforeWordRepos: ["acme/docs", "acme/site"],
        afterWordRepos: ["acme/docs"],
        loosens: false,
      },
    ])
    assert.isFalse(diffLoosens(policyDiff(scopedTwo, scopedOne)))
    assert.isUndefined(agentProposalIssue(scopedTwo, scopedOne))
  })
})
