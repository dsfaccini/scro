import { actionNames, defaultBranchToken, defaultPolicy, type Policy, policyDiff, type Rule, selfAuthorToken } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import {
  actionCategories,
  actionMatchesFilter,
  actionModes,
  addedRules,
  adoptionSummary,
  changeLines,
  editText,
  narrowerWords,
  ruleLine,
  ruleNotes,
  rulesFor,
  ruleScope,
} from "./policy-view"

const acme = defaultPolicy(["acme"])

describe("policy view", () => {
  it("shows every action in exactly one category", () => {
    const shown = actionCategories.flatMap((category) => category.actions)
    assert.deepStrictEqual(shown.toSorted(), [...actionNames].toSorted())
  })

  it("gives each action's mode on listed owners and elsewhere", () => {
    assert.deepStrictEqual(actionModes(acme, "pr.create"), {
      _tag: "ByOwner",
      listed: [{ owner: "acme", mode: "allow" }],
      other: "ask",
    })
    assert.deepStrictEqual(actionModes(acme, "git.push"), {
      _tag: "ByOwner",
      listed: [{ owner: "acme", mode: "allow" }],
      other: "ask",
    })
    assert.deepStrictEqual(actionModes(acme, "pr.merge"), {
      _tag: "ByOwner",
      listed: [{ owner: "acme", mode: "ask" }],
      other: "ask",
    })
    assert.deepStrictEqual(actionModes(acme, "repo.create"), {
      _tag: "ByOwner",
      listed: [{ owner: "acme", mode: "ask" }],
      other: "ask",
    })
    // persona-02 §8: a plain dispatch runs on the default branch, where it asks.
    assert.deepStrictEqual(actionModes(acme, "workflow.dispatch"), {
      _tag: "ByOwner",
      listed: [{ owner: "acme", mode: "ask" }],
      other: "ask",
    })
    assert.deepStrictEqual(actionModes(acme, "gist.write"), { _tag: "Anywhere", mode: "ask" })
    assert.deepStrictEqual(actionModes(acme, "credential.write"), { _tag: "Locked" })
    assert.deepStrictEqual(actionModes(acme, "write.other"), {
      _tag: "ByOwner",
      listed: [{ owner: "acme", mode: "ask" }],
      other: "ask",
    })
  })

  it("persona-03 §6: with tokens mapped to owners, other owners get deny, and the rules' mode once a token covers one", () => {
    const mapped: Policy = { ...acme, credentials: [{ credential: "github-acme", owner: "acme" }] }
    assert.deepStrictEqual(actionModes(mapped, "comment.create"), {
      _tag: "ByOwner",
      listed: [{ owner: "acme", mode: "allow" }],
      other: "deny",
      otherWithToken: "ask",
    })
    // A deny the rules give needs no token to explain it.
    assert.deepStrictEqual(actionModes(mapped, "repo.settings"), {
      _tag: "ByOwner",
      listed: [{ owner: "acme", mode: "deny" }],
      other: "deny",
    })
    // A read on another owner goes out with the read credential, when there is one.
    assert.deepStrictEqual(actionModes(mapped, "read"), {
      _tag: "ByOwner",
      listed: [{ owner: "acme", mode: "allow" }],
      other: "deny",
      otherWithToken: "allow",
    })
    assert.deepStrictEqual(actionModes({ ...mapped, readCredential: "github-acme" }, "read"), {
      _tag: "ByOwner",
      listed: [{ owner: "acme", mode: "allow" }],
      other: "allow",
    })
  })

  it("lists the rules underneath their action in words", () => {
    const scopes = rulesFor(acme, "git.push").flatMap((i) => {
      const rule = acme.rules[i]
      return rule === undefined ? [] : [`${rule.mode} ${ruleScope(rule)}`]
    })
    assert.deepStrictEqual(scopes, [
      "allow repo any",
      "ask repo any, branch the default branch",
      "ask repo any, branch release/*",
      "ask repo any, owners not listed",
    ])
  })

  it("puts loosening changes first and shows invisible characters", () => {
    const lines = changeLines({
      tooLargeToCompare: false,
      modes: [
        { action: "pr.create", repo: "acme/prod", when: {}, before: "allow", after: "ask", loosens: false },
        {
          action: "label.add",
          repo: "acme/*",
          when: { label: "lgtm​" },
          before: "ask",
          after: "allow",
          loosens: true,
        },
      ],
      grantCaps: [
        { action: "pr.merge", before: "none", after: { minutes: 60, uses: 20 }, loosens: true },
      ],
      chatops: [{ command: "bors r+", before: "pr.merge", after: null, beforeMatch: "anywhere", afterMatch: null, loosens: true }],
      mergeLabels: [
        { label: "ship-it", marked: false, loosens: true },
        { label: "queue", marked: true, loosens: false },
      ],
      credentials: [
        { owner: "acme", before: null, after: "github-acme", loosens: true },
        { owner: "bob", before: "github-bob", after: null, loosens: false },
        { owner: null, before: null, after: "github-acme", loosens: true },
      ],
    })
    assert.deepStrictEqual(
      lines.map((line) => [line.text, line.loosens]),
      [
        ["label.add on acme/* (label lgtm⟨U+200B⟩): ask → allow", true],
        ["pr.merge grant cap: no grants → 1 h or 20 uses", true],
        ["chatops command “bors r+”: pr.merge → not recognized", true],
        ["merge label “ship-it”: adding it no longer freezes the PR's head branch", true],
        ["GitHub token for owner acme: none → github-acme", true],
        ["read credential: none → github-acme", true],
        ["pr.create on acme/prod: allow → ask", false],
        ["merge label “queue”: adding it freezes the PR's head branch", false],
        ["GitHub token for owner bob: github-bob → none", false],
      ],
    )
  })

  it("persona-01 §5: says what a label means instead of printing it", () => {
    const change = (repo: string, when: Record<string, string>) => ({
      action: "pr.merge",
      repo,
      when,
      before: "ask" as const,
      after: "deny" as const,
      loosens: false,
    })
    const lines = changeLines({
      tooLargeToCompare: false,
      modes: [
        change("acme/web", { base: "*", defaultBranch: "unknown" }),
        change("acme/web", { base: "(none)" }),
        change("*/*", { base: "(other)", defaultBranch: "no" }),
        change("(no repo)", {}),
        change("acme/web", { event: "(other)" }),
      ],
      grantCaps: [],
      chatops: [],
      mergeLabels: [],
      credentials: [],
    })
    assert.deepStrictEqual(
      lines.map((line) => line.text),
      [
        "pr.merge on acme/web (when scro cannot look up the default branch): ask → deny",
        "pr.merge on acme/web (a request naming no base): ask → deny",
        "pr.merge on any repo, but not a request without one (a base no rule names, off the default branch): ask → deny",
        "pr.merge on a request without a repo: ask → deny",
        "pr.merge on acme/web (an event no rule names): ask → deny",
      ],
    )
  })

  it("C187: names a chatops command's match where one side matches as a whole word", () => {
    const lines = changeLines({
      tooLargeToCompare: false,
      modes: [],
      grantCaps: [],
      chatops: [
        { command: "/gemini", before: "bot.invoke", after: "bot.invoke", beforeMatch: "anywhere", afterMatch: "word", loosens: true },
        { command: "/ship", before: null, after: "pr.merge", beforeMatch: null, afterMatch: "word", loosens: false },
        { command: "/lgtm", before: "review.approve", after: "review.approve", beforeMatch: "word", afterMatch: "anywhere", loosens: false },
      ],
      mergeLabels: [],
      credentials: [],
    })
    assert.deepStrictEqual(
      lines.map((line) => [line.text, line.loosens]),
      [
        [
          "chatops command “/gemini”: bot.invoke, anywhere → bot.invoke, whole word: a “/gemini” inside a longer word, such as a link, no longer counts as bot.invoke",
          true,
        ],
        ["chatops command “/ship”: not recognized → pr.merge, whole word", false],
        ["chatops command “/lgtm”: review.approve, whole word → review.approve, anywhere: a “/lgtm” inside a longer word counts as review.approve too", false],
      ],
    )
    assert.strictEqual(editText({ _tag: "SetChatopsMatch", command: "/gemini", match: "word" }), "SetChatopsMatch “/gemini” whole word")
    assert.strictEqual(editText({ _tag: "SetChatopsMatch", command: "/lgtm", match: "anywhere" }), "SetChatopsMatch “/lgtm” anywhere")
    assert.strictEqual(
      editText({ _tag: "AddChatopsCommand", chatops: { command: "/ship", action: "pr.merge", match: "word" } }),
      "AddChatopsCommand “/ship” (whole word) → pr.merge",
    )
    assert.strictEqual(
      editText({ _tag: "RemoveChatopsCommand", chatops: { command: "/lgtm", action: "review.approve" } }),
      "RemoveChatopsCommand “/lgtm” → review.approve",
    )
  })

  it("C-chatops-word-repos: renders wordRepos loosening and tightening lines", () => {
    const lines = changeLines({
      tooLargeToCompare: false,
      modes: [],
      grantCaps: [],
      chatops: [
        {
          command: "/deploy",
          before: "deployment.create",
          after: "deployment.create",
          beforeMatch: "anywhere",
          afterMatch: "anywhere",
          afterWordRepos: ["acme/docs"],
          loosens: true,
        },
        {
          command: "/merge",
          before: "pr.merge",
          after: "pr.merge",
          beforeMatch: "anywhere",
          afterMatch: "anywhere",
          beforeWordRepos: ["acme/docs"],
          loosens: false,
        },
      ],
      mergeLabels: [],
      credentials: [],
    })
    assert.deepStrictEqual(
      lines.map((line) => [line.text, line.loosens]),
      [
        [
          "chatops command “/deploy”: deployment.create → deployment.create (whole word in acme/docs): in acme/docs, a “/deploy” inside a path, URL or inline code no longer counts as deployment.create",
          true,
        ],
        [
          "chatops command “/merge”: pr.merge (whole word in acme/docs) → pr.merge: in acme/docs, a “/merge” inside a path, URL or inline code counts as pr.merge too",
          false,
        ],
      ],
    )
  })

  it("spar-06 §1: a diff too large to compare is one loosening line", () => {
    const lines = changeLines({ tooLargeToCompare: true, modes: [], grantCaps: [], chatops: [], mergeLabels: [], credentials: [] })
    assert.deepStrictEqual(
      lines.map((line) => line.loosens),
      [true],
    )
    assert.include(lines[0]?.text ?? "", "Too large for scro to compare")
  })
})

describe("persona-02 §5: the policy editor", () => {
  it("filters actions by name, description, or the repo and conditions of their rules", () => {
    const withRule: Policy = { ...acme, rules: [...acme.rules, { action: "label.manage", repo: "acme/web", mode: "allow" }] }
    const shown = (filter: string) => actionNames.filter((a) => actionMatchesFilter(withRule, a, filter))
    assert.deepStrictEqual(shown("dispatch"), ["workflow.dispatch"])
    assert.deepStrictEqual(shown("acme/web"), ["label.manage"])
    assert.include(shown("release/"), "git.push")
    assert.lengthOf(shown(""), actionNames.length)
  })

  it("says why a new dispatch rule for one workflow decides nothing, and which rules would", () => {
    const docs: Rule = { action: "workflow.dispatch", repo: "acme/web", when: { workflow: "docs.yml" }, mode: "allow" }
    const draft: Policy = { ...acme, rules: [...acme.rules, docs] }
    assert.deepStrictEqual(addedRules(acme, draft), [acme.rules.length])
    const [note] = ruleNotes(acme, draft)
    if (note === undefined) return assert.fail("no note")
    assert.deepStrictEqual(
      note.blockers.map((b) => `${ruleLine(b.rule)} ${narrowerWords(b)}`),
      [
        "ask workflow.dispatch on repo any, ref the default branch is narrower in ref",
        "deny workflow.dispatch on repo any, ref any is narrower in ref",
      ],
    )
    assert.deepStrictEqual(note.fixes.map(ruleLine), [
      "allow workflow.dispatch on repo acme/web, ref the default branch, workflow docs.yml",
      "allow workflow.dispatch on repo acme/web, ref any, workflow docs.yml",
    ])
    const fixed = ruleNotes(acme, { ...acme, rules: [...acme.rules, ...note.fixes] })
    assert.deepStrictEqual(
      fixed.map((n) => [n.blockers.length, n.deniesUnnamedDispatch]),
      [
        [0, true],
        [0, true],
      ],
    )
  })

  it("says that a dispatch rule naming a workflow denies a dispatch that names none, the review's less access", () => {
    const docs: Rule = {
      action: "workflow.dispatch",
      repo: "acme/web",
      when: { workflow: "docs.yml", ref: defaultBranchToken },
      mode: "allow",
    }
    const draft: Policy = { ...acme, rules: [...acme.rules, docs] }
    assert.deepStrictEqual(
      ruleNotes(acme, draft).map((n) => n.deniesUnnamedDispatch),
      [true],
    )
    const unnamed = policyDiff(acme, draft).modes.filter((m) => m.when["workflow"] === "(none)")
    assert.isNotEmpty(unnamed)
    for (const change of unnamed) assert.deepInclude(change, { repo: "acme/web", after: "deny", loosens: false })

    const anyWorkflow: Rule = { action: "workflow.dispatch", repo: "acme/web", when: { ref: defaultBranchToken }, mode: "allow" }
    assert.deepStrictEqual(ruleNotes(acme, { ...acme, rules: [...acme.rules, anyWorkflow] }), [])
  })

  it("sums the defaults a first version adopts by mode and category, each action once", () => {
    const summary = adoptionSummary(acme)
    const shares = Object.values(summary).flat()
    for (const category of actionCategories) {
      const counted = shares.filter((s) => s.title === category.title).reduce((n, s) => n + s.count, 0)
      assert.strictEqual(counted, category.actions.length, category.title)
    }
    assert.isTrue(summary.locked.length > 0)
    const prsAllowed = (policy: Policy) => adoptionSummary(policy).allow.find((s) => s.title === "Pull requests")?.count ?? 0
    assert.isAbove(prsAllowed(acme), prsAllowed(defaultPolicy([])))
  })

  it("formats comment.delete kind and ~SELF rules and diff lines clearly", () => {
    const rule: Rule = {
      action: "comment.delete",
      repo: "acme/web",
      when: { kind: "minimize", author: selfAuthorToken },
      mode: "allow",
    }
    assert.strictEqual(ruleScope(rule), "repo acme/web, author the vaulted account, kind minimize")
    const draft: Policy = { ...acme, rules: [...acme.rules, rule] }
    assert.deepStrictEqual(actionModes(draft, "comment.delete"), {
      _tag: "ByOwner",
      listed: [{ owner: "acme", mode: "ask" }],
      other: "ask",
    })
    const loosening = changeLines(policyDiff(acme, draft)).filter((l) => l.loosens)
    assert.deepStrictEqual(
      loosening.map((l) => l.text),
      ["comment.delete on acme/web (by the vaulted account, minimize): ask → allow"],
    )
  })
})
