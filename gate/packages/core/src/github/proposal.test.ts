import { assert, describe, it } from "@effect/vitest"
import { Result, Schema } from "effect"
import { defaultPolicy, evaluateAction } from "./policy"
import { agentProposalIssue, diffLoosens, editsWithoutEffect, policyDiff } from "./proposal-diff"
import {
  applicableEdits,
  applyEdits,
  applyEditSubset,
  conditionTokens,
  editGuide,
  lowerGitHubDesiredPolicy,
  PolicyEdit,
  ProposalChange,
  type ProposalEvent,
  type ProposalState,
  proposalTransition,
} from "./proposal"

const base = defaultPolicy(["acme"])
const open: ProposalState = { _tag: "Open", createdAt: 0, base: 3 }

const tagOf = (r: Result.Result<{ readonly _tag: string }, { readonly _tag: string }>) =>
  Result.isSuccess(r) ? r.success._tag : r.failure._tag

describe("applyEdits", () => {
  it("applies edits in order", () => {
    const edits: ReadonlyArray<PolicyEdit> = [
      { _tag: "AddRule", rule: { action: "pr.merge", repo: "acme/web", mode: "allow" } },
      { _tag: "AddOwner", owner: "other" },
      { _tag: "RemoveGateLabel", label: "lgtm" },
      { _tag: "SetGrantCap", override: { action: "pr.merge", cap: { minutes: 10, uses: 5 } } },
      { _tag: "RemoveChatopsCommand", chatops: { command: "bors r+", action: "pr.merge" } },
    ]
    const after = Result.getOrThrow(applyEdits(base, edits))
    assert.deepStrictEqual(after.rules.at(-1), { action: "pr.merge", repo: "acme/web", mode: "allow" })
    assert.deepStrictEqual(after.owners, ["acme", "other"])
    assert.notInclude(after.gateLabels, "lgtm")
    assert.deepStrictEqual(after.grantCaps, [{ action: "pr.merge", cap: { minutes: 10, uses: 5 } }])
    assert.isUndefined(after.chatops.find((c) => c.command === "bors r+"))
  })

  it("removes a rule by value", () => {
    const rule = base.rules.find((r) => r.action === "git.push" && r.when?.branch === "~DEFAULT_BRANCH")
    assert.isDefined(rule)
    if (rule === undefined) return
    const after = Result.getOrThrow(applyEdits(base, [{ _tag: "RemoveRule", rule }]))
    assert.strictEqual(after.rules.length, base.rules.length - 1)
  })

  it("fails on an edit that does not apply", () => {
    const missing = applyEdits(base, [
      { _tag: "AddOwner", owner: "other" },
      { _tag: "RemoveRule", rule: { action: "pr.merge", repo: "acme/web", mode: "allow" } },
    ])
    assert.deepStrictEqual(Result.isFailure(missing) && missing.failure.edit, 1)
    const twice = applyEdits(base, [{ _tag: "AddOwner", owner: "acme" }])
    assert.isTrue(Result.isFailure(twice))
  })

  it("fails when the result loosens a locked action or a built-in grant cap", () => {
    const locked = applyEdits(base, [
      { _tag: "AddRule", rule: { action: "credential.write", repo: "*", mode: "allow" } },
    ])
    assert.isTrue(Result.isFailure(locked) && locked.failure.edit === null)
    const cap = applyEdits(base, [
      { _tag: "SetGrantCap", override: { action: "pr.merge", cap: { minutes: 1500, uses: 20 } } },
    ])
    assert.isTrue(Result.isFailure(cap) && cap.failure.edit === null)
  })

  it("leaves locked actions denied under a wildcard allow", () => {
    const after = Result.getOrThrow(
      applyEdits(base, [{ _tag: "AddRule", rule: { action: "*", repo: "*", mode: "allow" } }]),
    )
    const decision = evaluateAction(after, "laptop", {
      action: "credential.write",
      targets: {},
      unresolved: [],
    })
    assert.strictEqual(decision.mode, "deny")
  })

  it("C187: removes a chatops command only with its match, and adds a word command again as anywhere in its place", () => {
    const gemini = { command: "/gemini", action: "bot.invoke" } as const
    assert.isTrue(Result.isFailure(applyEdits(base, [{ _tag: "RemoveChatopsCommand", chatops: gemini }])))
    const removed = Result.getOrThrow(applyEdits(base, [{ _tag: "RemoveChatopsCommand", chatops: { ...gemini, match: "word" } }]))
    assert.isUndefined(removed.chatops.find((c) => c.command === "/gemini"))
    const lgtm = { command: "/lgtm", action: "review.approve", match: "anywhere" } as const
    assert.isTrue(Result.isSuccess(applyEdits(base, [{ _tag: "RemoveChatopsCommand", chatops: lgtm }])))
    // Chatops discovery offers a command as anywhere for bot.invoke; the policy's word command
    // matches anywhere in its place and keeps its own action.
    const widened = (chatops: { readonly command: string; readonly action: "bot.invoke" | "pr.merge"; readonly match?: "anywhere" }) =>
      Result.getOrThrow(applyEdits(base, [{ _tag: "AddChatopsCommand", chatops }])).chatops
    const anywhere = base.chatops.map((c) => (c.command === "/gemini" ? gemini : c))
    assert.deepStrictEqual(widened(gemini), anywhere)
    assert.deepStrictEqual(widened({ ...gemini, match: "anywhere" }), anywhere)
    assert.deepStrictEqual(widened({ command: "/GEMINI", action: "pr.merge" }), anywhere)
    assert.isTrue(Result.isFailure(applyEdits(base, [{ _tag: "AddChatopsCommand", chatops: { ...gemini, match: "word" } }])))
    assert.isTrue(Result.isFailure(applyEdits(base, [{ _tag: "AddChatopsCommand", chatops: { command: "/lgtm", action: "review.approve" } }])))
  })
})

describe("ProposalChange", () => {
  const decodes = (input: unknown) => Result.isSuccess(Schema.decodeUnknownResult(ProposalChange)(input))

  it("rejects an empty change and a rule that loosens a locked action", () => {
    assert.isFalse(decodes([]))
    assert.isFalse(
      decodes([{ _tag: "AddRule", rule: { action: "credential.write", repo: "*", mode: "allow" } }]),
    )
    assert.isTrue(decodes([{ _tag: "AddOwner", owner: "acme" }]))
  })
})

describe("proposalTransition", () => {
  it("applies on top of its base, as the next version", () => {
    const result = proposalTransition(open, { _tag: "Apply", at: 5, current: 3 })
    assert.deepStrictEqual(Result.getOrThrow(result), { _tag: "Applied", createdAt: 0, appliedAt: 5, version: 4 })
  })

  it("refuses to apply over a newer version until rebased", () => {
    const stale = proposalTransition(open, { _tag: "Apply", at: 5, current: 4 })
    assert.strictEqual(tagOf(stale), "StaleProposal")
    const rebased = Result.flatMap(proposalTransition(open, { _tag: "Rebase", base: 4 }), (s) =>
      proposalTransition(s, { _tag: "Apply", at: 6, current: 4 }),
    )
    assert.strictEqual(tagOf(rebased), "Applied")
  })

  it("keeps the reason the person gives when rejecting", () => {
    assert.deepStrictEqual(Result.getOrThrow(proposalTransition(open, { _tag: "Reject", at: 2, reason: "too wide" })), {
      _tag: "Rejected",
      createdAt: 0,
      rejectedAt: 2,
      reason: "too wide",
    })
    assert.deepStrictEqual(Result.getOrThrow(proposalTransition(open, { _tag: "Reject", at: 2 })), {
      _tag: "Rejected",
      createdAt: 0,
      rejectedAt: 2,
    })
  })

  it("applies the first version over the default policy", () => {
    const first = proposalTransition({ _tag: "Open", createdAt: 0, base: null }, { _tag: "Apply", at: 1, current: null })
    assert.deepStrictEqual(Result.getOrThrow(first), { _tag: "Applied", createdAt: 0, appliedAt: 1, version: 1 })
  })

  it("withdraws an open proposal and rejects every event once applied, rejected, or withdrawn", () => {
    assert.deepStrictEqual(Result.getOrThrow(proposalTransition(open, { _tag: "Withdraw", at: 7 })), {
      _tag: "Withdrawn",
      createdAt: 0,
      withdrawnAt: 7,
    })
    const events: ReadonlyArray<ProposalEvent> = [
      { _tag: "Rebase", base: 3 },
      { _tag: "Apply", at: 1, current: 3 },
      { _tag: "Reject", at: 1 },
      { _tag: "Withdraw", at: 2 },
    ]
    const finals: ReadonlyArray<ProposalState> = [
      { _tag: "Applied", createdAt: 0, appliedAt: 1, version: 4 },
      { _tag: "Rejected", createdAt: 0, rejectedAt: 1 },
      { _tag: "Withdrawn", createdAt: 0, withdrawnAt: 1 },
    ]
    for (const state of finals) {
      for (const event of events) {
        assert.strictEqual(tagOf(proposalTransition(state, event)), "IllegalTransition")
      }
    }
  })
})

describe("the edit guide", () => {
  it("shows one valid example of every edit kind", () => {
    const kinds = PolicyEdit.members.map((member) => member.fields._tag.schema.literal)
    assert.deepStrictEqual(
      editGuide.map((g) => g.kind),
      kinds,
    )
    for (const { kind, example } of editGuide) {
      assert.strictEqual(example._tag, kind)
      assert.isTrue(Result.isSuccess(Schema.decodeUnknownResult(PolicyEdit)(JSON.parse(JSON.stringify(example)))), kind)
    }
  })

  it("names the condition values that are not patterns", () => {
    assert.deepStrictEqual(
      conditionTokens.map((t) => [t.token, t.conditions]),
      [
        ["~DEFAULT_BRANCH", ["base", "branch", "ref"]],
        ["~GATE_LABEL", ["label"]],
        ["~BOT", ["author"]],
        ["~SELF", ["author"]],
      ],
    )
  })
})

describe("persona-02 §5: a subset of the edits", () => {
  const edits: ReadonlyArray<PolicyEdit> = [
    { _tag: "AddRule", rule: { action: "label.manage", repo: "acme/web", mode: "allow" } },
    { _tag: "RemoveRule", rule: { action: "label.manage", repo: "acme/web", mode: "allow" } },
    { _tag: "AddGateLabel", label: "run-benchmarks" },
  ]

  it("applies only the chosen edits, in order, and names a conflict by its index in the proposal", () => {
    const some = Result.getOrThrow(applyEditSubset(base, edits, [0, 2]))
    assert.deepStrictEqual(some.rules.at(-1), { action: "label.manage", repo: "acme/web", mode: "allow" })
    assert.include(some.gateLabels, "run-benchmarks")
    const alone = applyEditSubset(base, edits, [1])
    assert.isTrue(Result.isFailure(alone) && alone.failure.edit === 1)
    for (const bad of [[2, 0], [0, 0], [3], [-1]]) {
      const r = applyEditSubset(base, edits, bad)
      assert.isTrue(Result.isFailure(r) && r.failure.edit === null, JSON.stringify(bad))
    }
  })

  it("keeps each edit that applies, as a rebase does, and says why each other one does not", () => {
    const without = { ...base, gateLabels: [...base.gateLabels, "run-benchmarks"] }
    const result = applicableEdits(without, edits)
    assert.deepStrictEqual(result.applied, [0, 1])
    assert.deepStrictEqual(result.conflicts, [{ edit: 2, message: "gate label run-benchmarks is already in the policy" }])
    assert.deepStrictEqual(result.policy, without)
  })

  it("an applied proposal names the accepted edits only when not all", () => {
    const applied = (event: ProposalEvent) => proposalTransition({ _tag: "Open", createdAt: 0, base: 1 }, event)
    assert.deepStrictEqual(Result.getOrThrow(applied({ _tag: "Apply", at: 5, current: 1, edits: [0, 2] })), {
      _tag: "Applied",
      createdAt: 0,
      appliedAt: 5,
      version: 2,
      edits: [0, 2],
    })
    assert.deepStrictEqual(Result.getOrThrow(applied({ _tag: "Apply", at: 5, current: 1 })), {
      _tag: "Applied",
      createdAt: 0,
      appliedAt: 5,
      version: 2,
    })
  })
})

describe("SetReadCredential", () => {
  it("sets readCredential, keeps owner credentials, loosens per D182, and is allowed from an agent", () => {
    const start = {
      ...base,
      credentials: [{ credential: "github-acme", owner: "acme" }],
      readCredential: "github-gone",
    }
    const edit: PolicyEdit = { _tag: "SetReadCredential", credential: "github-live" }
    const after = Result.getOrThrow(applyEdits(start, [edit]))
    assert.strictEqual(after.readCredential, "github-live")
    assert.deepStrictEqual(after.credentials, start.credentials)
    const diff = policyDiff(start, after)
    assert.isTrue(diffLoosens(diff))
    assert.deepStrictEqual(diff.credentials, [{ owner: null, before: "github-gone", after: "github-live", loosens: true }])
    assert.isUndefined(agentProposalIssue(start, after))
    assert.deepStrictEqual(editsWithoutEffect(start, after, [edit]), [])

    const already = applyEdits(after, [edit])
    assert.isTrue(Result.isFailure(already) && already.failure.edit === 0)
  })
})

describe("lowerGitHubDesiredPolicy", () => {
  it("lowers rules, owners, labels, chatops match changes, grantCaps, and readCredential into typed edits", () => {
    const start = {
      ...base,
      credentials: [{ credential: "github-acme", owner: "acme" }],
      readCredential: "github-old",
    }
    const desired = {
      ...start,
      rules: [...start.rules, { action: "label.manage", repo: "acme/web", mode: "allow" as const }],
      owners: [...start.owners, "acme-labs"],
      gateLabels: [...start.gateLabels, "deploy-*"],
      mergeLabels: ["ship-it"],
      chatops: start.chatops.map((c) => (c.command === "/lgtm" ? { ...c, match: "word" as const } : c)),
      grantCaps: [{ action: "pr.merge" as const, cap: { minutes: 10, uses: 1 } }],
      readCredential: "github-new",
    }
    const edits = Result.getOrThrow(lowerGitHubDesiredPolicy(start, desired))
    assert.deepStrictEqual(edits, [
      { _tag: "AddRule", rule: { action: "label.manage", repo: "acme/web", mode: "allow" } },
      { _tag: "AddOwner", owner: "acme-labs" },
      { _tag: "AddGateLabel", label: "deploy-*" },
      { _tag: "AddMergeLabel", label: "ship-it" },
      { _tag: "SetChatopsMatch", command: "/lgtm", match: "word" },
      { _tag: "SetGrantCap", override: { action: "pr.merge", cap: { minutes: 10, uses: 1 } } },
      { _tag: "SetReadCredential", credential: "github-new" },
    ])
    const applied = Result.getOrThrow(applyEdits(start, edits))
    assert.deepStrictEqual(applied, desired)
  })

  it("refuses credential-map changes, unsetting readCredential, duplicates, and no-op policies", () => {
    const start = {
      ...base,
      credentials: [{ credential: "github-acme", owner: "acme" }],
      readCredential: "github-read",
    }
    assert.isTrue(
      Result.isFailure(
        lowerGitHubDesiredPolicy(start, {
          ...start,
          credentials: [{ credential: "github-other", owner: "acme" }],
        }),
      ),
    )
    const { readCredential: _dropped, ...withoutRead } = start
    assert.isTrue(Result.isFailure(lowerGitHubDesiredPolicy(start, withoutRead)))
    assert.isTrue(Result.isFailure(lowerGitHubDesiredPolicy(start, { ...start })))
    assert.isTrue(
      Result.isFailure(lowerGitHubDesiredPolicy(start, { ...start, owners: [...start.owners, "acme"] })),
    )
    // C-chatops-word-repos: desired policy changes to wordRepos are refused (owner-only on policy page).
    assert.isTrue(
      Result.isFailure(
        lowerGitHubDesiredPolicy(start, {
          ...start,
          chatops: start.chatops.map((c) => (c.command === "/deploy" ? { ...c, wordRepos: ["acme/docs"] } : c)),
        }),
      ),
    )
    assert.isTrue(
      Result.isFailure(
        lowerGitHubDesiredPolicy(start, {
          ...start,
          chatops: [...start.chatops, { command: "/ship", action: "pr.merge", wordRepos: ["acme/docs"] }],
        }),
      ),
    )
    // Unrelated edits succeed when an existing command's wordRepos stays unchanged.
    const withWordRepo = {
      ...start,
      chatops: start.chatops.map((c) => (c.command === "/deploy" ? { ...c, wordRepos: ["acme/docs"] } : c)),
    }
    const unrelated = lowerGitHubDesiredPolicy(withWordRepo, {
      ...withWordRepo,
      owners: [...withWordRepo.owners, "acme-labs"],
    })
    assert.deepStrictEqual(Result.getOrThrow(unrelated), [{ _tag: "AddOwner", owner: "acme-labs" }])
  })
})
