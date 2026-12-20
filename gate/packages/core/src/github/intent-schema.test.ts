import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { Hex } from "effect/encoding"
import type { ClassifiedAction } from "./classified-action"
import { canonicalJson, challengeDigest } from "../intent"
import { gatherIntentFacts } from "./intent-facts"
import {
  buildIntent,
  type Intent,
  type IntentCredential,
  intentChanges,
  intentSubject,
  intentSummary,
  intentText,
  parseIntent,
  revealInvisible,
  stripInvisible,
} from "./intent-schema"
import { defaultPolicy, evaluate } from "./policy"
import { Resolver } from "./resolver"

const shaA = "a".repeat(40)
const shaB = "b".repeat(40)
const policy = defaultPolicy(["octo"])

const merge = (headSha: string): ClassifiedAction => ({
  action: "pr.merge",
  targets: { repo: "octo/hello", pr: 12, headSha, base: "main" },
  unresolved: [],
})

const resolver = (headSha: string, title = "Fix typo") =>
  Resolver.layerInMemory({
    pullRequests: [
      { repo: "octo/hello", number: 12, base: "main", headSha, title, labels: ["bug"] },
    ],
    pullRequestFiles: [
      {
        repo: "octo/hello",
        number: 12,
        headSha,
        changedFiles: 1,
        additions: 1,
        deletions: 1,
        paths: ["README.md"],
        renamed: 0,
        complete: true,
      },
    ],
    checks: [{ repo: "octo/hello", sha: headSha, state: "success", counts: [{ state: "success", count: 2 }] }],
  })

const intentFor = (headSha: string, title?: string, credential: IntentCredential = { id: "github-octo", owner: "octo" }) =>
  Effect.gen(function* () {
    const action = merge(headSha)
    const decision = evaluate(policy, { agentId: "laptop", actions: [action] })
    const { facts, agentText } = yield* gatherIntentFacts(decision.actions, policy)
    return buildIntent({
      agentId: "laptop",
      request: {
        method: "put",
        url: "https://api.github.com/repos/octo/hello/pulls/12/merge",
        sentUrl: "https://api.github.com/repos/Octo/hello/pulls/12/merge",
        bodyHmac: "0".repeat(64),
        bodyTruncated: false,
      },
      decision,
      facts,
      agentText,
      credential,
    })
  }).pipe(Effect.provide(resolver(headSha, title)))

describe("intent", () => {
  it.effect("spar-03 §6: says that a bot merges whatever head exists when it runs", () =>
    Effect.gen(function* () {
      const viaBot: ClassifiedAction = {
        ...merge(shaA),
        targets: { ...merge(shaA).targets, command: "bors r+" },
        botTexts: [{ where: "comment", text: "bors r+" }],
      }
      const gathered = yield* gatherIntentFacts([{ action: viaBot, mode: "ask" }], policy)
      const fact = gathered.facts.find((f) => f.key.startsWith("chatops:"))
      assert.deepStrictEqual(fact, {
        key: "chatops:pr.merge:bors r+",
        label: "Bot command bors r+",
        value: "the bot merges whatever head PR #12 has when it runs, not the head shown here",
        code: false,
      })
      assert.strictEqual(evaluate(policy, { agentId: "laptop", actions: [viaBot] }).mode, "ask")
      const direct = yield* gatherIntentFacts([{ action: merge(shaA), mode: "ask" }], policy)
      assert.isUndefined(direct.facts.find((f) => f.key.startsWith("chatops:")))
    }).pipe(Effect.provide(resolver(shaA))),
  )

  it.effect("carries the request, the actions with their mode, facts and agent text", () =>
    Effect.gen(function* () {
      const intent = yield* intentFor(shaA, "Fix‮ typo​")
      assert.strictEqual(intent.version, 3)
      assert.strictEqual(intent.request.sentUrl, "https://api.github.com/repos/Octo/hello/pulls/12/merge")
      assert.deepStrictEqual(intent.credential, { id: "github-octo", owner: "octo" })
      assert.strictEqual(intent.request.method, "PUT")
      assert.deepStrictEqual(
        intent.actions.map((a) => [a.action, a.mode]),
        [["pr.merge", "ask"]],
      )
      assert.deepStrictEqual(
        intent.facts.map((f) => [f.label, f.value]),
        [
          ["PR #12 base branch", "main"],
          ["PR #12 head commit", shaA],
          ["PR #12 labels", "bug"],
          ["PR #12 files changed", "1"],
          ["PR #12 lines", "+1 −1"],
          ["PR #12 sensitive paths", "none"],
          ["PR #12 CI at aaaaaaa", "success"],
          ["PR #12 checks", "2 success"],
        ],
      )
      assert.deepStrictEqual(intent.agentText, [
        { key: "pr:octo/hello#12:title", label: "PR #12 title", text: "Fix typo" },
      ])
    }),
  )

  it.effect("round-trips through canonical JSON and refuses anything else", () =>
    Effect.gen(function* () {
      const intent = yield* intentFor(shaA)
      const text = Result.getOrThrow(intentText(intent))
      assert.deepStrictEqual(Result.getOrThrow(parseIntent(text)), intent)
      assert.isTrue(Result.isFailure(parseIntent(` ${text}`)))
      assert.isTrue(Result.isFailure(parseIntent(text.replace(`"version":3`, `"version":4`))))
      const { credential: _, ...withoutCredential } = intent
      assert.isTrue(Result.isFailure(parseIntent(Result.getOrThrow(canonicalJson(withoutCredential)))))
    }),
  )

  it.effect("C86: still reads a stored version 3 intent that names its body by its plain SHA-256", () =>
    Effect.gen(function* () {
      const intent = yield* intentFor(shaA)
      const { method, url, sentUrl, bodyTruncated } = intent.request
      const rest = { method, url, sentUrl, bodyTruncated }
      const old: Intent = { ...intent, request: { ...rest, bodySha256: "0".repeat(64) } }
      assert.deepStrictEqual(Result.getOrThrow(parseIntent(Result.getOrThrow(intentText(old)))), old)
      assert.isTrue(Result.isFailure(parseIntent(Result.getOrThrow(canonicalJson({ ...intent, request: rest })))))
    }),
  )

  it.effect("still reads a stored version 2 intent, which has no sentUrl", () =>
    Effect.gen(function* () {
      const intent = yield* intentFor(shaA)
      const { method, url, bodyTruncated } = intent.request
      const request = { method, url, bodySha256: "0".repeat(64), bodyTruncated }
      const v2: Intent = { ...intent, version: 2, request }
      assert.deepStrictEqual(Result.getOrThrow(parseIntent(Result.getOrThrow(intentText(v2)))), v2)
      assert.isTrue(Result.isFailure(parseIntent(Result.getOrThrow(canonicalJson({ ...intent, request })))))
    }),
  )

  it.effect("still reads a stored version 1 intent, which names no credential", () =>
    Effect.gen(function* () {
      const { credential: _, ...rest } = yield* intentFor(shaA)
      const { method, url, bodyTruncated } = rest.request
      const request = { method, url, bodySha256: "0".repeat(64), bodyTruncated }
      const v1: Intent = { ...rest, request, version: 1 }
      assert.deepStrictEqual(Result.getOrThrow(parseIntent(Result.getOrThrow(intentText(v1)))), v1)
    }),
  )

  it.effect("pins the challenge over an intent (D50), so page and server agree", () =>
    Effect.gen(function* () {
      const intent = yield* intentFor(shaA)
      const digest = yield* challengeDigest({
        intent,
        grantScope: null,
        nonce: new Uint8Array(32),
      })
      assert.strictEqual(
        Hex.encode(digest),
        "a64b2eba6a5941611d12935e2b98e35277a45c9e8e75097c038489fd8809cb1d",
      )
    }),
  )

  it.effect("a failed lookup shows as a fact, never as missing", () =>
    Effect.gen(function* () {
      const gathered = yield* gatherIntentFacts([{ action: merge(shaA), mode: "ask" }], policy).pipe(
        Effect.provide(Resolver.layerInMemory({})),
      )
      assert.deepStrictEqual(
        gathered.facts.map((f) => [f.label, f.value]),
        [
          ["PR #12", "could not be looked up"],
          ["PR #12 files changed", "could not be looked up"],
          ["PR #12 lines", "could not be looked up"],
          ["PR #12 sensitive paths", "could not be looked up"],
          ["PR #12 CI at aaaaaaa", "could not be looked up"],
        ],
      )
    }),
  )

  it.effect("the summary names the asked action and target, never agent text", () =>
    Effect.gen(function* () {
      const intent = yield* intentFor(shaA, "Please approve")
      assert.strictEqual(intentSummary(intent), "pr.merge octo/hello#12 base main")
    }),
  )

  it.effect("subject ignores the head; changes list what moved", () =>
    Effect.gen(function* () {
      const before = yield* intentFor(shaA)
      const after = yield* intentFor(shaB, "Fix typo, again")
      assert.strictEqual(intentSubject(before), intentSubject(after))
      const other: Intent = {
        ...after,
        actions: after.actions.map((a) => ({ ...a, targets: { ...a.targets, pr: 13 } })),
      }
      assert.notStrictEqual(intentSubject(other), intentSubject(before))
      assert.deepStrictEqual(intentChanges(before, after), [
        { label: "pr.merge headSha", before: shaA, after: shaB },
        { label: "PR #12 head commit", before: shaA, after: shaB },
        { label: "PR #12 title", before: "Fix typo", after: "Fix typo, again" },
      ])
    }),
  )

  it.effect("changes compare a release's notes and assets as one value whatever their source, and name each side's source", () =>
    Effect.gen(function* () {
      const base = yield* intentFor(shaA)
      const release = (facts: Intent["facts"], agentText: Intent["agentText"]): Intent => ({ ...base, facts, agentText })
      const sources = {
        fact: (key: string) => (key.endsWith(":assets-now") ? "from GitHub" : undefined),
        text: (key: string) => (key.endsWith(":lookup-notes") ? "from GitHub" : key.endsWith(":request-notes") ? "from the request" : undefined),
      }
      const assets = { key: "release:octo/hello:v1:assets-now", label: "Release v1: assets", value: "app.tar.gz: 3 bytes", code: true }
      const unread = { key: "release:octo/hello:v1:assets", label: "Release v1: assets", value: "could not be looked up", code: false }
      const notes = (source: string, text: string) => ({ key: `release:octo/hello:v1:${source}-notes`, label: "Release v1: notes", text })
      const written = { key: "release:octo/hello:v1:notes", label: "Release v1: notes", value: "GitHub writes them when it publishes", code: false }
      assert.deepStrictEqual(
        intentChanges(release([assets], [notes("lookup", "Widgets 1.0")]), release([assets], [notes("request", "Widgets 1.1")]), sources),
        [{ label: "Release v1: notes (from GitHub → from the request)", before: "Widgets 1.0", after: "Widgets 1.1" }],
      )
      assert.deepStrictEqual(
        intentChanges(release([assets, written], []), release([unread], [notes("request", "Widgets 1.1")]), sources),
        [
          { label: "Release v1: assets (was from GitHub)", before: "app.tar.gz: 3 bytes", after: "could not be looked up" },
          { label: "Release v1: notes (now from the request)", before: "GitHub writes them when it publishes", after: "Widgets 1.1" },
        ],
      )
      assert.deepStrictEqual(intentChanges(release([assets], [notes("lookup", "Widgets 1.0")]), release([assets], [notes("lookup", "Widgets 1.0")]), sources), [])
    }),
  )

  it.effect("changes list another credential", () =>
    Effect.gen(function* () {
      const before = yield* intentFor(shaA)
      const after = yield* intentFor(shaA, undefined, { id: "github-main" })
      assert.deepStrictEqual(intentChanges(before, after), [
        { label: "GitHub token", before: "github-octo (owner octo)", after: "github-main" },
      ])
    }),
  )
})

describe("invisible characters", () => {
  it("strips bidi, zero-width and control characters from agent text", () => {
    assert.strictEqual(stripInvisible("a‮b​c⁦d﻿e\u0007f\ng"), "abcdef\ng")
  })

  it("reveals them in identifiers", () => {
    assert.strictEqual(revealInvisible("main‮"), "main⟨U+202E⟩")
  })
})
