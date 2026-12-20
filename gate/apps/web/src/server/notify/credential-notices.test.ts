import { defaultPolicy, type Policy } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer, Option } from "effect"
import { TestClock } from "effect/testing"
import { WebConfig } from "../config"
import { PolicySource } from "../policy/source"
import { type ProxyCredential, ProxyCredentials } from "../proxy-credentials"
import {
  initialCredentialNoticeMemory,
  nextCredentialNotices,
  policyCredentialPoller,
} from "./credential-notices"
import { type Notice, Notifier } from "./notifier"

const gh = (id: string): ProxyCredential => ({ id, gate: "github", group: "github", label: "" })

describe("missing policy credential notices", () => {
  it("announces each missing credential once until restored or removed, and stays quiet when the read fails", () => {
    const policy = { readCredential: "github-gone", credentials: [{ credential: "github-acme", owner: "acme" }] }
    // Locked vault (failed read): sends nothing.
    const locked = nextCredentialNotices(initialCredentialNoticeMemory, policy, Option.none())
    assert.deepStrictEqual(locked.notices, [])
    // Both missing: one combined notice.
    const both = nextCredentialNotices(locked.memory, policy, Option.some(["github-other"]))
    assert.deepStrictEqual(both.notices, [
      {
        title: "GitHub policy credentials are not in the vault",
        body: "github-gone, github-acme are not in the vault. Update GitHub tokens on the policy page.",
        waits: [],
      },
    ])
    // Same state on next poll: silent.
    const again = nextCredentialNotices(both.memory, policy, Option.some(["github-other"]))
    assert.deepStrictEqual(again.notices, [])
    // Locked vault keeps memory, so unlocking again does not repeat.
    const relocked = nextCredentialNotices(again.memory, policy, Option.none())
    const unlocked = nextCredentialNotices(relocked.memory, policy, Option.some(["github-other"]))
    assert.deepStrictEqual(unlocked.notices, [])
    // Once github-acme returns, it is forgotten; when it goes missing again later, it announces on its own.
    const restored = nextCredentialNotices(unlocked.memory, policy, Option.some(["github-acme"]))
    assert.deepStrictEqual(restored.notices, [])
    const missingAgain = nextCredentialNotices(restored.memory, policy, Option.some(["github-other"]))
    assert.deepStrictEqual(missingAgain.notices, [
      {
        title: "The GitHub policy's token for acme is not in the vault",
        body: "github-acme is not in the vault. Update GitHub tokens on the policy page.",
        waits: [],
      },
    ])
    // A single missing read credential gets its own title.
    const readOnly = nextCredentialNotices(initialCredentialNoticeMemory, { readCredential: "github-gone" }, Option.some([]))
    assert.deepStrictEqual(readOnly.notices, [
      {
        title: "The GitHub policy's read credential is not in the vault",
        body: "github-gone is not in the vault. Update GitHub tokens on the policy page.",
        waits: [],
      },
    ])
  })

  it.effect("the poller notifies once with kind key and links to the policy page's Owners tab", () =>
    Effect.gen(function* () {
      const sent: Array<Notice> = []
      let currentPolicy: Policy = { ...defaultPolicy(["octo"]), readCredential: "github-gone" }
      let held: Option.Option<ReadonlyArray<ProxyCredential>> = Option.some([gh("github-live"), { id: "aws-1", gate: "aws", group: "aws", label: "" }])
      yield* Layer.build(
        policyCredentialPoller.pipe(
          Layer.provideMerge(
            Layer.mergeAll(
              Layer.succeed(PolicySource, PolicySource.of({ current: Effect.sync(() => currentPolicy), signed: Effect.succeed(true) })),
              ProxyCredentials.layerFixed(() => held),
              Layer.succeed(Notifier, Notifier.of({ notify: (notice) => Effect.sync(() => void sent.push(notice)), notifyDevice: () => Effect.void })),
              Layer.effect(WebConfig, WebConfig.make({ origin: "https://scro.example.com", databasePath: ":memory:" })),
            ),
          ),
        ),
      )
      yield* TestClock.adjust(0)
      assert.deepStrictEqual(sent, [
        {
          kind: "key",
          title: "The GitHub policy's read credential is not in the vault",
          body: "github-gone is not in the vault. Update GitHub tokens on the policy page.",
          waits: [],
          url: "https://scro.example.com/policy?section=owners",
        },
      ])
      // Next minute: still missing, no duplicate notice.
      yield* TestClock.adjust("1 minute")
      assert.lengthOf(sent, 1)
      // Policy updated to the live credential: forgotten; switching back to another missing id notifies again.
      currentPolicy = { ...defaultPolicy(["octo"]), readCredential: "github-live" }
      yield* TestClock.adjust("1 minute")
      assert.lengthOf(sent, 1)
      currentPolicy = { ...defaultPolicy(["octo"]), readCredential: "github-gone" }
      held = Option.some([gh("github-live")])
      yield* TestClock.adjust("1 minute")
      assert.lengthOf(sent, 2)
    }).pipe(Effect.scoped),
  )
})
