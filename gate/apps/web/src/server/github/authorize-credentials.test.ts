import { agentTime, allowRequestHash } from "@scro/core"
import { defaultBranchToken, defaultPolicy, parseIntent, type Policy } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Clock, Effect, Fiber, Option, Result } from "effect"
import { fakeBroker } from "../../../test/fake-broker"
import {
  type AgentRequest,
  approvalDetail,
  approve,
  brokerCall,
  brokerPost,
  callFor,
  denyReason,
  holding,
  origin,
  pendingApprovals,
  runOutHold,
  setUpPhone,
  signPolicy,
  TestWorld,
  worldLayer,
} from "../../../test/harness"
import { denyApprovalRoute } from "../approvals/handlers"
import { FrozenBranches } from "./frozen-branches"

const repo = "acme/web"
const acme = "github-acme"
const alice = "github-alice"
const deleteBranch = { method: "DELETE", url: `https://api.github.com/repos/${repo}/git/refs/heads/feature` }
const authorizeReply = (request: AgentRequest) => brokerPost(JSON.stringify(callFor(request)))

// Compare the raw reply so schema decoding cannot discard an unexpected field.
const expectedDenial = (
  message: string,
  shape: "rest" | "graphql" = "rest",
  approval?: { readonly id: string; readonly pending?: boolean },
) => ({
  status: 200,
  setCookie: null,
  headers: { "content-type": "application/json" },
  body: {
    decision: "deny",
    status: shape === "rest" ? 403 : 200,
    content_type: shape === "rest" ? "application/json; charset=utf-8" : "application/json",
    body: JSON.stringify(shape === "rest"
      ? { message, documentation_url: approval === undefined ? `${origin}/approvals` : `${origin}/approvals/${approval.id}` }
      : { errors: [{ message }] }),
    pending_approval: approval?.pending ?? false,
  },
})

describe("GitHub authorize lookup credentials", () => {
  it.effect("reads repo facts only with an offered credential on the policy route", () =>
    Effect.gen(function* () {
      const { broker, url } = yield* fakeBroker(
        () => ({ json: { full_name: repo, default_branch: "feature" } }),
        [acme, alice],
      )
      const policy = {
        ...defaultPolicy(["acme", "alice"]),
        rules: [{ action: "branch.delete", repo, mode: "allow", when: { branch: defaultBranchToken } }],
      } satisfies Policy
      const mapped = new TestWorld({ ...policy, credentials: [{ credential: acme, owner: "acme" }, { credential: alice, owner: "alice" }] })
      const fallback = new TestWorld(policy)
      fallback.configuredCredential = acme
      for (const world of [mapped, fallback]) {
        yield* Effect.gen(function* () {
          const start = broker.forwarded.length
          const denied = yield* authorizeReply({ ...deleteBranch, candidates: [alice] })
          assert.deepStrictEqual(denied, expectedDenial(
            `scro: denied branch.delete on ${repo} branch feature: a policy rule needs the repo's default branch, and scro could not look it up: no offered GitHub credential covers this lookup\nTell the person.`,
          ))
          assert.lengthOf(broker.forwarded, start)
          assert.deepStrictEqual(broker.refused, [])
          const request = { ...deleteBranch, candidates: [acme] }
          const allowed = yield* brokerCall(request)
          const requestHash = yield* allowRequestHash({ ...callFor(request), credential_ids: [acme] }, acme)
          assert.deepStrictEqual(allowed, { decision: "allow", credential_id: acme, request_hash: requestHash })
          assert.deepStrictEqual(broker.forwarded.slice(start).map((call) => call.operation), [`GET /repos/${repo}`])
          assert.deepStrictEqual(broker.readWith.slice(start), [acme])
        }).pipe(Effect.provide(worldLayer(world, url)))
      }
    }),
  )

  it.effect("uses offered credentials for unrouted classification, held re-checks, and approved retries", () =>
    Effect.gen(function* () {
      let readableLookups = Infinity
      let changedRepo: string | null = null
      const { broker, url } = yield* fakeBroker(
        (call, credential) => {
          if (call.operation !== "ScroNode") return { json: { data: {} } }
          const nameWithOwner = credential === alice ? "alice/other" : readableLookups-- > 0 ? repo : changedRepo
          const node = nameWithOwner === null ? null : { __typename: "Repository", nameWithOwner }
          return { json: { data: { node } } }
        },
        [acme, alice],
      )
      const world = new TestWorld({
        ...defaultPolicy(["acme", "alice"]),
        credentials: [{ credential: acme, owner: "acme" }],
        readCredential: alice,
        rules: [{ action: "issue.create", repo, mode: "ask" }],
      })
      const request = {
        method: "POST",
        url: "https://api.github.com/graphql",
        candidates: [acme],
        body: JSON.stringify({ query: 'mutation { createIssue(input: { repositoryId: "R_example", title: "Test issue" }) { issue { number } } }' }),
      }
      yield* Effect.gen(function* () {
        const unavailable = yield* authorizeReply({ ...request, candidates: ["github-unrelated"] })
        assert.deepStrictEqual(unavailable, expectedDenial(
          "scro: denied issue.create: it could not look up its repo on GitHub: no offered GitHub credential covers this lookup\nTell the person.",
          "graphql",
        ))
        assert.deepStrictEqual(broker.forwarded, [])
        assert.deepStrictEqual(broker.refused, [])

        const { browser, phone } = yield* setUpPhone
        for (const retry of [false, true]) {
          readableLookups = Infinity
          const held = yield* Effect.forkChild(authorizeReply(request))
          const [id = ""] = yield* pendingApprovals(browser)
          const intent = Result.getOrThrow(parseIntent((yield* approvalDetail(browser, id)).intent))
          assert.strictEqual(intent.actions[0]?.targets.repo, repo)
          if (retry) {
            yield* runOutHold()
            assert.nestedPropertyVal(yield* Fiber.join(held), "body.pending_approval", true)
          }
          const readCount = broker.forwarded.length
          // A retry first resolves to the signed repo. Its fresh re-check resolves to a different repo.
          readableLookups = retry ? 1 : 0
          changedRepo = retry ? "acme/moved" : null
          assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
          const changed = retry ? yield* authorizeReply(request) : yield* Fiber.join(held)
          assert.deepStrictEqual(changed, expectedDenial([
            "scro: denied the request: it no longer does what was approved",
            "Ask again: the approval covered the request as it was.",
          ].join("\n"), "graphql"))
          assert.strictEqual((yield* approvalDetail(browser, id)).status, "expired")
          assert.deepStrictEqual(broker.forwarded.slice(readCount).map((call) => call.operation), retry ? ["ScroNode", "ScroNode"] : ["ScroNode"])
          assert.deepStrictEqual(broker.readWith.slice(readCount), retry ? [acme, acme] : [acme])
        }

        readableLookups = Infinity
        const held = yield* Effect.forkChild(authorizeReply(request))
        const [id = ""] = yield* pendingApprovals(browser)
        yield* runOutHold()
        assert.nestedPropertyVal(yield* Fiber.join(held), "body.pending_approval", true)
        assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
        const start = broker.forwarded.length
        const requestHash = yield* allowRequestHash({ ...callFor(request), credential_ids: [acme] }, acme)
        assert.deepStrictEqual(yield* authorizeReply(request), {
          status: 200,
          setCookie: null,
          headers: { "content-type": "application/json" },
          body: { decision: "allow", credential_id: acme, request_hash: requestHash },
        })
        assert.deepStrictEqual(broker.forwarded.slice(start).map(({ operation }) => operation), ["ScroNode", "ScroNode"])
        assert.isTrue(broker.readWith.every((id) => id === acme))
        assert.deepStrictEqual(broker.refused, [])
      }).pipe(Effect.provide(worldLayer(world, url)))
    }),
  )

  it.effect("uses current facts for stored approval status and standing denials", () =>
    Effect.gen(function* () {
      const tag = "release-tag-from-lookup"
      const { broker, url } = yield* fakeBroker(
        () => ({ json: { id: 7, tag_name: tag, target_commitish: "main", draft: true, assets: [] } }),
        [acme, alice],
      )
      const world = new TestWorld("signed")
      world.proxyCredentials = Option.some([
        { id: acme, gate: "github", group: "github", label: "" },
        { id: alice, gate: "github", group: "github", label: "" },
      ])
      const request = { method: "DELETE", url: `https://api.github.com/repos/${repo}/releases/7`, candidates: [acme] }
      yield* Effect.gen(function* () {
        const { browser, phone } = yield* setUpPhone
        const policy = defaultPolicy(["acme", "alice"])
        const initial = { ...policy, credentials: [{ credential: acme, owner: "acme" }] }
        assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy: initial, confirmLoosening: true })).status, 200)
        const held = yield* Effect.forkChild(authorizeReply(request))
        const [id = ""] = yield* pendingApprovals(browser)
        const waiting = (summary: string) => expectedDenial(
          [
            `scro: ${summary} is waiting for approval`,
            `Approve it at ${origin}/approvals/${id} (approval ${id}), then retry the same command within 15 minutes.`,
            'If the person wants such requests to stop asking, "Stop asking" on that page drafts the rule for them to sign; do not hand them rule JSON.',
          ].join("\n"),
          "rest",
          { id, pending: true },
        )
        yield* runOutHold()
        assert.deepStrictEqual(yield* Fiber.join(held), waiting(`release.delete ${repo} tag ${tag}`))
        assert.deepStrictEqual(broker.forwarded.map(({ operation }) => operation), [`GET /repos/${repo}/releases/7`])
        assert.deepStrictEqual(broker.readWith, [acme])

        // The forwarding credential stays the same. The policy now routes reads through a credential the call did not offer.
        const current = { ...policy, readCredential: alice }
        assert.strictEqual((yield* signPolicy(browser, phone, { base: 1, policy: current, confirmLoosening: true })).status, 200)
        const joined = yield* Effect.forkChild(authorizeReply(request))
        yield* runOutHold()
        assert.deepStrictEqual(yield* Fiber.join(joined), waiting(`release.delete ${repo}`))
        const reviewed = Result.getOrThrow(parseIntent((yield* approvalDetail(browser, id)).intent))
        assert.strictEqual(reviewed.facts.find(({ key }) => key === "release-delete:tag")?.value, tag)

        const heldAgain = yield* Effect.forkChild(authorizeReply(request))
        yield* holding(1)
        assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: id, standing: true })).status, 200)
        const now = yield* Clock.currentTimeMillis
        const denied = [
          `scro: the person denied release.delete ${repo} at ${agentTime(now, now)} (approval ${id})`,
          `Do not send it again: scro denies the same request, however it is worded, without asking until ${agentTime(now + 60 * 60_000, now, "up")}. Ask the person what to do instead.`,
        ].join("\n")
        const denial = expectedDenial(denied, "rest", { id })
        assert.deepStrictEqual(yield* Fiber.join(heldAgain), denial)
        assert.deepStrictEqual(yield* authorizeReply(request), denial)
        assert.deepStrictEqual(broker.readWith, [acme])
        assert.deepStrictEqual(broker.refused, [])
      }).pipe(Effect.provide(worldLayer(world, url)))
    }),
  )

  it.effect("keeps a freeze in force when the tracked PR cannot be read with an offered credential", () =>
    Effect.gen(function* () {
      const prRepo = "alice/upstream"
      const pr = 42
      const headSha = "a".repeat(40)
      const repoRead = `GET /repos/${repo}`
      const prRead = `GET /repos/${prRepo}/pulls/${pr}`
      const queueRead = "ScroPullRequestInMergeQueue"
      let failingLookup: string | undefined
      const { broker, url } = yield* fakeBroker(
        ({ operation }) => {
          if (operation === repoRead) return { json: { full_name: repo, default_branch: "main" } }
          if (operation !== prRead || operation === failingLookup) return { json: { message: "Synthetic lookup failure" }, status: 503 }
          return { json: {
            number: pr, state: "open", merged: false, labels: [],
            auto_merge: failingLookup === queueRead ? null : { merge_method: "squash" },
            head: { ref: "feature", repo: { full_name: repo } }, base: { repo: { full_name: prRepo } },
          } }
        },
        [acme, alice],
      )
      const world = new TestWorld({
        ...defaultPolicy(["acme", "alice"]),
        credentials: [{ credential: acme, owner: "acme" }, { credential: alice, owner: "alice" }],
        rules: [{ action: "branch.delete", repo, mode: "allow" }],
      })
      yield* Effect.gen(function* () {
        yield* (yield* FrozenBranches).freeze([{ prRepo, pr, repo, branch: "feature", headSha }], "laptop", 0)
        const generic = expectedDenial("scro: this action is blocked by a branch freeze. Ask the person to check the freeze.")
        assert.deepStrictEqual(yield* authorizeReply({ ...deleteBranch, candidates: [acme] }), generic)
        assert.deepStrictEqual(broker.readWith, [acme])

        const request = { ...deleteBranch, candidates: [acme, alice] }
        for (const lookup of [prRead, queueRead]) {
          failingLookup = lookup
          assert.deepStrictEqual(yield* authorizeReply(request), generic)
        }
        failingLookup = undefined
        const readable = yield* brokerCall(request)
        assert.strictEqual(readable.decision, "deny")
        assert.include(denyReason(readable), `${prRepo}#${pr}`)
        assert.deepStrictEqual(broker.forwarded.map((call) => call.operation), [repoRead, repoRead, prRead, repoRead, prRead, queueRead, repoRead, prRead])
        assert.deepStrictEqual(broker.readWith, [acme, acme, alice, acme, alice, alice, acme, alice])
        assert.deepStrictEqual(broker.refused, [])
      }).pipe(Effect.provide(worldLayer(world, url)))
    }),
  )
})
