// The Slack gate through the authorize flow: the default modes, the answers
// Slack's SDKs read, a held post approved with a grant,
// and what stops that grant and a "from now on" rule. Then the read-through
// lookups' reuse.
import { type AuthorizeRequest, type AuthorizeResponse, sentenceText } from "@scro/core"
import { assert, beforeEach, describe, it } from "@effect/vitest"
import { Duration, Effect, Fiber, Redacted, Schema } from "effect"
import { TestClock } from "effect/testing"
import { afterEach, vi } from "vitest"
import { approvalDetail, approve, begin, newAuthenticator, pendingApprovals, queue, runOutHold, setUp, signDraft, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { slackCall, slackCredential, testSlack, testSlackGate, withSlackGate } from "../../../test/slack-gate"
import { chooseRoute, stopAskingRoute } from "../approvals/handlers"
import { handlerFor } from "../authorize/flow"
import { getPolicy } from "../policy/handlers"
import { brokerSlackResolver, type SlackAnswers } from "./read-through"
import type { FetchListener } from "../github/read-through/broker-fetch"

const flow = handlerFor(testSlackGate)
const layer = () => worldLayer(new TestWorld(), undefined, withSlackGate)

const decide = (call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const { outcome } = yield* flow.decide(call, new AbortController().signal)
    return yield* flow.answer(call, outcome)
  })

const SlackError = Schema.fromJsonString(
  Schema.Struct({ ok: Schema.Literal(false), error: Schema.Literals(["scro_denied", "scro_approval_pending"]), response_metadata: Schema.Struct({ messages: Schema.Tuple([Schema.String]) }) }),
)

const refusal = (answer: AuthorizeResponse) => {
  if (answer.decision !== "deny") return assert.fail("the call was allowed")
  assert.strictEqual(answer.content_type, "application/json")
  const { error, response_metadata } = Schema.decodeUnknownSync(SlackError)(answer.body)
  assert.strictEqual(error === "scro_approval_pending", answer.pending_approval)
  return { status: answer.status, error, message: response_metadata.messages[0] }
}

const denied = (call: AuthorizeRequest) => Effect.map(decide(call), refusal)

/** The refusal of a `call` that asks, held to its end. */
const refused = (call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const held = yield* Effect.forkChild(decide(call))
    yield* runOutHold()
    return refusal(yield* Fiber.join(held))
  })

const post = (channel = "C0RELEASE1", text = "Released") => slackCall("chat.postMessage", { channel, text })

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

beforeEach(() => testSlack.reset())

describe("the Slack gate", () => {
  it.effect("lets reads and reactions through, and answers a refusal as Slack answers an error", () =>
    Effect.gen(function* () {
      for (const [method, args] of [["users.list", {}], ["conversations.history", { channel: "C0RELEASE1" }], ["reactions.add", { channel: "C0RELEASE1", name: "eyes", timestamp: "1.2" }]] as const) {
        const body = Object.entries(args).map(([k, v]) => `${k}=${v}`).join("&")
        assert.strictEqual((yield* decide(slackCall(method, body, { contentType: "application/x-www-form-urlencoded" }))).decision, "allow", method)
      }
      const refusals: ReadonlyArray<readonly [AuthorizeRequest, string]> = [
        [slackCall("chat.postMessage", { channel: "C0RELEASE1", token: "x" }), "[ERROR] scro: send the placeholder in the Authorization header, not as the token argument."],
        [slackCall("conversations.inviteShared", { channel: "C0RELEASE1", emails: "a@b.example" }), "[ERROR] scro: inviting another company is denied by policy. Ask the person to send the invite in Slack, or to change the policy."],
        [slackCall("auth.revoke", "", { contentType: "application/x-www-form-urlencoded" }), "[ERROR] scro: changing Slack apps is denied by policy. Ask the person to do it at api.slack.com/apps, or to change the policy."],
        [slackCall("apps.connections.open", "", { contentType: "application/x-www-form-urlencoded" }), "[ERROR] scro: Socket Mode is not supported yet. Read messages with conversations.history."],
      ]
      for (const [call, message] of refusals) assert.deepStrictEqual(yield* denied(call), { status: 200, error: "scro_denied", message })
      const download = { ...slackCall("", ""), method: "GET", url: "https://files.slack.com/files-pri/bad", headers: {} }
      assert.strictEqual((yield* denied(download)).status, 403)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("holds a post, opens with this request only, and a grant for one conversation covers the conversation until it changes", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const answer = yield* refused(post())
      const [id = ""] = yield* pendingApprovals(browser)
      assert.deepStrictEqual([answer.status, answer.error], [200, "scro_approval_pending"])
      assert.match(answer.message, new RegExp(`^\\[ERROR\\] scro: message\\.post to #release-notes is waiting for approval\\nApprove it at \\S+ \\(approval ${id}\\)\\. Run scro approval wait ${id}, then send the same request again within 15 minutes\\.$`))

      // The same message as a form joins it.
      yield* refused(slackCall("chat.postMessage", "text=Released&channel=C0RELEASE1", { contentType: "application/x-www-form-urlencoded" }))
      assert.strictEqual((yield* pendingApprovals(browser)).length, 1)

      const detail = yield* approvalDetail(browser, id)
      assert.strictEqual(detail.view[0]?.title, "Post to #release-notes")
      assert.isNull(detail.options?.forAWhile?.preselected)
      assert.deepStrictEqual(detail.options?.forAWhile?.widths.map((w) => [w.key, w.chip]), [
        ["conversation", "#release-notes"],
        ["conversationPostEdit", "#release-notes"],
        ["anyPublic", "Any public channel"],
        ["anyPublicPostEdit", "Any public channel"],
      ])
      assert.deepStrictEqual(detail.options?.stopAsking?.reaches.map((r) => [r.reach, r.chip]), [["conversation", "#release-notes"], ["anyPublic", "Any public channel"]])

      const chosen = { width: "conversation", minutes: 60, uses: 20 }
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen })).status, 200)
      const begun = yield* begin("approval.begin", { approval_id: id })
      if (begun._tag !== "Success") return assert.fail("approval.begin refused")
      assert.deepStrictEqual(begun.success.model.grant?.chosen, { width: "conversation", minutes: 60 })
      assert.strictEqual((yield* approve(browser, phone, id, chosen)).status, 200)

      assert.strictEqual((yield* decide(post())).decision, "allow")
      assert.strictEqual((yield* decide(post("C0RELEASE1", "Another"))).decision, "allow")
      for (const other of [post("C0PUBLIC02"), post("C0RELEASE1", "<!channel> look")]) assert.strictEqual((yield* refused(other)).error, "scro_approval_pending")
      testSlack.channels = { ...testSlack.channels, C0RELEASE1: { name: "release-notes", is_ext_shared: true } }
      assert.strictEqual((yield* refused(post("C0RELEASE1", "A third"))).error, "scro_approval_pending")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("spends no approval on a channel shared since", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* refused(post())
      const [id = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      testSlack.channels = { ...testSlack.channels, C0RELEASE1: { name: "release-notes", is_ext_shared: true } }
      assert.deepStrictEqual(yield* denied(post()), {
        status: 200,
        error: "scro_denied",
        message: "[ERROR] scro: denied message.post to C0RELEASE1: its audience was public and is now external\nAsk again: the approval covered the request as it was.",
      })
      assert.strictEqual((yield* refused(post())).error, "scro_approval_pending")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("signs a rule from now on for one conversation", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* refused(post())
      const [id = ""] = yield* pendingApprovals(browser)
      const draft = yield* browser.post(stopAskingRoute, "/api/approvals/stop-asking", { approvalId: id, reach: "conversation", machine: "everyMachine" })
      assert.strictEqual(draft.status, 200, JSON.stringify(draft.body))
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)
      assert.strictEqual((yield* decide(post("C0RELEASE1", "Later"))).decision, "allow")
      assert.strictEqual((yield* refused(post("C0PUBLIC02"))).error, "scro_approval_pending")
      assert.strictEqual((yield* browser.get(getPolicy, "/api/policy?gate=slack")).status, 200)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("names the method on the chip of a grant for one method, and offers no rule for the whole action", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      yield* refused(slackCall("reminders.add", "text=x", { contentType: "application/x-www-form-urlencoded" }))
      const [id = ""] = yield* pendingApprovals(browser)
      const { options } = yield* approvalDetail(browser, id)
      assert.deepStrictEqual(options?.forAWhile?.widths.map((w) => [w.key, w.chip]), [["method", "Any reminders.add"]])
      assert.isNull(options?.stopAsking)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("asks when Slack does not say who sees it, and names the scope the app lacks", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      testSlack.missingScope = true
      const answer = yield* refused(post())
      assert.strictEqual(answer.error, "scro_approval_pending")
      assert.include(answer.message, "scro could not read who sees this: the Slack app lacks the scope channels:read.")
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      assert.isNull(detail.options)
      assert.include(detail.noGrant ?? "", "api.slack.com/apps")
      assert.isTrue(detail.targetChips?.some((c) => c.label === "Who sees it" && c.text === "Audience unread" && c.tone === "warning"))
      assert.strictEqual((yield* queue(browser)).agents.length, 1)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("formats DM sentences/chips with display name, preserves non-post verbs, place axis in Once, channel.write chip, and message.search StopAsking", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn

      // 1. DM approval uses "to Sam Lee" and display name in placeChips.
      yield* refused(post("D0DIRECT01", "hi"))
      const [dmId = ""] = yield* pendingApprovals(browser)
      const dmDetail = yield* approvalDetail(browser, dmId)
      assert.strictEqual(sentenceText(dmDetail.parts ?? []), "post this message to Sam Lee")
      assert.isTrue(dmDetail.targetChips?.some((c) => c.label === "Conversation" && c.text === "Sam Lee"))
      assert.strictEqual(
        sentenceText(dmDetail.options?.forAWhile?.widths.find((w) => w.key === "conversation")?.parts ?? []),
        "post messages and files to Sam Lee",
      )
      const dmStop = dmDetail.options?.stopAsking?.reaches.find((r) => r.reach === "conversation")
      assert.isTrue(dmStop?.parts?.some((p) => p.axis === "place" && p.text === "Sam Lee"))

      // 2. Distinct verbs for file upload / schedule / ephemeral / stream.
      const cases: ReadonlyArray<readonly [string, Record<string, unknown>, string]> = [
        ["files.completeUploadExternal", { channel_id: "C0RELEASE1", files: [{ id: "F0PUBLIC01" }] }, "share this file in #release-notes"],
        ["chat.scheduleMessage", { channel: "C0RELEASE1", text: "later", post_at: 1798966800 }, "schedule this message to #release-notes"],
        ["chat.postEphemeral", { channel: "C0RELEASE1", user: "U0PERSON01", text: "psst" }, "show a message to one person in #release-notes"],
        ["chat.startStream", { channel: "C0RELEASE1", text: "streaming" }, "start a live message in #release-notes"],
      ]
      for (const [method, body, expected] of cases) {
        yield* refused(slackCall(method, body))
        const ids = yield* pendingApprovals(browser)
        const latest = ids[ids.length - 1] ?? ""
        const detail = yield* approvalDetail(browser, latest)
        assert.strictEqual(sentenceText(detail.parts ?? []), expected, method)
      }

      // 3. message.edit and message.delete keep the place axis in Once.
      for (const [method, body, expected] of [
        ["chat.update", { channel: "C0RELEASE1", ts: "1798966800.000100", text: "edited" }, "edit this message in #release-notes"],
        ["chat.delete", { channel: "C0RELEASE1", ts: "1798966800.000100" }, "delete this message in #release-notes"],
      ] as const) {
        yield* refused(slackCall(method, body))
        const ids = yield* pendingApprovals(browser)
        const detail = yield* approvalDetail(browser, ids[ids.length - 1] ?? "")
        assert.strictEqual(sentenceText(detail.parts ?? []), expected, method)
        assert.isTrue(detail.parts?.some((p) => p.axis === "place" && p.text === "#release-notes"), method)
      }

      // 4. channel.write method chip names the pinned conversation instead of "Any conversations.setTopic".
      yield* refused(slackCall("conversations.setTopic", { channel: "C0RELEASE1", topic: "New topic" }))
      const topicIds = yield* pendingApprovals(browser)
      const topicDetail = yield* approvalDetail(browser, topicIds[topicIds.length - 1] ?? "")
      assert.deepStrictEqual(
        topicDetail.options?.forAWhile?.widths.map((w) => [w.key, w.chip]),
        [["method", "conversations.setTopic in #release-notes"]],
      )

      // 5. message.search offers high-impact workspace StopAsking.
      yield* refused(slackCall("search.messages", "query=secret", { contentType: "application/x-www-form-urlencoded" }))
      const searchIds = yield* pendingApprovals(browser)
      const searchDetail = yield* approvalDetail(browser, searchIds[searchIds.length - 1] ?? "")
      assert.deepStrictEqual(
        searchDetail.options?.stopAsking?.reaches.map((r) => [r.reach, r.chip, r.highImpact]),
        [["workspace", "This workspace", true]],
      )
    }).pipe(Effect.provide(layer())),
  )
})

describe("the Slack lookups", () => {
  afterEach(() => vi.unstubAllGlobals())

  const listener: FetchListener = { target: { _tag: "Tcp", url: new URL("http://127.0.0.1:1/v1/fetch") }, secret: Redacted.make("s"), timeout: Duration.seconds(1) }
  const url = "https://slack.com/api/auth.test"
  const stamped = (stamp: string) => ({ credential_stamps: { [slackCredential]: stamp } })

  const stubFetch = (body: unknown) => {
    const sent = { count: 0 }
    vi.stubGlobal("fetch", async () => {
      sent.count++
      return Response.json({ status: 200, headers: {}, body_b64: Buffer.from(JSON.stringify(body)).toString("base64url"), credential_stamp: "5a".repeat(16) })
    })
    return sent
  }

  it.effect("reuses an answer for a minute, never for a fresh read or a replaced token", () =>
    Effect.gen(function* () {
      const sent = stubFetch({ ok: true })
      const answers: SlackAnswers = new Map()
      const read = (stamp: string, always: boolean, fresh: boolean) =>
        Effect.flatMap(brokerSlackResolver(listener, stamped(stamp), always, answers), (resolver) => resolver.fetch(slackCredential, url, { fresh }))
      yield* TestClock.adjust("1 second")
      yield* read("a", false, false)
      yield* read("a", false, false)
      assert.strictEqual(sent.count, 1)
      yield* read("a", false, true)
      yield* read("a", true, false)
      yield* read("b", false, false)
      assert.strictEqual(sent.count, 4)
      yield* TestClock.adjust("61 seconds")
      yield* read("a", false, false)
      assert.strictEqual(sent.count, 5)
    }),
  )

  it.effect("keeps no refusal", () =>
    Effect.gen(function* () {
      const sent = stubFetch({ ok: false, error: "ratelimited" })
      const resolver = yield* brokerSlackResolver(listener, stamped("a"), false, new Map())
      yield* resolver.fetch(slackCredential, url, { fresh: false })
      yield* resolver.fetch(slackCredential, url, { fresh: false })
      assert.strictEqual(sent.count, 2)
    }),
  )
})
