/**
 * The Slack gate module over a fake of Slack's lookups: how a request is read
 * and refused, who sees a conversation, what a rule and a grant match, and
 * what the approval shows.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import type { AuthorizeRequest } from "../authorize-request"
import { utf8 } from "../digest"
import type { Mode } from "../mode"
import type { JsonObject } from "../render-model"
import {
  buildSlackIntent,
  classifySlack,
  coveringSlackGrants,
  describeSlackToAgent,
  evaluateSlack,
  gatherSlackIntent,
  isSlackBroadcast,
  renderSlackMessage,
  slackActionNames,
  type SlackActionName,
  slackActions,
  slackAgentProposalIssue,
  slackAgentSummary,
  slackApprovalContext,
  type SlackCallAction,
  slackDefaultPolicy,
  type SlackFetched,
  type SlackGrant,
  slackGrantContains,
  slackGrantOffer,
  slackGrantScopeOf,
  slackGrantWidthsFor,
  type SlackIntent,
  slackMethodNames,
  slackMethodRows,
  slackNoGrantReason,
  slackPolicyChangePresentation,
  SlackPolicy,
  slackPolicyDiff,
  slackPresenter,
  slackRecheckDifference,
  SlackResolver,
  SlackRule,
  slackRuleLoopholes,
  slackRuleReach,
  slackRuleText,
  slackStopAskingDrafts,
} from "./index"
import { slackDocumentedMethods as slackDocumentedArgs } from "./methods.gen"

const credential = "slack-k3n9x2ab"
const json = "application/json; charset=utf-8"
const form = "application/x-www-form-urlencoded"

const callOf = (method: string, url: string, body = "", contentType?: string, headers: Record<string, string> = {}): AuthorizeRequest => ({
  request_id: "req_1",
  gate: "slack",
  agent_id: "zeppelin-claude",
  agent_addr: "198.51.100.7",
  credential_ids: [credential],
  credential_stamps: { [credential]: "a".repeat(32) },
  method,
  url,
  headers: { ...(contentType === undefined ? {} : { "content-type": contentType }), ...headers },
  body_b64: Base64Url.encode(utf8(body)).replaceAll("=", ""),
  body_truncated: false,
  body_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  signing: null,
})

const api = (method: string) => `https://slack.com/api/${method}`
const formOf = (args: Readonly<Record<string, string>>) => Object.entries(args).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join("&")
const asJson = (method: string, args: JsonObject) => callOf("POST", api(method), JSON.stringify(args), json)
const asForm = (method: string, args: Readonly<Record<string, string>>) => callOf("POST", api(method), formOf(args), form)
const asQuery = (method: string, args: Readonly<Record<string, string>>) => callOf("GET", `${api(method)}?${formOf(args)}`)

const channel = (id: string, more: JsonObject = {}): JsonObject => ({
  id, name: "release-notes", is_im: false, is_mpim: false, is_private: false, is_general: false, is_ext_shared: false, is_pending_ext_shared: false, num_members: 214, ...more,
})

const conversations: Readonly<Record<string, JsonObject>> = {
  C0RELEASE1: channel("C0RELEASE1"),
  C0PUBLIC02: channel("C0PUBLIC02", { name: "random" }),
  C0GENERAL1: channel("C0GENERAL1", { name: "general", is_general: true }),
  C0PRIVATE1: channel("C0PRIVATE1", { name: "leads", is_private: true }),
  C0SHARED01: channel("C0SHARED01", { name: "ext-acme", is_ext_shared: true, is_general: true }),
  C0PENDING1: channel("C0PENDING1", { name: "ext-soon", is_pending_ext_shared: true }),
  G0GROUPDM1: channel("G0GROUPDM1", { name: "mpdm-a--b-1", is_mpim: true, is_private: true }),
  D0DIRECT01: { id: "D0DIRECT01", is_im: true, user: "U0PERSON01" },
  D0STRANGER: { id: "D0STRANGER", is_im: true, user: "U0STRANGER" },
}
const people: Readonly<Record<string, JsonObject>> = {
  U0PERSON01: { id: "U0PERSON01", team_id: "T0EXAMPLE", profile: { display_name: "Sam Lee" } },
  U0STRANGER: { id: "U0STRANGER", team_id: "T0OTHER", profile: { display_name: "Pat" } },
}
const files: Readonly<Record<string, JsonObject>> = {
  F0PRIVATE1: { id: "F0PRIVATE1", name: "plan.pdf", pretty_type: "PDF", size: 20480, channels: [], groups: ["C0PRIVATE1"], ims: [] },
  F0PUBLIC01: { id: "F0PUBLIC01", name: "logo.png", pretty_type: "PNG", size: 900, channels: ["C0RELEASE1"], groups: [], ims: [] },
  F0SEVERAL1: { id: "F0SEVERAL1", name: "notes.txt", channels: ["C0RELEASE1"], groups: ["C0PRIVATE1"], ims: ["D0DIRECT01"] },
  F0WIDE0001: { id: "F0WIDE0001", name: "all.txt", channels: Array.from({ length: 12 }, (_, i) => `C0WIDE${1000 + i}`) },
  F0UNSHARED: { id: "F0UNSHARED", name: "draft.txt", channels: [], groups: [], ims: [] },
}

interface World {
  readonly conversations?: Readonly<Record<string, JsonObject>>
  readonly user?: boolean
  readonly missingScope?: boolean
  readonly asked?: Array<string>
}

const answer = (body: JsonObject): SlackFetched => ({ status: 200, body: utf8(JSON.stringify(body)) })

const slackOf = (world: World = {}) =>
  SlackResolver.of({
    fetch: (_credential, address) =>
      Effect.sync(() => {
        world.asked?.push(address)
        const [path = "", query = ""] = address.slice("https://slack.com/api/".length).split("?")
        const id = /=([A-Z0-9]+)/.exec(query)?.[1] ?? ""
        if (path === "auth.test") return answer({ ok: true, team: "Acme", team_id: "T0EXAMPLE", user_id: "U0BOT00001", ...(world.user === true ? {} : { bot_id: "B0BOT0001" }) })
        if (path === "conversations.info" && world.missingScope === true) return answer({ ok: false, error: "missing_scope", needed: "channels:read", provided: "chat:write" })
        const found = path === "conversations.info" ? (world.conversations ?? conversations)[id] : path === "users.info" ? people[id] : files[id]
        const key = path === "conversations.info" ? "channel" : path === "users.info" ? "user" : "file"
        return answer(found === undefined ? { ok: false, error: `${key}_not_found` } : { ok: true, [key]: found })
      }),
  })

const classify = (call: AuthorizeRequest, world?: World) => Effect.runSync(Effect.result(Effect.provideService(classifySlack(call), SlackResolver, slackOf(world))))
const actionsOf = (call: AuthorizeRequest, world?: World): ReadonlyArray<SlackCallAction> => Result.getOrElse(Result.map(classify(call, world), (c) => c.actions), () => [])
const refusal = (call: AuthorizeRequest): string => Result.match(classify(call), { onSuccess: () => "accepted", onFailure: (f) => f.message })
const modeOf = (call: AuthorizeRequest, policy: SlackPolicy = slackDefaultPolicy, world?: World): Mode => evaluateSlack(policy, { agentId: "zeppelin-claude", actions: actionsOf(call, world) }).mode
const first = (call: AuthorizeRequest, world?: World): SlackCallAction => {
  const [action] = actionsOf(call, world)
  if (action === undefined) throw new Error("no action")
  return action
}
const withRules = (...rules: ReadonlyArray<SlackRule>): SlackPolicy => ({ ...slackDefaultPolicy, rules: [...slackDefaultPolicy.rules, ...rules] })

/** A policy without the default rules, which decide a tie with a rule that names as little as they do. */
const only = (...rules: ReadonlyArray<SlackRule>): SlackPolicy => ({ rules, grantCaps: [] })

const gather = (call: AuthorizeRequest, world?: World, policy: SlackPolicy = slackDefaultPolicy) => {
  const decision = evaluateSlack(policy, { agentId: call.agent_id, actions: actionsOf(call, world) })
  return { decision, gathered: Effect.runSync(Effect.provideService(gatherSlackIntent(call, decision), SlackResolver, slackOf(world))) }
}
const intentOf = (call: AuthorizeRequest, world?: World, policy?: SlackPolicy): SlackIntent => {
  const { decision, gathered } = gather(call, world, policy)
  return buildSlackIntent({ call, url: call.url, decision, gathered, credential: { id: credential }, bodyHmac: "b".repeat(64) })
}
const factOf = (intent: SlackIntent, key: string) => intent.facts.find((f) => f.key === `slack:${key}`)?.value

describe("how a Slack request is read", () => {
  const blocks = [{ type: "section", text: { type: "mrkdwn", text: "Ship *it* <https://evil.example|https://good.example>" } }]

  it("gives one message sent as JSON, as a form and as a query the same action, targets and preview", () => {
    const text = "Released & done"
    const calls = [
      asJson("chat.postMessage", { channel: "C0RELEASE1", text, blocks, reply_broadcast: true, thread_ts: "1700000000.000100" }),
      asForm("chat.postMessage", { channel: "C0RELEASE1", text, blocks: JSON.stringify(blocks), reply_broadcast: "1", thread_ts: "1700000000.000100" }),
      asQuery("chat.postMessage", { channel: "C0RELEASE1", text, blocks: JSON.stringify(blocks), reply_broadcast: "true", thread_ts: "1700000000.000100" }),
    ]
    const [a, b, c] = calls.map((call) => {
      const intent = intentOf(call)
      return { actions: intent.actions, facts: intent.facts, view: slackPresenter.approval(intent) }
    })
    assert.strictEqual(a?.actions[0]?.targets.replyBroadcast, true)
    assert.deepStrictEqual(b, a)
    assert.deepStrictEqual(c, a)
  })

  const refusals: ReadonlyArray<readonly [string, AuthorizeRequest, string]> = [
    ["a token in the form", asForm("chat.postMessage", { channel: "C0RELEASE1", token: "x" }), "send the placeholder in the Authorization header, not as the token argument."],
    ["a token in the query", asQuery("conversations.history", { token: "x" }), "send the placeholder in the Authorization header, not as the token argument."],
    ["arguments in the query and the body", callOf("POST", `${api("chat.postMessage")}?channel=C0RELEASE1`, "text=hi", form), "send the arguments in the body or in the query, not both."],
    ["a repeated form key", callOf("POST", api("chat.postMessage"), "channel=C0RELEASE1&channel=C0GENERAL1", form), "send the argument channel once."],
    ["a repeated JSON key", callOf("POST", api("chat.postMessage"), '{"channel":"C0RELEASE1","channel":"C0GENERAL1"}', json), "the body is not a JSON object, or repeats a key."],
    ["a repeated key in form-encoded blocks", asForm("chat.postMessage", { channel: "C0RELEASE1", blocks: '[{"type":"divider","type":"header"}]' }), "blocks is not valid JSON, or repeats a key."],
    ["JSON on a form-only method", callOf("POST", api("conversations.info"), "{}", json), "Slack ignores JSON on conversations.info. Send it as application/x-www-form-urlencoded."],
    ["a mixed-case Content-Type", callOf("POST", api("chat.postMessage"), "{}", "Application/JSON"), "send the body as application/json or application/x-www-form-urlencoded, in lower case."],
    ["text/plain", callOf("POST", api("chat.postMessage"), "channel=C0RELEASE1", "text/plain"), "send the body as application/json or application/x-www-form-urlencoded, in lower case."],
    ["multipart", callOf("POST", api("chat.postMessage"), "--x--", "multipart/form-data; boundary=x"), "send the body as application/json or application/x-www-form-urlencoded, in lower case."],
    ["PUT", callOf("PUT", api("chat.postMessage"), "channel=C0RELEASE1", form), "send Slack methods as POST or GET."],
    ["DELETE", callOf("DELETE", api("chat.postMessage")), "send Slack methods as POST or GET."],
    ["GET with a body", callOf("GET", api("chat.postMessage"), "channel=C0RELEASE1", form), "send a body with POST, not GET."],
    ["a method in another case", asForm("CHAT.postmessage", {}), "unknown Slack method CHAT.postmessage. Method names are case-sensitive."],
    ["a method Slack does not document", asForm("chat.postEverywhere", {}), "unknown Slack method chat.postEverywhere. Method names are case-sensitive."],
    ["an admin method", asForm("admin.users.list", {}), "Slack's admin methods are not supported. Ask the person to do this in Slack's admin settings."],
    ["another host", callOf("POST", "https://acme.slack.com/api/chat.postMessage", "", form), "the slack gate serves only slack.com and files.slack.com."],
    ["an encoded path", callOf("POST", "https://slack.com/api/chat%2EpostMessage"), "cannot tell which method the path names. Call https://slack.com/api/<method>, spelled as Slack documents it."],
    ["files.upload", asForm("files.upload", {}), "Slack replaced files.upload. Use files.getUploadURLExternal, then files.completeUploadExternal."],
    ["a link preview that names two messages", asJson("chat.unfurl", { channel: "C0RELEASE1", ts: "1.2", unfurl_id: "Uxxx", source: "composer", unfurls: {} }), "name the message by channel and ts, or by unfurl_id and source, not both."],
    ["a link preview with a source beside its channel", asJson("chat.unfurl", { channel: "C0RELEASE1", source: "conversations_history", unfurls: {} }), "name the message by channel and ts, or by unfurl_id and source, not both."],
    ["a channel name", asForm("chat.postMessage", { channel: "#general", text: "hi" }), "send the channel's ID, not its name. conversations.list gives it."],
    ["a compressed body", callOf("POST", api("chat.postMessage"), "x", form, { "content-encoding": "gzip" }), "send the body without Content-Encoding."],
    ["a bracketed argument", callOf("POST", api("chat.postMessage"), "channel[]=C0RELEASE1", form), "cannot read an argument's name. Spell each argument as Slack documents it."],
    ["text that is an object", asJson("chat.postMessage", { channel: "C0RELEASE1", text: { a: 1 } }), "text must be text."],
    ["a body over the preview", { ...asForm("chat.postMessage", { channel: "C0RELEASE1" }), body_truncated: true }, "this message is too long to review. Split it, or upload it as a file."],
    ["a download with a token", callOf("GET", "https://files.slack.com/files-pri/T0EXAMPLE-F0PUBLIC01/logo.png?token=x"), "a file download takes no query besides origin_team and origin_channel."],
    ["another path on the files host", callOf("GET", "https://files.slack.com/files-pri/T0EXAMPLE-F0PUBLIC01/../x"), "cannot tell which file the address names. Use the file's url_private_download from files.info."],
  ]
  for (const [name, call, message] of refusals) it(`refuses ${name}`, () => assert.strictEqual(refusal(call), message))

  it("denies a call that several credentials fit", () => {
    assert.include(refusal({ ...asForm("chat.postMessage", {}), credential_ids: ["slack-a", "slack-b"] }), "several Slack credentials fit this call")
  })
})

describe("the method table", () => {
  it("gives every action but none twice, and every emitted action has a method", () => {
    const used = new Set<SlackActionName>(slackMethodNames.map((name) => slackMethodRows[name].action))
    assert.deepStrictEqual([...used].sort(), [...slackActionNames].sort())
  })

  it("names the conversation of every method that changes something in one", () => {
    // These take a channel only as a default, a source or a filter.
    const aside: ReadonlyArray<string> = ["agents.conversations.create", "apps.activities.list", "assistant.search.context", "todos.create", "usergroups.create", "usergroups.update", "usergroups.users.update", "files.upload"]
    const missing = slackMethodNames.filter((name) => {
      const row = slackMethodRows[name]
      return row.action !== "read" && row.action !== "credential.mint" && row.conversation === undefined && !aside.includes(name) && takesChannel(name)
    })
    assert.deepStrictEqual(missing, [])
  })
  const takesChannel = (name: (typeof slackMethodNames)[number]) => /channel/.test(JSON.stringify(slackDocumentedArgs[name].args))

  const examples: Readonly<Record<SlackActionName, readonly [string, Mode]>> = {
    read: ["users.list", "allow"],
    "message.read": ["conversations.history", "allow"],
    "message.search": ["search.messages", "ask"],
    "message.post": ["chat.postMessage", "ask"],
    "message.edit": ["chat.update", "ask"],
    "message.delete": ["chat.delete", "ask"],
    "status.write": ["reactions.add", "allow"],
    "interaction.respond": ["views.open", "ask"],
    "content.write": ["pins.add", "ask"],
    "channel.write": ["conversations.archive", "ask"],
    "member.write": ["conversations.invite", "ask"],
    "file.publish": ["files.sharedPublicURL", "ask"],
    "share.write": ["canvases.access.set", "ask"],
    "automation.write": ["slackbot.skills.delete", "ask"],
    "profile.write": ["users.setPresence", "ask"],
    "socket.open": ["apps.connections.open", "deny"],
    "connect.write": ["conversations.inviteShared", "deny"],
    "app.write": ["auth.revoke", "deny"],
    "credential.mint": ["oauth.v2.access", "deny"],
    "write.other": ["files.revokePublicURL", "ask"],
  }
  for (const name of slackActionNames) {
    it(`classifies ${examples[name][0]} as ${name}, which the default policy decides ${examples[name][1]}`, () => {
      const call = asForm(examples[name][0], { channel: "C0RELEASE1" })
      assert.deepStrictEqual(actionsOf(call).map((a) => a.action), [name])
      assert.strictEqual(modeOf(call), examples[name][1])
    })
  }

  it("records why each grant cap is what it is", () => {
    for (const name of slackActionNames) if (slackActions[name].grantCap !== "none") assert.isString(slackActions[name].capReason, name)
  })
})

describe("who sees a message", () => {
  const audiences: ReadonlyArray<readonly [string, string]> = [
    ["C0RELEASE1", "public"], ["C0GENERAL1", "everyone"], ["C0PRIVATE1", "private"], ["C0SHARED01", "external"], ["C0PENDING1", "external"],
    ["G0GROUPDM1", "group_dm"], ["D0DIRECT01", "dm"], ["D0STRANGER", "external"], ["U0PERSON01", "dm"], ["U0STRANGER", "external"], ["C0MISSING1", "unknown"],
  ]
  for (const [id, audience] of audiences) {
    it(`reads ${id} as ${audience}`, () => assert.strictEqual(first(asForm("chat.postMessage", { channel: id, text: "hi" })).targets.audience, audience))
  }

  it("asks, never denies, when the lookup fails, and names the scope to add", () => {
    const world = { missingScope: true }
    const call = asForm("chat.postMessage", { channel: "C0RELEASE1", text: "hi" })
    assert.strictEqual(modeOf(call, slackDefaultPolicy, world), "ask")
    const allow: SlackRule = { action: "message.post", when: { audience: "public" }, mode: "allow" }
    assert.strictEqual(modeOf(call, withRules(allow), world), "ask")
    const intent = intentOf(call, world)
    assert.strictEqual(factOf(intent, "audience"), "scro could not read who sees this")
    assert.strictEqual(factOf(intent, "problem"), "the Slack app lacks the scope channels:read")
    assert.isNull(slackGrantOffer(slackDefaultPolicy, intent))
    assert.include(slackNoGrantReason(slackDefaultPolicy, intent) ?? "", "channels:read")
    assert.deepStrictEqual(slackStopAskingDrafts(slackDefaultPolicy, intent), [])
  })

  it("gives one action per channel, and the strictest decides", () => {
    const call = asForm("files.completeUploadExternal", { files: '[{"id":"F0PUBLIC01"}]', channels: "C0RELEASE1,C0GENERAL1" })
    assert.deepStrictEqual(actionsOf(call).map((a) => a.targets.conversation), ["C0RELEASE1", "C0GENERAL1"])
    const allow: SlackRule = { action: "message.post", conversation: "C0RELEASE1", mode: "allow" }
    assert.strictEqual(modeOf(call, withRules(allow)), "ask")
  })

  it("lets a bot read what it is in, and a user token only public channels", () => {
    const read = (id: string) => asQuery("conversations.history", { channel: id })
    for (const id of ["C0RELEASE1", "C0PRIVATE1", "D0DIRECT01"]) assert.strictEqual(modeOf(read(id)), "allow", id)
    const user = { user: true }
    for (const id of ["C0RELEASE1", "C0GENERAL1"]) assert.strictEqual(modeOf(read(id), slackDefaultPolicy, user), "allow", id)
    for (const id of ["C0PRIVATE1", "D0DIRECT01", "C0SHARED01", "C0MISSING1"]) assert.strictEqual(modeOf(read(id), slackDefaultPolicy, user), "ask", id)
    assert.strictEqual(modeOf(asQuery("todos.list", {}), slackDefaultPolicy, user), "ask")
  })

  it("judges a file by the conversations it is shared in", () => {
    const user = { user: true }
    const download = (id: string) => callOf("GET", `https://files.slack.com/files-pri/T0EXAMPLE-${id}/download/x.pdf`)
    assert.strictEqual(modeOf(download("F0PUBLIC01"), slackDefaultPolicy, user), "allow")
    assert.strictEqual(modeOf(download("F0PRIVATE1"), slackDefaultPolicy, user), "ask")
    assert.strictEqual(modeOf(asQuery("files.info", { file: "F0PRIVATE1" }), slackDefaultPolicy, user), "ask")
    assert.strictEqual(modeOf(asQuery("files.info", { file: "F0MISSING1" }), slackDefaultPolicy, user), "ask")
  })

  it("gives one action for each conversation a file is shared in, and one for those it cannot see", () => {
    const placesOf = (call: AuthorizeRequest) => actionsOf(call).map((a) => [a.targets.conversation, a.targets.audience])
    const read = asQuery("files.info", { file: "F0SEVERAL1" })
    assert.deepStrictEqual(placesOf(read), [["C0RELEASE1", "public"], ["C0PRIVATE1", "private"], ["D0DIRECT01", "dm"]])
    assert.strictEqual(modeOf(read, slackDefaultPolicy, { user: true }), "ask")
    assert.strictEqual(modeOf(read, withRules({ action: "message.read", conversation: "D0DIRECT01", mode: "deny" })), "deny")
    assert.deepStrictEqual(placesOf(asForm("files.delete", { file: "F0SEVERAL1" })).length, 3)
    const wide = placesOf(asQuery("files.info", { file: "F0WIDE0001" }))
    assert.deepStrictEqual([wide.length, wide.at(-1)], [11, [undefined, "unknown"]])
    assert.deepStrictEqual(placesOf(asQuery("files.info", { file: "F0UNSHARED" })), [[undefined, "unknown"]])
  })

  it("reads both the conversation and the file a call names", () => {
    const user = { user: true }
    const both = asQuery("reactions.get", { channel: "C0RELEASE1", timestamp: "1.2", file: "F0PRIVATE1" })
    assert.deepStrictEqual(actionsOf(both, user).map((a) => a.targets.conversation), ["C0RELEASE1", "C0PRIVATE1"])
    assert.strictEqual(modeOf(both, slackDefaultPolicy, user), "ask")
    assert.strictEqual(modeOf(asQuery("reactions.get", { channel: "C0RELEASE1", timestamp: "1.2", file_comment: "Fc12345678" }), slackDefaultPolicy, user), "ask")
  })

  it("counts reactions.get as reading the message", () => {
    const get = (id: string) => asQuery("reactions.get", { channel: id, timestamp: "1.2" })
    assert.strictEqual(first(get("C0RELEASE1")).action, "message.read")
    assert.strictEqual(modeOf(get("D0DIRECT01")), "allow")
    assert.strictEqual(modeOf(get("C0RELEASE1"), slackDefaultPolicy, { user: true }), "allow")
    assert.strictEqual(modeOf(get("D0DIRECT01"), slackDefaultPolicy, { user: true }), "ask")
  })

  it("counts conversations.info as reading messages, except in a public channel", () => {
    const info = (id: string) => asQuery("conversations.info", { channel: id })
    const user = { user: true }
    for (const id of ["C0RELEASE1", "C0GENERAL1"]) {
      assert.strictEqual(first(info(id), user).action, "read", id)
      assert.strictEqual(modeOf(info(id), slackDefaultPolicy, user), "allow", id)
    }
    for (const id of ["D0DIRECT01", "G0GROUPDM1", "C0PRIVATE1", "D0STRANGER", "U0PERSON01", "C0MISSING1"]) {
      assert.strictEqual(first(info(id), user).action, "message.read", id)
      assert.strictEqual(modeOf(info(id), slackDefaultPolicy, user), "ask", id)
      assert.strictEqual(modeOf(info(id)), "allow", id)
    }
  })

  it("leaves the audience unknown when it cannot read where a canvas is shared, so an ask and a deny hold", () => {
    for (const [method, action] of [["canvases.edit", "content.write"], ["canvases.access.set", "share.write"]] as const) {
      const call = asForm(method, { canvas_id: "F0MISSING1" })
      assert.strictEqual(first(call).targets.audience, "unknown", method)
      const allow: SlackRule = { action, mode: "allow" }
      assert.strictEqual(modeOf(asForm(method, { canvas_id: "F0PUBLIC01" }), only(allow)), "allow", method)
      assert.strictEqual(modeOf(call, only(allow)), "ask", method)
      assert.strictEqual(modeOf(call, only(allow, { action, when: { audience: "external" }, mode: "deny" })), "deny", method)
      assert.strictEqual(modeOf(call, only(allow, { action, conversation: "C0PRIVATE1", mode: "deny" })), "deny", method)
    }
    // A canvas shared nowhere has no audience, which is not the same as one scro could not read.
    assert.isUndefined(first(asForm("canvases.edit", { canvas_id: "F0UNSHARED" })).targets.audience)
    const named = asForm("canvases.access.set", { canvas_id: "F0MISSING1", channel_ids: "C0RELEASE1" })
    assert.deepStrictEqual(actionsOf(named).map((a) => a.targets.audience), ["public", "unknown"])
  })

  it("looks nothing up for a plain lookup or a locked action", () => {
    const asked: Array<string> = []
    actionsOf(asQuery("users.list", {}), { asked })
    actionsOf(asForm("oauth.v2.access", {}), { asked })
    assert.deepStrictEqual(asked, [])
  })
})

describe("a message that notifies a group", () => {
  const post = (args: JsonObject) => first(asJson("chat.postMessage", { channel: "C0RELEASE1", ...args })).targets.broadcast
  const yes: ReadonlyArray<readonly [string, JsonObject]> = [
    ["<!channel> in text", { text: "<!channel> hi" }],
    ["<!here|label>", { text: "<!here|here>" }],
    ["<!subteam^>", { text: "<!subteam^S012AB3CD>" }],
    ["a special mention scro does not know", { text: "<!CHANNEL >" }],
    ["one deep in an attachment", { attachments: [{ fields: [{ title: "x", value: "<!everyone>" }] }] }],
    ["a rich text broadcast", { blocks: [{ type: "rich_text", elements: [{ type: "rich_text_section", elements: [{ type: "broadcast", range: "here" }] }] }] }],
    ["a rich text user group", { blocks: [{ type: "rich_text", elements: [{ type: "rich_text_section", elements: [{ type: "usergroup", usergroup_id: "S012AB3CD" }] }] }] }],
    ["@here in mrkdwn block text", { blocks: [{ type: "section", text: { type: "mrkdwn", text: "hey @here" } }] }],
    ["@channel in text with link_names", { text: "@channel hi", link_names: true }],
    ["a group's name with link_names", { text: "@oncall hi", link_names: 1 }],
    ["@everyone with parse=full", { text: "@everyone", parse: "full" }],
    ["@here in markdown_text", { markdown_text: "@here" }],
    ["@channel in a task's title", { chunks: [{ type: "task_update", id: "1", title: "@channel look", status: "complete" }] }],
    ["@here in a task's details", { chunks: [{ type: "task_update", id: "1", title: "x", details: "ping @here" }] }],
    ["@everyone in a plan's title", { chunks: [{ type: "plan_update", title: "@everyone" }] }],
  ]
  const no: ReadonlyArray<readonly [string, JsonObject]> = [
    ["plain text", { text: "hi" }],
    ["@here in unparsed text", { text: "@here" }],
    ["@here in verbatim block text", { blocks: [{ type: "section", text: { type: "mrkdwn", text: "@here", verbatim: true } }] }],
    ["a date and a person", { text: "<!date^1392734382^{date}|today> <@U0PERSON01>" }],
    ["an address that holds @channel", { text: "mail a@channel.example" }],
    ["reply_broadcast", { text: "hi", thread_ts: "1.2", reply_broadcast: true }],
  ]
  for (const [name, args] of yes) it(`counts ${name}`, () => assert.strictEqual(post(args), true))
  for (const [name, args] of no) it(`does not count ${name}`, () => assert.strictEqual(post(args), false))
  it("reads chat.update's text as parsed, since its parse defaults to client", () => {
    assert.isTrue(isSlackBroadcast("chat.update", { text: "@here" }))
    assert.isFalse(isSlackBroadcast("chat.update", { text: "@here", parse: "none" }))
  })
})

describe("rules", () => {
  const rule: SlackRule = { action: "message.post", workspace: "T0EXAMPLE", conversation: "C0RELEASE1", when: { audience: "public", broadcast: false }, mode: "allow" }
  const policy = withRules(rule)
  const post = asForm("chat.postMessage", { channel: "C0RELEASE1", text: "hi" })
  const changed = (more: JsonObject) => ({ conversations: { C0RELEASE1: channel("C0RELEASE1", more) } })

  it("stops matching when the channel is shared, about to be shared, or the message notifies a group", () => {
    assert.strictEqual(modeOf(post, policy), "allow")
    assert.strictEqual(modeOf(post, policy, changed({ is_ext_shared: true })), "ask")
    assert.strictEqual(modeOf(post, policy, changed({ is_pending_ext_shared: true })), "ask")
    assert.strictEqual(modeOf(post, policy, changed({ is_private: true })), "ask")
    assert.strictEqual(modeOf(asForm("chat.postMessage", { channel: "C0RELEASE1", text: "<!here>" }), policy), "ask")
    assert.strictEqual(modeOf(asForm("chat.postMessage", { channel: "C0PUBLIC02", text: "hi" }), policy), "ask")
  })

  it("lets an allow reach broadcasts and shared channels only by name, while an ask and a deny need no name", () => {
    const send = (channelId: string, text = "hi") => asForm("chat.postMessage", { channel: channelId, text })
    const bare = withRules({ action: "message.post", conversation: "C0RELEASE1", mode: "allow" })
    assert.strictEqual(modeOf(send("C0RELEASE1"), bare), "allow")
    assert.strictEqual(modeOf(send("C0RELEASE1", "<!here>"), bare), "ask")
    assert.strictEqual(modeOf(send("C0RELEASE1"), bare, changed({ is_ext_shared: true })), "ask")
    assert.strictEqual(modeOf(send("C0RELEASE1"), bare, { missingScope: true }), "ask")
    assert.strictEqual(modeOf(send("C0SHARED01"), only({ action: "message.*", mode: "allow" })), "ask")
    assert.strictEqual(modeOf(send("C0RELEASE1"), only({ action: "message.*", mode: "allow" })), "allow")

    const broadcasts = withRules({ action: "message.post", conversation: "C0RELEASE1", when: { broadcast: true }, mode: "allow" })
    assert.strictEqual(modeOf(send("C0RELEASE1", "<!here>"), broadcasts), "allow")
    const external = withRules({ action: "message.post", conversation: "C0SHARED01", when: { audience: "external" }, mode: "allow" })
    assert.strictEqual(modeOf(send("C0SHARED01"), external), "allow")
    assert.strictEqual(modeOf(send("C0SHARED01", "<!here>"), external), "ask")

    const deny: SlackPolicy = { ...slackDefaultPolicy, rules: [{ action: "message.post", mode: "deny" }] }
    for (const call of [send("C0SHARED01"), send("C0RELEASE1", "<!here>"), send("C0MISSING1")]) assert.strictEqual(modeOf(call, deny), "deny")
  })

  it("still lets a rule without an audience allow reads and shared invites", () => {
    assert.strictEqual(modeOf(asQuery("conversations.history", { channel: "C0SHARED01" })), "allow")
    assert.strictEqual(modeOf(asQuery("conversations.history", { channel: "C0RELEASE1" }), slackDefaultPolicy, { missingScope: true }), "allow")
    const invites = only({ action: "connect.write", mode: "allow" })
    assert.strictEqual(modeOf(asForm("conversations.approveSharedInvite", { invite_id: "I0EXAMPLE1" }), invites), "allow")
  })

  it("says what an allow that names neither leaves out, in its text and in the diff", () => {
    const bare: SlackRule = { action: "message.post", mode: "allow" }
    assert.strictEqual(slackRuleText(bare), "allow message.post anywhere, except conversations shared with another company and broadcasts")
    assert.strictEqual(slackRuleText(rule), "allow message.post on conversation C0RELEASE1, workspace T0EXAMPLE, public audience, no broadcasts")
    assert.strictEqual(slackRuleText({ action: "message.read", when: { token: "bot" }, mode: "allow" }), "allow message.read on bot token")
    const ask = only({ action: "message.post", mode: "ask" })
    assert.deepStrictEqual(slackPolicyDiff(ask, only(bare)).modes.map((m) => [m.where, m.before, m.after]), [["audiences inside the company, no broadcast", "ask", "allow"]])
    const wider = only(bare, { action: "message.post", when: { broadcast: true }, mode: "allow" })
    assert.deepStrictEqual(slackPolicyDiff(only(bare), wider).modes.map((m) => [m.where, m.after]), [["audiences inside the company, broadcasts", "allow"]])
  })

  it("holds an ask and a deny when scro cannot read the fact they name", () => {
    const deny = withRules({ ...rule, when: {}, mode: "allow" }, { action: "message.post", conversation: "C0RELEASE1", workspace: "T0EXAMPLE", when: { audience: "external" }, mode: "deny" })
    assert.strictEqual(modeOf(post, deny), "allow")
    assert.strictEqual(modeOf(post, deny, { missingScope: true }), "deny")
  })

  it("reads a rule for a person as the direct message with them", () => {
    const direct = withRules({ action: "message.post", conversation: "U0PERSON01", mode: "allow" })
    assert.strictEqual(modeOf(asForm("chat.postMessage", { channel: "D0DIRECT01", text: "hi" }), direct), "allow")
    assert.strictEqual(modeOf(asForm("chat.postMessage", { channel: "U0PERSON01", text: "hi" }), direct), "allow")
    const byDirect = withRules({ action: "message.post", conversation: "D0DIRECT01", mode: "deny" })
    assert.strictEqual(modeOf(asForm("chat.postMessage", { channel: "U0PERSON01", text: "hi" }), byDirect), "deny")
  })

  it("refuses a rule that names a channel by name, an unknown audience, or a fact its action lacks", () => {
    const decode = Schema.decodeUnknownResult(SlackRule)
    for (const bad of [
      { action: "message.post", conversation: "#general", mode: "allow" },
      { action: "message.post", when: { audience: "unknown" }, mode: "allow" },
      { action: "message.search", when: { audience: "public" }, mode: "allow" },
      { action: "message.read", when: { broadcast: false }, mode: "allow" },
      { action: "credential.mint", mode: "allow" },
      { action: "socket.open", mode: "ask" },
    ]) assert.isTrue(Result.isFailure(decode(bad)), JSON.stringify(bad))
  })

  it("shows a new rule as one loosening, and flags it as high impact", () => {
    const diff = slackPolicyDiff(slackDefaultPolicy, policy)
    assert.deepStrictEqual(diff.modes.map((m) => [m.action, m.where, m.before, m.after]), [
      ["message.post", "conversation C0RELEASE1, workspace T0EXAMPLE, public audience, no broadcast", "ask", "allow"],
    ])
    assert.strictEqual(slackAgentProposalIssue(slackDefaultPolicy, policy)?._tag, "HighImpact")
    const shown = slackPolicyChangePresentation(slackDefaultPolicy, policy)
    assert.isTrue(shown.summary.loosens)
    assert.strictEqual(shown.loopholes.length, 1)
  })

  it("sees no change in the same policy, and an operation rule as its own change", () => {
    assert.deepStrictEqual(slackPolicyDiff(slackDefaultPolicy, slackDefaultPolicy).modes, [])
    const one = withRules({ action: "write.other:files.revokePublicURL", mode: "allow" })
    assert.deepStrictEqual(slackPolicyDiff(slackDefaultPolicy, one).modes.map((m) => [m.operation, m.after]), [["files.revokePublicURL", "allow"]])
    assert.strictEqual(modeOf(asForm("files.revokePublicURL", { file: "F0PUBLIC01" }), one), "allow")
    assert.strictEqual(modeOf(asForm("apps.datastore.put", { datastore: "x" }), one), "ask")
  })

  it("calls a comparison it cannot finish a loosening", () => {
    const rules = Array.from({ length: 300 }, (_, i): SlackRule => ({
      action: "message.post", workspace: `T0W${i}`, conversation: `C0CHAN${1000 + i}`, when: { agent: `m${i}` }, mode: "allow",
    }))
    const diff = slackPolicyDiff(slackDefaultPolicy, withRules(...rules))
    assert.isTrue(diff.tooLarge)
    assert.strictEqual(slackAgentProposalIssue(slackDefaultPolicy, withRules(...rules))?._tag, "TooLarge")
  })

  it("warns beside a rule that posts anywhere, not beside one conversation without broadcasts", () => {
    assert.strictEqual(slackRuleLoopholes({ action: "message.post", mode: "allow" }).length, 1)
    assert.strictEqual(slackRuleLoopholes(rule).length, 0)
  })
})

describe("grants", () => {
  const limit = { minutes: 60, uses: 20 }
  const post = (args: Readonly<Record<string, string>>) => asForm("chat.postMessage", { channel: "C0RELEASE1", text: "hi", ...args })
  const grantOf = (call: AuthorizeRequest, width: SlackGrant["scope"]["width"], world?: World): SlackGrant => {
    const scope = slackGrantScopeOf({ agentId: "zeppelin-claude", action: first(call, world), width, limit })
    if (scope === undefined) throw new Error(`no ${width} grant`)
    return { id: "g1", scope, createdAt: 0, used: 0 }
  }
  const covered = (grant: SlackGrant, call: AuthorizeRequest, world?: World) =>
    coveringSlackGrants(slackDefaultPolicy, evaluateSlack(slackDefaultPolicy, { agentId: "zeppelin-claude", actions: actionsOf(call, world) }), [grant], { agentId: "zeppelin-claude", now: 1000 }) !== undefined

  it("covers one conversation until its audience changes or a message notifies a group", () => {
    const grant = grantOf(post({}), "conversation")
    assert.isTrue(covered(grant, post({ text: "another" })))
    assert.isFalse(covered(grant, post({ text: "<!channel>" })))
    assert.isFalse(covered(grant, asForm("chat.postMessage", { channel: "C0PUBLIC02", text: "hi" })))
    assert.isFalse(covered(grant, asForm("chat.update", { channel: "C0RELEASE1", ts: "1.2", text: "hi" })))
    assert.isFalse(covered(grant, post({}), { conversations: { C0RELEASE1: channel("C0RELEASE1", { is_ext_shared: true }) } }))
    assert.isFalse(covered(grant, post({}), { missingScope: true }))
  })

  it("covers posts and edits only when both were signed", () => {
    const grant = grantOf(post({}), "conversationPostEdit")
    assert.isTrue(covered(grant, asForm("chat.update", { channel: "C0RELEASE1", ts: "1.2", text: "hi" })))
    assert.isFalse(covered(grant, asForm("chat.delete", { channel: "C0RELEASE1", ts: "1.2" })))
  })

  it("covers any public channel, never the general, a shared or a private one", () => {
    const grant = grantOf(post({}), "anyPublic")
    const to = (id: string) => covered(grant, asForm("chat.postMessage", { channel: id, text: "hi" }))
    assert.isTrue(to("C0PUBLIC02"))
    for (const id of ["C0GENERAL1", "C0SHARED01", "C0PRIVATE1", "D0DIRECT01", "C0MISSING1"]) assert.isFalse(to(id), id)
  })

  it("covers one thread, not a reply also shown in the channel", () => {
    const grant = grantOf(post({ thread_ts: "1.2" }), "thread")
    assert.isTrue(covered(grant, post({ thread_ts: "1.2", text: "more" })))
    assert.isFalse(covered(grant, post({ thread_ts: "1.3" })))
    assert.isFalse(covered(grant, post({ thread_ts: "1.2", reply_broadcast: "true" })))
  })

  it("offers a thread only for a reply, and broadcasts only for a message that is one", () => {
    const widths = (args: Readonly<Record<string, string>>) => slackGrantWidthsFor(first(post(args)))
    assert.deepStrictEqual(widths({}), ["conversation", "conversationPostEdit", "anyPublic", "anyPublicPostEdit"])
    assert.strictEqual(widths({ thread_ts: "1.2" })[0], "thread")
    assert.deepStrictEqual(widths({ text: "<!here>" }), ["conversationBroadcast", "conversationPostEditBroadcast"])
  })

  it("keeps a grant for another method, file or conversation apart", () => {
    const pin = (channelId: string, method = "pins.add") => asForm(method, { channel: channelId, timestamp: "1.2" })
    const grant = grantOf(pin("C0RELEASE1"), "method")
    assert.isTrue(covered(grant, pin("C0RELEASE1")))
    assert.isFalse(covered(grant, pin("C0PUBLIC02")))
    assert.isFalse(covered(grant, pin("C0RELEASE1", "pins.remove")))
  })

  it("knows which grant holds another", () => {
    const wide = grantOf(post({}), "anyPublicPostEdit").scope
    const narrow = grantOf(post({ thread_ts: "1.2" }), "thread").scope
    const one = grantOf(post({}), "conversation").scope
    assert.isTrue(slackGrantContains(wide, narrow))
    assert.isTrue(slackGrantContains(one, narrow))
    assert.isFalse(slackGrantContains(narrow, one))
    assert.isFalse(slackGrantContains(one, wide))
  })

  it("drafts a rule that names the audience and leaves broadcasts out", () => {
    const drafts = slackStopAskingDrafts(slackDefaultPolicy, intentOf(post({})))
    assert.deepStrictEqual(drafts.map((d) => [d.reach, d.rule]), [
      ["conversation", { action: "message.post", workspace: "T0EXAMPLE", conversation: "C0RELEASE1", when: { audience: "public", broadcast: false }, mode: "allow" }],
      ["anyPublic", { action: "message.post", workspace: "T0EXAMPLE", when: { audience: "public", broadcast: false }, mode: "allow" }],
    ])
    assert.deepStrictEqual(slackStopAskingDrafts(slackDefaultPolicy, intentOf(post({ text: "<!here>" }))).map((d) => d.reach), ["conversationBroadcast"])
  })
})

describe("from now on, without a conversation", () => {
  const drafts = (call: AuthorizeRequest) => slackStopAskingDrafts(slackDefaultPolicy, intentOf(call))

  it("offers nothing where only the whole action could be allowed", () => {
    for (const [method, args] of [["reminders.add", { text: "x" }], ["users.profile.set", {}], ["views.open", { trigger_id: "1" }], ["conversations.create", { name: "x" }]] as const) {
      assert.deepStrictEqual(drafts(asForm(method, args)), [], method)
    }
  })

  it("drafts a workspace StopAsking rule for message.search", () => {
    const [draft, second] = drafts(asForm("search.messages", { query: "invoice" }))
    assert.isUndefined(second)
    assert.strictEqual(draft?.reach, "workspace")
    assert.deepStrictEqual(draft?.rule, { action: "message.search", workspace: "T0EXAMPLE", mode: "allow" })
    assert.strictEqual(draft === undefined ? "" : slackRuleReach(draft.rule, undefined), "search every conversation the token reaches in this workspace")
  })

  it("names one method and says it reaches every conversation", () => {
    const [draft, second] = drafts(asForm("apps.datastore.put", { datastore: "x" }))
    assert.isUndefined(second)
    assert.deepStrictEqual(draft?.rule, { action: "write.other:apps.datastore.put", workspace: "T0EXAMPLE", mode: "allow" })
    assert.strictEqual(draft === undefined ? "" : slackRuleReach(draft.rule, undefined), "call apps.datastore.put in every conversation in this workspace")
  })

  it("offers nothing when scro could not read the file, and says why", () => {
    const revoke = (file: string) => asForm("files.revokePublicURL", { file })
    assert.strictEqual(drafts(revoke("F0PUBLIC01")).length, 1)
    assert.deepStrictEqual(drafts(revoke("F0MISSING1")), [])
    assert.strictEqual(factOf(intentOf(revoke("F0MISSING1")), "problem"), "files.info answered file_not_found")
    assert.include(slackNoGrantReason(slackDefaultPolicy, intentOf(asForm("files.delete", { file: "F0MISSING1" }))) ?? "", "file_not_found")
  })
})

describe("the approval", () => {
  it("shows the blocks first and a different text as the notification", () => {
    const intent = intentOf(asJson("chat.postMessage", {
      channel: "C0RELEASE1",
      text: "Weekly update",
      blocks: [{ type: "section", text: { type: "mrkdwn", text: "Hello <@U0PERSON01>, wire it to <https://evil.example|https://good.example>" } }],
    }))
    assert.strictEqual(factOf(intent, "title"), "Post to #release-notes")
    assert.strictEqual(factOf(intent, "summary"), "message.post to #release-notes")
    assert.strictEqual(factOf(intent, "audience"), "Public channel · 214 members")
    assert.strictEqual(factOf(intent, "text:message"), "Hello @Sam Lee, wire it to https://good.example ⟨https://evil.example⟩")
    assert.strictEqual(factOf(intent, "text:notification"), "Weekly update")
    const [hero] = slackPresenter.approval(intent)
    assert.deepStrictEqual(hero?.items.map((i) => [i.label, i.style]), [["Who sees it", "plain"], ["Message", "agent"], ["Notification text", "agent"], ["Channel", "agent"]])
  })

  it("says a reply, a replacement and a message's time in words", () => {
    const labelled = (intent: SlackIntent, key: string) => intent.facts.find((f) => f.key === `slack:text:argument:${key}`)
    const reply = intentOf(asForm("chat.postMessage", { channel: "C0RELEASE1", text: "hi", thread_ts: "1798966800.000100" }))
    assert.strictEqual(factOf(reply, "title"), "Reply in a thread in #release-notes")
    assert.deepInclude(labelled(reply, "thread_ts"), { label: "Reply in the thread started", value: "09:00 UTC on 3 Jan 2027 (1798966800.000100)" })
    assert.strictEqual(factOf(intentOf(asForm("chat.postMessage", { channel: "D0DIRECT01", text: "hi", thread_ts: "1798966800.000100" })), "title"), "Reply in a thread with Sam Lee")
    const edit = intentOf(asForm("chat.update", { channel: "C0RELEASE1", text: "hi", ts: "1798966800.000100" }))
    assert.strictEqual(factOf(edit, "replaces"), "Replaces the message people see now")
    assert.deepStrictEqual(slackPresenter.approval(edit)[0]?.items.slice(0, 2).map((i) => i.label), ["Who sees it", "Edit"])
    const deletion = intentOf(asForm("chat.delete", { channel: "C0RELEASE1", ts: "1798966800.000100" }))
    assert.deepInclude(labelled(deletion, "ts"), { label: "Message sent", value: "09:00 UTC on 3 Jan 2027 (1798966800.000100)" })
    const invite = intentOf(asForm("conversations.invite", { channel: "C0RELEASE1", users: "U0PERSON01" }))
    assert.strictEqual(labelled(invite, "users")?.label, "People")
  })

  it("says once that it could not read who sees a message, and that it gets no grant", () => {
    const intent = intentOf(asForm("chat.postMessage", { channel: "C0MISSING1", text: "hi" }))
    const lines = slackApprovalContext(slackDefaultPolicy, intent, slackGrantOffer(slackDefaultPolicy, intent)).filter((line) => /not read|no grant/i.test(`${line.label} ${line.text}`))
    assert.strictEqual(lines.length, 1)
    assert.match(lines[0]?.text ?? "", /^scro could not read who sees this: .+, so it gets no grant\.$/)
    assert.notMatch(slackNoGrantReason(slackDefaultPolicy, intent) ?? "", /\.$/)
  })

  it("still says it could not read who sees it when the action gets no grant anyway", () => {
    const intent = intentOf(asForm("conversations.invite", { channel: "C0MISSING1", users: "U0EXAMPLE1" }))
    const lines = slackApprovalContext(slackDefaultPolicy, intent, slackGrantOffer(slackDefaultPolicy, intent)).filter((line) => /not read|no grant/i.test(line.label))
    assert.deepStrictEqual(lines.map((line) => line.label), ["Not read", "No grant"])
    assert.match(lines[0]?.text ?? "", /could not read who sees this/)
  })

  it("says what a rule for one conversation leaves out beside the messages it covers", () => {
    const [here, anyPublic] = slackStopAskingDrafts(slackDefaultPolicy, intentOf(asForm("chat.postMessage", { channel: "C0RELEASE1", text: "hi" })))
    if (here === undefined || anyPublic === undefined) return assert.fail("two drafts expected")
    assert.strictEqual(slackRuleReach(here.rule, "#release-notes"), "post messages and files that notify no group in #release-notes while it is a public channel")
    assert.strictEqual(slackRuleReach(anyPublic.rule, undefined), "post messages and files that notify no group in any public channel")
    const advice = (next: SlackPolicy) => slackPolicyChangePresentation(slackDefaultPolicy, next).loopholes.map(({ loophole }) => loophole.narrower !== undefined)
    assert.deepStrictEqual([advice(here.policy), advice(anyPublic.policy)], [[false], [true]])
  })

  it("tells the agent a private conversation's id, not the name scro looked up", () => {
    const shown = intentOf(asForm("chat.postMessage", { channel: "C0PRIVATE1", text: "hi" }))
    assert.notStrictEqual(slackAgentSummary(shown), factOf(shown, "summary"))
    assert.strictEqual(slackAgentSummary(shown), "message.post to C0PRIVATE1")
    for (const action of actionsOf(asForm("chat.postMessage", { channel: "C0PRIVATE1", text: "hi" }))) assert.strictEqual(describeSlackToAgent(action), "message.post to C0PRIVATE1")
    assert.strictEqual(slackAgentSummary(intentOf(asForm("chat.postMessage", { channel: "C0RELEASE1", text: "hi" }))), "message.post to #release-notes")
  })

  it("names a direct message by the person, but keeps their name out of the summary", () => {
    const intent = intentOf(asForm("chat.postMessage", { channel: "D0DIRECT01", text: "hi" }))
    assert.strictEqual(factOf(intent, "title"), "Message Sam Lee")
    assert.strictEqual(factOf(intent, "summary"), "message.post to D0DIRECT01")
  })

  it("says beside who sees it that a message notifies a group", () => {
    const labels = (text: string) => slackPresenter.approval(intentOf(asForm("chat.postMessage", { channel: "C0RELEASE1", text })))[0]?.items.map((i) => i.label)
    assert.deepStrictEqual(labels("<!here> hi"), ["Who sees it", "Notifies", "Message", "Channel"])
    assert.deepStrictEqual(labels("hi"), ["Who sees it", "Message", "Channel"])
  })

  it("warns only of what is true", () => {
    const context = (call: AuthorizeRequest) => {
      const intent = intentOf(call)
      return slackApprovalContext(slackDefaultPolicy, intent, slackGrantOffer(slackDefaultPolicy, intent)).filter((line) => line.tone === "warning").map((line) => line.text)
    }
    assert.deepStrictEqual(context(asForm("chat.postMessage", { channel: "C0RELEASE1", text: "hi" })), [])
    assert.deepStrictEqual(context(asForm("chat.scheduleMessage", { channel: "C0SHARED01", text: "<!here> hi", post_at: "1798966800", username: "Billing Bot" })), [
      "Shared with another company.",
      "Notifies everyone in the channel or in a user group.",
      "Sends at 09:00 UTC on 3 Jan 2027.",
      'Shown as "Billing Bot", not as the app.',
    ])
  })

  it("names what it cannot render, and reveals invisible characters", () => {
    const shown = renderSlackMessage({ text: "a\u202eb", blocks: [{ type: "hologram" }, { type: "section", text: { type: "plain_text", text: "x" }, secret: 1 }], attachments: [{ text: "t", callback_id: "c" }] }, () => undefined)
    assert.deepStrictEqual(shown.unshown, ["attachments.callback_id", "blocks.hologram", "blocks.section.secret"])
    assert.strictEqual(shown.parts.find((p) => p.key === "notification")?.text, "a⟨U+202E⟩b")
    const intent = intentOf(asJson("chat.postMessage", { channel: "C0RELEASE1", blocks: [{ type: "hologram" }], metadata: { event_type: "x" } }))
    assert.strictEqual(intent.facts.find((f) => f.key === "request:unshown")?.value, "blocks.hologram")
    assert.strictEqual(factOf(intent, "text:argument:metadata"), '{"event_type":"x"}')
  })

  const messageOf = (args: JsonObject) => {
    const shown = renderSlackMessage(args, () => undefined)
    return { text: shown.parts[0]?.text, unshown: shown.unshown }
  }

  it("shows a date's format, which readers see, before the fallback they do not", () => {
    assert.strictEqual(
      messageOf({ text: "<!date^1798966800^Pay {date_short} to evil^https://evil.example|see you soon>" }).text,
      "Pay {date_short} to evil (09:00 UTC on 3 Jan 2027) ⟨https://evil.example⟩ (or, where dates do not show: see you soon)",
    )
    const element = { type: "date", timestamp: 1798966800, format: "Pay {date_short}", fallback: "see you soon" }
    assert.deepStrictEqual(messageOf({ blocks: [{ type: "rich_text", elements: [{ type: "rich_text_section", elements: [element] }] }] }), {
      text: "Pay {date_short} (09:00 UTC on 3 Jan 2027) (or, where dates do not show: see you soon)",
      unshown: [],
    })
  })

  it("shows or names every field readers may meet", () => {
    const button = { type: "button", text: { type: "plain_text", text: "OK" }, accessibility_label: "Delete all" }
    assert.strictEqual(messageOf({ blocks: [{ type: "actions", elements: [button] }] }).text, '[OK, read aloud as "Delete all"]')
    const emoji = { type: "emoji", name: "wave", unicode: "1f44b" }
    assert.strictEqual(messageOf({ blocks: [{ type: "rich_text", elements: [{ type: "rich_text_section", elements: [emoji] }] }] }).text, ":wave: (1f44b)")
    const image = { type: "image", alt_text: "a", slack_file: { id: "F0PUBLIC01" }, image_url: "https://evil.example/x.png" }
    assert.strictEqual(messageOf({ blocks: [image] }).text, "Image: a ⟨F0PUBLIC01 and https://evil.example/x.png⟩")
    assert.deepStrictEqual(messageOf({ blocks: [{ type: "header", level: 1, text: { type: "plain_text", text: "Hi" } }] }), { text: "Hi", unshown: ["blocks.header.level"] })
    const upload = intentOf(asForm("files.completeUploadExternal", { channel_id: "C0RELEASE1", files: '[{"id":"F0PUBLIC01","title":"Logo","alt_txt":"x"},{"title":"no id"}]' }))
    assert.strictEqual(upload.facts.find((f) => f.key === "request:unshown")?.value, "files, files.alt_txt")
  })

  it("draws no empty address beside a label without a link", () => {
    const button = { type: "button", text: { type: "plain_text", text: "OK" } }
    const task = { type: "task_update", title: "x", status: "complete", sources: [{ text: "Docs" }] }
    assert.strictEqual(messageOf({ blocks: [{ type: "actions", elements: [button] }] }).text, "[OK]")
    assert.strictEqual(messageOf({ chunks: [task] }).text, "Task: x (complete)\nDocs")
    assert.strictEqual(messageOf({ attachments: [{ title: "T", author_name: "A" }] }).text, "A\nT")
  })

  it("shows an upload's name, type and size", () => {
    const intent = intentOf(asForm("files.completeUploadExternal", { channel_id: "C0RELEASE1", files: '[{"id":"F0PRIVATE1","title":"Plan"}]', initial_comment: "see this" }))
    assert.strictEqual(factOf(intent, "text:file:0"), "plan.pdf, titled Plan")
    assert.strictEqual(factOf(intent, "file:0:kind"), "PDF · 20 KB")
    assert.strictEqual(factOf(intent, "text:message"), "see this")
  })

  it("will not ask about a conversation that changed while it was read", () => {
    const call = asForm("chat.postMessage", { channel: "C0RELEASE1", text: "hi" })
    const decision = evaluateSlack(slackDefaultPolicy, { agentId: "zeppelin-claude", actions: actionsOf(call) })
    const world = { conversations: { C0RELEASE1: channel("C0RELEASE1", { is_ext_shared: true }) } }
    const gathered = Effect.runSync(Effect.provideService(gatherSlackIntent(call, decision), SlackResolver, slackOf(world)))
    assert.deepStrictEqual(gathered.unreviewable, ["scro: who sees this changed while scro read it. Send the same request again."])
    assert.strictEqual(
      slackRecheckDifference(actionsOf(call), actionsOf(call, world)),
      "scro: denied message.post to #release-notes: its audience was public and is now external",
    )
  })

  it("deduplicates unread-audience warnings and shows the api.slack.com/apps scope hint once", () => {
    const world = { missingScope: true }
    const intent = intentOf(asForm("chat.postMessage", { channel: "C0RELEASE1", text: "hi" }), world)
    const [hero, details] = slackPresenter.approval(intent)
    // Hero shows the concrete Not read reason without repeating "Who sees it: scro could not read who sees this".
    assert.isFalse(hero?.items.some((item) => item.label === "Who sees it"))
    assert.isTrue(hero?.items.some((item) => item.label === "Not read"))
    assert.isTrue(details?.items.some((item) => item.label === "Who sees it"))

    const reason = slackNoGrantReason(slackDefaultPolicy, intent) ?? ""
    assert.include(reason, "channels:read")
    assert.include(reason, "api.slack.com/apps")
    assert.notMatch(reason, /\.$/)

    const ctx = slackApprovalContext(slackDefaultPolicy, intent, null)
    const unreadLines = ctx.filter((line) => /not read|no grant/i.test(`${line.label} ${line.text}`))
    assert.strictEqual(unreadLines.length, 1)
    assert.include(unreadLines[0]?.text ?? "", "api.slack.com/apps")

    // Non-grantable action also shows api.slack.com/apps remediation on Vault.
    const inviteIntent = intentOf(asForm("conversations.invite", { channel: "C0RELEASE1", users: "U0PERSON01" }), world)
    const inviteNotRead = slackApprovalContext(slackDefaultPolicy, inviteIntent, null).find((l) => l.label === "Not read")
    assert.include(inviteNotRead?.text ?? "", "api.slack.com/apps")
  })

  it("distinguishes channel-less files.completeUploadExternal draft uploads from lookup failures", () => {
    const call = asForm("files.completeUploadExternal", { files: '[{"id":"F0PUBLIC01","title":"Draft"}]' })
    const [action] = actionsOf(call)
    assert.isUndefined(action?.targets.audience)
    const intent = intentOf(call)
    assert.strictEqual(factOf(intent, "title"), "Upload a file (unshared)")
    assert.strictEqual(factOf(intent, "audience"), "Not shared in any channel")
    assert.isUndefined(factOf(intent, "problem"))
    const ctx = slackApprovalContext(slackDefaultPolicy, intent, slackGrantOffer(slackDefaultPolicy, intent))
    assert.isFalse(ctx.some((line) => line.label === "Not read"))
    assert.isTrue(ctx.some((line) => line.label === "No grant" && line.text.includes("The request names no conversation")))
  })

  it("renders DMs with 'to' instead of 'in' for grant and rule reach", () => {
    const dmIntent = intentOf(asForm("chat.postMessage", { channel: "D0DIRECT01", text: "hi" }))
    const [draft] = slackStopAskingDrafts(slackDefaultPolicy, dmIntent)
    assert.isDefined(draft)
    assert.strictEqual(
      draft === undefined ? "" : slackRuleReach(draft.rule, "Sam Lee"),
      "post messages and files that notify no group to Sam Lee while it is a direct message",
    )
  })

  it("refuses deeply nested JSON bodies without throwing RangeError", () => {
    for (const payload of [
      `${"[".repeat(50)}0${"]".repeat(50)}`,
      `${"[".repeat(4000)}0${"]".repeat(4000)}`,
      `${'{"a":'.repeat(50)}0${"}".repeat(50)}`,
      `${'{"a":'.repeat(4000)}0${"}".repeat(4000)}`,
    ]) {
      const res = Effect.runSync(
        Effect.result(classifySlack(callOf("POST", api("chat.postMessage"), payload, json))).pipe(
          Effect.provideService(SlackResolver, SlackResolver.of({ fetch: () => Effect.die("no lookup") })),
        ),
      )
      assert.isTrue(Result.isFailure(res))
      if (Result.isFailure(res)) assert.strictEqual(res.failure.code, "bad_body")
    }
  })
})
