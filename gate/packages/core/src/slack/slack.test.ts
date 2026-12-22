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
  evaluateSlack,
  gatherSlackIntent,
  isSlackBroadcast,
  renderSlackMessage,
  slackActionNames,
  type SlackActionName,
  slackActions,
  slackAgentProposalIssue,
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
  slackOpensWithGrant,
  slackPolicyChangePresentation,
  SlackPolicy,
  slackPolicyDiff,
  slackPresenter,
  slackRecheckDifference,
  SlackResolver,
  SlackRule,
  slackRuleLoopholes,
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
  F0PUBLIC01: { id: "F0PUBLIC01", name: "logo.png", pretty_type: "PNG", size: 900, channels: ["C0RELEASE1"], groups: ["C0PRIVATE1"], ims: [] },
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
    ["a repeated key in form-encoded blocks", asForm("chat.postMessage", { channel: "C0RELEASE1", blocks: '[{"type":"divider","type":"header"}]' }), "blocks is not valid JSON, or repeats a key"],
    ["JSON on a form-only method", callOf("POST", api("conversations.info"), "{}", json), "Slack ignores JSON on conversations.info. Send it as application/x-www-form-urlencoded."],
    ["a mixed-case Content-Type", callOf("POST", api("chat.postMessage"), "{}", "Application/JSON"), "send the body as application/json or application/x-www-form-urlencoded, in lower case."],
    ["text/plain", callOf("POST", api("chat.postMessage"), "channel=C0RELEASE1", "text/plain"), "send the body as application/json or application/x-www-form-urlencoded, in lower case."],
    ["multipart", callOf("POST", api("chat.postMessage"), "--x--", "multipart/form-data; boundary=x"), "send the body as application/json or application/x-www-form-urlencoded, in lower case."],
    ["PUT", callOf("PUT", api("chat.postMessage"), "channel=C0RELEASE1", form), "send Slack methods as POST or GET."],
    ["DELETE", callOf("DELETE", api("chat.postMessage")), "send Slack methods as POST or GET."],
    ["GET with a body", callOf("GET", api("chat.postMessage"), "channel=C0RELEASE1", form), "send a body with POST, not GET."],
    ["a method in another case", asForm("CHAT.postmessage", {}), "scro does not know the Slack method CHAT.postmessage. Method names are case-sensitive."],
    ["a method Slack does not document", asForm("chat.postEverywhere", {}), "scro does not know the Slack method chat.postEverywhere. Method names are case-sensitive."],
    ["an admin method", asForm("admin.users.list", {}), "scro does not support Slack's admin methods."],
    ["another host", callOf("POST", "https://acme.slack.com/api/chat.postMessage", "", form), "the slack gate serves only slack.com and files.slack.com."],
    ["an encoded path", callOf("POST", "https://slack.com/api/chat%2EpostMessage"), "cannot tell which method the path names. Call https://slack.com/api/<method>, spelled as Slack documents it."],
    ["files.upload", asForm("files.upload", {}), "Slack replaced files.upload. Use files.getUploadURLExternal, then files.completeUploadExternal."],
    ["a channel name", asForm("chat.postMessage", { channel: "#general", text: "hi" }), "send the channel's ID, not its name. conversations.list gives it."],
    ["a compressed body", callOf("POST", api("chat.postMessage"), "x", form, { "content-encoding": "gzip" }), "send the body without Content-Encoding."],
    ["a bracketed argument", callOf("POST", api("chat.postMessage"), "channel[]=C0RELEASE1", form), "cannot read an argument's name. Spell each argument as Slack documents it."],
    ["text that is an object", asJson("chat.postMessage", { channel: "C0RELEASE1", text: { a: 1 } }), "text must be text"],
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

  it("looks nothing up for a plain lookup or a locked action", () => {
    const asked: Array<string> = []
    actionsOf(asQuery("conversations.info", { channel: "C0RELEASE1" }), { asked })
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

  it("opens with a grant only inside the company and without a broadcast", () => {
    const opens = (args: Readonly<Record<string, string>>) => slackOpensWithGrant(intentOf(post(args)))
    assert.isTrue(opens({}))
    assert.isTrue(opens({ channel: "D0DIRECT01" }))
    for (const args of [{ channel: "C0SHARED01" }, { channel: "C0GENERAL1" }, { channel: "C0MISSING1" }, { text: "<!here>" }]) assert.isFalse(opens(args), JSON.stringify(args))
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
})
