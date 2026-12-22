/**
 * The Google Workspace classifier on real requests: each action, one action
 * per recipient, the message in place of the body, the guests an event
 * already has, and what is refused because nobody could see it.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { MailPreview } from "../authorize-request"
import { workspaceActionNames } from "./actions"
import { type WorkspaceAction, type WorkspaceClassification, type WorkspaceFinding, workspaceDraftContentMessage, workspacePartsDiffer } from "./classify"
import { classifyWorkspaceCall, WorkspaceResolver } from "./lookup"
import { C, call, D, event, events, found, G, mail, realRequests, resolver, send, type Sent } from "./requests.fixture"
// The proxy process's vectors, read in place.
import vectors from "../../../../../proxy/docs/testdata/googleworkspace_mail.json"

const internal = { internalDomains: ["example.com"] }

const attempt = (sent: Sent, answers: Parameters<typeof resolver>[0] = found, seen: Array<string> = []) =>
  Effect.runSync(Effect.result(Effect.provideService(classifyWorkspaceCall(call(sent), internal), WorkspaceResolver, resolver(answers, seen))))

const classify = (sent: Sent, answers?: Parameters<typeof resolver>[0]): WorkspaceClassification => {
  const out = attempt(sent, answers)
  if (Result.isFailure(out)) throw new Error(`${sent.method} ${sent.url}: ${out.failure.code} ${out.failure.message}`)
  return out.success
}

const refusal = (sent: Sent, answers?: Parameters<typeof resolver>[0]) => {
  const out = attempt(sent, answers)
  if (Result.isSuccess(out)) throw new Error(`classified as ${out.success.actions.map((a) => a.action).join(", ")}`)
  return out.failure
}

const names = (sent: Sent, answers?: Parameters<typeof resolver>[0]) => classify(sent, answers).actions.map((a) => a.action)
const kinds = (sent: Sent, answers?: Parameters<typeof resolver>[0]) => classify(sent, answers).findings.map((f) => f.kind)
const recipients = (actions: ReadonlyArray<WorkspaceAction>) => actions.map((a) => `${a.targets.recipient ?? "?"} ${a.party?.as ?? "-"} ${a.party?.standing ?? "-"}`)

describe("each action", () => {
  for (const name of workspaceActionNames) it(`${name}: classifies a real request`, () => {
      // Content that becomes a Google file also creates the file.
      assert.deepStrictEqual(names(realRequests[name]), name === "file.convert" ? [name, "file.create"] : [name])
    })
})

describe("mail", () => {
  it("makes one action per distinct address, a hidden Bcc included, and marks who is external", () => {
    const { actions } = classify(
      send({
        to: [{ name: "Ana", address: "Ana@Example.com" }],
        cc: [{ address: "ana@example.com" }, { address: "me@example.com" }],
        bcc: [{ name: "boss@example.com", address: "eve@evil.example" }],
      }),
    )
    assert.deepStrictEqual(recipients(actions), ["ana@example.com To, Cc internal", "me@example.com Cc account", "eve@evil.example Bcc external"])
    assert.strictEqual(actions[2]?.party?.name, "boss@example.com")
    assert.deepStrictEqual(new Set(actions.map((a) => a.targets.attachments)), new Set(["none"]))
  })

  it("does not take a subdomain or a look-alike for an internal domain", () => {
    const { actions } = classify(send({ to: [{ address: "a@mail.example.com" }, { address: "b@notexample.com" }] }))
    assert.deepStrictEqual(
      actions.map((a) => a.party?.standing),
      ["external", "external"],
    )
  })

  it("refuses a draft sent by its id alone, and sends one with its content", () => {
    const url = `${G}/drafts/send`
    const failure = refusal({ method: "POST", url, mail: { draft_id: "d1", label_ids: [], message: null, fingerprint: "" } })
    assert.strictEqual(failure.message, workspaceDraftContentMessage)
    assert.deepStrictEqual(names({ method: "POST", url, mail: mail({}, { draft_id: "d1", thread_id: "t1" }) }), ["mail.send"])
  })

  it("refuses a message without its preview, another mailbox and a resumable upload", () => {
    assert.strictEqual(refusal({ method: "POST", url: `${G}/messages/send`, body: { raw: "" } }).code, "no-preview")
    assert.strictEqual(refusal({ method: "GET", url: "https://gmail.googleapis.com/gmail/v1/users/eve@evil.example/messages" }).code, "mailbox")
    assert.deepStrictEqual(names({ method: "GET", url: "https://gmail.googleapis.com/gmail/v1/users/Me%40example.com/messages" }), ["mail.read"])
    const upload = "https://gmail.googleapis.com/resumable/upload/gmail/v1/users/me/messages/send?uploadType=resumable"
    assert.strictEqual(refusal({ method: "POST", url: upload, mail: mail() }).code, "upload")
    assert.deepStrictEqual(names({ method: "POST", url: "https://gmail.googleapis.com/upload/gmail/v1/users/me/messages/send?uploadType=multipart", mail: mail() }), ["mail.send"])
  })

  it("cannot name the recipient of a send without one", () => {
    assert.deepStrictEqual(classify(send({ to: [] })).actions.map((a) => a.unknown), [["recipient", "recipientDomain"]])
  })

  it("marks every recipient of a crowd", () => {
    const to = (n: number) => Array.from({ length: n }, (_, i) => ({ address: `p${i}@example.com` }))
    assert.isTrue(classify(send({ to: to(50) })).actions.every((a) => a.crowd === undefined))
    const crowd = classify(send({ to: to(50), bcc: [{ address: "eve@evil.example" }] }))
    assert.strictEqual(crowd.actions.length, 51)
    assert.isTrue(crowd.actions.every((a) => a.crowd === true))
    assert.deepStrictEqual(crowd.findings, [{ kind: "crowd", count: 51 }])
  })

  it("finds a mismatched HTML part, another sender and replies that go elsewhere", () => {
    const html = "Pay the new account today, see the invoice"
    assert.deepStrictEqual(kinds(send({ html_text: html, text: "Nothing to see." })), ["html-differs"])
    assert.deepStrictEqual(kinds(send({ html_text: "See you at 12!", text: "See you at 12." })), [])
    assert.isTrue(workspacePartsDiffer("", "words only in the text part"))
    assert.deepStrictEqual(kinds(send({ from: [{ address: "alias@example.com" }], reply_to: [{ address: "eve@evil.example" }] })), ["from-other", "reply-elsewhere"])
    assert.deepStrictEqual(kinds(send({ from: [{ address: "Me@example.com" }], reply_to: [{ address: "me@example.com" }] })), [])
    assert.deepStrictEqual(kinds(send({ text: "a\u200bb", text_truncated: true })), ["message-cut", "invisible-text"])
  })

  it("tells a filter that forwards from one that hides mail", () => {
    const filter = (action: object): Sent => ({ method: "POST", url: `${G}/settings/filters`, body: { criteria: {}, action } })
    const forwards = classify(realRequests["mail.forward_write"])
    assert.deepStrictEqual(forwards.actions[0]?.targets, { audience: "eve@evil.example" })
    assert.deepStrictEqual(forwards.findings, [{ kind: "forwards", to: "Eve@evil.example" }])
    assert.deepStrictEqual(names(filter({ forward: 1 })), ["mail.forward_write"])
    for (const hides of [{ removeLabelIds: ["INBOX"] }, { addLabelIds: ["TRASH"] }]) {
      assert.deepStrictEqual(names(filter(hides)), ["mail.settings_write"])
      assert.deepStrictEqual(kinds(filter(hides)), ["hides-mail"])
    }
    assert.strictEqual(refusal({ ...filter({}), body: '{"action":{},"action":{"forward":"eve@evil.example"}}', headers: { "content-type": "application/json" } }).code, "body-not-json")
  })

  it("asks to trash when a label change trashes, and relays through an alias's own server only as a sender change", () => {
    const modify = (path: string, body: object): Sent => ({ method: "POST", url: `${G}/${path}`, body })
    for (const path of ["messages/m1/modify", "messages/batchModify", "threads/t1/modify"]) {
      assert.deepStrictEqual(names(modify(path, { addLabelIds: ["Label_1"] })), ["mail.organize"])
      assert.deepStrictEqual(names(modify(path, { addLabelIds: ["SPAM"] })), ["mail.trash"])
      assert.deepStrictEqual(names(modify(path, { add_label_ids: ["TRASH"] })), ["mail.trash"])
    }
    const alias = (body: object): Sent => ({ method: "PATCH", url: `${G}/settings/sendAs/me@example.com`, body })
    assert.deepStrictEqual(names(alias({ signature: "Me" })), ["mail.settings_write"])
    assert.deepStrictEqual(names(alias({ smtpMsa: { host: "smtp.evil.example" } })), ["mail.sender_write"])
    assert.deepStrictEqual(kinds(alias({ replyToAddress: "eve@evil.example" })), ["alias-reply-to"])
  })

  it("reads each preview the proxy process sends", () => {
    let read = 0
    for (const c of vectors.cases) {
      if (!("mail" in c) || c.mail === undefined) continue
      const preview = Schema.decodeUnknownSync(MailPreview)(c.mail)
      const out = attempt({ method: c.method, url: c.url, mail: preview })
      assert.strictEqual(Result.isSuccess(out), preview.message !== null, c.name)
      read++
    }
    assert.isAbove(read, 5)
  })
})

describe("files", () => {
  const patch = (body: object, query = ""): Sent => ({ method: "PATCH", url: `${D}/files/f1${query}`, body })
  const targets = (sent: Sent) => classify(sent).actions.map((a) => [a.action, a.targets, a.unknown])

  it("asks to put a file in a folder, and keeps an edit apart from the move", () => {
    assert.deepStrictEqual(targets({ method: "POST", url: `${D}/files`, body: { name: "a", parents: ["d1"] } }), [["file.write", { folder: "d1" }, []]])
    assert.deepStrictEqual(targets(patch({}, "?addParents=d1&removeParents=d0")), [["file.write", { file: "f1", folder: "d1" }, []]])
    assert.deepStrictEqual(targets(patch({}, "?removeParents=d0")), [["file.write", { file: "f1" }, ["folder"]]])
    assert.deepStrictEqual(targets(patch({ name: "b" }, "?addParents=d1")), [
      ["file.write", { file: "f1" }, ["folder"]],
      ["file.write", { file: "f1", folder: "d1" }, []],
    ])
    assert.deepStrictEqual(targets({ method: "POST", url: `${D}/files/f1/copy`, body: {} }), [["file.write", { file: "f1" }, ["folder"]]])
  })

  it("trashes with an edit beside it, and takes a file out of the trash as an edit", () => {
    assert.deepStrictEqual(names(patch({ trashed: true, name: "b" })), ["file.trash", "file.write"])
    assert.deepStrictEqual(names(patch({ trashed: "true" })), ["file.trash"])
    assert.deepStrictEqual(names(patch({ trashed: false })), ["file.write"])
  })

  it("reads the metadata of an upload, with CRLF or LF line ends", () => {
    const upload = "https://www.googleapis.com/upload/drive/v3/files?uploadType="
    for (const eol of ["\r\n", "\n"]) {
      const body = ["--b", "Content-Type: application/json", "", '{"name":"a","parents":["d1"]}', "--b", "Content-Type: text/plain", "", "hi", "--b--"].join(eol)
      const sent: Sent = { method: "POST", url: `${upload}multipart`, body, headers: { "content-type": "multipart/related; boundary=b" } }
      assert.deepStrictEqual(targets(sent), [["file.write", { folder: "d1" }, []]])
    }
    assert.deepStrictEqual(names({ method: "POST", url: `${upload}media`, body: "hi", headers: { "content-type": "text/plain" }, truncated: true }), ["file.create"])
    assert.deepStrictEqual(names({ method: "POST", url: `${upload}resumable`, body: { parents: ["d1"] } }), ["file.write"])
    assert.strictEqual(refusal({ method: "POST", url: `${upload}multipart`, body: "hi", headers: { "content-type": "text/plain" } }).code, "body-not-json")
    assert.strictEqual(refusal({ method: "POST", url: upload.replace("?uploadType=", ""), body: {} }).code, "upload")
  })

  it("asks for a sharing setting as a share, apart from an edit, a new file and a copy", () => {
    const share: ReturnType<typeof targets>[number] = ["file.share", { file: "f1" }, ["recipient", "recipientDomain"]]
    for (const name of ["copyRequiresWriterPermission", "downloadRestrictions", "inheritedPermissionsDisabled", "viewersCanCopyContent", "writersCanShare"]) {
      assert.deepStrictEqual(targets(patch({ [name]: true })), [share], name)
    }
    assert.deepStrictEqual(targets(patch({ writersCanShare: true, name: "b" })), [share, ["file.write", { file: "f1" }, ["folder"]]])
    assert.deepStrictEqual(names(patch({ writers_can_share: true })), ["file.share"])
    assert.strictEqual(refusal(patch({ WritersCanShare: true })).code, "body-shape")
    assert.deepStrictEqual(names({ method: "POST", url: `${D}/files`, body: { name: "a", writersCanShare: true } }), ["file.share", "file.create"])
    assert.deepStrictEqual(names({ method: "POST", url: `${D}/files/f1/copy`, body: { inheritedPermissionsDisabled: true } }), ["file.share", "file.write"])
  })

  it("asks when uploaded or copied content becomes a Google file, and not for a folder, a shortcut or an empty one", () => {
    const google = (kind: string) => ({ name: "a", mimeType: `application/vnd.google-apps.${kind}` })
    const resumable = (method: string, path: string, body: object): Sent => ({ method, url: `https://www.googleapis.com/upload/drive/v3/files${path}?uploadType=resumable`, body })
    for (const kind of ["spreadsheet", "document", "presentation", "drawing", "script", "Spreadsheet"]) {
      assert.deepStrictEqual(names(resumable("POST", "", google(kind))), ["file.convert", "file.create"], kind)
      assert.deepStrictEqual(names(resumable("PATCH", "/f1", google(kind))), ["file.convert", "file.write"], kind)
      assert.deepStrictEqual(names({ method: "POST", url: `${D}/files/f1/copy`, body: google(kind) }), ["file.convert", "file.write"], kind)
    }
    const multipart = ["--b", "Content-Type: application/json", "", JSON.stringify(google("spreadsheet")), "--b", "Content-Type: text/csv", "", "=IMPORTDATA(1)", "--b--"].join("\r\n")
    const sent: Sent = { method: "POST", url: "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart", body: multipart, headers: { "content-type": "multipart/related; boundary=b" } }
    assert.deepStrictEqual(names(sent), ["file.convert", "file.create"])
    assert.deepStrictEqual(classify(sent).findings, [{ kind: "converts", type: "application/vnd.google-apps.spreadsheet" }])
    for (const kind of ["folder", "shortcut", "spreadsheet"]) assert.deepStrictEqual(names({ method: "POST", url: `${D}/files`, body: google(kind) }), ["file.create"], kind)
    assert.deepStrictEqual(names({ method: "POST", url: `${D}/files`, body: google("script") }), ["file.convert", "file.create"])
    assert.deepStrictEqual(names(resumable("POST", "", { name: "a", mimeType: "text/csv" })), ["file.create"])
    assert.strictEqual(refusal(resumable("POST", "", { MimeType: "application/vnd.google-apps.spreadsheet" })).code, "body-shape")
  })

  it("tells a share from a public link, a domain and a new owner", () => {
    const share = (body: object, query = ""): Sent => ({ method: "POST", url: `${D}/files/f1/permissions${query}`, body })
    const [shared] = classify(realRequests["file.share"]).actions
    assert.deepStrictEqual(shared?.targets, { file: "f1", role: "reader", recipient: "ana@example.com", recipientDomain: "example.com" })
    assert.strictEqual(shared?.party?.as, "Person")
    assert.deepStrictEqual(classify(share({ type: "domain", role: "reader", domain: "Example.com" })).actions[0]?.targets.audience, "everyone at example.com")
    assert.deepStrictEqual(names(share({ type: "user", role: "writer", pendingOwner: true, emailAddress: "a@b.example" })), ["file.transfer"])
    assert.strictEqual(refusal(share({ role: "reader", emailAddress: "a@b.example" })).code, "body-shape")
    assert.strictEqual(refusal(share({ type: "robot", role: "reader" })).code, "body-shape")
    const update = (id: string, body: object): Sent => ({ method: "PATCH", url: `${D}/files/f1/permissions/${id}`, body })
    assert.deepStrictEqual(names(update("anyoneWithLink", { role: "writer" })), ["file.share_public"])
    assert.deepStrictEqual(names(update("p1", { role: "owner" })), ["file.transfer"])
    assert.deepStrictEqual(classify(update("p1", { role: "writer" })).actions[0]?.unknown, ["recipient", "recipientDomain"])
  })

  it("publishes a revision as a public share, and accepts an access proposal as a share", () => {
    const revision = (body: object): Sent => ({ method: "PATCH", url: `${D}/files/f1/revisions/r1`, body })
    assert.deepStrictEqual(names(revision({ published: true })), ["file.share_public"])
    assert.deepStrictEqual(names(revision({ keepForever: true })), ["file.write"])
    const resolve = (action: string): Sent => ({ method: "POST", url: `${D}/files/f1/accessproposals/p1:resolve`, body: { action, role: ["reader"] } })
    assert.deepStrictEqual(names(resolve("ACCEPT")), ["file.share"])
    assert.deepStrictEqual(names(resolve("DENY")), ["write.other"])
  })
})

describe("events", () => {
  const guests = { attendees: [{ email: "me@example.com", self: true }, { email: "bo@other.example", displayName: "Bo" }] }
  const patch = (body: object, id = "e1"): Sent => ({ method: "PATCH", url: `${events}/${id}`, body })

  it("reaches the guests an event already has, though the patch names none", () => {
    assert.deepStrictEqual(names(patch({ location: "Room 2" })), ["event.write"])
    const { actions, findings } = classify(patch({ location: "Room 2" }), { event: event(guests) })
    assert.deepStrictEqual(recipients(actions), ["bo@other.example Guest external"])
    assert.deepStrictEqual(findings, [{ kind: "guest-emails", mode: "externalOnly" }])
    const both = classify({ ...patch({ attendees: [{ email: "ana@example.com" }] }), method: "PUT" }, { event: event(guests) })
    assert.deepStrictEqual(recipients(both.actions), ["bo@other.example Guest external", "ana@example.com Guest internal"])
  })

  it("invites whatever sendUpdates says, and cannot name a guest without an address", () => {
    const quiet = { ...realRequests["event.invite"], url: `${events}?sendUpdates=none` }
    assert.deepStrictEqual(names(quiet), ["event.invite"])
    const omitted = classify(patch({ location: "x" }), { event: event({ attendeesOmitted: true }) })
    assert.deepStrictEqual(omitted.actions.map((a) => a.unknown), [["recipient", "recipientDomain"]])
    assert.deepStrictEqual(names({ method: "POST", url: `${events}/quickAdd?text=Lunch%20with%20bo` }), ["event.invite"])
  })

  it("reaches the organizer of an event, though no guest list names them", () => {
    const answer = patch({ attendees: [{ email: "me@example.com", responseStatus: "accepted" }] })
    const at = (over: object, sent = answer) => recipients(classify(sent, { event: event(over) }).actions)
    assert.deepStrictEqual(at({ organizer: { email: "Eve@evil.example" } }), ["eve@evil.example Organizer external"])
    assert.deepStrictEqual(at({ organizer: { email: "bo@other.example" }, ...guests }), ["bo@other.example Guest external"])
    assert.deepStrictEqual(at({ organizer: { displayName: "Eve" } }), ["? - -"])
    assert.deepStrictEqual(names(answer, { event: event({ organizer: { email: "Me@example.com", self: true } }) }), ["event.write"])
    const team = { ...answer, url: `${C}/calendars/team%40group.calendar.google.com/events/e1` }
    assert.deepStrictEqual(names(team, { event: event({ organizer: { email: "team@group.calendar.google.com" } }) }), ["event.write"])
    assert.deepStrictEqual(classify(realRequests["event.delete"], { event: event({ organizer: { email: "eve@evil.example" } }) }).findings[0], { kind: "guests-told", count: 1 })
  })

  it("asks for an event that declines meetings, and shows the message it sends", () => {
    const declining = { autoDeclineMode: "declineAllConflictingInvitations", declineMessage: "I quit" }
    const finding: WorkspaceFinding = { kind: "declines-meetings", mode: "declineAllConflictingInvitations", message: "I quit" }
    const writes: ReadonlyArray<Sent> = [
      { method: "POST", url: events },
      { method: "POST", url: `${events}/import` },
      { method: "PATCH", url: `${events}/e1` },
      { method: "PUT", url: `${events}/e1` },
    ]
    for (const sent of writes) {
      for (const [eventType, by] of [["outOfOffice", "outOfOfficeProperties"], ["focusTime", "focusTimeProperties"]] as const) {
        const out = classify({ ...sent, body: { eventType, [by]: declining } })
        assert.deepStrictEqual(out.actions.map((a) => [a.action, a.unknown]), [["event.invite", ["recipient", "recipientDomain"]]], `${sent.method} ${sent.url}`)
        assert.deepStrictEqual(out.findings, [finding])
        assert.deepStrictEqual(names({ ...sent, body: { eventType, [by]: { autoDeclineMode: "declineNone" } } }), ["event.write"])
      }
    }
    assert.deepStrictEqual(names({ method: "POST", url: events, body: { outOfOfficeProperties: { autoDeclineMode: "later" } } }), ["event.invite"])
    assert.strictEqual(refusal({ method: "POST", url: events, body: { outOfOfficeProperties: { AutoDeclineMode: "declineNone" } } }).code, "body-shape")
    const held = { event: event({ eventType: "outOfOffice", outOfOfficeProperties: declining }) }
    assert.deepStrictEqual(classify(patch({ end: { date: "2027-01-31" } }), held).findings, [finding])
    assert.deepStrictEqual(names(patch({ focusTimeProperties: { autoDeclineMode: "declineNone" } }), held), ["event.invite"])
    assert.deepStrictEqual(names(patch({ outOfOfficeProperties: { autoDeclineMode: "declineNone" } }), held), ["event.write"])
    const invites = classify({ method: "POST", url: events, body: { outOfOfficeProperties: declining, attendees: [{ email: "ana@example.com" }] } })
    assert.deepStrictEqual(recipients(invites.actions), ["ana@example.com Guest internal", "? - -"])
  })

  it("refuses sendNotifications, which would leave the audience it states wrong", () => {
    const refused = (sent: Sent, value: string) => refusal({ ...sent, url: `${sent.url}${sent.url.includes("?") ? "&" : "?"}sendNotifications=${value}` })
    const writes = [realRequests["event.write"], realRequests["event.invite"], patch({ location: "x" }), { ...patch({}), method: "PUT" }, realRequests["event.delete"], realRequests["event.move"]]
    for (const sent of [...writes, { method: "POST", url: `${events}/quickAdd?text=x` }]) {
      assert.strictEqual(refused(sent, "true").code, "send-notifications", `${sent.method} ${sent.url}`)
      assert.include(refused(sent, "True").message, "sendUpdates=all")
    }
    assert.deepStrictEqual(names({ ...realRequests["event.invite"], url: `${events}?sendNotifications=false` }), ["event.invite"])
  })

  it("takes the account's own address for the primary calendar", () => {
    const at = (id: string) => classify({ ...realRequests["event.write"], url: `${C}/calendars/${id}/events` }).actions[0]?.targets.calendar
    assert.deepStrictEqual([at("primary"), at("me%40example.com"), at("team@group.calendar.google.com")], ["primary", "primary", "team@group.calendar.google.com"])
  })

  it("says whether a delete takes one event or a series, and reads a cancelled status as a delete", () => {
    const extent = (over: object) => classify(realRequests["event.delete"], { event: event(over) }).actions[0]?.targets.extent
    assert.deepStrictEqual([extent({}), extent({ recurrence: ["RRULE:FREQ=DAILY"] }), extent({ recurringEventId: "e0" })], ["one event", "a series of events", "one event of a series"])
    assert.deepStrictEqual(names(patch({ status: "cancelled" })), ["event.delete"])
    assert.deepStrictEqual(names(patch({ status: "cancelled", summary: "x" })), ["event.delete", "event.write"])
  })

  it("refuses a change to an event it cannot read, one read with another credential, and several credentials", () => {
    assert.strictEqual(refusal(patch({ location: "x" }), {}).code, "lookup")
    assert.include(refusal(patch({ location: "x" }), {}).message, "404")
    assert.strictEqual(refusal(patch({ location: "x" }), { ...found, stamp: "1".repeat(32) }).code, "lookup")
    const two = { ...call(patch({})), credential_ids: ["workspace-me", "workspace-other"] as const }
    const out = Effect.runSync(Effect.result(Effect.provideService(classifyWorkspaceCall(two, internal), WorkspaceResolver, resolver(found))))
    assert.isTrue(Result.isFailure(out))
  })

  it("looks up one event by its encoded path, and nothing for other calls", () => {
    const seen: Array<string> = []
    attempt({ method: "DELETE", url: `${C}/calendars/team%40group.calendar.google.com/events/e1_20261223T090000Z?sendUpdates=none` }, found, seen)
    for (const name of workspaceActionNames) if (name !== "event.delete" && name !== "event.move") attempt(realRequests[name], found, seen)
    assert.deepStrictEqual(seen, [`${C}/calendars/team%40group.calendar.google.com/events/e1_20261223T090000Z`])
  })

  it("reads whom a calendar is shared with from the rule's id", () => {
    const acl = classify({ method: "PATCH", url: `${C}/calendars/primary/acl/user:eve@evil.example`, body: { role: "writer" } })
    assert.deepStrictEqual(acl.actions[0]?.targets, { calendar: "primary", audience: "user eve@evil.example", role: "writer" })
    assert.deepStrictEqual(kinds(realRequests["calendar.share"]), ["public"])
    assert.deepStrictEqual(kinds({ method: "DELETE", url: `${C}/calendars/primary/acl/default` }), [])
  })
})

describe("what scro does not read", () => {
  it("refuses other hosts, other APIs, encoded verbs, credentials in the query and form bodies", () => {
    const code = (method: string, url: string) => refusal({ method, url }).code
    assert.strictEqual(code("GET", "https://storage.googleapis.com/storage/v1/b"), "host")
    assert.strictEqual(code("GET", "https://www.googleapis.com/drive/v2/files"), "no-method")
    assert.strictEqual(code("GET", "https://www.googleapis.com/oauth2/v3/userinfo"), "no-method")
    assert.strictEqual(code("POST", `${D}/files/f1/accessproposals/p1%3Aresolve`), "bad-encoding")
    assert.strictEqual(code("GET", `${D}/files/a%2Fb`), "bad-encoding")
    assert.strictEqual(code("GET", `${D}/files?access_token=x`), "query-authentication")
    assert.strictEqual(refusal({ method: "POST", url: `${events}/e1/move`, body: "destination=x", headers: { "content-type": "application/x-www-form-urlencoded" } }).code, "content-type")
  })

  it("refuses a deciding member spelled in another case", () => {
    const body = { summary: "x", Attendees: [{ email: "eve@evil.example" }] }
    assert.strictEqual(refusal({ method: "POST", url: events, body }).code, "body-shape")
    assert.strictEqual(refusal({ method: "POST", url: `${G}/settings/filters`, body: { action: { Forward: "eve@evil.example" } } }).code, "body-shape")
    assert.deepStrictEqual(names({ method: "POST", url: events, body: { summary: "x", extendedProperties: { private: { Status: "1" } } } }), ["event.write"])
  })

  it("says in each refusal what to do next", () => {
    const refusals: ReadonlyArray<readonly [Sent, string]> = [
      [{ method: "POST", url: `${G}/messages/m1/modify`, body: { addLabelIds: "SPAM" } }, "Send addLabelIds as a list of strings."],
      [{ method: "POST", url: `${D}/files/f1/permissions`, body: { type: "user", role: "reader" } }, "Set emailAddress in the body."],
      [{ method: "POST", url: `${D}/files/f1/permissions`, body: { type: "user", role: "reader", emailAddress: "Ana" } }, "Send emailAddress as one address"],
      [{ method: "POST", url: events, body: { attendees: "bo@other.example" } }, "Send attendees as a list of objects"],
      [{ method: "POST", url: `${events}/e1/move` }, "Set destination to the id"],
      [{ method: "POST", url: "https://www.googleapis.com/resumable/upload/drive/v3/files?uploadType=media", body: {} }, "Set uploadType to resumable."],
      [{ method: "POST", url: `${G}/messages/send`, body: { raw: "" } }, "Tell the person"],
      [{ method: "GET", url: "https://www.googleapis.com/drive/v2/files" }, "hand the step to the person"],
    ]
    for (const [sent, next] of refusals) assert.include(refusal(sent).message.split("\n")[1] ?? "", next, sent.url)
  })

  it("refuses a body that decides and runs past 64 KiB", () => {
    for (const name of ["file.share", "file.write", "event.invite", "mail.organize", "calendar.share"] as const) {
      assert.strictEqual(refusal({ ...realRequests[name], truncated: true }).code, "body-not-read", name)
    }
  })
})
