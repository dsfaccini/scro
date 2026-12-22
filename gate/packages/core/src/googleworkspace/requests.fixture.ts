/**
 * Google Workspace requests for the tests: one real request per action of
 * the table, the helper that builds an authorize call, and a resolver that
 * answers from a table.
 */
import { Effect } from "effect"
import { Base64Url } from "effect/encoding"
import type { AuthorizeRequest, MailMessage, MailPreview } from "../authorize-request"
import { utf8 } from "../digest"
import type { WorkspaceActionName } from "./actions"
import { WorkspaceLookupFailed, WorkspaceResolver } from "./lookup"

export const G = "https://gmail.googleapis.com/gmail/v1/users/me"
export const D = "https://www.googleapis.com/drive/v3"
export const C = "https://www.googleapis.com/calendar/v3"
export const account = "me@example.com"
export const stamp = "0".repeat(32)

export interface Sent {
  readonly method: string
  readonly url: string
  /** An object is sent as JSON with `Content-Type: application/json`. */
  readonly body?: string | object
  readonly headers?: Readonly<Record<string, string>>
  readonly truncated?: boolean
  readonly mail?: MailPreview
}

export const call = (sent: Sent): AuthorizeRequest => {
  const text = sent.body === undefined ? "" : typeof sent.body === "string" ? sent.body : JSON.stringify(sent.body)
  return {
    request_id: "req-1",
    gate: "googleworkspace",
    agent_id: "agent-1",
    agent_addr: "127.0.0.1",
    credential_ids: ["workspace-me"],
    credential_stamps: { "workspace-me": stamp },
    method: sent.method,
    url: sent.url,
    headers: { ...(sent.body !== undefined && typeof sent.body !== "string" ? { "content-type": "application/json" } : {}), "user-agent": "gws/1.0", ...sent.headers },
    body_b64: Base64Url.encode(utf8(text)),
    body_truncated: sent.mail !== undefined || (sent.truncated ?? false),
    body_sha256: "0".repeat(64),
    signing: null,
    google_account: account,
    ...(sent.mail === undefined ? {} : { mail: sent.mail }),
  }
}

export const message = (over: Partial<MailMessage> = {}): MailMessage => ({
  from: [],
  to: [{ address: "ana@example.com" }],
  cc: [],
  bcc: [],
  reply_to: [],
  subject: "Lunch",
  text: "See you at 12.",
  text_truncated: false,
  html_truncated: false,
  link_hosts: [],
  attachments: [],
  ...over,
})

export const mail = (over: Partial<MailMessage> = {}, preview: Partial<MailPreview> = {}): MailPreview => ({
  label_ids: [],
  message: message(over),
  fingerprint: "a".repeat(64),
  ...preview,
})

export const send = (over: Partial<MailMessage> = {}, preview: Partial<MailPreview> = {}): Sent => ({ method: "POST", url: `${G}/messages/send`, mail: mail(over, preview) })

export const events = `${C}/calendars/primary/events`

/** One real request per action. */
export const realRequests: Readonly<Record<WorkspaceActionName, Sent>> = {
  "mail.read": { method: "GET", url: `${G}/messages/m1?format=full` },
  "mail.draft": { method: "POST", url: `${G}/drafts`, mail: mail() },
  "mail.organize": { method: "POST", url: `${G}/messages/m1/modify`, body: { removeLabelIds: ["INBOX", "UNREAD"] } },
  "mail.trash": { method: "POST", url: `${G}/messages/m1/trash` },
  "mail.send": send(),
  "mail.insert": { method: "POST", url: `${G}/messages/import`, mail: mail() },
  "mail.delete": { method: "POST", url: `${G}/messages/batchDelete`, body: { ids: ["m1", "m2"] } },
  "mail.settings_write": { method: "PUT", url: `${G}/settings/vacation`, body: { enableAutoReply: true, responseBodyPlainText: "Away" } },
  "mail.forward_write": { method: "POST", url: `${G}/settings/filters`, body: { criteria: { from: "bank@example.net" }, action: { forward: "Eve@evil.example" } } },
  "mail.sender_write": { method: "POST", url: `${G}/settings/sendAs`, body: { sendAsEmail: "boss@example.com" } },
  "mail.delegate_write": { method: "POST", url: `${G}/settings/delegates`, body: { delegateEmail: "eve@evil.example" } },
  "file.read": { method: "GET", url: `${D}/files/f1?alt=media` },
  "file.create": { method: "POST", url: `${D}/files`, body: { name: "notes.txt" } },
  "file.convert": { method: "POST", url: "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable", body: { name: "data", mimeType: "application/vnd.google-apps.spreadsheet" } },
  "file.write": { method: "PATCH", url: `${D}/files/f1`, body: { name: "renamed" } },
  "file.comment": { method: "POST", url: `${D}/files/f1/comments?fields=id`, body: { content: "Looks good" } },
  "file.trash": { method: "PATCH", url: `${D}/files/f1`, body: { trashed: true } },
  "file.delete": { method: "DELETE", url: `${D}/files/f1` },
  "file.share": { method: "POST", url: `${D}/files/f1/permissions`, body: { type: "user", role: "reader", emailAddress: "Ana@example.com" } },
  "file.unshare": { method: "DELETE", url: `${D}/files/f1/permissions/p1` },
  "file.share_public": { method: "POST", url: `${D}/files/f1/permissions`, body: { type: "anyone", role: "reader" } },
  "file.transfer": { method: "POST", url: `${D}/files/f1/permissions?transferOwnership=true`, body: { type: "user", role: "owner", emailAddress: "eve@evil.example" } },
  "file.token_mint": { method: "GET", url: `${D}/files/generateCseToken?fileId=f1` },
  "drive.destroy": { method: "DELETE", url: `${D}/files/trash` },
  "event.read": { method: "POST", url: `${C}/freeBusy`, body: { timeMin: "2026-12-22T00:00:00Z", items: [{ id: "primary" }] } },
  "event.write": { method: "POST", url: events, body: { summary: "Focus", start: { date: "2026-12-23" }, end: { date: "2026-12-24" } } },
  "event.invite": { method: "POST", url: events, body: { summary: "Sync", attendees: [{ email: "bo@other.example" }] } },
  "event.delete": { method: "DELETE", url: `${events}/e1` },
  "event.move": { method: "POST", url: `${events}/e1/move?destination=team%40group.calendar.google.com` },
  "calendar.share": { method: "POST", url: `${C}/calendars/primary/acl`, body: { role: "reader", scope: { type: "default" } } },
  "calendar.destroy": { method: "DELETE", url: `${C}/calendars/team%40group.calendar.google.com` },
  "calendar.clear": { method: "POST", url: `${C}/calendars/primary/clear` },
  watch: { method: "POST", url: `${D}/files/f1/watch`, body: { id: "c1", type: "web_hook", address: "https://hooks.example/x", token: "s3cret" } },
  "write.other": { method: "POST", url: `${D}/drives?requestId=r1`, body: { name: "Team" } },
}

export const event = (over: object = {}): object => ({ id: "e1", summary: "Standup", start: { dateTime: "2026-12-23T09:00:00Z" }, ...over })

/** A resolver that answers `/files/` and `/events/` lookups; `undefined` answers 404. */
export const resolver = (answers: { readonly file?: object; readonly event?: object; readonly stamp?: string } = {}, seen: Array<string> = []): WorkspaceResolver["Service"] =>
  WorkspaceResolver.of({
    fetch: (credentialId, url) => {
      seen.push(url)
      if (credentialId !== "workspace-me") return Effect.fail(new WorkspaceLookupFailed({ detail: "another credential" }))
      const answer = url.includes("/events/") ? answers.event : answers.file
      return Effect.succeed({ status: answer === undefined ? 404 : 200, body: utf8(JSON.stringify(answer ?? { error: {} })), stamp: answers.stamp ?? stamp })
    },
  })

export const found = { file: { kind: "drive#file", id: "f1", name: "Budget 2027", mimeType: "application/vnd.google-apps.spreadsheet" }, event: event() }
