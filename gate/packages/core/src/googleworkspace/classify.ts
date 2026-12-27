/**
 * The Google Workspace classifier: one authorize call to its actions, their
 * targets and what scro found. Pure: a change to an event also needs the
 * event as Calendar holds it, which `lookup.ts` reads and passes in.
 *
 * - **Mail.** The message comes from the mail preview, never from the body.
 *   A send is one `mail.send` action per distinct To, Cc and Bcc address, so
 *   a rule for one address never covers a second. A send that names only a
 *   draft is refused, since nobody can see what it would send.
 * - **Events.** The guests are those the event has, its organizer included,
 *   and those the request gives it, each one `event.invite` action. An event
 *   that declines meetings reaches their organizers, whom scro cannot name.
 * - **Files.** A sharing setting is a `file.share`, and content that becomes
 *   a Google file a `file.convert`, each beside the write that carries it.
 * - **Above `workspaceCrowdLimit` recipients** each action is part of a
 *   crowd, which no rule allows and no grant covers.
 * - **Bodies that decide.** Where the body picks the action, such as who a
 *   permission names, a body scro cannot read whole is refused: longer than
 *   64 KiB, not strict JSON, or a member of another type than Google's.
 * - **Doubt.** A target the request leaves out of sight, such as the folder
 *   of a file it edits, is `unknown`: it matches no `allow` rule that names it.
 */
import { Result } from "effect"
import {
  type AuthorizeRequest,
  authorizeRequestBody,
  bodyPreviewLimitOf,
  formatBodyPreviewLimit,
  type MailAddress,
  type MailPreview,
} from "../authorize-request"
import type { ClassifiedCall, Unclassified } from "../gate-module"
import { contentTypes, type GoogleBody, member, multipartMetadata, readJson, stringMember } from "../gcp/body"
import { queryValue, unclassified } from "../gcp/query"
import { isJsonObject, type JsonValue } from "../github/classify/json"
import type { WorkspaceActionName } from "./actions"
import { workspaceMethodAction } from "./method-actions"
import type { WorkspaceDocumentName } from "./model"
import { readWorkspaceLine, type WorkspaceRequestLine } from "./read"

/** What the classifier reads of an authorize call. */
export type WorkspaceCall = Pick<
  AuthorizeRequest,
  "method" | "url" | "headers" | "body_b64" | "body_truncated" | "body_preview_limit" | "mail" | "google_account"
>

/** Every target an action can name. */
export const workspaceTargetKinds = [
  "recipient",
  "recipientDomain",
  "attachments",
  "file",
  "folder",
  "calendar",
  "event",
  "extent",
  "destination",
  "audience",
  "role",
] as const
export type WorkspaceTargetKind = (typeof workspaceTargetKinds)[number]
export type WorkspaceTargets = Readonly<Partial<Record<WorkspaceTargetKind, string>>>

/** Where a recipient stands to the account: the account itself, an address at a listed internal domain, or neither. */
export type WorkspaceStanding = "account" | "internal" | "external"

/** How a request names the recipient of an action. */
export interface WorkspaceParty {
  /** Where the request names it, such as `To` or `Cc, Bcc`. */
  readonly as: string
  readonly standing: WorkspaceStanding
  /** The display name, which the request chooses. */
  readonly name?: string
}

export interface WorkspaceAction {
  readonly action: WorkspaceActionName
  /** The method id of a `write.other`. */
  readonly operation?: string
  /** The discovery method id. */
  readonly method: string
  readonly targets: WorkspaceTargets
  /** What the path names after the API's version. */
  readonly resource: string
  /** The targets the request acts on but scro cannot tell. */
  readonly unknown: ReadonlyArray<WorkspaceTargetKind>
  /** Always empty: a call whose targets cannot be settled is refused. */
  readonly unresolved: ReadonlyArray<WorkspaceTargetKind>
  readonly party?: WorkspaceParty
  /** One of more than `workspaceCrowdLimit` recipients. */
  readonly crowd?: true
}

/** Above this many recipients a request asks, whatever the rules allow, and gets no grant. */
export const workspaceCrowdLimit = 50

export type WorkspaceFinding =
  | { readonly kind: "from-other"; readonly from: string }
  | { readonly kind: "reply-elsewhere"; readonly replyTo: string }
  | { readonly kind: "html-differs" }
  | { readonly kind: "message-cut" }
  | { readonly kind: "invisible-text"; readonly count: number }
  | { readonly kind: "crowd"; readonly count: number }
  | { readonly kind: "hides-mail" }
  | { readonly kind: "forwards"; readonly to: string }
  | { readonly kind: "alias-reply-to"; readonly to: string }
  | { readonly kind: "public"; readonly audience: string }
  | { readonly kind: "grantee-unknown" }
  | { readonly kind: "sharing-setting"; readonly names: ReadonlyArray<string> }
  | { readonly kind: "joins-folder" }
  | { readonly kind: "converts"; readonly type: string }
  | { readonly kind: "declines-meetings"; readonly mode: string; readonly message?: string }
  | { readonly kind: "guest-emails"; readonly mode: string }
  | { readonly kind: "guests-told"; readonly count: number }
  | { readonly kind: "notifies"; readonly address: string }
  | { readonly kind: "mail-unnamed"; readonly what: WorkspaceMailKind; readonly count: number }
  | { readonly kind: "access-unnamed" }

/** What a Gmail method that takes ids acts on. */
export type WorkspaceMailKind = "message" | "conversation" | "draft" | "label"

/** An event as Calendar holds it, from the lookup. */
export interface WorkspaceEvent {
  readonly summary: string
  /** The start and the end in words; empty when the event names none. */
  readonly start: string
  readonly end: string
  readonly location: string
  readonly description: string
  readonly extent: WorkspaceExtent
  readonly guests: ReadonlyArray<MailAddress>
  /** The organizer, when neither the account, the calendar nor one of the guests: a change can answer them. */
  readonly organizer?: MailAddress
  /** The event has guests, or an organizer, scro cannot name. */
  readonly unnamedGuests: boolean
  /** The event declines meetings that overlap it. */
  readonly declines?: WorkspaceDeclines
}

/** How an out-of-office or focus-time event declines the meetings that overlap it. */
export interface WorkspaceDeclines {
  readonly by: "outOfOfficeProperties" | "focusTimeProperties"
  readonly mode: string
  readonly message?: string
}

export type WorkspaceExtent = "one event" | "one event of a series" | "a series of events"

/** The event a change needs looked up, as the path names it. */
export interface WorkspaceEventRef {
  readonly calendarId: string
  readonly eventId: string
}

/** A call read as far as the request alone tells. */
export interface WorkspaceRead {
  readonly url: string
  readonly line: WorkspaceRequestLine
  readonly body: GoogleBody
  readonly account: string | undefined
  readonly mail: MailPreview | undefined
  /** Absent: the call needs no lookup to classify. */
  readonly needs?: WorkspaceEventRef
}

export interface WorkspaceClassification extends ClassifiedCall<WorkspaceAction> {
  readonly document: WorkspaceDocumentName
  readonly method: string
  readonly findings: ReadonlyArray<WorkspaceFinding>
  /** The body as the classifier read it, for what the approval shows. */
  readonly body: GoogleBody
  /** The event a change acts on, from the lookup. */
  readonly event?: WorkspaceEvent
}

const refuse = (code: string, message: string): Result.Result<never, Unclassified> => Result.fail(unclassified(code, message))

/** The refusal of a `drafts.send` that names a draft and not its content. */
export const workspaceDraftContentMessage =
  "scro: this request names a draft but not its content, so the person cannot see what would be sent. Read it with `drafts.get?format=raw`, then call `drafts.send` with the same `id`, `message.raw` and `message.threadId`."

/** The methods that carry a message, which the proxy process replaces with its preview. */
const messageMethods: ReadonlySet<string> = new Set([
  "gmail.users.messages.send",
  "gmail.users.messages.insert",
  "gmail.users.messages.import",
  "gmail.users.drafts.create",
  "gmail.users.drafts.update",
  "gmail.users.drafts.send",
])

/** The methods whose body picks the action or its targets. */
const bodyDecides =
  /^(gmail\.users\.(messages\.(modify|batchModify)|threads\.modify|settings\.filters\.create|settings\.sendAs\.(patch|update))|drive\.(files\.(create|update|copy)|revisions\.update|permissions\.(create|update)|accessproposals\.resolve)|calendar\.(events\.(insert|import|patch|update)|acl\.(insert|patch|update))|.*\.watch)$/

/** The methods that change an event already on a calendar. */
const eventChanges: ReadonlySet<string> = new Set(["calendar.events.patch", "calendar.events.update", "calendar.events.delete", "calendar.events.move"])

// ---------------------------------------------------------------- the body

const jsonType = /^\s*application\/json\s*(?:;|$)/i

/** The JSON a call carries: its body, or the metadata of a Drive upload. */
const readBody = (call: WorkspaceCall, line: WorkspaceRequestLine): Result.Result<GoogleBody, Unclassified> =>
  Result.gen(function* () {
    const bytes = authorizeRequestBody(call)
    const protocol = yield* queryValue(line, "upload_protocol")
    if (protocol !== undefined) return yield* refuse("upload", "scro does not read upload_protocol\nSet uploadType to media, multipart or resumable.")
    const uploadType = yield* queryValue(line, "uploadType")
    if (line.kind === "upload" && uploadType === "media") return { _tag: "None" }
    if (line.kind === "upload" && uploadType === "multipart") return multipartMetadata(call, bytes, true)
    if (line.kind === "upload" && uploadType !== "resumable") return yield* refuse("upload", "an upload needs uploadType=media, multipart or resumable")
    if (line.kind === "resumable" && uploadType !== undefined && uploadType !== "resumable") return yield* refuse("upload", `uploadType=${uploadType} on a resumable upload path\nSet uploadType to resumable.`)
    const types = contentTypes(call)
    if ((bytes.length > 0 || call.body_truncated) && !types.every((t) => jsonType.test(t))) {
      return yield* refuse("content-type", "the body is not sent as JSON\nSend it with Content-Type: application/json.")
    }
    return readJson(bytes, call.body_truncated)
  })

const unreadable = (body: GoogleBody, previewLimit: number): Unclassified =>
  body._tag === "Unread" && body.finding.kind === "body-not-read"
    ? unclassified(
        "body-not-read",
        `the body is longer than the ${formatBodyPreviewLimit(previewLimit)} scro reads, so scro cannot tell what the request does\nSend it with fewer or shorter fields.`,
      )
    : unclassified("body-not-json", "the body is not one JSON object with each name once, so scro cannot tell what the request does\nSend it as a JSON object.")

/** The members that change who can share, copy or open a file. */
const sharingMembers = ["copyRequiresWriterPermission", "downloadRestrictions", "inheritedPermissionsDisabled", "viewersCanCopyContent", "writersCanShare"] as const

/** The members that pick an action, as Google spells them. */
const decidingNames: ReadonlySet<string> = new Set([
  "action",
  "addLabelIds",
  "removeLabelIds",
  "forward",
  "replyToAddress",
  "smtpMsa",
  "parents",
  "trashed",
  "role",
  "type",
  "domain",
  "emailAddress",
  "pendingOwner",
  "published",
  "publishAuto",
  "publishedOutsideDomain",
  "attendees",
  "status",
  "recurrence",
  "scope",
  "outOfOfficeProperties",
  "focusTimeProperties",
  "autoDeclineMode",
  "declineMessage",
  "mimeType",
  ...sharingMembers,
])
const decidingByFold: ReadonlyMap<string, string> = new Map([...decidingNames].map((name) => [name.toLowerCase(), name]))

/** The members that say how an event declines meetings. */
const declineMembers = ["outOfOfficeProperties", "focusTimeProperties"] as const

/** A deciding member in another case, which the gate would pass over and Google might not. */
const misspelled = (value: JsonValue | undefined): string | undefined =>
  isJsonObject(value) ? Object.keys(value).find((name) => (decidingByFold.get(name.toLowerCase()) ?? name) !== name) : undefined

/** Whether a flag is set: anything but absent, `null` and false. */
const isSet = (value: JsonValue | string | undefined): boolean =>
  value !== undefined && value !== null && value !== false && !(typeof value === "string" && /^(?:false|0)?$/i.test(value))

/** A list of strings; none when absent. */
const listMember = (body: JsonValue | undefined, name: string): Result.Result<ReadonlyArray<string>, Unclassified> => {
  const value = member(body, name)
  if (value === undefined || value === null) return Result.succeed([])
  if (!Array.isArray(value)) return refuse("body-shape", `the body's ${name} is not a list of strings\nSend ${name} as a list of strings.`)
  const items = value.flatMap((v) => (typeof v === "string" ? [v] : []))
  return items.length === value.length ? Result.succeed(items) : refuse("body-shape", `the body's ${name} is not a list of strings\nSend ${name} as a list of strings.`)
}

/** A string member that decides: refused when absent or of another type. */
const needed = (body: JsonValue | undefined, name: string, what: string): Result.Result<string, Unclassified> => {
  const value = stringMember(body, name)
  return value === undefined || value === "" ? refuse("body-shape", `the body names no ${what} (${name})\nSet ${name} in the body.`) : Result.succeed(value)
}

// ---------------------------------------------------------------- reading the call

/** Reads a call as far as the request alone tells, or why scro cannot. */
export const readWorkspaceCall = (call: WorkspaceCall): Result.Result<WorkspaceRead, Unclassified> =>
  Result.gen(function* () {
    const line = yield* readWorkspaceLine(call)
    const { id } = line.method
    const account = call.google_account?.toLowerCase()
    const user = line.document === "gmail.v1" ? line.variables.get("userId") : undefined
    if (user !== undefined && user !== "me" && user.toLowerCase() !== account) {
      return yield* refuse("mailbox", `the path names the mailbox ${user}, not the credential's account\nUse me in its place.`)
    }
    const carriesMessage = messageMethods.has(id)
    if (carriesMessage && line.kind === "resumable") {
      return yield* refuse("upload", "a resumable Gmail upload sends the message after scro decides\nSend it with uploadType=multipart, or as raw in the JSON body.")
    }
    if (carriesMessage && call.mail === undefined) return yield* refuse("no-preview", "the call carries no preview of the message, so nobody can see what it would send\nTell the person: the proxy process did not read the message.")
    const read = carriesMessage ? Result.succeed<GoogleBody>({ _tag: "None" }) : readBody(call, line)
    const body = yield* read
    if (bodyDecides.test(id) && (body._tag === "Unread" || (body._tag === "Json" && !isJsonObject(body.value)))) {
      return yield* Result.fail(unreadable(body, call.body_preview_limit ?? bodyPreviewLimitOf("googleworkspace")))
    }
    if (bodyDecides.test(id) && body._tag === "Json") {
      const name = ["action", ...declineMembers].reduce((found, name) => found ?? misspelled(member(body.value, name)), misspelled(body.value))
      if (name !== undefined) return yield* refuse("body-shape", `the body names ${name}\nSpell it ${decidingByFold.get(name.toLowerCase()) ?? name}.`)
    }
    const calendarId = line.variables.get("calendarId")
    const eventId = line.variables.get("eventId")
    return {
      url: call.url,
      line,
      body,
      account,
      mail: carriesMessage ? call.mail : undefined,
      ...(eventChanges.has(id) && calendarId !== undefined && eventId !== undefined ? { needs: { calendarId, eventId } } : {}),
    }
  })

// ---------------------------------------------------------------- recipients

/** An address's domain, lower case. */
export const workspaceDomainOf = (address: string): string => address.slice(address.lastIndexOf("@") + 1).toLowerCase()

export const workspaceStandingOf = (address: string, account: string | undefined, internalDomains: ReadonlyArray<string>): WorkspaceStanding =>
  address.toLowerCase() === account ? "account" : internalDomains.includes(workspaceDomainOf(address)) ? "internal" : "external"

interface Named {
  readonly as: string
  readonly party: MailAddress
}

interface Recipient {
  readonly address: string
  readonly party: WorkspaceParty
}

/** The distinct addresses of `named`, ignoring case, each with every place that names it. */
const distinct = (named: ReadonlyArray<Named>, account: string | undefined, internalDomains: ReadonlyArray<string>): ReadonlyArray<Recipient> => {
  const found = new Map<string, Recipient>()
  for (const { as, party } of named) {
    const address = party.address.toLowerCase()
    const had = found.get(address)
    const name = had?.party.name ?? (party.name === undefined || party.name === "" ? undefined : party.name)
    const places = had === undefined ? as : had.party.as.split(", ").includes(as) ? had.party.as : `${had.party.as}, ${as}`
    found.set(address, {
      address,
      party: { as: places, standing: workspaceStandingOf(address, account, internalDomains), ...(name === undefined ? {} : { name }) },
    })
  }
  return [...found.values()]
}

const isAddress = (text: string): boolean => /^[^\s@]+@[^\s@]+$/.test(text)

// ---------------------------------------------------------------- the actions

class Builder {
  readonly actions: Array<WorkspaceAction> = []
  readonly findings: Array<WorkspaceFinding> = []
  readonly method: string
  readonly resource: string
  constructor(
    readonly read: WorkspaceRead,
    readonly internalDomains: ReadonlyArray<string>,
  ) {
    this.method = read.line.method.id
    this.resource = read.line.resource
  }

  add(action: WorkspaceActionName, targets: WorkspaceTargets = {}, more: Pick<WorkspaceAction, "party" | "crowd"> & { readonly unknown?: ReadonlyArray<WorkspaceTargetKind> } = {}): void {
    const { unknown = [], ...rest } = more
    this.actions.push({
      action,
      ...(action === "write.other" ? { operation: this.method } : {}),
      method: this.method,
      targets,
      resource: this.resource,
      unknown,
      unresolved: [],
      ...rest,
    })
  }

  /** One action per recipient; past the crowd limit each is part of a crowd. */
  addEach(action: WorkspaceActionName, named: ReadonlyArray<Named>, targets: WorkspaceTargets): void {
    const recipients = distinct(named, this.read.account, this.internalDomains)
    const crowd = recipients.length > workspaceCrowdLimit
    if (crowd) this.findings.push({ kind: "crowd", count: recipients.length })
    for (const { address, party } of recipients) {
      this.add(action, { ...targets, recipient: address, recipientDomain: workspaceDomainOf(address) }, { party, ...(crowd ? { crowd: true } : {}) })
    }
  }

  /** An action whose recipient the request does not name. */
  addUnnamed(action: WorkspaceActionName, targets: WorkspaceTargets): void {
    this.add(action, targets, { unknown: ["recipient", "recipientDomain"] })
  }
}

type Step = Result.Result<void, Unclassified>

const done: Step = Result.void

const wordsOf = (text: string): ReadonlySet<string> => new Set(text.normalize("NFKC").toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [])

/** Whether two parts of a message say different things: over a fifth of either's words are missing from the other. */
export const workspacePartsDiffer = (html: string, text: string): boolean => {
  const [a, b] = [wordsOf(html), wordsOf(text)]
  const missing = (from: ReadonlySet<string>, other: ReadonlySet<string>) => [...from].filter((w) => !other.has(w)).length
  return missing(a, b) * 5 > a.size || missing(b, a) * 5 > b.size
}

const invisibleInText = /(?![\t\n\r])[\p{Cc}\p{Cf}]/gu

const mailActions = (b: Builder, mail: MailPreview): Step => {
  const { message } = mail
  if (message === null) return refuse("draft-content", workspaceDraftContentMessage)
  const { account } = b.read
  const from = message.from.map((a) => a.address.toLowerCase())
  const replyTo = message.reply_to.map((a) => a.address.toLowerCase())
  const sender = from.length === 0 && account !== undefined ? [account] : from
  if (from.some((a) => a !== account)) b.findings.push({ kind: "from-other", from: from.join(", ") })
  if (replyTo.some((a) => !sender.includes(a))) b.findings.push({ kind: "reply-elsewhere", replyTo: replyTo.join(", ") })
  if (message.html_text !== undefined && message.text !== "" && workspacePartsDiffer(message.html_text, message.text)) b.findings.push({ kind: "html-differs" })
  if (message.text_truncated || message.html_truncated) b.findings.push({ kind: "message-cut" })
  const invisible = `${message.subject}${message.text}${message.html_text ?? ""}`.match(invisibleInText)?.length ?? 0
  if (invisible > 0) b.findings.push({ kind: "invisible-text", count: invisible })
  const action = workspaceMethodAction(b.method)
  if (action !== "mail.send") {
    if (action !== undefined) b.add(action)
    return done
  }
  const targets = { attachments: message.attachments.length === 0 ? "none" : "some" }
  const named = (as: string, list: ReadonlyArray<MailAddress>) => list.map((party): Named => ({ as, party }))
  const recipients = [...named("To", message.to), ...named("Cc", message.cc), ...named("Bcc", message.bcc)]
  if (recipients.length === 0) b.addUnnamed("mail.send", targets)
  else b.addEach("mail.send", recipients, targets)
  return done
}

const labelActions = (b: Builder, body: JsonValue | undefined): Step =>
  Result.map(listMember(body, "addLabelIds"), (added) => {
    const trashes = added.some((l) => /^(?:trash|spam)$/i.test(l.trim()))
    b.add(trashes ? "mail.trash" : "mail.organize")
  })

const filterActions = (b: Builder, body: JsonValue | undefined): Step =>
  Result.gen(function* () {
    const action = member(body, "action")
    const forward = member(action, "forward")
    const added = yield* listMember(action, "addLabelIds")
    const removed = yield* listMember(action, "removeLabelIds")
    if (added.some((l) => /^(?:trash|spam)$/i.test(l.trim())) || removed.some((l) => /^inbox$/i.test(l.trim()))) b.findings.push({ kind: "hides-mail" })
    if (forward === undefined || forward === null) {
      b.add("mail.settings_write")
      return
    }
    b.findings.push({ kind: "forwards", to: typeof forward === "string" ? forward : JSON.stringify(forward) })
    b.add("mail.forward_write", typeof forward === "string" && forward !== "" ? { audience: forward.toLowerCase() } : {})
  })

const aliasActions = (b: Builder, body: JsonValue | undefined): Step => {
  const replyTo = stringMember(body, "replyToAddress")
  if (replyTo !== undefined && replyTo !== "") b.findings.push({ kind: "alias-reply-to", to: replyTo })
  const relay = member(body, "smtpMsa")
  b.add(relay === undefined || relay === null ? "mail.settings_write" : "mail.sender_write")
  return done
}

/** The mail a request names by id only, which scro cannot read. */
const unnamedMail = (method: string, body: JsonValue | undefined): ReadonlyArray<WorkspaceFinding> => {
  const [, resource = "", verb = ""] = /^gmail\.users\.(messages|threads|drafts|labels)\.(trash|untrash|delete|modify|patch|update|batchDelete|batchModify)$/.exec(method) ?? []
  if (resource === "") return []
  const ids = member(body, "ids")
  const count = verb.startsWith("batch") && Array.isArray(ids) ? ids.length : 1
  return [{ kind: "mail-unnamed", what: resource === "threads" ? "conversation" : resource === "drafts" ? "draft" : resource === "labels" ? "label" : "message", count }]
}

// -- Drive

const split = (value: string | undefined): ReadonlyArray<string> => (value ?? "").split(",").flatMap((v) => (v.trim() === "" ? [] : [v.trim()]))

const googleTypes = "application/vnd.google-apps."

/** The Google type a request makes of content, `undefined` for none. A folder and a shortcut hold no content; a script runs, so one without content counts. */
const convertedType = (body: JsonValue | undefined, carriesContent: boolean): string | undefined => {
  const type = stringMember(body, "mimeType")?.trim().toLowerCase()
  if (type === undefined || !type.startsWith(googleTypes)) return undefined
  const kind = type.slice(googleTypes.length)
  return kind.startsWith("script") || (carriesContent && !/^(?:folder|shortcut)$/.test(kind)) ? type : undefined
}

const fileActions = (b: Builder, body: JsonValue | undefined): Step =>
  Result.gen(function* () {
    const { line } = b.read
    const fileId = line.variables.get("fileId")
    const file: WorkspaceTargets = fileId === undefined ? {} : { file: fileId }
    const folders = [...new Set([...(yield* listMember(body, "parents")), ...split(yield* queryValue(line, "addParents"))])]
    const settings = sharingMembers.filter((name) => member(body, name) !== undefined)
    if (settings.length > 0) b.findings.push({ kind: "sharing-setting", names: settings })
    if (folders.length > 0) b.findings.push({ kind: "joins-folder" })
    const converted = convertedType(body, line.kind !== "api" || b.method === "drive.files.copy")
    if (converted !== undefined) {
      b.findings.push({ kind: "converts", type: converted })
      b.add("file.convert", file)
    }
    if (settings.length > 0) b.addUnnamed("file.share", file)
    if (b.method === "drive.files.create" && folders.length === 0) {
      b.add("file.create")
      return
    }
    const members = isJsonObject(body) ? Object.keys(body).filter((k) => k !== "parents" && !settings.some((name) => name === k)) : []
    const trashes = isSet(member(body, "trashed"))
    if (trashes) b.add("file.trash", file)
    if (b.method === "drive.files.update") {
      // A rule for a folder covers putting a file there, never a change to the content of a file that comes from elsewhere.
      const edits = line.kind !== "api" || members.some((k) => k !== "trashed" || !trashes)
      const removes = split(yield* queryValue(line, "removeParents")).length > 0
      if (edits || (folders.length === 0 && (removes || (!trashes && settings.length === 0)))) b.add("file.write", file, { unknown: ["folder"] })
    }
    for (const folder of folders) b.add("file.write", { ...file, folder })
    if (b.method === "drive.files.copy" && folders.length === 0) b.add("file.write", file, { unknown: ["folder"] })
  })

const shareActions = (b: Builder, body: JsonValue | undefined): Step =>
  Result.gen(function* () {
    const { line } = b.read
    const file = line.variables.get("fileId") ?? ""
    const role = stringMember(body, "role")
    const targets = { file, ...(role === undefined ? {} : { role }) }
    const transfers = /^owner$/i.test(role ?? "") || isSet(member(body, "pendingOwner")) || isSet(yield* queryValue(line, "transferOwnership"))
    if (b.method === "drive.permissions.update") {
      const permissionId = line.variables.get("permissionId") ?? ""
      if (/^anyone/i.test(permissionId)) {
        b.findings.push({ kind: "public", audience: "anyone" })
        b.add("file.share_public", { ...targets, audience: "anyone" })
        return
      }
      b.findings.push({ kind: "grantee-unknown" })
      b.addUnnamed(transfers ? "file.transfer" : "file.share", targets)
      return
    }
    yield* needed(body, "role", "role")
    const type = (yield* needed(body, "type", "kind of grantee")).toLowerCase()
    if (type === "anyone" || type === "domain") {
      const audience = type === "anyone" ? "anyone" : `everyone at ${(yield* needed(body, "domain", "domain")).toLowerCase()}`
      b.findings.push({ kind: "public", audience })
      b.add("file.share_public", { ...targets, audience })
      return
    }
    if (type !== "user" && type !== "group") return yield* refuse("body-shape", `${type} is not a kind of grantee scro knows\nUse user, group, domain or anyone.`)
    const address = yield* needed(body, "emailAddress", "address")
    if (!isAddress(address)) return yield* refuse("body-shape", "the body's emailAddress is not one email address\nSend emailAddress as one address, such as ana@example.com.")
    b.addEach(transfers ? "file.transfer" : "file.share", [{ as: type === "user" ? "Person" : "Group", party: { address } }], targets)
  })

const proposalActions = (b: Builder, body: JsonValue | undefined): Step =>
  Result.gen(function* () {
    if (/^deny$/i.test(yield* needed(body, "action", "answer"))) {
      b.add("write.other")
      return
    }
    const roles = yield* listMember(body, "role")
    b.findings.push({ kind: "grantee-unknown" })
    b.addUnnamed("file.share", { file: b.read.line.variables.get("fileId") ?? "", ...(roles.length === 0 ? {} : { role: roles.join(", ") }) })
  })

const revisionActions = (b: Builder, body: JsonValue | undefined): Step => {
  const file = b.read.line.variables.get("fileId") ?? ""
  if (["published", "publishAuto", "publishedOutsideDomain"].some((name) => isSet(member(body, name)))) {
    b.findings.push({ kind: "public", audience: "readers of the published page" })
    b.add("file.share_public", { file, audience: "readers of the published page" })
  } else b.add("file.write", { file }, { unknown: ["folder"] })
  return done
}

// -- Calendar

/** The guests a list of attendees names, less the account; `unnamed` when one has no address. */
export const workspaceGuests = (attendees: JsonValue | undefined, account: string | undefined): { readonly guests: ReadonlyArray<MailAddress>; readonly unnamed: boolean } | undefined => {
  if (attendees === undefined || attendees === null) return { guests: [], unnamed: false }
  if (!Array.isArray(attendees)) return undefined
  const guests: Array<MailAddress> = []
  let unnamed = false
  for (const attendee of attendees) {
    if (!isJsonObject(attendee)) return undefined
    const address = stringMember(attendee, "email")
    if (address === undefined || !isAddress(address)) unnamed = true
    else if (address.toLowerCase() !== account) {
      const name = stringMember(attendee, "displayName")
      guests.push({ address, ...(name === undefined || name === "" ? {} : { name }) })
    }
  }
  return { guests, unnamed }
}

const isDeclining = (mode: JsonValue | undefined): boolean => mode !== undefined && mode !== null && mode !== "" && mode !== "declineNone"

/** How the event declines meetings once `body` changes it: each member as the body gives it, else as the event holds it. */
export const workspaceDeclines = (body: JsonValue | undefined, held?: WorkspaceDeclines): WorkspaceDeclines | undefined => {
  for (const by of declineMembers) {
    const given = member(body, by)
    const kept = held?.by === by ? held : undefined
    const mode = member(given, "autoDeclineMode") ?? kept?.mode
    if (!isDeclining(mode)) continue
    const message = stringMember(given, "declineMessage") ?? kept?.message
    return { by, mode: typeof mode === "string" ? mode : JSON.stringify(mode), ...(message === undefined || message === "" ? {} : { message }) }
  }
  return undefined
}

const calendarOf = (id: string, account: string | undefined): string => (id === "primary" || id.toLowerCase() === account ? "primary" : id)

const eventActions = (b: Builder, body: JsonValue | undefined, event: WorkspaceEvent | undefined): Step =>
  Result.gen(function* () {
    const { line, account } = b.read
    const eventId = line.variables.get("eventId")
    const targets: WorkspaceTargets = {
      calendar: calendarOf(line.variables.get("calendarId") ?? "", account),
      ...(eventId === undefined ? {} : { event: eventId }),
    }
    // Google does not say which of the two wins, and the approval states the audience from sendUpdates.
    if (isSet(yield* queryValue(line, "sendNotifications"))) {
      return yield* refuse("send-notifications", "sendNotifications is deprecated, and scro reads whom Google emails from sendUpdates\nSend sendUpdates=all, externalOnly or none in its place.")
    }
    const guestEmails = yield* queryValue(line, "sendUpdates")
    if (b.method === "calendar.events.quickAdd") {
      b.findings.push({ kind: "guest-emails", mode: guestEmails ?? "externalOnly" })
      b.addUnnamed("event.invite", targets)
      return
    }
    const held = event === undefined ? {} : { extent: event.extent }
    const told = (event?.guests.length ?? 0) + (event?.organizer === undefined ? 0 : 1) + (event?.unnamedGuests === true ? 1 : 0)
    if (b.method === "calendar.events.delete" || b.method === "calendar.events.move") {
      const destination = b.method === "calendar.events.move" ? yield* queryValue(line, "destination") : undefined
      if (told > 0) b.findings.push({ kind: "guests-told", count: told }, { kind: "guest-emails", mode: guestEmails ?? "externalOnly" })
      if (b.method === "calendar.events.delete") b.add("event.delete", { ...targets, ...held })
      else if (destination === undefined || destination === "") return yield* refuse("destination", "the request names no destination calendar\nSet destination to the id of the calendar to move the event to.")
      else b.add("event.move", { ...targets, ...held, destination: calendarOf(destination, account) })
      return
    }
    const given = workspaceGuests(member(body, "attendees"), account)
    if (given === undefined) return yield* refuse("body-shape", "the body's attendees is not a list of guests\nSend attendees as a list of objects, each with an email.")
    if (/^cancelled$/i.test(stringMember(body, "status") ?? "")) {
      if (told > 0) b.findings.push({ kind: "guests-told", count: told })
      b.add("event.delete", { ...targets, ...held })
      if (isJsonObject(body) && Object.keys(body).length === 1) return
    }
    const extent = event?.extent ?? ((yield* listMember(body, "recurrence")).length > 0 ? "a series of events" : "one event")
    const all: WorkspaceTargets = { ...targets, extent }
    const guests = [
      ...(event?.organizer === undefined ? [] : [{ as: "Organizer", party: event.organizer }]),
      ...[...(event?.guests ?? []), ...given.guests].map((party): Named => ({ as: "Guest", party })),
    ]
    const unnamed = given.unnamed || event?.unnamedGuests === true
    const declines = workspaceDeclines(body, event?.declines)
    if (declines !== undefined) {
      const { mode, message } = declines
      b.findings.push({ kind: "declines-meetings", mode, ...(message === undefined ? {} : { message }) })
    }
    if (guests.length === 0 && !unnamed) {
      if (declines !== undefined) {
        b.addUnnamed("event.invite", all)
        return
      }
      b.add("event.write", all)
      return
    }
    b.findings.push({ kind: "guest-emails", mode: guestEmails ?? "externalOnly" })
    b.addEach("event.invite", guests, all)
    if (unnamed || declines !== undefined) b.addUnnamed("event.invite", all)
  })

const calendarShareActions = (b: Builder, body: JsonValue | undefined): Step =>
  Result.gen(function* () {
    const { line, account } = b.read
    const ruleId = line.variables.get("ruleId")
    const scope = member(body, "scope")
    const type = ruleId === undefined ? (yield* needed(scope, "type", "kind of grantee")).toLowerCase() : (ruleId.split(":", 1)[0] ?? "").toLowerCase()
    const value = ruleId === undefined ? (stringMember(scope, "value") ?? "") : ruleId.slice(ruleId.indexOf(":") + 1)
    const audience = type === "default" ? "everyone" : `${type} ${value}`
    const role = b.method === "calendar.acl.delete" ? "none" : stringMember(body, "role")
    if (type === "default" && role !== "none") b.findings.push({ kind: "public", audience })
    b.add("calendar.share", { calendar: calendarOf(line.variables.get("calendarId") ?? "", account), audience, ...(role === undefined ? {} : { role }) })
  })

const watchActions = (b: Builder, body: JsonValue | undefined, targets: WorkspaceTargets): Step => {
  const address = stringMember(body, "address") ?? stringMember(body, "topicName")
  if (address !== undefined) b.findings.push({ kind: "notifies", address })
  b.add("watch", { ...targets, ...(address === undefined ? {} : { audience: address }) })
  return done
}

/** The file and calendar the path names. */
const pathTargets = (read: WorkspaceRead): WorkspaceTargets => {
  const file = read.line.variables.get("fileId")
  const calendar = read.line.variables.get("calendarId")
  return { ...(file === undefined ? {} : { file }), ...(calendar === undefined ? {} : { calendar: calendarOf(calendar, read.account) }) }
}

const actionsOf = (b: Builder, action: WorkspaceActionName, event: WorkspaceEvent | undefined): Step => {
  const { read, method } = b
  const body = read.body._tag === "Json" ? read.body.value : undefined
  if (read.mail !== undefined) return mailActions(b, read.mail)
  b.findings.push(...unnamedMail(method, body))
  if (/^gmail\.users\.(messages|threads)\.(modify|batchModify)$/.test(method)) return labelActions(b, body)
  if (method === "gmail.users.settings.filters.create") return filterActions(b, body)
  if (/^gmail\.users\.settings\.sendAs\.(patch|update)$/.test(method)) return aliasActions(b, body)
  if (/^drive\.files\.(create|update|copy)$/.test(method)) return fileActions(b, body)
  if (/^drive\.permissions\.(create|update)$/.test(method)) return shareActions(b, body)
  if (method === "drive.accessproposals.resolve") return proposalActions(b, body)
  if (method === "drive.revisions.update") return revisionActions(b, body)
  if (action === "event.write" || action === "event.invite" || action === "event.delete" || action === "event.move") return eventActions(b, body, event)
  if (action === "calendar.share") return calendarShareActions(b, body)
  const targets = pathTargets(read)
  if (action === "file.unshare") {
    // Drive names the permission of a public link `anyoneWithLink`; any other id says nothing of whose it is.
    const everyone = /^anyone/i.test(read.line.variables.get("permissionId") ?? "")
    if (!everyone) b.findings.push({ kind: "access-unnamed" })
    b.add(action, everyone ? { ...targets, audience: "anyone" } : targets)
    return done
  }
  if (action === "watch") return watchActions(b, body, targets)
  if (method === "calendar.calendars.transferOwnership") {
    return Result.map(queryValue(read.line, "newDataOwner"), (owner) => b.add(action, { ...targets, ...(owner === undefined ? {} : { audience: owner }) }))
  }
  b.add(action, targets, action === "file.write" ? { unknown: ["folder"] } : {})
  return done
}

/** A read call's actions under the policy's internal domains, with the event it needed. */
export const classifyWorkspaceRead = (
  read: WorkspaceRead,
  internalDomains: ReadonlyArray<string>,
  event?: WorkspaceEvent,
): Result.Result<WorkspaceClassification, Unclassified> => {
  const { method, document } = read.line
  const action = workspaceMethodAction(method.id)
  if (action === undefined) return refuse("undecided", `no action covers ${method.id}\nHand the step to the person.`)
  if (read.needs !== undefined && event === undefined) return refuse("lookup", "scro did not read the event the request changes\nSend the same request again, and tell the person if it fails again.")
  const b = new Builder(read, internalDomains)
  return Result.map(actionsOf(b, action, event), () => ({
    url: read.url,
    actions: b.actions,
    document,
    method: method.id,
    findings: b.findings,
    body: read.body,
    ...(event === undefined ? {} : { event }),
  }))
}
