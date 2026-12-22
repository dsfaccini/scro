/**
 * What an approval shows of a request's body and of the event it changes.
 * The members a person decides on, such as an invitation's title and start,
 * show open, in words; every other member shows by its name in a fold. What
 * a change replaces shows beside it, as "now" and "after".
 *
 * A member that can hold a secret, such as an SMTP password, is named and
 * never shown.
 */
import type { AuthorizeRequest } from "../authorize-request"
import { member } from "../gcp/body"
import { isJsonObject, type JsonValue } from "../github/classify/json"
import { type AgentText, type IntentFact, revealInvisible } from "../intent-schema"
import { boundText, operationWords } from "../render-model"
import { type Unshown, wholeBody } from "../unshown"
import type { WorkspaceClassification, WorkspaceEvent } from "./classify"
import type { WorkspaceRequestLine } from "./read"
import { workspaceWhen } from "./when"

const maxValue = 4096
/** How many body members an approval shows; the rest are named as unshown. */
const maxMembers = 64
/** How much of an event's present description an approval shows. */
const maxHeldText = 500

export const workspaceFact = (key: string, label: string, value: string, code = false): IntentFact => ({ key, label, value, code })
export const workspaceShown = (text: string): string => boundText(revealInvisible(text), maxValue)

/** Whether a URL sends a file's content beside its metadata. */
export const workspaceUploads = (url: string): boolean => /^https:\/\/[^/]+\/(?:resumable\/)?upload\//i.test(url)

/** Body members that can hold a secret: an approval names them and never shows them. */
const secretMembers: ReadonlySet<string> = new Set(["smtpMsa", "pkcs12", "encryptedKeyPassword", "privateKeyMetadata", "token"])

const valueText = (value: JsonValue): string => (typeof value === "string" ? value : JSON.stringify(value))
const text = (value: JsonValue): string | undefined => (typeof value === "string" ? value : undefined)
const list =
  (separator: string) =>
  (value: JsonValue): string | undefined =>
    Array.isArray(value) && value.every((v) => typeof v === "string") ? value.join(separator) : undefined

/** A body member the approval shows open: its label and its words, `undefined` where the member is not of the form Google names. */
interface OpenMember {
  readonly name: string
  readonly label: string
  readonly words: (value: JsonValue) => string | undefined
  /** Text a person reads whole, as a mail's message. */
  readonly prose?: true
}

type EventMember = "summary" | "start" | "end" | "recurrence" | "location" | "description"

const eventMembers: ReadonlyArray<OpenMember & { readonly name: EventMember }> = [
  { name: "summary", label: "Title", words: text },
  { name: "start", label: "Starts", words: (value) => workspaceWhen(value, "start") },
  { name: "end", label: "Ends", words: (value) => workspaceWhen(value, "end") },
  { name: "recurrence", label: "Repeats", words: list("; ") },
  { name: "location", label: "Place", words: text },
  { name: "description", label: "Description", words: text, prose: true },
]

const openMembersOf = (methodId: string): ReadonlyArray<OpenMember> => {
  if (/^calendar\.events\.(?:insert|import|patch|update)$/.test(methodId)) return eventMembers
  if (/^drive\.comments\.(?:create|update)$/.test(methodId)) return [{ name: "content", label: "Comment", words: text, prose: true }]
  if (/^drive\.replies\.(?:create|update)$/.test(methodId)) return [{ name: "content", label: "Reply", words: text, prose: true }]
  if (methodId === "gmail.users.settings.updateVacation") {
    return [
      { name: "responseSubject", label: "Subject", words: text },
      { name: "responseBodyHtml", label: "Reply as most senders see it (HTML)", words: text, prose: true },
      { name: "responseBodyPlainText", label: "Reply", words: text, prose: true },
    ]
  }
  if (/^drive\.files\.(?:create|copy|update)$/.test(methodId)) return [{ name: "name", label: methodId === "drive.files.create" ? "Name" : "New name", words: text }]
  if (/^gmail\.users\.messages\.batch(?:Delete|Modify)$/.test(methodId)) return [{ name: "ids", label: "Message IDs", words: list(", ") }]
  return []
}

/** What the event holds now, by the name of the member that would replace it. */
const heldText = (event: WorkspaceEvent, name: EventMember): string => {
  switch (name) {
    case "summary":
      return event.summary === "" ? "(no title)" : event.summary
    case "start":
      return event.start
    case "end":
      return event.end
    case "location":
      return event.location
    case "description":
      return event.description
    case "recurrence":
      return ""
  }
}

/** The body and the event it changes, as the approval shows them, and what it leaves unseen. */
export const workspaceBodyFacts = (
  call: Pick<AuthorizeRequest, "url">,
  classification: Pick<WorkspaceClassification, "body" | "method" | "event">,
): { readonly facts: ReadonlyArray<IntentFact>; readonly agentText: ReadonlyArray<AgentText>; readonly unshown: Unshown } => {
  const { body, event, method } = classification
  const value = body._tag === "Json" ? body.value : undefined
  const unread = body._tag === "Unread" || (value !== undefined && !isJsonObject(value))
  const members = isJsonObject(value) ? Object.entries(value) : []
  const visible = members.filter(([name, v]) => !secretMembers.has(name) && valueText(v).length <= maxValue).slice(0, maxMembers)
  const names = new Set(visible.map(([name]) => name))
  const openMembers = openMembersOf(method)
  const opened = new Map(
    openMembers.flatMap((open): ReadonlyArray<readonly [string, string]> => {
      const sent = names.has(open.name) ? member(value, open.name) : undefined
      const said = sent === undefined ? undefined : open.words(sent)
      return said === undefined ? [] : [[open.name, said]]
    }),
  )

  const facts: Array<IntentFact> = []
  const agentText: Array<AgentText> = []
  const changes = event !== undefined && openMembers === eventMembers
  // An update replaces the whole event: a member it leaves out is gone.
  const replaces = method === "calendar.events.update"
  const held = new Map<string, string>(event === undefined ? [] : eventMembers.map(({ name }) => [name, heldText(event, name)]))
  for (const { name, label, prose } of event === undefined ? openMembers : eventMembers) {
    const now = held.get(name) ?? ""
    const after = opened.get(name)
    const sent = member(value, name) !== undefined
    const same = after !== undefined && after === now
    if (now !== "" && !same && (prose === undefined || changes)) {
      const words = prose === undefined ? workspaceShown(now) : boundText(revealInvisible(now), maxHeldText)
      const cut = prose !== undefined && revealInvisible(now).length > maxHeldText ? `, first ${maxHeldText} characters` : ""
      facts.push(workspaceFact(`event:${name}`, `${label}${changes && (sent || replaces) ? " now" : ""}${cut}`, words))
      if (changes && replaces && !sent) facts.push(workspaceFact(`event:${name}:after`, `${label} after`, "(removed)"))
    }
    if (after === undefined) continue
    const called = changes && !same && now !== "" ? `${label} after` : label
    if (prose === undefined) facts.push(workspaceFact(`open:${name}`, called, after === "" ? "(empty)" : workspaceShown(after)))
    else agentText.push({ key: `body:${name}`, label: called, text: after === "" ? "(empty)" : revealInvisible(after) })
  }
  return {
    facts: [...facts, ...visible.flatMap(([name, v]) => (opened.has(name) ? [] : [workspaceFact(`member:${name}`, boundText(revealInvisible(name), 200), workspaceShown(valueText(v)))]))],
    agentText,
    unshown: unread ? wholeBody : [...members.flatMap(([name]) => (names.has(name) ? [] : [name])), ...(workspaceUploads(call.url) ? ["file content"] : [])],
  }
}

/** The path values the approval's other lines already show, or that say nothing. */
const shownVariables: ReadonlySet<string> = new Set(["userId", "fileId", "calendarId", "eventId", "ruleId"])

/** Each other thing the path names, by its id: scro reads none of them. */
export const workspaceIdFacts = (line: WorkspaceRequestLine): ReadonlyArray<IntentFact> =>
  [...line.variables].flatMap(([name, value]) => {
    if (shownVariables.has(name)) return []
    const collection = line.method.id.split(".").at(-2) ?? ""
    return [workspaceFact(`id:${name}`, name === "id" ? operationWords(`${collection.replace(/s$/, "")}_id`) : operationWords(name), workspaceShown(value), true)]
  })
