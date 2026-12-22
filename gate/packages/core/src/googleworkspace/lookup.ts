/**
 * The Google Workspace gate's lookups: what the gate reads from Google
 * through the read-through fetch (`proxy/docs/seam.md` §2), with the one
 * credential the call would use.
 *
 * - **An event,** before a change to it is classified: a patch need not name
 *   the guests it reaches, and an event id does not say whether it is a
 *   whole series. Nothing decides the change without it.
 * - **A file's name and type,** when an approval opens: a file id tells the
 *   person nothing. No rule reads it.
 * - **Nothing else.** The read-through fetch covers those two paths only, so
 *   an approval says that scro cannot tell which message a request trashes,
 *   or whose access it takes away.
 * - **Fail closed.** A change to an event whose lookup fails is refused, and
 *   so is an approval to share, publish, hand over or unshare a file. For
 *   any other change to a file the approval says what scro could not read.
 *   An answer signed with another credential stamp than the call's fails.
 */
import { Context, Effect, Result, Schema } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import type { Unclassified } from "../gate-module"
import { member, stringMember } from "../gcp/body"
import { unclassified } from "../gcp/query"
import { decodeUtf8, isJsonObject, type JsonValue, parseStrictJsonText } from "../github/classify/json"
import { classifyWorkspaceRead, readWorkspaceCall, type WorkspaceClassification, type WorkspaceEvent, workspaceDeclines, type WorkspaceEventRef, workspaceGuests } from "./classify"
import type { WorkspacePolicy } from "./policy"
import { workspaceApisHost } from "./read"
import { workspaceWhen } from "./when"

/** Google's answer, as the proxy process relays it. */
export interface WorkspaceLookupAnswer {
  readonly status: number
  readonly body: Uint8Array
  /** The credential stamp of the credential the proxy process used (seam §2). */
  readonly stamp?: string
}

/** Why a lookup gave no answer: what it read and a status, never a body or a secret. */
export class WorkspaceLookupFailed extends Schema.TaggedError<WorkspaceLookupFailed>()("WorkspaceLookupFailed", { detail: Schema.String }) {}

/**
 * The Google Workspace gate's resolver: one read-through fetch `GET` with a
 * credential. The live one sends the envelope to the proxy process's fetch
 * listener.
 */
export class WorkspaceResolver extends Context.Service<
  WorkspaceResolver,
  { readonly fetch: (credentialId: string, url: string) => Effect.Effect<WorkspaceLookupAnswer, WorkspaceLookupFailed> }
>()("@scro/core/googleworkspace/WorkspaceResolver") {}

/** A resolver that fails every lookup: no proxy process to read through. */
export const unavailableWorkspaceResolver: WorkspaceResolver["Service"] = WorkspaceResolver.of({
  fetch: () => Effect.fail(new WorkspaceLookupFailed({ detail: "scro reads nothing through the proxy process" })),
})

/** The paths the gate `GET`s on `www.googleapis.com`. */
export const workspaceFetchPaths: ReadonlyArray<string> = ["/drive/v3/files/*", "/calendar/v3/calendars/*/events/*"]

export const workspaceFileUrl = (fileId: string): string => `https://${workspaceApisHost}/drive/v3/files/${encodeURIComponent(fileId)}?supportsAllDrives=true`

export const workspaceEventUrl = (ref: WorkspaceEventRef): string =>
  `https://${workspaceApisHost}/calendar/v3/calendars/${encodeURIComponent(ref.calendarId)}/events/${encodeURIComponent(ref.eventId)}`

type LookupCall = Pick<AuthorizeRequest, "credential_ids" | "credential_stamps">

/** Sends one lookup with the call's one credential and returns the JSON object of a `200`. */
const send = (call: LookupCall, what: string, url: string): Effect.Effect<JsonValue, WorkspaceLookupFailed, WorkspaceResolver> =>
  Effect.gen(function* () {
    const failed = (detail: string) => Effect.fail(new WorkspaceLookupFailed({ detail }))
    const [credentialId] = call.credential_ids
    if (call.credential_ids.length !== 1) return yield* failed("the call offers several credentials")
    const resolver = yield* WorkspaceResolver
    const answer = yield* resolver.fetch(credentialId, url)
    const stamp = call.credential_stamps[credentialId]
    if (stamp === undefined || answer.stamp !== stamp) return yield* failed(`Google's answer for ${what} came with another credential than the call's`)
    if (answer.status !== 200) return yield* failed(`Google answered the read of ${what} with ${answer.status}`)
    const text = decodeUtf8(answer.body)
    const parsed = text === undefined ? undefined : parseStrictJsonText(text)
    if (parsed === undefined || Result.isFailure(parsed) || !isJsonObject(parsed.success)) return yield* failed(`Google's answer for ${what} is not a JSON object`)
    return parsed.success
  })

/** An event as Calendar's `events.get` answers it. */
const eventOf = (value: JsonValue, account: string | undefined, calendarId: string): WorkspaceEvent | undefined => {
  const attendees = workspaceGuests(member(value, "attendees"), account)
  const held = member(value, "organizer")
  const organizers = workspaceGuests(held === undefined || held === null ? undefined : [held], account)
  if (attendees === undefined || organizers === undefined) return undefined
  const known = [calendarId, ...attendees.guests.map((g) => g.address)].map((address) => address.toLowerCase())
  const organizer = organizers.guests.find((o) => !known.includes(o.address.toLowerCase()))
  const declines = workspaceDeclines(value)
  const recurrence = member(value, "recurrence")
  return {
    summary: stringMember(value, "summary") ?? "",
    start: workspaceWhen(member(value, "start"), "start") ?? "",
    end: workspaceWhen(member(value, "end"), "end") ?? "",
    location: stringMember(value, "location") ?? "",
    description: stringMember(value, "description") ?? "",
    extent:
      Array.isArray(recurrence) && recurrence.length > 0 ? "a series of events" : member(value, "recurringEventId") === undefined ? "one event" : "one event of a series",
    guests: attendees.guests,
    ...(organizer === undefined ? {} : { organizer }),
    ...(declines === undefined ? {} : { declines }),
    unnamedGuests: attendees.unnamed || organizers.unnamed || member(value, "attendeesOmitted") === true,
  }
}

const notRead = (detail: string): Unclassified =>
  unclassified(
    "lookup",
    `scro could not read the event it changes, so nobody can see whom the change reaches (${detail})\nIf the event exists, send the same request again in a minute, and tell the person if it fails again.`,
  )

/** The classifier with its lookup: the event a change acts on, read once with the call's one credential. */
export const classifyWorkspaceCall = (
  call: AuthorizeRequest,
  policy: Pick<WorkspacePolicy, "internalDomains">,
): Effect.Effect<WorkspaceClassification, Unclassified, WorkspaceResolver> =>
  Effect.gen(function* () {
    const read = yield* Effect.fromResult(readWorkspaceCall(call))
    if (read.needs === undefined) return yield* Effect.fromResult(classifyWorkspaceRead(read, policy.internalDomains))
    const answer = yield* Effect.mapError(send(call, "the event", workspaceEventUrl(read.needs)), (error) => notRead(error.detail))
    const event = eventOf(answer, read.account, read.needs.calendarId)
    if (event === undefined) return yield* Effect.fail(notRead("Google's answer lists its guests in a form scro does not know"))
    return yield* Effect.fromResult(classifyWorkspaceRead(read, policy.internalDomains, event))
  })

/** A file as the approval names it. */
export interface WorkspaceFile {
  readonly name: string
  readonly mimeType: string
}

/** A file's name and type, or why scro could not read them. */
export const lookUpWorkspaceFile = (call: LookupCall, fileId: string): Effect.Effect<WorkspaceFile, WorkspaceLookupFailed, WorkspaceResolver> =>
  Effect.flatMap(send(call, "the file", workspaceFileUrl(fileId)), (value) => {
    const name = stringMember(value, "name")
    const mimeType = stringMember(value, "mimeType")
    return name === undefined || mimeType === undefined
      ? Effect.fail(new WorkspaceLookupFailed({ detail: "Google's answer names no file name and type" }))
      : Effect.succeed({ name, mimeType })
  })
