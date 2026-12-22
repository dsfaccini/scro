/**
 * The Google Workspace gate's intent: intent version 3 over its actions and
 * targets, plus the discovery method, the API and each recipient's place and
 * standing.
 *
 * The facts hold what the person judges: the message, the file's name, the
 * event, and each value the body and the query carry. A member that can hold
 * a secret, such as an SMTP password, is named and never shown.
 *
 * Also the gate's `retryRequest`: a client that sends a message again writes
 * a fresh MIME boundary, `Date` and `Message-ID`, so the fingerprint hashes
 * the preview's fingerprint in place of the body.
 */
import { Effect, Result, Schema } from "effect"
import type { AuthorizeRequest, MailPreview } from "../authorize-request"
import { utf8 } from "../digest"
import type { GatheredIntent, RetryRequest } from "../gate-module"
import { queryValue } from "../gcp/query"
import { isJsonObject, type JsonValue } from "../github/classify/json"
import { canonicalJson } from "../intent"
import { actionLabel, AgentText, IntentFact, IntentRequestV3, intentVersion, parseIntentWith, quoteSuppliedText, revealInvisible, stripInvisible } from "../intent-schema"
import { Mode } from "../mode"
import { boundText, loopholeText } from "../render-model"
import { type Unshown, unshownFact, wholeBody } from "../unshown"
import { type WorkspaceActionName, workspaceActions } from "./actions"
import { type WorkspaceAction, type WorkspaceClassification, type WorkspaceEvent, type WorkspaceFinding, workspaceTargetKinds } from "./classify"
import { workspaceFindingText } from "./findings"
import { WorkspaceTargetsSchema } from "./grant"
import { classifyWorkspaceCall, lookUpWorkspaceFile, type WorkspaceResolver } from "./lookup"
import { workspaceDocumentNames } from "./model"
import { WorkspaceActionNameSchema, WorkspaceCredential, type WorkspaceDecision, type WorkspacePolicy } from "./policy"
import { readWorkspaceLine } from "./read"
import { type WorkspaceSignedAction, workspaceSignedAction } from "./recheck"

export const WorkspaceIntentAction = Schema.Struct({
  action: WorkspaceActionNameSchema,
  operation: Schema.optionalKey(Schema.NonEmptyString),
  mode: Mode,
  /** The discovery method id. */
  method: Schema.NonEmptyString,
  targets: WorkspaceTargetsSchema,
  /** The path after the API's version. */
  resource: Schema.NonEmptyString,
  /** The targets scro cannot tell. */
  unknown: Schema.Array(Schema.Literals(workspaceTargetKinds)),
  /** How the request names the recipient. */
  party: Schema.optionalKey(
    Schema.Struct({
      as: Schema.NonEmptyString,
      standing: Schema.Literals(["account", "internal", "external"]),
      name: Schema.optionalKey(Schema.NonEmptyString),
    }),
  ),
  /** One of too many recipients for a rule or a grant. */
  crowd: Schema.optionalKey(Schema.Literal(true)),
})
export type WorkspaceIntentAction = typeof WorkspaceIntentAction.Type

export const WorkspaceIntent = Schema.Struct({
  version: Schema.Literal(intentVersion),
  agentId: Schema.NonEmptyString,
  instanceId: Schema.optionalKey(Schema.NonEmptyString),
  credential: WorkspaceCredential,
  request: Schema.Struct({
    ...IntentRequestV3.fields,
    /** The discovery method the classifier matched. */
    methodId: Schema.NonEmptyString,
    /** The discovery document, `{api}.{version}`. */
    document: Schema.Literals(workspaceDocumentNames),
    /** The account the request acts as. */
    account: Schema.optionalKey(Schema.NonEmptyString),
    /** The client's `user-agent`: the agent sets it, so it is a hint only. */
    userAgent: Schema.optionalKey(Schema.String),
  }),
  actions: Schema.Array(WorkspaceIntentAction),
  facts: Schema.Array(IntentFact),
  agentText: Schema.Array(AgentText),
})
export type WorkspaceIntent = typeof WorkspaceIntent.Type

export const parseWorkspaceIntent = parseIntentWith(WorkspaceIntent)

const maxUserAgent = 1024
const maxValue = 4096
/** How many body members an approval shows; the rest are named as unshown. */
const maxMembers = 64

/** The Google Workspace `retryRequest`: every header but `user-agent`; a message by what its recipients see. */
export const workspaceRetryRequest = (call: Pick<AuthorizeRequest, "headers" | "mail">): RetryRequest => {
  const { mail } = call
  const own = mail === undefined || mail.message === null ? undefined : Result.getOrUndefined(canonicalJson(retryBody(mail)))
  const dropped = own === undefined ? ["user-agent"] : ["user-agent", "content-type", "content-length"]
  return {
    headers: Object.fromEntries(Object.entries(call.headers).filter(([name]) => !dropped.includes(name))),
    body: own === undefined ? undefined : utf8(own),
  }
}

const retryBody = (mail: MailPreview) => ({
  fingerprint: mail.fingerprint,
  labelIds: mail.label_ids,
  ...(mail.draft_id === undefined ? {} : { draftId: mail.draft_id }),
  ...(mail.thread_id === undefined ? {} : { threadId: mail.thread_id }),
})

// ---------------------------------------------------------------- facts

const fact = (key: string, label: string, value: string, code = false): IntentFact => ({ key, label, value, code })
const shown = (text: string): string => boundText(revealInvisible(text), maxValue)

/** An address as the approval shows it: the address first, since the sender chooses the name. */
const addressText = (party: { readonly address: string; readonly name?: string }): string =>
  party.name === undefined || party.name === "" ? party.address : `${party.address}, named ${quoteSuppliedText(party.name)}`

const formatBytes = (n: number): string => `${String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ",")} bytes`

const mailFacts = (mail: MailPreview, account: string | undefined): { readonly facts: ReadonlyArray<IntentFact>; readonly agentText: ReadonlyArray<AgentText> } => {
  const { message } = mail
  if (message === null) return { facts: [], agentText: [] }
  const elsewhere = message.from.some((a) => a.address.toLowerCase() !== account)
  const labels = mail.label_ids
  return {
    facts: [
      fact("mail:subject", "Subject", message.subject === "" ? "(none)" : revealInvisible(message.subject)),
      ...(elsewhere ? [fact("mail:from", "From", message.from.map(addressText).join("; "))] : []),
      ...(message.reply_to.length === 0 ? [] : [fact("mail:reply-to", "Replies go to", message.reply_to.map(addressText).join("; "))]),
      ...message.attachments.map((a, i) =>
        fact(`mail:attachment:${i}`, `Attachment ${i + 1}`, `${a.name === "" ? "(no name)" : quoteSuppliedText(a.name)}, ${quoteSuppliedText(a.type)}, ${formatBytes(a.bytes)}, SHA-256 ${a.sha256}`),
      ),
      ...(message.link_hosts.length === 0 ? [] : [fact("mail:link-hosts", "Links and remote content", revealInvisible(message.link_hosts.join(", ")))]),
      ...(mail.draft_id === undefined ? [] : [fact("mail:draft", "Draft", shown(mail.draft_id), true)]),
      ...(mail.thread_id === undefined ? [] : [fact("mail:thread", "Thread", shown(mail.thread_id), true)]),
      ...(labels.length === 0 ? [] : [fact("mail:labels", "Labels", shown(labels.join(", ")), true)]),
    ],
    agentText: [
      ...(message.html_text === undefined ? [] : [{ key: "mail:html", label: "Message as most recipients see it (HTML part)", text: stripInvisible(message.html_text) }]),
      ...(message.text === "" && message.html_text !== undefined
        ? []
        : [{ key: "mail:text", label: message.html_text === undefined ? "Message" : "Plain-text part", text: stripInvisible(message.text) }]),
    ],
  }
}

/** Body members that can hold a secret: an approval names them and never shows them. */
const secretMembers: ReadonlySet<string> = new Set(["smtpMsa", "pkcs12", "encryptedKeyPassword", "privateKeyMetadata", "token"])

const valueText = (value: JsonValue): string => (typeof value === "string" ? value : JSON.stringify(value))

/** The members of a JSON body the approval shows, and what it leaves unseen. */
const bodyFacts = (call: AuthorizeRequest, classification: WorkspaceClassification): { readonly facts: ReadonlyArray<IntentFact>; readonly unshown: Unshown } => {
  const { body } = classification
  const upload = /^https:\/\/[^/]+\/(?:resumable\/)?upload\//i.test(call.url)
  if (body._tag === "Unread" || (body._tag === "Json" && !isJsonObject(body.value))) return { facts: [], unshown: wholeBody }
  const members = body._tag === "Json" && isJsonObject(body.value) ? Object.entries(body.value) : []
  const visible = members.filter(([name, value]) => !secretMembers.has(name) && valueText(value).length <= maxValue).slice(0, maxMembers)
  const names = new Set(visible.map(([name]) => name))
  return {
    facts: visible.map(([name, value]) => fact(`member:${name}`, boundText(revealInvisible(name), 200), shown(valueText(value)))),
    unshown: [...members.flatMap(([name]) => (names.has(name) ? [] : [name])), ...(upload ? ["file content"] : [])],
  }
}

/** Query parameters that change what the answer looks like, never what the call does. */
const quietParameters: ReadonlySet<string> = new Set(["alt", "fields", "prettyPrint", "quotaUser", "supportsAllDrives", "supportsTeamDrives", "uploadType", "conferenceDataVersion", "supportsAttachments", "maxAttendees"])

const queryFacts = (call: AuthorizeRequest): ReadonlyArray<IntentFact> => {
  const line = Result.getOrUndefined(readWorkspaceLine(call))
  if (line === undefined) return []
  return [...line.query.keys()].flatMap((name) => {
    if (quietParameters.has(name)) return []
    const value = Result.getOrElse(queryValue(line, name), () => "(not readable)")
    return [fact(`query:${name}`, boundText(revealInvisible(name), 200), shown(value ?? ""))]
  })
}

const eventFacts = (event: WorkspaceEvent | undefined): ReadonlyArray<IntentFact> =>
  event === undefined
    ? []
    : [
        fact("event:summary", "Event on the calendar", event.summary === "" ? "(no title)" : shown(event.summary)),
        ...(event.start === "" ? [] : [fact("event:start", "Starts", shown(event.start))]),
      ]

/** The findings that trigger an action's loophole warning; an action with a warning and no entry carries it always. */
const loopholeFindings: Readonly<Partial<Record<WorkspaceActionName, ReadonlyArray<WorkspaceFinding["kind"]>>>> = {
  "mail.settings_write": ["hides-mail", "alias-reply-to"],
  "calendar.share": ["public"],
}

/** The loophole warnings that apply: a send, a share or an invitation past the account carries its own. */
export const triggeredWorkspaceLoopholes = (actions: ReadonlyArray<WorkspaceActionName>, findings: ReadonlyArray<WorkspaceFinding>): ReadonlyArray<WorkspaceActionName> =>
  [...new Set(actions)].filter((action) => {
    if (workspaceActions[action].loophole === undefined) return false
    const when = loopholeFindings[action]
    return when === undefined || findings.some((f) => when.includes(f.kind))
  })

/** The actions whose approval needs the file's name: nobody can judge a share by a file id. */
const needsFileName: ReadonlySet<WorkspaceActionName> = new Set(["file.share", "file.unshare", "file.share_public", "file.transfer"])

const fileFacts = (call: AuthorizeRequest, decision: WorkspaceDecision): Effect.Effect<Pick<GatheredIntent, "facts" | "unreviewable">, never, WorkspaceResolver> => {
  const asked = decision.actions.filter((d) => d.mode === "ask" && d.action.targets.file !== undefined)
  const fileId = asked[0]?.action.targets.file
  if (fileId === undefined) return Effect.succeed({ facts: [], unreviewable: [] })
  return Effect.match(lookUpWorkspaceFile(call, fileId), {
    onSuccess: (file): Pick<GatheredIntent, "facts" | "unreviewable"> => ({
      facts: [
        fact("file:name", file.mimeType === "application/vnd.google-apps.folder" ? "Folder in Drive" : "File in Drive", shown(file.name)),
        fact("file:type", "File type", shown(file.mimeType), true),
      ],
      unreviewable: [],
    }),
    onFailure: ({ detail }) => {
      const strict = asked.find((d) => needsFileName.has(d.action.action))
      return strict === undefined
        ? { facts: [fact("finding:file-unread", "Finding: File not named", `scro could not read the file's name: ${detail}`)], unreviewable: [] }
        : {
            facts: [],
            unreviewable: [
              `scro: denied ${strict.action.action}: scro could not read the file's name, so nobody can see what the request shares (${detail})\nIf the file exists, send the same request again in a minute, and tell the person if it fails again.`,
            ],
          }
    },
  })
}

/** The facts a Google Workspace approval signs, less the file lookup's. */
export const workspaceFacts = (
  call: AuthorizeRequest,
  classification: WorkspaceClassification,
  actions: ReadonlyArray<WorkspaceActionName>,
): Pick<GatheredIntent, "facts" | "agentText"> => {
  const mail = call.mail === undefined ? { facts: [], agentText: [] } : mailFacts(call.mail, call.google_account?.toLowerCase())
  const body = call.mail === undefined ? bodyFacts(call, classification) : { facts: [], unshown: [] }
  return {
    facts: [
      ...mail.facts,
      ...eventFacts(classification.event),
      ...unshownFact(body.unshown),
      ...body.facts,
      ...queryFacts(call),
      ...classification.findings.map((finding, i) => {
        const { label, text } = workspaceFindingText(finding)
        return fact(`finding:${i}:${finding.kind}`, `Finding: ${label}`, boundText(text, maxValue))
      }),
      ...triggeredWorkspaceLoopholes(actions, classification.findings).flatMap((action) => {
        const { loophole } = workspaceActions[action]
        return loophole === undefined ? [] : [fact(`loophole:${action}`, `Loophole warning: ${action}`, loopholeText(loophole))]
      }),
    ],
    agentText: mail.agentText,
  }
}

export const gatherWorkspaceIntent = (call: AuthorizeRequest, decision: WorkspaceDecision, policy: WorkspacePolicy): Effect.Effect<GatheredIntent, never, WorkspaceResolver> =>
  Effect.gen(function* () {
    const classified = yield* Effect.result(classifyWorkspaceCall(call, policy))
    if (Result.isFailure(classified)) {
      return { facts: [], agentText: [], unreviewable: [`scro: could not classify the request again: ${classified.failure.message}`] }
    }
    const own = workspaceFacts(
      call,
      classified.success,
      decision.actions.map((d) => d.action.action),
    )
    const file = yield* fileFacts(call, decision)
    return { facts: [...file.facts, ...own.facts], agentText: own.agentText, unreviewable: file.unreviewable }
  })

export const buildWorkspaceIntent = (input: {
  readonly call: AuthorizeRequest
  readonly url: string
  readonly decision: WorkspaceDecision
  readonly gathered: GatheredIntent
  readonly credential: WorkspaceCredential
  readonly bodyHmac: string
}): WorkspaceIntent => {
  const { call, decision, gathered } = input
  const userAgent = call.headers["user-agent"]
  const line = Result.getOrUndefined(readWorkspaceLine(call))
  return {
    version: intentVersion,
    agentId: call.agent_id,
    ...(call.instance_id === undefined ? {} : { instanceId: call.instance_id }),
    credential: input.credential,
    request: {
      method: call.method.toUpperCase(),
      url: input.url,
      sentUrl: call.url,
      bodyHmac: input.bodyHmac,
      bodyTruncated: call.body_truncated,
      methodId: line?.method.id ?? "unclassified",
      document: line?.document ?? "gmail.v1",
      ...(call.google_account === undefined ? {} : { account: call.google_account }),
      ...(userAgent === undefined ? {} : { userAgent: boundText(userAgent, maxUserAgent) }),
    },
    actions: decision.actions.map(({ action, mode }) => ({
      action: action.action,
      ...(action.operation === undefined ? {} : { operation: action.operation }),
      mode,
      method: action.method,
      targets: action.targets,
      resource: action.resource,
      unknown: action.unknown,
      ...(action.party === undefined ? {} : { party: action.party }),
      ...(action.crowd === undefined ? {} : { crowd: action.crowd }),
    })),
    facts: gathered.facts,
    agentText: gathered.agentText,
  }
}

// ---------------------------------------------------------------- reading an intent back

/** The intent's actions as the policy and grants read them, rebuilt from the signed bytes. */
export const workspaceIntentActions = (intent: WorkspaceIntent): ReadonlyArray<WorkspaceAction> =>
  intent.actions.map(({ mode: _mode, ...action }) => ({ ...action, unresolved: [] }))

/** The actions as the person signed them: what the re-check and the standing deny compare. */
export const workspaceIntentSignedActions = (intent: WorkspaceIntent): ReadonlyArray<WorkspaceSignedAction> => workspaceIntentActions(intent).map(workspaceSignedAction)

export const workspaceIntentSubject = (intent: WorkspaceIntent): string =>
  Result.getOrElse(
    canonicalJson({ agentId: intent.agentId, actions: workspaceIntentSignedActions(intent).map((a) => ({ action: actionLabel(a), targets: a.targets })) }),
    () => "",
  )

/** An action and what it reaches, in a few words: `mail.send to ana@example.com`. */
export const workspaceActionWhere = (action: Pick<WorkspaceAction, "action" | "operation" | "targets">): string => {
  const { recipient, audience, file, folder, calendar, event } = action.targets
  const parts = [
    ...(file === undefined ? [] : [`of file ${file}`]),
    ...(folder === undefined ? [] : [`into folder ${folder}`]),
    ...(event === undefined ? [] : [`of event ${event}`]),
    ...(calendar === undefined ? [] : [`on calendar ${calendar}`]),
    ...(recipient === undefined ? (audience === undefined ? [] : [`to ${audience}`]) : [`to ${recipient}`]),
  ]
  return revealInvisible([actionLabel(action), ...parts].join(" "))
}

export const workspaceIntentSummary = (intent: WorkspaceIntent): string => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  const [first, ...rest] = asked.length > 0 ? asked : intent.actions
  if (first === undefined) return `${intent.request.methodId} ${intent.request.url}`
  const line = workspaceActionWhere(first)
  return rest.length === 0 ? line : `${line} (+${rest.length} more)`
}

export const workspaceIntentMatchesCredential = (intent: WorkspaceIntent, credential: WorkspaceCredential): boolean => intent.credential.id === credential.id
