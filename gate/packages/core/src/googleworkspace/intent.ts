/**
 * The Google Workspace gate's intent: intent version 3 over its actions and
 * targets, plus the discovery method, the API and each recipient's place and
 * standing.
 *
 * The facts hold what the person judges: the message, the file's name, the
 * event, and each value the body and the query carry (`facts.ts`).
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
import { canonicalJson } from "../intent"
import { actionLabel, AgentText, IntentFact, IntentRequestV3, intentVersion, parseIntentWith, quoteSuppliedText, revealInvisible, stripInvisible } from "../intent-schema"
import { Mode } from "../mode"
import { boundText, loopholeText } from "../render-model"
import { unshownFact } from "../unshown"
import { type WorkspaceActionName, workspaceActions } from "./actions"
import { type WorkspaceAction, type WorkspaceClassification, type WorkspaceFinding, workspaceTargetKinds } from "./classify"
import { workspaceBodyFacts, workspaceFact, workspaceIdFacts, workspaceShown } from "./facts"
import { workspaceFindingText } from "./findings"
import { workspaceGrantIssue, WorkspaceTargetsSchema } from "./grant"
import { classifyWorkspaceCall, lookUpWorkspaceFile, type WorkspaceResolver } from "./lookup"
import { workspaceDocumentNames } from "./model"
import { WorkspaceActionNameSchema, WorkspaceCredential, type WorkspaceDecision, workspaceGrantCapFor, type WorkspacePolicy } from "./policy"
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

const fact = workspaceFact
const shown = workspaceShown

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
        fact(`mail:attachment:${i}`, `Attachment ${i + 1}`, `${a.name === "" ? "(no name)" : quoteSuppliedText(a.name)}, ${quoteSuppliedText(a.type)}, ${formatBytes(a.bytes)}`),
      ),
      ...message.attachments.map((a, i) => fact(`digest:attachment:${i}`, `Attachment ${i + 1} SHA-256`, a.sha256, true)),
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

/** The findings that trigger an action's loophole warning; an action with a warning and no entry carries it always. */
const loopholeFindings: Readonly<Partial<Record<WorkspaceActionName, ReadonlyArray<WorkspaceFinding["kind"]>>>> = {
  "mail.settings_write": ["hides-mail", "alias-reply-to"],
  "calendar.share": ["public"],
}

/** The actions whose warning is about an internal recipient, with the risk an approval names; the rest of the policy page's text is a finding here. */
const internalRisks: Readonly<Partial<Record<WorkspaceActionName, string>>> = {
  "mail.send": "An internal address can be a group with members outside the organization, or can forward its mail outside it.",
  "event.invite": "An internal guest can be a group with members outside the organization.",
}

/** The actions whose narrower alternative is a narrower rule. */
const narrowerRules: ReadonlySet<WorkspaceActionName> = new Set(["mail.send", "file.write", "file.share", "event.invite"])

/** The loophole warnings that apply: a send's or an invitation's only when it reaches an internal recipient. */
export const triggeredWorkspaceLoopholes = (
  actions: ReadonlyArray<Pick<WorkspaceAction, "action" | "party">>,
  findings: ReadonlyArray<WorkspaceFinding>,
): ReadonlyArray<WorkspaceActionName> =>
  [...new Set(actions.map((a) => a.action))].filter((action) => {
    if (workspaceActions[action].loophole === undefined) return false
    if (internalRisks[action] !== undefined) return actions.some((a) => a.action === action && a.party?.standing === "internal")
    const when = loopholeFindings[action]
    return when === undefined || findings.some((f) => when.includes(f.kind))
  })

/** Whether the approval can offer a rule or a grant: only for one asked action that can get one. */
const offersScope = (decision: WorkspaceDecision, policy: WorkspacePolicy): boolean => {
  const [only, ...rest] = decision.actions.filter((d) => d.mode === "ask")
  return only !== undefined && rest.length === 0 && workspaceGrantCapFor(policy, only.action.action) !== "none" && workspaceGrantIssue(only.action) === undefined
}

const loopholeFact = (action: WorkspaceActionName, scoped: boolean): ReadonlyArray<IntentFact> => {
  const { loophole } = workspaceActions[action]
  if (loophole === undefined) return []
  const { narrower } = loophole
  const told = { risk: internalRisks[action] ?? loophole.risk, ...(narrower === undefined || (narrowerRules.has(action) && !scoped) ? {} : { narrower }) }
  return [fact(`loophole:${action}`, `Loophole warning: ${action}`, loopholeText(told))]
}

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
              `scro: denied ${strict.action.action}: scro could not read the file's name, so nobody can see which file the request is about (${detail})\nIf the file exists, send the same request again in a minute, and tell the person if it fails again.`,
            ],
          }
    },
  })
}

/** The facts a Google Workspace approval signs, less the file lookup's. */
export const workspaceFacts = (
  call: AuthorizeRequest,
  classification: WorkspaceClassification,
  decision: WorkspaceDecision,
  policy: WorkspacePolicy,
): Pick<GatheredIntent, "facts" | "agentText"> => {
  const line = Result.getOrUndefined(readWorkspaceLine(call))
  const body = call.mail === undefined ? workspaceBodyFacts(call, classification) : { facts: [], agentText: [], unshown: [] }
  const mail = call.mail === undefined ? { facts: [], agentText: body.agentText } : mailFacts(call.mail, call.google_account?.toLowerCase())
  const scoped = offersScope(decision, policy)
  return {
    facts: [
      ...mail.facts,
      ...unshownFact(body.unshown),
      ...body.facts,
      ...(line === undefined ? [] : workspaceIdFacts(line)),
      ...queryFacts(call),
      ...classification.findings.map((finding, i) => {
        const { label, text } = workspaceFindingText(finding)
        return fact(`finding:${i}:${finding.kind}`, `Finding: ${label}`, boundText(text, maxValue))
      }),
      ...triggeredWorkspaceLoopholes(
        decision.actions.map((d) => d.action),
        classification.findings,
      ).flatMap((action) => loopholeFact(action, scoped)),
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
    const own = workspaceFacts(call, classified.success, decision, policy)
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

/** How an action's audience stands to it: what the approval calls it, and the word before it. */
export const workspaceAudienceWords = ({ action, targets }: Pick<WorkspaceAction, "action" | "targets">): { readonly label: string; readonly by: string } => {
  if (action === "watch") return { label: "Notifies", by: "to" }
  if (action === "mail.forward_write") return { label: "Forwards mail to", by: "to" }
  if (action === "calendar.destroy") return { label: "New owner", by: "to" }
  return action === "file.unshare" || targets.role === "none" ? { label: "Removes access of", by: "from" } : { label: "Gives access to", by: "to" }
}

type Placed = Pick<WorkspaceAction, "action" | "operation" | "targets">

const actionWhere = (action: Placed, named: { readonly file?: string; readonly event?: string } = {}): string => {
  const { recipient, audience, file, folder, calendar, event, destination } = action.targets
  const parts = [
    ...(file === undefined ? [] : [`of file ${named.file ?? file}`]),
    ...(folder === undefined ? [] : [`into folder ${folder}`]),
    ...(event === undefined && named.event === undefined ? [] : [`of event ${named.event ?? event ?? ""}`]),
    ...(calendar === undefined ? [] : [`on calendar ${calendar}`]),
    ...(destination === undefined ? [] : [`to calendar ${destination}`]),
    ...(recipient === undefined ? (audience === undefined ? [] : [`${workspaceAudienceWords(action).by} ${audience}`]) : [`to ${recipient}`]),
  ]
  return revealInvisible([actionLabel(action), ...parts].join(" "))
}

/** An action and what it reaches, in a few words, each file and event by its id: `mail.send to ana@example.com`. */
export const workspaceActionWhere = (action: Placed): string => actionWhere(action)

/** The action an approval leads with, by its index: the first that asks for an external recipient, else the first that asks. */
export const workspaceLeadAction = (intent: WorkspaceIntent): number => {
  const external = intent.actions.findIndex((a) => a.mode === "ask" && a.party?.standing === "external")
  return Math.max(0, external >= 0 ? external : intent.actions.findIndex((a) => a.mode === "ask"))
}

const maxName = 80

/** A name Google or the request gives, on one line in quotation marks it cannot close. */
const quoted = (name: string): string => `“${boundText(revealInvisible(name.replace(/[“”]/g, '"').replace(/[\s\u2028\u2029]+/g, " ")), maxName)}”`

/** The file and the event of a request by the names Google gave them, and a new event by the title the request sets. */
const intentNames = (intent: WorkspaceIntent): { readonly file?: string; readonly event?: string } => {
  const value = (key: string) => intent.facts.find((f) => f.key === key)?.value
  const file = value("file:name")
  const event = value("event:summary") ?? value("open:summary")
  const start = value("event:start") ?? value("open:start")
  return { ...(file === undefined ? {} : { file: quoted(file) }), ...(event === undefined ? {} : { event: `${quoted(event)}${start === undefined ? "" : ` (${boundText(start, maxName)})`}` }) }
}

/** The other actions of a request, counted by whom they reach: ` (+1 external, 2 internal)`. */
const othersText = (others: ReadonlyArray<WorkspaceIntentAction>): string => {
  const count = (standing: string | undefined) => others.filter((a) => a.party?.standing === standing).length
  const parts = [
    [count("external"), "external"],
    [count("internal"), "internal"],
    [count("account"), "to this account"],
    [count(undefined), "more"],
  ].flatMap(([n, what]) => (n === 0 ? [] : [`${n} ${what}`]))
  return parts.length === 0 ? "" : ` (+${parts.join(", ")})`
}

const summaryWith = (intent: WorkspaceIntent, named: { readonly file?: string; readonly event?: string }): string => {
  const lead = workspaceLeadAction(intent)
  const first = intent.actions[lead]
  if (first === undefined) return `${intent.request.methodId} ${intent.request.url}`
  const asks = first.mode === "ask"
  const others = intent.actions.filter((a, i) => i !== lead && (!asks || a.mode === "ask"))
  return `${actionWhere(first, named)}${first.party?.standing === "external" ? ", external" : ""}${othersText(others)}`
}

/** The request in one line for the person: an external recipient first, a file and an event by name. */
export const workspaceIntentSummary = (intent: WorkspaceIntent): string => summaryWith(intent, intentNames(intent))

/** The request in one line for the agent: files and events by id, since the policy may deny it the names scro looked up. */
export const workspaceAgentSummary = (intent: WorkspaceIntent): string => summaryWith(intent, {})

export const workspaceIntentMatchesCredential = (intent: WorkspaceIntent, credential: WorkspaceCredential): boolean => intent.credential.id === credential.id
