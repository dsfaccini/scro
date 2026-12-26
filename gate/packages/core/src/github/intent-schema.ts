/**
 * GitHub's intent (D6, D29): the generic intent of `../intent-schema.ts` over
 * GitHub's actions and targets, and the lines the approval page, the queue
 * and notifications read from it.
 *
 * - `facts` carry what scro looked up (PR base and head, labels), keyed like
 *   `pr:octo/hello#12:base`.
 * - `agentText` carries text the agent wrote (a PR title).
 * - `credential`: the credential the request goes out with, and the owner
 *   the policy maps it to (D186). An approval is for that token only.
 */
import { Result, Schema } from "effect"
import { canonicalJson, type CanonicalJsonError } from "../intent"
import {
  actionLabel,
  type AgentText,
  buildIntentWith,
  type IntentFact,
  type IntentRequestV3,
  intentActionSchema,
  intentSchemas,
  parseIntentWith,
  revealInvisible,
} from "../intent-schema"
import { operationWords } from "../render-model"
import { ActionName } from "./actions"
import { Owner, Targets } from "./classified-action"
import { restOperations } from "./classify/rest-routes.gen"
import { unpublishedOperations } from "./classify/rest-routes-unpublished"
import type { Decision } from "./policy"

export {
  actionLabel,
  AgentText,
  IntentFact,
  IntentRequest,
  IntentRequestV3,
  intentVersion,
  invisibleCount,
  revealInvisible,
  stripInvisible,
} from "../intent-schema"

export const IntentAction = intentActionSchema(ActionName, Targets)
export type IntentAction = typeof IntentAction.Type

/** the credential a request goes out with. */
export const IntentCredential = Schema.Struct({
  id: Schema.NonEmptyString,
  /** The owner the policy maps the credential to; absent when it maps none. */
  owner: Schema.optionalKey(Owner),
})
export type IntentCredential = typeof IntentCredential.Type

export const { IntentV1, IntentV2, IntentV3, Intent } = intentSchemas(IntentAction, IntentCredential)
export type IntentV2 = typeof IntentV2.Type
export type IntentV3 = typeof IntentV3.Type
export type Intent = typeof Intent.Type

export const buildIntent = (input: {
  readonly agentId: string
  readonly instanceId?: string | undefined
  readonly request: IntentRequestV3
  readonly decision: Decision
  readonly facts: ReadonlyArray<IntentFact>
  readonly agentText: ReadonlyArray<AgentText>
  readonly credential: IntentCredential
}): IntentV3 => buildIntentWith(input)

/** The intent's canonical JSON: the bytes the page renders and the challenge covers. */
export const intentText = (intent: Intent): Result.Result<string, CanonicalJsonError> =>
  canonicalJson(intent)

/** Parses canonical intent JSON. Fails on non-canonical text or an unknown version. */
export const parseIntent: (text: string) => Result.Result<Intent, CanonicalJsonError> = parseIntentWith(Intent)

/** What the pages and the vault page call each target key. */
export const targetLabels: { readonly [K in keyof Targets]-?: string } = {
  owner: "Owner",
  repo: "Repository",
  nodeId: "Node id",
  pr: "Pull request",
  base: "Base branch",
  headRepo: "Head branch's repository",
  headSha: "Head commit",
  sha: "Commit",
  branch: "Branch",
  tag: "Tag",
  ref: "Ref",
  label: "Label",
  labelId: "Label id",
  releaseId: "Release id",
  assets: "Release assets",
  environment: "Environment",
  workflow: "Workflow",
  inputs: "Dispatch inputs",
  runId: "Workflow run id",
  event: "Run triggered by",
  context: "Status context",
  state: "Status state",
  secret: "Secret",
  variable: "Variable",
  variableStore: "Variables of",
  value: "New value",
  defaultBranch: "Default branch",
  forced: "Drops commits (force push)",
  sensitive: "Changes a sensitive path",
  command: "Bot command",
  bot: "Bot",
  renamedFrom: "Renamed from",
  tagRun: "Run on a tag",
  author: "Author",
  viewer: "Vaulted account",
  kind: "Delete or minimize",
}

const describedTargets = [
  "base",
  "branch",
  "tag",
  "ref",
  "label",
  "renamedFrom",
  "environment",
  "workflow",
  "event",
  "context",
  "state",
  "secret",
  "variable",
  "bot",
  "command",
  "kind",
  "author",
] as const satisfies ReadonlyArray<keyof Targets>

/** An action's target in one line: `octo/hello#12 base main`, `octo/hello branch feat`. */
export const targetLabel = (targets: Targets): string => {
  const where = `${targets.repo ?? targets.owner ?? ""}${targets.pr === undefined ? "" : `#${targets.pr}`}`
  const parts = describedTargets.flatMap((key) => {
    const value = targets[key]
    return value === undefined ? [] : [`${key} ${revealInvisible(value)}`]
  })
  return [where, ...parts].filter((p) => p !== "").join(" ")
}

const factValue = (intent: Intent, key: string): string | undefined => intent.facts.find((f) => f.key === key)?.value

/**
 * One action's target in one line, enriched with verified identifier facts
 * from the intent when the action's own targets leave out what the person
 * cares about: e.g. `repo.create` names
 * `owner/name (public)`, `repo.fork` names `source → owner/fork`, `gist.write`
 * names visibility and files or the gist id, `release.delete` names the tag,
 * `access.remove` names the user. Carries no free text the agent wrote.
 */
export const intentTargetLabel = (action: IntentAction, intent: Intent): string => {
  const base = targetLabel(action.targets)
  const append = (extra: string) => [base, extra].filter((p) => p !== "").join(" ")
  switch (action.action) {
    case "repo.create": {
      const repo = factValue(intent, "repo-create:repo")
      const visibility = factValue(intent, "repo-create:visibility")
      const name = repo === undefined ? base : revealInvisible(repo)
      return visibility === undefined ? name : `${name} (${revealInvisible(visibility)})`.trim()
    }
    case "repo.fork": {
      const source = factValue(intent, "repo-fork:source")
      const dest = factValue(intent, "repo-fork:repo")
      if (source !== undefined && dest !== undefined) return `${revealInvisible(source)} → ${revealInvisible(dest)}`
      if (source !== undefined) return `${revealInvisible(source)} → ${base}`.trim()
      return dest === undefined ? base : revealInvisible(dest)
    }
    case "gist.write": {
      const visibility = factValue(intent, "gist:gist-visibility")
      const files = factValue(intent, "gist:files")
      const id = factValue(intent, "gist:id")
      const parts = [
        ...(visibility === undefined ? [] : [revealInvisible(visibility)]),
        ...(id === undefined ? [] : [`gist ${revealInvisible(id)}`]),
        ...(files === undefined ? [] : [revealInvisible(files)]),
      ]
      return parts.length === 0 ? base : parts.join(" ")
    }
    case "release.delete": {
      const tag = factValue(intent, "release-delete:tag")
      if (tag !== undefined) return append(`tag ${revealInvisible(tag)}`)
      const asset = factValue(intent, "release-delete:asset")
      return asset === undefined ? base : append(`asset ${revealInvisible(asset)}`)
    }
    case "access.remove": {
      const user = factValue(intent, "access-remove:user")
      return user === undefined ? base : append(`user ${revealInvisible(user)}`)
    }
    case "workflow.approve": {
      const workflow = factValue(intent, "workflow-approve:workflow")
      return workflow === undefined ? base : append(`workflow ${revealInvisible(workflow)}`)
    }
    case "environment.approve": {
      const state = factValue(intent, "environment-approve:state")
      const env = action.targets.environment === undefined ? factValue(intent, "environment-approve:environment") : undefined
      const extra = [
        ...(env === undefined ? [] : [`environment ${revealInvisible(env)}`]),
        ...(state === undefined ? [] : [revealInvisible(state)]),
      ].join(" ")
      return extra === "" ? base : append(extra)
    }
    case "deployment.create": {
      const ref = factValue(intent, "deployment:ref")
      return ref === undefined ? base : append(`ref ${revealInvisible(ref)}`)
    }
    default:
      return base
  }
}

/**
 * The intent in one line, for notifications and the queue: the actions that
 * need approval with their targets. Carries no text the agent wrote.
 */
export const intentSummary = (intent: Intent): string => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  const shown = asked.length > 0 ? asked : intent.actions
  const [first, ...rest] = shown
  if (first === undefined) return `${intent.request.method} ${intent.request.url}`
  const line = `${actionLabel(first)} ${intentTargetLabel(first, intent)}`.trim()
  const summary = rest.length === 0 ? line : `${line} (+${rest.length} more)`
  const deploymentRefs = intent.facts.flatMap((fact) => /^deployment:\d+:ref$/.test(fact.key) ? [revealInvisible(fact.value)] : [])
  return deploymentRefs.length === 0 ? summary : `${summary} · deployment refs ${[...new Set(deploymentRefs)].join(", ")}`
}

/** The key of the fact that names the GitHub operations a write calls (`requestOperations`). */
export const operationFactKey = "github:operation"

/** The fact that names the GitHub operations a write calls; none for a read or a git request. */
export const operationFact = (operations: ReadonlyArray<string>): ReadonlyArray<IntentFact> =>
  operations.length === 0 ? [] : [{ key: operationFactKey, label: "GitHub operation", value: operations.join(", "), code: true }]

/** What a REST category names when its operation id is one verb, such as `pulls/merge`. */
const categoryNouns: Readonly<Record<string, string>> = { pulls: "pull request", checks: "check run" }

/** The area word added when two GitHub REST operations share an OpenAPI summary. */
const areaLabels: Readonly<Record<string, string>> = {
  actions: "Actions",
  agents: "agents",
  codespaces: "Codespaces",
  dependabot: "Dependabot",
  orgs: "organization",
  users: "user",
}

const articleFor = (word: string): "a" | "an" => (/^[aeiou]/i.test(word) ? "an" : "a")

const qualifySummary = (summary: string, area: string): string => {
  const label = areaLabels[area] ?? operationWords(area).toLowerCase()
  if (/\ban?\s+(repository|organization)\b/.test(summary)) {
    return summary.replace(/\ban?\s+(repository|organization)\b/, (_, noun: string) => `${articleFor(label)} ${label} ${noun}`)
  }
  if (/\battestations\b/.test(summary)) {
    return summary.replace(/\battestations\b/, `${label} attestations`)
  }
  return `${summary} (${label})`
}

const buildRestOperationTitles = (): ReadonlyMap<string, string> => {
  const writes = [...restOperations, ...unpublishedOperations].filter((op) => op.method !== "GET" && op.summary !== undefined)
  const summaryOps = new Map<string, Set<string>>()
  for (const op of writes) {
    const key = (op.summary ?? "").toLowerCase()
    const ids = summaryOps.get(key) ?? new Set<string>()
    ids.add(op.operationId)
    summaryOps.set(key, ids)
  }
  const titles = new Map<string, string>()
  for (const op of writes) {
    const summary = op.summary ?? ""
    const shared = (summaryOps.get(summary.toLowerCase())?.size ?? 0) > 1
    if (!shared) {
      titles.set(op.operationId, summary)
      continue
    }
    const slash = op.operationId.indexOf("/")
    const area = slash === -1 ? op.operationId : op.operationId.slice(0, slash)
    titles.set(op.operationId, qualifySummary(summary, area))
  }
  return titles
}

const restOperationTitles = buildRestOperationTitles()

/** Natural English titles for GraphQL `*able` mutations whose camelCase names read awkwardly (C530). */
const graphqlOperationTitles: Readonly<Record<string, string>> = {
  addLabelsToLabelable: "Add labels",
  removeLabelsFromLabelable: "Remove labels",
  clearLabelsFromLabelable: "Clear labels",
  lockLockable: "Lock conversation",
  unlockLockable: "Unlock conversation",
  addAssigneesToAssignable: "Add assignees",
  removeAssigneesFromAssignable: "Remove assignees",
  replaceActorsForAssignable: "Replace assignees",
}

/**
 * One GitHub operation's approval title: GitHub's
 * OpenAPI `summary` for REST writes, qualified with its area when two
 * operations share a summary (e.g. "Delete an Actions repository secret"), or
 * natural English / `operationWords` for GraphQL mutations.
 */
export const githubOperationWords = (operation: string): string => {
  const known = restOperationTitles.get(operation)
  if (known !== undefined) return known
  const graphqlTitle = graphqlOperationTitles[operation]
  if (graphqlTitle !== undefined) return graphqlTitle
  const slash = operation.indexOf("/")
  if (slash === -1) return operationWords(operation)
  const category = operation.slice(0, slash)
  const id = operation.slice(slash + 1)
  if (id.includes("-")) return operationWords(id)
  return `${operationWords(id)} ${categoryNouns[category] ?? operationWords(category.replace(/s$/, "")).toLowerCase()}`
}

/** The operation words of what the intent's request calls, from its operation fact; `undefined` when it has none, as a git push. */
export const intentOperationWords = (intent: Intent): string | undefined => {
  const fact = intent.facts.find((f) => f.key === operationFactKey)
  if (fact === undefined) return undefined
  // Later operations go on in lower case, unless they start with an acronym.
  const words = fact.value.split(", ").map(githubOperationWords)
  return words.map((w, i) => (i > 0 && /^[A-Z][a-z]/.test(w) ? `${w.charAt(0).toLowerCase()}${w.slice(1)}` : w)).join(", ")
}

/**
 * The title of the PR or issue the intent acts on, as GitHub had it when the
 * agent asked: text from GitHub that a contributor or the agent may have
 * written (D214), already stripped of invisible characters. `undefined` when
 * the intent names no PR or issue scro looked up.
 */
export const intentTitle = (intent: Intent): string | undefined =>
  intent.agentText.find((t) => (t.key.startsWith("pr:") || t.key.startsWith("issue:")) && t.key.endsWith(":title"))?.text

/** Target keys that identify what an action acts on, as opposed to its current state. */
const identifyingTargets = [
  "owner",
  "repo",
  "pr",
  "branch",
  "tag",
  "ref",
  "label",
  "environment",
  "workflow",
  "event",
  "context",
  "secret",
  "variable",
  "variableStore",
  "command",
  "renamedFrom",
  "kind",
] as const satisfies ReadonlyArray<keyof Targets>

/**
 * What the intent asks about: the agent, and each action with the targets that
 * identify it. Two intents with one subject ask for the same action on the same
 * target, so the page can show what changed since the last approved one (spar
 * 3.3). A PR's head and base are state, not identity, except the new base of a
 * `pr.retarget`.
 */
export const intentSubject = (intent: Intent): string => {
  const subject = {
    agentId: intent.agentId,
    actions: intent.actions.map((a) => {
      const targets: Record<string, string | number> = {}
      for (const key of identifyingTargets) {
        const value = a.targets[key]
        if (value !== undefined) targets[key] = value
      }
      if (a.action === "pr.retarget" && a.targets.base !== undefined) targets.base = a.targets.base
      return { action: actionLabel(a), targets }
    }),
  }
  return Result.getOrElse(canonicalJson(subject), () => "")
}

interface IntentRow {
  readonly key: string
  readonly label: string
  readonly value: string
  /** Where the value came from, in words; set only on a row whose key says so (`sourcedSlot`). */
  readonly source?: string | undefined
  readonly sourced?: true
}

/** Where a fact or agent text came from, by its key, in words such as "from GitHub". */
export interface ChangeSources {
  readonly fact: (key: string) => string | undefined
  readonly text: (key: string) => string | undefined
}

/**
 * A release's notes and assets are one value under keys that say where scro
 * read it (`lookup-notes`, `request-notes`, `notes`; `assets-now`,
 * `assets`), so the changes compare them as one row: its slot.
 */
const sourcedSlot = (key: string): string | undefined => {
  const slot = /^(release:.+):(?:(?:lookup-|request-)?(notes)|(assets)(?:-now)?)$/.exec(key)
  return slot === null ? undefined : `${slot[1]}:${slot[2] ?? slot[3]}`
}

const sourcedRow = (kind: "fact" | "text", key: string, label: string, value: string, sources: ChangeSources | undefined): IntentRow => {
  const slot = sourcedSlot(key)
  return slot === undefined
    ? { key: `${kind}:${key}`, label, value }
    : { key: `slot:${slot}`, label, value, source: sources?.[kind](key), sourced: true }
}

/** The label of a change to a sourced row: each side's source, when it says one. */
const sourcedLabel = (label: string, before: string | undefined, after: string | undefined): string =>
  before === after
    ? after === undefined ? label : `${label} (${after})`
    : before === undefined ? `${label} (now ${after})`
      : after === undefined ? `${label} (was ${before})`
        : `${label} (${before} → ${after})`

/** The credential as the page shows it: `github-acme (owner acme)`. */
export const credentialLabel = (credential: IntentCredential): string =>
  credential.owner === undefined ? credential.id : `${credential.id} (owner ${credential.owner})`

const rows = (intent: Intent, sources?: ChangeSources): ReadonlyArray<IntentRow> => [
  { key: "request.url", label: "URL", value: intent.request.url },
  ...(intent.version === 3 ? [{ key: "request.sentUrl", label: "URL as sent", value: intent.request.sentUrl }] : []),
  ...(intent.version !== 1 ? [{ key: "credential", label: "GitHub token", value: credentialLabel(intent.credential) }] : []),
  "bodyHmac" in intent.request
    ? { key: "request.bodyHmac", label: "Body HMAC", value: intent.request.bodyHmac }
    : { key: "request.bodySha256", label: "Body SHA-256", value: intent.request.bodySha256 },
  ...intent.actions.flatMap((a, i) =>
    Object.entries(a.targets).map(([key, value]) => ({
      key: `action:${i}:${actionLabel(a)}:${key}`,
      label: `${actionLabel(a)} ${key}`,
      value: String(value),
    })),
  ),
  ...intent.facts.map((f) => sourcedRow("fact", f.key, f.label, f.value, sources)),
  ...intent.agentText.map((t) => sourcedRow("text", t.key, t.label, t.text, sources)),
]

export interface IntentChange {
  readonly label: string
  /** `null` when the earlier intent did not have it. */
  readonly before: string | null
  /** `null` when this intent does not have it. */
  readonly after: string | null
}

/**
 * Every shown value that differs between an earlier intent and this one. A
 * release's notes or assets that scro read from another source change as one
 * value, the label naming each side's source from `sources`.
 */
export const intentChanges = (before: Intent, after: Intent, sources?: ChangeSources): ReadonlyArray<IntentChange> => {
  const old = new Map(rows(before, sources).map((r) => [r.key, r]))
  const changes: Array<IntentChange> = []
  for (const row of rows(after, sources)) {
    const was = old.get(row.key)
    old.delete(row.key)
    if (was?.value !== row.value) {
      const label = row.sourced === true ? sourcedLabel(row.label, was?.source, row.source) : row.label
      changes.push({ label, before: was?.value ?? null, after: row.value })
    }
  }
  for (const row of old.values()) {
    changes.push({ label: row.sourced === true ? sourcedLabel(row.label, row.source, undefined) : row.label, before: row.value, after: null })
  }
  return changes
}
