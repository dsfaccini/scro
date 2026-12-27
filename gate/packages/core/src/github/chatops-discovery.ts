/**
 * Chatops discovery (spar-07 H5): which comments, reviews, issue texts and
 * labels start a repo's workflows, read from its workflow files, offered as
 * policy edits the person adds to a draft and signs. Pure: the files come from
 * `Resolver.workflowFiles`.
 *
 * For each trigger a request can fire (`issue_comment` created, `issues`
 * labeled, …) and each job, the job's `if:` is read as a condition on the text
 * or label that request posts: `contains(github.event.comment.body, '/deploy')`
 * runs the job only on a comment carrying `/deploy`. A job that runs on that
 * trigger whatever the text says, or whose `if:` scro cannot read, fails
 * closed: the finding offers an `ask` rule on that repo for every action that
 * fires the trigger. So does a file scro cannot parse.
 */
import { Option, Schema } from "effect"
import { parseDocument } from "yaml"
import { ActionName } from "./actions"
import type { RepoName } from "./classified-action"
import { Glob } from "../pattern"
import { ChatopsCommand, chatopsKey } from "./policy"
import { PolicyEdit } from "./proposal"
import type { WorkflowFile } from "./resolver"

const Where = { workflow: Schema.String, event: Schema.String, edits: Schema.Array(PolicyEdit) }

/**
 * What discovery found for one workflow and trigger. `Commands` and `Labels`
 * name the texts or labels that start it; `AnyText` says scro cannot tell
 * which do, and offers `ask` on `actions` in the repo. An `AnyText` with event
 * `*` is a file scro could not read.
 */
export const ChatopsFinding = Schema.Union([
  Schema.TaggedStruct("Commands", { ...Where, commands: Schema.Array(Schema.String) }),
  Schema.TaggedStruct("Labels", { ...Where, labels: Schema.Array(Schema.String) }),
  Schema.TaggedStruct("AnyText", { ...Where, reason: Schema.String, actions: Schema.Array(ActionName) }),
])
export type ChatopsFinding = typeof ChatopsFinding.Type

/** The largest workflow file scro reads and parses. */
export const maxWorkflowFileBytes = 512 * 1024

// ------------------------------------------------------------------ triggers

/** The event fields a request posts, by what it posts. */
const fields = {
  comment: "github.event.comment.body",
  review: "github.event.review.body",
  issue: "github.event.issue.body",
  label: "github.event.label.name",
} as const
type Posted = keyof typeof fields

interface ActivityType {
  /** The actions whose request fires the trigger with this type. */
  readonly actions: ReadonlyArray<ActionName>
  /** What the request posts that the workflow can read; none for a close or a delete. */
  readonly posts?: Posted
}

interface Trigger {
  readonly types: Readonly<Record<string, ActivityType>>
  /** Without `types:`, every type fires; `pull_request` fires only on its own defaults, none of them here. */
  readonly allByDefault: boolean
}

const comments = (create: ActionName): Trigger => ({
  allByDefault: true,
  types: {
    created: { actions: [create], posts: "comment" },
    edited: { actions: ["comment.edit"], posts: "comment" },
    deleted: { actions: ["comment.delete"] },
  },
})

const issueEdit: ActivityType = { actions: ["issue.edit"] }

const labels: Trigger = {
  allByDefault: false,
  types: { labeled: { actions: ["label.add"], posts: "label" }, unlabeled: { actions: ["label.remove"], posts: "label" } },
}

/**
 * The events an agent's request fires, with its activity types. A
 * `pull_request` counts only for labels: its other types are the ordinary CI
 * every push and PR runs.
 */
const triggers: Readonly<Record<string, Trigger>> = {
  issue_comment: comments("comment.create"),
  discussion_comment: comments("comment.create"),
  pull_request_review_comment: comments("review.comment"),
  pull_request_review: {
    allByDefault: true,
    types: {
      submitted: { actions: ["review.comment", "review.request_changes", "review.approve"], posts: "review" },
      edited: { actions: ["comment.edit"], posts: "review" },
      dismissed: { actions: ["review.dismiss"] },
    },
  },
  issues: {
    allByDefault: true,
    types: {
      opened: { actions: ["issue.create"], posts: "issue" },
      edited: { actions: ["issue.edit"], posts: "issue" },
      labeled: { actions: ["label.add"], posts: "label" },
      unlabeled: { actions: ["label.remove"], posts: "label" },
      closed: { actions: ["issue.close"] },
      reopened: { actions: ["issue.close"] },
      deleted: { actions: ["issue.delete"] },
      assigned: issueEdit,
      unassigned: issueEdit,
      milestoned: issueEdit,
      demilestoned: issueEdit,
      pinned: issueEdit,
      unpinned: issueEdit,
      locked: issueEdit,
      unlocked: issueEdit,
      typed: issueEdit,
      untyped: issueEdit,
    },
  },
  pull_request: labels,
  pull_request_target: labels,
}

/** Every action some trigger's request is, for a file scro cannot read. */
const everyTriggerAction: ReadonlyArray<ActionName> = [
  ...new Set(Object.values(triggers).flatMap((t) => Object.values(t.types).flatMap((type) => type.actions))),
]

// --------------------------------------------------------------- expressions

/**
 * What an expression is known to be, for one trigger: a string, a boolean, an
 * event field, a list of strings (`fromJSON`), a condition that holds only
 * when `field` matches one of `values`, or unknown.
 */
type Value =
  | { readonly k: "str"; readonly s: string }
  | { readonly k: "strs"; readonly values: ReadonlyArray<string> }
  | { readonly k: "bool"; readonly b: boolean }
  | { readonly k: "field"; readonly path: string }
  | { readonly k: "texts"; readonly field: string; readonly values: ReadonlyArray<string> }
  | { readonly k: "unknown" }

const unknown: Value = { k: "unknown" }
const bool = (b: boolean): Value => ({ k: "bool", b })

/** The condition a value is, as an `if:` reads it. */
const truthy = (v: Value): Value => {
  switch (v.k) {
    case "str":
      return bool(v.s !== "")
    case "bool":
    case "texts":
      return v
    case "strs":
      return bool(true)
    default:
      return unknown
  }
}

const and = (a: Value, b: Value): Value => {
  const [x, y] = [truthy(a), truthy(b)]
  if ((x.k === "bool" && !x.b) || (y.k === "bool" && !y.b)) return bool(false)
  if (x.k === "bool") return y
  if (y.k === "bool") return x
  // Either side alone is a condition the job needs.
  if (x.k === "texts") return x
  return y
}

const or = (a: Value, b: Value): Value => {
  const [x, y] = [truthy(a), truthy(b)]
  if ((x.k === "bool" && x.b) || (y.k === "bool" && y.b)) return bool(true)
  if (x.k === "bool") return y
  if (y.k === "bool") return x
  if (x.k === "texts" && y.k === "texts" && x.field === y.field) {
    return { k: "texts", field: x.field, values: [...x.values, ...y.values] }
  }
  return unknown
}

const not = (a: Value): Value => {
  const x = truthy(a)
  return x.k === "bool" ? bool(!x.b) : unknown
}

const lower = (s: string) => s.toLowerCase()

/** A test of `field` against `text`: the job runs only on a text carrying it. An empty text tests nothing. */
const textTest = (field: string, text: string): Value =>
  text === "" ? bool(true) : { k: "texts", field, values: [text] }

const call = (name: string, args: ReadonlyArray<Value>): Value => {
  const [a, b] = args
  switch (name) {
    case "contains":
      if (a?.k === "str" && b?.k === "str") return bool(lower(a.s).includes(lower(b.s)))
      if (a?.k === "field" && b?.k === "str") return textTest(a.path, b.s)
      if (a?.k === "strs" && b?.k === "field") return { k: "texts", field: b.path, values: a.values }
      return unknown
    case "startswith":
    case "endswith":
      if (a?.k === "str" && b?.k === "str") {
        return bool(name === "startswith" ? lower(a.s).startsWith(lower(b.s)) : lower(a.s).endsWith(lower(b.s)))
      }
      if (a?.k === "field" && b?.k === "str") return textTest(a.path, b.s)
      return unknown
    case "fromjson": {
      if (a?.k !== "str") return unknown
      const parsed = Schema.decodeUnknownOption(
        Schema.fromJsonString(Schema.Union([Schema.String, Schema.Boolean, Schema.Array(Schema.String)])),
      )(a.s)
      if (Option.isNone(parsed)) return unknown
      const value = parsed.value
      return typeof value === "string" ? { k: "str", s: value } : typeof value === "boolean" ? bool(value) : { k: "strs", values: value }
    }
    case "success":
    case "always":
      return bool(true)
    default:
      return unknown
  }
}

const equals = (a: Value, b: Value): Value => {
  if (a.k === "str" && b.k === "str") return bool(lower(a.s) === lower(b.s))
  if (a.k === "bool" && b.k === "bool") return bool(a.b === b.b)
  if (a.k === "field" && b.k === "str") return textTest(a.path, b.s)
  if (a.k === "str" && b.k === "field") return textTest(b.path, a.s)
  return unknown
}

type Token = { readonly t: "str"; readonly s: string } | { readonly t: "id"; readonly s: string } | { readonly t: "op"; readonly s: string } | { readonly t: "num" }

const tokenize = (source: string): ReadonlyArray<Token> | undefined => {
  const tokens: Array<Token> = []
  let i = 0
  while (i < source.length) {
    const rest = source.slice(i)
    const space = /^\s+/.exec(rest)
    if (space !== null) {
      i += space[0].length
      continue
    }
    if (rest.startsWith("'")) {
      let s = ""
      let j = i + 1
      for (;;) {
        if (j >= source.length) return undefined
        if (source[j] === "'") {
          if (source[j + 1] === "'") {
            s += "'"
            j += 2
            continue
          }
          break
        }
        s += source[j]
        j++
      }
      tokens.push({ t: "str", s })
      i = j + 1
      continue
    }
    const op = /^(?:==|!=|<=|>=|&&|\|\||[()[\].,!<>*])/.exec(rest)
    if (op !== null) {
      tokens.push({ t: "op", s: op[0] })
      i += op[0].length
      continue
    }
    const id = /^[A-Za-z_][A-Za-z0-9_-]*/.exec(rest)
    if (id !== null) {
      tokens.push({ t: "id", s: id[0] })
      i += id[0].length
      continue
    }
    const num = /^-?(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?(?:e[+-]?\d+)?)/i.exec(rest)
    if (num !== null) {
      tokens.push({ t: "num" })
      i += num[0].length
      continue
    }
    return undefined
  }
  return tokens
}

class ExpressionError extends Error {}

/** Where a job's expression is read: the trigger's event name and activity type. */
interface Scope {
  readonly event: string
  readonly type: string
}

/** A context path's value: the event name and type are known; any other path is an event field or unknown. */
const contextValue = (path: ReadonlyArray<string>, scope: Scope): Value => {
  const name = path.join(".")
  if (name === "github.event_name") return { k: "str", s: scope.event }
  if (name === "github.event.action") return { k: "str", s: scope.type }
  return path.includes("*") ? unknown : { k: "field", path: name }
}

/**
 * Reads a GitHub Actions expression (`docs.github.com`, "Evaluate
 * expressions") into a `Value` for `scope`; `undefined` when it does not
 * parse. Operators: `( ) [ ] . ! < <= > >= == != && ||`; literals: strings,
 * numbers, `true`, `false`, `null`.
 */
const readExpression = (source: string, scope: Scope): Value | undefined => {
  const tokens = tokenize(source)
  if (tokens === undefined) return undefined
  let at = 0
  const peek = (s: string) => {
    const token = tokens[at]
    return token !== undefined && token.t === "op" && token.s === s
  }
  const expect = (s: string) => {
    if (!peek(s)) throw new ExpressionError()
    at++
  }
  const primary = (): Value => {
    const token = tokens[at++]
    if (token === undefined) throw new ExpressionError()
    if (token.t === "str") return { k: "str", s: token.s }
    if (token.t === "num") return unknown
    if (token.t === "op") {
      if (token.s === "(") {
        const inner = orExpr()
        expect(")")
        return inner
      }
      if (token.s === "!") return not(primary())
      throw new ExpressionError()
    }
    const word = lower(token.s)
    if (word === "true" || word === "false") return bool(word === "true")
    if (word === "null") return { k: "str", s: "" }
    if (peek("(")) {
      at++
      const args: Array<Value> = []
      if (!peek(")")) {
        args.push(orExpr())
        while (peek(",")) {
          at++
          args.push(orExpr())
        }
      }
      expect(")")
      return call(word, args)
    }
    const path: Array<string> = [word]
    let known = true
    for (;;) {
      if (peek(".")) {
        at++
        const next = tokens[at++]
        if (next?.t === "id") path.push(lower(next.s))
        else if (next?.t === "op" && next.s === "*") path.push("*")
        else throw new ExpressionError()
      } else if (peek("[")) {
        at++
        const index = orExpr()
        expect("]")
        if (index.k === "str") path.push(lower(index.s))
        else known = false
      } else break
    }
    return known ? contextValue(path, scope) : unknown
  }
  const unary = (): Value => {
    if (peek("!")) {
      at++
      return not(unary())
    }
    return primary()
  }
  const comparison = (): Value => {
    const left = unary()
    for (const op of ["==", "!=", "<=", ">=", "<", ">"]) {
      if (peek(op)) {
        at++
        const right = unary()
        if (op === "==") return equals(left, right)
        if (op === "!=") {
          const same = equals(left, right)
          return same.k === "bool" ? bool(!same.b) : unknown
        }
        return unknown
      }
    }
    return left
  }
  const andExpr = (): Value => {
    let value = comparison()
    while (peek("&&")) {
      at++
      value = and(value, comparison())
    }
    return value
  }
  function orExpr(): Value {
    let value = andExpr()
    while (peek("||")) {
      at++
      value = or(value, andExpr())
    }
    return value
  }
  try {
    const value = orExpr()
    return at === tokens.length ? value : undefined
  } catch {
    // A parse error, or nesting deep enough to overflow the stack: unknown, so it fails closed.
    return undefined
  }
}

/** A job's `if:` as written: a string, possibly wrapped in `${{ }}`, a boolean or a number. */
const ifExpression = (raw: unknown, scope: Scope): Value | undefined => {
  if (raw === undefined || raw === null) return bool(true)
  if (typeof raw === "boolean") return bool(raw)
  if (typeof raw === "number") return bool(raw !== 0)
  if (typeof raw !== "string") return undefined
  const text = raw.trim()
  const wrapped = /^\$\{\{([\s\S]*)\}\}$/.exec(text)
  const inner = wrapped?.[1]
  if (inner !== undefined) return inner.includes("${{") || inner.includes("}}") ? undefined : readExpression(inner, scope)
  return text.includes("${{") ? undefined : readExpression(text, scope)
}

/** Whether an `if:` replaces the implicit `success()`, so the job runs even when a job it needs was skipped. */
const replacesSuccess = (raw: unknown): boolean =>
  typeof raw === "string" && /\b(?:always|failure|cancelled)\s*\(/i.test(raw)

// ------------------------------------------------------------------ workflow

const isRecord = (value: unknown): value is Readonly<Record<string, unknown>> =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const strings = (value: unknown): ReadonlyArray<string> | undefined => {
  if (typeof value === "string") return [value]
  if (!Array.isArray(value)) return undefined
  const listed = value.filter((v): v is string => typeof v === "string")
  return listed.length === value.length ? listed : undefined
}

/** The events in `on:` with their listed types, or `undefined` when listed types are absent. */
const eventsOf = (on: unknown): ReadonlyArray<{ readonly event: string; readonly types?: ReadonlyArray<string> }> | undefined => {
  const listed = strings(on)
  if (listed !== undefined) return listed.map((event) => ({ event }))
  if (!isRecord(on)) return undefined
  const out: Array<{ readonly event: string; readonly types?: ReadonlyArray<string> }> = []
  for (const [event, config] of Object.entries(on)) {
    if (!isRecord(config) || config["types"] === undefined) {
      out.push({ event })
      continue
    }
    const types = strings(config["types"])
    if (types === undefined) return undefined
    out.push({ event, types })
  }
  return out
}

/** The condition a job runs under in `scope`: its `if:` and those of the jobs it needs. */
const jobCondition = (jobs: Readonly<Record<string, unknown>>, name: string, scope: Scope, seen: ReadonlySet<string>): Value => {
  const job = jobs[name]
  if (!isRecord(job) || seen.has(name)) return unknown
  const own = ifExpression(job["if"], scope) ?? unknown
  if (replacesSuccess(job["if"])) return own
  const needs = job["needs"] === undefined ? [] : strings(job["needs"])
  if (needs === undefined) return unknown
  const inside = new Set([...seen, name])
  return needs.reduce((cond, need) => and(cond, jobCondition(jobs, need, scope, inside)), own)
}

/** What starts one trigger type of a workflow: the texts or labels, or `undefined` for any. */
const typeStarts = (
  jobs: Readonly<Record<string, unknown>>,
  scope: Scope,
  posts: Posted | undefined,
): { readonly values: ReadonlyArray<string> } | { readonly any: string } => {
  const values: Array<string> = []
  for (const name of Object.keys(jobs)) {
    const cond = truthy(jobCondition(jobs, name, scope, new Set()))
    if (cond.k === "bool" && !cond.b) continue
    if (cond.k !== "texts" || posts === undefined || cond.field !== fields[posts]) {
      return { any: `job ${name} runs on ${scope.event} ${scope.type} whatever the ${posts === "label" ? "label" : "text"}` }
    }
    values.push(...cond.values.map((v) => v.trim()))
  }
  return { values }
}

const unique = (values: ReadonlyArray<string>, key: (v: string) => string): ReadonlyArray<string> => {
  const seen = new Set<string>()
  return values.filter((v) => {
    const k = key(v)
    if (seen.has(k)) return false
    seen.add(k)
    return true
  })
}

const isCommand = Schema.is(ChatopsCommand.fields.command)
const isGlob = Schema.is(Glob)

const askRules = (repo: RepoName, actions: ReadonlyArray<ActionName>): ReadonlyArray<PolicyEdit> =>
  actions.map((action) => ({ _tag: "AddRule", rule: { action, repo, mode: "ask" } }))

const unreadable = (repo: RepoName, workflow: string, reason: string): ChatopsFinding => ({
  _tag: "AnyText",
  workflow,
  event: "*",
  reason,
  actions: everyTriggerAction,
  edits: askRules(repo, everyTriggerAction),
})

/** The findings for one workflow file. */
const fileFindings = (repo: RepoName, file: WorkflowFile): ReadonlyArray<ChatopsFinding> => {
  // A UTF-16 length never exceeds the UTF-8 byte count, so every file within the fetch's byte limit passes.
  if (file.text.length > maxWorkflowFileBytes) {
    return [unreadable(repo, file.path, `the file is larger than ${maxWorkflowFileBytes / 1024} KiB`)]
  }
  const doc = parseDocument(file.text, { version: "1.2", uniqueKeys: true, logLevel: "silent" })
  if (doc.errors.length > 0) return [unreadable(repo, file.path, "the file is not valid YAML")]
  const workflow: unknown = doc.toJS({ maxAliasCount: 100 })
  if (!isRecord(workflow)) return [unreadable(repo, file.path, "the file is not a workflow")]
  const events = eventsOf(workflow["on"])
  if (events === undefined) return [unreadable(repo, file.path, "scro cannot read its on: triggers")]
  const jobs = workflow["jobs"]
  const findings: Array<ChatopsFinding> = []
  for (const { event, types } of events) {
    const trigger = triggers[event]
    if (trigger === undefined) continue
    const fired = (types ?? (trigger.allByDefault ? Object.keys(trigger.types) : [])).flatMap((type) => {
      const activity = trigger.types[type]
      return activity === undefined ? [] : [{ type, activity }]
    })
    const commands: Array<string> = []
    const labels: Array<string> = []
    const anyActions: Array<ActionName> = []
    const reasons: Array<string> = []
    for (const { type, activity } of fired) {
      const starts = isRecord(jobs)
        ? typeStarts(jobs, { event, type }, activity.posts)
        : { any: "scro cannot read its jobs" }
      const bad = "values" in starts ? starts.values.find((v) => !(activity.posts === "label" ? isGlob(v) : isCommand(v))) : undefined
      if ("any" in starts || bad !== undefined) {
        anyActions.push(...activity.actions.filter((a) => !anyActions.includes(a)))
        reasons.push("any" in starts ? starts.any : `scro cannot match ${JSON.stringify(bad)}`)
      } else if (activity.posts === "label") labels.push(...starts.values)
      else commands.push(...starts.values)
    }
    const where = { workflow: file.path, event }
    const foundCommands = unique(commands, chatopsKey)
    if (foundCommands.length > 0) {
      findings.push({
        _tag: "Commands",
        ...where,
        commands: foundCommands,
        edits: foundCommands.map((command) => ({ _tag: "AddChatopsCommand", chatops: { command, action: "bot.invoke" } })),
      })
    }
    const foundLabels = unique(labels, (l) => l)
    if (foundLabels.length > 0) {
      findings.push({
        _tag: "Labels",
        ...where,
        labels: foundLabels,
        edits: foundLabels.map((label) => ({ _tag: "AddGateLabel", label })),
      })
    }
    if (anyActions.length > 0) {
      findings.push({
        _tag: "AnyText",
        ...where,
        reason: unique(reasons, (r) => r).join("; "),
        actions: anyActions,
        edits: askRules(repo, anyActions),
      })
    }
  }
  return findings
}

/**
 * What starts `repo`'s workflows on a comment, review, issue text or label,
 * file by file. `unread` names files scro could not fetch; each fails
 * closed like a file it cannot parse.
 */
export const discoverChatops = (
  repo: RepoName,
  files: ReadonlyArray<WorkflowFile>,
  unread: ReadonlyArray<string> = [],
): ReadonlyArray<ChatopsFinding> => [
  ...files.flatMap((file) => fileFindings(repo, file)),
  ...unread.map((path) => unreadable(repo, path, "scro could not fetch the file")),
]

/** Actions that post comment, review or issue text a workflow could test for `/deploy`. */
const textPostingActions = new Set<ActionName>([
  "comment.create",
  "comment.edit",
  "review.comment",
  "review.request_changes",
  "review.approve",
  "issue.create",
  "issue.edit",
])

/**
 * Whether discovery findings on a repo's default branch show no workflow
 * testing `command` (by default `/deploy`) and no unreadable or any-text
 * workflow that could test it (fail closed, C-chatops-word-repos).
 */
export const canScopeChatopsWord = (
  findings: ReadonlyArray<ChatopsFinding>,
  command = "/deploy",
): boolean => {
  const key = chatopsKey(command)
  for (const finding of findings) {
    if (finding._tag === "Commands") {
      if (
        finding.commands.some((c) => {
          const found = chatopsKey(c)
          return found.length > 0 && (key.includes(found) || found.includes(key))
        })
      ) {
        return false
      }
    } else if (finding._tag === "AnyText") {
      if (finding.event === "*" || finding.actions.some((a) => textPostingActions.has(a))) return false
    }
  }
  return true
}
