/**
 * Unguarded secrets (spar-07 H9): a workflow that runs on a branch push or a
 * pull request and reads Actions secrets in a job with no `environment:`. A
 * `git.push` to a branch other than the default is `allow`, so code an agent
 * pushes runs with those secrets and no one approves anything. scro cannot
 * stop that run; the workflow scan shows each one with the fix: move the
 * secret into an environment with required reviewers. Pure: the files come
 * from `Resolver.workflowFiles`.
 */
import { Schema } from "effect"
import { parseDocument } from "yaml"
import { maxWorkflowFileBytes } from "./chatops-discovery"
import type { WorkflowFile } from "./resolver"

/**
 * One finding. `Unguarded` names the job, the triggers that reach it, and the
 * secrets it reads: a name upper-cased as GitHub compares them, `inherit` for
 * `secrets: inherit`, `*` for an expression that reads secrets by a computed
 * name. `Unread` is a file scro could not fetch or read, shown so the
 * person checks it (fail closed by surfacing).
 */
export const SecretFinding = Schema.Union([
  Schema.TaggedStruct("Unguarded", {
    workflow: Schema.String,
    job: Schema.String,
    events: Schema.Array(Schema.String),
    secrets: Schema.Array(Schema.String),
  }),
  Schema.TaggedStruct("Unread", { workflow: Schema.String, reason: Schema.String }),
])
export type SecretFinding = typeof SecretFinding.Type

const isRecord = (value: unknown): value is Readonly<Record<string, unknown>> =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const strings = (value: unknown): ReadonlyArray<string> | undefined => {
  if (typeof value === "string") return [value]
  if (!Array.isArray(value)) return undefined
  const listed = value.filter((v): v is string => typeof v === "string")
  return listed.length === value.length ? listed : undefined
}

/**
 * Whether a `push` trigger with this config runs on a push to a branch other
 * than `defaultBranch`: one that lists only tags runs on none, one whose
 * `branches` are all exactly the default branch runs on that one only. Any
 * other filter, a glob or `branches-ignore`, may match a branch the agent
 * names, so it counts.
 */
const pushReachesBranches = (config: unknown, defaultBranch: string): boolean => {
  if (!isRecord(config)) return true
  const branches = config["branches"]
  if (branches === undefined) {
    return config["branches-ignore"] !== undefined || (config["tags"] === undefined && config["tags-ignore"] === undefined)
  }
  const listed = strings(branches)
  return listed === undefined || !listed.every((branch) => branch === defaultBranch)
}

/** The triggers in `on:` that run a workflow on code an agent pushes to a branch; `undefined` when `on:` cannot be read. */
const exposingEvents = (on: unknown, defaultBranch: string): ReadonlyArray<string> | undefined => {
  const listed = strings(on)
  const events: ReadonlyArray<readonly [string, unknown]> | undefined =
    listed !== undefined ? listed.map((event) => [event, undefined]) : isRecord(on) ? Object.entries(on) : undefined
  if (events === undefined) return undefined
  return events.flatMap(([event, config]) => {
    if (event === "pull_request") return [event]
    if (event === "push" && pushReachesBranches(config, defaultBranch)) return [event]
    return []
  })
}

/** Every secret the YAML text reads, upper-cased; `GITHUB_TOKEN`, which every job has, left out. */
const secretsIn = (text: string): ReadonlyArray<string> => {
  const found = new Set<string>()
  for (const match of text.matchAll(/\bsecrets\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_-]*)|(\[)|(\)))/gi)) {
    const name = match[1]
    if (name !== undefined) {
      if (name.toUpperCase() !== "GITHUB_TOKEN") found.add(name.toUpperCase())
    } else found.add("*")
  }
  return [...found]
}

/** Whether the job has an `environment:`: a name, or `{ name: … }`, that is not empty. */
const hasEnvironment = (job: Readonly<Record<string, unknown>>): boolean => {
  const environment = job["environment"]
  if (typeof environment === "string") return environment.trim() !== ""
  return isRecord(environment) && typeof environment["name"] === "string" && environment["name"].trim() !== ""
}

const jsonText = (value: unknown): string => JSON.stringify(value) ?? ""

const unread = (workflow: string, reason: string): SecretFinding => ({ _tag: "Unread", workflow, reason })

const fileFindings = (file: WorkflowFile, defaultBranch: string): ReadonlyArray<SecretFinding> => {
  if (file.text.length > maxWorkflowFileBytes) {
    return [unread(file.path, `the file is larger than ${maxWorkflowFileBytes / 1024} KiB`)]
  }
  const doc = parseDocument(file.text, { version: "1.2", uniqueKeys: true, logLevel: "silent" })
  if (doc.errors.length > 0) return [unread(file.path, "the file is not valid YAML")]
  const workflow: unknown = doc.toJS({ maxAliasCount: 100 })
  if (!isRecord(workflow)) return [unread(file.path, "the file is not a workflow")]
  const events = exposingEvents(workflow["on"], defaultBranch)
  if (events === undefined) return [unread(file.path, "scro cannot read its on: triggers")]
  if (events.length === 0) return []
  const jobs = workflow["jobs"]
  if (!isRecord(jobs)) return [unread(file.path, "scro cannot read its jobs")]
  // Workflow-level `env:` reaches every job.
  const shared = secretsIn(jsonText(workflow["env"]))
  return Object.entries(jobs).flatMap(([job, config]): ReadonlyArray<SecretFinding> => {
    if (!isRecord(config)) return [unread(file.path, `scro cannot read job ${job}`)]
    if (hasEnvironment(config)) return []
    const inherits = config["secrets"] === "inherit" ? ["inherit"] : []
    const secrets = [...new Set([...inherits, ...shared, ...secretsIn(jsonText(config))])]
    return secrets.length === 0 ? [] : [{ _tag: "Unguarded", workflow: file.path, job, events, secrets }]
  })
}

/**
 * The unguarded secrets in a repo's workflow files on `defaultBranch`, file
 * by file; `unreadPaths` are files scro could not fetch.
 */
export const unguardedSecrets = (
  files: ReadonlyArray<WorkflowFile>,
  unreadPaths: ReadonlyArray<string>,
  defaultBranch: string,
): ReadonlyArray<SecretFinding> => [
  ...files.flatMap((file) => fileFindings(file, defaultBranch)),
  ...unreadPaths.map((path) => unread(path, "scro could not fetch the file")),
]
