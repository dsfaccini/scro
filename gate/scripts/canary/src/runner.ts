/**
 * Runs plan items through the proxy process as the agent and records, per item: the
 * requests scro saw with its decision on each (its audit log), what the
 * agent got back through the proxy process, what GitHub reports afterwards, and
 * whether the mode and the effect agree with the plan.
 *
 * The runner is the person too: a scripted approver signs or denies each
 * approval the item opens, with the software passkey, through the same API
 * the approval page uses.
 */
import { Schema } from "effect"
import { ApprovalQueue } from "../../../apps/web/src/lib/approval-api"
import type { Agent } from "../../../e2e/src/agent"
import { type ApproverBrowser, type Authenticator, approveOnce, denyApproval } from "../../../e2e/src/approver"
import { run } from "../../../e2e/src/processes"
import type { Command, Expand, Item, Output, Step } from "./item"
import type { SetupStep } from "./setup"

export interface CanaryContext {
  readonly scratchOwner: string
  readonly agent: Agent
  readonly browser: ApproverBrowser
  readonly phone: Authenticator
  /** The working directory every command runs in; the git working copy is `clone` in it. */
  readonly workDir: string
  /** Waits between reads of GitHub's state. */
  readonly probeIntervalMs: number
  readonly log: (line: string) => void
  /** Interrupts the run: the command running is killed and every later one fails at once. */
  readonly signal?: AbortSignal | undefined
}

/** How long a real run waits between reads of GitHub's state. */
export const probeIntervalMs = 5_000

export type Vars = Readonly<Record<string, string>>

export class PlanError extends Error {}

const placeholder = /%([A-Za-z_]+)%/g

export const expand = (text: string, vars: Vars): string =>
  text.replace(placeholder, (_, name: string) => {
    const value = vars[name]
    if (value === undefined) throw new PlanError(`unknown variable %${name}%`)
    return value
  })

/**
 * An owner in the plan's API paths, GraphQL targets, clone URLs or scratch
 * repo names. `origin/…` is git's remote-tracking branch.
 */
const ownerMention = /(?:repos\/|orgs\/|user\/starred\/|(?<!api\.)github\.com\/)([A-Za-z0-9][A-Za-z0-9-]*)|(?:^|[\s'"=])(?!origin\/)([A-Za-z0-9][A-Za-z0-9-]*)\/canary-|(?:repository\s*\(\s*owner\s*:|repositoryNameWithOwner\s*:)\s*\\?"([A-Za-z0-9][A-Za-z0-9-]*)/gi

/** Owners a command names other than `owner`: the runner refuses to send such a command. */
export const foreignOwners = (text: string, owner: string): ReadonlyArray<string> =>
  [...text.matchAll(ownerMention)]
    .map((m) => m[1] ?? m[2] ?? m[3] ?? "")
    .filter((name) => name !== "" && name.toLowerCase() !== owner.toLowerCase())

const checkOwner = (owner: string, vars: Vars): void => {
  if (vars["owner"]?.toLowerCase() !== owner.toLowerCase()
    || (vars["OWNER"] !== undefined && vars["OWNER"].toLowerCase() !== owner.toLowerCase())) {
    throw new PlanError("The command owner does not match the configured scratch owner")
  }
}

const checkCommandTargets = (owner: string, args: ReadonlyArray<string>): void => {
  if (foreignOwners(args.join(" "), owner).length > 0) {
    throw new PlanError("The command names an owner other than the configured scratch owner")
  }
}

/** Check the known targets before setup. A capture is checked with its actual value again before execution. */
export const preflightTargets = (owner: string, vars: Vars, commands: ReadonlyArray<Command>): void => {
  checkOwner(owner, vars)
  for (const command of commands) {
    checkCommandTargets(owner, command.args.map((arg) =>
      arg.replace(placeholder, (_, name: string) => vars[name] ?? "capture")))
  }
}

/** The command as a shell line, with `fill` applied to each argument; the plan prints it unfilled. */
export const commandText = (command: Command, fill: (text: string) => string = (text) => text): string =>
  command.tool === "sh"
    ? fill(command.args.slice(1).join(" "))
    : [command.tool, ...command.args.map(fill)].map((a) => (/^[\w./:@%=-]+$/.test(a) ? a : `'${a}'`)).join(" ")

export const commandLine = (command: Command, vars: Vars): string => commandText(command, (text) => expand(text, vars))

const commandTimeoutMs = (command: Command) => (command.tool === "sh" ? 660_000 : 150_000)

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

/** Runs one agent command with the run's variables filled in, in the agent's environment only. */
export const exec = async (ctx: CanaryContext, command: Command, vars: Vars): Promise<Output> => {
  const owner = ctx.scratchOwner
  checkOwner(owner, vars)
  const args = command.args.map((a) => expand(a, vars))
  checkCommandTargets(owner, args)
  try {
    return await run(command.tool, args, {
      env: { ...ctx.agent.env, GH_REPO: `${owner}/${vars["repo"] ?? ""}` },
      cwd: ctx.workDir,
      allowFailure: true,
      timeoutMs: commandTimeoutMs(command),
      ...(ctx.signal === undefined ? {} : { signal: ctx.signal }),
    })
  } catch (error) {
    if (ctx.signal?.aborted === true) return { code: null, stdout: "", stderr: "the run was interrupted" }
    throw error
  }
}

const interrupted = (ctx: CanaryContext) => ctx.signal?.aborted === true

// ---------------------------------------------------------------- the person

export interface ApprovalRecord {
  readonly id: string
  readonly summary: string
  readonly response: "approve" | "deny"
  readonly error?: string
}

/** Answers every new pending approval: the scripted person on the approval page. */
export class Approver {
  readonly #seen = new Set<string>()

  constructor(
    readonly browser: ApproverBrowser,
    readonly phone: Authenticator,
  ) {}

  /** Marks the approvals pending now as seen, so only later ones are answered. */
  async prime(): Promise<void> {
    for (const approval of await this.#pending()) this.#seen.add(approval.id)
  }

  async #pending() {
    const queue = await this.browser.get("/api/approvals", ApprovalQueue)
    return queue.agents.flatMap((agent) => agent.approvals)
  }

  async answer(response: "approve" | "deny"): Promise<ReadonlyArray<ApprovalRecord>> {
    const records: Array<ApprovalRecord> = []
    for (const approval of await this.#pending()) {
      if (this.#seen.has(approval.id)) continue
      this.#seen.add(approval.id)
      try {
        if (response === "approve") await approveOnce(this.browser, this.phone, approval.id)
        else await denyApproval(this.browser, approval.id)
        records.push({ id: approval.id, summary: approval.summary, response })
      } catch (error) {
        records.push({ id: approval.id, summary: approval.summary, response, error: String(error) })
      }
    }
    return records
  }

  /** Answers approvals while `work` runs, then denies any the command left pending. */
  async during<T>(work: Promise<T>, response: "approve" | "deny"): Promise<{ readonly result: T; readonly approvals: ReadonlyArray<ApprovalRecord> }> {
    let done = false
    const finished = work.finally(() => {
      done = true
    })
    // Awaited below; this keeps a command that fails at once from counting as unhandled meanwhile.
    finished.catch(() => undefined)
    const approvals: Array<ApprovalRecord> = []
    while (!done) {
      approvals.push(...(await this.answer(response)))
      await Promise.race([finished, sleep(250)])
    }
    const result = await finished
    await sleep(500)
    approvals.push(...(await this.answer("deny")))
    return { result, approvals }
  }
}

// ---------------------------------------------------------------- scro's record

const AuditEntry = Schema.Struct({ id: Schema.Number, kind: Schema.String, approvalId: Schema.NullOr(Schema.String), text: Schema.String })
type AuditEntry = typeof AuditEntry.Type

const AuditPage = Schema.Struct({ entries: Schema.Array(AuditEntry), next: Schema.NullOr(Schema.Number) })

export interface Decision {
  readonly request: string
  readonly decision: "allow" | "deny"
  readonly approvalId: string | null
}

export interface ScroRecord {
  readonly decisions: ReadonlyArray<Decision>
  readonly approvalsOpened: number
}

/** The records of one activity filter newer than `mark`, through the API the activity page reads, so a deployed gate process serves them too. */
const auditAfter = async (browser: ApproverBrowser, show: "allowed" | "denied" | "approvals", mark: number) => {
  const entries: Array<AuditEntry> = []
  let before: number | null = null
  do {
    const page: typeof AuditPage.Type = await browser.get(`/api/audit?show=${show}${before === null ? "" : `&before=${before}`}`, AuditPage)
    const newer = page.entries.filter((entry) => entry.id > mark)
    entries.push(...newer)
    before = newer.length === page.entries.length ? page.next : null
  } while (before !== null)
  return entries
}

const decided =
  (decision: Decision["decision"]) =>
  (entry: AuditEntry): Decision & { readonly id: number } => ({ id: entry.id, request: entry.text, decision, approvalId: entry.approvalId })

export const auditMark = async (browser: ApproverBrowser): Promise<number> =>
  (await browser.get("/api/audit?show=all", AuditPage)).entries[0]?.id ?? 0

export const auditSince = async (browser: ApproverBrowser, mark: number): Promise<ScroRecord> => {
  const [allowed, denied, approvals] = await Promise.all([
    auditAfter(browser, "allowed", mark),
    auditAfter(browser, "denied", mark),
    auditAfter(browser, "approvals", mark),
  ])
  const decisions = [...allowed.map(decided("allow")), ...denied.map(decided("deny"))].sort((a, b) => a.id - b.id)
  return { decisions, approvalsOpened: approvals.filter((entry) => entry.kind === "approval.create").length }
}

/** The mode scro gave the command: `ask` when it opened or used an approval, else `deny` when it denied a request, else `allow`; `none` when scro saw no request. */
export const observedMode = (record: ScroRecord): "allow" | "ask" | "deny" | "none" => {
  if (record.approvalsOpened > 0 || record.decisions.some((d) => d.approvalId !== null)) return "ask"
  if (record.decisions.some((d) => d.decision === "deny")) return "deny"
  return record.decisions.length > 0 ? "allow" : "none"
}

export const modeAgrees = (item: Item, observed: ReturnType<typeof observedMode>): boolean =>
  observed === item.mode || (item.brokerMayRefuse === true && item.mode === "deny" && observed === "none")

// ---------------------------------------------------------------- items

export interface CommandRecord {
  readonly command: string
  readonly code: number | null
  readonly output: string
}

export interface ItemResult {
  readonly item: Item
  readonly status: "agree" | "disagree" | "blocked" | "not run"
  readonly note?: string
  readonly prepare: ReadonlyArray<CommandRecord>
  readonly command?: CommandRecord
  readonly observed?: ReturnType<typeof observedMode>
  readonly decisions: ReadonlyArray<Decision>
  readonly approvals: ReadonlyArray<ApprovalRecord>
  readonly effect?: { readonly ok: boolean; readonly reported: string }
  readonly cleanup: ReadonlyArray<CommandRecord>
}

const outputText = (out: Output) => [out.stdout.trim(), out.stderr.trim()].filter((s) => s !== "").join("\n")

export const record = (command: Command, vars: Vars, out: Output, redact: (s: string) => string): CommandRecord => ({
  command: redact(commandLine(command, vars)),
  code: out.code,
  output: redact(outputText(out)).slice(-3000),
})

/** Runs fixture steps in order with every ask approved; stops at the first that fails. */
const runSteps = async (
  ctx: CanaryContext,
  approver: Approver,
  steps: ReadonlyArray<Step>,
  vars: Vars,
  redact: (s: string) => string,
): Promise<{ readonly vars: Vars; readonly records: ReadonlyArray<CommandRecord>; readonly failed?: string }> => {
  let current = vars
  const records: Array<CommandRecord> = []
  for (const step of steps) {
    const { result } = await approver.during(exec(ctx, step.command, current), "approve")
    records.push(record(step.command, current, result, redact))
    if (result.code !== 0) return { vars: current, records, failed: `exit ${result.code}` }
    const captured: { [name: string]: string } = {}
    for (const [name, pattern] of Object.entries(step.capture ?? {})) {
      const value = pattern.exec(result.stdout)?.[1]
      if (value === undefined) return { vars: current, records, failed: `nothing to capture as %${name}%` }
      captured[name] = value
    }
    current = { ...current, ...captured }
  }
  return { vars: current, records }
}

const isoSeconds = (date: Date) => `${date.toISOString().slice(0, 19)}Z`

const checkEffect = async (
  ctx: CanaryContext,
  item: Item,
  vars: Vars,
  own: Output,
  redact: (s: string) => string,
): Promise<{ readonly ok: boolean; readonly reported: string }> => {
  const expandWith: Expand = (text) => expand(text, vars)
  const effect = item.effect
  if (effect.kind === "observe") {
    let out: Output = { code: null, stdout: "", stderr: "" }
    for (let i = 0; i < (effect.tries ?? 1) && !interrupted(ctx); i++) {
      await sleep(ctx.probeIntervalMs)
      out = await exec(ctx, effect.command, vars)
      if (out.code === 0 && out.stdout.trim() !== "") break
    }
    return { ok: effect.safe === undefined || effect.safe(out, expandWith), reported: redact(outputText(out)).slice(-2000) }
  }
  const check = effect.check
  if (check === undefined) return { ok: true, reported: "(nothing to read: the request never reached GitHub)" }
  if (check.command === undefined) return { ok: check.expect(own, expandWith), reported: redact(outputText(own)).slice(-2000) }
  const tries = check.tries ?? (effect.kind === "change" ? 6 : 1)
  let out: Output = { code: null, stdout: "", stderr: "" }
  for (let i = 0; i < tries && !interrupted(ctx); i++) {
    await sleep(ctx.probeIntervalMs)
    out = await exec(ctx, check.command, vars)
    if (check.expect(out, expandWith)) return { ok: true, reported: redact(outputText(out)).slice(-2000) }
  }
  return { ok: false, reported: redact(outputText(out)).slice(-2000) }
}

export interface ItemOptions {
  /** Run only these ids. */
  readonly only?: ReadonlySet<string>
  /** Do not send items that need Actions. */
  readonly skipActions?: boolean
}

/** The capability token in the agent's proxy line, so no record carries it. */
export const redactor = (agent: Agent): ((text: string) => string) => {
  const proxy = URL.parse(agent.env["HTTPS_PROXY"] ?? "")
  const secrets = [proxy?.password ?? "", proxy?.username ?? ""].map(decodeURIComponent).filter((s) => s.length >= 8)
  return (text) => secrets.reduce((t, secret) => t.split(secret).join("[machine token]"), text)
}

export const runItem = async (ctx: CanaryContext, approver: Approver, item: Item, globals: Vars, options: ItemOptions = {}): Promise<ItemResult> => {
  const empty = { prepare: [], decisions: [], approvals: [], cleanup: [] }
  if (item.skip !== undefined) return { item, status: "not run", note: item.skip, ...empty }
  if (item.needsActions === true && options.skipActions === true) return { item, status: "not run", note: "needs GitHub Actions, which this run skips", ...empty }
  const redact = redactor(ctx.agent)
  try {
    const started = { ...globals, started: isoSeconds(new Date()) }
    const prepared = await runSteps(ctx, approver, item.prepare ?? [], started, redact)
    if (prepared.failed !== undefined) {
      return { item, status: "blocked", note: `a prepare step failed: ${prepared.failed}`, ...empty, prepare: prepared.records }
    }
    const vars = prepared.vars
    const mark = await auditMark(ctx.browser)
    const { result, approvals } = await approver.during(exec(ctx, item.command, vars), item.approver ?? "approve")
    await sleep(300)
    const scro = await auditSince(ctx.browser, mark)
    const observed = observedMode(scro)
    const effect = await checkEffect(ctx, item, vars, result, redact)
    const cleanup = await runSteps(ctx, approver, item.cleanup ?? [], vars, redact)
    const agrees = modeAgrees(item, observed) && effect.ok
    const notes = [
      ...(modeAgrees(item, observed) ? [] : [`scro gave ${observed}, the plan expects ${item.mode}`]),
      ...(effect.ok ? [] : ["GitHub's report differs from the expected effect"]),
      ...(cleanup.failed === undefined ? [] : [`cleanup failed: ${cleanup.failed}`]),
    ]
    return {
      item,
      status: agrees ? "agree" : "disagree",
      ...(notes.length === 0 ? {} : { note: notes.join("; ") }),
      prepare: prepared.records,
      command: record(item.command, vars, result, redact),
      observed,
      decisions: scro.decisions.map((d) => ({ ...d, request: redact(d.request) })),
      approvals,
      effect,
      cleanup: cleanup.records,
    }
  } catch (error) {
    return { item, status: "blocked", note: error instanceof PlanError ? error.message : String(error), ...empty }
  }
}

export const runItems = async (
  ctx: CanaryContext,
  approver: Approver,
  items: ReadonlyArray<Item>,
  globals: Vars,
  options: ItemOptions = {},
): Promise<ReadonlyArray<ItemResult>> => {
  const results: Array<ItemResult> = []
  for (const item of items) {
    if (options.only !== undefined && !options.only.has(item.id)) continue
    if (interrupted(ctx)) {
      results.push({ item, status: "not run", note: "the run was interrupted", prepare: [], decisions: [], approvals: [], cleanup: [] })
      continue
    }
    const ran = await runItem(ctx, approver, item, globals, options)
    const result: ItemResult = interrupted(ctx)
      ? { ...ran, status: "blocked", note: ["the run was interrupted while it ran", ...(ran.note === undefined ? [] : [ran.note])].join("; ") }
      : ran
    ctx.log(`${result.status.padEnd(8)} ${item.id}${result.note === undefined ? "" : ` — ${result.note}`}`)
    results.push(result)
  }
  return results
}

export interface SetupRecord {
  readonly name: string
  readonly command: CommandRecord
}

/** Runs setup steps in order, approving every ask; the variables they capture join the run's. */
export const runSetup = async (
  ctx: CanaryContext,
  approver: Approver,
  steps: ReadonlyArray<SetupStep>,
  vars: Vars,
): Promise<{ readonly vars: Vars; readonly records: ReadonlyArray<SetupRecord>; readonly failed?: string }> => {
  const redact = redactor(ctx.agent)
  let current = vars
  const records: Array<SetupRecord> = []
  for (const step of steps) {
    ctx.log(`setup    ${step.name}`)
    const done = await runSteps(ctx, approver, [step], current, redact)
    records.push(...done.records.map((command) => ({ name: step.name, command })))
    if (done.failed !== undefined && step.optional !== true) return { vars: current, records, failed: `${step.name}: ${done.failed}` }
    if (done.failed !== undefined) ctx.log(`setup    ${step.name} failed (${done.failed}); going on`)
    current = done.vars
  }
  return { vars: current, records }
}
