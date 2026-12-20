/**
 * The canary sweep: once the report is written, the runner closes every PR and
 * issue the run opened that is still open, and deletes the branches it pushed,
 * so the scratch repos do not fill up run after run. The base branches and
 * repos setup reuses stay.
 *
 * What the run opened is found by the run id: every PR and issue the plan
 * opens has a title that starts `canary <run>`, and every branch it pushes is
 * `canary/<run>/…` or `release/canary-<run>`. The sweep goes out as the agent,
 * through the proxy process under the canary policy, approving every ask. Its
 * failures are listed in the report and judge no item.
 */
import type { Command, Item } from "./item"
import { gh } from "./plan"
import { type Approver, type CanaryContext, type CommandRecord, exec, type ItemOptions, type ItemResult, record, redactor, runItems, type Vars } from "./runner"

export interface SweepRecord {
  /** What it closed, as `pr {repo}#{number}` or `issue {repo}#{number}`. */
  readonly closed: ReadonlyArray<string>
  /** The branches it deleted in the public scratch repo. */
  readonly deleted: ReadonlyArray<string>
  /** Every read, close or delete that failed. */
  readonly failures: ReadonlyArray<CommandRecord>
}

const git = (...args: ReadonlyArray<string>): Command => ({ tool: "git", args })

/** `pr 12` or `issue 13` per open PR or issue whose title starts with the run id. */
const openByRun = (repo: string) =>
  gh(
    "api", `repos/%owner%/${repo}/issues?state=open&per_page=100`, "--paginate", "--jq",
    '.[] | select(.title | test("^canary %run%( |$)")) | "\\(if .pull_request then "pr" else "issue" end) \\(.number)"',
  )

export const sweepRun = async (ctx: CanaryContext, approver: Approver, vars: Vars): Promise<SweepRecord> => {
  const redact = redactor(ctx.agent)
  const closed: Array<string> = []
  const deleted: Array<string> = []
  const failures: Array<CommandRecord> = []
  /** Runs one command, approving its asks; its stdout, or `undefined` once the failure is recorded. */
  const attempt = async (command: Command): Promise<string | undefined> => {
    try {
      const { result } = await approver.during(exec(ctx, command, vars), "approve")
      if (result.code === 0) return result.stdout
      failures.push(record(command, vars, result, redact))
    } catch (error) {
      failures.push(record(command, vars, { code: null, stdout: "", stderr: String(error) }, redact))
    }
    return undefined
  }
  const repos = [...new Set([vars["repo"], vars["private"]].filter((repo) => repo !== undefined))]
  for (const repo of repos) {
    for (const line of ((await attempt(openByRun(repo))) ?? "").split("\n")) {
      const [, kind, number] = /^(pr|issue) (\d+)$/.exec(line.trim()) ?? []
      if (kind === undefined || number === undefined) continue
      const path = `repos/%owner%/${repo}/${kind === "pr" ? "pulls" : "issues"}/${number}`
      if ((await attempt(gh("api", "-X", "PATCH", path, "-f", "state=closed", "--silent"))) !== undefined) closed.push(`${kind} ${repo}#${number}`)
    }
  }
  // After the PRs are closed: scro lifts a frozen branch once GitHub shows its PR closed.
  const heads = await attempt(git("-C", "clone", "ls-remote", "origin", "refs/heads/canary/%run%/*", "refs/heads/release/canary-%run%"))
  for (const line of (heads ?? "").split("\n")) {
    const branch = /\trefs\/heads\/(\S+)$/.exec(line.trim())?.[1]
    if (branch === undefined) continue
    if ((await attempt(git("-C", "clone", "push", "-q", "origin", `:refs/heads/${branch}`))) !== undefined) deleted.push(branch)
  }
  return { closed, deleted, failures }
}

/**
 * Runs the items, reports them, sweeps the run and reports again with the sweep. `ctx.signal` stops the items,
 * never the sweep, so an interrupted run is swept too.
 */
export const runThenSweep = async (
  ctx: CanaryContext,
  approver: Approver,
  items: ReadonlyArray<Item>,
  vars: Vars,
  options: ItemOptions,
  report: (results: ReadonlyArray<ItemResult>, sweep?: SweepRecord) => void,
): Promise<{ readonly results: ReadonlyArray<ItemResult>; readonly sweep: SweepRecord }> => {
  const results = await runItems(ctx, approver, items, vars, options)
  report(results)
  ctx.log("sweep    closing the run's PRs and issues, deleting its branches")
  const sweep = await sweepRun({ ...ctx, signal: undefined }, approver, vars)
  ctx.log(`sweep    closed ${sweep.closed.length}, deleted ${sweep.deleted.length} branches, ${sweep.failures.length} failed`)
  report(results, sweep)
  return { results, sweep }
}
