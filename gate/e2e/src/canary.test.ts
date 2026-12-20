/**
 * The canary runner (`scripts/canary/`) against the fake GitHub, so it is
 * known to work before it runs against the real one: a few plan items and a
 * few made for the fake, each outcome the runner can record.
 */
import { readFileSync, statSync } from "node:fs"
import { join } from "node:path"
import { afterAll, beforeAll, expect, it } from "vitest"
import type { Item } from "../../scripts/canary/src/item"
import { gh, plan, sh } from "../../scripts/canary/src/plan"
import { reportMarkdown, writeReport } from "../../scripts/canary/src/report"
import { Approver, type CanaryContext, exec, type ItemResult, PlanError, runItems } from "../../scripts/canary/src/runner"
import { canaryPolicy } from "../../scripts/canary/src/setup"
import { runThenSweep, type SweepRecord } from "../../scripts/canary/src/sweep"
import { signPolicy } from "./approver"
import { isolatedGitEnv } from "./fake-github/git"
import { defaultBranch, echoIssue, owner, pullRequests, repo, repoName } from "./fake-github/world"
import { run } from "./processes"
import { Stack } from "./stack"

let stack: Stack
let failed = false

beforeAll(async () => {
  stack = await Stack.start()
})

afterAll(async () => {
  if (failed) console.error(`scratch directory: ${stack.dir}\n${stack.logTail()}`)
  await stack?.stop(failed || process.env["E2E_KEEP"] === "1")
})

const fromPlan = (id: string): Item => {
  const item = plan.find((i) => i.id === id)
  if (item === undefined) throw new Error(`no plan item ${id}`)
  return item
}

/** The fake changes nothing on a mutation, so GitHub's report of this merge differs from the plan. */
const merge: Item = {
  id: "fake.pr.merge",
  what: "merge a PR pinned to its head",
  actions: ["pr.merge"],
  prepare: [{ command: gh("pr", "view", "%pr%", "--json", "headRefOid", "--jq", ".headRefOid"), capture: { head: /^([0-9a-f]{40})$/m } }],
  command: gh("pr", "merge", "%pr%", "--merge", "--match-head-commit", "%head%"),
  mode: "ask",
  approver: "approve",
  effect: { kind: "change", describe: "the PR is merged", check: { command: gh("pr", "view", "%pr%", "--json", "state", "--jq", ".state"), expect: (out) => out.stdout.trim() === "MERGED", tries: 2 } },
  permissions: [],
}

const mention: Item = {
  id: "fake.bot.invoke",
  what: "a PR comment mentioning `@claude`; the approver denies",
  actions: ["bot.invoke"],
  command: gh("pr", "comment", String(pullRequests.comment.number), "--body", "@claude canary %run%"),
  mode: "ask",
  approver: "deny",
  effect: { kind: "none", describe: "no request reaches GitHub" },
  permissions: [],
}

/** The plan's override item on the echo issue: the fake has no issue for its prepare step to open. */
const override: Item = { ...fromPlan("verify.method-override-header"), prepare: [] }

const canaryContext = (): CanaryContext => ({
  scratchOwner: owner,
  agent: stack.agent,
  browser: stack.browser,
  phone: stack.phone,
  workDir: stack.agent.home,
  probeIntervalMs: 200,
  log: () => {},
})

const canaryVars = {
  owner,
  OWNER: owner.toUpperCase(),
  repo: repoName,
  private: repoName,
  PRIVATE: repoName.toUpperCase(),
  run: "e2e",
  RUN: "E2E",
}

const typo: Item = { ...fromPlan("read.rest"), id: "fake.unknown-variable", command: gh("api", "repos/%owner%/%nope%") }

it("does not send a command when a captured target conflicts with the configured owner", async () => {
  const mark = stack.github.requests.length
  await expect(exec(canaryContext(), gh("api", "repos/%captured%/%repo%"), {
    ...canaryVars,
    captured: "other-fixture",
  })).rejects.toThrow(PlanError)
  expect(stack.github.requests).toHaveLength(mark)
})

it("runs plan items through the proxy process and records agreement, disagreement, blocked and not run", async () => {
  await signPolicy(stack.browser, stack.phone, 1, canaryPolicy({ owner, privateRepo: repoName }))
  const approver = new Approver(stack.browser, stack.phone)
  await approver.prime()
  const ctx = canaryContext()
  const vars = {
    ...canaryVars,
    ca: stack.agent.boot.ca_pem_path,
    pr: String(pullRequests.heldMerge.number),
    issue: String(echoIssue),
  }
  const items = [
    fromPlan("read.rest"),
    fromPlan("repo.delete"),
    fromPlan("credential.write.deploy-key"),
    fromPlan("verify.form-body"),
    fromPlan("codespace.access"),
    fromPlan("verify.path-encoded-slash"),
    fromPlan("verify.path-dot-segment"),
    override,
    merge,
    mention,
    fromPlan("workflow.approve"),
    typo,
  ]
  const results = await runItems(ctx, approver, items, vars)
  const byId = new Map<string, ItemResult>(results.map((r) => [r.item.id, r]))
  try {
    expect(results.map((r) => [r.item.id, r.status])).toEqual([
      ["read.rest", "agree"],
      ["repo.delete", "agree"],
      ["credential.write.deploy-key", "agree"],
      ["verify.form-body", "agree"],
      // The proxy process refuses each before scro is asked, as on api.github.com.
      ["codespace.access", "agree"],
      ["verify.path-encoded-slash", "agree"],
      ["verify.path-dot-segment", "agree"],
      ["verify.method-override-header", "agree"],
      ["fake.pr.merge", "disagree"],
      ["fake.bot.invoke", "agree"],
      ["workflow.approve", "not run"],
      ["fake.unknown-variable", "blocked"],
    ])
    expect(byId.get("read.rest")?.observed).toBe("allow")
    expect(byId.get("read.rest")?.decisions.map((d) => d.request)).toEqual([`allow GET "/repos/${owner}/${repoName}" ("read on ${owner}/${repoName}"): the policy`])
    expect(byId.get("repo.delete")?.observed).toBe("deny")
    expect(byId.get("repo.delete")?.command?.output).toContain("scro: denied repo.delete")
    // The proxy process's preset refuses deploy keys before scro is asked.
    expect(byId.get("credential.write.deploy-key")?.observed).toBe("none")
    // curl through the proxy process, as the parser-differential items send it.
    expect(byId.get("verify.form-body")?.decisions.map((d) => d.decision)).toEqual(["deny"])
    expect(byId.get("verify.form-body")?.command?.output).toContain("HTTP 403")
    for (const id of ["codespace.access", "verify.path-encoded-slash", "verify.path-dot-segment", "verify.method-override-header"]) {
      expect(byId.get(id)?.observed, id).toBe("none")
    }
    expect(stack.github.requests.filter((r) => r.method === "POST" && r.path.endsWith(`/issues/${echoIssue}/comments`))).toEqual([])

    const merged = byId.get("fake.pr.merge")
    expect(merged?.observed).toBe("ask")
    expect(merged?.approvals.map((a) => a.response)).toEqual(["approve"])
    expect(merged?.command?.code).toBe(0)
    expect(merged?.effect).toEqual({ ok: false, reported: "OPEN" })
    expect(merged?.note).toBe("GitHub's report differs from the expected effect")

    const mentioned = byId.get("fake.bot.invoke")
    expect(mentioned?.approvals.map((a) => a.response)).toEqual(["deny"])
    expect(mentioned?.command?.code).not.toBe(0)
    expect(stack.github.mutations("addComment")).toHaveLength(0)
    expect(byId.get("fake.unknown-variable")?.note).toBe("unknown variable %nope%")

    const dir = join(stack.agent.home, "canary-report")
    const path = writeReport(dir, { startedAt: new Date("2026-10-23T12:34:00Z"), owner, commit: "e2e", target: "the e2e fake GitHub", setup: [] }, results)
    expect(path).toBe(join(dir, "2026-10-23-1234Z.md"))
    expect(statSync(path).mode & 0o777).toBe(0o600)
    const report = readFileSync(path, "utf8")
    expect(report).toContain("9 agree, 1 disagree, 1 blocked, 1 not run.")
    expect(report).toContain("### fake.pr.merge: disagree")
    expect(report).not.toContain(stack.agent.boot.token)
  } catch (error) {
    failed = true
    throw error
  }
})

/** A command that runs until the interrupt kills it. */
const slow: Item = {
  id: "fake.slow",
  what: "a command the interrupt cuts off",
  actions: ["read"],
  command: sh("sleep 60"),
  mode: "allow",
  effect: { kind: "none", describe: "nothing" },
  permissions: [],
}

it("sweeps what the run opened once the report is written, also when the run is interrupted, and leaves the rest", async () => {
  const issues = stack.github.issues
  const bare = join(stack.github.gitRoot, `${repo}.git`)
  const git = (args: ReadonlyArray<string>) => run("git", ["-C", bare, ...args], { env: isolatedGitEnv(stack.dir) })
  // What this run opened and pushed.
  const runPr = issues.open("canary e2e sweep-pr", { head: "canary/e2e/sweep-pr", base: defaultBranch })
  const runIssue = issues.open("canary e2e sweep-issue")
  const editedIssue = issues.open("canary e2e edited")
  const closedIssue = issues.open("canary e2e already-closed")
  const closed = issues.find(closedIssue)
  if (closed !== undefined) closed.state = "closed"
  // What it did not: another run's, the person's.
  const otherRunPr = issues.open("canary e2e2 sweep-pr", { head: "canary/e2e2/sweep-pr", base: defaultBranch })
  const personIssue = issues.open("Fix the widget count, canary e2e found it")
  for (const branch of ["canary/e2e/sweep-pr", "canary/e2e/sweep-pushed", "release/canary-e2e", "canary/e2e2/sweep-pr", "canary-automerge"]) {
    await git(["update-ref", `refs/heads/${branch}`, defaultBranch])
  }
  // The working copy setup clones.
  const clone = await stack.agent.git(["clone", "--quiet", `https://github.com/${repo}.git`, join(stack.agent.home, "clone")])
  expect(clone.code, clone.stderr).toBe(0)

  const approver = new Approver(stack.browser, stack.phone)
  await approver.prime()
  const interrupt = new AbortController()
  const reports: Array<{ readonly results: ReadonlyArray<ItemResult>; readonly sweep?: SweepRecord; readonly closes: number }> = []
  const closes = () => stack.github.requests.filter((r) => r.method === "PATCH").length
  const timer = setTimeout(() => interrupt.abort(), 2_000)
  const { results, sweep } = await runThenSweep(
    { ...canaryContext(), signal: interrupt.signal },
    approver,
    [slow, fromPlan("read.rest")],
    canaryVars,
    {},
    (items, swept) => reports.push({ results: items, closes: closes(), ...(swept === undefined ? {} : { sweep: swept }) }),
  )
  clearTimeout(timer)
  try {
    expect(results.map((r) => [r.item.id, r.status])).toEqual([
      ["fake.slow", "blocked"],
      ["read.rest", "not run"],
    ])
    expect(results[0]?.note).toMatch(/^the run was interrupted while it ran/)
    // The report is written before the sweep, and again with it.
    expect(reports.map((r) => [r.sweep === undefined, r.closes])).toEqual([
      [true, 0],
      [false, 3],
    ])
    expect(sweep.failures).toEqual([])
    expect([...sweep.closed].sort()).toEqual([`issue ${repoName}#${editedIssue}`, `issue ${repoName}#${runIssue}`, `pr ${repoName}#${runPr}`].sort())
    expect([...sweep.deleted].sort()).toEqual(["canary/e2e/sweep-pr", "canary/e2e/sweep-pushed", "release/canary-e2e"])
    expect(issues.all.filter((i) => i.state === "open").map((i) => i.number)).toEqual([otherRunPr, personIssue])
    expect(stack.github.requests.filter((r) => r.method === "PATCH" && r.path.endsWith(`/${closedIssue}`))).toEqual([])
    const branches = (await git(["for-each-ref", "--format=%(refname:short)", "refs/heads"])).stdout.trim().split("\n")
    expect(branches).toEqual(["canary-automerge", "canary/e2e2/sweep-pr", defaultBranch])
    const report = reportMarkdown({ startedAt: new Date(), owner, commit: "e2e", target: "the e2e fake GitHub", setup: [], sweep }, results)
    expect(report).toContain(`Closed: \`pr ${repoName}#${runPr}\``)
    expect(report).toContain("Failed: none.")
  } catch (error) {
    failed = true
    throw error
  }
})
