/**
 * The canary against the real GitHub, through a broker someone else runs.
 *
 *   bun scripts/canary/src/main.ts plan            the plan as a Markdown table
 *   bun scripts/canary/src/main.ts permissions <config>  the fine-grained token to make
 *   bun scripts/canary/src/main.ts run <config>    set up the scratch repos, run the plan, write the private run record
 *
 * `<config>` holds KEY=value lines (agent_docs/canary.md): the scratch owner, the agent's proxy
 * line and the proxy CA, and what scro needs to be that broker's
 * authorizer, and the testkit state file whose passkey signs on that proxy
 * process's vault page. Every request goes out as the agent, through the proxy
 * process; the runner holds no GitHub token.
 */
import { execFileSync } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { setTimeout as sleep } from "node:timers/promises"
import { Schema } from "effect"
import { Agent } from "../../../e2e/src/agent"
import { DraftCreated, PolicyBase } from "../../../apps/web/src/lib/api"
import { ApproverBrowser, type Authenticator, signIn, signPolicy, testkitApprover, type VaultPage } from "../../../e2e/src/approver"
import { repoRoot } from "../../../e2e/src/paths"
import { readConfig, required, scratchOwner } from "./config"
import { type GateServer, startGate } from "./gate"
import { commandsOf, type Item } from "./item"
import { tokenPermissionsMarkdown } from "./permissions"
import { plan } from "./plan"
import { writeReport } from "./report"
import { Approver, commandText, preflightTargets, probeIntervalMs, runSetup } from "./runner"
import { canaryPolicy, globalSteps, setupPolicy, setupSteps } from "./setup"
import { runThenSweep } from "./sweep"
import { verifyTags } from "./verify"

const publicRepo = "canary-main"
const privateRepo = "canary-private"

const cell = (text: string) => text.replace(/\|/g, "\\|")

const effectLine = (item: Item) => `${item.effect.kind}: ${item.effect.describe}`

const planMarkdown = (items: ReadonlyArray<Item>) => {
  const sent = items.filter((i) => i.skip === undefined)
  const byMode = (mode: Item["mode"]) => sent.filter((i) => i.mode === mode).length
  return [
    `${items.length} items: ${byMode("allow")} allow, ${byMode("ask")} ask, ${byMode("deny")} deny, ${items.length - sent.length} not run.`,
    "",
    "| Item | Actions | Command | Mode | Effect GitHub should report |",
    "|---|---|---|---|---|",
    ...items.map(
      (i) =>
        `| \`${i.id}\` | ${i.actions.join(", ")} | \`${cell(commandText(i.command))}\` | ${i.mode}${i.mode === "ask" ? ` (${i.approver ?? "approve"})` : ""} | ${cell(i.skip === undefined ? effectLine(i) : `not run: ${i.skip}`)} |`,
    ),
    "",
    "Review `[verify]` items no plan item answers:",
    "",
    ...verifyTags.filter((t) => t.outOfReach !== undefined).map((t) => `- \`${t.id}\`: ${t.outOfReach}`),
  ].join("\n")
}

const StatePasskey = Schema.fromJsonString(Schema.Struct({ passkey: Schema.Struct({ id: Schema.String }) }))
const VaultStatus = Schema.fromJsonString(
  Schema.Struct({ passkeys: Schema.Array(Schema.Struct({ credential_id: Schema.String, kind: Schema.String })) }),
)
const InForce = Schema.Struct({ version: PolicyBase })

/** Whether the proxy process lists the state file's passkey as one that unlocks, which a policy version needs. */
const passkeyUnlocks = async (statePath: string, vault: VaultPage): Promise<boolean> => {
  const { passkey } = Schema.decodeUnknownSync(StatePasskey)(readFileSync(statePath, "utf8"))
  const response = await vault.call("GET", "/v1/status")
  const text = await response.text()
  if (!response.ok) throw new Error(`the vault listener's /v1/status answered ${response.status}: ${text}`)
  const listed = Schema.decodeUnknownSync(VaultStatus)(text).passkeys.find((p) => p.credential_id === passkey.id)
  if (listed === undefined) throw new Error("the proxy process does not list the passkey in CANARY_TESTKIT_STATE")
  return listed.kind === "unlocks"
}

/** How long the runner waits for the person to sign a policy version on the vault page. */
const personSignsWithinMs = 10 * 60_000

/**
 * Signs `policy` as the version after `base`. Only a passkey that unlocks
 * signs a policy version: the runner's, when it unlocks. Otherwise the
 * runner stores the draft, prints the vault page link for it, and waits for
 * the person to sign it there.
 */
const policySigner =
  (browser: ApproverBrowser, phone: Authenticator, runnerUnlocks: boolean, log: (line: string) => void, signal: AbortSignal) =>
  async (base: number | null, policy: unknown): Promise<number> => {
    if (runnerUnlocks) return signPolicy(browser, phone, base, policy)
    const draft = await browser.post("/api/policy/drafts", { base, policy }, DraftCreated)
    const link = new URL(draft.vaultUrl)
    link.hash = `policy=${draft.draftId}`
    log(`sign this policy version on the vault page with a passkey that unlocks: ${link.href}`)
    const deadline = Date.now() + personSignsWithinMs
    while (Date.now() < deadline) {
      const { version } = await browser.get("/api/policy/", InForce)
      if (version !== null && version !== base) return version
      await sleep(2_000, undefined, { signal })
    }
    throw new Error(`no policy version was signed within ${personSignsWithinMs / 60_000} minutes`)
  }

const runCanary = async (configPath: string) => {
  const { config, path } = readConfig(configPath, resolve(repoRoot, ".."))
  const owner = scratchOwner(config)
  const startedAt = new Date()
  const runId = startedAt.toISOString().slice(0, 16).replace(/[-:]/g, "").toLowerCase()
  const ca = required(config, "CANARY_CA")
  const vars = {
    owner,
    OWNER: owner.toUpperCase(),
    repo: publicRepo,
    private: privateRepo,
    PRIVATE: privateRepo.toUpperCase(),
    run: runId,
    RUN: runId.toUpperCase(),
    ca,
  }
  const steps = [...setupSteps, ...globalSteps]
  preflightTargets(owner, vars, [...steps.map((step) => step.command), ...plan.flatMap(commandsOf)])
  const reportDir = mkdtempSync(join(dirname(path), "canary-report-"))
  const workDir = mkdtempSync(join(tmpdir(), "scro-canary-"))
  let saveSignCount: (() => void) | undefined
  let server: GateServer | undefined
  let interruptedBy: NodeJS.Signals | undefined
  const exitCode = (signal: NodeJS.Signals) => (signal === "SIGINT" ? 130 : 143)
  try {
    const log = (line: string) => console.log(line)
    log(`work directory ${workDir}`)

    // The first SIGINT or SIGTERM interrupts the run: the items stop, the report and the sweep follow, then scro
    // stops. A second one stops scro and exits at once, without the sweep.
    const interrupt = new AbortController()
    const onSignal = (signal: NodeJS.Signals) => {
      if (interruptedBy === undefined) {
        interruptedBy = signal
        log(`${signal}: interrupting the run; the report and the sweep follow. Send it again to stop at once.`)
        interrupt.abort()
        return
      }
      void (server?.stop() ?? Promise.resolve()).then(() => process.exit(exitCode(signal)))
    }
    process.on("SIGINT", onSignal)
    process.on("SIGTERM", onSignal)

    const statePath = required(config, "CANARY_TESTKIT_STATE")
    const approverKit = testkitApprover(statePath)
    const { vault, phone } = approverKit
    saveSignCount = approverKit.saveSignCount
    // A deployed gate process, such as a self-host guide's, in place of the one the runner starts on loopback.
    const deployed = config.get("CANARY_GATE_ORIGIN") ?? ""
    const scro =
      deployed === ""
        ? await startGate({
            workDir,
            port: Number(required(config, "SCRO_GATE_PORT")),
            seamSecret: required(config, "SCRO_GATE_SEAM_SECRET"),
            brokerFetchUrl: required(config, "SCRO_GATE_PROXY_FETCH_URL"),
            credentialId: required(config, "CANARY_CREDENTIAL_ID"),
            vaultOrigin: vault.origin,
          })
        : { origin: deployed, baseUrl: deployed, stop: () => Promise.resolve() }
    server = scro

    const browser = new ApproverBrowser(scro.baseUrl, scro.origin, vault)
    await signIn(browser, phone)
    const runnerUnlocks = await passkeyUnlocks(statePath, vault)
    log(`policy versions: ${runnerUnlocks ? "the runner's passkey signs them" : "the runner's passkey approves only, so you sign each one on the vault page"}`)
    const policyOptions = { owner, privateRepo, credential: required(config, "CANARY_CREDENTIAL_ID") }
    const signVersion = policySigner(browser, phone, runnerUnlocks, log, interrupt.signal)
    // A deployed gate process may hold a policy from an earlier run.
    const inForce = await browser.get("/api/policy/", InForce)
    const setupVersion = await signVersion(inForce.version, setupPolicy(policyOptions))

    const home = join(workDir, "agent-home")
    mkdirSync(home, { mode: 0o700 })
    const agent = new Agent(home, {
      token: "",
      agent_id: "",
      https_proxy: required(config, "CANARY_HTTPS_PROXY"),
      ca_pem_path: ca,
      credential_id: policyOptions.credential,
      credential_ids: [],
    })
    const ctx = { scratchOwner: owner, agent, browser, phone, workDir, probeIntervalMs, log, signal: interrupt.signal }
    const approver = new Approver(browser, phone)
    await approver.prime()
    const setup = await runSetup(ctx, approver, steps, vars)
    // The person may take minutes to sign the canary policy; an interrupt or a timeout then still writes the report.
    const failed =
      setup.failed ??
      (await signVersion(setupVersion, canaryPolicy(policyOptions)).then(
        () => undefined,
        (error: unknown) => `signing the canary policy: ${String(error)}`,
      ))
    const commit = execFileSync("git", ["rev-parse", "--short", "HEAD"], { cwd: repoRoot, encoding: "utf8" }).trim()
    const meta = {
      startedAt,
      owner,
      commit,
      target: deployed === "" ? "api.github.com through the proxy process" : `api.github.com through the proxy process, gated by ${deployed}`,
      setup: setup.records,
      ...(failed === undefined ? {} : { setupFailed: failed }),
    }
    if (failed !== undefined) {
      log(`setup failed: ${failed}`)
      log(`report ${writeReport(reportDir, meta, [])}`)
      process.exitCode = 1
      return
    }
    const only = config.get("CANARY_ONLY")
    const options = {
      ...(only === undefined || only === "" ? {} : { only: new Set(only.split(",").map((s) => s.trim())) }),
      skipActions: config.get("CANARY_SKIP_ACTIONS") === "1",
    }
    const { results } = await runThenSweep(ctx, approver, plan, setup.vars, options, (items, sweep) => {
      log(`report ${writeReport(reportDir, sweep === undefined ? meta : { ...meta, sweep }, items)}`)
    })
    if (results.some((r) => r.status !== "agree" && r.status !== "not run")) process.exitCode = 1
  } finally {
    try {
      saveSignCount?.()
      await server?.stop()
    } finally {
      rmSync(workDir, { recursive: true, force: true })
      if (interruptedBy !== undefined) process.exitCode = exitCode(interruptedBy)
    }
  }
}

const [command, argument] = process.argv.slice(2)
if (command === "plan") console.log(planMarkdown(plan))
else if (command === "permissions" && argument !== undefined) console.log(tokenPermissionsMarkdown(plan, scratchOwner(readConfig(argument, resolve(repoRoot, "..")).config)))
else if (command === "run" && argument !== undefined) {
  await runCanary(argument)
  // Its children are stopped; a handle a library left open must not keep the run from ending.
  process.exit()
}
else {
  console.error("usage: bun scripts/canary/src/main.ts plan | permissions <config> | run <config>")
  process.exitCode = 2
}
