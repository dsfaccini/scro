/**
 * Reusable remote-HTTPS GitHub golden-path smoke runner.
 *
 * Drives a real deployed Gate + Vault origin over real TLS/HTTP3 using
 * `RehearsalBrowser` in `remote-https` mode (one persistent `BrowserContext`
 * so IndexedDB R21 device keys persist across ceremonies, `--no-proxy-server`,
 * optional `--origin-to-force-quic-on`, zero out-of-band cookie fetches).
 *
 * Flow:
 *   1. Onboard Vault + unlock (virtual passkey via CDP)
 *   2. Store scoped GitHub PAT from env var
 *   3. Mint machine token and verify `GET <vaultOrigin>/v1/ca.pem` over real HTTPS
 *   4. Sign in to Gate (handles R21 `403 ui_key_bind_required` -> `/signin/bind` -> second tap)
 *   5. Sign first GitHub policy version on `/onboarding` for the scratch owner
 *   6. Connect isolated client (`--client-container <name>` or disposable empty `HOME`)
 *   7. Run `git commit --allow-empty` + `git push` (auto-allow) -> `gh pr create` (auto-allow)
 *      -> `gh pr merge --squash --match-head-commit` (held -> approved via browser over TLS/HTTP3)
 *   8. In `finally`: close PR (if open) and delete test branch.
 */
import { existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { run, type RunResult, waitFor } from "../processes"
import { RehearsalBrowser } from "./browser"
import { buildCleanChildEnv } from "./preflight"
import { SecretRedactor } from "./redact"
import { expectCondition, expectEqual } from "./types"

export interface RemoteSmokeArgs {
  readonly gateOrigin: string
  readonly vaultOrigin: string
  readonly setupCodeEnv: string
  readonly githubPatEnv: string
  readonly scratchRepo: string
  readonly proxyHost: string
  readonly proxyPort: number
  readonly runId: string
  readonly agentId: string
  readonly clientContainer: string | undefined
  readonly forceQuic: boolean
  readonly scroBin: string
}

export const parseRemoteSmokeArgs = (argv: ReadonlyArray<string>): RemoteSmokeArgs => {
  let gateOrigin = ""
  let vaultOrigin = ""
  let setupCodeEnv = "SCRO_RC_SETUP_CODE"
  let githubPatEnv = "SCRO_RC_GITHUB_PAT"
  let scratchRepo = ""
  let proxyHost = ""
  let proxyPort = 8080
  let runId = `smoke-${Date.now().toString(36)}`
  let agentId = ""
  let clientContainer: string | undefined
  let forceQuic = true
  let scroBin = "scro"

  const nextValue = (i: number, flag: string): string => {
    const val = argv[i]
    if (val === undefined || val === "") {
      throw new Error(`${flag} requires a value`)
    }
    return val
  }

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === undefined) continue
    if (arg === "--gate-origin") {
      gateOrigin = nextValue(++i, arg)
    } else if (arg.startsWith("--gate-origin=")) {
      gateOrigin = arg.slice("--gate-origin=".length)
    } else if (arg === "--vault-origin") {
      vaultOrigin = nextValue(++i, arg)
    } else if (arg.startsWith("--vault-origin=")) {
      vaultOrigin = arg.slice("--vault-origin=".length)
    } else if (arg === "--setup-code-env") {
      setupCodeEnv = nextValue(++i, arg)
    } else if (arg.startsWith("--setup-code-env=")) {
      setupCodeEnv = arg.slice("--setup-code-env=".length)
    } else if (arg === "--github-pat-env") {
      githubPatEnv = nextValue(++i, arg)
    } else if (arg.startsWith("--github-pat-env=")) {
      githubPatEnv = arg.slice("--github-pat-env=".length)
    } else if (arg === "--scratch-repo") {
      scratchRepo = nextValue(++i, arg)
    } else if (arg.startsWith("--scratch-repo=")) {
      scratchRepo = arg.slice("--scratch-repo=".length)
    } else if (arg === "--proxy-host") {
      proxyHost = nextValue(++i, arg)
    } else if (arg.startsWith("--proxy-host=")) {
      proxyHost = arg.slice("--proxy-host=".length)
    } else if (arg === "--proxy-port") {
      const raw = nextValue(++i, arg)
      if (!/^\d+$/.test(raw)) throw new Error("--proxy-port must be a positive integer")
      proxyPort = Number(raw)
    } else if (arg.startsWith("--proxy-port=")) {
      const raw = arg.slice("--proxy-port=".length)
      if (!/^\d+$/.test(raw)) throw new Error("--proxy-port must be a positive integer")
      proxyPort = Number(raw)
    } else if (arg === "--run-id") {
      runId = nextValue(++i, arg)
    } else if (arg.startsWith("--run-id=")) {
      runId = arg.slice("--run-id=".length)
    } else if (arg === "--agent-id") {
      agentId = nextValue(++i, arg)
    } else if (arg.startsWith("--agent-id=")) {
      agentId = arg.slice("--agent-id=".length)
    } else if (arg === "--client-container") {
      clientContainer = nextValue(++i, arg)
    } else if (arg.startsWith("--client-container=")) {
      clientContainer = arg.slice("--client-container=".length)
    } else if (arg === "--scro-bin") {
      scroBin = nextValue(++i, arg)
    } else if (arg.startsWith("--scro-bin=")) {
      scroBin = arg.slice("--scro-bin=".length)
    } else if (arg === "--force-quic") {
      forceQuic = true
    } else if (arg === "--no-force-quic") {
      forceQuic = false
    } else {
      throw new Error(`unknown flag: ${arg}`)
    }
  }

  if (gateOrigin === "" || vaultOrigin === "" || scratchRepo === "") {
    throw new Error(
      "usage: remote-github-smoke.ts --gate-origin https://... --vault-origin https://... --scratch-repo owner/repo [--setup-code-env VAR] [--github-pat-env VAR] [--proxy-host HOST] [--proxy-port PORT] [--run-id ID] [--agent-id ID] [--client-container NAME] [--no-force-quic]",
    )
  }
  const gateUrl = new URL(gateOrigin)
  const vaultUrl = new URL(vaultOrigin)
  if (gateUrl.protocol !== "https:" || vaultUrl.protocol !== "https:") {
    throw new Error("--gate-origin and --vault-origin must use https://")
  }
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(scratchRepo)) {
    throw new Error(`--scratch-repo must be owner/repo, got ${scratchRepo}`)
  }
  if (!/^[a-z0-9][a-z0-9-]{0,40}$/.test(runId)) {
    throw new Error(`--run-id must match ^[a-z0-9][a-z0-9-]{0,40}$, got ${runId}`)
  }
  const resolvedProxyHost = proxyHost === "" ? vaultUrl.hostname : proxyHost
  const resolvedAgentId = agentId === "" ? `rc-smoke-${runId}`.slice(0, 32) : agentId

  return {
    gateOrigin: gateUrl.origin,
    vaultOrigin: vaultUrl.origin,
    setupCodeEnv,
    githubPatEnv,
    scratchRepo,
    proxyHost: resolvedProxyHost,
    proxyPort,
    runId,
    agentId: resolvedAgentId,
    clientContainer,
    forceQuic,
    scroBin,
  }
}

const requireEnvValue = (name: string): string => {
  const val = process.env[name]?.trim() ?? ""
  if (val === "") {
    throw new Error(`required env var ${name} is unset or empty`)
  }
  return val
}

const extractPrNumber = (stdout: string): string => {
  const match = /\/pull\/(\d+)\b/.exec(stdout)
  const num = match?.[1]
  if (num === undefined) {
    throw new Error(`could not parse PR number from gh pr create output: ${stdout.slice(0, 300)}`)
  }
  return num
}

export const runRemoteGithubSmoke = async (args: RemoteSmokeArgs): Promise<void> => {
  const redactor = new SecretRedactor()
  const setupCode = requireEnvValue(args.setupCodeEnv)
  const githubPat = requireEnvValue(args.githubPatEnv)
  redactor.add(setupCode)
  redactor.add(githubPat)

  const scratchOwner = args.scratchRepo.split("/")[0]?.toLowerCase() ?? ""
  const branch = `rc-smoke/${args.runId}`
  const workDir = mkdtempSync(join(tmpdir(), `scro-remote-smoke-${args.runId}-`))
  const clientHome = join(workDir, "client-home")
  const clientTmp = join(workDir, "client-tmp")
  mkdirSync(clientHome, { recursive: true, mode: 0o700 })
  mkdirSync(clientTmp, { recursive: true, mode: 0o700 })

  const localClientEnv = buildCleanChildEnv({
    PATH: process.env["PATH"] ?? "/usr/local/bin:/usr/bin:/bin",
    HOME: clientHome,
    TMPDIR: clientTmp,
    SHELL: "/bin/bash",
    NO_COLOR: "1",
    DO_NOT_TRACK: "1",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
    GH_CONFIG_DIR: join(clientHome, "gh"),
    GH_NO_UPDATE_NOTIFIER: "1",
    GH_NO_EXTENSION_UPDATE_NOTIFIER: "1",
    GH_PROMPT_DISABLED: "1",
    GH_TELEMETRY: "false",
  })

  const execClient = (
    cmd: ReadonlyArray<string>,
    opts?: { readonly cwd?: string; readonly stdin?: string; readonly timeoutMs?: number; readonly signal?: AbortSignal },
  ): Promise<RunResult> => {
    const first = cmd[0]
    if (first === undefined) throw new Error("empty client command")
    const timeoutMs = opts?.timeoutMs ?? 120_000
    if (args.clientContainer !== undefined) {
      const dockerArgs: Array<string> = ["exec", "-i"]
      if (opts?.cwd !== undefined) {
        dockerArgs.push("-w", opts.cwd)
      }
      dockerArgs.push(args.clientContainer, ...cmd)
      return run("docker", dockerArgs, {
        env: {
          PATH: process.env["PATH"] ?? "/usr/local/bin:/usr/bin:/bin",
          HOME: process.env["HOME"] ?? clientHome,
          ...(process.env["DOCKER_HOST"] === undefined ? {} : { DOCKER_HOST: process.env["DOCKER_HOST"] }),
          ...(process.env["XDG_RUNTIME_DIR"] === undefined ? {} : { XDG_RUNTIME_DIR: process.env["XDG_RUNTIME_DIR"] }),
        },
        timeoutMs,
        allowFailure: true,
        ...(opts?.stdin === undefined ? {} : { stdin: opts.stdin }),
        ...(opts?.signal === undefined ? {} : { signal: opts.signal }),
      })
    }
    return run(first, cmd.slice(1), {
      env: localClientEnv,
      cwd: opts?.cwd ?? clientHome,
      timeoutMs,
      allowFailure: true,
      ...(opts?.stdin === undefined ? {} : { stdin: opts.stdin }),
      ...(opts?.signal === undefined ? {} : { signal: opts.signal }),
    })
  }

  const repoDir = args.clientContainer !== undefined ? "/tmp/rc-smoke-repo" : join(clientHome, "repo")
  let prNumber: string | undefined
  let branchPushed = false
  let connected = false

  console.log(`[remote-smoke] launching RehearsalBrowser (remote-https, forceQuic=${args.forceQuic})`)
  const rb = await RehearsalBrowser.launch({
    workDir,
    mode: {
      kind: "remote-https",
      gateOrigin: args.gateOrigin,
      vaultOrigin: args.vaultOrigin,
      forceQuic: args.forceQuic,
    },
    registerSecret: (s) => redactor.add(s),
  })

  try {
    console.log("[remote-smoke] step 1: setup vault and unlock")
    await rb.setupVaultAndUnlock(setupCode, `RC Smoke ${args.runId}`)

    console.log("[remote-smoke] step 2: store GitHub credential")
    const ghCred = await rb.addCredential({
      presetChoice: "github",
      label: `rc-smoke-${args.runId}`,
      secret: githubPat,
      expectedGate: "github",
    })

    console.log("[remote-smoke] step 3: mint machine token and verify real-HTTPS /v1/ca.pem")
    const minted = await rb.mintMachine({
      credentialId: ghCred.id,
      agentId: args.agentId,
      proxyHost: args.proxyHost,
      expectedProxyPort: args.proxyPort,
    })

    console.log("[remote-smoke] step 4: sign in to Gate (handles R21 ui_key_bind_required)")
    await rb.signInGate()

    console.log(`[remote-smoke] step 5: sign first GitHub policy for owner ${scratchOwner}`)
    await rb.signFirstGithubPolicy({ owner: scratchOwner, credentialId: ghCred.id })

    console.log("[remote-smoke] step 6: connect isolated client via scro setup env --connect --stdin")
    const connect = await execClient([args.scroBin, "setup", "env", "--connect", "--stdin"], {
      stdin: `${minted.setupLine}\n`,
    })
    expectEqual(connect.code, 0, `scro setup env --connect (${redactor.scrub(connect.stderr)})`)
    connected = true

    await new Promise((resolve) => setTimeout(resolve, 1000 - (Date.now() % 1000) + 50))
    const whoami = await waitFor("scro whoami", 20_000, async () => {
      const res = await execClient([args.scroBin, "run", "--", args.scroBin, "whoami", "--json"])
      return res.code === 0 ? res : undefined
    })
    expectCondition(whoami.stdout.includes(args.agentId), "scro whoami mentions agentId", args.agentId, redactor.scrub(whoami.stdout))

    console.log(`[remote-smoke] step 7: git clone/commit/push (auto-allow) on ${args.scratchRepo}`)
    const clone = await execClient([args.scroBin, "run", "--", "git", "clone", `https://github.com/${args.scratchRepo}.git`, repoDir])
    expectEqual(clone.code, 0, `git clone (${redactor.scrub(clone.stderr)})`)

    const prep = await execClient(
      [
        "sh",
        "-c",
        `git checkout -b "${branch}" && git config user.name "scro rc smoke" && git config user.email "rc-smoke@example.invalid" && git commit --allow-empty -m "rc-smoke ${args.runId}"`,
      ],
      { cwd: repoDir },
    )
    expectEqual(prep.code, 0, `git commit (${redactor.scrub(prep.stderr)})`)

    const headRes = await execClient(["git", "rev-parse", "HEAD"], { cwd: repoDir })
    expectEqual(headRes.code, 0, "git rev-parse HEAD")
    const headSha = headRes.stdout.trim()

    const push = await execClient([args.scroBin, "run", "--", "git", "push", "-u", "origin", branch], { cwd: repoDir })
    expectEqual(push.code, 0, `git push auto-allow (${redactor.scrub(push.stderr)})`)
    branchPushed = true

    console.log("[remote-smoke] step 8: gh pr create (auto-allow)")
    const prCreate = await execClient(
      [
        args.scroBin,
        "run",
        "--",
        "gh",
        "pr",
        "create",
        "--repo",
        args.scratchRepo,
        "--head",
        branch,
        "--title",
        `rc-smoke ${args.runId}`,
        "--body",
        `Automated RC staging smoke test (${args.runId}).`,
      ],
      { cwd: repoDir },
    )
    expectEqual(prCreate.code, 0, `gh pr create auto-allow (${redactor.scrub(prCreate.stderr)})`)
    prNumber = extractPrNumber(prCreate.stdout)
    console.log(`[remote-smoke] created PR #${prNumber} at ${headSha.slice(0, 8)}`)

    console.log(`[remote-smoke] step 9: gh pr merge #${prNumber} (held -> browser approve over TLS/HTTP3)`)
    const abort = new AbortController()
    const mergePromise = execClient(
      [
        args.scroBin,
        "run",
        "--",
        "gh",
        "pr",
        "merge",
        prNumber,
        "--repo",
        args.scratchRepo,
        "--squash",
        "--match-head-commit",
        headSha,
      ],
      { cwd: repoDir, timeoutMs: 120_000, signal: abort.signal },
    )
    let mergeDone = false
    try {
      const approvalId = await Promise.race([
        waitFor("held pr.merge approval in Gate UI", 35_000, async () => {
          const ids = await rb.listApprovalIdsFromUi()
          return ids[0]
        }),
        mergePromise.then((res) => {
          throw new Error(`gh pr merge exited before approval opened (code=${res.code}): ${redactor.scrub(res.stdout + res.stderr)}`)
        }),
      ])
      console.log(`[remote-smoke] approving ${approvalId} on ${args.vaultOrigin} over real TLS/HTTP3`)
      await rb.decideApproval({ approvalId, decision: "approve", mode: "once" })
      const mergeRes = await mergePromise
      mergeDone = true
      expectEqual(mergeRes.code, 0, `gh pr merge after approval (${redactor.scrub(mergeRes.stderr)})`)
      console.log(`[remote-smoke] PASS: PR #${prNumber} merged via held passkey approval over real TLS/HTTP3`)
      prNumber = undefined // already merged
    } finally {
      if (!mergeDone) abort.abort()
      await mergePromise.catch(() => undefined)
    }

    rb.assertNoBrowserErrors()
  } finally {
    if (connected) {
      if (prNumber !== undefined) {
        console.log(`[remote-smoke] sweep: closing PR #${prNumber}`)
        await execClient([
          args.scroBin,
          "run",
          "--",
          "gh",
          "pr",
          "close",
          prNumber,
          "--repo",
          args.scratchRepo,
        ]).catch(() => undefined)
      }
      if (branchPushed) {
        console.log(`[remote-smoke] sweep: deleting branch ${branch}`)
        await execClient(
          [args.scroBin, "run", "--", "git", "push", "origin", `:refs/heads/${branch}`],
          { cwd: existsSync(repoDir) || args.clientContainer !== undefined ? repoDir : clientHome },
        ).catch(() => undefined)
      }
    }
    await rb.close().catch(() => undefined)
    rmSync(workDir, { recursive: true, force: true })
  }
}

const main = async () => {
  const args = parseRemoteSmokeArgs(process.argv.slice(2))
  await runRemoteGithubSmoke(args)
}

if (import.meta.main) {
  main().catch((error: unknown) => {
    const msg = error instanceof Error ? error.message : String(error)
    console.error(`[remote-smoke] FAIL: ${msg}`)
    process.exitCode = 1
  })
}
