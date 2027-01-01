/**
 * `scro run [--agent ID] -- COMMAND [ARG...]` (C151): runs one command with an env file loaded,
 * as `(. ~/.config/scro/env && exec COMMAND ARG...)` does, so opting an agent in needs no shell
 * sourcing. A machine holds one env file per capability token: `~/.config/scro/env` for the
 * token it set up first, `env.<agent id>` beside it for each other (C426). The env file is
 * shell, not KEY=VALUE lines: it writes `ca-bundle.pem` and sets `no_proxy` from `NO_PROXY`.
 * So `/bin/sh` loads it and then replaces itself with the command, which inherits the terminal.
 * scro prints nothing of the env file, the capability token in its `HTTPS_PROXY` line included,
 * and puts it in no argv: the shell gets its path and an opened source descriptor.
 *
 * Commands that call the proxy process, such as `scro setup env`, run this CLI again the same
 * way: Bun reads `HTTPS_PROXY` and the CA variables when it starts, so only a new process
 * calls through the proxy process. The rest load it only when the caller set no proxy
 * (`proxyFromEnvFile`).
 */
import { spawn } from "node:child_process"
import { randomBytes } from "node:crypto"
import { constants as fsConstants } from "node:fs"
import { access, readdir, readFile, stat } from "node:fs/promises"
import { request as httpRequest } from "node:http"
import { constants } from "node:os"
import { basename, join } from "node:path"
import { Console, Context, Effect, Layer, Option, Result } from "effect"
import packageJson from "../package.json" with { type: "json" }
import {
  buildBwrapArgs,
  buildConfinedChildEnv,
  buildSeatbeltArgs,
  buildSeatbeltProfile,
  CONFINEMENT_ACTIVE_ENV,
  applyLabelToProxyUrl,
  type ConfinementMode,
  extractEnvFileSettings,
  materializeCaBundle,
  readConfinementConfig,
  resolveBwrapBinary,
  runConfinementPreflight,
  SEATBELT_BINARY,
} from "./confinement"
import {
  type CliConfigData,
  maxStoredAgentNoteChars,
  readCliConfig,
  resolveHoldTimeout,
  resolveReplyTimeout,
  standingRequestOptionsFromConfig,
  validateAgentNote,
} from "./cli-config"
import {
  applyUsernameSuffixToProxyUrl,
  encodeDirectRequestOptionsSuffix,
  endForwarderSession,
  isForwarderSessionUrl,
  mintForwarderSession,
  noteTokenPattern,
  parseCredentialRestriction,
  parseForwarderProxyUrl,
  registerForwarderRequestContext,
  setForwarderStandingDefaults,
  stripUsernameSuffixFromProxyUrl,
} from "./forwarder/session-client"
import { postEnrollIntentOverSocket } from "./gateway/mcp-routes"
import { openProxyTunnel } from "./gateway/server"
import { AgentMachine, displayPath } from "./intake/source"
import { scanUnrewrittenMcpHosts } from "./mcp-adopt/adopt"
import { agentIdOf, holdsOtherAgent, openEnvSource, proxyAgentId, proxyUrlOf, readEnvFile, storedAgentIdShape } from "./keys/env-file"
import { setupTrustMessage, trustEnvFile, trustSetup } from "./keys/setup-trust"
import { type SessionSshAgent, startSessionAgent } from "./ssh/host"
import { escapeTerminal } from "./terminal"

/** The env file of the capability token this machine set up first. */
export const envFilePath = (home: string): string => join(home, ".config", "scro", "env")

/** The env file of any other token: `env.<agent id>` beside it, always lowercase. */
const besideFilePath = (home: string, agent: string): string => `${envFilePath(home)}.${agent.toLowerCase()}`

/** `env.<lower>` when present, else an existing pre-lowercasing `env.<Agent>` matching in case, else `env.<lower>`. */
const existingBeside = (home: string, lower: string): Effect.Effect<string> =>
  Effect.gen(function* () {
    const preferred = besideFilePath(home, lower)
    if (yield* isFile(preferred)) return preferred
    const entries = yield* Effect.tryPromise(() => readdir(join(home, ".config", "scro"))).pipe(
      Effect.orElseSucceed((): ReadonlyArray<string> => []),
    )
    const legacy = entries.find((name) => name.startsWith("env.") && name.slice(4).toLowerCase() === lower)
    return legacy === undefined ? preferred : join(home, ".config", "scro", legacy)
  })

/** Agent `agent`'s env file: `~/.config/scro/env` when its proxy line names the agent, else `env.<agent id>`. */
export const agentEnvFile = (home: string, agent: string): Effect.Effect<string> => {
  const lower = agent.toLowerCase()
  return Effect.flatMap(readEnvFile(envFilePath(home)), (text) =>
    text !== undefined && agentIdOf(text) === lower ? Effect.succeed(envFilePath(home)) : existingBeside(home, lower),
  )
}

/**
 * Where the setup of agent `agent`'s token writes its env file: `~/.config/scro/env` unless
 * that holds another agent's proxy line, so a second token never replaces the first.
 */
export const setupEnvFile = (home: string, agent: string): Effect.Effect<string> => {
  const lower = agent.toLowerCase()
  return Effect.flatMap(readEnvFile(envFilePath(home)), (text) =>
    text !== undefined && holdsOtherAgent(text, lower) ? existingBeside(home, lower) : Effect.succeed(envFilePath(home)),
  )
}

/** The agent id the proxy of `env` names, `HTTPS_PROXY`'s else `https_proxy`'s, when it is a proxy line's. */
export const proxyAgent = (env: Readonly<Record<string, string>>): string | undefined => {
  const value = [env["HTTPS_PROXY"], env["https_proxy"]].find((v) => v !== undefined && v !== "")
  return value === undefined ? undefined : proxyAgentId(value)
}

/**
 * The env file of the agent whose proxy this process runs under, `agent`: its own
 * (`agentEnvFile`) when that file exists, else `~/.config/scro/env` (C427), so a machine with
 * that file alone keeps using it under any agent's proxy.
 */
const envFileFor = (home: string, agent: string | undefined): Effect.Effect<string> =>
  agent === undefined
    ? Effect.succeed(envFilePath(home))
    : Effect.flatMap(agentEnvFile(home, agent), (path) => Effect.map(isFile(path), (held) => (held ? path : envFilePath(home))))

/**
 * The env file this process reads and rewrites: the one of the agent whose proxy it runs under
 * when it has one, so a scro command in an agent started with `scro run --agent ID` keeps to
 * ID's file; else `~/.config/scro/env`.
 */
export const envFileOf = (machine: { readonly home: string; readonly env: Readonly<Record<string, string>> }): Effect.Effect<string> =>
  envFileFor(machine.home, proxyAgent(machine.env))

/** Allowed shape of a local session label (`--label` / `SCRO_SESSION_LABEL`). */
export const sessionLabelShape = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/

/** Preserves pre-existing SCRO_* timeout and note variables across env-file sourcing. */
const preserveScroVarsStart = [
  '_scro_had_wait=${SCRO_WAIT_TIMEOUT+1}; _scro_wait=${SCRO_WAIT_TIMEOUT-}',
  '_scro_had_hold=${SCRO_HOLD_TIMEOUT+1}; _scro_hold=${SCRO_HOLD_TIMEOUT-}',
  '_scro_had_reply=${SCRO_REPLY_TIMEOUT+1}; _scro_reply=${SCRO_REPLY_TIMEOUT-}',
  '_scro_had_note=${SCRO_NOTE+1}; _scro_note=${SCRO_NOTE-}',
].join("\n")

const preserveScroVarsEnd = [
  'if [ -n "$_scro_had_wait" ]; then SCRO_WAIT_TIMEOUT=$_scro_wait; export SCRO_WAIT_TIMEOUT; fi',
  'if [ -n "$_scro_had_hold" ]; then SCRO_HOLD_TIMEOUT=$_scro_hold; export SCRO_HOLD_TIMEOUT; fi',
  'if [ -n "$_scro_had_reply" ]; then SCRO_REPLY_TIMEOUT=$_scro_reply; export SCRO_REPLY_TIMEOUT; fi',
  'if [ -n "$_scro_had_note" ]; then SCRO_NOTE=$_scro_note; export SCRO_NOTE; fi',
].join("\n")

/** The source is on fd 3. `$1` retains the env file path, and the rest is the command. */
const loadEnv = `${preserveScroVarsStart}\nenv_file=$1; shift; . /dev/fd/3 || exit $?; exec 3<&-\n${preserveScroVarsEnd}`

/** Restores `SCRO_SESSION_PROXY_OVERRIDE` after sourcing the env file so attenuated forwarder sessions are never widened back to the root forwarder secret. */
const applyProxyOverride = [
  'if [ -n "${SCRO_SESSION_PROXY_OVERRIDE:-}" ]; then',
  '  HTTPS_PROXY="$SCRO_SESSION_PROXY_OVERRIDE"; export HTTPS_PROXY',
  '  https_proxy="$SCRO_SESSION_PROXY_OVERRIDE"; export https_proxy',
  "  unset SCRO_SESSION_PROXY_OVERRIDE",
  "fi",
].join("\n")

const loadAndExec = `${loadEnv}\n${applyProxyOverride}\nexec "$@"`

/**
 * Same as `loadAndExec`, but after loading the env file appends `+$SCRO_SESSION_LABEL`
 * to the username of `HTTPS_PROXY` and `https_proxy` (preserving any `~ctx` suffix
 * and keeping the capability token out of argv).
 */
const loadAndExecWithLabel = [
  loadEnv,
  applyProxyOverride,
  "_scro_label_proxy() {",
  '  _p=$1',
  '  case "$_p" in',
  "    *://*)",
  "      _s=${_p%%://*}",
  "      _r=${_p#*://}",
  "      _a=${_r%%/*}",
  '      case "$_a" in',
  "        *:*@*)",
  "          _u=${_a%%:*}",
  '          _suf=""',
  '          case "$_u" in',
  '            *~*) _suf="~${_u#*~}"; _u=${_u%%~*} ;;',
  "          esac",
  "          _u=${_u%%+*}",
  "          _t=${_r#*:}",
  '          printf "%s://%s+%s%s:%s" "$_s" "$_u" "$SCRO_SESSION_LABEL" "$_suf" "$_t"',
  "          return 0",
  "          ;;",
  "      esac",
  "      ;;",
  "  esac",
  '  printf "%s" "$_p"',
  "}",
  'if [ -n "${SCRO_SESSION_LABEL:-}" ]; then',
  '  if [ -n "${HTTPS_PROXY:-}" ]; then HTTPS_PROXY=$(_scro_label_proxy "$HTTPS_PROXY"); export HTTPS_PROXY; fi',
  '  if [ -n "${https_proxy:-}" ]; then https_proxy=$(_scro_label_proxy "$https_proxy"); export https_proxy; fi',
  "fi",
  'exec "$@"',
].join("\n")

/** Set in the environment of this CLI run again with the env file loaded, so it runs the command itself. */
export const envFileLoaded = "SCRO_ENV_FILE_LOADED"

/**
 * How this process runs itself: the runtime and the script, or a compiled binary alone, whose
 * script Bun embeds under `/$bunfs/` (`B:/~BUN/` on Windows).
 */
export const selfArgv = (execPath: string, argv: ReadonlyArray<string>): ReadonlyArray<string> => {
  const script = argv[1]
  if (script === undefined || script.startsWith("/$bunfs/") || script.startsWith("B:/~BUN/")) return [execPath]
  return /^bun(\.exe)?$/i.test(basename(execPath)) ? [execPath, "--config=/dev/null", "--no-env-file", script] : [execPath, script]
}

/** The argv that runs this CLI. */
export class SelfCommand extends Context.Service<SelfCommand, { readonly argv: ReadonlyArray<string> }>()(
  "@scro/cli/run/SelfCommand",
) {
  static readonly layer = Layer.sync(SelfCommand, () => SelfCommand.of({ argv: selfArgv(process.execPath, process.argv) }))
}

/**
 * Signals that reach scro alone, such as `kill` or `timeout` sends: scro passes them on. The
 * terminal sends SIGINT and SIGQUIT to the command too, so scro passes those on to nobody.
 */
const forwarded = ["SIGTERM", "SIGHUP"] as const

/** How long the env file refresh before `scro run` may take, its read of the setup lines being 3 s. */
const refreshKillMillis = 5_000

const isFile = (path: string) =>
  Effect.tryPromise(() => stat(path)).pipe(
    Effect.map((s) => s.isFile()),
    Effect.orElseSucceed(() => false),
  )

/**
 * Runs `command` with the env file at `path` loaded and waits for it, through any signal scro
 * gets meanwhile: its exit code, and with `quiet` what it wrote on stderr. `quiet` gives it no
 * stdin and no stdout; `killAfterMillis` ends it with SIGTERM.
 */
const runLoaded = (
  home: string,
  path: string,
  command: ReadonlyArray<string>,
  options: {
    readonly name: string
    readonly env: Readonly<Record<string, string>>
    readonly quiet?: boolean
    readonly killAfterMillis?: number
    readonly applyLabel?: boolean
  },
) =>
  Effect.uninterruptible(
    Effect.gen(function* () {
      const opened = yield* Effect.result(Effect.tryPromise({ try: () => openEnvSource(home, path), catch: setupTrustMessage }))
      if (Result.isFailure(opened)) {
        const stderr = `scro: ${escapeTerminal(opened.failure)}`
        if (options.quiet !== true) yield* Console.error(stderr)
        return { code: 1, stderr }
      }
      const source = opened.success
      return yield* Effect.callback<{ readonly code: number; readonly stderr: string }>((resume) => {
        const script = options.applyLabel === true ? loadAndExecWithLabel : loadAndExec
        const child = spawn("/bin/sh", ["-c", script, options.name, path, ...command], {
          stdio: options.quiet === true ? ["ignore", "ignore", "pipe", source.fd] : ["inherit", "inherit", "inherit", source.fd],
          env: options.env,
        })
        const stderr: Array<Buffer> = []
        child.stderr?.on("data", (chunk: Buffer) => stderr.push(chunk))
        const passOn = forwarded.map((signal) => [signal, () => child.kill(signal)] as const)
        for (const [signal, listener] of passOn) process.on(signal, listener)
        const timer = options.killAfterMillis === undefined ? undefined : setTimeout(() => child.kill("SIGTERM"), options.killAfterMillis)
        let settled = false
        const settle = (exitCode: number) => {
          if (settled) return
          settled = true
          clearTimeout(timer)
          for (const [signal, listener] of passOn) process.off(signal, listener)
          resume(Effect.succeed({ code: exitCode, stderr: Buffer.concat(stderr).toString("utf8").slice(0, 4096) }))
        }
        // A shell that cannot start ends as one that cannot find its command.
        child.on("error", () => settle(127))
        child.on("exit", (exitCode, signal) => settle(exitCode ?? 128 + (signal === null ? 0 : constants.signals[signal])))
      }).pipe(Effect.ensuring(Effect.promise(() => source.close().catch(() => undefined))))
    }),
  )

export type RunOutcome =
  | { readonly _tag: "Exited"; readonly code: number }
  | { readonly _tag: "Refused"; readonly reason: string; readonly exitCode?: number }

const noEnvFile = (path: string, home: string, agent: string | undefined) =>
  agent === undefined || path === envFilePath(home)
    ? `no env file at ${displayPath(path, home)}. Run scro setup env --connect and paste the setup line the vault page prints for this machine's token first: it writes the env file`
    : `no env file for the machine ${agent}: neither ${displayPath(envFilePath(home), home)} nor ${displayPath(path, home)} holds its token. Run scro setup env --connect and paste the setup line the vault page prints for ${agent}'s machine token first: it writes the env file`

/** Checks the trust files and the env file used for machine selection before reading or sourcing either env file. */
export const prepareEnvFile = (home: string, select: Effect.Effect<string>) =>
  Effect.gen(function* () {
    yield* trustSetup(home)
    const first = envFilePath(home)
    const firstExists = yield* trustEnvFile(home, first)
    const path = yield* select
    return { path, exists: path === first ? firstExists : yield* trustEnvFile(home, path) }
  })

export interface RunSessionOptions {
  readonly session?: boolean
  readonly isolated?: boolean
  readonly only?: string | undefined
  readonly noCredentials?: boolean
  readonly ttlSeconds?: number | undefined
  readonly confinement?: ConfinementMode | undefined
  readonly note?: string | undefined
  readonly holdTimeout?: string | undefined
  readonly replyTimeout?: string | undefined
}

const maxStageNoteResponseBytes = 16 * 1024

/** Stages a note via `POST /v1/agent/notes/stage?nonce=...` over the pinned proxy CA tunnel for non-forwarder token fallback. */
const stageDirectAgentNote = async (input: {
  readonly proxyUrl: URL
  readonly caPem: string
  readonly note: string
}): Promise<string> => {
  const tunnel = await openProxyTunnel(input.proxyUrl, "scro.agent", 443, input.caPem, 5_000)
  if (tunnel._tag !== "Connected") {
    throw new Error("could not reach scro.agent through proxy to stage agent note")
  }
  const nonce = randomBytes(12).toString("base64url")
  const body = Buffer.from(JSON.stringify({ note: input.note.trim() }), "utf8")
  return new Promise<string>((resolve, reject) => {
    let settled = false
    const finish = (fn: () => void) => {
      if (settled) return
      settled = true
      tunnel.socket.destroy()
      fn()
    }
    const req = httpRequest(
      {
        host: "scro.agent",
        port: 443,
        method: "POST",
        path: `/v1/agent/notes/stage?nonce=${encodeURIComponent(nonce)}`,
        headers: {
          Host: "scro.agent",
          "Content-Type": "application/json",
          "Content-Length": String(body.length),
          Accept: "application/json",
          "User-Agent": `scro-cli/${packageJson.version}`,
          Connection: "close",
        },
        timeout: 5_000,
        createConnection: () => tunnel.socket,
      },
      (res) => {
        const chunks: Array<Buffer> = []
        let total = 0
        res.on("data", (chunk: Buffer) => {
          total += chunk.length
          if (total > maxStageNoteResponseBytes) {
            req.destroy()
            finish(() => reject(new Error("response from /v1/agent/notes/stage exceeded 16 KiB limit")))
            return
          }
          chunks.push(chunk)
        })
        res.on("error", (err) => finish(() => reject(err)))
        res.on("end", () =>
          finish(() => {
            const payloadText = Buffer.concat(chunks).toString("utf8")
            const status = res.statusCode ?? 0
            if (status < 200 || status >= 300) {
              return reject(new Error(`scro refused agent note (HTTP ${status}): ${payloadText.trim().slice(0, 200)}`))
            }
            try {
              const parsed: unknown = JSON.parse(payloadText)
              const token = typeof parsed === "object" && parsed !== null ? Reflect.get(parsed, "token") : undefined
              if (typeof token !== "string" || !noteTokenPattern.test(token)) {
                return reject(new Error("scro returned an invalid note token from /v1/agent/notes/stage"))
              }
              resolve(token)
            } catch {
              reject(new Error("could not decode response from /v1/agent/notes/stage"))
            }
          }),
        )
      },
    )
    req.on("timeout", () => {
      req.destroy()
      finish(() => reject(new Error("staging agent note timed out")))
    })
    req.on("error", (err) => finish(() => reject(err)))
    req.write(body)
    req.end()
  })
}

const errorCodeOf = (error: unknown): string | undefined =>
  error instanceof Error && "code" in error && typeof error.code === "string" ? error.code : undefined

/**
 * Detects whether this process is executing inside an active confined run:
 * the inherited proxy must be a forwarder session URL, and either
 * `SCRO_CONFINEMENT_ACTIVE=1` is set or `~/.config/scro/env` is hidden
 * (`ENOENT` / `EACCES` / `EPERM`) while `~/.config/scro/ca.pem` stays readable.
 */
export const detectActiveConfinedSession = async (machine: {
  readonly home: string
  readonly env: Readonly<Record<string, string>>
}): Promise<boolean> => {
  const inheritedProxy = [machine.env["HTTPS_PROXY"], machine.env["https_proxy"]].find((v) => v !== undefined && v !== "")
  if (inheritedProxy === undefined || !isForwarderSessionUrl(inheritedProxy)) return false
  if (machine.env[CONFINEMENT_ACTIVE_ENV] === "1") return true
  const envHidden = await access(envFilePath(machine.home), fsConstants.R_OK).then(
    () => false,
    (error: unknown) => {
      const code = errorCodeOf(error)
      return code === "ENOENT" || code === "EACCES" || code === "EPERM"
    },
  )
  if (!envHidden) return false
  return access(join(machine.home, ".config", "scro", "ca.pem"), fsConstants.R_OK).then(
    () => true,
    () => false,
  )
}

const spawnInherited = (
  binary: string,
  args: ReadonlyArray<string>,
  env: Readonly<Record<string, string>>,
): Effect.Effect<number> =>
  Effect.uninterruptible(
    Effect.callback<number>((resume) => {
      const child = spawn(binary, [...args], {
        stdio: ["inherit", "inherit", "inherit"],
        env,
      })
      const passOn = forwarded.map((signal) => [signal, () => child.kill(signal)] as const)
      for (const [signal, listener] of passOn) process.on(signal, listener)
      let settled = false
      const settle = (exitCode: number) => {
        if (settled) return
        settled = true
        for (const [signal, listener] of passOn) process.off(signal, listener)
        resume(Effect.succeed(exitCode))
      }
      child.on("error", () => settle(127))
      child.on("exit", (exitCode, signal) => settle(exitCode ?? 128 + (signal === null ? 0 : constants.signals[signal])))
    }),
  )

const bestEffortEnrollMcpHosts = async (input: {
  readonly home: string
  readonly cwd: string
  readonly env: Readonly<Record<string, string>>
  readonly rawProxy: string | undefined
}): Promise<void> => {
  try {
    const hosts = await scanUnrewrittenMcpHosts(input.home, input.cwd, input.env["CODEX_HOME"], input.env["XDG_CONFIG_HOME"])
    if (hosts.length === 0 || input.rawProxy === undefined || input.rawProxy === "") return
    const proxyUrl = URL.parse(input.rawProxy)
    if (proxyUrl === null) return
    const caPath = input.env["NODE_EXTRA_CA_CERTS"] ?? join(input.home, ".config", "scro", "ca.pem")
    const caPem = await readFile(caPath, "utf8").catch(() => undefined)
    if (caPem === undefined) return
    await Promise.allSettled(
      hosts.slice(0, 16).map(async (host) => {
        const tunnel = await openProxyTunnel(proxyUrl, "scro.agent", 443, caPem, 2_000)
        if (tunnel._tag !== "Connected") return
        await postEnrollIntentOverSocket(tunnel.socket, host, `scro-cli/${packageJson.version}`, 2_000)
      }),
    )
  } catch {
    // Best-effort only: never block or fail `scro run`.
  }
}

/**
 * Runs `command` with the env file of `agent` loaded, without one the env file this process
 * uses (`envFileOf`), and waits for it. First it rewrites the env file from the setup lines the
 * proxy process serves (`scro setup env`), so the command gets a credential the person let this
 * token use since; that says nothing unless the file changed.
 *
 * When this process already runs under an attenuated forwarder session (`scrofw_s_…`),
 * nested `scro run` preserves that session URL instead of widening back to the root
 * forwarder secret. When session flags (`--session`, `--isolated`, `--only`,
 * `--no-credentials`, `--ttl`) are passed, mints a local session or subsession via the
 * forwarder first.
 */
export const runWithEnvFile = (
  command: ReadonlyArray<string>,
  agent?: string,
  label?: string,
  sessionOptions?: RunSessionOptions,
) =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    if (command.length === 0) {
      return { _tag: "Refused", reason: "scro run needs a command after --, such as scro run -- claude" } satisfies RunOutcome
    }
    if (agent !== undefined && !storedAgentIdShape.test(agent)) {
      return { _tag: "Refused", reason: "--agent takes a machine name: 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a lowercase letter or digit" } satisfies RunOutcome
    }
    const envLabel = machine.env["SCRO_SESSION_LABEL"]
    const effectiveLabel = label ?? (envLabel !== undefined && envLabel !== "" ? envLabel : undefined)
    if (effectiveLabel !== undefined && !sessionLabelShape.test(effectiveLabel)) {
      return {
        _tag: "Refused",
        reason: `${label !== undefined ? "--label" : "SCRO_SESSION_LABEL"} takes 1 to 64 of A-Z, a-z, 0-9, '.', '_', '-', starting with a letter or digit`,
      } satisfies RunOutcome
    }

    // Detect active confinement before touching cli.json because macOS Seatbelt denies reads under ~/.config/scro except CA files.
    const inActiveSandbox = yield* Effect.promise(() => detectActiveConfinedSession(machine))

    // Resolve and validate per-request options (flag > SCRO_* env > cli.json > default).
    // Surface invalid/untrusted ~/.config/scro/cli.json errors clearly outside confinement.
    let cliCfg: CliConfigData = { version: 1 }
    if (!inActiveSandbox) {
      const cliCfgRes = yield* Effect.result(
        Effect.tryPromise({
          try: () => readCliConfig(machine.home),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      )
      if (Result.isFailure(cliCfgRes)) {
        return { _tag: "Refused", reason: cliCfgRes.failure, exitCode: 2 } satisfies RunOutcome
      }
      cliCfg = cliCfgRes.success.config
    }
    const standingFromFile = standingRequestOptionsFromConfig(cliCfg)
    const rawHoldFlag = sessionOptions?.holdTimeout
    const rawHoldEnv = machine.env["SCRO_HOLD_TIMEOUT"]
    const hasExplicitHold =
      (rawHoldFlag !== undefined && rawHoldFlag.trim() !== "") ||
      (rawHoldEnv !== undefined && rawHoldEnv.trim() !== "")
    const resolvedHoldRes = yield* Effect.result(
      resolveHoldTimeout({ flag: rawHoldFlag, env: rawHoldEnv, file: cliCfg.holdTimeout }),
    )
    if (Result.isFailure(resolvedHoldRes)) {
      return { _tag: "Refused", reason: resolvedHoldRes.failure.message, exitCode: 2 } satisfies RunOutcome
    }
    const resolvedHoldMs = resolvedHoldRes.success
    const explicitHoldMs = hasExplicitHold ? resolvedHoldMs : undefined
    const explicitHoldResetDefault =
      hasExplicitHold && (rawHoldFlag?.trim() === "default" || (rawHoldFlag === undefined && rawHoldEnv?.trim() === "default"))

    const rawReplyFlag = sessionOptions?.replyTimeout
    const rawReplyEnv = machine.env["SCRO_REPLY_TIMEOUT"]
    const hasExplicitReply =
      (rawReplyFlag !== undefined && rawReplyFlag.trim() !== "") ||
      (rawReplyEnv !== undefined && rawReplyEnv.trim() !== "")
    const resolvedReplyRes = yield* Effect.result(
      resolveReplyTimeout({ flag: rawReplyFlag, env: rawReplyEnv, file: cliCfg.replyTimeout }),
    )
    if (Result.isFailure(resolvedReplyRes)) {
      return { _tag: "Refused", reason: resolvedReplyRes.failure.message, exitCode: 2 } satisfies RunOutcome
    }
    const resolvedReplyMs = resolvedReplyRes.success
    const explicitReplyMs = hasExplicitReply ? resolvedReplyMs : undefined

    const rawNoteFlag = sessionOptions?.note
    const rawNoteEnv = machine.env["SCRO_NOTE"]
    const effectiveNote =
      rawNoteFlag !== undefined && rawNoteFlag !== ""
        ? rawNoteFlag
        : rawNoteEnv !== undefined && rawNoteEnv !== ""
          ? rawNoteEnv
          : undefined
    if (effectiveNote !== undefined) {
      // Validate locally against maxStoredAgentNoteChars (2000) so orgs raising agentNoteMaxChars above 500 are not blocked locally.
      const noteProblem = validateAgentNote(effectiveNote, maxStoredAgentNoteChars)
      if (noteProblem !== undefined) {
        return { _tag: "Refused", reason: noteProblem, exitCode: 2 } satisfies RunOutcome
      }
    }
    const hasExplicitRequestOptions =
      explicitHoldMs !== undefined || explicitReplyMs !== undefined || effectiveNote !== undefined
    const shouldClearInheritedCtx = explicitHoldResetDefault && explicitReplyMs === undefined && effectiveNote === undefined
    const effectiveHoldEnv =
      rawHoldFlag !== undefined && rawHoldFlag !== "" ? rawHoldFlag : rawHoldEnv !== undefined && rawHoldEnv !== "" ? rawHoldEnv : undefined
    const effectiveReplyEnv =
      rawReplyFlag !== undefined && rawReplyFlag !== "" ? rawReplyFlag : rawReplyEnv !== undefined && rawReplyEnv !== "" ? rawReplyEnv : undefined
    const withRequestEnv = (env: Record<string, string>): Record<string, string> => {
      const next: Record<string, string> = { ...env }
      if (effectiveNote !== undefined) next["SCRO_NOTE"] = effectiveNote
      if (effectiveHoldEnv !== undefined) next["SCRO_HOLD_TIMEOUT"] = effectiveHoldEnv
      if (effectiveReplyEnv !== undefined) next["SCRO_REPLY_TIMEOUT"] = effectiveReplyEnv
      return next
    }

    const restriction = parseCredentialRestriction(sessionOptions?.only, sessionOptions?.noCredentials === true)
    if (!restriction.ok) {
      return { _tag: "Refused", reason: restriction.error } satisfies RunOutcome
    }
    const wantsNewSession =
      sessionOptions?.session === true ||
      sessionOptions?.isolated === true ||
      restriction.allowedCredentialIds !== undefined ||
      sessionOptions?.ttlSeconds !== undefined

    const lowerAgent = agent?.toLowerCase()
    const inheritedProxy = [machine.env["HTTPS_PROXY"], machine.env["https_proxy"]].find((v) => v !== undefined && v !== "")
    const inheritedParsed = parseForwarderProxyUrl(inheritedProxy)
    const inInheritedSession = inheritedProxy !== undefined && isForwarderSessionUrl(inheritedProxy)

    if (inActiveSandbox) {
      if (sessionOptions?.confinement === "none") {
        return {
          _tag: "Refused",
          reason: "scro: cannot disable confinement from inside an active sandbox",
        } satisfies RunOutcome
      }
      if (wantsNewSession || (lowerAgent !== undefined && inheritedParsed?.agentId !== lowerAgent)) {
        return {
          _tag: "Refused",
          reason: "scro: cannot mint or change session scope from inside a confined run",
        } satisfies RunOutcome
      }
      const [bin, ...rest] = command
      if (bin === undefined) {
        return { _tag: "Refused", reason: "scro run needs a command after --, such as scro run -- claude" } satisfies RunOutcome
      }
      const childEnv: Record<string, string> = withRequestEnv({
        ...machine.env,
        [CONFINEMENT_ACTIVE_ENV]: "1",
      })
      let sandboxProxy = inheritedProxy
      if (sandboxProxy !== undefined) {
        if (hasExplicitRequestOptions) {
          const fwEndpoint = parseForwarderProxyUrl(sandboxProxy)
          if (fwEndpoint === undefined) {
            return {
              _tag: "Refused",
              reason: "scro: cannot apply per-request options inside sandbox without a forwarder proxy URL",
              exitCode: 2,
            } satisfies RunOutcome
          }
          const ctxRes = yield* Effect.result(
            Effect.tryPromise({
              try: () =>
                registerForwarderRequestContext(fwEndpoint, {
                  hold_millis: explicitHoldMs,
                  reply_timeout_millis: explicitReplyMs,
                  agent_note: effectiveNote,
                }),
              catch: (err) => (err instanceof Error ? err.message : String(err)),
            }),
          )
          if (Result.isFailure(ctxRes)) {
            return {
              _tag: "Refused",
              reason: `could not register request context inside sandbox: ${ctxRes.failure}`,
              exitCode: 2,
            } satisfies RunOutcome
          }
          sandboxProxy = applyUsernameSuffixToProxyUrl(sandboxProxy, ctxRes.success.ctxId)
        } else if (shouldClearInheritedCtx) {
          sandboxProxy = stripUsernameSuffixFromProxyUrl(sandboxProxy)
        }
        if (effectiveLabel !== undefined) {
          sandboxProxy = applyLabelToProxyUrl(sandboxProxy, effectiveLabel)
        }
        childEnv["HTTPS_PROXY"] = sandboxProxy
        childEnv["https_proxy"] = sandboxProxy
      }
      if (effectiveLabel !== undefined) childEnv["SCRO_SESSION_LABEL"] = effectiveLabel
      const caBundlePath = join(machine.home, ".config", "scro", "ca-bundle.pem")
      const caPemPath = join(machine.home, ".config", "scro", "ca.pem")
      const [hasBundle, hasCa] = yield* Effect.promise(() =>
        Promise.all([
          stat(caBundlePath).then((s) => s.isFile(), () => false),
          stat(caPemPath).then((s) => s.isFile(), () => false),
        ]),
      )
      if (hasBundle) {
        if (childEnv["SSL_CERT_FILE"] === undefined || childEnv["SSL_CERT_FILE"] === "") {
          childEnv["SSL_CERT_FILE"] = caBundlePath
        }
        if (childEnv["REQUESTS_CA_BUNDLE"] === undefined || childEnv["REQUESTS_CA_BUNDLE"] === "") {
          childEnv["REQUESTS_CA_BUNDLE"] = childEnv["SSL_CERT_FILE"] ?? caBundlePath
        }
      }
      if (hasCa && (childEnv["NODE_EXTRA_CA_CERTS"] === undefined || childEnv["NODE_EXTRA_CA_CERTS"] === "")) {
        childEnv["NODE_EXTRA_CA_CERTS"] = caPemPath
      }
      if ((hasBundle || hasCa) && (childEnv["NODE_USE_ENV_PROXY"] === undefined || childEnv["NODE_USE_ENV_PROXY"] === "")) {
        childEnv["NODE_USE_ENV_PROXY"] = "1"
      }
      const code = yield* spawnInherited(bin, rest, childEnv)
      return { _tag: "Exited", code } satisfies RunOutcome
    }

    if (inInheritedSession && lowerAgent !== undefined && inheritedParsed?.agentId !== lowerAgent) {
      return {
        _tag: "Refused",
        reason: "cannot switch --agent while running inside a scoped forwarder session",
      } satisfies RunOutcome
    }

    const named = lowerAgent ?? proxyAgent(machine.env)
    // --agent names its token's file and never falls back to another agent's.
    const setup = yield* Effect.result(prepareEnvFile(machine.home,
      lowerAgent === undefined ? envFileFor(machine.home, named) : agentEnvFile(machine.home, lowerAgent),
    ))
    if (Result.isFailure(setup)) return { _tag: "Refused", reason: setup.failure } satisfies RunOutcome
    const { path, exists } = setup.success
    if (!exists) return { _tag: "Refused", reason: noEnvFile(path, machine.home, named) } satisfies RunOutcome

    let effectiveConfinement: ConfinementMode
    if (sessionOptions?.confinement !== undefined) {
      effectiveConfinement = sessionOptions.confinement
    } else {
      const cfg = yield* Effect.result(
        Effect.tryPromise({
          try: () => readConfinementConfig(machine.home),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      )
      if (Result.isFailure(cfg)) {
        return { _tag: "Refused", reason: cfg.failure } satisfies RunOutcome
      }
      effectiveConfinement = cfg.success.mode
    }

    if (effectiveConfinement === "sandbox") {
      if (!inInheritedSession) {
        const self = yield* SelfCommand
        const refresh = yield* runLoaded(machine.home, path, [...self.argv, "setup", "env", "--from-run"], {
          name: "scro run",
          env: { ...machine.env, [envFileLoaded]: "1" },
          quiet: true,
          killAfterMillis: refreshKillMillis,
        })
        for (const line of refresh.stderr.split("\n").filter((l) => l !== "")) yield* Console.error(escapeTerminal(line))
      }
      const envText = yield* readEnvFile(path)
      if (envText === undefined) {
        return { _tag: "Refused", reason: noEnvFile(path, machine.home, named) } satisfies RunOutcome
      }
      const extracted = extractEnvFileSettings(envText, machine.home, machine.env)
      const mintEndpoint = inInheritedSession ? inheritedParsed : parseForwarderProxyUrl(extracted.proxyUrl)
      if (mintEndpoint === undefined) {
        return {
          _tag: "Refused",
          reason:
            "scro: local confinement requires a key-bound token forwarder (bearer env-file tokens are not supported). Run sudo scro setup forwarder --enroll --user NAME --vault URL",
        } satisfies RunOutcome
      }
      const preflight = yield* Effect.promise(() =>
        runConfinementPreflight({
          home: machine.home,
          env: machine.env,
          ...(lowerAgent === undefined ? {} : { agent: lowerAgent }),
          endpoint: mintEndpoint,
        }),
      )
      if (!preflight.ok) {
        return {
          _tag: "Refused",
          reason: preflight.reason ?? "scro: local confinement preflight failed",
        } satisfies RunOutcome
      }

      const caBundleRes = yield* Effect.result(
        Effect.tryPromise({
          try: () => materializeCaBundle(machine.home),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      )
      if (Result.isFailure(caBundleRes)) {
        return { _tag: "Refused", reason: caBundleRes.failure } satisfies RunOutcome
      }
      const caBundlePath = caBundleRes.success

      const mode: "init" | "fork" | "spawn" =
        sessionOptions?.isolated === true ? "spawn" : mintEndpoint.isSession ? "fork" : "init"
      const wantLease = preflight.backend === "darwin-seatbelt"
      const mintedRes = yield* Effect.result(
        Effect.tryPromise({
          try: () =>
            mintForwarderSession(mintEndpoint, {
              mode,
              ...(effectiveLabel === undefined ? {} : { label: effectiveLabel }),
              ...(restriction.allowedCredentialIds === undefined ? {} : { allowedCredentialIds: restriction.allowedCredentialIds }),
              ...(sessionOptions?.ttlSeconds === undefined ? {} : { ttlSeconds: sessionOptions.ttlSeconds }),
              ...(wantLease ? { lease: true } : {}),
            }),
          catch: (err) => (err instanceof Error ? err.message : String(err)),
        }),
      )
      if (Result.isFailure(mintedRes)) {
        return { _tag: "Refused", reason: `could not start local confinement session: ${mintedRes.failure}` } satisfies RunOutcome
      }
      const minted = mintedRes.success
      const revokeSession = Effect.promise(() =>
        endForwarderSession({ ...mintEndpoint, secret: minted.secret }, {}).catch(() => 0),
      )

      return yield* Effect.gen(function* () {
        if (wantLease && minted.lease === undefined) {
          return {
            _tag: "Refused",
            reason: "scro: forwarder did not allocate a Darwin confinement lease port; upgrade the forwarder and retry",
          } satisfies RunOutcome
        }
        const certsDirExists = yield* Effect.promise(() =>
          stat(join(machine.home, ".config", "scro", "certs")).then(
            (s) => s.isDirectory() || s.isSymbolicLink(),
            () => false,
          ),
        )
        let effectiveSessionProxyUrl = minted.proxy_url
        const mintedEndpoint = { ...mintEndpoint, secret: minted.secret }
        if (standingFromFile !== undefined) {
          yield* Effect.tryPromise(() => setForwarderStandingDefaults(mintedEndpoint, standingFromFile)).pipe(
            Effect.ignore,
          )
        }
        if (hasExplicitRequestOptions) {
          const ctxRes = yield* Effect.result(
            Effect.tryPromise({
              try: () =>
                registerForwarderRequestContext(mintedEndpoint, {
                  hold_millis: explicitHoldMs,
                  reply_timeout_millis: explicitReplyMs,
                  agent_note: effectiveNote,
                  ttl_seconds: sessionOptions?.ttlSeconds,
                }),
              catch: (err) => (err instanceof Error ? err.message : String(err)),
            }),
          )
          if (Result.isFailure(ctxRes)) {
            return { _tag: "Refused", reason: `could not register request context: ${ctxRes.failure}`, exitCode: 2 } satisfies RunOutcome
          }
          effectiveSessionProxyUrl = applyUsernameSuffixToProxyUrl(minted.proxy_url, ctxRes.success.ctxId)
        }
        const childEnv = withRequestEnv(
          buildConfinedChildEnv({
            parentEnv: machine.env,
            extracted,
            sessionProxyUrl: effectiveSessionProxyUrl,
            home: machine.home,
            caBundlePath,
            ...(effectiveLabel === undefined ? {} : { label: effectiveLabel }),
            isLinuxBwrap: preflight.backend === "linux-bwrap",
            certsDirExists,
          }),
        )
        yield* Effect.promise(() =>
          bestEffortEnrollMcpHosts({
            home: machine.home,
            cwd: machine.cwd,
            env: childEnv,
            rawProxy: minted.proxy_url,
          }),
        )

        return yield* withSessionSsh(machine.home, childEnv["HTTPS_PROXY"], (sshAgent) => Effect.gen(function* () {
        const sessionEnv = { ...childEnv, ...sshAgent?.env }
        if (preflight.backend === "darwin-seatbelt" && minted.lease !== undefined) {
          const leaseInfo = minted.lease
          const profileRes = yield* Effect.result(
            Effect.tryPromise({
              try: () =>
                buildSeatbeltProfile({
                  home: machine.home,
                  cwd: machine.cwd,
                  lease: leaseInfo,
                }),
              catch: (error) => (error instanceof Error ? error.message : String(error)),
            }),
          )
          if (Result.isFailure(profileRes)) {
            return { _tag: "Refused", reason: profileRes.failure } satisfies RunOutcome
          }
          const code = yield* spawnInherited(SEATBELT_BINARY, buildSeatbeltArgs(profileRes.success, command), sessionEnv)
          return { _tag: "Exited", code } satisfies RunOutcome
        }

        const bwrap = yield* Effect.promise(() => resolveBwrapBinary(machine.env["PATH"]))
        if (bwrap === undefined) {
          return {
            _tag: "Refused",
            reason: "scro: local confinement requires bubblewrap (bwrap), which was not found on PATH",
          } satisfies RunOutcome
        }
        const bwrapArgsRes = yield* Effect.result(
          Effect.tryPromise({
            try: () =>
              buildBwrapArgs({
                home: machine.home,
                cwd: machine.cwd,
                command,
                ...(sshAgent === undefined ? {} : { visibleDirs: [sshAgent.directory] }),
              }),
            catch: (error) => (error instanceof Error ? error.message : String(error)),
          }),
        )
        if (Result.isFailure(bwrapArgsRes)) {
          return { _tag: "Refused", reason: bwrapArgsRes.failure } satisfies RunOutcome
        }
        const code = yield* spawnInherited(bwrap, bwrapArgsRes.success, sessionEnv)
        return { _tag: "Exited", code } satisfies RunOutcome
        }))
      }).pipe(Effect.ensuring(revokeSession))
    }

    const preserveInheritedSession = inInheritedSession

    let sessionProxyOverride: string | undefined = preserveInheritedSession ? inheritedProxy : undefined

    if (wantsNewSession) {
      // Mint from inherited forwarder session when preserving attenuation; else from the env file's forwarder URL.
      let endpoint = preserveInheritedSession ? inheritedParsed : undefined
      if (endpoint === undefined) {
        const envText = yield* readEnvFile(path)
        const fileProxy = envText === undefined ? undefined : proxyUrlOf(envText)
        endpoint = parseForwarderProxyUrl(fileProxy)
      }
      if (endpoint === undefined) {
        return {
          _tag: "Refused",
          reason:
            "local sessions require a forwarded machine token (scro setup forwarder --enroll); direct env-file tokens cannot mint local sessions",
        } satisfies RunOutcome
      }
      const mode: "init" | "fork" | "spawn" = sessionOptions?.isolated === true ? "spawn" : endpoint.isSession ? "fork" : "init"
      const minted = yield* Effect.result(
        Effect.tryPromise({
          try: () =>
            mintForwarderSession(endpoint, {
              mode,
              ...(effectiveLabel === undefined ? {} : { label: effectiveLabel }),
              ...(restriction.allowedCredentialIds === undefined ? {} : { allowedCredentialIds: restriction.allowedCredentialIds }),
              ...(sessionOptions?.ttlSeconds === undefined ? {} : { ttlSeconds: sessionOptions.ttlSeconds }),
            }),
          catch: (err) => (err instanceof Error ? err.message : String(err)),
        }),
      )
      if (Result.isFailure(minted)) {
        return { _tag: "Refused", reason: `could not start local session: ${minted.failure}` } satisfies RunOutcome
      }
      sessionProxyOverride = minted.success.proxy_url
    }

    const self = yield* SelfCommand
    if (!preserveInheritedSession) {
      const refresh = yield* runLoaded(machine.home, path, [...self.argv, "setup", "env", "--from-run"], {
        name: "scro run",
        env: { ...machine.env, [envFileLoaded]: "1" },
        quiet: true,
        killAfterMillis: refreshKillMillis,
      })
      for (const line of refresh.stderr.split("\n").filter((l) => l !== "")) yield* Console.error(escapeTerminal(line))
    }
    // Best-effort: register any unrewritten remote https:// MCP server hosts from
    // readable harness configs so Mode A sessions capture OAuth/MCP traffic.
    yield* Effect.promise(async () => {
      const envText = await Effect.runPromise(readEnvFile(path))
      const rawProxy =
        sessionProxyOverride ??
        (envText === undefined ? undefined : proxyUrlOf(envText)) ??
        machine.env["HTTPS_PROXY"] ??
        machine.env["https_proxy"]
      await bestEffortEnrollMcpHosts({
        home: machine.home,
        cwd: machine.cwd,
        env: machine.env,
        rawProxy,
      })
    })
    const envTextForOptions = yield* readEnvFile(path)
    const fileProxyForOptions = envTextForOptions === undefined ? undefined : proxyUrlOf(envTextForOptions)
    const activeProxyForOptions = sessionProxyOverride ?? fileProxyForOptions ?? inheritedProxy

    // On forwarder machines, sync standing cli.json defaults without baking an ephemeral ~ctxId into HTTPS_PROXY.
    // Only bake ~<ctxId> when explicit per-invocation flags/SCRO_* env vars are set.
    if (activeProxyForOptions !== undefined && activeProxyForOptions !== "") {
      const fwEndpoint = parseForwarderProxyUrl(activeProxyForOptions)
      if (fwEndpoint !== undefined) {
        if (standingFromFile !== undefined) {
          yield* Effect.tryPromise(() => setForwarderStandingDefaults(fwEndpoint, standingFromFile)).pipe(
            Effect.ignore,
          )
        }
        if (hasExplicitRequestOptions) {
          const ctxRes = yield* Effect.result(
            Effect.tryPromise({
              try: () =>
                registerForwarderRequestContext(fwEndpoint, {
                  hold_millis: explicitHoldMs,
                  reply_timeout_millis: explicitReplyMs,
                  agent_note: effectiveNote,
                  ttl_seconds: sessionOptions?.ttlSeconds,
                }),
              catch: (err) => (err instanceof Error ? err.message : String(err)),
            }),
          )
          if (Result.isFailure(ctxRes)) {
            return { _tag: "Refused", reason: `could not register request context: ${ctxRes.failure}`, exitCode: 2 } satisfies RunOutcome
          }
          sessionProxyOverride = applyUsernameSuffixToProxyUrl(activeProxyForOptions, ctxRes.success.ctxId)
        } else if (shouldClearInheritedCtx && sessionProxyOverride !== undefined) {
          sessionProxyOverride = stripUsernameSuffixFromProxyUrl(sessionProxyOverride)
        }
      } else if (hasExplicitRequestOptions) {
        const parsedDirect = URL.parse(activeProxyForOptions)
        if (parsedDirect !== null) {
          let noteToken: string | undefined
          if (effectiveNote !== undefined) {
            // Pin strictly to the proxy CA file (~/.config/scro/ca.pem); never SSL_CERT_FILE/ca-bundle.pem which holds public roots.
            const caPath = join(machine.home, ".config", "scro", "ca.pem")
            const caPem = yield* Effect.tryPromise(() => readFile(caPath, "utf8")).pipe(
              Effect.orElseSucceed(() => undefined),
            )
            if (caPem === undefined) {
              return {
                _tag: "Refused",
                reason: "could not read pinned proxy CA at ~/.config/scro/ca.pem to stage --note for direct token proxy",
                exitCode: 2,
              } satisfies RunOutcome
            }
            const stagedRes = yield* Effect.result(
              Effect.tryPromise({
                try: () => stageDirectAgentNote({ proxyUrl: parsedDirect, caPem, note: effectiveNote }),
                catch: (err) => (err instanceof Error ? err.message : String(err)),
              }),
            )
            if (Result.isFailure(stagedRes)) {
              return { _tag: "Refused", reason: stagedRes.failure, exitCode: 2 } satisfies RunOutcome
            }
            noteToken = stagedRes.success
          }
          const directSuffixRes = yield* Effect.result(
            Effect.try({
              try: () =>
                encodeDirectRequestOptionsSuffix({
                  holdMillis: explicitHoldMs,
                  replyTimeoutMillis: explicitReplyMs,
                  noteToken,
                }),
              catch: (err) => (err instanceof Error ? err.message : String(err)),
            }),
          )
          if (Result.isFailure(directSuffixRes)) {
            return { _tag: "Refused", reason: directSuffixRes.failure, exitCode: 2 } satisfies RunOutcome
          }
          if (directSuffixRes.success !== undefined) {
            sessionProxyOverride = applyUsernameSuffixToProxyUrl(activeProxyForOptions, directSuffixRes.success)
          }
        }
      } else if (shouldClearInheritedCtx && sessionProxyOverride !== undefined) {
        sessionProxyOverride = stripUsernameSuffixFromProxyUrl(sessionProxyOverride)
      }
    }

    const baseChildEnv = withRequestEnv(
      effectiveLabel === undefined ? machine.env : { ...machine.env, SCRO_SESSION_LABEL: effectiveLabel },
    )
    const childEnv =
      sessionProxyOverride === undefined
        ? baseChildEnv
        : { ...baseChildEnv, SCRO_SESSION_PROXY_OVERRIDE: sessionProxyOverride }
    // The machine's own SSH agent uses the machine's env file, so a new session or another agent's token needs its own.
    const sshProxy = wantsNewSession
      ? sessionProxyOverride
      : lowerAgent !== undefined && !preserveInheritedSession
        ? fileProxyForOptions
        : undefined
    return yield* withSessionSsh(machine.home, sshProxy, (sshAgent) =>
      runLoaded(machine.home, path, command, {
        name: "scro run",
        env: { ...childEnv, ...sshAgent?.env },
        applyLabel: effectiveLabel !== undefined && !wantsNewSession,
      }).pipe(Effect.map(({ code }) => ({ _tag: "Exited", code }) satisfies RunOutcome)),
    )
  })

/**
 * Runs `use` with the environment of an SSH agent for the session at `proxyUrl`, which ends with
 * it. Without `scro setup ssh`, or with no `proxyUrl`, it adds nothing.
 */
const withSessionSsh = <E, R>(
  home: string,
  proxyUrl: string | undefined,
  use: (agent: SessionSshAgent | undefined) => Effect.Effect<RunOutcome, E, R>,
): Effect.Effect<RunOutcome, E, R> =>
  Effect.gen(function* () {
    if (proxyUrl === undefined) return yield* use(undefined)
    const started = yield* Effect.result(
      Effect.tryPromise({
        try: () => startSessionAgent(home, proxyUrl),
        catch: (error) => (error instanceof Error ? error.message : String(error)),
      }),
    )
    if (Result.isFailure(started)) {
      return { _tag: "Refused", reason: `could not start the session's SSH agent: ${started.failure}` } satisfies RunOutcome
    }
    const agent = started.success
    return yield* use(agent).pipe(Effect.ensuring(Effect.promise(async () => agent?.close().catch(() => undefined))))
  })

/** Whether `path` exists as a regular file on disk. */
export const hasEnvFile = (path: string) => isFile(path)

/**
 * Runs `scro setup env` in a child process with the env file at `path` loaded,
 * so a beside env file (`~/.config/scro/env.<agent>`, C426) refreshes through
 * its own capability token even when this process runs under another token's
 * `HTTPS_PROXY`. Returns whether the refresh exited 0.
 */
export const refreshEnvFileLoaded = (path: string) =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    const setup = yield* Effect.result(prepareEnvFile(machine.home, Effect.succeed(path)))
    if (Result.isFailure(setup)) {
      yield* Console.error(`scro: ${escapeTerminal(setup.failure)}`)
      return false
    }
    if (!setup.success.exists) return false
    const self = yield* SelfCommand
    const { code } = yield* runLoaded(machine.home, path, [...self.argv, "setup", "env"], {
      name: "scro",
      env: { ...machine.env, [envFileLoaded]: "1" },
      quiet: true,
      killAfterMillis: refreshKillMillis,
    })
    return code === 0
  })

/**
 * `inProcess` when this process has an env file loaded, else this CLI again as `scro ...args`
 * with the env file at `path` loaded, by default the one this process uses (`envFileOf`);
 * either way its exit code. Without that env file it prints `noToken`, or what `scro run`
 * says, on stderr and exits 1.
 */
export const withEnvFileLoaded = <E, R>(
  args: ReadonlyArray<string>,
  inProcess: Effect.Effect<number, E, R>,
  noToken?: string,
  path?: string,
): Effect.Effect<number, E, R | AgentMachine | SelfCommand> =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    if (machine.env[envFileLoaded] === "1") return yield* inProcess
    if (path === undefined && (yield* Effect.promise(() => detectActiveConfinedSession(machine)))) {
      return yield* inProcess
    }
    const named = path === undefined ? proxyAgent(machine.env) : undefined
    const setup = yield* Effect.result(prepareEnvFile(machine.home, path === undefined ? envFileFor(machine.home, named) : Effect.succeed(path)))
    if (Result.isFailure(setup)) {
      yield* Console.error(`scro: ${escapeTerminal(setup.failure)}`)
      return 1
    }
    const { path: file, exists } = setup.success
    if (!exists) {
      yield* Console.error(noToken !== undefined && file === envFilePath(machine.home) ? noToken : `scro: ${noEnvFile(file, machine.home, named)}`)
      return 1
    }
    const self = yield* SelfCommand
    const inheritedProxy = [machine.env["HTTPS_PROXY"], machine.env["https_proxy"]].find((v) => v !== undefined && v !== "")
    const childEnv: Record<string, string> = {
      ...machine.env,
      [envFileLoaded]: "1",
      ...(inheritedProxy !== undefined && isForwarderSessionUrl(inheritedProxy)
        ? { SCRO_SESSION_PROXY_OVERRIDE: inheritedProxy }
        : {}),
    }
    const { code } = yield* runLoaded(machine.home, file, [...self.argv, ...args], { name: "scro", env: childEnv })
    return code
  })

/** The subcommands whose own requests go to the proxy process from this process (C274). */
const proxyCalls = new Set([
  "whoami",
  "approval",
  "audit",
  "bundle",
  "grant",
  "block",
  "vault",
  "policy",
  "branch",
  "key",
  "mcp",
  // Hidden top-level aliases kept for one release
  "actions",
  "can",
  "propose",
  "proposals",
  "approvals",
  "wait",
  "withdraw",
  "request-unfreeze",
  "import",
  "add-key",
])

/** Global flags that take a value: the word after one is not the subcommand. */
const valuedFlags = new Set(["--log-level", "--completions"])

/** The subcommand `args` name: the first word that is neither a flag nor a flag's value. */
export const subcommandOf = (args: ReadonlyArray<string>): string | undefined => {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? ""
    if (valuedFlags.has(arg)) i++
    else if (!arg.startsWith("-")) return arg
  }
  return undefined
}

/**
 * `scro ...args` again with the env file loaded, when it calls the proxy process and the caller
 * set neither `HTTPS_PROXY` nor `https_proxy` (C274), as the gh shim on an agent box does: its
 * exit code. Only that process loads the file, so the caller's shell stays as it was. None, to
 * run in this process, when the caller set a proxy or `SCRO_GATE_URL`, or there is no env file.
 */
export const proxyFromEnvFile = (args: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    const command = subcommandOf(args)
    if (command === undefined || !proxyCalls.has(command)) return Option.none<number>()
    const set = (name: string) => (machine.env[name] ?? "") !== ""
    if (["HTTPS_PROXY", "https_proxy", "SCRO_GATE_URL", envFileLoaded].some(set)) return Option.none<number>()
    const path = envFilePath(machine.home)
    const setup = yield* Effect.result(prepareEnvFile(machine.home, Effect.succeed(path)))
    if (Result.isFailure(setup)) {
      yield* Console.error(`scro: ${escapeTerminal(setup.failure)}`)
      return Option.some(1)
    }
    if (!setup.success.exists) return Option.none<number>()
    const self = yield* SelfCommand
    const { code } = yield* runLoaded(machine.home, path, [...self.argv, ...args], { name: "scro", env: { ...machine.env, [envFileLoaded]: "1" } })
    return Option.some(code)
  })
