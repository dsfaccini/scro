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
import { access, chmod, mkdir, mkdtemp, open, readdir, readFile, realpath, rm, stat } from "node:fs/promises"
import { request as httpRequest } from "node:http"
import { constants, tmpdir } from "node:os"
import { basename, dirname, isAbsolute, join, relative } from "node:path"
import { Console, Context, Effect, Layer, Option, Result } from "effect"
import packageJson from "../package.json" with { type: "json" }
import {
  assertSafeWholeAgentRoBind,
  buildBwrapArgs,
  buildConfinedChildEnv,
  buildConfinementPolicy,
  buildSeatbeltArgs,
  buildSeatbeltProfile,
  buildWholeAgentChildEnv,
  CONFINEMENT_ACTIVE_ENV,
  CONFINEMENT_PROFILE_ENV,
  CONFINEMENT_RO_BINDS_ENV,
  applyLabelToProxyUrl,
  type BridgeTargetHost,
  type ConfinementMode,
  extractEnvFileSettings,
  type HostUdsToTcpBridge,
  innerBridgeArg,
  isWithin,
  materializeCaBundle,
  readConfinementConfig,
  resolveBwrapBinary,
  runConfinementPreflight,
  runWholeAgentPreflight,
  SEATBELT_BINARY,
  startHostUdsToTcpBridge,
  validatePwdMatchesCwd,
  WHOLE_AGENT_BRIDGE_MOUNT_DIR,
} from "./confinement"
import { detectActiveConfinedSession, detectActiveWholeAgentSession } from "./confinement/detect"
export { detectActiveConfinedSession, detectActiveWholeAgentSession }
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
  type ForwarderEndpoint,
  isForwarderSessionUrl,
  type MintedSession,
  mintForwarderSession,
  noteTokenPattern,
  parseCredentialRestriction,
  parseForwarderProxyUrl,
  registerForwarderRequestContext,
  setForwarderStandingDefaults,
  stripUsernameSuffixFromProxyUrl,
} from "./forwarder/session-client"
import { checkRootOwnedPath } from "./forwarder/store"
import { postEnrollIntentOverSocket } from "./gateway/mcp-routes"
import { openProxyTunnel } from "./gateway/server"
import { AgentMachine, displayPath } from "./intake/source"
import { scanUnrewrittenMcpHosts } from "./mcp-adopt/adopt"
import { agentIdOf, holdsOtherAgent, openEnvSource, proxyAgentId, proxyUrlOf, readEnvFile, storedAgentIdShape } from "./keys/env-file"
import { setupTrustMessage, trustEnvFile, trustSetup } from "./keys/setup-trust"
import { seedSandboxSkills } from "./setup/skill"
import { startSessionAgent, writeSandboxSsh, writeSshWrappers } from "./ssh/host"
import { sshIsInstalled } from "./ssh/setup"
import { escapeTerminal } from "./terminal"
import { proxyTooOldForOptions, withUpgradeHint } from "./request-options-compat"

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
    readonly clearScroNote?: boolean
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
        const baseScript = options.applyLabel === true ? loadAndExecWithLabel : loadAndExec
        const script =
          options.clearScroNote === true
            ? baseScript.replace(/\nexec "\$@"$/, '\nunset SCRO_NOTE\nexec "$@"')
            : baseScript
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

export type RunConfinementMode = ConfinementMode | "whole-agent"

export interface RunSessionOptions {
  readonly session?: boolean
  readonly isolated?: boolean
  readonly only?: string | undefined
  readonly noCredentials?: boolean
  readonly ttlSeconds?: number | undefined
  readonly confinement?: RunConfinementMode | undefined
  readonly note?: string | undefined
  readonly holdTimeout?: string | undefined
  readonly replyTimeout?: string | undefined
}

const maxStageNoteResponseBytes = 16 * 1024

/**
 * Whether the proxy listener refuses the request options in the username of
 * `withOptions` but takes the same token without them, which only a proxy older
 * than the options does. Any other failure is left for the command to report.
 */
const proxyRefusesOptions = async (plain: URL, withOptions: URL, caPem: string): Promise<boolean> => {
  const opens = async (url: URL) => {
    const tunnel = await openProxyTunnel(url, "scro.agent", 443, caPem, 5_000)
    if (tunnel._tag === "Connected") tunnel.socket.destroy()
    return tunnel
  }
  const first = await opens(withOptions)
  if (first._tag !== "Refused" || (first.status !== 403 && first.status !== 404 && first.status !== 407)) return false
  return (await opens(plain))._tag === "Connected"
}

/** Stages a note via `POST /v1/agent/notes/stage?nonce=...` over the pinned proxy CA tunnel for non-forwarder token fallback. */
const stageDirectAgentNote = async (input: {
  readonly proxyUrl: URL
  readonly caPem: string
  readonly note: string
}): Promise<string> => {
  const tunnel = await openProxyTunnel(input.proxyUrl, "scro.agent", 443, input.caPem, 5_000)
  if (tunnel._tag !== "Connected") {
    throw new Error(
      tunnel._tag === "Refused"
        ? withUpgradeHint("proxy", tunnel.status, `could not stage agent note: ${tunnel.reason}`)
        : "could not reach scro.agent through proxy to stage agent note",
    )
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
              const refusal = `scro refused agent note (HTTP ${status}): ${payloadText.trim().slice(0, 200)}`
              return reject(new Error(withUpgradeHint("proxy", status, refusal)))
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

export const DARWIN_CLT_BIN = "/Library/Developer/CommandLineTools/usr/bin"

/**
 * Verifies that `<cltBin>/git` is executable and passes `checkRootOwnedPath`
 * (confirming `<cltBin>/git` is a root-owned regular file and all ancestor
 * directories including `<cltBin>` are root-owned and not group/world-writable).
 */
export const resolveDarwinCltBin = async (
  cltBin: string = DARWIN_CLT_BIN,
  checkRoot: (path: string) => Promise<string | undefined> = checkRootOwnedPath,
): Promise<string | undefined> => {
  const cltGit = join(cltBin, "git")
  const execOk = await access(cltGit, fsConstants.X_OK).then(
    () => true,
    () => false,
  )
  if (!execOk) return undefined
  return (await checkRoot(cltGit)) === undefined ? cltBin : undefined
}

const isSafeWholeAgentRoBindPath = (
  candidate: string,
  realHome: string,
  realScroDir: string,
  checkoutRoot: string,
): boolean => {
  if (!isAbsolute(candidate) || !isWithin(candidate, realHome)) return false
  if (isWithin(candidate, checkoutRoot)) return false
  try {
    assertSafeWholeAgentRoBind(candidate, realHome, realScroDir)
    return true
  } catch {
    return false
  }
}

interface ResolvedCommandEntry {
  readonly entryPath: string
  readonly resolvedPath: string
}

const resolveCommandWithEntry = async (
  cmd: string,
  sanitizedPath: string | undefined,
): Promise<ResolvedCommandEntry | undefined> => {
  if (cmd === "") return undefined
  if (cmd.includes("/")) {
    const resolvedPath = await realpath(cmd).catch(() => undefined)
    return resolvedPath === undefined ? undefined : { entryPath: cmd, resolvedPath }
  }
  if (sanitizedPath === undefined || sanitizedPath === "") return undefined
  for (const seg of sanitizedPath.split(":")) {
    if (seg === "" || !isAbsolute(seg)) continue
    const candidate = join(seg, cmd)
    const ok = await access(candidate, fsConstants.X_OK).then(
      () => true,
      () => false,
    )
    if (ok) {
      const resolvedPath = await realpath(candidate).catch(() => undefined)
      if (resolvedPath !== undefined) return { entryPath: candidate, resolvedPath }
    }
  }
  return undefined
}

const BROAD_HOME_DIRS: ReadonlySet<string> = new Set([
  ".config",
  ".local",
  ".local/share",
  ".cache",
  "Library",
  "Documents",
  "Desktop",
  "Downloads",
])

const USER_DOC_HOME_DIRS: ReadonlySet<string> = new Set(["Documents", "Desktop", "Downloads"])

const DEDICATED_TOOL_SEGMENTS: ReadonlySet<string> = new Set([
  "bin",
  "tools",
  "opt",
  "lib",
  "libexec",
  "node_modules",
  ".bun",
  ".cargo",
  ".volta",
  ".nvm",
  ".fnm",
  ".asdf",
  ".mise",
  ".pyenv",
  ".npm-global",
  ".pnpm",
  ".pnpm-global",
])

const SIBLING_MODULE_PATTERN = /\.(mjs|cjs|js|ts|py|dylib|so(?:\.\d+)*)$/i
const RUNTIME_BIN_PATTERN = /^(node|bun|python3?(?:\.\d+)?|deno|ruby|perl|sh|bash|zsh)(\.exe)?$/i
const INLINE_CODE_FLAGS: ReadonlySet<string> = new Set(["-e", "-c", "--eval", "-p", "--print"])

const VERSION_MANAGER_ROOT_PATTERNS: ReadonlyArray<RegExp> = [
  /^(\.nvm\/versions\/node\/[^/]+)(?:\/|$)/,
  /^(\.fnm\/node-versions\/[^/]+)(?:\/|$)/,
  /^(\.volta\/tools\/image\/[^/]+\/[^/]+\/[^/]+)(?:\/|$)/,
  /^(\.volta\/tools\/image\/[^/]+\/[^/]+)(?:\/|$)/,
  /^(\.asdf\/installs\/[^/]+\/[^/]+)(?:\/|$)/,
  /^(\.mise\/installs\/[^/]+\/[^/]+)(?:\/|$)/,
  /^(\.local\/share\/mise\/installs\/[^/]+\/[^/]+)(?:\/|$)/,
  /^(\.bun\/install\/global)(?:\/|$)/,
  /^(\.local\/share\/pnpm)(?:\/|$)/,
  /^(Library\/pnpm)(?:\/|$)/,
  /^(\.yarn\/global)(?:\/|$)/,
  /^(\.config\/yarn\/global)(?:\/|$)/,
]

const matchVersionManagerRoot = (resolvedFile: string, realHome: string): string | undefined => {
  const rel = relative(realHome, resolvedFile)
  if (rel === "" || rel.startsWith("..")) return undefined
  const posixRel = rel.replaceAll("\\", "/")
  for (const pattern of VERSION_MANAGER_ROOT_PATTERNS) {
    const match = pattern.exec(posixRel)
    const rootRel = match?.[1]
    if (rootRel !== undefined) return join(realHome, rootRel)
  }
  return undefined
}

const isRegularFile = (path: string): Promise<boolean> =>
  stat(path).then(
    (s) => s.isFile(),
    () => false,
  )

/**
 * Finds the smallest safe read-only bind root inside `realHome` for a
 * home-installed executable, runtime, or script:
 * - version-manager prefixes (nvm, fnm, volta, asdf, mise, bun/pnpm/yarn global),
 * - Python/uv venv or tool roots containing `pyvenv.cfg`,
 * - outermost enclosing `node_modules` directory within 10 levels (so global npm,
 *   yarn, bun, and pnpm launchers can resolve hoisted sibling dependencies and
 *   platform sub-packages),
 * - Node/npm/pnpm/bun package or workspace roots (`package.json`, preferring
 *   an enclosing `bun.lock` + `package.json`),
 * - dedicated non-secret tool directories containing sibling runtime modules.
 *
 * Always stops before `realHome` and `/` and rejects any path refused by
 * `assertSafeWholeAgentRoBind`.
 */
export const findSafeHomeToolRoBindRoot = async (
  resolvedFile: string,
  realHome: string,
  realScroDir: string,
  checkoutRoot: string,
): Promise<string | undefined> => {
  const vmRoot = matchVersionManagerRoot(resolvedFile, realHome)
  if (vmRoot !== undefined && isSafeWholeAgentRoBindPath(vmRoot, realHome, realScroDir, checkoutRoot)) {
    return vmRoot
  }

  let cursor = dirname(resolvedFile)
  let nearestPkg: string | undefined
  let bunLockRoot: string | undefined
  let outerNodeModules: string | undefined
  for (let depth = 0; depth < 10; depth++) {
    if (cursor === realHome || cursor === "/") break
    const relCursor = relative(realHome, cursor).replaceAll("\\", "/")
    if (relCursor === "" || relCursor.startsWith("..") || BROAD_HOME_DIRS.has(relCursor)) break
    if (!isSafeWholeAgentRoBindPath(cursor, realHome, realScroDir, checkoutRoot)) break
    if (basename(cursor) === "node_modules") {
      const parentRel = relative(realHome, dirname(cursor)).replaceAll("\\", "/")
      const firstSeg = parentRel.split("/")[0] ?? ""
      if (USER_DOC_HOME_DIRS.has(firstSeg)) {
        break
      }
      outerNodeModules = cursor
      const parent = dirname(cursor)
      if (parent === cursor || parent === realHome || parent === "/") break
      cursor = parent
      continue
    }
    const [hasPyvenv, hasPkg, hasBunLock] = await Promise.all([
      isRegularFile(join(cursor, "pyvenv.cfg")),
      isRegularFile(join(cursor, "package.json")),
      isRegularFile(join(cursor, "bun.lock")),
    ])
    if (hasPyvenv) return cursor
    if (hasPkg && outerNodeModules === undefined) {
      if (nearestPkg === undefined) nearestPkg = cursor
      if (hasBunLock && bunLockRoot === undefined) bunLockRoot = cursor
    }
    const parent = dirname(cursor)
    if (parent === cursor || parent === realHome || parent === "/") break
    cursor = parent
  }
  if (outerNodeModules !== undefined) {
    // Allow reading the immediate parent ONLY when it is a dedicated package-manager
    // directory (e.g. `<prefix>/lib/node_modules` or a dedicated tool segment),
    // because Node/Bun inspects `dirname(node_modules)` (`lib/package.json` / stat)
    // while resolving hoisted sibling packages. Never promote into an unrelated
    // user project directory (e.g. `~/projects/other-app`).
    const nmParent = dirname(outerNodeModules)
    if (nmParent !== realHome && nmParent !== "/") {
      const parentRel = relative(realHome, nmParent).replaceAll("\\", "/")
      const parentSegments = parentRel.split("/")
      const parentFirstSeg = parentSegments[0] ?? ""
      const isDedicatedParent =
        basename(nmParent) === "lib" ||
        parentSegments.some((seg) => DEDICATED_TOOL_SEGMENTS.has(seg))
      if (
        parentRel !== "" &&
        !parentRel.startsWith("..") &&
        !BROAD_HOME_DIRS.has(parentRel) &&
        !USER_DOC_HOME_DIRS.has(parentFirstSeg) &&
        isDedicatedParent &&
        isSafeWholeAgentRoBindPath(nmParent, realHome, realScroDir, checkoutRoot)
      ) {
        return nmParent
      }
    }
    return outerNodeModules
  }
  if (bunLockRoot !== undefined) return bunLockRoot
  if (nearestPkg !== undefined) return nearestPkg

  const fileDir = dirname(resolvedFile)
  if (fileDir === realHome || fileDir === "/") return undefined
  if (!isSafeWholeAgentRoBindPath(fileDir, realHome, realScroDir, checkoutRoot)) return undefined
  const relDir = relative(realHome, fileDir).replaceAll("\\", "/")
  if (relDir === "" || relDir.startsWith("..") || BROAD_HOME_DIRS.has(relDir)) return undefined

  const segments = relDir.split("/")
  if (segments.some((seg) => DEDICATED_TOOL_SEGMENTS.has(seg))) return fileDir

  const selfName = basename(resolvedFile)
  const siblings = await readdir(fileDir).catch((): ReadonlyArray<string> => [])
  if (siblings.some((name) => name !== selfName && SIBLING_MODULE_PATTERN.test(name))) {
    return fileDir
  }
  return undefined
}

const findRuntimeScriptArgIndex = (args: ReadonlyArray<string>): number => {
  for (let i = 1; i < args.length; i++) {
    const arg = args[i] ?? ""
    if (arg === "--") return -1
    if (INLINE_CODE_FLAGS.has(arg)) return -1
    if (arg.startsWith("-")) continue
    return i
  }
  return -1
}

const readShebangCommand = async (filePath: string): Promise<string | undefined> => {
  let handle: Awaited<ReturnType<typeof open>> | undefined
  try {
    handle = await open(filePath, "r")
    const buf = Buffer.alloc(256)
    const { bytesRead } = await handle.read(buf, 0, buf.length, 0)
    if (bytesRead < 3 || buf[0] !== 0x23 || buf[1] !== 0x21) return undefined
    const header = buf.subarray(2, bytesRead).toString("utf8")
    const newlineIdx = header.indexOf("\n")
    const line = (newlineIdx === -1 ? header : header.slice(0, newlineIdx)).replace(/\r$/, "").trim()
    if (line === "") return undefined
    const tokens = line.split(/\s+/)
    const first = tokens[0]
    if (first === undefined || !isAbsolute(first)) return undefined
    if (first === "/usr/bin/env" || first === "/bin/env") {
      for (let i = 1; i < tokens.length; i++) {
        const tok = tokens[i] ?? ""
        if (tok === "" || tok === "--") continue
        if (tok === "-u" || tok === "-C" || tok === "--chdir" || tok === "--unset") {
          i++
          continue
        }
        if (tok.startsWith("-")) continue
        if (tok.includes("=")) continue
        return tok
      }
      return undefined
    }
    return first
  } catch {
    return undefined
  } finally {
    await handle?.close().catch(() => undefined)
  }
}

export const collectWholeAgentExecAndBinds = async (input: {
  readonly selfArgv: ReadonlyArray<string>
  readonly command: ReadonlyArray<string>
  readonly sanitizedPath: string | undefined
  readonly realHome: string
  readonly realScroDir: string
  readonly checkoutRoot: string
}): Promise<{
  readonly extraRoBinds: ReadonlyArray<string>
  readonly dirRoBinds: ReadonlyArray<string>
  readonly resolvedSelfArgv: ReadonlyArray<string>
  readonly resolvedCommand: ReadonlyArray<string>
}> => {
  const binds = new Set<string>()
  const dirBinds = new Set<string>()
  const resolvedSelfArgv = [...input.selfArgv]
  const resolvedCommand = [...input.command]

  const addFileBind = async (filePath: string): Promise<boolean> => {
    if (!(await isRegularFile(filePath))) return false
    if (!isSafeWholeAgentRoBindPath(filePath, input.realHome, input.realScroDir, input.checkoutRoot)) {
      return false
    }
    binds.add(filePath)
    return true
  }

  const addSafeDirBind = async (dirPath: string): Promise<boolean> => {
    const canonicalDir = await realpath(dirPath).catch(() => dirPath)
    if (canonicalDir === input.realHome || canonicalDir === "/") return false
    const relDir = relative(input.realHome, canonicalDir).replaceAll("\\", "/")
    if (relDir === "" || relDir.startsWith("..") || BROAD_HOME_DIRS.has(relDir)) return false
    if (!isSafeWholeAgentRoBindPath(canonicalDir, input.realHome, input.realScroDir, input.checkoutRoot)) {
      return false
    }
    const isDir = await stat(canonicalDir).then(
      (s) => s.isDirectory(),
      () => false,
    )
    if (!isDir) return false
    binds.add(canonicalDir)
    dirBinds.add(canonicalDir)
    return true
  }

  const bindHomeToolFile = async (resolvedFile: string, entryPath?: string): Promise<boolean> => {
    let boundAny = false
    if (entryPath !== undefined && isAbsolute(entryPath) && entryPath !== resolvedFile) {
      const entryDir = dirname(entryPath)
      if (await addSafeDirBind(entryDir)) boundAny = true
    }
    if (isWithin(resolvedFile, input.realHome) && !isWithin(resolvedFile, input.checkoutRoot)) {
      const root = await findSafeHomeToolRoBindRoot(
        resolvedFile,
        input.realHome,
        input.realScroDir,
        input.checkoutRoot,
      )
      if (root !== undefined) {
        binds.add(root)
        dirBinds.add(root)
        return true
      }
      if (await addFileBind(resolvedFile)) return true
    }
    return boundAny
  }

  const isUserDocHomePath = (candidate: string): boolean => {
    if (!isWithin(candidate, input.realHome)) return false
    const rel = relative(input.realHome, candidate).replaceAll("\\", "/")
    const firstSeg = rel.split("/")[0] ?? ""
    return USER_DOC_HOME_DIRS.has(firstSeg)
  }

  const visitedShebangs = new Set<string>()
  const bindShebangInterpreter = async (resolvedFile: string, depth = 0): Promise<void> => {
    if (depth >= 2 || visitedShebangs.has(resolvedFile)) return
    visitedShebangs.add(resolvedFile)
    const interpCmd = await readShebangCommand(resolvedFile)
    if (interpCmd === undefined) return
    const interp = await resolveCommandWithEntry(interpCmd, input.sanitizedPath)
    if (interp === undefined) return
    const execOk = await access(interp.resolvedPath, fsConstants.X_OK).then(
      () => true,
      () => false,
    )
    if (!execOk) return
    if (isUserDocHomePath(interp.resolvedPath) || isUserDocHomePath(interp.entryPath)) return
    await bindHomeToolFile(interp.resolvedPath, interp.entryPath)
    await bindShebangInterpreter(interp.resolvedPath, depth + 1)
  }

  const execBin = input.selfArgv[0]
  if (execBin !== undefined && execBin !== "") {
    const entry = await resolveCommandWithEntry(execBin, input.sanitizedPath)
    if (entry !== undefined) {
      const bound = await bindHomeToolFile(entry.resolvedPath, entry.entryPath)
      await bindShebangInterpreter(entry.resolvedPath)
      if (bound || !isWithin(entry.resolvedPath, input.realHome) || isWithin(entry.resolvedPath, input.checkoutRoot)) {
        resolvedSelfArgv[0] = entry.resolvedPath
      }
    }
  }

  const scriptIdx = findRuntimeScriptArgIndex(input.selfArgv)
  if (scriptIdx !== -1) {
    const scriptArg = input.selfArgv[scriptIdx] ?? ""
    const resolvedScript = scriptArg === "" ? undefined : await realpath(scriptArg).catch(() => undefined)
    if (resolvedScript !== undefined && isWithin(resolvedScript, input.realHome) && !isWithin(resolvedScript, input.checkoutRoot)) {
      if (await bindHomeToolFile(resolvedScript, scriptArg)) {
        resolvedSelfArgv[scriptIdx] = resolvedScript
      }
    }
  }

  // Also preserve any bare `scro` command found on parent PATH (including home-only installs).
  const pathScro = await resolveCommandWithEntry("scro", input.sanitizedPath)
  if (pathScro !== undefined) {
    await bindHomeToolFile(pathScro.resolvedPath, pathScro.entryPath)
    await bindShebangInterpreter(pathScro.resolvedPath)
  }

  const targetCmd = input.command[0]
  if (targetCmd !== undefined && targetCmd !== "") {
    const entry = await resolveCommandWithEntry(targetCmd, input.sanitizedPath)
    if (entry !== undefined) {
      const inHomeOutsideCheckout =
        isWithin(entry.resolvedPath, input.realHome) && !isWithin(entry.resolvedPath, input.checkoutRoot)
      const bound = await bindHomeToolFile(entry.resolvedPath, entry.entryPath)
      await bindShebangInterpreter(entry.resolvedPath)
      if (inHomeOutsideCheckout) {
        if (bound) resolvedCommand[0] = entry.resolvedPath
      } else if (targetCmd.includes("/")) {
        resolvedCommand[0] = entry.resolvedPath
      }

      if (RUNTIME_BIN_PATTERN.test(basename(entry.resolvedPath)) || RUNTIME_BIN_PATTERN.test(basename(targetCmd))) {
        const cmdScriptIdx = findRuntimeScriptArgIndex(input.command)
        if (cmdScriptIdx !== -1) {
          const cmdScriptArg = input.command[cmdScriptIdx] ?? ""
          const resolvedCmdScript =
            cmdScriptArg === "" ? undefined : await realpath(cmdScriptArg).catch(() => undefined)
          if (
            resolvedCmdScript !== undefined &&
            isWithin(resolvedCmdScript, input.realHome) &&
            !isWithin(resolvedCmdScript, input.checkoutRoot)
          ) {
            if (await bindHomeToolFile(resolvedCmdScript, cmdScriptArg)) {
              resolvedCommand[cmdScriptIdx] = resolvedCmdScript
            }
          }
        }
      }
    }
  }

  return {
    extraRoBinds: [...binds],
    dirRoBinds: [...dirBinds],
    resolvedSelfArgv,
    resolvedCommand,
  }
}

const filterHostHomePathSegments = async (
  rawPath: string | undefined,
  realHome: string,
  dirRoBinds: ReadonlyArray<string>,
): Promise<string | undefined> => {
  if (rawPath === undefined || rawPath === "") return undefined
  const kept: Array<string> = []
  for (const seg of rawPath.split(":")) {
    if (seg === "") continue
    const canonicalSeg = await realpath(seg).catch(() => seg)
    if (!isWithin(canonicalSeg, realHome) && !isWithin(seg, realHome)) {
      kept.push(seg)
      continue
    }
    if (
      dirRoBinds.some(
        (d) => canonicalSeg === d || isWithin(canonicalSeg, d) || seg === d || isWithin(seg, d),
      )
    ) {
      kept.push(seg)
    }
  }
  return kept.length === 0 ? undefined : kept.join(":")
}

export class AcquireError {
  readonly _tag = "AcquireError"
  constructor(readonly message: string) {}
}

export interface SandboxTempDirs {
  readonly sandboxTempDir: string
  readonly sandboxHome: string
  readonly sandboxTmpDir: string
  readonly xcrunCachePath: string
}

type MintSessionRequest = Parameters<typeof mintForwarderSession>[1]

/**
 * Acquires a forwarder session lease via `Effect.acquireRelease` so fiber
 * interruption during minting still revokes the session once settled.
 */
export const acquireForwarderLease = (
  endpoint: ForwarderEndpoint,
  options: MintSessionRequest,
  deps?: {
    readonly mint?: (ep: ForwarderEndpoint, opts: MintSessionRequest) => Promise<MintedSession>
    readonly end?: (ep: ForwarderEndpoint, opts: Record<string, never>) => Promise<number>
  },
  errorPrefix = "could not start confinement session",
) => {
  const mintFn = deps?.mint ?? mintForwarderSession
  const endFn = deps?.end ?? endForwarderSession
  return Effect.acquireRelease(
    Effect.tryPromise({
      try: () => mintFn(endpoint, options),
      catch: (err) => new AcquireError(`${errorPrefix}: ${err instanceof Error ? err.message : String(err)}`),
    }),
    (minted) => Effect.promise(() => endFn({ ...endpoint, secret: minted.secret }, {}).catch(() => 0)),
  )
}

/**
 * Acquires a private mode-`0700` macOS whole-agent sandbox temp directory
 * (under `/tmp` on Darwin so Unix sockets stay under `sun_path` limits),
 * seeds bundled `scro` skill files read-only inside `sandboxHome`, and
 * removes the directory on scope exit or interruption.
 */
export const acquireSandboxTempDir = (deps?: {
  readonly create?: () => Promise<SandboxTempDirs>
  readonly remove?: (dir: string) => Promise<void>
}) => {
  const createFn =
    deps?.create ??
    (async (): Promise<SandboxTempDirs> => {
      const tempParent = process.platform === "darwin" ? "/tmp" : tmpdir()
      const rawDir = await mkdtemp(join(tempParent, "scro-wa-"))
      try {
        await chmod(rawDir, 0o700)
        const realDir = await realpath(rawDir)
        const homeDir = join(realDir, "home")
        const tmpDir = join(realDir, "tmp")
        const xcrunDir = join(tmpDir, "xcrun-cache")
        await mkdir(homeDir, { mode: 0o700 })
        await mkdir(tmpDir, { mode: 0o700 })
        await mkdir(xcrunDir, { mode: 0o700 })
        await seedSandboxSkills(homeDir)
        return { sandboxTempDir: realDir, sandboxHome: homeDir, sandboxTmpDir: tmpDir, xcrunCachePath: xcrunDir }
      } catch (error) {
        await rm(rawDir, { recursive: true, force: true }).catch(() => undefined)
        throw error
      }
    })
  const removeFn = deps?.remove ?? ((dir: string) => rm(dir, { recursive: true, force: true }).catch(() => undefined))
  return Effect.acquireRelease(
    Effect.tryPromise({
      try: createFn,
      catch: (error) =>
        new AcquireError(
          `scro: could not create private whole-agent temp directory: ${error instanceof Error ? error.message : String(error)}`,
        ),
    }),
    (dirs) => Effect.promise(() => removeFn(dirs.sandboxTempDir).catch(() => undefined)),
  )
}

/**
 * Acquires a private mode-`0700` temp directory seeded solely with bundled
 * `scro` skill files for read-only mounting into Linux `bwrap` `$HOME`.
 */
export const acquireSandboxSkillDir = (deps?: {
  readonly create?: () => Promise<string>
  readonly remove?: (dir: string) => Promise<void>
}) => {
  const createFn =
    deps?.create ??
    (async (): Promise<string> => {
      const rawDir = await mkdtemp(join(tmpdir(), "scro-skill-"))
      try {
        await chmod(rawDir, 0o700)
        const realDir = await realpath(rawDir)
        await seedSandboxSkills(realDir)
        return realDir
      } catch (error) {
        await rm(rawDir, { recursive: true, force: true }).catch(() => undefined)
        throw error
      }
    })
  const removeFn = deps?.remove ?? ((dir: string) => rm(dir, { recursive: true, force: true }).catch(() => undefined))
  return Effect.acquireRelease(
    Effect.tryPromise({
      try: createFn,
      catch: (error) =>
        new AcquireError(
          `scro: could not prepare sandbox skill directory: ${error instanceof Error ? error.message : String(error)}`,
        ),
    }),
    (dir) => Effect.promise(() => removeFn(dir).catch(() => undefined)),
  )
}

/**
 * Acquires a host-side UDS-to-TCP bridge via `Effect.acquireRelease` so fiber
 * interruption during startup still closes the socket and removes its temp dir.
 */
export const acquireHostUdsBridge = (
  targetHost: BridgeTargetHost,
  targetPort: number,
  deps?: {
    readonly start?: (host: BridgeTargetHost, port: number) => Promise<HostUdsToTcpBridge>
  },
) => {
  const startFn = deps?.start ?? startHostUdsToTcpBridge
  return Effect.acquireRelease(
    Effect.tryPromise({
      try: () => startFn(targetHost, targetPort),
      catch: (error) => new AcquireError(error instanceof Error ? error.message : String(error)),
    }),
    (bridge) => Effect.promise(() => bridge.close().catch(() => undefined)),
  )
}

/** The SSH agent of a session, which ends with the scope. Without `scro setup ssh`, or with no `proxyUrl`, there is none. */
export const acquireSessionSsh = (home: string, proxyUrl: string | undefined, sandboxDirectory?: string) =>
  Effect.acquireRelease(
    Effect.tryPromise({
      try: async () => (proxyUrl === undefined ? undefined : await startSessionAgent(home, proxyUrl, sandboxDirectory)),
      catch: (error) =>
        new AcquireError(`could not start the session's SSH agent: ${error instanceof Error ? error.message : String(error)}`),
    }),
    (agent) => Effect.promise(async () => agent?.close().catch(() => undefined)),
  )

const stageSessionSsh = <A>(write: () => Promise<A>) =>
  Effect.tryPromise({
    try: write,
    catch: (error) =>
      new AcquireError(`could not write the session's SSH config: ${error instanceof Error ? error.message : String(error)}`),
  })

export const spawnInherited = (
  binary: string,
  args: ReadonlyArray<string>,
  env: Readonly<Record<string, string>>,
  options?: { readonly signalPipe?: boolean; readonly cwd?: string },
): Effect.Effect<number> =>
  Effect.uninterruptible(
    Effect.callback<number>((resume) => {
      const useSignalPipe = options?.signalPipe === true
      const child = spawn(binary, [...args], {
        stdio: useSignalPipe ? ["inherit", "inherit", "inherit", "pipe"] : ["inherit", "inherit", "inherit"],
        env,
        ...(useSignalPipe ? { detached: true } : {}),
        ...(options?.cwd === undefined ? {} : { cwd: options.cwd }),
      })
      const signalStream = useSignalPipe ? child.stdio[3] : undefined
      if (signalStream !== null && signalStream !== undefined && "on" in signalStream) {
        signalStream.on("error", () => undefined)
      }
      const writePipeSignal = (code: string, fallback: NodeJS.Signals) => {
        if (
          signalStream !== null &&
          signalStream !== undefined &&
          "write" in signalStream &&
          "writable" in signalStream &&
          "writableEnded" in signalStream &&
          signalStream.writable &&
          !signalStream.writableEnded &&
          !signalStream.destroyed
        ) {
          try {
            signalStream.write(code, (err) => {
              if (err != null) child.kill(fallback)
            })
            return
          } catch {
            // Fall back to direct signal delivery if the pipe is closed.
          }
        }
        child.kill(fallback)
      }
      const passOn: ReadonlyArray<readonly [NodeJS.Signals, () => void]> = useSignalPipe
        ? [
            ["SIGINT", () => writePipeSignal("I\n", "SIGINT")],
            ["SIGTERM", () => writePipeSignal("T\n", "SIGTERM")],
            ["SIGHUP", () => writePipeSignal("H\n", "SIGHUP")],
          ]
        : forwarded.map((signal) => [signal, () => child.kill(signal)])
      for (const [signal, listener] of passOn) process.on(signal, listener)
      let settled = false
      const settle = (exitCode: number) => {
        if (settled) return
        settled = true
        if (signalStream !== null && signalStream !== undefined && "destroy" in signalStream) {
          signalStream.destroy()
        }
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
): Effect.Effect<RunOutcome, never, AgentMachine | SelfCommand> =>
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
    const mergedStandingHold = explicitHoldResetDefault
      ? null
      : explicitHoldMs !== undefined
        ? explicitHoldMs
        : standingFromFile?.hold_millis
    const mergedStandingReply =
      explicitReplyMs !== undefined ? explicitReplyMs : standingFromFile?.reply_timeout_millis
    const mergedStandingDefaults =
      mergedStandingHold !== undefined || mergedStandingReply !== undefined
        ? {
            ...(mergedStandingHold === undefined ? {} : { hold_millis: mergedStandingHold }),
            ...(mergedStandingReply === undefined ? {} : { reply_timeout_millis: mergedStandingReply }),
          }
        : undefined
    const hasExplicitTimeouts = explicitHoldMs !== undefined || explicitReplyMs !== undefined || explicitHoldResetDefault
    const withRequestEnv = (env: Record<string, string>): Record<string, string> => {
      const next: Record<string, string> = { ...env }
      delete next["SCRO_NOTE"]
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
      const inWholeAgent = yield* Effect.promise(() => detectActiveWholeAgentSession(machine))
      if (inWholeAgent && sessionOptions?.confinement === "sandbox") {
        return {
          _tag: "Refused",
          reason: "scro: cannot downgrade whole-agent confinement to sandbox from inside an active sandbox",
        } satisfies RunOutcome
      }
      if (!inWholeAgent && sessionOptions?.confinement === "whole-agent") {
        return {
          _tag: "Refused",
          reason: "scro: cannot enter whole-agent confinement from inside an active sandbox",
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
        ...(inWholeAgent ? { [CONFINEMENT_PROFILE_ENV]: "whole-agent" } : {}),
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

    let effectiveConfinement: RunConfinementMode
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

    if (effectiveConfinement === "whole-agent") {
      if (process.platform !== "linux" && process.platform !== "darwin") {
        return {
          _tag: "Refused",
          reason: `scro: whole-agent confinement is not supported on platform ${process.platform} (supported: darwin, linux)`,
        } satisfies RunOutcome
      }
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
      const realHomeRes = yield* Effect.result(
        Effect.tryPromise({
          try: () => realpath(machine.home),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      )
      if (Result.isFailure(realHomeRes)) {
        return { _tag: "Refused", reason: `scro: cannot resolve HOME (${machine.home}): ${realHomeRes.failure}` } satisfies RunOutcome
      }
      const realHome = realHomeRes.success
      const extracted = extractEnvFileSettings(envText, realHome, machine.env)
      const mintEndpoint = inInheritedSession ? inheritedParsed : parseForwarderProxyUrl(extracted.proxyUrl)
      if (mintEndpoint === undefined) {
        return {
          _tag: "Refused",
          reason:
            "scro: whole-agent confinement requires a key-bound token forwarder (bearer env-file tokens are not supported). Run sudo scro setup forwarder --enroll --user NAME --vault URL",
        } satisfies RunOutcome
      }
      const preflight = yield* Effect.promise(() =>
        runWholeAgentPreflight({
          home: machine.home,
          env: machine.env,
          ...(lowerAgent === undefined ? {} : { agent: lowerAgent }),
          endpoint: mintEndpoint,
        }),
      )
      if (!preflight.ok) {
        return {
          _tag: "Refused",
          reason: preflight.reason ?? "scro: whole-agent confinement preflight failed",
        } satisfies RunOutcome
      }

      const pwdCheck = yield* Effect.result(
        Effect.try({
          try: () => validatePwdMatchesCwd(machine.env["PWD"], machine.cwd),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      )
      if (Result.isFailure(pwdCheck)) {
        return { _tag: "Refused", reason: pwdCheck.failure } satisfies RunOutcome
      }
      const realCwd = pwdCheck.success

      const caBundleRes = yield* Effect.result(
        Effect.tryPromise({
          try: () => materializeCaBundle(realHome),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      )
      if (Result.isFailure(caBundleRes)) {
        return { _tag: "Refused", reason: caBundleRes.failure } satisfies RunOutcome
      }
      const caBundlePath = caBundleRes.success

      const wantLease = preflight.backend === "darwin-seatbelt" || preflight.backend === "linux-bwrap"
      const allowSshDial =
        wantLease &&
        restriction.allowedCredentialIds?.length !== 0 &&
        (yield* Effect.promise(() => sshIsInstalled(machine.home)))
      const mode: "init" | "fork" | "spawn" =
        sessionOptions?.isolated === true ? "spawn" : mintEndpoint.isSession ? "fork" : "init"
      const self = yield* SelfCommand
      return yield* Effect.scoped(
        Effect.gen(function* () {
          const minted = yield* acquireForwarderLease(
            mintEndpoint,
            {
              mode,
              ...(effectiveLabel === undefined ? {} : { label: effectiveLabel }),
              ...(restriction.allowedCredentialIds === undefined ? {} : { allowedCredentialIds: restriction.allowedCredentialIds }),
              ...(sessionOptions?.ttlSeconds === undefined ? {} : { ttlSeconds: sessionOptions.ttlSeconds }),
              ...(wantLease ? { lease: true } : {}),
              ...(allowSshDial ? { allowSshDial: true } : {}),
            },
            undefined,
            "could not start whole-agent confinement session",
          )
          if (wantLease && minted.lease === undefined) {
            return {
              _tag: "Refused",
              reason:
                preflight.backend === "darwin-seatbelt"
                  ? "scro: forwarder did not allocate a Darwin confinement lease port; upgrade the forwarder and retry"
                  : "scro: forwarder did not allocate a Linux confinement lease port; upgrade the forwarder and retry",
            } satisfies RunOutcome
          }
          if (minted.lease !== undefined && minted.lease.port === minted.lease.management_port) {
            return {
              _tag: "Refused",
              reason: "scro: forwarder returned a confinement lease port matching its management port; refusing to start whole-agent bridge",
            } satisfies RunOutcome
          }
          let effectiveSessionProxyUrl = minted.proxy_url
          // Management port stays strictly inside the unconfined parent process for setup/teardown.
          const mintedEndpoint = { ...mintEndpoint, secret: minted.secret }
          if (mergedStandingDefaults !== undefined) {
            const standingRes = yield* Effect.result(
              Effect.tryPromise({
                try: () => setForwarderStandingDefaults(mintedEndpoint, mergedStandingDefaults),
                catch: (err) => (err instanceof Error ? err.message : String(err)),
              }),
            )
            if (hasExplicitTimeouts && Result.isFailure(standingRes)) {
              return { _tag: "Refused", reason: `could not set session timeout defaults: ${standingRes.failure}`, exitCode: 2 } satisfies RunOutcome
            }
          }
          if (effectiveNote !== undefined) {
            const ctxRes = yield* Effect.result(
              Effect.tryPromise({
                try: () =>
                  registerForwarderRequestContext(mintedEndpoint, {
                    agent_note: effectiveNote,
                    pinned: true,
                  }),
                catch: (err) => (err instanceof Error ? err.message : String(err)),
              }),
            )
            if (Result.isFailure(ctxRes)) {
              return { _tag: "Refused", reason: `could not register request context: ${ctxRes.failure}`, exitCode: 2 } satisfies RunOutcome
            }
            effectiveSessionProxyUrl = applyUsernameSuffixToProxyUrl(minted.proxy_url, ctxRes.success.ctxId)
          }

          if (preflight.backend === "darwin-seatbelt") {
            if (minted.lease === undefined) {
              return {
                _tag: "Refused",
                reason: "scro: forwarder did not allocate a Darwin confinement lease port; upgrade the forwarder and retry",
              } satisfies RunOutcome
            }
            const leaseInfo = minted.lease
            const { sandboxTempDir, sandboxHome, sandboxTmpDir, xcrunCachePath } = yield* acquireSandboxTempDir()
            const sshAgent = yield* acquireSessionSsh(machine.home, effectiveSessionProxyUrl, sandboxTempDir)
            const certsDirExists = yield* Effect.promise(() =>
              stat(join(realHome, ".config", "scro", "certs")).then(
                (s) => s.isDirectory() || s.isSymbolicLink(),
                () => false,
              ),
            )
            const cltBin = yield* Effect.promise(() => resolveDarwinCltBin())
            const extraPathPrefix = cltBin === undefined ? undefined : [cltBin]

            const basePolicyRes = yield* Effect.result(
              Effect.tryPromise({
                try: () =>
                  buildConfinementPolicy({
                    home: machine.home,
                    cwd: realCwd,
                    backend: "darwin-seatbelt",
                    profile: "whole-agent",
                    lease: leaseInfo,
                    sandboxTempDir,
                    refuseUnsafeCwd: true,
                  }),
                catch: (error) => (error instanceof Error ? error.message : String(error)),
              }),
            )
            if (Result.isFailure(basePolicyRes)) {
              return { _tag: "Refused", reason: basePolicyRes.failure } satisfies RunOutcome
            }
            const basePolicy = basePolicyRes.success

            const childEnvRes = yield* Effect.result(
              Effect.try({
                try: () =>
                  buildWholeAgentChildEnv({
                    parentEnv: machine.env,
                    extracted,
                    sessionProxyUrl: effectiveSessionProxyUrl,
                    realHome: basePolicy.realHome,
                    realCwd: basePolicy.realCwd,
                    caBundlePath,
                    agentId: parseForwarderProxyUrl(minted.proxy_url)?.agentId ?? mintEndpoint.agentId,
                    ...(effectiveLabel === undefined ? {} : { label: effectiveLabel }),
                    certsDirExists,
                    writableRoots: basePolicy.writableRoots,
                    sandboxTempDir,
                    sandboxHome,
                    sandboxTmpDir,
                    xcrunCachePath,
                    ...(extraPathPrefix === undefined ? {} : { extraPathPrefix }),
                    ...(sshAgent === undefined ? {} : { sshAuthSock: join(sandboxTempDir, "agent.sock") }),
                  }),
                catch: (error) => (error instanceof Error ? error.message : String(error)),
              }),
            )
            if (Result.isFailure(childEnvRes)) {
              return { _tag: "Refused", reason: childEnvRes.failure } satisfies RunOutcome
            }
            const childEnv = childEnvRes.success

            const { extraRoBinds, dirRoBinds, resolvedSelfArgv, resolvedCommand } = yield* Effect.promise(() =>
              collectWholeAgentExecAndBinds({
                selfArgv: self.argv,
                command,
                sanitizedPath: childEnv["PATH"],
                realHome: basePolicy.realHome,
                realScroDir: basePolicy.realScroDir,
                checkoutRoot: basePolicy.gitLayout.checkoutRoot,
              }),
            )

            const filteredPath = yield* Effect.promise(() =>
              filterHostHomePathSegments(childEnv["PATH"], basePolicy.realHome, dirRoBinds),
            )
            if (filteredPath === undefined) delete childEnv["PATH"]
            else childEnv["PATH"] = filteredPath

            let launched = resolvedCommand
            if (sshAgent !== undefined) {
              const configFile = join(sandboxHome, ".ssh", "config")
              const wrappers = yield* stageSessionSsh(async () => {
                await writeSandboxSsh({
                  home: machine.home,
                  proxyUrl: effectiveSessionProxyUrl,
                  self: resolvedSelfArgv,
                  directory: sandboxTempDir,
                  seenAt: sandboxTempDir,
                  configFile,
                  userKnownHosts: join(sandboxHome, ".ssh", "known_hosts"),
                })
                return writeSshWrappers({ sandboxTempDir, sandboxHome, configFile, path: childEnv["PATH"] ?? "/usr/bin:/bin" })
              })
              childEnv["PATH"] = wrappers.path
              const wrapper = wrappers.tools.get(command[0] ?? "")
              if (wrapper !== undefined) launched = [wrapper, ...command.slice(1)]
            }

            const policyRes =
              extraRoBinds.length === 0
                ? basePolicyRes
                : yield* Effect.result(
                    Effect.tryPromise({
                      try: () =>
                        buildConfinementPolicy({
                          home: machine.home,
                          cwd: realCwd,
                          backend: "darwin-seatbelt",
                          profile: "whole-agent",
                          lease: leaseInfo,
                          sandboxTempDir,
                          extraRoBinds,
                          refuseUnsafeCwd: true,
                        }),
                      catch: (error) => (error instanceof Error ? error.message : String(error)),
                    }),
                  )
            if (Result.isFailure(policyRes)) {
              return { _tag: "Refused", reason: policyRes.failure } satisfies RunOutcome
            }
            if (extraRoBinds.length > 0) {
              childEnv[CONFINEMENT_RO_BINDS_ENV] = JSON.stringify(extraRoBinds)
            }

            yield* Effect.promise(() =>
              bestEffortEnrollMcpHosts({
                home: machine.home,
                cwd: machine.cwd,
                env: childEnv,
                rawProxy: minted.proxy_url,
              }),
            )

            const profileRes = yield* Effect.result(
              Effect.tryPromise({
                try: () =>
                  buildSeatbeltProfile({
                    home: machine.home,
                    cwd: realCwd,
                    lease: leaseInfo,
                    profile: "whole-agent",
                    sandboxTempDir,
                    extraRoBinds,
                    policy: policyRes.success,
                  }),
                catch: (error) => (error instanceof Error ? error.message : String(error)),
              }),
            )
            if (Result.isFailure(profileRes)) {
              return { _tag: "Refused", reason: profileRes.failure } satisfies RunOutcome
            }
            const code = yield* spawnInherited(
              SEATBELT_BINARY,
              buildSeatbeltArgs(profileRes.success, launched),
              childEnv,
              { cwd: policyRes.success.realCwd },
            )
            return { _tag: "Exited", code } satisfies RunOutcome
          }

          const bridgeEndpoint = parseForwarderProxyUrl(minted.proxy_url)
          if (bridgeEndpoint === undefined) {
            return {
              _tag: "Refused",
              reason: "scro: forwarder returned an invalid session proxy URL for whole-agent bridge",
            } satisfies RunOutcome
          }
          if (bridgeEndpoint.host !== "127.0.0.1" && bridgeEndpoint.host !== "::1") {
            return {
              _tag: "Refused",
              reason: `scro: whole-agent bridge requires a loopback forwarder host, got ${bridgeEndpoint.host}`,
            } satisfies RunOutcome
          }
          const linuxLease = minted.lease
          if (linuxLease === undefined) {
            return {
              _tag: "Refused",
              reason: "scro: forwarder did not allocate a Linux confinement lease port; upgrade the forwarder and retry",
            } satisfies RunOutcome
          }
          const targetHost: BridgeTargetHost = bridgeEndpoint.host
          // Bridge strictly to the data-only lease port, never the management port.
          const bridge = yield* acquireHostUdsBridge(targetHost, linuxLease.port)
          const sshAgent = yield* acquireSessionSsh(machine.home, effectiveSessionProxyUrl, bridge.socketDir)
          const sessionSsh = sshAgent !== undefined
          const sandboxSkillDir = yield* acquireSandboxSkillDir()

          const bwrap = yield* Effect.promise(() => resolveBwrapBinary())
          if (bwrap === undefined) {
            return {
              _tag: "Refused",
              reason: "scro: whole-agent confinement requires a root-owned bubblewrap binary at /usr/bin/bwrap or /bin/bwrap",
            } satisfies RunOutcome
          }
          const certsDirExists = yield* Effect.promise(() =>
            stat(join(machine.home, ".config", "scro", "certs")).then(
              (s) => s.isDirectory() || s.isSymbolicLink(),
              () => false,
            ),
          )
          const bridgeSocketPath = `${WHOLE_AGENT_BRIDGE_MOUNT_DIR}/proxy.sock`
          const basePolicyRes = yield* Effect.result(
            Effect.tryPromise({
              try: () =>
                buildConfinementPolicy({
                  home: machine.home,
                  cwd: realCwd,
                  backend: "linux-bwrap",
                  profile: "whole-agent",
                  lease: linuxLease,
                  bridgePort: linuxLease.port,
                  bridgeSocketPath,
                  sessionSsh,
                  refuseUnsafeCwd: true,
                }),
              catch: (error) => (error instanceof Error ? error.message : String(error)),
            }),
          )
          if (Result.isFailure(basePolicyRes)) {
            return { _tag: "Refused", reason: basePolicyRes.failure } satisfies RunOutcome
          }
          const basePolicy = basePolicyRes.success

          const childEnvRes = yield* Effect.result(
            Effect.try({
              try: () =>
                buildWholeAgentChildEnv({
                  parentEnv: machine.env,
                  extracted,
                  sessionProxyUrl: effectiveSessionProxyUrl,
                  realHome: basePolicy.realHome,
                  realCwd: basePolicy.realCwd,
                  caBundlePath,
                  agentId: bridgeEndpoint.agentId,
                  ...(effectiveLabel === undefined ? {} : { label: effectiveLabel }),
                  certsDirExists,
                  writableRoots: basePolicy.writableRoots,
                  ...(sessionSsh ? { sshAuthSock: `${WHOLE_AGENT_BRIDGE_MOUNT_DIR}/agent.sock` } : {}),
                }),
              catch: (error) => (error instanceof Error ? error.message : String(error)),
            }),
          )
          if (Result.isFailure(childEnvRes)) {
            return { _tag: "Refused", reason: childEnvRes.failure } satisfies RunOutcome
          }
          const childEnv = childEnvRes.success

          const { extraRoBinds, dirRoBinds, resolvedSelfArgv, resolvedCommand } = yield* Effect.promise(() =>
            collectWholeAgentExecAndBinds({
              selfArgv: self.argv,
              command,
              sanitizedPath: childEnv["PATH"],
              realHome: basePolicy.realHome,
              realScroDir: basePolicy.realScroDir,
              checkoutRoot: basePolicy.gitLayout.checkoutRoot,
            }),
          )

          const filteredPath = yield* Effect.promise(() =>
            filterHostHomePathSegments(childEnv["PATH"], basePolicy.realHome, dirRoBinds),
          )
          if (filteredPath === undefined) delete childEnv["PATH"]
          else childEnv["PATH"] = filteredPath

          const policyRes =
            extraRoBinds.length === 0
              ? basePolicyRes
              : yield* Effect.result(
                  Effect.tryPromise({
                    try: () =>
                      buildConfinementPolicy({
                        home: machine.home,
                        cwd: realCwd,
                        backend: "linux-bwrap",
                        profile: "whole-agent",
                        lease: linuxLease,
                        bridgePort: linuxLease.port,
                        bridgeSocketPath,
                        extraRoBinds,
                        sessionSsh,
                        refuseUnsafeCwd: true,
                      }),
                    catch: (error) => (error instanceof Error ? error.message : String(error)),
                  }),
                )
          if (Result.isFailure(policyRes)) {
            return { _tag: "Refused", reason: policyRes.failure } satisfies RunOutcome
          }
          if (extraRoBinds.length > 0) {
            childEnv[CONFINEMENT_RO_BINDS_ENV] = JSON.stringify(extraRoBinds)
          }

          yield* Effect.promise(() =>
            bestEffortEnrollMcpHosts({
              home: machine.home,
              cwd: machine.cwd,
              env: childEnv,
              rawProxy: minted.proxy_url,
            }),
          )

          const sshConfigFile = join(bridge.socketDir, "ssh_config")
          if (sessionSsh) {
            yield* stageSessionSsh(() =>
              writeSandboxSsh({
                home: machine.home,
                proxyUrl: effectiveSessionProxyUrl,
                self: resolvedSelfArgv,
                directory: bridge.socketDir,
                seenAt: WHOLE_AGENT_BRIDGE_MOUNT_DIR,
                configFile: sshConfigFile,
                userKnownHosts: join(basePolicy.realHome, ".ssh", "known_hosts"),
              }),
            )
          }

          const innerCommand = [
            ...resolvedSelfArgv,
            innerBridgeArg,
            "--socket",
            bridgeSocketPath,
            "--signal-fd",
            "3",
            "--",
            ...resolvedCommand,
          ]
          const bwrapArgsRes = yield* Effect.result(
            Effect.tryPromise({
              try: () =>
                buildBwrapArgs({
                  home: machine.home,
                  cwd: realCwd,
                  command: innerCommand,
                  policy: policyRes.success,
                  profile: "whole-agent",
                  bridgeSocketDir: bridge.socketDir,
                  sandboxSkillDir,
                  extraRoBinds,
                  ...(sessionSsh ? { sshConfigFile } : {}),
                }),
              catch: (error) => (error instanceof Error ? error.message : String(error)),
            }),
          )
          if (Result.isFailure(bwrapArgsRes)) {
            return { _tag: "Refused", reason: bwrapArgsRes.failure } satisfies RunOutcome
          }
          // bwrap exits on SIGINT instead of forwarding into --new-session; keep it in its own
          // process group and relay SIGINT/SIGTERM/SIGHUP over fd 3 into the inner bridge.
          const code = yield* spawnInherited(bwrap, bwrapArgsRes.success, childEnv, {
            signalPipe: true,
            cwd: policyRes.success.realCwd,
          })
          return { _tag: "Exited", code } satisfies RunOutcome
        }),
      ).pipe(
        Effect.catchTag("AcquireError", (err) => Effect.succeed({ _tag: "Refused", reason: err.message } satisfies RunOutcome)),
      )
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

      const pwdCheck = yield* Effect.result(
        Effect.try({
          try: () => validatePwdMatchesCwd(machine.env["PWD"], machine.cwd),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      )
      if (Result.isFailure(pwdCheck)) {
        return { _tag: "Refused", reason: pwdCheck.failure } satisfies RunOutcome
      }
      const realCwd = pwdCheck.success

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
      const allowSshDial =
        wantLease &&
        restriction.allowedCredentialIds?.length !== 0 &&
        (yield* Effect.promise(() => sshIsInstalled(machine.home)))
      return yield* Effect.scoped(
        Effect.gen(function* () {
          const minted = yield* acquireForwarderLease(
            mintEndpoint,
            {
              mode,
              ...(effectiveLabel === undefined ? {} : { label: effectiveLabel }),
              ...(restriction.allowedCredentialIds === undefined ? {} : { allowedCredentialIds: restriction.allowedCredentialIds }),
              ...(sessionOptions?.ttlSeconds === undefined ? {} : { ttlSeconds: sessionOptions.ttlSeconds }),
              ...(wantLease ? { lease: true } : {}),
              ...(allowSshDial ? { allowSshDial: true } : {}),
            },
            undefined,
            "could not start local confinement session",
          )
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
          if (mergedStandingDefaults !== undefined) {
            const standingRes = yield* Effect.result(
              Effect.tryPromise({
                try: () => setForwarderStandingDefaults(mintedEndpoint, mergedStandingDefaults),
                catch: (err) => (err instanceof Error ? err.message : String(err)),
              }),
            )
            if (hasExplicitTimeouts && Result.isFailure(standingRes)) {
              return { _tag: "Refused", reason: `could not set session timeout defaults: ${standingRes.failure}`, exitCode: 2 } satisfies RunOutcome
            }
          }
          if (effectiveNote !== undefined) {
            const ctxRes = yield* Effect.result(
              Effect.tryPromise({
                try: () =>
                  registerForwarderRequestContext(mintedEndpoint, {
                    agent_note: effectiveNote,
                    pinned: true,
                  }),
                catch: (err) => (err instanceof Error ? err.message : String(err)),
              }),
            )
            if (Result.isFailure(ctxRes)) {
              return { _tag: "Refused", reason: `could not register request context: ${ctxRes.failure}`, exitCode: 2 } satisfies RunOutcome
            }
            effectiveSessionProxyUrl = applyUsernameSuffixToProxyUrl(minted.proxy_url, ctxRes.success.ctxId)
          }
          const policyRes = yield* Effect.result(
            Effect.tryPromise({
              try: () =>
                buildConfinementPolicy({
                  home: machine.home,
                  cwd: realCwd,
                  backend: preflight.backend,
                  ...(minted.lease === undefined ? {} : { lease: minted.lease }),
                  refuseUnsafeCwd: preflight.backend === "linux-bwrap",
                }),
              catch: (error) => (error instanceof Error ? error.message : String(error)),
            }),
          )
          if (Result.isFailure(policyRes)) {
            return { _tag: "Refused", reason: policyRes.failure } satisfies RunOutcome
          }
          const childEnvRes = yield* Effect.result(
            Effect.try({
              try: () =>
                withRequestEnv(
                  buildConfinedChildEnv({
                    parentEnv: machine.env,
                    extracted,
                    sessionProxyUrl: effectiveSessionProxyUrl,
                    home: machine.home,
                    caBundlePath,
                    agentId: parseForwarderProxyUrl(minted.proxy_url)?.agentId ?? mintEndpoint.agentId,
                    ...(effectiveLabel === undefined ? {} : { label: effectiveLabel }),
                    isLinuxBwrap: preflight.backend === "linux-bwrap",
                    certsDirExists,
                    cwd: realCwd,
                    writableRoots: policyRes.success.writableRoots,
                  }),
                ),
              catch: (error) => (error instanceof Error ? error.message : String(error)),
            }),
          )
          if (Result.isFailure(childEnvRes)) {
            return { _tag: "Refused", reason: childEnvRes.failure } satisfies RunOutcome
          }
          const childEnv = childEnvRes.success
          yield* Effect.promise(() =>
            bestEffortEnrollMcpHosts({
              home: machine.home,
              cwd: machine.cwd,
              env: childEnv,
              rawProxy: minted.proxy_url,
            }),
          )

          const sshAgent = yield* acquireSessionSsh(machine.home, childEnv["HTTPS_PROXY"])
          const sessionEnv = { ...childEnv, ...sshAgent?.env }

          if (preflight.backend === "darwin-seatbelt" && minted.lease !== undefined) {
            const leaseInfo = minted.lease
            const profileRes = yield* Effect.result(
              Effect.tryPromise({
                try: () =>
                  buildSeatbeltProfile({
                    home: machine.home,
                    cwd: realCwd,
                    lease: leaseInfo,
                    policy: policyRes.success,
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

          const bwrap = yield* Effect.promise(() => resolveBwrapBinary())
          if (bwrap === undefined) {
            return {
              _tag: "Refused",
              reason: "scro: local confinement requires a root-owned bubblewrap binary at /usr/bin/bwrap or /bin/bwrap",
            } satisfies RunOutcome
          }
          const bwrapArgsRes = yield* Effect.result(
            Effect.tryPromise({
              try: () =>
                buildBwrapArgs({
                  home: machine.home,
                  cwd: realCwd,
                  command,
                  policy: policyRes.success,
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
        }),
      ).pipe(
        Effect.catchTag("AcquireError", (err) => Effect.succeed({ _tag: "Refused", reason: err.message } satisfies RunOutcome)),
      )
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
        if (wantsNewSession) {
          if (mergedStandingDefaults !== undefined) {
            const standingRes = yield* Effect.result(
              Effect.tryPromise({
                try: () => setForwarderStandingDefaults(fwEndpoint, mergedStandingDefaults),
                catch: (err) => (err instanceof Error ? err.message : String(err)),
              }),
            )
            if (hasExplicitTimeouts && Result.isFailure(standingRes)) {
              return { _tag: "Refused", reason: `could not set session timeout defaults: ${standingRes.failure}`, exitCode: 2 } satisfies RunOutcome
            }
          }
          if (effectiveNote !== undefined) {
            const ctxRes = yield* Effect.result(
              Effect.tryPromise({
                try: () =>
                  registerForwarderRequestContext(fwEndpoint, {
                    agent_note: effectiveNote,
                    pinned: true,
                  }),
                catch: (err) => (err instanceof Error ? err.message : String(err)),
              }),
            )
            if (Result.isFailure(ctxRes)) {
              return { _tag: "Refused", reason: `could not register request context: ${ctxRes.failure}`, exitCode: 2 } satisfies RunOutcome
            }
            sessionProxyOverride = applyUsernameSuffixToProxyUrl(activeProxyForOptions, ctxRes.success.ctxId)
          }
        } else {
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
        }
      } else if (hasExplicitRequestOptions) {
        const parsedDirect = URL.parse(activeProxyForOptions)
        if (parsedDirect !== null) {
          let noteToken: string | undefined
          // Pin strictly to the proxy CA file (~/.config/scro/ca.pem); never SSL_CERT_FILE/ca-bundle.pem which holds public roots.
          const caPath = join(machine.home, ".config", "scro", "ca.pem")
          const caPem = yield* Effect.tryPromise(() => readFile(caPath, "utf8")).pipe(
            Effect.orElseSucceed(() => undefined),
          )
          if (effectiveNote !== undefined) {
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
            const plain = URL.parse(stripUsernameSuffixFromProxyUrl(activeProxyForOptions))
            const withOptions = URL.parse(sessionProxyOverride)
            if (
              noteToken === undefined &&
              caPem !== undefined &&
              plain !== null &&
              withOptions !== null &&
              (yield* Effect.promise(() => proxyRefusesOptions(plain, withOptions, caPem)))
            ) {
              return { _tag: "Refused", reason: proxyTooOldForOptions, exitCode: 2 } satisfies RunOutcome
            }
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
    return yield* Effect.scoped(
      Effect.gen(function* () {
        const sshAgent = yield* acquireSessionSsh(machine.home, sshProxy)
        const { code } = yield* runLoaded(machine.home, path, command, {
          name: "scro run",
          env: { ...childEnv, ...sshAgent?.env },
          applyLabel: effectiveLabel !== undefined && !wantsNewSession,
          clearScroNote: true,
        })
        return { _tag: "Exited", code } satisfies RunOutcome
      }),
    ).pipe(
      Effect.catchTag("AcquireError", (err) => Effect.succeed({ _tag: "Refused", reason: err.message } satisfies RunOutcome)),
    )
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
