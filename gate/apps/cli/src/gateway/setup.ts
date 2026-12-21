/**
 * `scro setup gateway` and `scro gateway` (`docs/design/loopback-gateway.md`
 * §4.1, §4.4, §4.5): writes the gateway file, installs and starts the user
 * service (launch agent on macOS, systemd user unit on Linux), and checks
 * installed gateway services in `scro doctor`.
 */
import { spawn } from "node:child_process"
import { mkdir, readdir, readFile, rm, stat } from "node:fs/promises"
import { dirname, join } from "node:path"
import { Context, Effect, Layer } from "effect"
import { writeAtomically } from "../intake/rewrite"
import { AgentMachine, displayPath } from "../intake/source"
import { agentIdOf, isLoopbackHost, proxyAgentId, proxyUrlOf, readEnvFile, storedAgentIdShape } from "../keys/env-file"
import { UsageError } from "../operations"
import { agentEnvFile, envFilePath, SelfCommand } from "../run"
import { asLaunchdJob, emptiedLogOf, failedStartOf, logListening, logShowsServing, logSize, readLogTail, type StartWait, waitForStartLine } from "../service-log"
import { notifySystemd, runOrFail, startSystemdUnit, stopSystemdUnits, unloadLaunchdJob } from "../service-manager"
import { canBindIPv6Loopback, isLoopbackPortFree, launchdSocketName, resolveActivatedFds, socketActivatedEnv } from "../socket-activation"
import {
  formatGatewayBaseUrl,
  gatewayFilePath,
  newGatewaySecret,
  pickFreeLoopbackPort,
  readGatewayFile,
  writeGatewayFile,
} from "./config"
import { fetchTokenHostsViaTunnel, startGatewayServer } from "./server"
import { startMcpConfigWatcher } from "./watcher"

export interface CommandResult {
  readonly code: number
  readonly stdout: string
  readonly stderr: string
}

/** Platform operations for installing and running user/system services. */
export class ServiceSystem extends Context.Service<
  ServiceSystem,
  {
    readonly platform: string
    readonly uid: () => number
    readonly run: (argv: ReadonlyArray<string>) => Effect.Effect<CommandResult>
    /** Waits for the start of the launch agent loaded once its log held `logOffset` bytes (`waitForStartLine`). */
    readonly waitForStart: (logPath: string, logOffset: number, timeoutMillis: number) => Effect.Effect<StartWait>
  }
>()("@scro/cli/gateway/ServiceSystem") {
  static readonly layer = Layer.sync(ServiceSystem, () =>
    ServiceSystem.of({
      platform: process.platform,
      uid: () => (typeof process.getuid === "function" ? process.getuid() : -1),
      waitForStart: (logPath, logOffset, timeoutMillis) =>
        Effect.promise(() => waitForStartLine(logPath, logOffset, "gateway", timeoutMillis)),
      run: (argv) =>
        Effect.callback<CommandResult>((resume) => {
          const [cmd, ...args] = argv
          if (cmd === undefined) return resume(Effect.succeed({ code: 127, stdout: "", stderr: "empty command" }))
          const child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"], timeout: 15_000 })
          const out: Array<Buffer> = []
          const err: Array<Buffer> = []
          let settled = false
          const settle = (code: number) => {
            if (settled) return
            settled = true
            resume(Effect.succeed({ code, stdout: Buffer.concat(out).toString("utf8"), stderr: Buffer.concat(err).toString("utf8") }))
          }
          child.stdout.on("data", (c: Buffer) => out.push(c))
          child.stderr.on("data", (c: Buffer) => err.push(c))
          child.on("error", (e: Error) => {
            err.push(Buffer.from(e.message))
            settle(127)
          })
          child.on("close", (code) => settle(code ?? 1))
        }),
    }),
  )
}

const xmlEscape = (text: string): string =>
  text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&apos;")

/** Quotes one argument for systemd `ExecStart=`, escaping `%` specifiers and `$` expansions and rejecting control characters. */
export const systemdQuote = (arg: string): string => {
  if (arg.includes("\r") || arg.includes("\n") || arg.includes("\0")) {
    throw new Error("systemd unit argument contains a newline or NUL byte")
  }
  if (/^[A-Za-z0-9_./:@+-]+$/.test(arg)) return arg
  const escaped = arg
    .replaceAll("\\", "\\\\")
    .replaceAll('"', '\\"')
    .replaceAll("%", "%%")
    .replaceAll("$", () => "$$")
  return `"${escaped}"`
}

/** LaunchAgent label for macOS: `dev.scro.gateway` or `dev.scro.gateway.<agent>`. */
export const gatewayLaunchAgentLabel = (agent?: string): string =>
  agent === undefined ? "dev.scro.gateway" : `dev.scro.gateway.${agent.toLowerCase()}`

/** LaunchAgent plist path on macOS. */
export const gatewayLaunchAgentPath = (home: string, agent?: string): string =>
  join(home, "Library", "LaunchAgents", `${gatewayLaunchAgentLabel(agent)}.plist`)

/** LaunchAgent log (`StandardErrorPath`) on macOS: `~/.config/scro/gateway.log` or `gateway.<agent>.log`. */
export const gatewayLaunchAgentLogPath = (home: string, agent?: string): string =>
  join(home, ".config", "scro", agent === undefined ? "gateway.log" : `gateway.${agent.toLowerCase()}.log`)

/** Systemd user unit name on Linux: `scro-gateway.service` or `scro-gateway-<agent>.service`. */
export const gatewaySystemdUnitName = (agent?: string): string =>
  agent === undefined ? "scro-gateway.service" : `scro-gateway-${agent.toLowerCase()}.service`

/** Systemd user socket unit name on Linux: `scro-gateway.socket` or `scro-gateway-<agent>.socket`. */
export const gatewaySystemdSocketName = (agent?: string): string =>
  agent === undefined ? "scro-gateway.socket" : `scro-gateway-${agent.toLowerCase()}.socket`

/** Systemd user unit path on Linux. */
export const gatewaySystemdUnitPath = (home: string, agent?: string): string =>
  join(home, ".config", "systemd", "user", gatewaySystemdUnitName(agent))

/** Systemd user socket unit path on Linux. */
export const gatewaySystemdSocketPath = (home: string, agent?: string): string =>
  join(home, ".config", "systemd", "user", gatewaySystemdSocketName(agent))

/** Renders a macOS LaunchAgent plist for `scro gateway [--agent ID]` with launchd socket activation. */
export const renderGatewayLaunchAgent = (input: {
  readonly label: string
  readonly argv: ReadonlyArray<string>
  readonly logPath: string
  readonly port: number
  readonly ipv6?: boolean
}): string => {
  const args = input.argv.map((a) => `    <string>${xmlEscape(a)}</string>`).join("\n")
  const socketEntries = [
    [
      "      <dict>",
      "        <key>SockNodeName</key>",
      "        <string>127.0.0.1</string>",
      "        <key>SockServiceName</key>",
      `        <string>${input.port}</string>`,
      "        <key>SockFamily</key>",
      "        <string>IPv4</string>",
      "        <key>SockType</key>",
      "        <string>stream</string>",
      "      </dict>",
    ].join("\n"),
    ...(input.ipv6 !== false
      ? [
          [
            "      <dict>",
            "        <key>SockNodeName</key>",
            "        <string>::1</string>",
            "        <key>SockServiceName</key>",
            `        <string>${input.port}</string>`,
            "        <key>SockFamily</key>",
            "        <string>IPv6</string>",
            "        <key>SockType</key>",
            "        <string>stream</string>",
            "      </dict>",
          ].join("\n"),
        ]
      : []),
  ]
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    "<dict>",
    "  <key>Label</key>",
    `  <string>${xmlEscape(input.label)}</string>`,
    "  <key>ProgramArguments</key>",
    "  <array>",
    args,
    "  </array>",
    "  <key>EnvironmentVariables</key>",
    "  <dict>",
    `    <key>${socketActivatedEnv}</key>`,
    "    <string>1</string>",
    "  </dict>",
    "  <key>RunAtLoad</key>",
    "  <true/>",
    "  <key>KeepAlive</key>",
    "  <true/>",
    "  <key>ThrottleInterval</key>",
    "  <integer>1</integer>",
    "  <key>Sockets</key>",
    "  <dict>",
    `    <key>${launchdSocketName}</key>`,
    "    <array>",
    ...socketEntries,
    "    </array>",
    "  </dict>",
    "  <key>StandardErrorPath</key>",
    `  <string>${xmlEscape(input.logPath)}</string>`,
    "</dict>",
    "</plist>",
    "",
  ].join("\n")
}

/** Renders a Linux systemd user socket unit for `scro gateway [--agent ID]`. */
export const renderGatewaySystemdSocket = (input: {
  readonly description: string
  readonly port: number
  readonly ipv6?: boolean
}): string =>
  [
    "[Unit]",
    `Description=${input.description} socket`,
    "",
    "[Socket]",
    `ListenStream=127.0.0.1:${input.port}`,
    ...(input.ipv6 !== false ? [`ListenStream=[::1]:${input.port}`] : []),
    "ReusePort=no",
    "",
    "[Install]",
    "WantedBy=sockets.target",
    "",
  ].join("\n")

/** Renders a Linux systemd user unit for `scro gateway [--agent ID]`. */
export const renderGatewaySystemdUnit = (input: {
  readonly description: string
  readonly argv: ReadonlyArray<string>
  readonly socketName: string
}): string =>
  [
    "[Unit]",
    `Description=${input.description}`,
    `Requires=${input.socketName}`,
    `After=network.target ${input.socketName}`,
    "",
    "[Service]",
    "Type=notify",
    "NotifyAccess=all",
    `Environment=${socketActivatedEnv}=1`,
    `ExecStart=${input.argv.map(systemdQuote).join(" ")}`,
    "Restart=always",
    "RestartSec=2",
    "SuccessExitStatus=130 143",
    "",
    "[Install]",
    "WantedBy=default.target",
    "",
  ].join("\n")

const fileExists = (path: string): Effect.Effect<boolean> =>
  Effect.tryPromise(() => stat(path)).pipe(
    Effect.map((s) => s.isFile()),
    Effect.orElseSucceed(() => false),
  )

/**
 * Resolves the env file for `scro gateway [--agent ID]` or `scro setup gateway [--agent ID]`.
 * Without `--agent`, always uses `~/.config/scro/env` regardless of caller's `HTTPS_PROXY`,
 * so setup and the background service always target the same token.
 */
export const resolveGatewayEnvFile = (
  machine: { readonly home: string; readonly env: Readonly<Record<string, string>> },
  agent: string | undefined,
): Effect.Effect<string, UsageError> =>
  Effect.gen(function* () {
    if (agent !== undefined && !storedAgentIdShape.test(agent)) {
      return yield* new UsageError({
        message: "--agent takes a machine name: 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a lowercase letter or digit",
      })
    }
    return agent === undefined ? envFilePath(machine.home) : yield* agentEnvFile(machine.home, agent.toLowerCase())
  })

const gatewayStartMillis = 15_000

export interface GatewaySetupResult {
  readonly action: "installed" | "rotated" | "removed"
  readonly agent?: string
  readonly gatewayFile: string
  readonly serviceFile?: string
  readonly lines: ReadonlyArray<string>
}

/** `scro setup gateway [--agent ID] [--new-secret] [--remove]`. */
const invalidEnvAgent = (shownEnv: string) =>
  new UsageError({
    message: `the HTTPS_PROXY line in ${shownEnv} names no valid machine name (1 to 64 of a-z, 0-9, '.', '_', '-'). Connect this machine again with scro setup env --connect`,
  })

export const setupGateway = (input: {
  readonly agent?: string | undefined
  readonly newSecret: boolean
  readonly remove: boolean
  readonly watchMcp?: boolean | undefined
}) =>
  Effect.gen(function* () {
    if (input.newSecret && input.remove) {
      return yield* new UsageError({ message: "--new-secret and --remove cannot be used together" })
    }
    if (input.agent !== undefined && !storedAgentIdShape.test(input.agent)) {
      return yield* new UsageError({
        message: "--agent takes a machine name: 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a lowercase letter or digit",
      })
    }
    const lowerAgent = input.agent?.toLowerCase()
    const machine = yield* AgentMachine
    const sys = yield* ServiceSystem
    const self = yield* SelfCommand
    const gwPath = gatewayFilePath(machine.home, lowerAgent)
    const shownGw = displayPath(gwPath, machine.home)

    if (sys.platform !== "darwin" && sys.platform !== "linux") {
      return yield* new UsageError({ message: `scro setup gateway supports macOS and Linux; got ${sys.platform}` })
    }

    if (input.remove) {
      const lines: Array<string> = []
      let serviceFile: string | undefined
      if (sys.platform === "darwin") {
        const label = gatewayLaunchAgentLabel(lowerAgent)
        serviceFile = gatewayLaunchAgentPath(machine.home, lowerAgent)
        yield* unloadLaunchdJob(sys.run, `gui/${sys.uid()}/${label}`)
        yield* Effect.promise(() => rm(serviceFile ?? "", { force: true }))
        yield* Effect.promise(() => rm(gatewayLaunchAgentLogPath(machine.home, lowerAgent), { force: true }))
        lines.push(`Removed launch agent ${displayPath(serviceFile, machine.home)} and its log.`)
      } else {
        const unit = gatewaySystemdUnitName(lowerAgent)
        const socketUnit = gatewaySystemdSocketName(lowerAgent)
        serviceFile = gatewaySystemdUnitPath(machine.home, lowerAgent)
        const socketFile = gatewaySystemdSocketPath(machine.home, lowerAgent)
        yield* stopSystemdUnits(sys.run, ["systemctl", "--user"], [socketUnit, unit])
        yield* Effect.promise(() => rm(socketFile, { force: true }))
        yield* Effect.promise(() => rm(serviceFile ?? "", { force: true }))
        yield* runOrFail(sys.run, ["systemctl", "--user", "daemon-reload"])
        lines.push(`Removed systemd user units ${displayPath(serviceFile, machine.home)} and ${displayPath(socketFile, machine.home)}.`)
      }
      yield* Effect.promise(() => rm(gwPath, { force: true }))
      lines.push(`Removed ${shownGw}.`)
      return { action: "removed", ...(lowerAgent === undefined ? {} : { agent: lowerAgent }), gatewayFile: shownGw, serviceFile: displayPath(serviceFile, machine.home), lines } satisfies GatewaySetupResult
    }

    const envPath = yield* resolveGatewayEnvFile(machine, lowerAgent)
    const envText = yield* readEnvFile(envPath)
    if (envText === undefined) {
      const shownEnv = displayPath(envPath, machine.home)
      return yield* new UsageError({
        message: `no env file at ${shownEnv}. Connect this machine first with scro setup env --connect (or sudo scro setup forwarder --user NAME).`,
      })
    }
    const envAgent = lowerAgent ?? agentIdOf(envText)
    if (envAgent === undefined) {
      return yield* new UsageError({
        message: `${displayPath(envPath, machine.home)} has no export HTTPS_PROXY= line with a machine name`,
      })
    }
    // The agent id reaches the service files (a unit's Description=), so it must have an agent id's shape.
    if (!storedAgentIdShape.test(envAgent)) return yield* invalidEnvAgent(displayPath(envPath, machine.home))

    const existing = yield* readGatewayFile(gwPath)
    const port = existing?.port ?? (yield* pickFreeLoopbackPort().pipe(Effect.mapError((m) => new UsageError({ message: m }))))
    const secret = input.newSecret || existing === undefined ? newGatewaySecret() : existing.secret
    const baseUrl = formatGatewayBaseUrl(port, secret)
    // Written only once the gateway holds the port, or the port is free and the gateway needs the file to start, so
    // a new secret never reaches another process on it.
    const writeGw = writeGatewayFile(gwPath, { agent: envAgent, base_url: baseUrl }).pipe(
      Effect.mapError((reason) => new UsageError({ message: `${shownGw} could not be written: ${reason}` })),
    )
    const portInUse = new UsageError({
      message: `localhost:${port} is already in use by another process; stop that process (and rotate the secret with scro setup gateway --new-secret if another user held the port) before running setup again`,
    })

    const gatewayArgv = [
      ...self.argv,
      "gateway",
      ...(lowerAgent === undefined ? [] : ["--agent", lowerAgent]),
      ...(input.watchMcp === true ? ["--watch-mcp"] : []),
    ]
    let serviceFile: string
    const lines: Array<string> = []

    const ipv6 = yield* Effect.promise(() => canBindIPv6Loopback())

    if (sys.platform === "darwin") {
      const label = gatewayLaunchAgentLabel(lowerAgent)
      serviceFile = gatewayLaunchAgentPath(machine.home, lowerAgent)
      const logPath = gatewayLaunchAgentLogPath(machine.home, lowerAgent)
      const plist = renderGatewayLaunchAgent({ label, argv: gatewayArgv, logPath, port, ipv6 })
      const existingPlist = yield* Effect.promise(() => readFile(serviceFile, "utf8").catch(() => undefined))
      const plistChanged = existingPlist !== plist
      if (plistChanged) {
        yield* Effect.tryPromise({
          try: async () => {
            await mkdir(dirname(serviceFile), { recursive: true })
            await writeAtomically(serviceFile, new TextEncoder().encode(plist), 0o644, "plist")
          },
          catch: () => new UsageError({ message: `${displayPath(serviceFile, machine.home)} could not be written` }),
        })
      }
      const domain = `gui/${sys.uid()}`
      const stateCheck = yield* sys.run(["launchctl", "print", `${domain}/${label}`])
      // A job whose start failed shows as running while it holds (asLaunchdJob), and when it refused its sockets
      // (launchd hands over unbound ones when another process held the port at load) that process answers on the
      // port. Only the job's log tells, and one that ends with its emptying tells nothing yet: load the job again, which
      // checks the port before the secret reaches the file.
      const tail = (yield* Effect.promise(() => readLogTail(logPath))) ?? ""
      const serving = stateCheck.code === 0 && /state = running/i.test(stateCheck.stdout) && logShowsServing(tail)
      if (plistChanged || !serving) {
        yield* unloadLaunchdJob(sys.run, `${domain}/${label}`)
        if (!(yield* Effect.promise(() => isLoopbackPortFree(port, ipv6)))) return yield* portInUse
        // Another process may still take the port before launchd binds it: then the gateway refuses to start. So it
        // starts on the gateway file it has, when that file is this agent's, and takes the new one once it listens.
        // Without such a file it needs the new one to start, and a start that fails takes it back.
        const startsOnOldFile = existing !== undefined && existing.agent === envAgent
        const restoreOldFile =
          existing === undefined
            ? Effect.promise(() => rm(gwPath, { force: true }))
            : writeGatewayFile(gwPath, { agent: existing.agent, base_url: existing.baseUrl }).pipe(Effect.ignore)
        if (!startsOnOldFile) yield* writeGw
        const logOffset = yield* Effect.promise(() => logSize(logPath))
        const boot = yield* sys.run(["launchctl", "bootstrap", domain, serviceFile])
        const start = boot.code === 0 ? yield* sys.waitForStart(logPath, logOffset, gatewayStartMillis) : { started: false }
        if (!start.started) {
          yield* sys.run(["launchctl", "bootout", `${domain}/${label}`])
          if (!startsOnOldFile) yield* restoreOldFile
          const shownLog = displayPath(logPath, machine.home)
          return yield* new UsageError({
            message:
              boot.code !== 0
                ? `launchctl bootstrap failed (${boot.code}): ${boot.stderr.trim() || boot.stdout.trim() || "unknown error"}`
                : start.failedStart !== undefined
                  ? `the gateway did not start: ${shownLog} ends with: ${start.failedStart}`
                  : `the gateway did not start listening on localhost:${port} within ${gatewayStartMillis / 1000} s; see ${shownLog}`,
          })
        }
        if (startsOnOldFile) yield* writeGw
      } else {
        // The running gateway reads a rotated secret from its file.
        yield* writeGw
      }
      lines.push(
        input.newSecret
          ? `Rotated the gateway secret in ${shownGw} (port ${port} kept).`
          : `Wrote ${shownGw} (machine ${envAgent}, port ${port}).`,
        `Installed and started launch agent ${displayPath(serviceFile, machine.home)}.`,
      )
    } else {
      const unit = gatewaySystemdUnitName(lowerAgent)
      const socketUnit = gatewaySystemdSocketName(lowerAgent)
      serviceFile = gatewaySystemdUnitPath(machine.home, lowerAgent)
      const socketFile = gatewaySystemdSocketPath(machine.home, lowerAgent)
      const description = `scro loopback gateway (${envAgent})`
      const socketContent = renderGatewaySystemdSocket({ description, port, ipv6 })
      const unitContent = renderGatewaySystemdUnit({ description, argv: gatewayArgv, socketName: socketUnit })
      const existingSocket = yield* Effect.promise(() => readFile(socketFile, "utf8").catch(() => undefined))
      const existingUnit = yield* Effect.promise(() => readFile(serviceFile, "utf8").catch(() => undefined))
      const socketChanged = existingSocket !== socketContent
      const unitChanged = existingUnit !== unitContent
      if (socketChanged || unitChanged) {
        yield* Effect.tryPromise({
          try: async () => {
            await mkdir(dirname(serviceFile), { recursive: true })
            if (socketChanged) {
              await writeAtomically(socketFile, new TextEncoder().encode(socketContent), 0o644, "socket")
            }
            if (unitChanged) {
              await writeAtomically(serviceFile, new TextEncoder().encode(unitContent), 0o644, "unit")
            }
          },
          catch: () => new UsageError({ message: `${displayPath(serviceFile, machine.home)} could not be written` }),
        })
        const reload = yield* sys.run(["systemctl", "--user", "daemon-reload"])
        if (reload.code !== 0) {
          return yield* new UsageError({
            message: `systemctl --user daemon-reload failed (${reload.code}): ${reload.stderr.trim() || reload.stdout.trim() || "unknown error"}`,
          })
        }
      }
      // A changed socket unit takes effect only once its socket stops, and with the socket unit inactive an older
      // service may still hold the port: stop both, so the check below sees only other processes.
      const sockActiveRes = yield* sys.run(["systemctl", "--user", "is-active", "--quiet", socketUnit])
      if (socketChanged || sockActiveRes.code !== 0) {
        yield* sys.run(["systemctl", "--user", "stop", unit, socketUnit])
        if (!(yield* Effect.promise(() => isLoopbackPortFree(port, ipv6)))) return yield* portInUse
      }
      yield* startSystemdUnit(sys.run, ["systemctl", "--user"], socketUnit).pipe(
        Effect.mapError((e) => new UsageError({ message: `${e.message}; localhost:${port} may already be in use` })),
      )
      // With the socket unit active, systemd holds the port.
      yield* writeGw
      const activeRes = yield* sys.run(["systemctl", "--user", "is-active", "--quiet", unit])
      const active = activeRes.code === 0
      if (!active) {
        yield* startSystemdUnit(sys.run, ["systemctl", "--user"], unit)
      } else if (unitChanged || socketChanged) {
        const restart = yield* sys.run(["systemctl", "--user", "restart", unit])
        if (restart.code !== 0) {
          return yield* new UsageError({
            message: `systemctl --user restart ${unit} failed (${restart.code}): ${restart.stderr.trim() || restart.stdout.trim() || "unknown error"}`,
          })
        }
      }
      lines.push(
        input.newSecret
          ? `Rotated the gateway secret in ${shownGw} (port ${port} kept).`
          : `Wrote ${shownGw} (machine ${envAgent}, port ${port}).`,
        `Installed and started systemd user units ${displayPath(serviceFile, machine.home)} and ${displayPath(socketFile, machine.home)}.`,
        "To keep the gateway running after logout, enable lingering once: loginctl enable-linger",
      )
    }

    lines.push(
      `Read base_url from ${shownGw} and set your app's base URL to <base_url>/<host> (never print or share ${shownGw}).`,
    )
    if (input.newSecret) {
      lines.push("Apps holding the old base URL now receive 403 until updated.")
    }

    return {
      action: input.newSecret ? "rotated" : "installed",
      agent: envAgent,
      gatewayFile: shownGw,
      serviceFile: displayPath(serviceFile, machine.home),
      lines,
    } satisfies GatewaySetupResult
  })

/** Runs `scro gateway [--agent ID] [--watch-mcp]` in-process once its env file is loaded. */
export const runGatewayInProcess = (agent?: string, options?: { readonly watchMcp?: boolean }) =>
  asLaunchdJob("gateway", Effect.gen(function* () {
    const lowerAgent = agent?.toLowerCase()
    const machine = yield* AgentMachine
    const envPath = yield* resolveGatewayEnvFile(machine, lowerAgent)
    const shownEnv = displayPath(envPath, machine.home)
    const gwPath = gatewayFilePath(machine.home, lowerAgent)
    const shownGw = displayPath(gwPath, machine.home)
    const config = yield* readGatewayFile(gwPath)
    if (config === undefined) {
      return yield* new UsageError({
        message: `no valid gateway file at ${shownGw}. Run scro setup gateway${lowerAgent === undefined ? "" : ` --agent ${lowerAgent}`} first`,
      })
    }
    const envText = yield* readEnvFile(envPath)
    if (envText === undefined) {
      return yield* new UsageError({
        message: `no env file at ${shownEnv}. Connect this machine again, or run scro setup gateway${lowerAgent === undefined ? "" : ` --agent ${lowerAgent}`} --remove`,
      })
    }
    const envAgent = agentIdOf(envText)
    if (envAgent !== undefined && !storedAgentIdShape.test(envAgent)) return yield* invalidEnvAgent(shownEnv)
    if (envAgent === undefined || envAgent !== config.agent) {
      return yield* new UsageError({
        message: `refused to start gateway: ${shownGw} is for machine ${config.agent}, but ${shownEnv} names ${envAgent ?? "no machine"}. Run scro setup gateway${lowerAgent === undefined ? "" : ` --agent ${lowerAgent}`} again`,
      })
    }
    const ambientProxy = machine.env["HTTPS_PROXY"] ?? machine.env["https_proxy"]
    if (ambientProxy !== undefined && ambientProxy !== "") {
      const loadedAgent = proxyAgentId(ambientProxy)
      if (loadedAgent !== undefined && loadedAgent !== config.agent) {
        return yield* new UsageError({
          message: `refused to start gateway: ${shownGw} is for machine ${config.agent}, but HTTPS_PROXY names ${loadedAgent}`,
        })
      }
    }
    const rawProxy = proxyUrlOf(envText) ?? ambientProxy ?? ""
    const proxyUrl = URL.parse(rawProxy)
    if (proxyUrl === null || (proxyUrl.protocol !== "https:" && proxyUrl.protocol !== "http:")) {
      return yield* new UsageError({
        message: `HTTPS_PROXY is missing or invalid in ${shownEnv}`,
      })
    }
    const proxyHost = proxyUrl.hostname.replace(/^\[(.*)\]$/, "$1")
    if (proxyUrl.protocol === "http:" && !isLoopbackHost(proxyHost)) {
      return yield* new UsageError({
        message: `plain http:// HTTPS_PROXY in ${shownEnv} is allowed only for loopback (localhost, 127.0.0.1, [::1])`,
      })
    }
    const caPath = machine.env["NODE_EXTRA_CA_CERTS"] ?? join(machine.home, ".config", "scro", "ca.pem")
    const caPem = yield* Effect.tryPromise({
      try: () => readFile(caPath, "utf8"),
      catch: () => new UsageError({ message: `could not read the proxy CA at ${displayPath(caPath, machine.home)}` }),
    })

    const listenFds = yield* Effect.tryPromise({
      try: () => resolveActivatedFds(),
      catch: (error) => new UsageError({ message: error instanceof Error ? error.message : String(error) }),
    })

    const fetchTokenHosts = () => fetchTokenHostsViaTunnel(proxyUrl, caPem)

    let stopGateway: (() => void) | undefined
    const waitUntilDone = new Promise<void>((resolve) => {
      stopGateway = resolve
    })

    const running = yield* Effect.tryPromise({
      try: () =>
        startGatewayServer({
          agent: config.agent,
          port: config.port,
          secret: config.secret,
          displayGatewayFile: shownGw,
          gatewayFilePath: gwPath,
          envFilePath: envPath,
          caFilePath: caPath,
          proxyUrl,
          proxyCaPem: caPem,
          fetchTokenHosts,
          ...(listenFds !== undefined ? { listenFds } : {}),
          setupCommand: `scro setup gateway${lowerAgent === undefined ? "" : ` --agent ${lowerAgent}`}`,
          onEnvProxyChanged: () => stopGateway?.(),
        }),
      catch: (error) => new UsageError({ message: error instanceof Error ? error.message : String(error) }),
    })

    yield* logListening(`scro gateway: listening on localhost:${running.port} for machine ${config.agent}`)
    yield* notifySystemd("gateway")

    const mcpWatcher =
      options?.watchMcp === true
        ? startMcpConfigWatcher({
            home: machine.home,
            codexHome: machine.env["CODEX_HOME"],
            xdgConfigHome: machine.env["XDG_CONFIG_HOME"],
            ...(lowerAgent === undefined ? {} : { agent: lowerAgent }),
          })
        : undefined

    yield* Effect.promise(async () => {
      const onSignal = () => stopGateway?.()
      process.once("SIGINT", onSignal)
      process.once("SIGTERM", onSignal)
      try {
        await waitUntilDone
      } finally {
        process.off("SIGINT", onSignal)
        process.off("SIGTERM", onSignal)
        mcpWatcher?.close()
        await running.close()
      }
    })
    return 0
  }))

/** Extracts the executable path from a LaunchAgent plist (`<key>ProgramArguments</key>` first `<string>`). */
const plistBinary = (xml: string): string | undefined => {
  const block = /<key>ProgramArguments<\/key>\s*<array>([\s\S]*?)<\/array>/.exec(xml)?.[1]
  if (block === undefined) return undefined
  const first = /<string>([^<]+)<\/string>/.exec(block)?.[1]
  return first?.replaceAll("&amp;", "&").replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&quot;", '"').replaceAll("&apos;", "'")
}

/** Extracts the executable path from a systemd unit's `ExecStart=` line. */
const systemdBinary = (unit: string): string | undefined => {
  const line = /^ExecStart=(.+)$/m.exec(unit)?.[1]?.trim()
  if (line === undefined || line === "") return undefined
  if (line.startsWith('"')) {
    let out = ""
    for (let i = 1; i < line.length; i++) {
      const ch = line[i]
      if (ch === "\\" && i + 1 < line.length) {
        out += line[i + 1]
        i++
      } else if (ch === '"') {
        return out.replaceAll("%%", "%").replaceAll("$$", "$")
      } else {
        out += ch
      }
    }
    return undefined
  }
  return line.split(/\s+/)[0]?.replaceAll("%%", "%").replaceAll("$$", "$")
}

export interface ServiceCheck {
  readonly kind: "gateway" | "forwarder"
  readonly path: string
  readonly issue: string
  readonly fix: string
}

/**
 * Checks installed gateway services and gateway files for `scro doctor`:
 * reports a service whose binary is gone, a gateway whose env file is gone,
 * and on macOS a launch agent whose log ends with a failure, or with its
 * emptying, which does not tell whether it serves
 * (`docs/design/loopback-gateway.md` §4.5, §6).
 */
export const checkGatewayServices = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const checks: Array<ServiceCheck> = []
  const scroDir = join(machine.home, ".config", "scro")

  // Check macOS LaunchAgents.
  const launchDir = join(machine.home, "Library", "LaunchAgents")
  const plists = yield* Effect.tryPromise(() => readdir(launchDir)).pipe(
    Effect.map((names) => names.filter((n) => n === "dev.scro.gateway.plist" || (n.startsWith("dev.scro.gateway.") && n.endsWith(".plist"))).sort()),
    Effect.orElseSucceed((): ReadonlyArray<string> => []),
  )
  for (const name of plists) {
    const path = join(launchDir, name)
    const content = yield* Effect.tryPromise(() => readFile(path, "utf8")).pipe(Effect.orElseSucceed(() => undefined))
    if (content === undefined) continue
    const agent = name === "dev.scro.gateway.plist" ? undefined : name.slice("dev.scro.gateway.".length, -".plist".length)
    const flag = agent === undefined ? "" : ` --agent ${agent}`
    const binary = plistBinary(content)
    if (binary !== undefined && !(yield* fileExists(binary))) {
      checks.push({
        kind: "gateway",
        path: displayPath(path, machine.home),
        issue: `binary ${binary} no longer exists`,
        fix: `Run scro setup gateway${flag} to rewrite the service.`,
      })
    }
    const envPath = agent === undefined ? envFilePath(machine.home) : yield* agentEnvFile(machine.home, agent)
    if (!(yield* fileExists(envPath))) {
      checks.push({
        kind: "gateway",
        path: displayPath(path, machine.home),
        issue: `env file ${displayPath(envPath, machine.home)} is missing`,
        fix: `Connect this machine again, or run scro setup gateway${flag} --remove.`,
      })
    }
    const logPath = gatewayLaunchAgentLogPath(machine.home, agent)
    const tail = (yield* Effect.promise(() => readLogTail(logPath))) ?? ""
    const failedStart = failedStartOf(tail)
    const emptied = emptiedLogOf(tail)
    if (failedStart !== undefined) {
      checks.push({
        kind: "gateway",
        path: displayPath(path, machine.home),
        issue: `failed: its log ${displayPath(logPath, machine.home)} ends with: ${failedStart}`,
        fix: `Do what the log says, then run scro setup gateway${flag}.`,
      })
    } else if (emptied !== undefined) {
      checks.push({
        kind: "gateway",
        path: displayPath(path, machine.home),
        issue: `its log ${displayPath(logPath, machine.home)} ends with: ${emptied}, so scro doctor could not check whether its latest start failed`,
        fix: `Run scro setup gateway${flag}: it loads the gateway again and waits until it listens.`,
      })
    }
  }

  // Check Linux systemd user units.
  const systemdDir = join(machine.home, ".config", "systemd", "user")
  const units = yield* Effect.tryPromise(() => readdir(systemdDir)).pipe(
    Effect.map((names) => names.filter((n) => n === "scro-gateway.service" || (n.startsWith("scro-gateway-") && n.endsWith(".service"))).sort()),
    Effect.orElseSucceed((): ReadonlyArray<string> => []),
  )
  for (const name of units) {
    const path = join(systemdDir, name)
    const content = yield* Effect.tryPromise(() => readFile(path, "utf8")).pipe(Effect.orElseSucceed(() => undefined))
    if (content === undefined) continue
    const agent = name === "scro-gateway.service" ? undefined : name.slice("scro-gateway-".length, -".service".length)
    const flag = agent === undefined ? "" : ` --agent ${agent}`
    const binary = systemdBinary(content)
    if (binary !== undefined && !(yield* fileExists(binary))) {
      checks.push({
        kind: "gateway",
        path: displayPath(path, machine.home),
        issue: `binary ${binary} no longer exists`,
        fix: `Run scro setup gateway${flag} to rewrite the service.`,
      })
    }
    const envPath = agent === undefined ? envFilePath(machine.home) : yield* agentEnvFile(machine.home, agent)
    if (!(yield* fileExists(envPath))) {
      checks.push({
        kind: "gateway",
        path: displayPath(path, machine.home),
        issue: `env file ${displayPath(envPath, machine.home)} is missing`,
        fix: `Connect this machine again, or run scro setup gateway${flag} --remove.`,
      })
    }
  }

  // Check orphaned gateway files whose env file is gone (when no service file already reported them).
  const gwFiles = yield* Effect.tryPromise(() => readdir(scroDir)).pipe(
    Effect.map((names) => names.filter((n) => n === "gateway.json" || (n.startsWith("gateway.") && n.endsWith(".json"))).sort()),
    Effect.orElseSucceed((): ReadonlyArray<string> => []),
  )
  for (const name of gwFiles) {
    const path = join(scroDir, name)
    const parsed = yield* readGatewayFile(path)
    if (parsed === undefined) continue
    const agent = name === "gateway.json" ? undefined : name.slice("gateway.".length, -".json".length)
    const envPath = agent === undefined ? envFilePath(machine.home) : yield* agentEnvFile(machine.home, agent)
    if (!(yield* fileExists(envPath))) {
      const shownEnv = displayPath(envPath, machine.home)
      const alreadyReported = checks.some((c) => c.issue === `env file ${shownEnv} is missing`)
      if (!alreadyReported) {
        const flag = agent === undefined ? "" : ` --agent ${agent}`
        checks.push({
          kind: "gateway",
          path: displayPath(path, machine.home),
          issue: `env file ${shownEnv} is missing`,
          fix: `Connect this machine again, or run scro setup gateway${flag} --remove.`,
        })
      }
    }
  }

  return checks
})
