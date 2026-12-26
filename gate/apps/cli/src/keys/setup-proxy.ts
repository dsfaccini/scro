/**
 * `scro setup env --connect` (C265): connects this machine from the setup line
 * the vault page prints after a mint, read at a hidden prompt (or from stdin),
 * never as a command-line argument so the token stays out of the process list
 * and shell history. The line carries the proxy URL and the SHA-256 of the
 * proxy CA, not the CA. The CLI reads the CA from the proxy listener and keeps
 * it only when it hashes to the line's (`pinnedProxyCA`); on a mismatch it
 * says so and writes nothing. Then it writes the CA, its hashed copy for
 * `SSL_CERT_DIR`, and the env file with the proxy line and the CA lines, which
 * is enough for `scro setup env` to fill in the token's setup lines through
 * the proxy process. The env file is `~/.config/scro/env` unless that holds
 * another agent's proxy line, else `env.<agent id>` (`setupEnvFile`), which no
 * rc file loads.
 */
import { appendFile, readFile } from "node:fs/promises"
import { basename, join } from "node:path"
import { Console, Effect, Redacted, Result } from "effect"
import { type SetupAttestationOptions, verifyLiveAttestation } from "../attestation/live"
import { defaultForwarderPaths, readForwarderStatus } from "../forwarder/store"
import { AgentMachine, displayPath } from "../intake/source"
import { writeAtomically } from "../intake/rewrite"
import { UsageError } from "../operations"
import { agentEnvFile, envFilePath, setupEnvFile } from "../run"
import { certDirLine, ensureCertDir } from "./cert-dir"
import { caBundleLine, envFileText, hasForwarderLine, readEnvFile, withEnvPublicationLock, writeEnvFile } from "./env-file"
import { Clipboard, KeyInput } from "./key-input"
import { pinnedProxyCA } from "./proxy-ca"
import { trustEnvFile, trustSetup } from "./setup-trust"

/**
 * The URL of a proxy line the vault page prints: an agent id, a capability
 * token, a host name or IPv4 address and a port. Each part holds only
 * characters a shell reads as they are, so the env file can hold it bare.
 */
export const proxyUrl = /^https:\/\/([A-Za-z0-9][A-Za-z0-9._-]{0,63}):([A-Za-z0-9_-]{1,256})@([A-Za-z0-9][A-Za-z0-9.-]{0,252}):(\d{1,5})$/
const sha256Shape = /^[0-9a-f]{64}$/

/** The line that loads the env file, as the vault page's Every shell command adds it. */
export const loadEnvLine = '. "$HOME/.config/scro/env"'

/**
 * The CA lines the proxy process serves (`presets.CALines`, with a CA hash):
 * after the proxy line, what lets this CLI's next run trust the proxy
 * listener. `scro setup env` then replaces them with the served lines.
 */
export const caLines = [
  'roots=/etc/ssl/certs/ca-certificates.crt; [ -f "$roots" ] || roots=/etc/ssl/cert.pem',
  caBundleLine,
  'export SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"',
  certDirLine,
  'export REQUESTS_CA_BUNDLE="$SSL_CERT_FILE"',
  'export NODE_EXTRA_CA_CERTS="$HOME/.config/scro/ca.pem"',
  'export NODE_USE_ENV_PROXY="${NODE_USE_ENV_PROXY:-1}"',
]

/** What the setup wrote. */
export interface ProxySetup {
  /** The connected agent id, lowercased. */
  readonly agent: string
  /** The env file. */
  readonly path: string
  /** The rc file it added the load line to, when it did. */
  readonly rc: string | undefined
  /** The agent id, when the env file is `env.<agent id>` since `~/.config/scro/env` holds another token. */
  readonly beside: string | undefined
  readonly everyShell: boolean
}

const usage = (message: string) => new UsageError({ message })

/**
 * Legacy vault-page setup command accepted if pasted at the hidden prompt,
 * so an older vault page still works with a newer CLI.
 */
const legacyLine = /^scro\s+setup\s+env\s+--proxy\s+['"]?(\S+?)['"]?\s+--ca-sha256\s+(\S+)(?:\s+--every-shell)?$/

/**
 * Parses a setup line read at the hidden prompt or from stdin:
 * `https://AGENT:TOKEN@HOST:PORT ca-sha256=<64 hex>` (or with a bare 64-hex hash,
 * or the legacy `--proxy ... --ca-sha256 ...` text). Never includes the raw line
 * or token in its refusal.
 */
export const parseSetupLine = (raw: string): { readonly proxy: string; readonly caSha256: string } | string => {
  const trimmed = raw.trim()
  if (trimmed === "") {
    return "No setup line read; nothing was written. Copy the setup line from the vault page and paste it at the prompt"
  }
  const legacy = legacyLine.exec(trimmed)
  let rawProxy = ""
  let rawSha = ""
  if (legacy !== null) {
    rawProxy = legacy[1] ?? ""
    rawSha = legacy[2] ?? ""
  } else {
    const parts = trimmed.split(/\s+/)
    if (parts.length !== 2) {
      return "Setup line must be 'https://AGENT:TOKEN@HOST:PORT ca-sha256=<64 hex digits>'. Copy the setup line again from the vault page"
    }
    rawProxy = parts[0] ?? ""
    const second = parts[1] ?? ""
    rawSha = second.startsWith("ca-sha256=") ? second.slice("ca-sha256=".length) : second
  }
  if (!proxyUrl.test(rawProxy)) {
    return "Setup line proxy URL must be https://AGENT:TOKEN@HOST:PORT. Copy the setup line again from the vault page"
  }
  if (!sha256Shape.test(rawSha)) {
    return "Setup line CA SHA-256 must be 64 lowercase hex digits. Copy the setup line again from the vault page"
  }
  return { proxy: rawProxy, caSha256: rawSha }
}

/** Reads the setup line at a hidden prompt (or from stdin), connects this machine, and clears the clipboard if it holds the line. */
export const connectFromPrompt = (input: {
  readonly everyShell: boolean
  readonly stdin: boolean
  readonly promptMessage?: string
  readonly expectedAgent?: string
  readonly forwarderStatusPath?: string
  readonly attest?: SetupAttestationOptions | undefined
}) =>
  Effect.gen(function* () {
    const keys = yield* KeyInput
    const raw = yield* Effect.gen(function* () {
      if (input.stdin) return Redacted.value(yield* keys.line)
      const typed = yield* Effect.result(keys.hidden(input.promptMessage ?? "Setup line (hidden, then Enter)"))
      if (Result.isSuccess(typed)) return Redacted.value(typed.success)
      if (typed.failure.reason === "no_terminal") return Redacted.value(yield* keys.line)
      return yield* usage("stopped: nothing was written")
    })
    const parsed = parseSetupLine(raw)
    if (typeof parsed === "string") return yield* usage(parsed)
    if (input.expectedAgent !== undefined) {
      const got = (proxyUrl.exec(parsed.proxy)?.[1] ?? "").toLowerCase()
      const want = input.expectedAgent.toLowerCase()
      if (got !== want) {
        return yield* usage(`Setup line is for machine ${got}, not ${want}. Copy ${want}'s setup line from the vault page and try again`)
      }
    }
    const setup = yield* setupFromLine({
      proxy: parsed.proxy,
      caSha256: parsed.caSha256,
      everyShell: input.everyShell,
      ...(input.forwarderStatusPath !== undefined ? { forwarderStatusPath: input.forwarderStatusPath } : {}),
      ...(input.attest !== undefined ? { attest: input.attest } : {}),
    })
    const clipboard = yield* Clipboard
    const held = yield* clipboard.read
    if (held !== undefined && held.trim() === raw.trim()) {
      if (yield* clipboard.clear) yield* Console.log("Emptied the clipboard.")
    }
    return setup
  })

/** Checks the line, pins the proxy CA and writes the CA and the env file; nothing on a refusal. */
export const setupFromLine = (input: {
  readonly proxy: string
  readonly caSha256: string
  readonly everyShell: boolean
  readonly forwarderStatusPath?: string
  readonly attest?: SetupAttestationOptions | undefined
}) =>
  Effect.gen(function* () {
    const parts = proxyUrl.exec(input.proxy)
    if (parts === null) {
      return yield* usage("Setup line proxy URL must be https://AGENT:TOKEN@HOST:PORT. Copy the setup line again from the vault page")
    }
    if (!sha256Shape.test(input.caSha256)) {
      return yield* usage("Setup line CA SHA-256 must be 64 lowercase hex digits. Copy the setup line again from the vault page")
    }
    const machine = yield* AgentMachine
    const shell = machine.env["SHELL"]
    if (input.everyShell && (shell === undefined || shell === "")) {
      return yield* usage("--every-shell adds a line to your shell's rc file, and SHELL is not set. Leave it out, or set SHELL")
    }
    const [, rawAgent = "", token = "", host = "", port = ""] = parts
    const agent = rawAgent.toLowerCase()
    yield* trustSetup(machine.home).pipe(Effect.mapError(usage))
    yield* trustEnvFile(machine.home, envFilePath(machine.home)).pipe(Effect.mapError(usage))
    const path = yield* setupEnvFile(machine.home, agent)
    const shown = (p: string) => displayPath(p, machine.home)
    const user = machine.env["USER"] ?? "NAME"
    yield* trustEnvFile(machine.home, path).pipe(Effect.mapError(usage))
    const existing = yield* readEnvFile(path)
    if (existing !== undefined && hasForwarderLine(existing)) {
      return yield* usage(
        `${shown(path)} holds a forwarder line for ${agent}. Run sudo scro setup forwarder --user ${user} instead so the machine token never lands in the env file`,
      )
    }
    const besidePath = yield* agentEnvFile(machine.home, agent)
    if (besidePath !== path) {
      yield* trustEnvFile(machine.home, besidePath).pipe(Effect.mapError(usage))
      const besideText = yield* readEnvFile(besidePath)
      if (besideText !== undefined && hasForwarderLine(besideText)) {
        return yield* usage(
          `${shown(besidePath)} holds a forwarder line for ${agent}. Run sudo scro setup forwarder --user ${user} instead so the machine token never lands in the env file`,
        )
      }
    }
    const statusPath = input.forwarderStatusPath ?? defaultForwarderPaths(process.platform).statusPath
    const forwarderStatus = yield* readForwarderStatus(statusPath)
    if (forwarderStatus !== undefined) {
      const forwardedUser = Object.entries(forwarderStatus.agents).find(([id]) => id.toLowerCase() === agent)?.[1]
      if (forwardedUser !== undefined) {
        return yield* usage(
          `${agent} is managed by the token forwarder for ${forwardedUser}. Run sudo scro setup forwarder --user ${forwardedUser} instead so the machine token never lands in the env file`,
        )
      }
    }
    const proxy = `https://${agent}:${token}@${host}:${port}`
    const pem = yield* pinnedProxyCA({ host, port: Number(port), sha256: input.caSha256 }).pipe(
      Effect.mapError((refused) => usage(`${refused.reason}. Nothing was written. Copy the setup line again from the vault page, or ask the person to check the proxy process`)),
    )
    if (input.attest !== undefined) {
      const attResult = yield* verifyLiveAttestation({
        ...input.attest,
        proxyCaSha256: input.caSha256,
      })
      if (attResult.status === "fail") {
        return yield* usage(`Attestation verification failed: ${attResult.message} Nothing was written`)
      }
      for (const warning of attResult.warnings) {
        yield* Console.error(`Warning: ${warning}`)
      }
    }
    const dir = yield* trustSetup(machine.home, true).pipe(Effect.mapError(usage))
    if (dir === undefined) return yield* usage("Could not create ~/.config/scro. Run scro setup env --connect again with the vault setup line")
    const publishedPath = yield* withEnvPublicationLock(
      dir,
      Effect.gen(function* () {
        const verifiedDir = yield* trustSetup(machine.home, true).pipe(Effect.mapError(usage))
        if (verifiedDir === undefined) {
          return yield* usage("Could not create ~/.config/scro. Run scro setup env --connect again with the vault setup line")
        }
        yield* trustEnvFile(machine.home, envFilePath(machine.home)).pipe(Effect.mapError(usage))
        const selectedPath = yield* setupEnvFile(machine.home, agent)
        yield* trustEnvFile(machine.home, selectedPath).pipe(Effect.mapError(usage))
        const lockedExisting = yield* readEnvFile(selectedPath)
        if (lockedExisting !== undefined && hasForwarderLine(lockedExisting)) {
          return yield* usage(
            `${shown(selectedPath)} holds a forwarder line for ${agent}. Run sudo scro setup forwarder --user ${user} instead so the machine token never lands in the env file`,
          )
        }
        const lockedBeside = yield* agentEnvFile(machine.home, agent)
        if (lockedBeside !== selectedPath) {
          yield* trustEnvFile(machine.home, lockedBeside).pipe(Effect.mapError(usage))
          const lockedBesideText = yield* readEnvFile(lockedBeside)
          if (lockedBesideText !== undefined && hasForwarderLine(lockedBesideText)) {
            return yield* usage(
              `${shown(lockedBeside)} holds a forwarder line for ${agent}. Run sudo scro setup forwarder --user ${user} instead so the machine token never lands in the env file`,
            )
          }
        }
        const lockedStatus = yield* readForwarderStatus(statusPath)
        if (lockedStatus !== undefined) {
          const forwardedUser = Object.entries(lockedStatus.agents).find(([id]) => id.toLowerCase() === agent)?.[1]
          if (forwardedUser !== undefined) {
            return yield* usage(
              `${agent} is managed by the token forwarder for ${forwardedUser}. Run sudo scro setup forwarder --user ${forwardedUser} instead so the machine token never lands in the env file`,
            )
          }
        }
        yield* Effect.tryPromise({
          try: () => writeAtomically(join(verifiedDir, "ca.pem"), new TextEncoder().encode(pem), 0o644, "ca"),
          catch: () => usage(`${shown(join(verifiedDir, "ca.pem"))} could not be written`),
        })
        const certs = yield* ensureCertDir(verifiedDir)
        if (certs._tag === "Failed") return yield* usage(`${shown(join(verifiedDir, "certs"))}, which SSL_CERT_DIR names, is not set up: ${certs.reason}`)
        yield* writeEnvFile(selectedPath, envFileText(`export HTTPS_PROXY=${proxy}`, caLines)).pipe(
          Effect.mapError((reason) => usage(`${shown(selectedPath)} could not be written: ${reason}`)),
        )
        return selectedPath
      }),
    ).pipe(Effect.mapError((error) => (typeof error === "string" ? usage(error) : error)))
    const written = { agent, path: publishedPath, rc: undefined, beside: publishedPath === envFilePath(machine.home) ? undefined : agent, everyShell: input.everyShell }
    if (!input.everyShell || shell === undefined || written.beside !== undefined) return written satisfies ProxySetup
    const rc = join(machine.home, `.${basename(shell)}rc`)
    const held = yield* Effect.promise(() => readFile(rc, "utf8").catch(() => ""))
    if (!held.split("\n").includes(loadEnvLine)) {
      yield* Effect.tryPromise({
        try: () => appendFile(rc, `${held === "" || held.endsWith("\n") ? "" : "\n"}${loadEnvLine}\n`),
        catch: () => usage(`${shown(rc)} could not be written`),
      })
    }
    return { ...written, rc: shown(rc) } satisfies ProxySetup
  })

/** What the line's setup prints once the env file holds the token's setup lines. */
export const setupDoneLines = (setup: ProxySetup): ReadonlyArray<string> => {
  if (setup.beside !== undefined) {
    const file = `~/.config/scro/env.${setup.beside}`
    const run = `scro run --agent ${setup.beside} --`
    return [
      `scro: wrote ${file}, since ~/.config/scro/env holds another machine token${setup.everyShell ? "; no rc file loads it" : ""}. Load it in one shell:`,
      `  . ${file}`,
      "or start one agent with it:",
      `  ${run} claude`,
      `  ${run} codex`,
      `  ${run} opencode`,
      "and an MCP server, as the command its harness starts:",
      `  ${run} scro mcp`,
    ]
  }
  return setup.rc === undefined
    ? [
        "scro: wrote ~/.config/scro/env. Load it in one shell:",
        "  . ~/.config/scro/env",
        "or start one agent with it:",
        "  scro run -- claude",
        "  scro run -- codex",
        "  scro run -- opencode",
        "and an MCP server, as the command its harness starts:",
        "  scro run -- scro mcp",
      ]
    : [`scro: wrote ~/.config/scro/env, and ${setup.rc} loads it in every new shell. Restart any agent already running.`]
}
