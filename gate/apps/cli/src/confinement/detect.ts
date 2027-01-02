/**
 * Active-confinement detection shared across CLI entry points, `ScroClient`,
 * `self-upgrade`, and `laptop/setup` without pulling in the full `run.ts`
 * command runner graph.
 */
import { constants as fsConstants } from "node:fs"
import { access, lstat, realpath } from "node:fs/promises"
import { userInfo } from "node:os"
import { isAbsolute, join } from "node:path"
import { isForwarderSessionUrl } from "../forwarder/session-client"
import { CONFINEMENT_ACTIVE_ENV, CONFINEMENT_PROFILE_ENV } from "./env-extract"
import { DARWIN_TOKENS_DIR, isWithin, WHOLE_AGENT_BRIDGE_MOUNT_DIR } from "./policy"

const envFilePath = (home: string): string => join(home, ".config", "scro", "env")

const errorCodeOf = (error: unknown): string | undefined =>
  error instanceof Error && "code" in error && typeof error.code === "string" ? error.code : undefined

const darwinPwHome = (): string | undefined => {
  if (process.platform !== "darwin") return undefined
  try {
    const home = userInfo().homedir
    return home !== "" && isAbsolute(home) ? home : undefined
  } catch {
    return undefined
  }
}

const isAccessDeniedEperm = (
  target: string,
  accessFn: (path: string, mode: number) => Promise<void> = access,
): Promise<boolean> =>
  accessFn(target, fsConstants.R_OK).then(
    () => false,
    (error: unknown) => errorCodeOf(error) === "EPERM",
  )

const isAccessDeniedEpermOrEacces = (target: string): Promise<boolean> =>
  access(target, fsConstants.R_OK).then(
    () => false,
    (error: unknown) => {
      const code = errorCodeOf(error)
      return code === "EPERM" || code === "EACCES"
    },
  )

/**
 * Kernel-backed detection for macOS whole-agent deny-default Seatbelt.
 * Checks fixed system paths first because Bun's `os.userInfo().homedir`
 * reflects `$HOME`, whereas `/private/var/run/syslog`, `/private/etc/sudoers`,
 * `/private/etc/master.passwd`, and `/Library/Application Support/scro/tokens`
 * cannot be spoofed via env vars (`OK` / `EACCES` outside or in command mode,
 * `EPERM` inside whole-agent).
 */
export const isDarwinWholeAgentSeatbeltActive = async (options?: {
  readonly platform?: string
  readonly accessFn?: (path: string, mode: number) => Promise<void>
}): Promise<boolean> => {
  const platform = options?.platform ?? process.platform
  if (platform !== "darwin") return false
  const accessFn = options?.accessFn ?? access
  const [syslogDenied, sudoersDenied, masterPasswdDenied, tokensDenied] = await Promise.all([
    isAccessDeniedEperm("/private/var/run/syslog", accessFn),
    isAccessDeniedEperm("/private/etc/sudoers", accessFn),
    isAccessDeniedEperm("/private/etc/master.passwd", accessFn),
    isAccessDeniedEperm(DARWIN_TOKENS_DIR, accessFn),
  ])
  if (syslogDenied || sudoersDenied || masterPasswdDenied || tokensDenied) return true
  const pwHome = darwinPwHome()
  if (pwHome === undefined) return false
  const [sshDenied, keychainsDenied] = await Promise.all([
    isAccessDeniedEperm(join(pwHome, ".ssh"), accessFn),
    isAccessDeniedEperm(join(pwHome, "Library", "Keychains"), accessFn),
  ])
  return sshDenied || keychainsDenied
}

/**
 * Detects whether this process is executing inside an active whole-agent
 * sandbox by checking:
 * - `SCRO_CONFINEMENT_PROFILE=whole-agent`,
 * - presence of the Linux read-only bridge Unix socket (`/run/scro-bridge/proxy.sock`),
 * - macOS kernel-backed deny-default Seatbelt probes, or
 * - macOS ephemeral `$HOME` relocation where `NODE_EXTRA_CA_CERTS` /
 *   `SSL_CERT_FILE` points to a readable `<hostHome>/.config/scro/ca*.pem`
 *   outside `machine.home` while `~/.config/scro/env` is hidden inside `machine.home`.
 */
export const detectActiveWholeAgentSession = async (
  machine: { readonly home?: string; readonly env: Readonly<Record<string, string>> },
  bridgeSocketPath = `${WHOLE_AGENT_BRIDGE_MOUNT_DIR}/proxy.sock`,
): Promise<boolean> => {
  if (machine.env[CONFINEMENT_PROFILE_ENV] === "whole-agent") return true
  const hasBridge = await lstat(bridgeSocketPath).then(
    (st) => st.isSocket(),
    () => false,
  )
  if (hasBridge) return true
  if (await isDarwinWholeAgentSeatbeltActive()) return true
  const home = machine.home ?? machine.env["HOME"]
  const scroCaSuffixes = [`/${join(".config", "scro", "ca.pem")}`, `/${join(".config", "scro", "ca-bundle.pem")}`]
  const caCandidates = [machine.env["NODE_EXTRA_CA_CERTS"], machine.env["SSL_CERT_FILE"]].filter(
    (v): v is string => v !== undefined && v !== "" && isAbsolute(v) && scroCaSuffixes.some((s) => v.endsWith(s)),
  )
  if (home !== undefined && home !== "" && caCandidates.length > 0) {
    const envHidden = await access(envFilePath(home), fsConstants.R_OK).then(
      () => false,
      (error: unknown) => {
        const code = errorCodeOf(error)
        return code === "ENOENT" || code === "EACCES" || code === "EPERM"
      },
    )
    if (envHidden) {
      const realHome = await realpath(home).catch(() => home)
      for (const candidate of caCandidates) {
        const realCa = await realpath(candidate).catch(() => undefined)
        if (realCa !== undefined && !isWithin(realCa, realHome)) {
          const caReadable = await access(realCa, fsConstants.R_OK).then(
            () => true,
            () => false,
          )
          if (caReadable) return true
        }
      }
    }
  }
  return false
}

/**
 * Detects whether this process is executing inside an active confined run.
 * OS and filesystem probes run unconditionally before inspecting `HTTPS_PROXY`
 * so unsetting proxy or marker env vars cannot bypass confinement guards:
 * - `SCRO_CONFINEMENT_ACTIVE=1`,
 * - Darwin Seatbelt probes or `EPERM`/`EACCES` on `<pwHome>/.config/scro{,/env}`,
 * - Linux bridge socket at `/run/scro-bridge/proxy.sock` (or `bridgeSocketPath`),
 * - Fallback: inherited forwarder session URL + hidden `~/.config/scro/env` +
 *   readable CA file.
 */
export const detectActiveConfinedSession = async (
  machine: {
    readonly home: string
    readonly env: Readonly<Record<string, string>>
  },
  bridgeSocketPath = `${WHOLE_AGENT_BRIDGE_MOUNT_DIR}/proxy.sock`,
  options?: {
    readonly platform?: string
    readonly accessFn?: (path: string, mode: number) => Promise<void>
  },
): Promise<boolean> => {
  if (machine.env[CONFINEMENT_ACTIVE_ENV]?.trim() === "1") return true
  const platform = options?.platform ?? process.platform
  if (platform === "darwin") {
    if (await isDarwinWholeAgentSeatbeltActive(options)) return true
    const pwHome = darwinPwHome()
    if (pwHome !== undefined) {
      const [scroEnvDenied, scroDirDenied] = await Promise.all([
        isAccessDeniedEpermOrEacces(join(pwHome, ".config", "scro", "env")),
        isAccessDeniedEpermOrEacces(join(pwHome, ".config", "scro")),
      ])
      if (scroEnvDenied || scroDirDenied) return true
    }
  }
  const hasBridge = await lstat(bridgeSocketPath).then(
    (st) => st.isSocket(),
    () => false,
  )
  if (hasBridge) return true
  const inheritedProxy = [machine.env["HTTPS_PROXY"], machine.env["https_proxy"]].find((v) => v !== undefined && v !== "")
  if (inheritedProxy === undefined || !isForwarderSessionUrl(inheritedProxy)) return false
  const envHidden = await access(envFilePath(machine.home), fsConstants.R_OK).then(
    () => false,
    (error: unknown) => {
      const code = errorCodeOf(error)
      return code === "ENOENT" || code === "EACCES" || code === "EPERM"
    },
  )
  if (!envHidden) return false
  const caCandidates = [
    join(machine.home, ".config", "scro", "ca.pem"),
    machine.env["NODE_EXTRA_CA_CERTS"],
    machine.env["SSL_CERT_FILE"],
    machine.env["REQUESTS_CA_BUNDLE"],
  ]
  for (const candidate of caCandidates) {
    if (candidate === undefined || candidate === "" || !isAbsolute(candidate)) continue
    const readable = await access(candidate, fsConstants.R_OK).then(
      () => true,
      () => false,
    )
    if (readable) return true
  }
  return false
}
