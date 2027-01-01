/**
 * `scro setup ssh`: an `ssh_config` of scro's own, which `~/.ssh/config`
 * includes first. It points OpenSSH at scro's SSH agent, starts that agent on
 * demand, and turns off agent forwarding and shared connections, which would
 * carry logins nobody approved.
 */
import { chmod, mkdir, readFile, realpath, rm, stat } from "node:fs/promises"
import { dirname, join } from "node:path"
import { writeAtomically } from "../intake/rewrite"
import { shellArg } from "../terminal"
import { machineSocketPath, sessionSocketVariable, sshConfigPath } from "./paths"

export interface SshSetup {
  readonly home: string
  readonly self: ReadonlyArray<string>
  readonly lifeline: boolean
}

/** The line `~/.ssh/config` starts with. */
export const sshIncludeLine = "Include ~/.config/scro/ssh_config"

const includePattern = /^\s*Include\s*=?\s*"?~\/\.config\/scro\/ssh_config"?\s*$/i

/** Escapes `%`, which OpenSSH expands, in a command it runs. */
const commandWords = (words: ReadonlyArray<string>): string => words.map(shellArg).join(" ").replaceAll("%", "%%")

const configString = (text: string): string => text.replaceAll("\\", "\\\\").replaceAll('"', '\\"')

/** scro's `ssh_config`. `self` is the command that runs this CLI. */
export const renderSshConfig = ({ home, self, lifeline }: SshSetup): string => {
  const scro = commandWords(self)
  const inSession = `test -n "$${sessionSocketVariable}"`
  return [
    "# Written by scro setup ssh. Change it with that command; scro setup ssh --remove takes it out.",
    `Match exec "${configString(inSession)}"`,
    `    IdentityAgent $${sessionSocketVariable}`,
    `Match exec "${configString(`${inSession} || exec ${scro} ssh agent --ensure`)}"`,
    `    IdentityAgent "${configString(machineSocketPath(home).replaceAll("%", "%%"))}"`,
    "Match all",
    "    ForwardAgent no",
    "    ControlMaster no",
    "    ControlPath none",
    ...(lifeline ? [`    ProxyCommand exec ${scro} ssh dial --host %h --port %p`] : []),
    "",
  ].join("\n")
}

/** What of `text`, scro's `ssh_config`, no longer does its job. */
export const sshConfigGaps = (text: string): ReadonlyArray<string> => {
  const last = text.slice(text.lastIndexOf("Match all"))
  return ["IdentityAgent", "ForwardAgent no", "ControlMaster no", "ControlPath none"].filter((line) =>
    line === "IdentityAgent" ? !/^ *IdentityAgent ".*\/ssh\/agent\.sock"$/m.test(text) : !last.split("\n").some((l) => l.trim() === line),
  )
}

/** Whether the first directive of `~/.ssh/config` includes scro's file, so nothing before it wins over it. */
export const includesFirst = (text: string): boolean => {
  const first = text.split("\n").find((line) => line.trim() !== "" && !line.trim().startsWith("#"))
  return first !== undefined && includePattern.test(first)
}

const withoutInclude = (text: string): string =>
  text
    .split("\n")
    .filter((line) => !includePattern.test(line))
    .join("\n")

const readText = (path: string): Promise<string | undefined> =>
  readFile(path, "utf8").catch((error: unknown) => {
    if (typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT") return undefined
    throw error
  })

/** Rewrites `~/.ssh/config`, at the end of any symlink, and keeps its mode. True when it changed. */
const rewriteUserConfig = async (home: string, edit: (text: string | undefined) => string | undefined): Promise<boolean> => {
  const named = join(home, ".ssh", "config")
  const text = await readText(named)
  const next = edit(text)
  if (next === undefined || next === text) return false
  const path = await realpath(named).catch(() => named)
  const mode = (await stat(path).catch(() => undefined))?.mode ?? 0o600
  await mkdir(dirname(path), { recursive: true, mode: 0o700 })
  // OpenSSH refuses a config that others may write.
  await writeAtomically(path, new TextEncoder().encode(next), mode & 0o755, "ssh")
  return true
}

/** Writes both files. True when either changed. */
export const setUpSsh = async (setup: SshSetup): Promise<boolean> => {
  const { home } = setup
  const config = sshConfigPath(home)
  const text = renderSshConfig(setup)
  const changed = (await readText(config)) !== text
  if (changed) {
    await mkdir(dirname(config), { recursive: true, mode: 0o700 })
    await writeAtomically(config, new TextEncoder().encode(text), 0o600, "ssh")
  }
  await mkdir(dirname(machineSocketPath(home)), { recursive: true, mode: 0o700 })
  await chmod(dirname(machineSocketPath(home)), 0o700)
  const included = await rewriteUserConfig(home, (current) => {
    if (current !== undefined && includesFirst(current)) return undefined
    const rest = withoutInclude(current ?? "")
    return rest === "" ? `${sshIncludeLine}\n` : `${sshIncludeLine}\n\n${rest}`
  })
  return changed || included
}

/** Takes out what `setUpSsh` wrote. The SSH agent ends once its socket is gone. */
export const removeSshSetup = async (home: string): Promise<boolean> => {
  const had = (await readText(sshConfigPath(home))) !== undefined
  const included = await rewriteUserConfig(home, (current) => (current === undefined ? undefined : withoutInclude(current).replace(/^\n/, "")))
  await rm(sshConfigPath(home), { force: true })
  await rm(dirname(machineSocketPath(home)), { recursive: true, force: true })
  return had || included
}

/** Whether this machine's SSH goes through scro's agent. */
export const sshIsSetUp = async (home: string): Promise<boolean> => (await stat(sshConfigPath(home)).catch(() => undefined))?.isFile() === true
