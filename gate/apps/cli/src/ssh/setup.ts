/**
 * `scro setup ssh`: an `ssh_config` of scro's own, which `~/.ssh/config`
 * includes first. It points OpenSSH at scro's SSH agent, starts that agent on
 * demand, and turns off agent forwarding and shared connections, which would
 * carry logins nobody approved.
 *
 * With `--lifeline` a second file, which `~/.ssh/config` includes last, sets
 * the `ProxyCommand` of every host that has no route of its own: OpenSSH takes
 * the first value it reads, so a host's `ProxyJump` or `ProxyCommand` stays.
 */
import { chmod, mkdir, readFile, realpath, rm, stat } from "node:fs/promises"
import { dirname, join } from "node:path"
import { writeAtomically } from "../intake/rewrite"
import { shellArg } from "../terminal"
import { machineSocketPath, sessionSocketVariable, sshConfigPath, sshLifelineConfigPath } from "./paths"

export interface SshSetup {
  readonly home: string
  readonly self: ReadonlyArray<string>
  readonly lifeline: boolean
}

/** The line `~/.ssh/config` starts with. */
export const sshIncludeLine = "Include ~/.config/scro/ssh_config"
/** The lines it ends with under `--lifeline`. `Match all` ends the host block before them, which would limit the include to that host. */
export const sshLifelineLines = ["# Keep last: scro's connection for each host above that sets no route of its own", "Match all", "Include ~/.config/scro/ssh_lifeline_config"]

const includePattern = /^\s*Include\s*=?\s*"?~\/\.config\/scro\/ssh_config"?\s*$/i
const lifelinePattern = /^\s*Include\s*=?\s*"?~\/\.config\/scro\/ssh_lifeline_config"?\s*$/i
const matchAllPattern = /^\s*Match\s+all\s*$/i

/** Escapes `%`, which OpenSSH expands, in a command it runs. */
const commandWords = (words: ReadonlyArray<string>): string => words.map(shellArg).join(" ").replaceAll("%", "%%")

const configString = (text: string): string => {
  if (/[\r\n\0]/.test(text)) {
    throw new Error("SSH config value contains a line break or NUL byte")
  }
  return text.replaceAll("\\", "\\\\").replaceAll('"', '\\"')
}

/**
 * A command as the quoted word `Match exec` takes. OpenSSH 9.6 ends that word
 * at the first `"`, escaped or not, and then refuses the whole config.
 */
const matchExec = (command: string): string => {
  if (/["\\\r\n\0]/.test(command)) {
    throw new Error("the path scro runs from has a quote, a backslash or a line break, which OpenSSH cannot read in its config. Install scro at another path")
  }
  return `Match exec "${command}"`
}

/** scro's `ssh_config`. `self` is the command that runs this CLI. */
export const renderSshConfig = ({ home, self }: Pick<SshSetup, "home" | "self">): string => {
  const scro = commandWords(self)
  const inSession = `printenv ${sessionSocketVariable} | grep -q .`
  return [
    "# Written by scro setup ssh. Change it with that command; scro setup ssh --remove takes it out.",
    matchExec(inSession),
    `    IdentityAgent $${sessionSocketVariable}`,
    matchExec(`${inSession} || exec ${scro} ssh agent --ensure`),
    `    IdentityAgent "${configString(machineSocketPath(home).replaceAll("%", "%%"))}"`,
    "Match all",
    "    ForwardAgent no",
    "    ControlMaster no",
    "    ControlPath none",
    "",
  ].join("\n")
}

/** OpenSSH puts `exec` before a `ProxyCommand` itself, and dash refuses a second one. `Match final all` runs on OpenSSH's second pass, so a host's `Match final` route above it wins. */
const lifelineMatch = (self: ReadonlyArray<string>): ReadonlyArray<string> => [
  "Match final all",
  `    ProxyCommand ${commandWords(self)} ssh dial --host %h --port %p`,
]

const renderLifelineConfig = (self: ReadonlyArray<string>): string =>
  [
    "# Written by scro setup ssh --lifeline. Change it with that command; scro setup ssh without --lifeline takes it out.",
    ...lifelineMatch(self),
    "",
  ].join("\n")

/** A path as one quoted word of a directive that expands `%`. */
const configPath = (path: string): string => `"${configString(path.replaceAll("%", "%%"))}"`

export interface SandboxSshConfig {
  /** The command that runs this CLI inside the sandbox. */
  readonly self: ReadonlyArray<string>
  readonly socketPath: string
  /** Where OpenSSH keeps the host keys it accepts in the sandbox. */
  readonly userKnownHosts: string
  /** The host keys of the SSH targets. */
  readonly targetKnownHosts: string
}

/** The SSH config of a whole-agent sandbox, where `scro ssh dial` is the only way out. */
export const renderSandboxSshConfig = ({ self, socketPath, userKnownHosts, targetKnownHosts }: SandboxSshConfig): string =>
  [
    "# Written by scro run for this whole-agent session.",
    `IdentityAgent ${configPath(socketPath)}`,
    "ForwardAgent no",
    "ControlMaster no",
    "ControlPath none",
    `UserKnownHostsFile ${configPath(userKnownHosts)}`,
    `GlobalKnownHostsFile ${configPath(targetKnownHosts)} /etc/ssh/ssh_known_hosts /etc/ssh/ssh_known_hosts2`,
    ...lifelineMatch(self),
    "",
  ].join("\n")

const matchFinalAllPattern = /^\s*Match\s+final\s+all\s*$/i
const lifelineProxyCommandPattern = /^\s*ProxyCommand\s+.+\sssh\s+dial\s+--host\s+%h\s+--port\s+%p\s*$/i

/** What of `text`, scro's `ssh_lifeline_config`, no longer does its job. */
const sshLifelineConfigGaps = (text: string): ReadonlyArray<string> => {
  const lines = directives(text)
  const matchIndex = lines.findIndex((line) => matchFinalAllPattern.test(line))
  if (matchIndex < 0) {
    const hasCommand = lines.some((line) => lifelineProxyCommandPattern.test(line))
    return hasCommand ? ["Match final all"] : ["Match final all", "ProxyCommand"]
  }
  const rest = lines.slice(matchIndex + 1)
  const nextBlock = rest.findIndex((line) => /^\s*(?:Host|Match)\s+/i.test(line))
  const block = nextBlock < 0 ? rest : rest.slice(0, nextBlock)
  return block.some((line) => lifelineProxyCommandPattern.test(line)) ? [] : ["ProxyCommand"]
}

/** What of `text`, scro's `ssh_config`, no longer does its job. */
const sshConfigGaps = (text: string): ReadonlyArray<string> => {
  const last = text.slice(text.lastIndexOf("Match all"))
  return ["IdentityAgent", "ForwardAgent no", "ControlMaster no", "ControlPath none"].filter((line) =>
    line === "IdentityAgent" ? !/^ *IdentityAgent ".*\/ssh\/agent\.sock"$/m.test(text) : !last.split("\n").some((l) => l.trim() === line),
  )
}

const directives = (text: string): ReadonlyArray<string> => text.split("\n").filter((line) => line.trim() !== "" && !line.trim().startsWith("#"))

/** Whether the first directive of `~/.ssh/config` includes scro's file, so nothing before it wins over it. */
const includesFirst = (text: string): boolean => {
  const [first] = directives(text)
  return first !== undefined && includePattern.test(first)
}

/** Whether `~/.ssh/config` ends with the lifeline's include, for every host. */
const includesLifelineLast = (text: string): boolean => {
  const [match, include] = directives(text).slice(-2)
  return match !== undefined && include !== undefined && matchAllPattern.test(match) && lifelinePattern.test(include)
}

/** `text` without scro's lines. */
const withoutScro = (text: string): string => {
  const out: Array<string> = []
  for (const line of text.split("\n")) {
    if (includePattern.test(line)) continue
    if (lifelinePattern.test(line)) {
      if (matchAllPattern.test(out.at(-1) ?? "")) out.pop()
      if (out.at(-1) === sshLifelineLines[0]) out.pop()
      continue
    }
    out.push(line)
  }
  return out.join("\n").replace(/^\n+/, "")
}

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

/** Writes `text` to a file of scro's own, or deletes it. True when it changed. */
const writeOwn = async (path: string, text: string | undefined): Promise<boolean> => {
  if ((await readText(path)) === text) return false
  if (text === undefined) {
    await rm(path, { force: true })
    return true
  }
  await mkdir(dirname(path), { recursive: true, mode: 0o700 })
  await writeAtomically(path, new TextEncoder().encode(text), 0o600, "ssh")
  return true
}

/** Writes scro's files and their includes. True when any of them changed. */
export const setUpSsh = async (setup: SshSetup): Promise<boolean> => {
  const { home, lifeline } = setup
  const rendered = renderSshConfig(setup)
  const config = await writeOwn(sshConfigPath(home), rendered)
  await mkdir(dirname(machineSocketPath(home)), { recursive: true, mode: 0o700 })
  await chmod(dirname(machineSocketPath(home)), 0o700)
  const lifelineConfig = lifeline ? await writeOwn(sshLifelineConfigPath(home), renderLifelineConfig(setup.self)) : false
  const included = await rewriteUserConfig(home, (current) => {
    const text = current ?? ""
    if (includesFirst(text) && (lifeline ? includesLifelineLast(text) : !directives(text).some((line) => lifelinePattern.test(line)))) return undefined
    const rest = withoutScro(text).replace(/\n+$/, "")
    return [sshIncludeLine, ...(rest === "" ? [] : ["", rest]), ...(lifeline ? ["", ...sshLifelineLines] : []), ""].join("\n")
  })
  // The include goes first, so no connection meets one that names a missing file.
  const dropped = lifeline ? false : await writeOwn(sshLifelineConfigPath(home), undefined)
  return config || lifelineConfig || included || dropped
}

/** Takes out what `setUpSsh` wrote. The SSH agent ends once its socket is gone. */
export const removeSshSetup = async (home: string): Promise<boolean> => {
  const included = await rewriteUserConfig(home, (current) => (current === undefined ? undefined : withoutScro(current)))
  const config = await writeOwn(sshConfigPath(home), undefined)
  const lifeline = await writeOwn(sshLifelineConfigPath(home), undefined)
  await rm(dirname(machineSocketPath(home)), { recursive: true, force: true })
  return included || config || lifeline
}

const isFile = async (path: string): Promise<boolean> => (await stat(path).catch(() => undefined))?.isFile() === true

/** Whether `scro setup ssh` ran here. Only `sshSetupState` tells whether SSH still uses what it wrote. */
export const sshIsInstalled = (home: string): Promise<boolean> => isFile(sshConfigPath(home))

export interface SshSetupState {
  /** scro's `ssh_config` exists. */
  readonly installed: boolean
  /** `--lifeline` is configured (its file or its include in `~/.ssh/config` is present). */
  readonly lifeline: boolean
  /** What keeps SSH from going through scro as set up. */
  readonly gaps: ReadonlyArray<{ readonly source: string; readonly what: string }>
}

/** What `scro ssh status` and `scro doctor` say of this machine's SSH setup. */
export const sshSetupState = async (home: string): Promise<SshSetupState> => {
  const config = await readFile(sshConfigPath(home), "utf8").catch(() => undefined)
  const lifelineText = await readFile(sshLifelineConfigPath(home), "utf8").catch(() => undefined)
  const user = await readFile(join(home, ".ssh", "config"), "utf8").catch(() => "")
  const lifelineIncluded = directives(user).some((line) => lifelinePattern.test(line))
  const lifeline = lifelineText !== undefined || lifelineIncluded
  if (config === undefined) {
    const named = lifeline || directives(user).some((line) => includePattern.test(line))
    return {
      installed: false,
      lifeline,
      gaps: named ? [{ source: "~/.config/scro/ssh_config", what: "scro's SSH config is missing, so SSH goes around scro's SSH agent" }] : [],
    }
  }
  const missing = sshConfigGaps(config)
  const lifelineMissing = lifelineText === undefined ? [] : sshLifelineConfigGaps(lifelineText)
  return {
    installed: true,
    lifeline,
    gaps: [
      ...(includesFirst(user) ? [] : [{ source: "~/.ssh/config", what: "scro's SSH config is not included first, so SSH can go around scro's SSH agent" }]),
      ...(missing.length === 0 ? [] : [{ source: "~/.config/scro/ssh_config", what: `it no longer sets ${missing.join(", ")}` }]),
      ...(lifeline && !includesLifelineLast(user)
        ? [{ source: "~/.ssh/config", what: "scro's lifeline config is not included last, so a lock or a block may leave connections open" }]
        : []),
      ...(lifelineIncluded && lifelineText === undefined
        ? [{ source: "~/.config/scro/ssh_lifeline_config", what: "scro's lifeline config is missing, so a lock or a block may leave connections open" }]
        : []),
      ...(lifelineMissing.length === 0 ? [] : [{ source: "~/.config/scro/ssh_lifeline_config", what: `it no longer sets ${lifelineMissing.join(", ")}` }]),
    ],
  }
}

/** How to close `state`'s gaps. */
export const sshSetupFix = (state: SshSetupState): string => `Run scro setup ssh${state.lifeline ? " --lifeline" : ""} again.`
