/**
 * `sudo scro setup forwarder` and `scro forwarder` (`docs/design/token-forwarder.md`
 * §4.1, §4.4, §4.5, §5): installs the dedicated OS user, root-owned CLI copy,
 * mode-0700 token store, system service (launch daemon on macOS, systemd system
 * unit on Linux), and writes the target user's env file via a dropped-privilege
 * helper running as the target OS user.
 */
import { spawn } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import { constants as fsConstants } from "node:fs"
import { chmod, chown, link, lstat, mkdir, open, readdir, readFile, rename, rm, rmdir, stat } from "node:fs/promises"
import { request as httpRequest } from "node:http"
import { connect as connectTcp } from "node:net"
import { hostname as osHostname } from "node:os"
import { dirname, join } from "node:path"
import { connect as connectTls } from "node:tls"
import { isDeepStrictEqual } from "node:util"
import { Console, Context, Effect, Layer, Option, Redacted, Result, Schema } from "effect"
import packageJson from "../../package.json" with { type: "json" }
import { VerificationError } from "../attestation/encoding"
import {
  type SetupAttestationOptions,
  parseAttestationHttpsOrigin,
  verifyLiveAttestation,
  verifyPreEnrollAttestation,
} from "../attestation/live"
import { type ConfinementMode } from "../confinement/config"
import type { Finding } from "../doctor"
import { pickFreeLoopbackPort } from "../gateway/config"
import { constantTimeEqual } from "../gateway/server"
import { type CommandResult, type ServiceCheck, systemdQuote } from "../gateway/setup"
import { AgentMachine, displayPath } from "../intake/source"
import {
  capabilityTokenAgentsOf,
  capabilityTokenPairsOf,
  capabilityTokenUrlOf,
  envFileText,
  hasCapabilityTokenLine,
  hasForwarderLine,
  isSetupLine,
  proxyUrlOf,
  readEnvFile,
  storedAgentIdShape,
} from "../keys/env-file"
import { Clipboard, KeyInput } from "../keys/key-input"
import { pinnedProxyCA } from "../keys/proxy-ca"
import { type MachineTokenStatus, machineTokenStatus } from "../proxy-refusal"
import { caLines, parseSetupLine, proxyUrl as setupProxyUrlPattern } from "../keys/setup-proxy"
import { keyPaths, SetupLinesReply } from "../keys/wire"
import { UsageError } from "../operations"
import { envFilePath, selfArgv } from "../run"
import { asLaunchdJob, emptiedLogOf, failedStartOf, logListening, logShowsServing, logSize, readLogTail, type StartWait, waitForStartLine } from "../service-log"
import { notifySystemd, outputOf, runOrFail, startSystemdUnit, stopSystemdUnits, unloadLaunchdJob } from "../service-manager"
import {
  canBindIPv6Loopback,
  isLoopbackPortFree,
  launchdSocketName,
  loopbackPortAnswers,
  resolveActivatedFds,
  socketActivatedEnv,
} from "../socket-activation"
import { terminalQr } from "../terminal-qr"
import {
  acquireDirLock,
  acquireSystemLock,
  defaultLaptopPaths,
  hasLaptopServicesInstalled,
  type LaptopPaths,
} from "../system-services"
import {
  computeForwarderCanaryTag,
  forwarderCanaryDir,
  forwarderCanaryFilePath,
  forwarderCanaryKeyPath,
  type ForwarderCanaryEntry,
  type ForwarderCanaryFile,
  loadForwarderCanaries,
  loadOrCreateLocalCanaryKey,
  newForwarderDecoySecret,
  renderLureFileContents,
} from "./canaries"
import { pickInactiveCanaryPaths } from "./canary-paths"
import { sendForwarderCanaryRequest } from "./canary-report"
import { type EnrollFetch, keyTierDisplayName, makeProxyEnrollFetch, openMachineOffer, waitForMachineOffer } from "./enroll"
import { createMachineKey, type KeyTier, loadMachineSigner, type StoredKeyFile, tokenIdFromCapabilityToken } from "./keys"
import { startForwarderServer } from "./server"
import {
  agentRecordPath,
  type AgentTokenRecord,
  checkProtectedStoreDir,
  checkRootOwnedAncestors,
  checkRootOwnedPath,
  checkSourceBinarySafe,
  defaultForwarderPaths,
  defaultLeasePoolEnd,
  defaultLeasePoolStart,
  type FileOwner,
  formatForwarderUrl,
  forwarderConfigPath,
  type ForwarderPaths,
  hashForwarderSecret,
  type LeasePool,
  listAgentRecords,
  listAgentRecordsStrict,
  listPrivateAgentRecords,
  newForwarderSecret,
  osUserShape,
  parseLeasePoolRange,
  type PrivateAgentRecordEntry,
  readAgentRecord,
  readForwarderConfig,
  readForwarderStatus,
  writeJsonAtomically,
  writeTextAtomically,
} from "./store"
import {
  runUserHomeHelperProcess,
  type UserHomeFailure,
  type UserHomeRequest,
  type UserHomeSuccess,
} from "./user-home"

export const sha256HexShape = /^[0-9a-f]{64}$/
const safeSystemEnv: Readonly<Record<string, string>> = {
  PATH: "/usr/sbin:/usr/bin:/sbin:/bin",
  LC_ALL: "C",
  LANG: "C",
}

export const rootEquivalentGroups: ReadonlySet<string> = new Set(["docker", "lxd", "incus", "libvirt", "disk"])
const nologinShells: ReadonlySet<string> = new Set(["/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/false", "/bin/false"])

export interface OsUserInfo {
  readonly name: string
  readonly group: string
  readonly uid: number
  readonly gid: number
  readonly gids?: ReadonlyArray<number>
  readonly groups?: ReadonlyArray<string>
  readonly shell?: string
  readonly home: string
}

/**
 * Verifies an existing forwarder OS user (`_scro` on macOS, `scro` on Linux) is
 * actually a non-login system account (never a normal human/agent login user).
 */
export const validateExistingForwarderUser = (
  user: OsUserInfo,
  platform: string,
  linuxUidMin = 1000,
): string | undefined => {
  const limit = platform === "darwin" ? 500 : linuxUidMin
  if (user.uid <= 0 || user.uid >= limit) {
    return `existing account ${user.name} has uid ${user.uid} (expected system uid below ${limit}); refusing to adopt a non-system account for the token forwarder`
  }
  if (user.shell === undefined || !nologinShells.has(user.shell)) {
    return `existing account ${user.name} has login shell ${user.shell ?? "(none)"} (expected a nologin shell such as /usr/sbin/nologin or /usr/bin/false); refusing to adopt it for the token forwarder`
  }
  return undefined
}

/** Reads `UID_MIN` from `/etc/login.defs` on Linux, defaulting to `1000`. */
export const readLinuxUidMin = (): Effect.Effect<number> =>
  Effect.promise(async () => {
    const raw = await readFile("/etc/login.defs", "utf8").catch(() => undefined)
    if (raw === undefined) return 1000
    const match = /^\s*UID_MIN\s+(\d+)\b/m.exec(raw)
    const parsed = match?.[1] !== undefined ? Number(match[1]) : 1000
    return Number.isInteger(parsed) && parsed > 0 ? parsed : 1000
  })

export type SudoRights = "none" | "password" | "nopasswd" | "unknown"

/**
 * Parses `sudo -l -U <user>` output (`docs/design/token-forwarder.md` §5):
 * refuses any `NOPASSWD:` rule or `Defaults !authenticate`, warns when the user
 * has password-protected sudo rules, returns `"none"` only on an explicit denial,
 * and returns `"unknown"` (fail closed) on errors or unexpected output.
 */
export const parseSudoRights = (result: CommandResult): SudoRights => {
  const combined = `${result.stdout}\n${result.stderr}`
  if (/\bNOPASSWD\s*:/i.test(combined) || /!authenticate\b/i.test(combined)) return "nopasswd"
  if (/is not allowed to run sudo/i.test(combined)) return "none"
  if (result.code === 0 && /may run the following commands/i.test(combined)) return "password"
  return "unknown"
}

/** What the machine says of `--user NAME` that decides how much the token forwarder keeps from NAME's agents (`docs/design/token-forwarder.md` §5). */
export interface ForwarderIsolation {
  readonly sudo: SudoRights
  /** The group that makes NAME an administrator, if one does. */
  readonly adminGroup: string | undefined
  /** NAME is the person's own login: the console user, the user who ran sudo, or the owner of a graphical session. */
  readonly ownLogin: boolean
  /** macOS's sudo takes Touch ID in place of the password. */
  readonly touchIdSudo: boolean
}

/** The groups whose members are administrators: sudo, or a dialog of macOS or polkit, makes them root for their password. */
const adminGroups = (platform: string): ReadonlyArray<string> => (platform === "darwin" ? ["admin"] : ["sudo", "wheel"])

/** Whether a PAM config of sudo has an active `pam_tid.so` line. */
export const hasTouchIdSudo = (pam: string): boolean => pam.split("\n").some((line) => /^\s*auth\s.*\bpam_tid\.so\b/.test(line.replace(/#.*/, "")))

/** One sentence that says why the token forwarder protects little for NAME, or `undefined` when it does protect NAME's agents' token. */
export const weakIsolationWarning = (user: string, found: ForwarderIsolation): string | undefined => {
  const isAdmin = found.sudo === "password" || found.adminGroup !== undefined
  if (!isAdmin && !found.ownLogin) return undefined
  const reasons = [
    ...(found.ownLogin ? ["is your own login user"] : []),
    ...(found.sudo === "password"
      ? [`has sudo with a password${found.touchIdSudo ? " or Touch ID" : ""}`]
      : found.adminGroup === undefined
        ? []
        : [`is an administrator (group ${found.adminGroup})`]),
  ]
  const risk = isAdmin
    ? `one prompt you approve lets an agent running as ${user} read the token store`
    : `an agent running as ${user} shares your login session and can act as you there`
  return `the token forwarder protects little here: ${user} ${reasons.join(" and ")}, so ${risk}.`
}

/** The steps to an OS user of the agents' own, for whom the token forwarder does protect the token. */
export const separateUserSteps = (platform: string, enroll: boolean): string =>
  [
    "To protect the token, run your agents as an OS user of their own, with no sudo and in no administrator or root-equivalent group:",
    platform === "darwin"
      ? "  sudo sysadminctl -addUser agents -password -"
      : "  sudo useradd --create-home --shell /bin/bash agents",
    `  sudo scro setup forwarder ${enroll ? "--enroll --user agents --vault URL" : "--user agents"}`,
    "Then start the agents as that user.",
  ].join("\n")

export const xmlEscape = (text: string): string =>
  text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&apos;")

/** The `admin` group of macOS. */
export const darwinAdminGid = 80

/** Renders the macOS LaunchDaemon plist (`/Library/LaunchDaemons/dev.scro.forwarder.plist`) with launchd socket activation. */
export const renderForwarderLaunchDaemon = (input: {
  readonly user: string
  readonly group: string
  readonly binaryPath: string
  readonly port: number
  readonly ipv6?: boolean
  readonly logPath?: string
}): string => {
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
    "  <string>dev.scro.forwarder</string>",
    "  <key>UserName</key>",
    `  <string>${xmlEscape(input.user)}</string>`,
    "  <key>GroupName</key>",
    `  <string>${xmlEscape(input.group)}</string>`,
    "  <key>ProgramArguments</key>",
    "  <array>",
    `    <string>${xmlEscape(input.binaryPath)}</string>`,
    "    <string>forwarder</string>",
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
    "  <key>SoftResourceLimits</key>",
    "  <dict>",
    "    <key>Core</key>",
    "    <integer>0</integer>",
    "    <key>NumberOfFiles</key>",
    "    <integer>4096</integer>",
    "  </dict>",
    "  <key>HardResourceLimits</key>",
    "  <dict>",
    "    <key>Core</key>",
    "    <integer>0</integer>",
    "    <key>NumberOfFiles</key>",
    "    <integer>8192</integer>",
    "  </dict>",
    ...(input.logPath !== undefined ? ["  <key>StandardErrorPath</key>", `  <string>${xmlEscape(input.logPath)}</string>`] : []),
    "</dict>",
    "</plist>",
    "",
  ].join("\n")
}

/** Renders the Linux systemd socket unit (`/etc/systemd/system/scro-forwarder.socket`). */
export const renderForwarderSystemdSocket = (input: { readonly port: number; readonly ipv6?: boolean }): string =>
  [
    "[Unit]",
    "Description=scro token forwarder socket",
    "Before=systemd-user-sessions.service",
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

/** Renders the Linux systemd system unit (`/etc/systemd/system/scro-forwarder.service`). */
export const renderForwarderSystemdUnit = (input: {
  readonly user: string
  readonly group: string
  readonly binaryPath: string
  readonly storeDir: string
  /** Add `SupplementaryGroups=tss` and `DeviceAllow=/dev/tpmrm0 rw` only when the host has both `/dev/tpmrm0` and group `tss`. */
  readonly tpm2?: boolean
}): string =>
  [
    "[Unit]",
    "Description=scro token forwarder",
    "Requires=scro-forwarder.socket",
    "After=network.target scro-forwarder.socket",
    "Before=systemd-user-sessions.service",
    "",
    "[Service]",
    "Type=notify",
    "NotifyAccess=all",
    `User=${input.user}`,
    `Group=${input.group}`,
    ...(input.tpm2 === true ? ["SupplementaryGroups=tss", "DeviceAllow=/dev/tpmrm0 rw"] : []),
    `Environment=${socketActivatedEnv}=1`,
    `ExecStart=${systemdQuote(input.binaryPath)} forwarder`,
    "Restart=always",
    "RestartSec=2",
    "SuccessExitStatus=130 143",
    "LimitCORE=0",
    "UMask=0077",
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    `ReadOnlyPaths=${systemdQuote(input.storeDir)}`,
    "ProtectHome=yes",
    "PrivateTmp=yes",
    "CapabilityBoundingSet=",
    "AmbientCapabilities=",
    "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
    "",
    "[Install]",
    "WantedBy=multi-user.target",
    "",
  ].join("\n")

/** Runs a system command with sanitized `PATH` and `LC_ALL=C` and a 15 s timeout. */
export const runCommand = (argv: ReadonlyArray<string>): Effect.Effect<CommandResult> =>
  Effect.callback<CommandResult>((resume) => {
    const [cmd, ...args] = argv
    if (cmd === undefined) return resume(Effect.succeed({ code: 127, stdout: "", stderr: "empty command" }))
    const child = spawn(cmd, args, {
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 15_000,
      env: safeSystemEnv,
    })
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
  })

/** Parses `id -G <name>` output into all numeric GIDs (primary + supplementary); `undefined` when it lists none. */
const lookupSupplementaryGids = (name: string, primaryGid: number): Effect.Effect<ReadonlyArray<number> | undefined> =>
  Effect.map(runCommand(["id", "-G", name]), (res) => {
    const parsed = res.stdout
      .trim()
      .split(/\s+/)
      .filter((s) => /^\d+$/.test(s))
      .map((s) => Number(s))
      .filter((n) => Number.isInteger(n) && n >= 0)
    if (parsed.length === 0) return undefined
    return parsed.includes(primaryGid) ? parsed : [primaryGid, ...parsed]
  })

/**
 * All group names (primary + supplementary) in `id -Gn <name>` output; `undefined` when it lists none. On Linux `id`
 * exits 1 when one of the groups has no name, and still lists the rest: the exit code never hides `docker`.
 */
export const groupNamesOf = (res: CommandResult, primaryGroup: string): ReadonlyArray<string> | undefined => {
  const parsed = res.stdout.trim().split(/\s+/).filter((s) => s !== "")
  if (parsed.length === 0) return undefined
  return parsed.includes(primaryGroup) ? parsed : [primaryGroup, ...parsed]
}

const lookupGroupNames = (name: string, primaryGroup: string): Effect.Effect<ReadonlyArray<string> | undefined> =>
  Effect.map(runCommand(["id", "-Gn", name]), (res) => groupNamesOf(res, primaryGroup))

/** Looks up an OS user on macOS (`dscl` + `id`) or Linux (`getent passwd` + `getent group` + `id -G/-Gn`). */
export const lookupSystemUser = (platform: string, name: string): Effect.Effect<OsUserInfo | undefined> =>
  Effect.gen(function* () {
    if (platform === "linux") {
      const res = yield* runCommand(["getent", "passwd", name])
      if (res.code !== 0) return undefined
      const parts = res.stdout.trim().split(":")
      const uid = Number(parts[2])
      const gid = Number(parts[3])
      const home = parts[5] ?? ""
      const shell = parts[6]?.trim() ?? ""
      if (!Number.isInteger(uid) || !Number.isInteger(gid) || home === "") return undefined
      const grpRes = yield* runCommand(["getent", "group", String(gid)])
      const groupName = grpRes.code === 0 ? (grpRes.stdout.trim().split(":")[0] ?? "").trim() : ""
      const group = groupName === "" ? name : groupName
      const gids = yield* lookupSupplementaryGids(name, gid)
      const groups = yield* lookupGroupNames(name, group)
      if (gids === undefined || groups === undefined) return undefined
      return { name, group, uid, gid, gids, groups, ...(shell !== "" ? { shell } : {}), home }
    }
    if (platform === "darwin") {
      const uidRes = yield* runCommand(["id", "-u", name])
      const gidRes = yield* runCommand(["id", "-g", name])
      const grpRes = yield* runCommand(["id", "-gn", name])
      if (uidRes.code !== 0 || gidRes.code !== 0 || grpRes.code !== 0) return undefined
      const uid = Number(uidRes.stdout.trim())
      const gid = Number(gidRes.stdout.trim())
      const group = grpRes.stdout.trim()
      if (!Number.isInteger(uid) || !Number.isInteger(gid) || group === "") return undefined
      const dirRes = yield* runCommand(["dscl", ".", "-read", `/Users/${name}`, "NFSHomeDirectory"])
      if (dirRes.code !== 0) return undefined
      const homeMatch = /NFSHomeDirectory:\s*(.+)/.exec(dirRes.stdout)
      const home = homeMatch?.[1]?.trim() ?? ""
      if (home === "") return undefined
      const shellRes = yield* runCommand(["dscl", ".", "-read", `/Users/${name}`, "UserShell"])
      const shellMatch = shellRes.code === 0 ? /UserShell:\s*(.+)/.exec(shellRes.stdout) : null
      const shell = shellMatch?.[1]?.trim() ?? ""
      const gids = yield* lookupSupplementaryGids(name, gid)
      const groups = yield* lookupGroupNames(name, group)
      if (gids === undefined || groups === undefined) return undefined
      return { name, group, uid, gid, gids, groups, ...(shell !== "" ? { shell } : {}), home }
    }
    return undefined
  })

/**
 * Fetches `GET /v1/setup-lines` on `scro.agent` through the local token forwarder
 * (`http://AGENT:SECRET@localhost:PORT`) using TLS pinned to `caPem`.
 */
export const fetchSetupLinesViaForwarder = (input: {
  readonly port: number
  readonly agent: string
  readonly secret: string
  readonly caPem: string
}): Effect.Effect<ReadonlyArray<string> | undefined> =>
  Effect.promise(
    () =>
      new Promise<ReadonlyArray<string> | undefined>((resolve) => {
        const tcp = connectTcp({ host: "127.0.0.1", port: input.port })
        let settled = false
        const done = (lines: ReadonlyArray<string> | undefined) => {
          if (settled) return
          settled = true
          tcp.destroy()
          resolve(lines)
        }
        const timer = setTimeout(() => done(undefined), 10_000)
        const finish = (lines: ReadonlyArray<string> | undefined) => {
          clearTimeout(timer)
          done(lines)
        }
        tcp.once("error", () => finish(undefined))
        tcp.once("connect", () => {
          const auth = Buffer.from(`${input.agent}:${input.secret}`, "utf8").toString("base64")
          tcp.write(`CONNECT scro.agent:443 HTTP/1.1\r\nHost: scro.agent:443\r\nProxy-Authorization: Basic ${auth}\r\n\r\n`)
        })
        const headChunks: Array<Buffer> = []
        let headBytes = 0
        let tailBytes: Buffer = Buffer.alloc(0)
        const onConnectData = (chunk: Buffer) => {
          headChunks.push(chunk)
          headBytes += chunk.length
          const probe = tailBytes.length > 0 ? Buffer.concat([tailBytes, chunk]) : chunk
          if (!probe.includes("\r\n\r\n")) {
            tailBytes = probe.length > 3 ? probe.subarray(probe.length - 3) : probe
            if (headBytes > 8192) finish(undefined)
            return
          }
          const headBuf = headChunks.length === 1 ? (headChunks[0] ?? Buffer.alloc(0)) : Buffer.concat(headChunks)
          const end = headBuf.indexOf("\r\n\r\n")
          if (end < 0) {
            finish(undefined)
            return
          }
          tcp.pause()
          tcp.removeListener("data", onConnectData)
          const statusLine = headBuf.subarray(0, end).toString("latin1").split("\r\n")[0] ?? ""
          if (!/^HTTP\/1\.[01] 200(?: |$)/.test(statusLine)) {
            finish(undefined)
            return
          }
          const rest = headBuf.subarray(end + 4)
          if (rest.length > 0) tcp.unshift(rest)
          const tls = connectTls({
            socket: tcp,
            servername: "scro.agent",
            ca: [input.caPem],
            rejectUnauthorized: true,
            ALPNProtocols: ["http/1.1"],
          })
          tls.once("error", () => finish(undefined))
          tls.once("secureConnect", () => {
            const req = httpRequest(
              {
                method: "GET",
                path: keyPaths.setupLines,
                headers: {
                  host: "scro.agent",
                  accept: "application/json",
                  "user-agent": `scro-cli/${packageJson.version}`,
                  "x-scro-no-proxy-hosts": "1",
                  connection: "close",
                },
                createConnection: () => tls,
              },
              (res) => {
                const chunks: Array<Buffer> = []
                res.on("data", (c: Buffer) => chunks.push(c))
                res.on("end", () => {
                  if (res.statusCode !== 200) {
                    finish(undefined)
                    return
                  }
                  const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(SetupLinesReply))(
                    Buffer.concat(chunks).toString("utf8"),
                  )
                  if (Option.isNone(decoded) || decoded.value.lines.some((l) => !isSetupLine(l))) {
                    finish(undefined)
                    return
                  }
                  finish(decoded.value.lines)
                })
                res.on("error", () => finish(undefined))
              },
            )
            req.on("error", () => finish(undefined))
            req.end()
          })
        }
        tcp.on("data", onConnectData)
      }),
  )

/**
 * Ensures `dirPath` exists as a root-owned traversable (`0755`) directory (immune
 * to `umask 0077`): checks root-owned ancestors before `mkdir`, fixes permissions
 * on newly created directories (or a `0700` leaf) without mutating pre-existing
 * system directories, and verifies the full chain.
 */
export const ensureRootDirSafely = async (dirPath: string): Promise<void> => {
  const ancestorErr = await checkRootOwnedAncestors(dirPath)
  if (ancestorErr !== undefined) throw new Error(ancestorErr)
  const missing: Array<string> = []
  let cursor = dirPath
  while (true) {
    try {
      await lstat(cursor)
      break
    } catch {
      missing.push(cursor)
      const parent = dirname(cursor)
      if (parent === cursor) break
      cursor = parent
    }
  }
  if (missing.length > 0) {
    await mkdir(dirPath, { recursive: true, mode: 0o755 })
    for (const created of missing.toReversed()) {
      await chown(created, 0, 0)
      await chmod(created, 0o755)
    }
  } else {
    const info = await lstat(dirPath)
    if (!info.isSymbolicLink() && info.isDirectory() && (info.mode & 0o055) !== 0o055) {
      await chmod(dirPath, 0o755)
    }
  }
  const dirErr = await checkRootOwnedPath(dirPath, undefined, { requireRegularFile: false })
  if (dirErr !== undefined) throw new Error(dirErr)
}

/**
 * Safely copies `src` to `dest`: verifies root-owned `0755` destination directory
 * (immune to `umask 0077`), opens `src` with `O_RDONLY | O_NONBLOCK`, re-verifies
 * the opened fd's ownership/mode against `targetUser` (including supplementary GIDs),
 * skips replacing when `dest` already exists with identical bytes and valid root
 * ownership (returning `false`), or writes via an `O_EXCL` temp file + `fchown`/
 * `fchmod` before `rename` (returning `true`).
 */
export const copyBinarySafely = async (src: string, dest: string, targetUser: OsUserInfo): Promise<boolean> => {
  await ensureRootDirSafely(dirname(dest))

  const targetGids = new Set<number>([targetUser.gid, ...(targetUser.gids ?? [])])
  const srcHandle = await open(src, fsConstants.O_RDONLY | fsConstants.O_NONBLOCK)
  let bytes: Buffer
  try {
    const srcStat = await srcHandle.stat()
    if (!srcStat.isFile()) throw new Error(`${src} is not a regular file`)
    if (srcStat.uid === targetUser.uid) {
      throw new Error(`${src} is owned by uid ${targetUser.uid} (the agents' user)`)
    }
    if ((srcStat.mode & 0o002) !== 0) {
      throw new Error(`${src} is world-writable (mode ${(srcStat.mode & 0o777).toString(8)})`)
    }
    if ((srcStat.mode & 0o020) !== 0 && targetGids.has(srcStat.gid)) {
      throw new Error(`${src} is writable by group ${srcStat.gid} (a group of the agents' user)`)
    }
    bytes = await srcHandle.readFile()
  } finally {
    await srcHandle.close()
  }

  // If dest already exists, passes root ownership, and has identical bytes, leave it alone so setup needs no restart.
  const destRootErr = await checkRootOwnedPath(dest)
  if (destRootErr === undefined) {
    const existingBytes = await readFile(dest).catch(() => undefined)
    if (existingBytes !== undefined) {
      const srcHash = createHash("sha256").update(bytes).digest("hex")
      const dstHash = createHash("sha256").update(existingBytes).digest("hex")
      if (srcHash === dstHash) return false
    }
  }

  const temp = `${dest}.new.${randomBytes(6).toString("hex")}`
  const dstHandle = await open(temp, "wx", 0o700)
  try {
    await dstHandle.writeFile(bytes)
    await dstHandle.chown(0, 0)
    await dstHandle.chmod(0o755)
    await dstHandle.sync()
  } catch (error) {
    await dstHandle.close().catch(() => undefined)
    await rm(temp, { force: true }).catch(() => undefined)
    throw error
  }
  await dstHandle.close()
  try {
    await rename(temp, dest)
  } catch (error) {
    await rm(temp, { force: true }).catch(() => undefined)
    throw error
  }
  return true
}

/**
 * Whether `user` is the person's own login: the user who ran sudo, macOS's
 * console user, or the owner of a graphical session on Linux.
 */
const isOwnLogin = (user: string) =>
  Effect.gen(function* () {
    const sys = yield* ForwarderSystem
    if (sys.sudoUser() === user) return true
    if (sys.platform === "darwin") {
      const owner = yield* sys.run(["stat", "-f", "%Su", "/dev/console"])
      return owner.code === 0 && owner.stdout.trim() === user
    }
    const display = yield* sys.run(["loginctl", "show-user", user, "--property=Display", "--value"])
    const session = display.stdout.trim()
    if (display.code !== 0 || !/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(session)) return false
    const type = yield* sys.run(["loginctl", "show-session", session, "--property=Type", "--value"])
    return type.code === 0 && ["x11", "wayland", "mir"].includes(type.stdout.trim())
  })

/** Whether macOS's sudo takes Touch ID: `sudo_local` holds the local changes to `sudo`. */
const readTouchIdSudo = Effect.gen(function* () {
  const sys = yield* ForwarderSystem
  if (sys.platform !== "darwin") return false
  for (const path of ["/etc/pam.d/sudo_local", "/etc/pam.d/sudo"]) {
    const pam = yield* sys.readSystemFile(path)
    if (pam !== undefined && hasTouchIdSudo(pam)) return true
  }
  return false
})

/** What to say of a direct machine token that the env file held before setup, by whether it still works. */
const oldTokenWarning = (shownEnv: string, agent: string, state: MachineTokenStatus): string | undefined => {
  if (state === "inactive") return undefined
  const held = `${shownEnv} previously held a direct machine token for ${agent}`
  return state === "active"
    ? `${held}, which is still active. Once forwarding works, revoke that old token on the vault page so agents that read it can no longer use it.`
    : `${held}. scro could not check whether it is still active. If you chose Revoke it with the same tap on the vault page, it is already revoked. If you chose Keep it, check that forwarding works, then revoke that old token on the vault page.`
}

/** Injectable host operations for `scro setup forwarder`, `scro forwarder`, and `scro doctor`. */
export class ForwarderSystem extends Context.Service<
  ForwarderSystem,
  {
    readonly platform: string
    readonly paths: ForwarderPaths
    readonly laptopPaths?: LaptopPaths | undefined
    readonly uid: () => number
    readonly execPath: () => string
    readonly isCompiledBinary: () => boolean
    readonly run: (argv: ReadonlyArray<string>) => Effect.Effect<CommandResult>
    readonly lookupUser: (name: string) => Effect.Effect<OsUserInfo | undefined>
    readonly checkRootPath: (path: string) => Effect.Effect<string | undefined>
    readonly checkProtectedStore: (forwarderUser: OsUserInfo) => Effect.Effect<string | undefined>
    readonly listPrivateRecords: (forwarderUser: OsUserInfo) => Effect.Effect<ReadonlyArray<PrivateAgentRecordEntry>, string>
    readonly checkSourceBinary: (srcPath: string, targetUser: OsUserInfo) => Effect.Effect<string | undefined>
    readonly ensureRootDir: (dirPath: string) => Effect.Effect<void, string>
    /** Copies `src` to `dest`; returns `true` if `dest` was written/updated, `false` if already identical. */
    readonly copyBinary: (src: string, dest: string, targetUser: OsUserInfo) => Effect.Effect<boolean, string>
    readonly writeStoreJson: (path: string, value: unknown, mode: number, owner: FileOwner) => Effect.Effect<void, string>
    readonly writeRootFile: (path: string, content: string, mode: number) => Effect.Effect<void, string>
    /** Runs `req` as `user` with the helper in `helperPath`, by default the installed binary. */
    readonly runUserHome: (
      user: OsUserInfo,
      req: UserHomeRequest,
      helperPath?: string,
    ) => Effect.Effect<UserHomeSuccess, UserHomeFailure>
    readonly chown: (path: string, uid: number, gid: number) => Effect.Effect<void, string>
    readonly chmod: (path: string, mode: number) => Effect.Effect<void, string>
    /** Whether the service manager currently reports the forwarder service as running. */
    readonly isServiceRunning: () => Effect.Effect<boolean>
    /**
     * Waits for the forwarder's start. On macOS, after a restart (`logOffset`, the log's size before it), its log
     * tells; elsewhere, and on macOS without a restart, an answer on its port does.
     */
    readonly waitForStart: (port: number, timeoutMillis: number, logOffset: number | undefined) => Effect.Effect<StartWait>
    readonly fetchSetupLines: (input: {
      readonly port: number
      readonly agent: string
      readonly secret: string
      readonly caPem: string
    }) => Effect.Effect<ReadonlyArray<string> | undefined>
    readonly enrollFetch?: EnrollFetch | undefined
    /** The user who ran sudo (`SUDO_USER`). */
    readonly sudoUser: () => string | undefined
    /** A system config file's text, or `undefined` when it cannot be read. */
    readonly readSystemFile: (path: string) => Effect.Effect<string | undefined>
    /** Whether the machine token in `proxyUrl` still works, asked of its proxy listener under the proxy CA `caPem`. */
    readonly tokenStatus: (proxyUrl: URL, caPem: string) => Effect.Effect<MachineTokenStatus>
  }
>()("@scro/cli/forwarder/ForwarderSystem") {
  static readonly layer = Layer.sync(ForwarderSystem, () => {
    const platform = process.platform
    const paths = defaultForwarderPaths(platform)
    const laptopPaths = defaultLaptopPaths(platform)
    return ForwarderSystem.of({
      platform,
      paths,
      laptopPaths,
      uid: () => (typeof process.getuid === "function" ? process.getuid() : -1),
      execPath: () => process.execPath,
      isCompiledBinary: () => selfArgv(process.execPath, process.argv).length === 1,
      run: runCommand,
      lookupUser: (name) => lookupSystemUser(platform, name),
      checkRootPath: (path) => Effect.promise(() => checkRootOwnedPath(path)),
      checkProtectedStore: (forwarderUser) =>
        Effect.promise(() => checkProtectedStoreDir(paths.storeDir, { uid: forwarderUser.uid, gid: forwarderUser.gid })),
      listPrivateRecords: (forwarderUser) =>
        listPrivateAgentRecords(paths.storeDir, { uid: forwarderUser.uid, gid: forwarderUser.gid }),
      checkSourceBinary: (srcPath, targetUser) =>
        Effect.promise(() =>
          checkSourceBinarySafe(srcPath, {
            uid: targetUser.uid,
            gid: targetUser.gid,
            ...(targetUser.gids !== undefined ? { gids: targetUser.gids } : {}),
          }),
        ),
      ensureRootDir: (dirPath) =>
        Effect.tryPromise({
          try: () => ensureRootDirSafely(dirPath),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      copyBinary: (src, dest, targetUser) =>
        Effect.tryPromise({
          try: () => copyBinarySafely(src, dest, targetUser),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      writeStoreJson: (path, value, mode, owner) => writeJsonAtomically(path, value, mode, owner),
      writeRootFile: (path, content, mode) => writeTextAtomically(path, content, mode, { uid: 0, gid: 0 }),
      runUserHome: (user, req, helperPath = paths.binaryPath) => runUserHomeHelperProcess(helperPath, user, req),
      chown: (path, uid, gid) =>
        Effect.tryPromise({
          try: () => chown(path, uid, gid),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      chmod: (path, mode) =>
        Effect.tryPromise({
          try: () => chmod(path, mode),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      isServiceRunning: () =>
        platform === "darwin"
          ? Effect.map(runCommand(["launchctl", "print", "system/dev.scro.forwarder"]), (res) => res.code === 0 && /state = running/i.test(res.stdout))
          : Effect.map(runCommand(["systemctl", "is-active", "--quiet", "scro-forwarder.service"]), (res) => res.code === 0),
      waitForStart: (port, timeoutMillis, logOffset) =>
        Effect.promise(() =>
          platform === "darwin" && paths.logPath !== undefined && logOffset !== undefined
            ? waitForStartLine(paths.logPath, logOffset, "forwarder", timeoutMillis)
            : loopbackPortAnswers(port, timeoutMillis).then((started) => ({ started })),
        ),
      fetchSetupLines: fetchSetupLinesViaForwarder,
      sudoUser: () => process.env["SUDO_USER"],
      readSystemFile: (path) => Effect.promise(() => readFile(path, "utf8").catch(() => undefined)),
      tokenStatus: machineTokenStatus,
    })
  })
}

/** Parses `dscl . -list /Users UniqueID` output and picks the first free macOS role-account UID in `450..499`. */
export const pickFreeDarwinRoleUid = (dsclOutput: string): number | undefined => {
  const used = new Set<number>()
  for (const line of dsclOutput.split("\n")) {
    const match = /\s(\d+)\s*$/.exec(line.trim())
    if (match?.[1] !== undefined) used.add(Number(match[1]))
  }
  for (let uid = 450; uid <= 499; uid++) {
    if (!used.has(uid)) return uid
  }
  return undefined
}

export interface SystemUserOps {
  readonly platform: string
  readonly user: string
  readonly run: (argv: ReadonlyArray<string>) => Effect.Effect<CommandResult>
  readonly lookupUser: (name: string) => Effect.Effect<OsUserInfo | undefined>
}

export const ensureSystemUser = (sys: SystemUserOps) =>
  Effect.gen(function* () {
    const existing = yield* sys.lookupUser(sys.user)
    if (existing !== undefined) {
      const uidMin = sys.platform === "linux" ? yield* readLinuxUidMin() : 500
      const err = validateExistingForwarderUser(existing, sys.platform, uidMin)
      if (err !== undefined) {
        return yield* new UsageError({ message: `refused: ${err}` })
      }
      return existing
    }
    if (sys.platform === "darwin") {
      const uidList = yield* sys.run(["dscl", ".", "-list", "/Users", "UniqueID"])
      if (uidList.code !== 0) {
        return yield* new UsageError({
          message: `could not list macOS user UIDs via dscl: ${uidList.stderr.trim() || uidList.stdout.trim() || "unknown error"}`,
        })
      }
      const roleUid = pickFreeDarwinRoleUid(uidList.stdout)
      if (roleUid === undefined) {
        return yield* new UsageError({
          message: `no free macOS role-account UID available in 450..499 for ${sys.user}`,
        })
      }
      const created = yield* sys.run([
        "sysadminctl",
        "-addUser",
        sys.user,
        "-UID",
        String(roleUid),
        "-shell",
        "/usr/bin/false",
        "-home",
        "/var/empty",
        "-roleAccount",
      ])
      if (created.code !== 0) {
        return yield* new UsageError({
          message: `could not create role account ${sys.user}: ${created.stderr.trim() || created.stdout.trim() || "unknown error"}`,
        })
      }
    } else {
      const created = yield* sys.run(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", sys.user])
      if (created.code !== 0) {
        return yield* new UsageError({
          message: `could not create system account ${sys.user}: ${created.stderr.trim() || created.stdout.trim() || "unknown error"}`,
        })
      }
    }
    const createdUser = yield* sys.lookupUser(sys.user)
    if (createdUser === undefined) {
      return yield* new UsageError({ message: `created OS user ${sys.user}, but could not look up its uid/gid` })
    }
    return createdUser
  })

const ensureForwarderUser = Effect.gen(function* () {
  const sys = yield* ForwarderSystem
  return yield* ensureSystemUser({
    platform: sys.platform,
    user: sys.paths.user,
    run: sys.run,
    lookupUser: sys.lookupUser,
  })
})

const userGoneMillis = 2_000

/** Deletes the shared system OS user, when there is one, and fails unless the user is gone. */
export const deleteSystemUser = (sys: SystemUserOps) =>
  Effect.gen(function* () {
    const { user } = sys
    if ((yield* sys.lookupUser(user)) === undefined) return
    // dscl deletes only the account's record: its home is /var/empty, which many system accounts share.
    const argv = sys.platform === "darwin" ? ["dscl", ".", "-delete", `/Users/${user}`] : ["userdel", user]
    const deleted = yield* sys.run(argv)
    const deadline = Date.now() + userGoneMillis
    while (deleted.code === 0) {
      if ((yield* sys.lookupUser(user)) === undefined) return
      if (Date.now() >= deadline) break
      yield* Effect.promise(() => new Promise<void>((r) => setTimeout(r, 150)))
    }
    return yield* new UsageError({ message: `could not delete OS user ${user}: ${argv.join(" ")} (${deleted.code}): ${outputOf(deleted)}` })
  })

/** Deletes the forwarder's OS user, when there is one, and fails unless the user is gone. */
const deleteForwarderUser = Effect.gen(function* () {
  const sys = yield* ForwarderSystem
  return yield* deleteSystemUser({
    platform: sys.platform,
    user: sys.paths.user,
    run: sys.run,
    lookupUser: sys.lookupUser,
  })
})

/** Returns the lowercase hex SHA-256 of `path`, or `undefined` if unreadable. */
export const fileSha256 = (path: string): Effect.Effect<string | undefined> =>
  Effect.promise(async () => {
    const bytes = await readFile(path).catch(() => undefined)
    return bytes === undefined ? undefined : createHash("sha256").update(bytes).digest("hex")
  })

/** Linux systemd socket unit path derived from `paths.socketPath` or `paths.servicePath`. */
const forwarderSocketPath = (paths: ForwarderPaths): string =>
  paths.socketPath ?? paths.servicePath.replace(/\.service$/, ".socket")

const forwarderStartMillis = 15_000

/**
 * Fails unless the forwarder started and the service manager runs it, before
 * setup sends it a secret or records its binary. On macOS after a restart its
 * log tells that it started, never an answer on its port
 * (`ForwarderSystem.waitForStart`). Only then is launchd asked: it spawns a job
 * a moment after `bootstrap` returns, and until then does not show it running.
 */
const awaitForwarderStart = (port: number, logOffset: number | undefined) =>
  Effect.gen(function* () {
    const sys = yield* ForwarderSystem
    const start = yield* sys.waitForStart(port, forwarderStartMillis, logOffset)
    if (!start.started) {
      return yield* new UsageError({
        message:
          start.failedStart !== undefined
            ? `token forwarder did not start: ${sys.paths.logPath ?? "its log"} ends with: ${start.failedStart}`
            : `token forwarder did not start listening on localhost:${port} within ${forwarderStartMillis / 1000} s`,
      })
    }
    if (!(yield* sys.isServiceRunning())) {
      return yield* new UsageError({ message: "the service manager does not report the token forwarder as running" })
    }
  })

/**
 * Installs/updates the forwarder socket-activated service and restarts it ONLY
 * when the running binary differs from the installed binary, a unit/plist changed,
 * the service is not running, or on macOS its log ends with a failed run or
 * with its emptying. The
 * listening socket stays held by systemd (`.socket`) or launchd (`Sockets`)
 * across restarts and crashes. On macOS after a restart, returns the log's size
 * before it, for `awaitForwarderStart`.
 */
const linuxHasTpm2Group = async (): Promise<boolean> => {
  try {
    await stat("/dev/tpmrm0")
    const groups = await readFile("/etc/group", "utf8")
    return /^tss:/m.test(groups)
  } catch {
    return false
  }
}

const installOrRestartForwarderService = (
  forwarderUser: OsUserInfo,
  options: { readonly port: number; readonly binaryChanged: boolean; readonly poolChanged?: boolean },
) =>
  Effect.gen(function* () {
    const sys = yield* ForwarderSystem
    const ipv6 = yield* Effect.promise(() => canBindIPv6Loopback())
    const tpm2 = sys.platform === "linux" ? yield* Effect.promise(linuxHasTpm2Group) : false
    const desired =
      sys.platform === "darwin"
        ? renderForwarderLaunchDaemon({
            user: forwarderUser.name,
            group: forwarderUser.group,
            binaryPath: sys.paths.binaryPath,
            port: options.port,
            ipv6,
            ...(sys.paths.logPath !== undefined ? { logPath: sys.paths.logPath } : {}),
          })
        : renderForwarderSystemdUnit({
            user: forwarderUser.name,
            group: forwarderUser.group,
            binaryPath: sys.paths.binaryPath,
            storeDir: sys.paths.storeDir,
            ...(tpm2 ? { tpm2: true } : {}),
          })
    const existingUnit = yield* Effect.promise(() => readFile(sys.paths.servicePath, "utf8").catch(() => undefined))
    const unitChanged = existingUnit !== desired

    const logPath = sys.paths.logPath
    if (logPath !== undefined) {
      const logError = (m: string) => new UsageError({ message: `${logPath} could not be prepared: ${m}` })
      yield* sys.ensureRootDir(dirname(logPath)).pipe(Effect.mapError(logError))
      const exists = yield* Effect.promise(() => lstat(logPath).then(() => true, () => false))
      if (!exists) yield* sys.writeRootFile(logPath, "", 0o640).pipe(Effect.mapError(logError))
      // The forwarder's user owns the file, as launchd may open it as that user. Group admin reads it, as group adm
      // reads the journal on Linux: it names each agent's targets.
      yield* sys.chown(logPath, forwarderUser.uid, darwinAdminGid).pipe(Effect.mapError(logError))
      yield* sys.chmod(logPath, 0o640).pipe(Effect.mapError(logError))
    }

    let socketChanged = false
    const sockPath = sys.platform === "darwin" ? undefined : forwarderSocketPath(sys.paths)
    if (sockPath !== undefined) {
      const desiredSocket = renderForwarderSystemdSocket({ port: options.port, ipv6 })
      const existingSocket = yield* Effect.promise(() => readFile(sockPath, "utf8").catch(() => undefined))
      socketChanged = existingSocket !== desiredSocket
      if (socketChanged) {
        yield* sys.ensureRootDir(dirname(sockPath)).pipe(Effect.mapError((m) => new UsageError({ message: m })))
        yield* sys.writeRootFile(sockPath, desiredSocket, 0o644).pipe(
          Effect.mapError((m) => new UsageError({ message: `${sockPath} could not be written: ${m}` })),
        )
      }
    }

    const running = yield* sys.isServiceRunning()
    // On macOS a job whose start failed shows as running while it holds (asLaunchdJob), and when it refused its
    // sockets (launchd hands over unbound ones when another process held the port at load) that process answers on
    // the port. Only the job's log tells, and one that ends with its emptying tells nothing yet: load the job again,
    // which checks the port first.
    const serving = running && (logPath === undefined || logShowsServing((yield* Effect.promise(() => readLogTail(logPath))) ?? ""))

    if (unitChanged) {
      yield* sys.ensureRootDir(dirname(sys.paths.servicePath)).pipe(Effect.mapError((m) => new UsageError({ message: m })))
      yield* sys.writeRootFile(sys.paths.servicePath, desired, 0o644).pipe(
        Effect.mapError((m) => new UsageError({ message: `${sys.paths.servicePath} could not be written: ${m}` })),
      )
    }

    if (!options.binaryChanged && options.poolChanged !== true && !unitChanged && !socketChanged && serving) {
      return undefined
    }

    if (sys.platform === "darwin") {
      const logOffset = logPath === undefined ? undefined : yield* Effect.promise(() => logSize(logPath))
      if (!unitChanged && serving) {
        const kicked = yield* sys.run(["launchctl", "kickstart", "-k", "system/dev.scro.forwarder"])
        if (kicked.code === 0) return logOffset
      }
      yield* unloadLaunchdJob(sys.run, "system/dev.scro.forwarder")
      const portFree = yield* Effect.promise(() => isLoopbackPortFree(options.port, ipv6))
      if (!portFree) {
        return yield* new UsageError({
          message: `localhost:${options.port} is already in use by another process; stop that process (and rotate forwarder secrets with --new-secret if another user held the port) before running setup again`,
        })
      }
      const boot = yield* sys.run(["launchctl", "bootstrap", "system", sys.paths.servicePath])
      if (boot.code !== 0) {
        return yield* new UsageError({
          message: `launchctl bootstrap system failed (${boot.code}): ${boot.stderr.trim() || boot.stdout.trim() || "unknown error"}`,
        })
      }
      return logOffset
    } else {
      if (unitChanged || socketChanged) {
        const reload = yield* sys.run(["systemctl", "daemon-reload"])
        if (reload.code !== 0) {
          return yield* new UsageError({
            message: `systemctl daemon-reload failed (${reload.code}): ${reload.stderr.trim() || reload.stdout.trim() || "unknown error"}`,
          })
        }
      }
      // A changed socket unit takes effect only once its socket stops, and with the socket unit inactive an older
      // service may still hold the port: stop both, so the check below sees only other processes.
      const sockActiveRes = yield* sys.run(["systemctl", "is-active", "--quiet", "scro-forwarder.socket"])
      const stopped = socketChanged || sockActiveRes.code !== 0
      if (stopped) {
        yield* sys.run(["systemctl", "stop", "scro-forwarder.service", "scro-forwarder.socket"])
        const portFree = yield* Effect.promise(() => isLoopbackPortFree(options.port, ipv6))
        if (!portFree) {
          return yield* new UsageError({
            message: `localhost:${options.port} is already in use by another process; stop that process (and rotate forwarder secrets with --new-secret if another user held the port) before running setup again`,
          })
        }
      }
      yield* startSystemdUnit(sys.run, ["systemctl"], "scro-forwarder.socket").pipe(
        Effect.mapError((e) => new UsageError({ message: `${e.message}; localhost:${options.port} may already be in use` })),
      )
      if (!running || stopped) {
        yield* startSystemdUnit(sys.run, ["systemctl"], "scro-forwarder.service")
      } else {
        const restart = yield* sys.run(["systemctl", "restart", "scro-forwarder.service"])
        if (restart.code !== 0) {
          return yield* new UsageError({
            message: `systemctl restart scro-forwarder.service failed (${restart.code}): ${restart.stderr.trim() || restart.stdout.trim() || "unknown error"}`,
          })
        }
      }
    }
    return undefined
  })

const writeStatusFile = (
  port: number,
  binarySha256?: string,
  version: string = packageJson.version,
  leasePool?: LeasePool,
) =>
  Effect.gen(function* () {
    const sys = yield* ForwarderSystem
    const records = yield* listAgentRecords(sys.paths.storeDir)
    const agents: Record<string, string> = {}
    const keyTiers: Record<string, KeyTier> = {}
    for (const r of records) {
      agents[r.agent_id] = r.user
      if (r.key_tier !== undefined) keyTiers[r.agent_id] = r.key_tier
    }
    yield* sys.ensureRootDir(dirname(sys.paths.statusPath)).pipe(
      Effect.mapError((m) => new UsageError({ message: `could not prepare ${dirname(sys.paths.statusPath)}: ${m}` })),
    )
    const effectiveLeasePool =
      leasePool ??
      (sys.platform === "darwin" ? { start: defaultLeasePoolStart, end: defaultLeasePoolEnd } : undefined)
    const status = {
      version,
      port,
      agents,
      ...(binarySha256 !== undefined ? { binary_sha256: binarySha256 } : {}),
      ...(Object.keys(keyTiers).length > 0 ? { key_tiers: keyTiers } : {}),
      ...(effectiveLeasePool !== undefined ? { lease_pool: effectiveLeasePool } : {}),
    }
    yield* sys.writeStoreJson(sys.paths.statusPath, status, 0o644, { uid: 0, gid: 0 }).pipe(
      Effect.mapError((m) => new UsageError({ message: `${sys.paths.statusPath} could not be written: ${m}` })),
    )
  })

export interface ForwarderSetupResult {
  readonly action: "installed" | "rotated" | "refreshed-ca" | "upgraded" | "removed" | "canaries"
  readonly user: string
  readonly warnings: ReadonlyArray<string>
  readonly lines: ReadonlyArray<string>
}

const PrepareCanaryReplySchema = Schema.Struct({
  canary_id: Schema.String,
  state: Schema.String,
  surface: Schema.optional(Schema.String),
  generation: Schema.Int,
  decoy_value: Schema.optional(Schema.String),
})
const decodePrepareCanaryReply = Schema.decodeUnknownOption(Schema.fromJsonString(PrepareCanaryReplySchema))

const canaryPolicyInstructionLine = (agentId: string, policy: string): string =>
  `Breach-detection policy "${policy}" requires passkey signing in the Vault UI: open #tokens → ${agentId} → Breach detection → select "${policy}" and save.`

const CanaryErrorReply = Schema.Struct({
  error: Schema.optional(Schema.String),
  message: Schema.optional(Schema.String),
})
const decodeCanaryErrorReply = Schema.decodeUnknownOption(Schema.fromJsonString(CanaryErrorReply))

const breachCanariesDisabledErrorMessage =
  "breach canaries are disabled on this proxy; set SCRO_PROXY_BREACH_CANARIES=on on scro-proxy first"

const isBreachCanariesDisabledResponse = (res: { readonly status: number; readonly body: string } | undefined): boolean => {
  if (res === undefined || res.status !== 404) return false
  const decoded = decodeCanaryErrorReply(res.body)
  return Option.isSome(decoded) && decoded.value.error === "breach_canaries_disabled"
}

const retireRecordCanaries = (input: {
  readonly sys: Context.Service.Shape<typeof ForwarderSystem>
  readonly targetUser: OsUserInfo
  readonly forwarderUser?: OsUserInfo | undefined
  readonly record: AgentTokenRecord
  readonly warnings: Array<string>
  readonly bumpGeneration?: boolean
}) =>
  Effect.gen(function* () {
    const { sys, targetUser, forwarderUser, record, warnings, bumpGeneration } = input
    const emptyCanaries: ForwarderCanaryFile = { version: 1, entries: [] }
    const existing = yield* Effect.promise(() =>
      loadForwarderCanaries(sys.paths.storeDir, record.agent_id).catch(() => emptyCanaries),
    )
    if (existing.entries.length === 0 && bumpGeneration !== true) return { retiredCount: 0, preservedCount: 0 }
    const signer =
      record.key_tier !== undefined && record.public_key !== undefined && record.key_file !== undefined
        ? yield* Effect.promise(() => {
            const keyPath = record.key_file?.startsWith("/")
              ? record.key_file
              : join(sys.paths.storeDir, record.key_file ?? `${record.agent_id}.key`)
            return loadMachineSigner(keyPath, {
              keyTier: record.key_tier ?? "forwarder",
              publicKeyB64Url: record.public_key ?? "",
            }).catch(() => undefined)
          })
        : undefined
    const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, "Z")
    const nextEntries: Array<ForwarderCanaryEntry> = []
    if (bumpGeneration === true && signer !== undefined) {
      const bumpRes = yield* Effect.promise(() =>
        sendForwarderCanaryRequest({
          record,
          signer,
          agentHost: "scro.agent",
          path: "/v1/forwarder/canary-retire",
          payload: { canary_id: "", bump_generation: true },
        }).catch(() => undefined),
      )
      if (isBreachCanariesDisabledResponse(bumpRes)) {
        return yield* new UsageError({ message: breachCanariesDisabledErrorMessage })
      }
    }
    const handledPaths = new Set<string>()
    let retiredCount = 0
    let preservedCount = 0
    for (const entry of existing.entries) {
      if (entry.state === "retired") {
        nextEntries.push(entry)
        continue
      }
      if (entry.receipt !== undefined && !handledPaths.has(entry.receipt.path)) {
        handledPaths.add(entry.receipt.path)
        const res = yield* Effect.result(
          sys.runUserHome(targetUser, {
            op: "remove-canary-file",
            home: targetUser.home,
            path: entry.receipt.path,
            dev: entry.receipt.dev,
            ino: entry.receipt.ino,
            sha256: entry.receipt.sha256,
          }),
        )
        if (Result.isSuccess(res) && res.success.removed === false) {
          preservedCount++
          warnings.push(`Preserved modified or missing canary file for ${record.agent_id}`)
        }
      }
      if (signer !== undefined) {
        const retireRes = yield* Effect.promise(() =>
          sendForwarderCanaryRequest({
            record,
            signer,
            agentHost: "scro.agent",
            path: "/v1/forwarder/canary-retire",
            payload: { canary_id: entry.canary_id },
          }).catch(() => undefined),
        )
        if (bumpGeneration === true && isBreachCanariesDisabledResponse(retireRes)) {
          return yield* new UsageError({ message: breachCanariesDisabledErrorMessage })
        }
      }
      retiredCount++
      nextEntries.push({ ...entry, state: "retired", retired_at: nowIso })
    }
    if (existing.entries.length > 0) {
      const dir = forwarderCanaryDir(sys.paths.storeDir)
      const owner: FileOwner =
        forwarderUser !== undefined ? { uid: forwarderUser.uid, gid: forwarderUser.gid } : { uid: 0, gid: 0 }
      yield* Effect.promise(() => mkdir(dir, { recursive: true, mode: 0o700 }).catch(() => undefined))
      if (forwarderUser !== undefined) {
        yield* sys.chown(dir, forwarderUser.uid, forwarderUser.gid).pipe(Effect.catch(() => Effect.void))
      }
      yield* sys.chmod(dir, 0o700).pipe(Effect.catch(() => Effect.void))
      yield* sys
        .writeStoreJson(
          forwarderCanaryFilePath(sys.paths.storeDir, record.agent_id),
          { version: 1, entries: nextEntries },
          0o600,
          owner,
        )
        .pipe(Effect.catch(() => Effect.void))
    }
    return { retiredCount, preservedCount }
  })

const enrollRecordCanaries = (input: {
  readonly sys: Context.Service.Shape<typeof ForwarderSystem>
  readonly targetUser: OsUserInfo
  readonly forwarderUser: OsUserInfo
  readonly record: AgentTokenRecord
  readonly forwarderPort: number
  readonly warnings: Array<string>
}) =>
  Effect.gen(function* () {
    const { sys, targetUser, forwarderUser, record, forwarderPort, warnings } = input
    if (record.key_tier === undefined || record.public_key === undefined || record.key_file === undefined) {
      return {
        enrolled: false,
        count: 0,
        message: `Breach canaries require a key-bound machine token for ${record.agent_id}; re-enroll with sudo scro setup forwarder --user ${targetUser.name} --enroll`,
      }
    }
    const keyPath = record.key_file.startsWith("/") ? record.key_file : join(sys.paths.storeDir, record.key_file)
    const signer = yield* Effect.promise(() =>
      loadMachineSigner(keyPath, {
        keyTier: record.key_tier ?? "forwarder",
        publicKeyB64Url: record.public_key ?? "",
      }).catch(() => undefined),
    )
    if (signer === undefined) {
      return {
        enrolled: false,
        count: 0,
        message: `Could not load machine key for ${record.agent_id}; deferred breach-canary enrollment`,
      }
    }
    const localKey = yield* Effect.promise(() => loadOrCreateLocalCanaryKey(sys.paths.storeDir))
    const cDir = forwarderCanaryDir(sys.paths.storeDir)
    yield* sys.chown(cDir, forwarderUser.uid, forwarderUser.gid).pipe(Effect.catch(() => Effect.void))
    yield* sys.chmod(cDir, 0o700).pipe(Effect.catch(() => Effect.void))
    const kPath = forwarderCanaryKeyPath(sys.paths.storeDir)
    yield* sys.chown(kPath, forwarderUser.uid, forwarderUser.gid).pipe(Effect.catch(() => Effect.void))
    yield* sys.chmod(kPath, 0o600).pipe(Effect.catch(() => Effect.void))

    const existing = yield* Effect.promise(() =>
      loadForwarderCanaries(sys.paths.storeDir, record.agent_id).catch((): ForwarderCanaryFile => ({ version: 1, entries: [] })),
    )
    const paths = pickInactiveCanaryPaths(targetUser.home, 2)
    if (paths.length < 2) {
      return {
        enrolled: false,
        count: 0,
        message: `Could not pick two unused inactive paths for ${record.agent_id}; deferred breach-canary enrollment`,
      }
    }

    const rollbackWritten: Array<{ readonly path: string; readonly dev: number; readonly ino: number; readonly sha256: string }> = []
    const rollbackPreparedIds: Array<string> = []
    const cleanupAttempt = Effect.gen(function* () {
      for (const w of rollbackWritten) {
        yield* Effect.result(
          sys.runUserHome(targetUser, {
            op: "remove-canary-file",
            home: targetUser.home,
            path: w.path,
            dev: w.dev,
            ino: w.ino,
            sha256: w.sha256,
          }),
        )
      }
      for (const cid of rollbackPreparedIds) {
        yield* Effect.promise(() =>
          sendForwarderCanaryRequest({
            record,
            signer,
            agentHost: "scro.agent",
            path: "/v1/forwarder/canary-retire",
            payload: { canary_id: cid },
          }).catch(() => undefined),
        )
      }
    })

    const prepareDecoy = (payload: Record<string, unknown>) =>
      Effect.gen(function* () {
        const res = yield* Effect.promise(() =>
          sendForwarderCanaryRequest({
            record,
            signer,
            agentHost: "scro.agent",
            path: "/v1/forwarder/canary-prepare",
            payload,
          }).catch(() => undefined),
        )
        if (isBreachCanariesDisabledResponse(res)) {
          return yield* new UsageError({ message: breachCanariesDisabledErrorMessage })
        }
        return res !== undefined && res.status === 200 ? decodePrepareCanaryReply(res.body) : Option.none()
      })

    const createdEntries: Array<ForwarderCanaryEntry> = []
    const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, "Z")
    const variants: ReadonlyArray<"relay" | "staging"> = ["relay", "staging"]
    const usedSecrets = new Set<string>()
    let enrolledGeneration = 0

    for (let i = 0; i < variants.length; i++) {
      const variant = variants[i] ?? "relay"
      const targetPath = paths[i]
      if (targetPath === undefined) continue

      let fwDecoy = ""
      let proxyDecoy = ""
      let placeholderDecoy = ""
      const pendingEntries: Array<{
        readonly canaryId: string
        readonly surface: "local_forwarder" | "proxy_connect" | "proxy_http_header"
        readonly generation: number
        readonly hmacTag: string
      }> = []

      if (variant === "relay") {
        fwDecoy = newForwarderDecoySecret((c) => usedSecrets.has(c))
        usedSecrets.add(fwDecoy)
        const fwTag = computeForwarderCanaryTag(localKey, record.agent_id, fwDecoy)
        const fwPrep = yield* prepareDecoy({ surface: "local_forwarder", hmac_tag: fwTag })
        if (Option.isNone(fwPrep)) {
          yield* cleanupAttempt
          warnings.push(`Could not register breach canary with proxy for ${record.agent_id}; no lure files were left behind.`)
          return {
            enrolled: false,
            count: 0,
            message: `Deferred breach-canary enrollment for ${record.agent_id} (proxy unavailable or vault locked). Re-run sudo scro setup forwarder --user ${targetUser.name} --canaries when unlocked.`,
          }
        }
        rollbackPreparedIds.push(fwPrep.value.canary_id)
        pendingEntries.push({
          canaryId: fwPrep.value.canary_id,
          surface: "local_forwarder",
          generation: fwPrep.value.generation,
          hmacTag: fwTag,
        })

        const phPrep = yield* prepareDecoy({ surface: "proxy_http_header" })
        if (Option.isNone(phPrep) || phPrep.value.decoy_value === undefined || phPrep.value.decoy_value === "") {
          yield* cleanupAttempt
          warnings.push(`Could not register breach canary with proxy for ${record.agent_id}; no lure files were left behind.`)
          return {
            enrolled: false,
            count: 0,
            message: `Deferred breach-canary enrollment for ${record.agent_id} (proxy unavailable or vault locked). Re-run sudo scro setup forwarder --user ${targetUser.name} --canaries when unlocked.`,
          }
        }
        placeholderDecoy = phPrep.value.decoy_value
        rollbackPreparedIds.push(phPrep.value.canary_id)
        pendingEntries.push({
          canaryId: phPrep.value.canary_id,
          surface: "proxy_http_header",
          generation: phPrep.value.generation,
          hmacTag: "",
        })
      } else {
        const proxyPrep = yield* prepareDecoy({ surface: "proxy_connect" })
        if (Option.isNone(proxyPrep) || proxyPrep.value.decoy_value === undefined || proxyPrep.value.decoy_value === "") {
          yield* cleanupAttempt
          warnings.push(`Could not register breach canary with proxy for ${record.agent_id}; no lure files were left behind.`)
          return {
            enrolled: false,
            count: 0,
            message: `Deferred breach-canary enrollment for ${record.agent_id} (proxy unavailable or vault locked). Re-run sudo scro setup forwarder --user ${targetUser.name} --canaries when unlocked.`,
          }
        }
        proxyDecoy = proxyPrep.value.decoy_value
        rollbackPreparedIds.push(proxyPrep.value.canary_id)
        pendingEntries.push({
          canaryId: proxyPrep.value.canary_id,
          surface: "proxy_connect",
          generation: proxyPrep.value.generation,
          hmacTag: "",
        })

        const phPrep = yield* prepareDecoy({ surface: "proxy_http_header" })
        if (Option.isNone(phPrep) || phPrep.value.decoy_value === undefined || phPrep.value.decoy_value === "") {
          yield* cleanupAttempt
          warnings.push(`Could not register breach canary with proxy for ${record.agent_id}; no lure files were left behind.`)
          return {
            enrolled: false,
            count: 0,
            message: `Deferred breach-canary enrollment for ${record.agent_id} (proxy unavailable or vault locked). Re-run sudo scro setup forwarder --user ${targetUser.name} --canaries when unlocked.`,
          }
        }
        placeholderDecoy = phPrep.value.decoy_value
        rollbackPreparedIds.push(phPrep.value.canary_id)
        pendingEntries.push({
          canaryId: phPrep.value.canary_id,
          surface: "proxy_http_header",
          generation: phPrep.value.generation,
          hmacTag: "",
        })
      }

      const body = renderLureFileContents({
        agentId: record.agent_id,
        proxyHost: record.proxy_host,
        proxyPort: record.proxy_port,
        forwarderPort,
        forwarderDecoy: fwDecoy,
        proxyDecoy,
        placeholderDecoy,
        variant,
      })
      const writeRes = yield* Effect.result(
        sys.runUserHome(targetUser, {
          op: "write-canary-file",
          home: targetUser.home,
          path: targetPath,
          body,
        }),
      )
      if (Result.isFailure(writeRes) || writeRes.success.canaryReceipt === undefined) {
        yield* cleanupAttempt
        return {
          enrolled: false,
          count: 0,
          message: `Could not write inactive canary file for ${record.agent_id}; rolled back partial enrollment`,
        }
      }
      const writtenReceipt = writeRes.success.canaryReceipt
      rollbackWritten.push({ path: targetPath, ...writtenReceipt })

      const verifyRes = yield* Effect.result(
        sys.runUserHome(targetUser, {
          op: "verify-canary-file",
          home: targetUser.home,
          path: targetPath,
        }),
      )
      const verified = Result.isSuccess(verifyRes) ? verifyRes.success.canaryReceipt : undefined
      if (
        verified === undefined ||
        verified.dev !== writtenReceipt.dev ||
        verified.ino !== writtenReceipt.ino ||
        verified.sha256 !== writtenReceipt.sha256
      ) {
        yield* cleanupAttempt
        return {
          enrolled: false,
          count: 0,
          message: `Could not verify written canary file for ${record.agent_id}; rolled back partial enrollment`,
        }
      }

      for (const pending of pendingEntries) {
        const actRes = yield* Effect.promise(() =>
          sendForwarderCanaryRequest({
            record,
            signer,
            agentHost: "scro.agent",
            path: "/v1/forwarder/canary-activate",
            payload: { canary_id: pending.canaryId, receipt_sha256: verified.sha256 },
          }).catch(() => undefined),
        )
        if (actRes === undefined || actRes.status !== 200) {
          yield* cleanupAttempt
          return {
            enrolled: false,
            count: 0,
            message: `Could not activate breach canary for ${record.agent_id}; rolled back partial enrollment`,
          }
        }
        enrolledGeneration = pending.generation
        createdEntries.push({
          canary_id: pending.canaryId,
          agent_id: record.agent_id,
          surface: pending.surface,
          state: "active",
          generation: pending.generation,
          hmac_tag: pending.hmacTag,
          created_at: nowIso,
          receipt: { path: targetPath, dev: verified.dev, ino: verified.ino, sha256: verified.sha256, generation: pending.generation },
        })
      }
    }

    yield* sys
      .writeStoreJson(
        forwarderCanaryFilePath(sys.paths.storeDir, record.agent_id),
        { version: 1, entries: [...existing.entries, ...createdEntries] },
        0o600,
        { uid: forwarderUser.uid, gid: forwarderUser.gid },
      )
      .pipe(Effect.mapError((m) => new UsageError({ message: `could not persist canary metadata: ${m}` })))

    return {
      enrolled: true,
      count: createdEntries.length,
      message: `Enrolled ${createdEntries.length} breach canaries for ${record.agent_id} (generation ${enrolledGeneration}).`,
    }
  })

/**
 * Serializes record and service changes across setup commands, including re-mint,
 * laptop deployment coordination (`.system-lock`), and remove. Always acquires
 * `.system-lock` before `.setup-lock` so concurrent setups cannot deadlock.
 */
const lockForwarderSetup = Effect.gen(function* () {
  const sys = yield* ForwarderSystem
  yield* acquireSystemLock(sys.paths.baseDir, sys.ensureRootDir, "token forwarder setup")
  yield* acquireDirLock(join(sys.paths.baseDir, ".setup-lock"), "token forwarder setup")
})

const rotateForwarderRecord = (
  target: AgentTokenRecord,
  owner: FileOwner,
  secret: string,
  writeEnv: Effect.Effect<UserHomeSuccess, UserHomeFailure>,
  checkEnv: Effect.Effect<"prior" | "rotated" | "unknown">,
) =>
  Effect.gen(function* () {
    const sys = yield* ForwarderSystem
    const store = sys.paths.storeDir
    const path = agentRecordPath(store, target.agent_id)
    if (!isDeepStrictEqual(yield* readAgentRecord(store, target.agent_id), target)) {
      return yield* new UsageError({ message: `The token store record for ${target.agent_id} changed during setup. Retry rotation` })
    }
    const updated = { ...target, secret_sha256: hashForwarderSecret(secret) }
    const backup = `${path}.before-rotation.${randomBytes(6).toString("hex")}`
    // Keep the old inode so rollback only needs a rename even if the env write ran out of disk space.
    yield* Effect.tryPromise({
      try: () => link(path, backup),
      catch: (error) => new UsageError({ message: `Could not preserve the existing record at ${path}: ${String(error)}` }),
    })
    let keepBackup = false
    yield* Effect.gen(function* () {
      yield* sys.writeStoreJson(path, updated, 0o600, owner).pipe(
        Effect.mapError((m) => new UsageError({ message: `${path} could not be written: ${m}` })),
      )
      const env = yield* Effect.result(writeEnv)
      if (Result.isSuccess(env)) return
      const message = `could not update ${target.user}'s env file: ${env.failure.message}`
      if (env.failure.outcome === "unconfirmed") {
        const state = yield* checkEnv
        if (state === "rotated") return
        if (state === "unknown") {
          keepBackup = true
          return yield* new UsageError({
            message: `${message}. Could not confirm which secret the env file holds. The prior token store record is at ${backup}`,
          })
        }
      }
      if (!isDeepStrictEqual(yield* readAgentRecord(store, target.agent_id), updated)) {
        return yield* new UsageError({ message: `${message}. The token store record changed during rotation` })
      }
      yield* Effect.tryPromise({
        try: () => rename(backup, path),
        catch: (error) => {
          keepBackup = true
          return new UsageError({ message: `${message}. Could not restore the token store record: ${String(error)}. The prior record is at ${backup}` })
        },
      })
      return yield* new UsageError({ message })
    }).pipe(Effect.ensuring(Effect.promise(async () => {
      if (!keepBackup) await rm(backup, { force: true })
    })))
  }).pipe(Effect.uninterruptible)

const defaultEnrolledAgentId = (): string => {
  const raw = osHostname().split(".")[0]?.toLowerCase().replace(/[^a-z0-9._-]/g, "-") ?? "machine"
  const trimmed = raw.replace(/^[^a-z0-9]+/, "").slice(0, 64)
  return trimmed !== "" && storedAgentIdShape.test(trimmed) ? trimmed : "machine"
}

const tokenIdShape = /^[A-Za-z0-9_-]{11}$/

/** Parses `HOST:PORT` (or `[IPv6]:PORT`) for `--enroll --proxy`, refusing URLs or credentials in argv. */
export const parseEnrollProxyHostPort = (raw: string): { readonly host: string; readonly port: number } | string => {
  const trimmed = raw.trim()
  if (trimmed === "" || trimmed.includes("://") || trimmed.includes("@") || trimmed.includes("/")) {
    return "--proxy with --enroll takes HOST:PORT only (no scheme, username, or token)"
  }
  const colon = trimmed.lastIndexOf(":")
  if (colon <= 0) return "--proxy with --enroll must be HOST:PORT, such as vault.example.com:8080"
  let host = trimmed.slice(0, colon)
  const portStr = trimmed.slice(colon + 1)
  if (!/^[1-9]\d{0,4}$/.test(portStr)) return `--proxy port must be 1..65535 (got ${JSON.stringify(portStr)})`
  const port = Number(portStr)
  if (port < 1 || port > 65535) return `--proxy port must be 1..65535 (got ${port})`
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1)
  if (host === "" || /\s/.test(host)) return `--proxy host is invalid: ${JSON.stringify(raw)}`
  return { host, port }
}

/** Stages root-owned `libscro_se.dylib` beside `sys.paths.binaryPath` on macOS when present next to the running binary. */
const stageDarwinSecureEnclaveLib = (targetUser: OsUserInfo) =>
  Effect.gen(function* () {
    const sys = yield* ForwarderSystem
    if (sys.platform !== "darwin") return undefined
    const srcSeLib = join(dirname(sys.execPath()), "libscro_se.dylib")
    const dstSeLib = join(dirname(sys.paths.binaryPath), "libscro_se.dylib")
    const hasSrcSeLib = yield* Effect.promise(() => lstat(srcSeLib).then((s) => s.isFile(), () => false))
    if (hasSrcSeLib) {
      const seLibErr = yield* sys.checkSourceBinary(srcSeLib, targetUser)
      if (seLibErr === undefined) {
        yield* sys.copyBinary(srcSeLib, dstSeLib, targetUser).pipe(Effect.orElseSucceed(() => false))
      }
    }
    const dstExists = yield* Effect.promise(() => lstat(dstSeLib).then((s) => s.isFile(), () => false))
    return dstExists ? dstSeLib : undefined
  })

/** `sudo scro setup forwarder --user NAME [--enroll (--vault URL | --proxy HOST:PORT --ca-sha256 SHA256) [--replace TOKEN_ID]] [--agent ID] [--new-secret | --refresh-ca SHA256 | --upgrade | --remove] [--stdin]`. */
export const setupForwarder = (input: {
  readonly user: string
  readonly agent?: string | undefined
  readonly enroll?: boolean | undefined
  readonly vault?: string | undefined
  readonly proxy?: string | undefined
  readonly caSha256?: string | undefined
  readonly replace?: string | undefined
  readonly newSecret: boolean
  readonly refreshCa?: string | undefined
  readonly upgrade: boolean
  readonly remove: boolean
  readonly stdin: boolean
  readonly confinement?: ConfinementMode | undefined
  readonly leasePool?: string | undefined
  readonly canaries?: boolean | undefined
  readonly canaryPolicy?: string | undefined
  readonly rotateCanaries?: boolean | undefined
  readonly disableCanaries?: boolean | undefined
  readonly attest?: SetupAttestationOptions | undefined
  /** Shows a warning at once, so the person reads it before the setup line or the tap; without it, the result's `warnings` hold it. */
  readonly warnNow?: ((warnings: ReadonlyArray<string>) => Effect.Effect<void>) | undefined
}) =>
  Effect.gen(function* () {
    const refreshCa = input.refreshCa
    const enroll = input.enroll === true
    const explicitConfinement = input.confinement
    if (input.remove && (explicitConfinement !== undefined || input.leasePool !== undefined)) {
      return yield* new UsageError({ message: "--confinement and --lease-pool cannot be combined with --remove" })
    }
    if (input.leasePool !== undefined && (input.newSecret || refreshCa !== undefined)) {
      return yield* new UsageError({
        message: "--lease-pool cannot be combined with --new-secret or --refresh-ca; use sudo scro setup forwarder --upgrade --user NAME --lease-pool START-END",
      })
    }
    let parsedLeasePool: LeasePool | undefined
    if (input.leasePool !== undefined) {
      const checked = parseLeasePoolRange(input.leasePool)
      if (!checked.ok) return yield* new UsageError({ message: checked.error })
      parsedLeasePool = { start: checked.start, end: checked.end }
    }
    if (input.canaryPolicy !== undefined && !["alert", "block_session", "block_machine", "lock_vault"].includes(input.canaryPolicy)) {
      return yield* new UsageError({
        message: "--canary-policy must be alert, block_session, block_machine, or lock_vault",
      })
    }
    if (input.rotateCanaries && input.disableCanaries) {
      return yield* new UsageError({ message: "--rotate-canaries and --disable-canaries are mutually exclusive" })
    }
    const modes = [
      enroll,
      input.newSecret,
      refreshCa !== undefined,
      input.upgrade,
      input.remove,
      input.rotateCanaries === true,
      input.disableCanaries === true,
    ].filter(Boolean).length
    if (modes > 1) {
      return yield* new UsageError({
        message: "--enroll, --new-secret, --refresh-ca, --upgrade, --remove, --rotate-canaries and --disable-canaries are mutually exclusive",
      })
    }
    const isStandaloneCanary =
      modes === 0 &&
      !input.stdin &&
      input.vault === undefined &&
      input.replace === undefined &&
      (input.canaries === true || input.canaryPolicy !== undefined)
    if (
      input.attest !== undefined &&
      (input.newSecret ||
        refreshCa !== undefined ||
        input.upgrade ||
        input.remove ||
        input.rotateCanaries === true ||
        input.disableCanaries === true ||
        isStandaloneCanary)
    ) {
      return yield* new UsageError({
        message: "--attest-* flags can only be used when installing or enrolling a forwarder",
      })
    }
    if (enroll && input.stdin) {
      return yield* new UsageError({ message: "--enroll cannot be combined with --stdin" })
    }
    if (!enroll && (input.proxy !== undefined || input.caSha256 !== undefined)) {
      return yield* new UsageError({
        message: "--proxy puts the machine token in the process list and shell history; run sudo scro setup forwarder --user NAME and paste the setup line at the hidden prompt instead",
      })
    }
    const hasVault = input.vault !== undefined && input.vault.trim() !== ""
    const hasProxyEnroll = input.proxy !== undefined || input.caSha256 !== undefined
    let enrollProxyEndpoint: { readonly host: string; readonly port: number } | undefined
    if (enroll) {
      if (!hasVault && !hasProxyEnroll) {
        return yield* new UsageError({
          message: "--enroll requires --vault <vault-url> (such as https://vault.example), or --proxy HOST:PORT --ca-sha256 HEX for hosts that reach only the proxy listener",
        })
      }
      if (hasProxyEnroll) {
        if (input.proxy === undefined || input.caSha256 === undefined) {
          return yield* new UsageError({
            message: "--proxy and --ca-sha256 must be passed together with --enroll",
          })
        }
        if (!sha256HexShape.test(input.caSha256)) {
          return yield* new UsageError({
            message: "--ca-sha256 takes a 64-character lowercase hex SHA-256 of the proxy CA",
          })
        }
        const parsedProxy = parseEnrollProxyHostPort(input.proxy)
        if (typeof parsedProxy === "string") return yield* new UsageError({ message: parsedProxy })
        enrollProxyEndpoint = parsedProxy
      }
    }
    if (enroll && input.attest !== undefined && hasVault && input.vault !== undefined) {
      const parsedVault = yield* Effect.try({
        try: () => parseAttestationHttpsOrigin(input.vault ?? "", "--vault"),
        catch: (error) =>
          new UsageError({
            message: error instanceof VerificationError ? error.message : "--vault must be a valid https:// origin URL when used with --attest-manifest",
          }),
      })
      const parsedAttestVault = yield* Effect.try({
        try: () => parseAttestationHttpsOrigin(input.attest?.vaultUrl ?? "", "--attest-vault"),
        catch: (error) =>
          new UsageError({
            message: error instanceof VerificationError ? error.message : "--attest-vault must be a valid https:// origin URL",
          }),
      })
      if (parsedVault.origin !== parsedAttestVault.origin) {
        return yield* new UsageError({
          message: `--attest-vault (${parsedAttestVault.origin}) must match --vault (${parsedVault.origin}) during --enroll`,
        })
      }
    }
    if (!enroll && (input.vault !== undefined || input.replace !== undefined)) {
      return yield* new UsageError({ message: "--vault and --replace can only be used with --enroll" })
    }
    if (input.replace !== undefined && !tokenIdShape.test(input.replace)) {
      return yield* new UsageError({ message: "--replace takes an 11-character token id from the vault page" })
    }
    if (refreshCa !== undefined && input.stdin) {
      return yield* new UsageError({ message: "--refresh-ca cannot be combined with --stdin" })
    }
    if (refreshCa !== undefined && !sha256HexShape.test(refreshCa)) {
      return yield* new UsageError({
        message: "--refresh-ca takes a 64-character lowercase hex SHA-256 from the vault page",
      })
    }
    if (input.agent !== undefined && !storedAgentIdShape.test(input.agent)) {
      return yield* new UsageError({
        message: "--agent takes a machine name: 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a lowercase letter or digit",
      })
    }
    if (!osUserShape.test(input.user)) {
      return yield* new UsageError({ message: `--user takes an OS user name; got ${JSON.stringify(input.user)}` })
    }
    const sys = yield* ForwarderSystem
    if (sys.platform !== "darwin" && sys.platform !== "linux") {
      return yield* new UsageError({ message: `scro setup forwarder supports macOS and Linux; got ${sys.platform}` })
    }
    if (sys.uid() !== 0) {
      return yield* new UsageError({
        message: `scro setup forwarder must run as root. Run sudo scro setup forwarder --user ${input.user} from a terminal that is not the agents'`,
      })
    }
    if (input.user === "root") {
      return yield* new UsageError({
        message: "refused: --user cannot be root. Processes running as root can read the token store directly, so the token forwarder would protect nothing",
      })
    }
    if (input.user === sys.paths.user) {
      return yield* new UsageError({
        message: `refused: --user cannot be ${sys.paths.user} (the forwarder's own OS user), which owns the token store directly`,
      })
    }
    const targetUser = yield* sys.lookupUser(input.user)
    if (targetUser === undefined) {
      return yield* new UsageError({ message: `could not find OS user ${input.user} and its groups on this machine` })
    }
    if (targetUser.uid === 0) {
      return yield* new UsageError({
        message: `refused: ${input.user} has uid 0 (root), so processes running as ${input.user} can read the token store directly`,
      })
    }
    const existingForwarderUser = yield* sys.lookupUser(sys.paths.user)
    if (existingForwarderUser !== undefined && targetUser.uid === existingForwarderUser.uid) {
      return yield* new UsageError({
        message: `refused: ${input.user} shares uid ${targetUser.uid} with the forwarder user ${sys.paths.user}`,
      })
    }

    const warnings: Array<string> = []
    if (!input.remove) {
      const dangerousGroups = (targetUser.groups ?? []).filter((g) => rootEquivalentGroups.has(g))
      if (dangerousGroups.length > 0) {
        return yield* new UsageError({
          message: `refused: ${input.user} belongs to root-equivalent group ${dangerousGroups.join(", ")}, so an agent running as ${input.user} can read the token store. Remove ${input.user} from ${dangerousGroups.join(", ")} or do not use the token forwarder`,
        })
      }
      const sudoCheck = yield* sys.run(["sudo", "-l", "-U", input.user])
      const rights = parseSudoRights(sudoCheck)
      if (rights === "nopasswd") {
        return yield* new UsageError({
          message: `refused: ${input.user} has sudo without a password (NOPASSWD or !authenticate), so an agent running as ${input.user} can read the token store. Remove the passwordless sudo rule or do not use the token forwarder`,
        })
      }
      if (rights === "unknown") {
        return yield* new UsageError({
          message: `refused: could not verify sudo rights for ${input.user} (sudo -l -U exited ${sudoCheck.code}): ${sudoCheck.stderr.trim() || sudoCheck.stdout.trim() || "unexpected output"}`,
        })
      }
      const installs = modes === 0 ? !isStandaloneCanary : enroll
      if (installs) {
        const weak = weakIsolationWarning(input.user, {
          sudo: rights,
          adminGroup: adminGroups(sys.platform).find((g) => (targetUser.groups ?? []).includes(g)),
          ownLogin: yield* isOwnLogin(input.user),
          touchIdSudo: rights === "password" && (yield* readTouchIdSudo),
        })
        if (weak !== undefined) {
          const warning = `${weak}\n${separateUserSteps(sys.platform, enroll)}`
          if (input.warnNow === undefined) warnings.push(warning)
          else yield* input.warnNow([warning])
        }
      } else if (rights === "password") {
        warnings.push(
          `${input.user} has sudo with a password: any command run with sudo can read the token store.`,
        )
      }
    }

    const unconfirmedLockNote = (failure: UserHomeFailure, user: OsUserInfo): string => {
      const targetLockPath = join(user.home, ".config", "scro", ".env-lock")
      if (failure.lockCleanup === "foreign") {
        return ` (${targetLockPath} is held by another process; leave it in place and retry once that update finishes)`
      }
      if (failure.lockCleanup === "unconfirmed") {
        return ` (could not confirm cleanup of ${targetLockPath}; inspect it as ${user.name} and remove it only if no other scro CLI or vault shell command owns it)`
      }
      return ""
    }

    const runLockedUserHome = (
      user: OsUserInfo,
      buildRequest: (lockOwner: string) => UserHomeRequest,
    ): Effect.Effect<UserHomeSuccess, UserHomeFailure> =>
      Effect.uninterruptible(
        Effect.gen(function* () {
          const lockOwner = randomBytes(16).toString("hex")
          const res = yield* Effect.result(sys.runUserHome(user, buildRequest(lockOwner)))
          if (Result.isFailure(res) && res.failure.outcome === "unconfirmed") {
            // The stalled/killed helper has already been reaped; recover only our own atomic owner-marked lock.
            const released = yield* Effect.result(
              sys.runUserHome(user, {
                op: "release-env-lock",
                home: user.home,
                lockOwner,
              }),
            )
            const lockCleanup: UserHomeFailure["lockCleanup"] = Result.isSuccess(released)
              ? "released"
              : released.failure.message === "env lock belongs to another process"
                ? "foreign"
                : "unconfirmed"
            return yield* Effect.fail<UserHomeFailure>({ ...res.failure, lockCleanup })
          }
          return yield* Result.isSuccess(res) ? Effect.succeed(res.success) : Effect.fail(res.failure)
        }),
      )

    if (input.newSecret || input.remove || input.upgrade) yield* lockForwarderSetup

    // --refresh-ca: re-pin the proxy CA for one forwarded machine record and refresh NAME's shared home CA.
    if (refreshCa !== undefined) {
      // Check the installed helper, forwarder OS user, and protected store before privileged reads or lock creation.
      const pathErr = yield* sys.checkRootPath(sys.paths.binaryPath)
      if (pathErr !== undefined) return yield* new UsageError({ message: `refused: ${pathErr}` })
      if (existingForwarderUser === undefined) {
        return yield* new UsageError({
          message: `no token forwarder is installed (OS user ${sys.paths.user} does not exist). Run sudo scro setup forwarder --user ${input.user} first`,
        })
      }
      const uidMin = sys.platform === "linux" ? yield* readLinuxUidMin() : 500
      const fwUserErr = validateExistingForwarderUser(existingForwarderUser, sys.platform, uidMin)
      if (fwUserErr !== undefined) {
        return yield* new UsageError({ message: `refused: ${fwUserErr}` })
      }
      const preStoreErr = yield* sys.checkProtectedStore(existingForwarderUser)
      if (preStoreErr !== undefined) {
        return yield* new UsageError({ message: `refused: ${preStoreErr}` })
      }

      yield* lockForwarderSetup

      const endpointOf = (r: AgentTokenRecord): string => `${r.proxy_host.toLowerCase()}:${r.proxy_port}`

      const selectValidatedTarget = Effect.gen(function* () {
        const storeErr = yield* sys.checkProtectedStore(existingForwarderUser)
        if (storeErr !== undefined) {
          return yield* new UsageError({ message: `refused: ${storeErr}` })
        }
        const allEntries = yield* sys.listPrivateRecords(existingForwarderUser).pipe(
          Effect.mapError((m) => new UsageError({ message: `could not read token store at ${sys.paths.storeDir}: ${m}` })),
        )
        const ownedEntries = allEntries.filter((e) => e.record.user === input.user)
        const lowerAgent = input.agent?.toLowerCase()
        const targetEntry =
          lowerAgent !== undefined
            ? ownedEntries.find((e) => e.record.agent_id === lowerAgent)
            : ownedEntries.length === 1
              ? ownedEntries[0]
              : undefined
        if (targetEntry === undefined) {
          const msg =
            lowerAgent !== undefined
              ? `no forwarded machine named ${lowerAgent} found for ${input.user}`
              : ownedEntries.length === 0
                ? `no forwarded machine names found for ${input.user}`
                : `${input.user} has several forwarded machine names (${ownedEntries.map((e) => e.record.agent_id).join(", ")}); pass --agent ID`
          return yield* new UsageError({ message: msg })
        }
        const target = targetEntry.record
        const targetEndpoint = endpointOf(target)
        const conflictingForwarded = ownedEntries.map((e) => e.record).filter((r) => endpointOf(r) !== targetEndpoint)
        const homeEndpointsRes = yield* sys.runUserHome(targetUser, {
          op: "inspect-home-endpoints",
          home: targetUser.home,
        }).pipe(
          Effect.mapError((failure) => {
            if (failure.message === "invalid user-home request payload") {
              return new UsageError({
                message: `The installed token forwarder needs an upgrade before refreshing the proxy CA. Run sudo scro setup forwarder --user ${input.user} --upgrade, then retry`,
              })
            }
            const detail = failure.message.replace(/\.+$/, "")
            return new UsageError({
              message: `could not inspect ${input.user}'s env files for shared home CA conflicts: ${detail}. Fix or remove only the reported path (keeping ${input.user}'s env files and forwarder secrets in ~/.config/scro intact) and retry`,
            })
          }),
        )
        const directEndpoints = homeEndpointsRes.directEndpoints
        if (directEndpoints === undefined) {
          return yield* new UsageError({
            message: `could not verify ${input.user}'s direct profiles for shared home CA conflicts`,
          })
        }
        const conflictingDirect = directEndpoints.filter((d) => `${d.host.toLowerCase()}:${d.port}` !== targetEndpoint)
        if (conflictingForwarded.length > 0 || conflictingDirect.length > 0) {
          const others = [
            ...conflictingForwarded.map((r) => `${r.agent_id} (${r.proxy_host}:${r.proxy_port})`),
            ...conflictingDirect.map((d) => `${d.agent ?? d.file} (${d.host}:${d.port}, direct ${d.file})`),
          ].join(", ")
          return yield* new UsageError({
            message: `refused: ${input.user}'s shared home proxy CA (~/.config/scro/ca.pem) also serves another configured proxy endpoint (${others}); refreshing ${target.agent_id} (${target.proxy_host}:${target.proxy_port}) would break those machines`,
          })
        }
        const sameEndpointPeers = ownedEntries.map((e) => e.record).filter((r) => r.agent_id !== target.agent_id)
        return { targetEntry, sameEndpointPeers }
      })

      const { targetEntry } = yield* selectValidatedTarget
      const target = targetEntry.record

      const caPem = yield* pinnedProxyCA({
        host: target.proxy_host,
        port: target.proxy_port,
        sha256: refreshCa,
        source: "in --refresh-ca",
      }).pipe(
        Effect.mapError(
          (refused) =>
            new UsageError({
              message: `${refused.reason}. Nothing was written. Copy the refresh command again from the vault page, or check the proxy process`,
            }),
        ),
      )

      // Recheck the protected store, conflicts, and selected record (and mode) before publication in case anything changed outside the setup lock.
      const rechecked = yield* selectValidatedTarget
      if (!isDeepStrictEqual(rechecked.targetEntry, targetEntry)) {
        return yield* new UsageError({
          message: `The token store record for ${target.agent_id} changed during CA refresh. Nothing was written; retry`,
        })
      }

      const recPath = agentRecordPath(sys.paths.storeDir, target.agent_id)
      const alreadyMatched = target.ca_pem === caPem
      if (!alreadyMatched) {
        const updated: AgentTokenRecord = { ...target, ca_pem: caPem }
        yield* sys
          .writeStoreJson(recPath, updated, targetEntry.mode, { uid: existingForwarderUser.uid, gid: existingForwarderUser.gid })
          .pipe(
            Effect.uninterruptible,
            Effect.mapError((m) => new UsageError({ message: `${recPath} could not be written: ${m}` })),
          )
      }

      const homeRes = yield* Effect.result(
        runLockedUserHome(targetUser, (lockOwner) => ({
          op: "write-ca-certs",
          home: targetUser.home,
          caPem,
          expectedEndpoint: { host: target.proxy_host, port: target.proxy_port },
          lockOwner,
        })),
      )
      if (Result.isFailure(homeRes)) {
        if (homeRes.failure.message === "invalid user-home request payload") {
          return yield* new UsageError({
            message: `The installed token forwarder needs an upgrade before refreshing the proxy CA. Run sudo scro setup forwarder --user ${input.user} --upgrade, then retry`,
          })
        }
        const retryCmd = `sudo scro setup forwarder --user ${input.user} --refresh-ca ${refreshCa}${input.agent !== undefined ? ` --agent ${target.agent_id}` : ""}`
        const pinNote = alreadyMatched
          ? `The forwarder's private proxy CA pin for ${target.agent_id} already matches.`
          : `Updated the forwarder's private proxy CA pin for ${target.agent_id} and kept it in place.`
        const detail = homeRes.failure.message.replace(/\.+$/, "")
        if (homeRes.failure.code === "endpoint-conflict") {
          return yield* new UsageError({
            message: `${pinNote} Refused to update ${input.user}'s shared home CA: ${detail}; refreshing ${target.agent_id} (${target.proxy_host}:${target.proxy_port}) would break those machines. Resolve the conflicting direct profile, then retry: ${retryCmd}`,
          })
        }
        if (homeRes.failure.code === "env-lock") {
          return yield* new UsageError({
            message: `${pinNote} Could not update ${input.user}'s home CA and certificate directory: ${detail}. Retry: ${retryCmd}`,
          })
        }
        if (homeRes.failure.outcome === "unconfirmed" || homeRes.failure.code === "unconfirmed") {
          return yield* new UsageError({
            message: `${pinNote} Could not confirm updating ${input.user}'s home CA and certificate directory: ${detail}. Retry: ${retryCmd}${unconfirmedLockNote(homeRes.failure, targetUser)}`,
          })
        }
        return yield* new UsageError({
          message: `${pinNote} Could not update ${input.user}'s home CA and certificate directory: ${detail}. Fix or remove only that CA/certificate path (leaving ${input.user}'s env files and forwarder secrets in ~/.config/scro untouched) and retry: ${retryCmd}`,
        })
      }

      if (explicitConfinement === "sandbox" && target.key_tier === undefined) {
        return yield* new UsageError({
          message: `refused: --confinement sandbox requires a key-bound machine token; re-enroll ${target.agent_id} with sudo scro setup forwarder --enroll --user ${input.user} --vault URL`,
        })
      }
      const caPath = displayPath(join(targetUser.home, ".config", "scro", "ca.pem"), targetUser.home)
      const certsPath = displayPath(join(targetUser.home, ".config", "scro", "certs"), targetUser.home)
      const stalePeers = rechecked.sameEndpointPeers.filter((r) => r.ca_pem !== caPem)
      if (explicitConfinement !== undefined) {
        yield* runLockedUserHome(targetUser, (lockOwner) => ({
          op: "write-confinement",
          home: targetUser.home,
          mode: explicitConfinement,
          lockOwner,
        })).pipe(
          Effect.mapError((failure) => new UsageError({
            message: `could not update ${input.user}'s confinement preference: ${failure.message}`,
          })),
        )
      }
      const lines: Array<string> = [
        alreadyMatched
          ? `The forwarder's proxy CA pin for ${target.agent_id} already matched; refreshed ${input.user}'s home CA.`
          : `Updated the proxy CA pin for ${target.agent_id} (kept the machine token, forwarder secret and env file).`,
        `Updated ${caPath} and ${certsPath} for ${input.user}.`,
        ...(explicitConfinement !== undefined ? [`Saved local confinement mode: ${explicitConfinement}.`] : []),
        ...(stalePeers.length > 0
          ? [
              `Other machines for ${input.user} at ${target.proxy_host}:${target.proxy_port} still need their own refresh: ${stalePeers.map((r) => r.agent_id).join(", ")} (pass --agent ID).`,
            ]
          : []),
        "New connections use the new proxy CA once the forwarder reloads the store (no service restart needed). Restart long-running clients that retain proxy trust (such as MCP servers and running agents); new commands via scro run rebuild ca-bundle.pem automatically (reload the env file in open shells that sourced it directly).",
      ]
      return { action: "refreshed-ca", user: input.user, warnings, lines } satisfies ForwarderSetupResult
    }

    // --upgrade: verify compiled + safe source binary, copy, verify root ownership, restart service if binary/unit changed.
    if (input.upgrade) {
      if (!sys.isCompiledBinary()) {
        return yield* new UsageError({
          message: "refused: scro setup forwarder requires a compiled standalone scro binary, not a script run under a runtime",
        })
      }
      const srcErr = yield* sys.checkSourceBinary(sys.execPath(), targetUser)
      if (srcErr !== undefined) return yield* new UsageError({ message: `refused: ${srcErr}` })
      const config = yield* readForwarderConfig(sys.paths.storeDir)
      if (config === undefined) {
        return yield* new UsageError({
          message: `no token forwarder is installed at ${sys.paths.storeDir}. Run sudo scro setup forwarder --user ${input.user} first`,
        })
      }
      const forwarderUser = yield* ensureForwarderUser
      if (explicitConfinement === "sandbox") {
        const all = yield* listAgentRecordsStrict(sys.paths.storeDir).pipe(
          Effect.mapError((m) => new UsageError({ message: `could not read token store at ${sys.paths.storeDir}: ${m}` })),
        )
        const lowerAgent = input.agent?.toLowerCase()
        const owned = all.filter((r) => r.user === input.user && (lowerAgent === undefined || r.agent_id === lowerAgent))
        if (!owned.some((r) => r.key_tier !== undefined)) {
          return yield* new UsageError({
            message: `refused: --confinement sandbox requires a key-bound machine token; re-enroll with sudo scro setup forwarder --enroll --user ${input.user} --vault URL`,
          })
        }
      }
      const existingStatus = yield* readForwarderStatus(sys.paths.statusPath)
      const prevPool: LeasePool | undefined =
        config.lease_pool_start !== undefined && config.lease_pool_end !== undefined
          ? { start: config.lease_pool_start, end: config.lease_pool_end }
          : existingStatus?.lease_pool
      const poolChanged =
        parsedLeasePool !== undefined &&
        (prevPool?.start !== parsedLeasePool.start || prevPool?.end !== parsedLeasePool.end)
      const nextPool: LeasePool | undefined = parsedLeasePool ?? prevPool
      if (parsedLeasePool !== undefined) {
        const cfgPath = forwarderConfigPath(sys.paths.storeDir)
        yield* sys
          .writeStoreJson(
            cfgPath,
            { port: config.port, lease_pool_start: parsedLeasePool.start, lease_pool_end: parsedLeasePool.end },
            0o600,
            { uid: forwarderUser.uid, gid: forwarderUser.gid },
          )
          .pipe(Effect.mapError((m) => new UsageError({ message: `${cfgPath} could not be written: ${m}` })))
      }
      const binaryChanged = yield* sys.copyBinary(sys.execPath(), sys.paths.binaryPath, targetUser).pipe(
        Effect.mapError((m) => new UsageError({ message: `could not copy CLI binary to ${sys.paths.binaryPath}: ${m}` })),
      )
      const pathErr = yield* sys.checkRootPath(sys.paths.binaryPath)
      if (pathErr !== undefined) return yield* new UsageError({ message: `refused: ${pathErr}` })
      yield* stageDarwinSecureEnclaveLib(targetUser)
      const installedSha = yield* fileSha256(sys.paths.binaryPath)
      const runningBinaryChanged = binaryChanged || (installedSha !== undefined && existingStatus?.binary_sha256 !== installedSha)
      const logOffset = yield* installOrRestartForwarderService(forwarderUser, {
        port: config.port,
        binaryChanged: runningBinaryChanged,
        poolChanged,
      })
      yield* awaitForwarderStart(config.port, logOffset)
      yield* writeStatusFile(config.port, installedSha, packageJson.version, nextPool)
      if (explicitConfinement !== undefined) {
        yield* runLockedUserHome(targetUser, (lockOwner) => ({
          op: "write-confinement",
          home: targetUser.home,
          mode: explicitConfinement,
          lockOwner,
        })).pipe(
          Effect.mapError((failure) => new UsageError({
            message: `Upgraded token forwarder, but could not update ${input.user}'s confinement preference: ${failure.message}`,
          })),
        )
      }
      return {
        action: "upgraded",
        user: input.user,
        warnings,
        lines: [
          `Upgraded token forwarder binary at ${sys.paths.binaryPath} to v${packageJson.version} and ensured the service is running.`,
          ...(explicitConfinement !== undefined ? [`Saved local confinement mode: ${explicitConfinement}.`] : []),
        ],
      } satisfies ForwarderSetupResult
    }

    // --remove: remove NAME's agent ids; fail closed on read error; never tear down when owned is empty.
    if (input.remove) {
      const all = yield* listAgentRecordsStrict(sys.paths.storeDir).pipe(
        Effect.mapError((m) => new UsageError({ message: `could not read token store at ${sys.paths.storeDir}: ${m}` })),
      )
      const lowerAgent = input.agent?.toLowerCase()
      const owned = all.filter((r) => r.user === input.user && (lowerAgent === undefined || r.agent_id === lowerAgent))
      if (owned.length === 0) {
        return {
          action: "removed",
          user: input.user,
          warnings,
          lines: [`No forwarded machine names found for ${input.user}. Nothing was changed.`],
        } satisfies ForwarderSetupResult
      }
      const removedLine = `Removed ${owned.map((r) => r.agent_id).join(", ")} for ${input.user} from the token forwarder.`
      const lines: Array<string> = [removedLine]
      // Protected canary cleanup runs before service teardown: unlinks only
      // files whose dev/ino and SHA-256 still match the receipt, retires decoys
      // on the proxy when reachable, and preserves forwarder ownership when
      // sibling agents remain.
      for (const rec of owned) {
        yield* retireRecordCanaries({
          sys,
          targetUser,
          forwarderUser: existingForwarderUser,
          record: rec,
          warnings,
        })
      }
      if (owned.length === all.length) {
        const laptopPaths = sys.laptopPaths ?? defaultLaptopPaths(sys.platform)
        const laptopInstalled = yield* Effect.promise(() => hasLaptopServicesInstalled(laptopPaths))
        // The store goes last, with its agent records: --remove finds nothing to do without them, so a removal that
        // fails before that can be run again.
        yield* Effect.gen(function* () {
          if (sys.platform === "darwin") {
            yield* unloadLaunchdJob(sys.run, "system/dev.scro.forwarder")
            yield* Effect.promise(() => rm(sys.paths.servicePath, { force: true }))
            const logPath = sys.paths.logPath
            if (logPath !== undefined) {
              yield* Effect.promise(() => rm(logPath, { force: true }))
              yield* Effect.promise(() => rmdir(dirname(logPath)).catch(() => undefined))
            }
          } else {
            const sockPath = forwarderSocketPath(sys.paths)
            yield* stopSystemdUnits(sys.run, ["systemctl"], ["scro-forwarder.socket", "scro-forwarder.service"])
            yield* Effect.promise(() => rm(sockPath, { force: true }))
            yield* Effect.promise(() => rm(sys.paths.servicePath, { force: true }))
            yield* runOrFail(sys.run, ["systemctl", "daemon-reload"])
          }
          if (!laptopInstalled) {
            yield* deleteForwarderUser
          }
        }).pipe(
          Effect.mapError(
            (e) =>
              new UsageError({
                message: `${e.message}. The token forwarder is not removed: its token store ${sys.paths.storeDir} is still there. Fix that, then run the same command again`,
              }),
          ),
        )
        yield* Effect.promise(() => rm(sys.paths.storeDir, { recursive: true, force: true }))
        yield* Effect.promise(() => rm(sys.paths.statusPath, { force: true }))
        yield* Effect.promise(() => rm(sys.paths.binaryPath, { force: true }))
        if (sys.platform === "darwin") {
          yield* Effect.promise(() => rm(join(dirname(sys.paths.binaryPath), "libscro_se.dylib"), { force: true }))
        }
        lines.push(
          laptopInstalled
            ? `Removed the forwarder service, token store, and binary copy. Kept OS user ${sys.paths.user} and ${sys.paths.baseDir} because laptop deployment services are still installed.`
            : `Removed the forwarder service, token store, binary copy, and OS user ${sys.paths.user}.`,
        )
      } else {
        for (const r of owned) {
          yield* Effect.promise(() => rm(agentRecordPath(sys.paths.storeDir, r.agent_id), { force: true }))
          yield* Effect.promise(() => rm(join(sys.paths.storeDir, `${r.agent_id.toLowerCase()}.key`), { force: true }))
        }
        const config = yield* readForwarderConfig(sys.paths.storeDir)
        const existingStatus = yield* readForwarderStatus(sys.paths.statusPath)
        const other = all.find((r) => !owned.includes(r))?.user ?? input.user
        if (config !== undefined) {
          // Server reloads the store without restarting so the loopback port stays bound.
          yield* Effect.gen(function* () {
            const forwarderUser = yield* ensureForwarderUser
            const logOffset = yield* installOrRestartForwarderService(forwarderUser, { port: config.port, binaryChanged: false })
            // Keep the running service's recorded version and binary_sha256 since no restart occurred.
            yield* writeStatusFile(config.port, existingStatus?.binary_sha256, existingStatus?.version)
            yield* awaitForwarderStart(config.port, logOffset)
          }).pipe(
            Effect.mapError(
              (e) =>
                new UsageError({
                  message: `${removedLine} But the forwarder does not serve the others: ${e.message}. Fix that, then run sudo scro setup forwarder --user ${other} --upgrade`,
                }),
            ),
          )
        }
      }
      lines.push(
        `${input.user}'s env file keeps its dead forwarder line; to connect directly again, run scro setup env --connect as ${input.user} and paste the setup line.`,
      )
      return { action: "removed", user: input.user, warnings, lines } satisfies ForwarderSetupResult
    }

    // --new-secret: rotate forwarder secret in store and NAME's env file (via dropped-privilege helper); keep capability token.
    if (input.newSecret) {
      const pathErr = yield* sys.checkRootPath(sys.paths.binaryPath)
      if (pathErr !== undefined) return yield* new UsageError({ message: `refused: ${pathErr}` })
      const config = yield* readForwarderConfig(sys.paths.storeDir)
      if (config === undefined) {
        return yield* new UsageError({
          message: `no token forwarder is installed at ${sys.paths.storeDir}. Run sudo scro setup forwarder --user ${input.user} first`,
        })
      }
      const all = yield* listAgentRecordsStrict(sys.paths.storeDir).pipe(
        Effect.mapError((m) => new UsageError({ message: `could not read token store at ${sys.paths.storeDir}: ${m}` })),
      )
      const owned = all.filter((r) => r.user === input.user)
      const lowerAgent = input.agent?.toLowerCase()
      const target =
        lowerAgent !== undefined
          ? owned.find((r) => r.agent_id === lowerAgent)
          : owned.length === 1
            ? owned[0]
            : undefined
      if (target === undefined) {
        const msg =
          owned.length === 0
            ? `no forwarded machine names found for ${input.user}`
            : `${input.user} has several forwarded machine names (${owned.map((r) => r.agent_id).join(", ")}); pass --agent ID`
        return yield* new UsageError({ message: msg })
      }
      if (explicitConfinement === "sandbox" && target.key_tier === undefined) {
        return yield* new UsageError({
          message: `refused: --confinement sandbox requires a key-bound machine token; re-enroll ${target.agent_id} with sudo scro setup forwarder --enroll --user ${input.user} --vault URL`,
        })
      }
      const inspectEnv = (expectedForwarderUrl?: string) => sys.runUserHome(targetUser, {
        op: "preflight-rotation-env",
        home: targetUser.home,
        agent: target.agent_id,
        ...(expectedForwarderUrl === undefined ? {} : { expectedForwarderUrl }),
      })
      const checked = yield* inspectEnv().pipe(Effect.mapError((failure) => new UsageError({
        message: failure.message === "invalid user-home request payload"
          ? `The installed token forwarder needs an upgrade. Run sudo scro setup forwarder --user ${input.user} --upgrade, then retry`
          : `could not inspect ${input.user}'s env file: ${failure.message}`,
      })))
      const { envPath, envDigest, forwarderUrlDigest } = checked
      if (envPath === undefined || envDigest === undefined) {
        return yield* new UsageError({ message: `Could not verify ${input.user}'s env file for rotation` })
      }

      const forwarderUser = yield* ensureForwarderUser
      // Before the new secret is written: a forwarder whose latest run failed is loaded again, which fails while
      // another process holds the port, and must start. The running forwarder reads the rotated secret from its store.
      const logOffset = yield* installOrRestartForwarderService(forwarderUser, { port: config.port, binaryChanged: false })
      yield* awaitForwarderStart(config.port, logOffset)
      const secret = newForwarderSecret()
      const url = formatForwarderUrl(target.agent_id, secret, config.port)
      yield* rotateForwarderRecord(
        target,
        { uid: forwarderUser.uid, gid: forwarderUser.gid },
        secret,
        runLockedUserHome(targetUser, (lockOwner) => ({
          op: "rotate-env",
          home: targetUser.home,
          agent: target.agent_id,
          envPath,
          forwarderLine: `export HTTPS_PROXY=${url}`,
          lockOwner,
        })),
        Effect.gen(function* () {
          const observed = yield* Effect.result(inspectEnv(url))
          if (Result.isFailure(observed) || observed.success.envPath !== envPath || observed.success.envDigest === undefined) {
            return "unknown"
          }
          if (observed.success.matchesForwarderUrl === true) return "rotated"
          // A completed refresh can change the placeholders while keeping the same forwarder secret.
          const sameForwarder = forwarderUrlDigest !== undefined && observed.success.forwarderUrlDigest === forwarderUrlDigest
          return sameForwarder || observed.success.envDigest === envDigest ? "prior" : "unknown"
        }),
      )
      if (explicitConfinement !== undefined) {
        yield* runLockedUserHome(targetUser, (lockOwner) => ({
          op: "write-confinement",
          home: targetUser.home,
          mode: explicitConfinement,
          lockOwner,
        })).pipe(
          Effect.mapError((failure) => new UsageError({
            message: `Rotated the forwarder secret, but could not update ${input.user}'s confinement preference: ${failure.message}`,
          })),
        )
      }
      return {
        action: "rotated",
        user: input.user,
        warnings,
        lines: [
          `Rotated the forwarder secret for ${target.agent_id} in ${displayPath(envPath, targetUser.home)} (the machine token stays as it is).`,
          ...(explicitConfinement !== undefined ? [`Saved local confinement mode: ${explicitConfinement}.`] : []),
          `Restart any agent running as ${input.user} so it loads the new forwarder secret.`,
        ],
      } satisfies ForwarderSetupResult
    }

    // Standalone canary lifecycle modes: --disable-canaries, --rotate-canaries, or standalone --canaries / --canary-policy.
    const standaloneCanaryOnly =
      modes === 0 &&
      !input.stdin &&
      input.vault === undefined &&
      input.replace === undefined &&
      (input.canaries === true || input.canaryPolicy !== undefined)
    if (input.disableCanaries === true || input.rotateCanaries === true || standaloneCanaryOnly) {
      if (existingForwarderUser === undefined) {
        return yield* new UsageError({
          message: `no token forwarder is installed (OS user ${sys.paths.user} does not exist). Run sudo scro setup forwarder --user ${input.user} --enroll first`,
        })
      }
      const config = yield* readForwarderConfig(sys.paths.storeDir)
      if (config === undefined) {
        return yield* new UsageError({
          message: `no token forwarder configuration at ${forwarderConfigPath(sys.paths.storeDir)}. Run sudo scro setup forwarder --user ${input.user} --enroll first`,
        })
      }
      const allRecords = yield* listAgentRecordsStrict(sys.paths.storeDir).pipe(
        Effect.mapError((m) => new UsageError({ message: `could not read token store at ${sys.paths.storeDir}: ${m}` })),
      )
      const lowerAgent = input.agent?.toLowerCase()
      const owned = allRecords.filter((r) => r.user === input.user && (lowerAgent === undefined || r.agent_id === lowerAgent))
      if (owned.length === 0) {
        return yield* new UsageError({
          message: lowerAgent !== undefined
            ? `no forwarded machine named ${lowerAgent} found for ${input.user}`
            : `no forwarded machine names found for ${input.user}`,
        })
      }
      const lines: Array<string> = []
      if (input.disableCanaries === true) {
        for (const rec of owned) {
          const retired = yield* retireRecordCanaries({
            sys,
            targetUser,
            forwarderUser: existingForwarderUser,
            record: rec,
            warnings,
          })
          lines.push(`Retired ${retired.retiredCount} breach canaries for ${rec.agent_id}.`)
        }
        if (input.canaryPolicy !== undefined) {
          for (const rec of owned) lines.push(canaryPolicyInstructionLine(rec.agent_id, input.canaryPolicy))
        }
        return { action: "canaries", user: input.user, warnings, lines } satisfies ForwarderSetupResult
      }
      if (input.rotateCanaries === true) {
        for (const rec of owned) {
          const retired = yield* retireRecordCanaries({
            sys,
            targetUser,
            forwarderUser: existingForwarderUser,
            record: rec,
            warnings,
            bumpGeneration: true,
          })
          const enrolled = yield* enrollRecordCanaries({
            sys,
            targetUser,
            forwarderUser: existingForwarderUser,
            record: rec,
            forwarderPort: config.port,
            warnings,
          })
          lines.push(`Retired ${retired.retiredCount} previous breach canaries for ${rec.agent_id}.`)
          lines.push(enrolled.message)
        }
        if (input.canaryPolicy !== undefined) {
          for (const rec of owned) lines.push(canaryPolicyInstructionLine(rec.agent_id, input.canaryPolicy))
        }
        return { action: "canaries", user: input.user, warnings, lines } satisfies ForwarderSetupResult
      }
      if (input.canaries === true) {
        for (const rec of owned) {
          const enrolled = yield* enrollRecordCanaries({
            sys,
            targetUser,
            forwarderUser: existingForwarderUser,
            record: rec,
            forwarderPort: config.port,
            warnings,
          })
          lines.push(enrolled.message)
        }
      }
      if (input.canaryPolicy !== undefined) {
        for (const rec of owned) lines.push(canaryPolicyInstructionLine(rec.agent_id, input.canaryPolicy))
      }
      return { action: "canaries", user: input.user, warnings, lines } satisfies ForwarderSetupResult
    }

    // Default (or --enroll): verify compiled + safe source binary BEFORE prompting or opening remote offers.
    if (!sys.isCompiledBinary()) {
      return yield* new UsageError({
        message: "refused: scro setup forwarder requires a compiled standalone scro binary, not a script run under a runtime",
      })
    }
    const srcErr = yield* sys.checkSourceBinary(sys.execPath(), targetUser)
    if (srcErr !== undefined) return yield* new UsageError({ message: `refused: ${srcErr}` })

    let agent: string
    let token: string
    let host: string
    let proxyPort: number
    let caSha256: string
    let attestedCaSha256: string | undefined
    let rawSetupLine: string | undefined
    let enrolledKey: { readonly file: StoredKeyFile; readonly tier: KeyTier; readonly publicKey: string; readonly tokenId: string } | undefined

    if (enroll) {
      // Preflight-first: stage Secure Enclave helper (on macOS) and prepare local key material before opening any remote offer.
      // The vault lets a replacement keep only the old token's machine name, so check the paths of that name.
      const replaced = input.replace === undefined
        ? undefined
        : (yield* listAgentRecords(sys.paths.storeDir)).find((r) => (r.token_id ?? tokenIdFromCapabilityToken(r.token)) === input.replace)
      const proposedAgent = (input.agent ?? replaced?.agent_id ?? defaultEnrolledAgentId()).toLowerCase()
      const preExisting = yield* readAgentRecord(sys.paths.storeDir, proposedAgent)
      if (preExisting !== undefined && preExisting.user !== input.user) {
        return yield* new UsageError({
          message: `refused: machine ${proposedAgent} is already forwarded for OS user ${preExisting.user}. Remove it first with sudo scro setup forwarder --user ${preExisting.user} --agent ${proposedAgent} --remove`,
        })
      }
      // The vault revokes the --replace token once the person accepts the offer: refuse before it opens.
      if (existingForwarderUser !== undefined) {
        const uidMin = sys.platform === "linux" ? yield* readLinuxUidMin() : 500
        const fwUserErr = validateExistingForwarderUser(existingForwarderUser, sys.platform, uidMin)
        if (fwUserErr !== undefined) return yield* new UsageError({ message: `refused: ${fwUserErr}` })
      }
      if (yield* Effect.promise(() => lstat(sys.paths.binaryPath).then(() => true, () => false))) {
        const installedErr = yield* sys.checkRootPath(sys.paths.binaryPath)
        if (installedErr !== undefined) return yield* new UsageError({ message: `refused: ${installedErr}` })
      }
      // Taken and released: held, it would block every other setup while the person decides.
      yield* Effect.scoped(lockForwarderSetup)
      // The installed binary may be missing or older, so this one, checked above, runs the helper.
      yield* sys
        .runUserHome(targetUser, { op: "read-setup-env", home: targetUser.home, agent: proposedAgent }, sys.execPath())
        .pipe(
          Effect.mapError(
            (failure) =>
              new UsageError({
                message: `No enrollment was opened and no token was revoked: could not inspect ${input.user}'s env file: ${failure.message}`,
              }),
          ),
        )
      let enrollFetch: EnrollFetch | undefined = sys.enrollFetch
      if (enrollProxyEndpoint !== undefined && input.caSha256 !== undefined) {
        const pinnedEnrollCa = yield* pinnedProxyCA({
          host: enrollProxyEndpoint.host,
          port: enrollProxyEndpoint.port,
          sha256: input.caSha256,
          source: "in --ca-sha256",
        }).pipe(
          Effect.mapError(
            (refused) =>
              new UsageError({
                message: `${refused.reason}. Nothing was written. Verify --proxy and --ca-sha256 on the vault page`,
              }),
          ),
        )
        if (input.attest !== undefined) {
          const preEnrollAttest = yield* verifyLiveAttestation({
            ...input.attest,
            proxyCaSha256: input.caSha256,
          })
          if (preEnrollAttest.status === "fail") {
            return yield* new UsageError({
              message: `Attestation verification failed: ${preEnrollAttest.message} Nothing was written`,
            })
          }
          for (const warning of preEnrollAttest.warnings) {
            warnings.push(warning)
          }
          attestedCaSha256 = input.caSha256
        }
        enrollFetch = makeProxyEnrollFetch({
          proxyHost: enrollProxyEndpoint.host,
          proxyPort: enrollProxyEndpoint.port,
          caPem: pinnedEnrollCa,
        })
      } else if (input.attest !== undefined) {
        const preEnroll = yield* verifyPreEnrollAttestation(input.attest)
        if (preEnroll.result.status === "fail") {
          return yield* new UsageError({
            message: `Attestation verification failed: ${preEnroll.result.message} Nothing was written`,
          })
        }
        for (const warning of preEnroll.result.warnings) {
          warnings.push(warning)
        }
        attestedCaSha256 = preEnroll.proxyCaSha256
      }
      const stagedSeLib = yield* stageDarwinSecureEnclaveLib(targetUser)
      const created = yield* Effect.tryPromise({
        try: () =>
          createMachineKey({
            platform: sys.platform,
            ...(stagedSeLib === undefined ? {} : { seLibPath: stagedSeLib }),
          }),
        catch: (err) => new UsageError({ message: `could not create machine key: ${err instanceof Error ? err.message : String(err)}` }),
      })
      const offer = yield* Effect.tryPromise({
        try: () =>
          openMachineOffer({
            ...(hasVault && input.vault !== undefined ? { vaultUrl: input.vault } : {}),
            agentId: proposedAgent,
            signer: created.signer,
            ...(input.replace === undefined ? {} : { replaceTokenId: input.replace }),
            ...(enrollFetch === undefined ? {} : { fetchFn: enrollFetch }),
          }),
        catch: (err) => new UsageError({ message: err instanceof Error ? err.message : String(err) }),
      })
      yield* Console.error(`Machine key custody: ${keyTierDisplayName(created.signer.keyTier)}`)
      yield* Console.error(`Verification code:   ${offer.code}`)
      if (offer.vaultLink !== undefined) {
        yield* Console.error(`Open on your approver device: ${offer.vaultLink}`)
        yield* Console.error("")
        for (const qrLine of terminalQr(offer.vaultLink)) yield* Console.error(qrLine)
      } else {
        yield* Console.error(`Open your vault page on your approver device and confirm code ${offer.code} under Waiting machines (offer ${offer.offerId}).`)
      }
      yield* Console.error("Waiting for one passkey tap on the vault page...")

      const admitted = yield* Effect.tryPromise({
        try: () =>
          waitForMachineOffer({
            ...(hasVault && input.vault !== undefined ? { vaultUrl: input.vault } : {}),
            offer,
            ...(enrollFetch === undefined ? {} : { fetchFn: enrollFetch }),
          }),
        catch: (err) => new UsageError({ message: err instanceof Error ? err.message : String(err) }),
      })
      const fallbackHost = enrollProxyEndpoint?.host ?? (hasVault && input.vault !== undefined ? new URL(input.vault).hostname : undefined)
      const resolvedHost = admitted.proxyHost ?? fallbackHost
      const resolvedPort = admitted.proxyPort ?? enrollProxyEndpoint?.port ?? 8080
      const resolvedCaSha256 = admitted.caSha256 ?? input.caSha256
      if (resolvedHost === undefined || resolvedCaSha256 === undefined) {
        return yield* new UsageError({
          message: "vault admitted the machine but did not return proxy_host or ca_sha256",
        })
      }
      if (attestedCaSha256 !== undefined && resolvedCaSha256 !== attestedCaSha256) {
        return yield* new UsageError({
          message: `Vault enrollment returned proxy CA SHA-256 ${resolvedCaSha256}, which does not match the attested proxy_ca_sha256 ${attestedCaSha256}. Nothing was written`,
        })
      }
      agent = admitted.agentId.toLowerCase()
      token = admitted.token
      host = resolvedHost
      proxyPort = resolvedPort
      caSha256 = resolvedCaSha256
      enrolledKey = {
        file: created.file,
        tier: created.signer.keyTier,
        publicKey: created.signer.publicKeyB64Url,
        tokenId: admitted.tokenId,
      }
    } else {
      const keys = yield* KeyInput
      const raw = yield* Effect.gen(function* () {
        if (input.stdin) return Redacted.value(yield* keys.line)
        const typed = yield* Effect.result(keys.hidden("Setup line (hidden, then Enter)"))
        if (Result.isSuccess(typed)) return Redacted.value(typed.success)
        if (typed.failure.reason === "no_terminal") return Redacted.value(yield* keys.line)
        return yield* new UsageError({ message: "stopped: nothing was written" })
      })
      rawSetupLine = raw
      const parsed = parseSetupLine(raw)
      if (typeof parsed === "string") return yield* new UsageError({ message: parsed })
      const parts = setupProxyUrlPattern.exec(parsed.proxy)
      if (parts === null) {
        return yield* new UsageError({
          message: "Setup line proxy URL must be https://AGENT:TOKEN@HOST:PORT. Copy the setup line again from the vault page",
        })
      }
      const [, rawAgent = "", parsedToken = "", parsedHost = "", portStr = ""] = parts
      agent = rawAgent.toLowerCase()
      token = parsedToken
      host = parsedHost
      proxyPort = Number(portStr)
      caSha256 = parsed.caSha256

      if (input.agent !== undefined && input.agent.toLowerCase() !== agent) {
        return yield* new UsageError({
          message: `setup line is for machine ${agent}, not ${input.agent.toLowerCase()} (from --agent); nothing was written`,
        })
      }
    }

    const readOwnedRecord = Effect.gen(function* () {
      const record = yield* readAgentRecord(sys.paths.storeDir, agent)
      if (record !== undefined && record.user !== input.user) {
        return yield* new UsageError({
          message: `refused: machine ${agent} is already forwarded for OS user ${record.user}. Remove it first with sudo scro setup forwarder --user ${record.user} --agent ${agent} --remove`,
        })
      }
      return record
    })
    yield* readOwnedRecord
    const caPem = yield* pinnedProxyCA({ host, port: proxyPort, sha256: caSha256 }).pipe(
      Effect.mapError(
        (refused) =>
          new UsageError({
            message: `${refused.reason}. Nothing was written. Copy the setup line again from the vault page, or ask the person to check the proxy process`,
          }),
      ),
    )
    if (input.attest !== undefined && attestedCaSha256 !== caSha256) {
      const attResult = yield* verifyLiveAttestation({
        ...input.attest,
        proxyCaSha256: caSha256,
      })
      if (attResult.status === "fail") {
        return yield* new UsageError({
          message: `Attestation verification failed: ${attResult.message} Nothing was written`,
        })
      }
      for (const warning of attResult.warnings) {
        warnings.push(warning)
      }
    }

    yield* lockForwarderSetup
    const existingRecord = yield* readOwnedRecord
    if (explicitConfinement === "sandbox" && !enroll && existingRecord?.key_tier === undefined) {
      return yield* new UsageError({
        message: `refused: --confinement sandbox requires a key-bound machine token; re-enroll ${agent} with sudo scro setup forwarder --enroll --user ${input.user} --vault URL`,
      })
    }

    const clipboard = yield* Clipboard
    const held = yield* clipboard.read
    let emptiedClipboard = false
    if (rawSetupLine !== undefined && held !== undefined && held.trim() === rawSetupLine.trim()) {
      emptiedClipboard = yield* clipboard.clear
    }

    // Ensure OS user, root-owned binary copy (re-verifying source after prompt/network wait), and mode-0700 token store.
    const forwarderUser = yield* ensureForwarderUser
    if (targetUser.uid === forwarderUser.uid) {
      return yield* new UsageError({
        message: `refused: ${input.user} shares uid ${targetUser.uid} with the forwarder user ${sys.paths.user}`,
      })
    }
    const srcRecheckErr = yield* sys.checkSourceBinary(sys.execPath(), targetUser)
    if (srcRecheckErr !== undefined) return yield* new UsageError({ message: `refused: ${srcRecheckErr}` })
    const binaryChanged = yield* sys.copyBinary(sys.execPath(), sys.paths.binaryPath, targetUser).pipe(
      Effect.mapError((m) => new UsageError({ message: `could not copy CLI binary to ${sys.paths.binaryPath}: ${m}` })),
    )
    const pathErr = yield* sys.checkRootPath(sys.paths.binaryPath)
    if (pathErr !== undefined) return yield* new UsageError({ message: `refused: ${pathErr}` })
    yield* stageDarwinSecureEnclaveLib(targetUser)

    // Inspect targetUser's existing env file (as targetUser) before writing any token record:
    // refuse reusing a capability token agents already held; warn if replacing a different direct token.
    const readRes = yield* sys
      .runUserHome(targetUser, { op: "read-setup-env", home: targetUser.home, agent })
      .pipe(Effect.mapError((failure) => new UsageError({ message: `could not inspect ${input.user}'s env file: ${failure.message}` })))
    const envPath = readRes.envPath ?? envFilePath(targetUser.home)
    const existingEnvText = readRes.existingText ?? undefined
    const expectedEnvDigest =
      readRes.envDigest !== undefined
        ? readRes.envDigest
        : existingEnvText === undefined
          ? null
          : createHash("sha256").update(existingEnvText, "utf8").digest("hex")
    if (existingEnvText !== undefined && hasCapabilityTokenLine(existingEnvText)) {
      const existingTokens = capabilityTokenPairsOf(existingEnvText)
      if (existingTokens.some((pair) => constantTimeEqual(pair.token, token))) {
        return yield* new UsageError({
          message: `refused: ${displayPath(envPath, targetUser.home)} already holds this machine token, so agents running as ${input.user} could already read it. Make a new token on the vault page, revoke the old one, and paste the new setup line`,
        })
      }
      const normHost = (h: string) => h.replace(/^\[(.*)\]$/, "$1").toLowerCase()
      const maxOldTokenProbes = 5
      let probed = 0
      for (const old of new Map(existingTokens.map((pair) => [pair.token, pair])).values()) {
        // The pinned proxy CA vouches for this endpoint only: the old token goes to no other.
        const url = capabilityTokenUrlOf(existingEnvText, old.token)
        const sameEndpoint = url !== undefined && normHost(url.hostname) === normHost(host) && Number(url.port || "443") === proxyPort
        const state = sameEndpoint && probed < maxOldTokenProbes ? (probed++, yield* sys.tokenStatus(url, caPem)) : "unknown"
        const warning = oldTokenWarning(displayPath(envPath, targetUser.home), old.agent, state)
        if (warning !== undefined) warnings.push(warning)
      }
    }

    yield* Effect.tryPromise({
      try: () => mkdir(sys.paths.storeDir, { recursive: true, mode: 0o700 }),
      catch: () => new UsageError({ message: `could not create token store at ${sys.paths.storeDir}` }),
    })
    yield* sys.chown(sys.paths.storeDir, forwarderUser.uid, forwarderUser.gid).pipe(Effect.mapError((m) => new UsageError({ message: m })))
    yield* sys.chmod(sys.paths.storeDir, 0o700).pipe(Effect.mapError((m) => new UsageError({ message: m })))

    const existingConfig = yield* readForwarderConfig(sys.paths.storeDir)
    const port = existingConfig?.port ?? (yield* pickFreeLoopbackPort().pipe(Effect.mapError((m) => new UsageError({ message: m }))))
    const effectiveLeasePool: LeasePool | undefined =
      parsedLeasePool ??
      (existingConfig?.lease_pool_start !== undefined && existingConfig?.lease_pool_end !== undefined
        ? { start: existingConfig.lease_pool_start, end: existingConfig.lease_pool_end }
        : undefined)
    const cfgPath = forwarderConfigPath(sys.paths.storeDir)
    yield* sys
      .writeStoreJson(
        cfgPath,
        {
          port,
          ...(effectiveLeasePool === undefined
            ? {}
            : { lease_pool_start: effectiveLeasePool.start, lease_pool_end: effectiveLeasePool.end }),
        },
        0o600,
        { uid: forwarderUser.uid, gid: forwarderUser.gid },
      )
      .pipe(Effect.mapError((m) => new UsageError({ message: `${cfgPath} could not be written: ${m}` })))

    // Keep the existing forwarder secret on a re-mint or token.replace for the same agent id (§4.5).
    let secret = newForwarderSecret()
    if (existingRecord !== undefined && existingRecord.user === input.user && existingEnvText !== undefined && hasForwarderLine(existingEnvText)) {
      const existingUrl = proxyUrlOf(existingEnvText)
      const parsedExisting = existingUrl === undefined ? null : URL.parse(existingUrl)
      if (
        parsedExisting !== null &&
        decodeURIComponent(parsedExisting.username).toLowerCase() === agent &&
        hashForwarderSecret(parsedExisting.password) === existingRecord.secret_sha256
      ) {
        secret = parsedExisting.password
      }
    }

    const recPath = agentRecordPath(sys.paths.storeDir, agent)
    let keyFileName: string | undefined
    if (enrolledKey !== undefined) {
      keyFileName = `${agent}.key`
      yield* sys
        .writeStoreJson(join(sys.paths.storeDir, keyFileName), enrolledKey.file, 0o600, {
          uid: forwarderUser.uid,
          gid: forwarderUser.gid,
        })
        .pipe(Effect.mapError((m) => new UsageError({ message: `machine key file could not be written: ${m}` })))
    }
    yield* sys
      .writeStoreJson(
        recPath,
        {
          agent_id: agent,
          proxy_host: host,
          proxy_port: proxyPort,
          token,
          ca_pem: caPem,
          secret_sha256: hashForwarderSecret(secret),
          user: input.user,
          ...(enrolledKey === undefined || keyFileName === undefined
            ? {}
            : {
                key_tier: enrolledKey.tier,
                key_file: keyFileName,
                public_key: enrolledKey.publicKey,
                token_id: enrolledKey.tokenId,
              }),
        },
        0o600,
        { uid: forwarderUser.uid, gid: forwarderUser.gid },
      )
      .pipe(Effect.mapError((m) => new UsageError({ message: `${recPath} could not be written: ${m}` })))

    const existingStatus = yield* readForwarderStatus(sys.paths.statusPath)
    const prevInstallPool: LeasePool | undefined =
      existingConfig?.lease_pool_start !== undefined && existingConfig?.lease_pool_end !== undefined
        ? { start: existingConfig.lease_pool_start, end: existingConfig.lease_pool_end }
        : existingStatus?.lease_pool
    const poolChanged =
      parsedLeasePool !== undefined &&
      (prevInstallPool?.start !== parsedLeasePool.start || prevInstallPool?.end !== parsedLeasePool.end)
    const installedSha = yield* fileSha256(sys.paths.binaryPath)
    const runningBinaryChanged = binaryChanged || (installedSha !== undefined && existingStatus?.binary_sha256 !== installedSha)
    const logOffset = yield* installOrRestartForwarderService(forwarderUser, {
      port,
      binaryChanged: runningBinaryChanged,
      poolChanged,
    })
    // Before any forwarder secret goes over localhost.
    yield* awaitForwarderStart(port, logOffset)
    // Record status.json (including binary_sha256) only after the service is running on the installed binary.
    yield* writeStatusFile(port, installedSha, packageJson.version, effectiveLeasePool)

    const servedLines = yield* sys.fetchSetupLines({ port, agent, secret, caPem })
    const forwarderLine = `export HTTPS_PROXY=${formatForwarderUrl(agent, secret, port)}`
    const envBody = envFileText(forwarderLine, servedLines ?? caLines)
    // Recheck env file selection, preflight digest, and shared direct endpoints under ~/.config/scro/.env-lock
    // and publish the matched CA, certs, and env file serialized under that lock as NAME.
    yield* runLockedUserHome(targetUser, (lockOwner) => ({
      op: "write-setup-home",
      home: targetUser.home,
      agent,
      caPem,
      envPath,
      envBody,
      expectedEnvDigest,
      expectedEndpoint: { host, port: proxyPort },
      lockOwner,
      ...(explicitConfinement === undefined ? {} : { confinement: explicitConfinement }),
    })).pipe(
      Effect.mapError((failure) => {
        if (failure.outcome === "unconfirmed" || failure.code === "unconfirmed") {
          return new UsageError({
            message: `Saved the token forwarder record for ${agent} (${recPath}) and started the forwarder, but could not confirm whether ${input.user}'s home CA, certs, or env file were updated: ${failure.message}. Retry setup${unconfirmedLockNote(failure, targetUser)}`,
          })
        }
        if (failure.code === "partial-write") {
          return new UsageError({
            message: `Saved the token forwarder record for ${agent} (${recPath}) and started the forwarder, but ${input.user}'s home update stopped partway (${failure.message}). Fix the reported path and retry setup to finish writing ${displayPath(envPath, targetUser.home)}`,
          })
        }
        return new UsageError({
          message: `Saved the token forwarder record for ${agent} (${recPath}) and started the forwarder, but did not update ${input.user}'s home CA or env file: ${failure.message}`,
        })
      }),
    )

    let savedConfinement: ConfinementMode | undefined = explicitConfinement
    const keysForConfinement = yield* KeyInput
    const isKeyBound = enrolledKey !== undefined || existingRecord?.key_tier !== undefined
    if (
      isKeyBound &&
      keysForConfinement.isTTY &&
      !input.newSecret &&
      refreshCa === undefined &&
      !input.upgrade &&
      !input.remove &&
      explicitConfinement === undefined
    ) {
      const picked = yield* Effect.result(
        keysForConfinement.chooseAgent("Local confinement for scro run (default: Standard)", [
          { title: "Standard (default) — usual local access", value: "none" },
          {
            title: "Sandbox (preview) — limit child access to local scro files and sibling sessions (nested sandboxes may restrict child tools)",
            value: "sandbox",
          },
        ]),
      )
      if (Result.isSuccess(picked) && (picked.success === "none" || picked.success === "sandbox")) {
        savedConfinement = picked.success
        yield* runLockedUserHome(targetUser, (lockOwner) => ({
          op: "write-confinement",
          home: targetUser.home,
          mode: picked.success === "sandbox" ? "sandbox" : "none",
          lockOwner,
        })).pipe(
          Effect.mapError((failure) => new UsageError({
            message: `Saved the token forwarder record for ${agent}, but could not save ${input.user}'s confinement preference: ${failure.message}`,
          })),
        )
      }
    }

    const beside = envPath !== envFilePath(targetUser.home)
    const shownEnv = displayPath(envPath, targetUser.home)
    const canaryLines: Array<string> = []
    if (input.canaries === true) {
      const savedRecord = yield* readAgentRecord(sys.paths.storeDir, agent)
      if (savedRecord !== undefined) {
        const enrolled = yield* enrollRecordCanaries({
          sys,
          targetUser,
          forwarderUser,
          record: savedRecord,
          forwarderPort: port,
          warnings,
        })
        canaryLines.push(enrolled.message)
      }
    }
    if (input.canaryPolicy !== undefined) {
      canaryLines.push(canaryPolicyInstructionLine(agent, input.canaryPolicy))
    }
    const lines: Array<string> = [
      ...(emptiedClipboard ? ["Emptied the clipboard."] : []),
      ...(enrolledKey === undefined ? [] : [`Machine key custody: ${keyTierDisplayName(enrolledKey.tier)}.`]),
      `Token forwarder listening on localhost:${port} as ${sys.paths.user} for machine ${agent}.`,
      `Wrote ${envPath} (${shownEnv}, owned by ${input.user}, mode 0600).`,
      ...(savedConfinement === undefined ? [] : [`Saved local confinement mode: ${savedConfinement}.`]),
      ...(servedLines === undefined
        ? ["Could not fetch setup lines right now (the vault may be locked); run scro setup env once unlocked."]
        : []),
      ...canaryLines,
      `Load it in one shell as ${input.user}:`,
      `  . ${shownEnv}`,
      `or start one agent with it:`,
      `  scro run${beside ? ` --agent ${agent}` : ""} -- claude`,
      `Verify as ${input.user}:`,
      `  scro whoami`,
    ]

    return { action: "installed", user: input.user, warnings, lines } satisfies ForwarderSetupResult
  }).pipe(Effect.scoped)

/** Runs `scro forwarder`: checks compiled binary, root-ownership, and `storeDir` ownership/mode, then serves CONNECT on loopback. */
export const runForwarderInProcess = asLaunchdJob("forwarder", Effect.gen(function* () {
  const sys = yield* ForwarderSystem
  if (!sys.isCompiledBinary()) {
    return yield* new UsageError({
      message: "refused to start token forwarder: requires a compiled standalone scro binary, not a script run under a runtime",
    })
  }
  const binaryErr = yield* sys.checkRootPath(sys.execPath())
  if (binaryErr !== undefined) {
    return yield* new UsageError({ message: `refused to start token forwarder: ${binaryErr}` })
  }
  const storeErr = yield* Effect.promise(async () => {
    try {
      const info = await lstat(sys.paths.storeDir)
      if (info.isSymbolicLink() || !info.isDirectory()) {
        return `${sys.paths.storeDir} is not a real directory`
      }
      const myUid = sys.uid()
      if (myUid >= 0 && info.uid !== myUid) {
        return `${sys.paths.storeDir} is owned by uid ${info.uid}, not forwarder uid ${myUid}`
      }
      if ((info.mode & 0o077) !== 0) {
        return `${sys.paths.storeDir} has mode ${(info.mode & 0o777).toString(8)}; expected 0700 (no group or other permissions)`
      }
      return undefined
    } catch (error) {
      return `${sys.paths.storeDir} cannot be inspected: ${error instanceof Error ? error.message : String(error)}`
    }
  })
  if (storeErr !== undefined) {
    return yield* new UsageError({ message: `refused to start token forwarder: ${storeErr}` })
  }

  const config = yield* readForwarderConfig(sys.paths.storeDir)
  if (config === undefined) {
    return yield* new UsageError({
      message: `no token forwarder configuration at ${forwarderConfigPath(sys.paths.storeDir)}. Run sudo scro setup forwarder --user NAME first`,
    })
  }

  let stop: (() => void) | undefined
  const done = new Promise<void>((resolve) => {
    stop = resolve
  })

  const listenFds = yield* Effect.tryPromise({
    try: () => resolveActivatedFds({ platform: sys.platform }),
    catch: (error) => new UsageError({ message: error instanceof Error ? error.message : String(error) }),
  })

  const leasePool =
    config.lease_pool_start !== undefined && config.lease_pool_end !== undefined
      ? { start: config.lease_pool_start, end: config.lease_pool_end }
      : undefined
  const running = yield* Effect.tryPromise({
    try: () =>
      startForwarderServer({
        port: config.port,
        storeDir: sys.paths.storeDir,
        agentHost: "scro.agent",
        ...(listenFds !== undefined ? { listenFds } : {}),
        ...(leasePool === undefined ? {} : { leasePool }),
        onLog: (entry) => {
          console.error(
            `scro forwarder: agent=${entry.agent} target=${entry.target} status=${entry.status} in=${entry.bytesIn} out=${entry.bytesOut}`,
          )
        },
      }),
    catch: (error) => new UsageError({ message: error instanceof Error ? error.message : String(error) }),
  })

  yield* logListening(`scro forwarder: listening on localhost:${running.port}`)

  // Once loopback sockets are bound, so Before=systemd-user-sessions.service waits for readiness.
  yield* notifySystemd("forwarder")

  yield* Effect.promise(async () => {
    const onSignal = () => stop?.()
    process.once("SIGINT", onSignal)
    process.once("SIGTERM", onSignal)
    try {
      await done
    } finally {
      process.off("SIGINT", onSignal)
      process.off("SIGTERM", onSignal)
      await running.close()
    }
  })
  return 0
}))

/**
 * Checks the installed token forwarder for `scro doctor`: its version against
 * this CLI's, a service that does not run, and on macOS a log that ends with a
 * failure, or one that does not tell whether the latest start failed
 * (`docs/design/token-forwarder.md` §4.5, §7).
 */
export const checkForwarderService = Effect.gen(function* () {
  const sys = yield* ForwarderSystem
  const machine = yield* AgentMachine
  const checks: Array<ServiceCheck> = []
  const status = yield* readForwarderStatus(sys.paths.statusPath)
  if (status === undefined) return checks
  const user = machine.env["USER"] ?? "NAME"
  if (status.version !== packageJson.version) {
    checks.push({
      kind: "forwarder",
      path: sys.paths.binaryPath,
      issue: `runs scro v${status.version}, which differs from this CLI (v${packageJson.version})`,
      fix: `Run sudo scro setup forwarder --user ${user} --upgrade.`,
    })
  }
  const running = yield* sys.isServiceRunning()
  const logPath = sys.paths.logPath
  const tail = logPath === undefined ? undefined : yield* Effect.promise(() => readLogTail(logPath))
  // On macOS a job that failed shows as running while it holds (asLaunchdJob); its log's last line tells.
  const failedStart = tail === undefined ? undefined : failedStartOf(tail)
  const emptied = tail === undefined ? undefined : emptiedLogOf(tail)
  if (!running || failedStart !== undefined) {
    const lastLine = tail?.trimEnd().split("\n").at(-1)
    const why =
      logPath === undefined
        ? "journalctl -u scro-forwarder.service -n 5 shows why"
        : lastLine === undefined
          ? `sudo tail -n 5 ${logPath} shows why`
          : lastLine === ""
            ? "its log is empty"
            : `its log ends with: ${lastLine}`
    checks.push({
      kind: "forwarder",
      path: sys.paths.servicePath,
      issue: `${running ? "failed" : "is installed but its service is not running"}; ${why}`,
      fix: `Do what the log says, then run sudo scro setup forwarder --user ${user}.`,
    })
  } else if (emptied !== undefined) {
    checks.push({
      kind: "forwarder",
      path: sys.paths.servicePath,
      issue: `its log ${logPath} ends with: ${emptied}, so scro doctor could not check whether its latest start failed`,
      fix: `Run sudo scro setup forwarder --user ${user}: it loads the forwarder again and waits until it listens.`,
    })
  } else if (logPath !== undefined && tail === undefined) {
    checks.push({
      kind: "forwarder",
      path: sys.paths.servicePath,
      issue: `runs, but this account may not read its log ${logPath}, so scro doctor could not check whether its latest start failed`,
      fix: `Run sudo tail -n 5 ${logPath}: a last line that starts with scro: is a failed start. Do what it says, then run sudo scro setup forwarder --user ${user}.`,
    })
  }
  return checks
})

/**
 * Checks for a capability token left in an env file of a forwarded agent id
 * (`docs/design/token-forwarder.md` §7), scanning every `export HTTPS_PROXY=` line.
 * Returns `Finding` entries so `scro doctor` flags them and exits 2 without printing the token.
 */
export const findForwardedCapabilityTokens = Effect.gen(function* () {
  const sys = yield* ForwarderSystem
  const machine = yield* AgentMachine
  const findings: Array<Finding> = []
  const status = yield* readForwarderStatus(sys.paths.statusPath)
  if (status === undefined) return findings
  const forwardedAgents = new Set(Object.keys(status.agents).map((a) => a.toLowerCase()))
  if (forwardedAgents.size === 0) return findings

  const scroDir = join(machine.home, ".config", "scro")
  const envNames = yield* Effect.tryPromise(() => readdir(scroDir)).pipe(
    Effect.map((entries) => entries.filter((n) => n === "env" || n.startsWith("env.")).sort()),
    Effect.orElseSucceed((): ReadonlyArray<string> => []),
  )
  const user = machine.env["USER"] ?? "NAME"
  for (const name of envNames) {
    const path = join(scroDir, name)
    const isFile = yield* Effect.tryPromise(() => stat(path)).pipe(
      Effect.map((s) => s.isFile()),
      Effect.orElseSucceed(() => false),
    )
    if (!isFile) continue
    const text = yield* readEnvFile(path)
    if (text === undefined) continue
    for (const agent of capabilityTokenAgentsOf(text)) {
      if (!forwardedAgents.has(agent)) continue
      findings.push({
        source: displayPath(path, machine.home),
        name: "HTTPS_PROXY",
        what: `a machine token left in the env file of forwarded machine ${agent}`,
        fix: `Run sudo scro setup forwarder --user ${user} so ${agent}'s env file holds a forwarder line instead of the machine token.`,
      })
    }
  }
  return findings
})
