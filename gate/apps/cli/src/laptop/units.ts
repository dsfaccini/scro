/**
 * Pure systemd, tmpfiles.d, and macOS LaunchDaemon unit renderers for laptop
 * deployment (`docs/design/laptop-mode.md` §2.2, §4.1, §4.3).
 */
import { xmlEscape } from "../forwarder/setup"
import { systemdQuote } from "../gateway/setup"
import { socketActivatedEnv } from "../socket-activation"
import { formatBlockedEndpoints, formatIpPort, type LaptopMode } from "./store"

/**
 * Quotes a systemd `Environment=` assignment without doubling `$` into `$$`
 * (systemd does not expand `$` inside `Environment=` values, only inside
 * `ExecStart=`).
 */
export const systemdEnvQuote = (entry: string): string => {
  if (entry.includes("\r") || entry.includes("\n") || entry.includes("\0")) {
    throw new Error("systemd environment entry contains a newline or NUL byte")
  }
  if (/^[A-Za-z0-9_./:=,@+-]+$/.test(entry)) return entry
  const escaped = entry
    .replaceAll("\\", "\\\\")
    .replaceAll('"', '\\"')
    .replaceAll("%", "%%")
  return `"${escaped}"`
}

/** Renders `/etc/tmpfiles.d/scro.conf` provisioning the private runtime dir on Linux. */
export const renderLaptopTmpfiles = (input: {
  readonly runDir: string
  readonly user: string
  readonly group: string
}): string => `d ${input.runDir} 0700 ${input.user} ${input.group} -\n`

export interface LaptopProxySocketInput {
  readonly user: string
  readonly group: string
  readonly proxyPort: number
  readonly vaultPort: number
  readonly fetchSocketPath: string
  readonly tailnetIp?: string | undefined
  readonly ipv6?: boolean | undefined
}

export interface RenderedUnit {
  readonly filename: string
  readonly content: string
}

export interface LaptopProxySockets {
  readonly proxy: RenderedUnit
  readonly vault: RenderedUnit
  readonly fetch: RenderedUnit
}

export interface LaptopGateSockets {
  readonly ui: RenderedUnit
  readonly seam: RenderedUnit
}

export interface LaptopProxyServiceInput {
  readonly user: string
  readonly group: string
  readonly proxyBinaryPath: string
  readonly proxyDataDir: string
  readonly runDir: string
  readonly gateSeamSocketPath: string
  readonly proxyFetchSocketPath: string
  readonly seamSecretPath: string
  readonly vaultTlsCertPath: string
  readonly vaultTlsKeyPath: string
  readonly vaultOrigin: string
  readonly uiOrigin: string
  readonly proxyPort: number
  readonly vaultPort: number
  readonly uiPort: number
  readonly tailnetIp?: string | undefined
  readonly logPath?: string | undefined
}

export interface LaptopGateSocketInput {
  readonly user: string
  readonly group: string
  readonly uiPort: number
  readonly seamSocketPath: string
  readonly mode?: LaptopMode | undefined
  readonly tailnetIp?: string | undefined
  readonly ipv6?: boolean | undefined
}

export interface LaptopGateServiceInput {
  readonly user: string
  readonly group: string
  readonly gateBinaryPath: string
  readonly gateArgs?: ReadonlyArray<string> | undefined
  readonly gateDataDir: string
  readonly runDir: string
  readonly gateSeamSocketPath: string
  readonly proxyFetchSocketPath: string
  readonly seamSecretPath: string
  readonly uiTlsCertPath: string
  readonly uiTlsKeyPath: string
  readonly vaultOrigin: string
  readonly uiOrigin: string
  readonly uiPort: number
  readonly mode?: LaptopMode | undefined
  readonly version?: string | undefined
  readonly logPath?: string | undefined
}

const renderSystemdSocketUnit = (input: {
  readonly description: string
  readonly service: string
  readonly fdName: string
  readonly streams: ReadonlyArray<string>
  readonly user: string
  readonly group: string
  readonly freeBind?: boolean | undefined
}): string =>
  [
    "[Unit]",
    `Description=${input.description}`,
    "Before=systemd-user-sessions.service",
    "",
    "[Socket]",
    ...input.streams.map((stream) => `ListenStream=${stream}`),
    ...(input.freeBind === true ? ["FreeBind=yes"] : []),
    `Service=${input.service}`,
    `FileDescriptorName=${input.fdName}`,
    `SocketUser=${input.user}`,
    `SocketGroup=${input.group}`,
    "SocketMode=0600",
    "DirectoryMode=0700",
    "ReusePort=no",
    "",
    "[Install]",
    "WantedBy=sockets.target",
    "",
  ].join("\n")

const loopbackStreams = (port: number, ipv6: boolean, tailnetIp?: string): ReadonlyArray<string> => [
  formatIpPort("127.0.0.1", port),
  ...(ipv6 ? [formatIpPort("::1", port)] : []),
  ...(tailnetIp !== undefined ? [formatIpPort(tailnetIp, port)] : []),
]

/** Renders systemd `.socket` units for `scro-proxy` (`proxy`, `vault`, `fetch`). */
export const renderLaptopProxySockets = (input: LaptopProxySocketInput): LaptopProxySockets => {
  const ipv6 = input.ipv6 !== false
  return {
    proxy: {
      filename: "scro-proxy-proxy.socket",
      content: renderSystemdSocketUnit({
        description: "scro proxy agent listener socket",
        service: "scro-proxy.service",
        fdName: "proxy",
        streams: loopbackStreams(input.proxyPort, ipv6),
        user: input.user,
        group: input.group,
      }),
    },
    vault: {
      filename: "scro-proxy-vault.socket",
      content: renderSystemdSocketUnit({
        description: "scro proxy vault listener socket",
        service: "scro-proxy.service",
        fdName: "vault",
        streams: loopbackStreams(input.vaultPort, ipv6, input.tailnetIp),
        user: input.user,
        group: input.group,
        freeBind: input.tailnetIp !== undefined,
      }),
    },
    fetch: {
      filename: "scro-proxy-fetch.socket",
      content: renderSystemdSocketUnit({
        description: "scro proxy fetch Unix socket",
        service: "scro-proxy.service",
        fdName: "fetch",
        streams: [input.fetchSocketPath],
        user: input.user,
        group: input.group,
      }),
    },
  }
}

const proxyEnvVars = (input: LaptopProxyServiceInput, includeSocketActivated: boolean): ReadonlyArray<readonly [string, string]> => {
  const blocked = formatBlockedEndpoints({
    vaultPort: input.vaultPort,
    uiPort: input.uiPort,
    tailnetIp: input.tailnetIp,
  })
  return [
    ...(includeSocketActivated ? [[socketActivatedEnv, "1"] as const] : []),
    ["SCRO_PROXY_DATA_DIR", input.proxyDataDir],
    ["SCRO_PROXY_PROXY_ADDR", formatIpPort("127.0.0.1", input.proxyPort)],
    ["SCRO_PROXY_VAULT_ADDR", formatIpPort("127.0.0.1", input.vaultPort)],
    ["SCRO_PROXY_VAULT_TLS_CERT", input.vaultTlsCertPath],
    ["SCRO_PROXY_VAULT_TLS_KEY", input.vaultTlsKeyPath],
    ["SCRO_PROXY_GATE_SOCKET", input.gateSeamSocketPath],
    ["SCRO_PROXY_FETCH_SOCKET", input.proxyFetchSocketPath],
    ["SCRO_PROXY_AGENT_HOST", "scro.agent"],
    ["SCRO_PROXY_PROXY_HOSTS", "localhost"],
    ["SCRO_PROXY_PROXY_PORT", String(input.proxyPort)],
    ["SCRO_PROXY_BLOCKED_ENDPOINTS", blocked],
    ["SCRO_PROXY_VAULT_ORIGIN", input.vaultOrigin],
    ["SCRO_PROXY_UI_ORIGIN", input.uiOrigin],
    ["SCRO_PROXY_SEAM_SECRET_FILE", input.seamSecretPath],
  ]
}

const gateEnvVars = (
  input: LaptopGateServiceInput,
  options: { readonly includeSocketActivated: boolean; readonly includeHostPort: boolean },
): ReadonlyArray<readonly [string, string]> => {
  const magicDns = input.mode === "magicdns"
  return [
    ...(options.includeSocketActivated ? [[socketActivatedEnv, "1"] as const] : []),
    ...(options.includeHostPort ? [["HOST", "127.0.0.1"] as const, ["PORT", String(input.uiPort)] as const] : []),
    ["SCRO_GATE_DATABASE", `${input.gateDataDir}/scro.db`],
    ["SCRO_GATE_DEPLOYMENT", "laptop"],
    ...(input.version !== undefined ? [["SCRO_VERSION", input.version] as const] : []),
    ["SCRO_GATE_SEAM_SOCKET", input.gateSeamSocketPath],
    ["SCRO_GATE_PROXY_FETCH_SOCKET", input.proxyFetchSocketPath],
    ["SCRO_GATE_UI_ONLY", "true"],
    ["SCRO_GATE_TRUST_PROXY", "false"],
    ["SCRO_GATE_ORIGIN", input.uiOrigin],
    ["SCRO_GATE_VAULT_URL", input.vaultOrigin],
    ["SCRO_GATE_SEAM_SECRET_FILE", input.seamSecretPath],
    ...(magicDns
      ? [["SCRO_GATE_COOKIE_FREE_SESSION", "true"] as const]
      : [
          ["SCRO_GATE_TLS_CERT", input.uiTlsCertPath] as const,
          ["SCRO_GATE_TLS_KEY", input.uiTlsKeyPath] as const,
        ]),
  ]
}

/** Renders the Linux systemd unit `scro-proxy.service`. */
export const renderLaptopProxyService = (input: LaptopProxyServiceInput): string => {
  const envLines = proxyEnvVars(input, true).map(([k, v]) => `Environment=${systemdEnvQuote(`${k}=${v}`)}`)
  return [
    "[Unit]",
    "Description=scro proxy process (laptop deployment)",
    "Requires=scro-proxy-proxy.socket scro-proxy-vault.socket scro-proxy-fetch.socket",
    "After=network.target scro-proxy-proxy.socket scro-proxy-vault.socket scro-proxy-fetch.socket",
    "Before=systemd-user-sessions.service",
    "",
    "[Service]",
    "Type=simple",
    `User=${input.user}`,
    `Group=${input.group}`,
    ...envLines,
    `ExecStart=${systemdQuote(input.proxyBinaryPath)} serve`,
    "Restart=always",
    "RestartSec=2",
    "LimitCORE=0",
    "UMask=0077",
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "ProtectHome=yes",
    "PrivateTmp=yes",
    "CapabilityBoundingSet=",
    "AmbientCapabilities=",
    "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
    `ReadWritePaths=${systemdQuote(input.proxyDataDir)} ${systemdQuote(input.runDir)}`,
    "",
    "[Install]",
    "WantedBy=multi-user.target",
    "",
  ].join("\n")
}

/** Renders systemd `.socket` units for `scro-gate` (`ui`, `seam`). */
export const renderLaptopGateSockets = (input: LaptopGateSocketInput): LaptopGateSockets => {
  const ipv6 = input.ipv6 !== false
  const magicDns = input.mode === "magicdns"
  // In magicdns mode, the UI serves plain HTTP strictly on loopback, never on tailnetIp.
  const uiTailnetIp = magicDns ? undefined : input.tailnetIp
  return {
    ui: {
      filename: "scro-gate-ui.socket",
      content: renderSystemdSocketUnit({
        description: "scro gate UI listener socket",
        service: "scro-gate.service",
        fdName: "ui",
        streams: loopbackStreams(input.uiPort, ipv6, uiTailnetIp),
        user: input.user,
        group: input.group,
        freeBind: uiTailnetIp !== undefined,
      }),
    },
    seam: {
      filename: "scro-gate-seam.socket",
      content: renderSystemdSocketUnit({
        description: "scro gate seam Unix socket",
        service: "scro-gate.service",
        fdName: "seam",
        streams: [input.seamSocketPath],
        user: input.user,
        group: input.group,
      }),
    },
  }
}

/** Renders the Linux systemd unit `scro-gate.service`. */
export const renderLaptopGateService = (input: LaptopGateServiceInput): string => {
  const envLines = gateEnvVars(input, { includeSocketActivated: true, includeHostPort: false }).map(
    ([k, v]) => `Environment=${systemdEnvQuote(`${k}=${v}`)}`,
  )
  const execParts = [input.gateBinaryPath, ...(input.gateArgs ?? [])].map(systemdQuote).join(" ")
  return [
    "[Unit]",
    "Description=scro gate process (laptop deployment)",
    "Requires=scro-gate-ui.socket scro-gate-seam.socket",
    "After=network.target scro-gate-ui.socket scro-gate-seam.socket",
    "Before=systemd-user-sessions.service",
    "",
    "[Service]",
    "Type=simple",
    `User=${input.user}`,
    `Group=${input.group}`,
    ...envLines,
    `ExecStart=${execParts}`,
    "Restart=always",
    "RestartSec=2",
    "LimitCORE=0",
    "UMask=0077",
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "ProtectHome=yes",
    "PrivateTmp=yes",
    "CapabilityBoundingSet=",
    "AmbientCapabilities=",
    "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
    `ReadWritePaths=${systemdQuote(input.gateDataDir)} ${systemdQuote(input.runDir)}`,
    "",
    "[Install]",
    "WantedBy=multi-user.target",
    "",
  ].join("\n")
}

const renderLaunchDaemonPlist = (input: {
  readonly label: string
  readonly user: string
  readonly group: string
  readonly programArguments: ReadonlyArray<string>
  readonly env: ReadonlyArray<readonly [string, string]>
  readonly logPath?: string | undefined
}): string => {
  const envEntries = input.env.flatMap(([k, v]) => [`    <key>${xmlEscape(k)}</key>`, `    <string>${xmlEscape(v)}</string>`])
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    "<dict>",
    "  <key>Label</key>",
    `  <string>${xmlEscape(input.label)}</string>`,
    "  <key>UserName</key>",
    `  <string>${xmlEscape(input.user)}</string>`,
    "  <key>GroupName</key>",
    `  <string>${xmlEscape(input.group)}</string>`,
    "  <key>ProgramArguments</key>",
    "  <array>",
    ...input.programArguments.map((arg) => `    <string>${xmlEscape(arg)}</string>`),
    "  </array>",
    "  <key>EnvironmentVariables</key>",
    "  <dict>",
    ...envEntries,
    "  </dict>",
    "  <key>RunAtLoad</key>",
    "  <true/>",
    "  <key>KeepAlive</key>",
    "  <true/>",
    "  <key>ThrottleInterval</key>",
    "  <integer>1</integer>",
    // launchd reads Umask in decimal: 63 is 0077, so files the daemons create are private to their user.
    "  <key>Umask</key>",
    "  <integer>63</integer>",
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
    ...(input.logPath !== undefined
      ? ["  <key>StandardErrorPath</key>", `  <string>${xmlEscape(input.logPath)}</string>`]
      : []),
    "</dict>",
    "</plist>",
    "",
  ].join("\n")
}

/** Renders `/Library/LaunchDaemons/dev.scro.proxy.plist`. */
export const renderLaptopProxyLaunchDaemon = (input: LaptopProxyServiceInput): string =>
  renderLaunchDaemonPlist({
    label: "dev.scro.proxy",
    user: input.user,
    group: input.group,
    programArguments: [input.proxyBinaryPath, "serve"],
    env: proxyEnvVars(input, false),
    logPath: input.logPath,
  })

/** Renders `/Library/LaunchDaemons/dev.scro.gate.plist`. */
export const renderLaptopGateLaunchDaemon = (input: LaptopGateServiceInput): string =>
  renderLaunchDaemonPlist({
    label: "dev.scro.gate",
    user: input.user,
    group: input.group,
    programArguments: [input.gateBinaryPath, ...(input.gateArgs ?? [])],
    env: gateEnvVars(input, { includeSocketActivated: false, includeHostPort: true }),
    logPath: input.logPath,
  })
