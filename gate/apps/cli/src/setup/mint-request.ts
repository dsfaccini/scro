/**
 * `scro mint-request`: the mint request for this agent machine (C150), the vault page's link
 * `https://<vault host>/#mint=<agent id>&cidr=<IPv4>/32&host=<proxy host>`. The page opens the
 * mint form filled from it and reads it with `parseLinkFragment`
 * (`proxy/internal/admin/assets/vault.js`); both sides pin
 * `proxy/docs/testdata/link_fragments.json`. It holds no secret.
 *
 * Before its first mint the machine has no capability token, so it cannot ask the proxy process
 * which address it sees. The source CIDR is the machine's tailnet address, and only when the
 * proxy host resolves into the tailnet, so the proxy process sees that address. Otherwise the
 * request leaves it out and says why; it never asks an outside service for a public address.
 */
import { execFile } from "node:child_process"
import { lookup } from "node:dns/promises"
import { Context, Duration, Effect, Layer } from "effect"
import { terminalQr } from "../terminal-qr"

/** What the agent machine's network says about itself. */
export class MachineNetwork extends Context.Service<
  MachineNetwork,
  {
    /** The first line `tailscale ip -4` prints, or undefined when Tailscale is missing, stopped or prints nothing. */
    readonly tailnetIPv4: Effect.Effect<string | undefined>
    /** The IPv4 addresses `host` resolves to here, empty when it does not resolve. */
    readonly resolveIPv4: (host: string) => Effect.Effect<ReadonlyArray<string>>
  }
>()("@scro/cli/setup/MachineNetwork") {
  static readonly layer = Layer.succeed(
    MachineNetwork,
    MachineNetwork.of({
      tailnetIPv4: Effect.callback<string | undefined>((resume) => {
        const child = execFile("tailscale", ["ip", "-4"], { timeout: 5_000, maxBuffer: 4096 }, (error, stdout) =>
          resume(Effect.succeed(error === null ? stdout.split("\n")[0]?.trim() || undefined : undefined)),
        )
        child.stdin?.end()
      }),
      resolveIPv4: (host) =>
        Effect.tryPromise(() => lookup(host, { family: 4, all: true })).pipe(
          Effect.map((found) => found.map((a) => a.address)),
          Effect.timeout(Duration.seconds(5)),
          Effect.orElseSucceed((): ReadonlyArray<string> => []),
        ),
    }),
  )
}

/** The agent id rule (`AGENT_ID` in vault.js). */
export const agentIdPattern = /^[a-z0-9][a-z0-9._-]{0,63}$/
export const agentIdRule = "1 to 64 of a-z, 0-9, '.', '_', '-', starting with a lowercase letter or digit"

/**
 * Turns text into a valid lowercase agent id, or `""` when nothing is left
 * (`suggestAgentId` in `proxy/internal/admin/assets/vault.js`, C102).
 */
export const suggestAgentId = (text: string): string =>
  text
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^[^a-z0-9]+/, "")
    .slice(0, 64)

/** A host name in lower case without a port (`hostNameValid` in vault.js). */
const hostLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
export const hostNameValid = (host: string) => host.length <= 253 && host.split(".").every((label) => hostLabel.test(label))

/** Parses `https://host[:port]` from `GET /v1/agents`'s `vault_origin`, or `undefined` when invalid. */
export const parseVaultOrigin = (origin: string): { readonly vaultHost: string; readonly vaultPort?: string } | undefined => {
  try {
    const parsed = new URL(origin)
    const host = parsed.hostname.toLowerCase()
    if (parsed.protocol !== "https:" || !hostNameValid(host)) return undefined
    if (parsed.pathname !== "/" && parsed.pathname !== "") return undefined
    if (parsed.search !== "" || parsed.hash !== "" || parsed.username !== "" || parsed.password !== "") return undefined
    return parsed.port === "" ? { vaultHost: host } : { vaultHost: host, vaultPort: parsed.port }
  } catch {
    return undefined
  }
}
const ipv4Pattern = /^(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}$/
/** Tailscale gives each node an address in 100.64.0.0/10. */
const inTailnet = (ip: string) => {
  const [a, b] = ip.split(".").map(Number)
  return ipv4Pattern.test(ip) && a === 100 && b !== undefined && b >= 64 && b < 128
}

export interface MintRequest {
  readonly url: string
  readonly agentId: string
  /** The machine's tailnet address with /32, or null when the request leaves the source CIDR out. */
  readonly cidr: string | null
  readonly host: string
  /** Why the request leaves the source CIDR out. */
  readonly noCidr?: string
}

export type MintRequestResult = { readonly _tag: "Request"; readonly request: MintRequest } | { readonly _tag: "Refused"; readonly reason: string }

const refused = (reason: string): MintRequestResult => ({ _tag: "Refused", reason })

/** The mint request for `agent`, on the vault page at `vaultHost` (and optional `vaultPort`), with the proxy host `proxyHost`, else the vault host. */
export const mintRequest = (input: {
  readonly agent: string
  readonly vaultHost: string
  readonly vaultPort?: string | undefined
  readonly proxyHost?: string | undefined
}) =>
  Effect.gen(function* () {
    const { agent, vaultHost, vaultPort } = input
    const host = input.proxyHost ?? vaultHost
    if (!agentIdPattern.test(agent)) {
      const suggestion = suggestAgentId(agent)
      return refused(
        `--agent ${JSON.stringify(agent)} is not a machine name: ${agentIdRule}${suggestion === "" ? "" : ` (try ${suggestion})`}`,
      )
    }
    const hosts: ReadonlyArray<readonly [string, string]> = [["--vault-host", vaultHost], ["--proxy-host", host]]
    for (const [flag, name] of hosts) {
      if (!hostNameValid(name)) return refused(`${flag} ${JSON.stringify(name)} is not a host name in lower case, such as vault.example.com, without https:// or a port`)
    }
    if (vaultPort !== undefined && (!/^[1-9]\d{0,4}$/.test(vaultPort) || Number(vaultPort) > 65535)) {
      return refused(`vault port ${JSON.stringify(vaultPort)} is not a valid port number`)
    }
    const network = yield* MachineNetwork
    const own = yield* network.tailnetIPv4
    const tailnetOwn = own !== undefined && inTailnet(own) ? own : undefined
    const seen = tailnetOwn === undefined ? [] : yield* network.resolveIPv4(host)
    const noCidr =
      tailnetOwn === undefined
        ? "Tailscale gave this machine no tailnet IPv4 address (tailscale ip -4)"
        : seen.length === 0
          ? `${host} does not resolve here`
          : seen.every(inTailnet)
            ? undefined
            : `${host} resolves to ${seen.join(", ")}, outside the tailnet, so the proxy process does not see this machine's tailnet address`
    const cidr = noCidr === undefined && tailnetOwn !== undefined ? `${tailnetOwn}/32` : null
    const authority = vaultPort === undefined ? vaultHost : `${vaultHost}:${vaultPort}`
    const request: MintRequest = {
      url: `https://${authority}/#mint=${agent}${cidr === null ? "" : `&cidr=${cidr}`}&host=${host}`,
      agentId: agent,
      cidr,
      host,
      ...(noCidr === undefined ? {} : { noCidr }),
    }
    return { _tag: "Request", request } satisfies MintRequestResult
  })

/** What `scro mint-request` prints: the QR code, the URL, and what the person does with it. */
export const mintRequestLines = (request: MintRequest): ReadonlyArray<string> => [
  ...terminalQr(request.url),
  request.url,
  [
    "Scan the QR code on the approver device, or open the URL there. The vault page opens its mint form filled with",
    `machine name ${request.agentId}${request.cidr === null ? "" : `, source CIDR ${request.cidr}`} and proxy host ${request.host}.`,
    "Tick the credentials there and add it with your passkey. The link holds no secret.",
  ].join(" "),
  ...(request.noCidr === undefined
    ? []
    : [`No source CIDR: ${request.noCidr}. The token binds to the address of its first use instead.`]),
]
