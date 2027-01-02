/**
 * Where a person's request to scro came from, to compare with the agent's
 * address the proxy process reports (spar-07 H6). A hint, never a security check:
 * behind a proxy either side may be the proxy's address.
 */

/** One textual form per address: lower case, IPv4-mapped IPv6 unmapped, no zone. */
export const normalizeAddress = (address: string): string =>
  address
    .trim()
    .toLowerCase()
    .replace(/%.*$/, "")
    .replace(/^::ffff:(?=[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$)/, "")

/**
 * The client address of `request`: when `trustProxy` is true, the rightmost
 * `X-Forwarded-For` entry (added by the reverse proxy in front of scro), else
 * the peer address the Node server saw (srvx's or the native listener's `ip`).
 */
export const clientAddress = (request: Request, trustProxy = true): string | undefined => {
  const forwarded = trustProxy
    ? (request.headers.get("x-forwarded-for") ?? "")
        .split(",")
        .map((entry) => entry.trim())
        .filter((entry) => entry !== "")
        .at(-1)
    : undefined
  const peer = "ip" in request && typeof request.ip === "string" ? request.ip : undefined
  const address = forwarded ?? peer
  return address === undefined || address === "" ? undefined : normalizeAddress(address)
}

const ipv4 = /^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/

/**
 * Whether one machine, not a whole home network, has this address: a
 * loopback, private or link-local IPv4 address, or any IPv6 address, which
 * home networks do not share between devices. A public IPv4 address is
 * shared by every device behind the same NAT.
 */
export const singleHostAddress = (address: string): boolean => {
  const v4 = ipv4.exec(address)
  if (v4 === null) return address.includes(":")
  const a = Number(v4[1])
  const b = Number(v4[2])
  return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254)
}

/**
 * How the approver's address compares with the agent's (spar-07 H6, persona-02
 * §3): `no` when they differ or either is unknown; `host` when they are the
 * same address that only one machine has (`singleHostAddress`); `network`
 * when they are the same public IPv4 address, which a phone and a laptop on
 * one home network share.
 */
export type AddressMatch = "no" | "network" | "host"

export const addressMatch = (agentAddr: string | null, approverAddr: string | undefined): AddressMatch => {
  if (agentAddr === null || approverAddr === undefined) return "no"
  const agent = normalizeAddress(agentAddr)
  if (agent !== approverAddr) return "no"
  return singleHostAddress(agent) ? "host" : "network"
}
