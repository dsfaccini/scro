/**
 * The proxy process's fetch listener (`SCRO_GATE_PROXY_FETCH_URL`), where the
 * gate process sends the seam secret for the read-through fetch and the
 * passkey read (`proxy/docs/seam.md` §2, §4).
 */
import { BlockList, isIP } from "node:net"
import { Effect } from "effect"
import { InvalidWebConfig } from "./config"

const invalid = (message: string) => Effect.fail(new InvalidWebConfig({ message }))

const privateNetworks = new BlockList()
privateNetworks.addSubnet("127.0.0.0", 8, "ipv4")
privateNetworks.addSubnet("10.0.0.0", 8, "ipv4")
privateNetworks.addSubnet("172.16.0.0", 12, "ipv4")
privateNetworks.addSubnet("192.168.0.0", 16, "ipv4")
privateNetworks.addAddress("::1", "ipv6")
privateNetworks.addSubnet("fc00::", 7, "ipv6")

/**
 * A compose service name, a name under `internal`, the top-level domain reserved for private networks (a Railway or
 * Fly.io service), `localhost`, or a loopback or private address: where plain http keeps the secret off the internet.
 */
const privateHost = (hostname: string) => {
  const address = hostname.replace(/^\[(.*)\]$/, "$1")
  const family = isIP(address)
  if (family === 4) return privateNetworks.check(address, "ipv4")
  if (family === 6) return privateNetworks.check(address, "ipv6")
  return hostname === "localhost" || !hostname.includes(".") || hostname.toLowerCase().endsWith(".internal")
}


/**
 * `path` on the proxy process's fetch listener, whose base URL is
 * `SCRO_GATE_PROXY_FETCH_URL`: the read-through fetch and the passkey read
 * both send the seam secret there.
 */
export const fetchListenerUrl = (url: string, path: string) =>
  Effect.gen(function* () {
    const base = URL.parse(url)
    if (base === null || (base.protocol !== "http:" && base.protocol !== "https:")) {
      return yield* invalid("SCRO_GATE_PROXY_FETCH_URL must be an http or https URL")
    }
    if (base.username !== "" || base.password !== "" || base.search !== "" || base.hash !== "") {
      return yield* invalid("SCRO_GATE_PROXY_FETCH_URL must not carry user info, a query or a fragment")
    }
    if (base.protocol === "http:" && !privateHost(base.hostname)) {
      return yield* invalid(
        "SCRO_GATE_PROXY_FETCH_URL may use http only for a loopback, private, single-label or .internal host; the secret would cross the network in clear text",
      )
    }
    return new URL(`${base.pathname.replace(/\/$/, "")}${path}`, base)
  })

