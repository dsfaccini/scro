/** True iff `origin` uses the cookie-free MagicDNS loopback origin (`http://scro-gate.localhost[:port]`). */
export function isCookieFreeOriginUrl(origin: string): boolean {
  try {
    const url = new URL(origin)
    return url.protocol === "http:" && url.hostname.toLowerCase() === "scro-gate.localhost"
  } catch {
    return false
  }
}
