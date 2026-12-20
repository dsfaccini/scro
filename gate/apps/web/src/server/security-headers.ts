import { randomBytes } from "node:crypto"

/** A fresh CSP nonce for one response. Scripts the page renders carry it. */
export const createNonce = (): string => randomBytes(16).toString("base64")

/**
 * The headers every response carries. `frame-ancestors 'none'` stops another
 * site from framing an approval page. Every page the gate process serves is
 * on the UI origin, which never calls WebAuthn (C3): the Permissions-Policy
 * turns it off, so a compromised UI cannot ask for a passkey at all
 * (`proxy/docs/design/ui-merge.md` §5).
 */
export const securityHeaders = (nonce: string): Record<string, string> => ({
  "content-security-policy": [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}'`,
    `style-src 'self' 'nonce-${nonce}'`,
    "img-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; "),
  "permissions-policy": "publickey-credentials-get=(), publickey-credentials-create=()",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-robots-tag": "noindex, nofollow",
})

export const robotsTxt = "User-agent: *\nDisallow: /\n"

/** Answers `GET` / `HEAD` `/robots.txt` so crawlers never index the gate app. */
export const robotsResponse = (request: Request): Response | null => {
  if (request.method !== "GET" && request.method !== "HEAD") return null
  if (new URL(request.url).pathname !== "/robots.txt") return null
  return new Response(request.method === "HEAD" ? null : robotsTxt, {
    status: 200,
    headers: { "content-type": "text/plain; charset=utf-8" },
  })
}

/**
 * Sets the security headers on `response`. Only a response whose headers are
 * immutable (`Response.redirect`, a fetched response) is copied: copying a
 * srvx static file response wraps its file stream in a second body, and the
 * server crashes after sending it.
 */
export const withSecurityHeaders = (response: Response, nonce: string): Response => {
  const entries = Object.entries(securityHeaders(nonce))
  try {
    for (const [name, value] of entries) response.headers.set(name, value)
    return response
  } catch {
    const headers = new Headers(response.headers)
    for (const [name, value] of entries) headers.set(name, value)
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers })
  }
}
