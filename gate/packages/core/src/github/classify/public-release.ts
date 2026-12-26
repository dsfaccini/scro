/**
 * Matching for anonymous public GitHub release asset downloads handled outside
 * the authenticated GitHub gate:
 * - Initial `GET https://github.com/<OWNER>/<REPO>/releases/download/<TAG>/<ASSET>`
 *   sent anonymously by the proxy without a vaulted credential, `Authorization`,
 *   or `Cookie`, returning only a validated HTTPS 302/307 redirect to
 *   `release-assets.githubusercontent.com`.
 * - Direct `GET https://release-assets.githubusercontent.com/...` bypassed via
 *   `NO_PROXY` without a vaulted credential.
 *
 * Neither route is classified by `/v1/authorize`, so the GitHub gate never
 * attaches a vaulted token to either.
 */
import type { CanRequest } from "../agent-api"
import { methodOverrideHeaders } from "./canonical"
import { decodeUtf8 } from "./json"

export const releaseAssetsHost = "release-assets.githubusercontent.com"

const emptyBodySha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
const ownerOrRepoSegment = /^[A-Za-z0-9_.-]+$/
const unreservedChar = /^[A-Za-z0-9\-._~]$/
const releasePathChar = /^[A-Za-z0-9\-._~!$&'()*+,=:@]$/
const hexPair = /^[0-9A-Fa-f]{2}$/

const isOwnerOrRepoSegment = (seg: string): boolean =>
  seg !== "" && seg !== "." && seg !== ".." && ownerOrRepoSegment.test(seg)

const isReleaseSegment = (seg: string): boolean => {
  if (seg === "" || seg === "." || seg === "..") return false
  const bytes: Array<number> = []
  for (let i = 0; i < seg.length; i++) {
    const ch = seg[i]
    if (ch === undefined) return false
    if (ch !== "%") {
      if (!releasePathChar.test(ch)) return false
      bytes.push(ch.charCodeAt(0))
      continue
    }
    const hex = seg.slice(i + 1, i + 3)
    if (!hexPair.test(hex)) return false
    const byte = Number.parseInt(hex, 16)
    const char = String.fromCharCode(byte)
    if (
      unreservedChar.test(char) ||
      byte === 0x2f ||
      byte === 0x5c ||
      byte === 0x25 ||
      byte === 0x3b ||
      byte < 0x20 ||
      byte === 0x7f
    ) {
      return false
    }
    bytes.push(byte)
    i += 2
  }
  const decoded = decodeUtf8(new Uint8Array(bytes))
  return decoded !== undefined && decoded !== "." && decoded !== ".."
}

const hasControlOrBackslash = (value: string): boolean => {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code <= 0x20 || code >= 0x7f || code === 0x5c) return true
  }
  return false
}

export type PublicReleaseAssetRoute = "github-redirect" | "cdn-direct"

/**
 * Reports whether a raw `scro policy check --request` query matches the
 * anonymous public GitHub release asset redirect or its direct CDN download.
 */
export const matchPublicReleaseAssetRequest = (query: CanRequest): PublicReleaseAssetRoute | undefined => {
  if (query.method.toUpperCase() !== "GET") return undefined
  if (query.bodyBase64 !== "" || query.bodyTruncated || query.bodySha256 !== emptyBodySha256) return undefined
  for (const name of Object.keys(query.headers)) {
    if (methodOverrideHeaders.includes(name.toLowerCase())) return undefined
  }
  const url = query.url
  if (!url.startsWith("https://") || url.includes("#") || hasControlOrBackslash(url)) return undefined
  const rest = url.slice("https://".length)
  const pathStart = rest.indexOf("/")
  if (pathStart <= 0) return undefined
  const authority = rest.slice(0, pathStart).toLowerCase()
  if (authority.includes("@")) return undefined
  const target = rest.slice(pathStart)

  if (authority === releaseAssetsHost || authority === `${releaseAssetsHost}:443`) {
    return "cdn-direct"
  }
  if (authority !== "github.com" && authority !== "github.com:443") return undefined
  if (target.includes("?")) return undefined
  const segs = target.slice(1).split("/")
  if (segs.length !== 6) return undefined
  const [owner, repo, rel, dl, tag, asset] = segs
  if (
    owner === undefined ||
    repo === undefined ||
    tag === undefined ||
    asset === undefined ||
    rel !== "releases" ||
    dl !== "download"
  ) {
    return undefined
  }
  if (!isOwnerOrRepoSegment(owner) || !isOwnerOrRepoSegment(repo)) return undefined
  if (!isReleaseSegment(tag) || !isReleaseSegment(asset)) return undefined
  return "github-redirect"
}
