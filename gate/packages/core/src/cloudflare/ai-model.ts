/**
 * Deterministic, catalog-free Workers AI model identifier validation and
 * structural family derivation (`#84`).
 *
 * Zero static vendor or model catalogs (Principle #11).
 */

export const cloudflareModelMaxLength = 200

/**
 * Single pinned anchored grammar for Cloudflare Workers AI model values
 * (both `body.model` and path-route `/ai/run/{model_name+}`):
 * either `@cf/<vendor>/<model>`, `@hf/<vendor>/<model>`, or a lowercase
 * slash-separated model identifier.
 */
export const cloudflareModelPatternSource =
  "^(?:@(?:cf|hf)\\/[a-z0-9][a-z0-9._-]*\\/[a-z0-9][a-z0-9._:-]*|[a-z0-9][a-z0-9._:-]*(?:\\/[a-z0-9][a-z0-9._:-]*)*)$"

const cloudflareModelPattern = new RegExp(cloudflareModelPatternSource)

const cloudflareModelFamilyPattern = /^model\/(@(?:cf|hf)\/[a-z0-9][a-z0-9._-]*)\/[^/]+$/

/**
 * Validates a Cloudflare Workers AI model value (`body.model` or path-route
 * `/ai/run/{model_name+}`).
 * Fails closed on empty strings, values over 200 chars, untrimmed input,
 * glob characters (`*`), control characters, `..`, empty path segments
 * (`//`, leading or trailing `/`), and anything outside the pinned grammar.
 */
export const isValidCloudflareModel = (raw: string): boolean => {
  if (raw.length === 0 || raw.length > cloudflareModelMaxLength) return false
  if (raw !== raw.trim()) return false
  if (raw.includes("*") || raw.includes("..")) return false
  if (raw.startsWith("/") || raw.endsWith("/") || raw.includes("//")) return false
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i)
    if (code <= 0x1f || code === 0x7f) return false
  }
  return cloudflareModelPattern.test(raw)
}

/**
 * Deterministic structural namespace prefix for Workers AI model resources:
 * `"model/@cf/meta/llama-3.1-8b-instruct"` -> `"model/@cf/meta/*"`.
 * Returns `undefined` for non-namespaced or single-segment IDs.
 */
export const cloudflareModelFamily = (resource: string | undefined): string | undefined => {
  if (resource === undefined || resource.includes("..") || resource.includes("*")) return undefined
  const m = cloudflareModelFamilyPattern.exec(resource)
  const prefix = m?.[1]
  return prefix === undefined ? undefined : `model/${prefix}/*`
}

/** Strips the internal `"model/"` resource prefix for UI display labels/chips only. */
export const stripCloudflareModelPrefix = (resource: string): string =>
  resource.startsWith("model/") ? resource.slice("model/".length) : resource
