/** Rule lines the person writes in a flag or in a batch file. */
import { Effect } from "effect"
import { UsageError } from "../operations"
import { parseRule } from "./wire"

const forbiddenPathChars = new Set(["%", "\\", "?", "#", ";"])

/**
 * What is wrong with a rule's path glob, by the rules of the proxy process's
 * `allowlist.Validate`: `*` may stand anywhere in a segment, and `**` only as
 * the whole final segment. `undefined` when it is well-formed.
 */
export const validatePathForm = (path: string): string | undefined => {
  if (!path.startsWith("/")) return 'path must start with "/"'
  if (path === "/") return undefined
  const segments = path.slice(1).split("/")
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i] ?? ""
    if (seg === "") return "path must not contain empty segments or a trailing slash"
    if (seg === "." || seg === "..") return "path must not contain dot segments"
    if (seg === "**") {
      if (i !== segments.length - 1) return '"**" is allowed only as the final segment'
    } else if (seg.includes("**")) {
      return '"**" must be a whole segment'
    }
    for (let j = 0; j < seg.length; j += 1) {
      const code = seg.charCodeAt(j)
      const ch = seg.charAt(j)
      if (code <= 0x20 || code >= 0x7f || forbiddenPathChars.has(ch)) {
        return `path contains a forbidden character ${JSON.stringify(ch)}`
      }
    }
  }
  return undefined
}

/** The rules `texts` write as the vault page does, `METHODS host/path`; `flag` names where they came from in a refusal. */
export const rules = (flag: string, texts: ReadonlyArray<string>) =>
  Effect.forEach(texts, (text) => {
    const rule = parseRule(text)
    const pathProblem = rule === undefined ? undefined : validatePathForm(rule.path)
    if (pathProblem !== undefined) return Effect.fail(new UsageError({ message: `${flag}: ${pathProblem} (got ${JSON.stringify(text)})` }))
    return rule === undefined ||
      rule.methods.some((m) => m !== "*" && !/^[A-Z]+$/.test(m)) ||
      (rule.methods.includes("*") && rule.methods.length > 1)
      ? Effect.fail(
          new UsageError({
            message: `${flag} takes a rule as the vault page writes one, METHODS host/path, such as "POST api.cloudflare.com/client/v4/accounts/*/cfd_tunnel/*/token"; got ${JSON.stringify(text)}`,
          }),
        )
      : Effect.succeed(rule)
  })
