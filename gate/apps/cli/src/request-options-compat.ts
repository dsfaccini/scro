/**
 * The upgrade hint for `--note`, `--hold-timeout` and `--reply-timeout` when an
 * older token forwarder or proxy process refuses them. Both learned the options
 * in v0.15. A v0.14 forwarder answers the request-context route with `405`, a
 * v0.14 proxy listener answers the options in the proxy username with `407`,
 * and its gate process answers the note route with `404`.
 */

/** Statuses that say the route or method does not exist, so the other side is older. */
const unknownRoute: ReadonlySet<number> = new Set([404, 405])
/** Statuses an older release gives the options, and a current one gives other refusals. */
const maybeOlder: ReadonlySet<number> = new Set([403, 407])

const upgradeHint = (part: "forwarder" | "proxy", status: number): string | undefined => {
  const needs = `--note, --hold-timeout and --reply-timeout need a ${part === "forwarder" ? "token forwarder" : "scro proxy"} v0.15 or later`
  const fix =
    part === "forwarder" ? "upgrade it with sudo scro setup forwarder --user <user> --upgrade" : "upgrade the scro proxy"
  if (unknownRoute.has(status)) return `${needs}: ${fix}, or drop the options`
  if (maybeOlder.has(status)) return `${needs}: if it is older, ${fix}, or drop the options`
  return undefined
}

/** `message`, followed by the upgrade hint when `status` is one an older `part` answers the options with. */
export const withUpgradeHint = (part: "forwarder" | "proxy", status: number, message: string): string => {
  const hint = upgradeHint(part, status)
  return hint === undefined ? message : `${message.replace(/[.\s]+$/, "")}. ${hint}`
}

/** The refusal when a proxy takes the token alone but not with the options beside it. */
export const proxyTooOldForOptions =
  "the scro proxy refused --hold-timeout and --reply-timeout: they need a scro proxy v0.15 or later. Upgrade the scro proxy, or drop the options"
