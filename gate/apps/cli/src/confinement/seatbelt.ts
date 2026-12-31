/**
 * macOS Seatbelt (SBPL) profile generator for opt-in local confinement.
 *
 * Derives all path and loopback-port rules from the canonical
 * `ConfinementPolicy` IR (`policy.ts`). Uses `(version 1) (allow default)` with:
 * - individual `(deny network-outbound (remote ip "localhost:<port>"))` rules
 *   for the forwarder management port, every sibling lease pool port, and any
 *   other forwarder port configured in `~/.config/scro/env*`,
 * - canonicalized `realpath` file denials on `~/.config/scro` (and the
 *   forwarder token store), keeping only public CA files readable (read-only),
 * - write denials on high-value persistence targets, `.git/config*`, and
 *   `<gitHooksDir>`.
 */
import {
  buildConfinementPolicy,
  type ConfinementPolicy,
  DARWIN_TOKENS_DIR,
  discoverOtherForwarderPorts,
  type PolicyLeaseInfo,
} from "./policy"

export { DARWIN_TOKENS_DIR, discoverOtherForwarderPorts }

export const SEATBELT_BINARY = "/usr/bin/sandbox-exec"

export type SeatbeltLeaseInfo = PolicyLeaseInfo

export interface SeatbeltProfileInput {
  readonly home: string
  readonly cwd: string
  readonly lease: SeatbeltLeaseInfo
  readonly extraDeniedPorts?: ReadonlyArray<number>
  readonly tokensDir?: string
  readonly policy?: ConfinementPolicy
}

const hasControlChar = (value: string): boolean => {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code <= 0x1f || code === 0x7f) return true
  }
  return false
}

/** Rejects NUL, CR, LF, and ASCII control characters before embedding a path in SBPL. */
export const assertSafeSbplPath = (path: string): string => {
  if (hasControlChar(path)) {
    throw new Error(`scro: refusing to embed path with control characters in Seatbelt profile`)
  }
  return path
}

/** Escapes backslashes and double quotes for an SBPL string literal after rejecting control chars. */
export const escapeSbplString = (path: string): string =>
  assertSafeSbplPath(path).replaceAll("\\", "\\\\").replaceAll('"', '\\"')

/** Renders a Seatbelt SBPL profile string from an already-built `ConfinementPolicy`. */
export const renderSeatbeltProfile = (policy: ConfinementPolicy): string => {
  const lines: Array<string> = ["(version 1)", "(allow default)"]

  for (const denied of policy.network.deniedPorts) {
    lines.push(`(deny network-outbound (remote ip "localhost:${denied.port}"))`)
  }

  for (const rule of policy.filesystem) {
    if (rule.category === "other") continue
    const escaped = escapeSbplString(rule.path)
    if (rule.category === "scro-secrets") {
      lines.push(`(deny file-read* file-write* (subpath "${escaped}"))`)
      lines.push(`(allow file-read-metadata (literal "${escaped}"))`)
      continue
    }
    if (rule.category === "scro-ca") {
      lines.push(`(allow file-read* (${rule.match} "${escaped}"))`)
      lines.push(`(deny file-write* (${rule.match} "${escaped}"))`)
      continue
    }
    if (rule.category === "tokens-store") {
      // Always deny unconditionally so creating/populating the store later stays blocked.
      lines.push(`(deny file-read* file-write* (subpath "${escaped}"))`)
      continue
    }
    if (rule.write === "deny" && rule.read === "allow") {
      lines.push(`(deny file-write* (${rule.match} "${escaped}"))`)
    }
  }

  return `${lines.join("\n")}\n`
}

/**
 * Generates a Seatbelt SBPL profile string for one leased Darwin session.
 * All paths are validated against control characters, canonicalized via
 * `realpath`, and escaped before interpolation.
 */
export const buildSeatbeltProfile = async (input: SeatbeltProfileInput): Promise<string> => {
  const policy =
    input.policy ??
    (await buildConfinementPolicy({
      home: input.home,
      cwd: input.cwd,
      backend: "darwin-seatbelt",
      lease: input.lease,
      ...(input.extraDeniedPorts === undefined ? {} : { extraDeniedPorts: input.extraDeniedPorts }),
      ...(input.tokensDir === undefined ? {} : { tokensDir: input.tokensDir }),
    }))
  return renderSeatbeltProfile(policy)
}

/** Builds argv for spawning `/usr/bin/sandbox-exec` directly without a shell wrapper. */
export const buildSeatbeltArgs = (profile: string, command: ReadonlyArray<string>): ReadonlyArray<string> => [
  "-p",
  profile,
  "--",
  ...command,
]
