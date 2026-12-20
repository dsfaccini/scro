import { existsSync } from "node:fs"
import { delimiter, join } from "node:path"
import { fileURLToPath } from "node:url"

export const repoRoot = fileURLToPath(new URL("../..", import.meta.url))

/**
 * A PATH for a child built from scratch: each named tool where the caller's
 * PATH finds it, such as Homebrew's on a Mac, then the system's tools.
 */
export const toolPath = (...names: ReadonlyArray<string>): string => {
  const dirs = (process.env["PATH"] ?? "").split(delimiter).filter((dir) => dir !== "")
  const found = names.flatMap((name) => dirs.find((dir) => existsSync(join(dir, name))) ?? [])
  return [...new Set([...found, "/usr/bin", "/bin"])].join(delimiter)
}

/** The release smoke requires a supplied executable and its expected version. */
export const releaseCli = process.env["SCRO_E2E_CLI"]
export const releaseCliVersion = process.env["SCRO_E2E_CLI_VERSION"]
export const releaseSmoke = releaseCli !== undefined || releaseCliVersion !== undefined
export const scroBinary = releaseCli ?? join(repoRoot, "apps", "cli", "dist", "scro")
