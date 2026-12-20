import { closeSync, constants, fstatSync, openSync, readFileSync, realpathSync } from "node:fs"
import { isAbsolute, relative, sep } from "node:path"

export const parseConfig = (text: string): ReadonlyMap<string, string> => {
  const config = new Map<string, string>()
  for (const line of text.split("\n").map((line) => line.trim())) {
    const at = line.indexOf("=")
    if (line.startsWith("#") || at < 1) continue
    const key = line.slice(0, at).trim()
    if (key === "CANARY_SCRATCH_OWNER" && config.has(key)) throw new Error("CANARY_SCRATCH_OWNER must be set once")
    config.set(key, line.slice(at + 1).trim())
  }
  return config
}

/** The operator supplies a private config outside the checkout. Read the same file whose metadata was checked. */
export const readConfig = (path: string, checkout: string) => {
  const resolved = realpathSync(path)
  const location = relative(realpathSync(checkout), resolved)
  if (!location.startsWith(`..${sep}`) && !isAbsolute(location)) {
    throw new Error("The canary config must be outside the repository")
  }
  const fd = openSync(resolved, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const info = fstatSync(fd)
    if (!info.isFile() || info.uid !== process.getuid?.() || (info.mode & 0o077) !== 0) {
      throw new Error("The canary config must be a regular file you own with no group or other permissions")
    }
    return { path: resolved, config: parseConfig(readFileSync(fd, "utf8")) }
  } finally {
    closeSync(fd)
  }
}

export const required = (config: ReadonlyMap<string, string>, key: string): string => {
  const value = config.get(key)
  if (value === undefined || value === "") throw new Error(`${key} is missing from the config`)
  return value
}

const ownerPattern = /^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$/

export const scratchOwner = (config: ReadonlyMap<string, string>): string => {
  const owner = required(config, "CANARY_SCRATCH_OWNER")
  if (!ownerPattern.test(owner)) throw new Error("CANARY_SCRATCH_OWNER must be a GitHub login")
  return owner.toLowerCase()
}
