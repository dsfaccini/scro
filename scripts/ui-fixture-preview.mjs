#!/usr/bin/env node
// Unified fixture-driven UI preview & automated layout-defect gate wrapper.
// Delegates to `gate/e2e/src/rehearse/ui-preview/cli.ts` via Bun while resolving
// relative `--fixture` and `--out` paths from the caller's working directory.

import { spawnSync } from "node:child_process"
import path from "node:path"
import { fileURLToPath } from "node:url"

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const gateDir = path.join(repoRoot, "gate")
const callerCwd = process.cwd()

const VALUE_FLAGS = new Set(["--pack", "--surface", "--filter"])
const PATH_FLAGS = new Set(["--fixture", "-f", "--out", "-o"])
const rawArgs = process.argv.slice(2)
const forwarded = []
for (let i = 0; i < rawArgs.length; i++) {
  const arg = rawArgs[i]
  if (PATH_FLAGS.has(arg) && i + 1 < rawArgs.length && !rawArgs[i + 1].startsWith("-")) {
    forwarded.push(arg, path.resolve(callerCwd, rawArgs[++i]))
  } else if (VALUE_FLAGS.has(arg) && i + 1 < rawArgs.length && !rawArgs[i + 1].startsWith("-")) {
    forwarded.push(arg, rawArgs[++i])
  } else if (arg.startsWith("--fixture=")) {
    forwarded.push(`--fixture=${path.resolve(callerCwd, arg.slice("--fixture=".length))}`)
  } else if (arg.startsWith("--out=")) {
    forwarded.push(`--out=${path.resolve(callerCwd, arg.slice("--out=".length))}`)
  } else if (!arg.startsWith("-")) {
    forwarded.push(path.resolve(callerCwd, arg))
  } else {
    forwarded.push(arg)
  }
}

const result = spawnSync("bun", ["e2e/src/rehearse/ui-preview/cli.ts", ...forwarded], {
  cwd: gateDir,
  stdio: "inherit",
})

if (result.error) {
  console.error(`ui-fixture-preview: failed to start bun: ${result.error.message}`)
  process.exit(2)
}
process.exit(result.status ?? 1)
