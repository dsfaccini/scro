/**
 * Refreshes the managed CLI shims after `scro self upgrade`. The upgraded
 * binary owns the new shim bytes, so it does the writing, through the same
 * `scro setup <cli> --shim` a person runs. Only files whose complete bytes scro
 * shipped are touched: a modified, unrelated or symlinked file stays as it is.
 */
import { join } from "node:path"
import type { CommandResult } from "../gateway/setup"
import { awsShimConfig } from "./aws"
import { wranglerShimConfig } from "./cloudflare"
import { e2bShimConfig } from "./e2b"
import { flyctlShimConfig, flyShimConfig } from "./fly"
import { gcloudShimConfig } from "./gcloud"
import { ghShimConfig } from "./gh"
import { hcloudShimConfig } from "./hcloud"
import { defaultShimDir, inspectShimPath, type ShimConfig } from "./managed-shim"
import { railwayShimConfig } from "./railway"

export interface ShimRefresh {
  /** The commands whose shims the upgraded binary wrote or found current. */
  readonly refreshed: ReadonlyArray<string>
  /** Where the upgraded binary kept the shims it replaced, in its own words. */
  readonly notes: ReadonlyArray<string>
  readonly warnings: ReadonlyArray<string>
}

/**
 * Each `scro setup` subcommand with the shims it manages together. `shimOnly`
 * is false for a subcommand that also rewrites the CLI's own config, which an
 * upgrade must not do unasked.
 */
const shimSetups: ReadonlyArray<{
  readonly subcommand: string
  readonly shims: ReadonlyArray<ShimConfig>
  readonly shimOnly: boolean
}> = [
  { subcommand: "gh", shims: [ghShimConfig], shimOnly: true },
  { subcommand: "cloudflare", shims: [wranglerShimConfig], shimOnly: true },
  { subcommand: "hcloud", shims: [hcloudShimConfig], shimOnly: true },
  { subcommand: "railway", shims: [railwayShimConfig], shimOnly: true },
  { subcommand: "fly", shims: [flyShimConfig, flyctlShimConfig], shimOnly: true },
  { subcommand: "e2b", shims: [e2bShimConfig], shimOnly: true },
  { subcommand: "aws", shims: [awsShimConfig], shimOnly: false },
  { subcommand: "gcloud", shims: [gcloudShimConfig], shimOnly: false },
]

export const refreshManagedShims = async (input: {
  readonly home: string
  /** Runs the upgraded binary with these arguments. */
  readonly run: (args: ReadonlyArray<string>) => Promise<CommandResult>
}): Promise<ShimRefresh> => {
  const dir = defaultShimDir(input.home)
  const refreshed: Array<string> = []
  const notes: Array<string> = []
  const warnings: Array<string> = []
  for (const { subcommand, shims, shimOnly } of shimSetups) {
    const states = await Promise.all(shims.map((shim) => inspectShimPath(join(dir, shim.command), shim)))
    const shipped = states.filter((state) => state._tag === "Current" || state._tag === "ManagedOther")
    const outdated = states.some((state) => state._tag === "ManagedOther")
    const command = `scro setup ${subcommand} --shim`
    const names = shims.map((shim) => shim.command).join(" and ")
    // A subcommand installs all its shims, so it runs only where the person already has every one.
    if (shimOnly && shipped.length === shims.length) {
      const result = await input.run(["setup", subcommand, "--shim"])
      if (result.code === 0) {
        refreshed.push(...shims.map((shim) => shim.command))
        notes.push(...result.stdout.split("\n").filter((line) => line.includes(".scro-backup-")))
      } else {
        const reason = result.stderr.trim() || result.stdout.trim() || `exit ${result.code}`
        warnings.push(`could not refresh the managed ${names} shim (${reason}). Run ${command}`)
      }
    } else if (!shimOnly && shipped.length > 0) {
      // Only the upgraded binary knows its own shim bytes, so this one cannot tell whether they changed.
      warnings.push(`the managed ${names} shim may be from an older scro. Run ${command}`)
    } else if (outdated) {
      warnings.push(`the managed ${names} shim is from an older scro. Run ${command}`)
    }
  }
  return { refreshed, notes, warnings }
}
