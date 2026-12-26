/**
 * CLI entrypoint for `bun run preview:ui` (and `scripts/ui-fixture-preview.mjs`).
 *
 * Usage:
 *   bun run preview:ui [--pack smoke|all-gates] [--fixture <file.json> ...]
 *                      [--out <dir>] [--surface both|gate|vault]
 *                      [--filter <substr>] [--skip-build] [--list]
 */
import { mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { runUiPreview } from "./runner"
import { parseFixtureJson, type PreviewFixture, type PreviewSurface } from "./schema"
import { ALL_GATES_FIXTURES, SMOKE_FIXTURES } from "./smoke-fixtures"

export interface PreviewCliArgs {
  readonly list: boolean
  readonly pack: "smoke" | "all-gates"
  readonly fixtureFiles: ReadonlyArray<string>
  readonly outDir: string | undefined
  readonly surface: "both" | PreviewSurface
  readonly filter: string | undefined
  readonly skipBuild: boolean
}

export const parsePreviewCliArgs = (argv: ReadonlyArray<string>): PreviewCliArgs => {
  let list = false
  let pack: "smoke" | "all-gates" = "smoke"
  const fixtureFiles: Array<string> = []
  let outDir: string | undefined
  let surface: "both" | PreviewSurface = "both"
  let filter: string | undefined
  let skipBuild = false

  const takeValue = (flag: string, i: number): { readonly val: string; readonly nextIdx: number } => {
    const val = argv[i + 1]
    if (val === undefined || val.startsWith("-")) {
      throw new Error(`${flag} requires a value`)
    }
    return { val, nextIdx: i + 1 }
  }

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === undefined) continue
    if (arg === "--list" || arg === "-l" || arg === "--help" || arg === "-h") {
      list = true
    } else if (arg === "--skip-build") {
      skipBuild = true
    } else if (arg === "--pack") {
      const { val, nextIdx } = takeValue("--pack", i)
      i = nextIdx
      if (val !== "smoke" && val !== "all-gates") {
        throw new Error(`--pack must be "smoke" or "all-gates", got ${JSON.stringify(val)}`)
      }
      pack = val
    } else if (arg.startsWith("--pack=")) {
      const val = arg.slice("--pack=".length)
      if (val !== "smoke" && val !== "all-gates") {
        throw new Error(`--pack must be "smoke" or "all-gates", got ${JSON.stringify(val)}`)
      }
      pack = val
    } else if (arg === "--fixture" || arg === "-f") {
      const { val, nextIdx } = takeValue(arg, i)
      i = nextIdx
      fixtureFiles.push(val)
    } else if (arg.startsWith("--fixture=")) {
      fixtureFiles.push(arg.slice("--fixture=".length))
    } else if (arg === "--out" || arg === "-o") {
      const { val, nextIdx } = takeValue(arg, i)
      i = nextIdx
      outDir = val
    } else if (arg.startsWith("--out=")) {
      outDir = arg.slice("--out=".length)
    } else if (arg === "--surface") {
      const { val, nextIdx } = takeValue("--surface", i)
      i = nextIdx
      if (val !== "both" && val !== "gate" && val !== "vault") {
        throw new Error(`--surface must be "both", "gate", or "vault", got ${JSON.stringify(val)}`)
      }
      surface = val
    } else if (arg.startsWith("--surface=")) {
      const val = arg.slice("--surface=".length)
      if (val !== "both" && val !== "gate" && val !== "vault") {
        throw new Error(`--surface must be "both", "gate", or "vault", got ${JSON.stringify(val)}`)
      }
      surface = val
    } else if (arg === "--filter") {
      const { val, nextIdx } = takeValue("--filter", i)
      i = nextIdx
      filter = val
    } else if (arg.startsWith("--filter=")) {
      filter = arg.slice("--filter=".length)
    } else if (arg.startsWith("-")) {
      throw new Error(`unknown flag: ${arg}`)
    } else {
      fixtureFiles.push(arg)
    }
  }

  return { list, pack, fixtureFiles, outDir, surface, filter, skipBuild }
}

const usage = (): string =>
  [
    "Usage: bun run preview:ui [options] [fixture.json ...]",
    "",
    "Options:",
    "  --pack smoke|all-gates   Built-in fixture pack when no --fixture file is passed (default: smoke)",
    "  --fixture, -f <path>     Load arbitrary JSON fixture or fixture pack (repeatable)",
    "  --out, -o <dir>          Output directory for PNG screenshots, report.json, and index.html",
    "  --surface both|gate|vault Limit checks to one surface (default: both)",
    "  --filter <substring>     Run only fixtures whose id includes <substring>",
    "  --skip-build             Reuse existing gate/apps/web/dist/server/server.js when present",
    "  --list, -l               List built-in fixtures and exit",
    "",
    "Built-in smoke fixtures:",
    ...SMOKE_FIXTURES.map((f) => `  ${f.id.padEnd(32)} [${f.kind}] ${f.title}`),
    "",
    "Additional all-gates fixtures:",
    ...ALL_GATES_FIXTURES.slice(SMOKE_FIXTURES.length).map((f) => `  ${f.id.padEnd(32)} [${f.kind}] ${f.title}`),
  ].join("\n")

const loadFixtures = (args: PreviewCliArgs): ReadonlyArray<PreviewFixture> => {
  const base: Array<PreviewFixture> =
    args.fixtureFiles.length > 0
      ? args.fixtureFiles.flatMap((file) => {
          const full = resolve(file)
          return [...parseFixtureJson(readFileSync(full, "utf8"), full)]
        })
      : [...(args.pack === "all-gates" ? ALL_GATES_FIXTURES : SMOKE_FIXTURES)]

  const filtered =
    args.filter === undefined
      ? base
      : base.filter((f) => f.id.includes(args.filter ?? ""))
  if (filtered.length === 0) {
    throw new Error(`no fixtures matched${args.filter !== undefined ? ` filter ${JSON.stringify(args.filter)}` : ""}`)
  }
  return filtered
}

const main = async (): Promise<void> => {
  let args: PreviewCliArgs
  try {
    args = parsePreviewCliArgs(process.argv.slice(2))
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error))
    console.error(usage())
    process.exitCode = 2
    return
  }

  if (args.list) {
    console.log(usage())
    return
  }

  let fixtures: ReadonlyArray<PreviewFixture>
  try {
    fixtures = loadFixtures(args)
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error))
    process.exitCode = 2
    return
  }

  const autoOutDir = args.outDir === undefined ? mkdtempSync(join(tmpdir(), "scro-ui-preview-out-")) : undefined
  const outDir = args.outDir ?? autoOutDir
  if (outDir === undefined) {
    throw new Error("failed to allocate output directory")
  }
  let report: Awaited<ReturnType<typeof runUiPreview>>
  try {
    report = await runUiPreview({
      fixtures,
      outDir,
      surfaces: args.surface,
      skipBuild: args.skipBuild,
    })
  } catch (error) {
    if (autoOutDir !== undefined) {
      rmSync(autoOutDir, { recursive: true, force: true })
    }
    throw error
  }

  console.log(
    `ui-fixture-preview: ${report.passed ? "PASS" : "FAIL"} (${report.fixtureCount} fixtures, ${report.screenCount} screens, ${report.defectCount} defects, ${report.durationMs} ms)`,
  )
  console.log(`  report: ${join(report.outDir, "report.json")}`)
  console.log(`  html:   ${join(report.outDir, "index.html")}`)

  if (!report.passed) {
    for (const s of report.screens) {
      for (const d of s.defects) {
        console.error(`  FAIL ${s.fixtureId} [${s.surface}/${s.state}/${s.viewport}/${s.theme}] (${d.category}): ${d.message}`)
      }
    }
    process.exitCode = 1
  }
}

if (import.meta.main) {
  main().catch((error) => {
    console.error(error instanceof Error ? error.message : String(error))
    process.exitCode = 1
  })
}
