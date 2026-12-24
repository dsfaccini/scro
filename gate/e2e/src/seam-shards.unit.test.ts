import { readdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { describe, expect, it } from "vitest"

const repoRoot = join(import.meta.dirname, "..", "..", "..")
const workflowPath = join(repoRoot, ".github", "workflows", "seam-e2e.yml")
const e2eSrcDir = import.meta.dirname

const parseShardFiles = (yamlText: string): Array<{ readonly shard: string; readonly files: ReadonlyArray<string> }> => {
  const shards: Array<{ readonly shard: string; readonly files: ReadonlyArray<string> }> = []
  const pattern = /- shard:\s*([A-Za-z0-9_-]+)\s*\n\s*files:\s*"([^"]+)"/g
  for (const match of yamlText.matchAll(pattern)) {
    const shard = match[1]
    const filesRaw = match[2]
    if (shard === undefined || filesRaw === undefined) continue
    shards.push({
      shard,
      files: filesRaw
        .trim()
        .split(/\s+/)
        .filter((f) => f !== ""),
    })
  }
  return shards
}

describe("seam-e2e workflow shard completeness", () => {
  it("assigns every gate/e2e/src/*.test.ts file to exactly one shard", () => {
    const workflow = readFileSync(workflowPath, "utf8")
    const shards = parseShardFiles(workflow)
    expect(shards.length).toBeGreaterThanOrEqual(4)

    const diskFiles = readdirSync(e2eSrcDir)
      .filter((name) => name.endsWith(".test.ts") && !name.endsWith(".unit.test.ts"))
      .map((name) => `src/${name}`)
      .toSorted()

    const assigned = shards.flatMap((s) => s.files)
    const seen = new Set<string>()
    const duplicates: Array<string> = []
    for (const file of assigned) {
      if (seen.has(file)) duplicates.push(file)
      seen.add(file)
    }

    const missing = diskFiles.filter((file) => !seen.has(file))
    const unknown = [...seen].filter((file) => !diskFiles.includes(file))

    expect(duplicates, "duplicate files across seam-e2e shards").toEqual([])
    expect(missing, "seam-e2e test files missing from workflow matrix").toEqual([])
    expect(unknown, "workflow matrix lists non-existent test files").toEqual([])
  })
})
