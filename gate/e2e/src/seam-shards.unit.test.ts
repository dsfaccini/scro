import { existsSync, readdirSync, readFileSync } from "node:fs"
import { join, matchesGlob } from "node:path"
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

/** Resolves each `on.<event>.paths` list separately, expanding YAML anchors (`&name` / `*name`). */
const eventPathsOf = (workflow: string): ReadonlyMap<string, ReadonlyArray<string>> => {
  const lines = readFileSync(join(repoRoot, ".github", "workflows", workflow), "utf8").split("\n")
  const anchors = new Map<string, ReadonlyArray<string>>()
  const events = new Map<string, ReadonlyArray<string>>()
  let inOn = false
  let currentEvent: string | undefined
  let collecting: { readonly event: string; readonly anchor: string | undefined; readonly items: Array<string> } | undefined

  const finishCollecting = () => {
    if (collecting === undefined) return
    events.set(collecting.event, collecting.items)
    if (collecting.anchor !== undefined) anchors.set(collecting.anchor, collecting.items)
    collecting = undefined
  }

  for (const raw of lines) {
    const trimmed = raw.trim()
    if (trimmed === "" || trimmed.startsWith("#")) continue
    const indent = raw.length - raw.trimStart().length
    if (indent === 0) {
      finishCollecting()
      currentEvent = undefined
      inOn = trimmed === "on:"
      continue
    }
    if (!inOn) continue
    if (indent === 2) {
      finishCollecting()
      const eventMatch = /^([A-Za-z0-9_-]+):/.exec(trimmed)
      currentEvent = eventMatch?.[1]
      continue
    }
    if (indent === 4 && currentEvent !== undefined) {
      finishCollecting()
      const pathsMatch = /^paths:\s*(?:([&*])([A-Za-z0-9_-]+))?$/.exec(trimmed)
      if (pathsMatch === null) continue
      const sigil = pathsMatch[1]
      const name = pathsMatch[2]
      if (sigil === "*") {
        const resolved = name === undefined ? undefined : anchors.get(name)
        if (resolved === undefined) throw new Error(`${workflow}: unknown YAML alias *${name ?? ""}`)
        events.set(currentEvent, resolved)
      } else {
        collecting = { event: currentEvent, anchor: sigil === "&" ? name : undefined, items: [] }
      }
      continue
    }
    if (indent === 6 && collecting !== undefined) {
      const itemMatch = /^-\s*(?:"([^"]+)"|'([^']+)'|([^\s#]+))/.exec(trimmed)
      const pattern = itemMatch?.[1] ?? itemMatch?.[2] ?? itemMatch?.[3]
      if (pattern !== undefined) collecting.items.push(pattern)
    }
  }
  finishCollecting()
  return events
}

/** GitHub Actions path filter semantics: evaluate patterns in order, last match wins (`!` negates). */
const matchesWorkflowPaths = (file: string, patterns: ReadonlyArray<string>): boolean => {
  let matched = false
  for (const raw of patterns) {
    const negated = raw.startsWith("!")
    const pattern = negated ? raw.slice(1) : raw
    if (matchesGlob(file, pattern)) matched = !negated
  }
  return matched
}

describe("workflow paths of the SSH code", () => {
  const both = [
    "gate/apps/web/src/server/proxy-ssh-targets.ts",
    "proxy/internal/admin/approver.go",
    "proxy/internal/admin/ssh.go",
    "proxy/internal/fetch/ssh_targets.go",
    "proxy/internal/sshkey/private.go",
  ]
  const needed: ReadonlyArray<readonly [string, ReadonlyArray<string>]> = [
    [
      "seam-e2e.yml",
      [
        ...both,
        "gate/apps/web/src/server/authorize/action-reply.ts",
        "gate/apps/web/src/server/authorize/authorize-ssh.ts",
        "gate/apps/web/src/server/authorize/served-gate.ts",
        "gate/apps/cli/src/forwarder/server.ts",
        "proxy/internal/proxy/ssh_broker.go",
      ],
    ],
    [
      "formal-verification.yml",
      [...both, "gate/apps/web/src/server/authorize/authorize-ssh.ts", "proxy/internal/proxy/ssh_broker.go", "proxy/docs/testdata/action_v1_ssh.json"],
    ],
    ["gate-ci.yml", [".github/workflows/seam-e2e.yml", ".github/workflows/formal-verification.yml"]],
  ]
  it.each(needed)("%s runs on pull_request and push for each required file", (workflow, files) => {
    const byEvent = eventPathsOf(workflow)
    expect(files.filter((file) => !existsSync(join(repoRoot, file)))).toEqual([])
    for (const event of ["pull_request", "push"]) {
      const paths = byEvent.get(event)
      expect(paths, `${workflow} missing on.${event}.paths`).toBeDefined()
      expect(files.filter((file) => !matchesWorkflowPaths(file, paths ?? [])), `${workflow} on.${event}.paths`).toEqual([])
    }
  })
})
