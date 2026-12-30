import { readdirSync, readFileSync } from "node:fs"
import { editGuide } from "@scro/core/github"
import { pendingApprovalsCap } from "@scro/web/src/server/authorize/flow"
import { assert, describe, it } from "@effect/vitest"
import type { Command } from "effect/cli"
import { scro } from "./cli"
import { ScroToolkit } from "./mcp"

const skillDir = new URL("../../../skills/scro/", import.meta.url)
const skill = readFileSync(new URL("SKILL.md", skillDir), "utf8")
const references = readdirSync(new URL("references/", skillDir))
const reference = (name: string) => readFileSync(new URL(`references/${name}`, skillDir), "utf8")

/** The text of every non-test TypeScript file under `dir`, a path from the gate's root. */
const sourcesIn = (dir: string): ReadonlyArray<string> => {
  const root = new URL(`../../../${dir}/`, import.meta.url)
  return readdirSync(root, { recursive: true, encoding: "utf8" })
    .filter((file) => /\.tsx?$/.test(file) && !/\.test\.tsx?$/.test(file))
    .map((file) => readFileSync(new URL(file, root), "utf8"))
}

/** Whether `parts` appear in `text` in this order. */
const inOrder = (text: string, parts: ReadonlyArray<string>) => {
  let at = 0
  for (const part of parts) {
    const found = text.indexOf(part, at)
    if (found < 0) return false
    at = found + part.length
  }
  return true
}

describe("the agent skill", () => {
  // Every agent session on a gated machine loads SKILL.md whole (C-skill-references).
  it("keeps SKILL.md under 18 KB and 380 lines", () => {
    assert.isBelow(Buffer.byteLength(skill), 18_000)
    assert.isBelow(skill.split("\n").length, 380)
  })

  it("routes from SKILL.md to every reference, and names no reference that does not exist", () => {
    const named = (text: string) => [...text.matchAll(/`references\/([^`]+)`/g)].map((m) => m[1] ?? "")
    const table = skill.split("\n## ").find((s) => s.startsWith("Read the reference for your task\n")) ?? ""
    const rows = table.split("\n").filter((line) => line.startsWith("| "))
    assert.deepStrictEqual([...new Set(rows.flatMap(named))].sort(), [...references].sort())
    for (const text of [skill, ...references.map(reference)]) {
      for (const name of named(text)) assert.include(references, name)
    }
  })

  it("sends a message that matches rows of both files to its row in the reference", () => {
    for (const heading of ["gate", "proxy"]) {
      const file = `${heading}-messages.md`
      const section = skill.split("\n## ").find((s) => s.startsWith(`Act on every ${heading} message\n`)) ?? ""
      const exception = section.split("\n\n").find((p) => p.startsWith("When a message holds")) ?? ""
      const phrases = [...exception.matchAll(/`([^`]+)`/g)].map((m) => m[1] ?? "").filter((p) => p !== `references/${file}`)
      assert.isNotEmpty(phrases)
      const firstColumns = reference(file).split("\n").filter((l) => l.startsWith("| `")).map((l) => l.split("|")[1] ?? "")
      for (const phrase of phrases) assert.isTrue(firstColumns.some((cell) => cell.includes(phrase)), phrase)
    }
  })

  it("shows the same example of every edit kind as scro propose --help", () => {
    for (const guide of editGuide) {
      assert.include(reference("policy.md"), `| \`${guide.kind}\` | \`${JSON.stringify(guide.example)}\` |`)
    }
  })

  it("quotes in \"Act on every gate message\" only messages the gate sends", () => {
    const section = skill.split("\n## ").find((s) => s.startsWith("Act on every gate message\n")) ?? ""
    const inSkill = section.split("\n").filter((line) => line.startsWith("| `"))
    const inReference = reference("gate-messages.md").split("\n").filter((line) => line.startsWith("| `"))
    assert.isNotEmpty(inSkill)
    assert.isNotEmpty(inReference)
    const fragments = [...inSkill, ...inReference]
      .flatMap((line) => [...(line.split("|")[1] ?? "").matchAll(/`([^`]+)`/g)].map((m) => m[1] ?? ""))
    assert.isNotEmpty(fragments)
    const sources = ["apps/web/src", "packages/core/src", "apps/cli/src"].flatMap(sourcesIn)
    // An ellipsis, an approval id and the pending cap stand for values the gate fills in.
    const missing = fragments.filter((fragment) => {
      const parts = fragment
        .replace("apr_…", "…")
        .replace(String(pendingApprovalsCap), "…")
        .split("…")
        .map((part) => part.trim())
        .filter((part) => part !== "")
      return !sources.some((text) => inOrder(text, parts))
    })
    assert.deepStrictEqual(missing, [])
  })
})

/** Every command path a text documents: each `scro …` code span, with `<a|b>` and a table's `<a\|b>` expanded, up to its first argument or flag. */
const documentedPaths = (text: string): ReadonlySet<string> => {
  const paths = new Set<string>()
  for (const [, span = ""] of text.matchAll(/`(?:sudo )?scro ([^`]+)`/g)) {
    const group = /^((?:[a-z0-9-]+ )*)<([a-z0-9 -]+(?:\|[a-z0-9 -]+)+)>/.exec(span.replaceAll("\\|", "|"))
    const spans = group === null ? [span] : (group[2] ?? "").split("|").map((name) => `${group[1] ?? ""}${name}`)
    for (const words of spans) {
      const path: Array<string> = []
      for (const word of words.split(/\s+/)) {
        if (!/^[a-z][a-z0-9-]*$/.test(word)) break
        path.push(word)
        paths.add(path.join(" "))
      }
    }
  }
  return paths
}

/** Every command path under `scro` that `--help` lists: groups and commands alike. */
const listedCommands = (command: Command.Command.Any, path: ReadonlyArray<string> = []): ReadonlyArray<string> =>
  command.subcommands
    .flatMap((group) => group.commands)
    .filter((child) => !child.unlisted)
    .flatMap((child) => [[...path, child.name].join(" "), ...listedCommands(child, [...path, child.name])])

// `scro forwarder` alone, the service `scro setup forwarder` starts, needs no entry: its group's subcommands name it.
describe("the agent skill names every command and tool (C-skill-cli-parity)", () => {
  const commands = listedCommands(scro)
  const index = skill.split("\n## ").find((s) => s.startsWith("Every command and MCP tool\n")) ?? ""
  const commandColumn = reference("commands.md")
    .split("\n")
    .filter((line) => line.startsWith("| `"))
    .map((line) => line.split(/(?<!\\)\|/)[1] ?? "")
    .join("\n")

  for (const [file, text] of [["SKILL.md", index], ["references/commands.md", commandColumn]] as const) {
    it(`${file} documents every command scro --help lists, and no removed command`, () => {
      const documented = documentedPaths(text)
      assert.isAbove(commands.length, 50)
      assert.deepStrictEqual(commands.filter((path) => !documented.has(path)), [], `add these commands to gate/skills/scro/${file}`)
      assert.deepStrictEqual([...documented].filter((path) => !commands.includes(path)), [], `remove stale commands from gate/skills/scro/${file}`)
    })
  }

  it("lists exactly the tools scro mcp serves, in SKILL.md and references/commands.md", () => {
    const tools = Object.keys(ScroToolkit.tools).sort()
    const listed = (text: string) => [...text.matchAll(/`([a-z_]+)`/g)].map((m) => m[1] ?? "").sort()
    const between = (text: string, from: string, to: string) => text.slice(text.indexOf(from), text.indexOf(to, text.indexOf(from)))
    assert.isNotEmpty(tools)
    assert.deepStrictEqual(listed(between(index, "`scro mcp` serves these tools:", "`scro mcp <")), tools)
    assert.deepStrictEqual(listed(between(reference("commands.md"), "`scro mcp` serves the same operations", "Use the tools when")), tools)
  })

  it("reads a command from a code span, an alternation and an escaped table cell, and no argument or flag", () => {
    const read = (text: string) => [...documentedPaths(text)].sort()
    assert.deepStrictEqual(read("`scro key list --json`, `scro policy withdraw <proposal-id>`"), ["key", "key list", "policy", "policy withdraw"])
    assert.deepStrictEqual(read("`scro a <b|c d>`"), ["a", "a b", "a c", "a c d"])
    assert.deepStrictEqual(read("| `sudo scro setup <x\\|y> [--dir DIR]` |"), ["setup", "setup x", "setup y"])
    assert.deepStrictEqual(read("scro bundle is prose"), [])
  })
})
