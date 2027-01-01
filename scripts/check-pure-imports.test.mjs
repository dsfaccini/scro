import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { describe, it } from "node:test"
import { fileURLToPath } from "node:url"
import { checkPureSource, runCheck, walkPureFiles } from "./check-pure-imports.mjs"

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const coreSrcRoot = path.join(repoRoot, "gate/packages/core/src")
const sampleFile = path.join(coreSrcRoot, "sample/index.ts")

describe("check-pure-imports", () => {
  it("rejects banned Node, Bun, and Deno imports across static, type, re-export, and dynamic forms", () => {
    const cases = [
      ['import fs from "node:fs"', "banned-import"],
      ['import { readFile } from "node:fs/promises"', "banned-import"],
      ['import type { Stats } from "fs"', "banned-import"],
      ['import "os"', "banned-import"],
      ['export { exec } from "child_process"', "banned-import"],
      ['export * from "node:net"', "banned-import"],
      ['import bun from "bun"', "banned-import"],
      ['import { serve } from "bun:sqlite"', "banned-import"],
      ['import "deno:core"', "banned-import"],
      ['const cp = await import("child_process")', "banned-import"],
      ['const pathMod = await import(`node:path`)', "banned-import"],
      ['const net = require("net")', "banned-require"],
      ['const mod = require(dynamicName)', "banned-require"],
      ['const dyn = await import(specifier)', "dynamic-import"],
      ['import axios from "axios"', "disallowed-import"],
      ['const s = `${await import("node:fs")}`', "banned-import"],
    ]

    for (const [source, expectedRule] of cases) {
      const issues = checkPureSource(source, { filePath: sampleFile, rootDir: coreSrcRoot })
      assert.equal(issues.length, 1, `expected 1 issue for: ${source} (got ${JSON.stringify(issues)})`)
      assert.equal(issues[0].rule, expectedRule, `wrong rule for: ${source}`)
    }
  })

  it("rejects relative imports that escape gate/packages/core/src or import test/fixture code", () => {
    const topLevelFile = path.join(coreSrcRoot, "index.ts")
    const source = [
      'import { foo } from "../../../apps/web/src/server/foo"',
      'export { bar } from "../../apps/cli/src/bar"',
      'import { parent } from ".."',
      'import { t } from "./helper.test.ts"',
      'import { f } from "./sample.fixture"',
    ].join("\n")
    const issues = checkPureSource(source, { filePath: topLevelFile, rootDir: coreSrcRoot })
    assert.deepStrictEqual(
      issues.map((x) => [x.line, x.rule]),
      [
        [1, "relative-escape"],
        [2, "relative-escape"],
        [3, "relative-escape"],
        [4, "test-fixture-import"],
        [5, "test-fixture-import"],
      ],
    )
    // Inert JSON fixture data files remain allowed.
    const jsonFixture = 'import data from "./requests.fixture.json"'
    assert.deepStrictEqual(checkPureSource(jsonFixture, { filePath: sampleFile, rootDir: coreSrcRoot }), [])
    // Sibling directory sharing the ".." prefix must not pass inside-dir containment.
    const siblingRoot = path.join(path.dirname(coreSrcRoot), "..src-evil", "index.ts")
    const siblingImport = `import { x } from "${path.posix.join("..", "..src-evil", "index.ts")}"`
    const siblingIssues = checkPureSource(siblingImport, { filePath: topLevelFile, rootDir: coreSrcRoot })
    assert.equal(siblingIssues.length, 1, `expected escape for ${siblingRoot}`)
    assert.equal(siblingIssues[0].rule, "relative-escape")
  })

  it("fails closed on symlinks inside pure packages", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "scro-pure-symlink-"))
    try {
      const target = path.join(tmpDir, "real.ts")
      const link = path.join(tmpDir, "link.ts")
      fs.writeFileSync(target, "export const ok = 1\n")
      fs.symlinkSync(target, link)
      const { failures } = walkPureFiles(tmpDir)
      assert.equal(failures.length, 1)
      assert.match(failures[0], /symlink-forbidden/)
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it("rejects global runtime I/O calls, escapes, bracket access, optional calls, and eval/Function", () => {
    const source = [
      'const r = await fetch("https://example.com")',
      'const ro = await fetch?.("https://example.com")',
      "const env = process.env.SECRET",
      'const pe = process["env"]',
      "const v = Bun.version",
      'const bv = Bun?.["version"]',
      "const d = Deno.env",
      'const de = Deno["env"]',
      'const gf = globalThis.fetch("https://example.com")',
      'const wp = window.process.env',
      'const sr = self["require"]("fs")',
      'const go = globalThis?.["fetch"]("https://example.com")',
      "const gx = globalThis['\\x66etch']('https://example.com')",
      "const gu = window['\\u0070rocess']",
      "const gcp = self['\\u{66}etch']",
      'const ev = eval("1 + 1")',
      'const fn = new Function("return 1")',
      'const tpl = `${fetch("https://example.com")}`',
      'const ix = await import("\\x6eode:fs")',
    ].join("\n")
    const issues = checkPureSource(source, { filePath: sampleFile, rootDir: coreSrcRoot })
    assert.deepStrictEqual(
      issues.map((x) => [x.line, x.rule]),
      [
        [1, "banned-global"],
        [2, "banned-global"],
        [3, "banned-global"],
        [4, "banned-global"],
        [5, "banned-global"],
        [6, "banned-global"],
        [7, "banned-global"],
        [8, "banned-global"],
        [9, "banned-global"],
        [10, "banned-global"],
        [11, "banned-global"],
        [12, "banned-global"],
        [13, "banned-global"],
        [14, "banned-global"],
        [15, "banned-global"],
        [16, "banned-global"],
        [17, "banned-global"],
        [18, "banned-global"],
        [19, "banned-import"],
      ],
    )
  })

  it("allows pure packages, in-package relatives, injected resolver.fetch, and prose in comments/strings/regexes", () => {
    const source = [
      '// Never import "node:fs" or call fetch("https://x") or process.env.X.',
      '/* import os from "os"; require("net"); Bun.serve(); */',
      'import { Effect, Schema } from "effect"',
      'import { Base64Url } from "effect/encoding"',
      'import { parse } from "graphql"',
      'import { visit } from "graphql/language"',
      'import { parseDocument } from "yaml"',
      'import { helper } from "../other/helper"',
      'import type { Foo } from "./types"',
      'export type Bar = { readonly fetch: (url: string) => void }',
      'export const note = "do not use node:fs or child_process or fetch(\\"x\\")"',
      'export const tpl = `plain text mentioning import("node:fs") and process.env`',
      'export const pattern = /node:fs|fetch\\(|process\\.env/',
      'export const read = (resolver: Bar, self: ReadonlyArray<string>) => {',
      "  if (self.length === 0) return",
      '  return resolver.fetch("https://example.com")',
      "}",
      'export const check = (obj: { require: (x: string) => string }) => obj.require("a")',
      'export const hasProp = (x: { import: string }) => x.import',
    ].join("\n")
    assert.deepStrictEqual(checkPureSource(source, { filePath: sampleFile, rootDir: coreSrcRoot }), [])
  })

  it("handles division after identifiers and postfix ++/-- without confusing regex scanning", () => {
    const source = [
      "export const ratio = (a: number, b: number) => a / b",
      "export const incRatio = (a: number, b: number) => a++ / b",
      "export const decRatio = (a: number, b: number) => a-- / b",
      'export const after = () => fetch("https://example.com")',
    ].join("\n")
    const issues = checkPureSource(source, { filePath: sampleFile, rootDir: coreSrcRoot })
    assert.deepStrictEqual(
      issues.map((x) => [x.line, x.rule]),
      [[4, "banned-global"]],
    )
  })

  it("handles multi-line imports and exports cleanly", () => {
    const source = [
      "import {",
      "  readFile,",
      "  writeFile,",
      '} from "node:fs/promises"',
      "export {",
      "  parse,",
      '} from "yaml"',
    ].join("\n")
    const issues = checkPureSource(source, { filePath: sampleFile, rootDir: coreSrcRoot })
    assert.deepStrictEqual(
      issues.map((x) => [x.line, x.rule]),
      [[4, "banned-import"]],
    )
  })

  it("passes cleanly across gate/packages/core/src on the current repository", () => {
    assert.deepStrictEqual(runCheck("gate"), [])
  })
})
