import assert from "node:assert/strict"
import path from "node:path"
import { describe, it } from "node:test"
import { fileURLToPath } from "node:url"
import { checkPureSource, runCheck } from "./check-pure-imports.mjs"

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

  it("rejects relative imports that escape gate/packages/core/src", () => {
    const source = [
      'import { foo } from "../../../apps/web/src/server/foo"',
      'export { bar } from "../../apps/cli/src/bar"',
    ].join("\n")
    const issues = checkPureSource(source, { filePath: sampleFile, rootDir: coreSrcRoot })
    assert.deepStrictEqual(
      issues.map((x) => [x.line, x.rule]),
      [
        [1, "relative-escape"],
        [2, "relative-escape"],
      ],
    )
  })

  it("rejects global runtime I/O calls and global container aliases", () => {
    const source = [
      'const r = await fetch("https://example.com")',
      "const env = process.env.SECRET",
      "const v = Bun.version",
      "const d = Deno.env",
      'const gf = globalThis.fetch("https://example.com")',
      'const wp = window.process.env',
      'const sr = self["require"]("fs")',
      'const tpl = `${fetch("https://example.com")}`',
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

  it("handles division after identifiers without confusing regex scanning", () => {
    const source = [
      "export const ratio = (a: number, b: number) => a / b",
      'export const after = () => fetch("https://example.com")',
    ].join("\n")
    const issues = checkPureSource(source, { filePath: sampleFile, rootDir: coreSrcRoot })
    assert.deepStrictEqual(
      issues.map((x) => [x.line, x.rule]),
      [[2, "banned-global"]],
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
