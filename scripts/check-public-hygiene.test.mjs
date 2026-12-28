import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { createHash } from "node:crypto"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { describe, it } from "node:test"
import { fileURLToPath } from "node:url"
import {
  DEFAULT_HASH_RULES,
  checkDecisions,
  checkForbiddenPath,
  runHygieneCheck,
  scanBareMkdtempSync,
  scanBoundaryContent,
  scanDuplicateJsonKeysParser,
  scanPythonTypingAny,
  scanTsCodeQuality,
} from "./check-public-hygiene.mjs"

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const EMPTY_BASELINES = {
  companionRepo: new Map(),
  localHomePath: new Map(),
  tsCodeQuality: new Map(),
  pythonTypingAny: new Map(),
  bareMkdtempSync: new Map(),
  duplicateJsonKeysParser: new Map(),
}

const sha256 = (value) => createHash("sha256").update(value).digest("hex")

// Synthetic hash rules so tests verify matching logic without embedding any real private names.
const SYNTHETIC_HASH_RULES = {
  companionRepoHashes: new Set([sha256("acme-private"), sha256("legacy-private")]),
  refTokenHashes: new Set([sha256("internal-refs"), sha256("internal-ref")]),
  topDirHashes: new Set([sha256("private-web")]),
  twoSegDirHashes: new Set([sha256("docs/internal-only"), sha256("docs/restricted")]),
  basenameHashes: new Set([sha256("internal-notes.md"), sha256("local-only.md")]),
}

async function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "scro-hygiene-test-"))
  try {
    return await fn(dir)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

function writeRel(root, rel, content) {
  const full = path.join(root, rel)
  fs.mkdirSync(path.dirname(full), { recursive: true })
  fs.writeFileSync(full, content, "utf8")
}

describe("DEFAULT_HASH_RULES", () => {
  it("contains only valid non-empty SHA-256 hex digests", () => {
    for (const [name, set] of Object.entries(DEFAULT_HASH_RULES)) {
      assert.ok(set.size > 0, `expected non-empty hash set for ${name}`)
      for (const digest of set) {
        assert.match(digest, /^[0-9a-f]{64}$/, `invalid SHA-256 digest in ${name}`)
      }
    }
  })
})

describe("checkForbiddenPath", () => {
  it("rejects forbidden top-level dirs, two-segment dirs, and basenames via hash matching", () => {
    const forbidden = [
      "private-web/src/pages/index.astro",
      "docs/internal-only/checklist.md",
      "docs/restricted/notes.md",
      "INTERNAL-NOTES.md",
      "sub/INTERNAL-NOTES.md",
      "local-only.md",
    ]
    for (const rel of forbidden) {
      const hit = checkForbiddenPath(rel, SYNTHETIC_HASH_RULES)
      assert.ok(hit, `expected ${rel} to be rejected`)
      assert.equal(hit.rule, "forbidden-private-path")
    }
  })

  it("allows normal public repository paths", () => {
    const allowed = [
      "README.md",
      "AGENTS.md",
      "releases/latest.json",
      "docs/guides/getting-started.md",
      "docs/design/telemetry.md",
      "gate/apps/web/src/App.tsx",
      "proxy/internal/proxy/proxy.go",
      "decisions/public-hygiene-guard.md",
    ]
    for (const rel of allowed) {
      assert.equal(checkForbiddenPath(rel), null, `expected ${rel} to be allowed`)
    }
  })
})

describe("scanBoundaryContent", () => {
  it("rejects hashed companion repo references and enforces zero-growth baselines", () => {
    const hits = scanBoundaryContent(
      "docs/note.md",
      "See acme-private and legacy-private.\n",
      EMPTY_BASELINES,
      SYNTHETIC_HASH_RULES,
    )
    assert.deepEqual(
      hits.map((h) => [h.line, h.rule]),
      [
        [1, "no-private-repo-ref"],
        [1, "no-private-repo-ref"],
      ],
    )

    // Baseline of 1 allows 1 hit, rejects 2.
    const baseline = { ...EMPTY_BASELINES, companionRepo: new Map([["docs/note.md", 1]]) }
    const allowedOne = scanBoundaryContent(
      "docs/note.md",
      "Only acme-private once.\n",
      baseline,
      SYNTHETIC_HASH_RULES,
    )
    assert.deepEqual(allowedOne, [])
    const growthHits = scanBoundaryContent(
      "docs/note.md",
      "acme-private\nacme-private\n",
      baseline,
      SYNTHETIC_HASH_RULES,
    )
    assert.deepEqual(
      growthHits.map((h) => [h.line, h.rule]),
      [[2, "no-private-repo-ref"]],
    )

    // Unrelated `-private` compounds stay allowed.
    const clean = scanBoundaryContent(
      "docs/note.md",
      "Use a vpc-private subnet or key-private file.\n",
      EMPTY_BASELINES,
      SYNTHETIC_HASH_RULES,
    )
    assert.deepEqual(clean, [])
  })

  it("rejects agent session trailers with accurate line numbers while allowing UI Session text", () => {
    const sep = "-"
    const trailers = [
      `ok\nClaude${sep}Session: abcdef-1234\n`,
      `ok\nCodex${sep}Session: thread-99\n`,
      `ok\nAgent${sep}Session${sep}Id: xyz\n`,
      `ok\nSession${sep}Id: 12345678-1234-1234-1234-1234567890ab\n`,
    ]
    for (const sample of trailers) {
      const hits = scanBoundaryContent("docs/note.md", sample, EMPTY_BASELINES)
      assert.deepEqual(
        hits.map((h) => [h.line, h.rule]),
        [[2, "no-session-trailer"]],
      )
    }

    const benign = "Session: <code>{item.instanceId}</code>\nconst activeSession: string = 'ok'\n"
    assert.deepEqual(scanBoundaryContent("gate/apps/web/src/Now.tsx", benign, EMPTY_BASELINES), [])
  })

  it("rejects hashed internal reference tokens while allowing multi-segment identifiers", () => {
    const badSamples = [
      "See INTERNAL-REFS.md for details.",
      "Pointer: INTERNAL-REFS#12",
      "Target INTERNAL-REF: doc",
      "Target internal_ref: doc",
      "Lookup INTERNAL_REFS",
    ]
    for (const sample of badSamples) {
      const hits = scanBoundaryContent("docs/note.md", `${sample}\n`, EMPTY_BASELINES, SYNTHETIC_HASH_RULES)
      assert.deepEqual(
        hits.map((h) => [h.line, h.rule]),
        [[1, "no-unapproved-ref-format"]],
      )
    }

    const okSamples = [
      "Tracked under opaque ref 14.",
      "INTERNAL_REF_RE = re.compile(r'example')",
    ]
    for (const sample of okSamples) {
      assert.deepEqual(
        scanBoundaryContent("docs/note.md", `${sample}\n`, EMPTY_BASELINES, SYNTHETIC_HASH_RULES),
        [],
      )
    }
  })

  it("rejects local developer and box home paths while allowing generic placeholders and API paths", () => {
    const s = "/"
    const badLines = [
      `path = "${s}Users${s}developer${s}projects${s}scro"`,
      `path = "${s}home${s}jdoe${s}work"`,
      `PATH=${s}home${s}devbox:${s}usr${s}bin`,
    ]
    for (const line of badLines) {
      const hits = scanBoundaryContent("docs/note.md", `${line}\n`, EMPTY_BASELINES)
      assert.deepEqual(
        hits.map((h) => [h.line, h.rule]),
        [[1, "no-local-home-path"]],
      )
    }

    const allowed = [
      'const url = "/V1/Accounts/acct/Users/u_1/apiKeys"',
      'const pgpass = "/home/user/.pgpass"',
      'const svcHome = "/home/scro"',
      'const macSvc = "/Users/_scro"',
      'const portable = "~/.config/scro/env"',
    ].join("\n")
    assert.deepEqual(scanBoundaryContent("docs/note.md", allowed, EMPTY_BASELINES), [])
  })

  it("guard script and test suite contain zero boundary violations themselves", () => {
    for (const rel of ["scripts/check-public-hygiene.mjs", "scripts/check-public-hygiene.test.mjs"]) {
      const text = fs.readFileSync(path.join(repoRoot, rel), "utf8")
      const hits = scanBoundaryContent(rel, text, EMPTY_BASELINES)
      assert.deepEqual(hits, [], `${rel} must pass with zero baselines`)
    }
  })
})

describe("checkDecisions", () => {
  it("accepts valid frozen numbered logs and slugged decision files", async () => {
    await withTempDir((dir) => {
      writeRel(dir, "DECISIONS.md", "- C1 [core] First decision — reason.\n- C2 [core] Second decision — reason.\n")
      writeRel(dir, "DECISIONS-HISTORY.md", "- C1 [core] Details.\n- C2 [core] Details.\n")
      writeRel(
        dir,
        "decisions/sample-rule.md",
        "- C-sample-rule [ci] Keep checks deterministic — avoids CI flakes.\n\nExtra context.\n",
      )
      writeRel(
        dir,
        "decisions/superseded/old-rule.md",
        "- C-old-rule [ci] Old rule — reason. (superseded by C-sample-rule)\n",
      )

      const files = [
        "DECISIONS.md",
        "DECISIONS-HISTORY.md",
        "decisions/sample-rule.md",
        "decisions/superseded/old-rule.md",
      ]
      assert.deepEqual(checkDecisions(dir, files), [])
    })
  })

  it("rejects C569+ entries, slugged entries in numbered logs, and malformed decision files", async () => {
    await withTempDir((dir) => {
      writeRel(
        dir,
        "DECISIONS.md",
        "- C1 [core] Ok.\n- C569 [core] New numbered decision.\n- C-wrong-place [core] Bad.\n",
      )
      writeRel(dir, "DECISIONS-HISTORY.md", "- C1 [core] Ok.\n- C570 [core] Also forbidden.\n")
      writeRel(dir, "decisions/single.md", "- C-single [ci] Bad filename.\n")
      writeRel(dir, "decisions/bad-header.md", "Missing prefix\nNo blank line\n- C-second [ci] Extra.\n")
      writeRel(
        dir,
        "decisions/should-move.md",
        "- C-should-move [ci] Replaced. (superseded by C-sample-rule)\n",
      )
      writeRel(dir, "decisions/superseded/missing-note.md", "- C-missing-note [ci] Missing marker.\n")

      const files = [
        "DECISIONS.md",
        "DECISIONS-HISTORY.md",
        "decisions/single.md",
        "decisions/bad-header.md",
        "decisions/should-move.md",
        "decisions/superseded/missing-note.md",
      ]
      const failures = checkDecisions(dir, files)
      const rules = new Set(failures.map((f) => f.rule))
      assert.ok(rules.has("decisions-no-new-number"))
      assert.ok(rules.has("decisions-frozen-log"))
      assert.ok(rules.has("decisions-filename"))
      assert.ok(rules.has("decisions-header"))
      assert.ok(rules.has("decisions-blank-line"))
      assert.ok(rules.has("decisions-one-per-file"))
      assert.ok(rules.has("decisions-move-superseded"))
      assert.ok(rules.has("decisions-superseded-note"))
    })
  })
})

describe("scanTsCodeQuality", () => {
  it("rejects as any, explicit any, semicolon-less arrow any, non-null casts, and as <Type> casts", () => {
    const sample = [
      "const a = value as any",
      "const b: any = 1",
      "function f(x: Array<any>, y: Record<string, any>): any[] { return [] }",
      "type BadFn = () => any",
      "type BadAlias = any",
      "type GenericAlias<T, U extends string> = any",
      "const c = value as string",
      "const d = (value as unknown) as number",
      "const e = `${value as string}`",
      "const g = value! as any",
      "const h = value! as string",
      "export default value as { readonly id: string }",
      "type DefaultUnion<T = any | null> = T",
      "function guard(x: unknown): x is any { return Boolean(x) }",
    ].join("\n")

    const hits = scanTsCodeQuality("gate/packages/core/src/sample.ts", sample)
    assert.deepEqual(
      hits.map((h) => [h.line, h.rule]),
      [
        [1, "no-ts-as-any"],
        [2, "no-ts-explicit-any"],
        [3, "no-ts-explicit-any"],
        [3, "no-ts-explicit-any"],
        [3, "no-ts-explicit-any"],
        [4, "no-ts-explicit-any"],
        [5, "no-ts-explicit-any"],
        [6, "no-ts-explicit-any"],
        [7, "no-ts-type-assertion"],
        [8, "no-ts-type-assertion"],
        [8, "no-ts-type-assertion"],
        [9, "no-ts-type-assertion"],
        [10, "no-ts-as-any"],
        [11, "no-ts-type-assertion"],
        [12, "no-ts-type-assertion"],
        [13, "no-ts-explicit-any"],
        [14, "no-ts-explicit-any"],
      ],
    )
    for (const hit of hits) {
      assert.match(hit.detail, /unknown|Effect Schema|satisfies/i)
    }
  })

  it("catches top-level casts after semicolon-less namespace imports", () => {
    const sample = [
      'import * as S from "effect/Schema"',
      'import * as fs from "node:fs"',
      "console.log(fs as any)",
      "globalThis.x = S as unknown",
      "export default helper({ a: 1 }) as any",
    ].join("\n")

    const hits = scanTsCodeQuality("gate/packages/core/src/after-ns.ts", sample)
    assert.deepEqual(
      hits.map((h) => [h.line, h.rule]),
      [
        [3, "no-ts-as-any"],
        [4, "no-ts-type-assertion"],
        [5, "no-ts-as-any"],
      ],
    )
  })

  it("handles nested JSX expressions, attribute JSX, attribute comments, and prose without desync", () => {
    const tsx = [
      "export function Card(props: { readonly v: unknown; readonly ok: boolean }) {",
      "  return (",
      "    <div>",
      "      {props.ok ? <span>ok</span> : (props.v as any)}",
      "      <Dialog icon={props.ok ? <Icon /> : (props.v as any)}>hi</Dialog>",
      "      <section title={props.v as string} /* a > b */ icon={<Icon />} label={props.v as number}>",
      "        <p>Applied as version 1 for any user.</p>",
      "        <span>{props.v as any}</span>",
      "      </section>",
      "      <p>some prose as foo</p>",
      "    </div>",
      "  )",
      "}",
      "export const after = ({}) as any",
    ].join("\n")

    const hits = scanTsCodeQuality("gate/apps/web/src/Card.tsx", tsx)
    assert.deepEqual(
      hits.map((h) => [h.line, h.rule]),
      [
        [4, "no-ts-as-any"],
        [5, "no-ts-as-any"],
        [6, "no-ts-type-assertion"],
        [6, "no-ts-type-assertion"],
        [8, "no-ts-as-any"],
        [14, "no-ts-as-any"],
      ],
    )
  })

  it("stays in sync through real gate TSX components so EOF casts are caught", () => {
    const components = [
      "gate/apps/web/src/components/ApprovalView.tsx",
      "gate/apps/web/src/components/CloudflareStoreChoice.tsx",
      "gate/apps/web/src/components/GateApprovalView.tsx",
      "gate/apps/web/src/components/McpStoreChoice.tsx",
    ]
    for (const rel of components) {
      const text = fs.readFileSync(path.join(repoRoot, rel), "utf8")
      const appended = `${text}\nexport const leakedAtEof = ({}) as any\n`
      const hits = scanTsCodeQuality(rel, appended)
      assert.equal(hits.length, 1, `expected EOF cast in ${rel} to be caught`)
      assert.equal(hits[0].rule, "no-ts-as-any")
    }
  })

  it("allows valid TypeScript constructs including default+named alias imports without false positives", () => {
    const valid = [
      'import * as fs from "node:fs"',
      'import { readFileSync as read, type PathLike as P } from "node:fs"',
      'import React, { useState as useS, type FC as FnComp } from "react"',
      'export * as util from "./util"',
      "export { read as readText }",
      'const modes = ["allow", "ask", "deny"] as const',
      "type Remap<T> = { [K in keyof T as `on_${string & K}`]: T[K] }",
      "const obj = { as: 1, any: 2 }",
      "const sum = obj.as + obj.any",
      "const validated: unknown = JSON.parse('{}')",
      "const re = /as any|: any/g",
      "// comment: do not write x as any or x: any",
      'const doc = "never write x as Foo or y: any"',
      "const cond = ok ? foo : bar",
    ].join("\n")

    assert.deepEqual(scanTsCodeQuality("gate/packages/core/src/valid.ts", valid), [])
  })
})

describe("scanPythonTypingAny", () => {
  it("rejects typing.Any, typing_extensions.Any, multi-line imports, and annotations while skipping docstrings/strings/comments", () => {
    const bad = [
      "from typing import Any",
      "from typing import Optional, Any",
      "import typing",
      "x: typing.Any = 1",
      "y = typing_extensions.Any",
      "from typing import (",
      "    Any,",
      "    Mapping,",
      ")",
      "def f(x: Any) -> Any:",
      '    """Summary: Any plain English text here.',
      "    Note: Any value works.",
      '    """',
      '    msg = "Hint: Any string is accepted"',
      "    # comment: from typing import Any",
      "    value: dict[str, object] = {}",
      "    return value",
    ].join("\n")

    const hits = scanPythonTypingAny("gate/apps/cli/packaging/sample.py", bad)
    assert.deepEqual(
      hits.map((h) => [h.line, h.rule]),
      [
        [1, "no-python-typing-any"],
        [2, "no-python-typing-any"],
        [4, "no-python-typing-any"],
        [5, "no-python-typing-any"],
        [7, "no-python-typing-any"],
        [10, "no-python-typing-any"],
      ],
    )
    assert.deepEqual(scanPythonTypingAny("gate/apps/cli/packaging/ok.py", "def f(x: object) -> dict[str, object]:\n    return {}\n"), [])
  })
})

describe("scanBareMkdtempSync", () => {
  it("rejects bare mkdtempSync including finally without removal calls, and allows rmSync/rm/remove", () => {
    const bare = 'import { mkdtempSync } from "node:fs"\nconst d = mkdtempSync("/tmp/x-")\n'
    assert.deepEqual(
      scanBareMkdtempSync("gate/apps/cli/src/sample.test.ts", bare).map((h) => [h.line, h.rule]),
      [[2, "no-bare-mkdtemp-sync"]],
    )

    const finallyOnly = 'import { mkdtempSync } from "node:fs"\nconst d = mkdtempSync("/tmp/x-")\ntry { run(d) } finally { stop() }\n'
    assert.deepEqual(
      scanBareMkdtempSync("gate/scripts/canary/src/main.ts", finallyOnly).map((h) => [h.line, h.rule]),
      [[2, "no-bare-mkdtemp-sync"]],
    )

    const cleaned = 'import { mkdtempSync, rmSync } from "node:fs"\nconst d = mkdtempSync("/tmp/x-")\ntry {} finally { rmSync(d) }\n'
    assert.deepEqual(scanBareMkdtempSync("gate/apps/cli/src/sample.test.ts", cleaned), [])
    const withRm = 'const d = mkdtempSync("/tmp/x-")\nawait rm(d, { recursive: true })\n'
    assert.deepEqual(scanBareMkdtempSync("gate/apps/cli/src/sample.test.ts", withRm), [])
    const withRemove = 'const d = mkdtempSync("/tmp/x-")\nremove(d)\n'
    assert.deepEqual(scanBareMkdtempSync("gate/apps/cli/src/sample.test.ts", withRemove), [])
    const commentOnly = '// mkdtempSync("/tmp/x-")\n'
    assert.deepEqual(scanBareMkdtempSync("gate/apps/cli/src/sample.test.ts", commentOnly), [])
  })
})

describe("scanDuplicateJsonKeysParser", () => {
  it("rejects definitions outside action-v1.ts while allowing imports and calls", () => {
    const canonical = "export const hasDuplicateJsonKeys = (text: string): boolean => false\n"
    assert.deepEqual(scanDuplicateJsonKeysParser("gate/packages/core/src/action-v1.ts", canonical), [])

    const imported = 'import { hasDuplicateJsonKeys } from "@scro/core"\nhasDuplicateJsonKeys("{}")\n'
    assert.deepEqual(scanDuplicateJsonKeysParser("gate/packages/core/src/polar/classify.ts", imported), [])

    const dupConst = "export const hasDuplicateJsonKeys = (text: string): boolean => false\n"
    assert.deepEqual(
      scanDuplicateJsonKeysParser("gate/packages/core/src/other/classify.ts", dupConst).map((h) => [h.line, h.rule]),
      [[1, "no-duplicate-json-keys-parser"]],
    )

    const dupFn = "function hasDuplicateJsonKeys(text: string): boolean { return false }\n"
    assert.deepEqual(
      scanDuplicateJsonKeysParser("gate/packages/core/src/other/classify.ts", dupFn).map((h) => [h.line, h.rule]),
      [[1, "no-duplicate-json-keys-parser"]],
    )
  })
})

describe("runHygieneCheck end-to-end", () => {
  it("enforces TS checks on gate/ while skipping *.gen.ts and vendor/", async () => {
    await withTempDir(async (dir) => {
      writeRel(dir, "gate/apps/web/src/routeTree.gen.ts", "export const x = {} as any\n")
      writeRel(dir, "gate/vendor/thirdparty.ts", "export const y: any = 1\n")
      writeRel(dir, "gate/packages/core/src/bad.ts", "export const z = input as string\n")

      const result = await runHygieneCheck({ root: dir, baselines: EMPTY_BASELINES })
      assert.equal(result.tsFilesChecked, 1)
      assert.deepEqual(
        result.failures.map((f) => [f.file, f.line, f.rule]),
        [["gate/packages/core/src/bad.ts", 1, "no-ts-type-assertion"]],
      )
    })
  })

  it("CLI exits 0 on clean tree and non-zero with file:line diagnostics on violation", async () => {
    const scriptPath = path.join(repoRoot, "scripts/check-public-hygiene.mjs")
    await withTempDir((dir) => {
      writeRel(dir, "gate/packages/core/src/ok.ts", "export const x: unknown = 1\n")
      const okOut = execFileSync(process.execPath, [scriptPath, "--root", dir], { encoding: "utf8" })
      assert.match(okOut, /check-public-hygiene passed/)

      writeRel(dir, "gate/packages/core/src/bad.ts", "export const y = ({}) as any\n")
      assert.throws(
        () => execFileSync(process.execPath, [scriptPath, "--root", dir], { encoding: "utf8", stdio: "pipe" }),
        (err) => {
          assert.equal(err.status, 1)
          assert.match(err.stderr, /gate\/packages\/core\/src\/bad\.ts:1 \[no-ts-as-any\]/)
          return true
        },
      )
    })
  })

  it("passes cleanly across the repository", async () => {
    const result = await runHygieneCheck({ root: repoRoot })
    assert.deepEqual(result.failures, [])
    assert.ok(result.checkedFiles > 1000)
    assert.ok(result.tsFilesChecked > 500)
    assert.equal(typeof result.elapsedMs, "number")
  })
})
