import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { describe, it } from "node:test"
import { fileURLToPath } from "node:url"
import { scanG7, scanG8Links } from "./check-docs-hygiene.mjs"

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")

async function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "scro-docs-hygiene-test-"))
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

describe("G7 internal-bleed and rename-hygiene linter", () => {
  it("flags forbidden internal tokens case-insensitively and wrapped stale claims with accurate lines", () => {
    const sample = [
      "ok line",
      "Legacy canupls binary and OneCLI runner",
      "Review spar-14, persona-02, phase 4, and Phase 10 note",
      "Hyphenated legacy-canupls word boundary",
      "visibility must read",
      "PRIVATE on GitHub",
      "Gate audit has No hash chain here",
      "scro holds no PyPI or npm",
      "preset today",
    ].join("\n")

    const hits = scanG7("GLOSSARY.md", sample)
    assert.deepEqual(
      hits.map((h) => [h.line, h.rule]),
      [
        [2, "no-internal-rename-token"],
        [2, "no-internal-rename-token"],
        [3, "no-internal-rename-token"],
        [3, "no-internal-rename-token"],
        [3, "no-internal-rename-token"],
        [3, "no-internal-rename-token"],
        [4, "no-internal-rename-token"],
        [5, "no-private-visibility-note"],
        [7, "no-stale-hash-chain-claim"],
        [8, "no-stale-registry-preset-claim"],
      ],
    )
  })

  it("flags internal AGENTS.md citations while permitting the user's own repository AGENTS.md", () => {
    assert.equal(scanG7("gate/docs/deploy/vm.md", "Add it to the\nrepository's `AGENTS.md`.\n").length, 0)
    assert.equal(scanG7("gate/docs/deploy/vm.md", "Update your repository's `AGENTS.md`.\n").length, 0)
    assert.equal(scanG7("gate/docs/deploy/vm.md", "See root `AGENTS.md` for rules.\n").length, 1)
    assert.equal(scanG7("docs/design/telemetry.md", "See gate/AGENTS.md.\n").length, 1)
    assert.equal(scanG7("docs/design/telemetry.md", "See root `AGENTS.md`.\n").length, 1)
    assert.equal(scanG7("docs/guides/setup.md", "See AGENTS.md.\n").length, 1)
    assert.equal(scanG7("proxy/docs/vault-relay.md", "See proxy/AGENTS.md.\n").length, 1)
    assert.equal(scanG7("docs/design/recovery.md", "See AGENTS.md.\n").length, 0)
  })

  it("skips frozen decision logs, changelog, agent_docs, history dirs, and non-explicit design docs", () => {
    const noisy = "canupls OneCLI spar-14 persona-02 Phase 5 No hash chain no PyPI or npm preset\n"
    const skipped = [
      "DECISIONS.md",
      "DECISIONS-HISTORY.md",
      "gate/DECISIONS.md",
      "proxy/DECISIONS.md",
      "decisions/some-rule.md",
      "CHANGELOG.md",
      "agent_docs/note.md",
      "gate/agent_docs/e2e.md",
      "proxy/agent_docs/note.md",
      "docs/reviews/spar-11-aws.md",
      "gate/docs/canary/2026-11-01.md",
      "docs/design/other.md",
      "gate/docs/design/scro.md",
      "proxy/docs/design/aws-proxy.md",
      "AGENTS.md",
    ]
    for (const rel of skipped) {
      assert.deepEqual(scanG7(rel, noisy), [], `expected ${rel} to be skipped`)
    }
  })

  it("explicitly scans docs/design/recovery.md and docs/design/telemetry.md", () => {
    assert.equal(scanG7("docs/design/recovery.md", "canupls-admin recover\n").length, 1)
    assert.equal(scanG7("docs/design/telemetry.md", "Phase 2 note\n").length, 1)
  })

  it("ignores <!-- repo-only --> blocks while preserving line numbers after them", () => {
    const doc = [
      "<!-- repo-only -->",
      "- canupls -> gate process",
      "<!-- /repo-only -->",
      "Clean line",
      "Bad OneCLI mention",
    ].join("\n")
    assert.deepEqual(
      scanG7("GLOSSARY.md", doc).map((h) => [h.line, h.rule]),
      [[5, "no-internal-rename-token"]],
    )
  })
})

describe("G8 relative link and backtick local-path checks", () => {
  it("accepts valid links including angle-bracket spaces, inline code spans, anchors, URLs, and fenced examples", async () => {
    await withTempDir((dir) => {
      writeRel(dir, "docs/target.md", "# Target\n")
      writeRel(dir, "docs/with spaces.md", "# Spaces\n")
      const doc = [
        "[ok](docs/target.md)",
        "[spaced](<docs/with spaces.md>)",
        "[anchor](docs/target.md#section)",
        "[same](#local)",
        "[web](https://example.com/missing.md)",
        "[mail](mailto:test@example.com)",
        "Example `[inline](missing.md)` ignored",
        "```md",
        "[ignored](does-not-exist.md)",
        "```",
        "[broken](docs/missing.md)",
      ].join("\n")
      writeRel(dir, "README.md", doc)

      const hits = scanG8Links(dir, "README.md", doc)
      assert.deepEqual(
        hits.map((h) => [h.line, h.rule]),
        [[11, "broken-relative-link"]],
      )
    })
  })

  it("checks backtick local-repo and parent-relative paths in gate/docs/ARCHITECTURE.md and docs/security/README.md", async () => {
    await withTempDir((dir) => {
      writeRel(dir, "GLOSSARY.md", "# Glossary\n")
      writeRel(dir, "gate/packages/core/src/github/chatops-discovery.ts", "export {}\n")
      writeRel(dir, "docs/security/existing.md", "# ok\n")

      const archDoc = [
        "Real: `packages/core/src/github/chatops-discovery.ts`",
        "Real parent: `../../GLOSSARY.md`",
        "Glob ignored: `gate/docs/deploy/*.md`",
        "Template ignored: `gate/docs/{foo,bar}.md`",
        "Wrong parent: `../GLOSSARY.md`",
        "Missing: `classify/rest-routes-unpublished.ts`",
      ].join("\n")
      const secDoc = [
        "Real: `docs/security/existing.md`",
        "Missing: `agent_docs/canary.md`",
        "Missing sub-page: `docs/security/missing-subpage.md`",
      ].join("\n")

      assert.deepEqual(
        scanG8Links(dir, "gate/docs/ARCHITECTURE.md", archDoc).map((h) => [h.line, h.rule]),
        [
          [5, "broken-backtick-path"],
          [6, "broken-backtick-path"],
        ],
      )
      assert.deepEqual(
        scanG8Links(dir, "docs/security/README.md", secDoc).map((h) => [h.line, h.rule]),
        [
          [2, "broken-backtick-path"],
          [3, "broken-backtick-path"],
        ],
      )
    })
  })
})

describe("runDocsHygieneCheck CLI", () => {
  const scriptPath = path.join(repoRoot, "scripts/check-docs-hygiene.mjs")

  it("exits 0 on a clean tree and 1 with file:line diagnostics on violation", async () => {
    await withTempDir((dir) => {
      writeRel(dir, "README.md", "# scro\n\nSee [guide](docs/guides/start.md).\n")
      writeRel(dir, "docs/guides/start.md", "# Start\n")

      const out = execFileSync(process.execPath, [scriptPath, "--root", dir], { encoding: "utf8" })
      assert.match(out, /check-docs-hygiene passed/)

      writeRel(dir, "docs/guides/start.md", "# Start\n\nLegacy canupls.\nSee [bad](nope.md).\n")
      assert.throws(
        () => execFileSync(process.execPath, [scriptPath, "--root", dir], { encoding: "utf8", stdio: "pipe" }),
        (err) => {
          assert.equal(err.status, 1)
          assert.match(err.stderr, /docs\/guides\/start\.md:3 \[no-internal-rename-token\]/)
          assert.match(err.stderr, /docs\/guides\/start\.md:4 \[broken-relative-link\]/)
          return true
        },
      )
    })
  })
})
