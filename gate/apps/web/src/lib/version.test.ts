import { execFileSync } from "node:child_process"
import { copyFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { scroVersion, versionOf } from "./version"

const git = (cwd: string, ...args: Array<string>) =>
  execFileSync("git", ["-c", "user.name=scro", "-c", "user.email=scro@example.com", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", ...args], {
    cwd,
    encoding: "utf8",
  })

/** The two strings of version.ts in an archive of a repo holding only it, under its export-subst. */
const archived = (tag: string | null) => {
  const repo = mkdtempSync(join(tmpdir(), "scro-version-"))
  try {
    git(repo, "init", "-q")
    copyFileSync(join(import.meta.dirname, "version.ts"), join(repo, "version.ts"))
    writeFileSync(join(repo, ".gitattributes"), "version.ts export-subst\n")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "version")
    if (tag !== null) git(repo, "tag", tag)
    const text = execFileSync("sh", ["-c", "git archive HEAD version.ts | tar -xO"], { cwd: repo, encoding: "utf8" })
    const strings = [...text.matchAll(/^const \w+: string = "(.*)"$/gm)].map((m) => m[1] ?? "")
    return { strings, commit: git(repo, "rev-parse", "--short", "HEAD").trim() }
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
}

describe("scroVersion", () => {
  it("is dev in a checkout, which git archive did not fill in", () => {
    assert.strictEqual(scroVersion, "dev")
  })

  it("git archive fills version.ts in: the root .gitattributes gives it export-subst", () => {
    const out = execFileSync("git", ["check-attr", "export-subst", "--", "version.ts"], { cwd: import.meta.dirname, encoding: "utf8" })
    assert.strictEqual(out.trim(), "version.ts: export-subst: set")
  })

  it("names the tag of an archived commit, else the commit", () => {
    const tagged = archived("v9.9.9")
    assert.strictEqual(versionOf(tagged.strings[0] ?? "", tagged.strings[1] ?? ""), "v9.9.9")
    const untagged = archived(null)
    assert.deepStrictEqual(untagged.strings, ["", untagged.commit])
    assert.strictEqual(versionOf(untagged.strings[0] ?? "", untagged.strings[1] ?? ""), untagged.commit)
    assert.strictEqual(versionOf("$Format:%(describe:tags)$", "$Format:%h$", "v0.14.0"), "v0.14.0")
    assert.strictEqual(versionOf("v0.15.0", "$Format:%h$", "v0.14.0"), "v0.15.0")
  })
})
