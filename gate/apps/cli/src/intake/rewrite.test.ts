import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs"
import { dirname } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { fixture } from "./fixtures"
import { type Edit, rewriteFile } from "./rewrite"
import type { Candidate } from "./source"
import { awsSource } from "./sources/aws"
import { dotenvSource } from "./sources/dotenv"

/** The edit that puts `placeholder` where `candidate` was found. */
const editFor = (candidate: Candidate | undefined, placeholder: string): Edit => {
  if (candidate === undefined || candidate.place._tag !== "FileValue") throw new Error("not a file value")
  const { path, line, valueStart, valueEnd, lineDigest } = candidate.place
  return { path, line, valueStart, valueEnd, lineDigest, placeholder }
}

const dotenv = [
  "# provider keys\r",
  "export OPENAI_API_KEY=sk-live-1 # rotated in May\r",
  "AWS_DEFAULT_REGION=us-east-1\r",
  "",
  "ANTHROPIC_API_KEY = \"sk-ant-2\"\r",
  "GROQ_API_KEY='gsk-3'",
].join("\n")

describe("the rewrite", () => {
  it.effect("replaces exactly the sealed values and keeps comments, order, quotes' lines, CRLF and other keys", () =>
    Effect.gen(function* () {
      const f = fixture()
      const path = f.write("home/project/.env", dotenv, 0o644)
      const inode = statSync(path).ino
      const d = yield* dotenvSource.discover({ paths: [] }).pipe(Effect.provide(f.layer()))
      const [openai, , anthropic] = d.candidates
      const outcomes = yield* rewriteFile(path, [editFor(openai, "scro"), editFor(anthropic, "scro")])
      assert.deepStrictEqual(outcomes, ["replaced", "replaced"])
      assert.strictEqual(
        readFileSync(path, "utf8"),
        [
          "# provider keys\r",
          "export OPENAI_API_KEY=scro # rotated in May\r",
          "AWS_DEFAULT_REGION=us-east-1\r",
          "",
          "ANTHROPIC_API_KEY = scro\r",
          "GROQ_API_KEY='gsk-3'",
        ].join("\n"),
      )
      const stat = statSync(path)
      assert.strictEqual(stat.mode & 0o777, 0o600)
      assert.notStrictEqual(stat.ino, inode, "written to a new file and renamed over the old one")
      assert.deepStrictEqual(readdirSync(dirname(path)).sort(), [".env"], "no temp file left")
    }),
  )

  it.effect("keeps a mode stricter than 600", () =>
    Effect.gen(function* () {
      const f = fixture()
      const path = f.write("home/project/.env", "OPENAI_API_KEY=sk-1\n", 0o400)
      const d = yield* dotenvSource.discover({ paths: [] }).pipe(Effect.provide(f.layer()))
      assert.deepStrictEqual(yield* rewriteFile(path, [editFor(d.candidates[0], "scro")]), ["replaced"])
      assert.strictEqual(readFileSync(path, "utf8"), "OPENAI_API_KEY=scro\n")
      assert.strictEqual(statSync(path).mode & 0o777, 0o400)
    }),
  )

  it.effect("leaves a line that changed since discovery, and the file too when no edit applies", () =>
    Effect.gen(function* () {
      const f = fixture()
      const path = f.write("home/project/.env", "OPENAI_API_KEY=sk-1\nGROQ_API_KEY=gsk-2\n", 0o644)
      const d = yield* dotenvSource.discover({ paths: [] }).pipe(Effect.provide(f.layer()))
      writeFileSync(path, "OPENAI_API_KEY=sk-new\nGROQ_API_KEY=gsk-2\n")
      const inode = statSync(path).ino
      assert.deepStrictEqual(yield* rewriteFile(path, [editFor(d.candidates[0], "scro")]), ["changed"])
      assert.strictEqual(readFileSync(path, "utf8"), "OPENAI_API_KEY=sk-new\nGROQ_API_KEY=gsk-2\n")
      assert.strictEqual(statSync(path).ino, inode)
      const both = yield* rewriteFile(path, [editFor(d.candidates[0], "scro"), editFor(d.candidates[1], "scro")])
      assert.deepStrictEqual(both, ["changed", "replaced"])
      assert.strictEqual(readFileSync(path, "utf8"), "OPENAI_API_KEY=sk-new\nGROQ_API_KEY=scro\n")
    }),
  )

  it.effect("rewrites an AWS profile's keys in place and keeps the rest of the file", () =>
    Effect.gen(function* () {
      const f = fixture()
      const credentials = "[default]\naws_access_key_id = AKIA1\n; note\naws_secret_access_key=secret1\nregion = eu-west-1\n"
      const path = f.write("home/.aws/credentials", credentials)
      const d = yield* awsSource.discover({ paths: [] }).pipe(Effect.provide(f.layer()))
      const outcomes = yield* rewriteFile(path, [
        editFor(d.candidates[0], "AKIASCROPLACEHOLDER0"),
        editFor(d.candidates[1], "scro"),
      ])
      assert.deepStrictEqual(outcomes, ["replaced", "replaced"])
      assert.strictEqual(
        readFileSync(path, "utf8"),
        "[default]\naws_access_key_id = AKIASCROPLACEHOLDER0\n; note\naws_secret_access_key=scro\nregion = eu-west-1\n",
      )
    }),
  )

  it.effect("reports a file it cannot read as failed", () =>
    Effect.gen(function* () {
      const f = fixture()
      const path = f.write("home/project/.env", "OPENAI_API_KEY=sk-1\n")
      const d = yield* dotenvSource.discover({ paths: [] }).pipe(Effect.provide(f.layer()))
      const edit = editFor(d.candidates[0], "scro")
      assert.deepStrictEqual(yield* rewriteFile(`${path}.gone`, [{ ...edit, path: `${path}.gone` }]), ["failed"])
    }),
  )
})
