/**
 * The AWS gate's policy path (`gate/docs/design/aws-gate.md` §10, step 6):
 * the generic evaluator runs the AWS rules with no GitHub type in its path.
 * It reads the import graph of the AWS policy files in `@scro/core`.
 */
import { existsSync, readFileSync } from "node:fs"
import { dirname, join, relative, resolve } from "node:path"
import { fileURLToPath } from "node:url"
import { assert, describe, it } from "@effect/vitest"

const src = fileURLToPath(new URL("../../../../../packages/core/src/", import.meta.url))

/** Every module the AWS policy files import, transitively, relative to core's `src/`. */
const reached = (): ReadonlyArray<string> => {
  const seen = new Set<string>()
  const visit = (file: string): void => {
    if (seen.has(file)) return
    seen.add(file)
    for (const [, spec] of readFileSync(file, "utf8").matchAll(/^(?:import|export)[^"]*from "(\.[^"]+)"/gm)) {
      if (spec === undefined || spec.endsWith(".json")) continue
      const base = resolve(dirname(file), spec)
      const next = [`${base}.ts`, join(base, "index.ts")].find((p) => existsSync(p))
      if (next !== undefined) visit(next)
    }
  }
  for (const f of ["policy.ts", "grant.ts", "recheck.ts", "policy-diff.ts"]) visit(join(src, "aws", f))
  return [...seen].map((f) => relative(src, f)).sort()
}

describe("the AWS policy's path", () => {
  it("reaches the generic evaluator and no GitHub module but the JSON reader the classifier shares", () => {
    const files = reached()
    assert.include(files, "policy.ts")
    assert.include(files, "grant.ts")
    assert.deepStrictEqual(
      files.filter((f) => f.startsWith("github/")),
      ["github/classify/json.ts"],
    )
  })
})
