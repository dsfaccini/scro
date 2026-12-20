import { assert, describe, it } from "@effect/vitest"
import { isValidRefName } from "./refs"

describe("isValidRefName", () => {
  // Each name `git check-ref-format --branch` (git 2.53) rejects.
  const gitRejects = [
    "HEAD",
    "-x",
    "a..b",
    "a@{b",
    "@{-1}",
    "a.lock",
    "x.lock/y",
    "a/.b",
    ".a",
    "a.",
    "a/b.",
    ".",
    "a b",
    "a~b",
    "a^b",
    "a:b",
    "a?b",
    "a*b",
    "a[b",
    "a\\b",
    "/a",
    "a/",
    "a//b",
    "a\u007fb",
    "a\tb",
    "",
  ]

  it("spar-03 §3: denies every name git check-ref-format --branch rejects", () => {
    for (const name of gitRejects) assert.isFalse(isValidRefName(name), JSON.stringify(name))
  })

  it("spar-03 §3: also denies @ and a refs/ name, which git accepts as a branch", () => {
    for (const name of ["@", "refs/heads/main", "refs/tags/v1", "refs/x"]) {
      assert.isFalse(isValidRefName(name), name)
    }
  })

  it("accepts ordinary branch and tag names", () => {
    for (const name of ["main", "feature/x", "release/1.2", "x-", "a@b", "a/@", "@/a", "é", "v1.0.0", "HEAD/x", "refs"]) {
      assert.isTrue(isValidRefName(name), name)
    }
  })
})
