import { readFileSync } from "node:fs"
import { readPosts } from "@scro/core/azure"
import { describe, expect, it } from "vitest"

describe("Azure read POSTs", () => {
  it("are the list the proxy process mint guards", () => {
    const shared = readFileSync(new URL("../../../../../../proxy/docs/testdata/azure_read_posts.json", import.meta.url), "utf8")
    expect([...readPosts]).toEqual(JSON.parse(shared))
  })
})
