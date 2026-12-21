/**
 * Fast unit tests verifying the public Cloudflare contract corpus and all
 * mutated negative controls (runs under `bun run check`).
 */
import { describe, expect, it } from "vitest"
import { verifyCloudflareContractCorpus } from "./cloudflare-contracts"

describe("public Cloudflare contract corpus and negative controls", () => {
  it("passes every positive example and rejects every mutated negative control", () => {
    const result = verifyCloudflareContractCorpus()
    expect(result.failures).toEqual([])
    expect(result.ok).toBe(true)
  })
})
