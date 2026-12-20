/**
 * The demo story's random bytes: a seeded generator in place of
 * `node:crypto`'s `randomBytes` while `story.test.ts` writes the fixture,
 * so every run of the story draws the same approval ids and the runs share
 * the frames before they part (`story.test.ts`).
 */
let state = 0

/** Starts the sequence over, at the start of each run. */
export const reseed = () => {
  state = 0x5c40
}

/** `n` bytes of the sequence (mulberry32). */
export const seededBytes = (n: number): Buffer => {
  const out = Buffer.alloc(n)
  for (let i = 0; i < n; i++) {
    state = (state + 0x6d2b79f5) | 0
    let t = Math.imul(state ^ (state >>> 15), 1 | state)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    out[i] = ((t ^ (t >>> 14)) >>> 0) & 0xff
  }
  return out
}
