// An inline word diff of two values (C488): the words both keep, the words
// only the earlier value has and the words only the later one has, in
// reading order. It splits each value into words and the spaces and
// punctuation between them, and takes the longest common subsequence of the
// part between their shared start and shared end.

/** One run of the diff: text both values keep, or text only one has. */
export interface DiffRun {
  readonly kind: "same" | "removed" | "added"
  readonly text: string
}

/**
 * The most tokens either value's changed middle may hold for the word
 * match; past it the middle shows as removed whole, then added whole.
 */
export const maxDiffTokens = 400

/** Words, runs of spaces, and single other characters; joined, they give the text back. */
const tokens = (text: string): ReadonlyArray<string> => text.match(/\s+|[\p{L}\p{N}_]+|[^\s\p{L}\p{N}_]/gu) ?? []

export const wordDiff = (before: string, after: string): ReadonlyArray<DiffRun> => {
  const a = tokens(before)
  const b = tokens(after)
  const runs: Array<DiffRun> = []
  const push = (kind: DiffRun["kind"], text: string) => {
    if (text === "") return
    const last = runs.at(-1)
    if (last?.kind === kind) runs[runs.length - 1] = { kind, text: last.text + text }
    else runs.push({ kind, text })
  }
  let start = 0
  while (start < a.length && start < b.length && a[start] === b[start]) start++
  let endA = a.length
  let endB = b.length
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) {
    endA--
    endB--
  }
  push("same", a.slice(0, start).join(""))
  const n = endA - start
  const m = endB - start
  if (n > maxDiffTokens || m > maxDiffTokens) {
    push("removed", a.slice(start, endA).join(""))
    push("added", b.slice(start, endB).join(""))
  } else {
    // lcs[i * (m + 1) + j]: the longest common subsequence of a's middle from i and b's from j.
    const lcs = new Uint16Array((n + 1) * (m + 1))
    for (let i = n - 1; i >= 0; i--) {
      for (let j = m - 1; j >= 0; j--) {
        lcs[i * (m + 1) + j] =
          a[start + i] === b[start + j]
            ? (lcs[(i + 1) * (m + 1) + j + 1] ?? 0) + 1
            : Math.max(lcs[(i + 1) * (m + 1) + j] ?? 0, lcs[i * (m + 1) + j + 1] ?? 0)
      }
    }
    let i = 0
    let j = 0
    while (i < n || j < m) {
      const x = a[start + i] ?? ""
      const y = b[start + j] ?? ""
      if (i < n && j < m && x === y) {
        push("same", x)
        i++
        j++
      } else if (j === m || (i < n && (lcs[(i + 1) * (m + 1) + j] ?? 0) >= (lcs[i * (m + 1) + j + 1] ?? 0))) {
        push("removed", x)
        i++
      } else {
        push("added", y)
        j++
      }
    }
  }
  push("same", a.slice(endA).join(""))
  return runs
}
