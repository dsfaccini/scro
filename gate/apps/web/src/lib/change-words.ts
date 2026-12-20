// How the pages word what changed since the person last approved the same
// action on the same target: one change per value, the part both values
// share said once.

interface Change {
  readonly label: string
  /** `null` when the earlier intent did not have it. */
  readonly before: string | null
  /** `null` when this intent does not have it. */
  readonly after: string | null
}

/**
 * The changes worth showing, from the same value to the same value merged
 * into one change naming every label, in the order they came: a URL as sent
 * equal to the URL scro classified changes with it, as "URL and URL as
 * sent". A value the earlier intent did not have is left out: a fact that
 * went from unknown to known, such as whether a push was forced, says
 * nothing about what changed.
 */
export const mergeSameChanges = (changes: ReadonlyArray<Change>): ReadonlyArray<Change> => {
  const merged = new Map<string, Change>()
  for (const change of changes) {
    if (change.before === null) continue
    const key = JSON.stringify([change.before, change.after])
    const earlier = merged.get(key)
    merged.set(key, earlier === undefined ? change : { ...earlier, label: `${earlier.label} and ${change.label}` })
  }
  return [...merged.values()]
}

/** A shared start shorter than this is shown with each value. */
const minShared = 16

/**
 * What both values start with, up to and including the last `/` in it, such
 * as `https://api.github.com/repos/octo/web/security-advisories/`; empty when
 * that is shorter than `minShared`.
 */
export const sharedPath = (before: string, after: string): string => {
  let same = 0
  while (same < before.length && same < after.length && before[same] === after[same]) same++
  const cut = before.lastIndexOf("/", same - 1) + 1
  return cut >= minShared ? before.slice(0, cut) : ""
}

/** One change as text: `GHSA-ab1e-0bad-1dea → GHSA-0dab-be1e-10ad, under https://…/security-advisories/`. */
export const changeText = (change: Change): string => {
  const { before, after } = change
  if (before === null || after === null) return `${before ?? "none"} → ${after ?? "none"}`
  const shared = sharedPath(before, after)
  return shared === ""
    ? `${before} → ${after}`
    : `${before.slice(shared.length)} → ${after.slice(shared.length)}, under ${shared}`
}
