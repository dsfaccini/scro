/**
 * The one fold for every case-insensitive match scro makes: commands and the
 * text they hide in, names and the patterns that match them, body keys that
 * may not differ from a checked field only in case, paths.
 *
 * A service and the tools that act on it may match more loosely than
 * `toLowerCase`: Go's `(?i)` reads
 * `ſ` as `s`, Python's `re.I` also `ı` as `i`, and a database collation may
 * ignore accents. So scro folds further than any of them:
 *
 * 1. NFKD: compatibility forms (`ſ`, fullwidth `ｓ`, ligatures) become plain
 *    letters, and accented letters become a letter plus combining marks.
 * 2. Drop combining marks (`\p{M}`) and format characters (`\p{Cf}`).
 * 3. Lower, upper, then lower case: `ı` → `I` → `i`, `ẞ` → `ß` → `SS` → `ss`.
 * 4. Final sigma `ς` reads as `σ`, so no character folds differently by what
 *    follows it.
 *
 * Fold both sides of a match. Folding too much only makes more things match:
 * a command or a name a rule holds for approval, matched by mistake, turns
 * `allow` into `ask`.
 */
export const fold = (text: string): string => {
  if (text.length > memoLength) return foldText(text)
  const known = memo.get(text)
  if (known !== undefined) return known
  const folded = foldText(text)
  if (memo.size >= memoSize) memo.clear()
  memo.set(text, folded)
  return folded
}

const foldText = (text: string): string =>
  text
    .normalize("NFKD")
    .replace(/[\p{M}\p{Cf}]/gu, "")
    .toLowerCase()
    .toUpperCase()
    .toLowerCase()
    .replaceAll("ς", "σ")

// Names, patterns and commands are short and fold again and again (the proposal diff matches them at every sample).
const memoLength = 200
const memoSize = 4096
const memo = new Map<string, string>()
