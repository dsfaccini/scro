// Walks the picks the approval sentence reaches, for tests of its choices.
import { countChoices, type FormChoice, type FormDetail, formParts, pickedWidth, timeChoices, whoChoices, widthCapOf } from "../src/lib/approval-form"
import { type ApprovalPick, openingPick } from "../src/ui-flows/approval"

/** One pick, with the choices each word shows for it. A word with no choices is not a picker. */
export interface ReachedPick {
  readonly pick: ApprovalPick
  readonly words: ReadonlyArray<{ readonly word: string; readonly choices: ReadonlyArray<FormChoice> }>
}

/** A pick as one text, with the count a grant has until the person picks one written out. */
export const pickText = ({ options }: FormDetail, pick: ApprovalPick): string => {
  const cap = options?.forAWhile == null || pick._tag !== "ForAWhile" ? undefined : widthCapOf(options.forAWhile, pickedWidth(options, pick)).uses
  const whole = cap === undefined || pick._tag !== "ForAWhile" ? pick : { ...pick, uses: pick.uses ?? cap }
  return JSON.stringify(Object.entries(whole).toSorted(([a], [b]) => a.localeCompare(b)))
}

/** More picks than any approval reaches: a walk this long has choices that lead to ever new picks. */
const mostPicks = 5000

/** Every pick that choosing words leads to, from a yes for once and from what the approval opens on. */
export const reachedPicks = (detail: FormDetail): ReadonlyArray<ReachedPick> => {
  const reached = new Map<string, ReachedPick>()
  const next: Array<ApprovalPick> = [{ _tag: "Once" }, openingPick(detail.options)]
  for (let pick = next.pop(); pick !== undefined; pick = next.pop()) {
    // Not `pickText`: a count left out and the same count picked are two picks.
    const key = JSON.stringify(pick)
    if (reached.has(key)) continue
    const words = [
      ...formParts(detail, pick).map((part) => ({ word: part.axis ?? "", choices: part.choices })),
      { word: "time", choices: timeChoices(detail, pick, 0).choices },
      { word: "count", choices: countChoices(detail.options, pick).choices },
      { word: "who", choices: whoChoices(detail, pick).choices },
    ].filter(({ choices }) => choices.length > 0)
    reached.set(key, { pick, words })
    if (reached.size > mostPicks) throw new Error(`the choices of ${detail.summary} never end: ${key}`)
    next.push(...words.flatMap(({ choices }) => choices.flatMap((choice) => choice.pick ?? [])))
  }
  return [...reached.values()]
}

/** Each picker, at each pick, that does not select exactly one choice, or whose selected choice would change the pick. */
export const wrongSelections = (detail: FormDetail): ReadonlyArray<string> =>
  reachedPicks(detail).flatMap(({ pick, words }) =>
    words.flatMap(({ word, choices }) => {
      const selected = choices.filter((choice) => choice.selected)
      const [only] = selected
      return selected.length === 1 && only?.pick != null && pickText(detail, only.pick) === pickText(detail, pick)
        ? []
        : [`${word} at ${JSON.stringify(pick)}: selects ${JSON.stringify(selected)}`]
    }),
  )
