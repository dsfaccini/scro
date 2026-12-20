/**
 * A list to pick several from. Effect's `Prompt.MultiSelect` starts its list with two rows of its
 * own, which pick every choice and swap the picks, and has no option that leaves them out.
 */
import { Effect, Terminal } from "effect"
import { Prompt } from "effect/cli"

interface Picking {
  /** The choice the cursor is on. */
  readonly at: number
  readonly picked: ReadonlySet<number>
}

/** How many choices show at once. */
const page = 10

const styled = (theme: Prompt.Theme, style: string, text: string): string => (theme.colors ? `${style}${text}\u001b[0m` : text)

const question = (theme: Prompt.Theme, message: string): string => styled(theme, "\u001b[1m", message)

/** What is on screen while the person picks. */
const shown = (theme: Prompt.Theme, message: string, titles: ReadonlyArray<string>, { at, picked }: Picking): string => {
  const from = Math.max(0, Math.min(at - page / 2, titles.length - page))
  const rows = titles.slice(from, from + page).map((title, row) => {
    const box = picked.has(from + row) ? theme.checkboxOn : theme.checkboxOff
    const edge = row === 0 && from > 0 ? theme.arrowUp : row === page - 1 && from + page < titles.length ? theme.arrowDown : " "
    const here = from + row === at
    return here
      ? `${styled(theme, theme.primaryColor, `${theme.pointer} ${box}`)} ${styled(theme, `\u001b[4m${theme.primaryColor}`, title)}`
      : `${edge} ${box} ${title}`
  })
  return [`${styled(theme, theme.primaryColor, theme.prefix)} ${question(theme, message)} ${theme.pointerSmall}`, ...rows].join("\n")
}

/** Asks for any of `choices`. */
export const pickSeveral = (asked: string, choices: ReadonlyArray<{ readonly title: string; readonly value: string }>) => {
  const message = `${asked} (Space picks, Enter goes on)`
  const titles = choices.map(({ title }) => title)
  const chosen = ({ picked }: Picking) => choices.filter((_, choice) => picked.has(choice))
  return Prompt.Custom<Picking, ReadonlyArray<string>>(
    { at: 0, picked: new Set() },
    {
      render: (state, action) =>
        Effect.map(Prompt.Theme, (theme) => {
          switch (action._tag) {
            case "Beep":
              return "\u0007"
            case "NextFrame":
              return `\u001b[?25l${shown(theme, message, titles, action.state)}`
            case "Submit": {
              const answer = chosen(state).map(({ title }) => title)
              return `${styled(theme, theme.successColor, theme.tick)} ${question(theme, message)} ${theme.ellipsis} ${answer.join(", ")}\n`
            }
          }
        }),
      process: ({ key }, state) => {
        const move = (by: number) =>
          Effect.succeed({ _tag: "NextFrame", state: { ...state, at: (state.at + by + choices.length) % choices.length } } as const)
        switch (key.name) {
          case "up":
          case "k":
            return move(-1)
          case "down":
          case "j":
          case "tab":
            return move(1)
          case "space": {
            const picked = new Set(state.picked)
            if (!picked.delete(state.at)) picked.add(state.at)
            return Effect.succeed({ _tag: "NextFrame", state: { ...state, picked } } as const)
          }
          case "enter":
          case "return":
            return Effect.succeed({ _tag: "Submit", value: chosen(state).map(({ value }) => value) } as const)
          default:
            return Effect.succeed({ _tag: "Beep" } as const)
        }
      },
      clear: (state) =>
        Effect.gen(function* () {
          const columns = yield* (yield* Terminal.Terminal).columns
          const lines = shown({ ...(yield* Prompt.Theme), colors: false }, message, titles, state).split("\n")
          const above = lines.reduce((sum, line) => sum + Math.max(1, Math.ceil(line.length / (columns || Infinity))), -1)
          return `\r${above > 0 ? `\u001b[${above}A` : ""}\u001b[J`
        }),
    },
  )
}
