/**
 * A QR code for a terminal, as `qrencode -t ANSI256UTF8` draws one for the host kit's
 * `scro-host setup-code --qr`: two modules a character, light modules in white on black
 * whatever the terminal's colours, and a quiet zone of 4 modules.
 */
import { encode } from "uqr"

const white = "\u001b[38;5;231m\u001b[48;5;16m"
const reset = "\u001b[0m"
const quietZone = 4

/** The lines that show `text` as a QR code. A full block, the foreground, is light. */
export const terminalQr = (text: string): ReadonlyArray<string> => {
  const dark = encode(text, { ecc: "L", border: quietZone }).data
  const lines: Array<string> = []
  for (let y = 0; y < dark.length; y += 2) {
    const top = dark[y] ?? []
    const bottom = dark[y + 1] ?? []
    const row = top.map((topDark, x) => {
      const bottomDark = bottom[x] ?? false
      return topDark ? (bottomDark ? " " : "▄") : bottomDark ? "▀" : "█"
    })
    lines.push(`${white}${row.join("")}${reset}`)
  }
  return lines
}
