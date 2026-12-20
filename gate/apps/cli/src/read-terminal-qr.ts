/**
 * Test helper: reads back the QR code in a terminal's output, as a phone camera would. It takes
 * the lines `terminalQr` and `qrencode -t ANSI256UTF8` draw, white on black whatever the
 * terminal's colours, and returns the decoded text and the other lines in order.
 */
import jsQR from "jsqr"

const white = "\u001b[38;5;231m\u001b[48;5;16m"
const reset = "\u001b[0m"
const blocks = /^[█▀▄ ]+$/
/** The modules of a line drawn white on black, or undefined for any other line. */
const qrRow = (line: string) => {
  const inner = line.startsWith(white) && line.endsWith(reset) ? line.slice(white.length, -reset.length) : ""
  return blocks.test(inner) ? Array.from(inner) : undefined
}
const scale = 4

export const readTerminalQr = (lines: ReadonlyArray<string>): { readonly text: string | null; readonly rest: ReadonlyArray<string> } => {
  const rows = lines.flatMap((line) => {
    const row = qrRow(line)
    return row === undefined ? [] : [row]
  })
  const rest = lines.filter((line) => qrRow(line) === undefined)
  const width = rows[0]?.length ?? 0
  if (rows.length === 0 || rows.some((row) => row.length !== width)) return { text: null, rest }
  // Each character is two modules, top and bottom; the foreground is light.
  const light = rows.flatMap((row) => [row.map((c) => c === "█" || c === "▀"), row.map((c) => c === "█" || c === "▄")])
  const pixels = new Uint8ClampedArray(width * scale * light.length * scale * 4)
  light.forEach((row, y) =>
    row.forEach((on, x) => {
      for (let dy = 0; dy < scale; dy++) {
        for (let dx = 0; dx < scale; dx++) {
          const at = ((y * scale + dy) * width * scale + x * scale + dx) * 4
          pixels.fill(on ? 255 : 0, at, at + 3)
          pixels[at + 3] = 255
        }
      }
    }),
  )
  const code = jsQR(pixels, width * scale, light.length * scale, { inversionAttempts: "dontInvert" })
  return { text: code?.data ?? null, rest }
}
