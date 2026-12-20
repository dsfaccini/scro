/**
 * Terminal-safe output (spar-01 2.8). Text from scro can carry strings an
 * agent wrote: branch names, labels, proposal reasons. Printed raw, an ANSI
 * escape or a bidi override in them could rewrite what the person sees.
 */

// Control characters (C0, DEL, C1), format characters (bidi, zero-width),
// line and paragraph separators, and lone surrogates.
const unsafe = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/gu

const codePoint = (c: string) => (c.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")

/** One line of text with every invisible or control character shown as `⟨U+XXXX⟩`. */
export const escapeTerminal = (text: string): string => text.replace(unsafe, (c) => `⟨U+${codePoint(c)}⟩`)

/** Text that may span lines: each line escaped on its own. */
export const escapeLines = (text: string): ReadonlyArray<string> => text.split("\n").map(escapeTerminal)

// JSON.stringify already escapes C0 controls and lone surrogates.
const unsafeInJson = /[\u007F-\u009F\p{Cf}\p{Zl}\p{Zp}]/gu

/** Pretty JSON whose strings carry no character a terminal acts on. Still valid JSON for the same value. */
export const terminalJson = (value: unknown): string =>
  JSON.stringify(value, null, 2).replace(unsafeInJson, (c) =>
    Array.from({ length: c.length }, (_, i) => `\\u${c.charCodeAt(i).toString(16).toUpperCase().padStart(4, "0")}`).join(
      "",
    ),
  )

/** `value` as one word of a shell command, quoted where the shell needs it. */
export const shellArg = (value: string): string => (/^[~A-Za-z0-9_./:@+-]+$/.test(value) ? value : `'${value.replaceAll("'", "'\\''")}'`)
