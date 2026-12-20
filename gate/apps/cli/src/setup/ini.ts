/**
 * INI files as Python's `configparser` reads them, edited line by line so
 * every other byte stays: the AWS config file botocore reads, and the
 * properties file of a gcloud configuration.
 */

export interface Line {
  text: string
  readonly eol: string
}

export interface Key {
  /** Lower-cased, as configparser's `optionxform` does. */
  readonly name: string
  readonly line: number
  readonly indent: number
  /** The value on the key's own line. */
  readonly inline: string
  /** The indented lines that continue the value. */
  readonly continued: Array<number>
}

export interface Section {
  readonly header: string
  readonly line: number
  readonly keys: Array<Key>
}

export const splitLines = (text: string): Array<Line> => {
  const out: Array<Line> = []
  let start = 0
  while (start < text.length) {
    const nl = text.indexOf("\n", start)
    if (nl < 0) {
      out.push({ text: text.slice(start), eol: "" })
      break
    }
    const crlf = nl > start && text[nl - 1] === "\r"
    out.push({ text: text.slice(start, crlf ? nl - 1 : nl), eol: crlf ? "\r\n" : "\n" })
    start = nl + 1
  }
  return out
}

export const leading = (text: string) => text.slice(0, text.length - text.trimStart().length)

/**
 * The sections and keys as Python's `configparser` reads them: a full-line
 * `#` or `;` comment and a blank line end nothing; a line indented deeper
 * than the key above continues its value; `[header]` takes the text up to
 * the last `]`; a key ends at its first `=` or `:`.
 */
export const scan = (lines: ReadonlyArray<Line>): ReadonlyArray<Section> => {
  const sections: Array<Section> = []
  let section: Section | undefined
  let key: Key | undefined
  lines.forEach((line, index) => {
    const stripped = line.text.trim()
    if (stripped === "" || stripped.startsWith("#") || stripped.startsWith(";")) return
    const indent = leading(line.text).length
    if (key !== undefined && indent > key.indent) {
      key.continued.push(index)
      return
    }
    key = undefined
    const close = stripped.startsWith("[") ? stripped.lastIndexOf("]") : -1
    if (close > 1) {
      section = { header: stripped.slice(1, close), line: index, keys: [] }
      sections.push(section)
      return
    }
    const option = /^(.*?)\s*[=:]\s*(.*)$/.exec(stripped)
    if (section === undefined || option === null) return
    key = { name: (option[1] ?? "").toLowerCase(), line: index, indent, inline: option[2] ?? "", continued: [] }
    section.keys.push(key)
  })
  return sections
}

/**
 * The file's text from `lines` with `inserts` added: the lines to insert
 * after a line index, and at -1 those to append, each new section after a
 * blank line.
 */
export const assemble = (lines: ReadonlyArray<Line>, inserts: ReadonlyMap<number, ReadonlyArray<string>>): string => {
  const eol = lines[0]?.eol || "\n"
  const out: Array<string> = []
  lines.forEach((line, index) => {
    const added = inserts.get(index) ?? []
    out.push(line.text + (line.eol === "" && added.length > 0 ? eol : line.eol))
    for (const a of added) out.push(a + eol)
  })
  const appended = inserts.get(-1) ?? []
  if (appended.length > 0) {
    if (out.length > 0 && !(out.at(-1) ?? "").endsWith("\n")) out.push(eol)
    if (lines.some((l) => l.text.trim() !== "")) out.push(eol)
    for (const [i, a] of appended.entries()) {
      if (i > 0 && a.startsWith("[")) out.push(eol)
      out.push(a + eol)
    }
  }
  return out.join("")
}

/** One `key = value` in `[section]`; the key lower case, as configparser reads it. */
export interface Setting {
  readonly section: string
  readonly key: string
  readonly value: string
}

export type SettingsEdit =
  | { readonly _tag: "Edited"; readonly text: string; readonly changed: ReadonlyArray<Setting> }
  | { readonly _tag: "Refused"; readonly reason: string }

/**
 * Sets each setting in a flat INI file, replacing its value where the key is
 * set, adding the key after the section's last one, or adding the section at
 * the end. Every other line stays byte for byte. It refuses what configparser
 * would read another way than the edit means, or refuses itself: a section or
 * key set twice, a value over several lines.
 */
export const setSettings = (text: string, settings: ReadonlyArray<Setting>): SettingsEdit => {
  const lines = splitLines(text)
  const sections = scan(lines)
  const inserts = new Map<number, Array<string>>()
  const insert = (after: number, added: string) => inserts.set(after, [...(inserts.get(after) ?? []), added])
  const changed: Array<Setting> = []
  const appended: Array<string> = []
  for (const s of settings) {
    const name = `${s.section}/${s.key}`
    const [section, ...again] = sections.filter((x) => x.header === s.section)
    if (again.length > 0) return { _tag: "Refused", reason: `[${s.section}] appears more than once` }
    if (section === undefined) {
      if (!appended.includes(`[${s.section}]`)) appended.push(`[${s.section}]`)
      const at = appended.indexOf(`[${s.section}]`)
      const end = appended.findIndex((l, i) => i > at && l.startsWith("["))
      appended.splice(end < 0 ? appended.length : end, 0, `${s.key} = ${s.value}`)
      changed.push(s)
      continue
    }
    const [key, ...twice] = section.keys.filter((k) => k.name === s.key)
    if (twice.length > 0) return { _tag: "Refused", reason: `${name} is set more than once` }
    if (key === undefined) {
      const last = section.keys.at(-1)
      insert(last === undefined ? section.line : (last.continued.at(-1) ?? last.line), `${last === undefined ? "" : leading(lines[last.line]?.text ?? "")}${s.key} = ${s.value}`)
      changed.push(s)
      continue
    }
    if (key.continued.length > 0) return { _tag: "Refused", reason: `${name} has a value over several lines` }
    if (key.inline === s.value) continue
    const line = lines[key.line]
    if (line !== undefined) line.text = `${leading(line.text)}${s.key} = ${s.value}`
    changed.push(s)
  }
  for (const a of appended) insert(-1, a)
  return { _tag: "Edited", text: assemble(lines, inserts), changed }
}
