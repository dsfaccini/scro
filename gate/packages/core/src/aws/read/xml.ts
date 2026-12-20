/**
 * The AWS gate's strict XML reader (`gate/docs/design/aws-gate.md` §3, "XML
 * bodies", and §8). It reads hostile input, the agent's S3 configuration and
 * `DeleteObjects` bodies, so it takes a small grammar and refuses the rest
 * instead of guessing how S3's parser reads it:
 *
 * - strict UTF-8, no byte order mark, an optional `<?xml version="1.0"?>`
 *   declaration (encoding UTF-8, standalone allowed) and one root element;
 * - no DTD, comment, processing instruction or CDATA section;
 * - the five predefined entities only: no character reference;
 * - no raw carriage return and no control character but tab and line feed,
 *   since XML's line-end and attribute-value normalization would change them;
 * - element names without a prefix; attribute names with at most one;
 * - nesting at most `maxXmlDepth` deep.
 */
import { decodeUtf8 } from "../../github/classify/json"
import type { AwsMemberRef, AwsServiceModel, AwsShape } from "../model"
import { refuse } from "./refusal"
import { type AwsStruct, type AwsValue, checkUnion, memberByWireName, record, scalarFromText, shapeOf } from "./values"

export const maxXmlDepth = 32

export interface XmlElement {
  readonly name: string
  readonly attributes: ReadonlyArray<readonly [string, string]>
  readonly children: ReadonlyArray<XmlElement>
  /** The element's character data, entities decoded, every text node joined. */
  readonly text: string
}

const entities: Readonly<Record<string, string>> = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" }
const nameStart = /[A-Za-z_]/
const nameChar = /[A-Za-z0-9_.-]/
const declaration = /^<\?xml[ \t\n]+version[ \t\n]*=[ \t\n]*(["'])1\.0\1(?:[ \t\n]+encoding[ \t\n]*=[ \t\n]*(["'])(?:UTF-8|utf-8)\2)?(?:[ \t\n]+standalone[ \t\n]*=[ \t\n]*(["'])(?:yes|no)\3)?[ \t\n]*\?>/

const bad = (reason: string): never => refuse("bad-xml", `the XML body: ${reason}`)

class XmlParser {
  pos = 0
  constructor(readonly text: string) {}

  peek(): string | undefined {
    return this.text[this.pos]
  }

  whitespace(): void {
    while (/[ \t\n]/.test(this.peek() ?? "")) this.pos++
  }

  name(allowPrefix: boolean): string {
    const start = this.pos
    let colons = 0
    if (!nameStart.test(this.peek() ?? "")) bad("expected a name")
    this.pos++
    for (;;) {
      const c = this.peek() ?? ""
      if (nameChar.test(c)) this.pos++
      else if (c === ":" && allowPrefix && colons === 0 && nameStart.test(this.text[this.pos + 1] ?? "")) {
        colons++
        this.pos += 2
      } else break
    }
    return this.text.slice(start, this.pos)
  }

  /** Character data up to `stop`, entities decoded. */
  chars(stop: string): string {
    let out = ""
    for (;;) {
      const c = this.peek()
      if (c === undefined) return bad("unexpected end")
      if (stop.includes(c)) return out
      if (c === "&") {
        const end = this.text.indexOf(";", this.pos)
        const entity = end < 0 ? undefined : entities[this.text.slice(this.pos + 1, end)]
        if (entity === undefined) return bad("an entity other than the five predefined")
        out += entity
        this.pos = end + 1
        continue
      }
      const code = c.charCodeAt(0)
      if (code === 0x0d) return bad("a carriage return")
      if ((code < 0x20 && code !== 0x09 && code !== 0x0a) || code === 0xfffe || code === 0xffff) {
        return bad("a control character")
      }
      if (c === ">" && this.text.startsWith("]]>", this.pos - 2)) return bad("]]> in text")
      out += c
      this.pos++
    }
  }

  element(depth: number): XmlElement {
    if (depth > maxXmlDepth) bad("nesting too deep")
    if (this.peek() !== "<") bad("expected an element")
    this.pos++
    const name = this.name(false)
    const attributes: Array<readonly [string, string]> = []
    for (;;) {
      const before = this.pos
      this.whitespace()
      const c = this.peek()
      if (c === "/" || c === ">") break
      if (this.pos === before) bad("expected whitespace before an attribute")
      const attr = this.name(true)
      this.whitespace()
      if (this.peek() !== "=") bad("expected =")
      this.pos++
      this.whitespace()
      const quote = this.peek()
      if (quote !== '"' && quote !== "'") return bad("expected a quoted attribute value")
      this.pos++
      const value = this.chars(`${quote}<\t\n`)
      if (this.peek() !== quote) bad("a tab, line feed or < in an attribute value")
      this.pos++
      if (attributes.some(([n]) => n === attr)) bad("an attribute appears twice")
      attributes.push([attr, value])
    }
    if (this.peek() === "/") {
      this.pos++
      if (this.peek() !== ">") bad("expected >")
      this.pos++
      return { name, attributes, children: [], text: "" }
    }
    this.pos++
    const children: Array<XmlElement> = []
    let text = ""
    for (;;) {
      text += this.chars("<")
      if (this.text.startsWith("</", this.pos)) {
        this.pos += 2
        if (this.name(false) !== name) bad("a closing tag that does not match")
        this.whitespace()
        if (this.peek() !== ">") bad("expected >")
        this.pos++
        return { name, attributes, children, text }
      }
      const next = this.text[this.pos + 1]
      if (next === "!" || next === "?") bad("a DTD, comment, CDATA section or processing instruction")
      children.push(this.element(depth + 1))
    }
  }
}

/** Parses an XML body strictly; see the module doc for what is refused. */
export const parseXml = (body: Uint8Array): XmlElement => {
  const text = decodeUtf8(body)
  if (text === undefined) return bad("not UTF-8")
  if (text.charCodeAt(0) === 0xfeff) return bad("a byte order mark")
  const parser = new XmlParser(text)
  const decl = declaration.exec(text)
  if (decl !== null) parser.pos = decl[0].length
  else if (text.startsWith("<?")) bad("an XML declaration outside the accepted form")
  parser.whitespace()
  const root = parser.element(0)
  parser.whitespace()
  if (parser.pos !== text.length) bad("content after the root element")
  return root
}

const xsiNamespace = "http://www.w3.org/2001/XMLSchema-instance"

/** The element name of a body member: its `locationName`, else its name. Attributes and located members have none. */
const xmlWireName = (member: string, ref: AwsMemberRef): string | undefined =>
  ref.xmlAttribute === true || ref.location !== undefined ? undefined : (ref.locationName ?? member)

const isFlattened = (ref: AwsMemberRef, shape: AwsShape): boolean =>
  (shape.type === "list" || shape.type === "map") && (shape.flattened === true || ref.flattened === true)

const onlyWhitespace = (text: string, where: string): void => {
  if (!/^[ \t\n]*$/.test(text)) bad(`${where}: text beside elements`)
}

/**
 * Attributes: `xmlns` only with the body's namespace, an `xmlns:{p}`
 * declaration only for a structure whose attribute members use `{p}:` and
 * with the shape's namespace (S3's `Grantee` and `xsi:type`), and every other
 * one an attribute member of the structure.
 */
const readAttributes = (
  element: XmlElement,
  namespace: string | undefined,
  shape: AwsShape | undefined,
  where: string,
): ReadonlyArray<readonly [string, string]> => {
  const members: Array<readonly [string, string]> = []
  for (const [name, value] of element.attributes) {
    if (name === "xmlns") {
      if (value !== namespace) bad(`${where}: an xmlns other than the body's`)
      continue
    }
    if (name.startsWith("xmlns:")) {
      const prefix = `${name.slice("xmlns:".length)}:`
      const declared = Object.values(shape?.members ?? {}).some(
        (r) => r.xmlAttribute === true && r.locationName?.startsWith(prefix) === true,
      )
      if (!declared || value !== (shape?.xmlNamespace ?? xsiNamespace)) bad(`${where}: an undeclared namespace prefix`)
      continue
    }
    members.push([name, value])
  }
  if (shape === undefined && members.length > 0) refuse("unknown-member", `${where}: an attribute on a non-structure`)
  return members
}

const fromXml = (
  model: AwsServiceModel,
  ref: AwsMemberRef,
  elements: ReadonlyArray<XmlElement>,
  namespace: string | undefined,
  where: string,
): AwsValue => {
  const shape = shapeOf(model, ref.shape)
  const flat = isFlattened(ref, shape)
  const single = (): XmlElement => {
    const [one, ...rest] = elements
    if (one === undefined || rest.length > 0) return refuse("repeated-name", `${where}: an element appears twice`)
    return one
  }
  switch (shape.type) {
    case "structure":
      return structFromXml(model, ref.shape, single(), namespace, where)
    case "list": {
      const member = shape.member
      if (member === undefined) return bad(where)
      let items: ReadonlyArray<XmlElement> = elements
      if (!flat) {
        const wrapper = single()
        readAttributes(wrapper, namespace, undefined, where)
        onlyWhitespace(wrapper.text, where)
        const itemName = member.locationName ?? "member"
        if (wrapper.children.some((c) => c.name !== itemName)) {
          refuse("unknown-member", `${where}: a list element other than <${itemName}>`)
        }
        items = wrapper.children
      }
      return items.map((item, i) => fromXml(model, member, [item], namespace, `${where}[${i}]`))
    }
    case "map": {
      const key = shape.key
      const value = shape.value
      if (key === undefined || value === undefined) return bad(where)
      let entries: ReadonlyArray<XmlElement> = elements
      if (!flat) {
        const wrapper = single()
        readAttributes(wrapper, namespace, undefined, where)
        onlyWhitespace(wrapper.text, where)
        if (wrapper.children.some((c) => c.name !== "entry")) refuse("unknown-member", `${where}: a map element other than <entry>`)
        entries = wrapper.children
      }
      const keyName = key.locationName ?? "key"
      const valueName = value.locationName ?? "value"
      const seen = new Set<string>()
      return record(
        entries.map((entry) => {
          readAttributes(entry, namespace, undefined, where)
          onlyWhitespace(entry.text, where)
          const k = entry.children.filter((c) => c.name === keyName)
          const v = entry.children.filter((c) => c.name === valueName)
          if (k.length !== 1 || v.length !== 1 || entry.children.length !== 2) {
            return refuse("unknown-member", `${where}: an entry is not <${keyName}> and <${valueName}>`)
          }
          const keyText = String(fromXml(model, key, k, namespace, `${where}{key}`))
          if (seen.has(keyText)) refuse("repeated-name", `${where}: a map key appears twice`)
          seen.add(keyText)
          return [keyText, fromXml(model, value, v, namespace, `${where}{}`)] as const
        }),
      )
    }
    default: {
      const element = single()
      readAttributes(element, namespace, undefined, where)
      if (element.children.length > 0) return bad(`${where}: elements inside a scalar`)
      return scalarFromText(model, ref, element.text, where)
    }
  }
}

/** An element read as the structure `shapeName`: each child and attribute a member, by `locationName`, in its exact case. */
export const structFromXml = (
  model: AwsServiceModel,
  shapeName: string,
  element: XmlElement,
  namespace: string | undefined,
  where: string,
): AwsStruct => {
  const shape = shapeOf(model, shapeName)
  onlyWhitespace(element.text, where)
  const out: Array<readonly [string, AwsValue]> = []
  for (const [name, value] of readAttributes(element, namespace, shape, where)) {
    const [member, ref] = memberByWireName(shape, name, (m, r) => (r.xmlAttribute === true ? (r.locationName ?? m) : undefined), where)
    out.push([member, scalarFromText(model, ref, value, `${where}.${member}`)])
  }
  const groups = new Map<string, Array<XmlElement>>()
  for (const child of element.children) groups.set(child.name, [...(groups.get(child.name) ?? []), child])
  for (const [name, children] of groups) {
    const [member, ref] = memberByWireName(shape, name, xmlWireName, where)
    const memberShape = shapeOf(model, ref.shape)
    if (children.length > 1 && !isFlattened(ref, memberShape)) refuse("repeated-name", `${where}.${member}: an element appears twice`)
    out.push([member, fromXml(model, ref, children, namespace, `${where}.${member}`)])
  }
  checkUnion(shape, out.length, where)
  return record(out)
}

/**
 * An XML body read as `ref`, the payload member or the input itself: the root
 * must be `rootName`, and an `xmlns` anywhere must be `namespace`.
 */
export const readXmlBody = (
  model: AwsServiceModel,
  ref: AwsMemberRef,
  rootName: string,
  namespace: string | undefined,
  body: Uint8Array,
  where: string,
): AwsStruct => {
  const root = parseXml(body)
  if (root.name !== rootName) return refuse("unknown-member", `${where}: the root element is not <${rootName}>`)
  return structFromXml(model, ref.shape, root, namespace, where)
}
