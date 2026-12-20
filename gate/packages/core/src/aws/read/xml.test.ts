/**
 * The strict XML reader's grammar and fuzz vectors (`gate/docs/design/aws-gate.md`
 * §8): every input either parses or is refused as `bad-xml`, never another
 * error, and nesting stops at `maxXmlDepth`.
 */
import { assert, describe, it } from "@effect/vitest"
import { utf8 } from "../../digest"
import { Refusal } from "./refusal"
import { maxXmlDepth, parseXml } from "./xml"

const code = (text: string): string => {
  try {
    parseXml(utf8(text))
    return "ok"
  } catch (error) {
    if (error instanceof Refusal) return error.code
    throw error
  }
}

const valid =
  '<?xml version="1.0" encoding="UTF-8"?><Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Object><Key>a &amp; b</Key><VersionId>v</VersionId></Object><Object><Key>c</Key></Object><Quiet>true</Quiet></Delete>'

describe("strict XML reader", () => {
  it("parses elements, attributes, text and the predefined entities", () => {
    const root = parseXml(utf8(valid))
    assert.strictEqual(root.name, "Delete")
    assert.deepStrictEqual(root.attributes, [["xmlns", "http://s3.amazonaws.com/doc/2006-03-01/"]])
    assert.strictEqual(root.children[0]?.children[0]?.text, "a & b")
    assert.strictEqual(code("<a b='1' c = \"2\"/>"), "ok")
  })

  it.each([
    ["a byte order mark", "﻿<a/>"],
    ["a DOCTYPE", "<!DOCTYPE a><a/>"],
    ["a declaration after whitespace", ' <?xml version="1.0"?><a/>'],
    ["XML 1.1", '<?xml version="1.1"?><a/>'],
    ["two roots", "<a/><b/>"],
    ["no root", "   "],
    ["an unclosed element", "<a><b></b>"],
    ["a repeated attribute", '<a x="1" x="2"/>'],
    ["an unquoted attribute", "<a x=1/>"],
    ["a < in an attribute value", '<a x="<"/>'],
    ["a tab in an attribute value", '<a x="\t"/>'],
    ["attributes without whitespace", '<a x="1"y="2"/>'],
    ["a decimal character reference", "<a>&#65;</a>"],
    ["an entity without ;", "<a>&amp</a>"],
    ["a control character", "<a>\u0001</a>"],
    ["]]> in text", "<a>]]></a>"],
    ["a name starting with a digit", "<1a/>"],
    ["a prefixed element", "<x:a/>"],
    ["an attribute with two prefixes", '<a x:y:z="1"/>'],
  ])("refuses %s", (_, text) => {
    assert.strictEqual(code(text), "bad-xml")
  })

  it("refuses invalid UTF-8", () => {
    let refused = ""
    try {
      parseXml(Uint8Array.from([0x3c, 0x61, 0x3e, 0xff, 0x3c, 0x2f, 0x61, 0x3e]))
    } catch (error) {
      if (error instanceof Refusal) refused = error.code
    }
    assert.strictEqual(refused, "bad-xml")
  })

  it(`stops nesting at ${maxXmlDepth}`, () => {
    const nested = (n: number) => `${"<a>".repeat(n)}${"</a>".repeat(n)}`
    assert.strictEqual(code(nested(maxXmlDepth + 1)), "ok")
    assert.strictEqual(code(nested(maxXmlDepth + 2)), "bad-xml")
    assert.strictEqual(code(nested(100_000)), "bad-xml")
  })

  it("never throws anything but a refusal on a mutated body", () => {
    let seed = 0x9e3779b9
    const next = () => {
      seed ^= seed << 13
      seed ^= seed >>> 17
      seed ^= seed << 5
      return (seed >>> 0) / 0x1_0000_0000
    }
    const alphabet = `<>/="'&;!?[]-:xa \n\r\t#\u0000é`
    for (let i = 0; i < 3000; i++) {
      const chars = [...valid]
      for (let m = 1 + Math.floor(next() * 4); m > 0; m--) {
        const at = Math.floor(next() * chars.length)
        const op = next()
        const c = alphabet[Math.floor(next() * alphabet.length)] ?? "x"
        if (op < 0.4) chars[at] = c
        else if (op < 0.7) chars.splice(at, 1)
        else chars.splice(at, 0, c)
      }
      const result = code(chars.join(""))
      assert.ok(result === "ok" || result === "bad-xml", result)
    }
  })
})
