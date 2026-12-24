import { type Sentence, sentenceText } from "@scro/core"
import type { ApprovalOptions } from "../src/lib/approval-api"
import { formParts } from "../src/lib/approval-form"

/** What the approval page's sentence says of each choice an approval offers. */
export const saidOf = <Intent>(
  gate: string,
  pages: { readonly requestSentence?: (intent: Intent) => Sentence | undefined },
  intent: Intent,
  options: ApprovalOptions,
) => {
  const parts = pages.requestSentence?.(intent)
  const detail = { gate, agentId: "laptop", instanceId: null, summary: "", view: [], options, ...(parts === undefined ? {} : { parts }) }
  const words = (said: Sentence | undefined, reach: string) => (said === undefined ? reach : sentenceText(said))
  const widths = options.forAWhile?.widths ?? []
  const width = (key: string) => {
    const found = widths.find((w) => w.key === key)
    return found === undefined ? "" : words(found.parts, found.reach)
  }
  return {
    request: parts === undefined ? undefined : sentenceText(parts),
    width,
    widths: widths.map((w) => width(w.key)),
    reaches: (options.stopAsking?.reaches ?? []).map((r) => words(r.parts, r.sentence)),
    /** The choices behind the word of `axis` with the grant `key` picked, those not offered included. */
    choices: (key: string, axis: string) =>
      formParts(detail, { _tag: "ForAWhile", key, minutes: 15 })
        .find((part) => part.axis === axis)
        ?.choices.map((c) => c.text) ?? [],
  }
}
