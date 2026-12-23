/**
 * 3-slot phone approval card presentation for the `pg` gate.
 */
import type { GatePresenter } from "../gate-module"
import type { ViewItem, ViewSection } from "../render-model"
import type { PgGateTypes } from "./index"
import { pgPolicyChangePresentation } from "./policy"

const digestFactKeys = new Set([
  "pg:contract_digest",
  "pg:op_digest",
  "pg:tls_ca",
  "pg:idem_digest",
])

export const pgPresenter: GatePresenter<PgGateTypes> = {
  approval: (intent): ReadonlyArray<ViewSection> => {
    const first = intent.actions[0]
    const title = first?.displayEffect ?? "PostgreSQL operation"
    const primary: Array<ViewItem> = []
    const digests: Array<ViewItem> = []
    intent.facts.forEach((f, i) => {
      const item: ViewItem =
        f.key === "pg:args"
          ? { label: f.label, ref: `/facts/${i}/value`, style: "document" }
          : { label: f.label, ref: `/facts/${i}/value`, style: f.code ? "code" : "plain" }
      if (digestFactKeys.has(f.key)) digests.push(item)
      else primary.push(item)
    })
    const sections: Array<ViewSection> = [{ title, items: primary }]
    if (digests.length > 0) {
      sections.push({ title: "More fields", items: digests })
    }
    return sections
  },
  grant: () => ({
    label: "Single-use only",
    tone: "warning",
    items: [],
  }),
  policyChange: pgPolicyChangePresentation,
  changes: {},
}
