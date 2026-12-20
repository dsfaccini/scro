import type { ActionLoophole } from "../lib/policy-view"
import { Icon } from "./icons"

/**
 * The loophole warnings (glossary) of a rule, a change or a grant that allows
 * actions carrying one: per action, the risk and a narrower alternative, if any.
 */
export function LoopholeWarnings({ loopholes }: { readonly loopholes: ReadonlyArray<ActionLoophole> }) {
  if (loopholes.length === 0) return null
  return (
    <div className="loophole stack stack-sm">
      {loopholes.map(({ action, loophole }, i) => (
        <p key={`${i}:${action}`}>
          <Icon name="alert" /> <strong className="loophole-title">Loophole warning, {action}:</strong> {loophole.risk}
          {loophole.narrower !== undefined && <> Narrower: {loophole.narrower}</>}
        </p>
      ))}
    </div>
  )
}
