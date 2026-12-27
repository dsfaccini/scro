import { chatopsMatchOf, chatopsWordReposOf, type PolicyEdit, revealInvisible } from "@scro/core/github"
import { capText, chatopsMatchText, ruleLoopholes, ruleScope } from "../lib/policy-view"
import { LoopholeWarnings } from "./LoopholeWarnings"

/** Humanizes a proposal edit into a plain-English action label plus its mono detail. */
const editDisplay = (edit: PolicyEdit): { readonly label: string; readonly detail: string } => {
  switch (edit._tag) {
    case "AddRule":
      return { label: "Add rule", detail: `${edit.rule.mode} ${revealInvisible(edit.rule.action)} on ${ruleScope(edit.rule)}` }
    case "RemoveRule":
      return { label: "Remove rule", detail: `${edit.rule.mode} ${revealInvisible(edit.rule.action)} on ${ruleScope(edit.rule)}` }
    case "AddOwner":
      return { label: "Add owner", detail: edit.owner }
    case "RemoveOwner":
      return { label: "Remove owner", detail: edit.owner }
    case "AddGateLabel":
      return { label: "Add ask label", detail: revealInvisible(edit.label) }
    case "RemoveGateLabel":
      return { label: "Remove ask label", detail: revealInvisible(edit.label) }
    case "AddMergeLabel":
      return { label: "Add merge label", detail: revealInvisible(edit.label) }
    case "RemoveMergeLabel":
      return { label: "Remove merge label", detail: revealInvisible(edit.label) }
    case "AddChatopsCommand": {
      const parts = [
        ...(chatopsMatchOf(edit.chatops) === "word" ? [chatopsMatchText("word")] : []),
        ...(chatopsWordReposOf(edit.chatops).length > 0 ? [`whole word in ${chatopsWordReposOf(edit.chatops).join(", ")}`] : []),
      ]
      const match = parts.length === 0 ? "" : ` (${parts.join("; ")})`
      return { label: "Add chatops command", detail: `“${revealInvisible(edit.chatops.command)}”${match} → ${edit.chatops.action}` }
    }
    case "RemoveChatopsCommand": {
      const parts = [
        ...(chatopsMatchOf(edit.chatops) === "word" ? [chatopsMatchText("word")] : []),
        ...(chatopsWordReposOf(edit.chatops).length > 0 ? [`whole word in ${chatopsWordReposOf(edit.chatops).join(", ")}`] : []),
      ]
      const match = parts.length === 0 ? "" : ` (${parts.join("; ")})`
      return { label: "Remove chatops command", detail: `“${revealInvisible(edit.chatops.command)}”${match} → ${edit.chatops.action}` }
    }
    case "SetChatopsMatch":
      return { label: "Set chatops match", detail: `“${revealInvisible(edit.command)}” ${chatopsMatchText(edit.match)}` }
    case "SetGrantCap":
      return { label: "Set grant cap", detail: `${edit.override.action} ${capText(edit.override.cap)}` }
    case "RemoveGrantCap":
      return { label: "Remove grant cap", detail: edit.action }
    case "SetReadCredential":
      return { label: "Set read credential", detail: edit.credential }
  }
}

/**
 * A proposal's edits, each with a box to accept it (persona-02 §5): every edit
 * that applies starts ticked. An edit that no longer applies after a rebase
 * cannot be ticked and says why; one without effect says so.
 */
export function ProposalEdits({
  edits,
  chosen,
  conflicts,
  noEffect,
  busy,
  onToggle,
}: {
  readonly edits: ReadonlyArray<PolicyEdit>
  /** Indexes of the accepted edits. */
  readonly chosen: ReadonlyArray<number>
  readonly conflicts: ReadonlyArray<{ readonly edit: number; readonly message: string }>
  readonly noEffect: ReadonlyArray<number>
  readonly busy: boolean
  readonly onToggle: (index: number, accepted: boolean) => void
}) {
  return (
    <fieldset className="proposal-edits">
      <legend className="visually-hidden">Edits to apply</legend>
      <ul className="list">
        {edits.map((edit, index) => {
          const conflict = conflicts.find((c) => c.edit === index)
          const shown = editDisplay(edit)
          return (
            <li key={index}>
              <label className={conflict === undefined ? "check" : "check muted"}>
                <input
                  type="checkbox"
                  checked={chosen.includes(index)}
                  disabled={busy || conflict !== undefined}
                  onChange={(event) => onToggle(index, event.target.checked)}
                />
                <span className="stack stack-sm">
                  <span className="proposal-edit-line">
                    <span className="muted small">Edit {index + 1} · </span>
                    <strong>{shown.label}</strong> <code>{shown.detail}</code>
                  </span>
                  {edit._tag === "AddRule" && <LoopholeWarnings loopholes={ruleLoopholes(edit.rule)} />}
                  {conflict !== undefined && (
                    <span className="option-hint">No longer applies to the policy in force: {conflict.message}.</span>
                  )}
                  {noEffect.includes(index) && (
                    <span className="option-hint">Changes nothing: the policy decides every request the same without it.</span>
                  )}
                </span>
              </label>
            </li>
          )
        })}
      </ul>
    </fieldset>
  )
}
