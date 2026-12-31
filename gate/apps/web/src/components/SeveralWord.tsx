import { revealInvisible } from "@scro/core"
import { useId, useState } from "react"
import { createPortal } from "react-dom"
import type { ApprovalOptions } from "../lib/approval-api"
import { type FormChoice, holdsSeveral, pickSelected, selectedOf, severalAction, severalActionDetail } from "../lib/approval-form"
import type { ApprovalPick } from "../ui-flows/approval"
import { Icon } from "./icons"
import { Button, Modal } from "./ui"

/**
 * The word of the approval sentence that may stand for several values
 * (C-observed-values): the request's own, and `+N` for the ones the person
 * added. A tap opens a sheet with a checkbox for each value scro knows. The
 * request's own is checked and stays so; nothing else is until the person
 * checks it. Each check changes the pick at once, as a word's picker does.
 */
export function SeveralWord({
  text,
  options,
  pick,
  choices,
  disabled,
  onPick,
}: {
  readonly text: string
  readonly options: ApprovalOptions
  readonly pick: ApprovalPick
  /** The word's other choices, such as any Worker from now on. */
  readonly choices: ReadonlyArray<FormChoice>
  readonly disabled: boolean
  readonly onPick: (pick: ApprovalPick) => void
}) {
  const [open, setOpen] = useState(false)
  /** The pick the sheet opened on, which the last tick removed goes back to. */
  const [opened, setOpened] = useState(pick)
  const sheetId = useId()
  const { selection } = options
  if (selection === undefined) return <b translate="no">{text}</b>
  const selected = selectedOf(pick)
  const full = selected.length >= selection.max - 1
  // A yes for once, or for one operation, becomes a wider grant with the first tick; the sheet covers the sentence, so it says so itself.
  const widens = !holdsSeveral(options, opened)
  const action = severalAction(options)
  const actionDetail = severalActionDetail(options)
  const toggle = (value: string, on: boolean) => {
    const next = selection.values.flatMap((v) => ((v.value === value ? on : selected.includes(v.value)) ? [v.value] : []))
    onPick(next.length === 0 && widens ? opened : pickSelected(options, pick, next))
  }
  const wider = choices.filter((c) => !c.selected && c.pick !== null)
  const others = selected.length === 0 ? "" : ` +${selected.length}`
  // Outside the heading the word is in: a dialog is no part of a sentence.
  const sheet = (
    <Modal open={open} title={`Which ${selection.plural}`} onClose={() => setOpen(false)}>
      <fieldset className="several" id={sheetId}>
        <legend className="visually-hidden">{selection.plural} this yes covers</legend>
        <label className="several-row">
          <input type="checkbox" checked disabled />
          <span className="several-name" translate="no">
            {revealInvisible(selection.currentLabel)}
          </span>
          <span className="muted small">this request</span>
        </label>
        {selection.values.map(({ value, label, waiting }) => {
          const checked = selected.includes(value)
          return (
            <label key={value} className="several-row">
              <input type="checkbox" checked={checked} disabled={disabled || (full && !checked)} onChange={(event) => toggle(value, event.target.checked)} />
              <span className="several-name" translate="no">
                {revealInvisible(label)}
              </span>
              {waiting && <span className="muted small">waiting now</span>}
            </label>
          )
        })}
      </fieldset>
      <div className="several-foot">
        {widens && action !== undefined && (
          <p className="muted small">
            With another {selection.noun}, the yes lets it {revealInvisible(action)} each.{actionDetail === undefined ? "" : ` ${actionDetail}`}
          </p>
        )}
        {full && <p className="muted small">At most {selection.max} at once.</p>}
        {wider.map((choice) => (
          <Button
            key={choice.text}
            onClick={() => {
              if (choice.pick !== null) onPick(choice.pick)
              setOpen(false)
            }}
          >
            {choice.text}
          </Button>
        ))}
        <Button variant="primary" onClick={() => setOpen(false)}>
          Done
        </Button>
      </div>
    </Modal>
  )
  return (
    <>
      <button type="button" className="ask-word ask-several" aria-haspopup="dialog" aria-controls={sheetId} aria-label={`${text}${others}. Change which ${selection.plural}`} disabled={disabled} onClick={() => {
          setOpened(pick)
          setOpen(true)
        }}>
        <b translate="no">{text}</b>
        {selected.length > 0 && <span className="ask-plus">+{selected.length}</span>}
        <Icon name="chevron" />
      </button>
      {typeof document !== "undefined" && createPortal(sheet, document.body)}
    </>
  )
}
