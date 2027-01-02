import { type Mode, revealInvisible } from "@scro/core"
import { useEffect, useMemo, useRef, useState } from "react"
import {
  ceilingForAction,
  clampCustomCap,
  fieldsForRuleAction,
  findActionSpec,
  formatGrantCapShort,
  loopholeForAction,
  matchingPresetId,
  observedValuesForField,
  parseCapDigits,
  presetsForCeiling,
  type ObservedEntry,
  type RuleBuilderSaveResult,
  type RuleBuilderSchema,
  type RuleDraftInput,
} from "../lib/rule-builder-schema"
import { Icon } from "./icons"

/**
 * 3-step progressive sentence builder sheet (`1 Action` -> `2 Scope` -> `3 Decision`)
 * for creating or editing a policy rule across any scro gate.
 *
 * - Live tappable sentence at top jumps directly to step 1, 2, or 3.
 * - Custom timed grant cap uses `type="text" inputMode="numeric" pattern="[0-9]*"`
 *   (zero `<input type="number">` spinbuttons), strictly clamped to the action's
 *   real built-in `grantCap` safety ceiling.
 */
export function RuleBuilderSheet({
  open,
  schema,
  observed,
  initial,
  onSave,
  onClose,
}: {
  readonly open: boolean
  readonly schema: RuleBuilderSchema
  readonly observed: ReadonlyArray<ObservedEntry>
  readonly initial: RuleDraftInput | null
  /** Returns an error string when schema validation fails, or `null` when saved. */
  readonly onSave: (result: RuleBuilderSaveResult) => string | null
  readonly onClose: () => void
}) {
  const dialogRef = useRef<HTMLDialogElement>(null)
  const [step, setStep] = useState<1 | 2 | 3>(open && initial !== null ? initial.initialStep : 1)
  const [action, setAction] = useState(open && initial !== null ? initial.action : "")
  const [actionQuery, setActionQuery] = useState("")
  const [mode, setMode] = useState<Mode>(open && initial !== null ? initial.mode : "ask")
  const [values, setValues] = useState<Readonly<Record<string, string>>>(open && initial !== null ? initial.values : {})
  const [cap, setCap] = useState<{ readonly minutes: number; readonly uses: number } | null>(open && initial !== null ? initial.cap : null)
  const [capExplicit, setCapExplicit] = useState(open && initial !== null ? initial.capConfigured : false)
  const [customOpen, setCustomOpen] = useState(false)
  const [durText, setDurText] = useState("60")
  const [durUnit, setDurUnit] = useState<"m" | "h">("m")
  const [usesText, setUsesText] = useState("20")
  const [saveError, setSaveError] = useState<string | null>(null)

  useEffect(() => {
    const dialog = dialogRef.current
    if (dialog === null) return
    if (open && initial !== null) {
      setStep(initial.initialStep)
      setAction(initial.action)
      setActionQuery("")
      setMode(initial.mode)
      setValues(initial.values)
      setCap(initial.cap)
      setCapExplicit(initial.capConfigured)
      setSaveError(null)
      const ceiling = ceilingForAction(schema, initial.action)
      const presets = presetsForCeiling(ceiling)
      const matched = matchingPresetId(initial.cap, presets)
      if (initial.cap !== null && matched === null) {
        setCustomOpen(true)
        if (initial.cap.minutes >= 60 && initial.cap.minutes % 60 === 0) {
          setDurUnit("h")
          setDurText(String(initial.cap.minutes / 60))
        } else {
          setDurUnit("m")
          setDurText(String(initial.cap.minutes))
        }
        setUsesText(String(initial.cap.uses))
      } else {
        setCustomOpen(false)
        if (initial.cap !== null) {
          setDurUnit("m")
          setDurText(String(initial.cap.minutes))
          setUsesText(String(initial.cap.uses))
        } else {
          setDurUnit("m")
          setDurText("45")
          setUsesText("10")
        }
      }
      if (!dialog.open) dialog.showModal()
    } else if (dialog.open) {
      dialog.close()
    }
  }, [open, initial, schema])

  const filteredActions = useMemo(() => {
    const needle = actionQuery.trim().toLowerCase()
    if (needle === "") return schema.actions
    return schema.actions.filter(
      (a) => a.id.toLowerCase().includes(needle) || a.description.toLowerCase().includes(needle),
    )
  }, [schema.actions, actionQuery])

  if (!open || initial === null) {
    return <dialog ref={dialogRef} className="rule-sheet-dialog" onClose={onClose} />
  }

  const fields = fieldsForRuleAction(schema, action)
  const actionSpec = findActionSpec(schema, action)
  const ceiling = ceilingForAction(schema, action)
  const loophole = loopholeForAction(schema, action)
  const presets = presetsForCeiling(ceiling)
  const activePreset = customOpen ? null : capExplicit ? matchingPresetId(cap, presets) : "default"
  const promoteWarnings = initial.promoteWarnings ?? []

  const scopeParts = fields
    .map((f) => (values[f.key] ?? "").trim())
    .filter((v) => v !== "" && v !== "*")
    .map(revealInvisible)
  const modeWord = mode === "allow" ? "Allow" : mode === "deny" ? "Deny" : "Ask"
  const sentenceCap = mode === "ask" && capExplicit && cap !== null ? formatGrantCapShort(cap) : null

  const customHint =
    ceiling === "none"
      ? null
      : (() => {
          const parsedDur = parseCapDigits(durText)
          const parsedUses = parseCapDigits(usesText)
          const rawMins = (parsedDur ?? 1) * (durUnit === "h" ? 60 : 1)
          const rawUses = parsedUses ?? 1
          return clampCustomCap(rawMins, rawUses, ceiling, action)
        })()

  const applyCustomValues = (nextDurText: string, nextUnit: "m" | "h", nextUsesText: string) => {
    if (ceiling === "none") return
    const parsedDur = parseCapDigits(nextDurText)
    const parsedUses = parseCapDigits(nextUsesText)
    if (parsedDur === null || parsedUses === null) return
    const rawMins = parsedDur * (nextUnit === "h" ? 60 : 1)
    const result = clampCustomCap(rawMins, parsedUses, ceiling, action)
    setCap(result.cap)
    setCapExplicit(true)
  }

  const pickAction = (nextAction: string) => {
    setAction(nextAction)
    setSaveError(null)
    const nextCeiling = ceilingForAction(schema, nextAction)
    if (nextCeiling === "none") {
      setCap(null)
      setCustomOpen(false)
    } else if (cap !== null) {
      const clamped = clampCustomCap(cap.minutes, cap.uses, nextCeiling, nextAction)
      setCap(clamped.cap)
    }
    setStep(2)
  }

  const handleSave = () => {
    setSaveError(null)
    const clearedToDefault = mode === "ask" && !capExplicit && initial.capConfigured && action === initial.action
    const err = onSave({
      index: initial.index,
      action,
      mode,
      values,
      capUpdate:
        mode === "ask"
          ? capExplicit
            ? cap === null
              ? "none"
              : cap
            : clearedToDefault
              ? null
              : undefined
          : undefined,
      capExplicit: mode === "ask" && (capExplicit || clearedToDefault),
    })
    if (err !== null) setSaveError(err)
  }

  return (
    <dialog
      ref={dialogRef}
      className="rule-sheet-dialog"
      aria-label={initial.index === null ? "New rule" : "Edit rule"}
      onCancel={(event) => {
        event.preventDefault()
        onClose()
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose()
      }}
    >
      <div className="step-sheet">
        <div className="step-head">
          <nav className="step-pills" aria-label="Rule builder steps">
            <button
              type="button"
              className={step > 1 ? "step-pill done" : "step-pill"}
              aria-current={step === 1 ? "step" : undefined}
              onClick={() => setStep(1)}
            >
              1 Action
            </button>
            <button
              type="button"
              className={step > 2 ? "step-pill done" : "step-pill"}
              aria-current={step === 2 ? "step" : undefined}
              onClick={() => setStep(2)}
            >
              2 Scope
            </button>
            <button
              type="button"
              className="step-pill"
              aria-current={step === 3 ? "step" : undefined}
              onClick={() => setStep(3)}
            >
              3 Decision
            </button>
          </nav>
          <button type="button" className="rule-ico-act" aria-label="Close" onClick={onClose}>
            <Icon name="x" />
          </button>
        </div>

        <p className="rule-sentence" aria-live="polite">
          <button
            type="button"
            className={`sent-word m-${mode}${step === 3 ? " is-active" : ""}`}
            onClick={() => setStep(3)}
          >
            {modeWord}
          </button>
          {mode === "ask" ? " before " : " "}
          <button
            type="button"
            className={`sent-word code${step === 1 ? " is-active" : ""}`}
            onClick={() => setStep(1)}
          >
            {revealInvisible(action || "action")}
          </button>
          {" on "}
          <button
            type="button"
            className={`sent-word code${step === 2 ? " is-active" : ""}`}
            onClick={() => setStep(2)}
          >
            {scopeParts.length === 0 ? (
              "any target"
            ) : (
              scopeParts.map((part, idx) => (
                <span key={`${idx}:${part}`} className="sent-scope-part">
                  {idx > 0 ? "· " : ""}
                  {part}
                </span>
              ))
            )}
          </button>
          {sentenceCap !== null && <span className="sent-cap"> ({sentenceCap})</span>}
        </p>

        <div className="step-body">
          {step === 1 && (
            <>
              <p className="step-prompt">
                <span>1. Pick an action</span>
                <span className="muted small">{revealInvisible(schema.name)}</span>
              </p>
              {schema.actions.length > 5 && (
                <label className="sheet-search">
                  <span className="visually-hidden">Filter actions</span>
                  <input
                    type="search"
                    className="rule-input-box"
                    value={actionQuery}
                    onChange={(event) => setActionQuery(event.currentTarget.value)}
                    placeholder={`Search ${schema.actions.length} actions…`}
                    autoCapitalize="none"
                    autoCorrect="off"
                    autoComplete="off"
                    spellCheck={false}
                  />
                </label>
              )}
              <div className="action-pick-list">
                {filteredActions.map((a) => (
                  <button
                    key={a.id}
                    type="button"
                    className="action-pick"
                    aria-pressed={a.id === action}
                    onClick={() => pickAction(a.id)}
                  >
                    <span className="action-pick-main">
                      <code className="rule-action-code" translate="no">
                        {revealInvisible(a.id)}
                      </code>
                      <span className="action-pick-desc">{revealInvisible(a.description)}</span>
                    </span>
                    <span className="action-pick-chevron" aria-hidden="true">
                      <Icon name="chevron" />
                    </span>
                  </button>
                ))}
                {filteredActions.length === 0 && (
                  <p className="muted small">No action matches “{revealInvisible(actionQuery.trim())}”.</p>
                )}
              </div>
            </>
          )}

          {step === 2 && (
            <>
              <p className="step-prompt">
                <span>2. Narrow the scope (optional)</span>
              </p>
              {promoteWarnings.length > 0 && (
                <div className="rule-loophole-box" role="note">
                  <Icon name="alert" />
                  <span>
                    This grant has bounds this rule form cannot encode ({promoteWarnings.map(revealInvisible).join(", ")}). Review carefully or stay on Ask.
                  </span>
                </div>
              )}
              {fields.map((f) => {
                const cur = (values[f.key] ?? "").trim()
                const suggestions = observedValuesForField(observed, f)
                return (
                  <div key={f.key} className="scope-group">
                    <label className="scope-label" htmlFor={`rb-field-${f.key}`}>
                      {revealInvisible(f.label)}
                    </label>
                    {suggestions.length > 0 && (
                      <div className="pick-chips">
                        <button
                          type="button"
                          className="pick-chip"
                          aria-pressed={cur === "" || cur === "*"}
                          onClick={() => setValues((prev) => ({ ...prev, [f.key]: "" }))}
                        >
                          Any
                        </button>
                        {suggestions.map((ov) => (
                          <button
                            key={ov}
                            type="button"
                            className="pick-chip"
                            aria-pressed={cur === ov}
                            onClick={() => setValues((prev) => ({ ...prev, [f.key]: ov }))}
                          >
                            {revealInvisible(ov)}
                          </button>
                        ))}
                      </div>
                    )}
                    <input
                      id={`rb-field-${f.key}`}
                      type="text"
                      className="rule-input-box"
                      value={values[f.key] ?? ""}
                      placeholder={`Or type ${revealInvisible(f.placeholder)}…`}
                      autoCapitalize="none"
                      autoCorrect="off"
                      autoComplete="off"
                      spellCheck={false}
                      onChange={(event) => {
                        const nextVal = event.currentTarget.value
                        setValues((prev) => ({ ...prev, [f.key]: nextVal }))
                      }}
                    />
                  </div>
                )
              })}
            </>
          )}

          {step === 3 && (
            <>
              <p className="step-prompt">
                <span>3. What should scro do?</span>
              </p>
              <div className="decision-cards">
                <button
                  type="button"
                  className="dec-card m-allow"
                  aria-pressed={mode === "allow"}
                  onClick={() => {
                    setMode("allow")
                    setSaveError(null)
                  }}
                >
                  <strong>Allow</strong>
                  <span>Runs without asking</span>
                </button>
                <button
                  type="button"
                  className="dec-card m-ask"
                  aria-pressed={mode === "ask"}
                  onClick={() => {
                    setMode("ask")
                    setSaveError(null)
                  }}
                >
                  <strong>Ask</strong>
                  <span>Phone tap to approve</span>
                </button>
                <button
                  type="button"
                  className="dec-card m-deny"
                  aria-pressed={mode === "deny"}
                  onClick={() => {
                    setMode("deny")
                    setSaveError(null)
                  }}
                >
                  <strong>Deny</strong>
                  <span>Blocked silently</span>
                </button>
              </div>

              {promoteWarnings.length > 0 && (
                <div className="rule-loophole-box" role="note">
                  <Icon name="alert" />
                  <span>
                    Unrepresentable grant bounds ({promoteWarnings.map(revealInvisible).join(", ")}) are not copied into this rule.
                    {mode === "allow" ? " Allowing here is broader than the grant." : ""}
                  </span>
                </div>
              )}

              {mode === "ask" && actionSpec !== undefined && ceiling !== "none" && (
                <div className="scope-group">
                  <span className="scope-label">Timed grant cap</span>
                  <div className="cap-strip">
                    <button
                      type="button"
                      className="cap-opt"
                      aria-pressed={!customOpen && activePreset === "default"}
                      onClick={() => {
                        setCustomOpen(false)
                        setCap(null)
                        setCapExplicit(false)
                      }}
                    >
                      Default
                    </button>
                    {presets.map((p) => (
                      <button
                        key={p.id}
                        type="button"
                        className="cap-opt"
                        aria-pressed={!customOpen && capExplicit && activePreset === p.id}
                        onClick={() => {
                          setCustomOpen(false)
                          setCap(p.cap)
                          setCapExplicit(true)
                          if (p.cap !== null) {
                            setDurUnit("m")
                            setDurText(String(p.cap.minutes))
                            setUsesText(String(p.cap.uses))
                          }
                        }}
                      >
                        {p.label}
                      </button>
                    ))}
                    <button
                      type="button"
                      className="cap-opt"
                      aria-pressed={customOpen}
                      onClick={() => {
                        setCustomOpen(true)
                        const seed = cap ?? { minutes: Math.min(45, ceiling.minutes), uses: Math.min(12, ceiling.uses) }
                        const nextDurText =
                          seed.minutes >= 60 && seed.minutes % 60 === 0 ? String(seed.minutes / 60) : String(seed.minutes)
                        const nextUnit: "m" | "h" = seed.minutes >= 60 && seed.minutes % 60 === 0 ? "h" : "m"
                        const nextUsesText = String(seed.uses)
                        setDurText(nextDurText)
                        setDurUnit(nextUnit)
                        setUsesText(nextUsesText)
                        applyCustomValues(nextDurText, nextUnit, nextUsesText)
                      }}
                    >
                      Custom…
                    </button>
                  </div>
                  {!customOpen && !capExplicit && (
                    <p className="cap-hint">Built-in cap for {revealInvisible(action)}: max {formatGrantCapShort(ceiling)}</p>
                  )}
                  {customOpen && (
                    <>
                      <div className="custom-cap-row">
                        <div className="custom-cap-field">
                          <input
                            type="text"
                            inputMode="numeric"
                            pattern="[0-9]*"
                            className="cap-num"
                            aria-label="Custom duration"
                            value={durText}
                            onChange={(event) => {
                              const digits = event.currentTarget.value.replace(/[^0-9]/g, "")
                              setDurText(digits)
                              applyCustomValues(digits, durUnit, usesText)
                            }}
                          />
                          <div className="unit-seg" role="group" aria-label="Duration unit">
                            <button
                              type="button"
                              aria-pressed={durUnit === "m"}
                              onClick={() => {
                                const cur = parseCapDigits(durText)
                                const nextText = cur !== null && durUnit === "h" ? String(cur * 60) : durText
                                setDurUnit("m")
                                setDurText(nextText)
                                applyCustomValues(nextText, "m", usesText)
                              }}
                            >
                              m
                            </button>
                            <button
                              type="button"
                              aria-pressed={durUnit === "h"}
                              onClick={() => {
                                const cur = parseCapDigits(durText)
                                const nextText = cur !== null && durUnit === "m" && cur >= 60 ? String(Math.max(1, Math.round(cur / 60))) : durText
                                setDurUnit("h")
                                setDurText(nextText)
                                applyCustomValues(nextText, "h", usesText)
                              }}
                            >
                              h
                            </button>
                          </div>
                        </div>
                        <div className="custom-cap-field">
                          <input
                            type="text"
                            inputMode="numeric"
                            pattern="[0-9]*"
                            className="cap-num"
                            aria-label="Custom uses"
                            value={usesText}
                            onChange={(event) => {
                              const digits = event.currentTarget.value.replace(/[^0-9]/g, "")
                              setUsesText(digits)
                              applyCustomValues(durText, durUnit, digits)
                            }}
                          />
                          <span className="cap-unit-lbl">uses</span>
                        </div>
                      </div>
                      {customHint !== null && (
                        <p className={customHint.clamped ? "cap-hint clamped" : "cap-hint"}>{revealInvisible(customHint.hint)}</p>
                      )}
                    </>
                  )}
                </div>
              )}

              {mode === "ask" && actionSpec !== undefined && ceiling === "none" && (
                <p className="muted small">Grants are disabled for {revealInvisible(action)}: every request asks once.</p>
              )}

              {mode === "allow" && loophole !== undefined && (
                <div className="rule-loophole-box" role="note">
                  <Icon name="alert" />
                  <span>
                    {revealInvisible(loophole.risk)}
                    {loophole.narrower !== undefined ? ` ${revealInvisible(loophole.narrower)}` : ""}
                  </span>
                </div>
              )}
            </>
          )}
          {saveError !== null && (
            <p className="rule-sheet-error" role="alert">
              {revealInvisible(saveError)}
            </p>
          )}
        </div>

        <div className="step-foot">
          {step > 1 ? (
            <button type="button" className="btn btn-secondary" onClick={() => setStep(step === 3 ? 2 : 1)}>
              ← Back
            </button>
          ) : (
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
          )}
          {step < 3 ? (
            <button type="button" className="btn btn-primary" onClick={() => setStep(step === 1 ? 2 : 3)}>
              Next →
            </button>
          ) : (
            <button type="button" className="btn btn-primary" onClick={handleSave}>
              Save to draft
            </button>
          )}
        </div>
      </div>
    </dialog>
  )
}
