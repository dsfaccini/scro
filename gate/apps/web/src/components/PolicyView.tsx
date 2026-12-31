import {
  type ActionName,
  actionNames,
  actionPatternMatches,
  actions,
  builtInMergeLabels,
  type ChatopsMatch,
  chatopsMatchOf,
  chatopsWordReposOf,
  conditionTokens,
  CredentialId,
  type GrantCap,
  type Mode,
  type Policy,
  type PolicyEdit,
  revealInvisible,
  targetConditionKeys,
} from "@scro/core/github"
import { grantDurationsChange, grantDurationsOf } from "@scro/core"
import { Result, Schema } from "effect"
import { type FormEvent, Fragment, type ReactNode, useEffect, useRef, useState } from "react"
import type { KnownCredentials } from "../lib/api"
import type { CheckState } from "./Onboarding"
import {
  type DraftResult,
  editDraft,
  mapCredential,
  parseRule,
  removeChatopsWordRepo,
  removeRule,
  replaceRule,
  setGrantDurations,
  setReadCredential,
  setRuleMode,
  unmapCredential,
} from "../lib/draft"
import { CredentialIdLink } from "./CredentialLink"
import { Icon } from "./icons"
import { LoopholeWarnings } from "./LoopholeWarnings"
import { Badge, Button, Card, Hint, ModeBadge } from "./ui"
import {
  type ActionModes,
  actionCategories,
  actionMatchesFilter,
  actionModes,
  capText,
  coveredActions,
  durationsText,
  filterMatches,
  narrowerWords,
  type RuleNote,
  ruleLine,
  ruleLoopholes,
  ruleNotes,
  rulesFor,
  ruleScope,
  wideRules,
} from "../lib/policy-view"

/** An action name that may wrap after its dots and underscores on a phone: `review.<wbr>request_<wbr>changes`. */
const breakable = (name: string) =>
  name.split(/(?<=[._])/).flatMap((part, index) => (index === 0 ? [part] : [<wbr key={index} />, part]))

/** Called with each edit's result while the page edits a draft. */
type Edit = (result: DraftResult) => void

const modes: ReadonlyArray<Mode> = ["allow", "ask", "deny"]

/** Moves focus to an invalid form control and scrolls it into the center of the viewport (C530). */
const focusField = (el: HTMLElement | null) => {
  el?.focus()
  el?.scrollIntoView({ block: "center" })
}

function ActionModeBadges({ modes: shown }: { readonly modes: ActionModes }) {
  switch (shown._tag) {
    case "Locked":
      return <ModeBadge mode="locked" />
    case "Anywhere":
      return <ModeBadge mode={shown.mode} />
    case "ByOwner": {
      if (shown.listed.length === 0) return <ModeBadge mode={shown.other} />
      const distinct = new Set(shown.listed.map((l) => l.mode))
      if (distinct.size === 1 && shown.listed[0] !== undefined) {
        return <ModeBadge mode={shown.listed[0].mode} />
      }
      return (
        <span className="owner-modes">
          {shown.listed.map((l) => (
            <span key={l.owner} className="owner-mode">
              <code>{l.owner}</code> <ModeBadge mode={l.mode} />
            </span>
          ))}
        </span>
      )
    }
  }
}

/** Whether other owners have a distinct mode or token note worth calling out on phones. */
const hasDistinctOtherMode = (shown: ActionModes): shown is Extract<ActionModes, { readonly _tag: "ByOwner" }> => {
  if (shown._tag !== "ByOwner" || shown.listed.length === 0) return false
  if (shown.otherWithToken !== undefined) return true
  const distinct = new Set(shown.listed.map((l) => l.mode))
  return distinct.size > 1 || shown.listed[0]?.mode !== shown.other
}

function RuleControls({
  policy,
  index,
  edit,
  onRemove,
}: {
  readonly policy: Policy
  readonly index: number
  readonly edit: Edit
  readonly onRemove: () => void
}) {
  const rule = policy.rules[index]
  if (rule === undefined) return null
  const scope = ruleScope(rule)
  return (
    <span className="rule-controls">
      <span className="small-select mode-pick" data-mode={rule.mode}>
        <span aria-hidden="true">{rule.mode}</span>
        <select
          aria-label={`Mode for ${scope}`}
          value={rule.mode}
          onChange={(event) => {
            const mode = modes.find((m) => m === event.target.value)
            if (mode !== undefined) edit(setRuleMode(policy, index, mode))
          }}
        >
          {modes.map((m) => (
            <option key={m} value={m}>
              {m}
            </option>
          ))}
        </select>
      </span>
      <button
        type="button"
        className="icon-button rule-remove"
        aria-label={`Remove rule ${scope}`}
        title={`Remove rule ${scope}`}
        onClick={onRemove}
      >
        <Icon name="trash" />
      </button>
    </span>
  )
}

/**
 * A rule the draft adds that does not decide on its own (persona-02 §5): the
 * stricter rules that win or tie where both match, and a one-tap replacement
 * with rules that decide, when copying their conditions gives one. A rule that
 * names a dispatch's workflow also says that a dispatch naming none is denied,
 * the "less access" the review lists for it.
 */
export function RuleNoteView({
  note,
  onFix,
}: {
  readonly note: RuleNote
  /** Replaces the rule with `note.fixes`; absent on the review screen. */
  readonly onFix?: () => void
}) {
  return (
    <div className="rule-note stack stack-sm">
      {note.blockers.length > 0 && (
        <>
          <p>
            <Icon name="alert" /> <strong>This rule does not decide on its own.</strong> Where these stricter rules
            also match, the narrowest rule wins, and a tie goes to the strictest mode:
          </p>
          <ul>
            {note.blockers.map((b) => (
              <li key={b.index}>
                <code>{ruleLine(b.rule)}</code> {narrowerWords(b)}
              </li>
            ))}
          </ul>
        </>
      )}
      {note.deniesUnnamedDispatch && (
        <p>
          <Icon name="alert" /> <strong>A dispatch that names no workflow is denied.</strong>
          <Hint label="Why a dispatch that names no workflow is denied">
            A <code>repository_dispatch</code> names no workflow, so scro cannot tell whether this rule applies to it,
            and a rule it cannot check denies. That is why the review lists less access for “a request naming no
            workflow” where this rule matches.
          </Hint>
        </p>
      )}
      {note.fixes.length > 0 && (
        <>
          <p>To decide what you meant, use {note.fixes.length === 1 ? "this rule" : "these rules"} instead:</p>
          <ul>
            {note.fixes.map((fix) => (
              <li key={ruleLine(fix)}>
                <code>{ruleLine(fix)}</code>
              </li>
            ))}
          </ul>
          {onFix !== undefined && (
            <Button size="sm" variant="primary" onClick={onFix}>
              Use {note.fixes.length === 1 ? "that rule" : `those ${note.fixes.length} rules`}
            </Button>
          )}
        </>
      )}
    </div>
  )
}

function RuleRow({
  policy,
  index,
  edit,
  showAction,
  note,
  pendingPhase,
  onRemove,
  onUndo,
}: {
  readonly policy: Policy
  readonly index: number
  readonly edit: Edit | undefined
  readonly showAction: boolean
  readonly note: RuleNote | undefined
  readonly pendingPhase?: "undo" | "collapsing" | undefined
  readonly onRemove: () => void
  readonly onUndo: () => void
}) {
  const rule = policy.rules[index]
  if (rule === undefined) return null
  return (
    <li className={pendingPhase === "collapsing" ? "rule-item rule-collapsing" : "rule-item"}>
      <div className="rule-item-inner">
        {pendingPhase !== undefined ? (
          <div className="rule-undo" role="status" aria-live="polite">
            <span className="muted">Removed</span>
            <Button size="sm" variant="ghost" onClick={onUndo}>
              Undo
            </Button>
          </div>
        ) : (
          <>
            {edit === undefined && <ModeBadge mode={rule.mode} />}
            <span className="rule-scope">
              {showAction && (
                <>
                  <code translate="no">{revealInvisible(rule.action)}</code>{" "}
                </>
              )}
              {ruleScope(rule)}
            </span>
            {edit !== undefined && <RuleControls policy={policy} index={index} edit={edit} onRemove={onRemove} />}
            <LoopholeWarnings loopholes={ruleLoopholes(rule)} />
            {edit !== undefined && note !== undefined && (
              <RuleNoteView note={note} onFix={() => edit(replaceRule(policy, index, note.fixes))} />
            )}
          </>
        )}
      </div>
    </li>
  )
}

function ActionRows({
  policy,
  action,
  edit,
  notes,
  adding,
  onAdding,
  headingLevel,
  pendingPhaseOf,
  onStageRemove,
  onUndoRemove,
}: {
  readonly policy: Policy
  readonly action: ActionName
  readonly edit: Edit | undefined
  readonly notes: ReadonlyArray<RuleNote>
  /** The add-rule form for this action is open. */
  readonly adding: boolean
  readonly onAdding: (open: boolean) => void
  readonly headingLevel: 3 | 4
  readonly pendingPhaseOf: (index: number) => "undo" | "collapsing" | undefined
  readonly onStageRemove: (index: number) => void
  readonly onUndoRemove: (index: number) => void
}) {
  const rules = rulesFor(policy, action)
  const locked = actions[action].locked
  const shownModes = actionModes(policy, action)
  const showOtherOnPhone = hasDistinctOtherMode(shownModes)
  return (
    <li className="action-item">
      <div className="action-row-main">
        <div className="action-row-info">
          <code className="action-name" translate="no">
            {breakable(action)}
          </code>
          <p className="action-description">{actions[action].description}</p>
        </div>
        <div className="action-row-listed">
          <ActionModeBadges modes={shownModes} />
          {edit !== undefined && !locked && !adding && (
            <Button size="sm" variant="ghost" icon="plus" className="add-rule" aria-label={`Add a rule for ${action}`} onClick={() => onAdding(true)}>
              Rule
            </Button>
          )}
        </div>
        <div className={showOtherOnPhone ? "action-row-other action-row-other-distinct" : "action-row-other"}>
          {shownModes._tag === "ByOwner" && (
            <>
              <span className="action-other-label muted small">Other owners: </span>
              <ModeBadge mode={shownModes.other} />
              {shownModes.otherWithToken !== undefined && (
                <span className="mode-note">
                  no token; {shownModes.otherWithToken} with one
                </span>
              )}
            </>
          )}
        </div>
      </div>
      {rules.length > 0 && (
        <ul className="rule-list" aria-label={`Rules for ${action}`}>
          {rules.map((index) => (
            <RuleRow
              key={index}
              policy={policy}
              index={index}
              edit={edit}
              showAction={action === "write.other"}
              note={notes.find((n) => n.index === index)}
              pendingPhase={pendingPhaseOf(index)}
              onRemove={() => onStageRemove(index)}
              onUndo={() => onUndoRemove(index)}
            />
          ))}
        </ul>
      )}
      {edit !== undefined && adding && (
        <AddRule policy={policy} edit={edit} action={action} headingLevel={headingLevel} onClose={() => onAdding(false)} />
      )}
    </li>
  )
}

/** The conditions a rule for an action pattern can name: those of every action it covers. */
const conditionsFor = (pattern: string): ReadonlyArray<(typeof targetConditionKeys)[number]> => {
  const covered = actionNames.filter((name) => !actions[name].locked && actionPatternMatches(pattern, name, undefined))
  return targetConditionKeys.filter((key) => covered.some((name) => actions[name].conditions.includes(key)))
}

/**
 * The add-rule form. For one action (`action`), it asks only for the
 * conditions that action has; for a pattern typed in, those of the actions
 * it covers.
 */
export function AddRule({
  policy,
  edit,
  action: fixed,
  headingLevel,
  onClose,
}: {
  readonly policy: Policy
  readonly edit: Edit
  readonly action?: ActionName
  readonly headingLevel?: 2 | 3 | 4
  readonly onClose?: () => void
}) {
  const [typed, setTyped] = useState("")
  const [repo, setRepo] = useState("*")
  const [mode, setMode] = useState<Mode>("ask")
  const [conditions, setConditions] = useState<Record<string, string>>({})
  const [ownerListed, setOwnerListed] = useState<"any" | "listed" | "unlisted">("any")
  const [fieldError, setFieldError] = useState<{ readonly field: "action" | "repo" | "form"; readonly message: string } | null>(null)
  const actionRef = useRef<HTMLInputElement>(null)
  const repoRef = useRef<HTMLInputElement>(null)
  const action = fixed ?? typed.trim()
  const shown = action === "" ? [] : conditionsFor(action)

  const submit = (event: FormEvent) => {
    event.preventDefault()
    if (fixed === undefined && action === "") {
      setFieldError({ field: "action", message: "Enter an action or action pattern first." })
      focusField(actionRef.current)
      return
    }
    if (repo.trim() === "") {
      setFieldError({ field: "repo", message: "Enter a repo pattern (such as * or owner/*)." })
      focusField(repoRef.current)
      return
    }
    const kept = Object.fromEntries(Object.entries(conditions).filter(([key]) => key === "agent" || shown.some((k) => k === key)))
    const rule = parseRule({ action, repo, mode, conditions: kept, ownerListed })
    if (Result.isFailure(rule)) {
      const msg = `Invalid rule: ${rule.failure}`
      if (/repo/i.test(rule.failure)) {
        setFieldError({ field: "repo", message: msg })
        focusField(repoRef.current)
      } else if (fixed === undefined && /action/i.test(rule.failure)) {
        setFieldError({ field: "action", message: msg })
        focusField(actionRef.current)
      } else {
        setFieldError({ field: "form", message: msg })
        focusField(fixed === undefined ? actionRef.current : repoRef.current)
      }
      return
    }
    const result = editDraft(policy, { _tag: "AddRule", rule: rule.success })
    if (Result.isFailure(result)) {
      setFieldError({ field: "form", message: result.failure })
      focusField(fixed === undefined ? actionRef.current : repoRef.current)
      return
    }
    setFieldError(null)
    edit(result)
    onClose?.()
  }

  return (
    <form onSubmit={submit} noValidate className="stack add-rule">
      {fixed === undefined ? (
        <>
          {headingLevel === 2 ? <h2 className="section-subhead">Add a rule for several actions</h2> : <h3>Add a rule for several actions</h3>}
          <p className="muted small">
            An action pattern such as <code translate="no">pr.*</code> or <code translate="no">*</code>. For one action, tap Rule on its row.
          </p>
        </>
      ) : headingLevel === 3 ? (
        <h3>
          New rule for <code translate="no">{fixed}</code>
        </h3>
      ) : (
        <h4>
          New rule for <code translate="no">{fixed}</code>
        </h4>
      )}
      <p className="muted small">
        Leave a condition empty to match any value.
        <Hint label="Patterns a rule takes">
          Patterns are <code translate="no">*</code>, <code translate="no">prefix*</code> or an exact value. A repo is <code translate="no">*</code>,{" "}
          <code translate="no">owner/*</code>, <code translate="no">owner/prefix*</code> or <code translate="no">owner/name</code>. <code translate="no">~DEFAULT_BRANCH</code> in
          base, branch or ref is the repo's default branch; <code translate="no">~GATE_LABEL</code> in label is any gate label; <code translate="no">~BOT</code> and{" "}
          <code translate="no">~SELF</code> in author match any GitHub App or the vaulted account.
        </Hint>
      </p>
      <div className="form-grid">
        {fixed === undefined && (
          <>
            <label className="field">
              <span className="field-label">Action</span>
              <input
                ref={actionRef}
                list="action-names"
                value={typed}
                aria-invalid={fieldError?.field === "action" || undefined}
                onChange={(e) => {
                  setTyped(e.target.value)
                  if (fieldError !== null) setFieldError(null)
                }}
                autoCapitalize="none"
                autoCorrect="off"
                autoComplete="off"
                spellCheck={false}
                enterKeyHint="done"
                required
              />
              {fieldError?.field === "action" && (
                <p className="field-error" role="alert">
                  <Icon name="alert" />
                  <span>{fieldError.message}</span>
                </p>
              )}
            </label>
            <datalist id="action-names">
              {actionNames.map((name) => (
                <option key={name} value={name} />
              ))}
            </datalist>
          </>
        )}
        <label className="field">
          <span className="field-label">Repo</span>
          <input
            ref={repoRef}
            value={repo}
            aria-invalid={fieldError?.field === "repo" || undefined}
            onChange={(e) => {
              setRepo(e.target.value)
              if (fieldError !== null) setFieldError(null)
            }}
            autoCapitalize="none"
            autoCorrect="off"
            autoComplete="off"
            spellCheck={false}
            enterKeyHint="done"
            required
          />
          {fieldError?.field === "repo" && (
            <p className="field-error" role="alert">
              <Icon name="alert" />
              <span>{fieldError.message}</span>
            </p>
          )}
        </label>
        {["agent", ...shown].map((key) => {
          if (key === "kind") {
            return (
              <label key={key} className="field">
                <span className="field-label">Delete or minimize</span>
                <select
                  value={conditions[key] ?? ""}
                  onChange={(e) => setConditions({ ...conditions, [key]: e.target.value })}
                >
                  <option value="">either (delete or minimize)</option>
                  <option value="minimize">minimize only (reversible)</option>
                  <option value="delete">permanent delete only</option>
                </select>
              </label>
            )
          }
          const field = (
            <label className="field">
              <span className="field-label">{key}</span>
              <input
                value={conditions[key] ?? ""}
                onChange={(e) => setConditions({ ...conditions, [key]: e.target.value })}
                autoCapitalize="none"
                autoCorrect="off"
                autoComplete="off"
                spellCheck={false}
                enterKeyHint="done"
              />
            </label>
          )
          const tokens = conditionTokens.filter((t) => t.conditions.some((c) => c === key))
          if (tokens.length === 0) return <Fragment key={key}>{field}</Fragment>
          return (
            <div key={key} className="field">
              {field}
              {tokens.map((t) => (
                <Button
                  key={t.token}
                  size="sm"
                  variant="ghost"
                  className="token-pick"
                  onClick={() => setConditions({ ...conditions, [key]: t.token })}
                >
                  Use {t.meaning}
                </Button>
              ))}
            </div>
          )
        })}
        <label className="field">
          <span className="field-label">Owner</span>
          <select
            value={ownerListed}
            onChange={(e) => {
              const value = e.target.value
              if (value === "any" || value === "listed" || value === "unlisted") setOwnerListed(value)
            }}
          >
            <option value="any">any owner</option>
            <option value="listed">listed owners only</option>
            <option value="unlisted">owners not listed only</option>
          </select>
        </label>
        <label className="field">
          <span className="field-label">Mode</span>
          <select
            value={mode}
            onChange={(e) => {
              const value = modes.find((m) => m === e.target.value)
              if (value !== undefined) setMode(value)
            }}
          >
            {modes.map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>
        </label>
      </div>
      {fieldError?.field === "form" && (
        <p className="field-error" role="alert">
          <Icon name="alert" />
          <span>{fieldError.message}</span>
        </p>
      )}
      <div className="actions">
        <Button type="submit" icon="plus">
          Add rule to draft
        </Button>
        {onClose !== undefined && (
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
        )}
      </div>
    </form>
  )
}

/** A list of strings as chips, with a remove button on each and an add field while editing. */
function StringList({
  items,
  fixedItems = [],
  edit,
  add,
  remove,
  label,
  placeholder,
  empty = "None.",
}: {
  readonly items: ReadonlyArray<string>
  /** Read-only items shown in the same chip list before `items` (e.g. built-in merge labels). */
  readonly fixedItems?: ReadonlyArray<string>
  readonly edit: Edit | undefined
  readonly add: (value: string) => DraftResult
  readonly remove: (value: string) => DraftResult
  /** What one item is, for the add field and the remove buttons. */
  readonly label: string
  readonly placeholder: string
  /** What an empty list says; `null` says nothing, where another list above already shows. */
  readonly empty?: string | null
}) {
  const [value, setValue] = useState("")
  const [fieldError, setFieldError] = useState<string | null>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const totalCount = fixedItems.length + items.length
  return (
    <div className="stack stack-sm">
      {totalCount === 0 ? (
        empty !== null && <p className="muted">{empty}</p>
      ) : (
        <ul className="chips">
          {fixedItems.map((item) => (
            <li key={`fixed:${item}`} className="chip">
              <code>{revealInvisible(item)}</code>
            </li>
          ))}
          {items.map((item) => (
            <li key={item} className="chip">
              <code>{revealInvisible(item)}</code>
              {edit !== undefined && (
                <button type="button" aria-label={`Remove ${label} ${item}`} onClick={() => edit(remove(item))}>
                  <Icon name="x" />
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {edit !== undefined && (
        <div className="stack stack-sm">
          <form
            className="inline-form"
            noValidate
            onSubmit={(event) => {
              event.preventDefault()
              const trimmed = value.trim()
              if (trimmed === "") {
                setFieldError(`Enter a ${label} first.`)
                focusField(inputRef.current)
                return
              }
              const result = add(trimmed)
              if (Result.isFailure(result)) {
                setFieldError(result.failure)
                focusField(inputRef.current)
                return
              }
              setFieldError(null)
              edit(result)
              setValue("")
            }}
          >
            <input
              ref={inputRef}
              aria-label={`New ${label}`}
              aria-invalid={fieldError !== null || undefined}
              value={value}
              onChange={(e) => {
                setValue(e.target.value)
                if (fieldError !== null) setFieldError(null)
              }}
              placeholder={placeholder}
              autoCapitalize="none"
              autoCorrect="off"
              autoComplete="off"
              spellCheck={false}
              enterKeyHint="done"
              required
            />
            <Button type="submit" icon="plus">
              Add
            </Button>
          </form>
          {fieldError !== null && (
            <p className="field-error" role="alert">
              <Icon name="alert" />
              <span>{fieldError}</span>
            </p>
          )}
        </div>
      )}
    </div>
  )
}

const chatopsMatches: ReadonlyArray<ChatopsMatch> = ["anywhere", "word"]

/** A chatops match as the policy page offers it (C187). */
const chatopsMatchLabel = (match: ChatopsMatch): string => (match === "word" ? "As a whole word" : "Anywhere")

function ChatopsMatchSelect({
  label,
  value,
  onChange,
}: {
  readonly label: string
  readonly value: ChatopsMatch
  readonly onChange: (match: ChatopsMatch) => void
}) {
  return (
    <select
      aria-label={label}
      value={value}
      onChange={(event) => {
        const match = chatopsMatches.find((m) => m === event.target.value)
        if (match !== undefined) onChange(match)
      }}
    >
      {chatopsMatches.map((m) => (
        <option key={m} value={m}>
          {chatopsMatchLabel(m)}
        </option>
      ))}
    </select>
  )
}

function Chatops({ policy, edit, filter }: { readonly policy: Policy; readonly edit: Edit | undefined; readonly filter: string }) {
  const [command, setCommand] = useState("")
  const [action, setAction] = useState<ActionName>("pr.merge")
  const [match, setMatch] = useState<ChatopsMatch>("anywhere")
  const [fieldError, setFieldError] = useState<string | null>(null)
  const commandRef = useRef<HTMLInputElement>(null)
  return (
    <div className="stack">
      <div className="table-wrap">
        <table className="rows-on-phone chatops-table">
          <thead>
            <tr>
              <th scope="col">Comment contains</th>
              <th scope="col">Also classified as</th>
              <th scope="col">Matches</th>
              {edit !== undefined && (
                <th scope="col">
                  <span className="visually-hidden">Remove</span>
                </th>
              )}
            </tr>
          </thead>
          <tbody>
            {policy.chatops.map((chatops) => {
              const wordRepos = chatopsWordReposOf(chatops)
              return filterMatches(filter, chatops.command, chatops.action, ...wordRepos) ? (
                <tr key={chatops.command}>
                  <td className="chatops-cmd-cell">
                    <code>{revealInvisible(chatops.command)}</code>
                    <span className="chatops-arrow muted" aria-hidden="true">→</span>
                  </td>
                  <td className="chatops-action-cell">
                    <code className="action-name">{breakable(chatops.action)}</code>
                  </td>
                  <td className="chatops-match-cell">
                    <div className="stack stack-sm">
                      {edit === undefined ? (
                        <span className="badge">{chatopsMatchOf(chatops) === "word" ? "word" : "anywhere"}</span>
                      ) : (
                        <ChatopsMatchSelect
                          label={`How ${chatops.command} matches`}
                          value={chatopsMatchOf(chatops)}
                          onChange={(match) => edit(editDraft(policy, { _tag: "SetChatopsMatch", command: chatops.command, match }))}
                        />
                      )}
                      {wordRepos.length > 0 && (
                        <div className="stack stack-sm">
                          <span className="muted small">Whole word in:</span>
                          <ul className="chips" aria-label={`Whole-word repos for ${chatops.command}`}>
                            {wordRepos.map((repo) => (
                              <li key={repo} className="chip">
                                <code>{repo}</code>
                                {edit !== undefined && (
                                  <button
                                    type="button"
                                    aria-label={`Remove whole-word scope ${repo} from ${chatops.command}`}
                                    onClick={() => edit(removeChatopsWordRepo(policy, chatops.command, repo))}
                                  >
                                    <Icon name="x" />
                                  </button>
                                )}
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  </td>
                  {edit !== undefined && (
                    <td className="chatops-remove-cell">
                      <button
                        type="button"
                        className="icon-button rule-remove"
                        aria-label={`Remove chatops command ${chatops.command}`}
                        title={`Remove chatops command ${chatops.command}`}
                        onClick={() => edit(editDraft(policy, { _tag: "RemoveChatopsCommand", chatops }))}
                      >
                        <Icon name="trash" />
                      </button>
                    </td>
                  )}
                </tr>
              ) : null
            })}
          </tbody>
        </table>
      </div>
      {edit !== undefined && (
        <div className="stack stack-sm">
          <form
            className="inline-form inline-fields"
            noValidate
            onSubmit={(event) => {
              event.preventDefault()
              const trimmed = command.trim()
              if (trimmed === "") {
                setFieldError("Enter a chatops command first.")
                focusField(commandRef.current)
                return
              }
              const chatops = { command: trimmed, action, ...(match === "word" ? { match } : {}) }
              const result = editDraft(policy, { _tag: "AddChatopsCommand", chatops })
              if (Result.isFailure(result)) {
                setFieldError(result.failure)
                focusField(commandRef.current)
                return
              }
              setFieldError(null)
              edit(result)
              setCommand("")
            }}
          >
            <label className="field inline-field">
              <span className="field-label small">Command</span>
              <input
                ref={commandRef}
                aria-label="New chatops command"
                aria-invalid={fieldError !== null || undefined}
                value={command}
                onChange={(e) => {
                  setCommand(e.target.value)
                  if (fieldError !== null) setFieldError(null)
                }}
                placeholder="e.g. /merge"
                autoCapitalize="none"
                autoCorrect="off"
                autoComplete="off"
                spellCheck={false}
                enterKeyHint="done"
                required
              />
            </label>
            <label className="field inline-field">
              <span className="field-label small">Action</span>
              <select
                aria-label="Action"
                value={action}
                onChange={(e) => {
                  const value = actionNames.find((name) => name === e.target.value)
                  if (value !== undefined) setAction(value)
                }}
              >
                {actionNames.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </label>
            <label className="field inline-field">
              <span className="field-label small">Matches</span>
              <ChatopsMatchSelect label="How the new command matches" value={match} onChange={setMatch} />
            </label>
            <Button type="submit" icon="plus">
              Add
            </Button>
          </form>
          {fieldError !== null && (
            <p className="field-error" role="alert">
              <Icon name="alert" />
              <span>{fieldError}</span>
            </p>
          )}
        </div>
      )}
    </div>
  )
}

function CapEditor({ policy, action, edit }: { readonly policy: Policy; readonly action: ActionName; readonly edit: Edit }) {
  const [minutes, setMinutes] = useState("")
  const [uses, setUses] = useState("")
  const [fieldError, setFieldError] = useState<{ readonly field: "minutes" | "uses" | "form"; readonly message: string } | null>(null)
  const minutesRef = useRef<HTMLInputElement>(null)
  const usesRef = useRef<HTMLInputElement>(null)
  const set = (cap: GrantCap) => {
    const result = editDraft(policy, { _tag: "SetGrantCap", override: { action, cap } })
    if (Result.isFailure(result)) {
      setFieldError({ field: "form", message: result.failure })
      focusField(minutesRef.current)
      return
    }
    setFieldError(null)
    edit(result)
  }
  return (
    <div className="stack stack-sm">
      <form
        className="inline-form inline-fields"
        noValidate
        onSubmit={(event) => {
          event.preventDefault()
          const rawMinutes = minutes.trim()
          const rawUses = uses.trim()
          const mins = /^\d+$/.test(rawMinutes) ? Number(rawMinutes) : Number.NaN
          const count = /^\d+$/.test(rawUses) ? Number(rawUses) : Number.NaN
          if (!Number.isSafeInteger(mins) || mins < 1) {
            setFieldError({ field: "minutes", message: "Enter a whole number of minutes (at least 1)." })
            focusField(minutesRef.current)
            return
          }
          if (!Number.isSafeInteger(count) || count < 1) {
            setFieldError({ field: "uses", message: "Enter a whole number of uses (at least 1)." })
            focusField(usesRef.current)
            return
          }
          set({ minutes: mins, uses: count })
        }}
      >
        <label className="field inline-field inline-field-num">
          <span className="field-label small">Minutes</span>
          <input
            ref={minutesRef}
            aria-label={`${action} cap in minutes`}
            aria-invalid={fieldError?.field === "minutes" || undefined}
            type="text"
            inputMode="numeric"
            pattern="[0-9]*"
            value={minutes}
            onChange={(e) => {
              setMinutes(e.target.value)
              if (fieldError !== null) setFieldError(null)
            }}
            placeholder="min"
            enterKeyHint="done"
            required
          />
        </label>
        <label className="field inline-field inline-field-num">
          <span className="field-label small">Uses</span>
          <input
            ref={usesRef}
            aria-label={`${action} cap in uses`}
            aria-invalid={fieldError?.field === "uses" || undefined}
            type="text"
            inputMode="numeric"
            pattern="[0-9]*"
            value={uses}
            onChange={(e) => {
              setUses(e.target.value)
              if (fieldError !== null) setFieldError(null)
            }}
            placeholder="uses"
            enterKeyHint="done"
            required
          />
        </label>
        <Button type="submit" size="sm">
          Set
        </Button>
        <Button size="sm" onClick={() => set("none")}>
          No grants
        </Button>
      </form>
      {fieldError !== null && (
        <p className="field-error" role="alert">
          <Icon name="alert" />
          <span>{fieldError.message}</span>
        </p>
      )}
    </div>
  )
}

/** The grant durations the approval page offers, and while editing a field to set them (C-policy-grant-durations). */
function GrantDurationsField({
  policy,
  edit,
  flushRef,
}: {
  readonly policy: Policy
  readonly edit: Edit | undefined
  readonly flushRef?: { current: ((current: Policy) => Policy | null) | null }
}) {
  const shown = durationsText(grantDurationsOf(policy))
  const [text, setText] = useState(shown)
  const [error, setError] = useState<string | null>(null)
  const input = useRef<HTMLInputElement>(null)
  const textRef = useRef(text)
  const shownRef = useRef(shown)
  textRef.current = text
  shownRef.current = shown
  const isEditing = edit !== undefined
  useEffect(() => {
    setText(shown)
    setError(null)
  }, [shown])
  useEffect(() => {
    if (flushRef === undefined || !isEditing) return
    flushRef.current = (current: Policy): Policy | null => {
      if (textRef.current === shownRef.current) return current
      const result = setGrantDurations(current, textRef.current)
      if (Result.isFailure(result)) {
        setError(result.failure)
        focusField(input.current)
        return null
      }
      setError(null)
      setText(durationsText(grantDurationsOf(result.success)))
      return result.success
    }
    return () => {
      flushRef.current = null
    }
  }, [flushRef, isEditing])
  if (edit === undefined) return <p className="small">Times offered: {shown}</p>
  const set = (value: string, focus = true) => {
    const result = setGrantDurations(policy, value)
    if (Result.isFailure(result)) {
      setError(result.failure)
      if (focus) focusField(input.current)
      return
    }
    setError(null)
    setText(durationsText(grantDurationsOf(result.success)))
    edit(result)
  }
  return (
    <div className="stack stack-sm">
      <form
        className="inline-form inline-fields"
        noValidate
        onSubmit={(event) => {
          event.preventDefault()
          set(text)
        }}
      >
        <label className="field inline-field">
          <span className="field-label small">Times offered</span>
          <input
            ref={input}
            aria-invalid={error !== null || undefined}
            value={text}
            onChange={(e) => {
              setText(e.target.value)
              setError(null)
            }}
            // Leaving the field sets it, so Review changes never drops what the person typed.
            onBlur={() => {
              if (text !== shown) set(text, false)
            }}
            placeholder="30 min, 2 h"
            autoComplete="off"
            enterKeyHint="done"
          />
        </label>
        <Button type="submit" size="sm">
          Set
        </Button>
        <Button size="sm" disabled={policy.grantDurations === undefined && text === shown} onClick={() => set("")}>
          Use defaults
        </Button>
      </form>
      {error !== null && (
        <p className="field-error" role="alert">
          <Icon name="alert" />
          <span>{error}</span>
        </p>
      )}
    </div>
  )
}

function GrantCaps({ policy, edit, filter }: { readonly policy: Policy; readonly edit: Edit | undefined; readonly filter: string }) {
  const grantable = actionNames.filter((name) => actions[name].grantCap !== "none" && filterMatches(filter, name))
  const hasOverrideColumn = edit !== undefined || policy.grantCaps.length > 0
  return (
    <div className="table-wrap">
      <table className="rows-on-phone caps-table">
        <thead>
          <tr>
            <th scope="col">Action</th>
            <th scope="col">Built-in cap</th>
            {hasOverrideColumn && <th scope="col">This policy</th>}
          </tr>
        </thead>
        <tbody>
          {grantable.map((action) => {
            const override = policy.grantCaps.find((o) => o.action === action)
            return (
              <tr key={action}>
                <th scope="row">
                  <code className="action-name">{breakable(action)}</code>
                </th>
                <td className="muted small">{capText(actions[action].grantCap)}</td>
                {hasOverrideColumn && (
                  <td className={override === undefined && edit === undefined ? "cap-empty" : undefined}>
                    {(override !== undefined || edit !== undefined) && (
                      <div className="stack stack-sm">
                        {override !== undefined && (
                          <span className="row">
                            <span>This policy: {capText(override.cap)}</span>
                            {edit !== undefined && (
                              <button
                                type="button"
                                className="icon-button rule-remove"
                                aria-label={`Remove grant cap for ${action}`}
                                title={`Remove grant cap for ${action}`}
                                onClick={() => edit(editDraft(policy, { _tag: "RemoveGrantCap", action }))}
                              >
                                <Icon name="trash" />
                              </button>
                            )}
                          </span>
                        )}
                        {edit !== undefined && <CapEditor policy={policy} action={action} edit={edit} />}
                      </div>
                    )}
                  </td>
                )}
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

const isCredentialId = Schema.is(CredentialId)

const credentialCheckWords = (state: CheckState): string => {
  if (state === "checking") return "Checking…"
  switch (state.status) {
    case "ok":
      return `Works: the token belongs to GitHub user ${state.login}.`
    case "unknown":
      return "The proxy process sent nothing with this id. Check the id, that it carries the GitHub gate, and that the vault is unlocked."
    case "no-broker":
      return "scro reads nothing through the proxy process here, so it cannot check the id."
  }
}

/** Which broker credential covers which owner, and the read credential (D181). */
function Credentials({
  policy,
  edit,
  credentials,
  checks,
  onCheck,
  vaultUrl = null,
}: {
  readonly policy: Policy
  readonly edit: Edit | undefined
  readonly credentials?: KnownCredentials | undefined
  readonly checks?: Readonly<Record<string, CheckState>> | undefined
  readonly onCheck?: ((credential: string) => void) | undefined
  readonly vaultUrl?: string | null | undefined
}) {
  const [credential, setCredential] = useState("")
  const [owner, setOwner] = useState("")
  const [read, setRead] = useState(policy.readCredential ?? "")
  const [mapError, setMapError] = useState<{ readonly field: "credential" | "owner" | "form"; readonly message: string } | null>(null)
  const [readCheckError, setReadCheckError] = useState<string | null>(null)
  const credRef = useRef<HTMLInputElement>(null)
  const ownerRef = useRef<HTMLInputElement>(null)
  const readRef = useRef<HTMLInputElement>(null)
  const mapped = policy.credentials ?? []
  const known = credentials?.known ?? []
  const labels = credentials?.labels ?? {}
  const held = credentials?.held ?? null
  const notInVault = (id: string) => held !== null && !held.includes(id)
  const withLabel = (id: string) => {
    const label = labels[id]
    return label === undefined ? id : `${id} (${label})`
  }
  const typedMapId = credential.trim().toLowerCase()
  const mapCheck = checks?.[typedMapId]
  const typedReadId = read.trim().toLowerCase()
  const readCheck = checks?.[typedReadId]
  return (
    <div className="stack">
      {edit !== undefined && known.length > 0 && (
        <datalist id="policy-known-credentials">
          {known.map((id) => (
            <option key={id} value={id}>
              {withLabel(id)}
            </option>
          ))}
        </datalist>
      )}
      {mapped.length === 0 ? (
        <p className="muted">None. When the proxy process offers one credential, it sends every request with it.</p>
      ) : (
        <ul className="owner-tokens">
          {mapped.map((c) => (
            <li key={c.credential}>
              <code>{c.owner}</code>
              <span aria-hidden="true">→</span>
              <span className="visually-hidden">goes out with</span>
              <CredentialIdLink id={c.credential} vaultUrl={vaultUrl} />
              {labels[c.credential] !== undefined && <span className="muted small">({labels[c.credential]})</span>}
              {notInVault(c.credential) && <span className="danger-text">Not in the vault</span>}
              {edit !== undefined && (
                <button
                  type="button"
                  className="icon-button rule-remove"
                  aria-label={`Remove credential ${c.credential}`}
                  title={`Remove credential ${c.credential}`}
                  onClick={() => edit(unmapCredential(policy, c.credential))}
                >
                  <Icon name="trash" />
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {edit !== undefined && (
        <div className="stack stack-sm">
          <form
            className="inline-form inline-fields"
            noValidate
            onSubmit={(event) => {
              event.preventDefault()
              if (credential.trim() === "") {
                setMapError({ field: "credential", message: "Enter a credential id first." })
                focusField(credRef.current)
                return
              }
              if (owner.trim() === "") {
                setMapError({ field: "owner", message: "Enter the GitHub user or org this token covers." })
                focusField(ownerRef.current)
                return
              }
              const result = mapCredential(policy, credential, owner)
              if (Result.isFailure(result)) {
                const field = /owner/i.test(result.failure) ? "owner" : "credential"
                setMapError({ field, message: result.failure })
                focusField(field === "owner" ? ownerRef.current : credRef.current)
                return
              }
              setMapError(null)
              edit(result)
              setCredential("")
              setOwner("")
            }}
          >
            <label className="field inline-field">
              <span className="field-label small">Credential id</span>
              <input
                ref={credRef}
                aria-label="Credential id"
                aria-invalid={mapError?.field === "credential" || undefined}
                list="policy-known-credentials"
                value={credential}
                onChange={(e) => {
                  setCredential(e.target.value)
                  if (mapError !== null) setMapError(null)
                }}
                placeholder="e.g. github-acme"
                autoCapitalize="none"
                autoCorrect="off"
                autoComplete="off"
                spellCheck={false}
                enterKeyHint="done"
                required
              />
            </label>
            <label className="field inline-field">
              <span className="field-label small">Owner</span>
              <input
                ref={ownerRef}
                aria-label="Owner it covers"
                aria-invalid={mapError?.field === "owner" || undefined}
                value={owner}
                onChange={(e) => {
                  setOwner(e.target.value)
                  if (mapError !== null) setMapError(null)
                }}
                placeholder="GitHub user or org"
                autoCapitalize="none"
                autoCorrect="off"
                autoComplete="off"
                spellCheck={false}
                enterKeyHint="done"
                required
              />
            </label>
            {onCheck !== undefined && (
              <Button
                size="sm"
                disabled={mapCheck === "checking"}
                onClick={() => {
                  if (!isCredentialId(typedMapId)) {
                    setMapError({
                      field: "credential",
                      message: "Enter a valid credential id first (lower-case letters, digits, dots, hyphens and underscores).",
                    })
                    focusField(credRef.current)
                    return
                  }
                  setMapError(null)
                  onCheck(typedMapId)
                }}
              >
                Check
              </Button>
            )}
            <Button type="submit" icon="plus">
              Map
            </Button>
          </form>
          {mapError !== null && (
            <p className="field-error" role="alert">
              <Icon name="alert" />
              <span>{mapError.message}</span>
            </p>
          )}
          {isCredentialId(typedMapId) && notInVault(typedMapId) && (
            <p className="field-hint danger-text">Not in the vault.</p>
          )}
          {mapCheck !== undefined && (
            <p className={mapCheck !== "checking" && mapCheck.status === "unknown" ? "field-hint danger-text" : "field-hint"} role="status">
              {credentialCheckWords(mapCheck)}
            </p>
          )}
        </div>
      )}
      <div className="card-title read-credential-head" id="read-credential">
        <h3>Read credential</h3>
        <Hint label="Which reads use the read credential">
          Reads that name no owner go out with this credential; without one, they are denied while the proxy process
          offers several. Those are reads scro cannot route by owner: a GraphQL query that names no repo, reads across
          owners, reads in repos of owners no credential covers.
        </Hint>
      </div>
      {edit === undefined ? (
        policy.readCredential === undefined ? (
          <p className="muted">None.</p>
        ) : (
          <p>
            <CredentialIdLink id={policy.readCredential} vaultUrl={vaultUrl} />
            {labels[policy.readCredential] !== undefined && (
              <>
                {" "}
                <span className="muted small">({labels[policy.readCredential]})</span>
              </>
            )}
            {notInVault(policy.readCredential) && (
              <>
                {" "}
                <span className="danger-text">Not in the vault</span>
              </>
            )}
          </p>
        )
      ) : (
        <div className="stack stack-sm">
          <form
            className="inline-form inline-fields"
            noValidate
            onSubmit={(event) => {
              event.preventDefault()
              const result = setReadCredential(policy, read)
              if (Result.isFailure(result)) {
                setReadCheckError(result.failure)
                focusField(readRef.current)
                return
              }
              setReadCheckError(null)
              edit(result)
            }}
          >
            <label className="field inline-field">
              <span className="field-label small">Read credential</span>
              <input
                ref={readRef}
                aria-label="Read credential"
                aria-invalid={readCheckError !== null || undefined}
                list="policy-known-credentials"
                value={read}
                onChange={(e) => {
                  setRead(e.target.value)
                  if (readCheckError !== null) setReadCheckError(null)
                }}
                placeholder="credential id, or empty for none"
                autoCapitalize="none"
                autoCorrect="off"
                autoComplete="off"
                spellCheck={false}
                enterKeyHint="done"
              />
            </label>
            {onCheck !== undefined && (
              <Button
                size="sm"
                disabled={readCheck === "checking"}
                onClick={() => {
                  if (!isCredentialId(typedReadId)) {
                    setReadCheckError("Enter a valid credential id first (lower-case letters, digits, dots, hyphens and underscores).")
                    focusField(readRef.current)
                    return
                  }
                  setReadCheckError(null)
                  onCheck(typedReadId)
                }}
              >
                Check
              </Button>
            )}
            <Button type="submit" size="sm">
              Set
            </Button>
          </form>
          {readCheckError !== null && (
            <p className="field-error" role="alert">
              <Icon name="alert" />
              <span>{readCheckError}</span>
            </p>
          )}
          {typedReadId !== "" && isCredentialId(typedReadId) && notInVault(typedReadId) && (
            <p className="field-hint danger-text">Not in the vault.</p>
          )}
          {readCheck !== undefined && (
            <p className={readCheck !== "checking" && readCheck.status === "unknown" ? "field-hint danger-text" : "field-hint"} role="status">
              {credentialCheckWords(readCheck)}
            </p>
          )}
        </div>
      )}
    </div>
  )
}

const listEdit = (policy: Policy, edit: (value: string) => PolicyEdit) => (value: string) =>
  editDraft(policy, edit(value))

/** The policy page's sub-tabs (C239), Actions first. */
export const policyTabs = [
  { id: "actions", name: "Actions" },
  { id: "owners", name: "Owners" },
  { id: "labels", name: "Labels" },
  { id: "chatops", name: "Chatops" },
  { id: "caps", name: "Grant caps" },
] as const
export type PolicyTab = (typeof policyTabs)[number]["id"]

const allLabels = (policy: Policy) => [...policy.gateLabels, ...builtInMergeLabels, ...(policy.mergeLabels ?? [])]

/** How many of each tab's items a filter matches: owners and tokens, actions and wide rules, labels, commands, caps. */
export const policyMatches = (policy: Policy, filter: string): Record<PolicyTab, number> => {
  const shown = (...texts: ReadonlyArray<string>) => filterMatches(filter, ...texts)
  return {
    actions:
      actionCategories.reduce((n, c) => n + c.actions.filter((a) => actionMatchesFilter(policy, a, filter)).length, 0) +
      wideRules(policy).filter((index) => {
        const rule = policy.rules[index]
        return rule !== undefined && shown(rule.action, rule.repo ?? "", ...Object.values(rule.when ?? {}).map(String))
      }).length,
    owners:
      policy.owners.filter((o) => shown(o)).length + (policy.credentials ?? []).filter((c) => shown(c.credential, c.owner)).length,
    labels: new Set(allLabels(policy).filter((l) => shown(l))).size,
    chatops: policy.chatops.filter((c) => shown(c.command, c.action, ...chatopsWordReposOf(c))).length,
    caps: actionNames.filter((a) => actions[a].grantCap !== "none" && shown(a)).length,
  }
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b)

/** The tabs whose part of the policy `draft` changes from `base`. */
export const policyChanges = (base: Policy, draft: Policy): ReadonlySet<PolicyTab> => {
  const changed = new Set<PolicyTab>()
  if (!same(base.rules, draft.rules)) changed.add("actions")
  if (!same(base.owners, draft.owners) || !same(base.credentials, draft.credentials) || base.readCredential !== draft.readCredential) {
    changed.add("owners")
  }
  if (!same(base.gateLabels, draft.gateLabels) || !same(base.mergeLabels, draft.mergeLabels)) changed.add("labels")
  if (!same(base.chatops, draft.chatops)) changed.add("chatops")
  if (!same(base.grantCaps, draft.grantCaps) || grantDurationsChange(base, draft) !== undefined) changed.add("caps")
  return changed
}

const strictest = (modes: ReadonlyArray<string>) => (modes.includes("deny") ? "deny" : modes.includes("ask") ? "ask" : "allow")

/** An action's mode on a listed owner's repo (or other owners when none are listed), the strictest where owners differ. */
const listedMode = (policy: Policy, action: ActionName): string => {
  const modes = actionModes(policy, action)
  if (modes._tag === "Locked") return "locked"
  if (modes._tag === "Anywhere") return modes.mode
  return modes.listed.length === 0 ? modes.other : strictest(modes.listed.map((l) => l.mode))
}

/** Calm summary pill for a folded Actions category card (C530). */
const categorySummaryBadge = (
  policy: Policy,
  categoryActions: ReadonlyArray<ActionName>,
): { readonly tone: "allow" | "ask" | "deny"; readonly label: string } => {
  let ask = 0
  let deny = 0
  let locked = 0
  for (const action of categoryActions) {
    const mode = listedMode(policy, action)
    if (mode === "ask") ask++
    else if (mode === "deny") deny++
    else if (mode === "locked") locked++
  }
  if (ask > 0) return { tone: "ask", label: `${ask} ask` }
  if (locked === categoryActions.length) return { tone: "deny", label: `${locked} locked` }
  if (deny + locked > 0) return { tone: "deny", label: `${deny + locked} deny` }
  return { tone: "allow", label: "all allow" }
}

/**
 * A card's body that folds away while editing the whole policy on one page,
 * so the editor fits a phone: open when reading the policy, when a filter is
 * typed, or when the person opens it. A sub-tab shows its part open.
 */
function Fold({
  editing,
  filter,
  summary,
  children,
}: {
  readonly editing: boolean
  readonly filter: string
  readonly summary: string
  readonly children: ReactNode
}) {
  // On the policy page each part is a sub-tab already: `editing` is false there.
  if (!editing) return <>{children}</>
  return (
    <details className="fold" open={filter.trim() !== ""}>
      <summary>{summary}</summary>
      <div className="stack">{children}</div>
    </details>
  )
}

/**
 * The policy as a matrix: listed owners, the GitHub token for each owner,
 * actions by category with their mode on listed owners' repos and elsewhere,
 * the rules underneath, then gate labels, chatops commands and grant caps,
 * each in its own card. Each category folds to its name and counts, so a
 * phone shows the whole policy on a few screens (F15). With `edit`, every
 * part has controls that change the draft; the long sections fold away too, each action row adds a
 * rule for that action with only its conditions, and a rule the draft adds
 * says when it does not decide on its own (`base`, the policy in force).
 * `filter` shows only the actions, rules, commands and caps it matches.
 */
interface PendingRuleRemoval {
  readonly id: number
  readonly index: number
  readonly phase: "undo" | "collapsing"
}

export function PolicyView({
  policy,
  edit,
  base,
  filter = "",
  tab,
  credentials,
  checks,
  onCheck,
  vaultUrl = null,
  flushPendingRef,
}: {
  readonly policy: Policy
  readonly edit?: Edit
  /** The policy in force, to tell the rules the draft adds. */
  readonly base?: Policy
  readonly filter?: string
  /** The one sub-tab to show; every part while a filter is typed, or without one. */
  readonly tab?: PolicyTab
  readonly credentials?: KnownCredentials
  readonly checks?: Readonly<Record<string, CheckState>>
  readonly onCheck?: (credential: string) => void
  readonly vaultUrl?: string | null
  /** Flushes any timed inline rule removals and validates uncommitted fields before reviewing the draft. Returns `null` when an uncommitted field is invalid. */
  readonly flushPendingRef?: { current: (() => Policy | null) | null }
}) {
  const [adding, setAdding] = useState<ActionName | null>(null)
  const [pending, setPending] = useState<ReadonlyArray<PendingRuleRemoval>>([])
  const pendingRef = useRef<ReadonlyArray<PendingRuleRemoval>>([])
  const policyRef = useRef(policy)
  const editRef = useRef(edit)
  const flushDurationsRef = useRef<((current: Policy) => Policy | null) | null>(null)
  const nextPendingId = useRef(1)
  const timers = useRef<Map<number, ReturnType<typeof setTimeout>>>(new Map())
  const editing = edit !== undefined

  useEffect(() => {
    policyRef.current = policy
    editRef.current = edit
  })

  useEffect(() => {
    pendingRef.current = pending
  }, [pending])

  useEffect(() => {
    if (editing) return
    for (const t of timers.current.values()) clearTimeout(t)
    timers.current.clear()
    pendingRef.current = []
    setPending([])
  }, [editing])

  useEffect(
    () => () => {
      for (const t of timers.current.values()) clearTimeout(t)
      timers.current.clear()
    },
    [],
  )

  const commitRemove = (id: number) => {
    timers.current.delete(id)
    const entry = pendingRef.current.find((p) => p.id === id)
    if (entry === undefined) return
    const removedIndex = entry.index
    const nextPending = pendingRef.current
      .filter((p) => p.id !== id)
      .map((p) => (p.index > removedIndex ? { ...p, index: p.index - 1 } : p))
    pendingRef.current = nextPending
    setPending(nextPending)
    const res = removeRule(policyRef.current, removedIndex)
    if (Result.isSuccess(res)) policyRef.current = res.success
    editRef.current?.(res)
  }

  const stageRemove = (index: number) => {
    if (pendingRef.current.some((p) => p.index === index)) return
    const id = nextPendingId.current++
    const nextPending = [...pendingRef.current, { id, index, phase: "undo" as const }]
    pendingRef.current = nextPending
    setPending(nextPending)
    const timer = setTimeout(() => {
      const reduced = typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches
      if (reduced) {
        commitRemove(id)
        return
      }
      const collapsing = pendingRef.current.map((p) => (p.id === id ? { ...p, phase: "collapsing" as const } : p))
      pendingRef.current = collapsing
      setPending(collapsing)
      const collapseTimer = setTimeout(() => commitRemove(id), 220)
      timers.current.set(id, collapseTimer)
    }, 5000)
    timers.current.set(id, timer)
  }

  const undoRemove = (index: number) => {
    const entry = pendingRef.current.find((p) => p.index === index)
    if (entry === undefined) return
    const timer = timers.current.get(entry.id)
    if (timer !== undefined) clearTimeout(timer)
    timers.current.delete(entry.id)
    const nextPending = pendingRef.current.filter((p) => p.id !== entry.id)
    pendingRef.current = nextPending
    setPending(nextPending)
  }

  useEffect(() => {
    if (flushPendingRef === undefined) return
    flushPendingRef.current = () => {
      let current = policyRef.current
      if (flushDurationsRef.current !== null) {
        const next = flushDurationsRef.current(current)
        if (next === null) return null
        current = next
      }
      for (const t of timers.current.values()) clearTimeout(t)
      timers.current.clear()
      const indices = [...pendingRef.current].map((p) => p.index).toSorted((a, b) => b - a)
      pendingRef.current = []
      setPending([])
      for (const idx of indices) {
        const res = removeRule(current, idx)
        if (Result.isSuccess(res)) current = res.success
      }
      return current
    }
    return () => {
      flushPendingRef.current = null
    }
  }, [flushPendingRef])

  const pendingPhaseOf = (index: number) => pending.find((p) => p.index === index)?.phase

  const filtering = filter.trim() !== ""
  const notes = editing && base !== undefined ? ruleNotes(base, policy) : []
  const wide = wideRules(policy).filter((index) => {
    const rule = policy.rules[index]
    return rule !== undefined && filterMatches(filter, rule.action, rule.repo, ...Object.values(rule.when ?? {}).map(String))
  })
  const categories = actionCategories
    .map((category) => ({ ...category, actions: category.actions.filter((a) => actionMatchesFilter(policy, a, filter)) }))
    .filter((category) => category.actions.length > 0)
  const shown = (...texts: ReadonlyArray<string>) => filterMatches(filter, ...texts)
  const on = (id: PolicyTab) => filtering || tab === undefined || tab === id
  /** A part's title, gone where its open tab already names it. */
  const named = (title: string) => (tab !== undefined && !filtering ? undefined : title)
  const actionsHasCardTitle = named("Actions") !== undefined
  return (
    <>
      {on("owners") && (!filtering || policy.owners.some((o) => shown(o))) && (
        <Card
          id="owners"
          className="policy-section"
          title="Listed owners"
          about="Writes allowed by default are allowed on these owners' repos: pull requests, comments, issues and feature-branch pushes. On any other owner's repo they are denied while no token covers that owner, and ask once one does."
        >
          <StringList
            items={policy.owners}
            edit={edit}
            add={listEdit(policy, (owner) => ({ _tag: "AddOwner", owner: owner.toLowerCase() }))}
            remove={listEdit(policy, (owner) => ({ _tag: "RemoveOwner", owner }))}
            label="owner"
            placeholder="GitHub user or org"
          />
        </Card>
      )}

      {on("owners") && (!filtering || (policy.credentials ?? []).some((c) => shown(c.credential, c.owner))) && (
        <Card
          id="tokens"
          className="policy-section"
          title="GitHub tokens"
          about="Each owner and the credential whose fine-grained token covers it. When the proxy process offers several, a request goes out with the one that covers the owner of every repo it acts on, or is denied."
        >
          <Fold editing={editing && tab === undefined} filter={filter} summary={`Show the ${(policy.credentials ?? []).length} mapped tokens and the read credential`}>
            <Credentials policy={policy} edit={edit} credentials={credentials} checks={checks} onCheck={onCheck} vaultUrl={vaultUrl} />
          </Fold>
        </Card>
      )}

      {on("actions") && (
        <div id="actions" className="stack stack-sm policy-section policy-actions">
          {actionsHasCardTitle && <h2>Actions</h2>}
          {categories.length === 0 && (
            <Card>
              <p className="muted">No action or rule matches “{filter.trim()}”.</p>
            </Card>
          )}
          {categories.map((category) => {
            const ruleCount = category.actions.reduce((n, a) => n + rulesFor(policy, a).length, 0)
            const pill = categorySummaryBadge(policy, category.actions)
            return (
              <details key={category.title} className="card category" open={filtering}>
                <summary className="category-summary">
                  <span className="category-meta">
                    {actionsHasCardTitle ? (
                      <h3 className="category-heading">{category.title}</h3>
                    ) : (
                      <h2 className="category-heading">{category.title}</h2>
                    )}
                    <span className="muted small">
                      {category.actions.length} {category.actions.length === 1 ? "action" : "actions"}
                      {ruleCount > 0 && `, ${ruleCount} ${ruleCount === 1 ? "rule" : "rules"}`}
                    </span>
                  </span>
                  <Badge tone={pill.tone}>{pill.label}</Badge>
                </summary>
                <div className="action-list-head" aria-hidden="true">
                  <span>Action</span>
                  <span>Listed owners</span>
                  <span>Other owners</span>
                </div>
                <ul className="action-list">
                  {category.actions.map((action) => (
                    <ActionRows
                      key={action}
                      policy={policy}
                      action={action}
                      edit={edit}
                      notes={notes}
                      adding={adding === action}
                      onAdding={(open) => setAdding(open ? action : null)}
                      headingLevel={actionsHasCardTitle ? 4 : 3}
                      pendingPhaseOf={pendingPhaseOf}
                      onStageRemove={stageRemove}
                      onUndoRemove={undoRemove}
                    />
                  ))}
                </ul>
              </details>
            )
          })}

          {wide.length > 0 && (
            <Card className="stack stack-sm">
              {actionsHasCardTitle ? <h3>Rules for several actions</h3> : <h2 className="section-subhead">Rules for several actions</h2>}
              <ul className="rule-list">
                {wide.map((index) => {
                  const rule = policy.rules[index]
                  const note = notes.find((n) => n.index === index)
                  const phase = pendingPhaseOf(index)
                  return rule === undefined ? null : (
                    <li key={index} className={phase === "collapsing" ? "rule-item rule-collapsing" : "rule-item"}>
                      <div className="rule-item-inner">
                        {phase !== undefined ? (
                          <div className="rule-undo" role="status" aria-live="polite">
                            <span className="muted">Removed</span>
                            <Button size="sm" variant="ghost" onClick={() => undoRemove(index)}>
                              Undo
                            </Button>
                          </div>
                        ) : (
                          <>
                            {edit === undefined && <ModeBadge mode={rule.mode} />}
                            <span className="rule-scope">
                              <code translate="no">{revealInvisible(rule.action)}</code> ({coveredActions(rule).length} actions){" "}
                              {ruleScope(rule)}
                            </span>
                            {edit !== undefined && <RuleControls policy={policy} index={index} edit={edit} onRemove={() => stageRemove(index)} />}
                            <LoopholeWarnings loopholes={ruleLoopholes(rule)} />
                            {edit !== undefined && note !== undefined && (
                              <RuleNoteView note={note} onFix={() => edit(replaceRule(policy, index, note.fixes))} />
                            )}
                          </>
                        )}
                      </div>
                    </li>
                  )
                })}
              </ul>
            </Card>
          )}

          {edit !== undefined && (
            <Card>
              <details className="fold">
                <summary>Add a rule for several actions</summary>
                <AddRule policy={policy} edit={edit} headingLevel={actionsHasCardTitle ? 3 : 2} />
              </details>
            </Card>
          )}

          <details className="about-end">
            <summary>About actions</summary>
            <p>
              {editing
                ? "Open a category, then change a rule's mode, remove it, or tap Rule on an action to add one for it."
                : "What each action gets on a listed owner's repo and on any other owner's. Other owners: “no token” means no token covers such an owner, so scro denies the request."}
            </p>
          </details>
        </div>
      )}

      {on("labels") && (!filtering || allLabels(policy).some((l) => shown(l))) && (
        <Card
          id="gate-labels"
          className="policy-section"
          title="Gate labels"
          about="Adding or removing one of these labels asks. Matched without case."
        >
          <div className="stack">
            <StringList
              items={policy.gateLabels.filter((l) => shown(l))}
              edit={edit}
              add={listEdit(policy, (label) => ({ _tag: "AddGateLabel", label }))}
              remove={listEdit(policy, (label) => ({ _tag: "RemoveGateLabel", label }))}
              label="gate label"
              placeholder="label or prefix*"
            />
            <div className="stack stack-sm">
              <div className="card-title">
                <h3>Merge labels</h3>
                <Hint label="What a merge label does">
                  Gate labels a merge bot merges a pull request on; the first ones are always merge labels, and each you add
                  must also be a gate label. Once scro lets one be added, it freezes the PR's head branch, as for an
                  auto-merge, until the label is removed or the PR merges or closes, so what merges is the head you
                  approved.
                </Hint>
              </div>
              <StringList
                fixedItems={builtInMergeLabels.filter((l) => shown(l))}
                items={(policy.mergeLabels ?? []).filter((l) => shown(l) && !builtInMergeLabels.includes(l))}
                edit={edit}
                add={listEdit(policy, (label) => ({ _tag: "AddMergeLabel", label }))}
                remove={listEdit(policy, (label) => ({ _tag: "RemoveMergeLabel", label }))}
                label="merge label"
                placeholder="label or prefix*"
                empty={null}
              />
            </div>
          </div>
        </Card>
      )}

      {on("chatops") && (!filtering || policy.chatops.some((c) => shown(c.command, c.action))) && (
        <div id="chatops" className="stack policy-section">
          <Card
            {...(named("Chatops commands") === undefined
              ? {}
              : {
                  title: "Chatops commands",
                  aboutLabel: "About chatops commands",
                  about:
                    "A comment, issue, PR or review carrying one of these is also classified as the action the bot performs. scro asks wherever a command's letters appear, except for a command marked as a whole word, which asks only where no letter, digit, -, _ or / touches it. Changing a command to whole word gives agents more.",
                })}
          >
            <Fold editing={editing && tab === undefined} filter={filter} summary={`Show the ${policy.chatops.length} commands`}>
              <Chatops policy={policy} edit={edit} filter={filter} />
            </Fold>
          </Card>
          {named("Chatops commands") === undefined && (
            <details className="about-end">
              <summary>About chatops commands</summary>
              <p>
                A comment, issue, PR or review carrying one of these is also classified as the action the bot performs.
                scro asks wherever a command's letters appear, except for a command marked as a whole word, which asks
                only where no letter, digit, -, _ or / touches it. Changing a command to whole word gives agents more.
              </p>
            </details>
          )}
        </div>
      )}

      {on("caps") && (!filtering || actionNames.some((a) => actions[a].grantCap !== "none" && shown(a))) && (
        <div id="grant-caps" className="stack policy-section">
          <Card
            {...(named("Grant caps") === undefined
              ? {}
              : {
                  title: "Grant caps",
                  aboutLabel: "About grant caps",
                  about: "The largest grant an approval may create. This policy can only tighten the built-in cap. Times offered are the choices an approval lists; a grant's cap still applies.",
                })}
          >
            <div className="stack">
              {!filtering && <GrantDurationsField policy={policy} edit={edit} flushRef={flushDurationsRef} />}
              <Fold
                editing={editing && tab === undefined}
                filter={filter}
                summary={`Show the caps${policy.grantCaps.length === 0 ? "" : `, ${policy.grantCaps.length} tightened`}`}
              >
                <GrantCaps policy={policy} edit={edit} filter={filter} />
              </Fold>
            </div>
          </Card>
          {named("Grant caps") === undefined && (
            <details className="about-end">
              <summary>About grant caps</summary>
              <p>The largest grant an approval may create. This policy can only tighten the built-in cap. Times offered are the choices an approval lists; a grant's cap still applies.</p>
            </details>
          )}
        </div>
      )}
    </>
  )
}
