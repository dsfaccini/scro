import { CredentialId, type Mode, type Policy } from "@scro/core/github"
import { Schema } from "effect"
import { type ReactNode, useRef, useState } from "react"
import type { CredentialCheck } from "../lib/api"
import { adoptionSummary } from "../lib/policy-view"
import { Icon } from "./icons"
import { Button, Field, Hint, ModeBadge } from "./ui"

/** A credential check's result, or `checking` while the proxy process answers. */
export type CheckState = CredentialCheck | "checking"

const isCredentialId = Schema.is(CredentialId)

/**
 * A check's result in words. A token's GitHub user is who made it, which an
 * org's fine-grained token shows too, so a working token says nothing about
 * the owner it covers (spar-10 §4).
 */
const checkWords = (state: CheckState, owner: string): ReactNode => {
  if (state === "checking") return "Checking…"
  switch (state.status) {
    case "ok":
      return (
        <>
          Works: the token belongs to GitHub user {state.login}. Make sure it is the token you made for {owner}.
          <Hint label={`Why the check cannot tell whether the token covers ${owner}`}>
            The proxy process sent a read with this token. The user it names is who made the token, not the owner it
            covers: a token for an org shows the user who made it too, so this check cannot tell whether it covers{" "}
            {owner}.
          </Hint>
        </>
      )
    case "unknown":
      return "The proxy process sent nothing with this id. Check the id, that it carries the GitHub gate, and that the vault is unlocked."
    case "no-broker":
      return "scro reads nothing through the proxy process here, so it cannot check the id."
  }
}

/** Whether credential id `id` names `owner`: the owner itself, or ending in it after a `-`, `_` or `.`. */
const namesOwner = (id: string, owner: string) =>
  id === owner || (id.endsWith(owner) && "-_.".includes(id.charAt(id.length - owner.length - 1)))

/**
 * The credential id onboarding prefills for `owner`, from the ids scro
 * knows: with one owner and one known id, that id; otherwise the one known id
 * that names the owner, such as `github-acme` for `acme`; otherwise none, and
 * the person picks from the known ids. A display label never prefills an id:
 * it is a note that decides nothing (C149).
 */
export const prefilledId = (owner: string, owners: ReadonlyArray<string>, known: ReadonlyArray<string>): string => {
  if (owners.length === 1 && known.length === 1) return known[0] ?? ""
  const naming = known.filter((id) => namesOwner(id, owner))
  return naming.length === 1 ? (naming[0] ?? "") : ""
}

/** An id with its display label beside it, when it has one: the label alone can mislead. */
const withLabel = (id: string, labels: Readonly<Record<string, string>>) => {
  const label = labels[id]
  return label === undefined ? id : `${id} (${label})`
}

/**
 * One credential id per owner, prefilled by `prefilledId`, with the ids scro
 * knows as suggestions, each with its display label beside it, and a button
 * that checks an id through the proxy process. The proxy process names the
 * GitHub credentials it holds while the vault is unlocked (C149).
 */
export function CredentialRows({
  owners,
  idFor,
  known,
  labels,
  checks,
  checkErrors,
  oneToken,
  twice,
  onId,
  onOneToken,
  onCheck,
}: {
  readonly owners: ReadonlyArray<string>
  readonly idFor: (owner: string) => string
  readonly known: ReadonlyArray<string>
  /** The display label of each known id that has one. */
  readonly labels: Readonly<Record<string, string>>
  readonly checks: Readonly<Record<string, CheckState>>
  /** Per-owner inline errors from a failed Check call. */
  readonly checkErrors?: Readonly<Record<string, string>>
  readonly oneToken: boolean
  /** Two owners got the same id. */
  readonly twice: boolean
  readonly onId: (owner: string, id: string) => void
  readonly onOneToken: (one: boolean) => void
  readonly onCheck: (credential: string, owner: string) => void
}) {
  const [touched, setTouched] = useState<Readonly<Record<string, boolean>>>({})
  const [localError, setLocalError] = useState<Readonly<Record<string, string>>>({})
  const inputRefs = useRef<Record<string, HTMLInputElement | null>>({})
  const seenCounts = new Map<string, number>()
  for (const owner of owners) {
    const id = idFor(owner)
    if (id !== "") seenCounts.set(id, (seenCounts.get(id) ?? 0) + 1)
  }

  return (
    <div className="stack">
      {!oneToken &&
        owners.map((owner) => {
          const id = idFor(owner)
          const state = checks[id]
          const invalidFormat = id !== "" && !isCredentialId(id)
          const duplicated = twice && id !== "" && (seenCounts.get(id) ?? 0) > 1
          const rowError =
            localError[owner] ??
            checkErrors?.[owner] ??
            (invalidFormat && touched[owner] === true
              ? `Not a credential id: ${id}. Use lower-case letters, digits, dots, hyphens and underscores.`
              : duplicated
                ? "Each owner needs its own token, under its own credential id."
                : undefined)
          return (
            <Field
              key={owner}
              label={`Credential id of ${owner}'s token`}
              error={rowError}
              hint={
                id === "" && known.length > 0
                  ? `Ids scro knows: ${known.map((k) => withLabel(k, labels)).join(", ")}.`
                  : labels[id] !== undefined
                    ? `Labelled ${labels[id]} on the vault page.`
                    : undefined
              }
            >
              {(control) => (
                <div className="stack stack-sm">
                  <div className="inline-form">
                    <input
                      {...control}
                      ref={(el) => {
                        inputRefs.current[owner] = el
                      }}
                      value={id}
                      list="known-credentials"
                      onChange={(event) => {
                        onId(owner, event.target.value)
                        if (localError[owner] !== undefined) {
                          setLocalError((cur) => Object.fromEntries(Object.entries(cur).filter(([k]) => k !== owner)))
                        }
                      }}
                      onBlur={() => setTouched((cur) => ({ ...cur, [owner]: true }))}
                      autoCapitalize="none"
                      autoCorrect="off"
                      autoComplete="off"
                      spellCheck={false}
                      enterKeyHint="done"
                    />
                    <Button
                      disabled={state === "checking"}
                      onClick={() => {
                        if (!isCredentialId(id)) {
                          setTouched((cur) => ({ ...cur, [owner]: true }))
                          setLocalError((cur) => ({
                            ...cur,
                            [owner]:
                              id === ""
                                ? "Enter a credential id first."
                                : `Not a credential id: ${id}. Use lower-case letters, digits, dots, hyphens and underscores.`,
                          }))
                          const input = inputRefs.current[owner]
                          input?.focus()
                          input?.scrollIntoView({ block: "center" })
                          return
                        }
                        onCheck(id, owner)
                      }}
                    >
                      Check
                    </Button>
                  </div>
                  {state !== undefined && (
                    <p className={state !== "checking" && state.status === "unknown" ? "field-hint danger-text" : "field-hint"} role="status">
                      {checkWords(state, owner)}
                    </p>
                  )}
                </div>
              )}
            </Field>
          )
        })}
      <datalist id="known-credentials">
        {known.map((id) => (
          <option key={id} value={id}>
            {withLabel(id, labels)}
          </option>
        ))}
      </datalist>
      {twice && (
        <p className="field-error" role="alert">
          <Icon name="alert" />
          <span>Each owner needs its own token, under its own credential id.</span>
        </p>
      )}
      {owners.length === 1 && (
        <label className="check">
          <input type="checkbox" checked={oneToken} onChange={(event) => onOneToken(event.target.checked)} />
          <span>
            Skip this: the proxy process holds one token, and scro sends every request with it. You can map it later on the
            policy page.
          </span>
        </label>
      )}
    </div>
  )
}

const modeWords: ReadonlyArray<{ readonly mode: Mode | "locked"; readonly words: string }> = [
  { mode: "allow", words: "Allowed without asking" },
  { mode: "ask", words: "Asks you first" },
  { mode: "deny", words: "Denied" },
  { mode: "locked", words: "Denied in every policy" },
]

/**
 * What the first version adopts, by mode and category, for the owners and
 * tokens the person entered: the defaults read as a summary, not as changes.
 */
export function Adoption({ policy }: { readonly policy: Policy }) {
  const summary = adoptionSummary(policy)
  return (
    <div className="stack adoption">
      <p>
        On repos of {policy.owners.join(", ")}, the defaults you adopt decide each action like this.{" "}
        {(policy.credentials ?? []).length > 0
          ? "On other owners' repos, writes are denied: no token covers those owners."
          : "On other owners' repos, the writes allowed here ask you first, where your token reaches them at all."}
      </p>
      {modeWords.map(({ mode, words }) => {
        const shares = summary[mode]
        return shares.length === 0 ? null : (
          <section key={mode} className="stack stack-sm">
            <h3 className="row">
              <ModeBadge mode={mode} /> {words}
            </h3>
            <ul className="adoption-shares">
              {shares.map((share) => (
                <li key={share.title}>
                  {share.title}
                  <span className="muted">
                    {" "}
                    {share.count === share.of ? "all" : `${share.count} of ${share.of}`}
                  </span>
                </li>
              ))}
            </ul>
          </section>
        )
      })}
      {policy.credentials !== undefined && (
        <p>
          GitHub tokens: {policy.credentials.map((c) => `${c.credential} for ${c.owner}`).join(", ")}
          {policy.readCredential === undefined ? "; reads that name no owner are denied." : `; reads that name no owner use ${policy.readCredential}.`}
        </p>
      )}
    </div>
  )
}
