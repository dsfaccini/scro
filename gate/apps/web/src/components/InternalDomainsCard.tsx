import { workspaceConsumerDomain, WorkspaceDomain, type WorkspacePolicy } from "@scro/core/googleworkspace"
import { Schema } from "effect"
import { type ReactNode, useEffect, useRef, useState } from "react"
import { Icon } from "./icons"
import { Button, Card } from "./ui"

const isDomain = Schema.is(WorkspaceDomain)

/** What a typed list of domains adds to `current`, or what is wrong with it. */
export const domainsToAdd = (
  current: ReadonlyArray<string>,
  typed: string,
): { readonly domains: ReadonlyArray<string> } | { readonly problem: string } => {
  const names = [...new Set(typed.toLowerCase().split(/[\s,]+/).map((name) => name.replace(/^@/, "")).filter((name) => name !== ""))]
  if (names.length === 0) return { problem: "Enter a domain first." }
  const invalid = names.find((name) => !isDomain(name))
  if (invalid !== undefined) return { problem: `${invalid} is not a domain. Enter one such as example.com.` }
  const consumer = names.find(workspaceConsumerDomain)
  if (consumer !== undefined) return { problem: `Anyone can get an address at ${consumer}, so it cannot be internal.` }
  const added = names.filter((name) => !current.includes(name))
  return added.length === 0 ? { problem: `${names.join(", ")} is already listed.` } : { domains: added }
}

/**
 * The Google Workspace policy's internal domains, which only the person
 * edits. Each change opens the policy review; nothing changes until a
 * passkey signs it.
 */
export function InternalDomainsCard({
  policy,
  suggested,
  busy,
  failure,
  typed,
  onTyped,
  review,
}: {
  readonly policy: WorkspacePolicy
  /** Domains of the accounts in use that the policy does not list. */
  readonly suggested: ReadonlyArray<string>
  readonly busy: boolean
  /** Why the last review did not open. */
  readonly failure: ReactNode
  readonly typed: string
  readonly onTyped: (typed: string) => void
  readonly review: (next: WorkspacePolicy) => void
}) {
  const [problem, setProblem] = useState<string | null>(null)
  const input = useRef<HTMLInputElement>(null)
  const { internalDomains } = policy
  const offered = suggested.filter((domain) => !internalDomains.includes(domain))
  // A domain signed since is no longer something to add.
  useEffect(() => {
    if (internalDomains.includes(typed.trim().toLowerCase().replace(/^@/, ""))) onTyped("")
    // Only a new list clears the field, never the typing.
  }, [internalDomains])
  const save = (domains: ReadonlyArray<string>) => {
    setProblem(null)
    review({ ...policy, internalDomains: domains })
  }
  const remove = (domain: string) => {
    if (policy.rules.some((rule) => rule.mode === "allow" && rule.when?.recipientDomain === domain)) {
      setProblem(`A rule allows mail to anyone at ${domain}. Remove that rule first.`)
      return
    }
    save(internalDomains.filter((d) => d !== domain))
  }
  return (
    <Card
      title="Internal domains"
      about="Your own organization's domains. Approvals mark every other recipient external, and offer “anyone at this domain” only for a domain listed here. An internal address can still be a group with outside members, or forward its mail."
    >
      <div className="stack stack-sm">
        {internalDomains.length === 0 ? (
          <p className="muted">None. Every recipient is external.</p>
        ) : (
          <ul className="chips">
            {internalDomains.map((domain) => (
              <li key={domain} className="chip">
                <code translate="no">{domain}</code>
                <button type="button" aria-label={`Remove internal domain ${domain}`} disabled={busy} onClick={() => remove(domain)}>
                  <Icon name="x" />
                </button>
              </li>
            ))}
          </ul>
        )}
        <form
          className="inline-form"
          noValidate
          onSubmit={(event) => {
            event.preventDefault()
            const added = domainsToAdd(internalDomains, typed)
            if ("problem" in added) {
              setProblem(added.problem)
              input.current?.focus()
              return
            }
            save([...internalDomains, ...added.domains])
          }}
        >
          <input
            ref={input}
            aria-label="New internal domain"
            aria-invalid={problem !== null || undefined}
            aria-describedby={problem === null ? undefined : "internal-domain-problem"}
            value={typed}
            onChange={(event) => {
              onTyped(event.target.value)
              setProblem(null)
            }}
            placeholder="example.com"
            inputMode="url"
            autoCapitalize="none"
            autoCorrect="off"
            autoComplete="off"
            spellCheck={false}
            enterKeyHint="done"
          />
          <Button type="submit" icon="plus" disabled={busy}>
            Add
          </Button>
        </form>
        {problem !== null && (
          <p className="field-error" id="internal-domain-problem" role="alert">
            <Icon name="alert" />
            <span>{problem}</span>
          </p>
        )}
        {failure}
        {offered.map((domain) => (
          <div key={domain}>
            <Button icon="plus" disabled={busy} onClick={() => save([...internalDomains, domain])}>
              Add {domain}, your account's domain
            </Button>
          </div>
        ))}
      </div>
    </Card>
  )
}
