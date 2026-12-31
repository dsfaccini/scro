import { type CloudflarePolicy, cloudflareSeveralWorkersActions, cloudflareWorkerDimension, isCloudflareWorker, withCloudflareWorkerRules } from "@scro/core/cloudflare"
import { type Mode, revealInvisible } from "@scro/core"
import { useState } from "react"
import type { PolicyInForce } from "../lib/api"
import { Button, Card, Field } from "./ui"

/** What the person picked on the card so far. */
export interface WorkerRules {
  readonly account: string | null
  readonly action: (typeof cloudflareSeveralWorkersActions)[number]
  readonly mode: Mode
  readonly workers: ReadonlyArray<string>
  readonly typed: string
}

export const newWorkerRules: WorkerRules = { account: null, action: "worker.deploy", mode: "ask", workers: [], typed: "" }

const modes: ReadonlyArray<Mode> = ["allow", "ask", "deny"]
const nameOf = (worker: string): string => worker.replace(/^worker\//, "")

/** The Workers typed by name, or what is wrong with them. */
export const typedWorkers = (typed: string): { readonly workers: ReadonlyArray<string> } | { readonly problem: string } => {
  const names = [...new Set(typed.split(/[\s,]+/).filter((name) => name !== ""))]
  const invalid = names.find((name) => !isCloudflareWorker(`worker/${name}`))
  return invalid === undefined
    ? { workers: names.map((name) => `worker/${name}`) }
    : { problem: `${revealInvisible(invalid)} is not a Worker name. Start with a lowercase letter, a digit or _, then use those and -.` }
}

/**
 * One rule for each of several Workers (C-observed-values): the person checks
 * the ones scro knows, types others, and reviews the policy change. Shown
 * once scro knows an account, which a rule must name.
 */
export function WorkerRulesCard({
  policy,
  observed,
  busy,
  picked,
  onPicked,
  review,
}: {
  readonly policy: CloudflarePolicy
  readonly observed: NonNullable<PolicyInForce["observed"]>
  readonly busy: boolean
  readonly picked: WorkerRules
  readonly onPicked: (picked: WorkerRules) => void
  readonly review: (next: CloudflarePolicy) => void
}) {
  const [problem, setProblem] = useState<string | null>(null)
  const known = observed.filter((v) => v.dimension === cloudflareWorkerDimension.dimension)
  const accounts = [...new Set(known.map((v) => v.partition))]
  const account = accounts.find((a) => a === picked.account) ?? accounts[0]
  if (account === undefined) return null
  const change = (next: Partial<WorkerRules>) => {
    setProblem(null)
    onPicked({ ...picked, ...next })
  }
  const offered = known.flatMap((v) => (v.partition === account ? [v.value] : []))
  return (
    <Card title="Rules for several Workers" about="Adds or changes one rule for each Worker you name. You read the change next, then sign it.">
      <form
        className="stack stack-sm"
        noValidate
        onSubmit={(event) => {
          event.preventDefault()
          const typed = typedWorkers(picked.typed)
          if ("problem" in typed) return setProblem(typed.problem)
          const workers = [...new Set([...picked.workers.filter((w) => offered.includes(w)), ...typed.workers])]
          if (workers.length === 0) return setProblem("Pick or type a Worker first.")
          review(withCloudflareWorkerRules(policy, { action: picked.action, account, workers, mode: picked.mode }))
        }}
      >
        <Field label="Mode">
          {(control) => (
            <select {...control} value={picked.mode} disabled={busy} onChange={(event) => change({ mode: modes.find((m) => m === event.target.value) ?? picked.mode })}>
              {modes.map((mode) => (
                <option key={mode}>{mode}</option>
              ))}
            </select>
          )}
        </Field>
        <Field label="Action">
          {(control) => (
            <select
              {...control}
              value={picked.action}
              disabled={busy}
              onChange={(event) => change({ action: cloudflareSeveralWorkersActions.find((a) => a === event.target.value) ?? picked.action })}
            >
              {cloudflareSeveralWorkersActions.map((action) => (
                <option key={action}>{action}</option>
              ))}
            </select>
          )}
        </Field>
        <Field label="Account">
          {(control) => (
            <select {...control} value={account} disabled={busy} onChange={(event) => change({ account: event.target.value, workers: [] })}>
              {accounts.map((a) => (
                <option key={a}>{a}</option>
              ))}
            </select>
          )}
        </Field>
        <fieldset className="several">
          <legend className="field-label">Workers</legend>
          {offered.map((worker) => (
            <label key={worker} className="several-row">
              <input
                type="checkbox"
                checked={picked.workers.includes(worker)}
                disabled={busy}
                onChange={(event) => change({ workers: event.target.checked ? [...picked.workers, worker] : picked.workers.filter((w) => w !== worker) })}
              />
              <span className="several-name" translate="no">
                {revealInvisible(nameOf(worker))}
              </span>
            </label>
          ))}
        </fieldset>
        <Field label="Other Workers, by name" error={problem ?? undefined}>
          {(control) => (
            <input
              {...control}
              type="text"
              autoCapitalize="none"
              autoCorrect="off"
              autoComplete="off"
              spellCheck={false}
              placeholder="billing, shop"
              value={picked.typed}
              disabled={busy}
              onChange={(event) => change({ typed: event.target.value })}
            />
          )}
        </Field>
        <div className="actions">
          <Button type="submit" disabled={busy}>
            Review changes
          </Button>
        </div>
      </form>
    </Card>
  )
}
