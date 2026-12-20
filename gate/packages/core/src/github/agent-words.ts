/**
 * Words the GitHub gate uses in what it tells an agent, beside the generic
 * ones of `../agent-words.ts`.
 */

import { agentTime } from "../agent-words"
import type { RepoName } from "./classified-action"
import type { ResolverError } from "./resolver"

export { agentTime, personSaid } from "../agent-words"

/**
 * The next step after scro could not read GitHub (persona-03 §7): a
 * target the request names may not exist, or GitHub or the proxy process did not
 * answer, which a retry may fix.
 */
export const lookupFailedNextStep =
  "If what the request names exists, GitHub or the proxy process did not answer: send the same request again in a minute, and tell the person if it fails again. If it does not exist, fix the request."

/** The next step after a lookup of something scro knows exists failed. */
export const retryNextStep =
  "GitHub or the proxy process did not answer: send the same request again in a minute, and tell the person if it fails again."

/** The next step after a lookup failed for a reason retrying unchanged cannot fix, such as a proxy 403 refusal. */
export const tellPersonNextStep = "Tell the person."

const proxyCodeNextStep = (failure: ResolverError): string | undefined => {
  switch (failure.proxyCode) {
    case "vault_locked":
      return "Tell the person to unlock the vault, then send the same request again."
    case "credential_retired":
    case "credential_unknown":
      if (failure.from === "read") return "Tell the person; the read credential is set on the policy page (GitHub tokens)."
      if (failure.from === "map") return "Tell the person; the owner's credential is set on the policy page (GitHub tokens)."
      return "Tell the person; the credential is not in the vault."
    case "credential_without_gate":
      return "Tell the person; the credential has no gate on the proxy process."
    case "gate_not_configured":
      return "Tell the person; the gate is not configured on the proxy process."
    case "fetch_path_refused":
    case "fetch_query_refused":
      return "Tell the person; the proxy process's fetch configuration refuses this lookup."
    case "allowlist_refused":
      return "Tell the person; the credential's allowlist on the proxy process refuses this lookup."
    case "budget_spent":
      return "Send the same request again in a minute."
    default:
      return undefined
  }
}

/**
 * Why a lookup failed, and the next step, as a deny names them: the limit
 * that refused it and when it frees up, a proxy refusal code,
 * a non-retryable refusal (proxy 403 or missing vaulted credential), or what
 * did not answer. Without `failure`, or with a failure that says nothing, it
 * is the retry.
 */
export const lookupFailure = (failure: ResolverError | undefined, now: number): { readonly why?: string; readonly next: string } => {
  if (failure?.retryAt !== undefined && failure.detail !== undefined) {
    const wait = failure.retryAt - now
    const until = wait < 60_000 ? `for ${Math.max(1, Math.ceil(wait / 1000))} s more` : `until ${agentTime(failure.retryAt, now, "up")}`
    return { why: `${failure.detail} ${until}`, next: "Send the same request again after that." }
  }
  const byCode = failure === undefined ? undefined : proxyCodeNextStep(failure)
  const next = byCode ?? (failure?.retryable === false ? tellPersonNextStep : retryNextStep)
  return failure?.detail === undefined ? { next } : { why: failure.detail, next }
}

/**
 * Why scro could not look up the run a `workflow.rerun` repeats, and the next
 * step (C247). A rerun of a job, a check run or a check suite names no run
 * scro can look up, and GitHub's 404 is no run of that id the vaulted token
 * can read: sending either again fails the same way. Any other failure is
 * `lookupFailure`'s.
 */
export const rerunRunFailure = (
  repo: RepoName,
  runId: number | undefined,
  failure: ResolverError | undefined,
  now: number,
): { readonly why?: string; readonly next: string } => {
  if (runId === undefined) {
    return {
      why: "a rerun of a job, a check run or a check suite names no workflow run scro can look up",
      next: "Rerun the workflow run by its id instead: gh run rerun <run-id>, with --failed for its failed jobs only.",
    }
  }
  if (failure?.reason === "not-found" && (failure.retryAt === undefined || failure.detail === undefined)) {
    return {
      why: `GitHub has no workflow run ${runId} in ${repo} that the vaulted token can read`,
      next: "Check the run id; sending the same request again fails the same way. If the id is right, tell the person scro cannot read that run.",
    }
  }
  return lookupFailure(failure, now)
}

/**
 * Why scro could not look up the default branch of `repo`, and the next
 * step: `lookupFailure`'s, or GitHub's 404 as no repo the vaulted token can
 * read.
 */
export const defaultBranchFailure = (
  repo: RepoName,
  failure: ResolverError | undefined,
  now: number,
): { readonly why?: string; readonly next: string } => {
  if (failure?.reason === "not-found" && (failure.retryAt === undefined || failure.detail === undefined)) {
    return {
      why: `GitHub has no repo ${repo} that the vaulted token can read`,
      next: "Check the repo name. If it is right, tell the person the vaulted token cannot read the repo.",
    }
  }
  return lookupFailure(failure, now)
}
