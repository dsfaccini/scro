/**
 * Deny answers shaped like GitHub's errors, so `gh`, `git` and octokit print
 * the reason. For REST, `gh` prints the first line of `message` after the
 * status and the remaining lines below it, so the first line names the action
 * and target and the next lines say what to do.
 */
import type { DenyShape } from "@scro/core"
import {
  type ActionDecision,
  actionLabel,
  type ClassifiedAction,
  type CredentialChoice,
  type Decision,
  defaultBranchFailure,
  rerunRunFailure,
  lookupFailedNextStep,
  lookupFailure,
  type LongerWordCommand,
  longerWordCommands,
  Resolver,
  revealInvisible,
  targetLabel,
  type Targets,
} from "@scro/core/github"
import { Clock, Effect, Result } from "effect"

/** An authorize answer that denies, before the flow adds `pending_approval`. */
type DenyResponse = DenyShape

/** How the agent's client reads an error body. */
export type ErrorShape = "rest" | "graphql" | "git"

/**
 * The shape of a 4xx deny, for the requests `okDenyAnswer` does not answer:
 *
 * - `graphql`: `/graphql` reads `{"errors": [{"message": …}]}`.
 * - `git`: smart HTTP, `text/plain`. git prints only the status for a
 *   failed request, not the body.
 * - `rest`: everything else reads `{"message": …, "documentation_url": …}`.
 */
export const errorShapeOf = (url: string): ErrorShape => {
  const parsed = URL.parse(url)
  if (parsed === null) return "rest"
  if (parsed.pathname === "/graphql" || parsed.pathname === "/api/graphql") return "graphql"
  if (/\/(?:info\/refs|git-receive-pack|git-upload-pack)$/.test(parsed.pathname)) return "git"
  return "rest"
}

export const denyAnswer = (input: {
  readonly shape: ErrorShape
  readonly status: number
  readonly message: string
  readonly documentationUrl: string
}): DenyResponse => {
  switch (input.shape) {
    case "git":
      return {
        decision: "deny",
        status: input.status,
        content_type: "text/plain; charset=utf-8",
        body: `${input.message}\n`,
      }
    case "graphql":
      return {
        decision: "deny",
        status: input.status,
        content_type: "application/json; charset=utf-8",
        body: JSON.stringify({ errors: [{ type: "FORBIDDEN", message: input.message }] }),
      }
    case "rest":
      return {
        decision: "deny",
        status: input.status,
        content_type: "application/json; charset=utf-8",
        body: JSON.stringify({ message: input.message, documentation_url: input.documentationUrl }),
      }
  }
}

/** The request's path as sent, without the query: the proxy process matches the 200 shapes on it. */
const rawPath = (url: string): string => {
  const target = url.slice(url.indexOf("/", "https://".length))
  return target.split(/[?#]/, 1)[0] ?? ""
}

/** Characters a push rejection's reason keeps; git prints it on one line. */
const maxReasonLength = 1000

/**
 * The message as one `scro: …` line, for a push rejection's reason. Each
 * line becomes a sentence: a line that ends without a stop gets a period.
 */
const reasonLine = (message: string): string =>
  [
    ...`scro: ${message.replace(/^scro:?\s*/, "")}`
      .trim()
      .replace(/([.!?:;])?\s*\r?\n\s*/g, (_, stop: string | undefined) => `${stop ?? "."} `)
      .replace(/\p{Cc}+/gu, " "),
  ]
    .slice(0, maxReasonLength)
    .join("")

const pkt = (payload: Uint8Array): Uint8Array => {
  const out = new Uint8Array(payload.length + 4)
  out.set(new TextEncoder().encode((payload.length + 4).toString(16).padStart(4, "0")), 0)
  out.set(payload, 4)
  return out
}

const concat = (parts: ReadonlyArray<Uint8Array>): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}

const flush = new TextEncoder().encode("0000")
/** Largest pkt-line payload: 65520 bytes with the 4 length digits. */
const maxPktPayload = 65516
/** The proxy process's bound on a push rejection body. */
export const maxPushRejection = 64 * 1024

/** The ref names a receive-pack body updates, and whether its first command asks for side-band-64k. */
export const receivePackCommands = (body: Uint8Array): { readonly refs: ReadonlyArray<string>; readonly sideBand: boolean } => {
  const refs: Array<string> = []
  let sideBand = false
  let offset = 0
  while (offset + 4 <= body.length) {
    const header = new TextDecoder().decode(body.subarray(offset, offset + 4))
    const length = /^[0-9a-f]{4}$/.test(header) ? Number.parseInt(header, 16) : 0
    if (length < 4 || offset + length > body.length) break
    const line = new TextDecoder().decode(body.subarray(offset + 4, offset + length)).replace(/\n$/, "")
    offset += length
    const nul = line.indexOf("\0")
    const command = /^(?:[0-9a-f]{40}|[0-9a-f]{64}) (?:[0-9a-f]{40}|[0-9a-f]{64}) ([^\s\0]+)$/.exec(
      nul < 0 ? line : line.slice(0, nul),
    )
    if (command?.[1] === undefined) continue
    if (refs.length === 0 && nul >= 0) sideBand = line.slice(nul + 1).split(" ").includes("side-band-64k")
    refs.push(command[1])
  }
  return { refs, sideBand }
}

/**
 * A push rejection as git reads it (proxy D111, D187): a report-status of
 * `unpack ok` and one `ng <ref> scro: …` per ref the push updates, wrapped
 * in one side-band-64k band-1 packet when the client asked for it. `undefined`
 * when no ref update is readable or the answer would exceed 64 KiB.
 */
export const pushRejection = (body: Uint8Array, message: string): Uint8Array | undefined => {
  const { refs, sideBand } = receivePackCommands(body)
  if (refs.length === 0) return undefined
  const encoder = new TextEncoder()
  const reason = reasonLine(message)
  const report = concat([
    pkt(encoder.encode("unpack ok\n")),
    ...refs.map((ref) => pkt(encoder.encode(`ng ${ref} ${reason}\n`))),
    flush,
  ])
  if (sideBand && report.length >= maxPktPayload) return undefined
  const answer = sideBand ? concat([pkt(concat([new Uint8Array([1]), report])), flush]) : report
  return answer.length <= maxPushRejection ? answer : undefined
}

/**
 * The deny the proxy process returns with status 200 (its D111), so `gh` and `git`
 * print the reason: a GraphQL error for `POST /graphql`, a push rejection for
 * `POST …/git-receive-pack`. On a 4xx, `gh`'s typed GraphQL commands print the
 * body JSON-escaped and git prints only the status. `undefined` for any other
 * request, which keeps its 4xx deny.
 */
export const okDenyAnswer = (
  request: { readonly method: string; readonly url: string; readonly body: Uint8Array },
  message: string,
): DenyResponse | undefined => {
  if (request.method !== "POST") return undefined
  const path = rawPath(request.url)
  if (path === "/graphql") {
    const text = message.startsWith("scro") ? message : `scro: ${message}`
    return {
      decision: "deny",
      status: 200,
      content_type: "application/json",
      body: JSON.stringify({ errors: [{ message: text }] }),
    }
  }
  if (!path.endsWith("/git-receive-pack")) return undefined
  const rejection = pushRejection(request.body, message)
  return rejection === undefined
    ? undefined
    : {
        decision: "deny",
        status: 200,
        content_type: "application/x-git-receive-pack-result",
        body: new TextDecoder().decode(rejection),
      }
}

/**
 * The ask message's line for each chatops command the request carries only
 * inside a longer word (C445): the command and that word, as the matcher
 * compares it and cut. The word comes from the agent's own text and only the
 * agent reads it: the audit row and the request record keep no message.
 */
export const longerWordNotes = (decision: Decision): ReadonlyArray<string> =>
  longerWordCommands(decision.actions).map(longerWordNote)

const longerWordNote = ({ command, word, freezesPr }: LongerWordCommand): string =>
  `${command} sits inside the longer word "${word}"; scro asks anyway, since a workflow that tests the text with contains() fires on it.${freezesPr ? " Approving freezes the PR's head branch until the PR merges or closes, or you unfreeze it." : ""}`

/** `pr.merge on octo/hello#12 base main`. */
export const describeAction = (action: {
  readonly action: ActionDecision["action"]["action"]
  readonly operation?: string
  readonly targets: Targets
}): string => {
  const target = targetLabel(action.targets)
  return target === "" ? actionLabel(action) : `${actionLabel(action)} on ${target}`
}

/** Why scro could not classify a request: the request line, then the classifier's reason. */
export const unclassifiedMessage = (request: { readonly method: string; readonly url: string }, reason: string) =>
  `scro: denied ${request.method} ${revealInvisible(URL.parse(request.url)?.pathname ?? request.url)}: ${reason}`

/**
 * Before the first signed policy version scro knows no owners and no
 * tokens, so a refused token means setup is unfinished (persona-03 §9).
 */
export const beforeFirstPolicy = <C extends CredentialChoice>(
  choice: C,
  signed: boolean,
  origin: string,
): C | Extract<CredentialChoice, { readonly _tag: "Refused" }> =>
  choice._tag !== "Refused" || signed
    ? choice
    : {
        _tag: "Refused",
        message: `scro is not set up yet: no policy is signed, so scro knows no owners and no GitHub tokens\nTell the person to finish setup and sign the first policy at ${origin}/onboarding, then send the request again.`,
      }

/**
 * Why the default branch of `action`'s repo could not be looked up, and the
 * next step (`defaultBranchFailure`). It reads the lookup again: the call's
 * memo answers with the failure the classifier got, without a second fetch.
 */
export const defaultBranchLookup = (action: ClassifiedAction) =>
  Effect.gen(function* () {
    const { repo } = action.targets
    if (repo === undefined) return defaultBranchFailure("", undefined, 0)
    const looked = yield* Effect.result((yield* Resolver).defaultBranch(repo))
    return defaultBranchFailure(repo, Result.isFailure(looked) ? looked.failure : undefined, yield* Clock.currentTimeMillis)
  })

/**
 * Why the run a `workflow.rerun` repeats could not be looked up, and the next
 * step (`rerunRunFailure`); `undefined` for any other action or key. It reads
 * the lookup again, which the call's memo answers without a second fetch.
 */
export const rerunLookup = (action: ClassifiedAction, keys: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const { repo, runId } = action.targets
    if (action.action !== "workflow.rerun" || !keys.includes("event") || repo === undefined) return undefined
    const looked = runId === undefined ? undefined : yield* Effect.result((yield* Resolver).workflowRun(repo, runId))
    return rerunRunFailure(repo, runId, looked !== undefined && Result.isFailure(looked) ? looked.failure : undefined, yield* Clock.currentTimeMillis)
  })

/**
 * Why a lookup behind an unresolved target key failed, when the failure says
 * something beyond a missing target (rate limit, proxy 403, missing vaulted
 * credential, or another unavailable lookup with detail). Re-reads through the
 * call's memo without a second fetch; returns `undefined` when no memoized
 * failure explains it, so the caller falls back to `lookupFailedNextStep`.
 */
export const unresolvedLookup = (action: ClassifiedAction, keys: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const resolver = yield* Resolver
    const { nodeId, repo, pr, releaseId, labelId } = action.targets
    const effect =
      nodeId !== undefined && keys.some((k) => k === "repo" || k === "owner" || k === "branch" || k === "label" || k === "author" || k === "pr")
        ? Effect.asVoid(resolver.node(nodeId))
        : keys.includes("base") && repo !== undefined && pr !== undefined
          ? Effect.asVoid(resolver.pullRequest(repo, pr))
          : keys.includes("owner") && nodeId === undefined
            ? Effect.asVoid(resolver.viewer())
            : (keys.includes("tag") || keys.includes("sha")) && repo !== undefined && releaseId !== undefined
              ? Effect.asVoid(resolver.release(repo, releaseId))
              : keys.includes("label") && labelId !== undefined
                ? Effect.asVoid(resolver.labelNames([labelId]))
                : undefined
    if (effect === undefined) return undefined
    const looked = yield* Effect.result(effect)
    if (Result.isSuccess(looked)) return undefined
    const failure = looked.failure
    if (failure.retryAt === undefined && failure.retryable !== false && !(failure.reason === "unavailable" && failure.detail !== undefined)) {
      return undefined
    }
    return lookupFailure(failure, yield* Clock.currentTimeMillis)
  })

/**
 * Why the vaulted GitHub account for `action`'s repo could not be looked up,
 * and the next step. Reads the call's memo without a second fetch.
 */
export const viewerLookup = (action: ClassifiedAction) =>
  Effect.gen(function* () {
    const looked = yield* Effect.result((yield* Resolver).viewer(action.targets.repo))
    if (Result.isSuccess(looked)) return { why: undefined, next: lookupFailedNextStep }
    return lookupFailure(looked.failure, yield* Clock.currentTimeMillis)
  })

/** Why the policy denied a request, for the deny message. */
export const policyDenyMessage = (decision: Decision, request: { readonly method: string; readonly url: string }) =>
  Effect.gen(function* () {
    const denied = decision.actions.find((d) => d.mode === "deny")
    if (denied === undefined) {
      return `scro: denied ${request.method} ${revealInvisible(URL.parse(request.url)?.pathname ?? request.url)}: no action found in the request`
    }
    const what = describeAction(denied.action)
    switch (denied.because._tag) {
      case "Locked":
        return `scro: denied ${what}: the action is locked and no policy can allow it`
      case "Unresolved": {
        const rerun = yield* rerunLookup(denied.action, denied.because.keys)
        if (rerun !== undefined) {
          return `scro: denied ${what}: it could not look up the workflow run it repeats${rerun.why === undefined ? "" : `: ${rerun.why}`}\n${rerun.next}`
        }
        const failed = yield* unresolvedLookup(denied.action, denied.because.keys)
        if (failed !== undefined) {
          return `scro: denied ${what}: it could not look up its ${denied.because.keys.join(", ")} on GitHub${failed.why === undefined ? "" : `: ${failed.why}`}\n${failed.next}`
        }
        return `scro: denied ${what}: it could not look up its ${denied.because.keys.join(", ")} on GitHub\n${lookupFailedNextStep}`
      }
      case "Indeterminate": {
        if (denied.because.key === "defaultBranch") {
          const { why, next } = yield* defaultBranchLookup(denied.action)
          return `scro: denied ${what}: a policy rule needs the repo's default branch, and scro could not look it up${why === undefined ? "" : `: ${why}`}\n${next}`
        }
        if (denied.because.key === "viewer") {
          const { why, next } = yield* viewerLookup(denied.action)
          return `scro: denied ${what}: a policy rule needs the vaulted GitHub account, and scro could not look it up${why === undefined ? "" : `: ${why}`}\n${next}`
        }
        if (denied.because.key === "author") {
          return `scro: denied ${what}: rule ${denied.because.rule + 1} of the policy conditions on its author, and scro could not look it up on GitHub\n${lookupFailedNextStep}`
        }
        return `scro: denied ${what}: rule ${denied.because.rule + 1} of the policy conditions on its ${denied.because.key}, and the request names none\nSend a request that names its ${denied.because.key}, or ask the person whether that rule should cover requests without one.`
      }
      case "NoRule":
      case "Rules":
        return `scro: denied ${what}: the policy denies it`
    }
  })
