/**
 * Unfreeze requests (C229). An agent whose push a frozen branch denies asks
 * the person to unfreeze it with `scro request-unfreeze <repo>#<pr>`. The
 * first ask of a freeze notifies the person, and the notification opens the
 * vault page's Unfreeze, one passkey tap; the Now page's row says who asked.
 * A later ask of the same freeze notifies no one again. An ask changes
 * nothing an agent may do: unfreezing stays the person's.
 */
import { agentTime, revealInvisible, UnfreezeRequest, type UnfreezeRequested } from "@scro/core/github"
import { Clock, Effect, Option } from "effect"
import { Audit } from "../audit"
import { waitingId } from "../../lib/waiting-api"
import { WebConfig } from "../config"
import { type FrozenBranch, FrozenBranches, stillFrozen } from "../github/frozen-branches"
import { withFreshResolver } from "../github/read-through/resolver"
import { ApiError } from "../http"
import { Notifier } from "../notify/notifier"
import { agentJson, readBody } from "./handlers"
import type { AgentCall } from "./signature"

/**
 * Where the notice opens: the vault page's Unfreeze of this freeze, which
 * goes back to the Now page; the Now page when scro is not told the vault page.
 */
export const unfreezeLink = (vaultUrl: string | undefined, origin: string, f: FrozenBranch) => {
  if (vaultUrl === undefined) return `${origin}/approvals`
  const url = new URL(vaultUrl)
  url.hash = `unfreeze=${f.prRepo}/${f.pr}/${f.frozenAt}&return=/approvals`
  return url.href
}

const where = (f: FrozenBranch) => `${revealInvisible(f.branch)} in ${f.repo}`

/** POST /v1/agent/unfreeze-requests: asks the person to unfreeze the head branch of one PR. */
export const requestUnfreeze = (call: AgentCall) =>
  Effect.gen(function* () {
    const { repo, pr } = yield* readBody(UnfreezeRequest, call)
    const frozen = yield* FrozenBranches
    const notFrozen = new ApiError({ status: 404, message: `scro: no branch is frozen for ${repo}#${pr}: push again` })
    const now = yield* Clock.currentTimeMillis
    const reply = (f: FrozenBranch, asked: { readonly by: string; readonly at: number }, first: boolean) => {
      const who = asked.by === call.agentId ? "you" : `machine ${asked.by}`
      const message = first
        ? `scro: asked the person to unfreeze ${where(f)}; they got a notification. Push again once they unfreeze it.`
        : `scro: ${who} asked the person to unfreeze ${where(f)} at ${agentTime(asked.at, now)}, and they got a notification then. Push again once they unfreeze it.`
      const body: UnfreezeRequested = { repo: f.repo, branch: f.branch, askedAt: asked.at, askedBy: asked.by, message }
      return agentJson(body, { status: first ? 201 : 200 })
    }

    const [f] = yield* frozen.ofPullRequest(repo, pr)
    if (f === undefined) return yield* notFrozen
    if (f.unfreezeAsked !== undefined) return reply(f, f.unfreezeAsked, false)
    // As at a push: a freeze GitHub shows over ends here, and needs no ask.
    if (Option.isNone(yield* withFreshResolver(stillFrozen(f)))) return yield* notFrozen
    if (!(yield* frozen.askUnfreeze(f.prRepo, f.pr, f.frozenAt, call.agentId, now))) {
      // Another agent asked, or the PR froze again, since the read.
      const [again] = yield* frozen.ofPullRequest(repo, pr)
      if (again?.unfreezeAsked === undefined) return yield* notFrozen
      return reply(again, again.unfreezeAsked, false)
    }
    yield* (yield* Audit).record({
      kind: "branch.unfreeze_ask",
      gate: "github",
      agentId: call.agentId,
      data: { repo: f.repo, branch: f.branch, prRepo: f.prRepo, pr: f.pr },
    })
    const config = yield* WebConfig
    yield* (yield* Notifier).notify({
      kind: "unfreeze",
      title: `scro: unfreeze ${revealInvisible(f.branch)}?`,
      body: `machine ${call.agentId} asks you to unfreeze ${where(f)}, frozen for ${f.prRepo}#${f.pr}`,
      url: unfreezeLink(config.vaultUrl, config.origin, f),
      waits: [waitingId.unfreeze(f)],
    })
    return reply(f, { by: call.agentId, at: now }, true)
  })
