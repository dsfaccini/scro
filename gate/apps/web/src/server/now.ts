/**
 * The Now page's read (docs/design/in-force-now.md, C226): what holds beyond
 * the policy until a time, each row with its end and the one button that
 * ends it. Nothing else lists what is in force (R1). Waiting for you is the
 * waiting list's (`waiting.ts`, C253).
 *
 * - Allowed for now: grants (`until`) and approved requests the agent has
 *   not sent yet (`once`), each gate's.
 * - Blocked for now: agent blocks, denies that stand for an hour, every
 *   frozen branch GitHub does not show over that no agent asked to unfreeze,
 *   and a lock the person made.
 */
import { approvalDeadline, grantExpiresAt, loopholesOf } from "@scro/core"
import { GrantScope, grantLoophole, revealInvisible } from "@scro/core/github"
import { Clock, Effect, Option, Result, Schema } from "effect"
import type { FrozenBranchSummary } from "../lib/approval-api"
import { grantStillAsks } from "../lib/grant-words"
import type { NowNo, NowYes } from "../lib/now-api"
import { AgentBlocks } from "./approvals/agent-blocks"
import { expireOverdue } from "./approvals/approvals"
import { frozenSummaries } from "./approvals/handlers"
import { requestReachOf } from "./approvals/replace"
import { syncVaultStartOver } from "./approvals/start-over"
import { syncVaultBlocks } from "./approvals/vault-blocks"
import { approvedOnce } from "./approvals/store"
import { WebConfig } from "./config"
import { everyGate } from "./gate-registry"
import { respond } from "./http"
import { ProxyReads } from "./proxy-reads"
import type { VaultState } from "./proxy-vault-state"
import { protectedRead } from "./sessions"

const githubScope = Schema.decodeUnknownOption(GrantScope)

/** The freeze that holds a GitHub push grant back: its branch frozen in its repo. */
const holdOf = (scope: Option.Option<GrantScope>, frozen: ReadonlyArray<FrozenBranchSummary>): string | null => {
  if (Option.isNone(scope) || scope.value.action !== "git.push") return null
  const { repo, targets } = scope.value
  const branch = targets.branch
  if (branch === undefined) return null
  const f = frozen.find((f) => f.repo === repo && f.branch.toLowerCase() === branch.toLowerCase())
  return f === undefined ? null : `on hold: ${revealInvisible(f.branch)} is frozen for #${f.pr}`
}

/** A lock the person made with a passkey or on the VM, from a vault state read: under Blocked for now, since no agent's ask is in it. */
const personLockOf = (state: Option.Option<VaultState>): ReadonlyArray<NowNo> => {
  if (Option.isNone(state) || state.value.vault !== "locked") return []
  const by = state.value.locked_by
  return by === "passkey" || by === "local" ? [{ kind: "lock", lockedBy: by, since: Date.parse(state.value.since) }] : []
}

/** GET /api/now: what is allowed for now and what is blocked for now (protected read `gate.read` + `check-live`). */
export const getNow = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        const vault = Result.getSuccess(yield* (yield* ProxyReads).vaultState.fresh)
      if (Option.isSome(vault)) {
        yield* syncVaultStartOver(vault.value)
        yield* syncVaultBlocks(vault.value)
      }
      yield* expireOverdue
      const now = yield* Clock.currentTimeMillis
      const blocks = yield* AgentBlocks

      const frozen = yield* frozenSummaries
      const perGate = yield* everyGate((gate) =>
        Effect.gen(function* () {
          const grants = (yield* (yield* gate.grants).live(now)).map(({ grant, approvalId }): NowYes => {
            const github = gate.module.id === "github" ? githubScope(grant.scope) : Option.none()
            return {
              kind: "until",
              id: grant.id,
              gate: gate.module.id,
              agentId: grant.scope.agentId.toLowerCase(),
              ...(grant.scope.groupId === undefined ? {} : { groupId: grant.scope.groupId }),
              reach: gate.pages.grantReach(grant.scope),
              until: grantExpiresAt(grant),
              approvalId,
              action: grant.scope.action,
              stillAsks: Option.match(github, { onNone: () => [], onSome: grantStillAsks }),
              used: grant.used,
              uses: grant.scope.limit.uses,
              loopholes: Option.match(github, {
                onNone: () => loopholesOf(gate.module.rules, grant.scope.action),
                onSome: (scope) => {
                  const loophole = grantLoophole(scope)
                  return loophole === undefined ? [] : [{ action: scope.action, loophole }]
                },
              }),
              onHold: holdOf(github, frozen),
            }
          })
          const once = (yield* (yield* gate.approvals).listApproved(now)).map(
            (record): NowYes => ({
              kind: "once",
              id: record.id,
              gate: gate.module.id,
              agentId: record.agentId,
              reach: requestReachOf(gate, record),
              until: approvalDeadline(record.state) ?? now,
              approvalId: record.id,
              action: gate.module.intentSummary(record.intent).split(" ")[0] ?? "",
              stillAsks: [],
              used: null,
              uses: null,
              loopholes: [],
              onHold: null,
            }),
          )
          const denies = (yield* (yield* gate.approvals).listStanding(now)).map(
            (record): NowNo => ({
              kind: "deny",
              approvalId: record.id,
              agentId: record.agentId,
              reach: requestReachOf(gate, record),
              until: record.deniedUntil ?? now,
            }),
          )
          return { allowed: [...grants, ...once], denies }
        }),
      )
      const byAgentThenEnd = <A extends { readonly agentId: string; readonly until: number }>(a: A, b: A) =>
        a.agentId === b.agentId ? a.until - b.until : a.agentId < b.agentId ? -1 : 1
      const allowed = perGate.flatMap((g) => g.allowed).toSorted(byAgentThenEnd)
      const blocked: Array<NowNo> = [
        ...(yield* blocks.active(now)).map((b): NowNo => ({ kind: "block", agentId: b.agentId, until: b.until })),
        ...(yield* blocks.activeInstances(now)).map(
          (b): NowNo => ({ kind: "instance-block", instanceId: b.instanceId, agentId: b.agentId, until: b.until }),
        ),
        ...perGate.flatMap((g) => g.denies).toSorted((a, b) => (a.kind === "deny" && b.kind === "deny" ? byAgentThenEnd(a, b) : 0)),
        ...frozen.flatMap((freeze): ReadonlyArray<NowNo> => (freeze.unfreezeAskedBy === null ? [{ kind: "freeze", freeze }] : [])),
        ...personLockOf(vault),
      ]
      return Response.json({
        allowed,
        blocked,
        vaultUrl: yield* WebConfig.useSync((config) => config.vaultUrl ?? null),
        approvedOnce: yield* approvedOnce,
      })
    }),
    ),
  )
