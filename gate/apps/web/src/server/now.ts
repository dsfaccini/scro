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
import { approvalDeadline, canonicalJson, grantExpiresAt, loopholesOf } from "@scro/core"
import { GrantScope, grantLoophole, revealInvisible } from "@scro/core/github"
import { Clock, Effect, Option, Result, Schema } from "effect"
import type { FrozenBranchSummary } from "../lib/approval-api"
import { grantStillAsks } from "../lib/grant-words"
import type { NowAllowed, NowBundle, NowBundleMember, NowNo, NowYes } from "../lib/now-api"
import { AgentBlocks } from "./approvals/agent-blocks"
import { expireOverdue } from "./approvals/approvals"
import { GrantBundles } from "./bundles/store"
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

const scopeTargetKeys: ReadonlyArray<string> = [
  "repo",
  "account",
  "zone",
  "resource",
  "project",
  "location",
  "region",
  "subscription",
  "resourceGroup",
  "vault",
  "workspace",
  "environment",
  "service",
  "org",
  "app",
  "server",
  "conversation",
  "broker",
  "host",
  "tier",
  "customer",
  "product",
  "benefit",
  "provider",
  "model",
  "credential",
  "tool",
  "uri",
  "prompt",
]

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v)

/**
 * Extracts string target fields from a grant's decoded scope so the Active
 * Grants bridge can display structured chips and prefill the Policy Rule
 * Builder without parsing freeform prose.
 */
export const extractGrantTargets = (scope: unknown): Readonly<Record<string, string>> => {
  if (!isRecord(scope)) return {}
  const out: Record<string, string> = {}
  for (const key of scopeTargetKeys) {
    const val = scope[key]
    if (typeof val === "string" && val.trim() !== "") {
      out[key] = val.trim()
    }
  }
  const nested = scope["targets"]
  if (isRecord(nested)) {
    for (const [key, val] of Object.entries(nested)) {
      if (typeof val === "string" && val.trim() !== "" && !Object.hasOwn(out, key)) {
        out[key] = val.trim()
      }
    }
  }
  return out
}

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

      const bundlesOpt = yield* Effect.serviceOption(GrantBundles)
      if (Option.isSome(bundlesOpt)) yield* bundlesOpt.value.expireOverdue
      const frozen = yield* frozenSummaries
      const perGate = yield* everyGate((gate) =>
        Effect.gen(function* () {
          // Bundle-minted grants are grouped under their NowBundle card, never emitted as duplicate NowYes rows.
          const grants = (yield* (yield* gate.grants).live(now))
            .filter(({ bundleActivationId }) => bundleActivationId === null || bundleActivationId === undefined)
            .map(({ grant, approvalId }): NowYes => {
            const github = gate.module.id === "github" ? githubScope(grant.scope) : Option.none()
            const extractedTargets = extractGrantTargets(grant.scope)
            return {
              kind: "until",
              id: grant.id,
              gate: gate.module.id,
              agentId: grant.scope.agentId.toLowerCase(),
              ...(grant.scope.groupId === undefined ? {} : { groupId: grant.scope.groupId }),
              reach: gate.pages.grantReach(grant.scope),
              until: grantExpiresAt(grant),
              approvalId: approvalId ?? grant.id,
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
              ...(Object.keys(extractedTargets).length === 0 ? {} : { targets: extractedTargets }),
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
      const bundleCards: Array<NowBundle> = []
      if (Option.isSome(bundlesOpt)) {
        const activeActs = yield* bundlesOpt.value.listActiveActivations(now)
        for (const act of activeActs) {
          const grantRows = yield* bundlesOpt.value.memberGrantsFor(act.id)
          const grantByGateAction = new Map<string, (typeof grantRows)[number]>()
          for (const g of grantRows) {
            grantByGateAction.set(`${g.gate}\n${g.scope}`, g)
          }
          const usedGrantIds = new Set<string>()
          const members: Array<NowBundleMember> = []
          let maxUntil = 0
          let activeCount = 0
          let anyHold: string | null = null
          for (const m of act.members) {
            if (m.disposition === "already_allowed") {
              members.push({
                memberKey: m.memberKey,
                gate: m.gate,
                action: m.action,
                reach: `${m.gate} ${m.action} (already allowed)`,
                until: act.decidedAt ?? act.createdAt,
                used: null,
                uses: null,
                status: "already_allowed",
                onHold: null,
              })
              continue
            }
            const encodedScope = m.scope === null ? Result.fail(new Error("null scope")) : canonicalJson(m.scope)
            const g =
              Result.isSuccess(encodedScope)
                ? grantRows.find(
                    (row) => !usedGrantIds.has(row.id) && row.gate === m.gate && row.scope === encodedScope.success,
                  )
                : grantRows.find(
                    (row) => !usedGrantIds.has(row.id) && row.gate === m.gate && row.scope.includes(`"action":"${m.action}"`),
                  )
            if (g !== undefined) usedGrantIds.add(g.id)
            const live = g !== undefined && g.revoked_at === null && g.expires_at > now && g.used < g.uses
            const ghScope = g !== undefined && g.gate === "github" ? githubScope(JSON.parse(g.scope)) : Option.none()
            const onHold = holdOf(ghScope, frozen)
            if (live && g !== undefined) {
              activeCount += 1
              if (g.expires_at > maxUntil) maxUntil = g.expires_at
              if (anyHold === null && onHold !== null) anyHold = onHold
            }
            members.push({
              memberKey: m.memberKey,
              gate: m.gate,
              action: m.action,
              reach: `${m.gate} ${m.action}`,
              until: g?.expires_at ?? act.decidedAt ?? now,
              used: g?.used ?? null,
              uses: g?.uses ?? m.limit.uses,
              status: live ? "active" : "ended",
              ...(live || g === undefined
                ? {}
                : { endedReason: g.revoke_reason ?? (g.used >= g.uses ? "used-up" : "ran-out") }),
              onHold,
            })
          }
          if (activeCount > 0) {
            bundleCards.push({
              kind: "bundle",
              id: act.id,
              activationId: act.id,
              templateName: act.templateName,
              templateVersion: act.templateVersion,
              agentId: act.agentId.toLowerCase(),
              ...(act.groupId === null ? {} : { groupId: act.groupId }),
              until: maxUntil,
              activeCount,
              onHold: anyHold,
              members,
            })
          }
        }
      }
      const allowed: ReadonlyArray<NowAllowed> = [...perGate.flatMap((g) => g.allowed), ...bundleCards].toSorted(byAgentThenEnd)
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
