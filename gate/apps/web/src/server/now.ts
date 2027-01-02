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
import { AwsGrantScope } from "@scro/core/aws"
import { AzureGrantScope } from "@scro/core/azure"
import { CloudflareGrantScope } from "@scro/core/cloudflare"
import { FlyGrantScope } from "@scro/core/fly"
import { GcpGrantScope } from "@scro/core/gcp"
import { GrantScope, grantLoophole, revealInvisible } from "@scro/core/github"
import { WorkspaceGrantScope } from "@scro/core/googleworkspace"
import { HetznerGrantScope } from "@scro/core/hetzner"
import { LlmGrantScope } from "@scro/core/llm"
import { McpGrantScope } from "@scro/core/mcp"
import { PgGrantScope } from "@scro/core/pg"
import { PolarGrantScope } from "@scro/core/polar"
import { RailwayGrantScope } from "@scro/core/railway"
import { SlackGrantScope } from "@scro/core/slack"
import { SsbrokerGrantScope } from "@scro/core/ssbroker"
import { SshGrantScope } from "@scro/core/ssh"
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
const awsScope = Schema.decodeUnknownOption(AwsGrantScope)
const azureScope = Schema.decodeUnknownOption(AzureGrantScope)
const cloudflareScope = Schema.decodeUnknownOption(CloudflareGrantScope)
const flyScope = Schema.decodeUnknownOption(FlyGrantScope)
const gcpScope = Schema.decodeUnknownOption(GcpGrantScope)
const workspaceScope = Schema.decodeUnknownOption(WorkspaceGrantScope)
const hetznerScope = Schema.decodeUnknownOption(HetznerGrantScope)
const llmScope = Schema.decodeUnknownOption(LlmGrantScope)
const mcpScope = Schema.decodeUnknownOption(McpGrantScope)
const pgScope = Schema.decodeUnknownOption(PgGrantScope)
const polarScope = Schema.decodeUnknownOption(PolarGrantScope)
const railwayScope = Schema.decodeUnknownOption(RailwayGrantScope)
const slackScope = Schema.decodeUnknownOption(SlackGrantScope)
const sshScope = Schema.decodeUnknownOption(SshGrantScope)
const ssbrokerScope = Schema.decodeUnknownOption(SsbrokerGrantScope)

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v)

const putStr = (out: Record<string, string>, key: string, val: unknown) => {
  if (typeof val === "string") {
    const trimmed = val.trim()
    if (trimmed !== "") out[key] = trimmed
  }
}

const putVal = (out: Record<string, string>, key: string, val: unknown) => {
  if (typeof val === "string") putStr(out, key, val)
  else if (typeof val === "boolean" || typeof val === "number") out[key] = String(val)
}

const putCommonBounds = (out: Record<string, string>, scope: { readonly agentId?: unknown; readonly groupId?: unknown }) => {
  if (typeof scope.agentId === "string" && scope.agentId.trim() !== "") {
    out["agent"] = scope.agentId.trim().toLowerCase()
  }
  putStr(out, "groupId", scope.groupId)
}

const awsArnTargetKeys: ReadonlyArray<string> = [
  "bucket",
  "secret",
  "parameter",
  "key",
  "role",
  "instance",
  "resource",
  "guardrail",
  "model",
  "logGroup",
  "vpc",
  "subnet",
  "securityGroup",
  "user",
  "group",
  "policy",
  "provider",
  "document",
  "command",
  "destination",
  "image",
  "job",
  "keyPair",
  "setting",
  "snapshot",
  "volume",
  "window",
]

const extractAwsTargets = (targets: Record<string, unknown>): { readonly resource?: string; readonly region?: string } => {
  let resource: string | undefined
  let region: string | undefined
  for (const key of awsArnTargetKeys) {
    const val = targets[key]
    if (!isRecord(val)) continue
    if (resource === undefined && typeof val["arn"] === "string" && val["arn"].trim() !== "") {
      resource = val["arn"].trim()
    }
    if (region === undefined && typeof val["region"] === "string" && val["region"].trim() !== "") {
      region = val["region"].trim()
    }
  }
  if (resource === undefined) {
    for (const key of awsArnTargetKeys) {
      const val = targets[key]
      if (!isRecord(val)) continue
      if (typeof val["name"] === "string" && val["name"].trim() !== "") {
        resource = val["name"].trim()
        break
      }
      if (typeof val["id"] === "string" && val["id"].trim() !== "") {
        resource = val["id"].trim()
        break
      }
    }
  }
  return {
    ...(resource === undefined ? {} : { resource }),
    ...(region === undefined ? {} : { region }),
  }
}

const fallbackTargetKeys: ReadonlyArray<string> = [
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

/**
 * Gate-aware extractor over decoded `GrantScope` objects so the Active Grants
 * bridge displays structured chips and prefills the Policy Rule Builder without
 * silently dropping machine, resource, place, pin, or boolean safety bounds.
 */
export const extractGrantTargets = (scope: unknown, gateId?: string): Readonly<Record<string, string>> => {
  if (!isRecord(scope)) return {}
  const out: Record<string, string> = {}
  putCommonBounds(out, scope)

  if (gateId === "github") {
    const decoded = githubScope(scope)
    if (Option.isSome(decoded)) {
      const s = decoded.value
      putStr(out, "repo", s.repo)
      if (s.wholeRepo) out["wholeRepo"] = "true"
      if (s.anyCommit === true) out["anyCommit"] = "true"
      if (s.anyWorkflow === true) out["anyWorkflow"] = "true"
      if (s.anyRef === true) out["anyRef"] = "true"
      for (const [k, v] of Object.entries(s.targets)) {
        putVal(out, k, v)
      }
      return out
    }
  }

  if (gateId === "aws") {
    const decoded = awsScope(scope)
    if (Option.isSome(decoded)) {
      const s = decoded.value
      putStr(out, "account", s.account)
      const awsTargets = extractAwsTargets(s.targets)
      if (awsTargets.region !== undefined) out["region"] = awsTargets.region
      if (awsTargets.resource !== undefined) out["resource"] = awsTargets.resource
      putStr(out, "keyPrefix", s.keyPrefix)
      putStr(out, "baseModel", s.baseModel)
      if (s.modelMatch !== undefined && s.modelMatch !== "exact") out["modelMatch"] = s.modelMatch
      if (s.regionMatch !== undefined && s.regionMatch !== "exact") out["regionMatch"] = s.regionMatch
      if (s.operationMatch !== undefined && s.operationMatch !== "exact") out["operationMatch"] = s.operationMatch
      putVal(out, "createsOnly", s.facts.createsOnly)
      putStr(out, "unplacedRole", s.facts.unplacedRole)
      putVal(out, "bypassesGovernance", s.facts.bypassesGovernance)
      putVal(out, "decrypts", s.facts.decrypts)
      putStr(out, "versionId", s.facts.versionId)
      putStr(out, "versionStage", s.facts.versionStage)
      putVal(out, "recursive", s.facts.recursive)
      putVal(out, "dryRun", s.facts.dryRun)
      if (s.facts.settings !== undefined && s.facts.settings.length > 0) out["settings"] = s.facts.settings.join(", ")
      if (s.facts.parameterFilters !== undefined && s.facts.parameterFilters.length > 0) {
        out["parameterFilters"] = s.facts.parameterFilters.join(", ")
      }
      putStr(out, "parameterVersion", s.facts.parameterVersion)
      if (s.facts.selectorKinds !== undefined && s.facts.selectorKinds.length > 0) {
        out["selectorKinds"] = s.facts.selectorKinds.join(", ")
      }
      return out
    }
  }

  if (gateId === "azure") {
    const decoded = azureScope(scope)
    if (Option.isSome(decoded)) {
      const s = decoded.value
      putStr(out, "subscription", s.place.subscription)
      putStr(out, "resourceGroup", s.place.resourceGroup)
      putStr(out, "vault", s.place.vault)
      putStr(out, "resource", s.resource)
      putStr(out, "rbacOperation", s.rbacOperation)
      return out
    }
  }

  if (gateId === "cloudflare") {
    const decoded = cloudflareScope(scope)
    if (Option.isSome(decoded)) {
      const s = decoded.value
      for (const [k, v] of Object.entries(s.targets)) {
        putVal(out, k, v)
      }
      if (s.resources !== undefined && s.resources.length > 0) {
        out["resources"] = s.resources.join(", ")
      }
      putStr(out, "deletes", s.deletes)
      return out
    }
  }

  if (gateId === "mcp") {
    const decoded = mcpScope(scope)
    if (Option.isSome(decoded)) {
      const s = decoded.value
      putStr(out, "credential", s.credential)
      if (s.width === "tool") putStr(out, "tool", s.target)
      else if (s.width === "uri" || s.width === "uriPrefix") putStr(out, "uri", s.target)
      else if (s.width === "prompt") putStr(out, "prompt", s.target)
      putStr(out, "schemaSha256", s.schemaSha256)
      return out
    }
  }

  if (gateId === "slack") {
    const decoded = slackScope(scope)
    if (Option.isSome(decoded)) {
      const s = decoded.value
      putStr(out, "workspace", s.workspace)
      putStr(out, "conversation", s.conversation)
      putStr(out, "audience", s.audience)
      putStr(out, "thread", s.thread)
      if (s.broadcast === true) out["broadcast"] = "true"
      if (s.postAndEdit === true) out["postAndEdit"] = "true"
      putStr(out, "method", s.method)
      putStr(out, "file", s.file)
      putStr(out, "resource", s.resource)
      return out
    }
  }

  if (gateId === "googleworkspace") {
    const decoded = workspaceScope(scope)
    if (Option.isSome(decoded)) {
      const s = decoded.value
      for (const [k, v] of Object.entries(s.targets)) {
        putVal(out, k, v)
      }
      putStr(out, "method", s.method)
      putStr(out, "resource", s.resource)
      return out
    }
  }

  if (gateId === "polar") {
    const decoded = polarScope(scope)
    if (Option.isSome(decoded)) {
      const s = decoded.value
      putStr(out, "credential", s.credential)
      putStr(out, "customer", s.customer)
      putStr(out, "product", s.product)
      putStr(out, "benefit", s.benefit)
      putStr(out, "item", s.item)
      putStr(out, "currency", s.currency)
      putVal(out, "maxAmount", s.maxAmount)
      putStr(out, "change", s.change)
      putVal(out, "revokeBenefits", s.revokeBenefits)
      putStr(out, "paymentMethodId", s.paymentMethodId)
      return out
    }
  }

  if (gateId === "fly") {
    const decoded = flyScope(scope)
    if (Option.isSome(decoded)) {
      const s = decoded.value
      putStr(out, "org", s.targets.org)
      putStr(out, "app", s.targets.app)
      putStr(out, "resource", s.targets.resource)
      putStr(out, "deletes", s.deletes)
      return out
    }
  }

  if (gateId === "gcp") {
    const decoded = gcpScope(scope)
    if (Option.isSome(decoded)) {
      const s = decoded.value
      for (const [k, v] of Object.entries(s.targets)) {
        putVal(out, k, v)
      }
      putStr(out, "resource", s.resource)
      if (s.modelMatch !== undefined && s.modelMatch !== "exact") out["modelMatch"] = s.modelMatch
      if (s.locationMatch !== undefined && s.locationMatch !== "exact") out["locationMatch"] = s.locationMatch
      return out
    }
  }

  if (gateId === "hetzner") {
    const decoded = hetznerScope(scope)
    if (Option.isSome(decoded)) {
      const s = decoded.value
      putStr(out, "server", s.server)
      putStr(out, "prefix", s.prefix)
      putStr(out, "serverType", s.serverType)
      putStr(out, "location", s.location)
      if (s.pairedDelete === true) out["pairedDelete"] = "true"
      putStr(out, "bodyHmac", s.bodyHmac)
      putStr(out, "bodyNoNameHmac", s.bodyNoNameHmac)
      putStr(out, "deletes", s.deletes)
      return out
    }
  }

  if (gateId === "llm") {
    const decoded = llmScope(scope)
    if (Option.isSome(decoded)) {
      const s = decoded.value
      putStr(out, "provider", s.targets.provider)
      putStr(out, "model", s.targets.model)
      return out
    }
  }

  if (gateId === "pg") {
    const decoded = pgScope(scope)
    if (Option.isSome(decoded)) {
      const s = decoded.value
      putStr(out, "targetId", s.targetId)
      putStr(out, "operationId", s.operationId)
      return out
    }
  }

  if (gateId === "ssh") {
    const decoded = sshScope(scope)
    if (Option.isSome(decoded)) {
      const s = decoded.value
      putStr(out, "targetId", s.targetId)
      putStr(out, "remoteUser", s.remoteUser)
      putStr(out, "credentialId", s.credentialId)
      return out
    }
  }

  if (gateId === "railway") {
    const decoded = railwayScope(scope)
    if (Option.isSome(decoded)) {
      const s = decoded.value
      for (const [k, v] of Object.entries(s.targets)) {
        putVal(out, k, v)
      }
      putStr(out, "deletes", s.deletes)
      return out
    }
  }

  if (gateId === "ssbroker") {
    const decoded = ssbrokerScope(scope)
    if (Option.isSome(decoded)) {
      const s = decoded.value
      putStr(out, "broker", s.broker)
      putStr(out, "host", s.host)
      if (s.action === "broker.machine.enroll") {
        putStr(out, "tier", s.tier)
        out["projects"] = typeof s.projects === "string" ? s.projects : s.projects.join(", ")
        out["expiresAtMs"] = String(s.expiresAtMs)
      }
      return out
    }
  }

  // Fallback for tests or gates without a custom decoder above.
  for (const key of fallbackTargetKeys) {
    putStr(out, key, scope[key])
  }
  const nested = scope["targets"]
  if (isRecord(nested)) {
    for (const [key, val] of Object.entries(nested)) {
      if (!Object.hasOwn(out, key)) putVal(out, key, val)
    }
  }
  const place = scope["place"]
  if (isRecord(place)) {
    for (const [key, val] of Object.entries(place)) {
      if (!Object.hasOwn(out, key)) putStr(out, key, val)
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
            const extractedTargets = extractGrantTargets(grant.scope, gate.module.id)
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
