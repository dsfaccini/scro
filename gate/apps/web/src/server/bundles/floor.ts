/**
 * Cross-gate bundle member validation and policy-floor evaluation
 * (`docs/design/grant-bundles.md` §4, §6; `decisions/grant-bundles.md`).
 *
 * Uses each served gate's real `GateModule`, `grantScopeJson`,
 * `evaluateActionWorkWith`, `grantCapForWith`, `grantExclusions`,
 * `onlyThePerson`, `grantLoophole`, and standing-deny checks. Fails closed on
 * any unknown gate, invalid scope, missing exclusion, `grantCap = "none"`,
 * locked action, standing deny, or limit exceeding cap.
 */
import {
  type BundleActivationMember,
  type BundleFloorViolation,
  type BundleLoophole,
  type BundleTemplateMember,
  canonicalJson,
  canonicalizeBundleMembers,
  evaluateActionWorkWith,
  fitsCap,
  type GateTypes,
  type GrantCap,
  type GrantLimit,
  grantCapForWith,
  type Mode,
  maxBundleChangeBytes,
  maxBundleMemberScopeBytes,
  strictestMode,
  toBundleLoophole,
  teardownWidth,
} from "@scro/core"
import { AwsGrantScope, AwsPolicy, awsFactsRules } from "@scro/core/aws"
import {
  type CloudflareConditionKey,
  type CloudflareFactKey,
  CloudflareGrantScope,
  CloudflarePolicy,
  cloudflareFactsRules,
  cloudflareScopeCapFor,
  cloudflareUnknownText,
  cloudflareWorkerPrefixSamples,
  cloudflareZoneWidthSamples,
  isCloudflareWorkerPrefix,
  isCloudflareZoneWidth,
  zoneScopeOf,
} from "@scro/core/cloudflare"
import { FlyGrantScope, FlyPolicy, flyFactsRules } from "@scro/core/fly"
import { AzureGrantScope, AzurePolicy, azureFactsRules } from "@scro/core/azure"
import { GcpGrantScope, GcpPolicy, gcpFactsRules } from "@scro/core/gcp"
import {
  GrantScope as GithubGrantScope,
  Policy as GithubPolicy,
  githubPolicyRules,
  grantExclusions,
  grantLoophole,
  onlyThePerson,
} from "@scro/core/github"
import {
  WorkspaceGrantScope,
  workspaceActions,
  workspaceDomainOf,
  workspaceOtherAction,
  WorkspacePolicy,
  workspacePolicyRules,
} from "@scro/core/googleworkspace"
import { HetznerGrantScope, HetznerPolicy, hetznerPolicyRules, hetznerWidthCapFor } from "@scro/core/hetzner"
import { PolarGrantScope, PolarPolicy, polarPolicyRules } from "@scro/core/polar"
import { SlackGrantScope, SlackPolicy, slackPolicyRules, slackWidthCapFor } from "@scro/core/slack"
import { SsbrokerGrantScope, SsbrokerPolicy, ssbrokerPolicyRules, ssbrokerUnnamedTargets } from "@scro/core/ssbroker"
import { McpGrantScope, McpPolicy, mcpPolicyRules } from "@scro/core/mcp"
import { RailwayGrantScope, RailwayPolicy, railwayFactsRules } from "@scro/core/railway"
import { Effect, Option, Result, Schema } from "effect"
import type { ServedGate } from "../authorize/served-gate"
import type { AnyGate, GateServices } from "../gate-registry"
import type { ProxyCredentials } from "../proxy-credentials"

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v)
const optString = (obj: Record<string, unknown>, key: string): string | undefined => {
  const val = obj[key]
  return typeof val === "string" ? val : undefined
}
const utf8Bytes = (text: string): number => new TextEncoder().encode(text).length

/**
 * `scope` without the credential a gate binds at activation
 * (`ApprovalPages.bindBundleScope`), so a template copied from a grant
 * outlives a key stored again.
 */
const withoutBinding = <T extends GateTypes, R>(served: ServedGate<T, R>, scope: Record<string, unknown>): Record<string, unknown> => {
  if (served.pages.bindBundleScope === undefined) return scope
  const { credential: _, ...rest } = scope
  return rest
}

/** Removes `agentId`, `groupId`, and `limit` so template member scopes stay activation-independent. */
export const stripActivationFields = (scope: Record<string, unknown>): Record<string, unknown> => {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(scope)) {
    if (k === "agentId" || k === "groupId" || k === "limit") continue
    out[k] = v
  }
  return out
}

const widthOfScope = (scope: Record<string, unknown>): string | undefined => {
  if (typeof scope.width === "string") return scope.width
  if (scope.anyWorkflow === true) return "anyWorkflow"
  if (scope.anyRef === true) return "anyRef"
  if (scope.wholeRepo === true) return "wholeRepo"
  return undefined
}

const toRecord = (v: unknown): Record<string, unknown> => {
  const out: Record<string, unknown> = {}
  if (!isRecord(v)) return out
  for (const [k, val] of Object.entries(v)) out[k] = val
  return out
}

const decodeWith = <A>(schema: Schema.Codec<A, unknown>, value: unknown): Option.Option<A> =>
  Result.match(Schema.decodeUnknownResult(schema)(value), {
    onSuccess: Option.some,
    onFailure: () => Option.none(),
  })

const githubScopeTargets = (scope: typeof GithubGrantScope.Type) => {
  if (scope.action === "repo.create") {
    const owner = scope.repo.slice(0, scope.repo.indexOf("/"))
    if (scope.repo.endsWith("/*")) return { owner, ...scope.targets }
    const sampleRepo = scope.repo.endsWith("*") ? scope.repo.slice(0, -1) : scope.repo
    return { owner, repo: sampleRepo, ...scope.targets }
  }
  return { repo: scope.repo, ...scope.targets }
}

/**
 * Evaluates a grant member's standing policy mode using the exact same
 * `evaluateActionWorkWith` engine as match time (zero casts, strict schema
 * decoding per gate). Returns `null` if the gate/policy/scope cannot decode.
 */
export const evaluateScopeMode = (
  gateId: string,
  policy: unknown,
  agentId: string,
  scopeObj: Record<string, unknown>,
  limit: GrantLimit = { minutes: 1, uses: 1 },
): Mode | null => {
  const full = { ...stripActivationFields(scopeObj), agentId, limit }
  switch (gateId) {
    case "github": {
      const p = decodeWith(GithubPolicy, policy)
      const s = decodeWith(GithubGrantScope, full)
      if (Option.isNone(p) || Option.isNone(s)) return null
      const scope = s.value
      const targets = githubScopeTargets(scope)
      const initial = evaluateActionWorkWith(githubPolicyRules, p.value, agentId, {
        action: scope.action,
        targets,
        unresolved: [],
      }).decision
      if (initial.because._tag !== "Indeterminate" || initial.because.key !== "defaultBranch") {
        return initial.mode
      }
      const refValues = [
        ...new Set(
          [scope.targets.base, scope.targets.branch, scope.targets.ref].filter(
            (v): v is string => v !== undefined,
          ),
        ),
      ]
      if (refValues.length === 0) return initial.mode
      // Guaranteed distinct from every string in refValues because it is strictly longer.
      const notDefault = `${refValues.join("\u0000")}\u0000`
      // Evaluate both possibilities for ~DEFAULT_BRANCH without external I/O, taking the strictest mode to stay fail-closed.
      const modes = [...refValues, notDefault].map(
        (defaultBranch) =>
          evaluateActionWorkWith(githubPolicyRules, p.value, agentId, {
            action: scope.action,
            targets: { ...targets, defaultBranch },
            unresolved: [],
          }).decision.mode,
      )
      return modes.reduce<Mode>((acc, mode) => strictestMode(acc, mode), "allow")
    }
    case "aws": {
      const p = decodeWith(AwsPolicy, policy)
      const s = decodeWith(AwsGrantScope, full)
      if (Option.isNone(p) || Option.isNone(s)) return null
      const scope = s.value
      const targets = scope.targets
      const target = targets.bucket ?? targets.role ?? targets.secret ?? targets.parameter ?? targets.key
      const resource = target?.arn ?? target?.name
      return evaluateActionWorkWith(awsFactsRules, p.value, agentId, {
        action: scope.action,
        operation: scope.operation,
        unresolved: [],
        facts: {
          account: scope.account,
          region: undefined,
          resource,
          names: {},
          unknownNames: [],
          bucketOwner: targets.bucket === undefined ? "none" : "matches",
          ...(scope.facts.bypassesGovernance === true ? { bypassesGovernance: true } : {}),
        },
      }).decision.mode
    }
    case "cloudflare": {
      const p = decodeWith(CloudflarePolicy, policy)
      const s = decodeWith(CloudflareGrantScope, full)
      if (Option.isNone(p) || Option.isNone(s)) return null
      const scope = zoneScopeOf(s.value)
      const targets = scope.targets
      const knownTarget = (value: string | undefined): ReadonlyArray<string> =>
        value === undefined || value === cloudflareUnknownText || value === "(none)" ? [] : [value]
      const modeOf = (resource: string | undefined): Mode => {
        const unknown: Array<CloudflareFactKey> = []
        if (targets.account === cloudflareUnknownText) unknown.push("account")
        if (targets.zone === cloudflareUnknownText) unknown.push("zone")
        if (resource === cloudflareUnknownText) unknown.push("resource")
        if (targets.recordType === cloudflareUnknownText) unknown.push("recordType")
        if (targets.secretBindings === cloudflareUnknownText) unknown.push("secretBindings")
        const names: Array<CloudflareConditionKey> = []
        if (targets.recordType !== undefined) names.push("recordType")
        if (targets.secretBindings !== undefined) names.push("secretBindings")
        return evaluateActionWorkWith(cloudflareFactsRules, p.value, agentId, {
          action: scope.action,
          ...(scope.operationId === undefined ? {} : { operation: scope.operationId }),
          unresolved: [],
          facts: {
            account: knownTarget(targets.account),
            zone: knownTarget(targets.zone),
            resources: knownTarget(resource),
            recordTypes: knownTarget(targets.recordType),
            secretBindings: targets.secretBindings === "false" ? false : targets.secretBindings === "true" ? true : undefined,
            unknown,
            names,
          },
        }).decision.mode
      }
      // Of several targets the strictest answer counts: one the policy denies denies the scope.
      const resources = isCloudflareZoneWidth(scope.width)
        ? cloudflareZoneWidthSamples(p.value, scope)
        : isCloudflareWorkerPrefix(targets.resource)
          ? cloudflareWorkerPrefixSamples(p.value, targets.resource)
          : (scope.resources ?? [targets.resource])
      if (resources === undefined) return null
      const modes = resources.map(modeOf)
      return modes.includes("deny") ? "deny" : modes.includes("ask") ? "ask" : "allow"
    }
    case "fly": {
      const p = decodeWith(FlyPolicy, policy)
      const s = decodeWith(FlyGrantScope, full)
      if (Option.isNone(p) || Option.isNone(s)) return null
      const scope = s.value
      const targets = scope.targets
      return evaluateActionWorkWith(flyFactsRules, p.value, agentId, {
        action: scope.action,
        ...(scope.operationId === undefined ? {} : { operation: scope.operationId }),
        unresolved: [],
        facts: {
          org: targets.org === undefined ? [] : [targets.org],
          app: targets.app === undefined ? [] : [targets.app],
          resource: targets.resource === undefined ? [] : [targets.resource],
          unknown: [],
        },
      }).decision.mode
    }
    case "gcp": {
      const p = decodeWith(GcpPolicy, policy)
      const s = decodeWith(GcpGrantScope, full)
      if (Option.isNone(p) || Option.isNone(s)) return null
      const scope = s.value
      return evaluateActionWorkWith(gcpFactsRules, p.value, agentId, {
        action: scope.action,
        operation: scope.method,
        unresolved: [],
        facts: {
          project: scope.targets.project,
          location: scope.targets.location,
          resource: scope.resource,
          resourceSet: false,
          names: {},
          unknownNames: [],
        },
      }).decision.mode
    }
    case "googleworkspace": {
      const p = decodeWith(WorkspacePolicy, policy)
      const s = decodeWith(WorkspaceGrantScope, full)
      if (Option.isNone(p) || Option.isNone(s)) return null
      const scope = s.value
      const { recipient } = scope.targets
      const targets = {
        ...scope.targets,
        ...(recipient === undefined || scope.targets.recipientDomain !== undefined ? {} : { recipientDomain: workspaceDomainOf(recipient) }),
      }
      return evaluateActionWorkWith(workspacePolicyRules, p.value, agentId, {
        action: scope.action,
        ...(scope.action === workspaceOtherAction && scope.method !== undefined ? { operation: scope.method } : {}),
        targets,
        // What the grant leaves open can be any value, so a rule on it that asks or denies counts.
        unknown: workspaceActions[scope.action].conditions.filter((key) => targets[key] === undefined),
        unresolved: [],
      }).decision.mode
    }
    case "azure": {
      const p = decodeWith(AzurePolicy, policy)
      const s = decodeWith(AzureGrantScope, full)
      if (Option.isNone(p) || Option.isNone(s)) return null
      const scope = s.value
      return evaluateActionWorkWith(azureFactsRules, p.value, agentId, {
        action: scope.action,
        ...(scope.rbacOperation === undefined ? {} : { operation: scope.rbacOperation.replace(/\/action$/, "") }),
        unresolved: [],
        facts: {
          subscription: scope.place.subscription,
          resourceGroup: scope.place.resourceGroup,
          vault: scope.place.vault,
          vaultUnknown: false,
          resource: scope.resource ?? "",
          resourceSet: scope.resource === undefined,
        },
      }).decision.mode
    }
    case "railway": {
      const p = decodeWith(RailwayPolicy, policy)
      const s = decodeWith(RailwayGrantScope, full)
      if (Option.isNone(p) || Option.isNone(s)) return null
      const scope = s.value
      const targets = scope.targets
      return evaluateActionWorkWith(railwayFactsRules, p.value, agentId, {
        action: scope.action,
        ...(scope.field === undefined ? {} : { operation: scope.field }),
        unresolved: [],
        facts: {
          workspace: targets.workspace,
          project: targets.project,
          environment: targets.environment,
          service: targets.service,
          resource: targets.resource,
        },
      }).decision.mode
    }
    case "hetzner": {
      const p = decodeWith(HetznerPolicy, policy)
      const s = decodeWith(HetznerGrantScope, full)
      if (Option.isNone(p) || Option.isNone(s)) return null
      const scope = s.value
      return evaluateActionWorkWith(hetznerPolicyRules, p.value, agentId, {
        action: scope.action,
        targets: { server: scope.server },
        server: scope.server,
        unresolved: [],
      }).decision.mode
    }
    case "slack": {
      const p = decodeWith(SlackPolicy, policy)
      const s = decodeWith(SlackGrantScope, full)
      if (Option.isNone(p) || Option.isNone(s)) return null
      const { action, method, workspace, conversation, audience, broadcast, file, resource } = s.value
      return evaluateActionWorkWith(slackPolicyRules, p.value, agentId, {
        action,
        ...(action === "write.other" && method !== undefined ? { operation: method } : {}),
        targets: {
          method: method ?? "",
          workspace,
          ...(conversation === undefined ? {} : { conversation }),
          ...(audience === undefined ? {} : { audience }),
          ...(broadcast === undefined ? {} : { broadcast }),
          ...(file === undefined ? {} : { file }),
          ...(resource === undefined ? {} : { resource }),
        },
        unresolved: [],
      }).decision.mode
    }
    case "ssbroker": {
      const p = decodeWith(SsbrokerPolicy, policy)
      const s = decodeWith(SsbrokerGrantScope, full)
      if (Option.isNone(p) || Option.isNone(s)) return null
      const scope = s.value
      const enroll = scope.action === "broker.machine.enroll"
      return evaluateActionWorkWith(ssbrokerPolicyRules, p.value, agentId, {
        action: scope.action,
        broker: scope.broker,
        host: scope.host,
        targets: { broker: scope.broker, host: scope.host, ...(enroll ? { tier: scope.tier } : {}) },
        unresolved: [],
        unnamed: ssbrokerUnnamedTargets(scope.action),
        unshown: [],
      }).decision.mode
    }
    case "polar": {
      const p = decodeWith(PolarPolicy, policy)
      const s = decodeWith(PolarGrantScope, full)
      if (Option.isNone(p) || Option.isNone(s)) return null
      const { action, credential, customer, product, benefit, change } = s.value
      return evaluateActionWorkWith(polarPolicyRules, p.value, agentId, {
        action,
        targets: {
          credential,
          route: "",
          ...(customer === undefined ? {} : { customer }),
          ...(product === undefined ? {} : { product }),
          ...(benefit === undefined ? {} : { benefit }),
          ...(change === undefined ? {} : { change }),
        },
        unresolved: [],
      }).decision.mode
    }
    case "mcp": {
      const p = decodeWith(McpPolicy, policy)
      const s = decodeWith(McpGrantScope, full)
      if (Option.isNone(p) || Option.isNone(s)) return null
      const scope = s.value
      return evaluateActionWorkWith(mcpPolicyRules, p.value, agentId, {
        action: scope.action,
        targets: {
          credential: scope.credential,
          ...(scope.width === "tool" ? { tool: scope.target } : {}),
          ...(scope.width === "uri" || scope.width === "uriPrefix" ? { uri: scope.target } : {}),
          ...(scope.width === "prompt" ? { prompt: scope.target } : {}),
        },
        credential: scope.credential,
        serverOrigin: "",
        method:
          scope.action === "mcp.tool_call"
            ? "tools/call"
            : scope.action === "mcp.resource_read"
              ? "resources/read"
              : scope.action === "mcp.prompt_get"
                ? "prompts/get"
                : "list",
        ...(scope.width === "tool" ? { tool: scope.target } : {}),
        ...(scope.width === "uri" || scope.width === "uriPrefix" ? { uri: scope.target } : {}),
        ...(scope.width === "prompt" ? { prompt: scope.target } : {}),
        ...(scope.schemaSha256 === undefined ? {} : { schemaSha256: scope.schemaSha256 }),
        bodyTruncated: false,
        scalarArgs: [],
        omittedArgs: [],
        unresolved: [],
      }).decision.mode
    }
    default:
      return null
  }
}

/** Computes the effective grant cap for a member, including per-width caps. */
export const memberGrantCap = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  policy: T["policy"],
  action: string,
  scopeObj: Record<string, unknown>,
): GrantCap => {
  const width = widthOfScope(scopeObj)
  if (gate.module.id === "cloudflare") {
    const p = decodeWith(CloudflarePolicy, policy)
    const s = decodeWith(CloudflareGrantScope, { ...stripActivationFields(scopeObj), agentId: "validation", limit: { minutes: 1, uses: 1 } })
    if (Option.isSome(p) && Option.isSome(s)) return cloudflareScopeCapFor(p.value, s.value)
  }
  if (gate.module.id === "hetzner") {
    const p = decodeWith(HetznerPolicy, policy)
    const s = decodeWith(HetznerGrantScope, { ...stripActivationFields(scopeObj), agentId: "validation", limit: { minutes: 1, uses: 1 } })
    if (Option.isSome(p) && Option.isSome(s)) return hetznerWidthCapFor(p.value, s.value.action, s.value.width)
  }
  if (gate.module.id === "slack") {
    const p = decodeWith(SlackPolicy, policy)
    const s = decodeWith(SlackGrantScope, { ...stripActivationFields(scopeObj), agentId: "validation", limit: { minutes: 1, uses: 1 } })
    if (Option.isSome(p) && Option.isSome(s)) return slackWidthCapFor(p.value, s.value.action, s.value.width)
  }
  return grantCapForWith(gate.module.rules.meta, policy, action, width)
}

/** Extracts the `highImpact` and `loophole` metadata for a member using its gate module. */
const memberMetaFlags = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  action: string,
  scopeObj: Record<string, unknown>,
): { readonly highImpact: boolean; readonly loophole: BundleLoophole | undefined } => {
  if (gate.module.id === "github") {
    const s = decodeWith(GithubGrantScope, { ...stripActivationFields(scopeObj), agentId: "validation", limit: { minutes: 1, uses: 1 } })
    if (Option.isSome(s)) {
      const gh = s.value
      const ghTargets = githubScopeTargets(gh)
      const ex = grantExclusions({ action: gh.action, targets: ghTargets })
      const droppedSensitive = ex.optional.includes("sensitive") && gh.targets.sensitive !== false
      const highImpact = onlyThePerson({ action: gh.action, targets: ghTargets }) || droppedSensitive
      const loophole = toBundleLoophole(grantLoophole(gh))
      return { highImpact, loophole }
    }
  }
  const highImpact = gate.policyPages.agentGuide.highImpact(action)
  const meta = gate.module.rules.meta(action)
  return { highImpact, loophole: toBundleLoophole(meta.loophole) }
}

/** Validates one member against its gate schema and policy floors for template proposal or signing. */
export const validateTemplateMember = (input: {
  readonly gate: AnyGate
  readonly scope: Record<string, unknown>
  readonly defaultLimit?: GrantLimit | undefined
  readonly maxLimit?: GrantLimit | undefined
  readonly agentId: string
  readonly allowSensitive: boolean
  readonly phase: "propose" | "sign"
}): Effect.Effect<
  Result.Result<Omit<BundleTemplateMember, "memberKey">, BundleFloorViolation>,
  never,
  GateServices
> =>
  input.gate.use((served) =>
    Effect.gen(function* () {
      const action = optString(input.scope, "action") ?? ""
      const fail = (code: string, message: string) =>
        Result.fail<BundleFloorViolation>({ gate: served.module.id, action: action || "(missing)", code, message })
      if (served.hasPolicy === false) {
        return fail("unsupported_gate", `Gate ${served.module.id} has no policy and cannot join a grant bundle.`)
      }
      if (served.pages.callerNonce !== undefined) {
        return fail(
          "unsupported_gate",
          `Gate ${served.module.id} requires per-login passkey verification in the proxy process and cannot join a grant bundle.`,
        )
      }
      if (!served.module.rules.actionNames.includes(action)) {
        return fail("unknown_action", `Unknown ${served.module.id} action: ${action || "(missing)"}.`)
      }
      const meta = served.module.rules.meta(action)
      if (meta.locked) {
        return fail("locked", `${served.module.id} ${action} is locked and can never be granted.`)
      }
      const cleanScope = withoutBinding(served, stripActivationFields(input.scope))
      if (optString(cleanScope, "width") === teardownWidth) {
        return fail("teardown_excluded", "A teardown grant deletes what one approved create makes, so a bundle cannot hold it.")
      }
      // Validate Hetzner v1 restriction before cap/schema.
      if (served.module.id === "hetzner" && optString(cleanScope, "width") === "namePrefix") {
        return fail("hetzner_prefix_excluded", "Hetzner namePrefix grants are excluded from grant bundles in v1; use width \"server\".")
      }
      const policy = yield* served.policy
      const cap = memberGrantCap(served, policy, action, cleanScope)
      if (cap === "none") {
        return fail(
          "no_grant_cap",
          `${served.module.id} ${action} cannot be bundled: grantCap is none.`,
        )
      }
      const maxLimit = input.maxLimit ?? cap
      const defaultLimit = input.defaultLimit ?? maxLimit
      if (defaultLimit.minutes > maxLimit.minutes || defaultLimit.uses > maxLimit.uses) {
        return fail("invalid_limit", `${served.module.id} ${action} defaultLimit exceeds maxLimit.`)
      }
      if (!fitsCap(maxLimit, cap) || !fitsCap(defaultLimit, cap)) {
        return fail(
          "cap_exceeded",
          `${served.module.id} ${action} exceeds its grant cap (${cap.minutes} min, ${cap.uses} uses).`,
        )
      }
      const decoded = decodeFullScopeFor(served, cleanScope, input.agentId, undefined, maxLimit)
      if (Result.isFailure(decoded)) {
        return fail("invalid_scope", decoded.failure)
      }
      // Enforce GitHub exclusions (forced, fork, tagRun fixed; sensitive opt-in) and disallow wholeRepo widening on repo-scaffolding actions.
      if (served.module.id === "github") {
        const gh = decodeWith(GithubGrantScope, { ...cleanScope, agentId: input.agentId, limit: maxLimit })
        if (Option.isNone(gh)) return fail("invalid_scope", "Invalid GitHub grant scope.")
        if (
          gh.value.wholeRepo &&
          (gh.value.action === "repo.create" || gh.value.action === "repo.settings" || gh.value.action === "repo.protection")
        ) {
          return fail("invalid_scope", `GitHub ${action} cannot use wholeRepo widening; set wholeRepo: false.`)
        }
        const ex = grantExclusions({ action: gh.value.action, targets: githubScopeTargets(gh.value) })
        for (const key of ex.fixed) {
          if (gh.value.targets[key] !== false) {
            return fail("exclusion_required", `GitHub ${action} must keep exclusion ${key}: false.`)
          }
        }
        if (ex.optional.includes("sensitive") && gh.value.targets.sensitive !== false && !input.allowSensitive) {
          return fail(
            "sensitive_opt_in_required",
            `GitHub ${action} drops the sensitive exclusion; pass --allow-sensitive explicitly.`,
          )
        }
      }
      // Reject members currently denied by standing policy.
      const mode = evaluateScopeMode(served.module.id, policy, input.agentId, cleanScope, maxLimit)
      if (mode === "deny") {
        return fail("policy_denied", `${served.module.id} ${action} is denied by the standing policy.`)
      }
      if (mode === null) {
        return fail("invalid_scope", `Could not evaluate ${served.module.id} ${action} against the standing policy.`)
      }
      const flags = memberMetaFlags(served, action, cleanScope)
      const encodedCanonical = canonicalJson(cleanScope)
      if (Result.isFailure(encodedCanonical)) {
        return fail("invalid_scope", encodedCanonical.failure.message)
      }
      const canonicalObj = toRecord(JSON.parse(encodedCanonical.success))
      return Result.succeed({
        gate: served.module.id,
        action,
        scope: canonicalObj,
        defaultLimit,
        maxLimit,
        highImpact: flags.highImpact,
        ...(flags.loophole === undefined ? {} : { loophole: flags.loophole }),
      })
    }),
  )

/** A template member's scope as the gate reads a grant's, for the agent and limit given. */
export const decodeFullScopeFor = <T extends GateTypes, R>(
  served: ServedGate<T, R>,
  cleanScope: Record<string, unknown>,
  agentId: string,
  groupId: string | undefined,
  limit: GrantLimit,
): Result.Result<T["grantScope"], string> => {
  const candidate = {
    ...cleanScope,
    agentId,
    ...(groupId === undefined ? {} : { groupId }),
    limit,
  }
  const encoded = canonicalJson(candidate)
  if (Result.isFailure(encoded)) return Result.fail(`Scope is not canonical JSON: ${encoded.failure.message}`)
  if (utf8Bytes(encoded.success) > maxBundleMemberScopeBytes) {
    return Result.fail(`Member scope exceeds ${maxBundleMemberScopeBytes} bytes`)
  }
  return Result.mapError(Schema.decodeUnknownResult(served.pages.grantScopeJson)(encoded.success), (e) => e.message)
}

/**
 * Checks whether any standing deny (1-hour `denied_until`) in `gate` matches
 * the member's scope for `agentId`.
 */
export const memberStandingDenies = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  input: {
    readonly policy: T["policy"]
    readonly agentId: string
    readonly scope: Record<string, unknown>
    readonly limit: GrantLimit
    readonly now: number
  },
) =>
  Effect.gen(function* () {
    const encoded = canonicalJson({ ...stripActivationFields(input.scope), agentId: input.agentId, limit: input.limit })
    if (Result.isFailure(encoded)) return []
    const decoded = Schema.decodeUnknownOption(gate.pages.grantScopeJson)(encoded.success)
    if (Option.isNone(decoded)) return []
    const syntheticGrant = { id: "bundle-check", scope: decoded.value, createdAt: input.now, used: 0 }
    const standing = yield* (yield* gate.approvals).listStanding(input.now)
    return standing.filter(
      (record) =>
        record.agentId.toLowerCase() === input.agentId.toLowerCase() &&
        gate.pages.letsThrough(input.policy, record.intent, [syntheticGrant], input.now),
    )
  })

/** Checks that the serialized canonical `bundle.template` change fits within `maxBundleChangeBytes`. */
export const checkTemplateChangeSize = (input: {
  readonly name: string
  readonly version: number
  readonly baseVersion: number | null
  readonly proposalId: string
  readonly description: string | null
  readonly allowedAgents: ReadonlyArray<string>
  readonly members: ReadonlyArray<BundleTemplateMember>
  readonly highImpact: boolean
}): Result.Result<number, string> => {
  const payload = {
    kind: "bundle.template",
    name: input.name,
    version: input.version,
    baseVersion: input.baseVersion,
    proposalId: input.proposalId,
    description: input.description,
    allowedAgents: input.allowedAgents,
    members: input.members,
    highImpact: input.highImpact,
    nonce: "A".repeat(22),
  }
  const encoded = canonicalJson(payload)
  if (Result.isFailure(encoded)) return Result.fail(encoded.failure.message)
  const size = utf8Bytes(encoded.success)
  if (size > maxBundleChangeBytes) {
    return Result.fail(
      `Bundle template canonical change is ${size} bytes, over the ${maxBundleChangeBytes}-byte limit. Remove members or shorten descriptions.`,
    )
  }
  return Result.succeed(size)
}

/**
 * Re-validates a signed template member at activation time against the gate's
 * current effective policy, cap, locked flag, exclusions, `loophole`/`highImpact`
 * drift, and standing denies. Fails closed on any mismatch.
 */
export const revalidateActivationMember = <T extends GateTypes, R>(
  served: ServedGate<T, R>,
  input: {
    readonly member: BundleTemplateMember
    readonly policy: T["policy"]
    readonly agentId: string
    readonly groupId: string | undefined
    readonly limit: GrantLimit
    readonly now: number
    /**
     * The scope this member's signed activation holds, when one is checked
     * again before its grants are stored; `null` when it holds none.
     */
    readonly signedScope?: Readonly<Record<string, unknown>> | null | undefined
  },
): Effect.Effect<
  Result.Result<BundleActivationMember, { readonly code: "template_stale" | "policy_floor_failed" | "standing_deny"; readonly violation: BundleFloorViolation }>,
  never,
  R | ProxyCredentials
> =>
  Effect.gen(function* () {
    const { member, policy, agentId, groupId, limit, now } = input
    const failFloor = (code: string, message: string) =>
      Result.fail({
        code: "policy_floor_failed" as const,
        violation: { gate: member.gate, action: member.action, code, message },
      })
    if (served.hasPolicy === false) {
      return failFloor("unsupported_gate", `Gate ${member.gate} has no policy.`)
    }
    if (served.pages.callerNonce !== undefined) {
      return failFloor(
        "unsupported_gate",
        `Gate ${member.gate} requires per-login passkey verification in the proxy process and cannot join a grant bundle.`,
      )
    }
    if (!served.module.rules.actionNames.includes(member.action)) {
      return Result.fail({
        code: "template_stale" as const,
        violation: { gate: member.gate, action: member.action, code: "unknown_action", message: `Action ${member.action} no longer exists in gate ${member.gate}.` },
      })
    }
    const meta = served.module.rules.meta(member.action)
    if (meta.locked) {
      return failFloor("locked", `${member.gate} ${member.action} is locked.`)
    }
    const cleanScope = stripActivationFields(member.scope)
    if (optString(cleanScope, "width") === teardownWidth) {
      return failFloor("teardown_excluded", "A teardown grant deletes what one approved create makes, so a bundle cannot hold it.")
    }
    if (served.module.id === "hetzner" && optString(cleanScope, "width") === "namePrefix") {
      return failFloor("hetzner_prefix_excluded", "Hetzner namePrefix grants are excluded from grant bundles in v1.")
    }
    // Never exceed the template's signed maxLimit OR the current policy cap (no auto-clamping).
    if (limit.minutes > member.maxLimit.minutes || limit.uses > member.maxLimit.uses) {
      return failFloor(
        "template_limit_exceeded",
        `${member.gate} ${member.action} requested limit (${limit.minutes} min, ${limit.uses} uses) exceeds template maxLimit (${member.maxLimit.minutes} min, ${member.maxLimit.uses} uses).`,
      )
    }
    const cap = memberGrantCap(served, policy, member.action, cleanScope)
    if (cap === "none") {
      return failFloor("no_grant_cap", `${member.gate} ${member.action} grantCap is now none.`)
    }
    if (!fitsCap(limit, cap)) {
      return failFloor(
        "cap_exceeded",
        `${member.gate} ${member.action} limit (${limit.minutes} min, ${limit.uses} uses) exceeds current grant cap (${cap.minutes} min, ${cap.uses} uses).`,
      )
    }
    // Check GitHub fixed exclusions strictly and disallow wholeRepo widening on repo-scaffolding actions.
    if (served.module.id === "github") {
      const gh = decodeWith(GithubGrantScope, { ...cleanScope, agentId, limit })
      if (Option.isNone(gh)) return failFloor("invalid_scope", "Invalid GitHub grant scope.")
      if (
        gh.value.wholeRepo &&
        (gh.value.action === "repo.create" || gh.value.action === "repo.settings" || gh.value.action === "repo.protection")
      ) {
        return failFloor("invalid_scope", `GitHub ${member.action} cannot use wholeRepo widening; set wholeRepo: false.`)
      }
      const ex = grantExclusions({ action: gh.value.action, targets: githubScopeTargets(gh.value) })
      for (const key of ex.fixed) {
        if (gh.value.targets[key] !== false) {
          return failFloor("exclusion_required", `GitHub ${member.action} must keep exclusion ${key}: false.`)
        }
      }
    }
    // Recompute highImpact and loophole; drift requires re-signing the template.
    const liveFlags = memberMetaFlags(served, member.action, cleanScope)
    if (liveFlags.highImpact !== member.highImpact || JSON.stringify(liveFlags.loophole ?? null) !== JSON.stringify(member.loophole ?? null)) {
      return Result.fail({
        code: "template_stale" as const,
        violation: {
          gate: member.gate,
          action: member.action,
          code: "template_stale",
          message: `${member.gate} ${member.action} loophole warning or high-impact flag changed since the template was signed. Re-propose and re-sign the template.`,
        },
      })
    }
    // Match-time evaluator parity for denied vs already_allowed.
    const mode = evaluateScopeMode(served.module.id, policy, agentId, cleanScope, limit)
    if (mode === null) {
      return failFloor("invalid_scope", `Could not evaluate ${member.gate} ${member.action} against current policy.`)
    }
    if (mode === "deny") {
      return failFloor("policy_denied", `${member.gate} ${member.action} is denied by the standing policy.`)
    }
    // A grant this activation would mint names what the gate binds it to; one checked again keeps what the person signed.
    const bind = served.pages.bindBundleScope
    const bound: Result.Result<Record<string, unknown>, string> =
      mode === "allow" || bind === undefined
        ? Result.succeed(cleanScope)
        : input.signedScope === null
          ? Result.fail("its policy changed since you opened this page. Open the activation again.")
          : input.signedScope !== undefined
          ? Result.succeed(stripActivationFields(input.signedScope))
          : yield* bind({ policy, agentId, scope: cleanScope })
    if (Result.isFailure(bound)) return failFloor("unbound_scope", `${member.gate} ${member.action}: ${bound.failure}`)
    const boundScope = bound.success
    // Check active 1-hour standing denies.
    const denies = yield* memberStandingDenies(served, { policy, agentId, scope: boundScope, limit, now })
    if (denies.length > 0) {
      return Result.fail({
        code: "standing_deny" as const,
        violation: {
          gate: member.gate,
          action: member.action,
          code: "standing_deny",
          message: `${member.gate} ${member.action} matches an active 1 h standing deny. Tap Ask me again on Now before activating.`,
        },
      })
    }
    if (mode === "allow") {
      return Result.succeed({
        memberKey: member.memberKey,
        gate: member.gate,
        action: member.action,
        disposition: "already_allowed" as const,
        scope: null,
        limit,
        highImpact: liveFlags.highImpact,
        ...(liveFlags.loophole === undefined ? {} : { loophole: liveFlags.loophole }),
      })
    }
    const fullCandidate = {
      ...boundScope,
      agentId,
      ...(groupId === undefined ? {} : { groupId }),
      limit,
    }
    const encodedFull = canonicalJson(fullCandidate)
    if (Result.isFailure(encodedFull)) return failFloor("invalid_scope", encodedFull.failure.message)
    const validatedFull = Schema.decodeUnknownResult(served.pages.grantScopeJson)(encodedFull.success)
    if (Result.isFailure(validatedFull)) {
      return failFloor("invalid_scope", `Invalid ${member.gate} grant scope: ${validatedFull.failure.message}`)
    }
    return Result.succeed({
      memberKey: member.memberKey,
      gate: member.gate,
      action: member.action,
      disposition: "mint" as const,
      scope: toRecord(JSON.parse(encodedFull.success)),
      limit,
      highImpact: liveFlags.highImpact,
      ...(liveFlags.loophole === undefined ? {} : { loophole: liveFlags.loophole }),
    })
  })

export { canonicalizeBundleMembers }
