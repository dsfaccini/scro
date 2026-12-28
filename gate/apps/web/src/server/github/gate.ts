/**
 * The GitHub gate as the gate process serves it: the GitHub gate module of
 * `@scro/core/github`, with its deny shapes (`answers.ts`), its resolver over
 * the read-through fetch (`read-through/`) and its frozen branches
 * (`frozen-branches.ts`), on the approval and grant stores.
 */
import { authorizeResponseLimit, contextLine } from "@scro/core"
import {
  actionLabel,
  adoptedDefaults,
  agentProposalIssue,
  ApprovalState,
  applyEdits,
  askFacts,
  authorizeRequestBody,
  onlyThePerson,
  buildIntent,
  ChatopsCommands,
  chatopsWordReposOf,
  type ClassifiedAction,
  chooseCallCredential,
  classifyRequest,
  coveringGrants,
  evaluate,
  defaultPolicy,
  diffBudget,
  diffLoosens,
  editGuide,
  editsWithoutEffect,
  type GateModule,
  type GateTypes,
  type Grant,
  grantContains,
  grantCovers,
  grantOverlaps,
  GrantScope,
  gatherIntentFacts,
  githubHosts,
  githubPolicyRules,
  githubRetryRequest,
  type Intent,
  type IntentCredential,
  intentChanges,
  isHighImpact,
  intentSubject,
  intentSummary,
  intentTitle,
  lowerGitHubDesiredPolicy,
  missingPolicyCredentials,
  operationFact,
  Policy,
  type PolicyEdit,
  ProposalChange,
  parseIntent,
  parseStrictJson,
  policyDiff,
  Resolver,
  type Rule,
  recheckDifference,
  requestFactsContext,
  requestOperations,
  type SignedAction,
  standingDenyKey,
  type TargetKey,
  targetKeys,
  targetLabel,
  githubShadowedAddedRules,
  githubShadowWarnings,
} from "@scro/core/github"
import { Effect, Option, Result, Schema } from "effect"
import type { SqlClient } from "effect/sql"
import { changeSources } from "../../lib/github-fact-source"
import { grantReach, grantScopeText } from "../../lib/grant-words"
import { editText, ruleLoopholes } from "../../lib/policy-view"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import { GrantStore } from "../approvals/grant-store"
import { ApprovalStore } from "../approvals/store"
import type { Audit } from "../audit"
import type { HeldBack, ServedGate } from "../authorize/served-gate"
import type { WebConfig } from "../config"
import { ApprovalNotices } from "../notify/approval-notices"
import { ProposalStore } from "../policy/proposal-store"
import { PolicySource } from "../policy/source"
import { PolicyStore } from "../policy/store"
import { ProxyCredentials } from "../proxy-credentials"
import {
  beforeFirstPolicy,
  denyAnswer,
  describeAction,
  errorShapeOf,
  longerWordNotes,
  okDenyAnswer,
  policyDenyMessage,
  unclassifiedMessage,
} from "./answers"
import { githubRememberedKind } from "../approvals/remembered-picks"
import { approvalOptions, notCoveredBy, requestReach, stopAskingFor } from "./approval-options"
import { type FrozenBranches, freeze, freezesFor, frozenDenial } from "./frozen-branches"
import { approvalContext, checkedGrant, grantOffer, noGrant } from "./grant-offer"
import { githubPresenter } from "./present"
import { requestSentence } from "./sentence"
import { ReadThrough } from "./read-through/resolver"

/** The services the GitHub gate's edge needs. */
export type GithubGateServices =
  | ApprovalNotices
  | ApprovalStore
  | Audit
  | FrozenBranches
  | GrantStore
  | PolicySource
  | PolicyStore
  | ProposalStore
  | ReadThrough
  | SqlClient.SqlClient
  | WebConfig

/** The types the GitHub gate module is built on. */
export interface GithubGateTypes extends GateTypes {
  readonly targetKey: TargetKey
  readonly classified: ClassifiedAction
  readonly signed: SignedAction
  readonly rule: Rule
  readonly policy: Policy
  readonly credential: IntentCredential
  readonly intent: Intent
  readonly grantScope: GrantScope
  readonly grant: Grant
  readonly lookups: Resolver
  readonly edit: PolicyEdit
}

export const githubModule: GateModule<GithubGateTypes> = {
  id: "github",
  hosts: githubHosts,
  targetKeys,
  rules: githubPolicyRules,
  defaultPolicy: defaultPolicy([]),
  // D5: an ask holds the call up to 90 s, so a person who approves at once lets the waiting command through.
  holdMillis: 90_000,
  // A git push's retry digest keys on its ref updates, since git builds the pack again on each push (C199).
  // Every other request keeps `request_hash`: `gh` sends a retry byte for byte.
  retryRequest: githubRetryRequest,
  classify: (call, policy) => classifyRequest(call).pipe(Effect.provideService(ChatopsCommands, policy.chatops)),
  // D110: a merge whose PR head moved past the pinned one is 409, as GitHub answers it.
  unclassified: (call, { code, message }) => ({
    status: code === "head-moved" || code === "graphql-head-moved" ? 409 : 403,
    message: unclassifiedMessage(call, message),
  }),
  policyDenied: policyDenyMessage,
  describe: describeAction,
  denyAnswer: (request, { status, message, documentationUrl, origin }) => {
    const shown = okDenyAnswer(request, message)
    if (shown !== undefined) return shown
    const answer = denyAnswer({ shape: errorShapeOf(request.url), status, message, documentationUrl })
    return new TextEncoder().encode(JSON.stringify(answer)).length <= authorizeResponseLimit
      ? answer
      : denyAnswer({ shape: "rest", status, message: "scro: denied the request", documentationUrl: `${origin}/approvals` })
  },
  chooseCredential: (call, classified, policy, { signed, origin }) => {
    const choice = beforeFirstPolicy(chooseCallCredential(call, classified, policy), signed, origin)
    if (choice._tag === "Refused") return choice
    return {
      _tag: "Chosen",
      credential: choice.owner === undefined ? { id: choice.credential } : { id: choice.credential, owner: choice.owner },
    }
  },
  coveringGrants,
  askFacts,
  onlyThePerson,
  askNotes: longerWordNotes,
  gatherIntent: (call, decision, policy) =>
    Effect.gen(function* () {
      const json = call.body_truncated ? undefined : Result.getOrUndefined(parseStrictJson(authorizeRequestBody(call)))
      const [context, operations] = yield* Effect.all([requestFactsContext(call), requestOperations(call)])
      const gathered = yield* gatherIntentFacts(decision.actions, policy, json, context)
      // The GitHub operation the request calls, so the approval can say what it does in its words.
      return { ...gathered, facts: [...gathered.facts, ...operationFact(operations)] }
    }),
  buildIntent: ({ call, url, decision, gathered, credential, bodyHmac }) =>
    buildIntent({
      agentId: call.agent_id,
      ...(call.instance_id === undefined ? {} : { instanceId: call.instance_id }),
      request: { method: call.method, url, sentUrl: call.url, bodyHmac, bodyTruncated: call.body_truncated },
      decision,
      facts: gathered.facts,
      agentText: gathered.agentText,
      credential,
    }),
  intentSubject,
  intentSummary,
  intentMatchesCredential: (intent, credential) => intent.version !== 1 && intent.credential.id === credential.id,
  signedActions: (intent) => intent.actions,
  recheck: recheckDifference,
  standingDenyKey,
  present: githubPresenter,
}

/** What `policy` decides for the stored intent, on the facts it was asked with. */
const storedDecision = (policy: Policy, intent: Intent) =>
  evaluate(policy, {
    agentId: intent.agentId,
    actions: intent.actions.map(({ mode: _mode, ...action }): ClassifiedAction => ({ ...action, unresolved: [] })),
  })

export const githubGate: ServedGate<GithubGateTypes, GithubGateServices> = {
  module: githubModule,
  storedApprovalReply: {
    summary: (decision) => {
      const asked = decision.actions.filter(({ mode }) => mode === "ask")
      const [first, ...rest] = asked.length > 0 ? asked : decision.actions
      if (first === undefined) return "this request"
      const line = `${actionLabel(first.action)} ${targetLabel(first.action.targets)}`.trim()
      return rest.length === 0 ? line : `${line} (+${rest.length} more)`
    },
    changed: "scro: denied the request: it no longer does what was approved",
  },
  withLookups: (effect, call, policy) =>
    Effect.provideServiceEffect(
      effect,
      Resolver,
      Effect.flatMap(ReadThrough, (readThrough) => readThrough.resolver(policy, { candidates: call.credential_ids })),
    ),
  policy: Effect.gen(function* () {
    return yield* (yield* PolicySource).current
  }),
  signed: Effect.gen(function* () {
    return yield* (yield* PolicySource).signed
  }),
  approvals: Effect.gen(function* () {
    return yield* ApprovalStore
  }),
  grants: Effect.gen(function* () {
    return yield* GrantStore
  }),
  policies: Effect.gen(function* () {
    return yield* PolicyStore
  }),
  proposals: Effect.gen(function* () {
    return yield* ProposalStore
  }),
  expireOverdue: Effect.gen(function* () {
    yield* expireOverdueIn(yield* ApprovalStore, { gate: "github" })
  }),
  expireApproval: (record, reason) =>
    Effect.gen(function* () {
      yield* expireApprovalIn(yield* ApprovalStore, record, reason, "github")
    }),
  opened: (record) =>
    Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id: record.id,
        agentId: record.agentId,
        holdMillis: githubModule.holdMillis,
        summary: intentSummary(record.intent),
        view: githubPresenter.approval(record.intent),
      })
    }),
  holdBack: (policy, actions, agentId) =>
    Effect.gen(function* () {
      type Held = Result.Result<Effect.Effect<void, never, GithubGateServices>, HeldBack>
      const frozen = yield* frozenDenial(actions)
      if (frozen._tag === "Some") return Result.fail({ reason: "frozen", message: frozen.value }) satisfies Held
      const freezes = yield* freezesFor(policy, actions)
      if (Result.isFailure(freezes)) return Result.fail({ reason: "freeze-lookup", message: freezes.failure }) satisfies Held
      const held: Held = Result.succeed(freeze(freezes.success, agentId))
      return held
    }),
  pages: {
    parseIntent,
    stateJson: Schema.fromJsonString(ApprovalState),
    grantScopeJson: Schema.fromJsonString(GrantScope),
    intentTitle: (intent) => intentTitle(intent) ?? null,
    intentChanges: (before, after) => intentChanges(before, after, changeSources),
    grantOffer,
    checkedGrant,
    approvalContext,
    noGrantReason: noGrant,
    // A GitHub credential names no account: the fingerprint and `intentMatchesCredential` tell credentials apart.
    credentialMoved: () => Effect.succeed(false),
    firstTargets: (record) =>
      Effect.gen(function* () {
        const store = yield* ApprovalStore
        const repos = [...new Set(record.intent.actions.flatMap((a) => (a.targets.repo === undefined ? [] : [a.targets.repo])))]
        const first: Array<string> = []
        for (const repo of repos) if (!(yield* store.approvedRepo(repo, record.id))) first.push(repo)
        return first
      }),
    grantText: grantScopeText,
    grantContains,
    grantOverlaps,
    rememberedKind: githubRememberedKind,
    rememberedCovers: (policy, scope, intent, now) => {
      const asked = intent.actions.filter((a) => a.mode === "ask")
      if (asked.length !== 1 || asked[0] === undefined) return false
      const { mode: _mode, ...rest } = asked[0]
      const action: ClassifiedAction = { ...rest, unresolved: [] }
      return grantCovers(policy, { id: "remembered", scope, createdAt: now, used: 0 }, { agentId: intent.agentId, action, now })
    },
    grantReach,
    requestSentence,
    requestReach,
    options: approvalOptions,
    notCoveredBy,
    stopAsking: (policy, intent, reach, machine) => stopAskingFor(policy, intent, machine).find((d) => d.reach === reach)?.policy,
    letsThrough: (policy, intent, grants, now) => {
      const decision = storedDecision(policy, intent)
      const instanceId = "instanceId" in intent ? intent.instanceId : undefined
      if (decision.mode === "allow") return true
      return decision.mode === "ask" && coveringGrants(policy, decision, grants, { agentId: intent.agentId, instanceId, now }) !== undefined
    },
    policyEnds: (policy, intent, grant, now) => {
      const decision = storedDecision(policy, intent)
      const instanceId = "instanceId" in intent ? intent.instanceId : undefined
      if (decision.mode === "allow") return "policy"
      if (decision.mode === "deny") return "forbidden"
      return grant === null || coveringGrants(policy, decision, [grant], { agentId: intent.agentId, instanceId, now }) !== undefined ? null : "forbidden"
    },
  },
  policyPages: {
    policySchema: Policy,
    policyJson: Schema.fromJsonString(Policy),
    editsSchema: ProposalChange,
    editsJson: Schema.fromJsonString(ProposalChange),
    applyEdits,
    lowerDesiredPolicy: lowerGitHubDesiredPolicy,
    editText,
    agentGuide: { highImpact: isHighImpact, edits: editGuide },
    ruleLoopholes,
    shadowWarnings: githubShadowWarnings,
    shadowedAddedRules: githubShadowedAddedRules,
    changeNamesGate: false,
    signingContext: (policy) =>
      Effect.gen(function* () {
        const list = yield* Effect.option((yield* ProxyCredentials).list)
        if (Option.isNone(list)) return []
        const held = list.value.filter((c) => c.gate === "github").map((c) => c.id)
        return missingPolicyCredentials(policy, held).map((m) =>
          contextLine(
            m.role === "read" ? "Read credential" : `Token for ${m.owner ?? ""}`,
            `${m.credential} is not in the vault; GitHub lookups${m.role === "owner" ? ` and requests for ${m.owner ?? ""}` : ""} will fail.`,
            "danger",
          ),
        )
      }),
    checkProposal: (edits) =>
      Effect.gen(function* () {
        const scopedAdd = edits.find((e) => e._tag === "AddChatopsCommand" && chatopsWordReposOf(e.chatops).length > 0)
        if (scopedAdd !== undefined && scopedAdd._tag === "AddChatopsCommand") {
          return `Chatops per-repo whole-word scopes (wordRepos) for ${scopedAdd.chatops.command} can only be set by the person on the policy page.`
        }
        const readIds = edits.flatMap((e) => (e._tag === "SetReadCredential" ? [e.credential] : []))
        if (readIds.length === 0) return undefined
        const list = yield* Effect.option((yield* ProxyCredentials).list)
        if (Option.isNone(list)) {
          return "scro cannot check stored credentials right now (the vault may be locked); try again once the vault is unlocked."
        }
        const held = new Set(list.value.filter((c) => c.gate === "github").map((c) => c.id))
        const missing = readIds.find((id) => !held.has(id))
        if (missing !== undefined) {
          return `SetReadCredential must name a stored GitHub credential in the vault; ${missing} is not a stored GitHub credential.`
        }
        return undefined
      }),
    firstBaseline: adoptedDefaults,
    comparer: () => {
      // One budget for every comparison: an agent's proposal may cost this request only so much (spar-06 §1).
      const budget = diffBudget()
      return {
        review: (baseline, next) => {
          const diff = policyDiff(baseline, next, budget)
          const loosens = diffLoosens(diff)
          return { loosens, json: { diff, loosens } }
        },
        agentIssue: (inForce, next) => agentProposalIssue(inForce, next, budget),
        noEffect: (inForce, next, edits) => editsWithoutEffect(inForce, next, edits, budget),
      }
    },
  },
}
