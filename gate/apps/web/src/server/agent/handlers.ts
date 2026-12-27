/**
 * The agent API handlers. Each takes a call whose agent signature verified
 * (`signature.ts`) and answers only about that agent: its proposals, its
 * approvals, its dry runs. `api.ts` routes calls to them.
 */
import { type GateActionsReply, type GateTypes, grantCapForWith, type ShadowWarning } from "@scro/core"
import {
  type ActionsReply,
  type AgentProposal,
  type AgentProposals,
  actionNames,
  actions,
  agentTime,
  CanQuery,
  conditionTokens,
  editGuide,
  grantCapFor,
  isHighImpact,
  maxProposalReasonLength,
  type ProposalCreated,
  type Whoami,
  type WhoamiGithub,
} from "@scro/core/github"
import { Clock, Effect, Option, Schema } from "effect"
import { actionModes } from "../../lib/policy-view"
import { waitingId } from "../../lib/waiting-api"
import { AgentBlocks } from "../approvals/agent-blocks"
import { WebConfig } from "../config"
import { ApiError } from "../http"
import type { ServedGate } from "../authorize/served-gate"
import { everyGate, type GateServices } from "../gate-registry"
import { defaultGate, gateNamed } from "../policy/handlers"
import { markNotified } from "../notify/notifier"
import { ProposalNotices } from "../notify/proposal-notices"
import { createProposal, createProposalFromPolicy, withdrawAgentProposal } from "../policy/proposals"
import { PolicyStore } from "../policy/store"
import { ProxyCredentials } from "../proxy-credentials"
import { dryRun } from "./can"
import type { AgentCall } from "./signature"

/** A JSON reply no cache keeps: every answer depends on the policy in force. */
export const agentJson = (body: unknown, init: { readonly status?: number; readonly headers?: Record<string, string> } = {}) =>
  Response.json(body, { status: init.status ?? 200, headers: { "cache-control": "no-store", ...init.headers } })

const decoder = new TextDecoder("utf-8", { fatal: true })

/** Decodes a JSON call body with `schema`; the 400 says what is wrong, for the agent to fix. */
export const readBody = <T>(schema: Schema.Decoder<T>, call: AgentCall) =>
  Effect.gen(function* () {
    const text = yield* Effect.try({
      try: () => decoder.decode(call.body),
      catch: () => new ApiError({ status: 400, message: "The request body is not UTF-8" }),
    })
    const body = yield* Effect.try({
      try: (): unknown => JSON.parse(text),
      catch: () => new ApiError({ status: 400, message: "The request body is not JSON" }),
    })
    return yield* Schema.decodeUnknownEffect(schema)(body).pipe(
      Effect.mapError((error) => new ApiError({ status: 400, message: `Invalid request body: ${error.message}` })),
    )
  })

const proposalUrl = (origin: string, id: string) => `${origin}/proposals/${encodeURIComponent(id)}`

/** GET /v1/agent/whoami */
export const whoami = (call: AgentCall) =>
  Effect.gen(function* () {
    const { version, policy } = yield* (yield* PolicyStore).current
    const { origin, brokerCredentialId } = yield* WebConfig
    const now = yield* Clock.currentTimeMillis
    const blocks = yield* AgentBlocks
    const blocked = yield* blocks.blockedUntil(call.agentId, now)
    const { instanceId } = call
    const instanceBlock =
      instanceId === undefined
        ? Option.none()
        : Option.map(yield* blocks.instanceBlockedUntil(call.agentId, instanceId, now), (until) => ({
            until,
            message: `the person blocked every request from instance ${instanceId} until ${agentTime(until, now, "up")}; only they can lift it early, at ${origin}/approvals`,
          }))
    const listed = yield* Effect.option((yield* ProxyCredentials).list)
    const heldGithub = Option.isSome(listed)
      ? new Set(listed.value.filter((c) => c.gate === "github").map((c) => c.id))
      : undefined
    const isHeld = (id: string): boolean | null => (heldGithub === undefined ? null : heldGithub.has(id))
    const mapped = policy.credentials ?? []
    const lookups: WhoamiGithub["lookups"] = (() => {
      if (policy.readCredential !== undefined) {
        return { from: "policy.readCredential", credential: policy.readCredential, held: isHeld(policy.readCredential) }
      }
      if (mapped.length > 0) return { from: "none", credential: null, held: null }
      if (brokerCredentialId !== undefined) {
        return { from: "config", credential: brokerCredentialId, held: isHeld(brokerCredentialId) }
      }
      if (heldGithub !== undefined && heldGithub.size === 1) {
        const [only] = [...heldGithub]
        if (only !== undefined) return { from: "vault", credential: only, held: true }
      }
      return { from: "none", credential: null, held: null }
    })()
    const tokenCredentials = call.credentials.filter((c) => c.gate === "github").map((c) => c.id)
    const github: WhoamiGithub = {
      lookups,
      credentials: mapped.map((entry) => ({ owner: entry.owner, credential: entry.credential, held: isHeld(entry.credential) })),
      tokenCredentials,
    }
    const me: Whoami = {
      agentId: call.agentId,
      policyVersion: version,
      origin,
      github,
      ...Option.match(blocked, {
        onNone: () => ({}),
        onSome: (until) => ({
          block: {
            until,
            message: `the person blocked every request from this agent until ${agentTime(until, now, "up")}; only they can lift it early, at ${origin}/approvals`,
          },
        }),
      }),
      ...Option.match(instanceBlock, { onNone: () => ({}), onSome: (block) => ({ instanceBlock: block }) }),
    }
    return agentJson(me)
  })

/** GitHub's actions, each with its mode on a plain target under the policy in force. */
const githubActions =
  Effect.gen(function* () {
    const { version, policy } = yield* (yield* PolicyStore).current
    return agentJson({
      policyVersion: version,
      actions: actionNames.map((name) => ({
        name,
        description: actions[name].description,
        locked: actions[name].locked,
        highImpact: isHighImpact(name),
        grantCap: grantCapFor(policy, name),
        builtInGrantCap: actions[name].grantCap,
        ...(actions[name].capReason === undefined ? {} : { capReason: actions[name].capReason }),
        conditions: actions[name].conditions,
        modes: actionModes(policy, name),
      })),
      edits: editGuide,
      conditionTokens,
    } satisfies ActionsReply)
  })

/**
 * GET /v1/agent/actions[?gate=…]: every action of the gate, and one example
 * of each edit kind its proposals take; without `gate`, GitHub's, which also
 * gives each action's mode on a plain target under the policy in force.
 */
export const listActions = (call: AgentCall) =>
  Effect.gen(function* () {
    const gate = yield* gateNamed(call.url.searchParams.get("gate"))
    if (gate.id === defaultGate) return yield* githubActions
    return yield* gate.use((g) =>
      Effect.gen(function* () {
        const { version, policy } = yield* (yield* g.policies).current
        const { actionNames, meta } = g.module.rules
        return agentJson({
          gate: g.module.id,
          policyVersion: version,
          actions: actionNames.map((name) => {
            const m = meta(name)
            return {
              name,
              description: m.description,
              locked: m.locked,
              highImpact: g.policyPages.agentGuide.highImpact(name),
              grantCap: grantCapForWith(meta, policy, name),
              builtInGrantCap: m.grantCap,
              ...(m.capReason === undefined ? {} : { capReason: m.capReason }),
              conditions: m.conditions,
            }
          }),
          edits: g.policyPages.agentGuide.edits,
        } satisfies GateActionsReply)
      }),
    )
  })

/**
 * GET /v1/agent/policy[?gate=…]: the gate's policy in force, read-only, with
 * the loophole warnings the policy page shows beside its rules; without
 * `gate`, GitHub's.
 */
export const getPolicy = (call: AgentCall) =>
  Effect.gen(function* () {
    const gate = yield* gateNamed(call.url.searchParams.get("gate"))
    return yield* gate.use((g) =>
      Effect.gen(function* () {
        const { version, signedAt, policy } = yield* (yield* g.policies).current
        const loopholes = policy.rules.flatMap((rule, index) =>
          g.policyPages.ruleLoopholes(rule).map(({ action, loophole }) => ({ rule: index, action, loophole })),
        )
        const shadowWarnings = g.policyPages.shadowWarnings?.(policy) ?? []
        return agentJson({ gate: g.module.id, version, signedAt, policy, loopholes, shadowWarnings })
      }),
    )
  })

/** POST /v1/agent/can: a dry run. */
export const can = (call: AgentCall) =>
  Effect.gen(function* () {
    const query = yield* readBody(CanQuery, call)
    return agentJson(yield* dryRun(call, query))
  })

/** A proposal's body in edit-list form before its edits are read with the gate's schema. */
const EditProposalBody = Schema.Struct({ gate: Schema.optionalKey(Schema.String), reason: Schema.String, edits: Schema.Unknown })

/** A proposal's body in desired-policy form before its policy is read with the gate's schema. */
const PolicyProposalBody = Schema.Struct({
  gate: Schema.optionalKey(Schema.String),
  reason: Schema.String,
  baseVersion: Schema.NullOr(Schema.Int),
  policy: Schema.Unknown,
})

const notifyAndReplyProposal = <T extends GateTypes>(
  gate: ServedGate<T, GateServices>,
  call: AgentCall,
  created: {
    readonly id: string
    readonly base: number | null
    readonly noEffect: ReadonlyArray<number>
    readonly shadowWarnings: ReadonlyArray<ShadowWarning>
  },
  edits: ReadonlyArray<T["edit"]>,
) =>
  Effect.gen(function* () {
    // A proposal that changes no answer asks nothing of the person, so it notifies nothing, at a start either.
    if (created.noEffect.length === edits.length) {
      yield* markNotified([waitingId.proposal(created.id)])
    } else {
      const store = yield* gate.proposals
      yield* (yield* ProposalNotices).filed({
        id: created.id,
        agentId: call.agentId,
        gate: gate.module.id,
        stillOpen: Effect.map(store.find(created.id), Option.exists((proposal) => proposal.state._tag === "Open")),
      })
    }
    const url = proposalUrl((yield* WebConfig).origin, created.id)
    const noEffect = created.noEffect.flatMap((index) => {
      const edit = edits[index]
      return edit === undefined
        ? []
        : [`edit ${index + 1} (${gate.policyPages.editText(edit)}) changes nothing: the policy decides every request the same without it`]
    })
    return agentJson(
      {
        id: created.id,
        base: created.base,
        url,
        noEffect,
        ...(created.shadowWarnings.length === 0 ? {} : { shadowWarnings: created.shadowWarnings }),
      } satisfies ProposalCreated,
      {
        status: 201,
        headers: { location: url },
      },
    )
  })

const proposeEditsTo = <T extends GateTypes>(gate: ServedGate<T, GateServices>, call: AgentCall, body: typeof EditProposalBody.Type) =>
  Effect.gen(function* () {
    // A key the gate's edits lack is refused, not dropped: dropping a rule's `repo` on another gate would widen the rule.
    const edits = yield* Schema.decodeUnknownEffect(gate.policyPages.editsSchema, { onExcessProperty: "error" })(body.edits).pipe(
      Effect.mapError((error) => new ApiError({ status: 400, message: `Invalid request body: ${error.message}` })),
    )
    const created = yield* createProposal(gate, call.agentId, edits, body.reason, call.instanceId ?? null).pipe(
      Effect.catchTags({
        ProposalRateLimited: (error) => Effect.fail(new ApiError({ status: 429, message: error.message })),
        InvalidProposal: (error) => Effect.fail(new ApiError({ status: 400, message: error.message })),
      }),
    )
    return yield* notifyAndReplyProposal(gate, call, created, edits)
  })

const proposePolicyTo = <T extends GateTypes>(gate: ServedGate<T, GateServices>, call: AgentCall, body: typeof PolicyProposalBody.Type) =>
  Effect.gen(function* () {
    // Unknown policy fields are refused rather than silently dropped.
    const desired = yield* Schema.decodeUnknownEffect(gate.policyPages.policySchema, { onExcessProperty: "error" })(body.policy).pipe(
      Effect.mapError((error) => new ApiError({ status: 400, message: `Invalid policy: ${error.message}` })),
    )
    const created = yield* createProposalFromPolicy(
      gate,
      call.agentId,
      body.baseVersion,
      desired,
      body.reason,
      call.instanceId ?? null,
    ).pipe(
      Effect.catchTags({
        ProposalRateLimited: (error) => Effect.fail(new ApiError({ status: 429, message: error.message })),
        StaleBaseProposal: (error) => Effect.fail(new ApiError({ status: 409, message: error.message })),
        InvalidProposal: (error) => Effect.fail(new ApiError({ status: 400, message: error.message })),
      }),
    )
    return yield* notifyAndReplyProposal(gate, call, created, created.edits)
  })

const readJsonObject = (call: AgentCall) =>
  Effect.gen(function* () {
    const text = yield* Effect.try({
      try: () => decoder.decode(call.body),
      catch: () => new ApiError({ status: 400, message: "The request body is not UTF-8" }),
    })
    const parsed = yield* Effect.try({
      try: (): unknown => JSON.parse(text),
      catch: () => new ApiError({ status: 400, message: "The request body is not JSON" }),
    })
    return yield* Schema.decodeUnknownEffect(Schema.Record(Schema.String, Schema.Unknown))(parsed).pipe(
      Effect.mapError(() => new ApiError({ status: 400, message: "Invalid request body: expected a JSON object" })),
    )
  })

/**
 * POST /v1/agent/proposals: 201 with the page where the person reviews it.
 * Accepts either typed edits (`{ gate?, reason, edits }`) or a desired policy
 * JSON document (`{ gate?, reason, baseVersion, policy }`). Without `gate`,
 * targets GitHub's policy.
 */
export const propose = (call: AgentCall) =>
  Effect.gen(function* () {
    const raw = yield* readJsonObject(call)
    const hasEdits = Object.hasOwn(raw, "edits")
    const hasPolicy = Object.hasOwn(raw, "policy")
    if (hasEdits && hasPolicy) {
      return yield* new ApiError({ status: 400, message: "Invalid request body: provide either edits or policy, not both" })
    }
    if (hasPolicy) {
      const body = yield* Schema.decodeUnknownEffect(PolicyProposalBody, { onExcessProperty: "error" })(raw).pipe(
        Effect.mapError((error) => new ApiError({ status: 400, message: `Invalid request body: ${error.message}` })),
      )
      if (body.reason.length > maxProposalReasonLength) {
        return yield* new ApiError({ status: 400, message: `Invalid request body: the reason is over ${maxProposalReasonLength} characters` })
      }
      const gate = yield* gateNamed(body.gate)
      return yield* gate.use((g) => proposePolicyTo(g, call, body))
    }
    if (hasEdits) {
      const body = yield* Schema.decodeUnknownEffect(EditProposalBody, { onExcessProperty: "error" })(raw).pipe(
        Effect.mapError((error) => new ApiError({ status: 400, message: `Invalid request body: ${error.message}` })),
      )
      if (body.reason.length > maxProposalReasonLength) {
        return yield* new ApiError({ status: 400, message: `Invalid request body: the reason is over ${maxProposalReasonLength} characters` })
      }
      const gate = yield* gateNamed(body.gate)
      return yield* gate.use((g) => proposeEditsTo(g, call, body))
    }
    return yield* new ApiError({ status: 400, message: "Invalid request body: expected edits or policy with baseVersion" })
  })

/** POST /v1/agent/proposals/{id}/withdraw: withdraws one open proposal owned by the calling agent. */
export const withdrawProposal = (call: AgentCall, id: string) =>
  Effect.gen(function* () {
    const { origin } = yield* WebConfig
    const { gate, proposal } = yield* withdrawAgentProposal(call, id)
    return agentJson({
      id: proposal.id,
      gate,
      reason: proposal.reason,
      state: proposal.state,
      stale: false,
      url: proposalUrl(origin, proposal.id),
    } satisfies AgentProposal)
  })

/** GET /v1/agent/proposals: the calling agent's proposals to every gate's policy, newest first. */
export const listProposals = (call: AgentCall) =>
  Effect.gen(function* () {
    const { origin } = yield* WebConfig
    const github = yield* (yield* PolicyStore).current
    const perGate = yield* everyGate((gate) =>
      Effect.gen(function* () {
        const { version } = yield* (yield* gate.policies).current
        return (yield* (yield* gate.proposals).listByAgent(call.agentId, call.instanceId ?? null)).map((p) => ({
          id: p.id,
          gate: gate.module.id,
          reason: p.reason,
          state: p.state,
          stale: p.state._tag === "Open" && p.state.base !== version,
          url: proposalUrl(origin, p.id),
        }))
      }),
    )
    return agentJson({
      policyVersion: github.version,
      proposals: perGate.flat().toSorted((a, b) => b.state.createdAt - a.state.createdAt),
    } satisfies AgentProposals)
  })
