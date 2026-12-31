/**
 * The policy page's API on the UI origin, for the policy of any served gate
 * (C74). A request names its gate with `gate`, in the query or the body;
 * without one it is GitHub's, as before there were two gates. Nothing here
 * changes the policy in force: a draft waits for the vault page.
 */
import { classifyEmptyDiff, type GateTypes, grantDurationsChange } from "@scro/core"
import { Effect, Option, Schema } from "effect"
import { PolicyDraftRequest, PolicyReviewRequest } from "../../lib/api"
import type { ServedGate } from "../authorize/served-gate"
import { WebConfig } from "../config"
import { type AnyGate, Gates, type GateServices } from "../gate-registry"
import { ApiError, respond } from "../http"
import { ProxyPasskeys } from "../proxy-passkeys"
import { refuseHeldDraft, standingDeniesAgainst } from "../approvals/standing-denies"
import { protectedRead, readAuthenticatedJson } from "../sessions"
import { PolicyDrafts, type PolicyDraft } from "./drafts"
import { reviewBaseline, stalePolicy } from "./sign"
import { canonicalPolicy } from "./store"
import { observedOf } from "../approvals/observed-values"

/** The gate a request names when it names none. */
export const defaultGate = "github"

/** The policy-bearing served gate `id` names, in any case, or `404` naming the gates that have a policy. */
export const gateNamed = (id: string | null | undefined) =>
  Effect.gen(function* () {
    const wanted = (id ?? defaultGate).toLowerCase()
    const gates = yield* Gates
    const gate = gates.find((g) => g.id === wanted)
    if (gate !== undefined && gate.hasPolicy) return gate
    const which =
      gate !== undefined ? `gate ${gate.id} has no policy` : /^[a-z0-9-]{1,32}$/.test(wanted) ? `scro serves no gate ${wanted}` : "scro serves no such gate"
    const ids = gates.filter((g) => g.hasPolicy).map((g) => g.id)
    return yield* new ApiError({ status: 404, message: `${which}. Name one of the gates with a policy: ${ids.join(", ")}` })
  })

/** The gate the query's `gate` names. */
export const queryGate = (request: Request): Effect.Effect<AnyGate, ApiError, Gates> =>
  gateNamed(new URL(request.url).searchParams.get("gate"))

/** Decodes a draft with the gate's policy schema, telling the person which part of it is invalid. */
export const decodePolicy = <T extends GateTypes, R>(gate: ServedGate<T, R>, input: unknown) =>
  Schema.decodeUnknownEffect(gate.policyPages.policySchema)(input).pipe(
    Effect.mapError((error) => new ApiError({ status: 400, message: `Invalid policy: ${error.message}` })),
  )

/** A policy the vault page can sign: its signed change stays within the render model's 64 KiB. */
const signablePolicyBytes = 60 * 1024

/**
 * Stores a draft for the vault page to sign and answers its id, which the UI
 * hands off as `#policy=<id>`. Storing a draft changes nothing in force.
 */
export const storeDraft = (draft: Omit<PolicyDraft, "id" | "policy"> & { readonly policy: unknown; readonly storeChoice?: true }) =>
  Effect.gen(function* () {
    const vaultUrl = (yield* WebConfig).vaultUrl
    if (vaultUrl === undefined) {
      return yield* new ApiError({ status: 503, message: "Set SCRO_GATE_VAULT_URL: policy versions are signed on the vault page." })
    }
    if (Buffer.byteLength(yield* canonicalPolicy(draft.policy)) > signablePolicyBytes) {
      return yield* new ApiError({ status: 413, message: "This policy is too large to sign. Remove rules you do not need." })
    }
    const draftId = yield* (yield* PolicyDrafts).create(draft)
    return Response.json({ draftId, vaultUrl })
  })

const inForceOf = <T extends GateTypes>(gate: ServedGate<T, GateServices>) =>
  Effect.gen(function* () {
    const inForce = yield* (yield* gate.policies).current
    const { suggestions, credentialRegions } = gate.policyPages
    return {
      gate: gate.module.id,
      gates: (yield* Gates).filter((g) => g.hasPolicy).map((g) => g.id),
      version: inForce.version,
      policy: inForce.policy,
      signedAt: inForce.signedAt,
      signedBy: inForce.signedBy,
      needsResign: inForce.version !== null && !inForce.vaultSigned,
      ...(gate.module.observableDimensions === undefined ? {} : { observed: yield* observedOf(gate.module.id) }),
      ...(suggestions === undefined ? {} : { suggestions: yield* suggestions }),
      ...(credentialRegions === undefined ? {} : { credentialRegions: yield* credentialRegions }),
    }
  })

/** The name of the passkey with this credential id on the proxy process's list; `null` when the list cannot be read or lacks it. */
const passkeyName = (credentialId: string | null) =>
  Effect.gen(function* () {
    if (credentialId === null) return null
    const list = yield* Effect.option((yield* ProxyPasskeys).list)
    return Option.getOrElse(list, () => []).find((p) => p.credential_id === credentialId)?.name ?? null
  })

/**
 * GET /api/policy[?gate=…]: the gate's policy in force, who signed it, by
 * the passkey's name, whether it needs the one re-sign of phase 4, and every
 * gate served.
 */
export const getPolicy = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        const gate = yield* queryGate(request)
        const inForce = yield* gate.use(inForceOf)
        return Response.json({ ...inForce, signedByName: yield* passkeyName(inForce.signedBy) })
      }),
    ),
  )

const EmptyableReview = Schema.Struct({
  tooLarge: Schema.Boolean,
  lines: Schema.Array(Schema.Unknown),
})

/**
 * Adds a change of the grant durations offered, which decides no request and so
 * is in no gate's diff, incomparable shadow warnings (`#158`) and, for empty non-GitHub diffs,
 * the reason nothing changed (`#159`) plus any other shadowed added rules.
 */
export const enrichReview = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  baseline: T["policy"],
  next: T["policy"],
  reviewed: object,
) => {
  const durations = grantDurationsChange(baseline, next)
  const json = durations === undefined ? reviewed : { ...reviewed, grantDurations: durations }
  const shadowWarnings = gate.policyPages.shadowWarnings?.(next) ?? []
  const decoded = Schema.decodeUnknownOption(EmptyableReview)(json)
  if (durations === undefined && Option.isSome(decoded) && !decoded.value.tooLarge && decoded.value.lines.length === 0) {
    const shadowedAdded = gate.policyPages.shadowedAddedRules?.(baseline, next) ?? []
    const { emptyReason, shadowedRules } = classifyEmptyDiff({ baseline, next, shadowWarnings, shadowedAdded })
    return {
      ...json,
      ...(shadowWarnings.length === 0 ? {} : { shadowWarnings }),
      emptyReason,
      ...(shadowedRules.length === 0 ? {} : { shadowedRules }),
    }
  }
  return {
    ...json,
    ...(shadowWarnings.length === 0 ? {} : { shadowWarnings }),
  }
}

const review = <T extends GateTypes>(gate: ServedGate<T, GateServices>, body: typeof PolicyReviewRequest.Type) =>
  Effect.gen(function* () {
    const policy = yield* decodePolicy(gate, body.policy)
    const inForce = yield* (yield* gate.policies).current
    if (inForce.version !== body.base) return yield* stalePolicy
    const baseline = reviewBaseline(gate, inForce, policy, false)
    const { json } = gate.policyPages.comparer().review(baseline.policy, policy)
    const enriched = enrichReview(gate, baseline.policy, policy, json)
    const standingDenies = yield* standingDeniesAgainst(gate, policy)
    return Response.json({ ...enriched, ...(baseline.beyondDefaults ? { beyondDefaults: true } : {}), standingDenies })
  })

/**
 * POST /api/policy/review: what a draft of the gate's policy would change,
 * loosening first. Applies nothing. Before the first version, what it
 * changes beyond the defaults it adopts (`beyondDefaults`).
 */
export const reviewPolicy = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(PolicyReviewRequest, request)
      const gate = yield* gateNamed(body.gate)
      return yield* gate.use((g) => review(g, body))
    }),
  )

const draft = <T extends GateTypes>(gate: ServedGate<T, GateServices>, body: typeof PolicyDraftRequest.Type) =>
  Effect.gen(function* () {
    const policy = yield* decodePolicy(gate, body.policy)
    const inForce = yield* (yield* gate.policies).current
    if (inForce.version !== body.base) return yield* stalePolicy
    const { checkDraft } = gate.policyPages
    const issue = checkDraft === undefined ? undefined : yield* checkDraft(inForce.policy, policy, body.regions ?? {})
    if (issue !== undefined) return yield* new ApiError({ status: 400, message: issue })
    yield* refuseHeldDraft(gate, policy)
    return yield* storeDraft({ gate: gate.module.id, base: body.base, policy, proposal: null, ...(body.storeChoice === true ? { storeChoice: true } : {}) })
  })

/**
 * POST /api/policy/drafts: a draft of the gate's next version for the vault
 * page to sign. The re-sign of a version signed before phase 4 is a draft of
 * the policy in force over its own version.
 */
export const createPolicyDraft = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(PolicyDraftRequest, request)
      const gate = yield* gateNamed(body.gate)
      return yield* gate.use((g) => draft(g, body))
    }),
  )
