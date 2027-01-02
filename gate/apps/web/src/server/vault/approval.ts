/**
 * `approval.begin` and `approval.finish` (`proxy/docs/vault-relay.md` §3):
 * approve once or with a grant, on the vault page, for an approval of any
 * served gate (C74). Begin answers the render model over the stored
 * canonical intent and a 32-byte nonce, with the gate's presenter view and
 * the grant offer the gate's policy in force allows, and keeps the intent
 * text it served and the approval's fingerprint in the ceremony. Finish re-checks the grant the page built
 * against that gate's policy in force now, rebuilds the D50 challenge from
 * that text, the grant and the nonce, verifies the assertion and approves
 * that text. A retry of the same request that joined in between keeps the
 * fingerprint and moved only `request.bodyHmac` (C21); any other move refuses
 * (C34), so the tap covers only the request the page showed. Begin and finish
 * each expire, and refuse as `not_pending`, an approval whose credential
 * moved to another account since it was asked (`credentialMoved`).
 */
import {
  approvalDeadline,
  type ApprovalModel,
  canonicalJson,
  challengeDigest,
  challengeNonceLength,
  choiceCapOf,
  type ContextLine,
  contextLine,
  effectivePrincipalId,
  type GateTypes,
  type GrantOf,
  type GrantOffer,
  intentVersion,
  parseCanonicalJson,
  renderBounds,
  renderModelVersion,
  Sha256Hex,
  teardownWidth,
} from "@scro/core"
import { Clock, Effect, Option, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { SqlClient } from "effect/sql"
import { mergeSameChanges } from "../../lib/change-words"
import { AgentBlocks } from "../approvals/agent-blocks"
import { approveApproval, expireOverdue, findApprovalOn, sameRequest } from "../approvals/approvals"
import { knownValues } from "../approvals/observed-values"
import { containedYeses, replacesLines, staysDenied, staysDeniedLines } from "../approvals/replace"
import { alsoLetsThrough, waitingLetThrough } from "../approvals/settle"
import { outcomeWaitMillis } from "../approvals/handlers"
import { CallerNonces } from "../approvals/caller-nonces"
import { ApprovalSignals } from "../approvals/signals"
import type { ApprovalRecordOf, ServedGate } from "../authorize/served-gate"
import { Ceremonies } from "../ceremonies"
import { utc } from "../notify/lock-alerts"
import { PersonSettings } from "../person-settings"
import { randomBase64Url } from "../crypto"
import type { GateServices } from "../gate-registry"
import { sha256Hex } from "../device-proof"
import { FenceError, linearizeRelayFinish } from "../fence"
import { clientCapabilities } from "../health"
import { awaitUntilWallClock } from "../wall-clock"
import { ceremonyGone, Id128, VaultAssertion, vaultCall, vaultError } from "./http"
import { withChosen } from "./grant-offer"
import { checkedModel, recordApprovalSignature, requireAuthority, verifiedSigner } from "./verify"

const ApprovalCeremony = Schema.fromJsonString(
  Schema.Struct({ approvalId: Schema.String, nonce: Schema.String, intentText: Schema.String, fingerprint: Schema.String }),
)

export const notPending = vaultError("not_pending", "This approval was decided, used or expired. Nothing to approve.")
const withdrawn = vaultError("not_pending", "The agent withdrew this request. Nothing to approve.")
const notFound = vaultError("not_found", "No such approval.")
const callerGone = vaultError("not_pending", "The program that asked stopped waiting. Nothing to approve.")
export const intentChanged = vaultError(
  "intent_changed",
  "The request changed since this page opened it. Nothing was approved. Open the approval again.",
)

/**
 * An intent of the version the vault page reads (vault-relay.md §4) that
 * names its body by its body HMAC (C86).
 */
const isCurrentIntent = Schema.is(Schema.Struct({ version: Schema.Literal(intentVersion), request: Schema.Struct({ bodyHmac: Sha256Hex }) }))

/**
 * The unsigned context the vault page shows in "From the gate, not signed":
 * the gate's own lines (why no grant is offered), then what is a first, the
 * agent's block, and a single summary line for what changed since the last
 * approval of the same subject (replacing raw Body HMAC diffs with plain text).
 */
const approvalContext = <T extends GateTypes>(
  gate: ServedGate<T, GateServices>,
  record: ApprovalRecordOf<T["intent"], T["grantScope"]>,
  policy: T["policy"],
  offer: GrantOffer | null,
  hint: string | undefined,
) =>
  Effect.gen(function* () {
    const store = yield* gate.approvals
    const lines: Array<ContextLine> = [
      ...gate.pages.approvalContext(policy, record.intent, offer),
      ...(gate.pages.callerNonce?.hintContext(policy, hint) ?? []),
    ]
    for (const target of yield* gate.pages.firstTargets(record)) {
      lines.push(contextLine("First time", `You have not approved anything in ${target} before.`, "warning"))
    }
    if (!(yield* store.askedBefore(record.agentId, record.state.createdAt))) {
      lines.push(contextLine("First time", `${record.agentId} has not asked for an approval before.`, "warning"))
    }
    const now = yield* Clock.currentTimeMillis
    const blocked = yield* (yield* AgentBlocks).blockedUntil(record.agentId, now)
    if (Option.isSome(blocked)) {
      lines.push(
        contextLine("Machine blocked", `${record.agentId} is blocked until ${new Date(blocked.value).toISOString()}.`, "warning"),
      )
    }
    const previous = yield* store.lastApproved(record.agentId, record.subject, record.id)
    if (Option.isSome(previous)) {
      const changes = mergeSameChanges(gate.pages.intentChanges(previous.value.intent, record.intent))
      if (changes.length > 0) {
        const approvedAt = previous.value.approvedAt ?? previous.value.state.createdAt
        const labels = changes.map((change) => (change.label === "Body HMAC" ? "request body" : change.label))
        const bodyOnly = labels.length === 1 && labels[0] === "request body"
        lines.push(
          contextLine(
            "Changed since your last approval",
            bodyOnly
              ? `Request body changed since ${utc(approvedAt)}.`
              : `Differs from your last approval (${utc(approvedAt)}): ${labels.join(", ")}.`,
            "warning",
          ),
        )
      }
    }
    return lines.slice(0, renderBounds.context)
  })

/**
 * What the grant the person chose on the approval page would also do, as
 * context lines: the waiting requests it lets through (approval-options
 * §6.7), the agent's yeses it replaces (in-force-now §4.2, C243), then the
 * agent's standing denies it leaves (§4.3, C246); none for approve once.
 * The page may still pick another choice; these name the chosen one.
 */
const chosenGrantLines = <T extends GateTypes>(
  gate: ServedGate<T, GateServices>,
  record: ApprovalRecordOf<T["intent"], T["grantScope"]>,
  policy: T["policy"],
  offer: GrantOffer | null,
  room: number,
) =>
  Effect.gen(function* () {
    const chosen = offer?.chosen ?? null
    const choice = offer?.choices.find((c) => c.width === chosen?.width)
    if (offer === null || chosen === null || choice === undefined) return []
    const parsed = parseCanonicalJson(choice.scope)
    if (Result.isFailure(parsed) || typeof parsed.success !== "object" || parsed.success === null || Array.isArray(parsed.success)) return []
    const groupId = chosen.audience === "group" && offer.group !== undefined ? offer.group.id : undefined
    const activeCap = choiceCapOf(offer, choice)
    const rawUses = chosen.uses ?? record.chosen?.uses
    const chosenUses =
      rawUses !== undefined && rawUses >= 1 && rawUses <= activeCap.uses
        ? rawUses
        : activeCap.uses
    const text = canonicalJson({
      ...parsed.success,
      ...(groupId === undefined ? {} : { groupId }),
      limit: { minutes: chosen.minutes, uses: chosenUses },
    })
    if (Result.isFailure(text)) return []
    const scope = gate.pages.checkedGrant(policy, record.intent, text.success, yield* knownValues(gate, record, policy))
    if (Result.isFailure(scope)) return []
    const now = yield* Clock.currentTimeMillis
    const grant: GrantOf<T["grantScope"]> = {
      id: "chosen",
      scope: scope.success,
      createdAt: now,
      used: gate.pages.callerNonce !== undefined ? 1 : 0,
    }
    const waiting = yield* waitingLetThrough(gate, { agentId: record.agentId, policy, grants: [grant], exceptId: record.id })
    const also = alsoLetsThrough(gate, waiting, room, [
      "The grant you chose also lets through, waiting now",
      "The grant you chose also covers, once the agent runs it again",
    ])
    const contained = yield* containedYeses(gate, { grant, policy, approvalId: record.id, now })
    const replaces = replacesLines(gate, contained, room - also.length)
    const denied = yield* staysDenied(gate, { grant, policy, now })
    return [...also, ...replaces, ...staysDeniedLines(gate, denied, room - also.length - replaces.length)]
  })

/** Expires the approval and refuses it when its credential moved to another account since it was asked (spar-14 §2.1). */
export const refuseMovedCredential = <T extends GateTypes>(
  gate: ServedGate<T, GateServices>,
  record: ApprovalRecordOf<T["intent"], T["grantScope"]>,
  policy: T["policy"],
) =>
  Effect.gen(function* () {
    if (!(yield* gate.pages.credentialMoved(policy, record.intent))) return
    yield* gate.expireApproval(record, "credential")
    return yield* notPending
  })

const droppedWidthFor = (width: string, capabilities: ReadonlySet<string>): boolean =>
  (width === "anyResource" && !capabilities.has(clientCapabilities.choiceCapV1)) ||
  (width === teardownWidth && !capabilities.has(clientCapabilities.teardownV1))

/** Maps legacy `supports_choice_cap` (strictly to `choice_cap_v1`, never `teardown_v1`) and explicit `client_capabilities[]`. */
export const resolveClientCapabilities = (input?: {
  readonly supports_choice_cap?: boolean | undefined
  readonly client_capabilities?: ReadonlyArray<string> | undefined
}): ReadonlySet<string> => {
  const caps = new Set<string>()
  if (input?.supports_choice_cap === true) caps.add(clientCapabilities.choiceCapV1)
  if (input?.client_capabilities !== undefined) {
    for (const cap of input.client_capabilities) caps.add(cap)
  }
  return caps
}

/**
 * Offer shaping for `approval.begin` based on negotiated `client_capabilities`.
 *
 * When `choice_cap_v1` is absent, strips `choice.cap` from kept choices and
 * recomputes `offer.cap` as the elementwise minimum of kept choices' effective
 * caps (`choice.cap ?? offer.cap`), never widening any choice. Drops `chosen`
 * to `null` if its width was dropped or if its `minutes`/`uses` exceeds the
 * lowered legacy `offer.cap`.
 *
 * An offer with a `group` goes out only behind `grant_group_v1`. A client
 * without it refuses the member it does not know, and a grant without the
 * group would reach the whole machine, so it gets no offer and approves once.
 */
export const shapeOfferForLegacyClient = (
  offer: GrantOffer | null,
  capabilities: ReadonlySet<string>,
): { readonly offer: GrantOffer | null; readonly droppedWidth: boolean; readonly droppedGroup: boolean } => {
  if (offer === null) return { offer: null, droppedWidth: false, droppedGroup: false }
  if (offer.group !== undefined && !capabilities.has(clientCapabilities.grantGroupV1)) return { offer: null, droppedWidth: false, droppedGroup: true }
  const hasChoiceCap = capabilities.has(clientCapabilities.choiceCapV1)
  const keptChoices = offer.choices.filter((choice) => !droppedWidthFor(choice.width, capabilities))
  const droppedWidth = keptChoices.length !== offer.choices.length
  if (keptChoices.length === 0) return { offer: null, droppedWidth, droppedGroup: false }

  let nextCap = offer.cap
  let choices: ReadonlyArray<GrantOffer["choices"][number]> = keptChoices
  if (!hasChoiceCap) {
    nextCap = keptChoices
      .map((choice) => choice.cap ?? offer.cap)
      .reduce((acc, cap) => ({
        minutes: Math.min(acc.minutes, cap.minutes),
        uses: Math.min(acc.uses, cap.uses),
      }))
    choices = keptChoices.map(({ cap: _cap, ...rest }) => rest)
  } else if (droppedWidth) {
    nextCap = keptChoices
      .map((choice) => choice.cap ?? offer.cap)
      .reduce((acc, cap) => ({
        minutes: Math.max(acc.minutes, cap.minutes),
        uses: Math.max(acc.uses, cap.uses),
      }))
    choices = keptChoices.map((choice) => {
      const effective = choice.cap ?? offer.cap
      if (effective.minutes === nextCap.minutes && effective.uses === nextCap.uses) {
        const { cap: _cap, ...rest } = choice
        return rest
      }
      return { ...choice, cap: effective }
    })
  }

  const rawChosen =
    offer.chosen === null ||
    !choices.some((choice) => choice.width === offer.chosen?.width) ||
    offer.chosen.minutes > nextCap.minutes ||
    (offer.chosen.uses !== undefined && offer.chosen.uses > nextCap.uses)
      ? null
      : offer.chosen
  const chosen =
    rawChosen === null || hasChoiceCap
      ? rawChosen
      : (() => {
          const { uses: _uses, ...restChosen } = rawChosen
          return restChosen
        })()
  return { offer: { ...offer, cap: nextCap, choices, chosen }, droppedWidth, droppedGroup: false }
}

/**
 * The offer with the policy's own grant durations, for a client that sent
 * `grant_durations_v1`: any other refuses the member it does not know and
 * offers the default durations (C-policy-grant-durations).
 */
export const withGrantDurations = (
  offer: GrantOffer | null,
  grantDurations: GrantOffer["durations"],
  capabilities: ReadonlySet<string>,
): GrantOffer | null =>
  offer === null || grantDurations === undefined || !capabilities.has(clientCapabilities.grantDurationsV1)
    ? offer
    : { ...offer, durations: grantDurations }

const groupFallbackText = "This version of the app cannot limit a grant to one session. It approves this request once."

const legacyFallbackText = (action: string, width: string): string => {
  if (width === teardownWidth) return "This version of the page cannot allow the delete too. It approves this request once."
  if (action === "d1.query" || action === "d1.write") {
    return "This version of the page cannot allow any database. It approves this request once."
  }
  if (action === "kv.write") {
    return "This version of the page cannot allow any KV namespace. It approves this request once."
  }
  if (action === "r2.object_write") {
    return "This version of the page cannot allow any R2 bucket. It approves this request once."
  }
  return "This version of the page cannot allow any resource. It approves this request once."
}

/**
 * The approval's render model and the nonce it carries, after begin's
 * refusals. With `grant` false, for a member of an approval group (C487),
 * it offers no grant, as under a policy that offers none: the tap approves
 * each request once. `anyResource`, per-choice `cap` members, and `chosen.uses`
 * are gated behind `choice_cap_v1`; `teardown` is gated strictly behind
 * `teardown_v1`. Legacy `supports_choice_cap: true` maps only to
 * `choice_cap_v1`, never `teardown_v1`. When a client lacks `choice_cap_v1`,
 * `offer.cap` is lowered to the elementwise minimum of kept choices' effective
 * caps. A stored pick of an omitted width (or exceeding the lowered cap) drops
 * to `null` with an unsigned info context line for omitted widths. `withChosen`
 * and `chosenGrantLines` run against the unstripped offer so per-width cap
 * validation and preview lines stay accurate for legacy clients too. The
 * policy's `grantDurations` go out as `grant.durations` only behind
 * `grant_durations_v1`, and an offer with a session `group` only behind
 * `grant_group_v1`.
 */
export const approvalModel = <T extends GateTypes>(
  gate: ServedGate<T, GateServices>,
  record: ApprovalRecordOf<T["intent"], T["grantScope"]>,
  grant: boolean,
  options?: { readonly supportsChoiceCap?: boolean; readonly clientCapabilities?: ReadonlySet<string> },
) =>
  Effect.gen(function* () {
    if (record.state._tag === "Withdrawn") return yield* withdrawn
    if (record.state._tag !== "Pending") return yield* notPending
    if (!isCurrentIntent(record.intent)) {
      return yield* vaultError("intent_version", "This approval is from an earlier version of scro. Ask the agent to send its request again.")
    }
    const policy = yield* gate.policy
    yield* refuseMovedCredential(gate, record, policy)
    const capabilities =
      options?.clientCapabilities !== undefined
        ? options.clientCapabilities
        : resolveClientCapabilities({ supports_choice_cap: options?.supportsChoiceCap })
    const rawOffer = grant ? gate.pages.grantOffer(policy, record.intent, record.chosen) : null
    // Validate against unstripped rawOffer so per-width choice.cap checks and preview lines hold for legacy clients too.
    // Keep `uses` through `shapeOfferForLegacyClient` so it can drop picks exceeding lowered legacy `offer.cap.uses` before stripping `uses`.
    const checkedOffer = grant ? withChosen(rawOffer, record.chosen, { includeUses: true }) : null
    const { offer: wireOffer, droppedWidth, droppedGroup } = shapeOfferForLegacyClient(checkedOffer, capabilities)
    const previewOffer = wireOffer?.chosen != null && checkedOffer !== null ? checkedOffer : null
    const fallbackLine = droppedGroup
      ? [contextLine("Grant", groupFallbackText, "info")]
      : grant && droppedWidth && record.chosen != null && droppedWidthFor(record.chosen.width, capabilities) && rawOffer !== null
        ? [contextLine("Grant", legacyFallbackText(rawOffer.action, record.chosen.width), "info")]
        : []
    const caller = gate.pages.callerNonce === undefined ? undefined : yield* (yield* CallerNonces).find(record.id)
    if (caller !== undefined && Option.isNone(caller)) return yield* callerGone
    const baseContext = yield* approvalContext(gate, record, policy, wireOffer, caller?.value.hint)
    const context = [...fallbackLine, ...baseContext].slice(0, renderBounds.context)
    const nonce = caller === undefined ? yield* randomBase64Url(challengeNonceLength) : caller.value.nonce
    const model: ApprovalModel = {
      v: renderModelVersion,
      gate: gate.module.id,
      ceremony: "approval",
      request_id: record.requestId,
      signed: { change: record.intentText, nonce },
      view: gate.module.present.approval(record.intent),
      context: [...context, ...(yield* chosenGrantLines(gate, record, policy, previewOffer, renderBounds.context - context.length))],
      grant: withGrantDurations(wireOffer, policy.grantDurations, capabilities),
    }
    yield* checkedModel(model)
    return { model, nonce }
  })

const begin = <T extends GateTypes>(
  gate: ServedGate<T, GateServices>,
  record: ApprovalRecordOf<T["intent"], T["grantScope"]>,
  capabilities: ReadonlySet<string>,
) =>
  Effect.gen(function* () {
    const { model, nonce } = yield* approvalModel(gate, record, true, { clientCapabilities: capabilities })
    const ceremonyId = yield* (yield* Ceremonies).begin({
      kind: "approval",
      schema: ApprovalCeremony,
      data: { approvalId: record.id, nonce, intentText: record.intentText, fingerprint: record.fingerprint },
    })
    return { ceremony_id: ceremonyId, model }
  })

export const approvalBegin = vaultCall(
  Schema.Struct({
    approval_id: Schema.String.check(Schema.isPattern(/^apr_[A-Za-z0-9_-]{16}$/)),
    supports_choice_cap: Schema.optionalKey(Schema.Boolean),
    client_capabilities: Schema.optionalKey(
      Schema.Array(Schema.String.check(Schema.isPattern(/^[a-z0-9_]{1,64}$/))).check(Schema.isMaxLength(32)),
    ),
  }),
  ({ approval_id, supports_choice_cap, client_capabilities }) =>
    Effect.gen(function* () {
      yield* expireOverdue
      const capabilities = resolveClientCapabilities({ supports_choice_cap, client_capabilities })
      const begun = yield* findApprovalOn(approval_id, (gate, record) => begin(gate, record, capabilities))
      if (Option.isNone(begun)) return yield* notFound
      return begun.value
    }),
)

const grantRefused = (message: string) => vaultError("grant_refused", message)

const mapFenceError = (err: FenceError) =>
  vaultError(
    err.code === "intent_changed"
      ? "intent_changed"
      : err.code === "grant_refused"
        ? "grant_refused"
        : err.status === 400
          ? "bad_request"
          : err.status === 401
            ? "unauthorized"
            : err.status === 403
              ? "assertion_refused"
              : err.status === 409
                ? "not_pending"
                : "passkeys_unavailable",
    `${err.code}: ${err.message}`,
  )

/**
 * Reads one coherent `(version, policy, policySha256)` snapshot inside the caller's
 * active SQLite transaction (or standalone read). When a signed policy exists in
 * `policy_versions`, both `version` and `policy` come from that exact single row;
 * before v1 (`version === null`), `gate.policy` is read atomically alongside it.
 */
export const readEffectivePolicyInTx = <T extends GateTypes, R>(gate: ServedGate<T, R>) =>
  Effect.gen(function* () {
    const stored = yield* (yield* gate.policies).current
    const policy = stored.version !== null ? stored.policy : yield* gate.policy
    const policySha256 = sha256Hex(yield* Effect.orDie(Effect.fromResult(canonicalJson(policy))))
    return { version: stored.version, policy, policySha256 }
  })

/** Reads one coherent effective policy snapshot inside a single SQLite transaction. */
export const readEffectivePolicy = <T extends GateTypes, R>(gate: ServedGate<T, R>) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    return yield* readEffectivePolicyInTx(gate).pipe(
      sql.withTransaction,
      Effect.catchTag("SqlError", (error) => Effect.die(error)),
    )
  })

const finish = <T extends GateTypes>(
  gate: ServedGate<T, GateServices>,
  record: ApprovalRecordOf<T["intent"], T["grantScope"]>,
  input: {
    readonly ceremonyId: string
    readonly nonce: string
    readonly intentText: string
    readonly fingerprint: string
    readonly grant: string | null
    readonly assertion: typeof VaultAssertion.Type
  },
) =>
  Effect.gen(function* () {
    if (record.state._tag === "Withdrawn") return yield* withdrawn
    if (record.state._tag !== "Pending") return yield* notPending
    const effectivePolicy = yield* readEffectivePolicy(gate)
    const policy = effectivePolicy.policy
    yield* refuseMovedCredential(gate, record, policy)
    const checked = input.grant === null ? Result.succeed(null) : gate.pages.checkedGrant(policy, record.intent, input.grant, yield* knownValues(gate, record, policy))
    if (Result.isFailure(checked)) return yield* grantRefused(checked.failure)
    const grantScope = checked.success
    const expectedGrantScopeText = yield* Effect.orDie(Effect.fromResult(canonicalJson(grantScope)))
    const intent = yield* Effect.orDie(Effect.fromResult(parseCanonicalJson(input.intentText)))
    const challenge = yield* Effect.orDie(
      challengeDigest({ intent, grantScope, nonce: Result.getOrThrow(Base64Url.decode(input.nonce)) }),
    )
    const signer = yield* requireAuthority(
      yield* verifiedSigner(input.assertion, challenge),
      "approval.decide",
      { gate: gate.module.id },
      "Approving this request",
    )
    if (gate.pages.callerNonce !== undefined) {
      const caller = yield* (yield* CallerNonces).find(record.id)
      if (Option.isNone(caller) || caller.value.nonce !== input.nonce) return yield* callerGone
      const issue = gate.pages.callerNonce.approverIssue(policy, record.intent, {
        phone: signer.iphone?.signed === true,
        phonePaired: signer.iphone?.paired === true,
      })
      if (issue !== undefined) return yield* vaultError("assertion_refused", issue)
    }
    const signals = yield* ApprovalSignals
    const waiting = yield* signals.held(record.id)
    const decidedAt = yield* Clock.currentTimeMillis
    const pendingDeadline = approvalDeadline(record.state)
    if (pendingDeadline !== undefined && decidedAt >= pendingDeadline) return yield* notPending
    const signatureText = JSON.stringify(input.assertion)
    const redoPayloadJson = Result.getOrThrow(
      canonicalJson({
        approval_id: record.id,
        decided_at: decidedAt,
        decision: "approve",
        fingerprint: input.fingerprint,
        grant: input.grant,
        grant_scope: grantScope,
        intent_text: input.intentText,
        nonce: input.nonce,
        policy_version: effectivePolicy.version,
        signature: signatureText,
        signer: {
          alg: signer.alg,
          credential_id: signer.credentialId,
          kind: signer.kind,
          ...(signer.principalId === undefined ? {} : { principal_id: signer.principalId }),
          public_key: signer.publicKey,
          ...(signer.roles === undefined ? {} : { roles: signer.roles }),
        },
      }),
    )
    const applyEffect = approveApproval(gate, {
      id: record.id,
      intentText: input.intentText,
      fingerprint: input.fingerprint,
      grantScope,
      signer,
      nonce: input.nonce,
      signature: signatureText,
      decidedAt,
      policyVersion: effectivePolicy.version,
      beforeCommitInTx: recordApprovalSignature({
        targetKind: "approval",
        targetId: record.id,
        signer,
        challenge,
        signatureJson: signatureText,
        signedAt: decidedAt,
      }).pipe(Effect.orDie),
    }).pipe(
      Effect.as({ ok: true as const }),
      Effect.catchTags({
        IntentMoved: () => Effect.fail(intentChanged),
        ApprovalNotFound: () => Effect.fail(notPending),
        ApprovalConflict: () => Effect.fail(notPending),
        IllegalTransition: () => Effect.fail(notPending),
        DeadlinePassed: () => Effect.fail(notPending),
      }),
    )
    const validatePrepareInTx = Effect.gen(function* () {
      const store = yield* gate.approvals
      const latest = yield* store.find(record.id)
      const nowMs = yield* Clock.currentTimeMillis
      if (Option.isNone(latest) || latest.value.state._tag !== "Pending") {
        return yield* new FenceError({
          status: 409,
          code: "approval_not_pending",
          message: "Approval is no longer pending before commit preparation.",
        })
      }
      const liveDeadline = approvalDeadline(latest.value.state)
      if (liveDeadline !== undefined && (decidedAt >= liveDeadline || nowMs >= liveDeadline)) {
        return yield* new FenceError({
          status: 409,
          code: "approval_not_pending",
          message: "Approval passed its deadline before commit preparation.",
        })
      }
      if (!sameRequest(input, latest.value)) {
        return yield* new FenceError({
          status: 409,
          code: "intent_changed",
          message: "Approval intent moved before commit preparation.",
        })
      }
      // Bind the exact same effective policy version & canonical snapshot through Tx #1,
      // rechecking credential movement and canonical grant scope atomically before Proxy commit.
      const liveEffective = yield* readEffectivePolicyInTx(gate)
      if (
        liveEffective.version !== effectivePolicy.version ||
        liveEffective.policySha256 !== effectivePolicy.policySha256
      ) {
        return yield* new FenceError({
          status: 409,
          code: "grant_refused",
          message: "Policy changed before commit preparation.",
        })
      }
      if (yield* gate.pages.credentialMoved(liveEffective.policy, latest.value.intent)) {
        return yield* new FenceError({
          status: 409,
          code: "approval_not_pending",
          message: "Approval credential moved before commit preparation.",
        })
      }
      if (input.grant !== null) {
        const rechecked = gate.pages.checkedGrant(liveEffective.policy, latest.value.intent, input.grant, yield* knownValues(gate, latest.value, liveEffective.policy))
        if (Result.isFailure(rechecked)) {
          return yield* new FenceError({
            status: 409,
            code: "grant_refused",
            message: rechecked.failure,
          })
        }
        const recheckedScopeText = yield* Effect.orDie(Effect.fromResult(canonicalJson(rechecked.success)))
        if (recheckedScopeText !== expectedGrantScopeText) {
          return yield* new FenceError({
            status: 409,
            code: "grant_refused",
            message: "Canonical grant scope changed before commit preparation.",
          })
        }
      }
    })
    const res = yield* linearizeRelayFinish({
      relayName: "approval.finish",
      ceremonyId: input.ceremonyId,
      targetScope: `approval:${record.id}`,
      signerCredentialId: signer.credentialId,
      payloadJson: redoPayloadJson,
      payloadSha256: sha256Hex(redoPayloadJson),
      reservedApprovalIds: [record.id],
      validatePrepareInTx,
      applyEffect,
      serializeResult: JSON.stringify,
      deserializeResult: (raw) => Schema.decodeUnknownSync(Schema.Struct({ ok: Schema.Literal(true) }))(JSON.parse(raw)),
      mapFenceError,
    })
    if (waiting) yield* awaitUntilWallClock(outcomeWaitMillis, signals.released(record.id))
    const skipDone = yield* (yield* PersonSettings).forPrincipal(effectivePrincipalId(signer.principalId)).skipApprovalDone
    return skipDone ? { ...res, auto_return: true as const, skip_approval_done: true as const } : res
  })

export const approvalFinish = vaultCall(
  Schema.Struct({
    ceremony_id: Id128,
    grant: Schema.NullOr(Schema.String.check(Schema.makeFilter((t: string) => (Buffer.byteLength(t) <= 4096 ? undefined : "over 4 KiB")))),
    assertion: VaultAssertion,
  }),
  (body) =>
    Effect.gen(function* () {
      const ceremony = yield* (yield* Ceremonies).take({ id: body.ceremony_id, kind: "approval", schema: ApprovalCeremony })
      if (Option.isNone(ceremony)) return yield* ceremonyGone
      const { approvalId, nonce, intentText, fingerprint } = ceremony.value
      yield* expireOverdue
      const finished = yield* findApprovalOn(approvalId, (gate, record) =>
        finish(gate, record, { ceremonyId: body.ceremony_id, nonce, intentText, fingerprint, grant: body.grant, assertion: body.assertion }),
      )
      if (Option.isNone(finished)) return yield* notPending
      return finished.value
    }),
)
