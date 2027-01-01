/**
 * `policy.begin` and `policy.finish` (`proxy/docs/vault-relay.md` §3): sign a
 * policy draft the UI origin stored, for any served gate (C74), as the
 * gate's first version, the re-sign of a version a gate passkey signed
 * before phase 4, or the next version. Begin builds the gate D75 change and
 * answers the render model with the gate's effective diff, a `danger`
 * context line per loosening that needs a loophole warning, the waiting
 * requests it lets through, what it ends (in-force-now §4.4), and the base
 * version's signed change. Finish checks the loosening confirm (C15, C17),
 * verifies the assertion over `SHA-256(change)`, gathers a proposal's
 * evidence again and stores the version only when it is what was signed.
 */
import {
  canonicalJson,
  contextLine,
  type GateTypes,
  type PolicyModel,
  policyVersionView,
  policyWarningContext,
  renderBounds,
  renderModelVersion,
} from "@scro/core"
import { Clock, Effect, Option, Result, Schema } from "effect"
import { policyEnds, policyEndsLines } from "../approvals/policy-ends"
import { alsoLetsThrough, waitingLetThrough } from "../approvals/settle"
import { refuseHeldVersion } from "../approvals/standing-denies"
import type { ServedGate } from "../authorize/served-gate"
import { Ceremonies } from "../ceremonies"
import { type GateServices, servedGate } from "../gate-registry"
import { DraftProposal, PolicyDrafts } from "../policy/drafts"
import { recheckEvidence } from "../policy/evidence"
import {
  checkBase,
  closedProposalError,
  needsLooseningConfirm,
  policyChange,
  policyReview,
  storePolicyVersion,
  validatePolicyVersion,
} from "../policy/sign"
import { sha256Hex } from "../device-proof"
import { FenceError, linearizeRelayFinish } from "../fence"
import { signableChange } from "../signed-change"
import { ceremonyGone, Id128, VaultAssertion, vaultCall, vaultError } from "./http"
import { changeChallenge, checkedModel, recordApprovalSignature, requireAuthority, verifiedSigner } from "./verify"

const PolicyCeremony = Schema.fromJsonString(
  Schema.Struct({
    draftId: Schema.String,
    gate: Schema.String,
    change: Schema.String,
    base: Schema.NullOr(Schema.Int),
    /** The draft's canonical policy JSON, read with the gate's policy schema. */
    policy: Schema.String,
    proposal: Schema.NullOr(DraftProposal),
  }),
)

const noDraft = vaultError("not_found", "No such policy draft. Open the policy page again.")

/** The base version's assertion as the page passes it to the proxy process: `null` when a gate passkey signed it before phase 4. */
const baseAssertion = (signature: string | null, vaultSigned: boolean) =>
  Effect.gen(function* () {
    if (!vaultSigned || signature === null) return null
    return yield* Schema.decodeUnknownEffect(Schema.fromJsonString(Schema.Record(Schema.String, Schema.Unknown)))(signature).pipe(
      Effect.orDie,
    )
  })

/** The served gate a draft or ceremony names; one this process no longer serves has no draft to sign. */
const gateOf = (id: string) =>
  Effect.gen(function* () {
    const gate = yield* servedGate(id)
    return Option.isSome(gate) ? gate.value : yield* noDraft
  })

const requireOpenProposal = <T extends GateTypes>(gate: ServedGate<T, GateServices>, id: string) =>
  Effect.gen(function* () {
    const stored = yield* (yield* gate.proposals).find(id)
    if (Option.isNone(stored)) return yield* closedProposalError
    if (stored.value.state._tag === "Withdrawn") {
      return yield* vaultError("closed_proposal", "The agent withdrew this proposal. Nothing to sign.")
    }
    if (stored.value.state._tag !== "Open") return yield* closedProposalError
  })

const begin = <T extends GateTypes>(
  gate: ServedGate<T, GateServices>,
  draft: { readonly id: string; readonly base: number | null; readonly policy: string; readonly proposal: DraftProposal | null },
) =>
  Effect.gen(function* () {
    const { base, proposal } = draft
    const policy = yield* Schema.decodeEffect(gate.policyPages.policyJson)(draft.policy).pipe(Effect.orDie)
    const inForce = yield* checkBase(gate, base, proposal)
    if (proposal !== null) yield* requireOpenProposal(gate, proposal.id)
    yield* refuseHeldVersion(gate, policy)
    const { change, nonce } = yield* signableChange((nonce) => policyChange(gate, { base, policy, proposal, nonce }))
    const assertion = yield* baseAssertion(inForce.signature, inForce.vaultSigned)
    const resign =
      inForce.version !== null && assertion === null
        ? [
            contextLine(
              "Re-sign",
              `Version ${inForce.version} was signed before the vault page held your passkeys. Read the whole policy and sign it again.`,
              "warning",
            ),
          ]
        : []
    // What the edits change in effect shows whole: evidence whose lines do not fit is refused where it is gathered.
    const reach = (proposal?.evidence?.lines ?? []).map((line) => contextLine("What this changes", line, "danger"))
    const signing = gate.policyPages.signingContext === undefined ? [] : yield* gate.policyPages.signingContext(policy)
    const credentialWarnings = [...reach, ...signing].slice(0, Math.max(0, renderBounds.context - resign.length))
    const review = policyReview(gate, inForce, policy, proposal !== null)
    const before = resign.length + credentialWarnings.length
    const warnings = policyWarningContext(review.loopholes, review.ruleWarnings, renderBounds.context - before)
    const waiting = yield* waitingLetThrough(gate, { agentId: null, policy, grants: [] })
    const also = alsoLetsThrough(gate, waiting, renderBounds.context - before - warnings.length)
    const ends = yield* policyEnds(gate, { policy, now: yield* Clock.currentTimeMillis })
    const model: PolicyModel = {
      v: renderModelVersion,
      gate: gate.module.id,
      ceremony: "policy.version",
      signed: { change, nonce },
      view: policyVersionView(proposal !== null, gate.policyPages.changeNamesGate, proposal?.evidence !== undefined),
      context: [
        ...resign,
        ...credentialWarnings,
        ...warnings,
        ...also,
        ...policyEndsLines(gate, ends, renderBounds.context - before - warnings.length - also.length),
      ],
      summary: review.summary,
      base:
        inForce.version === null || inForce.change === null
          ? null
          : { version: inForce.version, change: inForce.change, assertion },
    }
    yield* checkedModel(model)
    const ceremonyId = yield* (yield* Ceremonies).begin({
      kind: "policy",
      schema: PolicyCeremony,
      data: { draftId: draft.id, gate: gate.module.id, change, base, policy: draft.policy, proposal },
    })
    return { ceremony_id: ceremonyId, model }
  })

export const policyBegin = vaultCall(Schema.Struct({ draft_id: Id128 }), ({ draft_id }) =>
  Effect.gen(function* () {
    const draft = yield* (yield* PolicyDrafts).find(draft_id)
    if (Option.isNone(draft)) return yield* noDraft
    const gate = yield* gateOf(draft.value.gate)
    return yield* gate.use((g) => begin(g, draft.value))
  }),
)

const finish = <T extends GateTypes>(
  gate: ServedGate<T, GateServices>,
  ceremonyId: string,
  ceremony: typeof PolicyCeremony.Type,
  body: { readonly confirm_loosening: boolean; readonly assertion: typeof VaultAssertion.Type },
) =>
  Effect.gen(function* () {
    const { draftId, change, base, proposal } = ceremony
    const policy = yield* Schema.decodeEffect(gate.policyPages.policyJson)(ceremony.policy).pipe(Effect.orDie)
    const inForce = yield* checkBase(gate, base, proposal)
    if (needsLooseningConfirm(gate, inForce, policy, proposal !== null) && !body.confirm_loosening) {
      return yield* vaultError(
        "loosening_unconfirmed",
        "This version gives agents more access, or is the first. Confirm the loosening changes before you sign.",
      )
    }
    const challenge = changeChallenge(change)
    const signer = yield* requireAuthority(
      yield* verifiedSigner(body.assertion, challenge),
      "policy.sign",
      { gate: gate.module.id },
      "Signing a policy version",
    )
    const mapFenceError = (err: FenceError) => {
      if (
        err.code === "closed_proposal" ||
        err.code === "stale_proposal" ||
        err.code === "standing_deny" ||
        err.code === "stale_policy"
      ) {
        return vaultError(err.code, err.message)
      }
      return vaultError(
        err.status === 400
          ? "bad_request"
          : err.status === 401
            ? "unauthorized"
            : err.status === 403
              ? "assertion_refused"
              : err.status === 409
                ? "stale_policy"
                : "passkeys_unavailable",
        `${err.code}: ${err.message}`,
      )
    }
    if (proposal !== null) {
      yield* requireOpenProposal(gate, proposal.id)
      yield* recheckEvidence(gate, inForce.policy, proposal).pipe(
        Effect.mapError((refused) => vaultError("stale_proposal", `This version was not stored: ${refused.message}.`)),
      )
    }
    const signatureText = JSON.stringify(body.assertion)
    const redoPayloadJson = Result.getOrThrow(
      canonicalJson({
        base,
        change,
        draft_id: draftId,
        gate: gate.module.id,
        proposal,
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
    const validatePrepareInTx = validatePolicyVersion(gate, { base, policy, proposal }).pipe(
      Effect.mapError((err) => new FenceError({ status: 409, code: err.code, message: err.message })),
    )
    const applyEffect = Effect.gen(function* () {
      const version = yield* storePolicyVersion(gate, {
        change,
        base,
        policy,
        proposal,
        signer,
        signature: signatureText,
        beforeCommitInTx: (storedVersion, signedAt) =>
          recordApprovalSignature({
            targetKind: "policy_version",
            targetId: `${gate.module.id}:v${storedVersion}`,
            signer,
            challenge,
            signatureJson: signatureText,
            signedAt,
          }).pipe(Effect.orDie),
      })
      yield* (yield* PolicyDrafts).signed(draftId)
      return { ok: true as const, version }
    })
    return yield* linearizeRelayFinish({
      relayName: "policy.finish",
      ceremonyId,
      targetScope: `policy:${gate.module.id}:${base ?? "init"}`,
      signerCredentialId: signer.credentialId,
      payloadJson: redoPayloadJson,
      payloadSha256: sha256Hex(redoPayloadJson),
      validatePrepareInTx,
      applyEffect,
      serializeResult: JSON.stringify,
      deserializeResult: (raw) =>
        Schema.decodeUnknownSync(Schema.Struct({ ok: Schema.Literal(true), version: Schema.Number }))(JSON.parse(raw)),
      mapFenceError,
    })
  })

export const policyFinish = vaultCall(
  Schema.Struct({ ceremony_id: Id128, confirm_loosening: Schema.Boolean, assertion: VaultAssertion }),
  (body) =>
    Effect.gen(function* () {
      const ceremony = yield* (yield* Ceremonies).take({ id: body.ceremony_id, kind: "policy", schema: PolicyCeremony })
      if (Option.isNone(ceremony)) return yield* ceremonyGone
      const gate = yield* gateOf(ceremony.value.gate)
      return yield* gate.use((g) => finish(g, body.ceremony_id, ceremony.value, body))
    }),
)
