/**
 * UI-origin session-authenticated API handlers for grant bundles
 * (`docs/design/grant-bundles.md` §9):
 *
 * - `GET /api/bundles/templates` — read-only active templates with active counts
 * - `POST /api/bundles/templates/remove` — session-only fail-closed removal
 * - `POST /api/bundles/revoke` — session-only one-click End of active bundle
 * - `POST /api/bundles/proposals/reject` — reject a pending template proposal
 * - `POST /api/bundles/activations/deny` — deny a pending activation request
 * - `POST /api/bundles/removals/reject` — keep a template an agent asks to remove
 */
import { Clock, Effect, Option, Schema } from "effect"
import { BundleName, BundleActivationId, BundleProposalId, BundleRemovalId } from "@scro/core"
import { GrantBundles } from "./store"
import { ApiError, respond } from "../http"
import { protectedRead, readAuthenticatedJson } from "../sessions"

const RemoveTemplateRequest = Schema.Struct({
  name: BundleName,
  version: Schema.Int.check(Schema.isGreaterThanOrEqualTo(1)),
})

const RevokeBundleRequest = Schema.Struct({
  activationId: BundleActivationId,
})

const RejectProposalRequest = Schema.Struct({
  proposalId: BundleProposalId,
})

const RejectRemovalRequest = Schema.Struct({
  removalId: BundleRemovalId,
})

/** `GET /api/bundles/templates`. */
export const listSavedTemplates = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        const bundles = yield* GrantBundles
        yield* bundles.expireOverdue
        const now = yield* Clock.currentTimeMillis
        const active = yield* bundles.listActiveTemplates
        const templates = yield* Effect.forEach(active, (t) =>
          Effect.map(bundles.countActiveActivationsForTemplate(t.name, t.version, now), (activeCount) => ({
            name: t.name,
            version: t.version,
            description: t.description,
            allowedAgents: t.allowedAgents,
            gates: [...new Set(t.members.map((m) => m.gate))].toSorted(),
            memberCount: t.members.length,
            members: t.members,
            highImpact: t.highImpact,
            signedBy: t.signedBy,
            createdAt: t.createdAt,
            activeCount,
          })),
        )
        return Response.json({ templates })
      }),
    ),
  )

/** `POST /api/bundles/templates/remove`. */
export const removeSavedTemplate = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { session, body } = yield* readAuthenticatedJson(RemoveTemplateRequest, request)
      const bundles = yield* GrantBundles
      const now = yield* Clock.currentTimeMillis
      const res = yield* bundles.removeTemplate({
        name: body.name,
        version: body.version,
        removedBy: session.passkeyId,
        now,
      }).pipe(
        Effect.catchTag("BundleConflict", (err) => Effect.fail(new ApiError({ status: 409, message: err.message }))),
      )
      if (!res.removed) {
        return yield* new ApiError({ status: 404, message: `Bundle template ${body.name} v${body.version} is not active.` })
      }
      return Response.json({ ok: true, endedActivations: res.endedActivations.length, revokedGrants: res.revokedGrants.length })
    }),
  )

/** `POST /api/bundles/revoke`. */
export const revokeActiveBundle = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(RevokeBundleRequest, request)
      const bundles = yield* GrantBundles
      const res = yield* bundles.revokeActivation({
        activationId: body.activationId,
        reason: "person",
        now: yield* Clock.currentTimeMillis,
      })
      if (!res.found) {
        return yield* new ApiError({ status: 404, message: "No such bundle activation." })
      }
      return Response.json({ ok: true, revokedGrants: res.revokedGrantIds.length })
    }),
  )

/** `POST /api/bundles/proposals/reject`. */
export const rejectBundleProposal = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(RejectProposalRequest, request)
      const ok = yield* (yield* GrantBundles).rejectProposal(body.proposalId).pipe(
        Effect.catchTag("BundleConflict", (err) => Effect.fail(new ApiError({ status: 409, message: err.message }))),
      )
      if (!ok) {
        return yield* new ApiError({ status: 409, message: "This bundle template proposal is no longer pending." })
      }
      return Response.json({ ok: true })
    }),
  )

/** `POST /api/bundles/activations/deny`. */
export const denyBundleActivation = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(RevokeBundleRequest, request)
      const ok = yield* (yield* GrantBundles).denyActivation(body.activationId).pipe(
        Effect.catchTag("BundleConflict", (err) => Effect.fail(new ApiError({ status: 409, message: err.message }))),
      )
      if (!ok) {
        return yield* new ApiError({ status: 409, message: "This bundle activation request is no longer pending." })
      }
      return Response.json({ ok: true })
    }),
  )

/** `POST /api/bundles/removals/reject`: keeps the template; it changes nothing an agent may do, so no passkey signs it. */
export const rejectBundleRemoval = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(RejectRemovalRequest, request)
      const ok = yield* (yield* GrantBundles).rejectRemoval(body.removalId).pipe(
        Effect.catchTag("BundleConflict", (err) => Effect.fail(new ApiError({ status: 409, message: err.message }))),
      )
      if (!ok) {
        return yield* new ApiError({ status: 409, message: "This request to remove a bundle template is no longer pending." })
      }
      return Response.json({ ok: true })
    }),
  )

void Option
