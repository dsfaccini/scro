import { discoverChatops, RepoName, Resolver } from "@scro/core/github"
import { Effect, Schema } from "effect"
import { ChatopsDiscoveryRequest } from "../../lib/api"
import { ApiError, readJson, respond } from "../http"
import { withFreshResolver } from "./read-through/resolver"
import { requireSession } from "../sessions"

/**
 * POST /api/policy/discover: what starts a repo's workflows on a comment,
 * review, issue text or label, read from its workflow files on the default
 * branch through the read-through fetch, as policy edits (spar-07 H5). Only
 * the signed-in person asks, never an agent: each file is a budgeted fetch
 * `GET`. Applies nothing; the person adds findings to a draft and signs it.
 */
export const discoverChatopsHandler = (request: Request) =>
  respond(
    Effect.gen(function* () {
      yield* requireSession(request)
      const body = yield* readJson(ChatopsDiscoveryRequest, request)
      const repo = yield* Schema.decodeUnknownEffect(RepoName)(body.repo.trim().toLowerCase()).pipe(
        Effect.mapError(() => new ApiError({ status: 400, message: "Name the repo as owner/name." })),
      )
      const read = yield* withFreshResolver(
        Effect.gen(function* () {
          return yield* (yield* Resolver).workflowFiles(repo)
        }),
      ).pipe(
        Effect.mapError(
          (error) =>
            new ApiError({
              status: 502,
              message:
                error.reason === "not-found"
                  ? `GitHub has no repo ${repo} that a vaulted token can read.`
                  : `scro could not read ${repo}'s workflow files through the proxy process. Is the vault open?`,
            }),
        ),
      )
      return Response.json({ repo, findings: discoverChatops(repo, read.files, read.unread) })
    }),
  )
