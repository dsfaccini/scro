/**
 * REST classification for api.github.com and release asset uploads on
 * uploads.github.com.
 *
 * 1. Match the path against the route table. No match → `deny`: a path
 *    outside GitHub's published API is a differential, not a new feature.
 *    `/repositories/{id}`, `/user/{id}` and `/organizations/{id}` reads (the
 *    form GitHub's pagination links use) match as their named-path routes
 *    without a repo or owner target. Writes through `/repositories/{id}` are
 *    denied (D22); the others only pass where the route table has them.
 * 2. Route-dependent canonicalization: a read carries no body; a write sends
 *    only declared query parameters, each once, and a JSON route's body is
 *    `application/json` and strict JSON.
 * 3. Classify each matching operation by `rest-actions.ts`.
 */
import { Effect, Result, Schema } from "effect"
import type { ClassifiedAction, Targets } from "../classified-action"
import { Owner, RepoName } from "../classified-action"
import { act, type Classification, writeOther } from "./act"
import { type CanonicalRequest, isRead, isUserAttachment, uploadsHost } from "./canonical"
import { ClassifyError, denied } from "./error"
import { type JsonValue, parseStrictJson } from "./json"
import {
  categoryActionFor,
  fixedRule,
  lockedCategories,
  type OperationContext,
  operationActions,
  releaseWrite,
} from "./rest-actions"
import { isValidRefName } from "./refs"
import { matchRoute, type RouteMatch } from "./rest-match"
import type { RestOperation } from "./rest-routes.gen"

const isRepoName = Schema.is(RepoName)
const isOwner = Schema.is(Owner)

const idAliases: ReadonlyArray<{ readonly prefix: string; readonly as: ReadonlyArray<string> }> = [
  { prefix: "repositories", as: ["repos", "_", "_"] },
  { prefix: "user", as: ["users", "_"] },
  { prefix: "organizations", as: ["orgs", "_"] },
]

/** Routes for a path, trying the id-alias form for reads when nothing else matches. */
const routesFor = (request: CanonicalRequest): Result.Result<{
  readonly matches: ReadonlyArray<RouteMatch>
  readonly aliased: boolean
}, ClassifyError> => {
  const matches = matchRoute(request.host, request.method, request.segments)
  const [first, id, ...rest] = request.segments
  const alias = idAliases.find((a) => a.prefix === first)
  if (alias === undefined || id === undefined || !/^[0-9]+$/.test(id)) {
    return Result.succeed({ matches, aliased: false })
  }
  if (first === "repositories" && !isRead(request.method)) {
    return Result.fail(denied("id-path-write", "writes through /repositories/{id} are not allowed; use /repos/{owner}/{repo}"))
  }
  if (matches.length > 0 || !isRead(request.method)) return Result.succeed({ matches, aliased: false })
  return Result.succeed({
    matches: matchRoute(request.host, request.method, [...alias.as, ...rest]),
    aliased: true,
  })
}

const targetsFromPath = (
  operation: RestOperation,
  params: ReadonlyMap<string, string>,
  aliased: boolean,
): Result.Result<Targets, ClassifyError> => {
  const targets: { -readonly [K in keyof Targets]: Targets[K] } = {}
  if (!aliased) {
    const owner = params.get("owner") ?? params.get("template_owner")
    const repo = params.get("repo") ?? params.get("template_repo")
    if (owner !== undefined && repo !== undefined) {
      const name = `${owner}/${repo}`.toLowerCase()
      if (!isRepoName(name)) return Result.fail(denied("bad-repo", "the path names an invalid repository"))
      targets.repo = name
    }
    const org = params.get("org") ?? (operation.path.startsWith("/users/{username}") ? params.get("username") : undefined)
    if (org !== undefined) {
      const lower = org.toLowerCase()
      if (!isOwner(lower)) return Result.fail(denied("bad-owner", "the path names an invalid owner"))
      targets.owner = lower
    }
  }
  const number = params.get("issue_number") ?? params.get("pull_number")
  if (number !== undefined) targets.pr = Number(number)
  const release = params.get("release_id")
  if (release !== undefined) targets.releaseId = Number(release)
  const branch = params.get("branch")
  if (branch !== undefined) {
    if (!isValidRefName(branch)) return Result.fail(denied("bad-ref", "the path names an invalid branch"))
    targets.branch = branch
  }
  const environment = params.get("environment_name")
  if (environment !== undefined) targets.environment = environment
  const secret = params.get("secret_name")
  if (secret !== undefined) targets.secret = secret
  const workflow = params.get("workflow_id")
  if (workflow !== undefined && !/^[0-9]+$/.test(workflow)) targets.workflow = workflow
  const sha = params.get("sha")
  if (sha !== undefined && /^[0-9a-fA-F]{40}$/.test(sha)) targets.sha = sha.toLowerCase()
  return Result.succeed(targets)
}

const jsonMediaType = "application/json"

/** The refusal of a JSON body without the JSON content type: what to change, and why scro does not change it. */
export const jsonContentTypeMessage =
  "a JSON body must be sent with Content-Type: application/json. Send the body with Content-Type: application/json: scro forwards each request as the client sent it, so it does not add the header."

/** JSON media type, with at most a `charset=utf-8` parameter. */
const isJsonContentType = (request: CanonicalRequest): boolean =>
  request.mediaType === jsonMediaType &&
  [...request.mediaTypeParams].every(([k, v]) => k === "charset" && v === "utf-8")

/** Route-dependent canonicalization; returns the parsed JSON body, if any. */
const checkRequest = (
  request: CanonicalRequest,
  operation: RestOperation,
): Result.Result<JsonValue | undefined, ClassifyError> => {
  if (isRead(request.method)) {
    return request.body.length === 0
      ? Result.succeed(undefined)
      : Result.fail(denied("read-with-body", "a read must not carry a body"))
  }
  const declared = operation.query ?? []
  const seen = new Set<string>()
  for (const { key } of request.query) {
    if (!declared.includes(key)) {
      return Result.fail(denied("undeclared-query", "the write carries a query parameter its route does not declare"))
    }
    if (seen.has(key)) return Result.fail(denied("duplicate-query", "a query parameter is sent twice"))
    seen.add(key)
  }
  if (request.body.length === 0) return Result.succeed(undefined)
  const bodyTypes = operation.body ?? []
  if (bodyTypes.length > 0 && !bodyTypes.includes(jsonMediaType)) {
    // A non-JSON route (markdown/render-raw): the body is opaque text.
    return request.mediaType !== undefined && bodyTypes.includes(request.mediaType)
      ? Result.succeed(undefined)
      : Result.fail(denied("content-type", "the content type is not one the route accepts"))
  }
  // C183: scro classifies the request the client sent, so it never adds the header itself.
  if (!isJsonContentType(request)) {
    return Result.fail(denied("content-type", jsonContentTypeMessage))
  }
  const parsed = parseStrictJson(request.body)
  if (Result.isFailure(parsed)) {
    return Result.fail(denied("strict-json", `the body is not strict JSON: ${parsed.failure.reason}`))
  }
  if (bodyTypes.length === 0) {
    const value = parsed.success
    const empty = typeof value === "object" && value !== null && !Array.isArray(value) && Object.keys(value).length === 0
    if (!empty) return Result.fail(denied("unexpected-body", "the route takes no request body"))
    return Result.succeed(undefined)
  }
  return Result.succeed(parsed.success)
}

const classifyOperation = (
  request: CanonicalRequest,
  match: RouteMatch,
  aliased: boolean,
): Classification =>
  Effect.gen(function* () {
    const { operation, params } = match
    const body = yield* Effect.fromResult(checkRequest(request, operation))
    const ctx: OperationContext = {
      operationId: operation.operationId,
      params,
      body,
      targets: yield* Effect.fromResult(targetsFromPath(operation, params, aliased)),
    }
    if (lockedCategories.some((c) => operation.category.startsWith(c))) {
      return [act("codespace.access", ctx.targets)]
    }
    const rule = operationActions[operation.operationId]
    if (typeof rule === "function") return yield* rule(ctx)
    if (rule !== undefined) return [fixedRule(rule, ctx)]
    if (isRead(request.method)) return [act("read", ctx.targets)]
    const categoryAction = categoryActionFor(operation.category, operation.path)
    if (categoryAction !== undefined) return [act(categoryAction, ctx.targets)]
    return [writeOther(operation.operationId, ctx.targets)]
  })

export const classifyRest = (request: CanonicalRequest): Classification =>
  Effect.gen(function* () {
    const { matches, aliased } = yield* Effect.fromResult(routesFor(request))
    if (matches.length === 0) {
      return request.segments.some((s) => s.includes("/"))
        ? yield* denied("encoded-slash", "an encoded slash is only allowed inside a ref, branch, tag, file path, label or environment name")
        : yield* denied("unknown-route", "the request matches no route in GitHub's published REST API")
    }
    const actions: Array<ClassifiedAction> = []
    for (const match of matches) actions.push(...(yield* classifyOperation(request, match, aliased)))
    return actions
  })

/**
 * Release asset uploads (`repos/upload-release-asset` on uploads.github.com):
 * `release.draft` while the release is a draft, else `release.publish`. The
 * body is the asset itself and is never parsed.
 *
 * A file attachment (`POST /user-attachments/assets`, what `gh pr create
 * --attach` and `gh issue comment --attach` send) is denied: it names its repo
 * only by `repository_id`, which scro cannot map to a repo, so neither the
 * repo rules nor the listed-owner check (D25) could apply, the reason D95
 * denies writes through `/repositories/{id}`.
 */
export const classifyUpload = (request: CanonicalRequest): Classification =>
  Effect.gen(function* () {
    if (isUserAttachment(uploadsHost, request.segments)) {
      return yield* denied(
        "attachment-upload",
        "scro does not allow file attachments: the upload names its repository only by id. Leave out --attach and link the file instead.",
      )
    }
    const [match, ...others] = matchRoute(uploadsHost, request.method, request.segments)
    if (match === undefined || others.length > 0 || match.operation.operationId !== "repos/upload-release-asset") {
      return yield* denied("unknown-route", "uploads.github.com only takes release asset uploads")
    }
    const declared = match.operation.query ?? []
    const seen = new Set<string>()
    for (const { key } of request.query) {
      if (!declared.includes(key) || seen.has(key)) {
        return yield* denied("undeclared-query", "the upload carries an undeclared or repeated query parameter")
      }
      seen.add(key)
    }
    const targets = yield* Effect.fromResult(targetsFromPath(match.operation, match.params, false))
    return [yield* releaseWrite(targets, undefined, undefined, undefined)]
  })
