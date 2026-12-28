/**
 * The classifier entry point: one broker authorize call in, the actions it
 * performs out. Fails closed: a request scro cannot classify confidently
 * fails with `ClassifyError`, which the authorizer turns into `deny`.
 *
 * 1. Canonicalize (D22, `canonical.ts`).
 * 2. Route by host and path: GraphQL (`POST api.github.com/graphql`), REST
 *    (`rest.ts`), git smart HTTP on github.com (`git.ts`), release asset
 *    uploads on uploads.github.com.
 * 3. Give each label action on a PR the repo its head branch lives in
 *    (`withHeadRepo`).
 * 4. Check every action against the `ClassifiedAction` schema. A request with
 *    no actions is denied.
 *
 * Chatops commands come from the `ChatopsCommands` reference; the authorizer
 * provides the policy's list.
 */
import { Effect, Result, Schema } from "effect"
import type { AuthorizeRequest } from "../../authorize-request"
import { ClassifiedAction } from "../classified-action"
import { Resolver } from "../resolver"
import type { Classification } from "./act"
import { apiHost, type CanonicalRequest, canonicalize, gitHost, isRead } from "./canonical"
import { ClassifyError, denied } from "./error"
import { classifyGit } from "./git"
import { classifyGraphql, type GraphqlPayload, type MutationCall, mutationCalls, mutationFieldNames } from "./graphql"
import { isJsonObject, type JsonValue, parseStrictJson } from "./json"
import { classifyRest, classifyUpload } from "./rest"
import { matchRoute } from "./rest-match"

export interface ClassifiedRequest {
  /** The URL the request fingerprint hashes (`CanonicalRequest.url`). */
  readonly url: string
  readonly actions: ReadonlyArray<ClassifiedAction>
}

const graphqlPayload = (request: CanonicalRequest): Result.Result<GraphqlPayload, ClassifyError> => {
  if (request.query.length > 0) {
    return Result.fail(denied("undeclared-query", "a GraphQL request carries no query parameters"))
  }
  const jsonType =
    request.mediaType === "application/json" &&
    [...request.mediaTypeParams].every(([k, v]) => k === "charset" && v === "utf-8")
  if (!jsonType) return Result.fail(denied("content-type", "a GraphQL body must be application/json"))
  const parsed = parseStrictJson(request.body)
  if (Result.isFailure(parsed)) {
    return Result.fail(denied("strict-json", `the body is not strict JSON: ${parsed.failure.reason}`))
  }
  const body: JsonValue = parsed.success
  if (!isJsonObject(body)) {
    return Result.fail(denied("graphql-batch", "a GraphQL body must be one JSON object; batches are denied"))
  }
  if (Object.keys(body).some((k) => k !== "query" && k !== "variables" && k !== "operationName")) {
    return Result.fail(denied("graphql-body", "unexpected field in a GraphQL body"))
  }
  const { query, variables, operationName } = body
  if (typeof query !== "string") return Result.fail(denied("graphql-body", "query must be a string"))
  if (variables !== undefined && variables !== null && !isJsonObject(variables)) {
    return Result.fail(denied("graphql-body", "variables must be an object"))
  }
  if (operationName !== undefined && operationName !== null && typeof operationName !== "string") {
    return Result.fail(denied("graphql-body", "operationName must be a string"))
  }
  return Result.succeed({
    query,
    ...(variables === undefined ? {} : { variables }),
    ...(operationName === undefined ? {} : { operationName }),
  })
}

/** A GraphQL classify failure as a `ClassifyError`; the reason becomes the code. */
const classifyGraphqlRequest = (payload: GraphqlPayload): Classification =>
  classifyGraphql(payload).pipe(Effect.mapError((e) => denied(`graphql-${e.reason}`, e.message)))

/**
 * A REST or GraphQL push drops commits only with `force: true`, which its
 * classifier marks; GitHub refuses any other move that is not a fast
 * forward. So every other one is not forced.
 */
const unforcedApiPush = (action: ClassifiedAction): ClassifiedAction =>
  action.action === "git.push" && action.targets.forced === undefined
    ? { ...action, targets: { ...action.targets, forced: false } }
    : action

const route = (request: CanonicalRequest): Classification => {
  if (request.host === gitHost) return classifyGit(request)
  if (request.host !== apiHost) return classifyUpload(request)
  if (request.segments.length === 1 && request.segments[0] === "graphql") {
    if (request.method !== "POST") {
      return Effect.fail(denied("graphql-method", "GraphQL requests must be POSTs"))
    }
    return Effect.flatMap(Effect.fromResult(graphqlPayload(request)), classifyGraphqlRequest)
  }
  return classifyRest(request)
}

const decodeAction = Schema.decodeUnknownEffect(ClassifiedAction)

/**
 * A label action on a numbered issue or PR with `headRepo`, the repo the PR's
 * head branch lives in (spar-10 §2): a gate label on a fork's PR gets no
 * grant, since every push to the fork would run or merge under it. An issue,
 * a PR whose fork is gone and a failed lookup leave it absent, which the
 * grant check reads as no PR of the repo's own.
 */
const withHeadRepo = (action: ClassifiedAction): Effect.Effect<ClassifiedAction, never, Resolver> =>
  Effect.gen(function* () {
    const { repo, pr, command, renamedFrom } = action.targets
    const labels = action.action === "label.add" || action.action === "label.remove"
    if (!labels || repo === undefined || pr === undefined || command !== undefined || renamedFrom !== undefined) {
      return action
    }
    const head = yield* Effect.result((yield* Resolver).pullRequestAutoMerge(repo, pr))
    return Result.isSuccess(head) && head.success.headRepo !== undefined
      ? { ...action, targets: { ...action.targets, headRepo: head.success.headRepo } }
      : action
  })

/** Classifies a request and returns its canonical URL with the actions. */
export const classifyRequest = (
  request: AuthorizeRequest,
): Effect.Effect<ClassifiedRequest, ClassifyError, Resolver> =>
  Effect.gen(function* () {
    const canonical = yield* canonicalize(request)
    const classified = yield* route(canonical)
    const routed = canonical.host === gitHost ? classified : classified.map(unforcedApiPush)
    if (routed.length === 0) return yield* denied("no-actions", "the request performs no action scro knows")
    const actions = yield* Effect.forEach(routed, withHeadRepo)
    const checked = yield* Effect.forEach(actions, (a) =>
      decodeAction(a).pipe(
        Effect.mapError(() => denied("bad-target", "a target read from the request is not valid")),
      ),
    )
    return { url: canonical.url, actions: dedupe(checked) }
  })

/** The actions a request performs. */
export const classify = (
  request: AuthorizeRequest,
): Effect.Effect<ReadonlyArray<ClassifiedAction>, ClassifyError, Resolver> =>
  Effect.map(classifyRequest(request), (r) => r.actions)

/**
 * What `gatherIntentFacts` reads from the request itself, beyond the
 * classified actions: the matched REST operation and path parameters, the
 * evaluated GraphQL mutation inputs, and the parsed JSON body when it was
 * not truncated.
 */
export interface RequestFactsContext {
  readonly rest?: {
    readonly operationId: string
    readonly params: ReadonlyMap<string, string>
  }
  readonly mutations?: ReadonlyArray<MutationCall>
  readonly body?: JsonValue
  readonly unreadBody?: true
}

/** Extracts `RequestFactsContext` from an authorize call; empty when it does not canonicalize. */
export const requestFactsContext = (request: AuthorizeRequest): Effect.Effect<RequestFactsContext> =>
  Effect.match(canonicalize(request), {
    onFailure: () => ({}),
    onSuccess: (canonical): RequestFactsContext => {
      if (canonical.host === gitHost || isRead(canonical.method)) return {}
      const body = request.body_truncated ? undefined : Result.getOrUndefined(parseStrictJson(canonical.body))
      if (canonical.host === apiHost && canonical.segments.length === 1 && canonical.segments[0] === "graphql") {
        const payload = Result.getOrUndefined(graphqlPayload(canonical))
        return {
          ...(body === undefined ? {} : { body }),
          ...(payload === undefined ? {} : { mutations: mutationCalls(payload) }),
        }
      }
      const matched = matchRoute(canonical.host, canonical.method, canonical.segments)[0]
      return {
        ...(matched === undefined ? {} : { rest: { operationId: matched.operation.operationId, params: matched.params } }),
        ...(body === undefined ? {} : { body }),
        ...(body === undefined && (canonical.body.length > 0 || request.body_truncated || request.body_streamed) ? { unreadBody: true } : {}),
      }
    },
  })

/**
 * The GitHub operations a write names, for the intent's operation fact: the
 * REST operation each route it matches names, such as
 * `actions/delete-repo-secret`, or each mutation field of a GraphQL document.
 * None for a read, a git request or a call that does not canonicalize.
 */
export const requestOperations = (request: AuthorizeRequest): Effect.Effect<ReadonlyArray<string>> =>
  Effect.match(canonicalize(request), {
    onFailure: () => [],
    onSuccess: (canonical) => {
      if (canonical.host === gitHost || isRead(canonical.method)) return []
      if (canonical.host === apiHost && canonical.segments.length === 1 && canonical.segments[0] === "graphql") {
        const body = Result.getOrUndefined(parseStrictJson(canonical.body))
        const query = isJsonObject(body) ? body["query"] : undefined
        return typeof query === "string" ? [...new Set(mutationFieldNames(query))] : []
      }
      return [...new Set(matchRoute(canonical.host, canonical.method, canonical.segments).map((m) => m.operation.operationId))]
    },
  })

/**
 * One action per action and targets; the bot texts of actions that differ
 * only in them are merged. The merged action keeps a `longerWord` only when
 * each has one, so a command a text carries on its own wins.
 */
const dedupe = (actions: ReadonlyArray<ClassifiedAction>): ReadonlyArray<ClassifiedAction> => {
  const seen = new Map<string, ClassifiedAction>()
  for (const a of actions) {
    const key = JSON.stringify([a.action, a.operation, Object.entries(a.targets).sort(), a.unresolved])
    const kept = seen.get(key)
    if (kept === undefined) {
      seen.set(key, a)
      continue
    }
    const texts = [...(kept.botTexts ?? [])]
    for (const text of a.botTexts ?? []) {
      if (!texts.some((t) => t.where === text.where && t.text === text.text)) texts.push(text)
    }
    const { longerWord: _, ...rest } = kept
    const merged = a.longerWord === undefined ? rest : kept
    seen.set(key, texts.length > 0 ? { ...merged, botTexts: texts } : merged)
  }
  return [...seen.values()]
}

export { ClassifyError } from "./error"
export { ChatopsCommands } from "./chatops"
export { parseStrictJson, parseStrictJsonText, StrictJsonError } from "./json"
export { canonicalize, type CanonicalRequest, githubHosts } from "./canonical"
export { githubRetryRequest } from "./retry"
export {
  matchPublicReleaseAssetRequest,
  type PublicReleaseAssetRoute,
  releaseAssetsHost,
} from "./public-release"
