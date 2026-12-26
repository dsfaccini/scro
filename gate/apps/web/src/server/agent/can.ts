/**
 * `POST /v1/agent/can`: what the authorizer would answer now, without asking
 * anyone. A dry run classifies and evaluates like `/v1/authorize` and looks
 * at the blocks, grants and approvals the authorizer would for the calling
 * agent and instance, but it never creates an approval, never spends a grant
 * or an approval, and never holds.
 *
 * It runs no re-check (D196): the real request can still be denied when
 * GitHub changed after an approval. Like the authorizer, it denies what would
 * move a frozen branch, and ends a freeze GitHub shows over (D176).
 *
 * It uses the calling token's real GitHub credential candidates from the
 * signed agent call (`X-Scro-Agent-Credentials`),
 * and finds the approvals opened for the one it chose.
 *
 * It looks GitHub up only for repos of listed owners, by name (spar-06 §5a):
 * each lookup spends the proxy process's fetch budget the authorizer's own lookups
 * need, and a dry run is no reason to read a repo the person never listed. A
 * node id, a label id or the token's user names no repo up front, so a dry
 * run never looks one up. It reads only with a GitHub credential the calling
 * token holds, and refuses a token that holds none before it reads anything.
 * The answer says when it skipped a request lookup.
 */
import { groupOf } from "@scro/core"
import {
  type ActionDecision,
  askFacts,
  type AuthorizeRequest,
  actionLabel,
  actions,
  callFingerprint,
  type Because,
  type CredentialChoice,
  chooseCallCredential,
  chooseCredential,
  type CanAction,
  type CanActionAnswer,
  type CanAnswer,
  type CanLookup,
  type CanQuery,
  type CanRequest,
  ChatopsCommands,
  ClassifiedAction,
  classifyRequest,
  coveringGrants,
  type Decision,
  agentTime,
  evaluate,
  githubRetryRequest,
  intentSummary,
  lookupCredentials,
  lookupFailedNextStep,
  lookupFailure,
  type LookupAttempt,
  type LookupCredentials,
  matchPublicReleaseAssetRequest,
  type Policy,
  personSaid,
  Resolver,
  type RepoName,
  ResolverError,
  type Rule,
  ownerOf,
  pinnedGrantTargets,
  revealInvisible,
  standingDenyKey,
  targetLabel,
  type Targets,
} from "@scro/core/github"
import { Clock, Context, Effect, Option, Redacted, Result, Schema } from "effect"
import { AgentBlocks } from "../approvals/agent-blocks"
import { expireOverdue } from "../approvals/approvals"
import { GrantStore } from "../approvals/grant-store"
import { ApprovalStore } from "../approvals/store"
import { WebConfig } from "../config"
import { retryKey } from "../crypto"
import { ApiError } from "../http"
import { PolicySource } from "../policy/source"
import { beforeFirstPolicy, defaultBranchLookup, rerunLookup, unresolvedLookup, viewerLookup } from "../github/answers"
import { frozenDenial } from "../github/frozen-branches"
import { githubLookupFallback } from "../github/read-through/fallback"
import { ReadThrough } from "../github/read-through/resolver"
import { approvalUrl } from "./approvals"
import type { AgentCredential } from "./signature"

const ruleText = (rule: Rule): string => {
  const when = Object.entries(rule.when ?? {}).map(([key, value]) => `${key}=${String(value)}`)
  return [`${rule.mode} ${rule.action} on ${rule.repo}`, ...when].join(" ")
}

const reasonFor = (policy: Policy, because: Because): string => {
  switch (because._tag) {
    case "Locked":
      return "locked: no policy or grant allows it"
    case "Unresolved":
      return because.keys.includes("headSha")
        ? "the merge does not pin the PR head; use gh pr merge --match-head-commit <sha>"
        : `scro could not look up its ${because.keys.join(", ")} on GitHub. ${lookupFailedNextStep}`
    case "Indeterminate": {
      const rule = policy.rules[because.rule]
      const text = rule === undefined ? "" : ` (${ruleText(rule)})`
      return `rule ${because.rule + 1}${text} needs its ${because.key}, and the request names none. Name it, or ask the person whether the rule should cover requests without one.`
    }
    case "NoRule":
      return "no rule matches, so a person must approve"
    case "Rules":
      return because.rules
        .map((index) => {
          const rule = policy.rules[index]
          return rule === undefined ? `rule ${index + 1}` : `rule ${index + 1}: ${ruleText(rule)}`
        })
        .join("; ")
  }
}

/** `reasonFor` one action, naming why scro could not look up the default branch a rule needs. */
const actionReason = (policy: Policy, { action, because }: ActionDecision) =>
  Effect.gen(function* () {
    if (because._tag === "Unresolved") {
      const rerun = yield* rerunLookup(action, because.keys)
      if (rerun !== undefined) return `scro could not look up the workflow run it repeats${rerun.why === undefined ? "" : `: ${rerun.why}`}. ${rerun.next}`
      const failed = yield* unresolvedLookup(action, because.keys)
      if (failed !== undefined) {
        return `scro could not look up its ${because.keys.join(", ")} on GitHub${failed.why === undefined ? "" : `: ${failed.why}`}. ${failed.next}`
      }
    }
    if (because._tag === "Indeterminate" && because.key === "viewer") {
      const rule = policy.rules[because.rule]
      const text = rule === undefined ? "" : ` (${ruleText(rule)})`
      const { why, next } = yield* viewerLookup(action)
      return `rule ${because.rule + 1}${text} needs the vaulted GitHub account, which scro could not look up${why === undefined ? "" : `: ${why}`}. ${next}`
    }
    if (because._tag === "Indeterminate" && because.key === "author") {
      const rule = policy.rules[because.rule]
      const text = rule === undefined ? "" : ` (${ruleText(rule)})`
      return `rule ${because.rule + 1}${text} needs its author, which scro could not look up on GitHub. ${lookupFailedNextStep}`
    }
    if (because._tag !== "Indeterminate" || because.key !== "defaultBranch") return reasonFor(policy, because)
    const rule = policy.rules[because.rule]
    const text = rule === undefined ? "" : ` (${ruleText(rule)})`
    const { why, next } = yield* defaultBranchLookup(action)
    return `rule ${because.rule + 1}${text} needs the repo's default branch, which scro could not look up${why === undefined ? "" : `: ${why}`}. ${next}`
  })

const answerAction = (policy: Policy, decision: ActionDecision) =>
  Effect.map(
    actionReason(policy, decision),
    (reason): CanActionAnswer => ({
      action: decision.action.action,
      ...(decision.action.operation === undefined ? {} : { operation: decision.action.operation }),
      targets: decision.action.targets,
      mode: decision.mode,
      reason,
    }),
  )

const describe = (decision: ActionDecision) => {
  const target = targetLabel(decision.action.targets)
  return target === "" ? actionLabel(decision.action) : `${actionLabel(decision.action)} on ${target}`
}

const policyAnswer = (policy: Policy, decision: Decision) =>
  Effect.gen(function* () {
    const answered = yield* Effect.forEach(decision.actions, (d) => answerAction(policy, d))
    switch (decision.mode) {
      case "allow":
        return { mode: "allow", decidedBy: "policy", message: "allow: the policy allows it", actions: answered } satisfies CanAnswer
      case "ask": {
        const asked = decision.actions.filter((d) => d.mode === "ask").map(describe)
        return {
          mode: "ask",
          decidedBy: "policy",
          message: `ask: a person must approve ${asked.join(", ")}. Send the request; if scro answers that an approval is pending, run scro approval wait <approval id>, then send the request again.`,
          actions: answered,
        } satisfies CanAnswer
      }
      case "deny": {
        const at = decision.actions.findIndex((d) => d.mode === "deny")
        const denied = decision.actions[at]
        return {
          mode: "deny",
          decidedBy: "policy",
          message:
            denied === undefined
              ? "deny: the request performs no action scro knows"
              : `deny: ${describe(denied)}: ${answered[at]?.reason ?? ""}`,
          actions: answered,
        } satisfies CanAnswer
      }
    }
  })

/** Turns an `ask` into `allow` when the agent's active grants cover every `ask` action; spends nothing. */
const withGrants = (policy: Policy, decision: Decision, agentId: string, instanceId: string | undefined, answer: CanAnswer) =>
  Effect.gen(function* () {
    if (answer.mode !== "ask") return answer
    const now = yield* Clock.currentTimeMillis
    const grants = yield* (yield* GrantStore).active(agentId, now, groupOf(instanceId))
    const uses = coveringGrants(policy, decision, grants, { agentId, instanceId, now })
    if (uses === undefined) return answer
    const spent = uses.reduce((n, u) => n + u.count, 0)
    return {
      ...answer,
      mode: "allow",
      decidedBy: "grant",
      message: `allow: grant ${uses.map((u) => u.id).join(", ")} covers it; sending the request spends ${spent} ${spent === 1 ? "use" : "uses"}`,
    } satisfies CanAnswer
  })

const refKeys = ["base", "branch", "ref"] as const

/**
 * The action as the classifier would emit it: the given targets plus the
 * context a rule may need, the repo's default branch and a PR's base, looked
 * up when the resolver can. A merge or auto-merge that names no head gets the
 * PR's head now, the one `gh pr merge --match-head-commit` pins, so a grant
 * for that head answers as it would for the real request (persona-02 §4). A
 * failed lookup leaves the key out; the evaluator denies only if a rule needs
 * it.
 */
const classifiedAction = (query: CanAction) =>
  Effect.gen(function* () {
    const action = yield* Schema.decodeUnknownEffect(ClassifiedAction)({
      action: query.action,
      ...(query.operation === undefined ? {} : { operation: query.operation }),
      // GitHub stores variable names upper-cased, and so does the classifier (D178).
      targets:
        query.targets.variable === undefined
          ? query.targets
          : { ...query.targets, variable: query.targets.variable.toUpperCase() },
      unresolved: [],
    }).pipe(
      Effect.mapError(
        () => new ApiError({ status: 400, message: "write.other needs an operation, and only write.other takes one" }),
      ),
    )
    const { repo, pr } = action.targets
    if (repo === undefined) return action
    const resolver = yield* Resolver
    const conditions = actions[action.action].conditions
    const extra: { -readonly [K in keyof Targets]?: Targets[K] } = {}
    const needsBase = conditions.includes("base") && action.targets.base === undefined
    const needsHead = pinnedGrantTargets(action).includes("headSha") && action.targets.headSha === undefined
    if (pr !== undefined && (needsBase || needsHead)) {
      const info = yield* Effect.option(resolver.pullRequest(repo, pr))
      if (Option.isSome(info) && needsBase) extra.base = info.value.base
      if (Option.isSome(info) && needsHead) extra.headSha = info.value.headSha
    }
    if (action.targets.defaultBranch === undefined && refKeys.some((key) => conditions.includes(key))) {
      const branch = yield* Effect.option(resolver.defaultBranch(repo))
      if (Option.isSome(branch)) extra.defaultBranch = branch.value
    }
    if (action.targets.viewer === undefined && conditions.includes("author")) {
      const login = yield* Effect.option(resolver.viewer(repo))
      if (Option.isSome(login)) extra.viewer = login.value
    }
    return { ...action, targets: { ...action.targets, ...extra } }
  })

type GithubCandidates = readonly [string, ...Array<string>]

/** The GitHub credential ids the calling capability token holds (from the signed agent call). */
const tokenGithubCandidates = (credentials: ReadonlyArray<AgentCredential>): GithubCandidates | undefined => {
  const [first, ...more] = credentials.filter((c) => c.gate === "github").map((c) => c.id)
  return first === undefined ? undefined : [first, ...more]
}

const noGithubCredential = {
  _tag: "Refused",
  message:
    "scro: your machine token holds no GitHub credential\nAsk the person to attach a GitHub credential to your token on the vault page.",
} satisfies CredentialChoice

/** The listed owners whose repos scro reads with a credential of `candidates`; none where it cannot tell which credential that is. */
const readableOwners = (policy: Policy, candidates: GithubCandidates, routes: LookupCredentials) =>
  new Set(
    policy.owners.filter((owner) => {
      const ids = routes.forOwner(owner)
      return ids.length > 0 && ids.every((id) => candidates.includes(id))
    }),
  )

/** Whether every policy denial depends on missing facts. */
const deniesForMissingFacts = (decision: Decision): boolean =>
  decision.actions.every((d) => d.mode !== "deny" || d.because._tag === "Unresolved" || d.because._tag === "Indeterminate")

/**
 * A refused credential as the dry run's answer, or none when scro would
 * pick one. Each action says it is denied too, with the mode the policy alone
 * gives it (persona-03 §6).
 */
const credentialRefusal = (choice: CredentialChoice, decision: Decision, answer: CanAnswer): CanAnswer | undefined =>
  choice._tag === "Refused" && (answer.mode !== "deny" || deniesForMissingFacts(decision))
    ? {
        ...answer,
        mode: "deny",
        decidedBy: "credential",
        message: `deny: ${revealInvisible(choice.message)}`,
        actions: answer.actions.map((a) =>
          a.mode === "deny"
            ? a
            : { ...a, mode: "deny", reason: `no GitHub token for the request; the policy alone gives ${a.mode} (${a.reason})` },
        ),
      }
    : undefined

const authorizeRequest = (
  agent: DryRunAgent,
  query: CanRequest,
  candidates: GithubCandidates,
): AuthorizeRequest => ({
  request_id: "dry-run",
  gate: "github",
  agent_id: agent.agentId,
  // The instance enters the fingerprint, so the approvals this matches are the instance's own.
  ...(agent.instanceId === undefined ? {} : { instance_id: agent.instanceId }),
  agent_addr: agent.agentAddr,
  credential_ids: candidates,
  // A dry run knows no credential stamp, and the GitHub gate reads none.
  credential_stamps: {},
  method: query.method.toUpperCase(),
  url: query.url,
  headers: Object.fromEntries(Object.entries(query.headers).map(([name, value]) => [name.toLowerCase(), value])),
  body_b64: query.bodyBase64,
  body_truncated: query.bodyTruncated,
  body_sha256: query.bodySha256,
  signing: null,
})

const ReportLookupDiagnostics = Context.Reference<boolean>(
  "@scro/web/server/agent/can/ReportLookupDiagnostics",
  { defaultValue: () => true },
)

/** Keeps a freeze in force and shows its details after confirming it on GitHub. */
const frozenAnswer = (actions: ReadonlyArray<ClassifiedAction>, answer: CanAnswer) =>
  Effect.gen(function* () {
    if (answer.mode === "deny") return answer
    // The freeze may refer to a different repo from the requested branch.
    const frozen = yield* frozenDenial(actions).pipe(Effect.provideService(ReportLookupDiagnostics, false))
    return Option.match(frozen, {
      onNone: () => answer,
      onSome: (message): CanAnswer => ({ ...answer, mode: "deny", decidedBy: "freeze", message: `deny: ${message}` }),
    })
  })

/** The decision, evaluated again with the facts an ask's exclusions name, as the authorizer does (approval-options §6.5). */
const withAskFacts = (policy: Policy, agentId: string, decision: Decision) =>
  decision.mode === "ask"
    ? Effect.map(askFacts(decision), (actions) => evaluate(policy, { agentId, actions }))
    : Effect.succeed(decision)

const actionAnswer = (agent: DryRunAgent, candidates: GithubCandidates, policy: Policy, query: CanAction) =>
  Effect.gen(function* () {
    const { agentId } = agent
    const action = yield* classifiedAction(query)
    const decision = yield* withAskFacts(policy, agentId, evaluate(policy, { agentId, actions: [action] }))
    const byPolicy = yield* policyAnswer(policy, decision)
    const { origin } = yield* WebConfig
    const rawChoice = chooseCredential({
      candidates,
      map: policy,
      owners: [ownerOf(action.targets)],
      read: action.action === "read",
    })
    const choice = beforeFirstPolicy(rawChoice, yield* (yield* PolicySource).signed, origin)
    const refused = credentialRefusal(choice, decision, byPolicy)
    if (refused !== undefined) return refused
    return yield* withGrants(policy, decision, agentId, agent.instanceId, yield* frozenAnswer([action], byPolicy))
  })

/**
 * A raw request also matches approvals by fingerprint: the person's deny
 * stands for an hour (also for the same request worded otherwise), an
 * approved one lets the same request through once, and a pending one is
 * what the person still has to decide.
 */
const requestAnswer = (agent: DryRunAgent, candidates: GithubCandidates, policy: Policy, query: CanRequest) =>
  Effect.gen(function* () {
    const { agentId } = agent
    const call = authorizeRequest(agent, query, candidates)
    const classified = yield* Effect.result(
      classifyRequest(call).pipe(Effect.provideService(ChatopsCommands, policy.chatops)),
    )
    if (Result.isFailure(classified)) {
      return {
        mode: "deny",
        decidedBy: "classifier",
        message: `deny: ${revealInvisible(classified.failure.message)}`,
        actions: [],
      } satisfies CanAnswer
    }
    const decision = yield* withAskFacts(policy, agentId, evaluate(policy, { agentId, actions: classified.success.actions }))
    const byPolicy = yield* policyAnswer(policy, decision)
    const choice = beforeFirstPolicy(
      chooseCallCredential(call, classified.success, policy),
      yield* (yield* PolicySource).signed,
      (yield* WebConfig).origin,
    )
    const refused = credentialRefusal(choice, decision, byPolicy)
    if (refused !== undefined) return refused
    const answer = yield* frozenAnswer(classified.success.actions, byPolicy)
    if (answer.mode === "deny" || choice._tag === "Refused") return answer
    // A deny the person made to stand for an hour wins over the policy's allow too (C273).
    const store = yield* ApprovalStore
    const { seamSecret } = yield* WebConfig
    if (seamSecret === undefined) return yield* new ApiError({ status: 503, message: "SCRO_GATE_SEAM_SECRET is not set" })
    const fingerprint = yield* callFingerprint(call, choice.credential, githubRetryRequest(call), retryKey(Redacted.value(seamSecret)))
    const denyKey = standingDenyKey(agentId, classified.success.actions)
    yield* expireOverdue
    const now = yield* Clock.currentTimeMillis
    const denied = yield* store.findDenied(fingerprint, denyKey, now)
    if (Option.isSome(denied) && denied.value.deniedUntil !== null) {
      return {
        ...answer,
        mode: "deny",
        decidedBy: "denial",
        message: `deny: the person denied this request (approval ${denied.value.id}); scro denies it, however it is worded, without asking until ${agentTime(denied.value.deniedUntil, now, "up")}${denied.value.denyReason === null ? "" : `. ${personSaid(denied.value.denyReason)}`}`,
      } satisfies CanAnswer
    }
    if (answer.mode !== "ask") return answer
    const approved = yield* store.findApproved(fingerprint, now)
    if (Option.isSome(approved)) {
      return {
        ...answer,
        mode: "allow",
        decidedBy: "approval",
        message: `allow: approval ${approved.value.id} lets this request through once`,
      } satisfies CanAnswer
    }
    const granted = yield* withGrants(policy, decision, agentId, agent.instanceId, answer)
    if (granted.mode !== "ask") return granted
    const pending = yield* store.findPending(fingerprint)
    if (Option.isNone(pending)) return granted
    const url = approvalUrl((yield* WebConfig).origin, pending.value.id)
    return {
      ...granted,
      message: `ask: approval ${pending.value.id} for ${intentSummary(pending.value.intent)} is pending. Tell the person to approve it at ${url}, run scro approval wait ${pending.value.id}, then send the request again.`,
    } satisfies CanAnswer
  })

const attemptsOf = (error: ResolverError): ReadonlyArray<LookupAttempt> => {
  if (error.attempts !== undefined && error.attempts.length > 0) return error.attempts
  if (
    error.credential === undefined &&
    error.method === undefined &&
    error.path === undefined &&
    error.proxyStatus === undefined &&
    error.proxyCode === undefined
  ) {
    return []
  }
  return [
    {
      ...(error.credential === undefined ? {} : { credential: error.credential }),
      ...(error.from === undefined ? {} : { from: error.from }),
      ...(error.method === undefined ? {} : { method: error.method }),
      ...(error.path === undefined ? {} : { path: error.path }),
      ...(error.proxyStatus === undefined ? {} : { proxyStatus: error.proxyStatus }),
      ...(error.proxyCode === undefined ? {} : { proxyCode: error.proxyCode }),
      reason: error.reason,
      ...(error.detail === undefined ? {} : { detail: error.detail }),
      ...(error.retryable === undefined ? {} : { retryable: error.retryable }),
    },
  ]
}

/** `resolver`, refusing every lookup that does not name a repo of one of `owners`; records skipped and failed lookups for `CanAnswer.lookups`. */
const listedOwnersOnly = (
  resolver: Resolver["Service"],
  owners: ReadonlySet<string>,
  skipped: { count: number },
  recorded: Map<string, CanLookup>,
  now: number,
): Resolver["Service"] => {
  const refused = new Set<string>()
  const refuse = (lookup: string, key: string) =>
    Effect.gen(function* () {
      const id = `${lookup} ${key}`
      if ((yield* ReportLookupDiagnostics) && !refused.has(id)) {
        skipped.count++
        refused.add(id)
        recorded.set(id, { lookup, key, status: "skipped" })
      }
      return yield* new ResolverError({ lookup, key, reason: "unavailable" })
    })
  const trace = <A>(effect: Effect.Effect<A, ResolverError>): Effect.Effect<A, ResolverError> =>
    effect.pipe(
      Effect.tapError((error) =>
        Effect.gen(function* () {
          if (!(yield* ReportLookupDiagnostics)) return
          const id = `${error.lookup} ${error.key}`
          if (refused.has(id) || recorded.has(id)) return
          const attempts = attemptsOf(error)
          const { next } = lookupFailure(error, now)
          recorded.set(id, {
            lookup: error.lookup,
            key: error.key,
            status: "failed",
            reason: error.reason,
            ...(error.detail === undefined ? {} : { detail: error.detail }),
            ...(attempts.length === 0 ? {} : { attempts }),
            next,
          })
        }),
      ),
    )
  const listed = (repo: RepoName) => owners.has(repo.slice(0, repo.indexOf("/")))
  const onRepo =
    <Args extends ReadonlyArray<unknown>, A>(
      lookup: string,
      f: (repo: RepoName, ...args: Args) => Effect.Effect<A, ResolverError>,
    ) =>
    (repo: RepoName, ...args: Args): Effect.Effect<A, ResolverError> =>
      listed(repo) ? trace(f(repo, ...args)) : refuse(lookup, repo)
  return Resolver.of({
    node: (nodeId) => refuse("node", nodeId),
    labelNames: (ids) => refuse("labelNames", ids.join(",")),
    viewer: (repo) => (repo !== undefined && listed(repo) ? trace(resolver.viewer(repo)) : refuse("viewer", repo ?? "")),
    pullRequest: onRepo("pullRequest", resolver.pullRequest),
    issueLabels: onRepo("issueLabels", resolver.issueLabels),
    issueText: onRepo("issueText", resolver.issueText),
    defaultBranch: onRepo("defaultBranch", resolver.defaultBranch),
    release: onRepo("release", resolver.release),
    refCommit: onRepo("refCommit", resolver.refCommit),
    commitExists: onRepo("commitExists", resolver.commitExists),
    pullRequestFiles: onRepo("pullRequestFiles", resolver.pullRequestFiles),
    commitChecks: onRepo("commitChecks", resolver.commitChecks),
    compareBranch: onRepo("compareBranch", resolver.compareBranch),
    diff: onRepo("diff", resolver.diff),
    workflowRun: onRepo("workflowRun", resolver.workflowRun),
    workflowFile: onRepo("workflowFile", resolver.workflowFile),
    reviewAuthor: onRepo("reviewAuthor", resolver.reviewAuthor),
    commentAuthor: onRepo("commentAuthor", resolver.commentAuthor),
    // Only the person's chatops discovery reads workflow files; a dry run never does.
    workflowFiles: (repo) => refuse("workflowFiles", repo),
    ownerRepos: (owner) => refuse("ownerRepos", owner),
    pullRequestAutoMerge: onRepo("pullRequestAutoMerge", resolver.pullRequestAutoMerge),
    pullRequestInMergeQueue: onRepo("pullRequestInMergeQueue", resolver.pullRequestInMergeQueue),
    variable: (ref) =>
      (ref.repo === undefined ? ref.org !== undefined && owners.has(ref.org) : listed(ref.repo))
        ? trace(resolver.variable(ref))
        : refuse("variable", ref.repo ?? ref.org ?? ""),
  })
}

const actionSkipsLookupsNote =
  "Action-form can skips request lookups (such as GraphQL node ids); run scro policy check --request to check a raw request."

/** The agent a dry run answers: its id, instance id, peer IP, and gated credentials the proxy process signed. */
export interface DryRunAgent {
  readonly agentId: string
  readonly instanceId?: string
  readonly agentAddr: string
  readonly credentials: ReadonlyArray<AgentCredential>
}

/** The dry-run answer for one agent. */
export const dryRun = (agent: DryRunAgent, query: CanQuery) =>
  Effect.gen(function* () {
    const { agentId } = agent
    const now = yield* Clock.currentTimeMillis
    const blocks = yield* AgentBlocks
    const blocked = yield* blocks.blockedUntil(agentId, now)
    if (Option.isSome(blocked)) {
      return {
        mode: "deny",
        decidedBy: "block",
        message: `deny: the person blocked every request from this agent until ${agentTime(blocked.value, now, "up")}`,
        actions: [],
      } satisfies CanAnswer
    }
    const instanceBlocked =
      agent.instanceId === undefined ? Option.none<number>() : yield* blocks.instanceBlockedUntil(agentId, agent.instanceId, now)
    if (Option.isSome(instanceBlocked)) {
      return {
        mode: "deny",
        decidedBy: "block",
        message: `deny: the person blocked every request from this instance until ${agentTime(instanceBlocked.value, now, "up")}`,
        actions: [],
      } satisfies CanAnswer
    }
    if (query._tag === "Request") {
      const publicRelease = matchPublicReleaseAssetRequest(query)
      if (publicRelease === "github-redirect") {
        return {
          mode: "allow",
          decidedBy: "policy",
          message:
            "allow: scro sends this GET to github.com anonymously without a vaulted credential, Authorization, or Cookie and returns only a validated HTTPS 302 or 307 redirect to release-assets.githubusercontent.com",
          actions: [],
        } satisfies CanAnswer
      }
      if (publicRelease === "cdn-direct") {
        return {
          mode: "allow",
          decidedBy: "policy",
          message:
            "allow: release-assets.githubusercontent.com is reached directly via NO_PROXY without a vaulted credential; scro does not gate it",
          actions: [],
        } satisfies CanAnswer
      }
    }
    const policies = yield* PolicySource
    const candidates = tokenGithubCandidates(agent.credentials)
    if (candidates === undefined) {
      const refused = beforeFirstPolicy(noGithubCredential, yield* policies.signed, (yield* WebConfig).origin)
      return {
        mode: "deny",
        decidedBy: "credential",
        message: `deny: ${revealInvisible(refused.message)}`,
        actions: [],
      } satisfies CanAnswer
    }
    const policy = yield* policies.current
    const mapsNone = (policy.credentials ?? []).length === 0 && policy.readCredential === undefined
    const routes = lookupCredentials(policy, mapsNone ? yield* githubLookupFallback : undefined)
    const fresh = yield* (yield* ReadThrough).resolver(policy, { routes })
    const skipped = { count: 0 }
    const recorded = new Map<string, CanLookup>()
    const resolver = listedOwnersOnly(fresh, readableOwners(policy, candidates, routes), skipped, recorded, now)
    const answer = yield* (
      query._tag === "Action" ? actionAnswer(agent, candidates, policy, query) : requestAnswer(agent, candidates, policy, query)
    ).pipe(Effect.provideService(Resolver, resolver))
    const lookups = [...recorded.values()]
    const withLookups: CanAnswer = {
      ...answer,
      ...(lookups.length === 0 ? {} : { lookups }),
      ...(query._tag === "Action" ? { note: actionSkipsLookupsNote } : {}),
    }
    if (skipped.count === 0) return withLookups
    return {
      ...withLookups,
      message: `${withLookups.message} (A dry run looks GitHub up only for repos of listed owners and with your token's GitHub credentials, so it skipped ${skipped.count === 1 ? "a lookup" : `${skipped.count} lookups`}; the real request may get another answer.)`,
    } satisfies CanAnswer
  })
