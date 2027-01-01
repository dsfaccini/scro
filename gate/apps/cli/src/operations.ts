/**
 * The agent API calls, shared by the CLI commands and the MCP tools.
 */
import {
  ActionName,
  ActionsReply,
  AgentApproval,
  AgentApprovals,
  AgentBlocksReply,
  AgentGrants,
  AgentProposal,
  AgentProposals,
  agentPaths,
  type CanAction,
  CanAnswer,
  type CanRequest,
  editGuide,
  maxApprovalWaitSeconds,
  PolicyEdit,
  PolicyReply,
  ProposalChange,
  ProposalCreated,
  sha256,
  type Targets,
  UnfreezeRequested,
  Whoami,
} from "@scro/core/github"
import {
  AuditExportCreated,
  auditExportIdPattern,
  type AuditExportKind,
  auditExportKinds,
  auditExportMaxWaitSeconds,
  AuditExportPage,
  type AuditExportRow,
  AuditExportStatusReply,
  GateActionsReply,
  GatePolicyReply,
  githubBodyPreviewLimit,
} from "@scro/core"
import { Clock, Effect, Option, Result, Schema } from "effect"
import { Base64Url, Hex } from "effect/encoding"
import { type ClientError, isUpdateNotice, outage, ScroClient } from "./client"
import { keyPaths, TokenCredential, TokenInfo, TokenReply } from "./keys/wire"

/** Input the CLI or the agent got wrong, before any call. */
export class UsageError extends Schema.TaggedError<UsageError>()("UsageError", { message: Schema.String }) {}

/** Merged reply of `scro whoami`: gate `GET /v1/agent/whoami` plus proxy `GET /v1/token` when served. */
export const WhoamiOutput = Schema.Struct({
  ...Whoami.fields,
  token: Schema.optionalKey(TokenInfo),
  credentials: Schema.optionalKey(Schema.Array(TokenCredential)),
})
export type WhoamiOutput = typeof WhoamiOutput.Type

export const whoami = ScroClient.use((c) => c.call("GET", agentPaths.whoami, Whoami))

/** `GET /v1/token` from the proxy agent host; `undefined` when an older proxy or direct gate does not serve it. */
export const readToken = ScroClient.use((c) =>
  c.call("GET", keyPaths.token, TokenReply, { noNonce: true }).pipe(
    Effect.catchTag("ClientError", (error) =>
      error.status === 401 || error.status === 403 || error.status === 404 || error.status === 405
        ? Effect.succeed(undefined)
        : Effect.fail(error),
    ),
  ),
)

/** Gate `whoami` merged with proxy `GET /v1/token` when the proxy serves it. */
export const whoamiWithToken: Effect.Effect<WhoamiOutput, ClientError, ScroClient> = Effect.gen(function* () {
  const me = yield* whoami
  const tok = yield* readToken
  return tok === undefined ? me : { ...me, token: tok.token, credentials: tok.credentials }
})

/** `GET /v1/token` for `scro key list`: the credentials this machine's token can use. */
export const listKeys: Effect.Effect<TokenReply, ClientError | UsageError, ScroClient> = ScroClient.use((c) =>
  c.call("GET", keyPaths.token, TokenReply, { noNonce: true }).pipe(
    Effect.mapError((error): ClientError | UsageError => {
      const tokenRefusal =
        error.error === "token_invalid" || error.error === "token_expired" || /(machine|capability) token/i.test(error.message)
      if (
        (error.status === 403 && !tokenRefusal) ||
        (error.status === 404 && error.error !== "keys_off") ||
        error.status === 405
      ) {
        return new UsageError({
          message: "scro key list: this proxy process is older than the CLI; upgrade scro on the scro VM.",
        })
      }
      return error
    }),
  ),
)

export const listActions = ScroClient.use((c) => c.call("GET", agentPaths.actions, ActionsReply))

export const getPolicy = ScroClient.use((c) => c.call("GET", agentPaths.policy, PolicyReply))

/** Whether `gate`, a gate option's value, names GitHub's gate, whose replies have their own shape; no gate names it too. */
export const isGitHubGate = (gate: string | undefined): boolean => gate === undefined || gate.toLowerCase() === "github"

/** `GET /v1/agent/actions?gate=…` for a gate other than GitHub's. */
export const listGateActions = (gate: string) =>
  ScroClient.use((c) => c.call("GET", agentPaths.actions, GateActionsReply, { query: { gate } }))

/** `GET /v1/agent/policy?gate=…` for a gate other than GitHub's. */
export const getGatePolicy = (gate: string) =>
  ScroClient.use((c) => c.call("GET", agentPaths.policy, GatePolicyReply, { query: { gate } }))

export const listProposals = (gate?: string) =>
  ScroClient.use((c) =>
    c.call("GET", agentPaths.proposals, AgentProposals, gate !== undefined && gate !== "" ? { query: { gate } } : {}),
  )

/** Active timed grants covering this caller, soonest-expiring first. */
export const listGrants = (options?: { readonly gate?: string | undefined }) => {
  const gate = options?.gate
  return ScroClient.use((c) =>
    c.call("GET", agentPaths.grants, AgentGrants, gate !== undefined && gate !== "" ? { query: { gate } } : {}),
  )
}

/** Active blocks, standing denies, and frozen branches covering this caller. */
export const listBlocks = ScroClient.use((c) => c.call("GET", agentPaths.blocks, AgentBlocksReply))

/** Target keys `can` takes besides the repo or owner, as CLI flags and MCP parameters. */
export const targetOptions = [
  "base",
  "branch",
  "tag",
  "ref",
  "label",
  "environment",
  "workflow",
  "context",
  "secret",
  "variable",
  "bot",
  "command",
] as const
export type TargetOption = (typeof targetOptions)[number]

/**
 * `owner/repo`, `owner/repo#12` or `owner`. Owner and repo are lower-cased,
 * the way the classifier names them.
 */
export const parseTarget = (text: string): Effect.Effect<Targets, UsageError> => {
  const match = /^([A-Za-z0-9_.-]+)(?:\/([A-Za-z0-9_.-]+)(?:#([1-9][0-9]{0,9}))?)?$/.exec(text.trim())
  if (match === null) {
    return Effect.fail(new UsageError({ message: `Expected owner/repo, owner/repo#number or owner, got ${text}` }))
  }
  const [, owner = "", repo, number] = match
  if (repo === undefined) return Effect.succeed({ owner: owner.toLowerCase() })
  return Effect.succeed({
    repo: `${owner}/${repo}`.toLowerCase(),
    ...(number === undefined ? {} : { pr: Number(number) }),
  })
}

export interface CanActionInput {
  readonly action: string
  readonly target?: string | undefined
  readonly options?: Partial<Record<TargetOption, string>>
}

/** Dry run for an action on a target, e.g. `pr.merge` on `acme/web#12`. */
export const canAction = (input: CanActionInput) =>
  Effect.gen(function* () {
    const [name, ...operation] = input.action.split(":")
    const action = yield* Schema.decodeUnknownEffect(ActionName)(name).pipe(
      Effect.mapError(
        () => new UsageError({ message: `Unknown action ${input.action}. scro policy actions lists them.` }),
      ),
    )
    const targets = input.target === undefined ? {} : yield* parseTarget(input.target)
    const options = Object.fromEntries(
      targetOptions.flatMap((key) => {
        const value = input.options?.[key]
        return value === undefined ? [] : [[key, value]]
      }),
    )
    const query: CanAction = {
      _tag: "Action",
      action,
      ...(operation.length === 0 ? {} : { operation: operation.join(":") }),
      targets: { ...targets, ...options },
    }
    return yield* ScroClient.use((c) => c.call("POST", agentPaths.can, CanAnswer, { body: query }))
  })

export interface CanRequestInput {
  readonly method: string
  readonly url: string
  readonly body?: Uint8Array | undefined
  readonly contentType?: string | undefined
}

/** Dry run for an HTTP request to GitHub: what the authorizer would answer if the proxy process sent it now. */
export const canRequest = (input: CanRequestInput) =>
  Effect.gen(function* () {
    if (URL.parse(input.url) === null) return yield* new UsageError({ message: `Not a URL: ${input.url}` })
    const body = input.body ?? new Uint8Array()
    const contentType = input.contentType ?? (body.length > 0 ? "application/json" : undefined)
    const query: CanRequest = {
      _tag: "Request",
      method: input.method.toUpperCase(),
      url: input.url,
      headers: contentType === undefined ? {} : { "content-type": contentType },
      bodyBase64: Base64Url.encode(body.subarray(0, githubBodyPreviewLimit)),
      bodyTruncated: body.length > githubBodyPreviewLimit,
      bodySha256: Hex.encode(yield* sha256(body)),
    }
    return yield* ScroClient.use((c) => c.call("POST", agentPaths.can, CanAnswer, { body: query }))
  })

const editKinds = editGuide.map((g) => g.kind).join(", ")

/**
 * Why `edits` is not a proposal, in terms an agent can fix at once: the first
 * edit that does not decode, with a valid edit of its kind.
 */
export const proposalIssue = (edits: unknown, error: string): string => {
  const list = Schema.decodeUnknownOption(Schema.Array(Schema.Unknown))(edits)
  if (Option.isNone(list)) return "the file must hold a JSON array of 1 to 50 edits"
  if (list.value.length === 0 || list.value.length > 50) return "a proposal holds 1 to 50 edits"
  for (const [index, edit] of list.value.entries()) {
    const decoded = Schema.decodeUnknownResult(PolicyEdit, { onExcessProperty: "error" })(edit)
    if (Result.isSuccess(decoded)) continue
    const tag = Schema.decodeUnknownOption(Schema.Struct({ _tag: Schema.String }))(edit)
    const guide = Option.isSome(tag) ? editGuide.find((g) => g.kind === tag.value._tag) : undefined
    return guide === undefined
      ? `edit ${index + 1} has no known _tag; it is one of ${editKinds}`
      : `edit ${index + 1} (${guide.kind}): ${decoded.failure.message}\nA valid ${guide.kind}: ${JSON.stringify(guide.example)}`
  }
  return error
}

/**
 * Proposes a change to the policy of `gate`, a gate other than GitHub's; the
 * gate process checks the edits against that gate's schema.
 */
export const proposeToGate = (gate: string, edits: unknown, reason: string) =>
  ScroClient.use((c) => c.call("POST", agentPaths.proposals, ProposalCreated, { body: { gate, edits, reason } }))

/** Proposes a change to GitHub's policy; the person reviews and signs it on the approver device. */
export const propose = (edits: unknown, reason: string) =>
  Effect.gen(function* () {
    const decoded = yield* Schema.decodeUnknownEffect(ProposalChange, { onExcessProperty: "error" })(edits).pipe(
      Effect.mapError(
        (error) =>
          new UsageError({
            message: `The edits are not a valid proposal: ${proposalIssue(edits, error.message)}\nscro propose --help shows each edit kind.`,
          }),
      ),
    )
    return yield* ScroClient.use((c) =>
      c.call("POST", agentPaths.proposals, ProposalCreated, { body: { edits: decoded, reason } }),
    )
  })

export interface ProposePolicyInput {
  readonly gate?: string | undefined
  readonly baseVersion: number | null
  readonly policy: unknown
  readonly reason: string
}

/**
 * Proposes a change to a gate's policy as a desired policy JSON document
 * against an exact `baseVersion`. The server validates the policy, lowers the
 * delta into typed edits, and enforces all existing proposal invariants.
 */
export const proposePolicy = (input: ProposePolicyInput) =>
  ScroClient.use((c) =>
    c.call("POST", agentPaths.proposals, ProposalCreated, {
      body: {
        ...(input.gate === undefined ? {} : { gate: input.gate }),
        baseVersion: input.baseVersion,
        policy: input.policy,
        reason: input.reason,
      },
    }),
  )

/** Parses `--base-version` flag text (`null`/`default` → `null`, positive integer → number). */
export const parseBaseVersion = (raw: string): Effect.Effect<number | null, UsageError> => {
  const trimmed = raw.trim().toLowerCase()
  if (trimmed === "null" || trimmed === "default") return Effect.succeed(null)
  if (/^[1-9][0-9]*$/.test(trimmed)) {
    const n = Number(trimmed)
    if (Number.isSafeInteger(n)) return Effect.succeed(n)
  }
  return Effect.fail(new UsageError({ message: `Expected --base-version to be a positive integer or null, got ${raw}` }))
}

const PolicyShowEnvelope = Schema.Struct({
  gate: Schema.optionalKey(Schema.String),
  version: Schema.NullOr(Schema.Int),
  signedAt: Schema.optionalKey(Schema.NullOr(Schema.Number)),
  policy: Schema.Unknown,
  loopholes: Schema.optionalKey(Schema.Unknown),
  shadowWarnings: Schema.optionalKey(Schema.Unknown),
})

const PolicySubmitEnvelope = Schema.Struct({
  gate: Schema.optionalKey(Schema.String),
  baseVersion: Schema.NullOr(Schema.Int),
  policy: Schema.Unknown,
})

const PolicyOnlyEnvelope = Schema.Struct({
  gate: Schema.optionalKey(Schema.String),
  signedAt: Schema.optionalKey(Schema.NullOr(Schema.Number)),
  policy: Schema.Unknown,
  loopholes: Schema.optionalKey(Schema.Unknown),
  shadowWarnings: Schema.optionalKey(Schema.Unknown),
})

/**
 * Resolves desired-policy JSON from `--json-file`: accepts either the full
 * JSON envelope from `scro policy show --json` (`{ gate?, version, policy, ... }`),
 * an explicit `{ gate?, baseVersion, policy }` object, or a raw policy body
 * accompanied by `--base-version`.
 */
export const parseDesiredPolicyInput = (
  parsed: unknown,
  options: { readonly gate?: string | undefined; readonly baseVersion?: number | null | undefined },
): Effect.Effect<{ readonly gate?: string | undefined; readonly baseVersion: number | null; readonly policy: unknown }, UsageError> =>
  Effect.gen(function* () {
    const record = yield* Schema.decodeUnknownEffect(Schema.Record(Schema.String, Schema.Unknown))(parsed).pipe(
      Effect.mapError(() => new UsageError({ message: "Desired policy JSON must be a JSON object" })),
    )
    const reconcile = (
      envGate: string | undefined,
      envVersion: number | null | undefined,
      policy: unknown,
    ): Effect.Effect<{ readonly gate?: string | undefined; readonly baseVersion: number | null; readonly policy: unknown }, UsageError> => {
      if (options.gate !== undefined && envGate !== undefined && options.gate.toLowerCase() !== envGate.toLowerCase()) {
        return Effect.fail(
          new UsageError({ message: `--gate ${options.gate} does not match gate ${envGate} in the JSON file` }),
        )
      }
      if (options.baseVersion !== undefined && envVersion !== undefined && options.baseVersion !== envVersion) {
        return Effect.fail(
          new UsageError({
            message: `--base-version ${options.baseVersion} does not match version ${envVersion} in the JSON file`,
          }),
        )
      }
      const baseVersion = options.baseVersion !== undefined ? options.baseVersion : envVersion
      if (baseVersion === undefined) {
        return Effect.fail(
          new UsageError({
            message: "Specify --base-version <version|null> or include version/baseVersion in the policy JSON envelope",
          }),
        )
      }
      const gate = options.gate ?? envGate
      return Effect.succeed({ ...(gate === undefined ? {} : { gate }), baseVersion, policy })
    }

    if (Object.hasOwn(record, "policy")) {
      if (Object.hasOwn(record, "version") && Object.hasOwn(record, "baseVersion")) {
        return yield* new UsageError({ message: "Desired policy envelope must not include both version and baseVersion" })
      }
      if (Object.hasOwn(record, "version")) {
        const env = yield* Schema.decodeUnknownEffect(PolicyShowEnvelope, { onExcessProperty: "error" })(record).pipe(
          Effect.mapError((error) => new UsageError({ message: `Invalid policy JSON envelope: ${error.message}` })),
        )
        return yield* reconcile(env.gate, env.version, env.policy)
      }
      if (Object.hasOwn(record, "baseVersion")) {
        const env = yield* Schema.decodeUnknownEffect(PolicySubmitEnvelope, { onExcessProperty: "error" })(record).pipe(
          Effect.mapError((error) => new UsageError({ message: `Invalid policy JSON envelope: ${error.message}` })),
        )
        return yield* reconcile(env.gate, env.baseVersion, env.policy)
      }
      const env = yield* Schema.decodeUnknownEffect(PolicyOnlyEnvelope, { onExcessProperty: "error" })(record).pipe(
        Effect.mapError((error) => new UsageError({ message: `Invalid policy JSON envelope: ${error.message}` })),
      )
      return yield* reconcile(env.gate, undefined, env.policy)
    }

    if (options.baseVersion === undefined) {
      return yield* new UsageError({
        message: "Pass --base-version <version|null> with a raw policy JSON body, or pass the full JSON output from scro policy show --json",
      })
    }
    return { ...(options.gate === undefined ? {} : { gate: options.gate }), baseVersion: options.baseVersion, policy: record }
  })

const proposalIdPattern = /^[A-Za-z0-9_-]{1,64}$/

/** Withdraws one open policy proposal this agent filed (including stale ones). */
export const withdrawProposal = (id: string) =>
  Effect.gen(function* () {
    if (!proposalIdPattern.test(id)) return yield* new UsageError({ message: `Not a proposal id: ${id}` })
    return yield* ScroClient.use((c) => c.call("POST", `${agentPaths.proposals}/${id}/withdraw`, AgentProposal))
  })

export interface ListApprovalsOptions {
  readonly pending?: boolean | undefined
  readonly gate?: string | undefined
  readonly since?: number | undefined
  readonly until?: number | undefined
  readonly before?: string | undefined
  readonly limit?: number | undefined
}

/**
 * Parses a time bound for CLI flags: relative duration (`7d`, `24h`, `90m`, `30s`,
 * interpreted as `now - duration`), unix milliseconds, or ISO-8601 timestamp.
 */
export const parseTimeBound = (text: string, now: number): Effect.Effect<number, UsageError> => {
  const trimmed = text.trim()
  const rel = /^([0-9]{1,6})(s|m|h|d)$/.exec(trimmed)
  if (rel !== null) {
    const unit = { s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 }[rel[2] ?? "s"] ?? 1000
    return Effect.succeed(now - Number(rel[1]) * unit)
  }
  if (/^\d{10,16}$/.test(trimmed)) {
    const ms = Number(trimmed)
    if (Number.isSafeInteger(ms)) return Effect.succeed(ms)
  }
  const iso = Date.parse(trimmed)
  if (Number.isFinite(iso)) return Effect.succeed(iso)
  return Effect.fail(new UsageError({ message: `Expected a duration (e.g. 7d, 24h), ISO timestamp, or unix millis, got ${text}` }))
}

/** The calling agent's own approvals, newest first, strictly isolated by agent and instance. */
export const listApprovals = (options: boolean | ListApprovalsOptions) => {
  const opts: ListApprovalsOptions = typeof options === "boolean" ? { pending: options } : options
  const query: Record<string, string> = {}
  if (opts.pending) query.status = "pending"
  if (opts.gate !== undefined && opts.gate !== "") query.gate = opts.gate
  if (opts.since !== undefined) query.since = String(opts.since)
  if (opts.until !== undefined) query.until = String(opts.until)
  if (opts.before !== undefined && opts.before !== "") query.before = opts.before
  if (opts.limit !== undefined) query.limit = String(opts.limit)
  return ScroClient.use((c) =>
    c.call("GET", agentPaths.approvals, AgentApprovals, Object.keys(query).length > 0 ? { query } : {}),
  )
}

const approvalId = /^[A-Za-z0-9_-]{1,64}$/

/** One approval, held up to `waitSeconds` (at most 60) while it is pending. */
const readApproval = (id: string, waitSeconds: number) =>
  ScroClient.use((c) =>
    c.call("GET", `${agentPaths.approvals}/${id}`, AgentApproval, {
      query: { wait: String(waitSeconds) },
      timeoutMillis: (waitSeconds + 30) * 1000,
    }),
  )

/** Withdraws one approval this agent opened, while pending or approved and not yet sent. */
export const withdrawApproval = (id: string) =>
  Effect.gen(function* () {
    if (!approvalId.test(id)) return yield* new UsageError({ message: `Not an approval id: ${id}` })
    return yield* ScroClient.use((c) => c.call("POST", `${agentPaths.approvals}/${id}/withdraw`, AgentApproval))
  })

/** The longest `wait` takes: a pending approval expires after an hour anyway. */
export const maxWaitMillis = 60 * 60_000

/** How often `wait` tries again while scro does not answer. */
export const outagePollMillis = 5_000

/** Where `wait` says, once, that scro does not answer and it waits for it; the CLI's stderr. */
export type Say = (line: string) => Effect.Effect<void>

/** Report a confirmed update even if an earlier attempt had no answer. */
export const reportOutage = (say: Say) => {
  let said = false
  let reportedUpdate = false
  return (error: ClientError) =>
    Effect.suspend(() => {
      if (isUpdateNotice(error)) {
        if (reportedUpdate) return Effect.void
        reportedUpdate = true
        said = true
        return say(error.message)
      }
      if (said) return Effect.void
      said = true
      return say(`scro does not answer now, so scro vault wait waits for it:\n${error.message}`)
    })
}

/**
 * `call` until it succeeds or `deadline` passes, through an outage (`outage`):
 * each failed call that means scro is restarting or out of reach is said and
 * tried again every `outagePollMillis`. Any other failure, or an outage past
 * the deadline, fails.
 */
export const throughOutages = <A>(
  deadline: number,
  report: (error: ClientError) => Effect.Effect<void>,
  call: Effect.Effect<A, ClientError, ScroClient>,
) =>
  Effect.gen(function* () {
    while (true) {
      const result = yield* Effect.result(call)
      if (Result.isSuccess(result)) return result.success
      const left = deadline - (yield* Clock.currentTimeMillis)
      if (!outage(result.failure) || left <= 0) return yield* Effect.fail(result.failure)
      yield* report(result.failure)
      yield* Effect.sleep(Math.min(outagePollMillis, left))
    }
  })

const noSay: Say = () => Effect.void

/**
 * Waits until the person decides approval `id`, or `timeoutMillis` passes;
 * returns it as it is then. It waits through a restart of scro, as
 * `throughOutages` does.
 */
export const waitForApproval = (id: string, timeoutMillis: number, say: Say = noSay) =>
  Effect.gen(function* () {
    if (!approvalId.test(id)) return yield* new UsageError({ message: `Not an approval id: ${id}` })
    const deadline = (yield* Clock.currentTimeMillis) + Math.min(timeoutMillis, maxWaitMillis)
    const report = reportOutage(say)
    /** One read, held while the approval is pending, and whether it came back before its hold ran out. */
    const read = Effect.gen(function* () {
      const started = yield* Clock.currentTimeMillis
      const seconds = Math.min(Math.max(0, Math.ceil((deadline - started) / 1000)), maxApprovalWaitSeconds)
      const approval = yield* readApproval(id, seconds)
      return { approval, early: (yield* Clock.currentTimeMillis) - started < seconds * 1000 }
    })
    while (true) {
      const { approval, early } = yield* throughOutages(deadline, report, read)
      const left = deadline - (yield* Clock.currentTimeMillis)
      if (approval.status !== "pending" || left <= 0) return approval
      // A pending read that came back early, as while the gate process stops, is read again after a pause.
      if (early) yield* Effect.sleep(Math.min(outagePollMillis, left))
    }
  })

/**
 * Waits until scro answers again: the proxy process up, the vault unlocked
 * and the gate process up, as `whoami` through the proxy process reads it.
 * Fails at `timeoutMillis` with the last answer.
 */
export const waitForScro = (timeoutMillis: number, say: Say = noSay) =>
  Effect.gen(function* () {
    const deadline = (yield* Clock.currentTimeMillis) + Math.min(timeoutMillis, maxWaitMillis)
    return yield* throughOutages(deadline, reportOutage(say), whoami)
  })

/** `90`, `90s`, `5m` or `1h` as milliseconds. */
export const parseDuration = (text: string): Effect.Effect<number, UsageError> => {
  const match = /^([0-9]{1,6})(s|m|h)?$/.exec(text.trim())
  if (match === null) return Effect.fail(new UsageError({ message: `Expected a duration such as 90s, 5m or 1h, got ${text}` }))
  const unit = { s: 1000, m: 60_000, h: 3_600_000 }[match[2] ?? "s"] ?? 1000
  return Effect.succeed(Number(match[1]) * unit)
}

export type OperationError = ClientError | UsageError

export interface RequestAuditExportInput {
  readonly since?: number | undefined
  readonly until?: number | undefined
  readonly afterApprovalId?: string | undefined
  readonly gates?: ReadonlyArray<string> | "all" | undefined
  readonly kinds?: ReadonlyArray<AuditExportKind> | undefined
  readonly allMachines?: boolean | undefined
  readonly displayHint?: string | undefined
  readonly reason: string
}

const auditExportKindSet: ReadonlySet<string> = new Set(auditExportKinds)

export const parseExportKinds = (raw: string): Effect.Effect<ReadonlyArray<AuditExportKind>, UsageError> => {
  const parts = raw.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean)
  if (parts.length === 0) {
    return Effect.fail(new UsageError({ message: `--kinds must list one or more of: ${auditExportKinds.join(", ")}` }))
  }
  const out: Array<AuditExportKind> = []
  for (const part of parts) {
    const decoded = Schema.decodeUnknownOption(Schema.Literals(auditExportKinds))(part)
    if (Option.isNone(decoded) || !auditExportKindSet.has(part)) {
      return Effect.fail(
        new UsageError({
          message: `Unknown or excluded record kind '${part}'. Allowed kinds: ${auditExportKinds.join(", ")}.`,
        }),
      )
    }
    out.push(decoded.value)
  }
  return Effect.succeed(out)
}

/** `POST /v1/agent/audit-exports`: requests a passkey-approved one-off snapshot export. */
export const requestAuditExport = (input: RequestAuditExportInput) =>
  ScroClient.use((c) =>
    c.call("POST", agentPaths.auditExports, AuditExportCreated, {
      body: {
        ...(input.since === undefined ? {} : { since: input.since }),
        ...(input.until === undefined ? {} : { until: input.until }),
        ...(input.afterApprovalId === undefined ? {} : { afterApprovalId: input.afterApprovalId }),
        ...(input.gates === undefined ? {} : { gates: input.gates }),
        ...(input.kinds === undefined ? {} : { kinds: input.kinds }),
        ...(input.allMachines === undefined ? {} : { allMachines: input.allMachines }),
        ...(input.displayHint === undefined ? {} : { displayHint: input.displayHint }),
        reason: input.reason,
      },
    }),
  )

/** `GET /v1/agent/audit-exports/:id?wait=N`. */
const readAuditExportStatus = (id: string, waitSeconds: number) =>
  ScroClient.use((c) =>
    c.call("GET", `${agentPaths.auditExports}/${id}`, AuditExportStatusReply, {
      query: { wait: String(waitSeconds) },
      timeoutMillis: (waitSeconds + 30) * 1000,
    }),
  )

/** Waits until an audit export is no longer pending, or `timeoutMillis` passes. */
export const waitForAuditExport = (id: string, timeoutMillis: number, say: Say = noSay) =>
  Effect.gen(function* () {
    if (!auditExportIdPattern.test(id)) return yield* new UsageError({ message: `Not an audit export id: ${id}` })
    const deadline = (yield* Clock.currentTimeMillis) + Math.min(timeoutMillis, maxWaitMillis)
    const report = reportOutage(say)
    const read = Effect.gen(function* () {
      const started = yield* Clock.currentTimeMillis
      const seconds = Math.min(Math.max(0, Math.ceil((deadline - started) / 1000)), auditExportMaxWaitSeconds)
      const status = yield* readAuditExportStatus(id, seconds)
      return { status, early: (yield* Clock.currentTimeMillis) - started < seconds * 1000 }
    })
    while (true) {
      const { status, early } = yield* throughOutages(deadline, report, read)
      const left = deadline - (yield* Clock.currentTimeMillis)
      if (status.status !== "pending" || left <= 0) return status
      if (early) yield* Effect.sleep(Math.min(outagePollMillis, left))
    }
  })

/** `GET /v1/agent/audit-exports/:id/data`: collects one bounded page. */
export const collectAuditExportPage = (input: {
  readonly id: string
  readonly cursor?: string | undefined
  readonly limit?: number | undefined
}) =>
  Effect.gen(function* () {
    if (!auditExportIdPattern.test(input.id)) {
      return yield* new UsageError({ message: `Not an audit export id: ${input.id}` })
    }
    const query: Record<string, string> = {}
    if (input.cursor !== undefined && input.cursor !== "") query.cursor = input.cursor
    if (input.limit !== undefined) query.limit = String(input.limit)
    return yield* ScroClient.use((c) =>
      c.call("GET", `${agentPaths.auditExports}/${input.id}/data`, AuditExportPage, Object.keys(query).length > 0 ? { query } : {}),
    )
  })

/** Collects every page of an approved export snapshot, invoking `onRow` for each record. */
export const collectAllAuditExportPages = (id: string, onRow: (row: AuditExportRow) => Effect.Effect<void, UsageError>) =>
  Effect.gen(function* () {
    let cursor: string | undefined
    let count = 0
    while (true) {
      const page = yield* collectAuditExportPage({ id, cursor, limit: 500 })
      for (const row of page.rows) {
        yield* onRow(row)
        count++
      }
      if (page.next === null || page.collected) return count
      cursor = page.next
    }
  })

/** `POST /v1/agent/audit-exports/:id/withdraw`. */
export const withdrawAuditExport = (id: string) =>
  Effect.gen(function* () {
    if (!auditExportIdPattern.test(id)) return yield* new UsageError({ message: `Not an audit export id: ${id}` })
    return yield* ScroClient.use((c) =>
      c.call("POST", `${agentPaths.auditExports}/${id}/withdraw`, AuditExportStatusReply),
    )
  })

/**
 * Asks the person to unfreeze the head branch of the PR `owner/repo#12`
 * (C229). The first ask notifies them; a later one notifies no one again.
 */
export const requestUnfreeze = (pullRequest: string) =>
  Effect.gen(function* () {
    const parsed = /^([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)#([1-9][0-9]{0,9})$/.exec(pullRequest)
    if (parsed === null || parsed[1] === undefined || parsed[2] === undefined) {
      return yield* new UsageError({ message: `${pullRequest} is not owner/repo#number, such as acme/web#12` })
    }
    const body = { repo: parsed[1].toLowerCase(), pr: Number(parsed[2]) }
    return yield* ScroClient.use((c) => c.call("POST", agentPaths.unfreezeRequests, UnfreezeRequested, { body }))
  })
