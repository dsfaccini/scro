/**
 * `scro bundle` CLI commands (`docs/design/grant-bundles.md` §10.2–§10.4):
 *
 * - `scro bundle propose <name>` (with `--from-logs`, `--audit-file`, `--member`, `--file`, `--replace`, ...)
 * - `scro bundle propose withdraw <proposal-id>`
 * - `scro bundle list [--templates|--active|--pending]`
 * - `scro bundle show <name|bdp_…|bda_…>`
 * - `scro bundle request <name>`
 * - `scro bundle revoke <bda_…|name>`
 * - `scro bundle delete <name> --reason <why>`
 * - `scro bundle delete withdraw <bdr_…>`
 */
import { readFileSync } from "node:fs"
import {
  approvalIdPattern,
  type BundleFloorViolation,
  BundleRemovalId,
  BundleRemovalStatus,
  type ProposeBundleMemberInput,
  bundleActivationIdPattern,
  bundleProposalIdPattern,
  bundleRemovalIdPattern,
  canonicalJson,
  maxBundleReplacesApprovals,
} from "@scro/core"
import { agentPaths } from "@scro/core/github"
import { Clock, Console, Effect, Option, Result, Schema } from "effect"
import { Argument, Command, Flag } from "effect/cli"
import { type ClientError, isUpdateNotice, outage, ScroClient } from "./client"
import {
  defaultPostReplyWaitTimeoutMs,
  defaultWaitTimeoutMs,
  readCliConfig,
  resolveWaitTimeout,
} from "./cli-config"
import {
  ackBundle,
  bundleKindOfId,
  bundleReplyExitCode,
  clampAckTimeoutSeconds,
  formatBundleCommsOutcome,
  isQuestionPending,
  replyToBundle,
  waitForBundleComms,
} from "./comms"
import { AgentMachine } from "./intake/source"
import { checkReason } from "./keys/delete-key"
import { listApprovals, parseDuration, parseTimeBound, UsageError } from "./operations"
import { detectActiveConfinedSession } from "./run"
import { escapeLines, escapeTerminal as e } from "./terminal"

const resolveBundleWaitTimeout = (flagTimeout: Option.Option<string>, defaultMs: number) =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    const inSandbox = yield* Effect.promise(() => detectActiveConfinedSession(machine))
    let fileTimeout: string | undefined
    if (!inSandbox) {
      const loaded = yield* Effect.tryPromise({
        try: () => readCliConfig(machine.home),
        catch: (error) => new UsageError({ message: error instanceof Error ? error.message : String(error) }),
      })
      fileTimeout = loaded.config.waitTimeout
    }
    return yield* resolveWaitTimeout({
      flag: Option.getOrUndefined(flagTimeout),
      env: machine.env["SCRO_WAIT_TIMEOUT"],
      file: fileTimeout,
      defaultMs,
    })
  })

const stillUnansweredBundle =
  <E>(failCode: (code: number) => Effect.Effect<never, E>, resumeCmd: string) =>
  (error: ClientError): Effect.Effect<never, ClientError | E> =>
    outage(error)
      ? Effect.forEach(
          escapeLines(
            `${error.message}\n${isUpdateNotice(error) ? "The update is still in progress." : "scro still does not answer."} Run ${resumeCmd} again.`,
          ),
          (l) => Console.error(l),
          { discard: true },
        ).pipe(Effect.andThen(failCode(2)))
      : Effect.fail(error)

const UnknownRecord = Schema.Record(Schema.String, Schema.Unknown)
const AnyJson = Schema.Unknown

/** The gate process's answer about one request to remove a bundle template. */
const RemovalReply = Schema.Struct({
  id: BundleRemovalId,
  templateName: Schema.String,
  templateVersion: Schema.Int,
  reason: Schema.String,
  status: BundleRemovalStatus,
  createdAt: Schema.Number,
  deadline: Schema.Number,
  decidedAt: Schema.NullOr(Schema.Number),
  url: Schema.String,
})

/** A skipped logged action (e.g. an allow-mode action with `grantCap = "none"`). */
export interface SkippedLoggedAction {
  readonly gate: string
  readonly action: string
  readonly reason: string
}

/** Parses one `--member` specification (`{ gate, scope, ... }` JSON). */
const parseMemberSpec = (raw: string): Effect.Effect<ProposeBundleMemberInput, UsageError> => {
  const trimmed = raw.trim()
  let parsed: unknown
  try {
    parsed = JSON.parse(trimmed)
  } catch {
    return Effect.fail(
      new UsageError({
        message: `Expected JSON object for --member (e.g. '{"gate":"cloudflare","scope":{"action":"worker.deploy","width":"anyOperation","targets":{...}}}'), got: ${trimmed}`,
      }),
    )
  }
  const decoded = Schema.decodeUnknownResult(
    Schema.Struct({
      gate: Schema.NonEmptyString,
      scope: UnknownRecord,
      defaultLimit: Schema.optionalKey(Schema.Struct({ minutes: Schema.Int, uses: Schema.Int })),
      maxLimit: Schema.optionalKey(Schema.Struct({ minutes: Schema.Int, uses: Schema.Int })),
    }),
  )(parsed)
  if (Result.isFailure(decoded)) {
    return Effect.fail(new UsageError({ message: `Invalid --member spec: ${decoded.failure.message}` }))
  }
  return Effect.succeed(decoded.success)
}

/** Parses repeatable or comma-separated `--replaces` approval IDs and validates each against `approvalIdPattern`. */
export const parseReplacesIds = (values: ReadonlyArray<string>): Effect.Effect<ReadonlyArray<string>, UsageError> =>
  Effect.gen(function* () {
    const out: Array<string> = []
    const seen = new Set<string>()
    for (const raw of values) {
      if (raw.trim() === "") {
        return yield* new UsageError({ message: "--replaces requires at least one approval id (apr_…)." })
      }
      for (const piece of raw.split(",")) {
        const id = piece.trim()
        if (id === "") {
          return yield* new UsageError({ message: `Empty approval id in --replaces: ${raw}` })
        }
        if (!approvalIdPattern.test(id)) {
          return yield* new UsageError({ message: `Invalid approval id for --replaces: ${id}` })
        }
        if (seen.has(id)) {
          return yield* new UsageError({ message: `Duplicate approval id in --replaces: ${id}` })
        }
        seen.add(id)
        out.push(id)
      }
    }
    if (out.length > maxBundleReplacesApprovals) {
      return yield* new UsageError({
        message: `--replaces accepts at most ${maxBundleReplacesApprovals} approval ids.`,
      })
    }
    return out
  })

/** Parses a `--member-limit` entry (`m0=15:5`). */
const parseMemberLimit = (raw: string): Effect.Effect<readonly [string, { readonly minutes: number; readonly uses: number }], UsageError> => {
  const match = /^(m(?:0|[1-9][0-9]*))=([0-9]+):([0-9]+)$/.exec(raw.trim())
  if (match === null || match[1] === undefined || match[2] === undefined || match[3] === undefined) {
    return Effect.fail(new UsageError({ message: `Expected m<index>=<minutes>:<uses> for --member-limit, got ${raw}` }))
  }
  const minutes = Number(match[2])
  const uses = Number(match[3])
  if (!Number.isSafeInteger(minutes) || minutes < 1 || !Number.isSafeInteger(uses) || uses < 1) {
    return Effect.fail(new UsageError({ message: `Limit values must be positive integers: ${raw}` }))
  }
  return Effect.succeed([match[1], { minutes, uses }] as const)
}

/** Reads an optional JSONL file produced by `scro audit export --out <path>`. */
const readAuditJsonl = (path: string): Effect.Effect<ReadonlyArray<{ readonly gate: string; readonly action: string; readonly mode?: string; readonly targets?: Record<string, unknown> }>, UsageError> =>
  Effect.try({
    try: () => {
      const content = readFileSync(path, "utf8")
      const out: Array<{ readonly gate: string; readonly action: string; readonly mode?: string; readonly targets?: Record<string, unknown> }> = []
      for (const line of content.split(/\r?\n/)) {
        if (line.trim() === "") continue
        const obj: unknown = JSON.parse(line)
        if (typeof obj !== "object" || obj === null || Array.isArray(obj)) continue
        const gate = Reflect.get(obj, "gate")
        const data = Reflect.get(obj, "data")
        const actions = typeof data === "object" && data !== null ? Reflect.get(data, "actions") : undefined
        if (typeof gate !== "string" || !Array.isArray(actions)) continue
        for (const a of actions) {
          if (typeof a !== "object" || a === null) continue
          const action = Reflect.get(a, "action")
          const mode = Reflect.get(a, "mode")
          const targets = Reflect.get(a, "targets")
          if (typeof action !== "string") continue
          out.push({
            gate,
            action,
            ...(typeof mode === "string" ? { mode } : {}),
            ...(typeof targets === "object" && targets !== null && !Array.isArray(targets)
              ? { targets: Object.fromEntries(Object.entries(targets)) }
              : {}),
          })
        }
      }
      return out
    },
    catch: (err) => new UsageError({ message: `Failed to read --audit-file ${path}: ${String(err)}` }),
  })

const ActionsMetaReply = Schema.Struct({
  actions: Schema.Array(
    Schema.Struct({
      name: Schema.String,
      grantCap: Schema.Union([Schema.Literal("none"), Schema.Struct({ minutes: Schema.Int, uses: Schema.Int })]),
    }),
  ),
})

/** Classifies logged actions into proposed bundle members, explicit skipped `allow` actions, or floor violations. */
export const collectMembersFromLogs = (
  entries: ReadonlyArray<{ readonly gate: string; readonly action: string; readonly mode?: string; readonly targets?: Record<string, unknown> }>,
  capsByGate: ReadonlyMap<string, ReadonlyMap<string, "none" | { readonly minutes: number; readonly uses: number }>>,
): {
  readonly members: ReadonlyArray<ProposeBundleMemberInput>
  readonly skipped: ReadonlyArray<SkippedLoggedAction>
  readonly violations: ReadonlyArray<BundleFloorViolation>
} => {
  const seen = new Set<string>()
  const members: Array<ProposeBundleMemberInput> = []
  const skipped: Array<SkippedLoggedAction> = []
  const violations: Array<BundleFloorViolation> = []
  for (const entry of entries) {
    const cap = capsByGate.get(entry.gate)?.get(entry.action)
    const key = `${entry.gate}\n${entry.action}\n${Result.getOrElse(canonicalJson(entry.targets ?? {}), () => "{}")}`
    if (seen.has(key)) continue
    seen.add(key)
    if (cap === "none") {
      if (entry.mode === "allow") {
        skipped.push({
          gate: entry.gate,
          action: entry.action,
          reason: "grantCap is none (currently allowed by policy; no grant needed)",
        })
      } else {
        violations.push({
          gate: entry.gate,
          action: entry.action,
          code: "no_grant_cap",
          message: `${entry.gate} ${entry.action} cannot be bundled: grantCap is none`,
        })
      }
      continue
    }
    if (entry.mode === "allow") {
      skipped.push({
        gate: entry.gate,
        action: entry.action,
        reason: "already allowed by policy; no grant needed",
      })
      continue
    }
    const scope: Record<string, unknown> = {
      action: entry.action,
      ...(entry.targets === undefined ? {} : { targets: entry.targets }),
    }
    members.push({ gate: entry.gate, scope })
  }
  return { members, skipped, violations }
}

const fetchGateCaps = (gates: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const capsByGate = new Map<string, Map<string, "none" | { readonly minutes: number; readonly uses: number }>>()
    for (const gate of gates) {
      const res = yield* ScroClient.use((c) =>
        c.call("GET", agentPaths.actions, ActionsMetaReply, { query: gate === "github" ? {} : { gate } }),
      ).pipe(Effect.option)
      if (Option.isNone(res)) continue
      const map = new Map<string, "none" | { readonly minutes: number; readonly uses: number }>()
      for (const a of res.value.actions) map.set(a.name, a.grantCap)
      capsByGate.set(gate, map)
    }
    return capsByGate
  })

const printJsonOr = (json: boolean, payload: unknown, lines: ReadonlyArray<string>) =>
  json ? Console.log(JSON.stringify(payload, null, 2)) : Effect.forEach(lines, (l) => Console.log(l), { discard: true })

const asArray = (v: unknown): ReadonlyArray<unknown> => (Array.isArray(v) ? v : [])

export const makeBundleCommand = <E, R = never>(deps: {
  readonly failCode: (code: number) => Effect.Effect<never, E>
  readonly isJson: Effect.Effect<boolean, never, R>
}) => {
  const proposeWithdraw = Command.make(
    "withdraw",
    {
      id: Argument.String("proposal-id").pipe(Argument.withDescription("Bundle proposal id (bdp_…)")),
    },
    ({ id }) =>
      Effect.gen(function* () {
        if (!bundleProposalIdPattern.test(id)) {
          return yield* new UsageError({ message: `Not a bundle proposal id: ${id}` })
        }
        const reply = yield* ScroClient.use((c) =>
          c.call("POST", `${agentPaths.bundles}/proposals/${id}/withdraw`, AnyJson),
        )
        const json = yield* deps.isJson
        yield* printJsonOr(json, reply, [`withdrawn ${e(id)}`])
      }),
  ).pipe(Command.withDescription("Withdraw a pending bundle template proposal"))

  const proposeCommand = Command.make(
    "propose",
    {
      name: Argument.String("name").pipe(Argument.withDescription("Bundle template name (lowercase, [a-z0-9_-])")),
      fromLogs: Flag.Boolean("from-logs").pipe(Flag.withDescription("Inspect this agent's recent approvals (and optional --audit-file)"), Flag.withDefault(false)),
      auditFile: Flag.String("audit-file").pipe(Flag.withDescription("JSONL file previously collected from scro audit export --out"), Flag.optional),
      since: Flag.String("since").pipe(Flag.withDescription("Start time for --from-logs (e.g. 7d, 24h, ISO, unix ms)"), Flag.optional),
      until: Flag.String("until").pipe(Flag.withDescription("End time for --from-logs"), Flag.optional),
      gate: Flag.String("gate").pipe(Flag.withDescription("Filter --from-logs to one gate"), Flag.optional),
      member: Flag.String("member").pipe(Flag.withDescription("Explicit member JSON spec { gate, scope, defaultLimit?, maxLimit? } (repeatable)"), Flag.atLeast(0)),
      file: Flag.String("file").pipe(Flag.withDescription("JSON file containing an array of member specs"), Flag.optional),
      minutes: Flag.String("minutes").pipe(Flag.withDescription("Default duration cap in minutes for all members"), Flag.optional),
      uses: Flag.String("uses").pipe(Flag.withDescription("Default uses cap for all members"), Flag.optional),
      description: Flag.String("description").pipe(Flag.withDescription("Short human-readable summary"), Flag.optional),
      allowSensitive: Flag.Boolean("allow-sensitive").pipe(Flag.withDescription("Explicitly opt in to dropping optional sensitive exclusion (marks high-impact)"), Flag.withDefault(false)),
      replace: Flag.Boolean("replace").pipe(Flag.withDescription("Propose an update replacing the current active template version"), Flag.withDefault(false)),
      replaces: Flag.String("replaces").pipe(Flag.withDescription("Pending approval id(s) to supersede atomically on commit (comma-separated or repeatable)"), Flag.atLeast(0)),
      wait: Flag.Boolean("wait").pipe(Flag.withDescription("Wait for the person to sign the template"), Flag.withDefault(false)),
      timeout: Flag.String("timeout").pipe(Flag.withDescription("How long --wait polls before returning exit code 2 (flag > SCRO_WAIT_TIMEOUT > cli.json > 90s)"), Flag.optional),
    },
    (flags) =>
      Effect.gen(function* () {
        const json = yield* deps.isJson
        const members: Array<ProposeBundleMemberInput> = []
        const skipped: Array<SkippedLoggedAction> = []
        if (Option.isSome(flags.file)) {
          const parsed: unknown = JSON.parse(readFileSync(flags.file.value, "utf8"))
          if (!Array.isArray(parsed)) return yield* new UsageError({ message: "--file must contain a JSON array of members" })
          for (const item of parsed) {
            members.push(yield* parseMemberSpec(JSON.stringify(item)))
          }
        }
        for (const spec of flags.member) {
          members.push(yield* parseMemberSpec(spec))
        }
        if (flags.fromLogs || Option.isSome(flags.auditFile)) {
          const now = yield* Clock.currentTimeMillis
          const sinceMs = Option.isSome(flags.since) ? yield* parseTimeBound(flags.since.value, now) : undefined
          const untilMs = Option.isSome(flags.until) ? yield* parseTimeBound(flags.until.value, now) : undefined
          const loggedEntries: Array<{ readonly gate: string; readonly action: string; readonly mode?: string; readonly targets?: Record<string, unknown> }> = []
          if (flags.fromLogs) {
            const apps = yield* listApprovals({
              pending: false,
              gate: Option.getOrUndefined(flags.gate),
              since: sinceMs,
              until: untilMs,
              limit: 200,
            })
            for (const a of apps.approvals) {
              for (const act of a.actions) {
                loggedEntries.push({ gate: a.gate, action: act.action, mode: act.mode, targets: Object.fromEntries(Object.entries(act.targets)) })
              }
            }
          }
          if (Option.isSome(flags.auditFile)) {
            const fromFile = yield* readAuditJsonl(flags.auditFile.value)
            const gateFilter = Option.getOrUndefined(flags.gate)
            for (const row of fromFile) {
              if (gateFilter !== undefined && row.gate !== gateFilter) continue
              loggedEntries.push(row)
            }
          }
          const distinctGates = [...new Set(loggedEntries.map((x) => x.gate))]
          const caps = yield* fetchGateCaps(distinctGates)
          const classified = collectMembersFromLogs(loggedEntries, caps)
          skipped.push(...classified.skipped)
          if (classified.violations.length > 0) {
            if (json) {
              yield* Console.log(JSON.stringify({ error: "Policy floor violation in logged actions", violations: classified.violations, skipped }, null, 2))
            } else {
              for (const v of classified.violations) {
                yield* Console.error(`refused: ${e(v.gate)} ${e(v.action)} — ${e(v.message)}`)
              }
            }
            return yield* deps.failCode(3)
          }
          members.push(...classified.members)
        }
        if (members.length === 0) {
          return yield* new UsageError({ message: "No bundle members specified or discovered. Pass --member, --file, or --from-logs." })
        }
        let baseVersion: number | null = null
        if (flags.replace) {
          const existing = yield* ScroClient.use((c) =>
            c.call("GET", `${agentPaths.bundles}/${encodeURIComponent(flags.name)}`, AnyJson),
          )
          const tmpl = typeof existing === "object" && existing !== null ? Reflect.get(existing, "template") : undefined
          const ver = typeof tmpl === "object" && tmpl !== null ? Reflect.get(tmpl, "version") : undefined
          if (typeof ver !== "number" || !Number.isSafeInteger(ver)) {
            return yield* new UsageError({ message: `No active template named ${flags.name} found to replace.` })
          }
          baseVersion = ver
        }
        const replacesApprovalIds = yield* parseReplacesIds(flags.replaces)
        const limitOverride =
          Option.isSome(flags.minutes) && Option.isSome(flags.uses)
            ? { minutes: Number(flags.minutes.value), uses: Number(flags.uses.value) }
            : undefined
        const body = {
          name: flags.name,
          ...(baseVersion === null ? {} : { baseVersion }),
          ...(Option.isSome(flags.description) ? { description: flags.description.value } : {}),
          ...(flags.allowSensitive ? { allowSensitive: true } : {}),
          ...(replacesApprovalIds.length === 0 ? {} : { replacesApprovalIds }),
          members: members.map((m) => ({
            ...m,
            ...(limitOverride === undefined ? {} : { defaultLimit: limitOverride, maxLimit: limitOverride }),
          })),
        }
        const result = yield* ScroClient.use((c) =>
          c.call("POST", `${agentPaths.bundles}/proposals`, AnyJson, { body }),
        ).pipe(
          Effect.catchIf(
            (err: ClientError) => err.status === 409,
            (err) =>
              (json
                ? Console.log(
                    JSON.stringify(
                      {
                        error: err.message,
                        ...(err.error === undefined ? {} : { code: err.error }),
                        skipped,
                      },
                      null,
                      2,
                    ),
                  )
                : Console.error(`refused: ${e(err.message)}`)
              ).pipe(Effect.andThen(deps.failCode(3))),
          ),
        )
        const propObj = typeof result === "object" && result !== null ? Reflect.get(result, "proposal") : undefined
        const propId = typeof propObj === "object" && propObj !== null ? String(Reflect.get(propObj, "id") ?? "") : ""
        const propUrl = typeof propObj === "object" && propObj !== null ? String(Reflect.get(propObj, "url") ?? "") : ""
        for (const s of skipped) {
          if (!json) yield* Console.error(`skipped: ${e(s.gate)} ${e(s.action)} — ${e(s.reason)}`)
        }
        if (flags.wait && bundleProposalIdPattern.test(propId)) {
          // The person needs the link while this waits; stderr keeps --json's stdout one document.
          yield* Console.error(`proposal: ${e(propId)}`)
          yield* Console.error(`review on scro: ${e(propUrl)}`)
          const timeoutMs = yield* resolveBundleWaitTimeout(flags.timeout, defaultWaitTimeoutMs)
          const poll = yield* waitForBundleComms({
            kind: "proposals",
            id: propId,
            timeoutMillis: timeoutMs,
            say: (line) => Console.error(e(line)),
          }).pipe(Effect.catchTag("ClientError", stillUnansweredBundle(deps.failCode, `scro bundle wait ${propId}`)))
          if (isQuestionPending(poll)) {
            yield* printJsonOr(json, { proposal: poll, skipped }, formatBundleCommsOutcome("proposals", propId, poll))
            return yield* deps.failCode(5)
          }
          if (poll.status === "signed") {
            yield* printJsonOr(json, { proposal: poll, skipped }, formatBundleCommsOutcome("proposals", propId, poll))
            return
          }
          if (poll.status === "pending") {
            yield* printJsonOr(json, { proposal: poll, skipped }, [`still pending: ${e(propId)}`])
            return yield* deps.failCode(2)
          }
          yield* printJsonOr(json, { proposal: poll, skipped }, formatBundleCommsOutcome("proposals", propId, poll))
          return yield* deps.failCode(3)
        }
        yield* printJsonOr(
          json,
          { proposal: propObj, skipped },
          [
            `proposal: ${e(propId)}`,
            `review on scro: ${e(propUrl)}`,
          ],
        )
      }),
  ).pipe(
    Command.withDescription("Propose a named grant bundle template for the person to review and sign"),
    Command.withSubcommands([proposeWithdraw]),
  )

  const listCommand = Command.make(
    "list",
    {
      templates: Flag.Boolean("templates").pipe(Flag.withDescription("Only saved templates"), Flag.withDefault(false)),
      active: Flag.Boolean("active").pipe(Flag.withDescription("Only active bundle activations"), Flag.withDefault(false)),
      pending: Flag.Boolean("pending").pipe(Flag.withDescription("Only pending proposals, activations, and removal requests"), Flag.withDefault(false)),
    },
    (flags) =>
      Effect.gen(function* () {
        const json = yield* deps.isJson
        const reply = yield* ScroClient.use((c) => c.call("GET", agentPaths.bundles, AnyJson))
        const obj = typeof reply === "object" && reply !== null ? reply : {}
        const all = !flags.templates && !flags.active && !flags.pending
        const templates = asArray(Reflect.get(obj, "templates"))
        const proposals = asArray(Reflect.get(obj, "proposals"))
        const activations = asArray(Reflect.get(obj, "activations"))
        // A gate process before removal requests sends none.
        const removals = asArray(Reflect.get(obj, "removals"))
        const filtered = {
          ...(all || flags.templates ? { templates } : {}),
          ...(all || flags.pending ? { proposals: flags.pending ? proposals.filter((p) => typeof p === "object" && p !== null && Reflect.get(p, "status") === "pending") : proposals } : {}),
          ...(all || flags.active || flags.pending
            ? {
                activations: flags.active
                  ? activations.filter((a) => typeof a === "object" && a !== null && Reflect.get(a, "status") === "active")
                  : flags.pending
                    ? activations.filter((a) => typeof a === "object" && a !== null && Reflect.get(a, "status") === "pending")
                    : activations,
              }
            : {}),
        }
        const pendingOnly = (rows: ReadonlyArray<unknown>) =>
          rows.filter((row) => typeof row === "object" && row !== null && Reflect.get(row, "status") === "pending")
        const shownRemovals = all ? removals : flags.pending ? pendingOnly(removals) : []
        const lines: Array<string> = []
        if ("templates" in filtered) {
          lines.push("Templates:")
          if (templates.length === 0) lines.push("  none")
          for (const t of templates) {
            if (typeof t !== "object" || t === null) continue
            lines.push(`  ${e(String(Reflect.get(t, "name")))} v${String(Reflect.get(t, "version"))}`)
          }
        }
        if ("activations" in filtered && Array.isArray(filtered.activations)) {
          lines.push("Activations:")
          if (filtered.activations.length === 0) lines.push("  none")
          for (const a of filtered.activations) {
            if (typeof a !== "object" || a === null) continue
            lines.push(`  ${e(String(Reflect.get(a, "id")))}  ${e(String(Reflect.get(a, "templateName")))}  ${e(String(Reflect.get(a, "status")))}`)
          }
        }
        if ("proposals" in filtered && Array.isArray(filtered.proposals)) {
          lines.push("Proposals:")
          if (filtered.proposals.length === 0) lines.push("  none")
          for (const p of filtered.proposals) {
            if (typeof p !== "object" || p === null) continue
            lines.push(`  ${e(String(Reflect.get(p, "id")))}  ${e(String(Reflect.get(p, "name")))}  ${e(String(Reflect.get(p, "status")))}`)
          }
        }
        if (shownRemovals.length > 0) {
          lines.push("Removal requests:")
          for (const r of shownRemovals) {
            if (typeof r !== "object" || r === null) continue
            lines.push(`  ${e(String(Reflect.get(r, "id")))}  ${e(String(Reflect.get(r, "templateName")))}  ${e(String(Reflect.get(r, "status")))}`)
          }
        }
        yield* printJsonOr(json, { ...filtered, ...(all || flags.pending ? { removals: shownRemovals } : {}) }, lines)
      }),
  ).pipe(Command.withDescription("List saved bundle templates, pending proposals, activations, and removal requests"))

  const showCommand = Command.make(
    "show",
    {
      target: Argument.String("name-or-id").pipe(Argument.withDescription("Bundle template name, proposal id (bdp_…), or activation id (bda_…)")),
    },
    ({ target }) =>
      Effect.gen(function* () {
        const json = yield* deps.isJson
        const reply = yield* ScroClient.use((c) =>
          c.call("GET", `${agentPaths.bundles}/${encodeURIComponent(target)}`, AnyJson),
        )
        yield* printJsonOr(json, reply, [JSON.stringify(reply, null, 2)])
      }),
  ).pipe(Command.withDescription("Show a bundle template, proposal, or activation in full"))

  const requestCommand = Command.make(
    "request",
    {
      name: Argument.String("name").pipe(Argument.withDescription("Signed bundle template name")),
      audience: Flag.String("audience").pipe(Flag.withDescription("group or machine"), Flag.optional),
      minutes: Flag.String("minutes").pipe(Flag.withDescription("Duration override in minutes (<= template maxLimit and cap)"), Flag.optional),
      uses: Flag.String("uses").pipe(Flag.withDescription("Uses override (<= template maxLimit and cap)"), Flag.optional),
      memberLimit: Flag.String("member-limit").pipe(Flag.withDescription("Per-member limit override m<index>=<minutes>:<uses>"), Flag.atLeast(0)),
      replaces: Flag.String("replaces").pipe(Flag.withDescription("Pending approval id(s) to supersede atomically on commit (comma-separated or repeatable)"), Flag.atLeast(0)),
      wait: Flag.Boolean("wait").pipe(Flag.withDescription("Wait for the person to activate the bundle"), Flag.withDefault(false)),
      timeout: Flag.String("timeout").pipe(Flag.withDescription("How long --wait polls before returning exit code 2 (flag > SCRO_WAIT_TIMEOUT > cli.json > 90s)"), Flag.optional),
    },
    (flags) =>
      Effect.gen(function* () {
        const json = yield* deps.isJson
        const memberLimits: Record<string, { readonly minutes: number; readonly uses: number }> = {}
        for (const entry of flags.memberLimit) {
          const [key, lim] = yield* parseMemberLimit(entry)
          memberLimits[key] = lim
        }
        const replacesApprovalIds = yield* parseReplacesIds(flags.replaces)
        const body = {
          ...(Option.isSome(flags.audience) ? { audience: flags.audience.value } : {}),
          ...(Option.isSome(flags.minutes) ? { minutes: Number(flags.minutes.value) } : {}),
          ...(Option.isSome(flags.uses) ? { uses: Number(flags.uses.value) } : {}),
          ...(Object.keys(memberLimits).length === 0 ? {} : { memberLimits }),
          ...(replacesApprovalIds.length === 0 ? {} : { replacesApprovalIds }),
        }
        const created = yield* ScroClient.use((c) =>
          c.call("POST", `${agentPaths.bundles}/${encodeURIComponent(flags.name)}/requests`, AnyJson, { body }),
        ).pipe(
          Effect.catchIf(
            (err: ClientError) => err.status === 409,
            (err) =>
              (json
                ? Console.log(
                    JSON.stringify(
                      {
                        error: err.message,
                        ...(err.error === undefined ? {} : { code: err.error }),
                      },
                      null,
                      2,
                    ),
                  )
                : Console.error(`refused: ${e(err.message)}`)
              ).pipe(Effect.andThen(deps.failCode(3))),
          ),
        )
        const actId = typeof created === "object" && created !== null ? String(Reflect.get(created, "id") ?? "") : ""
        const actUrl = typeof created === "object" && created !== null ? String(Reflect.get(created, "url") ?? "") : ""
        if (flags.wait && bundleActivationIdPattern.test(actId)) {
          yield* Console.error(`activation request: ${e(actId)}`)
          yield* Console.error(`approve on scro: ${e(actUrl)}`)
          const timeoutMs = yield* resolveBundleWaitTimeout(flags.timeout, defaultWaitTimeoutMs)
          const poll = yield* waitForBundleComms({
            kind: "activations",
            id: actId,
            timeoutMillis: timeoutMs,
            say: (line) => Console.error(e(line)),
          }).pipe(Effect.catchTag("ClientError", stillUnansweredBundle(deps.failCode, `scro bundle wait ${actId}`)))
          if (isQuestionPending(poll)) {
            yield* printJsonOr(json, poll, formatBundleCommsOutcome("activations", actId, poll))
            return yield* deps.failCode(5)
          }
          if (poll.status === "active") {
            yield* printJsonOr(json, poll, formatBundleCommsOutcome("activations", actId, poll))
            return
          }
          if (poll.status === "pending") {
            yield* printJsonOr(json, poll, [`still pending: ${e(actId)}`])
            return yield* deps.failCode(2)
          }
          yield* printJsonOr(json, poll, formatBundleCommsOutcome("activations", actId, poll))
          return yield* deps.failCode(3)
        }
        yield* printJsonOr(
          json,
          created,
          [
            `activation request: ${e(actId)}`,
            `approve on scro: ${e(actUrl)}`,
          ],
        )
      }),
  ).pipe(Command.withDescription("Request 1-tap activation of a saved signed bundle template"))

  const revokeCommand = Command.make(
    "revoke",
    {
      target: Argument.String("activation-id-or-name").pipe(Argument.withDescription("Active bundle activation id (bda_…) or template name")),
    },
    ({ target }) =>
      Effect.gen(function* () {
        const json = yield* deps.isJson
        let actId = target
        if (!bundleActivationIdPattern.test(target)) {
          const listed = yield* ScroClient.use((c) => c.call("GET", agentPaths.bundles, AnyJson))
          const activations = typeof listed === "object" && listed !== null ? asArray(Reflect.get(listed, "activations")) : []
          const match = activations.find(
            (a) => typeof a === "object" && a !== null && Reflect.get(a, "status") === "active" && Reflect.get(a, "templateName") === target,
          )
          const foundId = typeof match === "object" && match !== null ? Reflect.get(match, "id") : undefined
          if (typeof foundId !== "string") {
            return yield* new UsageError({ message: `No active bundle activation found for ${target}.` })
          }
          actId = foundId
        }
        const reply = yield* ScroClient.use((c) =>
          c.call("POST", `${agentPaths.bundles}/activations/${actId}/revoke`, AnyJson),
        )
        yield* printJsonOr(json, reply, [`revoked bundle ${e(actId)}`])
      }),
  ).pipe(Command.withDescription("Self-revoke an active bundle activation owned by this agent"))

  const deleteWithdraw = Command.make(
    "withdraw",
    {
      id: Argument.String("removal-id").pipe(Argument.withDescription("Removal request id (bdr_…)")),
    },
    ({ id }) =>
      Effect.gen(function* () {
        if (!bundleRemovalIdPattern.test(id)) {
          return yield* new UsageError({ message: `Not a removal request id: ${id}` })
        }
        const reply = yield* ScroClient.use((c) => c.call("POST", `${agentPaths.bundles}/removals/${id}/withdraw`, RemovalReply))
        const json = yield* deps.isJson
        if (reply.status !== "withdrawn") {
          yield* printJsonOr(json, reply, [`removal request ${e(id)} is already ${reply.status}`])
          return yield* deps.failCode(3)
        }
        yield* printJsonOr(json, reply, [`withdrawn ${e(id)}`])
      }),
  ).pipe(Command.withDescription("Withdraw a pending request to remove a bundle template"))

  const deleteCommand = Command.make(
    "delete",
    {
      name: Argument.String("name").pipe(Argument.withDescription("Signed bundle template name")),
      reason: Flag.String("reason").pipe(Flag.withDescription("Why nothing needs the template any more (one line, up to 200 characters)")),
      wait: Flag.Boolean("wait").pipe(Flag.withDescription("Wait for the person to decide"), Flag.withDefault(false)),
      timeout: Flag.String("timeout").pipe(Flag.withDescription("How long --wait polls before returning exit code 2"), Flag.withDefault("90s")),
    },
    (flags) =>
      Effect.gen(function* () {
        const json = yield* deps.isJson
        const reason = yield* checkReason(flags.reason)
        const timeoutMs = yield* parseDuration(flags.timeout)
        const asked = yield* ScroClient.use((c) =>
          c.call("POST", `${agentPaths.bundles}/${encodeURIComponent(flags.name)}/removals`, RemovalReply, { body: { reason } }),
        )
        const reportSettled = (reply: typeof RemovalReply.Type) =>
          Effect.gen(function* () {
            if (reply.status === "removed") {
              yield* printJsonOr(json, reply, [`removed bundle template: ${e(reply.templateName)} v${reply.templateVersion}`])
              return
            }
            yield* printJsonOr(json, reply, [
              reply.status === "rejected"
                ? `the person kept ${e(reply.templateName)}. Do not ask again unless something changed.`
                : `removal request ${e(reply.id)} ${reply.status}`,
            ])
            return yield* deps.failCode(3)
          })
        if (asked.status !== "pending") return yield* reportSettled(asked)
        const lines = [`removal request: ${e(asked.id)}`, `review on scro: ${e(asked.url)}`]
        if (!flags.wait) {
          yield* printJsonOr(json, asked, lines)
          return
        }
        // The person needs the link while this waits; stderr keeps --json's stdout one document.
        yield* Effect.forEach(lines, (line) => Console.error(line), { discard: true })
        const deadline = (yield* Clock.currentTimeMillis) + timeoutMs
        while (true) {
          const poll = yield* ScroClient.use((c) => c.call("GET", `${agentPaths.bundles}/removals/${asked.id}`, RemovalReply))
          if (poll.status !== "pending") return yield* reportSettled(poll)
          if ((yield* Clock.currentTimeMillis) >= deadline) {
            yield* printJsonOr(json, poll, [`still pending: ${e(poll.id)}`])
            return yield* deps.failCode(2)
          }
          yield* Effect.sleep("2 seconds")
        }
      }),
  ).pipe(
    Command.withDescription("Ask the person to remove a saved bundle template that nothing needs any more"),
    Command.withSubcommands([deleteWithdraw]),
  )

  const replyCommand = Command.make(
    "reply",
    {
      id: Argument.String("bundle-id").pipe(Argument.withDescription("Bundle proposal id (bdp_…) or activation id (bda_…)")),
      message: Argument.String("message").pipe(Argument.withDescription("Plain-text answer to the person's question (up to 280 characters)")),
      noWait: Flag.Boolean("no-wait").pipe(Flag.withDescription("Post the reply and return immediately without waiting for the decision"), Flag.withDefault(false)),
      timeout: Flag.String("timeout").pipe(Flag.withDescription("How long to wait after replying (flag > SCRO_WAIT_TIMEOUT > cli.json > 15m)"), Flag.optional),
    },
    (flags) =>
      Effect.gen(function* () {
        const json = yield* deps.isJson
        const kind = bundleKindOfId(flags.id)
        if (kind === undefined) {
          return yield* new UsageError({ message: `Expected a bundle proposal id (bdp_…) or activation id (bda_…), got ${flags.id}` })
        }
        const timeoutMs = yield* resolveBundleWaitTimeout(flags.timeout, defaultPostReplyWaitTimeoutMs)
        const res = yield* replyToBundle({
          kind,
          id: flags.id,
          message: flags.message,
          wait: !flags.noWait,
          timeoutMillis: timeoutMs,
          say: (line) => Console.error(e(line)),
        }).pipe(Effect.catchTag("ClientError", stillUnansweredBundle(deps.failCode, `scro bundle wait ${flags.id}`)))
        yield* printJsonOr(json, res, formatBundleCommsOutcome(kind, flags.id, res))
        const code = bundleReplyExitCode(kind, res)
        if (code !== 0 && !(flags.noWait && res.status === "pending")) return yield* deps.failCode(code)
      }),
  ).pipe(
    Command.withDescription(
      "Reply to a question on a pending bundle proposal or activation. Blocks waiting for the person's decision by default (--wait). Exit 0 signed/active, 1 denied/expired, 2 still pending, 5 follow-up question.",
    ),
  )

  const ackCommand = Command.make(
    "ack",
    {
      id: Argument.String("bundle-id").pipe(Argument.withDescription("Bundle proposal id (bdp_…) or activation id (bda_…)")),
      timeout: Flag.String("timeout").pipe(Flag.withDescription("Requested working deadline extension (e.g. 2m)"), Flag.optional),
    },
    (flags) =>
      Effect.gen(function* () {
        const json = yield* deps.isJson
        const kind = bundleKindOfId(flags.id)
        if (kind === undefined) {
          return yield* new UsageError({ message: `Expected a bundle proposal id (bdp_…) or activation id (bda_…), got ${flags.id}` })
        }
        const timeoutSeconds = Option.isSome(flags.timeout)
          ? clampAckTimeoutSeconds((yield* parseDuration(flags.timeout.value)) / 1000)
          : undefined
        const res = yield* ackBundle({ kind, id: flags.id, timeoutSeconds })
        yield* printJsonOr(json, res, [`acknowledged ${e(flags.id)}${timeoutSeconds === undefined ? "" : ` (${timeoutSeconds}s)`}`])
      }),
  ).pipe(Command.withDescription("Extend the reply deadline on a pending bundle proposal or activation while gathering context"))

  const waitCommand = Command.make(
    "wait",
    {
      id: Argument.String("bundle-id").pipe(Argument.withDescription("Bundle proposal id (bdp_…) or activation id (bda_…)")),
      timeout: Flag.String("timeout").pipe(Flag.withDescription("How long to wait (flag > SCRO_WAIT_TIMEOUT > cli.json > 90s)"), Flag.optional),
    },
    (flags) =>
      Effect.gen(function* () {
        const json = yield* deps.isJson
        const kind = bundleKindOfId(flags.id)
        if (kind === undefined) {
          return yield* new UsageError({ message: `Expected a bundle proposal id (bdp_…) or activation id (bda_…), got ${flags.id}` })
        }
        const timeoutMs = yield* resolveBundleWaitTimeout(flags.timeout, defaultWaitTimeoutMs)
        const poll = yield* waitForBundleComms({
          kind,
          id: flags.id,
          timeoutMillis: timeoutMs,
          say: (line) => Console.error(e(line)),
        }).pipe(Effect.catchTag("ClientError", stillUnansweredBundle(deps.failCode, `scro bundle wait ${flags.id}`)))
        yield* printJsonOr(json, poll, formatBundleCommsOutcome(kind, flags.id, poll))
        if (isQuestionPending(poll)) return yield* deps.failCode(5)
        const doneStatus = kind === "proposals" ? "signed" : "active"
        if (poll.status === doneStatus) return
        if (poll.status === "pending") return yield* deps.failCode(2)
        return yield* deps.failCode(3)
      }),
  ).pipe(
    Command.withDescription(
      "Wait for a pending bundle proposal or activation via ?wait=60 long-polling. Exit 0 signed/active, 2 still pending, 3 rejected/denied/expired/withdrawn, 5 follow-up question.",
    ),
  )

  return Command.make("bundle").pipe(
    Command.withDescription("Propose, list, inspect, activate, wait for, reply to, acknowledge, revoke, and ask to remove cross-gate grant bundles"),
    Command.withSubcommands([proposeCommand, listCommand, showCommand, requestCommand, waitCommand, replyCommand, ackCommand, revokeCommand, deleteCommand]),
  )
}
