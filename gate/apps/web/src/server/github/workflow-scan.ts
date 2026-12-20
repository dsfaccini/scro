/**
 * The workflow scan (spar-07 H9). A `git.push` to a branch other than the
 * default is `allow`, and a workflow that runs on that push or on the PR
 * hands its secrets to the pushed code. scro cannot stop the run, so once
 * a week it reads the workflow files of every repo the listed owners' tokens
 * can push to and lists each unguarded secret (core's `unguardedSecrets`) on
 * the activity page, with the fix.
 *
 * Each workflow file is a budgeted fetch `GET` (proxy D117), so the
 * scan spaces its `GET`s `fetchSpacingMillis` apart and leaves most of the
 * budget to the approval page. Only the signed-in person or the weekly
 * schedule starts a scan, never an agent.
 *
 * A scan that finds a job it did not find in the repo's last scan notifies
 * the person once, kind `scan`, with the first such job and how many more
 * (C232). A failed read leaves no findings to compare with, so the next scan
 * that reads the repo notifies its jobs again.
 */
import { type Owner, type RepoName, Resolver, revealInvisible, SecretFinding, unguardedSecrets } from "@scro/core/github"
import { Clock, Context, Duration, Effect, Layer, Ref, Result, Schedule, Schema, Scope } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { WorkflowScanStarted, type WorkflowScanReply } from "../../lib/activity-api"
import { WebConfig } from "../config"
import { readJson, respond } from "../http"
import { backgroundIngestPaused } from "../notify/ingest-pause"
import { Notifier } from "../notify/notifier"
import { PolicySource } from "../policy/source"
import { ReadThrough, withFreshResolver } from "./read-through/resolver"
import { requireSession } from "../sessions"

/** How old the oldest subject's scan may be before the weekly scan runs again. */
export const scanIntervalMillis = 7 * 24 * 60 * 60_000
/** At most 20 fetch `GET`s a minute: a third of the proxy process's default budget of 60. */
export const fetchSpacingMillis = 3_000
/** How often the schedule checks whether a scan is due. */
const scheduleCheck = Duration.hours(1)

const ScanRow = Schema.Struct({
  subject: Schema.String,
  scanned_at: Schema.Number,
  findings: Schema.String,
  failure: Schema.NullOr(Schema.String),
})

const Findings = Schema.fromJsonString(Schema.Array(SecretFinding))

/** A job that hands secrets to a push to any branch, in one repo. */
interface FoundJob {
  readonly repo: RepoName
  readonly workflow: string
  readonly job: string
}

const unguardedJobs = (findings: ReadonlyArray<SecretFinding>) =>
  findings.flatMap((f) => (f._tag === "Unguarded" ? [{ workflow: f.workflow, job: f.job }] : []))

/** The scan notice's text: the first new job, and how many more. */
export const scanNoticeBody = (found: ReadonlyArray<FoundJob>) => {
  const [first] = found
  if (first === undefined) return ""
  const more = found.length - 1
  return `${first.repo}: job ${revealInvisible(first.job)} in ${revealInvisible(first.workflow)}${more === 0 ? "" : `, and ${more} more`}`
}

export class WorkflowScan extends Context.Service<
  WorkflowScan,
  {
    /** The last scan of each subject, newest first. */
    readonly report: Effect.Effect<WorkflowScanReply>
    /** Whether a subject's scan is older than `scanIntervalMillis`, or nothing was scanned yet. */
    readonly due: Effect.Effect<boolean>
    /** Starts a scan in the background unless one is running; whether it started one. */
    readonly start: Effect.Effect<boolean>
    /** Runs a scan unless one is running, and waits for it. */
    readonly run: Effect.Effect<void>
  }
>()("@scro/web/server/github/workflow-scan/WorkflowScan") {
  static readonly layer = Layer.effect(
    WorkflowScan,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const scope = yield* Scope.Scope
      const policySource = yield* PolicySource
      const readThrough = yield* ReadThrough
      const notifier = yield* Notifier
      const { origin } = yield* WebConfig
      const running = yield* Ref.make(false)
      const all = SqlSchema.findAll({
        Request: Schema.Void,
        Result: ScanRow,
        execute: () => sql`SELECT * FROM workflow_scans ORDER BY scanned_at DESC, subject`,
      })
      const store = (subject: string, scannedAt: number, findings: ReadonlyArray<SecretFinding>, failure: string | null) =>
        // Skipped while initial paired-setup adoption holds the ingest pause (start-over):
        // a scan row written then would break the pristine DB the adoption rechecks.
        backgroundIngestPaused()
          ? Effect.void
          : Schema.encodeEffect(Findings)(findings).pipe(
          Effect.flatMap(
            (json) =>
              sql`INSERT INTO workflow_scans ${sql.insert({ subject, scanned_at: scannedAt, findings: json, failure })}
              ON CONFLICT (subject) DO UPDATE SET scanned_at = excluded.scanned_at, findings = excluded.findings,
                failure = excluded.failure`,
          ),
          Effect.orDie,
        )

      /** The jobs that hand secrets to any branch push in the repo's last scan. */
      const lastJobs = (repo: RepoName) =>
        Effect.gen(function* () {
          const rows = yield* sql<{ readonly findings: string }>`SELECT findings FROM workflow_scans WHERE subject = ${repo}`.pipe(Effect.orDie)
          const findings = rows[0] === undefined ? [] : yield* Schema.decodeEffect(Findings)(rows[0].findings).pipe(Effect.orDie)
          return new Set(unguardedJobs(findings).map((j) => `${j.workflow}\0${j.job}`))
        })

      /**
       * One repo: its default branch and workflow files, through a resolver
       * of its own. The fetches it took, and the jobs it found that its last
       * scan did not.
       */
      const scanRepo = (repo: RepoName) =>
        withFreshResolver(
          Effect.gen(function* () {
            const resolver = yield* Resolver
            const branch = yield* Effect.result(resolver.defaultBranch(repo))
            const files = yield* Effect.result(resolver.workflowFiles(repo))
            const now = yield* Clock.currentTimeMillis
            if (Result.isFailure(branch) || Result.isFailure(files)) {
              yield* store(repo, now, [], "scro could not read the repo's workflow files through the proxy process")
              return { fetches: 1, found: [] }
            }
            const { files: read, unread } = files.success
            const findings = unguardedSecrets(read, unread, branch.success)
            const known = yield* lastJobs(repo)
            yield* store(repo, now, findings, null)
            const found: ReadonlyArray<FoundJob> = unguardedJobs(findings)
              .filter((j) => !known.has(`${j.workflow}\0${j.job}`))
              .map((j) => ({ repo, ...j }))
            return { fetches: 1 + read.length + unread.length, found }
          }),
        )

      const ownerRepos = (owner: Owner) =>
        withFreshResolver(
          Effect.gen(function* () {
            return yield* Effect.result((yield* Resolver).ownerRepos(owner))
          }),
        )

      const scan = Effect.gen(function* () {
        const policy = yield* policySource.current
        const started = yield* Clock.currentTimeMillis
        const found: Array<FoundJob> = []
        for (const owner of policy.owners) {
          const repos = yield* ownerRepos(owner)
          if (Result.isFailure(repos)) {
            yield* store(owner, yield* Clock.currentTimeMillis, [], "scro could not list the owner's repos through the proxy process")
            continue
          }
          for (const repo of repos.success) {
            const scanned = yield* scanRepo(repo)
            found.push(...scanned.found)
            yield* Effect.sleep(Duration.millis(scanned.fetches * fetchSpacingMillis))
          }
        }
        // Repos and owners the policy no longer reaches.
        yield* sql`DELETE FROM workflow_scans WHERE scanned_at < ${started}`.pipe(Effect.orDie)
        if (found.length > 0) {
          yield* notifier.notify({
            kind: "scan",
            title: found.length === 1 ? "scro: a workflow hands secrets to any branch push" : "scro: workflows hand secrets to any branch push",
            body: scanNoticeBody(found),
            url: `${origin}/history?section=scan`,
          })
        }
      }).pipe(
        Effect.provideService(PolicySource, policySource),
        Effect.provideService(ReadThrough, readThrough),
        Effect.provideService(Notifier, notifier),
        Effect.catchCause((cause) => Effect.logError("workflow scan failed", cause)),
        Effect.ensuring(Ref.set(running, false)),
      )

      /** Marks a scan running; `false` when one already is. */
      const claim = Ref.modify(running, (busy): readonly [boolean, boolean] => [!busy, true])

      return WorkflowScan.of({
        report: Effect.gen(function* () {
          const rows = yield* all().pipe(Effect.orDie)
          const subjects = yield* Effect.forEach(rows, (row) =>
            Schema.decodeEffect(Findings)(row.findings).pipe(
              Effect.orDie,
              Effect.map((findings) => ({ subject: row.subject, scannedAt: row.scanned_at, findings, failure: row.failure })),
            ),
          )
          return { scannedAt: subjects[0]?.scannedAt ?? null, running: yield* Ref.get(running), subjects }
        }),
        due: Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          const rows = yield* all().pipe(Effect.orDie)
          return rows.length === 0 || rows.some((row) => row.scanned_at < now - scanIntervalMillis)
        }),
        start: Effect.gen(function* () {
          if (!(yield* claim)) return false
          yield* Effect.forkIn(scan, scope)
          return true
        }),
        run: Effect.gen(function* () {
          if (yield* claim) yield* scan
        }),
      })
    }),
  )

  /** Runs a scan whenever one is due, checking every hour. Production only: tests run scans themselves. */
  static readonly weekly = Layer.effectDiscard(
    Effect.gen(function* () {
      const scans = yield* WorkflowScan
      yield* Effect.forkScoped(
        Effect.gen(function* () {
          if (yield* scans.due) yield* scans.run
        }).pipe(Effect.repeat(Schedule.spaced(scheduleCheck))),
      )
    }),
  )
}

/** `GET /api/workflow-scan`: the activity page's list of unguarded secrets. */
export const getWorkflowScan = (request: Request) =>
  respond(
    Effect.gen(function* () {
      yield* requireSession(request)
      return Response.json(yield* (yield* WorkflowScan).report)
    }),
  )

/** `POST /api/workflow-scan`: scan now, from the activity page. */
export const startWorkflowScan = (request: Request) =>
  respond(
    Effect.gen(function* () {
      yield* requireSession(request)
      yield* readJson(Schema.Struct({}), request)
      const started = yield* (yield* WorkflowScan).start
      return Response.json(WorkflowScanStarted.make({ started }))
    }),
  )
