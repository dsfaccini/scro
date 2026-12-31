/**
 * The AWS gate's account check records at the edge (C85; `@scro/core/aws`
 * `account-check.ts`): the store that keeps one per credential in SQLite,
 * the policy page's check that records what it read, and the authorize
 * call's check of a candidate whose credential stamp the record does not
 * hold.
 *
 * A call is refused when the account check placed its credential stamp in
 * another account. A call whose account could not be verified sees the
 * policy without the candidate's credential map entry, so the
 * classifier, the evaluator, the grants and the lookups read its account as
 * unknown, and its asks open no approval. Fail closed: a check that fails,
 * times out, is interrupted or is answered with another stamp leaves the
 * candidate unmapped, and so does a record the transition refuses or a call
 * in the backoff after a failed check.
 */
import type { AuthorizeRequest } from "@scro/core"
import {
  accountCheckEvent,
  AccountCheckState,
  type AccountCheckEvent,
  accountCheckTransition,
  accountCheckVerdict,
  awsCallerAccount,
  awsCredentialMapIssue,
  AwsLookupFailed,
  type AwsIntent,
  type AwsPolicy,
  type AwsResolver,
  type CredentialAccount,
  withoutCredentials,
} from "@scro/core/aws"
import { Clock, Deferred, Duration, Effect, Exit, Option, Result, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import type { HeldBack } from "../authorize/served-gate"
import { awaitUntilWallClock } from "../wall-clock"

/**
 * The bound on an authorize call's account check: the fetch's own bound
 * (`defaultFetchTimeout`), far inside the proxy process's
 * `SCRO_PROXY_GATE_TIMEOUT` of 120 s for the whole call.
 */
export const accountCheckTimeout = Duration.seconds(10)

const stateJson = Schema.fromJsonString(AccountCheckState)

/** The account check records, one per credential. */
export interface AccountCheckStore {
  find(credential: string): Effect.Effect<Option.Option<AccountCheckState>>
  /** Applies `event` to the credential's record in one transaction: the record after it, or none when the transition refuses it. */
  apply(credential: string, event: AccountCheckEvent): Effect.Effect<Option.Option<AccountCheckState>>
}

export const makeAccountCheckStore = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const findRow = SqlSchema.findOneOption({
    Request: Schema.String,
    Result: Schema.Struct({ state: Schema.String }),
    execute: (credential) => sql`SELECT state FROM account_checks WHERE credential = ${credential}`,
  })
  const find = (credential: string) =>
    findRow(credential).pipe(
      Effect.flatMap(Option.match({ onNone: () => Effect.succeedNone, onSome: (row) => Effect.asSome(Schema.decodeEffect(stateJson)(row.state)) })),
      Effect.orDie,
    )
  const apply = (credential: string, event: AccountCheckEvent) =>
    Effect.gen(function* () {
      const after = accountCheckTransition(Option.getOrUndefined(yield* find(credential)), event)
      if (Result.isFailure(after)) return Option.none<AccountCheckState>()
      const state = yield* Schema.encodeEffect(stateJson)(after.success)
      yield* sql`INSERT INTO account_checks ${sql.insert({ credential, state, updated_at: event.at })}
                 ON CONFLICT (credential) DO UPDATE SET state = excluded.state, updated_at = excluded.updated_at`
      return Option.some(after.success)
    }).pipe(sql.withTransaction, Effect.orDie)
  return { find, apply } satisfies AccountCheckStore
})

/**
 * The policy page's account check of a draft (`awsCredentialMapIssue`):
 * records each account it read, a refused draft's too, and returns why it
 * refuses the draft, if it does.
 */
export const awsCheckDraft = (
  inForce: Pick<AwsPolicy, "credentials">,
  next: Pick<AwsPolicy, "credentials">,
  regions: Readonly<Record<string, string>>,
) =>
  Effect.gen(function* () {
    const { issue, read } = yield* awsCredentialMapIssue(inForce, next, regions)
    const store = yield* makeAccountCheckStore
    const at = yield* Clock.currentTimeMillis
    for (const r of read) {
      const recorded = yield* store.apply(r.credential, { _tag: "Read", stamp: r.stamp, account: r.account, region: r.region, at })
      if (Option.isNone(recorded)) return `scro could not record which account ${r.credential} is in. Check the draft again.`
    }
    return issue
  })

/**
 * The account checks in flight in this process, by credential and stamp:
 * each completes with the record its check left, or none when the check was
 * interrupted or its transition refused (spar-14 §3.2). `deadline` is when
 * its `accountCheckTimeout` runs out: a call waiting on it past then is
 * unmapped (spar-15 §2.3).
 */
const inFlight = new Map<string, { readonly done: Deferred.Deferred<Option.Option<AccountCheckState>>; readonly deadline: number }>()

/**
 * One account check of `credential` sealed as `stamp`, in `region`, bounded
 * by `accountCheckTimeout`: the record after it, or none when the transition
 * refuses it.
 */
const check = (store: AccountCheckStore, credential: string, stamp: string, account: string, region: string) =>
  Effect.gen(function* () {
    const read = yield* awaitUntilWallClock(
      Duration.toMillis(accountCheckTimeout),
      awsCallerAccount(credential, region),
    ).pipe(
      Effect.flatMap(
        Option.match({
          onNone: () =>
            Effect.fail(new AwsLookupFailed({ detail: `sts:GetCallerIdentity: no answer within ${Duration.format(accountCheckTimeout)}` })),
          onSome: Effect.succeed,
        }),
      ),
      Effect.result,
    )
    const event = accountCheckEvent(stamp, region, yield* Clock.currentTimeMillis, read)
    const after = yield* store.apply(credential, event)
    if (event._tag === "Fail" || Option.isNone(after) || (Result.isSuccess(read) && read.success.account !== account)) {
      const why = Result.isFailure(read)
        ? read.failure.detail
        : event._tag === "Fail"
          ? "the answer was signed with another credential stamp"
          : Option.isNone(after)
            ? "its record refused what the check read"
            : `the key pair is in account ${read.success.account}, not ${account}`
      yield* Effect.logWarning(`account check: ${credential}: ${why}`)
    }
    return after
  })

/**
 * Whether the candidate `entry` maps is mapped in this call: its record
 * holds the call's credential stamp, read in the entry's account, or the
 * account check this call runs reads it so. The check runs only for a
 * call's one candidate, asks STS in the call's own region (spar-14 §3.1),
 * and is bounded by `accountCheckTimeout`. Concurrent calls for the same
 * credential and stamp share one check, and wait on it no longer than its
 * deadline; after a failed check the stamp stays unmapped without a fetch
 * for `accountCheckBackoffMillis` (spar-14 §3.2, spar-15 §2.3). A verified
 * different account refuses the call.
 */
const mapped = (store: AccountCheckStore, call: AuthorizeRequest, entry: CredentialAccount) =>
  Effect.gen(function* () {
    const stamp = call.credential_stamps[entry.credential]
    if (stamp === undefined) return false
    const verdictOf = (state: AccountCheckState | undefined) =>
      Effect.gen(function* () {
        if (state?._tag === "Read" && state.stamp === stamp && state.account !== entry.account) {
          return yield* Effect.fail<HeldBack>({
            reason: "account-mismatch",
            message: `scro: the key pair of ${entry.credential} is in account ${state.account}. The policy maps it to account ${entry.account}.\nMap ${entry.credential} to account ${state.account} on the policy page, or seal it again with a key pair from account ${entry.account}.`,
          })
        }
        return accountCheckVerdict(state, stamp, entry.account, yield* Clock.currentTimeMillis)
      })
    const state = Option.getOrUndefined(yield* store.find(entry.credential))
    const verdict = yield* verdictOf(state)
    if (verdict !== "Check") return verdict === "Mapped"
    const region = call.signing?.region
    if (region === undefined) return false
    const key = `${entry.credential}\n${stamp}`
    const now = yield* Clock.currentTimeMillis
    const clear = (done: Deferred.Deferred<Option.Option<AccountCheckState>>) =>
      Effect.sync(() => {
        if (inFlight.get(key)?.done === done) inFlight.delete(key)
      })
    // Registering a check and arming its completion is one step, so no interruption leaves a check in flight that never completes.
    const after = yield* Effect.uninterruptibleMask((restore) => {
      const running = inFlight.get(key)
      if (running !== undefined) {
        return restore(awaitUntilWallClock(Math.max(0, running.deadline - now), Deferred.await(running.done))).pipe(
          Effect.flatMap(Option.match({ onNone: () => Effect.as(clear(running.done), Option.none()), onSome: Effect.succeed })),
        )
      }
      const done = Deferred.makeUnsafe<Option.Option<AccountCheckState>>()
      inFlight.set(key, { done, deadline: now + Duration.toMillis(accountCheckTimeout) })
      return restore(check(store, entry.credential, stamp, entry.account, region)).pipe(
        Effect.onExit((exit) => Effect.andThen(clear(done), Deferred.succeed(done, Exit.isSuccess(exit) ? exit.value : Option.none()))),
      )
    })
    return (yield* verdictOf(Option.getOrUndefined(after))) === "Mapped"
  })

/**
 * The policy in force as one authorize call sees it, with the selected
 * candidate's account removed when it could not be verified (C85).
 */
export const awsPolicyForCall = (
  call: AuthorizeRequest,
  policy: AwsPolicy,
): Effect.Effect<AwsPolicy, HeldBack, SqlClient.SqlClient | AwsResolver> =>
  Effect.gen(function* () {
    const [credential] = call.credential_ids
    if (call.credential_ids.length !== 1) return policy
    const entry = policy.credentials?.find((c) => c.credential === credential)
    if (entry === undefined) return policy
    const store = yield* makeAccountCheckStore
    return (yield* mapped(store, call, entry)) ? policy : withoutCredentials(policy, new Set([entry.credential]))
  })

/**
 * Whether the credential an AWS intent names moved since it was asked
 * (spar-14 §2.1): the intent signed no account, the policy in force maps the
 * credential to another account or none, or the gate last read its key pair
 * in another account. A failed or missing record does not count: the
 * authorize call that would consume the approval checks the account again.
 */
export const awsCredentialMoved = (policy: AwsPolicy, intent: AwsIntent): Effect.Effect<boolean, never, SqlClient.SqlClient> =>
  Effect.gen(function* () {
    const { id, account } = intent.credential
    if (account === undefined || policy.credentials?.find((c) => c.credential === id)?.account !== account) return true
    const state = Option.getOrUndefined(yield* (yield* makeAccountCheckStore).find(id))
    return state?._tag === "Read" && state.account !== account
  })
