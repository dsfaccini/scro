/**
 * The account check's record (C80, C85; `gate/docs/design/aws-gate.md` §6
 * "Credential map", §8): what the gate last read of the account one
 * credential's key pair is in. The gate keeps one per credential in a store
 * beside the signed policy, since a key pair is sealed again without a
 * policy change.
 *
 * ```
 * (none) ──read──▶ read ──read──▶ read
 *    │              │  ▲
 *    │            fail └──read── failed ──fail──▶ failed
 *    └──fail──▶ failed ◀┘
 * ```
 *
 * - **read**: `GetCallerIdentity` with the key pair sealed as `stamp` named
 *   `account`. A sealed key pair stays in its account, so a second read of
 *   the same stamp naming another account, and a failure of a stamp already
 *   read, are each an `IllegalTransition`.
 * - **failed**: the last account check of the key pair sealed as `stamp`
 *   named no account: the fetch failed or timed out, or its answer was
 *   signed with another credential stamp.
 *
 * `region` is where the check asked STS. A later check never reads it: each
 * runs in the region of the call that triggers it (spar-14 §3.1).
 *
 * A candidate is mapped (`accountCheckVerdict`) only while its credential
 * stamp is the one read and the account read is the one the credential map
 * gives it. The gate refuses a stamp read in a different account. When it
 * cannot verify the account, an account-scoped `allow` does not match the
 * unknown account and the candidate gets no grant or S3 lookup.
 */
import { Result, Schema } from "effect"
import { CredentialStamp } from "../authorize-request"
import { IllegalTransition } from "../approval"
import type { AwsPolicy } from "./policy"

const Account = Schema.String.check(Schema.isPattern(/^[0-9]{12}$/, { message: "expected a twelve-digit account id" }))

export const AccountCheckState = Schema.Union([
  Schema.TaggedStruct("Read", { stamp: CredentialStamp, account: Account, region: Schema.String, at: Schema.Number }),
  Schema.TaggedStruct("Failed", { stamp: CredentialStamp, region: Schema.String, at: Schema.Number }),
])
export type AccountCheckState = typeof AccountCheckState.Type

/** One account check's outcome, the event its record takes. */
export type AccountCheckEvent =
  | { readonly _tag: "Read"; readonly stamp: string; readonly account: string; readonly region: string; readonly at: number }
  | { readonly _tag: "Fail"; readonly stamp: string; readonly region: string; readonly at: number }

const next = (state: AccountCheckState | undefined, event: AccountCheckEvent): AccountCheckState | undefined => {
  const sameKey = state?._tag === "Read" && state.stamp === event.stamp
  switch (event._tag) {
    case "Read":
      return sameKey && state.account !== event.account
        ? undefined
        : { _tag: "Read", stamp: event.stamp, account: event.account, region: event.region, at: event.at }
    case "Fail":
      return sameKey ? undefined : { _tag: "Failed", stamp: event.stamp, region: event.region, at: event.at }
  }
}

/** The record after `event`; `state` is `undefined` before the credential's first check. */
export const accountCheckTransition = (
  state: AccountCheckState | undefined,
  event: AccountCheckEvent,
): Result.Result<AccountCheckState, IllegalTransition> => {
  const after = next(state, event)
  return after === undefined ? Result.fail(new IllegalTransition({ from: state?._tag ?? "None", event: event._tag })) : Result.succeed(after)
}

/**
 * How long after a failed account check of a stamp an authorize call leaves
 * that stamp unmapped without a fetch (spar-14 §3.2): while STS is slow or
 * unreachable, at most one call in this window waits on it.
 */
export const accountCheckBackoffMillis = 30_000

/**
 * What an authorize call does at `now` about one candidate the credential
 * map gives `account`, whose credential stamp is `stamp`: `Mapped` and
 * `Unmapped` decide from the record, `Check` runs the account check first.
 * A key pair already read in another account needs no new fetch until the
 * person signs a new mapping. One whose check failed stays
 * unmapped without a fetch for `accountCheckBackoffMillis`.
 */
export const accountCheckVerdict = (state: AccountCheckState | undefined, stamp: string, account: string, now: number): "Mapped" | "Unmapped" | "Check" => {
  if (state?.stamp !== stamp) return "Check"
  if (state._tag === "Read") return state.account === account ? "Mapped" : "Unmapped"
  return now - state.at < accountCheckBackoffMillis ? "Unmapped" : "Check"
}

/** What `GetCallerIdentity` read: the account, and the credential stamp of the key pair the proxy process signed with. */
export interface CallerAccount {
  readonly account: string
  readonly stamp: string
}

/**
 * The event of an authorize call's account check of the key pair sealed as
 * `stamp`: a read only when the fetch answer was signed with that very
 * stamp, else a failure.
 */
export const accountCheckEvent = (
  stamp: string,
  region: string,
  at: number,
  read: Result.Result<CallerAccount, unknown>,
): AccountCheckEvent =>
  Result.isSuccess(read) && read.success.stamp === stamp
    ? { _tag: "Read", stamp, account: read.success.account, region, at }
    : { _tag: "Fail", stamp, region, at }

/** `policy` without the credential map entries of `unmapped`: the policy as an authorize call sees it. */
export const withoutCredentials = (policy: AwsPolicy, unmapped: ReadonlySet<string>): AwsPolicy =>
  policy.credentials === undefined || unmapped.size === 0
    ? policy
    : { ...policy, credentials: policy.credentials.filter((c) => !unmapped.has(c.credential)) }
