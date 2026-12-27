import { canonicalJson } from "@scro/core"
import { ActionName, actions, defaultPolicy, GrantCap, Policy } from "@scro/core/github"
import { Clock, Context, Effect, Layer, Option, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { type Signer, signerRecord } from "../assertion"

/** The policy in force of one gate. `version` is `null` before the first signed version. */
export interface PolicyInForceOf<P> {
  readonly version: number | null
  readonly policy: P
  /** When the version was signed, and the credential id of the passkey that signed it. */
  readonly signedAt: number | null
  readonly signedBy: string | null
  /** The canonical change the version's assertion covers, and that assertion's JSON. */
  readonly change: string | null
  readonly signature: string | null
  /**
   * Whether a passkey on the proxy process's list signed it, with its key
   * kept beside it. False for a version a gate passkey signed before phase 4,
   * which the person re-signs once on the vault page.
   */
  readonly vaultSigned: boolean
}

/** GitHub's policy in force. */
export type PolicyInForce = PolicyInForceOf<Policy>

/** A signed policy version to store. */
export interface NewPolicyVersionOf<P> {
  readonly version: number
  readonly policy: P
  /** The canonical change JSON the signature covers. */
  readonly change: string
  readonly signer: Signer
  /** The assertion JSON. */
  readonly signature: string
}

const VersionRow = Schema.Struct({
  version: Schema.Int,
  policy: Schema.String,
  signed_by: Schema.String,
  created_at: Schema.Number,
  change: Schema.String,
  signature: Schema.String,
  signer_key: Schema.NullOr(Schema.String),
})

/** The canonical JSON (RFC 8785) of a policy, any gate's. */
export const canonicalPolicy = (policy: unknown) => Effect.orDie(Effect.fromResult(canonicalJson(policy)))

/** One gate's signed policy versions. */
export interface PolicyStoreOf<P> {
  readonly current: Effect.Effect<PolicyInForceOf<P>>
  /** Returns the policy at `version` (`null` for the initial default policy before version 1), if present. */
  atVersion(version: number | null): Effect.Effect<Option.Option<P>>
  /** Returns every signed policy version strictly greater than `afterVersion` (`null` means 0), in ascending version order. */
  sinceVersion(afterVersion: number | null): Effect.Effect<ReadonlyArray<{ readonly version: number; readonly policy: P }>>
  /** Stores a version. Run it in the transaction that checked `current`. */
  append(version: NewPolicyVersionOf<P>): Effect.Effect<void>
}

/**
 * The signed policy versions of gate `gate`, each policy read with the
 * gate's policy schema `policy` (JSON). The policy in force is the gate's
 * latest version; before the first, `defaults`. A stored policy that no
 * longer decodes is a defect, so every reader fails closed.
 */
export const makePolicyStore = <P>(
  gate: string,
  policy: Schema.Codec<P, string>,
  defaults: P,
  decodeRaw: (raw: string) => string = (raw) => raw,
) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient

    const latest = SqlSchema.findOneOption({
      Request: Schema.Void,
      Result: VersionRow,
      execute: () =>
        sql`SELECT version, policy, signed_by, created_at, change, signature, signer_key FROM policy_versions
            WHERE gate = ${gate} ORDER BY version DESC LIMIT 1`,
    })

    const current = latest().pipe(
      Effect.flatMap(
        Option.match({
          onNone: () =>
            Effect.succeed<PolicyInForceOf<P>>({
              version: null,
              policy: defaults,
              signedAt: null,
              signedBy: null,
              change: null,
              signature: null,
              vaultSigned: false,
            }),
          onSome: (row) =>
            Effect.map(
              Schema.decodeEffect(policy)(decodeRaw(row.policy)),
              (decoded): PolicyInForceOf<P> => ({
                version: row.version,
                policy: decoded,
                signedAt: row.created_at,
                signedBy: row.signed_by,
                change: row.change,
                signature: row.signature,
                vaultSigned: row.signer_key !== null,
              }),
            ),
        }),
      ),
      Effect.orDie,
    )

    const append = (version: NewPolicyVersionOf<P>) =>
      Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        yield* sql`INSERT INTO policy_versions ${sql.insert({
          gate,
          version: version.version,
          policy: yield* canonicalPolicy(version.policy),
          change: version.change,
          signed_by: version.signer.credentialId,
          signature: version.signature,
          signer_key: signerRecord(version.signer),
          created_at: now,
        })}`
      }).pipe(Effect.orDie)

    const byVersion = SqlSchema.findOneOption({
      Request: Schema.Int,
      Result: Schema.Struct({ policy: Schema.String }),
      execute: (version) =>
        sql`SELECT policy FROM policy_versions WHERE gate = ${gate} AND version = ${version} LIMIT 1`,
    })

    const atVersion = (version: number | null): Effect.Effect<Option.Option<P>> =>
      version === null
        ? Effect.succeed(Option.some(defaults))
        : byVersion(version).pipe(
            Effect.flatMap(
              Option.match({
                onNone: () => Effect.succeed(Option.none<P>()),
                onSome: (row) => Effect.map(Schema.decodeEffect(policy)(decodeRaw(row.policy)), Option.some),
              }),
            ),
            Effect.orDie,
          )

    const afterVersionRows = SqlSchema.findAll({
      Request: Schema.Int,
      Result: Schema.Struct({ version: Schema.Int, policy: Schema.String }),
      execute: (afterVersion) =>
        sql`SELECT version, policy FROM policy_versions
            WHERE gate = ${gate} AND version > ${afterVersion}
            ORDER BY version ASC`,
    })

    const sinceVersion = (
      afterVersion: number | null,
    ): Effect.Effect<ReadonlyArray<{ readonly version: number; readonly policy: P }>> =>
      afterVersionRows(afterVersion ?? 0).pipe(
        Effect.flatMap(
          Effect.forEach((row) =>
            Effect.map(Schema.decodeEffect(policy)(decodeRaw(row.policy)), (decoded) => ({
              version: row.version,
              policy: decoded,
            })),
          ),
        ),
        Effect.orDie,
      )

    const store: PolicyStoreOf<P> = { current, atVersion, sinceVersion, append }
    return store
  })

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const isActionName = Schema.is(ActionName)
const isGrantCap = Schema.is(GrantCap)

const isLegacyNoneCapEntry = (entry: unknown): boolean =>
  isRecord(entry) &&
  typeof entry["action"] === "string" &&
  isActionName(entry["action"]) &&
  !actions[entry["action"]].locked &&
  actions[entry["action"]].grantCap === "none" &&
  isGrantCap(entry["cap"]) &&
  entry["cap"] !== "none"

/**
 * Drops legacy timed `grantCaps` overrides on read for non-locked GitHub
 * actions whose built-in `grantCap` tightened to `"none"`
 * (C-github-grant-scoping), leaving stored `change` and `signature` untouched
 * while `Policy` stays strict for new signing and proposals and `grantCapFor`
 * fails closed to `"none"`. Rows with duplicate action names return unchanged
 * so `Policy` fails closed on corrupt data.
 */
export const stripLegacyNoneGrantCaps = (raw: string): string => {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    return raw
  }
  if (!isRecord(parsed) || !Array.isArray(parsed["grantCaps"])) return raw
  const seen = new Set<string>()
  for (const entry of parsed["grantCaps"]) {
    if (!isRecord(entry) || typeof entry["action"] !== "string") continue
    if (seen.has(entry["action"])) return raw
    seen.add(entry["action"])
  }
  const filtered = parsed["grantCaps"].filter((entry: unknown) => !isLegacyNoneCapEntry(entry))
  if (filtered.length === parsed["grantCaps"].length) return raw
  return JSON.stringify({ ...parsed, grantCaps: filtered })
}

/** GitHub's signed policy versions; before the first, core's default policy with no listed owners. */
export class PolicyStore extends Context.Service<PolicyStore, PolicyStoreOf<Policy>>()("@scro/web/server/policy/store/PolicyStore") {
  static readonly layer = Layer.effect(
    PolicyStore,
    makePolicyStore("github", Schema.fromJsonString(Policy), defaultPolicy([]), stripLegacyNoneGrantCaps),
  )
}
