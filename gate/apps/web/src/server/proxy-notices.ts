/**
 * The notice read (`proxy/docs/seam.md` §10, `docs/design/key-onboarding.md`
 * §4.5): the passkey offer the vault page shows, the credential offers that
 * wait and the open credential requests, read from `GET /v1/notices` on the
 * proxy process's fetch listener with the seam secret. The key notices poll
 * it (`notify/key-notices.ts`). The proxy process serves it only while the
 * vault is unlocked; it holds no secret and no sealed byte.
 */
import { Context, Duration, Effect, Layer, Option, Redacted, Schema, type SchemaAST } from "effect"
import { WebConfig } from "./config"
import { fetchListenerTarget, fetchProxySeam } from "./fetch-listener"
import { UtcSeconds } from "./proxy-vault-state"

/** An offer's or a request's 128-bit id, base64url. */
const NoticeId = Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_-]{22}$/))
/** An offer's code, 8 digits from its challenge, which the person checks against the sender's. */
const OfferCode = Schema.String.check(Schema.isPattern(/^\d{4} \d{4}$/))

const fields = {
  /** The offer or request id: the vault page's link opens it. */
  id: NoticeId,
  preset: Schema.String.check(Schema.isPattern(/^[a-z0-9][a-z0-9-]{0,63}$/)),
  /** The preset's display name. */
  title: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(64)),
  /** The sending or asking token's agent id and token label, `""` for none. */
  agent_id: Schema.String.check(Schema.isPattern(/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/)),
  token_label: Schema.String.check(Schema.isMaxLength(200)),
  expires_at: UtcSeconds,
}

/** The `preset` of a batch offer (`scro key add-batch`), whose `title` counts its credentials. */
export const batchPreset = "batch"

/** A key the person's computer sent with `scro key add`, or a batch with `scro key add-batch`, waiting on the vault page, with its code. */
export const OfferNotice = Schema.Struct({
  kind: Schema.Literal("credential_offer"),
  ...fields,
  code: OfferCode,
})

/**
 * An agent's `scro key request`, open until a token's credential answers it; with `names`, its
 * `scro key names` (new placeholder names); with `rules`, its `scro key rules propose` (route rules);
 * with `delete`, its `scro key delete`.
 */
export const RequestNotice = Schema.Struct({
  kind: Schema.Literal("credential_request"),
  ...fields,
  names: Schema.optionalKey(Schema.Literal(true)),
  rules: Schema.optionalKey(Schema.Literal(true)),
  delete: Schema.optionalKey(Schema.Literal(true)),
})

/** An agent's `scro request-key ID... [--release ...]`, asking to add and remove stored credentials at one tap (docs/design/credential-prompts.md §5.2). */
export const ChangeRequestNotice = Schema.Struct({
  kind: Schema.Literal("credential_request"),
  id: NoticeId,
  agent_id: fields.agent_id,
  token_label: fields.token_label,
  expires_at: UtcSeconds,
  add: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
  remove: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
})

export const KeyNotice = Schema.Union([OfferNotice, RequestNotice, ChangeRequestNotice])
export type KeyNotice = typeof KeyNotice.Type

/**
 * The passkey offer the vault page shows, possessed and open, on a proxy
 * process with `SCRO_PROXY_PASSKEY_OFFERS=on`. No name: whoever opened the
 * offer wrote it.
 */
export const PasskeyOfferNotice = Schema.Struct({ kind: Schema.Literal("passkey_offer"), id: NoticeId, code: OfferCode, expires_at: UtcSeconds })
export type PasskeyOfferNotice = typeof PasskeyOfferNotice.Type

/**
 * A machine enrollment offer waiting on the vault page, opened by
 * `scro setup forwarder --enroll`. Code-first: omits untrusted proposed name
 * (C-offer-code-first).
 */
export const MachineOfferNotice = Schema.Struct({
  kind: Schema.Literal("machine_offer"),
  id: NoticeId,
  code: OfferCode,
  key_tier: Schema.Literals(["secure_enclave", "tpm2", "forwarder"]),
  expires_at: UtcSeconds,
})
export type MachineOfferNotice = typeof MachineOfferNotice.Type

/** One item of the notice read. */
export const ProxyNotice = Schema.Union([OfferNotice, RequestNotice, ChangeRequestNotice, PasskeyOfferNotice, MachineOfferNotice])
export type ProxyNotice = typeof ProxyNotice.Type

const NoticeList = Schema.fromJsonString(Schema.Struct({ notices: Schema.Array(ProxyNotice) }))
const strict: SchemaAST.ParseOptions = { onExcessProperty: "error" }

/**
 * The gate could not read the notices. `locked` is the proxy process's 503
 * while the vault is locked, the expected answer, which logs nothing: a lock
 * closes every offer and request. `detail` goes to the log only; it never
 * holds the secret.
 */
export class NoticesUnavailable extends Schema.TaggedError<NoticesUnavailable>()("NoticesUnavailable", {
  detail: Schema.String,
  locked: Schema.Boolean,
}) {}

/** Bound on one notice read, from sending the request to the last byte of the answer. */
export const noticeReadTimeout = Duration.seconds(2)

export class ProxyNotices extends Context.Service<
  ProxyNotices,
  {
    /** The passkey offer, the credential offers that wait and the open requests, in the proxy process's order, or why they could not be read. */
    readonly read: Effect.Effect<ReadonlyArray<ProxyNotice>, NoticesUnavailable>
  }
>()("@scro/web/server/proxy-notices/ProxyNotices") {
  /** Reads `SCRO_GATE_PROXY_FETCH_URL` with `SCRO_GATE_SEAM_SECRET`; without both, every read fails. */
  static readonly layer = Layer.effect(
    ProxyNotices,
    Effect.gen(function* () {
      const config = yield* WebConfig
      if (config.brokerFetch === undefined || config.seamSecret === undefined) {
        return ProxyNotices.of({
          read: Effect.fail(
            new NoticesUnavailable({ detail: "SCRO_GATE_PROXY_FETCH_URL and SCRO_GATE_SEAM_SECRET are needed to read the notices", locked: false }),
          ),
        })
      }
      const target = yield* fetchListenerTarget(config.brokerFetch, "/v1/notices").pipe(Effect.orDie)
      const secret = config.seamSecret
      const read = Effect.tryPromise({
        try: async (signal) => {
          const response = await fetchProxySeam(target, {
            headers: { authorization: `Bearer ${Redacted.value(secret)}` },
            redirect: "manual",
            signal,
          })
          return { status: response.status, text: await response.text() }
        },
        catch: (cause) =>
          new NoticesUnavailable({ detail: `proxy process unreachable: ${cause instanceof Error ? cause.message : "unknown error"}`, locked: false }),
      }).pipe(
        Effect.timeoutOrElse({
          duration: noticeReadTimeout,
          orElse: () => Effect.fail(new NoticesUnavailable({ detail: "no notice list within 2 s", locked: false })),
        }),
        Effect.flatMap((reply) =>
          reply.status === 200
            ? Schema.decodeUnknownEffect(NoticeList, strict)(reply.text).pipe(
                Effect.map((list) =>
                  list.notices.map((n) => (n.kind === "passkey_offer" || n.kind === "machine_offer" ? n : { ...n, agent_id: n.agent_id.toLowerCase() })),
                ),
                Effect.mapError(() => new NoticesUnavailable({ detail: "the notice list does not decode", locked: false })),
              )
            : Effect.fail(
                new NoticesUnavailable(
                  reply.status === 503
                    ? { detail: "the vault is locked", locked: true }
                    : { detail: `the notice read answered ${reply.status}`, locked: false },
                ),
              ),
        ),
        Effect.tapError((error) => (error.locked ? Effect.void : Effect.logWarning(`notice read failed: ${error.detail}`))),
      )
      return ProxyNotices.of({ read })
    }),
  )

  /** Notices a test controls: `current()` returns them, `None` for a read that fails, or `"locked"` for the locked vault's 503. */
  static readonly layerFixed = (current: () => Option.Option<ReadonlyArray<ProxyNotice>> | "locked") =>
    Layer.succeed(
      ProxyNotices,
      ProxyNotices.of({
        read: Effect.suspend(() => {
          const now = current()
          if (now === "locked") return Effect.fail(new NoticesUnavailable({ detail: "the vault is locked", locked: true }))
          return Option.match(now, {
            onNone: () => Effect.fail(new NoticesUnavailable({ detail: "the test fails the notice read", locked: false })),
            onSome: Effect.succeed,
          })
        }),
      }),
    )
}
