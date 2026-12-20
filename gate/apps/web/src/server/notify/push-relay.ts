/**
 * The gate process's side of the push relay (`docs/design/push-relay.md` §3,
 * §4): it seals each notice to an APNs device's device key and posts the
 * sealed notice, with the device's relay token, to the relay's `/v1/send`.
 */
import { Effect, Option, Schema } from "effect"
import type { NoticeKind } from "../../lib/approval-api"
import type { PushWaiting } from "../../lib/waiting-api"
import { aes256Gcm, sealBase, type SealOptions } from "./hpke"
import type { ApnsDevice } from "./push-subscriptions"

/** The HPKE `info` of every sealed notice. */
export const noticeInfo = new TextEncoder().encode("scro notice v1")

/** The most bytes a sealed notice holds before base64url, so the APNs payload stays under its 4 KB. */
export const sealedNoticeMaxBytes = 2_800

/** What a sealed notice adds to its JSON: `enc`, the 65-byte ephemeral public key, and AES-GCM's 16-byte tag. */
const sealedBytes = (json: string) => 65 + Buffer.byteLength(json) + 16

/**
 * What every push carries, Web Push or APNs: the notice the device shows and,
 * for ordinary notices, the waiting list it sweeps with (C263). Security
 * notices omit `waiting` and carry a stable `tag` (`scro-sec:<event_id>`).
 */
export interface PushPayload {
  readonly title: string
  readonly body: string
  readonly url: string
  readonly tag?: string | undefined
  readonly waits?: ReadonlyArray<string> | undefined
  readonly waiting?: PushWaiting | undefined
}

/**
 * Minimal security notice payload: omits `waiting`, carries `tag`, and
 * leaves `waits` empty so security-only recipients learn zero ordinary state.
 */
export interface SecurityPushPayload {
  readonly title: string
  readonly body: string
  readonly url: string
  readonly tag: string
  readonly waits: readonly []
}

/**
 * The JSON an APNs device's notice seals: the Web Push payload, or, when
 * that would seal to more than `sealedNoticeMaxBytes`, the same without the
 * waiting list's ids, its count kept. `undefined` when even that is too long.
 */
export const noticeJson = (payload: PushPayload): string | undefined => {
  const whole = JSON.stringify(payload)
  if (sealedBytes(whole) <= sealedNoticeMaxBytes) return whole
  if (payload.waiting === undefined) return undefined
  const waiting = { ...payload.waiting, ids: [], partial: true }
  const cut = JSON.stringify({ ...payload, waiting })
  return sealedBytes(cut) <= sealedNoticeMaxBytes ? cut : undefined
}

/** What a notice seals with (§3): AES-256-GCM to the device key, `noticeInfo` and no `aad`. */
export const noticeSeal = (deviceKey: string, json: string): SealOptions => ({
  aead: aes256Gcm,
  recipient: new Uint8Array(Buffer.from(deviceKey, "base64url")),
  info: noticeInfo,
  aad: new Uint8Array(0),
  plaintext: new TextEncoder().encode(json),
})

/** A sealed notice: `base64url(enc ‖ ciphertext)`, no padding. */
export const sealedNotice = (sealed: { readonly enc: Uint8Array; readonly ciphertext: Uint8Array }) =>
  Buffer.concat([sealed.enc, sealed.ciphertext]).toString("base64url")

/** `json` sealed to the device key from a fresh ephemeral key pair. */
export const sealNotice = async (deviceKey: string, json: string): Promise<string> => sealedNotice(await sealBase(noticeSeal(deviceKey, json)))

/**
 * How iOS 1.0 presents every alert through the push relay: generic Active
 * alert behavior (`level: "active"`). Time Sensitive is kept outside iOS 1.0.
 */
export type RelayLevel = "active"
export const relayLevel = (_notice?: { readonly kind: NoticeKind; readonly everyDevice?: true }): RelayLevel => "active"

/**
 * What a send to the relay came to, by `push_relay_failures`' names
 * (`docs/design/telemetry.md` §2.5): `unregistered` drops the device,
 * `expired` keeps it until the app registers a new relay token at its next
 * launch, and the others were logged.
 */
export type RelayOutcome = "sent" | "unregistered" | "expired" | "rate_limited" | "unreachable" | "other"

const isRelaySent = Schema.is(Schema.Struct({ status: Schema.Literal("sent") }))

/** The relay reports an APNs reason or the reserved `apns_unreachable` when APNs gives no answer. */
const RelayError = Schema.Struct({
  error: Schema.String.check(Schema.isPattern(/^[a-z_]{1,32}$/)),
  reason: Schema.optionalKey(Schema.Union([Schema.Literal("apns_unreachable"), Schema.String.check(Schema.isPattern(/^[A-Za-z]{1,64}$/))])),
})
const decodeRelayError = Schema.decodeUnknownOption(RelayError)

/**
 * The relay's answer to `/v1/send` as the device's outcome. Delivery needs
 * `200` with `{"status":"sent"}`. A `410` is
 * `unregistered` only with the body `{"error":"unregistered"}` (§4): a wrong
 * `SCRO_GATE_PUSH_RELAY_URL`, or a front end that answers `410 Gone`, drops
 * no device. Logs every failure but `unregistered` and `expired` by its
 * status, error and APNs reason, never a token.
 */
export const relayOutcome = (response: Response) =>
  Effect.gen(function* () {
    const body = yield* Effect.option(Effect.tryPromise(() => response.json()))
    if (response.status === 200 && Option.exists(body, isRelaySent)) return "sent" satisfies RelayOutcome
    const answer = Option.flatMap(body, decodeRelayError)
    const relayError = Option.isSome(answer) ? answer.value.error : undefined
    if (response.status === 410 && relayError === "unregistered") return "unregistered" satisfies RelayOutcome
    if (response.status === 403 && relayError === "expired") return "expired" satisfies RelayOutcome
    const detail = Option.match(answer, {
      onNone: () => "",
      onSome: ({ error, reason }) => ` ${error}${reason === undefined ? "" : ` ${reason}`}`,
    })
    yield* Effect.logWarning(`push relay answered ${response.status}${detail}`)
    return response.status === 429 ? "rate_limited" : ("other" satisfies RelayOutcome)
  })

/** How long the push service, or APNs through the relay, keeps a notice for a device that is offline. */
export const noticeTtlSeconds = 60 * 60

/**
 * The `/v1/send` request for one sealed notice. A redirect fails it, so the
 * relay token and the sealed notice never go to another URL.
 */
export const sendRequest = (
  relayUrl: string,
  device: ApnsDevice,
  notice: string,
  level: RelayLevel = "active",
): { readonly url: string; readonly init: RequestInit } => ({
  url: `${relayUrl}/v1/send`,
  init: {
    method: "POST",
    headers: { "content-type": "application/json" },
    redirect: "error",
    body: JSON.stringify({ relay_token: device.relayToken, notice, level, ttl: noticeTtlSeconds }),
  },
})

/**
 * The `/v1/send-background` request for one signed silent settlement frame.
 * Strictly sends `{ relay_token, notice, ttl }` with no `level` or presentation
 * or collapse fields. Redirects fail so tokens never leave the relay URL.
 */
export const sendBackgroundRequest = (
  relayUrl: string,
  device: Pick<ApnsDevice, "relayToken">,
  notice: string,
  ttlSeconds: number,
): { readonly url: string; readonly init: RequestInit } => {
  const ttl = Math.max(0, Math.min(86_400, Math.floor(ttlSeconds)))
  return {
    url: `${relayUrl}/v1/send-background`,
    init: {
      method: "POST",
      headers: { "content-type": "application/json" },
      redirect: "error",
      body: JSON.stringify({ relay_token: device.relayToken, notice, ttl }),
    },
  }
}
