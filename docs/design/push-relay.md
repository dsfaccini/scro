# Push relay

The wire formats the push relay, the gate process and the native app share.
[The native app design](native-app.md#5-notifications) describes how they
send notices and what the relay learns. The relay implements sections 1, 2,
4 and 5. The gate process implements sections 3 and 6 and sends to `/v1/send`;
the relay also exposes `/v1/send-background` for the planned silent background
update (`native-app.md` §5.2).

Three parties:

- **The app** registers its APNs device token with the relay, then registers
  the relay token and its device key with its gate process.
- **The gate process** seals each notice to the device key and posts it to
  the relay.
- **The push relay** (`push-relay/`) checks the app's proof, seals the relay
  token, and sends each notice to APNs with the publisher's key. It keeps no
  table and logs counts only (C538).

## 1. Relay token

`base64url(0x01 || nonce || AES-256-GCM(key, nonce, plaintext, aad))`, no
padding.

- `key`: 32 bytes, `SCRO_RELAY_TOKEN_KEY` (base64url). Only the relay holds
  it. A new key ends every relay token; each app registers again at its next
  launch.
- `nonce`: 12 random bytes. `aad`: the ASCII bytes `scro relay token v1`.
- `plaintext`: JSON `{"t":"<device token, lowercase hex>","e":"production"|"development","k":"storekit","x":<expiry, Unix seconds>}`.
- The expiry is the earlier of the proof's expiry and 30 days after
  registration (C538).

A token that does not open, or whose expiry has passed, is `expired` to
`/v1/send` and `/v1/send-background`.

## 2. `POST /v1/register` (app to relay)

Request, `Content-Type: application/json`, at most 16 KiB:

```json
{
  "device_token": "<lowercase hex of whole bytes, 64 to 200 characters>",
  "apns_environment": "production" | "development",
  "proof": { "kind": "storekit", "jws": "<Transaction.jwsRepresentation>" }
}
```

The relay checks the StoreKit proof:

1. The JWS header's `alg` is `ES256` and its `x5c` holds three certificates.
2. The payload has a `signedDate` (Unix milliseconds) at most 5 minutes
   after the relay's clock, and the chain verifies, at that `signedDate`, to
   Apple Root CA - G3, which the relay embeds (C-storekit-chain-time).
   A yearly subscription's JWS can outlive its leaf certificate, and
   `expiresDate` bounds the proof. The leaf carries the
   extension OID `1.2.840.113635.100.6.11.1`, the intermediate
   `1.2.840.113635.100.6.2.1`.
3. The leaf's key verifies the signature over `header.payload`.
4. The payload's `bundleId` is `SCRO_RELAY_BUNDLE_ID`, its `productId` is
   one of `SCRO_RELAY_PRODUCT_IDS`, its `environment` is one of
   `SCRO_RELAY_STOREKIT_ENVIRONMENTS` (default `Production,Sandbox`: App
   Review and TestFlight buy in the sandbox), its `type` is
   `Auto-Renewable Subscription`, its `expiresDate` (Unix milliseconds) is
   in the future, and it has no `revocationDate`.

Answers, each a JSON object:

| Status | Body | When |
|---|---|---|
| `200` | `{"relay_token":"…","expires_at":<Unix seconds>}` | The proof holds |
| `400` | `{"error":"bad_request","message":"…"}` | The body is not this shape |
| `403` | `{"error":"proof","message":"…"}` | The proof fails a check. The message names the check and says what unlocks push: the subscription, bought in the app |
| `429` | `{"error":"rate_limited"}`, `Retry-After` | One address exceeded the instance's limit: 60 at once, one more each second |

One unexpired StoreKit proof can register multiple APNs device tokens. Each
relay token names the APNs device from its own registration. A proof signed
before a refund remains usable for registration until its `expiresDate`.

The `403` message and the relay's counts name the failed check: `alg`,
`x5c`, `signedDate`, `chain`, `signature`, or the payload field of check 4;
`jws` when the proof is not a compact JWS of JSON, and `kind` for an unsupported proof type.

## 3. Sealed notice (gate process to app)

The gate process seals the same JSON it sends as a Web Push payload,
`{"title","body","url","waits","waiting"}` (`gate/apps/web/src/server/notify/notifier.ts`),
with HPKE Base. This encrypts to the device and supplies no sender
authentication ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html#section-9.1)).
A relay token authorizes delivery to one device. Someone who holds the
token and knows the device's public key can send a notice the device can
open. The app gets the authoritative approval and passkey ceremony from
the paired vault.

- Mode base. KEM DHKEM(P-256, HKDF-SHA256), KDF HKDF-SHA256, AEAD
  AES-256-GCM: CryptoKit's `P256_SHA256_AES_GCM_256`.
- Recipient: the device key, a P-256 key the app keeps in the keychain it
  shares with its notification service extension (`native-app.md` §5.2).
- `info`: the ASCII bytes `scro notice v1`. No `aad`.
- The sealed notice is `base64url(enc || ciphertext)`, no padding, where
  `enc` is the 65-byte uncompressed ephemeral public key.
- Each notice uses a fresh ephemeral key pair. The gate's lint rules limit
  fixed ephemeral keys to tests.
- The sealed notice is at most 2,800 bytes before base64url, so the APNs
  payload stays under its 4 KB. When the JSON would exceed it, the gate
  process empties `waiting.ids`, keeps `waiting.count` and sets
  `waiting.partial`. If it still exceeds the limit, the gate logs the
  failure and skips the APNs send.

The `waiting` object contains `count`, `ids`, `unread` and `partial`.
`unread` lists the proxy reads that failed. The app sets the badge to
`count`, keeps notices when `partial` is true, and keeps a notice whose id
belongs to a read listed in `unread` (C263).

The shared vector in `docs/testdata/notice_hpke.json` fixes the device and
ephemeral key pairs, `info`, plaintext and sealed notice. The gate tests
seal it and the app can use it to check that it opens the same bytes.

## 4. `POST /v1/send` (gate process to relay)

Request, `Content-Type: application/json`, at most 8 KiB:

```json
{
  "relay_token": "…",
  "notice": "<sealed notice>",
  "level": "time-sensitive" | "active",
  "ttl": 3600
}
```

- `level`: the gate process always sends `active` for every notice; Time
  Sensitive is kept outside iOS 1.0 (`native-app.md` §5.2). The relay still
  accepts `time-sensitive` alongside `active` for older-gate wire
  compatibility.
- `ttl`: seconds APNs keeps the notice for an offline device, 0 to 86,400.
- `relay_token` and `notice` are base64url without padding, spelled as the
  encoding of their bytes. A line break or any other spelling of the same
  bytes makes a relay token that does not open, and a notice the relay
  answers `400`.
- The gate refuses redirects so the relay token and sealed notice go only
  to the configured relay.

The relay posts to `https://api.push.apple.com/3/device/<token>`, or
`api.sandbox.push.apple.com` for `development`, with:

- `authorization: bearer <JWT>`: ES256 over `{"iss":<team id>,"iat":<now>}`
  with header `{"alg":"ES256","kid":<key id>}`, from `SCRO_RELAY_APNS_KEY`,
  `SCRO_RELAY_APNS_KEY_ID` and `SCRO_RELAY_APNS_TEAM_ID`, made again every
  50 minutes;
- `apns-topic: <SCRO_RELAY_BUNDLE_ID>`, `apns-push-type: alert`,
  `apns-priority: 10`, and `apns-expiration` now plus `ttl`, or `0` for 0;
- the body `{"aps":{"alert":{"title":"scro","body":"Open scro"},"mutable-content":1,"interruption-level":"active","sound":"default"},"n":"<sealed notice>"}`.
  The relay validates `level` (`time-sensitive` or `active`) for caller
  compatibility, keeps `apns-priority: 10` separate, and always emits the
  generic original alert at `interruption-level` `active`. The notification
  service extension replaces the alert with the opened notice; when it cannot
  open it, "Open scro" shows at `active` (`native-app.md` §5.2).

Answers, each a JSON object:

| Status | Body | When | The gate process |
|---|---|---|---|
| `200` | `{"status":"sent"}` | APNs took it | Treats the notice as sent only with this status and acknowledgment |
| `400` | `{"error":"bad_request","message":"…"}` | Not this shape, the notice not canonical base64url, or the notice too long | Logs it |
| `403` | `{"error":"expired","message":"…"}` | The relay token does not open, or its expiry passed | Keeps the device and counts `expired`; the app registers again as described in `native-app.md` §5.3 |
| `410` | `{"error":"unregistered"}` | APNs answered `410`, or `400` `BadDeviceToken` or `DeviceTokenNotForTopic` | Drops the device if it still holds the relay token used for this send |
| `429` | `{"error":"rate_limited"}`, `Retry-After` | One device exceeded the instance's limit: 30 at once, one more every 2 s. Its relay tokens share that limit | Logs it |
| `502` | `{"error":"apns","reason":"<APNs reason>"}` | Any other APNs failure; the reason is `apns_unreachable` when APNs gave no answer, `unknown` when its answer named no reason of APNs's form | Logs it |

For an unexpected `2xx` or a `410` with a different body, the gate keeps the
device and classifies the reply as `other`. A registration that replaced
the relay token during a send keeps the device when that send returns
`410` `unregistered`.

### `POST /v1/send-background` (silent background update)

Request, `Content-Type: application/json`, at most 8 KiB, strictly decoded:

```json
{
  "relay_token": "…",
  "notice": "<sealed notice>",
  "ttl": 3600
}
```

- Only the exact-case fields `relay_token`, `notice` and `ttl` are accepted,
  each once, with string values for `relay_token` and `notice` and an integer
  value for `ttl`. Any unknown, presentation, `level` or collapse field,
  duplicate key, case variant or trailing data answers `400` `bad_request`.
- `notice` follows the same canonical base64url and 81-byte (65-byte `enc` +
  16-byte GCM tag) to 2,800-byte decoded bounds as `/v1/send`. `ttl` is 0 to
  86,400 seconds.
- Token opening, environment routing (`production` or `development`),
  `apns-topic`, `apns-expiration`, provider JWT signing and responses (`200`,
  `400`, `403`, `410`, `429`, `502`) match `/v1/send`.
- `/v1/send` and `/v1/send-background` share one aggregate per-device rate
  limit (30 at once, one more every 2 s).

The relay posts to APNs with `apns-push-type: background`, `apns-priority: 5`,
no `apns-collapse-id`, and the body
`{"aps":{"content-available":1},"n":"<sealed notice>"}`. It emits no `alert`,
`sound`, `badge`, `mutable-content` or `interruption-level`. Caller headers
cannot override any APNs header.

## 5. The relay itself

- `GET /health` answers `200`. No other health route. Not `/healthz`: Cloud Run
  keeps some paths ending in `z` from the relay (`push-relay/README.md`,
  "Run").
- Each instance keeps its rate limits in memory, keyed by a hash of the
  device token in the relay token or of the address. A restart resets them.
  The address is the connection's
  peer or, when `SCRO_RELAY_ADDRESS_HEADER` names a header the host's
  reverse proxy sets to the client's address, that header's rightmost
  entry. An entry with a port, such as `198.51.100.7:5555` or
  `[2001:db8::7]:5555`, counts by its address, and an IPv6 address by its
  /64.
- Its logs hold counts by outcome, failed proof check and APNs reason.
  The relay flushes counts on a one-minute timer and attempts a final flush
  on shutdown. With Cloud Run request-based billing, CPU can be suspended
  between requests, so the timer can run late and buffered counts are best
  effort. [Cloud Run background activity](https://docs.cloud.google.com/run/docs/tips/general#avoid_background_activities_if_using_request-based_billing)
  Counts contain no device token, relay token, proof, address or notice
  (C538). The outcomes of `/v1/register` are `ok`,
  `bad_request`, `proof`, `rate_limited` and `panic`; those of `/v1/send`
  (`send`) and `/v1/send-background` (`send_background`) are `sent`,
  `bad_request`, `expired`, `unregistered`, `rate_limited`, `apns_error` and
  `panic`.
- A handler that panics counts `panic`, and net/http drops its connection.
  net/http's own error messages name the client's address, so the relay
  drops them.
- Requests to the relay carry tokens and proofs only in their bodies (C538).
  The relay sends the device token in the outbound APNs request path.
- It listens on `PORT` (default 8080) behind the host's TLS.

## 6. Gate process: APNs devices

`SCRO_GATE_PUSH_RELAY_URL` names the relay (see [deployment](native-app.md#54-using-a-push-relay)).
The default is `https://push.scro.dev`, where the stock iOS app registers.
An override must accept the relay tokens the app gets from its issuer. A
relay with a different token key needs an app build configured to register
there. Set the URL to `off` to refuse APNs device registration and stop
sends to the relay. The gate logs each missed notice when the relay fails
to answer.

- `POST /api/push/apns`, under a session, with `Origin` the UI origin as
  every JSON route (`readJson`):
  `{"relay_token":"…","relay_expires_at":<Unix seconds>,"device_key":"<base64url of the 65-byte uncompressed P-256 public key>"}`.
  The gate checks that the public device key is a point on the curve and
  that the opaque relay token has 100 to 1,024 base64url characters. It
  returns `400` if `relay_expires_at` is now or earlier, and `503` if the
  relay is off.
  The device id is `sha256Base64Url(device_key)`. The live owning session
  can replace its relay token and keeps its mutes. The gate returns `409`
  when a different session presents the registered device key, even when
  the same passkey signed it in. The original registration remains intact.
  An explicit fresh pairing uses a new device key and starts with no mutes
  (C-apns-device-registration). Success returns
  `{"id":"…","muted":[<notice kind>…]}`. The gate shows the id and keeps
  the public device key out of lists and logs.
- `POST /api/push/apns/muted` `{"device_key":"…","muted":[<notice kind>…]}`
  sets the owning session's mutes and returns `404` for another session.
- `POST /api/push/apns/unregister` `{"device_key":"…"}` removes the device
  for its owning session only.
- `POST /api/push/devices/stop` on the Passkeys page retires a device only
  for its current owning session. The gate records `push.stop` after the
  deletion commits.
- Once `relay_expires_at` passes, the gate skips the send and counts `expired`.
- An APNs device has the Web Push subscription's lifetimes, mutes and
  security notices (C272, C289): the same `listFor(kind)`, `everyDevice`,
  idle expiry and passkey-gone rules.
