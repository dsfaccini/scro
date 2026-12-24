# Native app

Status: Partly built. The proxy process and vault page parts of app pairing
and unlock (§3.4, §3.5, §7.1) are built (C529). The owner decided on 2026-11-27 that a native
phone app is planned, iOS first, Android later. §13 holds the owner's
decisions since and the questions still open.

The phone stays the approver device. Today it approves through the web: the
gate app, a home-screen web app with Web Push (`gate/apps/web/`,
`public/sw.js`), and the vault page, where every passkey tap runs (C3). This
doc lays out what a native app adds, how it signs, what it shows and checks,
how it gets notices, and how it is distributed. It takes up the "later option" of
`gate/docs/design/scro.md` §8 and backlog item 8 (C131). Terms are in
`GLOSSARY.md`; §12 defines the app's own.

Labels: **sourced** means read on the vendor's page on 2026-11-27, or on
2026-12-09 for §5.3's proof and logs.
**Apple staff** means an answer with Apple's staff badge on Apple's developer
forums: Apple speaking, but not documentation. **Third party** names who
published it. **Inference** and **estimate** mean reasoning done here.
**Unverified** means nobody confirmed it. Every agent-day figure is an
estimate.

## Summary

- **The app signs with its own passkey.** An **app passkey** is a Secure
  Enclave key the app holds. The app writes WebAuthn registrations and
  assertions for the vault origin itself, behind Face ID or Touch ID on every
  tap. The proxy process and the gate process verify them as they verify any
  passkey, with no change. It works without a domain built into the app (§3).
- **No page can make it sign.** A platform passkey also signs on the vault
  page. An app passkey signs only
  inside the app, so a tap there signs only what the app computed and showed
  (§4.1).
- **Unlock works without PRF.** The vault page seals the vault key to the app
  passkey's unwrap key, a second Secure Enclave key, at app pairing. The
  app opens it at each unlock (§3.4).
- **The first version:** pairing, notifications, the waiting list,
  approve and deny, unlock, extend and lock, cancelling a pending security
  change. Everything else stays on the gate app and the vault page (§2).
- **Push goes through a push relay.** An APNs key sends only for its own
  team's apps (sourced), so no self-hosted gate process can hold it. The
  app's publisher runs a relay that forwards each notice, end-to-end
  encrypted to the phone. Web Push and ntfy stay (§5).
- **Recovery is unchanged.** An app passkey is this device only and
  biometrics only, so a thief who watched the passcode cannot tap with it.
  A lost phone is a lost passkey, removed under the security delay as any
  other (§6).
- **Small server changes.** The proxy process takes app pairing in
  production and a second form of wrapped vault key. The gate process gains
  APNs devices. The seam does not change (§7).

## 1. Why an app

What the web cannot do, from the sibling docs:

1. **A page cannot check the server that served it.** The vault page's
   JavaScript gets the PRF output and picks the challenge
   (`gate/docs/design/scro.md` §8).
2. **scro cannot tell a passcode from Face ID** (`recovery.md` §2, G10). A
   thief who watched the passcode taps the phone's passkey.
3. **Web Push on iOS is limited:** no replacing a notice in place, a
   `close()` that waits about 30 s, no silent push (C193 (3)).

What an app changes:

- **Its code is fixed at build time.** The vault server serves the browser page,
  while the installed app renders and computes the challenge itself.
- **It can hold a key no page can use,** and require biometrics for it (§3).
- **It gets APNs:** silent pushes, badges set by the server, notices
  replaced and removed by id (C193 (4)).

What it does not change: the phone stays the approver device, not the
per-request party. Every tap still needs
the person.

## 2. The first version

### 2.1 What it does

| Flow | In the app | How |
|---|---|---|
| Pair with a vault | Yes | App pairing, one tap on the vault page (§3.5) |
| Sign in to the gate process | Yes, inside the app | The `ui.session` ceremony through the relay (`proxy/docs/vault-relay.md` §3), as the vault page runs it |
| Notifications | Yes | APNs through the push relay (§5) |
| The waiting list | Yes | `GET /api/waiting` with the app's session |
| Approve once, or with the offered grant | Yes | The approval ceremony through the relay, rendered and checked by the app (§4.1) |
| Deny, and deny for 1 h | Yes | `POST /api/approvals/deny` with the session. Deny opens its own screen, where the sentence picks this time or the next hour, and Cancel stands where Deny stood (C-sentence-approval-form) |
| Unlock, extend, lock | Yes | `vault.unlock`, `vault.extend`, `vault.lock` on the admin API |
| Cancel a pending security change | Yes | `security.cancel`, from its security notice |

The app follows the root `AGENTS.md` rules "Text on screen" and "Moving
between views": the fewest words, explanations behind a hint, the last
content at once, refreshed in place.

### 2.2 What stays on the web

Setup, storing and editing credentials, the import and the intake, credential
offers and requests, mint and every token change, the policy page, "Stop
asking", proposals, History, the passkeys page, block lifts, frozen
branch lifts, the recovery passkey, lockdown and its lift.

- Each of these taps a passkey on the vault page, so the person keeps one
  passkey there besides the app passkey: their platform passkey or a security
  key.
- A notice or row for any of them opens the gate app or the vault page in the
  browser.
- **Next version:** the policy version and frozen-branch lift
  ceremonies. They use the same render model as an approval
  (`vault-relay.md` §5), so the renderer of §4.1 carries them. A block's
  lift left this list: it became the vault page's own `block.lift`, with no
  render model (C-machine-block).
- **Later:** the vault page drafts a change and the app signs it, so a person
  can sign everything with the app passkey.

### 2.3 Roles stay apart

- **The gate app** lists, drafts and decides what needs no tap. It never calls
  WebAuthn (C3).
- **The vault page** runs every tap of a passkey that lives in a browser or a
  security key.
- **The native app** runs every tap of its app passkey. It reaches the gate
  process only through the relay and the UI origin's API, as the vault page
  and the gate app do. It is a client of both origins, not a page on either.

## 3. How the app signs

### 3.1 The constraint

- **The RP ID is the vault host, exactly** (proxy D41). Each deployment has
  its own vault host (see the [deployment guide](../../gate/docs/deploy/README.md)).
- **A native app can use a platform passkey only for its associated
  domains.** "You need to have an associated domain with the
  `webcredentials` service type when making a registration or assertion
  request; otherwise, the request returns an error" ([passkeys][ap-passkeys],
  sourced).
- **That list is signed into the app.** Entitlements are "embedded in the code
  signature of its binary executable" ([entitlements][ap-ent], sourced). "These
  are baked into your app when you build it. There's no way to provide
  equivalent information at runtime" ([forum 816939][ap-f816939], Apple staff).
- **The domain must be public.** Since iOS 14 devices fetch
  `apple-app-site-association` through "an Apple-managed content delivery
  network" ([associated domains][ap-ad], sourced); "The AASA has to be
  accessible from the public Internet" ([forum 816939][ap-f816939], Apple
  staff). A vault host on a tailnet fails.
- **Exceptions do not reach a personal phone.** An MDM server can add domains
  to a managed app ([MDM attributes][ap-mdm], sourced). Alternate modes are
  for development only ([configuring][ap-adcfg], sourced).

### 3.2 Options weighed

| | Option | Every self-hosted vault | Shows exactly what it signs | Verdict |
|---|---|---|---|---|
| A | **Platform passkey for associated domains.** Requires the app to declare associated domains ([associated domains][ap-ad], sourced) | No. Owners choose their own vault host names | The app can show what it signs, but the platform passkey can also sign on the vault page | Rejected |
| B | **One scro-run parent domain for every vault**, self-hosters included | Yes, by moving every vault under it | As A | Rejected: whoever runs the parent's DNS can get certificates for every vault host; every passkey registers again |
| C | **The app drives the vault page** in `SFSafariViewController` or `ASWebAuthenticationSession`, which take passkeys for any RP ([forum 723273][ap-f723273], Apple staff) | Yes | No: the server's page picks the challenge, and the app cannot pin that session's TLS (inference) | Rejected as the signer. Kept for the flows of §2.2: links open the browser |
| D | **The app as a passkey provider** for Safari (iOS 17 and later) | Yes | No: the extension gets only `clientDataHash` ([request][ap-cdh], sourced); iOS 18 and 26 add no client data ([parameters][ap-params], sourced) | Rejected |
| E | **The browser entitlement** | Yes | — | Rejected: "Only add this entitlement if your app can act as a user's web browser" ([entitlement][ap-browser], sourced); on iOS it is the default-browser entitlement, which needs a URL field or search ([default browser][ap-defbrowser], sourced) |
| F | **App passkey** (recommended): Secure Enclave keys; the app writes WebAuthn-format responses for the vault origin itself | Yes, any host, on a tailnet too | Yes: only the app can use the key | **Recommended** |
| G | F with a new signature format, a bare ECDSA over the challenge | Yes | Yes | Rejected: same security as F, but every verifier and `audit verify` change |

### 3.3 The app passkey

**Keys.** Per vault, the app makes two keys in the Secure Enclave, which
"Works only with NIST P-256 elliptic curve keys" ([Secure Enclave][ap-se],
sourced):

- the **signing key**, `SecureEnclave.P256.Signing.PrivateKey`
  ([CryptoKit][ap-ckpriv], sourced): `alg` `-7`, its SPKI the passkey's
  `public_key`;
- the **unwrap key**, `SecureEnclave.P256.KeyAgreement.PrivateKey`, which
  conforms to `HPKEDiffieHellmanPrivateKey` ([CryptoKit][ap-ckka], sourced),
  for unlock (§3.4).

Both take the access control `.privateKeyUsage` and `.biometryCurrentSet`:

- `.biometryCurrentSet`: "The item is invalidated if fingers are added or
  removed for Touch ID, or if the user re-enrolls for Face ID"
  ([flag][ap-bcs], sourced). No passcode fallback, unlike `.userPresence`,
  which takes "either biometry or passcode" ([flag][ap-up], sourced).
- One `LAContext` serves both keys, so a tap is one Face ID (inference from
  the `authenticationContext` initializers, sourced on the same pages).
- The key never leaves the device: "you can access the associated keychain
  item only on the device that created it" ([Secure Enclave][ap-se],
  sourced).

**What the app writes.** The format the proxy process reads today
(`proxy/docs/formats.md`, "Passkey responses";
`proxy/internal/webauthn/verify.go`):

- `client_data_json`: `{"type":"webauthn.get","challenge":"<challenge>","origin":"https://<vault host>","crossOrigin":false}`,
  and `webauthn.create` at pairing.
- `authenticator_data`: SHA-256 of the vault host, then flags UP and UV set,
  BE and BS clear, then sign count 0. At pairing also AT, the app's AAGUID, a
  16-byte random credential id and its COSE key.
- `signature`: the signing key's ECDSA over the authenticator data and the
  SHA-256 of the client data, DER encoded, which `verifySignature` reads with
  `ecdsa.VerifyASN1`.
- Sign count 0 always. Both processes accept 0 after 0
  (`VerifyAssertion`; `SignCounts.advance` in
  `gate/apps/web/src/server/assertion.ts`).

**Who verifies it, unchanged:** `VerifyCreation` and `VerifyAssertion` in the
proxy process, `verifyAssertion` in the gate process, `POST
/v1/verify-assertion`, and `audit verify`.

**The origin the app writes.** In a browser the origin in the client data
stops a phishing page. The app writes the vault origin itself and sends to
no other host than the one it paired with, so no page and no other host gets
an assertion from it (inference).

**Kind.** `unlocks` (§3.4). It cannot sync: its record holds
`backup_eligible: false` (C280).

**The invariants of `gate/AGENTS.md`.**

- "Every state change that widens access needs a passkey signature" holds: an
  app passkey is a passkey on the proxy process's one list.
- "Every passkey tap runs on the vault page and reaches the gate process
  through the relay (C3)" changes to "on the vault page or in the native app".
  Its reason holds: no code on the vault's RP ID but the vault page gets an
  assertion or a PRF output, and no page can use an app passkey (Q4).
- The software passkey stays in tests. An app passkey is not one: its key
  lives in the Secure Enclave, never in a file.

### 3.4 Unlock without PRF

Today a passkey that unlocks holds a PRF salt; its PRF output gives the KEK,
which wraps the vault key (`formats.md`, "Vault crypto"). The Secure Enclave
has no PRF, so an app passkey's wrapped vault key is sealed to its unwrap key
instead:

| Value | Construction |
|---|---|
| unwrap key | The app passkey's P-256 key-agreement public key, 65 bytes uncompressed, in place of `prf_salt` |
| sealed vault key | RFC 9180 base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, as the P-256 seal key uses (`formats.md`, "Seal key"), to the unwrap key; `info` `"scro/v1/app-vault-key" ‖ 0x0A ‖ credential id`. In place of `wrapped_vault_key` |

- The vault page seals it at app pairing. It holds the vault key then, as for
  every `passkey.add`.
- At unlock the app reads `GET /v1/wrapped-vault-keys`, opens its sealed
  vault key with the unwrap key under the same Face ID as the signature, and
  sends `vault.unlock` with `assertion` and `vault_key`, as the vault page
  does. CryptoKit's `HPKE` needs iOS 17 ([HPKE][ap-hpke], sourced), so the
  app needs iOS 17 or later.
- The proxy process stores and serves the sealed vault key, and never opens
  it. The vault check tells it a right vault key from a wrong one, as today.
- The vault page leaves app passkeys out of its own unlock, since no browser
  can use them.

### 3.5 App pairing

How an app passkey gets on the list (`formats.md`, "Passkey offers").

1. The person opens the vault page's Passkeys section in the browser and taps
   "Add the scro app". On the phone, a link `scro://pair?vault=<vault
   origin>` opens the app; on a laptop, a QR code of it. A custom URL scheme
   needs no associated domain. It carries no secret: an attacker's link only
   pairs the app with the attacker's vault, whose keys open nothing else.
2. The app reads `GET /v1/status` without cookies and looks for
   `passkey_offer_status_v1` at the paired vault origin.
3. The app makes its two keys and opens an offer with its name, registration,
   unwrap key and status key commitment. It stores the attempt before signing
   possession over the scoped challenge and shows the base challenge's code.
4. The vault page lists the offer and its code. The person compares the two
   codes and taps with a passkey that unlocks: `passkey.add` naming the
   offer, kind `unlocks`, with the sealed vault key.
5. It is a security change (C289): it applies at once when the signer is the
   only passkey that unlocks, else it waits the 24-h security delay and its
   signer's finish tap, with notices (`recovery.md` §6.2). The app polls its
   exact offer with the status key and shows the countdown. A transient
   missing status keeps the attempt available for recovery.
6. The app signs in to the gate process with one tap and registers for
   notices (§5).

The proxy opens one offer at a time for 10 minutes while the vault is
unlocked. A caller that reaches the vault listener can occupy that slot.

### 3.6 What the proxy process cannot tell, and App Attest

- **The proxy process cannot tell an app passkey from another
  authenticator.** It verifies no attestation (`formats.md`, "Passkey
  responses"). BE clear is the app's own claim, as it is any authenticator's
  (`recovery.md` §6.3). The app's AAGUID names it, as a hint only (§6.1 there).
- **App Attest could make it a checked claim.** It certifies "that the key
  belongs to a valid instance of your app" ([App Attest][ap-aa], sourced),
  with the Team ID and bundle ID in its RP ID and a validation category for
  App Store builds ([validating][ap-aaval], sourced). A server verifies it
  against "Apple's App Attest root certificate" with no call to Apple;
  making the attestation needs Apple online once
  ([attestKey][ap-aakey], sourced). An App Attest key takes no access control
  ([generateKey][ap-aagen], sourced), so the app would attest a hash of its
  two public keys as the client data (inference).
- **What it would buy:** "this device only" and "the scro app" as facts the
  proxy process checked, so it could refuse the recovery role for an app
  passkey, which must not live on the phone (`recovery.md` §6.3).
- **Its cost:** CBOR and an Apple root in the proxy process, which parses no
  CBOR today (`proxy/internal/webauthn`). Later, not the first version (Q6).

## 4. What the app shows and what it checks

### 4.1 Exactly what a tap signs

The app does what the vault page does before a tap, in its own code:

- **Gate ceremonies.** It calls `approval.begin` through the relay, validates
  the render model by `vault-relay.md` §5, reads `GET
  /v1/requests/{request_id}` and runs §3's record checks, then renders the
  first `view` section, "Everything the passkey signs", "Also signed" and
  "From the gate, not signed" as §5.5 orders them. It builds the grant and
  computes the approval's challenge (gate D50,
  `gate/packages/core/src/intent.ts` `challengeMessage`). A failed check refuses the tap.
- **Vault changes.** It builds the canonical change itself (RFC 8785), takes
  the nonce from `POST /v1/challenges`, computes the challenge
  (`formats.md`, "Actions and challenges") and refuses when it differs from
  the one served.
- **Shared vectors.** Swift ports pass `proxy/docs/testdata/vectors.json`,
  `render-model.json` and the intent vectors, as the vault page's tests do.
  `formats.md` gains the app as a third side.

So the app signs only bytes it computed from what it showed. What it cannot
fix, as the vault page cannot: the gate's labels and looked-up facts, which it
shows as the gate's, and the gate's bare `allow`.

### 4.3 Trusting the vault host

The app validates the vault host's certificate using the device trust store.
The person who controls the scro VM is its [custodian](../../proxy/PRODUCT.md#custodian)
and can read credentials while the vault is unlocked.

### 4.4 Who the person trusts instead

- **The app publisher controls the app release.** The vault server can
  change its browser page independently of the installed app.
- **Not checkable byte for byte.** The App Store re-signs and encrypts what it
  ships. Apple reviews each release.

## 5. Notifications

### 5.1 Today

The gate process sends each notice to every Web Push subscription, with VAPID
keys of its own, and to the ntfy topic when set (D112;
`gate/apps/web/src/server/notify/notifier.ts`, `vapid.ts`,
`push-subscriptions.ts`), and to each APNs device through the push relay
(§5.2). The text names an action and a target only, and a
notice only opens a page: nothing is approved from the notice itself (spar
3.1). Web Push needs no Apple Developer Program ([web push][ap-webpush],
sourced): the gate process holds its own keys.

### 5.2 APNs and the push relay

- **An APNs key belongs to one team.** "Use team-scoped keys to generate
  authentication tokens for sending notifications to any topic in a team"
  ([token connection][ap-apnstok], sourced). The token "authorizes you to send
  notifications for the specified topic", the bundle ID ([requests][ap-apnsreq],
  sourced).
- **So no self-hosted gate process can hold it.** A key handed out lets
  every holder push to every user of the app whose device token it learns
  (inference).
- **The publisher runs a push relay.** Bitwarden does the same: a
  self-hosted server "is configured to communicate with Bitwarden's push
  relay service" ([Bitwarden][bw-relay], sourced). ntfy forwards a message id
  only, and the iOS app "fetches the actual message from your server"
  ([ntfy][ntfy-ios], sourced).

The app, gate process and relay use the [push relay protocol](push-relay.md).

1. The app registers its APNs device token with the relay and gets a
   **relay token**: the device token sealed under the relay's key. The relay
   keeps no table (inference; as the proxy process's stateless nonce, D77).
2. The app makes a device key, a P-256 key in the keychain shared with its
   notification service extension, this device only. Not in the Secure
   Enclave behind Face ID: the extension cannot prompt.
3. Through its session, the app registers the relay token and the device
   key's public half with the gate process, and sets its mutes there: an
   **APNs device** beside the Web Push subscriptions, with the same
   lifetimes and mutes (C272).
4. For each notice the gate process seals title, body, link, waiting ids and
   badge to the device key (HPKE) and posts the ciphertext and the relay token
   to the relay.
5. The relay sends the generic original alert ("Open scro") at interruption
   level `active` with `mutable-content` 1 and `apns-priority` 10. The
   notification service extension opens the sealed notice, shows the text and
   sets the badge. It "has only about 30 seconds" ([modifying][ap-nsemod],
   sourced). The payload is "limited to a maximum size of 4 KB"
   ([requests][ap-apnsreq], sourced), as Web Push's (C193).

- **Current iOS 1.0 alerts use `active`; Time Sensitive is kept outside iOS 1.0.**
  The gate process always sends `level` `active` for every notice
  (`push-relay.md` §4). The push relay still accepts `time-sensitive` alongside
  `active` on `/v1/send` for older-gate wire compatibility and always emits the
  generic original APNs alert at `active`, and the current app shows original,
  verified and fallback alerts at `active`. iOS `time-sensitive` "can break
  through system controls such as Notification Summary and Focus"
  ([time-sensitive][ap-ts], sourced) and needs a capability, no approval
  ([WWDC21][ap-wwdc21], sourced); any future change to the extension's
  interruption level belongs to the app's presentation design. Critical alerts
  need an approved entitlement ([critical][ap-crit], sourced); not asked for.
- **Removing stale notices.** The planned silent background update for a
  decision elsewhere removes the notice and sets the badge (C193 (4)). The relay
  provides `POST /v1/send-background` (`push-relay.md` §4), which emits only
  `aps.content-available: 1` and the opaque frame at `apns-priority: 5` and
  shares the per-device send limit with `/v1/send`. A silent background update
  cannot be modified by the extension ([extension][ap-nse], sourced), so the app
  itself handles it. iOS limits background pushes ([background
  updates][ap-bg], unverified), so a stale notice can stay until the app
  opens.
- **A failed open** shows the generic "Open scro" alert at `active`, and
  nothing else.

### 5.3 What the relay learns

| The relay sees | It never sees |
|---|---|
| The device token, each notice's time, ciphertext size, route (`/v1/send` or `/v1/send-background`), `level` (alert sends only), the sender's address, and the proof at registration | The text, the vault host, an approval id, a machine name |

A relay token authorizes delivery to one device. HPKE Base encrypts to that
device and supplies no sender authentication. The paired vault supplies the
authoritative approval and passkey ceremony. See the
[sealed notice protocol](push-relay.md#3-sealed-notice-gate-process-to-app).
The relay limits each device's rate. When APNs reports the device token gone,
the relay answers `410` `unregistered`. The gate process drops the device if
it still holds the relay token used in that send.

**Who can renew an APNs device.** The live session that registered the device
renews its relay token and keeps its mutes. Another session gets `409` even
if the same passkey signed it in. An explicit fresh pairing starts with a
new device key and no mutes. Signed registration migration and recovery are
tracked in issue #85. See the [device registration protocol](push-relay.md#6-gate-process-apns-devices).

**Who may use the relay, with no table** (C538):

- **The app proves its subscription at registration.** It sends the
  transaction's [`jwsRepresentation`][ap-jws] with its APNs device token.
  The relay checks the certificate chain offline at the Apple-signed
  [`signedDate`][ap-signed], when the signing certificate must be valid
  (C-storekit-chain-time). It also checks the signature, bundle ID, product,
  environment, subscription type, that [`expiresDate`][ap-exp] is still in
  the future, and that there is no [`revocationDate`][ap-rev]. The same
  proof can register any number of devices, each with its own relay token.
- **The relay token carries the answer.** The relay seals the device token,
  the proof's kind and an expiry into the relay token. It expires at the
  earlier of the proof's expiry and 30 days after registration. Each send
  checks the expiry. Past it the relay answers `403` `expired`, and the gate
  process keeps the device.
- **The app registers again at launch and when it comes to the front a day
  or more after its last registration.** Apple says to request the device
  token from APNs because it can change after a restore, a new device or a
  reinstall ([registering][ap-reg]). Each registration sends the latest
  proof, so a renewal reaches the relay token at the next registration.
- **A refund can take up to 30 days to end push in the app.** An already
  issued relay token stays valid until it expires. The relay checks proofs
  offline, so replaying a proof signed before the refund can obtain fresh
  relay tokens until that proof's `expiresDate`. Every token issued from that
  proof expires by that date.

**What the relay and its host keep** (C538, C-push-relay-hosting):

- **The relay's own logs** hold counts by outcome (sent, unregistered,
  expired, rate-limited, APNs error) and APNs errors without the token. Never
  a device token, a relay token, a proof, a sender's address or a
  ciphertext. Its rate limits live in each instance's memory only.
- **Requests to the relay carry tokens and proofs only in the body.** The
  relay sends the device token in the outbound APNs request path.
- **The host excludes the relay's request logs.** Gate processes keep the
  same relay URL when the front end changes.
- **Registration limits use a trusted client address.** For Cloud Run behind
  an external Application Load Balancer, follow the
  [ingress and address header setup](../../push-relay/README.md#cloud-run-behind-an-external-application-load-balancer)
  before trusting the load balancer's address header.
- **The publisher keeps neither the token nor the proof.** Apple: "Collect"
  is "transmitting data off the device in a way that allows you … to access
  it for a period longer than what is necessary to service the transmitted
  request in real time" ([privacy details][ap-privacy], sourced). A relay
  that stores neither the token nor the proof beyond the request collects
  neither (inference; the App Privacy answers rest on it).

<a id="54-self-hosted-and-hosted"></a>

### 5.4 Using a push relay

- **Self-hosted:** the gate process needs outbound HTTPS to the relay, on a
  tailnet too. It sends to the relay only for devices that paired the app; an
  install without the app sends nothing there. `SCRO_GATE_PUSH_RELAY_URL`
  names it. Leave it unset to use the publisher's relay at
  `https://push.scro.dev`, or set it to `off` to disable APNs registration
  and sends. An override must accept tokens from the app's issuer. The
  stock iOS app registers at `https://push.scro.dev`. A relay with a different
  token key needs an app build configured to register there.
- **Web Push and ntfy stay** for the gate app and for anyone who will not
  use the relay. The relay's source is public, so a self-hoster may build the
  app under their own team with their own key (inference).
- **Security notices** go to APNs devices as to every device
  (`recovery.md` §6.5). The phone thief holds them too, so "keep one channel
  off the phone" stands.

## 6. Recovery and lost phones

- **This device only.** An app passkey cannot sync, and a restore to a new
  phone does not bring it back: "Items with this attribute do not migrate to
  a new device" ([keychain][ap-tdo], sourced). A new phone, a restore or a
  reinstall means a new pairing. A Secure Enclave key in the keychain may
  outlive an app delete, which Apple calls "an implementation detail"
  ([forum 36442][ap-f36442], Apple staff); the app treats a key it cannot
  match to a vault's list as gone.
- **Biometrics only closes G10 for taps in the app.** A thief who watched the
  passcode cannot use `.biometryCurrentSet`; enrolling their own face voids
  the key (§3.3). G10 stays open for every passkey in a browser.
- **A lost phone** (`recovery.md` §8, scenarios 1 to 3):
  - another passkey removes the app passkey; a remove of another passkey is
    a security change and waits 24 h, unless a recovery passkey signs it
    (§6.2, §6.3 there);
  - meanwhile the thief cannot tap with the app passkey, and the person may
    lock or lock down at once (§6.4 there);
  - its APNs device gets security notices for the delay, then ends, as for
    any removed passkey's devices (§6.5 there).
- **Not a recovery passkey.** The recovery passkey must be away from the
  phone (§6.3 there). The app never offers that role. The proxy process
  cannot refuse it until App Attest (§3.6).
- **The backup prompt** (C155) counts an app passkey as one that cannot sync.
  It lives on the phone, so it does not stand in for a security key kept off
  the phone.
- **Lockdown.** The app shows it, cannot unlock unless a recovery passkey
  lifts it, and may cancel pending changes, as any passkey may (§6.4 there).
  The lockdown ends the app's session; the app signs in again with a tap.

## 7. What changes, by file

### 7.1 Proxy process

| What | Where | Change |
|---|---|---|
| Sealed vault key | `proxy/docs/formats.md`, "Vault crypto" and "Record MAC"; `docs/testdata/vectors.json` | §3.4's form beside the PRF one. The passkey record holds `unwrap_key` in place of `prf_salt`; the record MAC's canonical record names it |
| App pairing | `formats.md`, "Passkey offers"; `proxy/internal/webauthn/offer.go`; the offer routes and `passkey.add` in `proxy/internal/admin` | Offers from the app in production, of kind `unlocks`, with the unwrap key in the offer challenge. `SCRO_PROXY_PASSKEY_OFFERS` keeps gating the testkit's offers only |
| Unlock | `proxy/internal/admin` `vault.unlock`; `GET /v1/wrapped-vault-keys` (`proxy/docs/ARCHITECTURE.md`, "Admin API") | Serves `unwrap_key` and the sealed vault key for an app passkey. Unlock is unchanged: it checks the vault key against the vault check |
| Vault page | `proxy/internal/admin/assets/` | "Add the scro app", the offer's code, sealing the vault key; app passkeys out of its own unlock; "scro app" as an AAGUID hint |
| Verifier | `proxy/internal/webauthn/verify.go` | None |

### 7.2 Gate process

| What | Where | Change |
|---|---|---|
| APNs devices | `gate/apps/web/src/server/notify/push-subscriptions.ts`, `db/migrations/0041_apns_devices.ts` | A second device kind in `push_subscriptions`: relay token, relay expiry, device key, mutes, and the lifetimes push subscriptions have (C272) |
| Sending | `notify/notifier.ts`, `notify/push-relay.ts`, `notify/hpke.ts` | Seals each notice to the device key and posts it to `SCRO_GATE_PUSH_RELAY_URL`; drops a device on `410` `unregistered` while it holds the relay token that failed |
| Registration | `notify/handlers.ts` | `POST /api/push/apns`, `/api/push/apns/muted` and `/api/push/apns/unregister`, with a session, as `/api/push/subscribe`, `/api/push/muted` and `/api/push/unsubscribe` do for a Web Push one; the passkeys page lists an APNs device as "scro app" |
| Lapse and security notices | `notify/lapse-notices.ts`; `Sessions.keepPasskeys` in `sessions.ts` | Cover APNs devices: they share the table, so `sessions.ts` needs no change |
| Verifier, relay, waiting list, deny, sign-in | `assertion.ts`, `vault/`, `waiting.ts`, `approvals/`, `signin.ts` | None. The app sends `Origin` equal to the UI origin, which `readJson` in `http.ts` requires; a client outside a browser sets that header itself (inference) |
| Config | `gate/apps/web/src/server/config.ts`; `gate/docs/deploy/` | `SCRO_GATE_PUSH_RELAY_URL`; the deploy docs name the relay's outbound HTTPS |

### 7.3 Seam

`proxy/docs/seam.md`: none. The passkey read (§4) lists app passkeys as any
other, kind `unlocks`, `backup_eligible` `false`. The relay (§5) carries the
app's ceremonies by the same names; the app calls it on the vault
listener, never the gate's `/v1/vault/*`.

### 7.4 New

- **The app's code** is private. It uses Swift, SwiftUI and CryptoKit, with
  no third-party dependency (C470).
- **The push relay**, a small stateless Go service, in the public repo since
  self-hosters depend on it.
- **Root `AGENTS.md`:** "Text on screen" and "Moving between views" name the
  native app.
- **`gate/AGENTS.md`:** the invariant that every passkey tap runs on the
  vault page or in the native app (C3, in Q4's words).
- **Docs:** a user page with the app link and its benefits (C470).

## 8. Distribution

### 8.1 Apple

- **A paid yearly membership** ([what's included][ap-incl], sourced).
  "If you're an
  individual or sole proprietor/single-person business, your personal legal
  name will be listed as the seller on the App Store"; to become an
  organization, "please contact us" ([enrollment][ap-enroll], sourced
  2026-12-01).
- **Xcode Cloud: 25 compute hours a month included.** "You'll get 25 compute
  hours per month for free"; "unused compute hours don't roll over"; it needs
  Xcode 15.0 or later and the membership ([get started][ap-xcc], sourced).
  Included since January 2024 ([news][ap-xccnews], sourced).
- **A compute hour** is task time: "running 5 tests of 12 minutes each equals
  one compute hour" ([get started][ap-xcc], sourced).
- **Paid tiers** add compute hours a month; only the Account Holder
  subscribes (same page, sourced).
- **Fit:** one build with tests of a small app takes about 10 to 15 minutes
  (estimate), so 25 hours is about 100 runs a month.
- **Against GitHub Actions:** macOS minutes are billed beyond a small
  included pool ([runner pricing][gh-price], [billing][gh-bill], sourced).
  Xcode Cloud wins for the iOS build.

### 8.2 TestFlight

- Up to 100 internal testers and 10,000 external ([TestFlight][ap-tf],
  sourced).
- "Your build becomes unavailable for testers after 90 days"; the first build
  for external testers goes to review, later ones "may not require a full
  review" ([overview][ap-tfover], sourced).
- Free ([glossary][ap-tfgloss], sourced); that it needs the paid membership is
  from a search summary only (unverified).

### 8.3 App Review

| Rule | What it asks | For scro |
|---|---|---|
| 2.1(a) | "include demo account info (and turn on your back-end service!) if your app includes a login" ([guidelines][ap-guide], sourced; updated 2026-10-16) | A demo vault the publisher runs, with a canned agent that asks, named in the review notes (the review demo, below). The demo account "must not expire" ([review information][ap-revinfo], sourced) |
| 4.2 | "features, content, and UI that elevate it beyond a repackaged website" (same page) | Native signing, the attestation check and APNs are the app's own |
| 4.2.3(i) | "work on its own without requiring installation of another app" (same page) | It needs a server, not another app |
| 5.1.1(v) | "If your app supports account creation, you must also offer account deletion within the app" (same page) | The app creates no account |
| Export | OS encryption such as `URLSession` "is exempt" ([export][ap-export], sourced); `ITSAppUsesNonExemptEncryption` `NO` ([key][ap-itsenc], sourced) | CryptoKit is the OS's (inference), so `NO` |

**The review demo** uses the native app with a dedicated demo vault
(`review-demo-vm.md`). The review notes give the vault host and these steps:

1. Open the app, type the demo vault's host, tap Continue. The app offers
   its passkey; the demo vault accepts it and seals the vault key to it.
2. Sign in with the app passkey. Open the canned agent's ask, read the
   request, and approve with Face ID or deny it.

Without a switch, step 1 needs the vault's owner to accept the offer on the
vault page (§3.5), and a second app passkey waits C289's 24 h. So the demo
vault runs two switches of the proxy process, which only its `scrodemo`
build has (C-review-demo-passkeys):

- **The build tag `scrodemo`.** The demo code is in files tagged
  `//go:build scrodemo`, `reviewdemo_on.go` in `proxy/internal/server`,
  `admin`, `audit` and `vault`. Every other build compiles the
  `reviewdemo_off.go` stubs of `server`, `admin` and `audit` in their place,
  and none of `vault`'s: that build's `serve` refuses each `SCRO_PROXY_DEMO_`
  variable by name ("this build of scro-proxy has no demo switches"), and
  its `audit verify` refuses a demo vault's log. `make build` and the
  Dockerfile build with an empty `-tags=`, so a `GOFLAGS` tag cannot reach
  them; the CLI release builds no proxy.
- **`SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS=on`**: once an app's offer, one with
  an unwrap key, proves possession while the vault is unlocked, the proxy
  process adds its passkey in that request, with no security delay
  (`acceptForReviewDemo` in `proxy/internal/admin/reviewdemo_on.go`). It
  seals the vault key to the unwrap key in the format the vault page writes
  ("Vault crypto" in `proxy/docs/formats.md`), and keeps the normal add's
  invariants with the normal add's code: every record MAC and the state MAC
  checked, the new record MAC sealed, the audit record appended before the
  commit, the offer closed as added, so the vault page and the gate's
  notices drop it, and the passkey read updated. The testkit's offer,
  which approves only, still waits for the vault page.
- **What a passkey that joined through the switch signs.** Only
  `vault.unlock` and `vault.read` on the vault (`checkReviewDemoSigner`),
  and of the gate ceremonies the vault page relays only the finish of a
  sign-in, an approval or a group of approvals. The relay refuses policy
  and unfreeze finishes without a verified publisher passkey
  (`checkReviewDemoRelay`). The passkey read lists demo-joined passkeys as
  `approves only`, so the gate also checks that authority when it verifies
  the assertion (`proxy/docs/seam.md` §4). Such a passkey cannot lock the
  vault, change a token, a credential or the proxy CA, start or cancel a
  passkey change, or lift a machine block. The publisher's passkey can
  remove the app passkey after the security delay. The passkey record and
  the vault state record the enrollment. At startup the demo build verifies
  the audit log and compares its unlocking passkeys with the saved records.
- **How often it adds, and what it removes.** At most one add a minute and
  10 an hour, counted in memory. It keeps the 20 passkeys that joined
  through it last and removes older ones of those only, never a passkey
  that joined less than an hour ago by its `created_at`, which no MAC
  covers; whoever can write `state.json` holds the VM already. An add that
  must wait answers 429 with the time to offer again, and its offer stays
  possessed, on the vault page, until it closes.
- **The audit record `review_demo.passkey_add`** is the app passkey's own,
  as a `vault.setup` record is the first passkey's: the offer id as its
  nonce and the offer's possession as its assertion. Its action is the
  `passkey.add` the vault page would sign for the offer, plus `removes`.
  Scoped offers also record `status_key_sha256` so verification can rebuild
  the signed challenge. Admission and the scoped receipt commit together.
  The `scrodemo` build's `audit verify` checks that possession, a 65-byte
  unwrap key and a 113-byte wrapped vault key, and that each passkey
  `removes` names is trusted and joined through such a record. No earlier
  passkey signs the record, so whoever can write the log can append one: on
  the demo vault the log proves less than a release vault's.
- **`SCRO_PROXY_DEMO_HOST`**: the host of `SCRO_PROXY_VAULT_ORIGIN`, the
  vault page's host, which every offer's registration is verified for. The
  proxy process refuses to start when only one switch is set, when the first
  is not `on`, when the vault origin has another host, or on any other
  `SCRO_PROXY_DEMO_` variable, and each refusal names what to fix. So a
  copied config cannot open a production vault. Once the vault has added an
  app passkey this way, serving its data requires the `scrodemo` build with
  both switches on.
- **What proves a release lacks them.** `make check` refuses a `scrodemo`
  file in the default build of `cmd/scro-proxy` and runs the tagged tests.
  `proxy/scripts/check-release-build.sh` finds neither the tag in a release
  binary's build info nor any of the demo code's strings in it, finds each
  in a `scrodemo` build as its control, and checks that `serve` refuses
  each switch by name. Proxy CI
  runs it on `make build`'s binary (`make check-release`), proxy Docker on
  the image's.

The rest is configuration on the demo VM, no code (`review-demo-vm.md`):

- **The vault stays unlocked** for the longest window the VM allows. A
  restart or the window's end locks it; the publisher unlocks it with their
  passkey, and the gate's lock alerts say so.
- **Separate listeners.** App Review reaches the vault listener over HTTPS.
  The proxy listener stays on the VM's loopback, and the provider firewall
  blocks its port even if the base Compose file publishes it.
- **The canned agent** is a timer on the VM. Every minute it sends a request
  through the proxy process with a machine token the publisher minted,
  under a custom credential whose ask rule matches it: the ask the reviewer
  approves. It holds no real credential; the upstream is a public echo
  endpoint.
- **Nothing ends within a review.** The demo account "must not expire"
  ([review information][ap-revinfo], sourced). The unlock window and the
  canned agent's token last a year, and the publisher renews each when its
  alerts say. An ask no one answers expires after an hour, and the canned
  agent's next request asks again.

### 8.4 Android, later

- **Same constraint, same answer.** Android passkeys need
  `assetlinks.json` on the RP's domain: "Using Digital Asset Links is required
  for passkeys" ([prerequisites][an-prereq], sourced). Only privileged apps
  such as browsers call for other origins, with approval
  ([privileged apps][an-priv], sourced). So the app passkey again: a Keystore
  key, in StrongBox where present ([Keystore][an-ks], sourced), with Key
  Attestation in place of App Attest ([attestation][an-att], sourced).
  Per-use biometrics and ECDH in the Keystore: unverified, checked when
  built.
- **Push:** the same relay can send to Android through Firebase Cloud
  Messaging. The publisher holds the FCM key.
- **Build and testing:** the [Ubuntu runner image][gh-ubuntu] has the
  Android SDK, build tools and NDK. Some personal Play accounts need
  a [closed test][an-test] before production access.

<a id="86-how-it-is-sold"></a>

### 8.6 Relay authorization

The app can approve or unlock with notifications disabled. When it
registers for notifications, it sends proof the relay can verify. The
relay checks the proof on each registration and keeps no entitlement
table.

**The relay checks the unlock itself.** The app proves its eligibility
each time it registers. The relay token
expires at the earlier of the proof's expiry and 30 days after
registration (§5.3).

## 9. Telemetry

The app sends no telemetry itself: no page sends anything (`telemetry.md`
§2.7). Its counters come from the gate process and the proxy process, with
types of §2.1 only.

| Counter | Type | Source | Why it is safe |
|---|---|---|---|
| `app_devices` | bucket | Gate: live APNs devices | A count, never a token |
| `app_passkeys` | bucket | Counter read: passkeys whose record holds an `unwrap_key` | A count |
| `app_changes` | map change name → bucket | Counter read: the week's vault audit records signed by an app passkey, by change | Change names, as `vault_changes` |
| `app_ceremonies` | map relay name → bucket | **New count** in the proxy process, in memory since its start: relay finishes the gate answered `200` whose `assertion.rawId` names an app passkey, which the relay already reads for the read cookie (C302) | The names of `vault-relay.md` §1 |
| `app_versions` | map version → bucket, at most 8 keys | **New count** in the gate of the `user-agent: scro-ios/<version>` the app sends | A release name; any other value counts as `other` |

`telemetry.md` §2 lists `apns_devices` and `push_relay_failures`.

What they answer: whether people use the app, whether approvals move from the
vault page to the app, and whether self-hosted installs reach the relay. They
join §2 with the feature, as §2.6 says.

## 10. Build estimate

| Part | Agent-days (estimate) |
|---|---|
| App shell: views under the screen rules, clients of both origins, keychain | 3 |
| App passkey: the two keys, WebAuthn-format responses, the sealed vault key | 2 |
| Swift ports with the shared vectors: RFC 8785, render model, approval challenge (gate D50), change challenge, record checks | 3 |
| Flows: pairing, sign-in, waiting list, approve, deny, unlock, extend, lock, cancel | 4 |
| Notices: service extension, device key, registration | 2 |
| Push relay | 2 |
| Gate process: APNs devices, the relay sender, lifetimes, mutes | 2 |
| Proxy process and vault page: production app pairing, the sealed vault key, record MAC, vectors | 3 |
| Device tests, Xcode Cloud workflow, TestFlight, the demo vault, App Review | 2 |
| Docs | 1 |
| Android: the app parts again in Kotlin; relay and servers reused | 12 |

The Secure Enclave does not run in the Simulator (unverified), so the app's
tests swap in a software key, in test builds only, as the gate's software
passkey runs only in tests.

## 11. Rejected

- **Options A to E and G** (§3.2).
- **Notification actions that approve.** A notice only opens the app (spar
  3.1); the tap needs the app's screen.
- **Holding the APNs key in each gate process** (§5.2).
- **Relaying a message id only, as ntfy does.** The extension would fetch from
  the gate process within 30 s, over the person's tailnet and session; the
  sealed notice needs neither.
- **The app as a wrapper around the gate app.** 4.2 asks for more than a
  repackaged website, and the gate app's pages stay the web's.

## 12. New terms

The app's terms, which `GLOSSARY.md` leaves out while the app is planned:

| Term | Meaning |
|---|---|
| native app | scro's phone app. Pairs with a vault, signs with its app passkey, shows what each tap signs, and gets notices through the push relay. |
| app passkey | A passkey the native app makes and holds: a Secure Enclave signing key that writes WebAuthn-format responses for the vault origin, only inside the app, behind Face ID or Touch ID. On the passkey list as any passkey, kind `unlocks`, this device only |
| unwrap key | An app passkey's Secure Enclave key-agreement key. The vault page seals the vault key to it at app pairing, in place of a PRF salt and KEK |
| app pairing | Putting an app passkey on the passkey list: the app offers its keys, as a passkey offer does, and the person adds it on the vault page with one tap of a passkey that unlocks, once the two codes match. On the demo vault, the proxy process adds it itself (§8.3) |

## 13. Owner questions

**Decided:**

- **Q1 (2026-11-27): yes.** The app signs with an app passkey of its own
  Secure Enclave keys, not an iCloud passkey.
- **Q2 (2026-11-30): yes.** The first version is the scope of §2.
- **Q4 (2026-11-30): yes.** The invariant that every passkey tap runs on
  the vault page (C3) becomes "every passkey tap runs on the vault page or in
  the native app" when the app ships. `gate/AGENTS.md` keeps
  today's wording until then.
- **Q8 (2026-11-30): yes.** Android after the iOS app's first release.
- **Q3 (2026-12-01):** self-hosted installs can use the publisher's relay.
  The relay authorizes registrations as described in §8.6.

Q6 stays open.

**Q1. Should the app sign with a key of its own that only the app can use,
rather than the iCloud passkey people use on the web today?** Its own key
works on an owner-chosen vault host, needs Face ID every time, and cannot be
used by a web page. **Recommended: a key of its own** (§3.2 F).

**Q2. Is the first version approvals, deny, unlock, extend, lock and
cancelling a security change, with everything else on the web?** It decides
how soon the app ships and that the person keeps a passkey on the web.
**Recommended: yes; policy, block lifts and unfreezes next** (§2).

**Q3. May self-hosted installs send their notices through a relay scro runs,
which sees only sealed notices, their timing and the phone's push token?**
Apple lets only scro's own key push to scro's app. **Recommended: yes, only
for devices that paired the app, with the relay's code public** (§5).

**Q4. May the rule "every passkey tap runs on the vault page" become "on the
vault page or in the native app"?** It decides whether the app may sign at
all. **Recommended: yes;** no web page can use an app passkey, which is the
rule's reason (§3.3).

**Q6. Should the app prove to the vault, through Apple, that a key is the scro
app's on one iPhone?** It would let the vault refuse to make an app passkey a
recovery passkey, at the cost of new parsing in the proxy process.
**Recommended: later, after the first version** (§3.6).

**Q7. Does the app ship under an organization developer account rather than a
personal one, on Apple and Google?** Google's 12-tester, 14-day closed test
binds personal accounts (§8.4); what Apple shows as the seller is unverified.
**Recommended: an organization account before the public release.**

**Q8. Build Android on GitHub Actions after the first iOS release?**
**Recommended: yes** (§8.4).

[ap-passkeys]: https://developer.apple.com/documentation/authenticationservices/supporting-passkeys
[ap-ent]: https://developer.apple.com/documentation/bundleresources/entitlements
[ap-f816939]: https://developer.apple.com/forums/thread/816939
[ap-ad]: https://developer.apple.com/documentation/xcode/supporting-associated-domains
[ap-adcfg]: https://developer.apple.com/documentation/xcode/configuring-an-associated-domain
[ap-mdm]: https://developer.apple.com/documentation/devicemanagement/installapplicationcommand/command-data.dictionary/attributes-data.dictionary
[ap-prf]: https://developer.apple.com/documentation/authenticationservices/asauthorizationplatformpublickeycredentialassertionrequest
[ap-f723273]: https://developer.apple.com/forums/thread/723273
[ap-cdh]: https://developer.apple.com/documentation/authenticationservices/aspasskeycredentialrequest/clientdatahash
[ap-params]: https://developer.apple.com/documentation/authenticationservices/aspasskeycredentialrequestparameters
[ap-browser]: https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.web-browser.public-key-credential
[ap-defbrowser]: https://developer.apple.com/documentation/xcode/preparing-your-app-to-be-the-default-browser
[ap-se]: https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave
[ap-ckpriv]: https://developer.apple.com/documentation/cryptokit/secureenclave/p256/signing/privatekey
[ap-ckka]: https://developer.apple.com/documentation/cryptokit/secureenclave/p256/keyagreement/privatekey
[ap-hpke]: https://developer.apple.com/documentation/cryptokit/hpke
[ap-bcs]: https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset
[ap-up]: https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/userpresence
[ap-tdo]: https://developer.apple.com/documentation/security/ksecattraccessiblewhenunlockedthisdeviceonly
[ap-f36442]: https://developer.apple.com/forums/thread/36442?page=2
[ap-aa]: https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity
[ap-aaval]: https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server
[ap-aakey]: https://developer.apple.com/documentation/devicecheck/dcappattestservice/attestkey(_:clientdatahash:completionhandler:)
[ap-aagen]: https://developer.apple.com/documentation/devicecheck/dcappattestservice/generatekey(completionhandler:)
[ap-pin]: https://developer.apple.com/documentation/foundation/performing-manual-server-trust-authentication
[ap-ats]: https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity/nspinneddomains
[ap-webpush]: https://developer.apple.com/documentation/usernotifications/sending-web-push-notifications-in-web-apps-and-browsers
[ap-apnstok]: https://developer.apple.com/documentation/usernotifications/establishing-a-token-based-connection-to-apns
[ap-apnsreq]: https://developer.apple.com/documentation/usernotifications/sending-notification-requests-to-apns
[ap-nse]: https://developer.apple.com/documentation/usernotifications/unnotificationserviceextension
[ap-nsemod]: https://developer.apple.com/documentation/usernotifications/modifying-content-in-newly-delivered-notifications
[ap-ts]: https://developer.apple.com/documentation/usernotifications/unnotificationinterruptionlevel/timesensitive
[ap-wwdc21]: https://developer.apple.com/videos/play/wwdc2021/10091/
[ap-crit]: https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.usernotifications.critical-alerts
[ap-bg]: https://developer.apple.com/documentation/usernotifications/pushing-background-updates-to-your-app
[bw-relay]: https://bitwarden.com/help/configure-push-relay/
[ntfy-ios]: https://docs.ntfy.sh/config/#ios-instant-notifications
[ap-incl]: https://developer.apple.com/programs/whats-included/
[ap-xcc]: https://developer.apple.com/xcode-cloud/get-started/
[ap-xccnews]: https://developer.apple.com/news?id=ik9z4ll6
[ap-jws]: https://developer.apple.com/documentation/storekit/verificationresult/jwsrepresentation-21vgo
[ap-signed]: https://developer.apple.com/documentation/storekit/transaction/signeddate
[ap-exp]: https://developer.apple.com/documentation/appstoreserverapi/expiresdate
[ap-rev]: https://developer.apple.com/documentation/appstoreserverapi/revocationdate
[ap-reg]: https://developer.apple.com/documentation/usernotifications/registering-your-app-with-apns
[ap-privacy]: https://developer.apple.com/app-store/app-privacy-details/
[gh-price]: https://docs.github.com/en/billing/reference/actions-runner-pricing
[gh-bill]: https://docs.github.com/en/billing/concepts/product-billing/github-actions
[ap-tf]: https://developer.apple.com/testflight/
[ap-tfover]: https://developer.apple.com/help/app-store-connect/test-a-beta-version/testflight-overview/
[ap-tfgloss]: https://developer.apple.com/help/glossary/testflight-beta-testing
[ap-guide]: https://developer.apple.com/app-store/review/guidelines/
[ap-revinfo]: https://developer.apple.com/help/app-store-connect/reference/app-review-information/
[ap-export]: https://developer.apple.com/documentation/security/complying-with-encryption-export-regulations
[ap-itsenc]: https://developer.apple.com/documentation/bundleresources/information-property-list/itsappusesnonexemptencryption
[an-prereq]: https://developer.android.com/identity/credential-manager/prerequisites
[an-priv]: https://developer.android.com/identity/sign-in/privileged-apps
[an-ks]: https://developer.android.com/privacy-and-security/keystore
[an-att]: https://developer.android.com/privacy-and-security/security-key-attestation
[ap-sbp]: https://developer.apple.com/app-store/small-business-program/
[ap-enroll]: https://developer.apple.com/support/enrollment/
[an-test]: https://support.google.com/googleplay/android-developer/answer/14151465
[gh-ubuntu]: https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2404-Readme.md
