# Known devices and notifications

Status: known-device confirmation, recovery and security notices are
approved for launch. The ordinary ntfy and GitHub timing decisions are
approved for a separate release. The install menu remains proposed.

Hold sign-in on a new device until a known device confirms it. After a
24-hour wait, an independent recovery passkey enrolled in advance can
authorize enrollment. Enable confirmation for every new vault from its
first setup. Prepare each existing vault before the launch cutover.

The launch release leaves `GET /v1/wrapped-vault-keys` outside known-device
enforcement. Unwrapping a browser passkey's vault key requires the
authenticator's WebAuthn PRF output.

## 1. Sign in on a new device

A synced passkey can be available on a second device. The WebAuthn backup
flags describe the credential's eligibility and backup state. They give
scro no identity for the browser using it. A valid tap on a new browser
therefore proves possession of a passkey. Confirming the browser is a
separate step. [WebAuthn Level 3, credential backup state][webauthn]

### What scro recognizes

A browser profile or native app installation becomes **known** when the
proxy process enrolls its signing key for a vault. That proof identifies
the installation. A passkey still supplies the authority for each tap.
A notification device is a delivery destination. A known device can
have no push subscription, and a subscription can still deliver after the
session ends. User-Agent supplies a display label only. The vault origin,
passkey and session boundaries are described in
[Proxy product, Vault][proxy-product] and the [glossary][glossary].

In a browser, generate a non-extractable signing key at the vault origin
and keep it in IndexedDB. Store the public key, enrollment time, current
status and enrollment passkey in authenticated proxy metadata. The proxy
needs to verify this metadata even while locked, before an unlock tap can
release the vault key. Use a separate integrity key, with the same trust
boundary as the [vault read-cookie key][read-cookie].
Bind the UI-origin hand-off to the same installation via the proxy, using
the existing browser-bound, one-time code exchange. The gate process
gets the device association when it issues the session. A session or push
endpoint alone carries no proof of possession for future taps. Browser
storage and key handling need verification on supported browsers. A web
key recognizes a browser profile and offers no hardware attestation or
guarantee against copying the profile. [Web Cryptography Level 2, key storage][webcrypto]
[Sign-in and vault hand-off states][ui-states]

A new profile, lost site storage or a new app installation needs enrollment
if it lacks the key. Install scro and push permission never enroll a device.
Where the native app is available, use its [paired app passkey][app-pairing]
to prove possession of the installation during enrollment. Keep the
pairing ceremony and its security delay. An already paired app keeps its
approval and delivery roles during migration. It can confirm another
device only after its separately authorized known-device enrollment
finishes. The app can receive notices via APNs. The app's notification decryption key stays in
its delivery role. How particular browser-to-PWA
installs and restores carry vault-origin storage is **unverified**.

### Confirm, recover or stop

| State | New device | Other devices |
|---|---|---|
| Waiting | After a valid passkey tap bound to the new installation's key, show **Confirm on another device**, a six-digit number and when recovery is eligible. Hold the gate session and vault read cookie. | Send a security notice at once to every registered notification device and the configured ntfy topic. Open a sign-in review that shows the attempt time and browser or app label, with **Confirm sign-in** and **This wasn't me**. |
| Confirmed | Prove possession of the initiating installation's key and claim the result once. Continue a live sign-in hand-off or start a fresh passkey sign-in if it expired. | The person types the number from the new screen and taps with a current passkey on a different device that was already known when the attempt began. Keep **This wasn't me** available until the new device claims the result. |
| Recovery eligible after 24 hours | Keep sign-in held. Show **Use recovery passkey** if an independent recovery passkey was already in force when the attempt started. Require its fresh assertion and proof of possession of the initiating installation's key. Allow seven days to finish, then expire the attempt. | Send **New-device recovery wait ended** to every notification device and ntfy. A person can still stop the attempt until it finishes. |
| Cancelled, blocked or expired | Show the outcome in place of the number. A blocked attempt can't finish, even with an earlier confirmation or an unspent hand-off code. | **This wasn't me** cancels the attempt, invalidates its hand-off and blocks that device's enrollment. Show **Lock vault** and **Sign out everywhere**. Show the outcome on review links opened later. |

Treat the number as a short-lived comparison, with a five-minute lifetime,
one use, and a limit of five incorrect entries per attempt. A fresh
authenticated comparison can replace the expired number without moving the
24-hour clock. Rate-limit number refreshes and enrollment attempts by vault
and passkey. The number appears only on the new device. Push, ntfy and the
review link carry no number or authorization. Require a fresh vault-origin
passkey assertion and the known device's signature over a separate,
high-entropy server challenge. Bind the challenge to the enrollment
purpose, vault, person, both installation keys and pending sign-in.
Recheck the confirmer's passkey and installation at settlement. Revoke
an unclaimed confirmation if either loses authority.
The new device can cancel its own attempt. Anyone with a current passkey
can stop an unexpected attempt after authenticating to the scoped review.
After a block, require a 24-hour cooldown before the same passkey can
start another fallback, including with a new installation key. Confirmation
from a known device can still admit a different installation. Keep
known-device sign-in and defensive actions available so the owner can
respond.

Start the fallback clock on the first successful passkey tap that creates
the attempt. Keep one pending attempt per passkey. Repeated sign-in and
refresh reuse that attempt on its device and never move the deadline. Use
server time. Persist the attempt, outcome and notice events across
restarts. Apply confirmation, cancellation, expiry and completion as
serialized transitions. Queue each security notice durably, keyed by event
and recipient, and record the cooldown-end notice before allowing finish.
Announce the terminal outcome, including cancellation, block or expiry,
to the same security channels. Include the attempt in the waiting list
only while it can be acted on. Push delivery is best effort. Warn on the
waiting screen if no security destination is configured, and show the exact
time recovery becomes eligible.

If no known device answers, require an independent, device-bound recovery
passkey whose recovery role was already in force when the attempt began.
Use the role approved in C268 and proposed in [Recovery, Recovery passkey][recovery-passkey]
once it ships. This design adds a single purpose to that role: authorize
this person's installation at the vault origin after the wait. Bind its
fresh tap to the same pending sign-in and installation and recheck the
recovery role at completion. C268 verifies the role by checking the
passkey record MAC with the vault key. The device record and read-cookie
keys above do not establish that role. A locked-vault finish needs a
reviewed way to use C268’s existing key verification authority without
opening an unlock window or releasing vault data. Keep the locked finish
unavailable until that check is designed and verified. Refuse completion
when role integrity or current revocation cannot be verified. The enrollment
ceremony grants device recognition only. Unlock and any later approval
keep their own existing authorization. The initiating synced passkey
and the elapsed time cannot finish recovery. A notice or a response in
ntfy carries no authority. Without a known device or eligible recovery
passkey, show the existing lockdown and start-over paths. Keep fallback
unavailable until the independent role and its verification ship.
[Recovery, No recovery code][no-recovery] [NIST account recovery][nist-recovery]

### Enrollment before enforcement

Enable confirmation from authorized first-passkey setup for each new
vault. Bind the first passkey proof and the installation key proof to the
same vault, setup purpose, exact setup action and one-use challenge. Bind
the authorized setup code to that same attempt. Publish
the first passkey, known installation and enforced mode in one durable
transition. If setup is interrupted, keep protected access closed until
that authorized setup can finish or is safely restarted. A session,
pairing or pre-enforcement cookie cannot claim the first device. Guide
the owner through establishing a separate recovery passkey under C268.

For each existing vault, establish the recovery passkey under the C268
security-change rules before enforcement. If its recovery role is not
already in force, wait 24 hours and complete the C268 finish tap before
starting the separate first-device enrollment wait.
Before enforcement, require an existing authorized unlock session and a
fresh tap from its unlock signer to start enrollment. Verify the already
enrolled recovery role with the vault key. Bind the request to the exact
new installation and start the 24-hour clock when the proxy durably
records the pending attempt and queues its security notices. The attempt
keeps its original deadline across retries and restarts. To finish, prove
possession of that installation key and require a fresh tap from the
independent recovery passkey. Recheck its current role and revocation.
An already paired app can prove installation possession in this ceremony.

Require verified locked-role checks and the first known device before
any existing vault switches. From that device, confirm each additional
device the owner needs. Rehearse recovery on a disposable vault. On
each live vault, verify a scoped current proof from the enrolled
recovery passkey while locked, and verify the vault remains locked and
opens no unlock window. Check a successful known-device sign-in and a
held sign-in from a fresh profile. The launch waits for these checks and
the authorized cutover.

For cutover, persist an active enforcement generation and require Vault
and Gate to agree on it for sign-in, protected reads, notification
registration and privileged finishes. Keep protected access closed during
a mixed-version deploy, interrupted activation, relay outage or generation
mismatch. Prevent old images that lack the check from serving protected
routes after cutover. Resume those routes only after both processes
verify the active generation. Preserve the available defensive and
recovery paths with their existing authority checks.

In the device list show which devices can sign in and which get notices. **Forget device**
revokes device trust and sessions for that device and keeps its security
notices under the existing subscription lifecycle. Removing the enrollment
passkey also revokes trust in the devices it enrolled. Signing out
everywhere ends sessions on both origins and cancels pending sign-ins.
Bind Vault and Gate sessions to the device and a revocable sign-in
generation. Require current device proof for protected reads
on both origins and ordinary notification enrollment. A signed cookie
with a device ID establishes the session and generation. Request-bound
proof of possession establishes the device. For protected Gate reads,
bind the proof and Vault's authenticated relay decision to the purpose,
exact request, origins, session and current generation. Gate verifies the
decision for that request only. Review the relay protocol before enabling
protected reads. End old cookies and sessions with no device association
when enforcement begins.

Keep revocation effective across restore. Keep a generation fence
outside the restorable device state, shared by Gate and Vault. Where
the deployment cannot verify freshness against that fence, invalidate
restored device trust, pending attempts, confirmations, unclaimed
sign-in codes and both origins' sessions and cookies. Require
independently verified re-enrollment before protected access resumes.
Recheck this generation and revocation at every protected finish.
[Passkeys page][passkeys]
[Recovery, Security changes][security-delay]

### Enforce at the tap

Check the device on the vault origin, including when someone opens an
approval directly from a notice. At every privileged finish, verify the
ordinary passkey assertion and a fresh device proof over the same ceremony
challenge. Bind the proof to the vault and exact action and require a live,
known device at finish. A revoked device or removed passkey fails even if
the ceremony began while both were valid. Where people have separate
passkey lists, scope enrollment and confirmation to the same person.

- **Proxy process.** Apply the check before mutations in the vault action
  dispatcher, including unlock, extending an unlock window, adding or
  removing passkeys, changes to credentials and rules, minting or
  broadening machine or cloud job access, lifting protections, and
  destructive changes such as deleting credentials or the vault. Apply it
  both when starting an existing delayed security change and at the finish
  tap. Each action keeps its current signer, vault-state and security-delay
  checks. [Vault actions][actions] [Recovery, Fix 5][fix-5]
- **Gate process.** Enforce the same check before issuing a sign-in exchange
  code or committing an approval, approval group, policy version or
  unfreeze. The vault relay must supply proxy-verified device authorization
  bound to that finish over the authenticated seam. A call to the gate
  finish handler without the matching proof fails. Native app finishes use
  the same enforcement. Define the order of revocation and authorization
  on that seam, so a proof issued before a forget cannot authorize a later
  finish. [Vault relay protocol][relay]
- **Narrowing.** Keep deny, revoke, lock, cancel a security change, sign
  out everywhere and forget available with their existing authority
  checks, regardless of device recognition. Offer a scoped passkey-backed
  path for defenses that currently require a UI session. A pending device
  sees enrollment status and can deny a specifically linked approval or
  respond to a security event. Ordinary approval details, protected reads
  and normal sessions stay behind confirmation. Preserve the
  existing defensive passkey removal exceptions, including a signer
  removing itself and a passkey that unlocks removing one that approves
  only. All other passkey removals require a known device. This preserves
  proxy D45: narrowing must never be harder than widening. [Recovery,
  Vault and passkeys][locked-vault]

Use the [vault hand-off and sign-in state tables][ui-states] for the waiting,
finishing and outcome screens. Keep the waiting state when the person
returns from the other device. Refresh on `visibilitychange` and
`pageshow`, and re-read the exact attempt before
advancing. If a pending approval ends while the person enrolls a device,
return to that approval's outcome.

### Precedents

- Google alerts on new sign-ins and asks whether the person recognizes
  them. Its sign-in prompt can ask for a tap to confirm it's you and
  sometimes for a number match. [Google security alerts][google-alerts]
  [Google prompts][google-prompts]
- An Apple Account can use an existing trusted device to show a
  verification code for a new device. Apple Stolen Device Protection also
  delays some security changes and requires a second biometric check.
  scro adopts the wait and fresh tap from its [recovery design][security-delay].
  [Apple trusted devices][apple-trusted] [Apple Stolen Device Protection][apple-sdp]
- Microsoft Authenticator asks the person to enter the number from the
  sign-in screen. scro uses it to reduce reflex approvals and still needs
  a tap from a known installation. [Microsoft number matching][microsoft]
- NIST SP 800-63B-4 §4.1.2.1 requires a notification independent of an
  additional authenticator's binding transaction. Use independent security
  notices here as well. The short comparison number belongs to scro's
  sign-in confirmation and does not replace any authenticator ceremony.
  [NIST authenticator event management][nist]

## 2. Settings → Notifications

Today an ordinary notice fans out to every subscribed browser and APNs
device that allows its kind, and to ntfy if configured. Approvals opened
by the same agent are grouped over 60 seconds, or less when a call among
them stops waiting sooner. [Notifier][notifier]
[Approval coalescer][coalescer]

Put routing in a **Notifications** sub-view of Settings. Show **Approvals**
first, with controls for **When a computer is active**, **When no computer
is active**, **Send to phone after**, and the ntfy timing. Reuse those
controls for the other ordinary notice kinds. Keep the per-device mutes
and the device list. Hint text explains **Active** and why security
notices always go out. [Passkeys page][passkeys]

| Setting | Default | Choices |
|---|---|---|
| When a computer is active | Notify the most recently active eligible computer. | Active computer first, phone first, or all eligible devices at once. |
| When no computer is active | Notify eligible phones at once. | Phone first, computers first, or all eligible devices at once. |
| Send to the other devices after | 60 seconds for approvals still pending when the first route was an active computer. | Choose the delay in seconds, including zero, or turn off the second step. Phone-first without an active computer defaults to no second step. |
| ntfy, when configured | Follow the phone's timing, even with no phone subscription. If routing sends to an active computer first, ordinary ntfy waits with the phone. | Follow the phone, send immediately, or mute ordinary notices. |

Apply the existing per-kind mutes before choosing a destination. If the
first route has no eligible destination or all its sends fail, try the
other eligible route now. A signed-in foreground gate page can show the
existing waiting-request indicator immediately, even when browser push
permission is off. With phone escalation enabled, send the notice early
if the computer stops qualifying and the approval is still pending.
A device type inferred from the browser is a routing hint. Let the
person correct it on that device. A native iOS installation is a phone
destination.
For ordinary notices with nothing to decide, use a single delivery to
the selected route. Proposals and approvals can each use the second step
while a decision remains pending.

Require a passkey tap from a known device to change routing for other
devices or the ntfy topic. C272's own-device controls still apply. Notices
marked `everyDevice` ignore routing, presence and device mutes. Send those
security change notices and new-device notices immediately to all
registered notification devices still in their delivery lifetime and to
ntfy when configured. Keep security payloads to the event, time and a
link to scro. Show the browser or app label after authentication. Ordinary
lock alerts still go out immediately with their existing mutes. A lapse
notice remains specific to its subscription. [Notifier][notifier]
[Recovery, Notifications][recovery-notices]

### What counts as active

A computer counts as active when a known device has a signed-in, visible
gate app tab with fresh interaction in scro and a live update at the gate.
Propose 60 seconds for recent interaction and a 30-second server expiry
for live updates. Use Page Visibility to check the tab and update on
input, visibility changes and sign-out. A visible tab sends a heartbeat
every 15 seconds to renew its live update. Only foreground input renews
the interaction window, so an unattended visible tab sends the next
approval notice to the phone at once. A hidden, stale, disconnected or
suspended tab is ineligible. When available and permitted, Idle Detection
can also mark the device idle or locked and end its eligibility. Without
Idle Detection, visibility and recent foreground input are enough.
Keep only short-lived, session-bound presence and expose the recent-use
window and optional idle detection under Details. Keep the session's
idle expiry independent of presence. Presence is a routing hint.
[Page Visibility API][visibility] [Idle Detection API][idle]

Slack offers desktop-activity-based mobile delivery, with controls for
immediate delivery or an additional delay. scro uses a pending decision
to decide whether to send its second notice. [Slack mobile notification timing][slack]

## 3. GitHub hold and the phone delay

**Keep the 90-second hold.** The GitHub gate's `githubModule` sets
`holdMillis` to 90 seconds. The authorize flow waits up to that amount
and watches the connection for cancellation. AWS sets it to zero.
The agent can set its shell command timeout, and after the hold can
choose `scro approval wait <id> --timeout …`.
A late approve-once lets one exact retry through within 15 minutes of
approval. The harness guidance gives 120 seconds as Claude Code's shell
default and 10 seconds as Codex's, and asks agents to allow at least 100
seconds for a held GitHub command. Increasing the hold would require
agents to raise their timeout and could use up the ordinary Claude Code
budget. Basing it on a phone setting would make the connection's
lifetime vary with the person's preferences and presence. [GitHub gate][github-gate]
[AWS gate][aws-gate] [Authorize flow][authorize] [Agent skill][agent-skill]
[Claude Code environment variables][claude-timeout]

For GitHub approvals that take the desktop-first route and have phone
escalation enabled, cap the configured phone delay at 60 seconds. Count
from when the approval opened. At the default, the desktop gets up to
60 seconds and the phone has up to 30 seconds of the fixed 90-second
live hold, before delivery latency. Explain the earlier delivery in the delay control's
hint. A routing choice to skip the second step still applies. If the
original request disconnects, the approval can still be pending. Send the
due notice while it can be decided, and show the existing retry state.
For AWS, use the routing delay alone. The approval already waits apart
from the request. [Approval lifetime][approval-lifetime]
[Approval UI states][ui-states]

The existing approval coalescer groups per agent over 60 seconds and
sends a group 20 seconds before the earliest hold in it ends, at most two
notices in any 60 seconds (C-approval-notice-deadline). Keep
the first notice immediate and group later requests per agent and route.
Use the earliest due approval in the group to flush that route. In
particular, measure the phone delay from **when the approval opened**,
including for approvals that joined a batch. When one member is due, send
one summary for pending group members eligible for that route. The
grouping rule also applies on AWS. [Approval coalescer][coalescer]

Keep the escalation deadline with the pending notice work. A delivery
receipt, click or heartbeat leaves that deadline in place. At dispatch,
re-read the approval state and destination eligibility. Approval, denial,
withdrawal and expiry remove the item. Claim a batch once per agent, route
and recipient, and reuse the same notification tag on retries. After
restart, resume overdue work only
for items the store still considers actionable. A decision racing with a
push can leave a stale notice on screen. The link opens the current
server state, and the existing badge and sweep carry the new waiting list.
[Notifier][notifier] [Approval lifetime][approval-lifetime]

## 4. Install scro

Add **Install scro** to the gate app's menu. On Chromium, retain
`beforeinstallprompt` when available and invoke it on the menu tap.
Offer the browser's own install menu as help when it withholds the
prompt. Hide the item when the app already runs as installed. [MDN,
`beforeinstallprompt`][install-event]

On Safari the item opens a short instruction in place. On Mac, choose
**Share → Add to Dock**, then **Add**. On iPhone or iPad, choose
**Share → Add to Home Screen**, turn on **Open as Web App** where the
switch appears, then tap **Add**. Open scro from the Home Screen, then
turn on notifications. Web Push on iOS and iPadOS is available to Home
Screen web apps, which request permission in response to a tap. Reuse the
existing notification control for that tap. [Apple, Safari web apps on Mac][safari-mac]
[Apple, Safari web apps on iPhone][safari-ios] [WebKit, Web Push][webkit-push]

## Build checks

Before building, verify vault-origin key persistence across the supported
browser, PWA and native hand-offs. If adopted, record the known status
under approver device in the glossary. Exercise direct vault and gate
finishes with recognized, pending, forgotten and wrong-device proofs.
Use copied confirmed-device cookies without the installation key against
protected reads and ordinary notification registration on both origins.
Cover pending devices trying to enroll or redirect ordinary notifications.
Exercise interruption and retry of setup,
including a missing installation proof and restart on either side of
durable publication. Rehearse cutover with mixed versions, rollback,
interrupted activation, copied pre-cutover sessions and a revoked device
racing a Gate finish. Restore backups taken before Forget and before
enrollment acknowledgement. Verify stale trust, confirmations, sign-in
codes and both origins' sessions cannot resume. Cover copied subscriptions,
expired or replayed number matches, a revoked confirmer, lost storage,
no subscriptions, native app
pairing, timers across restart, recovery without independent proof,
locked recovery that preserves the role's integrity and opens no unlock
window, and first enrollment for an already paired app. Cover concurrent
cancellation and finish and all defensive actions while
sign-in waits. For routing, cover foreground and locked computers, an
unattended visible tab, stale presence, device mutes, both mobile
transports, a pending batch at the 60-second deadline, a decision
just before dispatch and GitHub hold expiry with a successful retry. Verify
that every security path bypasses ordinary routing.

For rollout, propose aggregate counters for confirmation, wait completion
and cancellation, and for an approval's second notice being sent. These
measure recovery use and escalation frequency. Count events in the
process that commits each transition. Keep device identifiers, presence
and notice content out of telemetry. Record the approved counters in the
[telemetry design][telemetry] when the feature is built.

[glossary]: ../../GLOSSARY.md
[proxy-product]: ../../proxy/PRODUCT.md#vault
[no-recovery]: recovery.md#32-no-recovery-code
[locked-vault]: recovery.md#31-the-vault-and-its-passkeys
[security-delay]: recovery.md#62-security-changes-the-security-delay-and-the-finish-tap
[recovery-passkey]: recovery.md#63-recovery-passkey
[fix-5]: recovery.md#14-fix-order-for-scro-today
[recovery-notices]: recovery.md#34-notifications
[app-pairing]: native-app.md#35-app-pairing
[ui-states]: ui-states.md#43-vault-page-a-hand-off
[passkeys]: ../../gate/apps/web/src/routes/passkeys.tsx
[actions]: ../../proxy/internal/admin/mutate.go
[read-cookie]: ../../proxy/internal/admin/readcookie.go
[relay]: ../../proxy/docs/vault-relay.md
[notifier]: ../../gate/apps/web/src/server/notify/notifier.ts
[coalescer]: ../../gate/apps/web/src/server/notify/approval-notices.ts
[github-gate]: ../../gate/apps/web/src/server/github/gate.ts
[aws-gate]: ../../gate/apps/web/src/server/aws/gate.ts
[authorize]: ../../gate/apps/web/src/server/authorize/flow.ts
[approval-lifetime]: ../../gate/packages/core/src/approval.ts
[agent-skill]: ../../gate/skills/scro/SKILL.md#let-a-held-github-command-run-for-90-seconds
[claude-timeout]: https://code.claude.com/docs/en/env-vars
[telemetry]: telemetry.md
[webauthn]: https://www.w3.org/TR/webauthn-3/#sctn-credential-backup
[webcrypto]: https://www.w3.org/TR/webcrypto/#key-storage
[google-alerts]: https://support.google.com/accounts/answer/2590353?hl=en
[google-prompts]: https://support.google.com/accounts/answer/7026266?hl=en
[apple-trusted]: https://support.apple.com/en-us/102606
[apple-sdp]: https://support.apple.com/en-us/120340
[microsoft]: https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-mfa-number-match
[nist]: https://pages.nist.gov/800-63-4/sp800-63b/events/#binding-an-additional-authenticator
[nist-recovery]: https://pages.nist.gov/800-63-4/sp800-63b/events/#account-recovery
[visibility]: https://developer.mozilla.org/en-US/docs/Web/API/Page_Visibility_API
[idle]: https://developer.mozilla.org/en-US/docs/Web/API/Idle_Detection_API
[slack]: https://slack.com/help/articles/201355156-Configure-your-Slack-notifications
[install-event]: https://developer.mozilla.org/en-US/docs/Web/API/Window/beforeinstallprompt_event
[safari-mac]: https://support.apple.com/en-ca/104996
[safari-ios]: https://support.apple.com/guide/iphone/iphea86e5236/ios
[webkit-push]: https://webkit.org/blog/13878/web-push-for-web-apps-on-ios-and-ipados/


## Isolated breach-canary alerts

When `SCRO_PROXY_BREACH_CANARIES=on` (default `off`), calibrated CONNECT
anomalies and verified active breach-canary hits use a separate feed
(`GET /v1/canary-events`, wake at `POST /v1/internal/canary-events/wake`,
SQLite migration `0053_canary_alerts.ts`) with a dedicated push-relay rate
budget (max `6` sends per 60 s vault-wide, max `2` per 10 min per machine) so
floods cannot starve approval pushes or device security notices. When `off`,
`GET /v1/canary-events` returns `200 {"events":[]}` so the gate poller stays
quiet with zero alerts or retries. `devices.json` remains dedicated to device
and session ceremonies.
