# Recovery and anti-theft

Status: the fixes of §14 are built. The rest is planned, not built.

This design covers getting back into a vault, starting over, and stopping a
thief on a self-hosted deployment. For operational guidance, see
[Lost passkeys](../../proxy/docs/deploy.md#lost-passkeys).

Labels:

- **Sourced** means read from the linked page on 2026-11-26, by this doc or
  by its review.
- **Summary** means taken from a search engine's summary of the linked page,
  where the page itself would not load.
- **X** means a social post on X, found by a search on 2026-11-26: a signal,
  not research, and not checked against the vendor. The search lists its
  posts by topic, not by claim, so an X link names a post from that topic's
  group. A claim is pinned to one
  post only where the research names the poster.

The owner answered the open questions on 2026-11-26 (§13). A number he did
not state is marked as a recommendation.

## 1. Summary

Recommended flows:

- **Security delay.** Changes that could take the vault from its person, or
  silence its notices, wait 24 h. Then the passkey that started the change
  taps again to finish it. Any passkey of the vault may cancel one that a
  single passkey started (§6.2).
- **Recovery passkey.** A security key the person keeps away from the phone.
  Once in force, it changes its own person's passkeys at once and acts
  through a lockdown, so it beats a thief who holds the daily passkey
  (§6.3).
- **Lockdown.** Root locks the vault from the scro VM. During lockdown, only a
  recovery passkey can unlock (§6.4).
- **Revoke at the provider.** This stop always works, because every
  credential can be issued again (§7).
- **Notices that survive a theft.** Sign out everywhere keeps every device's
  notifications. Stopping another device's notifications takes a passkey tap
  and waits. A removed passkey's devices keep security notices for the delay
  (§6.5).
- **Restores.** The person operating the VM restores its files. The vault
  page can warn an approver device when the state went back (§6.10).
- **Recovery contacts**, after persons. A trusted person's passkey that can
  lock the vault and cancel, and nothing else (§6.12).
- **Suspend** (self-hosted). Root stops one passkey from signing (§6.11).

What each scenario of §8 ends in:

| # | Scenario | With a recovery passkey | Without one |
|---|---|---|---|
| 1 | Phone lost, other passkeys | Vault kept, at once | Vault kept after the security delay |
| 2 | Phone lost, no other passkey | n/a | Restored from the sync provider if synced; else start over |
| 3 | Phone stolen, passcode known | Lockdown, then the recovery passkey evicts the thief | Lockdown, then start over and revoke at the providers |
| 8 | Team member leaves or loses a device | Two persons act at once | Same. A team of two waits the delay |

### Every clock

The recovery and deletion delays, with the decision for each. **Decided** means the owner set it;
**design** means a design doc set it with no owner question;
**recommended** and **estimate** mark a number nobody has decided.

| Clock | Length | What it times | Home | Label |
|---|---|---|---|---|
| Security delay | 24 h | A security change one passkey signed waits before it can finish; any passkey cancels it meanwhile | §6.2 | Decided (Q1) |
| Time to finish | 7 days after the delay | The passkey that started the change taps Finish; then the change lapses | §6.2 | Recommended |
| Telemetry reports | 13 months | The endpoint keeps each report, then weekly totals only | `telemetry.md` Q3 | Decided |

## 2. Gaps in scro today

These held in shipped scro before v0.5.0. The Fix column names where
this doc addresses each. G1, G2 and G4 to G10 are fixed since v0.5.0, and
G3 since v0.10.0 (§14, Status).

| # | Gap | Code | Fix |
|---|---|---|---|
| G1 | One passkey that unlocks removes every other passkey at once. Only the last passkey that unlocks is protected, by the `last_unlocks_passkey` refusal. So a thief with the phone's passkey evicts the person in a few taps. | `checkSignerKind` and the `passkey.remove` path in `proxy/internal/admin/mutate.go` | §6.2 |
| G2 | A passkey that approves only can sign every change but unlock, extend, add and remove. On an unlocked vault that includes `token.mint`, `token.renew`, `token.replace`, `token.set_credentials`, `credential.put`, `credential.put_many` and `credential.set_rules`, so it can use stored credentials through a token it made. | `checkSignerKind`; the kinds in `proxy/internal/admin/actions.go` | Decided: §13 Q6 |
| G3 | The gate takes a policy version signed by a passkey of either kind. It reads the kind into `Signer` and checks it nowhere. | `gate/apps/web/src/server/assertion.ts`; `finish` in `gate/apps/web/src/server/vault/policy.ts` | Decided: §13 Q6; fixed (§14, fix 8) |
| G4 | Any UI origin session silences every device with no passkey tap. Stop ends any device's notifications, and "Sign out everywhere" deletes every session and every push subscription. A phone thief with the phone's session wipes the laptop's notifications. | `stopPushDevice` in `gate/apps/web/src/server/notify/handlers.ts`; `logoutEverywhere` in `session-routes.ts` calling `Sessions.endAll` in `sessions.ts` (gate D207, D240) | §6.5; fixed (C272) |
| G5 | Removing a passkey ends its devices' push subscriptions at once, so whoever removes a passkey also silences its devices. | `Sessions.keepPasskeys` in `sessions.ts` | §6.5; fixed (C272) |
| G6 | A push subscription ends 30 days after the device's last signed-in visit, with no notice. A laptop kept for alerts goes quiet. | `pushSubscriptionIdleMillis` in `gate/apps/web/src/server/notify/push-subscriptions.ts` | §6.5; fixed (C272) |
| G7 | The proxy process reads no backup flag, and does not check that BS is clear when BE is clear (WebAuthn L3 §7.1 step 17) | `checkAuthData` in `proxy/internal/webauthn/verify.go` | §6.1 |
| G8 | A rollback of `state.json` was originally caught only by the approver device's `localStorage`, which a new phone lacks. `audit.jsonl` is a hash chain with no key, so a cut-off tail alone still verifies. | `STATE_SEQ_KEY` in `proxy/internal/admin/assets/app.js`; `proxy/internal/audit/audit.go`; rollback witness built in `proxy/internal/fetch/vaultstate.go` and `gate/apps/web/src/server/notify/lock-alerts.ts`; gate audit log hash chain built in `gate/apps/web/src/server/audit.ts` | §6.10, built (§14, fix 6) |
| G9 | Anyone who knows the ntfy topic reads it and posts to it: "the topic is essentially a password" ([ntfy][ntfy], sourced) | `SCRO_GATE_NTFY_URL` (C117) | §6.5 |
| G10 | scro cannot tell a device passcode from biometrics. User verification may be "a touch plus pin code, password entry, or biometric recognition", and the UV flag is one bit ([WebAuthn L3][webauthn], sourced). | `userVerification: "required"` in `proxy/internal/admin/assets/app.js` | §4.3, platform advice |

Planned but not built, and fixed here before it ships: `vault.rotate` turns
every other passkey that unlocks into one that approves only
(`github-actions.md` §6.2 step 4). A thief who rotates takes the vault.

## 3. What exists today

### 3.1 The vault and its passkeys

- **How the vault key is held.** A random vault key encrypts every
  credential, and each passkey that unlocks wraps it with a key derived from
  its PRF output (`proxy/PRODUCT.md`, "Vault").
- **What keeping the vault takes.** Only a page that holds the vault key can
  add a passkey that unlocks, since `passkey.add` carries the new
  `wrapped_vault_key` (`proxy/docs/formats.md`). So keeping the vault takes a
  surviving passkey that unlocks.
- **Who can compute the vault key.** The wrapped vault keys are public (proxy
  D64). Whoever holds a passkey that unlocks can compute the vault key at any
  time.
- **What a locked vault accepts.** Every change but `vault.unlock`,
  `vault.lock`, `security.cancel`, and the removal of a passkey that approves
  only by one that unlocks, needs an unlocked vault (proxy D88,
  C-cancel-while-locked). While the vault is locked, no signer's record MAC
  can be checked. So a cancel or a removal signed then waits in `state.json`
  with its signed action and assertion, and the next unlock applies it
  before any other admin change. At the unlock, once it verified every
  record under the vault key, the proxy checks that the signer is on that
  passkey list and that the assertion verifies against its record; that the
  change is still there, uncancelled, for a cancel; and that the signer
  still unlocks and the target still approves only, for a removal. It drops
  and logs anything else, which only a change to `state.json` outside the
  admin API leaves, or a change of the vault page's origin (proxy D76). A
  dropped cancel leaves the change pending, on the vault page's banner, to
  cancel again.
- **Root's lock.** Root locks the vault on the VM with no assertion: "narrowing
  must never be harder than widening" (proxy D45).

### 3.2 No recovery code

- **No recovery path.** "No recovery path for losing every passkey: no
  recovery code, no escrowed vault key" (proxy D124). The vault never opens
  without a passkey tap, for now (C55).
- **The backup prompt.** scro asks for a second passkey that unlocks once the
  first approval works, and requires none (C155).
- **Losing every passkey.** It means a fresh setup with new tokens
  (`proxy/docs/deploy.md` and `gate/docs/getting-started.md`, "Lost
  passkeys").

### 3.3 The gate's former recovery flow

- **What it was.** An earlier gate recovery flow printed a one-time code on
  the server's console (`scro-gate-admin recover`, originally under the gate
  process's former binary name) that was valid for 15 minutes. `/recover` then
  registered one passkey with no signature.
- **Its removal.** A later decision removed it (C20), along with the gate's own passkeys, since
  "a gate recovery code could only add to the list without an assertion".
  Migration `0022_vault_ceremonies.ts` drops its table.
- **What is left.** `gate/apps/web/src/server/activity.ts` still describes old
  `recovery.issue` and `passkey.recover` records.

### 3.4 Notifications

- **Lock alerts.** They go to every device that gets notifications and to
  the ntfy topic. They name only the state, the reason and the time (C117).
  A tap opens the vault page (C118).
- **With persons.** Notices go to each person's devices, and lock alerts to
  people whose passkeys unlock (`github-actions.md` §5.3).

## 4. Patterns studied

### 4.1 The patterns

| Pattern | What it does | Verdict for scro |
|---|---|---|
| Apple Stolen Device Protection ([support][apple-sdp], sourced) | Away from familiar locations, "Use passwords or passkeys saved in Keychain" needs Face ID or Touch ID with no passcode fallback. There too, changing the Apple Account password, its security settings or the passcode needs biometrics, an hour's delay, then biometrics again. "Always" applies both at home. | **Adapt.** The wait and the second tap become the security delay and finish tap (§6.2). The wait is longer, because scro cannot require biometrics (G10) and relies on the person noticing. scro knows no location, so there are no familiar locations; X posts on this feature tell people to set Always ([1][x-sdp-1], [2][x-sdp-2]). |
| Apple Recovery Key ([support][apple-rk], sourced) | A 28-character code that turns off Apple's account recovery. "If you lose it ... you'll be locked out of your account permanently." | **Adapt as a passkey, not a code** (C55). Thieves who knew the passcode set a recovery key to lock owners out ([MacRumors][wsj], sourced by the review). So adding a recovery passkey always waits (§6.3). |
| Apple Recovery Contact ([support][apple-rc], [security guide][apple-rc-sec], sourced) | Contacts "won't have any access to your account, only the ability to give you a code". The contact and Apple each hold a share of keying data, and "Apple can't initiate the recovery process". | **Adapt the role, reject the share.** A recovery contact is an alarm and a brake (§6.12). An operator-held share is escrow, which scro rejects (proxy D124). |
| Bitwarden emergency access ([help][bw-request], sourced by the review; key exchange from [contacts][bw-contacts], summary) | A contact requests access, and the owner approves or rejects. "Your request is automatically approved once the wait time expires." The owner's key, encrypted to the contact at confirmation, is delivered after the wait. | **Adopt "the request is the alarm"** (X, [opsec][x-bw]). **Reject the key handout** (§10). |
| 1Password Emergency Kit ([support][1p-kit], sourced); recovery codes for passkey accounts ([support][1p-codes], summary) | A printed Secret Key and password; a passkey-unlocked account must keep a recovery code | **Reject:** bearer secrets (C55). After 1Password's November 2026 incident, posts warn that recovery mail and codes are spear-phishing bait (X: [Lopp][x-1p-1], [1Password][x-1p-2]). |
| 1Password family and team recovery ([support][1p-recovery], sourced; white paper [restore][1p-restore], [limits][1p-leopard], summary) | Admins recover a member. Cryptographically, the recovery group holds every vault key in it, and "server policy restricts what a member ... can do". | **Already scro's team model:** a person whose passkey unlocks re-adds a teammate (flow R4). It also means a scro passkey kept in a team's 1Password is open to that recovery group (§4.2). |
| Google recovery contacts ([help][google-rc], summary) | Contacts confirm the person's request with a code | **Adapt** (§6.12). A real recovery-contact form was padded with blank space and a phishing link (X, [Lopp][x-lopp]), so scro's notices carry no text an initiator wrote. |
| GitHub 2FA recovery ([docs][gh-recovery], sourced) | Recovery codes, or a request of "up to three business days"; "GitHub Support will not be able to restore access" | **Reject codes. Adopt "support cannot restore"** (§8, scenario 7). One owner kept codes on a forgotten disk and found no human override (X, [Vasileva][x-gh]). |
| Exchange holds (Binance [FAQ][binance], OKX [help][okx], summary) | Withdrawals are held 24 to 48 h after a 2FA or password change | **Adopt:** the security delay |
| Coinbase Vault ([FAQ][coinbase-vault], summary) | A withdrawal waits 48 hours and can be cancelled; the delay "cannot be changed" | **Adopt:** the phone a thief holds cannot shorten the delay |
| Kraken Global Settings Lock ([help][kraken-gsl], sourced) | An unlock waits "1 to 29 days"; "the default is 3 days". "A Master Key set up before the GSL can be used to remove the GSL immediately." | **Adopt both halves.** The recovery passkey skips the wait. Like the master key, it counts only when it predates the lock: adding one always waits, and a lockdown cancels a pending add (§6.3). |

### 4.2 Passkey sync providers change how often "lost every passkey" happens

- **iCloud Keychain.** It is end-to-end encrypted, and "Passkeys can be
  recovered through iCloud keychain escrow". Escrow takes the device
  passcode, with 10 tries: "After the tenth failed attempt, the escrow record
  is destroyed" ([Apple][apple-passkeys], sourced).
- **Google Password Manager.** A new device restores passkeys with an old
  device's screen lock or the Password Manager PIN, with a guess limit that
  "cannot exceed 10 attempts" ([2024][gpm-2024], [2022][gpm-2022], summary).
- **1Password.** It announced PRF support in July 2024 ([blog][1p-prf],
  summary). Its own account recovery applies, so a scro passkey kept in a
  team's 1Password is open to that team's recovery group (§4.1).
- **What follows:**
  - For a synced passkey, "lost every passkey" usually means losing the sync
    account. The provider's recovery then applies.
  - The same sync makes the phone's passcode the key to the keychain on a new
    device. So a synced passkey is lost to a thief on every device at once.
  - A security key has no backup. A thief needs its PIN: "If the PIN is
    entered incorrectly eight times in succession, the FIDO2 application
    locks", and only a reset, which erases its credentials, unlocks it
    ([Yubico][yubico], sourced).

### 4.3 The passcode-versus-biometrics gap

- scro gets one UV bit (G10). A thief who watched the passcode passes it on a
  phone that falls back to the passcode.
- **Two platform features close the gap.**
  - **iOS Stolen Device Protection.** Away from familiar locations, or
    everywhere with Always, passkeys in Keychain need Face ID or Touch ID
    ([Apple][apple-sdp], sourced).
  - **Android Identity Check.** Outside trusted places it requires biometrics
    to "Access saved passwords and passkeys with Google Password Manager"
    ([9to5Google][identity-check], sourced).
- **What the docs tell the person:**
  - turn Stolen Device Protection on and set it to Always, or turn on
    Identity Check;
  - use an alphanumeric passcode;
  - unlock with Face ID in public.

  scro cannot check any of this, and assumes a phone thief can use the phone's
  passkey.
- **The price.** On X it is owner-side lockout: a cracked Face ID camera
  blocked turning the feature off, and repair shops waited out the hour
  ([1][x-sdp-3], [2][x-sdp-4]). scro's way past its own delay is the
  recovery passkey.

### 4.4 From posts on X

Social posts, used as signals rather than vendor research:

- **People accept designed delays with a visible end. They hate freezes with
  no countdown** ([X][x-cb-1], [ZachXBT][x-cb-2]). So every pending change
  shows its countdown.
- **"A recovery key held by the same party as the hot key bypasses the
  policy"** ([Palisec][x-palisec]). So the recovery passkey must not live on
  the phone.
- **A delay module was itself the bug** in a reported Gnosis Pay loss
  ([Elikrypt][x-zodiac]). So the delay lives in the proxy process's state
  machine.
- **Help-desk social engineering**: MGM, Twilio and Okta, and vishing as the
  IT desk ([X][x-se-1], [X][x-se-2], [X][x-se-3]).

## 5. Design rules

1. **No code and no escrow.** No code, share or operator-held key opens the
   vault (C55, proxy D124). The only way back into a kept vault is a passkey
   that unlocks.
2. **Narrowing is instant.** Lock, lockdown, cancel and suspend take effect at once (proxy D45).
3. **A recovery passkey beats a stolen daily one,** but only over its own
   person's passkeys, and only once it predates the theft.
4. **Every security event reaches every channel,** including one the thief
   does not hold. No tap from one device silences another device.
5. **Starting over never waits.**
6. **Every credential can be issued again,** so keeping a vault is a
   convenience, not a duty (§7).

## 6. Mechanisms

### 6.1 "Can sync" and "this device only"

- **Reading the flags.** The proxy reads the BE and BS flags from the
  possession assertion of `vault.setup` and `passkey.add`, which the
  signature covers. It records BE as the member `backup_eligible`, `true` or
  `false`. Older records lack the member, keep their record MACs and skip
  the check below (§14, fix 4).
- **Checking them.** It refuses an assertion whose BE differs from the
  record's. "The value of the BE flag ... MUST NOT change." It also refuses BS
  set while BE is clear (WebAuthn L3 §6.1.3, §7.1 step 17, [spec][webauthn],
  sourced by the review). This closes G7.
- **The labels.** The passkeys page shows "can sync" for BE set and "this
  device only" for BE clear. The spec's terms are multi-device and
  single-device credential.
- **Provider names are hints.** Where the AAGUID names a provider, the page
  shows it as a hint, never as a rule: it is unauthenticated, and whether
  browsers keep it under `attestation: "none"` is spike 3.
- **The backup prompt** (C155) adds, when every passkey that unlocks can
  sync: "These sync together. A thief who learns your phone's passcode gets
  all of them. Add a security key as a recovery passkey."

### 6.2 Security changes, the security delay and the finish tap

**The security changes.** Each needs a passkey that unlocks to start it:

1. `passkey.add`, of either kind;
2. `passkey.remove` of a passkey other than the signer's own;
3. turning the recovery role on or off (§6.3);
4. `vault.rotate`, and offboarding (`github-actions.md` §6.2);
5. `person.add`, `person.remove` (C116);
6. adding or removing a recovery contact (§6.12);
7. changing the ntfy topic, which root configures with `SCRO_GATE_NTFY_URL`;
8. stopping another device's notifications (§6.5);
9. joining or leaving a tailnet;
10. turning off build confirmation;
11. adding a cloud job (`docs/design/jwt-trust.md`): a standing way in that
    outlives the passkey that signed it. The trust is built, and applies at
    once; its security delay is planned.

A thief with a passkey can approve each request anyway, so approvals, policy
versions and token changes are not delayed. Decided (Q6): only a passkey
that unlocks signs token and credential changes and policy versions.

**When a security change applies at once:**

- **A recovery passkey in force signs it, within its scope (§6.3).** The
  scope is its own person's passkeys, turning the recovery role off on them,
  its own person's recovery contacts, and a rotation when no other person
  has a passkey that unlocks.
- **Unlocking passkeys from two different persons sign together,** in one
  submission, so nobody can cancel in between. Turning the recovery role on
  still waits.
- **The signer is the only passkey that unlocks and adds an ordinary
  passkey.** Nobody else is there to protect. The recovery role still waits.
- **The change removes only the signer's own passkey.**
- **A passkey that unlocks removes a passkey of the same person that
  approves only.** One that approves only evicts nobody, so the thief of one
  cannot block their own eviction.

**Otherwise the change is pending:**

| Step | What happens |
|---|---|
| Start | The change is stored as a pending security change in `state.json`: the change, the signer, the start, the earliest finish, the latest finish. It is a new member of the state MAC's canonical state, absent when empty. Audit: `security.start`. A security notice goes out (§6.5). |
| Wait | The security delay: 24 h, decided (Q1). Pending changes survive a lock and a restart. |
| Cancel | A change signed by one ordinary passkey can be cancelled by any passkey of the vault, of any kind, its own signer included. A change signed by a recovery passkey or two persons can be cancelled only by a recovery passkey in force or by two persons. A recovery contact cannot cancel its own removal. A cancel is narrowing, so it is allowed while locked, as `vault.lock` is (proxy D76): it is kept in the vault audit log, and in `state.json` with its assertion, which the next unlock verifies again before it applies the cancel, ahead of anything else (C-cancel-while-locked). A cancel written to `state.json` without a passkey applies nothing, and the proxy process drops it at start. A forged cancel, which only whoever can write `state.json` could make, costs a denial of service. |
| Confirm | A recovery passkey in force, within its scope, or another person's passkey that unlocks, confirms it: it applies at once. |
| Finish | Between the earliest and latest finish, the passkey that started it taps Finish on an unlocked vault. The proxy then runs every check of the change's kind again, on the state of that moment, `checkSignerKind` included. Audit: `security.finish`. |
| Lapse | Not finished within 7 days after the earliest finish. The 7 days are a recommendation; the owner set only the 24 h. |
| Ends early | A rotation, a change of the signer's kind, or the signer leaving the list cancels the signer's pending changes. A lockdown (§6.4) cancels those signed by one ordinary passkey. |
| Limits | One pending security change per passkey. A passkey whose change was cancelled starts no security change for the security delay. A second cancel in a row offers a lockdown. |

Two passkeys of one person never confirm each other. A stolen phone may hold
an iCloud passkey and a 1Password passkey that both unlock.

**After a removal.** The vault page lists every token the removed passkey
minted, every cloud job and policy version it signed, and every
`credential.set_rules` it signed. It offers to revoke or revert each in the
same flow.

**What the person sees.**

- To the passkey that started it: "Waiting: remove passkey 'YubiKey'. You can
  finish after Sat 29 Nov, 14:02."
- To everyone else: "'iPhone' started removing 'YubiKey' at Wed 26 Nov,
  14:02. Not you? Cancel."

Both show a countdown.

**What an attacker gains.** With one ordinary passkey, nothing beyond today's
use, unless nobody cancels within 24 h. When the person and a thief cancel
each other, neither can evict the other. A recovery passkey, two persons, or
self-hosted suspend breaks that. Without them, the person ends it by
starting over and revoking at the providers.

**Why 24 hours is enough** (the owner's worry, answered):

- **The wait never blocks the person's own defenses.** A lockdown is
  instant (§6.4), and revoking the keys at each provider always works (§7).
  Only the takeover moves wait.
- **Apple waits only 1 hour, but pairs it with biometrics only.** After the
  hour, Stolen Device Protection asks for Face ID or Touch ID again, with no
  passcode fallback ([Apple][apple-sdp]). scro cannot ask for biometrics
  (G10), so its wait must also cover the time a person needs to notice the
  theft and reach another device.

**Both models.** This is proxy process code. It fixes G1 and the planned
rotation gap.

### 6.3 Recovery passkey

The enrollment release records and removes the recovery role through the
security delay and a fresh finish tap. Enrolled passkeys use ordinary passkey
authority until the recovery-specific actions in this design are available.

- **What it is.** A passkey that unlocks, with a `recovery` member on its
  record (absent means false). The proxy honors the role only after the
  vault key an unlock brings verifies that record's MAC, because a writer of
  `state.json` could set it.
- **Turning the role on always waits** the security delay, with a finish
  tap, whoever signs it. A lockdown cancels a pending role that one ordinary
  passkey signed. So a thief's recovery passkey in force always predates any
  lockdown, as Kraken's master key must predate its lock. A thief must add
  theirs and go unnoticed for 24 h first.
- **Device-bound only.** The proxy refuses the role while BE is set. BE is
  the authenticator's own claim, so a provider that misreports it defeats
  the rule. The page also warns when `authenticatorAttachment` says
  "platform", an unsigned hint (WebAuthn L3 §5.1, sourced by the review).
- **Scope.** At once, and through a lockdown, it:
  - unlocks;
  - adds or removes its own person's passkeys, and turns the recovery role
    off on them;
  - adds or removes its own person's recovery contacts;
  - rotates when no other person has a passkey that unlocks;
  - lifts a lockdown;
  - ends at once the push subscriptions of a passkey it removes.

  A change that affects another person or the whole vault waits or needs two
  persons.
- **What it must be.** It must return PRF, whose support varies by platform
  and transport for security keys (`gate/docs/design/scro.md` §9; spike 1).
- **What the docs recommend:**
  - two FIDO2 security keys with a PIN, kept at home and off the phone's key
    ring;
  - not used day to day;
  - teammates never keep scro passkeys in one shared sync vault, since a
    shared holder makes "two persons" one.
- **What a thief gains with one and its PIN:** its person's vault, at once,
  with no cancel. The PIN's eight tries and keeping it apart are its
  protection.

### 6.4 Lockdown

Root runs `scro-proxy lockdown`, which writes a file in the data directory.

**What it does at once:**

- locks the vault, recorded as `locked_by: "lockdown"` in the vault state
  read (`proxy/docs/seam.md` §7);
- ends every UI origin session, and keeps every push subscription;
- cancels every pending change signed by one ordinary passkey;

**During it the proxy accepts only:**

- a recovery passkey in force: at once within its scope, and any other
  security change as a pending one;
- cancels (§6.2);
- the finish of a pending change that it did not cancel.

**Lifting it:**

- a recovery passkey: at once;
- self-hosted root: at once;
- **A passkey thief:** nothing. They lose access unless they added a
  recovery passkey more than 24 h earlier without anyone cancelling it.
**Without a recovery passkey, a lockdown ends in start over.** Nobody can
evict a thief's passkey during it, and a lift gives the thief's passkey back.

### 6.5 Notices that survive a theft

**Gate changes, both models:**

- **Sign out everywhere ends sessions only.** Push subscriptions stay. This
  partly supersedes an older gate decision (gate D240).
- **Stopping a device's notifications** is the device's own session's call.
  Stopping another device's is a security change (§6.2 item 8), which needs a
  passkey tap and waits. This partly supersedes an older gate decision for that
  action (gate D207).
- **A removed passkey's push subscriptions** get security notices only, for
  the security delay, then end. A recovery passkey's removal ends them at
  once. This changes `Sessions.keepPasskeys`.
- **A subscription that gets security notices** gets a security notice seven
  days before it would lapse (`pushSubscriptionIdleMillis`).
- **The vault page shows** how many devices off the current one get
  security notices, and says when that number is zero.

**Security notices** go out at the start, 12 h before the earliest finish (a
recommendation), at
the earliest finish and at the outcome of a security change. They also go
out for a lockdown, its lift, and a restore (§6.10).

| Channel | Who gets it | What it says |
|---|---|---|
| Web Push | Every device of every person whose passkey unlocks, and every recovery contact. Until persons, every device | The change, the names of the passkey that started it and of one it removes (never of one it adds), times. A tap opens the vault page (C118). |
| ntfy | The topic | "A security change is waiting on your vault. It can finish after …". No names. The copy says that anyone who knows the topic can also post to it, so an "all clear" there means nothing. |
| Vault page, UI origin | Anyone who opens them | Banner and countdown |

No notice carries text an initiator wrote. The person is told to keep one
channel off the phone: a laptop's Web Push, ntfy on another device, a mailbox
not on the phone, or a recovery contact.

### 6.10 Restores and rollback

- **Self-hosted:** root restores, as `proxy/docs/deploy.md` says. Built: the
  vault page's rollback warning (`state_seq` in `localStorage`), the gate's
  rollback witness polling `state_seq` and vault audit log record count from
  `GET /v1/vault-state` (§14, fix 6), and the gate's own SQLite SHA-256 audit
  hash chain (`seq`, `prev_hash`, `entry_hash` in
  `gate/apps/web/src/server/audit.ts`).

### 6.11 Suspend (self-hosted)

- **What it is.** `scro-proxy suspend <credential id>`, root only, writes a
  file. The proxy then refuses every assertion from that passkey, cancels
  included, until it is lifted.
- **What it is for.** It lets a person with one ordinary passkey left evict a
  stolen one through the delay, with no cancel from the thief.
- **A recovery passkey can be suspended** only while another recovery
  passkey exists.
- **Root is the custodian** (`proxy/PRODUCT.md`, "Custodian"). Suspending a
  passkey grants root no additional access.
- **Root's key on the phone makes scenario 3 "both stolen".** The docs keep
  the admin key off the phone, or behind its own lock.

### 6.12 Recovery contacts (after persons)

- **Who.** A person record (C116) whose only passkeys are of a new kind,
  "cancels only", on the contact's own phone.
- **What they can do:** lock the vault, cancel a pending change and
  receive security notices. Their session reads only those notices.
- A contact cannot unlock, approve, sign another change or cancel their
  own removal.
- **What a deepfake of the owner gains** by talking a contact into it: a
  denial of service at most.
- **Adding or removing one** is a security change.
- **Decided (2026-11-26):** Q5 in §13.

## 7. The vault holds replaceable secrets

- **What is lost.** Everything in a vault is a credential issued by a
  provider the person controls. Starting over means new tokens at each
  provider, the setup command on every machine for the new vault host
  and proxy CA, the policy signed again, grants and cloud jobs made again.
  For a solo developer that is minutes to an hour, and for a team more. This
  is an estimate, never measured.
- **Why it decides.** Rule 9 rests on everything being replaceable, not on
  starting over being fast: a lost vault costs work, never a secret that
  cannot be issued again.
- **The contrast.** Wallets and password managers protect secrets that are
  the asset, which is why they accept escrow, guardians who can take over,
  and codes.
- **The stop that always works.** Revoking at the provider needs nothing from
  scro.

## 8. Scenarios

### Scenario 1. Phone lost, other passkeys available

- **A recovery passkey:** flow R1, in minutes, if spike 1 holds.
- **Another passkey that unlocks:** R2, 24 h.
- **A synced passkey:** R3, nothing in scro.
- In each case, erase the phone with Find My or Find My Device.

### Scenario 2. Phone lost, no other passkey

- **Synced:** R3, the common case. The way back is the provider's recovery.
- **Otherwise:** start over (N4). If the phone may have been stolen, revoke
  the credentials at their providers first (§7).
- **A contact cannot help.** Keeping the vault would mean a contact holds
  the vault key, which the owner declined (Q5).

### Scenario 3. Phone stolen, thief knows the passcode

**The thief:**

- **With Stolen Device Protection set to Always, or Identity Check:** cannot
  use the passkey.
- **Otherwise, with a passkey that unlocks:**
  - unlock, mint a token, use every credential through the proxy and approve
    its own asks, until the lockdown;
  - compute the vault key (proxy D64);
  - read no secret (`proxy/AGENTS.md`).
- **With a passkey that approves only:** approving the person's own
  agents' requests, and changes that widen nothing, since Q6 is built (§14,
  fixes 3 and 8). The person's passkey that unlocks removes it at once
  (§6.2).
- **What the delay stops:** evicting the person, adding a passkey to stay
  in, a recovery role, and rotation.

**The person, from another device:**

1. **Lock down** with `scro-proxy lockdown`.
2. **With a recovery passkey:** H3, which evicts, rotates and revokes.
3. **Without one:** suspend the stolen passkey, remove it through the delay
   and rotate, or start over.
4. **Erase the phone,** and remove it from the Apple Account or the Google
   account.

**Residual risk:**

- the minutes before the lockdown;
- a synced passkey, which is lost on every device;
- a recovery passkey the thief added more than 24 h before the person
  noticed.

### Scenario 8. Team member leaves or loses a device

**Leaving:**

1. Offboarding (remove the person, and rotate) is signed by two
   persons, at once.
   - A team of two has one remaining signer, so the change waits 24 h. A
     recovery passkey cannot make it instant, since offboarding touches
     another person.
   - Signed with the remaining person's recovery passkey, only a recovery
     passkey can cancel it, so the leaver's ordinary passkeys cannot.
   - Signed with an ordinary passkey, the leaver can cancel it. Then the
     owner locks down and the team starts over.
2. Rotate the provider credentials too when the leaver could have reached a
   copy of `state.json` (`github-actions.md` §6.4).

**A lost device:**

- their recovery passkey (R1), their other passkey (R2), or a teammate (R4);
- if stolen, two other persons evict it at once, then rotate.

## 9. Flows by outcome

Flow ids: R regains access, N starts over, H halts a thief. They are not
decision ids.

### Regaining access, vault intact

**R1. With the recovery passkey.**

| | |
|---|---|
| Start | The person, on the vault page, with the recovery passkey |
| Steps | 1. Unlock. 2. Remove the lost passkey, at once; revoke what §6.2 "After a removal" lists. 3. Add the new phone's passkey, at once. 4. Rotate if a thief may know the phone's passcode. |
| Notices | Every channel |
| Cancel | Nobody |
| Attacker | Holding the lost phone: nothing once its passkey is removed. Holding the recovery passkey and its PIN: that person's vault. |
| Person sees | The passkey list without the lost one |

**R2. With another passkey that unlocks.**

| | |
|---|---|
| Steps | 1. Remove the lost passkey (pending). 2. Finish it after 24 h. 3. Add the new phone's passkey: at once if the signer is now the only passkey that unlocks, else pending. |
| Cancel | Any passkey, a contact, a lockdown |
| Attacker | Without the passcode: nothing (every tap needs user verification). With it: scenario 3. |
| Person sees | The pending banner, then Finish |

**R3. Restore a synced passkey from its provider** (§4.2). This is outside
scro.

**R4. A teammate re-adds a person's new device.** Two persons, at once, or
one and 24 h. PRF support on a hybrid `create()` depends on the platform
(`github-actions.md` §5.1).

### Starting over

**N4. Self-hosted: start over.** `proxy/docs/deploy.md`, "Lost passkeys",
stands; it moves `state.json` aside. The gate process then ends every live
grant, every pending approval and every unused approved approval from the
old vault, with reason `start-over`, once its vault state read
(`GET /v1/vault-state`) shows a new or uninitialized vault (C471). Added:
after a theft, revoke first.

### Stopping a thief

- **H1. Lock.** Today's lock. The thief unlocks again.
- **H2. Lockdown** (§6.4).
- **H3. Evict with the recovery passkey:**
  1. unlock, which works through a lockdown;
  2. remove the stolen passkey, which cancels its pending changes and ends
     its push subscriptions;
  3. revoke what §6.2 "After a removal" lists;
  4. rotate;
  5. lift the lockdown.
- **H4. Revoke at the providers.** It always works.
- **H5. Cancel a pending change** (§6.2).

## 10. Rejected

- **A recovery code, an emergency kit, or a recovery key as a code.** They
  break the rules that only a passkey tap opens the vault and that no secret
  at rest does (C55, proxy D124). 1Password, Apple and GitHub accept one because
  what they protect cannot be issued again (§7).
- **A recovery key share held by a third party.** It would give that party
  a role in opening the vault.
- **A contact who takes over after a wait** (Bitwarden, Argent, Safe). The
  contact would hold the vault key (Q5).
- **Two passkeys of one person confirming each other.** Both may be on the
  stolen phone.
- **A recovery passkey that acts across persons.** One departing teammate's
  key would take the team's vault (§6.3).
- **An instant first recovery passkey.** A thief with the only passkey
  would add one and outlast the lockdown (§6.3).
- **Familiar locations, and requiring biometrics.** scro knows no location,
  and WebAuthn does not say how the user verified (G10).

## 11. New terms

These go into `GLOSSARY.md` when built. "Lockdown" avoids "freeze", which the
glossary uses for frozen branches.

| Term | Meaning |
|---|---|
| security change | A change listed in §6.2: one that could take the vault from its person or silence its notices |
| security delay | The 24 h a security change signed by one passkey waits (decided, Q1) |
| pending security change | A security change in its wait, in `state.json` under the state MAC |
| finish tap | The second tap, by the passkey that started a pending security change, after the delay |
| recovery passkey | A device-bound passkey that unlocks, with the recovery role in force: it acts at once over its own person's passkeys and through a lockdown |
| can sync, this device only | A passkey whose BE flag is set, or clear (WebAuthn: multi-device, single-device credential) |
| lockdown | A lock that only a recovery passkey can open. It ends UI sessions and cancels single-passkey pending changes. |
| suspend | Root's refusal of one passkey, self-hosted only |
| security notice | A notification of a security change, a lockdown, a lift, or a restore |
| recovery contact | A trusted person whose passkey can lock and cancel |
| start over | Setting up a new vault after losing all passkeys that unlock the old vault |

## 12. Settled in this doc

These had a clear best answer, so they are not owner questions.

| Point | Settled as | Why |
|---|---|---|
| Which changes wait | The list in §6.2 | Each one evicts the person, keeps a thief in, or silences a channel |
| Recovery passkey: device-bound only | Yes | One that syncs is on the phone a thief holds |
| Recovery role: waits when added; acts only for its own person | Yes | Review findings 1 and 6; Kraken's "set up before" |
| Self-hosted suspend | Yes | Root is the custodian |
| The Web Push wipe | A passkey tap and the delay for another device | G4 |

## 13. Owner decisions (2026-11-26)

The owner answered each question below. The background stays, so that each
decision reads on its own.

**Q1. How long should scro wait before a passkey change made from one device
takes effect?** Decided: **24 hours** ("24 hours is fine").

If a thief takes your phone and knows its passcode, they can tap your passkey
to remove your other passkeys and add their own. The wait, with alerts to
your other devices, gives you time to cancel from your laptop or a security
key.

- The 7 days to finish after the wait are a recommendation the owner did not
  state (§6.2).
- His worry, that a day may be short, is answered in §6.2, "Why 24 hours is
  enough":
  - the wait never blocks the person's own defenses: a lockdown is instant,
    and revoking keys at each provider always works;
  - Apple waits only 1 hour because it pairs the wait with biometrics only,
    which scro cannot require (G10).

**Q5. Should a trusted person be able to help when your phone is stolen?**
Decided: **yes, after team members (persons) exist**, as recommended. A
contact can only lock and cancel (§6.12).

**Q6. May a passkey that can only approve also create agent tokens, store
keys and sign the policy?** Decided: **no, these require a passkey that
unlocks**, as recommended. The changes covered:

- creating, renewing and replacing tokens;
- changing a token's credentials;
- storing credentials and changing their rules;
- signing a policy version.

The canary's scripts sign none of the token and credential changes. Its
runner signs a policy version only with a passkey that unlocks; with the
canary box's passkey, which approves only, the person signs both of a run's
policy versions on the vault page (§14, fix 8).

## 14. Fix order for scro today

This section stands alone. It lists the gaps in shipped scro, self-hosted
included, in the order to fix them.

**Background.**

- **The two processes.**
  - The **proxy process** (Go, `proxy/`) holds the vault and the passkey list.
    Every passkey tap runs on its vault page
    (`proxy/internal/admin/assets/app.js`).
  - The **gate process** (TypeScript, `gate/`) holds policy and approvals,
    serves the UI origin pages, and sends Web Push and ntfy notifications.
- **Passkey kinds.** A passkey either **unlocks** (it holds a wrapped vault
  key) or **approves only**.
- **Workflow.** Each fix follows the repo's `AGENTS.md`:
  - the folder's check: `make check` in `proxy/`, `bun run check` in `gate/`;
  - a `DECISIONS.md` entry;
  - `GLOSSARY.md` terms before new concepts.
- **The owner's decisions behind this list** (2026-11-26):
  - a 24-hour wait on passkey changes;
  - only a passkey that unlocks creates tokens, stores credentials and signs
    policy.

**Order.** Fixes 1, 3, 4, 6 and 7 are independent. Fix 5 waits for fix 2.
Fix 8 ships with the canary's change to how it signs policy versions.

**Status.** Fixes 1 to 8 are built on `main`: fixes 1 to 7 in shipped
releases (C271, C272, C275, C280, C289, C281, C276) and fix 8 in
`gate/apps/web/src/server/vault/policy.ts` (`docs/design/jwt-trust.md` §5).

**Fix 1. G10: tell people how to protect the phone (docs).**

- **Change.** Add a "Phone theft" part to "Lost passkeys" that says:
  - turn on Stolen Device Protection set to Always (iPhone), or Identity
    Check (Android);
  - use an alphanumeric passcode;
  - add a second passkey that unlocks, on a security key kept off the
    phone;
  - keep notifications on a device other than the phone;
  - after a theft, revoke every stored credential at its provider first.

  scro cannot check any of it: WebAuthn tells it that the user verified, not
  how.
- **Files.** `gate/docs/getting-started.md`, `proxy/docs/deploy.md`.
- **Test.** Verify both published pages build on the docs site.
- **Depends on** nothing. Update it again when the recovery passkey ships.

**Fix 2. G4, G5, G6: no device silences another device's notifications
(gate).**

- **Changes:**
  - "Sign out everywhere" ends every session and no push subscription:
    `Sessions.endAll` stops deleting `push_subscriptions`.
  - Stop, with a session, stops only the caller's own device. For another
    device it answers `403` and says to stop it from that device or remove
    its passkey. Fix 5 later makes this a delayed change.
  - When a passkey leaves the list (`Sessions.keepPasskeys`), its devices'
    subscriptions keep getting lock alerts for 24 h, then end.
  - A subscription gets a notice 7 days before its 30-day lapse
    (`pushSubscriptionIdleMillis`), naming the date.
  - The passkeys page copy.
- **Files.** In `gate/apps/web/src/server/`: `sessions.ts`,
  `session-routes.ts`, `notify/handlers.ts`, `notify/push-subscriptions.ts`
  and `notify/lock-alerts.ts`. Also `gate/apps/web/src/routes/passkeys.tsx`
  and `gate/agent_docs/web.md`. The `DECISIONS.md` entry partly supersedes
  two gate decisions (gate D207 and D240).
- **Tests:**
  - in `sessions.test.ts`, "sign out everywhere" keeps every subscription;
  - stopping another device with a session gives `403`, and stopping one's
    own device gives `200`;
  - a removed passkey's subscription gets a lock alert within 24 h and none
    after;
  - with a fixed clock, a subscription gets its lapse notice.
- **Depends on** nothing.
- **Built** (C272). The lapse notice has its own hourly poller,
  `notify/lapse-notices.ts`, not `lock-alerts.ts`.

**Fix 3. G2: a passkey that approves only cannot widen access (proxy).**

- **Change.** `checkSignerKind` refuses these kinds from a passkey that
  approves only, with `403 approves_only`, as it refuses `vault.unlock`
  today:
  - `token.mint`, `token.renew`, `token.replace`, `token.set_credentials`;
  - `credential.put`, `credential.put_many`, `credential.set_rules`.

  The vault page offers only passkeys that unlock for those taps.
  `token.set_cidrs` also widens where a token works. The owner's decision
  did not name it, so decide it in the same change.
- **Files.** `proxy/internal/admin/mutate.go`,
  `proxy/internal/admin/assets/app.js`, `proxy/docs/ARCHITECTURE.md` (taps
  per flow), `GLOSSARY.md` ("passkey kind"). The `DECISIONS.md` entry partly
  supersedes an earlier decision (C16).
- **Tests:**
  - in `proxy/internal/admin/kinds_test.go`, each kind above gives `403` from
    a passkey that approves only and succeeds from one that unlocks;
  - `make browser` checks the passkey picker;
  - the cross-process e2e still passes. `gate/e2e/src/vault-actions.ts` and
    `intake.test.ts` sign `token.mint` and `credential.put`, so their
    testkit passkey must unlock.
- **Depends on** nothing.

**Fix 4. G7: read and check the backup flags (proxy).**

- **Change:**
  - `checkAuthData` returns the BE and BS flags, bits 3 and 4. It refuses BS
    set with BE clear (WebAuthn L3 §7.1 step 17).
  - `vault.setup` and `passkey.add` record BE from the new passkey's
    possession assertion, as a record member `backup_eligible`, `true` or
    `false`.
  - Older records lack the member. They keep their record MACs and skip the
    comparison below.
  - An assertion whose BE differs from the recorded value is refused: BE
    "MUST NOT change".
  - The passkeys view labels each passkey "can sync" or "this device only".
    The backup prompt warns when every passkey that unlocks can sync.
- **Files.** `proxy/internal/webauthn/verify.go`,
  `proxy/internal/store/store.go`, `proxy/internal/admin/mutate.go`,
  `proxy/internal/admin/assets/app.js`,
  `proxy/internal/testing/softpasskey/softpasskey.go`,
  `proxy/docs/formats.md` ("Record MAC"),
  `gate/apps/web/src/components/BackupPasskey.tsx`.
- **Tests:**
  - in the webauthn package, BS without BE is refused;
  - a recorded BE refuses a flipped one;
  - an older record still verifies;
  - the record MAC vectors in `proxy/docs/testdata/` are unchanged.
- **Depends on** nothing. The recovery passkey, after fix 5, needs it.

**Fix 5. G1: a 24-hour wait before one passkey removes or adds another
(proxy, then gate).**

Today one passkey that unlocks removes every other passkey at once. The
`passkey.remove` path in `proxy/internal/admin/mutate.go` keeps only the last
passkey that unlocks. So a thief who knows the phone's passcode locks the
person out. The smallest shippable version covers `passkey.add` and
`passkey.remove` only.

- **Still at once:**
  - an add, when the signer is the only passkey that unlocks;
  - a passkey removing itself;
  - a passkey that unlocks removing one that approves only.
- **Every other add or remove is pending.** A new member of the state MAC's
  canonical state in `state.json`, absent when empty, holds it:
  - the change, the signer and the start;
  - the earliest finish, 24 h after the start;
  - the latest finish, 7 days after that, a recommendation.

  A pending add's passkey signs nothing.
- **Cancel.** A new kind, `security.cancel`, from any passkey on the list,
  locked or not. While locked the cancel waits in `state.json` until the next
  unlock (C-cancel-while-locked). The unlock folds waiting cancels before it
  takes any other change, so a finish can't overtake one.
- **Finish.** A new kind, `security.finish`, only from the passkey that
  started the change, on an unlocked vault, between the earliest and latest
  finish. It runs every check of `passkey.add` or `passkey.remove` again on
  the state of that moment, `checkSignerKind` included.
- **Limits:**
  - one pending change per passkey;
  - a passkey whose change was cancelled starts none for 24 h from the
    cancel's signing;
  - the signer leaving the list cancels its change.
- **Audit.** The records `security.start`, `security.cancel` and
  `security.finish`, which `audit verify` checks.
- **Notices.**
  - The vault state read (`GET /v1/vault-state`, `proxy/docs/seam.md` §7)
    gains the pending changes: kind, target passkey name, the name of the
    passkey that started it, and the earliest finish.
  - The gate's lock-alert poller sends a notice to every device and the ntfy
    topic at the start, 12 h before the earliest finish, at the earliest
    finish and at the outcome.
  - The ntfy text names no passkey.
- **Vault page.** A banner with a countdown, Cancel for every other passkey,
  and Finish for the one that started it.
- **Files.**
  - Proxy: `internal/admin/actions.go`, `internal/admin/mutate.go`,
    `internal/store/store.go`, `internal/fetch/vaultstate.go`,
    `internal/audit/audit.go`, `internal/admin/assets/app.js` and
    `ui-flows.js`, `docs/formats.md`, `docs/seam.md`, `docs/ARCHITECTURE.md`.
  - Gate: `apps/web/src/server/proxy-vault-state.ts` and
    `notify/lock-alerts.ts`.
  - `docs/design/ui-states.md`.
  - `GLOSSARY.md`: security change, security delay, pending security change,
    finish tap.
- **Tests:**
  - **Proxy, with passkeys A and B that unlock:**
    - A's removal of B is pending, and B still signs;
    - B cancels, and A cannot start another change for 24 h;
    - with a test clock, A finishes after 24 h;
    - a finish is refused before 24 h, after the latest finish, from B, or
      after a cancel;
    - a restart keeps the pending change;
    - a pending add's passkey cannot sign;
    - the state MAC vectors hold with and without the member;
    - `audit verify` checks the three records.
  - **Gate:** a pending change in the vault state read sends one notice to
    every subscription and to ntfy at each step.
  - **Browser:** the banner, Cancel and Finish.
  - **e2e and canary.** A deployment with one passkey that unlocks still adds
    at once, so the canary's passkey offer is unchanged. A test that adds a
    second passkey that unlocks and then removes one needs the finish.
- **Depends on** fix 2. The wait protects only when the alert reaches a
  device the thief does not hold.
- **After it, in order:**
  1. a cancel while locked, built with the removal, while locked, of a
     passkey that approves only (C-cancel-while-locked);
  2. the recovery passkey, which needs fix 4;
  3. the other security changes: the ntfy topic, stopping another device's
     notifications, rotation, persons;
  4. lockdown, and self-hosted suspend.

**Fix 6. G8: a second witness against rollback (proxy, gate).**

- **Today** only the approver device's `localStorage` notices a lower
  `state_seq` (proxy D82), and an `audit.jsonl` with its tail cut off still
  verifies (proxy D52).
- **Change.** The vault state read gains `state_seq` and the number of vault
  audit log records. Both are plaintext, so it serves them while locked. The
  gate keeps the highest of each in SQLite, and sends a lock alert to every
  device when either goes down.
- **Files.** `proxy/internal/fetch/vaultstate.go`, `proxy/docs/seam.md` §7,
  `gate/apps/web/src/server/proxy-vault-state.ts`, a gate migration,
  `notify/lock-alerts.ts`.
- **Tests:**
  - the vault state read carries both values while locked;
  - a lower value sends one alert to every device.
- **Depends on** nothing. Root can restore the proxy's and the gate's data
  together, and root is the custodian.

**Fix 7. G9: say that anyone who knows the ntfy topic can post to it
(gate).**

- **Change.**
  - The copy says that anyone who knows the topic can read it and post to
    it, so an "all clear" on ntfy means nothing.
  - Optional: `SCRO_GATE_NTFY_TOKEN`, an access token sent with each post.
    ntfy documents access tokens; check whether they apply to your ntfy.sh
    topic.
- **Files.** `gate/README.md`, `gate/agent_docs/web.md` (the
  `SCRO_GATE_NTFY_URL` row). For the token: `gate/apps/web/src/server/config.ts`
  and `notify/notifier.ts`.
- **Tests** for the token:
  - `config.test.ts` takes valid values and refuses bad ones;
  - a notifier test sends `Authorization: Bearer`.
- **Depends on** nothing.

**Fix 8. G3: only a passkey that unlocks signs a policy version (gate).**

- **Built.** `policy.finish` (`gate/apps/web/src/server/vault/policy.ts`)
  verifies the assertion against the passkey read, then refuses a passkey
  that approves only with `403 unlocks_required`, for a policy version and a
  proposal's edits alike. The vault page offers only the passkeys that
  unlock for that tap. `unfreeze.finish`
  (`gate/apps/web/src/server/vault/lifts.ts`) makes the same check, and the
  proxy process does at `block.lift`, since lifting a block or a freeze early
  widens access.
- **Tests.** `gate/apps/web/src/server/vault/vault.test.ts`: a passkey that
  approves only signs in but gets `403 unlocks_required` at `policy.finish`
  and at the lift of a frozen branch; one that unlocks signs the version and
  lifts it. `proxy/internal/admin/blocks_test.go`: a lift of a block refuses a
  passkey that approves only.
- **The canary.** The canary box's runner passkey comes from a passkey offer
  and approves only. At start the runner reads its passkey's kind from
  `GET /v1/status`. A passkey that unlocks, such as the one
  `scro-proxy-testkit bootstrap` registers on a test instance, signs both of
  the run's policy versions. With one that approves only, the runner prints
  a vault page link for each version and waits for the person to sign it
  (`gate/agent_docs/canary.md`, "The runner's passkey").

## Review notes

The adversarial review of 2026-11-26 is applied in full, except where a line
below says otherwise. Numbers are the review's findings.

- **1.** Applied. A separate rule for how old a recovery passkey must be is
  not needed: adding the role always waits, and a lockdown cancels a pending
  role, so a role in force always predates the lockdown ([Kraken][kraken-gsl]).
- **4.** Applied. Mail also carries no lockdown link, because the mailbox is
  often the thief's. A removed passkey's devices keep getting security notices
  for the delay, instead of ending immediately with `Sessions.keepPasskeys` (G5).
- **20.** Applied as copy, plus an optional access token. ntfy's docs say
  "the topic is essentially a password" ([ntfy][ntfy]).
- **Settled design items.** Items A, D, E, F, G and H are settled in §12;
  items B and C were decided as Q4 and part of Q2 in §13.

## Spikes before build

1. PRF on a security key per platform: Safari on macOS and iOS, over USB and
   NFC; Chrome on Android; Windows Hello. NFC support on phones varies by
   platform (`gate/docs/design/scro.md` §9). R1's "minutes" rests on this.
2. The BE and BS flags each provider sets.
3. Whether each browser keeps the AAGUID under `attestation: "none"`.
4. Folding cancels made while locked into `state.json`, and `audit verify`
   over them. Answered (C-cancel-while-locked).

## When built

Update these:

- `GLOSSARY.md`, with §11's terms and the "setup code" entry.
- `decisions/`, with a file per decision the build makes. Append "(partly
  superseded by C-<name>)" to the entries this design changes: the gate's
  session and push
  decisions (gate D207 and D240; §6.5), the proxy's signers while locked
  (proxy D76 and D88; cancels while locked), and its rule of no recovery
  path, if Q5 is chosen (proxy D124).
- `proxy/docs/formats.md`:
  - record members `backup_eligible` and `recovery`;
  - the pending changes' member of the state MAC's canonical state;
  - the kinds `security.finish` and `security.cancel`.
- `proxy/internal/webauthn/verify.go`: the BE and BS checks (§6.1).
- `proxy/docs/seam.md` §7: `locked_by: "lockdown"`, and pending changes for
  the UI origin.
- `gate/apps/web/src/server/sessions.ts` and `notify/handlers.ts`: §6.5.
- `gate/docs/design/github-actions.md` §5.2, §5.3 and §6.2: rotation and
  offboarding are security changes, and sign-out per person keeps push.
- `proxy/docs/deploy.md` and `gate/docs/getting-started.md`, "Lost
  passkeys": the recovery passkey, platform settings, revoke first after a
  theft, and keep root's key off the phone.
- Copy that says "there is no recovery": `BackupPasskey.tsx`,
  `passkeys.tsx`, `login.tsx`.
- The agent skill: never offer to "recover" access.
- Passkey offers are adds. The canary's deployment keeps one passkey that
  unlocks, or offers stay exempt under `SCRO_PROXY_PASSKEY_OFFERS=on`. Check
  the e2e and the canary against it.

[webauthn]: https://www.w3.org/TR/webauthn-3/
[ntfy]: https://docs.ntfy.sh/publish/
[apple-sdp]: https://support.apple.com/en-us/120340
[apple-rk]: https://support.apple.com/en-us/109345
[apple-rc]: https://support.apple.com/en-us/102641
[apple-rc-sec]: https://support.apple.com/guide/security/account-recovery-contact-security-secafa525057/web
[apple-ar]: https://support.apple.com/en-us/118574
[apple-passkeys]: https://support.apple.com/en-us/102195
[wsj]: https://www.macrumors.com/2023/04/19/apple-responds-to-iphone-theft-recovery-key-report/
[bw-request]: https://bitwarden.com/help/request-and-grant-emergency-access/
[bw-contacts]: https://bitwarden.com/help/add-and-manage-trusted-emergency-contacts/
[1p-kit]: https://support.1password.com/emergency-kit/
[1p-codes]: https://support.1password.com/recovery-codes/
[1p-recovery]: https://support.1password.com/recovery/
[1p-restore]: https://agilebits.github.io/security-design/restore.html
[1p-leopard]: https://agilebits.github.io/security-design/leopard.html
[1p-prf]: https://1password.com/blog/encrypt-data-saved-passkeys
[google-app]: https://support.google.com/accounts/answer/7539956?hl=en
[google-rc]: https://support.google.com/accounts/answer/16590793?hl=en
[gpm-2024]: https://blog.google/technology/safety-security/google-password-manager-passkeys-update-september-2024/
[gpm-2022]: https://security.googleblog.com/2022/10/SecurityofPasskeysintheGooglePasswordManager.html
[identity-check]: https://9to5google.com/2025/01/29/google-pixel-identity-check/
[gh-recovery]: https://docs.github.com/en/authentication/securing-your-account-with-two-factor-authentication-2fa/recovering-your-account-if-you-lose-your-2fa-credentials
[argent-oz]: https://www.openzeppelin.com/news/argent-vulnerability-report
[safe-rh]: https://help.safe.global/en/articles/110656-account-recovery-with-safe-recoveryhub
[binance]: https://www.binance.com/au/support/faq/2de25ddf8c5b4f59adaebe9452f7b64b
[okx]: https://www.okx.com/help/why-cant-i-withdraw
[coinbase-vault]: https://help.coinbase.com/en/coinbase/getting-started/other/vaults-faq
[kraken-gsl]: https://support.kraken.com/articles/201396877-what-is-the-global-settings-lock-gsl-
[yubico]: https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-fido.html
[better-auth]: https://www.better-auth.com/docs/plugins/passkey
[mgm]: https://www.nbcnews.com/tech/security/mgm-las-vegas-hackers-scattered-spider-rcna105238
[retool]: https://retool.com/blog/mfa-isnt-mfa
[arup]: https://fortune.com/europe/2024/05/17/arup-deepfake-fraud-scam-victim-hong-kong-25-million-cfo/
[coinbase-insider]: https://www.theregister.com/2025/05/21/coinbase_confirms_insider_breach_affects/
[x-sdp-1]: https://x.com/BrandonButch/status/1750190462801965081
[x-sdp-2]: https://x.com/maxpostingx/status/2085192332039831907
[x-sdp-3]: https://x.com/kwargq/status/2082342773844234686
[x-sdp-4]: https://x.com/S8ufpx/status/1969118550645243919
[x-bw]: https://x.com/opsek_io/status/2125307250453684233
[x-1p-1]: https://x.com/lopp/status/2125717842347897240
[x-1p-2]: https://x.com/1Password/status/2125642686443258030
[x-lopp]: https://x.com/lopp/status/2055966810600853681
[x-gh]: https://x.com/ElitzaVasileva/status/2122300313180737752
[x-singhai]: https://x.com/singhai/status/2119981560212709467
[x-cb-1]: https://x.com/jonaskadeX/status/2115200393059979386
[x-cb-2]: https://x.com/zachxbt/status/1867519447801459165
[x-palisec]: https://x.com/palisecagents/status/2125898609245782498
[x-zodiac]: https://x.com/Elikrypt/status/2117601676739695050
[x-sanctum]: https://x.com/sanctumso/status/2120235548342161846
[x-se-1]: https://x.com/T3chFalcon/status/2074975541959016451
[x-se-2]: https://x.com/TheHackersNews/status/2085792755893350850
[x-se-3]: https://x.com/Watchdog_MP/status/2116549250054082933
