# Design review, 2026-11-26

Checked at `1fd7e43`; no UI file changed through `c791c04`. Report only: no product code, no `DECISIONS.md` entry.

Surfaces: the vault page (`proxy/internal/admin/assets/`), the gate app on the UI origin (`gate/apps/web/`), and the CLI (`gate/apps/cli/`). Every screen was captured headless at 390×844 (phone) and 1280×900 or 1280×800 (computer); the vault page in light and dark, the gate app in light:

- Vault page: `proxy/e2e/browser/run.sh OUT` with `CI` unset, all 57 states of `browser.mjs`. The unlock card, which no state captures, was captured with a mocked `/v1/status` (F8).
- Gate app: a scratch copy of `gate/apps/web/browser/axe.browser.ts` whose `audit()` takes a full-page screenshot in place of axe, all 32 states.
- Both walks were run a second time to measure each phone screen: words of visible text, visible controls, page height, and where the primary button sits. "Primary at 3,662 px" means the person scrolls 3,662 px of a 844 px screen to reach it.

The screenshots each finding cites are in `docs/reviews/design-review-2026-11-26/` (phone, light, full page, 128 colors). The rest are not committed; the two walks above rebuild them.

**Top findings.**

- The approval on the vault page, the screen a person meets most, puts "Approve with passkey" at 3,662 px, under 374 words that include raw JSON pointers, a body HMAC and headers (F1). The person then meets a second and a third "approve" for one decision (F2).
- The vault page and the gate app offer controls whose moment has passed: warnings for a decision already made, Renew on a token with 29 of 30 days left, a passkey tap for a proposal that changes nothing, a disabled Remove (F3, F10, F13, F17).
- Errors describe the next step instead of offering it: a refused approval is a dead end with no button (F4); "Turn them on from the approvals page" (F16); the CLI's "Paste the setup command the vault page prints" (F20).
- The token reaches the agent machine as a 629-word, 3,972 px setup command on a phone (F12). The proxy already stores only the token's `secret_hash`, so the agent machine can make its own secret and the token never needs to travel (decision D2).

## 1. Guidelines applied

**Google.** No Google or Gemini design-review skill was found. The research searched the `google`, `google-gemini`, `google-labs-code`, `gemini-cli-extensions`, `GoogleChrome`, `material-components`, `firebase` and `android` GitHub orgs with `gh search repos` and `gh search code "design review"`, and the web. The closest Google-authored item is gemini-cli's [`string-reviewer` skill](https://github.com/google-gemini/gemini-cli/blob/main/.gemini/skills/string-reviewer/SKILL.md), a UI-string review written for gemini-cli's own strings; its "one-step rule" ("Pair every error message with exactly one immediate path to a fix") matches the owner's concern about errors and is applied in F4, F18 and F20. Google Chrome's [modern-web-guidance](https://github.com/GoogleChrome/modern-web-guidance) has two UX guides (noise reduction, form factors) but is mostly about implementation. Google's [stitch-skills](https://github.com/google-labs-code/stitch-skills) and demolab's [gemini-frontend-design](https://github.com/google-gemini/demolab/blob/main/skills/gemini-frontend-design/SKILL.md) generate designs; they do not review them.

**Considered:** [Vercel's Web Interface Guidelines](https://vercel.com/design/guidelines), also packaged as the agent skill [`web-design-guidelines`](https://github.com/vercel-labs/agent-skills/tree/main/skills/web-design-guidelines): a checklist with one anchor per rule, strong on errors and form details, silent on what a screen should hold. [Apple's HIG](https://developer.apple.com/design/human-interface-guidelines/): sharp rules for buttons, alerts and onboarding, written for native apps; Apple has no current HIG page for home-screen web apps. [Material 3](https://m3.material.io/): its pages render client-side and could not be read as text. [GOV.UK's error messages](https://design-system.service.gov.uk/components/error-message/#be-clear-and-concise): concrete, built for forms. [Impeccable](https://github.com/pbakaus/impeccable), the most-starred agent design-review skill: it scores Nielsen's heuristics but needs its own sub-agents and detector CLI.

**Applied:**

- **Web surfaces: [NN/g's 10 usability heuristics](https://www.nngroup.com/articles/ten-usability-heuristics/)**, with NN/g's [progressive disclosure](https://www.nngroup.com/articles/progressive-disclosure/) and [error-message guidelines](https://www.nngroup.com/articles/error-message-guidelines/) for depth. It is the only source that covers all five of the owner's concerns, its anchors are stable per heuristic, and it is not tied to a platform, so it fits the home-screen app and the vault page alike. Apple's HIG is cited beside it where an iPhone rule is sharper (one or two prominent buttons per view; tab bars).
- **CLI: [the Command Line Interface Guidelines](https://clig.dev/)**, the standard reference for CLI output and errors.
- No source decides which tasks belong on a phone. §3 rests on [NN/g's mobile UX](https://www.nngroup.com/articles/mobile-ux/) ("Content and feature prioritization is key") and on how often each task comes.

## 2. Passkey prompts per flow

The owner's principle: scro must not train people to approve passkey prompts by reflex. The research behind it:

- **A prompt seen often stops being read.** In fMRI, attention to a security warning dropped sharply after the second exposure; warnings that change appearance held attention longer ([Anderson et al., CHI 2015](https://scholarsarchive.byu.edu/facpub/9306)). The design of the prompt, not its presence, set how often people clicked through: 70.2% for Chrome's SSL warning against about a third for Firefox's ([Akhawe and Felt, USENIX Security 2013](https://www.usenix.org/conference/usenixsecurity13/technical-sessions/presentation/akhawe)). Drawing attention to the field that decides made informed decisions two to three times as likely ([Bravo-Lillo et al., SOUPS 2013](https://www.microsoft.com/en-us/research/publication/your-attention-please-designing-security-decision-uis-to-make-genuine-risks-harder-to-ignore/)).
- **People approve to make prompts stop.** Push bombing works "until the user either approves the request by accident or out of annoyance"; number matching counters it by "requiring access to the login screen to approve requests" ([CISA fact sheet, 2022](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implement-number-matching-in-mfa-applications-508c.pdf)). The 2022 Uber breach went this way, by the attacker's account: an hour of pushes, then a message posing as IT ([TechCrunch](https://techcrunch.com/2022/09/19/how-to-fix-another-uber-breach)). Microsoft keeps a plain Approve only where "the prompt only shows on the device that initiated the sign in" ([Microsoft Learn](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-mfa-number-match)).
- **Consent asked in bulk protects nobody.** 17% of Android users paid attention to permissions at install ([Felt et al., 2012](https://www2.eecs.berkeley.edu/Pubs/TechRpts/2012/EECS-2012-26.html)). "Do not use confirmation dialogs for routine actions"; "if you warn people too much, they stop paying attention" ([NN/g](https://www.nngroup.com/articles/confirmation-dialog/)). Apple: ask "when people first access the specific function" ([HIG, onboarding](https://developer.apple.com/design/human-interface-guidelines/onboarding#Additional-requests)).
- **The passkey tap proves presence, not reading.** User verification "locally authorizes" the operation ([WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/)); the intent has to come from the page's own screen. FIDO's guidance: "Use proven passkeys messaging and icons before and after OS dialogs" ([Passkey Central](https://www.passkeycentral.org/design-user-journeys/principles)).

The rules this review applies: a prompt appears only after the person chose to act; an optional step is first a plain choice with no passkey button; each prompt names its verb and shows what it signs; no prompt for a change with no effect; fewer prompts per flow.

Counted from the code: `tapSteps(n)` and each `signed()` or `tap()` call in `proxy/internal/admin/assets/app.js`, each `approve` label in its ceremony table, and the gate's hand-offs. "Buttons" counts the in-page buttons a person presses for the flow before and between the OS passkey prompts.

| Flow | How often | OS passkey prompts | Approve-like buttons | Cut |
|---|---|---|---|---|
| Approve a request | several a day | 1 | 2: "Approve on the vault page" (UI origin), "Approve with passkey" (vault page) | Keep the tap; rename the first button (F2) |
| Deny, deny all from an agent | daily | 0 | — | — |
| Unlock the vault | each window, 24 h by default (C154) | 1 | 2: "Unlock for 1 d", "Approve with passkey" in the tap dialog | Label the dialog button "Unlock with passkey" (F2) |
| Sign in to the gate app | each 24 h idle (C154) | 1 | 2: "Sign in on the vault page", "Sign in with passkey" | Fold the signed rows (F7) |
| Extend, Lock | as needed | 1 each | 2 each | Verb labels (F2) |
| Renew a token | each token lifetime, 30 d now (C159) | 1 | 2 | Offer Renew only when it gains time (F10) |
| Mint a token | per agent machine | 1 | 2 | — |
| Mint again like this | after a lost env file or an expiry | 2 (mint, then revoke) | 3 | One `token.replace` change: 1 prompt (D3) |
| Store one credential | rare | 2 (read the vault key, sign the put) | 3 | Keep: the second signs the sealed secret's hash, which needs the first |
| `.env` import, intake seal | rare | 2 for up to 32 credentials | 3 | Keep |
| Sign a policy version or an agent's proposal | rare | 1 | 2 | No prompt for a proposal that changes nothing (F13) |
| Lift an agent block or a frozen branch | rare | 1 | 2 | — |
| Add a passkey that unlocks / approves only | once or twice | 4 / 3 | 5 / 4 | Keep: rare |
| Set up the vault, then unlock | once | 2 + 1 | 3 + 2 | Setup leaves the vault unlocked: 2 (D7) |
| **First run, end to end** (setup, unlock, store the GitHub token, mint, sign in, sign policy version 1, first approval, backup passkey) | once | **13** | 21 | 12 with D7; the backup passkey's 4 already moved after the first approval (C155) |
| **A morning** (unlock, sign in, first approval) | daily | **3** | 6 | Verb labels; F1 puts the third on the first screen |

Three patterns teach the reflex:

1. **Every vault-page change ends in a dialog whose button says "Approve with passkey"** (`tap()` in `app.js`, its default `approveLabel`): unlock, extend, lock, renew, revoke, mint, label, CIDRs, credentials, folders. Only the gate ceremonies (`Sign this version with passkey`, `Lift the block with passkey`, `Sign in with passkey`) and the passkey taps name their verb. A button that names what it does is the cheapest varied cue scro has (F2).
2. **The approval says "Approve" three times for one decision**: the UI origin's "Approve on the vault page", the vault page's "Approve with passkey", then the OS prompt (F2).
3. **Prompts the person did not choose**: Mint again's revoke tap follows the mint unasked, from a checkbox ticked by default (F11); a proposal that changes nothing offers "Sign on the vault page to apply" as its primary action (F13); Renew stays offered when it adds a day (F10).

What already holds the line: each tap dialog lists "What this tap signs"; the widening changes need a second confirmation (`danger` in `tap()`); multi-tap flows say "Passkey tap 1 of 2" (`tapSteps`); the backup passkey is a link, not a passkey button, until the person chooses it (C155).

## 3. Phone or computer

| Task | Belongs on | Why | Today |
|---|---|---|---|
| Approve or deny, block an agent | phone | a notification, one decision, minutes matter | both; the vault page's approval is not phone-first (F1) |
| Unlock, extend, lock | phone | daily; Lock is the kill switch | both |
| Sign in to the gate app | phone | | both |
| Read and sign an agent's proposal | phone | short, one decision | both |
| Renew or revoke a token | phone | one tap | both, under 8 controls per token (F10) |
| Mint a token | the agent machine starts it, the phone taps | the token must end up on the machine | the phone shows a 3,972 px setup command to carry over (F12) |
| Set up the vault | phone, from `scro-host setup-code --qr` (C150) | the first passkey is the phone's | both |
| Store a credential | computer | the secret is made on the provider's site and pasted; the form has 15 to 26 controls | both |
| `.env` import, `scro import` | computer, tap on the phone | the files and the CLI are there | both |
| Onboarding, editing a policy | computer | owner names, ids, a 1,985-word policy table | both; the policy page scrolls sideways on a phone (F15) |
| Folders, source CIDRs, audit log | computer | rare, dense | both |

Neither surface shows only its own tasks. On a phone, the vault page offers all five tabs at full density and the gate app offers the full policy table and onboarding. The cut that keeps every task reachable: on a phone, show the phone tasks and put the rest under "More" (D5). Nothing moves a passkey ceremony off the vault origin (C3): a task done on the computer still taps on the vault page, which the computer opens.

## 4. Findings, most frequent screen first

### F1. The vault page's approval: Approve at 3,662 px

- **Screen:** every approval's ceremony, `#approval=<id>`. [vault-approval-once.png](design-review-2026-11-26/vault-approval-once.png), [vault-approval-grant.png](design-review-2026-11-26/vault-approval-grant.png) is the same at 3,587 px.
- **Breaks:** [NN/g, progressive disclosure](https://www.nngroup.com/articles/progressive-disclosure/): "defers advanced or rarely used features to a secondary screen"; [NN/g heuristic 8](https://www.nngroup.com/articles/ten-usability-heuristics/#toc-8-aesthetic-and-minimalist-design-8): "Interfaces should not contain information that is irrelevant or rarely needed".
- **Measured:** 374 words, page 3,754 px, "Approve with passkey" at 3,662 px. Above it, in order: the same-machine warning, the gate's view (action, mode, repo, PR, base, head), "Written on GitHub", "What scro looked up", "Request" (agent, method, both URLs, body HMAC, body cut, token, owner), **"Also signed"** (15 rows such as `/facts/0/code true`, `/facts/0/key pr:octo/hello#12:base`, …), the seven record checks, "From the proxy process" (asked at, waiting, headers), and "From the gate, not signed". The gate app pins its own Approve to the first screen (gate D281, `phone.browser.ts`); the vault page has no such check.
- **Change:** first screen: the gate's first view section (what the request does, on which target), one line "7 of 7 checks against the proxy process's record match" (red and expanded when one fails), the "From the gate, not signed" first-time line, and "Approve with passkey". Below it, one disclosure, "Everything the passkey signs": the remaining view sections, Request, Also signed, headers. A grant choice stays above the button. Add the gate's 390×844 Approve assertion to `browser.mjs`. Decision D1: rendering §5.5 of `proxy/docs/vault-relay.md` says the gate "cannot hide a leaf"; a fold the page owns keeps that rule, but it is the owner's call.

### F2. Three "approve" steps for one approval, and one generic label for every tap

- **Screen:** [gate-17-approval.png](design-review-2026-11-26/gate-17-approval.png), [gate-17-approval-laptop.png](design-review-2026-11-26/gate-17-approval-laptop.png), [vault-extend-tap.png](design-review-2026-11-26/vault-extend-tap.png).
- **Breaks:** [Anderson et al., CHI 2015](https://scholarsarchive.byu.edu/facpub/9306), habituation after the second exposure; [NN/g, confirmation dialogs](https://www.nngroup.com/articles/confirmation-dialog/): "Do not use confirmation dialogs for routine actions"; [Apple HIG, alerts](https://developer.apple.com/design/human-interface-guidelines/alerts#Buttons): button titles are verbs that name the result.
- **Today:** the UI origin's "Approve on the vault page" approves nothing: it opens the vault page, where "Approve with passkey" opens the OS prompt. On a phone and on a 1280 px screen the first button's label wraps to four lines. Every vault-page change ends in the same "Approve with passkey" dialog button.
- **Change:** the UI origin's button becomes "Review and approve" (one line; the key icon stays); the only button labelled Approve is the one that signs. `tap()` takes the change's verb as its button: "Unlock with passkey", "Extend with passkey", "Revoke with passkey", "Mint with passkey", "Renew with passkey". The prompt line under it, "Approve, then follow your device's passkey prompt.", becomes "Then confirm with your passkey."

### F3. A decided approval keeps the warnings for the decision

- **Screen:** [gate-19-approval-approved.png](design-review-2026-11-26/gate-19-approval-approved.png), [gate-20-approval-agent-blocked.png](design-review-2026-11-26/gate-20-approval-agent-blocked.png), [vault-approval-once-done.png](design-review-2026-11-26/vault-approval-once-done.png).
- **Breaks:** [NN/g heuristic 8](https://www.nngroup.com/articles/ten-usability-heuristics/#toc-8-aesthetic-and-minimalist-design-8): "Interfaces should not contain information that is irrelevant or rarely needed"; the owner's "no control whose moment has passed".
- **Today:** after Approve or Deny the gate page still shows "A first time. Read this one closely." After the tap, the vault page shows "Approved" over the red "You are approving from the machine (or network) the agent runs on" and the whole signed change, 396 words, 3,818 px. The next pending approval (the run had two) is not offered.
- **Change:** a decided approval shows its outcome, what it covered and, when one waits, "Next: label.manage from ci-runner". The vault page's done view shows the outcome, the backup-passkey ask while it applies (C155), and "Back to scro"; the warning and the signed rows go.

### F4. A refused approval is a dead end

- **Screen:** [vault-refused-gone.png](design-review-2026-11-26/vault-refused-gone.png); also `refused-mismatch` (308 words) and `refused-invalid`.
- **Breaks:** [NN/g heuristic 9](https://www.nngroup.com/articles/ten-usability-heuristics/#toc-9-help-users-recognize-diagnose-and-recover-from-errors-9): "plain language (no error codes)"; [NN/g error-message guidelines](https://www.nngroup.com/articles/error-message-guidelines/#toc-communication-guidelines-2): "Offer constructive advice".
- **Today:** "No tap: this page refuses to sign it. The proxy process holds no record of this request: it keeps each for 1 h, and none across a restart. Deny it on scro, or let the agent run the request again." Then the full signed change, 3,161 px, and no button and no link. The failed check reads "✗ The proxy process holds a record of this request", a positive sentence with a cross.
- **Change:** one sentence, then the actions: "scro no longer has this request, so it cannot be approved." Buttons: "Deny on scro" (the approval on the UI origin) and "Back to scro". Drop the signed rows from a refused page. Phrase failed checks as what failed: "No record of this request".

### F5. The approvals queue repeats the heaviest control on every card

- **Screen:** [gate-16-approvals.png](design-review-2026-11-26/gate-16-approvals.png). 87 words, 6 controls.
- **Breaks:** [Apple HIG, buttons](https://developer.apple.com/design/human-interface-guidelines/buttons#Style): "Keep the number of prominent buttons to one or two per view".
- **Today:** each agent card carries "Deny all from laptop for 1 h", the same control the approval page has. The intro is two sentences.
- **Change:** a card is one link to its approval; "Deny all" stays on the approval page, where the person has read what the agent asked. Cut the intro to nothing or to "Requests waiting for you."

### F6. The gate app's navigation on a phone

- **Screen:** every gate screen; [gate-29-overview.png](design-review-2026-11-26/gate-29-overview.png).
- **Breaks:** [Apple HIG, tab bars](https://developer.apple.com/design/human-interface-guidelines/tab-bars): "Use a tab bar to support navigation"; [NN/g, mobile UX](https://www.nngroup.com/articles/mobile-ux/): "Content and feature prioritization is key".
- **Today:** five top tabs, "Passkeys" against the right edge at 390 px. The overview repeats the same five as cards.
- **Change:** on a phone, a bottom tab bar of three: Approvals (the landing page), Activity, More (Policy, Proposals, Passkeys). The overview keeps only what needs the person (the backup-passkey ask, open proposals) or goes.

### F7. The sign-in ceremony shows a nonce

- **Screen:** [vault-signin.png](design-review-2026-11-26/vault-signin.png), [gate-02-sign-in.png](design-review-2026-11-26/gate-02-sign-in.png).
- **Breaks:** [NN/g heuristic 2](https://www.nngroup.com/articles/ten-usability-heuristics/#toc-2-match-between-the-system-and-the-real-world-2), the person's words, not the system's; [NN/g, progressive disclosure](https://www.nngroup.com/articles/progressive-disclosure/): "defers advanced or rarely used features to a secondary screen".
- **Today:** 105 words; "What the passkey signs: Change `ui.session`", "Also signed `/nonce dHuCiZCXnq…`", and a "From the gate, not signed" box. "Sign in with passkey" at 848 px, under the 844 px first screen.
- **Change:** "Sign in to scro at scro.example" and the button on the first screen; the change and the nonce under the same disclosure as F1.

### F8. The vault page's header and unlock card

- **Screen:** every vault screen; [vault-vault-passkeys.png](design-review-2026-11-26/vault-vault-passkeys.png) shows the header.
- **Breaks:** [NN/g heuristic 8](https://www.nngroup.com/articles/ten-usability-heuristics/#toc-8-aesthetic-and-minimalist-design-8): "Interfaces should not contain information that is irrelevant or rarely needed".
- **Today:** the header shows "state 29" (the number varies) on every screen, the `state_seq` counter, which the page already turns into a warning when it goes down (`checkStateSeq`). The unlocked card holds Extend and "Lock now" with two hint paragraphs, and the header repeats Extend and Lock on every other tab. The unlock card itself is good: one select, one button that names the window ("Unlock for 1 d").
- **Change:** drop "state N" from the header; keep the warning. In the unlocked card, cut the two paragraphs to the line "Agents' requests go on until then." Keep Lock in the header: it is the kill switch.

### F9. Lock alerts link to the right place; the message still describes it

- **Where:** `gate/apps/web/src/server/notify/lock-alerts.ts`. The notification opens the vault origin, so the tap leads to Unlock. Its body ends "Unlock it on the vault page.", which the tap does. Fine as is; listed because it is the pattern the passkey-list error lacks (owner's note 5, being fixed elsewhere): when the cause is a locked vault, link the unlock.

### F10. The tokens list: eight controls per token, a preview that reads as a second expiry, no creation date

- **Screen:** [vault-window-notice.png](design-review-2026-11-26/vault-window-notice.png) (4 tokens, 33 controls, 328 words); the owner's screenshot of two "Mac / zeppelin-claude" tokens.
- **Breaks:** [Apple HIG, buttons](https://developer.apple.com/design/human-interface-guidelines/buttons#Style): "Keep the number of prominent buttons to one or two per view"; [NN/g, progressive disclosure](https://www.nngroup.com/articles/progressive-disclosure/): "defers advanced or rarely used features to a secondary screen"; [NN/g heuristic 6](https://www.nngroup.com/articles/ten-usability-heuristics/#toc-6-recognition-rather-than-recall-6), recognition rather than recall.
- **Today (`renderTokens` in `app.js`):** each row has a lifetime select, Renew, Show setup lines, Mint again like this, Edit credentials, Edit label, Edit source CIDRs and Revoke. Under Renew, "Expires about 26 Nov 2026 at 06:33." is what Renew would set (`expiresAbout`), under the real "Expired 25 Nov at 18:04". "Last used for these credentials" names the select's remembered lifetime (D132) and reads as a usage time. A row has no creation date, though `created_at` is in the token list. Renew is offered on a token with 29 of 30 days left.
- **Change:** a row shows label, agent id, the status chip, "Created 25 Nov 18:04 · Expires 26 Nov 06:33", and where it works from. One action by state: expired or within a day of its end, "Renew for 30 d" (the lifetime and new end go in the tap dialog, not under the row); otherwise none. The rest under "More": Show setup lines, Mint again, Edit credentials, Edit label, Edit source CIDRs, Revoke. Drop "Last used for these credentials".

### F11. Mint again like this: a second prompt the person did not ask for

- **Screen:** [vault-mint-again.png](design-review-2026-11-26/vault-mint-again.png), [vault-mint-again-revoke-tap.png](design-review-2026-11-26/vault-mint-again-revoke-tap.png); the owner's notes 3 and 4.
- **Breaks:** [Anderson et al., CHI 2015](https://scholarsarchive.byu.edu/facpub/9306), habituation after the second exposure; [NN/g, confirmation dialogs](https://www.nngroup.com/articles/confirmation-dialog/): "Do not use confirmation dialogs for routine actions"; [NN/g heuristic 1](https://www.nngroup.com/articles/ten-usability-heuristics/#toc-1-visibility-of-system-status-1), visibility of system status.
- **Today:** "Revoke token … once the new one is minted" is ticked by default (`index.html`, `token-again-revoke`); its hint says "Its own passkey tap, after the mint's". The submit button says "Mint token" and does not say it takes two prompts; "Passkey tap 1 of 2" appears only in the first tap dialog. The lifetime copies the old token's (`mintAgain`: "the lifetime choice closest to t's"), so an 8 h token is minted again for 8 h, against C159's rule that the mint form starts at the maximum.
- **Change:** one change, `token.replace`, that mints the new token and revokes the old one with one prompt (D3). Until then: the submit button says "Mint and revoke the old: 2 passkey taps", and the old token's dialog never shows a passkey button once its tap is done. Start the lifetime at the maximum (D4).

### F12. The setup command, from a phone to the agent machine

- **Screen:** [vault-minted-setup-command.png](design-review-2026-11-26/vault-minted-setup-command.png) (629 words, 3,972 px, 22 controls), [vault-mint-request.png](design-review-2026-11-26/vault-mint-request.png); the owner's note 6: copying through iPhone Mirroring did not reach the Mac's clipboard.
- **Breaks:** [NN/g, mobile UX](https://www.nngroup.com/articles/mobile-ux/), prioritize per device; [CISA, number matching](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implement-number-matching-in-mfa-applications-508c.pdf) for the code that ties an approval to the screen that started it; owner's "safety must stay practical".
- **Today:** after the mint, the phone shows a heredoc several screens long with the CA certificate and the token, to move "over a channel you already trust with secrets, such as an SSH session or a password manager". The token passes through a phone screen, a clipboard and whatever channel the person picks. `scro mint-request` (C150) prints a QR code that fills the mint form and then exits.
- **Change, decision D2:** the token's secret is made on the agent machine and never travels.
  1. `scro mint-request` makes the secret, keeps it in memory, and puts `sha256(secret)` in the link, beside the agent id, CIDR and host. It prints the QR code and a short code derived from the hash, then waits.
  2. The vault page shows the proposed values and the same short code, and asks the person to check it matches the terminal (the passkey offer does this with 8 digits). The person ticks credentials and taps once; `token.mint` signs the hash.
  3. The CLI polls the proxy listener with its own token until the mint answers, then writes the env file and the CA itself, and says "Done: this machine uses scro." No setup command, no clipboard.
- **Why it is cheap:** the proxy already stores only `SecretHash` (`tokenMint` in `proxy/internal/admin/mutate.go`, `HashSecret` in `proxy/internal/store/token.go`), and the invariant "no route returns a capability token after mint" holds better than today, since no route ever returns one.
- **Trade-off:** today a hostile mint link (an agent can write one, C150) yields a token whose secret appears on the person's phone; the attacker gets nothing unless the person hands it over. With the hash in the link, approving a hostile link hands its author a working token. The short code is what stops that: the person must read it off the terminal of the machine in front of them. First-use binding (C159) does not help, since the author's machine is the first to use it. Whoever already runs as the agent machine's user gains nothing new: that user can read `~/.config/scro/env` today.
- **An agent on the machine** can write a mint request today (C150) and could start one with D2 too; it would then hold the token it asks for. The vault page already lists each proposed value, ticks no credential and names an agent id that a stored token has; the person still reads those before the tap. An agent that runs as the env file's OS user can read the env file today, so it gains nothing; one that runs as another user gains a token only if the person approves its request.
- The CA and the placeholders the setup lines also carry are public; the CLI can fetch them through the proxy once its token works. Unverified: whether the agent host serves them today.

### F13. A proposal that changes nothing still asks for a passkey

- **Screen:** [gate-14-proposal.png](design-review-2026-11-26/gate-14-proposal.png).
- **Breaks:** [Anderson et al., CHI 2015](https://scholarsarchive.byu.edu/facpub/9306), habituation after the second exposure; [NN/g, confirmation dialogs](https://www.nngroup.com/articles/confirmation-dialog/): "Do not use confirmation dialogs for routine actions"; owner's "nothing that is no longer needed".
- **Today:** "Edit 1 AddGateLabel deploy-* — Changes nothing", "No change in effect: every request gets the same answer as before.", then the primary "Sign on the vault page to apply".
- **Change:** when nothing changes in effect, the primary action is "Close: no change in effect", which rejects without a tap; signing stays under a disclosure for the person who wants the edit recorded.

### F14. Onboarding keeps every finished step open

- **Screen:** [gate-07-onboarding-review.png](design-review-2026-11-26/gate-07-onboarding-review.png): 548 words, 36 controls, 3,349 px, "Sign on the vault page" at 3,240 px. [vault-policy-first.png](design-review-2026-11-26/vault-policy-first.png): the vault page's version 1, 1,268 words.
- **Breaks:** [NN/g, progressive disclosure](https://www.nngroup.com/articles/progressive-disclosure/): "defers advanced or rarely used features to a secondary screen"; [NN/g heuristic 6](https://www.nngroup.com/articles/ten-usability-heuristics/#toc-6-recognition-rather-than-recall-6), recognition rather than recall.
- **Today:** steps 1 to 3 stay expanded after their check mark, the CI warning included. Step 2 asks the person to type each owner's credential id into a text field with a Check button, while the page already lists "Ids scro knows: github-main (octo bot)" from the credential read (C149).
- **Change:** a finished step folds to one line ("Owners: octo, acme · Edit"). The credential id is a select of the ids the credential read gives, each with its display label. Onboarding is a computer task (§3).

### F15. The policy page on a phone: 17,004 px and a sideways scroll

- **Screen:** [gate-08-policy-top.png](design-review-2026-11-26/gate-08-policy-top.png) (the first 1,700 px).
- **Breaks:** the vault page's own browser check, which fails on any horizontal scroll (`capture` in `proxy/e2e/browser/browser.mjs`); [NN/g, mobile UX](https://www.nngroup.com/articles/mobile-ux/); [NN/g, progressive disclosure](https://www.nngroup.com/articles/progressive-disclosure/): "defers advanced or rarely used features to a secondary screen".
- **Measured:** 1,985 words; the document is 412 px wide at a 390 px viewport, on the policy, its draft, its review and the signed AWS policy. The cause in the screenshot: "Version 1, signed by 84EfM0mvALDx_u2t73uj2XJ55YugZbuHzFQJ6mtR93I" does not wrap. In view mode every action category is open; D257 folds them only while editing.
- **Change:** name the passkey that signed (its name from the passkey read) and let ids break. Fold the categories in view mode too, each with its counts ("Pull requests · 8 actions, 16 rules"). Add the gate's horizontal-scroll check, which `browser.mjs` already makes for the vault page, to the gate's browser tests.

### F16. The gate's Passkeys page describes actions it could offer

- **Screen:** [gate-30-passkeys.png](design-review-2026-11-26/gate-30-passkeys.png): 227 words, 3 controls.
- **Breaks:** [NN/g heuristic 8](https://www.nngroup.com/articles/ten-usability-heuristics/#toc-8-aesthetic-and-minimalist-design-8): "Interfaces should not contain information that is irrelevant or rarely needed"; [NN/g error-message guidelines](https://www.nngroup.com/articles/error-message-guidelines/#toc-communication-guidelines-2): "Offer constructive advice".
- **Today:** "No device gets notifications. Turn them on from the approvals page." Four paragraphs explain sessions, notification devices and their 30-day end.
- **Change:** a "Turn on notifications on this device" button where the sentence is. One line per section; the rest under the existing info hints.

### F17. The vault page's Passkeys tab offers a Remove that cannot work

- **Screen:** [vault-vault-passkeys.png](design-review-2026-11-26/vault-vault-passkeys.png).
- **Breaks:** owner's "no control whose moment has passed"; [NN/g heuristic 8](https://www.nngroup.com/articles/ten-usability-heuristics/#toc-8-aesthetic-and-minimalist-design-8): "Interfaces should not contain information that is irrelevant or rarely needed".
- **Today:** the only passkey shows a disabled "Remove" and "The only passkey cannot be removed. Add another first." The page also stacks a 3-sentence intro and two warning banners above the list.
- **Change:** no Remove until removing is possible. One banner: "Only one passkey opens this vault. Add a second." with the Add passkey button inside it.

### F18. Error banners: a code and a described retry

- **Where:** `showError` in `app.js`; every vault-page error.
- **Breaks:** [NN/g heuristic 9](https://www.nngroup.com/articles/ten-usability-heuristics/#toc-9-help-users-recognize-diagnose-and-recover-from-errors-9): "plain language (no error codes)"; [NN/g error-message guidelines](https://www.nngroup.com/articles/error-message-guidelines/#toc-communication-guidelines-2): "Offer constructive advice".
- **Today:** "Not done: the passkey prompt was cancelled or timed out. Nothing changed; try again." over the code `passkey_cancelled` in monospace. No error carries an action.
- **Change:** the code goes under a "Details" disclosure. Errors with a known next step carry it as a button: a cancelled prompt, "Try again"; `vault_locked`, "Unlock"; a gone approval, F4's buttons.

### F19. Vault setup

- **Screen:** `vault-setup` (195 words, button on the first screen). Good: one form, says "Takes two passkey taps". After it, "The vault is set up and locked. Next: unlock it." describes the next step as text; it should be the Unlock button, or no step at all (D7).

### F20. The CLI

- **Breaks:** [clig.dev, errors](https://clig.dev/#errors): "Catch errors and rewrite them for humans"; [clig.dev, output](https://clig.dev/#output): "Suggest commands the user should run"; [clig.dev, help](https://clig.dev/#help): "Display concise help text by default".
- **Errors print runtime strings and name variables instead of the command.** `scro whoami` in a shell without the env file: "Could not reach scro at https://scro.agent: getaddrinfo ENOTFOUND scro.agent" or Bun's "ECONNREFUSED: Unable to connect. Is the computer able to access the url?", then "Set HTTPS_PROXY to the proxy process (with your capability token) and SSL_CERT_FILE or NODE_EXTRA_CA_CERTS to the proxy CA." Change: "This shell does not use scro. Run the command as `scro run -- <command>`." `scro run` without an env file: "Paste the setup command the vault page prints for this machine's capability token first: it writes the env file" (no period). Change: "This machine has no capability token yet. Run `scro mint-request --agent NAME --vault-host HOST`."
- **Help:** fourteen subcommands, several with a paragraph as their one-line summary (`propose`, `import`, `run`, `doctor`, `mint-request`), commands for agents and commands for the person mixed, and the description "the GitHub policy gate", though the CLI covers AWS, `import` and `run`. Change: two groups, "For agents" (whoami, actions, policy, can, propose, proposals, approvals, wait, mcp) and "For you" (mint-request, run, import, setup, github, doctor); one line each; the paragraph moves to `scro <command> --help`.
- **`scro mint-request` exits after printing**; with D2 it waits for its token and writes the env file.

## 5. Scope decisions

Each deliberate, not an oversight.

- **No change to which actions ask.** The policy defaults are product design; the earlier review (`security-friction-review-2026-11-25.md` §7) covers them.
- **Session and window lengths stay as C154 set them.** The morning's two taps (unlock, sign in) are counted in §2, not re-argued.
- **The vault page's dark mode and both surfaces' computer layouts were captured and skimmed, not reviewed shot by shot.** axe runs on them in the browser checks; no layout fault showed beyond those named. The gate app's dark mode was not captured.
- **The owner's note 5** (the passkey-list error while locked) is left to the worker fixing it; F9 and F18 state the pattern.
- **The credential, `.env` import and intake forms** (computer tasks, 386 to 555 words) are not itemized: §3 moves them off the phone's first level, and their wording needs its own pass.
- **iOS home-screen behavior is not verified on a device**: how the installed gate app opens the vault origin and comes back. The screenshots are headless Chromium.

## 6. Decisions for the owner

1. **D1. Fold the vault page approval's signed details under one disclosure the page owns, with Approve on the phone's first screen?** Recommend yes. The record checks stay on the first screen, and they verify the signed request against the proxy process's record; the folded rows are the gate's labels and facts, which a lying gate could misstate anyway.
2. **D2. Make the token's secret on the agent machine: `scro mint-request` puts its hash in the link, the person matches a short code and taps once, and the CLI writes its own env file?** Recommend yes. Trade-off in F12: a hostile link the person approves would hand its author a token; the short code is the guard. It removes the setup command, the clipboard and the phone's copy of the token.
3. **D3. Replace Mint again's two taps with one `token.replace` change that mints and revokes together?** Recommend yes. It amends C142's "no new action". With D2, Mint again becomes a mint request from the machine that replaces the old token.
4. **D4. Start Mint again at the maximum lifetime, as the mint form does since C159, instead of the old token's?** Recommend yes. C159's reason applies: a short expiry only makes the person return.
5. **D5. On a phone, show only the phone tasks of §3 at the first level of both surfaces, with the rest under "More"?** Recommend yes. Every task stays reachable, and every passkey ceremony stays on the vault origin (C3).
6. **D6. Name each passkey button by its verb, and rename the gate's "Approve on the vault page" to "Review and approve"?** Recommend yes. One button in the whole product says Approve, and it is the one that signs.
7. **D7. Let setup leave the vault unlocked, with setup's second tap also evaluating the PRF so the page checks the unwrap D76 relies on?** Recommend yes, if the PRF evaluates in that assertion on iOS; unverified. Saves one tap of the first run.
