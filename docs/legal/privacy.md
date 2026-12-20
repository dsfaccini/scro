# Privacy Policy

Effective 20 December 2026.

This policy says what data scro's website, software, iOS app and push relay handle, where it goes, how long it stays, and how you delete it. David Sanchez, an individual who lives in Panama ("we", "us"), is responsible for the data we receive. Write to us at privacy@scro.dev. Our [Terms of Use](https://scro.dev/terms/) cover the rest.

## In short

- Self-hosted scro runs on your server. Your credentials, policies, approvals and logs stay there, and scro sends us nothing from it.
- The iOS app talks only to your own scro server, and to Apple for the App Store. It has no analytics, ads, tracking or third-party code.
- Notifications reach your iPhone through our push relay, sealed so that the relay cannot read them.
- scro.dev runs no analytics script and sets no tracking cookie.
- We do not sell your data or use it for advertising.

## Self-hosted scro

- scro runs on servers you choose. Your vault holds your credentials, encrypted with a key that is never on disk in plaintext. Your server also keeps your passkeys' public keys, your policies, your approvals and an audit log.
- All of it stays on your server. We have no access to it, and scro sends us nothing from it. The one exception is the push relay, below, and only for devices that paired the iOS app.
- You delete it on your server. On a server set up with scro's host kit, `scro-host reset` deletes every volume, as https://scro.dev/docs/deploy/ describes.
- scro forwards your agents' requests to the services your policy allows, such as GitHub or a cloud provider. Those services receive the requests under their own privacy policies. So do the services you run scro on, such as your server's host.
- If this changes, this page changes first, with a new effective date.

## The iOS app

What the app keeps on your iPhone:

- Your pairing, in the iOS keychain: your vault's address, your scro server's address, the app passkey's id, the name “scro app · iPhone”, and wrapped records for the app's Secure Enclave keys. The passkey and vault-unlock keys require Face ID or Touch ID. After you first unlock your iPhone, the app can use a separate installation key to prove that protected requests come from this paired phone without prompting for Face ID or Touch ID again. The pairing and its keys stay on this iPhone and do not sync through iCloud Keychain. Pairing again or choosing “Forget this vault” clears the old installation key.
- The counts behind the App Store rating prompt: when you paired, how many approvals went through, and when the app last asked for a rating.
- Your scro server's sign-in cookie and your vault's read cookie.
- During an unlock, your vault key, in memory only. The app clears it afterwards.
- If you turn on notifications, the app keeps a notification key and related records in the iOS keychain. The app and its notification extension share these records and store notification-verification state on this iPhone, outside backups. The notification key stays outside the Secure Enclave so the notification extension can open a notice while your iPhone is locked. Pairing again or choosing “Forget this vault” clears the local notification keys and state.

What the app sends, and to whom:

- To your vault: status reads; at pairing, the app passkey's public keys, its id and its name; and each action you sign, such as approve, lock, unlock and passkey changes. An unlock sends the vault key, which your iPhone opened, back to your own vault over HTTPS.
- To your scro server: your sign-in, reads of what waits, and your denies.
- Every request carries the app's name and version.
- To Apple: the rating prompt, and App Store purchases. If you turned on "Share with App Developers" in your iPhone's settings, Apple shares the app's crash reports with us. App Store Connect also shows us totals of the app's downloads, sessions and crashes, which Apple compiles.

What the app never sends:

- Its Secure Enclave keys, which cannot leave the chip, or your Face ID or Touch ID data, which the app never sees.
- Contacts, location, photos, camera or microphone: the app asks for none of them.
- Anything to us, or to any server but your own vault and scro server, except its registration with the push relay below.

To delete what the app keeps, choose "Forget this vault" in the app, then delete the app. To remove the app passkey from your vault, remove it on your vault page.

## Push notifications

If you turn on notifications in the app:

- The app sends its Apple push token to our push relay and gets back a relay token: the push token, sealed with the relay's key. The app gives the relay token and the public half of a notification key to your scro server.
- For each notice, your scro server seals its text to that notification key and sends it, with the relay token, to the relay. The relay forwards it to Apple's push service, which delivers it to your iPhone. The app opens it there.
- The relay sees your push token, when each notice goes and its size, and your scro server's IP address. When the app registers, it also sees your iPhone's IP address and the app's proof that it may use the relay: your subscription's App Store transaction. It never sees a notice's text, your vault's address, an approval or an agent.
- The relay keeps no table of devices. For registrations and notices, it logs counts of outcomes, such as sent or expired. These logs contain no token, proof, IP address or notice. Tokens and proofs travel in the body of each request, never in its address, and the relay's host keeps no log of the relay's requests. To limit how often one device or address can use the relay, it keeps a keyed hash of the push token or IP address in memory. It clears hashes whose rate limits have reset. Cleanup can wait until an idle relay instance resumes, and the hashes are lost when that instance stops.
- Google Cloud runs the relay for us, at https://push.scro.dev, and receives what the relay receives. Apple receives your push token and the sealed notice, to deliver it.
- Turning off notifications for scro in iPhone Settings stops them from appearing on that iPhone. Your scro server may still send them. Choosing “Forget this vault” clears the app's local notification state and asks your scro server to unregister it. Once your server records that the device was forgotten, ordinary notices stop. An existing registration may still receive security notices until it expires. You can also remove the app's passkey on your vault page. Ordinary notices stop, and lock alerts may continue for up to 24 hours or until the registration expires, whichever comes first. When Apple reports that a push token is no longer valid, your scro server drops it.

## The subscription

- Apple sells the subscription and takes payment. We never see your card or your Apple account details.
- Apple reports subscriptions to us in App Store Connect.
- With notifications on, the app registers with the push relay at each launch, and again when it comes to the front a day or more after it last registered. Each time, it sends your subscription's App Store transaction, which Apple signs. The relay checks the transaction and seals its subscription status and the relay token's expiry inside the token your scro server stores. Each relay token expires no later than 30 days after it was issued, and sooner if the signed App Store transaction expires first. The relay keeps no copy of the transaction.
- Once StoreKit reports a refund, the app stops using that transaction to renew the relay token. A token that has already been issued can keep notices working until the token expires.

## scro.dev

- Cloudflare hosts scro.dev. To serve each page and protect the site, Cloudflare processes your request, including your IP address and your browser's details. Cloudflare shows us totals of the site's traffic, which we use to see which pages people read.
- scro.dev runs no analytics script and sets no tracking cookie. Its server serves static files only.
- scro.dev keeps a few preferences and demo states in your browser:
  - the docs: light or dark, in local storage, and the sidebar's open sections, in session storage;
  - the demo's gate app: your text size, in a cookie named `scro-text-size` that lasts a year, and the page to return to after the demo's sign-in, in session storage;
  - the demo's vault page: your text size, its tap view and tap colours, the last token lifetime you picked, the unsent fields of a form for 24 hours, and a counter that tells the page its data was replaced, in local storage, and an open request's id, in session storage.
- None of it is sent anywhere, except the text-size cookie: your browser sends it to scro.dev with each request, where nothing reads it. To clear all of it, clear scro.dev's site data in your browser.
- The demo at https://scro.dev/docs/demo/ runs in your browser. It loads recorded data from scro.dev and sends nothing back.

## Email and GitHub

- Mail to any scro.dev address, such as conduct@scro.dev and privacy@scro.dev, goes to our mailbox at Proton. We keep all of it while we need it to answer you and act on it, and delete each thread one year after its matter closes.
- scro's code, issues, discussions and security reports live on GitHub, and its packages on npm and PyPI. What you post or download there is under their own privacy policies. We see what you post on GitHub, as everyone can.

## Why we use your data

Self-hosted scro and the iOS app send us no personal data, so they need no legal basis from us. We use personal data only for these purposes, each on the basis named:

- Delivering your notifications through the push relay, and checking that your subscription includes them: to perform our contract with you.
- Serving and protecting scro.dev, and reading its traffic totals: our legitimate interest in running the site and seeing which pages people read.
- Answering mail you send us: our legitimate interest in answering you and acting on what you report, or, when you write about your subscription, to perform our contract with you.
- Crash reports that Apple shares with us after you allowed it: our legitimate interest in fixing the app.

What scro.dev keeps in your browser holds only choices you made there, to remember them for you.

## Where your data goes

We live in Panama, so what you send us, such as mail, reaches us there. Our providers process data in other countries, with these safeguards for data from the EU, the UK and Switzerland, as each provider states:

- Cloudflare, which hosts scro.dev, transfers data to the United States under its certifications to the EU-U.S. Data Privacy Framework, its UK Extension and the Swiss-U.S. Data Privacy Framework, and uses standard contractual clauses for other transfers.
- Google, which runs the push relay in the United States, complies with the EU-U.S. and Swiss-U.S. Data Privacy Frameworks and the UK Extension.
- Apple stores personal data generally in the United States, and transfers data collected in the European Economic Area, the UK and Switzerland under standard contractual clauses.
- Proton AG, in Geneva, Switzerland, which holds our mailbox, stores mail encrypted on servers located only in Switzerland, Germany or Norway. It transfers data only within Switzerland, the EU and countries with an adequacy decision, and otherwise under standard contractual clauses.

## Minimum age

You must be at least 16 to use the services we provide.

## Your rights

You may ask us for a copy of the data we hold about you, and ask us to correct it, delete it or stop using it. Write to privacy@scro.dev. Most of scro's data is on your own server and iPhone, where you control it directly. You may also complain to the data protection authority where you live.

## Changes to this policy

We post every change on this page with a new effective date, before the change takes effect.
