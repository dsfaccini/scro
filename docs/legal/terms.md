# Terms of Use

Effective 20 December 2026.

These terms cover scro's website at https://scro.dev, the scro software, the scro iOS app, the app's subscription, and the push relay that carries the app's notifications. David Sanchez, an individual who lives in Panama ("we", "us"), offers them. "You" means the person who uses them. Plans where we run scro for you will come with their own terms and service levels. Our [Privacy Policy](https://scro.dev/privacy/) says what data each of them handles.

## In short

- scro's software is open source under the Apache License 2.0. You run it on a server you choose, and your credentials, policies and approvals stay there.
- The iOS app is free to download. A yearly subscription, bought in the app through Apple, unlocks it for a self-hosted vault and includes the push relay.
- scro asks you before your agents take the risky actions your policy names. It does not make an agent safe on its own: your server, your passkeys and what you approve stay your responsibility.
- We provide scro, the app, the relay and scro.dev as they are, and we exclude our liability for them to the maximum extent the law permits. We take reasonable care to secure them, but no software is safe from every attack, and attacks driven by AI are growing.

## The software

- The Apache License 2.0 (https://www.apache.org/licenses/LICENSE-2.0) governs scro's code. These terms do not narrow the rights that license gives you, and nothing here changes its warranty disclaimer or its limit of liability.
- You run scro on servers you choose and control. We do not operate your install, and we hold no copy of your vault, your credentials or your passkeys.
- Only your passkeys open your vault, so we cannot restore access you lose. Keep two passkeys that unlock, on different devices, as "Lost passkeys" at https://scro.dev/docs/connect/getting-started/ describes.
- scro's docs list the risks it does not cover, under "What scro cannot protect" at https://scro.dev/docs/connect/getting-started/. Read them before you rely on scro.

## The iOS app

- Apple's Licensed Application End User License Agreement (https://www.apple.com/legal/internet-services/itunes/dev/stdeula/) licenses the app to you. These terms add what that agreement does not cover: the subscription and the push relay.
- The app pairs with a scro vault on a server you run. It signs each approval with a key that stays in your iPhone's Secure Enclave and works only after Face ID or Touch ID.
- The app shows what each tap approves, checked against your vault's record. What you approve is your decision.

## The subscription

- The app is a free download. An auto-renewable yearly subscription, bought in the app, unlocks it for a self-hosted vault. The push relay is part of the subscription and is not sold on its own.
- If Apple offers an introductory free trial for eligible accounts, Apple shows its terms before you confirm and the yearly subscription starts automatically unless you cancel before the trial ends.
- Apple sells the subscription, shows its price before you buy and takes payment. We never see your payment details.
- The subscription renews each year until you cancel it. Cancel it in your Apple account's subscription settings, as Apple describes at https://support.apple.com/en-us/118428.
- Apple handles refunds, at https://reportaproblem.apple.com, as Apple describes at https://support.apple.com/en-us/118223.
- Notifications are optional. Without them the app still lists what waits for you, approves and unlocks.

## The push relay

- The push relay is a service we run. It forwards your scro server's notices to your iPhone through Apple's push service. Each notice is sealed to a key on your iPhone, so the relay cannot read it.
- Your scro server sends to the relay only for devices that paired the app.
- A notice can arrive late or not at all. scro never approves anything from a notice: what waits stays in the app's list until you decide.
- We limit how many notices one device receives, and we may stop sending to a device that is used to abuse the relay.

## scro.dev

- scro.dev holds scro's docs, its blog and a demo. The docs are built from scro's public repository and are under the same license.
- You may read, link to and share them.

## Your part

- Keep your server and your passkeys safe.
- Use scro and the relay only with your own vault and devices, or with those you are allowed to manage.
- Do not try to overload, probe or break the relay or scro.dev. Report security problems as https://github.com/dsfaccini/scro/security describes.
- The services your agents reach through scro keep their own terms. You remain bound by them.

## What we do not promise

- We take reasonable care to secure scro, the app, the relay and scro.dev. No software is safe from every attack, and attacks driven by AI are growing.
- To the maximum extent permitted by law, scro, the app, the relay and scro.dev are provided "as is" and "as available", without warranties of any kind, express or implied, including warranties of merchantability, fitness for a particular purpose, non-infringement, security and availability. We do not promise that they will be uninterrupted, timely, secure or free of errors, or that any notice will arrive.
- We make no uptime or service level commitment for the app or the relay.
- To the maximum extent permitted by law, we are not liable for any loss or damage that comes from using them or from being unable to use them, whether direct, indirect, incidental, special or consequential. That includes lost profits, lost data, a credential that is exposed or misused, an action you approved, a notice that did not arrive, and access you lost. It holds whatever the legal theory, even if we were told such a loss was possible.
- Where the law does not let us exclude our liability entirely, our total liability to you is limited to what you paid for the subscription in the 12 months before the claim.
- Nothing in these terms excludes or limits liability that the law does not let a contract exclude or limit, such as liability for death or personal injury caused by negligence, for fraud, or for intent or gross negligence. Nothing in them takes away a right that the consumer law of the country where you live gives you and that a contract cannot remove.

## Ending

- You may stop at any time: cancel the subscription, choose "Forget this vault" in the app, and delete it.
- We will keep the push relay running and move it to another hosting provider if our current provider fails. To the extent the law allows, we are not responsible when push notices fail for reasons outside our control, such as an outage of Apple's push service, Apple removing the app, or Apple ending our developer account.

## Changes to these terms

We post every change on this page with a new effective date. If a change takes away something you rely on, we say so in advance at https://scro.dev. If you keep using scro after a change takes effect, the new terms apply.

## Law and disputes

The laws of the Republic of Panama govern these terms, and the courts of Panama decide disputes about them. If you use scro as a consumer, you keep the protections that the law of the country where you live gives you and that a contract cannot remove, including any right to bring a claim in your own courts.

## Contact

For support or general questions, write to us at privacy@scro.dev.

Report a security problem through GitHub, as https://github.com/dsfaccini/scro/security describes. Report a Code of Conduct problem to conduct@scro.dev.
