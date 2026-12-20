# gate design

The web app's look: one stylesheet, `apps/web/src/styles.css`, and the
components in `apps/web/src/components/ui.tsx`. Decisions D170–D175.

## System

- **Color**: tokens on `:root`, a light set and a dark set; the OS setting
  picks. `allow` is green, `ask` amber, `deny` red, agent-written text violet,
  everything else neutral with one blue accent. Every text pair passes WCAG AA.
- **Type**: the system UI font and the system monospace font for identifiers
  (actions, repos, SHAs, machine names). Sizes 12, 14, 16, 18, 22 and 28 px.
- **Space**: a 4 px step (4, 8, 12, 16, 24, 32, 48). Controls are at least
  44 px tall; approve and deny are 56 px.
- **Components**: `Button` (`primary`, `secondary`, `ghost`, `approve`,
  `deny`, `danger`), `Card`, `Badge` and `ModeBadge`, `Banner`, `FactList`,
  `Field`, `Step`, `EmptyState`. `Page` frames every page; `AgentText` boxes
  what an agent wrote.
- **CSP**: no `style` attribute anywhere; the stylesheet is the only style
  source.

## Screenshots

Before (`screenshots/before/`) is the app before the redesign; after
(`screenshots/after/`) is this one. Each page at 390 × 844 (phone) and
1280 × 800 (laptop), light theme, cut at a few screens. Captured in headless
Chromium with a virtual authenticator through the whole flow
(`agent_docs/browser.md`): no CSP violation and no axe finding in light or
dark on any page at the design pass (`43a9ba8`). The screenshots are from
then; the accessibility check below is current.

## Accessibility check

`apps/web/browser/axe.browser.ts` runs axe-core 4.14.1 (WCAG 2.0, 2.1 and 2.2 A and AA)
on the production build, through the whole flow with a virtual authenticator:
setup, onboarding (owners, tokens, the review of version 1), policy (view,
draft, review), proposals, a proposal and its reject form, approvals, an
approval (grant lengths, widening to the whole repo, the deny reason,
approved, the machine blocked), activity (a grant, a block,
history, the audit log), the overview, passkeys (add, sign out everywhere), sign in,
recovery, and passkeys after recovery. Each state at 390 × 844 and
1280 × 800, light and dark. It fails on any axe finding, CSP violation or
page error. `bun run browser` runs it, and CI on every push.

The recheck at `048c428`, which has every page changed since the design pass
(activity, recovery, approval, approvals, onboarding, passkeys, policy,
proposal, sign in, overview), found no axe finding and no CSP violation in
24 states × 4.
Not covered: a frozen branch and workflow scan findings (activity page and
the overview's banner), and a notification device on the passkeys page, since
the run has no GitHub lookups and no push service.

| Page | Before | After | Note |
|---|---|---|---|
| Setup | [phone](screenshots/before/setup-phone.png), [laptop](screenshots/before/setup-laptop.png) | [phone](screenshots/after/setup-phone.png), [laptop](screenshots/after/setup-laptop.png) | The warning that no agent needs the setup code leads; the code field is monospace. |
| Onboarding | [phone](screenshots/before/onboarding-phone.png), [laptop](screenshots/before/onboarding-laptop.png) | [phone](screenshots/after/onboarding-phone.png), [laptop](screenshots/after/onboarding-laptop.png) | Five numbered step cards; a step shows a check once done. |
| Policy | [phone](screenshots/before/policy-phone.png), [laptop](screenshots/before/policy-laptop.png) | [phone](screenshots/after/policy-phone.png), [laptop](screenshots/after/policy-laptop.png) | Jump links, one card per section, mode badges with icons; editing keeps a draft bar at the bottom. |
| Approvals | [phone](screenshots/before/approvals-phone.png), [laptop](screenshots/before/approvals-laptop.png) | [phone](screenshots/after/approvals-phone.png), [laptop](screenshots/after/approvals-laptop.png) | One card per agent with its count; the notification switch on top. |
| Approval | [phone](screenshots/before/approval-phone.png), [laptop](screenshots/before/approval-laptop.png) | [phone](screenshots/after/approval-phone.png), [laptop](screenshots/after/approval-laptop.png) | Action and target in the header, facts the gate looked up first, the agent's text boxed below, approve and deny equal; on a laptop the decision stays beside the facts. Before shows a tag push, after a PR merge with looked-up facts. |
| Approval, widen | — | [phone](screenshots/after/approval-widen-phone.png) | Plain grant lengths; widening to the whole repo is the red control. |
| Approval, dark | — | [phone](screenshots/after/approval-phone-dark.png) | The dark theme. |
| Passkeys | [phone](screenshots/before/passkeys-phone.png), [laptop](screenshots/before/passkeys-laptop.png) | [phone](screenshots/after/passkeys-phone.png), [laptop](screenshots/after/passkeys-laptop.png) | One row per passkey; adding one is two numbered steps. |
| Sign in | [phone](screenshots/before/login-phone.png), [laptop](screenshots/before/login-laptop.png) | [phone](screenshots/after/login-phone.png), [laptop](screenshots/after/login-laptop.png) | One button. After a notification, it says an agent is waiting. |
| Home | [phone](screenshots/before/home-phone.png), [laptop](screenshots/before/home-laptop.png) | [phone](screenshots/after/home-phone.png), [laptop](screenshots/after/home-laptop.png) | An overview: requests waiting, policy version, open proposals. |
| Proposals | [phone](screenshots/before/proposals-phone.png), [laptop](screenshots/before/proposals-laptop.png) | [phone](screenshots/after/proposals-phone.png), [laptop](screenshots/after/proposals-laptop.png) | A list of proposals with status and the agent's reason marked as its text. |
| Proposal | [phone](screenshots/before/proposal-phone.png), [laptop](screenshots/before/proposal-laptop.png) | [phone](screenshots/after/proposal-phone.png), [laptop](screenshots/after/proposal-laptop.png) | Status, the computed diff with loosening in red, then the agent's reason. |
