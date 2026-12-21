# scro gate process

The gate process decides what AI coding agents may do on GitHub. The GitHub
token lives in the vault of the proxy process. Before the proxy process attaches
the token, the gate classifies the request into actions and answers `allow`, `deny`, or asks the person to approve
with a passkey on their phone.

Read before you change anything:

- `docs/ARCHITECTURE.md` — topology, decision flow, tamper resistance.
- `../GLOSSARY.md` — the vocabulary of scro. Use these terms in code, docs and UI copy.
  Add a term there before you introduce a new concept.
- `DECISIONS.md` — gate decisions before the merge into scro. Frozen; new
  ones go in `../decisions/`. Do not reverse one without a new one there.
- `agent_docs/` — topic guides. Read the one that matches your task.
- `../docs/design/design-system.md` and `../agent_docs/roles/design-ux/ROLE.md` — read before changing `apps/web/` UI, styles or browser checks.

The proxy process lives in `../proxy` (Go). Its contract with the gate process,
the seam, is `../proxy/docs/seam.md`. The proxy PM owns it; propose a change
there and sign it off before either side changes.

## Commands

- `bun install` — install dependencies.
- `bun run check` — typecheck, lint and tests for every package. Run it before
  every commit. A commit with a failing `check` does not merge.
- `bun run browser` — the phone layout test and axe on every page in headless
  Chromium (`agent_docs/browser.md`). Run it after a change to a page.
- `bun run e2e` — Vitest cross-process suites with a software authenticator and
  real provider CLIs. Not part of `check`. `agent_docs/e2e.md` says how to run it.
- `bun run rehearse <scenario>` — Vitest-free autonomous rehearsal driving real
  Chromium with a CDP virtual passkey across the UI origin and vault origin,
  strict test upstreams and real CLIs (`--reuse-build` for fast iteration). Read
  `agent_docs/rehearse.md` before you run or add a scenario.

## Security invariants

These are the product. A change that weakens one is a bug, whatever else it fixes.

- Fail closed. An error, timeout or unknown input in the authorizer yields `deny`
  or `ask`, never `allow`.
- Locked actions are `deny` in every policy. No rule, grant or proposal loosens
  them.
- Every state change that widens access needs a passkey signature over the
  canonical change: policy versions, grants, passkey add and remove.
- An agent can create proposals and pending approvals. An agent cannot sign,
  cannot approve, and cannot read a secret.
- Never log a token, a machine token, a sign-in code, or a request body
  that can carry a secret.
- The UI origin never calls WebAuthn. Every passkey tap runs on the vault
  page and reaches the gate process through the relay (C3).
- The software passkey lives in `apps/web/test/` and runs only in tests, the
  browser tests, e2e and the canary. There it plays the vault page with a
  passkey on the proxy process's list. Production code never imports it; a
  lint rule in `.oxlintrc.json` enforces that. The server has no flag that
  turns it on.

## Locking an action

- Lock an action only when its purpose is to hand out access that works
  without the proxy: minting a key or token, writing a credential, or
  granting a principal more permissions.
- Also lock an action that irreversibly destroys a whole store of the
  person's data, such as deleting a repository. A delete of one item asks
  instead, as S3 object deletes do (C31).
- Give any other dangerous action `deny` or `ask` by default. A signed rule
  may allow it, and the policy page shows its loophole warning.
- A loophole warning names the risk and suggests a narrower alternative.

The reason: a lock on work people legitimately need sends them around scro,
and then scro protects nothing. Example: an agent may legitimately run
commands on EC2 through SSM, so `ssm.run` is `deny` with a loophole warning,
although the command can read the node role's credentials.

## Code

- TypeScript strict. No `as` casts, no `any`, no non-null `!`. Validate unknown
  input with Effect Schema.
- Model lifecycles as explicit state machines: a state union plus a transition
  function that rejects illegal transitions.
- Keep the classifier and the policy evaluator pure. I/O lives in services at
  the edge.
- The generic core names no service. Code that knows GitHub goes in the
  GitHub gate module, `packages/core/src/github/` or `apps/web/src/server/github/`
  (`docs/ARCHITECTURE.md`, "Gate modules").
- Every action the classifier can emit has a test that classifies a real
  request for it.

## Workflow

Follow the workflow in `../AGENTS.md`. A pull request that adds a gate module
merges only after the design and UX owner's review it asks for.
