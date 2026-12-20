# Canary run

The canary checks scro's GitHub gate against the real GitHub (spar-07, "Five things I
would still not trust", item 1): every action in `docs/actions.md` once, the
context variants where the default policy gives another mode, and every review
`[verify]` tag an agent request can reach. For each item it records the
requests the gate saw, its decision on each, what the agent got back through
the proxy process, what GitHub reports afterwards, and whether the mode and the
effect agree with the plan. Re-run it monthly: GitHub ships endpoints and
mutations weekly. Terms are in `../GLOSSARY.md`.

## What is where

`scripts/canary/` is the workspace package `@scro/canary`.

- `src/plan.ts`: the items. Each has the agent command, its `prepare` fixtures,
  the mode the gate should give it under the canary policy, what the scripted
  approver answers when it asks, and the effect GitHub should report: a
  `change`, `none` (a deny, or an ask the approver denies), or `observe` (a
  `[verify]` answer to record).
- `src/verify.ts`: every `[verify]` tag in `docs/reviews/`, and why the ones no
  item answers are out of reach (proxy deployment, bots the owner lacks).
- `src/setup.ts`: the scratch repos, and the setup and canary policies.
- `src/runner.ts`: runs items, answers approvals with the software passkey,
  reads the gate audit log for the decisions through `/api/audit`, the
  activity page's API.
- `src/report.ts`: formats the raw run record, including its summary table.
- `src/sweep.ts`: the sweep after the items.
- `src/main.ts`: the command line.

`bun run check` runs `src/plan.test.ts`: the plan covers every action and every
reachable tag, and names no owner but the scratch owner. `bun run e2e canary`
runs the runner against the fake GitHub (`e2e/src/canary.test.ts`).

## Live canary

Set `CANARY_SCRATCH_OWNER` in the private config to the login of the
dedicated GitHub scratch organization. Use the same config for
`bun scripts/canary/src/main.ts permissions <config>` and
`bun scripts/canary/src/main.ts run <config>`. Keep it outside the
checkout in a file you own with mode `0600`. Both require exactly one
valid scratch owner. The runner checks the plan and setup targets before
reading the vault. It checks the same target forms again before executing
commands, including commands that use captured values or run during
cleanup.

The runner holds a machine token. The GitHub credential stays in the
proxy process's vault. An approves-only test passkey leaves policy
signatures to a person with a passkey that unlocks.

The runner writes the raw dated record in a private directory beside
the config. Publish only a result summary under `docs/canary/`. Leave out
the owner, URLs, commands, output, and other run evidence.

## What an item records

- **Mode**: `ask` when the gate opened or used an approval, else `deny` when it
  denied a request, else `allow`; `none` when the gate saw no request. `none`
  agrees with `deny` only on items marked `brokerMayRefuse`, which the proxy process
  refuses first: its GitHub preset (deploy keys, SSH keys, codespaces, an
  encoded slash or dot segment in a path) and its refusal of method override
  headers (proxy D129). An item marked `noOwner` (a gist) acts on no
  owner, so under the credential map the gate denies it whatever the action's
  default mode (D182).
- **Effect**: the item's check read through the proxy process after the command, a
  few times for what GitHub shows late. An `observe` item records GitHub's
  answer; it disagrees only when GitHub's answer breaks what the gate assumes.
- **Status**: `agree`, `disagree`, `blocked` (a fixture step failed, an
  unknown variable, or the run was interrupted while it ran), or `not run`
  (the item says why).
