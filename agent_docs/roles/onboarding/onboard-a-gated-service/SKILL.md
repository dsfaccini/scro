---
name: onboard-a-gated-service
description: Load it before you design how a person brings a gated service (a service whose preset carries a gate) into scro: what to detect on their machines, what moves into the vault, what the gate needs, what to clean up and how to check. Skip it for a preset with no gate, and for building code from an approved service onboarding design.
---

# Onboard a gated service

## Outcome

A new section of `docs/design/service-onboarding.md` for the service, in the
shape of §4 to §6: before scro, detect and suggest, move, gate setup, clean up,
check. Gaps go in §8, proposals in §8, owner questions in §10. Done means:

- the section is written;
- every claim cites a path plus a function or section, or a link, and anything
  unchecked is marked "inference";
- research-log rows, glossary terms and decision files follow the root `AGENTS.md`;
- the Lessons section of this skill holds what the task taught.

## Before you start

- Run `git fetch`. Read the service's design and its decisions at
  `origin/main`, not in the checkout. A checkout can be stale while a gate is
  being built.
- Check the gate's worktree for untracked files.
- Search the research log (root `AGENTS.md`, "Research log") before you research anything.

## The questions, in order

Answer each in the code, not the docs.

1. List every credential form the service issues and every place each can
   live: env names and their legacy aliases, CLI login files and profiles,
   keychains, git-style credential helpers, root or global keys, sibling CLIs,
   S3-compatible keys, harness MCP configs, CI secrets, metadata endpoints, and
   transports other than HTTPS such as SSH. Read the CLI's or SDK's resolver
   order in its source.
2. For each form, does `scro doctor` see it, by name, prefix or path
   (`doctorPlaces`, `prefixes`, the name filters in `fromEnvironment`,
   `gate/apps/cli/src/doctor.ts`)? Does `scro key import` read it
   (`gate/apps/cli/src/intake/sources/`)? Check the fix text each finding
   prints.
3. Does anything outrank the placeholder in the resolver order? Example:
   Wrangler sends the global API key before `CLOUDFLARE_API_TOKEN`.
4. Per form, decide one of three: move it, replace it with a new narrow key
   from the preset's secret page, or remove it. Find how far it reaches,
   whether anything else uses it, and whether the vendor CLI's logout revokes
   it.
5. Trace the store paths with the preset's gate.
   - Single-key: `scro key add`, `scro key replace`, `scro key request`, the credential form.
   - Bulk: the `.env` import and the intake, through
     `credentialPutManyAction.check` (`proxy/internal/admin/actions.go`),
     `SINGLE_ONLY` (`dotenv.js`), and `PUT_MANY_GATES` and `importRefuses`
     (`app.js`).
   - Check whether `scro key request`'s one credential per preset fits a gate
     with several credentials.
6. List what the gate needs before its policy decides well: a credential map,
   listed owners, an account check, fetch config in
   `gate/deploy/proxy-gate.env.example`. Say where the person enters each, and
   whether a form exists for it. Read in code what agents get before a signed
   version, and what an unmapped credential's first requests get.
7. List the scans and lookups that need a signed policy. Make them the last
   step.
8. List what the person narrows at the provider (scopes, resources, IP filter,
   expiry), and what scro shows them for it.
9. For clean-up, name the exact removal step for each source, from the tool's
   own help. Check whether the logout works in a shell that loaded scro's env
   file, and whether doctor stops listing the source afterwards.
10. Define done:
    - `scro doctor` exits 0 per machine, per agent OS user, and in each
      project folder and each folder with a `.env`;
    - a call through scro answers;
    - the same call with scro's env unset finds no identity;
    - one ask goes through after the person approves.
11. Check that the agent skill has a row for every deny that service
    onboarding can trigger, in `gate/skills/scro/references/gate-messages.md`
    or `proxy-messages.md`, and `references/<service>.md` with a row for it in
    `gate/skills/scro/SKILL.md`, "Read the reference for your task". Check that
    `gate/docs/agent-machine.md` names each command it runs.
12. If the preset had stored keys before its gate, check four things: Replace,
    Edit rules, a token holding a gateless and a gated key, and a gate that
    brings its own custody (`docs/design/service-onboarding.md` §7).
13. Count taps per route from `proxy/docs/ARCHITECTURE.md`, "Taps per flow",
    and from the decisions. Label every total an estimate.
14. Decide the telemetry counters (`docs/design/telemetry.md` §2), the
    research-log rows, the glossary terms and the owner questions.

## Present it

- Write a walk-through: a named person, their machines, and each step they
  take, with the design rules after each step.
- Ask the product owner at most three questions, each with your
  recommendation.
- Say which people each rule covers: a new install, or an upgrade over keys
  stored before the gate.

## Lessons

Add a dated lesson each task. Remove a lesson once a check in code enforces it.

2026-12-03, from gh's revoking logout (C452):

- A logout that revokes kills every copy of the token, the vault's included,
  and scro cannot tell whether the vault holds one. Advise the CLI's
  local-only logout, and check which versions take its flag: gh's
  `--no-revoke` exists from 2.106.0 on, and older gh refuses it.

2026-11-28, from designing GitHub, AWS and Cloudflare:

- Doctor and import differ from their docs. Doctor reads only the active gh
  account. It skips every `AWS_` name in the environment. Its fix texts are
  wrong for `.env` `ASIA` pairs and for R2 keys.
- A vendor logout is a network call:
  - gh 2.106.0 revokes its token with `DELETE /applications/<id>/token`, which
    the GitHub preset denies.
  - workers-auth's logout does nothing while any env token is set, a
    placeholder included.

  So clean-up runs workers-auth's logout with scro's env unset, and gh's
  with `--no-revoke` (C452).
- Never move a vendor CLI's own login token. It reaches further than a new
  narrow key, and gh's plain logout revokes it, the vaulted copy included.
- Moving a key breaks every other user of that key: the move rewrites it to a
  placeholder, and AWS's backstop locks it to the scro VM. Ask first.
- Gates need very different setups:
  - GitHub needs owners and a credential map before agents start.
  - AWS needs a credential map before the first ask, and fails quietly without
    one.
  - Cloudflare needs neither.
- Lists that name one gated service hide gaps: `SINGLE_ONLY`,
  `PUT_MANY_GATES` and `landAfterSignIn` (`gate/apps/web/src/lib/landing.ts`).
  Check every such list for the new service.
- Doc headers lag the decisions: `aws-gate.md` said "proposal, not built"
  after C77. Trust the decisions and the code.
- The person's own CLI logins on a machine where agents run as the same OS
  user are a bypass.

2026-11-29:

- Say whether a failure you report is a bug to fix or a rule the product
  owner chose. A refusal in the code reads as a product rule unless you say
  it is a gap.
- Give an upgraded key the preset's current rules with its new gate. Its
  stored deny rules are the old floor, which still blocks what the gate now
  decides: a Cloudflare key replaced with the gate and its stored rules still
  denied `GET /memberships`, which Wrangler reads to pick an account (C316,
  C367).
- Test a screen's promise against the evaluator before you write the words.
  An `allow` rule on `*` scoped to an account ties with each default rule,
  and the stricter mode wins, so it skips no ask. Name each action instead.
- A rule scoped to a target matches only the calls whose target the gate can
  read. A Cloudflare GraphQL query without a single readable target keeps
  asking under any account-scoped rule. Say so on the screen.
