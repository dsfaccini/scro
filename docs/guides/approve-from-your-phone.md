# Approve a git push or deploy from your phone

With scro, your agent's risky requests, such as a push to `main` or a
`wrangler deploy`, wait while your phone shows the approval. You check what
the request does and approve it with a passkey tap, and the agent's command
completes. A grant on the approval page lets later requests like it through
for a while, so a deploy of several steps does not ask for each request. Set
scro up with [Getting started](../../gate/docs/getting-started.md), then turn
on approval notifications on your phone
([vm.md](../../gate/docs/deploy/vm.md), step 5) or pair the
[scro iOS app](https://apps.apple.com/app/id6845279929) for native push
notifications and Face ID approvals.

## A push to the default branch

In the GitHub owners you list, the GitHub gate allows a push to a feature
branch and asks before a push to the default branch or a `release/*` branch.
[What happens when your agent pushes](../../README.md#what-happens-when-your-agent-pushes)
follows the push step by step, and
[What it looks like](../../gate/README.md#what-it-looks-like) shows the
approval page.

- `git push` waits up to 90 seconds while you decide.
- The approval page offers a grant for up to 24 hours and 250 uses. Pick
  **Any commit** to let later pushes to that branch through: **This branch**
  covers only the commit you approved. **For** sets how long: a chip from
  15 minutes up to the grant cap, or **Other** for a time you type. The option
  reads the time the grant ends, such as "until 18:40", with the day when it
  ends after today.
- A push that changes a sensitive path, such as a workflow file, still asks
  unless you also pick **Let … through too**. No grant covers a force push.
- When the 90 seconds run out first, the push fails with
  `scro: … is waiting for approval` and the approval's link. Approve it, and
  the same push goes through once within 15 minutes.

[actions.md](../../gate/docs/actions.md) lists every GitHub action, its
default and its grant cap.

## A Cloudflare Worker deploy

The Cloudflare gate asks before every Worker deploy. A `wrangler deploy`
sends several requests: its upload is `worker.deploy`, its settings
`worker.settings_write`, and its routes and custom domains
`worker.route_write`. With the grants below, each of these asks once. A deploy
that also creates a store, a queue consumer or a container asks for those too
([cloudflare-deploys.md](../design/cloudflare-deploys.md)).

- For the Worker's own upload, settings and routes, the approval opens with
  a grant picked: any request of that action on that one Worker, for up to
  15 minutes and 5 uses. Keep it, and the deploy's other requests of that
  action go through without asking. You can narrow it to this operation on
  this Worker, or approve once.
- With a grant picked for the upload or the settings, the vault page, where
  you tap, warns what it reaches: the code can read every secret binding and
  every bound store, and its answers leave Cloudflare without scro.
- scro holds each Cloudflare request up to 50 seconds while you decide, so
  that Cloudflare's `cf` CLI, which gives up on a call after 60, still gets
  the answer. Past that, Wrangler fails with code `9428` and the approval's
  id. The agent runs `scro approval wait` with that id, and runs
  `wrangler deploy` again once you approved.

[Agent skill](../../gate/skills/scro/SKILL.md), "Work on Cloudflare", is what
the agent reads about Cloudflare requests.
