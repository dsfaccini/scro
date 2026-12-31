# Work on Railway

- `scro setup railway` offers an optional managed `railway` shim ("Managed CLI
  shims"). Even with it installed, `railway ssh` and remote `railway mcp`
  bypass scro, and `scro doctor` checks `~/.railway/config.json` (cleared
  locally by `railway logout`), `~/.ssh/config` Railway hosts and Railway MCP
  entries directly on disk.
- Use the `railway` CLI as usual. `HTTPS_PROXY` already sends it through the
  proxy. The Railway token on this machine is a placeholder: a workspace or
  account token in `RAILWAY_API_TOKEN`, or a project token in
  `RAILWAY_TOKEN`. Do not replace it. Keep `RAILWAY_NO_TELEMETRY` and
  `RAILWAY_HTTP_TIMEOUT` as the env file sets them.
- The CLI reads only `RAILWAY_TOKEN` and `RAILWAY_API_TOKEN`. With both set,
  it sends only the project token. A project token reaches one environment
  of one project and cannot create a project.
- This machine's token can hold more Railway tokens, each under a name of
  its own, such as `RAILWAY_ACCOUNT_API_TOKEN`. scro attaches the token
  whose placeholder the request carries. To run a command with another one,
  put its placeholder in the variable of its kind, inside `scro run` so the
  env file sets it: `RAILWAY_TOKEN` for a project token, or
  `RAILWAY_API_TOKEN` with `RAILWAY_TOKEN` unset for a workspace or account
  token (point `/path/to/real/railway` at the real binary when the managed
  shim is installed, to avoid a second env load):
  `scro run -- sh -c 'unset RAILWAY_TOKEN; RAILWAY_API_TOKEN="$RAILWAY_ACCOUNT_API_TOKEN" exec /path/to/real/railway whoami'`.
- `railway whoami` prints the person's email with an account token, and
  fails with `Unauthorized` with a workspace token.
- With a workspace token, `railway whoami`, `init`, `link`, `list` and
  `delete` fail with `Unauthorized`, through scro too. Each sends Railway's
  `me` query, which Railway refuses to a workspace token. A project named by
  its name, not its id, fails the same way.
- With a workspace token, name the project by id. Set `RAILWAY_PROJECT_ID`
  and `RAILWAY_ENVIRONMENT_ID` for each `railway` command, and pass
  `--service`. `railway api 'query { apiToken { workspaces { id name } } }'`
  reads the workspace's id, and the query `projects(workspaceId: …)` its
  projects.
- With a workspace token, create a project with `railway api` and the
  mutation `projectCreate`. Delete one with the mutation
  `projectScheduleDelete`.
- `railway add` on a project named by `RAILWAY_PROJECT_ID` creates the
  service, then exits with `Project not found`. Run `railway status` before
  you run `railway add` again.
- Ask for a project token with `scro key request railway-project`, or for a
  workspace token with `scro key request railway`.
- With a workspace token, ask for an account token only when the task must
  run `railway whoami`, `init`, `link`, `list` or `delete` itself, such as a
  script that calls it, and naming the project by id or `railway api` cannot
  do the task:
  1. Tell the person in chat that the task needs an account token: on
     Railway's token page they pick No workspace, and that token reaches all
     their workspaces. Recommend that it replace the workspace token: it
     reaches all the workspace token reaches, so the workspace token adds
     nothing. Ask whether to replace it or keep both.
  2. To replace it, run `scro key release` with the workspace token's id
     (`scro key list` shows it). Once the person approves the release, run
     `scro key request railway`, and run commands as usual. To keep both, run
     `scro key request railway --env RAILWAY_ACCOUNT_API_TOKEN`, then run
     each command that needs it as above.
- Never run `railway login`, `railway setup` or `railway mcp`: each reaches
  Railway without scro.
- Never use a real Railway token, even one you find on this machine. Tell the
  person where it is, never its value.
- Run `railway` commands with a timeout of at least 120 seconds. scro holds a
  request for up to 50 seconds while the person decides. One command can ask
  twice: `railway variable delete` reads the variables first. In Codex, set
  `timeout_ms` to at least 120000.
- The CLI prints scro's refusal as it is, a message that starts with `scro:`.
  Do what it says ("Act on every gate message", "Act on every proxy
  message"). A GraphQL call of your own gets the message in
  `errors[0].message`, with `errors[0].extensions.code` `SCRO_DENIED` or
  `SCRO_APPROVAL_PENDING`.
- `… is waiting for approval (approval apr_…)`: the person did not approve
  within 50 seconds. Run `scro approval wait` with the approval id. Then follow "When
  the person must approve": once approved, run the same command again.
- Deploy with `railway up --detach`. Its approval page opens with a
  15-minute grant on that service picked. If the person keeps the grant, the
  rerun after a late approval goes through. Follow the deploy with
  `railway deployment list --json` and `railway logs --build --lines 100`.
- Pass `--lines N` or `--since` to `railway logs`. Without either, on a
  terminal, the CLI streams the logs over a WebSocket, which scro does not
  carry.
- When you create a service or environment you will delete within the hour, send
  one mutation with one field that selects a plain `id`, without an alias,
  fragment or directive. The approval page then also offers the person the
  delete of what it makes, once.
- Reading variables asks the person: their values are secrets. `railway
  variables`, `railway run` and `railway connect` read them.
- `railway ssh` does not go through scro. It runs `ssh` to `ssh.railway.com`
  with a key registered on Railway, so scro never sees the session. scro
  locks registering a key. When a step needs a shell on a service, hand the
  step to the person.
- Any other Railway command can fail with `Unauthorized` or `Invalid` and name
  `RAILWAY_TOKEN` or `RAILWAY_API_TOKEN`, or tell you to run `railway login`.
  With no `scro:` message, the command went around the proxy, and Railway got
  the placeholder or no token. Run it again as `scro run -- railway …`.
