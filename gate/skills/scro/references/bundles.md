# Grant bundles

A grant bundle lets the person approve a multi-step task once. They sign a
bundle template, which names each action, its target and its limits. After
that, one tap activates it: each member becomes a timed grant with its own
minutes and uses. Other requests still ask as usual.

Use one for a deploy or a migration that needs several approvals, on
one service or several. A policy change stays in force until someone removes
it, and "from now on" allows a whole target or account. A bundle ends by
itself.

## Run a task with a bundle

1. Look for a template first: `scro bundle list`, then
   `scro bundle show NAME` for its members and limits.
2. When none fits, propose one (below), and give the person the link.
3. Right before the task, run `scro bundle request NAME --wait` with a timeout
   of at least 100 seconds. It prints the id and the link on stderr at once:
   give the person the link when your harness shows it while the command runs.
   Otherwise leave out `--wait`, which returns the link at once. Exit 0:
   active. Exit 2: still pending, so run `scro bundle show bda_…` with that id
   until `status` is `active`. After a killed command, find the id with
   `scro bundle list --pending`; do not request again. Exit 3: denied, expired,
   withdrawn or refused; do not ask again unchanged.
4. Do the task. `scro grant list` shows what is left of each member.
5. Run `scro bundle revoke bda_…` as soon as the task is done or abandoned.
   It ends all the grants of that activation. Do not leave them to expire.
6. When nobody will need the template again in the same or a similar form,
   run `scro bundle delete NAME --reason 'migration finished'`. The person
   removes it with one tap or keeps it. When they keep it, do not ask again.
   Ask the same day for a template you proposed for a single task.

A request waits 1 hour for the person, a proposal 24 hours. Ask for less than
the template allows with `--minutes N`, `--uses N` or
`--member-limit m0=15:5`. `--audience group` keeps the grants to your session
group; without it they cover the whole machine.

## Propose a template

```sh
scro bundle propose publish-site --description "Merge and deploy the site" \
  --file members.json
```

`members.json` is an array of 1 to 12 members. `--member '<json>'` adds one,
and repeats:

```json
[
  {
    "gate": "github",
    "scope": {
      "action": "pr.merge",
      "repo": "acme/web",
      "wholeRepo": false,
      "targets": { "base": "main", "fork": false, "sensitive": false }
    },
    "defaultLimit": { "minutes": 15, "uses": 1 },
    "maxLimit": { "minutes": 30, "uses": 3 }
  }
]
```

- `scope` has the form of a grant's `scope` in `scro grant list --json`. Each
  service has its own fields. The surest way to a right one is to copy it from
  a grant the person gave for that action, except a grant whose `width` is
  `teardown` or Hetzner's `namePrefix`, which no bundle takes.
- A `git.push` member for the default branch needs `branch` in `targets`, and
  either `sha` there or `"anyCommit": true` beside `targets`. Without them, the
  bundle activates and the push still asks.
- Name exact targets, and give each member the fewest minutes and uses the
  task needs. Without limits, a member gets the most its action allows.
  `--minutes` and `--uses` set every member's limits, and only when you pass
  both.
- A locked action, an action whose `grantCap` is `none`
  (`scro policy actions --gate GATE --json`), such as GitHub's `tag.push`,
  `release.publish` and `workflow.dispatch`, and an action the policy denies
  cannot join, nor can `llm`, `ssh`, PostgreSQL and generic gate actions. scro refuses the proposal,
  exit 3, and names each.
- `--allow-sensitive` drops the sensitive-file exclusion, and marks the
  template high-impact. Pass it only when the task changes such files, and say
  so to the person.
- `--replace` proposes a new version of a template that exists.
- `--replaces ID[,ID…]` (repeatable or comma-separated) on `scro bundle propose` or `scro bundle request` links pending approvals of this agent session to be superseded atomically when the person commits the bundle. Any widened scope or added action is highlighted separately and requires explicit confirmation; uncovered approvals stay pending.
- Do not use `--from-logs` or `--audit-file` yet. They build members from past
  approvals and leave out fields the gates need, such as `repo` or `width`, so
  scro refuses them: write the members with `--file`
  (https://github.com/dsfaccini/scro/issues/332).
- `scro bundle propose withdraw bdp_…` takes back a proposal you no longer
  need.

The MCP server has no bundle tools: run the CLI.
