---
name: Railway model job
description: >-
  Weekly (docs/design/railway.md §8.1). Diffs the vendored Railway schema and
  environment schema against Railway's live ones with the gate's model
  script, and keeps one open issue per pin with the newest diff and drafted
  mutation-actions.ts rows and secrets.ts entries. It never pushes code: a PM
  bumps the pin.
on:
  schedule:
    - cron: "41 3 * * 1"
  workflow_dispatch:
  needs: [diff]
if: needs.diff.outputs.issue != '' && needs.diff.outputs.has_key == 'true'
permissions:
  contents: read
engine:
  id: codex
  model: deepseek-v4.1-flash
  env:
    OPENAI_BASE_URL: https://opencode.ai/inference/go/openai/v1
    OPENAI_API_KEY: ${{ secrets.OPENCODE_API_KEY }}
network:
  allowed: [defaults, opencode.ai]
tools:
  edit: false
  bash: false
  cli-proxy: false
timeout-minutes: 15
safe-outputs:
  needs: [diff]
  update-issue:
    target: ${{ needs.diff.outputs.issue }}
    body: true
    title-prefix: "[railway models] "
    max: 1
  threat-detection:
    engine:
      id: codex
      model: deepseek-v4.1-flash
      env:
        OPENAI_BASE_URL: https://opencode.ai/inference/go/openai/v1
        OPENAI_API_KEY: ${{ secrets.OPENCODE_API_KEY }}
jobs:
  diff:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    permissions:
      contents: read
      issues: write
    outputs:
      issue: ${{ steps.issue.outputs.issue }}
      has_key: ${{ steps.key.outputs.has_key }}
      title: ${{ steps.diff.outputs.title }}
      reading: ${{ steps.reading.outputs.reading }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: oven-sh/setup-bun@0c5077e51419868618aeaa5fe8019c62421857d6 # v2.2.0
        with:
          bun-version-file: gate/package.json
      - name: Install the gate's dependencies
        working-directory: gate
        run: bun install --frozen-lockfile
      - name: Diff the pinned schema against Railway's live one
        id: diff
        working-directory: gate/packages/core
        run: |
          pinned="$(jq -r .schema.date vendor/railway/pin.json)"
          if ! printf '%s' "$pinned" | grep -Eqx '[0-9]{4}-[0-9]{2}-[0-9]{2}'; then echo "::error::unexpected pin date '$pinned'"; exit 1; fi
          mkdir -p /tmp/railway-models
          bun scripts/generate-railway-models.ts --diff --report /tmp/railway-models/report.md
          echo "pinned=$pinned" >> "$GITHUB_OUTPUT"
          if [ -s /tmp/railway-models/report.md ]; then
            title="$(head -n 1 /tmp/railway-models/report.md | sed 's/^## Railway schema: //')"
            if ! printf '%s' "$title" | grep -Eqx "pin $pinned to schema [0-9a-f]{8}, environment schema [0-9a-f]{8}"; then echo "::error::unexpected report heading '$title'"; exit 1; fi
            echo "title=$title" >> "$GITHUB_OUTPUT"
            echo "changed=true" >> "$GITHUB_OUTPUT"
          else
            echo "changed=false" >> "$GITHUB_OUTPUT"
            echo "::notice::the live Railway schema changes nothing the gate reads since the pin of $pinned; nothing to do."
          fi
      - name: Check the model secret
        id: key
        env:
          OPENCODE_API_KEY: ${{ secrets.OPENCODE_API_KEY }}
        run: |
          if [ -n "$OPENCODE_API_KEY" ]; then echo "has_key=true" >> "$GITHUB_OUTPUT"; else echo "has_key=false" >> "$GITHUB_OUTPUT"; fi
      - name: Write the raw diff to the pin's open issue, or open one
        id: issue
        if: steps.diff.outputs.changed == 'true'
        env:
          GH_TOKEN: ${{ github.token }}
          TITLE: "[railway models] ${{ steps.diff.outputs.title }}"
          PREFIX: "[railway models] pin ${{ steps.diff.outputs.pinned }} to "
          HAS_KEY: ${{ steps.key.outputs.has_key }}
          RUN_URL: ${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}
        run: |
          open="$(gh issue list --repo "$GITHUB_REPOSITORY" --state open --limit 1000 --json number,title --jq 'map(select(.title | startswith(env.PREFIX))) | max_by(.number) // empty')"
          number="$(jq -r '.number // empty' <<< "$open")"
          if [ -n "$number" ] && [ "$(jq -r .title <<< "$open")" = "$TITLE" ]; then
            echo "::notice::issue #$number already names $TITLE; nothing to do."
            exit 0
          fi
          {
            if [ "$HAS_KEY" = "true" ]; then
              echo "> The raw diff, until the agent of [this run]($RUN_URL) replaces this body with drafted entries and the diff."
            else
              echo "> The agent step was skipped: the secret \`OPENCODE_API_KEY\` is not set, so no entries are drafted. A PM decides each mutation below in \`gate/packages/core/src/railway/mutation-actions.ts\`, each unplaced field in \`secrets.ts\` and each patch member in \`patch.ts\`, under \`gate/AGENTS.md\` \"Locking an action\" and \`docs/design/railway.md\` §8.4 to §8.6, then bumps the pin with \`generate:railway-models --introspect\`."
            fi
            echo
            head -c 60000 /tmp/railway-models/report.md
            if [ "$(wc -c < /tmp/railway-models/report.md)" -gt 60000 ]; then echo; echo "(Cut at 60000 bytes. Run \`bun run --filter @scro/core generate:railway-models --diff --report <path>\` for the rest.)"; fi
          } > /tmp/railway-models/body.md
          if [ -n "$number" ]; then
            gh issue edit "$number" --repo "$GITHUB_REPOSITORY" --title "$TITLE" --body-file /tmp/railway-models/body.md
            echo "::notice::wrote $TITLE to the pin's open issue #$number."
          else
            url="$(gh issue create --repo "$GITHUB_REPOSITORY" --title "$TITLE" --body-file /tmp/railway-models/body.md)"
            number="${url##*/}"
            echo "::notice::opened issue #$number, $TITLE."
          fi
          echo "issue=$number" >> "$GITHUB_OUTPUT"
      - name: Gather the agent's reading
        id: reading
        if: steps.issue.outputs.issue != '' && steps.key.outputs.has_key == 'true'
        run: |
          {
            echo 'reading<<SCRO_RAILWAY_MODELS_EOF'
            echo '## gate/AGENTS.md, "Locking an action"'
            sed -n '/^## Locking an action/,/^## Code/p' gate/AGENTS.md | sed '$d'
            echo
            echo '## docs/design/railway.md, section 8.5'
            sed -n '/^### 8\.5 Action table/,/^### 8\.6/p' docs/design/railway.md | sed '$d'
            echo
            echo '## The diff'
            head -c 60000 /tmp/railway-models/report.md
            echo
            echo 'SCRO_RAILWAY_MODELS_EOF'
          } >> "$GITHUB_OUTPUT"
---

# Railway model job

The vendored schema of scro's Railway gate differs from Railway's live
schema: ${{ needs.diff.outputs.title }}. You draft the entries of the
mutation table and of the secret list; a PM reviews them and bumps the pin.
You change no code.

Everything you need is below the line: the rule for locking an action, the
action table of section 8.5 of the Railway design, and the diff. The diff
lists the mutations, queries, secret-bearing fields and patch members that
are new, removed or changed, each with where it lands now, and the checks
of `decisions.test.ts` that fail on the live schema.

For each new mutation, each changed mutation whose row is wrong for section
8.5, and each mutation a failing check names, propose its row in
`mutationRows` of `gate/packages/core/src/railway/mutation-actions.ts`,
using only the actions of section 8.5:

- `name: row("action", "level", options)`. `level` is how deep the field
  reaches: `"account"`, `"workspace"`, `"project"`, `"environment"` or
  `"service"`. A row reads `workspaceId`, `projectId`, `environmentId`,
  `serviceId`, `deploymentId`, `volumeInstanceId`, `volumeId` and
  `bucketId` at the top level and inside `input`; `options.ids` names any
  other argument that names a target, such as
  `{ ids: { id: "deployment" } }`.
- When the action depends on an argument's value or on content the
  mutation carries, propose the home row and say what its reader must
  read: a reader is code, which the PM writes.
- For a removed mutation, say to delete its row.

For each field the diff marks unplaced, propose its entry in
`gate/packages/core/src/railway/secrets.ts`:

- On `secretCoordinates`, when its answer can hold a secret or data an app
  writes: `"Type.field": secret` for `secret.read`, such as a variable's
  value or a token; `"Type.field": data` for `data.read`, such as logs and
  traces.
- Else on `reviewedOutputs`, with one line of reason: `read("…")` when it
  holds no secret; `under("Query.x", …)` when its type is reached only from
  root fields that are on the secret list or whose row is `secret.read`,
  `data.read`, locked or deny; `dogfood("…")` when only a read with a real
  token can tell.

Follow "Locking an action": lock only a mutation whose purpose is to mint a
key or token, write a credential, grant a principal more permissions, or
irreversibly destroy a whole store of data. Give one line of reason per
entry. A changed mutation whose row still fits needs no entry.

Then call `update_issue` once, with `issue_number`
${{ needs.diff.outputs.issue }} and `operation` `replace`. Set no title: the
issue's title already names the pin and the live schema. The body has two
parts: your proposed entries under "Proposed entries", then the diff under
"Diff", unchanged. Say that a PM must review the entries, decide each one
and each patch member, and bump the pin with
`bun run --filter @scro/core generate:railway-models --introspect`.

---

${{ needs.diff.outputs.reading }}
