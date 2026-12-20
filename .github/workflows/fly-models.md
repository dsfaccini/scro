---
name: Fly model job
description: >-
  Weekly (docs/design/fly.md §6.1). Diffs the vendored Fly GraphQL schema and
  Machines OpenAPI against Fly's live ones with the gate's model script, and
  keeps one open issue per pin with the newest diff and drafted
  operation-actions.ts rows. It never pushes code: a PM bumps the pin.
on:
  schedule:
    - cron: "17 4 * * 1"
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
    title-prefix: "[fly models] "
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
      - name: Diff the pinned models against Fly's live ones
        id: diff
        working-directory: gate/packages/core
        run: |
          pinned="$(jq -r .schema.date vendor/fly/pin.json)"
          if ! printf '%s' "$pinned" | grep -Eqx '[0-9]{4}-[0-9]{2}-[0-9]{2}'; then echo "::error::unexpected pin date '$pinned'"; exit 1; fi
          mkdir -p /tmp/fly-models
          bun scripts/generate-fly-models.ts --diff --report /tmp/fly-models/report.md
          echo "pinned=$pinned" >> "$GITHUB_OUTPUT"
          if [ -s /tmp/fly-models/report.md ]; then
            title="$(head -n 1 /tmp/fly-models/report.md | sed 's/^## Fly models: //')"
            if ! printf '%s' "$title" | grep -Eqx "pin $pinned to schema [0-9a-f]{8}, Machines API [0-9a-f]{8}"; then echo "::error::unexpected report heading '$title'"; exit 1; fi
            echo "title=$title" >> "$GITHUB_OUTPUT"
            echo "changed=true" >> "$GITHUB_OUTPUT"
          else
            echo "changed=false" >> "$GITHUB_OUTPUT"
            echo "::notice::the live Fly models change nothing the gate reads since the pin of $pinned; nothing to do."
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
          TITLE: "[fly models] ${{ steps.diff.outputs.title }}"
          PREFIX: "[fly models] pin ${{ steps.diff.outputs.pinned }} to "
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
              echo "> The agent step was skipped: the secret \`OPENCODE_API_KEY\` is not set, so no entries are drafted. A PM decides each operation and mutation below, and each unplaced sweep hit, in \`gate/packages/core/src/fly/operation-actions.ts\` under \`gate/AGENTS.md\` \"Locking an action\" and \`docs/design/fly.md\` §6.4, then bumps the pin with \`generate:fly-models --introspect\`."
            fi
            echo
            head -c 60000 /tmp/fly-models/report.md
            if [ "$(wc -c < /tmp/fly-models/report.md)" -gt 60000 ]; then echo; echo "(Cut at 60000 bytes. Run \`bun run --filter @scro/core generate:fly-models --diff --report <path>\` for the rest.)"; fi
          } > /tmp/fly-models/body.md
          if [ -n "$number" ]; then
            gh issue edit "$number" --repo "$GITHUB_REPOSITORY" --title "$TITLE" --body-file /tmp/fly-models/body.md
            echo "::notice::wrote $TITLE to the pin's open issue #$number."
          else
            url="$(gh issue create --repo "$GITHUB_REPOSITORY" --title "$TITLE" --body-file /tmp/fly-models/body.md)"
            number="${url##*/}"
            echo "::notice::opened issue #$number, $TITLE."
          fi
          echo "issue=$number" >> "$GITHUB_OUTPUT"
      - name: Gather the agent's reading
        id: reading
        if: steps.issue.outputs.issue != '' && steps.key.outputs.has_key == 'true'
        run: |
          {
            echo 'reading<<SCRO_FLY_MODELS_EOF'
            echo '## gate/AGENTS.md, "Locking an action"'
            sed -n '/^## Locking an action/,/^## Code/p' gate/AGENTS.md | sed '$d'
            echo
            echo '## docs/design/fly.md, section 6.4'
            sed -n '/^### 6\.4 Action table/,/^### 6\.5/p' docs/design/fly.md | sed '$d'
            echo
            echo '## The diff'
            head -c 60000 /tmp/fly-models/report.md
            echo
            echo 'SCRO_FLY_MODELS_EOF'
          } >> "$GITHUB_OUTPUT"

---

# Fly model job

The vendored models of scro's Fly gate differ from Fly's live ones:
${{ needs.diff.outputs.title }}. You draft the rows of the operation table;
a PM reviews them and bumps the pin. You change no code.

Everything you need is below the line: the rule for locking an action, the
action table of section 6.4 of the Fly design, and the diff. The diff lists
the Machines API operations, mutations, queries and sweep hits that are new,
removed or changed, each with where it lands now.

For each new Machines API operation, each changed one whose row is wrong for
section 6.4, and each one the diff says has no row, propose its row in
`machinesRows` of `gate/packages/core/src/fly/operation-actions.ts`, using
only the actions of section 6.4: `Operation_id: row("action")`, or
`row("action", "show-secrets")` for a read whose `show_secrets` query
answers plaintext, or `row("action", "volume-snapshots")` for a volume
delete whose snapshots decide whether it destroys a store.

For each new or changed mutation, propose its entry in `mutationRows`:
`fieldName: "action"`. For a removed operation or mutation, say to delete
its row.

For each sweep hit placed nowhere, propose its place: in `secretFields`,
`"Type.field"`, when its answer can hold a secret or a credential; else in
`reviewedFields`, `"Type.field": "reason"`, with one line of reason. For a
Machines API answer the sweep flags off a secret row, propose its row's
action, or an entry in `reviewedSecretAnswers` with its reason.

Follow "Locking an action": lock only an operation whose purpose is to mint
a key or token, write a credential, grant a principal more permissions, or
irreversibly destroy a whole store of data. Give one line of reason per
entry. A changed operation whose row still fits needs no entry.

Then call `update_issue` once, with `issue_number`
${{ needs.diff.outputs.issue }} and `operation` `replace`. Set no title: the
issue's title already names the pin and the live models. The body has two
parts: your proposed entries under "Proposed entries", then the diff under
"Diff", unchanged. Say that a PM must review the entries, decide each one,
and bump the pin with
`bun run --filter @scro/core generate:fly-models --introspect`.

---

${{ needs.diff.outputs.reading }}
