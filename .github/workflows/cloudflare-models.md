---
name: Cloudflare model job
description: >-
  Weekly (docs/design/cloudflare.md §8.1). Diffs the vendored Cloudflare
  OpenAPI against the newest cloudflare/api-schemas commit with the gate's
  model script, and keeps one open issue per pin with the newest diff and
  drafted operation-actions.ts entries. It never pushes code: a PM bumps the
  pin.
on:
  schedule:
    - cron: "23 2 * * 1"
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
    title-prefix: "[cloudflare models] "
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
      - name: Diff the pinned OpenAPI against the newest api-schemas commit
        id: diff
        working-directory: gate/packages/core
        run: |
          latest="$(git ls-remote https://github.com/cloudflare/api-schemas refs/heads/main | cut -f1)"
          if ! printf '%s' "$latest" | grep -Eqx '[0-9a-f]{40}'; then echo "::error::unexpected api-schemas commit '$latest'"; exit 1; fi
          pinned="$(jq -r .commit vendor/cloudflare/operations.json)"
          mkdir -p /tmp/cloudflare-models
          bun scripts/generate-cloudflare-models.ts --diff "$latest" --report /tmp/cloudflare-models/report.md
          echo "title=api-schemas ${pinned:0:8} to ${latest:0:8}" >> "$GITHUB_OUTPUT"
          echo "pinned=${pinned:0:8}" >> "$GITHUB_OUTPUT"
          if [ -s /tmp/cloudflare-models/report.md ]; then
            echo "changed=true" >> "$GITHUB_OUTPUT"
          else
            echo "changed=false" >> "$GITHUB_OUTPUT"
            echo "::notice::api-schemas ${latest:0:8} changes nothing beyond token groups; nothing to do."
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
          TITLE: "[cloudflare models] ${{ steps.diff.outputs.title }}"
          PREFIX: "[cloudflare models] api-schemas ${{ steps.diff.outputs.pinned }} to "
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
              echo "> The agent step was skipped: the secret \`OPENCODE_API_KEY\` is not set, so no entries are drafted. A PM decides each operation below in \`gate/packages/core/src/cloudflare/operation-actions.ts\` under \`gate/AGENTS.md\` \"Locking an action\" and \`docs/design/cloudflare.md\` §8.5, then bumps the pin with \`generate:cloudflare-models --vendor <openapi.json> --commit <sha>\`."
            fi
            echo
            head -c 60000 /tmp/cloudflare-models/report.md
            if [ "$(wc -c < /tmp/cloudflare-models/report.md)" -gt 60000 ]; then echo; echo "(Cut at 60000 bytes. Run \`bun run --filter @scro/core generate:cloudflare-models --diff <commit> --report <path>\` for the rest.)"; fi
          } > /tmp/cloudflare-models/body.md
          if [ -n "$number" ]; then
            gh issue edit "$number" --repo "$GITHUB_REPOSITORY" --title "$TITLE" --body-file /tmp/cloudflare-models/body.md
            echo "::notice::wrote $TITLE to the pin's open issue #$number."
          else
            url="$(gh issue create --repo "$GITHUB_REPOSITORY" --title "$TITLE" --body-file /tmp/cloudflare-models/body.md)"
            number="${url##*/}"
            echo "::notice::opened issue #$number, $TITLE."
          fi
          echo "issue=$number" >> "$GITHUB_OUTPUT"
      - name: Gather the agent's reading
        id: reading
        if: steps.issue.outputs.issue != '' && steps.key.outputs.has_key == 'true'
        run: |
          {
            echo 'reading<<SCRO_CLOUDFLARE_MODELS_EOF'
            echo '## gate/AGENTS.md, "Locking an action"'
            sed -n '/^## Locking an action/,/^## Code/p' gate/AGENTS.md | sed '$d'
            echo
            echo '## docs/design/cloudflare.md, section 8.5'
            sed -n '/^### 8\.5 Action table/,/^### 8\.6/p' docs/design/cloudflare.md | sed '$d'
            echo
            echo '## The diff'
            head -c 60000 /tmp/cloudflare-models/report.md
            echo
            echo 'SCRO_CLOUDFLARE_MODELS_EOF'
          } >> "$GITHUB_OUTPUT"
---

# Cloudflare model job

The vendored Cloudflare OpenAPI of scro's Cloudflare gate differs from the
newest `cloudflare/api-schemas` commit: ${{ needs.diff.outputs.title }}. You
draft the entries of the operation table; a PM reviews them and bumps the
pin. You change no code.

Everything you need is below the line: the rule for locking an action, the
action table of section 8.5 of the Cloudflare design, and the diff. The diff
lists the operations that are new, removed or changed, each with the action
it lands in now, and the upkeep checks that fail on the newer model.

For each new or changed operation whose action is wrong for section 8.5, and
each operation a failing check names, propose its entry in
`gate/packages/core/src/cloudflare/operation-actions.ts`, using only the
actions of section 8.5:

- A rule in `operationRules`, where the first match wins:
  ``r("action", methods, re(`${A}/path/${P}$`))``. `methods` is `"GET"`,
  `"write"` (every method but `GET`), `"*"` or a list such as
  `["POST", "PUT"]`; `A` matches `/accounts/{account_id}` at the start, `Z`
  matches `/zones/{zone_id}` at the start, and `P` one `{param}`.
- For a write whose answer the secret sweep flags but that hands out no new
  secret: an entry in `reviewedSecretAnswers`,
  ``{ methods, path: re(`...`), reason: "..." }``.

Without a rule, a `GET` is `read`, or `secret.read` when the secret sweep
flags it, and any other method is `write.other`. Follow "Locking an action":
lock only an operation whose purpose is to mint a key or token, write a
credential, grant a principal more permissions, or irreversibly destroy a
whole store of data. A secret sweep hit lands in `credential.mint`,
`secret.read`, `app.secret_mint`, `data.read`, `assets.upload`, a locked or
deny row, or on `reviewedSecretAnswers`. Give one line of reason per
operation. A removed operation, or a change of token groups alone, needs an
entry only when a failing check names it.

Then call `update_issue` once, with `issue_number`
${{ needs.diff.outputs.issue }} and `operation` `replace`. Set no title: the
issue's title already names the pin and the newest commit. The body has two
parts: your proposed entries under "Proposed entries", then the diff under
"Diff", unchanged. Say that a PM must review the entries, decide each one,
and bump the pin with
`bun run --filter @scro/core generate:cloudflare-models --vendor <openapi.json> --commit <sha>`.

---

${{ needs.diff.outputs.reading }}
