---
name: AWS model job
description: >-
  Weekly (C34). Diffs the pinned botocore service models against the latest
  botocore release with the gate's model script, and keeps one open issue per
  pin with the newest diff and drafted action-table rows. It never pushes
  code: a PM bumps the pin.
on:
  schedule:
    - cron: "5 2 * * 1"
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
    title-prefix: "[aws models] "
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
      - name: Diff the pinned botocore against the latest release
        id: diff
        working-directory: gate/packages/core
        run: |
          latest="$(curl -fsS https://pypi.org/pypi/botocore/json | jq -r .info.version)"
          case "$latest" in *[!0-9.]*|'') echo "::error::unexpected botocore version '$latest'"; exit 1 ;; esac
          pinned="$(sed -n 's/^export const pinnedBotocore = "\(.*\)"$/\1/p' scripts/generate-aws-models.ts)"
          mkdir -p /tmp/aws-models
          bun scripts/generate-aws-models.ts --diff "$latest" --report /tmp/aws-models/report.md
          echo "title=botocore $pinned to $latest" >> "$GITHUB_OUTPUT"
          echo "pinned=$pinned" >> "$GITHUB_OUTPUT"
          if [ -s /tmp/aws-models/report.md ]; then
            echo "changed=true" >> "$GITHUB_OUTPUT"
          else
            echo "changed=false" >> "$GITHUB_OUTPUT"
            echo "::notice::botocore $latest changes nothing in scope; nothing to do."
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
          TITLE: "[aws models] ${{ steps.diff.outputs.title }}"
          PREFIX: "[aws models] botocore ${{ steps.diff.outputs.pinned }} to "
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
              echo "> The raw diff, until the agent of [this run]($RUN_URL) replaces this body with drafted action-table rows and the diff."
            else
              echo "> The agent step was skipped: the secret \`OPENCODE_API_KEY\` is not set, so no action-table rows are drafted. A PM decides each operation below under \`gate/AGENTS.md\` \"Locking an action\" and \`gate/docs/design/aws-gate.md\` §2, then bumps \`pinnedBotocore\`."
            fi
            echo
            head -c 60000 /tmp/aws-models/report.md
            if [ "$(wc -c < /tmp/aws-models/report.md)" -gt 60000 ]; then echo; echo "(Cut at 60000 bytes. Run \`bun run --filter @scro/core generate:aws-models --diff <version> --report <path>\` for the rest.)"; fi
          } > /tmp/aws-models/body.md
          if [ -n "$number" ]; then
            gh issue edit "$number" --repo "$GITHUB_REPOSITORY" --title "$TITLE" --body-file /tmp/aws-models/body.md
            echo "::notice::wrote $TITLE to the pin's open issue #$number."
          else
            url="$(gh issue create --repo "$GITHUB_REPOSITORY" --title "$TITLE" --body-file /tmp/aws-models/body.md)"
            number="${url##*/}"
            echo "::notice::opened issue #$number, $TITLE."
          fi
          echo "issue=$number" >> "$GITHUB_OUTPUT"
      - name: Gather the agent's reading
        id: reading
        if: steps.issue.outputs.issue != '' && steps.key.outputs.has_key == 'true'
        run: |
          {
            echo 'reading<<SCRO_AWS_MODELS_EOF'
            echo '## gate/AGENTS.md, "Locking an action"'
            sed -n '/^## Locking an action/,/^## Code/p' gate/AGENTS.md | sed '$d'
            echo
            echo '## gate/docs/design/aws-gate.md, section 2'
            sed -n '/^## 2\. Action table/,/^## 3\. Classifier/p' gate/docs/design/aws-gate.md | sed '$d'
            echo
            echo '## The diff'
            head -c 60000 /tmp/aws-models/report.md
            echo
            echo 'SCRO_AWS_MODELS_EOF'
          } >> "$GITHUB_OUTPUT"
---

# AWS model job

The pinned botocore service models of scro's AWS gate differ from the latest
botocore release: ${{ needs.diff.outputs.title }}. You draft the action-table
rows; a PM reviews them and bumps the pin. You change no code.

Everything you need is below the line: the rule for locking an action, the
action table of section 2 of the AWS gate design, and the diff. The diff
lists the operations that are new, removed or changed in the seven service
models, and the upkeep checks that fail on the newer models.

For each new or changed operation, propose its entry in
`gate/packages/core/src/aws/operation-actions.ts`, as
`Name: ["action", "levels"]`, using only the actions of section 2 and the
levels code the diff prints. Follow "Locking an action": lock only an
operation whose purpose is to mint a key or token, write a credential, grant
a principal more permissions, or irreversibly destroy a whole store of data.
A permission-management operation goes to a policy row. An operation whose
IAM actions are all List or Read is `read`; anything else that no row names
is `write.other`. Give one line of reason per operation. Also say which
`sensitive` members are secret members and which operations pass a role. For
a removed operation, say which entry to delete.

Then call `update_issue` once, with `issue_number`
${{ needs.diff.outputs.issue }} and `operation` `replace`. Set no title: the
issue's title already names the pin and the latest release. The body has two
parts: your proposed rows under "Proposed rows", then the diff under "Diff",
unchanged. Say that a PM must review the rows, decide each one, and bump
`pinnedBotocore` in `gate/packages/core/scripts/generate-aws-models.ts`.

---

${{ needs.diff.outputs.reading }}
