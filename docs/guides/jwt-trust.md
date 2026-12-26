# Sign in from GitHub Actions without a stored token

A GitHub Actions job can sign in to scro with the token GitHub signs for it,
so GitHub stores no scro secret. You add one **cloud job** on the vault
page and sign it with your passkey: it says which workflow may sign in and
which of your credentials it may use. One step of the job trades a token from GitHub, a JWT, for an
**ephemeral token**, and the steps after it use scro as a machine does.

Needs scro v0.10.0 or later. Any other workload whose platform signs it a JWT
can sign in too ([Other workloads](#other-workloads)).

## Before you start

- **A job stays signed in for the time you set** on the cloud job: 15 minutes
  unless you change it, an hour at most. Locking the vault or removing the
  cloud job ends it at once.
- **The credentials the job needs are in the vault**
  ([Get credentials into the vault](../../gate/docs/getting-started.md#get-credentials-into-the-vault)).
- **The vault must be unlocked** while the job runs.
- **The runner must reach the proxy listener**
  ([GitHub Actions today, step 1](../../gate/docs/github-actions.md#1-reach-the-proxy-listener)).
  On a tailnet, the job joins it in a step before the sign-in. A cloud job's
  tokens work from any address, so it has no source CIDRs to set.
- **Any code in the job can sign in** and use the cloud job's credentials. Step 1
  limits that to one workflow on one branch, and step 3 to one of its jobs.

## 1. Add the cloud job

Print the repo's two ids. Here and below, write `OWNER/REPO` as GitHub shows
it: the match is case-sensitive.

```sh
gh api repos/OWNER/REPO --jq '"repository_owner_id=\(.owner.id)", "repository_id=\(.id)"'
```

On the vault page, unlock the vault, open **Machines**, then **Cloud jobs**,
and tap **Add cloud job**. Set these fields, and keep the others as the preset fills them in:

| Field | Value |
|---|---|
| **Preset** | **GitHub Actions** |
| **Job name** | a name for the cloud job, such as `web-deploy` |
| **Name in approvals** | the name the job's requests carry, such as `ci-web`. No machine may have the same one |
| **Pinned claims** | in place of what the preset put there, the two lines the command printed and the two lines below |
| **Ephemeral token lifetime (seconds)** | `900`, which is 15 minutes, or up to `3600` when the job needs scro for longer |
| **Credentials** | only what the workflow needs |

```text
workflow_ref=OWNER/REPO/.github/workflows/deploy.yml@refs/heads/main
event_name=push
```

Tap **Save cloud job** and confirm with a passkey that unlocks. **Check**, on
the cloud job's row, then tells you whether the proxy process can fetch GitHub's
signing keys.

A JWT must match every pinned claim. In a value, `*` stands for any text.

- **Pin `workflow_ref`.** Without it, any workflow on any branch of the repo
  can sign in, one an agent has just pushed included.
- **Pin `event_name`.** A fork can trigger `pull_request_target` and
  `workflow_run`, which run the workflow file on your default branch
  ([securely using `pull_request_target`](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target)).
- **Give each workflow its own cloud job,** and pin each so that no other
  workflow's JWT matches it. A JWT that matches several can sign in as any of
  them.

## 2. Add the sign-in script

Do steps 2 and 3 on your own computer. On a machine connected to scro they
go through it, which asks you first and needs the vault's GitHub token to have the
**Variables** and **Workflows** permissions.

Store the proxy CA, which is public, in the Actions variable `SCRO_CA`:

```sh
gh variable set SCRO_CA --repo OWNER/REPO --body "$(curl -sSf --noproxy '*' https://vault.example.com/v1/ca.pem)"
```

Commit this file as `.github/scro.sh`, with your own hosts in its first
lines. It runs on GitHub's Ubuntu runners.

```sh
# Signs the job's later steps in to scro.
set -euo pipefail
vault=https://vault.example.com  # the vault page
proxy=vault.example.com:8080     # the proxy listener
bypass=.actions.githubusercontent.com,.blob.core.windows.net
# GITHUB_TOKEN works only off the proxy. Drop this line when the cloud job
# holds your GitHub credential.
bypass="$bypass,github.com,api.github.com,uploads.github.com"

export HOME="$RUNNER_TEMP"  # the setup lines below write the CA under HOME
dir="$HOME/.config/scro"
mkdir -p "$dir/certs"
printf '%s\n' "$SCRO_CA" > "$dir/ca.pem"
cp "$dir/ca.pem" "$dir/certs/$(openssl x509 -in "$dir/ca.pem" -noout -hash).0"

jwt=$(curl -sSf --noproxy '*' -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$vault" | jq -r .value)
answer=$(printf 'proxy-user = "job:oidc:%s"\n' "$jwt" | curl -sS -K - \
  --proxy "https://$proxy" --proxy-cacert "$dir/ca.pem" --cacert "$dir/ca.pem" \
  -X POST https://scro.agent/v1/oidc/exchange)
token=$(jq -r '.token // empty' <<< "$answer")
if [ -z "$token" ]; then
  jq -r .message <<< "$answer"
  exit 1
fi
echo "::add-mask::$token"

# Give the later steps the proxy, its CA and each credential's placeholder.
jq -r '.setup_lines[]' <<< "$answer" > "$dir/setup.sh"
. "$dir/setup.sh"
export HTTPS_PROXY="https://$(jq -r .agent_id <<< "$answer"):$token@$proxy"
export NO_PROXY="${NO_PROXY:+$NO_PROXY,}$bypass"
export https_proxy="$HTTPS_PROXY" no_proxy="$NO_PROXY"
export GIT_SSL_CAINFO="$SSL_CERT_FILE" GIT_PROXY_SSL_CAINFO="$SSL_CERT_FILE"
for name in HTTPS_PROXY https_proxy NO_PROXY no_proxy GIT_SSL_CAINFO GIT_PROXY_SSL_CAINFO \
  $(sed -n 's/^export \([A-Za-z0-9_]*\)=.*/\1/p' "$dir/setup.sh"); do
  echo "$name=${!name}"
done >> "$GITHUB_ENV"
```

## 3. Sign the job in

Save the workflow as `.github/workflows/deploy.yml`, the file step 1 pins:

```yaml
on:
  push:
    branches: [main]
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write       # lets this job ask GitHub for a JWT
    steps:
      - uses: actions/checkout@v5
      - name: Sign in to scro
        run: bash .github/scro.sh
        env:
          SCRO_CA: ${{ vars.SCRO_CA }}
      - run: ./deploy.sh
      - name: Sign out of scro
        if: always()
        run: curl -sS --proxy-cacert "$SSL_CERT_FILE" -X DELETE https://scro.agent/v1/oidc/exchange || true
```

The last step signs the job out, so its token stops working when the job
ends, even after a failed step. When the sign-out fails, its log says why,
and the token works until its time runs out.

Every step after the sign-in uses scro, a `uses:` step included, and holds
the placeholder of each credential on the cloud job, such as `OPENAI_API_KEY`.
Remove the `env:` lines that set those names from Actions secrets.

Give `id-token: write` to no other job of the workflow: it could sign in too.

Once no workflow reads an Actions secret any more, delete it. Revoke its key
at the provider too, unless the vault holds that same key.

## When a request asks

- The request waits for your tap, up to 90 seconds for GitHub; an AWS request
  fails at once. When the step fails, approve the request, then re-run the
  job within 15 minutes of approving.
- The approval names the run, such as `jwt:web-deploy:run:RUN_ID`, where
  `RUN_ID` is the number in the run's address on GitHub. To stop the cloud
  job or that run, tap **Deny**, change **this time** to **do anything for 1 h** and tap
  **Go to the block**, which links to the cloud job with that run's instance id. On the vault page, tap the cloud job's block icon. When any run is connected, signed in within the last hour, blocked, or named by the link, the dialog asks under **What to
  block** for **Every run** or one run, naming each run by its run id (such as
  `run:RUN_ID`) and, when available, its display hint (such as `OWNER/REPO@REF`), and preselects the linked run even after its ephemeral token signed out or ended. Otherwise, **Block for 1 h** blocks every run for an hour; a run's block covers its re-runs. Lifting a block early
  takes the vault unlocked and a passkey that unlocks.
- A grant covers every run with the same **Name in approvals**, not only this
  one.

## When a step fails

| The step prints | Do this |
|---|---|
| `vault locked` | Unlock the vault, then re-run the job. |
| `this ephemeral token has ended`, `token missing, unknown or expired`, or only `407` or `Proxy Authentication Required` | The token ended: its time ran out, the vault was locked, the cloud job was edited or removed, or the proxy process restarted. Unlock the vault if it is locked, raise **Ephemeral token lifetime (seconds)** if the job needs longer, then re-run the job. |
| `JWT claims do not match any configured trust` | Compare the cloud job's pinned claims with the repo, the workflow file, the branch and the event. |
| `JWT audience does not match vault origin` | Set `vault=` in the script to the vault page's address, with its port if it has one and no `/` at the end. |
| `JWT did not verify` | Wait a minute and re-run the job. If it fails the same way, check that **Cloud jobs** lists one for GitHub Actions (step 1), and tap **Check** on its row. The proxy process's log names the reason. |
| `ACTIONS_ID_TOKEN_REQUEST_TOKEN: unbound variable` | Add `id-token: write` to the job's permissions. |

To end a cloud job, tap **Remove** on its row: its ephemeral tokens stop
working at once. Saving a change with **Edit** ends them too, and the next
job signs in under the changed cloud job.

## Other workloads

Pick another **Preset** for a workload elsewhere. Each has claims you must
pin, so that no one else's workload can sign in:

| Preset | Issuer | Pin at least |
|---|---|---|
| **Anthropic Managed Agents (WAG)** | yours, `https://identity.anthropic.com/issuers/iss_…` | `tenant` |
| **Anthropic Claude Tag** | filled in | `tenant` |
| **Custom OIDC / WAG**, GitLab CI | `https://gitlab.com` | `project_id`, and `ref_path` such as `refs/heads/main`: `project_id` alone lets every pipeline of the project sign in, a merge request's included |
| **Custom OIDC / WAG**, any other | the JWT's `iss` | an exact claim or a subject prefix that names your own organization or project, and that no other customer of the issuer can set |

The workload asks its platform for a JWT whose audience is the vault page's
address. It opens a connection through the proxy listener to
`https://scro.agent`, with any username and the proxy password `oidc:JWT`,
and sends `POST /v1/oidc/exchange`, as the script above does. The JSON answer
holds the `token`, its `agent_id` and `expires_at`, and the `setup_lines`.

The limits and the checks on each JWT are in
[jwt-trust.md](../design/jwt-trust.md).
