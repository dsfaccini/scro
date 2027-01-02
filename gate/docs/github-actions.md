# GitHub Actions today

A GitHub Actions job can use scro today the way a machine does: it
holds a machine token, the proxy CA and placeholders, and the vault holds
the credentials. This page is the **interim path**: the machine token sits
in an Actions secret.

From scro v0.10.0, a job can sign in with its GitHub OIDC token instead and
keep no scro secret in GitHub
([Sign in from GitHub Actions without a stored token](../../docs/guides/jwt-trust.md)).
[GitHub Actions, planned](github-actions-planned.md) will make that one
command; it is not built yet.

## What it costs

Know these before you store a token in GitHub:

- **The token sits in GitHub.** Any step of a job that reads the secret can
  copy the token, and the copy works until the token expires, at most 30 days
  by default, or until you revoke it on the vault page. The copy works only
  while the vault is unlocked, and only for the credentials you
  ticked.
- **On GitHub-hosted runners the token works from any address.** Each job
  gets a new address, from 8,350 ranges on 2026-11-26 (`gh api meta`, the
  `actions` list). GitHub recommends against allowlisting them, and only
  larger runners on GitHub Enterprise Cloud get static addresses
  ([GitHub-hosted runners, IP addresses](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#ip-addresses),
  [larger runners](https://docs.github.com/en/actions/reference/runners/larger-runners)).
  A token bound at its first use would refuse every job after the
  first, so the token must name `0.0.0.0/0` and `::/0`, the unbound default.
  The form for adding a machine shows its red unbound warning.
- **Jobs need the vault unlocked.** While the vault is locked, every request
  the job sends through scro fails with `scro: vault locked`. Lock alerts
  tell you before the window ends
  ([What expires](getting-started.md#what-expires-and-what-renewing-costs)).
- **GitHub requests change identity.** Every request through the proxy
  process to `github.com`, `api.github.com` or `uploads.github.com` goes out
  with the vault's GitHub token, or is refused when the CI token holds no
  GitHub credential. The proxy process drops the client's own
  `Authorization` on a host that a credential with a gate or ask rules
  names, as the GitHub credential names GitHub's hosts
  ([ARCHITECTURE.md, "Request path"](../../proxy/docs/ARCHITECTURE.md#request-path)),
  so the job's `GITHUB_TOKEN` never reaches GitHub through it. Step 4 keeps
  GitHub's hosts out of the proxy unless the job should act as your token.

A runner whose address is fixed, such as a self-hosted runner on a server,
binds its token as any server does
([Bind each server's token](../../proxy/docs/deploy.md#bind-each-servers-token)).

## 1. Reach the proxy listener

The runner must reach the proxy listener, port 8080 of the scro VM.

- **Public ports.** GitHub-hosted runners reach the listener only while 8080
  is open to the internet. The firewall step's advice to limit 8080 to your
  machines' addresses
  ([vm.md, step 1](deploy/vm.md#1-the-vm-and-its-firewall))
  cannot cover hosted runners.
- **A tailnet.** The job joins the tailnet with Tailscale's action,
  `tailscale/github-action@v4`, as an ephemeral node, with an OAuth client that
  may assign the tag `tag:agent`, which the tailnet policy lets reach the
  proxy listener only ([tailnet.md, step 6](deploy/tailnet.md#6-the-vault-the-policy-the-machines)).
  Each job gets a new tailnet address
  ([Tailscale, ephemeral nodes](https://tailscale.com/kb/1111/ephemeral-nodes)),
  so name the tailnet range `100.64.0.0/10` as the token's source CIDR: only
  devices in your tailnet can use it.
  The action's inputs are in its README
  ([tailscale/github-action](https://github.com/tailscale/github-action/blob/v4.4.0/README.md)).
- **A self-hosted runner** at a fixed address keeps the default: the token
  binds at its first use.

## 2. Add a machine for CI

This path stores a machine token, so you add a machine, not a cloud job. On
the vault page, **Machines**, **Add machine**
([vm.md, step 4](deploy/vm.md#4-set-up-the-proxy-process), item 5):

- **Machine name:** one per repo, such as `ci-pydantic-ai`. Approvals, grants
  and blocks are per machine name, so a name of its own keeps CI apart from
  your machines.
- **Credentials it may use:** only what the workflows need. Leave the GitHub
  credential out unless a step must act as your token, such as a release
  step that pushes a tag.
- **Lifetime** and **Alerts before it expires:** as for any token. Renew it on
  the vault page later; nothing changes in GitHub.
- **Where it works from:** "These source CIDRs" with `0.0.0.0/0` and `::/0`
  on GitHub-hosted runners, `100.64.0.0/10` on a tailnet, or keep "The
  address of its first use" on a self-hosted runner at a fixed address.

The page shows the setup command once, under **Other ways to set it up**,
**Without the scro CLI**. Copy two
things from it before you tap **Done, hide the token**: the value of its `HTTPS_PROXY` line, which
holds the token, and its placeholder lines, such as
`export GH_TOKEN=scro-github-k3n9x2ab`. The CA is public: the setup command
prints it too, and the proxy process keeps it as `ca.pem`.

## 3. Store it in GitHub

Under the repo's **Settings → Secrets and variables → Actions**:

- **`SCRO_PROXY_URL`**, a secret: the `HTTPS_PROXY` value,
  `https://ci-pydantic-ai:scro_…@vault.example.com:8080`.
- **`SCRO_CA`**, a variable or a secret: the CA certificate, PEM.

Leave the other secrets as they are until step 5.

## 4. Add the scro step

Add this step to each job that uses a vault credential, after
`actions/checkout`, which fetches with the job's `GITHUB_TOKEN`:

```yaml
      - name: Route through scro
        env:
          SCRO_PROXY_URL: ${{ secrets.SCRO_PROXY_URL }}
          SCRO_CA: ${{ vars.SCRO_CA }}
        run: |
          d="$RUNNER_TEMP/scro"
          mkdir -p "$d"
          printf '%s\n' "$SCRO_CA" > "$d/ca.pem"
          cat /etc/ssl/certs/ca-certificates.crt "$d/ca.pem" > "$d/ca-bundle.pem"
          sudo cp "$d/ca.pem" /usr/local/share/ca-certificates/scro.crt
          sudo update-ca-certificates
          bypass=localhost,::1,127.0.0.1,127.0.0.0/8,.actions.githubusercontent.com,.blob.core.windows.net
          bypass="$bypass,github.com,api.github.com,uploads.github.com"
          {
            echo "HTTPS_PROXY=$SCRO_PROXY_URL"
            echo "https_proxy=$SCRO_PROXY_URL"
            echo "NO_PROXY=$bypass"
            echo "no_proxy=$bypass"
            echo "SSL_CERT_FILE=$d/ca-bundle.pem"
            echo "REQUESTS_CA_BUNDLE=$d/ca-bundle.pem"
            echo "NODE_EXTRA_CA_CERTS=$d/ca.pem"
            echo "NODE_USE_ENV_PROXY=1"
            echo "GIT_SSL_CAINFO=$d/ca-bundle.pem"
            echo "GIT_PROXY_SSL_CAINFO=$d/ca-bundle.pem"
            echo "GIT_HTTP_PROXY_AUTHMETHOD=basic"
          } >> "$GITHUB_ENV"
      - run: pytest
        env:
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}   # holds the placeholder after step 5
```

What each part is for:

- **Every later step of the job** gets these variables, not the step that
  writes them
  ([workflow commands](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#setting-an-environment-variable)).
  So every later step, a third-party action's included, can read the token
  in `HTTPS_PROXY`. To narrow that, put the lines in the `env:` of only the
  steps that need scro instead of writing them to `GITHUB_ENV`.
- **Both cases.** Go reads `HTTPS_PROXY` before `https_proxy`; curl,
  `@actions/http-client` and Node read the lower case first.
- **`NO_PROXY`** keeps GitHub's own Actions hosts, for caches, artifacts,
  logs and the OIDC token, off the proxy, and GitHub's API hosts too, so
  `GITHUB_TOKEN` keeps working. Write each domain with a leading dot: the
  Azure storage SDK behind `actions/cache` and `actions/upload-artifact`
  matches subdomains only that way, and `@actions/http-client` does not
  understand `*.`. Drop the second `bypass` line when the token holds your
  GitHub credential and the job should act as your token.
- **The CA.** The file under `RUNNER_TEMP` resolves in Docker actions and job
  containers too: the runner mounts `RUNNER_TEMP` there and rewrites the
  path in each variable
  ([actions/runner, `ContainerActionHandler.cs`](https://github.com/actions/runner/blob/v2.338.2/src/Runner.Worker/Handlers/ContainerActionHandler.cs)).
  `SSL_CERT_FILE` is a whole bundle, since httpx replaces its roots with it.
  `REQUESTS_CA_BUNDLE` is Python `requests`'. curl checks the proxy
  listener's certificate against its built-in store, never
  `SSL_CERT_FILE` (only `--proxy-cacert` changes that), so the two `sudo`
  lines add the CA to the system store; GitHub-hosted
  Linux and macOS runners have passwordless sudo
  ([GitHub-hosted runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)).
  The path `/etc/ssl/certs/ca-certificates.crt` and `update-ca-certificates`
  are Ubuntu's; other images keep their roots elsewhere.
- **`NODE_USE_ENV_PROXY=1`** sends Node's built-in `fetch` and `https`
  through the proxy: without it they ignore `HTTPS_PROXY`, and an SDK built
  on them sends the placeholder to the service, which refuses it. `fetch`
  reads it from Node 22.21 and 24.0, `https` from 22.21 and 24.5; Node 20
  ignores it
  ([Node.js CLI options](https://github.com/nodejs/node/blob/v24.22.1/doc/api/cli.md)).
  `https` connects to the proxy without a server name and checks its
  certificate against the host in `SCRO_PROXY_URL`, which must be the vault
  host or a name in the proxy process's `SCRO_PROXY_PROXY_HOSTS`. Node
  matches `NO_PROXY` by name and exact address, never by range, hence
  `127.0.0.1` beside `127.0.0.0/8`
  ([agent-machine.md, "Node, Bun and Python"](agent-machine.md#node-bun-and-python)).
- **git** checks the proxy listener's certificate with
  `GIT_PROXY_SSL_CAINFO`; `GIT_SSL_CAINFO` covers only the server
  ([git `http.proxySSLCAInfo`](https://github.com/git/git/blob/v2.56.1/Documentation/config/http.adoc)).

A job's own `permissions:` still decide what `GITHUB_TOKEN` can do: set them
to `contents: read` or narrower where the job needs no more
([What scro cannot protect](getting-started.md#what-scro-cannot-protect)).

## 5. Put placeholders in the secrets

Once every job that reads a secret runs the scro step, the secret's real key
can go; a job without the step would send the placeholder to the provider,
which refuses it. Each secret a vault credential replaces keeps its name and
holds its placeholder from the setup lines, such as `OPENAI_API_KEY` with
`scro-openai-x8k2m4pq`.

Then revoke the old key at its provider, or keep it only until the jobs pass
([Move a machine that already holds tokens](getting-started.md#move-a-machine-that-already-holds-tokens)).

GitHub never shows a secret's value again. For a key that lives only in
GitHub, make a new one at the provider and store it on the vault page ([Get credentials into the vault](getting-started.md#get-credentials-into-the-vault)).

## 6. When a request asks

A GitHub request that asks holds up to 90 seconds while you decide on your
phone. A job's default `timeout-minutes` is 360, so the hold fits
([workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax)).
When nobody taps within 90 seconds:

1. The step fails with the approval id, and the job usually fails with it.
2. The approval stays pending for 1 h. Approve it.
3. Re-run the failed job on GitHub within 15 minutes of approving: the
   same request then goes through once
   ([Asks still reach your phone](../../proxy/docs/deploy.md#asks-still-reach-your-phone)).
   A re-run that sends a different request, such as a push of another
   commit, asks again.

An AWS request that asks fails at once, and a retry after the approval goes
through.

## 7. What runs out

As on any machine
([What runs out](agent-machine.md#what-runs-out)): the vault's window and the
token's lifetime. Renew either on the vault page; nothing changes in GitHub.
An expired token's refusal says when it expired.

## What this path does not cover

- **Fork pull requests** get no secrets, `GITHUB_TOKEN` aside, so their jobs
  get no machine token
  ([events that trigger workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows)).
- **`pull_request_target` and `workflow_run`** jobs get the repo's secrets
  on events a fork can trigger
  ([securely using `pull_request_target`](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target)).
  Never give `SCRO_PROXY_URL` to such a workflow.
- **Environments with required reviewers** would keep the secret from a job
  until someone approves, but private repositories get them only on GitHub
  Enterprise
  ([deployments and environments](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments)).
- **Publishing to PyPI, TestPyPI, npm, and crates.io:** scro ships `npm`,
  `pypi`, `testpypi`, and `crates-io` presets (`proxy/internal/presets/registries.go`).
  `npm`, `pypi`, and `crates-io` route ask rules (such as uploads and yanks)
  through the generic `route` gate, while `testpypi` allows uploads directly
  (denying `/_/oidc/**`). GitHub OIDC trusted publishing exchanges a job's own
  OIDC token directly with the registry and bypasses scro.
- **CI runs what a push brings.** An agent's push to a branch can change the
  tests a job runs, and those tests can use every credential the token holds
  without asking, as with Actions secrets
  ([What scro cannot protect](getting-started.md#what-scro-cannot-protect)).
