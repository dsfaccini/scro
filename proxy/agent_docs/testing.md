# Testing

## Layers

- **Unit**: table tests per package. `internal/allowlist`, `internal/vault` and
  format code get exhaustive tables, including every rejected transition and
  every path normalization case.
- **Integration**: start the proxy and admin handlers in-process. Use
  `httptest.NewTLSServer` as the fake upstream. Pass its CA to the proxy as an
  upstream root and map hostnames to it through the proxy's resolver option.
- **End to end** (`make e2e`, `e2e/`, build tag `e2e`):
  - `TestGH` starts the server in-process through `server.Run` with test hooks
    (upstream roots, resolver, dial) that send `api.github.com` to a fake GitHub,
    plus a fake authorizer. It drives the admin API over HTTP with
    `softpasskey` (setup with the logged setup code, unlock, `credential.put`
    with the GitHub preset, `token.mint`), then runs the real `gh`
    (`/usr/bin/gh`, skipped if absent) with `HTTPS_PROXY`, `SSL_CERT_FILE`,
    a placeholder `GH_TOKEN` and a temporary `GH_CONFIG_DIR`: a read with
    injection, scrub and header filtering, an authorizer deny passed through, an
    allowed write, GraphQL, `407` for a wrong token, `503` after `SIGUSR1`,
    `503` and a `vault.expire` record after the fake clock passes the window,
    and no secret, token or header value in the log or in `gh`'s or `git`'s
    output. The same process serves the fetch listener as the fake authorizer
    calls it (a `FETCH_PATHS` GET, a listed GraphQL query, an unlisted query
    refused, a wrong secret refused), the agent host through the proxy with a
    signature the fake authorizer verifies, and the real `git ls-remote`
    against a fake smart-HTTP `github.com` that must see `Basic` with
    `x-access-token`.
  - `TestBinary` builds and runs the real binary with a temporary data
    directory: `serve` starts, `GET /v1/status` answers, the setup code is
    logged exactly once, `scro-proxy lock` is accepted, an unauthenticated
    `CONNECT` gets `407`, `SIGTERM` exits `0`, `audit verify` passes.
  - `e2e/testkit` runs `agent_docs/local-e2e.md` for real: it builds the test
    build and `scro-proxy-testkit`, starts the test build as a process with
    test upstreams to a fake GitHub (its own CA) and a fake authorizer, runs
    `bootstrap`, `gh api repos/o/r` (the fake GitHub must see the injected
    credential), `lock` (`503`) and `unlock`, and checks that the default build
    refuses `SCRO_PROXY_TEST_UPSTREAM`. `TestLocalE2ESetCredentials` drops and
    adds an LLM credential on a live token with `set-credentials`: without
    it a blind tunnel, which the network guard refuses there, the fake LLM
    being on loopback (C556); the key attached with it, same token.
  - `TestGH` runs in-process because the production binary has no hook that
    redirects an upstream host (D85); only the test build has one (D96).
- **Fake AWS** (`make fake-aws`, `e2e/fake-aws/`, Python under uv, C78): the
  test upstream of the 5c joint e2e, for the gate's scenarios to run real
  boto3 and the AWS CLI through the test build. It checks every signature
  with botocore's own signer, never the Go one, answers from `world.json`,
  and records each request for the scenarios to read
  (`e2e/fake-aws/README.md`). Its self-test, in proxy CI's `e2e` job, calls
  it straight with no proxy: each canned answer parses under boto3 and under
  the AWS CLI's botocore, a request changed after signing is rejected, and
  the check accepts every request of `docs/testdata/sigv4.json`.
- **Container** (CI only): build the Docker image, run it with a temporary
  volume, check `GET /v1/status`, the `407` to an unauthenticated `CONNECT`,
  `scro-proxy lock`, a clean stop and `audit verify`. This user cannot reach
  the Docker socket.

## Rules

- Tests that write go to a fake upstream. The real GitHub API is for read-only
  smoke tests only.
- Never use a real credential in a test. Use a generated value and assert it
  never appears in logs or responses.
- Use `softpasskey` for every assertion. Do not stub out signature checks.
- A security invariant in `AGENTS.md` has at least one test that fails when the
  invariant breaks.
- No sleeps for synchronization. Inject a clock where time matters (window expiry,
  token expiry, challenge expiry).
