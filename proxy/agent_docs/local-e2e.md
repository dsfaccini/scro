# Local end-to-end run

How the gate process (`../gate`) runs the real `gh` through the proxy process
to a fake GitHub on one machine, unattended. `e2e/testkit` runs this flow in
`make e2e`.

The production binary cannot redirect an upstream host (D85). The test build
can: `bin/scro-proxy-test`, built with the `proxytest` tag, reads
`SCRO_PROXY_TEST_UPSTREAM`, `SCRO_PROXY_TEST_UPSTREAM_CA` (D96) and
`SCRO_PROXY_TEST_UPSTREAM_STRICT` (C-proxy-test-upstream-strict).
`bin/scro-proxy` refuses all three as unknown variables. Never deploy the test
build.

`bin/scro-proxy-testkit` plays the person at the vault page with a software
passkey. Its state file holds that passkey's private key: test material only.

## 1. Build

```sh
export PATH=$HOME/.local/go/bin:$PATH
cd /path/to/scro/proxy
make build-test build-testkit   # bin/scro-proxy-test, bin/scro-proxy-testkit
```

## 2. Fake GitHub

The fake upstream must present a certificate for `api.github.com`,
`github.com` and `uploads.github.com` signed by the CA in
`SCRO_PROXY_TEST_UPSTREAM_CA`. The proxy process trusts only that CA for upstream TLS in
the test build. One way to make both:

```sh
work=$(mktemp -d)
mkdir -m 700 "$work/data" "$work/testkit"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=fake-github-ca -keyout "$work/upstream-ca.key" -out "$work/upstream-ca.pem"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=api.github.com -addext 'basicConstraints=critical,CA:FALSE' \
  -addext 'subjectAltName=DNS:api.github.com,DNS:github.com,DNS:uploads.github.com' \
  -CA "$work/upstream-ca.pem" -CAkey "$work/upstream-ca.key" \
  -keyout "$work/fake-github.key" -out "$work/fake-github.pem"
```

Serve HTTPS with `fake-github.pem` and `fake-github.key` on `127.0.0.1:9443`.
The `Host` header tells the three names apart.

## 3. Start the test build

```sh
SCRO_PROXY_DATA_DIR="$work/data" \
SCRO_PROXY_PROXY_ADDR=127.0.0.1:8080 \
SCRO_PROXY_VAULT_ADDR=127.0.0.1:8081 \
SCRO_PROXY_FETCH_ADDR=127.0.0.1:8082 \
SCRO_PROXY_VAULT_ORIGIN=https://vault.test \
SCRO_PROXY_GATE_URL=http://127.0.0.1:8787 \
SCRO_PROXY_SEAM_SECRET="$SEAM_SECRET" \
SCRO_PROXY_AGENT_HOST=scro.agent \
SCRO_PROXY_GATE_GITHUB_FETCH_PATHS="$FETCH_PATHS" \
SCRO_PROXY_GATE_GITHUB_FETCH_QUERIES="$FETCH_QUERIES" \
SCRO_PROXY_TEST_UPSTREAM=api.github.com=127.0.0.1:9443,github.com=127.0.0.1:9443,uploads.github.com=127.0.0.1:9443 \
SCRO_PROXY_TEST_UPSTREAM_CA="$work/upstream-ca.pem" \
  ./bin/scro-proxy-test serve >"$work/proxy.log" 2>&1 &
proxy_pid=$!
```

- The vault listener serves plain HTTP because its address is a loopback IP
  (D81). The vault origin `https://vault.test` never resolves; it is only the
  WebAuthn origin and RP ID the testkit's passkey signs.
- `SEAM_SECRET` is the seam secret: at least 32 bytes, what the proxy process
  sends as `Authorization: Bearer` to `/v1/authorize` and the gate process
  sends to `/v1/fetch`. The gate process takes the same value as
  `SCRO_GATE_SEAM_SECRET`. The gate process ships the values for
  `FETCH_PATHS` and `FETCH_QUERIES`; leave both unset if the run makes no fetch.
- The gate process listens on `127.0.0.1:8787` here; use its real address.
  One gate process runs every gate; each authorize call names its gate,
  `"gate": "github"` for a GitHub credential. `SCRO_PROXY_AGENT_HOST` is the
  agent host the `scro` CLI reaches the gate process at.
- The first log line is a `WARN` starting `TEST BUILD: test upstreams are
  active`. Without `SCRO_PROXY_TEST_UPSTREAM_STRICT=1`, a hostname not in
  `SCRO_PROXY_TEST_UPSTREAM` resolves through real DNS; with
  `SCRO_PROXY_TEST_UPSTREAM_STRICT=1`, unmapped lookups and dials fail closed.
- `SCRO_PROXY_TEST_UPSTREAM` takes IP literals, not names. The upstream map and
  CA variables are set together or not at all; `SCRO_PROXY_TEST_UPSTREAM_STRICT=1`
  requires both and rejects any value other than `1`.

## 4. Bootstrap

```sh
./bin/scro-proxy-testkit bootstrap \
  --admin http://127.0.0.1:8081 --origin https://vault.test \
  --log "$work/proxy.log" --state "$work/testkit/state.json" \
  --github-token ghp_fake_e2e_token --agent-id scro-e2e --gate github \
  --cidr 127.0.0.1/32 --proxy 127.0.0.1:8080 --window 1h --ttl 24h \
  >"$work/bootstrap.json"
```

It waits for `GET /v1/status`, reads the setup code from the log, then runs
`vault.setup`, `vault.unlock`, `credential.put` with the GitHub preset from
`GET /v1/presets` and its gate, and `token.mint`. It writes the
proxy CA next to the state file and prints one JSON object:

```json
{"token":"scro_…","agent_id":"scro-e2e","https_proxy":"https://scro-e2e:scro_…@127.0.0.1:8080","ca_pem_path":"/tmp/…/testkit/proxy-ca.pem","credential_id":"github-main","credential_ids":["github-main"]}
```

- The GitHub credentials carry the GitHub preset's gate, `github` (C4).
  `--gate` is optional; given, it must name that gate, or bootstrap stops
  before vault setup. Whether the proxy process configures the gate does not
  matter to bootstrap; without it, each request with the credential gets
  `503`.
- `--github-token` is the fake secret the proxy process injects; the fake GitHub sees
  it as `Authorization: token ghp_fake_e2e_token`.
- The state file must not exist yet; bootstrap creates it with mode `0600`.
- `--credential-id` defaults to `github-main` for a single `--github-token`.
- `--group NAME` puts every credential in the credential group `NAME` (D106);
  its members share the GitHub gate.

### Several owners in one credential group

Repeat `--github-token` and `--credential-id`, one of each per credential,
paired in order, and give `--group`, which is required with more than one
token. Bootstrap stores each credential with the GitHub preset, the
gate and the group, and mints one token for all of them:

```sh
./bin/scro-proxy-testkit bootstrap \
  --admin http://127.0.0.1:8081 --origin https://vault.test \
  --log "$work/proxy.log" --state "$work/testkit/state.json" \
  --agent-id scro-e2e --gate github --group github \
  --github-token ghp_fake_alice --credential-id github-alice \
  --github-token ghp_fake_acme --credential-id github-acme \
  --cidr 127.0.0.1/32 --proxy 127.0.0.1:8080 --window 1h --ttl 24h \
  >"$work/bootstrap.json"
```

`credential_id` is the first id and `credential_ids` lists all, in flag order.
Every member matches every GitHub request, so each authorize call carries
`credential_ids: ["github-acme", "github-alice"]` (sorted), and the gate's
`allow` must name the one to attach in `credential_id` (`docs/formats.md`,
"Request hash").

### LLM keys in one bulk import

`--llm-key PRESET=SECRET`, repeated, stores fake provider keys with one
`credential.put_many` (D148) after the GitHub credentials: each with its
preset's rules from `GET /v1/presets`, no gate, and the preset's name as
credential id. The token covers them too, and `credential_ids` lists them after
the GitHub ids, in flag order:

```sh
  --llm-key openai=sk-fake --llm-key anthropic=sk-ant-fake --llm-key gemini=AIza-fake
```

The fake upstream must then also answer for `api.openai.com`,
`api.anthropic.com` and `generativelanguage.googleapis.com`, in its
certificate and in `SCRO_PROXY_TEST_UPSTREAM`. `--llm-key github=…` is refused:
GitHub credentials take `--github-token` (D134).

## 5. Run gh as the agent

```sh
export HTTPS_PROXY=$(jq -r .https_proxy "$work/bootstrap.json")
export SSL_CERT_FILE=$(jq -r .ca_pem_path "$work/bootstrap.json")
export GIT_SSL_CAINFO=$SSL_CERT_FILE
export GIT_PROXY_SSL_CAINFO=$SSL_CERT_FILE
export NODE_EXTRA_CA_CERTS=$SSL_CERT_FILE   # Node and Bun, such as the scro CLI
export GIT_HTTP_PROXY_AUTHMETHOD=basic   # send the token on the first CONNECT; anyauth costs a 407 round trip (D128)
export GH_TOKEN=scro                     # placeholder
export GH_CONFIG_DIR=$(mktemp -d)
gh api repos/o/r
```

The proxy CA alone is enough while every host is in `SCRO_PROXY_TEST_UPSTREAM`.
If the run also reaches real hosts through blind tunnels, use a bundle of the
system roots plus the proxy CA (D95). `NODE_EXTRA_CA_CERTS` keeps the proxy CA
alone, because Node and Bun add it to their bundled roots:

```sh
cat /etc/ssl/certs/ca-certificates.crt "$(jq -r .ca_pem_path "$work/bootstrap.json")" >"$work/ca-bundle.pem"
export SSL_CERT_FILE=$work/ca-bundle.pem GIT_SSL_CAINFO=$work/ca-bundle.pem GIT_PROXY_SSL_CAINFO=$work/ca-bundle.pem
```

## 6. Lock, unlock, stop

```sh
./bin/scro-proxy-testkit lock --state "$work/testkit/state.json"
./bin/scro-proxy-testkit unlock --state "$work/testkit/state.json" --window 1h
kill "$proxy_pid"   # SIGTERM; serve exits 0
```

`lock` and `unlock` sign `vault.lock` and `vault.unlock` with the passkey in
the state file. `set-credentials --state … --token-id ID --credential ID …`
signs `token.set_credentials`: the token keeps its secret, so `https_proxy`
stays valid (D135). The token id is the 11 characters after `scro_`. Bootstrap
stores each credential with its preset's placeholder names (`env`, D160).
`scro-proxy-test lock` (`SIGUSR1`) refuses, because the process is not named
`scro-proxy` (D102).

## 7. Offer a passkey that approves only

With `SCRO_PROXY_PASSKEY_OFFERS=on` on the proxy process and the vault
unlocked, `offer` adds a passkey that approves only through a passkey offer
(`docs/design/ui-merge.md` §8), as the canary box gets its runner's passkey:

```sh
./bin/scro-proxy-testkit offer --admin http://127.0.0.1:8081 --origin https://vault.test \
  --name canary-runner --state "$work/testkit/runner.json"
```

- It makes a software P-256 passkey, opens the offer, writes the key to the
  state file and proves possession, then prints the offer's code on stdout.
- The state file is created with mode `0600`, or tightened to it. It may
  hold an earlier offer's passkey, which it replaces; one whose passkey
  unlocks, such as bootstrap's, is refused. The format is bootstrap's without
  `prf_salt` and `wrapped_vault_key`, so the gate's e2e and canary runner
  (`CANARY_TESTKIT_STATE`) read it as they read bootstrap's.
- On the vault page, under Passkeys, the person checks that the offer shows
  the same code and adds it with one tap of a passkey that unlocks.
- It waits until `GET /v1/status` lists the passkey, then exits 0. It exits 1
  with the reason when the offer closes first (10 minutes, a vault lock, a
  restart) or after `--timeout` (default `10m`).
- `lock` and `set-credentials` work with the offered passkey's state file;
  `unlock` refuses, since the passkey approves only.
- `make e2e` does not run this step. `cmd/scro-proxy-testkit` `TestOffer`
  runs the command in process, `make browser` adds the offer on the vault
  page, and the gate's `e2e/src/passkey-offer.test.ts` approves with it.
