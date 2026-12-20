# The cram rename

The one breaking cutover from the canupls and egress-broker names to cram
(C9, `gate/docs/design/cram.md` §10 "Cutover"). No compatibility layer: no old
name is read, and each deployment runs setup again. This file is the map; the
frozen `gate/DECISIONS.md` and `proxy/DECISIONS.md` keep the old names.

## Both processes

| Before | After |
|---|---|
| CLI `canupls` (`gate/apps/cli`, with MCP; MCP server `canupls`) | `cram` |
| gate image `canupls-web:local` | `cram-gate:local` |
| env `EGRESS_*` | `CRAM_PROXY_*` |
| env `CANUPLS_*` | `CRAM_GATE_*` |
| `CANUPLS_BROKER_ADMIN_URL` | `CRAM_GATE_VAULT_URL` |
| `CANUPLS_BROKER_FETCH_URL`, `CANUPLS_BROKER_CREDENTIAL_ID` | `CRAM_GATE_PROXY_FETCH_URL`, `CRAM_GATE_PROXY_CREDENTIAL_ID` |
| e2e env `EGRESS_BROKER_DIR` | `CRAM_PROXY_DIR` |
| agent host `canupls.agent` | `cram.agent` |
| refusal prefixes `egress-broker:` (proxy D115) and `canupls:`, "canupls denied X on Y" | one `cram:` prefix: "cram: denied X on Y" |
| placeholder value `egress-broker` (proxy D163) | `cram` |
| CA dir `~/.config/egress-broker/` | `~/.config/cram/` |
| seam headers `X-Egress-*` | `X-Cram-*`; the proxy drops a client's `X-Cram-*` headers |
| TS packages `@canupls/*` | `@cram/*` |
| product names in UI, CLI, log and doc copy: canupls, egress-broker, broker | cram, or the gate process / the proxy process where the process matters |
| compose project `canupls`, services `canupls`, `egress-broker` | project `cram`, services `gate`, `proxy` (`gate:3000`, `proxy:8081`, `proxy:8082`) |
| compose volumes `canupls-data`, `broker-data` | `gate-data`, `proxy-data` |
| compose `.env` names `CANUPLS_HOST`, `BROKER_ADMIN_HOST`; Caddy `CANUPLS_UPSTREAM`, `BROKER_ADMIN_UPSTREAM` | `CRAM_GATE_HOST`, `CRAM_VAULT_HOST`; `CRAM_GATE_UPSTREAM`, `CRAM_VAULT_UPSTREAM` |

## Proxy process

| Before | After |
|---|---|
| `cmd/egress-broker`, `cmd/egress-broker-testkit`; binaries `egress-broker`, `egress-broker-test`, `egress-broker-testkit` | `cmd/cram-proxy`, `cmd/cram-proxy-testkit`; `cram-proxy`, `cram-proxy-test`, `cram-proxy-testkit` |
| build tag `brokertest` | `proxytest` |
| image `egress-broker:local`, `/egress-broker` inside it | `cram-proxy:local`, `/cram-proxy` |
| `EGRESS_ADMIN_ORIGIN`, `_ADDR`, `_TLS_CERT`, `_TLS_KEY`, `_PLAINTEXT` | `CRAM_PROXY_VAULT_ORIGIN`, `_ADDR`, `_TLS_CERT`, `_TLS_KEY`, `_PLAINTEXT` |
| `EGRESS_AUTHORIZER_{NAME}_*`, `EGRESS_AUTHORIZER_TIMEOUT` | `CRAM_PROXY_GATE_{NAME}_*`, `CRAM_PROXY_GATE_TIMEOUT`; since phase 2 step 3 (C14), one `CRAM_PROXY_GATE_URL`, `CRAM_PROXY_SEAM_SECRET` and `CRAM_PROXY_AGENT_HOST` for the one gate process, and per gate only `CRAM_PROXY_GATE_{ID}_FETCH_QUERIES`, `_FETCH_PATHS` and `_FETCH_GET_PER_MINUTE` |
| the GitHub authorizer `canupls` (`EGRESS_AUTHORIZER_CANUPLS_*`) | gate `github` (`CRAM_PROXY_GATE_GITHUB_FETCH_*`) |
| `EGRESS_AUTHORIZER_{NAME}_DASHBOARD_URL` | none since C14: the vault page links no gate dashboard |
| `EGRESS_TEST_UPSTREAM`, `_CA` | `CRAM_PROXY_TEST_UPSTREAM`, `_CA` |
| scrub marker `[egress-broker:redacted]` | `[cram:redacted]` |
| HF placeholder `hf_egress_broker`; Pydantic AI Gateway placeholder `pylf_v1_us_egress-broker` | `hf_cram`; `pylf_v1_us_cram` |
| capability token `ebt_{id}_{secret}` | `cram_{id}_{secret}` |
| `realm="egress-broker"` (proxy 407, fetch 401) | `realm="cram"` |
| read-through fetch `User-Agent: egress-broker` | `cram` |
| CA subject "egress-broker CA", org egress-broker | "cram CA", cram; an existing `ca.pem` keeps its old subject |
| WebAuthn `rp.name` "egress-broker" | "cram"; the RP ID is unchanged, so passkeys keep working |
| `localStorage` prefix `egress-broker.` | `cram.`; each device loses its form drafts and rollback baseline once |
| testkit flag `--authorizer`; its CA file `broker-ca.pem` | `--gate`; `proxy-ca.pem` |
| pid file `egress-broker.pid` | `cram-proxy.pid` |
| "admin listener", "admin page" in docs, logs and copy | "vault listener", "vault page"; the Go package `internal/admin` and its identifiers stay |
| `deploy/run-local.sh` variables `BROKER_BUILD`, `BROKER_{PROXY,ADMIN,FETCH}_PORT`, `BROKER_ADMIN_URL`, `BROKER_ADMIN_ORIGIN`, `BROKER_PROXY_ADDR`, `BROKER_FETCH_URL`, `BROKER_BIN`, `BROKER_LOG` | `PROXY_BUILD`, `PROXY_LISTEN_PORT`, `PROXY_VAULT_PORT`, `PROXY_FETCH_PORT`, `PROXY_VAULT_URL`, `PROXY_VAULT_ORIGIN`, `PROXY_LISTEN_ADDR`, `PROXY_FETCH_URL`, `PROXY_BIN`, `PROXY_LOG`; no `CRAM_PROXY_` prefix, which the proxy process refuses as unknown |

## Gate process

| Before | After |
|---|---|
| console command `canupls-admin` (`dist/admin/canupls-admin.js`) | `cram-gate-admin` (`dist/admin/cram-gate-admin.js`) |
| database `canupls.db` | `cram.db` |
| session cookie `canupls-session`, `__Host-canupls-session` | `cram-session`, `__Host-cram-session`; every browser signs in again once |
| CLI `User-Agent: canupls-cli/<v>` | `cram-cli/<v>` |
| page titles "… · canupls", web app manifest and push notice titles | "… · cram" |
| persisted GraphQL operation names `Canupls*` | `Cram*`; their hashes changed, so a deployed proxy re-imports `deploy/proxy-gate.env.example` |
| `deploy/broker-authorizer.env.example`, `apps/web/scripts/broker-authorizer-env.ts` | `deploy/proxy-gate.env.example`, `apps/web/scripts/proxy-gate-env.ts` |
| `CANUPLS_AUTHORIZER_SECRET` | `CRAM_GATE_SEAM_SECRET` since phase 2 step 3 (C14), in the gate process and in the compose `.env` |
| skill `skills/canupls/` | `skills/cram/` |
| `deploy/run-local.sh` and e2e logs `canupls.log`, `broker.log`, pids `canupls.pid`, `broker.pid` | `gate.log`, `proxy.log`, `gate.pid`, `proxy.pid` |

## Kept

- Every string that enters a signature, hash, MAC, challenge or stored signed
  record, in either process:
  - the 13 proxy domain labels `egress-broker/v1/…` and `egress-broker/v2/…`
    (`proxy/docs/formats.md`), also used by the gate for the request hash and
    the agent signature;
  - the canonical action members and the `state.json` members `authorizer`
    and `no_authorizer`, until phase 2 renamed the first to `gate` and
    dropped the second (C11);
  - the gate's canonical forms of policy versions, grants, approvals, intents,
    proposals and passkey changes (gate D6), and the signed-policy token
    `~GATE_LABEL`;
  - the gate's setup and recovery code hash labels `canupls setup code` and
    `canupls recovery code`.
- The test vectors `proxy/docs/testdata/*.json` and
  `gate/packages/core/src/testdata/request_hash.json`, byte for byte, until
  `vectors.json` took the `gate` member (C11).
- The `/v1/status` members `authorizers` and `authorizer_dashboards`, until
  phase 2 step 3 replaced both with `gates` (C14), and the paths
  `/v1/authorize`, `/v1/fetch`, `/v1/agent/`.
- The Go module path `github.com/dsfaccini/cram/proxy`, and code identifiers
  that say broker (`internal/testing/brokeradmin`, `broker-env.ts`,
  `fake-broker.ts`). Phase 2 step 3 renamed the proxy process's
  `internal/authorizer` to `internal/gate`, its config and refusals to gate
  terms, and the `fetch.get` audit member `authorizer` to `gate` (C14); the
  seam spec `docs/broker-contract.md` became `proxy/docs/seam.md` (C10).
- Agent pane names (`pm-canupls`, `pm-canupls-b`, `pm-egress2`) and the
  historical records `docs/canary/`, `docs/reviews/`, `docs/research/`.
