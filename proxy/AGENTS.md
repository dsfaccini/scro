# scro proxy process

The proxy process of scro is a `CONNECT` proxy that holds credentials as ciphertext and
attaches one only to a request that matches its allowlist, while a person has the
vault unlocked with a passkey. The machine never holds a credential.

Read before you change anything:

- `PRODUCT.md` — the requirements. A change that contradicts it needs a
  decision in `../decisions/` that says so.
- `docs/ARCHITECTURE.md` — packages, request path, vault state machine.
- `docs/formats.md` — crypto and challenge formats shared by Go and the vault page.
- `../GLOSSARY.md` — the vocabulary of scro. Use these terms in code, docs, logs and UI copy.
  Add a term there before you introduce a new concept.
- `DECISIONS.md` — the proxy process's decisions before the merge into scro. Frozen;
  new ones go in `../decisions/`. Do not reverse one without a new one there.
- `agent_docs/` — topic guides. Read the one that matches your task (`agent_docs/ui.md` and `../docs/design/design-system.md` before changing the vault page).

The gate process (`../gate`) runs the gates this process asks. The wire format
between the two, the seam, is `docs/seam.md`. That file owns the format. You
own it as proxy PM; the gate PM signs off each change, and both sides change
in the same commit.

## Commands

Go is at `~/.local/go/bin`. Put it on `PATH`.

- `make check` — format check, vet, dependency guard, tests with `-race`. Run it
  before every commit. A commit with a failing `check` does not merge.
- `make build` — builds `bin/scro-proxy`.
- `make check-release` — the release-build check: the release binary holds
  none of the review demo's code (`scripts/check-release-build.sh`). Proxy CI
  runs it.
- `make e2e` — end-to-end tests with the real `gh` and `git` through the proxy process.
- `make browser` — the vault page's gate ceremonies in headless Chromium with a
  virtual passkey, plus axe (`e2e/browser/`). Needs node and bun; `check` never runs it.
  Its `make lint-assets` step finds calls in the vault page's JS to names nothing defines.
- `make build-test build-testkit` — the test build and `scro-proxy-testkit` for
  cross-repo end-to-end runs (`agent_docs/local-e2e.md`). Never ship the test build.
- `make fake-aws` — the self-test of the fake AWS (`e2e/fake-aws/README.md`).
  Needs uv. Run it after you change `e2e/fake-aws/`; `check` never runs it.
- `bun run rehearse <scenario>` (from `../gate`) — autonomous rehearsal across
  the proxy process test build, the gate process, the vault page and real CLIs.
  Read `../gate/agent_docs/rehearse.md` before you iterate on vault ceremonies,
  relay routes, presets, upstream injection, test upstreams or the seam.

## Security invariants

These are the product. A change that weakens one is a bug, whatever else it fixes.

- Fail closed. An error, timeout or unknown input yields a denied request, never
  an attached credential.
- No route returns a secret, the vault key, a seal key's private half, a PRF
  output, or a machine token after mint. The one exception is a key
  hint's last 4 characters of a secret, which only the vault page's
  credential read returns (C472).
- Open a credential only after the allowlist matches and only while unlocked.
- Every admin mutation needs a fresh assertion over its own action. The proxy
  process makes five writes without a passkey assertion, all but `block.start`
  only while unlocked. `token.bind` (first use, C159) and
  `token.release_credentials` (agent credential release,
  `docs/design/credential-prompts.md` §2) each strictly narrow one token.
  `jwt_trust.exchange` mints an in-memory ephemeral token whose authority is a
  subset of one passkey-signed `jwt_trust` (`docs/design/jwt-trust.md` §2).
  `block.start` stops a machine for an hour (`docs/ARCHITECTURE.md`, "Blocks").
  `oauth_sessions.json` (`internal/oauthcache/`) persists rotated MCP OAuth 2.1
  access and refresh tokens sealed with
  `AES-256-GCM(HKDF-SHA256(vault_key, "scro/v1/mcp-oauth-session"), aad = cred.ID ‖ 0x00 ‖ cred.Stamp())`
  for an existing passkey-signed `mcp_oauth` credential; it never modifies
  `state.json`, never widens rules, and is strictly unreadable while locked.
  `security-incidents.json` and `canaries.json` (`internal/canaries/`,
  enabled only with `SCRO_PROXY_BREACH_CANARIES=on`, default `off`) store
  redacted breach-canary incidents, mirrored token policies, and disjoint
  HMAC-SHA256 decoy tags sealed under `canary-meta.key` (separate from
  `device-meta.key` and `vault_key`), remaining usable while the vault is
  locked without storing raw decoy values or modifying `state.json`.
  The `scrodemo` build also accepts app passkey offers on the demo vault
  (`docs/design/native-app.md` §8.3).
- Never log a secret, a machine token, the setup code after first use, a
  header value, a query string, or a request or response body.
- Never write the vault key, a seal key's private half or a secret to disk.
  The one exception is a key hint's last 4 characters of a secret, in its
  credential record in `state.json` (C472).
- The software passkey exists only in tests.

## Code

- Model lifecycles as explicit state machines: a state type plus a transition
  function that rejects illegal transitions.
- Keep `internal/allowlist` and format code pure. I/O lives at the edges.
- Declare an interface in the package that consumes it.
- Return errors; do not panic outside `main`.
- Add a dependency only when the standard library lacks the feature. Write the
  reason in `../decisions/`. Named PostgreSQL operations
  (`internal/pgbroker/`, enabled only with `SCRO_PROXY_PG_BROKER=on`, default
  `off`) use `github.com/jackc/pgx/v5` for PostgreSQL wire protocol, TLS
  `verify-full`, and SCRAM-SHA-256 (`../decisions/pg-named-operations.md`).

## Workflow

Follow the workflow in `../AGENTS.md`.
