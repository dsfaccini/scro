# Gates on the seam: phase 2

Status: all three steps built (C10, C11, C14). Phase 2 of `gate/docs/design/scro.md` §14: the
seam API. Terms are in `../GLOSSARY.md`. The proxy PM owns this design; the
gate PM signs off the seam changes.

## Scope

Phase 2 builds three things and moves one file:

1. The seam spec moves to the proxy side.
2. Presets name their gate, and the credential record keeps it (C4).
3. One gate process: one URL, one seam secret, one agent host, and the gate id
   on the authorize call (scro.md §3 A, E).

Two parts of scro.md §3 move to phase 5, the AWS gate, because GitHub needs
neither and their shape depends on the AWS classifier:

- **Extra forwarded headers per gate** (§3 B, C5). The request hash needs no
  new label for them: both sides hash the headers the call carries
  (`gate/packages/core/src/authorize-request.ts` `allowRequestHash`), so a
  gate's extra header changes the hash input, not its format. The gate's
  decoder must then accept the gate's declared headers.
- **New read-through fetch shapes** (§3 D), such as a Query-protocol `POST`
  with an allowed `Action`. Today's shapes, GraphQL query hashes and `GET`
  path globs, stay per gate as they are.

## 1. The seam spec moves

- `gate/docs/broker-contract.md` becomes `proxy/docs/seam.md`, with the same
  content in scro terms. The proxy PM owns it. The gate PM signs off each
  change, and both sides change in the same commit.
- Step 1 moves the live references: both `AGENTS.md`, the gate's
  `docs/ARCHITECTURE.md` and `agent_docs/web.md`, the PM handoff and the seam
  e2e path list. `gate/docs/broker-contract.md` stays as a stub that points to
  `proxy/docs/seam.md`.
- Step 3 moves the rest: code comments in `gate/apps`, `gate/packages` and
  `proxy/internal`, `proxy/docs/ARCHITECTURE.md` and `GLOSSARY.md`. It then
  deletes the stub and its two negated paths in the gate workflows. Design
  docs and reviews keep their citations as history.

## 2. Presets name their gate

- `presets.Preset` gains `Gate`, a gate id: `[a-z][a-z0-9]{0,31}`, with no
  hyphen, since it becomes part of `SCRO_PROXY_GATE_{ID}_*`. GitHub's is
  `github`. Every other preset has none.
- The gates the proxy process knows are the distinct `Gate` values of its
  presets.
- The credential record's `authorizer` member becomes `gate`, in `state.json`,
  the record MAC's canonical record, the canonical `credential.put` action and
  each `credential.put_many` item. `no_authorizer` goes. `docs/formats.md` and
  `docs/testdata/vectors.json` change with it, and `vault.js` follows.
- `credential.put` and `credential.put_many` refuse a credential:
  - whose allow rules name a host of a preset with a gate, unless the
    credential carries that gate;
  - that carries a gate no preset names;
  - whose allow rules name hosts of presets with different gates.
- This replaces D80, D112 and D153 for good: no opt-out, and no dependence on
  whether a gate process is configured. A credential group's members still
  share one gate (D106).
- The vault page shows the credential's gate, set from the preset and not
  editable. The "No authorizer" box goes.
- Until step 3, a credential's gate selects the configured
  `SCRO_PROXY_GATE_{ID}_*` with that id; none configured means `503` on use.

## 3. One gate process

- The proxy process reads `SCRO_PROXY_GATE_URL`, `SCRO_PROXY_AGENT_HOST` and
  the seam secret from `SCRO_PROXY_SEAM_SECRET` or `SCRO_PROXY_SEAM_SECRET_FILE`.
  `SCRO_PROXY_GATE_TIMEOUT` stays.
- Per gate stay `SCRO_PROXY_GATE_{ID}_FETCH_QUERIES`, `_FETCH_PATHS` and
  `_FETCH_GET_PER_MINUTE`. GitHub's names do not change. `{ID}` must be a gate
  some preset names, or `serve` stops (D32).
- `SCRO_PROXY_GATE_{ID}_URL`, `_SECRET`, `_AGENT_HOST` and `_DASHBOARD_URL`
  stop `serve` with a message that names the replacement.
- With no `SCRO_PROXY_GATE_URL`, the proxy process runs without a gate
  process. A credential with a gate can still be stored. Each request that
  would use it gets `503`, as for an unreachable gate today (D113).
- `POST /v1/authorize` gains `gate`, the gate id the candidates share. The
  gate process routes on it and denies a gate it does not run. The rest of the
  call, the answer and `request_hash` are unchanged.
- The agent host stays one host with the signed machine name. The agent API
  belongs to the gate process, not to one gate.
- A read-through fetch uses the fetch shape and the budget of the named
  credential's gate. The envelope is unchanged. The `fetch.get` audit
  record's `authorizer` member becomes `gate`.
- `GET /v1/status` replaces `authorizers` and `authorizer_dashboards` with
  `gates`: the gate ids that some preset names, while a gate process is
  configured. The vault page's dashboard link goes.

## Migration

None. There are no outside users. A deployment runs setup again, as after the
rename (C9). The canary needs that fresh setup anyway (`gate/agent_docs/canary.md`,
"First run after the cram rename"). It should run after phase 2 lands, so that
David taps through one setup and not two.

## Landing order

1. The spec move. Docs only.
2. Presets name their gate: the record, the rules and the vault page. Proxy
   only, new vectors. `make check` and `make e2e`.
3. One gate process: the config, `gate` on the call, the fetch per gate,
   status. Proxy, gate, deploy files and the e2e in one series. Every check
   passes, the seam e2e included.

Each step updates the CE it touches: `proxy/AGENTS.md`, `docs/ARCHITECTURE.md`,
`docs/formats.md`, `docs/seam.md`, the root `GLOSSARY.md` (credential, preset,
gate), `docs/how-it-works.md`, and a C entry per step.
