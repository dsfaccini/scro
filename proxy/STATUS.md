# Status summary: proxy process

On 2026-10-31 egress-broker became the proxy process of scro, in `proxy/` of
`dsfaccini/scro` (C1). The plan is `gate/docs/design/scro.md`. As of
2026-11-01, phases 1 to 4 are done: the repo merge, the seam API, the gate
interface with its canary run (below), and the UI merge with every passkey
ceremony on the vault page and the intake (`scro import`, C25–C27). Phase 5,
the AWS gate, is in 5b: `proxy/docs/design/aws-proxy.md` §14 marks each
step built. On 2026-11-02 the proxy side of 5b is built: the last step, the
read-through fetch's AWS shapes (C73), landed ahead of the gate's step 9,
which builds against it. 5c, the joint e2e, is built: the fake AWS in
`proxy/e2e/fake-aws/` (C78) and the gate's scenarios in
`gate/e2e/src/aws.test.ts` (C82). The live smoke, by David, is next.

State on 2026-10-23: `main` is pushed and CI is green (check, e2e, Docker).
The branch `overnight` merged into `main` and is gone; work integrates on `main`
(D125). The credential-groups cutover landed together with gate process v2.

## Works end to end, verified this session

- `make check` (format, vet, dependency guards, `-race` tests, JS vectors) and
  `make e2e` pass on `main`.
- `make e2e` runs the real `gh` and `git` through the proxy process against a fake
  GitHub and a fake authorizer, with no GitHub token on the client side:
  reads, a write the authorizer allows, a merge it denies (its body reaches
  `gh`), GraphQL, `git ls-remote` with `Basic x-access-token`, the fetch
  listener (allowed GET, listed GraphQL query, refused query, wrong secret),
  the signed machine name on the agent host, 407 on a wrong token, 503 after a lock
  and after window expiry, and no secret in any log or output.
- CI builds the Docker image and smoke-tests it: vault listener status, setup code
  logged once, fetch `401`, proxy `407` over TLS, local lock, clean stop,
  `audit verify`.
- The real binary starts, logs the setup code once, locks on `scro-proxy
  lock`, exits cleanly on SIGTERM, and `audit verify` passes.
- The vault page ran every flow in headless Chromium with virtual passkeys:
  setup, unlock, credential put, token mint, passkey add and remove, lock.
- pm-canupls reports its 10 e2e scenarios pass with real `gh` and `git` through
  this proxy process (test build, `agent_docs/local-e2e.md`); I did not rerun
  them.
- Three adversarial reviews by spar (`gate/docs/reviews/spar-02`, `-03`,
  `-04`); every accepted finding is implemented, rejects are named in D39,
  D75, D97.

## Unverified

- The Docker image runs only in CI's smoke test; no real deployment yet.
- No phone and no security key. A real passkey in a laptop browser ran setup,
  unlock, `credential.put` and `token.mint` once (the canary below).
- macOS machines: `gh` honors `SSL_CERT_FILE` only when built with
  Go 1.27+ (read in Go source, not tested). See README.

## Known limits

- One VM holds the vault, the authorizer and the approval site (spar-07 trust
  item 4). Whoever controls that VM during a window controls the token. An org
  deployment needs the gate process and the proxy process on separate hosts.

## Landed with the gate process v2 cutover

- Credential groups (D106–D110): one token per GitHub owner; the gate process
  picks the credential; authorize request hash v2. Breaking wire change, landed
  in step with gate process v2.
- Deny shapes (D111): a deny may use status 200 as a GraphQL error or a git
  push rejection so `gh` and `git` show the gate process's reason.
- D112–D114: with an authorizer configured a GitHub credential must name one;
  no degraded read mode; `agent_addr` in the authorize call and the v2 agent
  signature.
- D115: every proxy process refusal reaches the agent as JSON with a reason and
  a next step.
- D116–D118 (spar-08 §5): fetch `GET` refuses query strings, has a budget of
  60 a minute per authorizer, and writes a `fetch.get` audit record each.
- From the user-persona runs: a client that disconnects cancels its request
  (D120); git shows proxy process refusals as `remote:` lines (D123);
  `token.renew` extends a token with one tap and keeps its secret (D122); the
  vault page asks for a second passkey, once an approval worked (C155), and
  `docs/deploy.md` "Lost passkeys" covers starting over (D124).
- `make check` and `make e2e` pass after the fast-forward. pm-canupls reports
  its e2e passes against this head; I did not rerun it.

## Real-GitHub canary, 2026-10-24

The production build (93b6831) on this box, vault TLS with a Let's Encrypt
certificate reached through an SSH tunnel, a real passkey, and a fine-grained
token for the scratch organization, with the gate process as the authorizer.
The gate process's canary ran 120 items through real `gh`, `git` and `curl`:
every proxy-side result agreed (`../gate/docs/canary/`). The proxy log held no machine
token, authorizer secret or GitHub token, and `audit verify` passed. The run
found that a dropped method override header changes a request's effect;
D129 refuses it.

Run 3 on 54bd865 (D129 and the vault page redesign, with a real passkey): 119 of
120 items agree, none disagree; `workflow.approve` needs a second account
(`../gate/docs/canary/2026-10-24-1650Z.md`). The proxy log again held no
secret, and `audit verify` passed.

## Real-GitHub canary, 2026-11-01

The first run after the cram rename, which closes phase 3: the gate process at
`992b688`, the proxy process at `c341aed`. 121 items agree, 1 disagrees, 1 was
not run (`../gate/docs/canary/2026-11-01-1518Z.md`, `a022aac`). `access.remove`
disagreed: a declined invitation names no owner, so credential routing denied
it before the ask. The plan fix in `621aa4e` deletes a repo invitation instead,
and that item's rerun agrees (`../gate/docs/canary/2026-11-01-1548Z.md`).
`workflow.approve` still needs a second account.

## Landed on `main` after the merge

- D127: the vault page's audit log shows vault and access changes by default
  and `fetch.get` records on request.
- D128: the first `407` on a proxy listener connection keeps it open, so git's
  default `anyauth` retries on it instead of hanging on libcurl 8.14.1–8.20.0.
- D129: a request with a method override header is refused instead of
  stripped.
- D130–D133, D147, D151–D154: the vault page redesign: one view per tab, tap
  dialogs that number taps, folded preset rules, remembered and custom
  durations, L to lock, forms in dialogs, a preset chooser, authorizer help
  and dashboard link, drafts that never hold a secret.
- D141–D150: LLM API keys: streamed responses, openai, anthropic and gemini
  presets, provider headers, `credential.put_many` and the `.env` parser
  (`docs/design/credential-sets.md`).
- D155–D163: the `.env` import on the vault page; presets for groq, mistral,
  cohere, openrouter, huggingface (read-only) and deepseek; placeholder names
  and setup lines per credential; `token.set_credentials`.
- D164–D168: the import ignores local settings and refuses management keys;
  thirteen more presets (23 in all); the gateway's host from its base URL.
  Not yet run with real provider keys.
- D169–D170: one search box chooses what a credential unlocks;
  `docs/how-it-works.md` explains both products to a newcomer.

## Decisions to review first

- D11, D50, D126: machine token binding is expiry, source CIDRs and machine
  name. Hardware binding stays a PRODUCT.md requirement that v1 does not meet; the
  route is a hardware forwarder.
- D13: hosts in allow rules are MITM'd; every other host gets a blind tunnel.
- D41: the vault origin is `https` on a dedicated DNS name; no `localhost`.
- D42, D98: the unlock body carries the vault key; vault TLS in the proxy
  process, or a reverse proxy on the same host with private-peer-only plain HTTP.
- D48, D76, D82: record MACs on credentials, tokens and passkeys, and a state
  MAC with `state_seq`; a full rollback is caught only by the vault page.
- D49, D63: setup and passkey add are proved by an assertion from the new
  passkey, not by the registration.
- D51: unlock window capped at 7 d by default (C154), the page starting at
  24 h; `vault.extend` sets a new end
  while unlocked (C49).
- D64: wrapped vault keys are readable without a passkey (needed to unlock).
- D29, D40, D47, D69: fetch POST only to `/graphql` with an allowlisted query
  hash; fetch GET only on configured paths.
- D77: stateless nonces; no challenge cap to flood.
- D88: revoking a token needs an unlocked vault.
- D85, D96: the production binary cannot redirect upstream hosts; a separate
  build-tagged test binary can.
- D100: `SCRO_PROXY_SELF_ADDRS` names the VM's public addresses for the tunnel guard.
- D28: the proxy process and the gate process keep separate passkey registries
  in v1.

## Vocabulary

`../GLOSSARY.md`. Most used: credential, machine token, vault key, window,
action, challenge, assertion, credentialed host, blind tunnel, authorizer,
fetch, record MAC, credential group.

## Only David

Nothing open.
