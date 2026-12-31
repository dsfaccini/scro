- C-route-grants [route] The generic gate offers timed grants of at most 1 h and 10 uses on the same request, or on a path pattern within the matched ask rule — a cleanup of many alike items takes one tap, and since scro does not know the service, a grant never reaches past the rule or changes anything but the path.

- **What a grant keeps.** The machine (and session group), the credential, the
  text of the ask rule that held the request, the method, the host, the query,
  the body by its body HMAC, and the forwarded headers except `accept`,
  `user-agent`, `if-modified-since` and `range`. The approval shows neither the
  body nor every header, so a request that changes one asks; conditional write
  preconditions (`if-match`, `if-none-match`) stay pinned. A request carrying a
  secret-bearing header (`npm-otp`, `cf-preview-upload-config-token`,
  `mcp-session-id`, `authorization`, `proxy-authorization`, `cookie`) or a
  streamed body without a body digest gets no grant, and secret header values
  never enter the intent or grant scope.
- **Widths.** `exact` is the same path. `rulePattern` is the ask rule's path
  pattern, its `*` segments open. A final `**` instead keeps the approved path's
  own segments from there on, with `*` as the last one, since `/**` alone could
  cover a whole service: `/v2/*/**` on `/v2/apps/a/disks/d` gives
  `/v2/*/a/disks/*`.
- **Paths match strictly.** An ask rule matches loosely, so that nothing slips
  by it. A grant matches the exact case, takes no suffix, and its `*` never
  matches an encoded `/`. One trailing `/` counts as absent, as in an ask rule.
  A path that holds a `*` gets no grant.
- **The cap is fixed.** The generic gate has no policy page, so the cap is a
  built-in ceiling. The approval opens on "just once".
- **One request at a time stays** for a route whose target the gate looks up
  (Tailscale devices, Hetzner Cloud servers), npm trusted publishers, Polar,
  whose own gate caps the amount, and `registry.npmjs.org`, `upload.pypi.org`
  and `crates.io` (C-package-registry-presets).
- **No bundles.** `hasPolicy` is `false`, so a bundle template has no signed
  floor to be checked against and the bundle checks refuse the gate
  (C-grant-bundles).
- **Agent reads.** `X-Scro-Agent-Credentials` carries `route:<credential-id>`
  for ungated credentials with ask rules so `GET /v1/agent/grants`
  (`scro grant list`) lists active generic gate grants filtered strictly to the
  calling token's held `route` credentials.
- **Telemetry.** No new counter: `approval_reach` counts `grant` for `route`,
  and `rulePattern` joins the grant widths of `grants_created` and
  `grants_active`.

Tests: `gate/packages/core/src/route/grant.test.ts` (every offered grant covers
its own request, and no other change passes),
`gate/apps/web/src/server/route/gate.test.ts`,
`gate/apps/web/browser/route-gate.browser.ts`. Matching is a pure function of
one request, and spending is the grant store every gate shares, so there is no
model of its own.
