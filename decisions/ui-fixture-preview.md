- C-ui-fixture-preview [tests] Run a unified fixture-driven UI preview and layout-defect gate (`bun run preview:ui`, `scripts/ui-fixture-preview.mjs`) over the built gate app and real vault page across phone and desktop viewports in light and dark modes — catch content-dependent overflow, unreachable primary actions, text overlap, and contrast defects before a person sees them.

The runner drives the production `@scro/web` server and production
`proxy/internal/admin/assets/` over `OriginBridge` (`https://gate.test` and
`https://vault.test`) in an unrouted `RehearsalBrowser` with a CDP virtual
passkey and strict CSP enforcement.

Arbitrary JSON fixtures accept:
- `approval` fixtures for all 14 gates (`github`, `aws`, `gcp`,
  `googleworkspace`, `azure`, `cloudflare`, `railway`, `fly`, `hetzner`,
  `slack`, `llm`, `mcp`, `pg`, `route`) as either canonical intents or raw
  `/v1/authorize` / `/v1/authorize-action` calls with optional fetch mocks and
  policy overrides;
- `credential-offer` fixtures (including key replace, widening rules, unknown
  `--for` machines, configurable key-check results, and simulated action
  failures);
- `credential-request` fixtures (including preset warnings and placeholder
  names).

Shared browser assertions `checkPrimaryActionsReachable` and
`checkNoTextOverlap` live in `scripts/browser-a11y-checks.mjs` alongside
`checkNoHorizontalOverflow`, touch-target, input-floor, decision-screen,
signing-review, hint, and `axe-core` WCAG/contrast checks. The built-in
`smoke` pack runs in `gate-ci.yml`'s `browser` job; `--pack all-gates` covers
all 14 gates plus Vault credential flows.
