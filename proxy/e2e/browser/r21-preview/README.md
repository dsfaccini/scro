# R21 Detached Browser Preview

Detached enrollment, pending, matching, defensive-stop, delayed-locked-recovery,
and Gate resumption views plus responsive/accessibility fixture scaffolding for
R21 known-device confirmation (`docs/design/devices-and-notifications.md`).

All assets live strictly inside `proxy/e2e/browser/r21-preview/`, outside
shipped Vault (`proxy/internal/admin/assets/`) and Gate (`gate/apps/web/src/`,
`gate/apps/web/public/`) entry points. They use synthetic inputs only and do
not touch sessions, cookies, WebAuthn, IndexedDB, WebCrypto, live routes, or
real navigation.

## Files

- `flows.mjs` — Pure state machines (`firstSetupEnrollmentFlow`,
  `newDevicePendingFlow`, `knownDeviceMatchingFlow`, `gateDeviceSessionFlow`)
  matching the `uiFlow` contract, including fifth-mismatch exhaustion (matching
  ends while eligible recovery and **This wasn't me** remain intact).
- `fixtures.mjs` — Synthetic fixture catalog (`PREVIEW_SCENARIOS`,
  `SCENARIO_BY_ID`, `DESIGN_CAPTURE_IDS`) using `.invalid` origins only and
  explicit per-scenario leakage guards.
- `views.mjs` — Safe DOM view renderers (zero `innerHTML`, zero inline styles,
  Direct-WebAuthn Key-Icon Rule enforced between Vault and Gate surfaces).
- `preview.css` — Detached stylesheet synced to `docs/design/tokens.json`
  (Origin-Cue Vault/Gate canvases, 44 px touch targets, 16 px input floor,
  3:1 control borders, single light/dark `:root` blocks).
- `index.html`, `preview-app.mjs`, `favicon.svg` — Standalone CSP-clean preview
  harness supporting gallery mode and `?scenario=<id>&mode=capture`.
- `check-preview-static.mjs` — Zero-dependency static CSS/HTML/token-parity and
  detachment check.
- `preview.test.mjs` — Zero-dependency `node:test` flow, fixture, leakage, and
  virtual-DOM invariant suite.
- `check-preview-browser.mjs` — Headless Chromium + `axe-core` +
  `scripts/browser-a11y-checks.mjs` responsive (390×844 & 1280×800, light &
  dark, Default & Small text size) capture and accessibility harness.

## Checks

Single-file local checks (Node 24+, zero external dependencies):

```sh
node proxy/e2e/browser/r21-preview/check-preview-static.mjs
node --test proxy/e2e/browser/r21-preview/preview.test.mjs
```

Browser responsive & accessibility capture run (requires `playwright-core` and
`axe-core` installed in `proxy/e2e/browser/node_modules`):

```sh
node proxy/e2e/browser/r21-preview/check-preview-browser.mjs
```
