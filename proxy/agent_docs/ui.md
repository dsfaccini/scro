# Vault page UI

The vault page lives in `proxy/internal/admin/assets/` (`index.html`, `style.css`, `app.js`, `render-model.js`, `dotenv.js`, `ui-flows.js`, `vault.js`, `qr.js`, `favicon.svg`). It stays zero-dependency, zero-build, self-only CSP with Trusted Types (D71) and holds every WebAuthn passkey ceremony (C3).

Before changing any vault screen, dialog, stylesheet or browser test:

- Read `../../docs/design/design-system.md` and `../../docs/design/tokens.json`.
- Read `../../docs/design/ui-states.md` when changing a multi-step flow (`ui-flows.js`).
- For a new screen, interaction pattern or visual/token change, load `../../agent_docs/roles/design-ux/ROLE.md` and `../../agent_docs/roles/design-ux/ui-change/SKILL.md`.
- The Audit log fetches 50 records at a time via `GET /v1/audit?limit=50&fetch=<view>[&before=<next_before>]`, shows a quiet `tabular-nums` count/end footer (`#audit-footer`, `#audit-status`), and paginates with `Show older` (`#audit-more`), resetting on `Refresh` or `#audit-view` change.
- Run `make check` and `make browser` in `proxy/`. `make check` runs `scripts/check-ui-static.mjs`; `make browser` runs `e2e/browser/browser.mjs` with the shared `scripts/browser-a11y-checks.mjs` assertions in headless Chromium (phone and desktop, light and dark, axe).
