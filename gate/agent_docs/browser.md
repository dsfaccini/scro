# Headless browser

This file covers single-process UI origin layout, axe and CSP checks with a
stubbed vault page and fetch listener. For Vitest cross-process suites with a
software authenticator, read `agent_docs/e2e.md`. For fast Vitest-free
autonomous rehearsal with headless Chromium, a CDP virtual passkey and both
origins, read `agent_docs/rehearse.md`.

Drive the web app in headless Chromium to check pages, the CSP and the
hand-offs to the vault page. Never install system packages; the steps below need no root.

## Run Chromium

```sh
scripts/headless-chromium.sh node my-script.mjs
```

The script makes Chromium start, then runs the command:

1. It runs `bunx playwright-core@1.65.1 install chromium-headless-shell`.
   That installs revision 1255 (Chromium 159) into `~/.cache/ms-playwright`,
   or does nothing when it is there.
2. When the host lacks `libnspr4.so` and `libnss3.so`, which Chromium links,
   it runs `apt-get download libnspr4 libnss3` and unpacks both with
   `dpkg-deb -x` into `~/.cache/scro/chromium-libs`.
   `SCRO_GATE_CHROMIUM_LIBS` overrides the directory. A host with both, such as
   a CI runner, skips this step and step 4.
3. On Linux it pins the fonts: it downloads DejaVu 2.37 once, checks its
   SHA-256, and points `FONTCONFIG_FILE` at a fontconfig file that offers
   Chromium DejaVu Sans and DejaVu Sans Mono alone, under
   `~/.cache/scro/chromium-fonts` (`SCRO_GATE_CHROMIUM_FONTS` overrides it).
   A layout check then measures the same text on every runner image (C292).
   On a Mac, Chromium takes the system fonts.
4. It runs the command with `LD_LIBRARY_PATH` set to
   `<libs>/usr/lib/x86_64-linux-gnu`. Without a command it prints the
   `export` line instead.

The script fails if `ldd` still reports a missing library.

## The browser tests

`bun run browser` builds the web app and runs `apps/web/browser/*.browser.ts`.
CI runs it after the build. `@scro/web`
pins `playwright-core` to the script's version. `browser/app.ts` starts the
server and sends seam and agent calls. `startServer` resolves once the
server listens and kills one that fails to start; stop it in `afterAll` with
`await stopServer(server)`, which waits for the exit and kills it after 10 s,
so no run leaves a server behind.

- `phone.browser.ts`: layouts that must hold at 390×844, such as Approve on
  the first screen. Add a case there for a new one.
- `assets.browser.ts`: every `/assets/` file a page names is cached for
  good (`immutable`); the page, `sw.js` and `manifest.json` are not.
- `shutdown.browser.ts`: the server stops on SIGTERM and SIGINT within 8 s
  and exits 0: a held call answers deny, SQLite closes (its WAL file goes
  away).
- `notifications.browser.ts`: the real service worker reads the pending
  approvals with the session and badges them, on a page's open and return.
  The headless shell refuses notification permission and crashes on the
  Badging API in a worker, so the test prepends a recorder to `sw.js`.
- `axe.browser.ts`: axe on every page state at phone and laptop size, light
  and dark; it fails on any WCAG A or AA finding, CSP violation, page error or
  approval screen that is missing or leaves its pattern (`auditAsk`,
  `checkDecisionScreen`). It also opens each hint, at 320 px too, and fails on
  one too small to read, cut off or covered (`checkHints`). Add a step when you
  add a page or a page state. It turns on reduced motion, which stops the
  buttons' color transitions: axe reads a color mid-transition and reports
  contrast no settled page has.

## Write a one-off script

- Keep one-off browser scripts in your scratchpad, not in the repo.
- Install the pinned version next to the script: `bun add playwright-core@1.65.1`.
  Another version looks for another browser revision and fails to launch.
- `chromium.launch()` finds the headless shell without `executablePath`.
- Run one browser at a time. The box has 2 CPUs shared with other agents.

## Passkey taps: the vault page

The UI origin never calls WebAuthn (C3), so the browser tests use no
virtual authenticator. `browser/app.ts` plays the vault page from Node:

- `startServer` lists a `SoftwareAuthenticator` passkey on a fake fetch
  listener's `GET /v1/passkeys` and resolves with `{ server, vault }`.
- `serveVault(context)` answers the vault origin with a blank page, so a
  hand-off lands and its fragment can be read. `signIn(page, origin, vault, next?)`
  does both, signs in from `/login?next=` when given, and resolves with the
  path the sign-in lands on.
- After a click that hands off, `vault.complete(page, back, { grant })` reads
  the fragment, runs the ceremony through `/v1/vault/{name}` with the seam
  secret, and goes back to `back` on the UI origin.
- For the vault page in a sheet over a home-screen app, `openSheet(page, tap)`
  aborts the navigation the tap starts and hides the page, and
  `closeSheet(page)` shows it again; play the ceremony between them with
  `vault.play(fragment)`. The page shows its hand-off, or on the approval page
  starts its watch, only once it is back in view (C218,
  C-approval-page-return). Playwright waits out a pending navigation before it reads a
  page, so record what a page shows as it leaves in a `beforeunload` listener,
  as `phone.browser.ts` does.

Keep one page for the whole flow and change the viewport with
`page.setViewportSize` instead of opening a new context.

## Catch CSP violations

The CSP blocks inline `style` attributes and scripts without the nonce
(`agent_docs/web.md`, "Security headers"). Collect violations and page errors,
and fail the run on any:

```js
const violations = []
page.on("console", (m) => /Content Security Policy|Refused to/i.test(m.text()) && violations.push(m.text()))
page.on("pageerror", (e) => violations.push(e.message))
await page.addInitScript(() =>
  document.addEventListener("securitypolicyviolation", (e) =>
    console.error(`Refused to: ${e.violatedDirective} ${e.blockedURI}`),
  ),
)
```

## Serve the app for the browser

Test the production build. In `vite dev`, Vite serves static assets before
`src/server.ts` can set the security headers on them.

```sh
bun run --filter @scro/web build
cd apps/web && SCRO_GATE_DATABASE=<scratch>/scro.db SCRO_GATE_ORIGIN=http://localhost:3471 \
  SCRO_GATE_SEAM_SECRET=<32+ characters> HOST=127.0.0.1 PORT=3471 node node_modules/.bin/srvx --prod dist/server/server.js
```

- `SCRO_GATE_ORIGIN` must match the port the browser loads, or the
  same-origin check refuses every POST.
- Sign-in and every tap need `SCRO_GATE_VAULT_URL` and a passkey list at
  `SCRO_GATE_PROXY_FETCH_URL`; `browser/app.ts` sets up both.
- To open a pending approval, send `POST /v1/authorize` with
  `authorization: Bearer <secret>` and a body built like `callFor` in
  `apps/web/test/harness.ts`. The gate holds the call up to 90 s, so do not
  await the answer before you open the approval page.
- An AWS ask never holds: `awsAsk(origin, awsAuthorizeCall(agent, capture))`
  from `browser/app.ts` sends a botocore capture of
  `packages/core/src/aws/aws-requests.fixture.json` and resolves with the
  approval id its refusal names. The fetch listener there answers no AWS
  lookup, so pick a call that needs none, such as
  `secretsmanager GetSecretValue`. With no credential map entry an AWS
  approval offers no grant.
- Without `SCRO_GATE_PROXY_FETCH_URL` every GitHub lookup fails. An action whose
  policy needs a lookup is then `deny`, so pick one that needs none, such as
  `tag.push`.
