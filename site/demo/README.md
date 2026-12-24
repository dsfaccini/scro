# The demo

The homepage, and `/docs/demo/`, plays scro on a simulated desktop. An agent
works in a terminal. When it needs a key or tries a risky action, a scro notification
pops up, and the viewer stores the key or decides on scro's real pages: the
gate app and the vault page, built from their source. A toggle shows them in
a Mac window or on an iPhone. On a phone the page shows the phone alone.

## What is real

Every `scro:` message, CLI line and page the demo shows comes from scro's
code, recorded when the site builds (`site/scripts/build-demo.ts`):

- `gate/apps/web/demo/story.test.ts` plays the story through the real gate:
  the authorizer, the approval API, the vault relay and the notifier. It
  records what each page read and each relay call answers at every step, for
  every run of the viewer's choices (each grant width, once, deny). The
  answers go to `public/demo/data/gate.json`.
- `gate/apps/cli/src/demo-lines.test.ts` runs `scro key request openai`
  against a fake key host and records its lines.
- `proxy/internal/admin/demo_test.go` runs the key beat through the proxy
  process's admin handler and records the vault page's reads. Its key check
  is the proxy's own, against a fake `api.openai.com` that takes the demo's
  key. It fails, in proxy CI too, when the vault page's code reads something
  the demo has no answer for.
- The gate app's routes are built client-only with `gate/apps/web/demo/`
  (its own Vite config, client entry and shim). The vault page's files are
  copied as they are, with `vault-shim.js` loaded before `app.js`.

The agent's own words, its file edits and the `git`/`gh` output lines are the
demo's (`story.ts`). The `gh` and `git` lines follow those tools' formats.

## What is fake

- `backend.ts` answers the gate app's `/api/` reads and the vault page's
  `/v1/` reads from the recorded data. It moves recorded times to now and
  follows the run that matches the viewer's decisions so far.
- `vault-shim.js` gives the vault page a `navigator.credentials` whose `get`
  shows the demo's Touch ID or Face ID sheet and returns a dummy assertion.
  No WebAuthn runs. The fake backend checks no signature.
- `vault-shim.js` gives the vault page a `localStorage` that `main.ts` holds
  in memory, so a reload or Play again starts over.
- The shims hand a page's navigation out of its frame (the Navigation API,
  with a `load` fallback) to `main.ts`, which shows the other page.
- The demo records no policy change, so `backend.ts` drops the "from now on"
  choice from each approval. Every other choice on the approval page is
  recorded: each grant width and listed time, and Deny. The approval page
  offers neither "another time…" nor fewer uses there
  (`gate/apps/web/demo/shim.ts`), since they have no recorded run.
- The gate app's shim answers a request for notification permission with
  "denied", so the demo never asks the viewer's browser.
- `vault-shim.js` types the store-a-key screen's label and the key in by
  itself, fast; a press anywhere on the page finishes the typing. The viewer
  only clicks.
- The gate app's header shows the latest release in `CHANGELOG.md`, which
  the demo build writes where `git archive` writes a deployment's version.

No demo code reaches a production bundle: the gate's `.oxlintrc.json` forbids
`src/` to import `demo/`, and the vault page loads the shim only in the copy
the demo build writes.

## Run it

```sh
cd site
bun run build                       # needs bun install in gate/ and Go
bun run preview                     # http://localhost:8787/
bun scripts/demo-browser.ts [dir]   # the whole story in headless Chrome
```

`bun run dev` serves the demo too, once `bun run demo` has written its data
and pages.

`demo-browser.ts` plays the whole story on a Mac, on the iPhone beside the
terminal, on a 390×844 phone, twice with a deny: of the first approval and of
the second, and once started over with a reload. It fails on any console
error, warning or failed request, which includes every read the fake backend
has no answer for, and on an approval or Deny screen that
`checkDecisionScreen` finds off its pattern. With a directory it writes a
screenshot of each beat and a recording of the Mac run.

## Motion and frames

The demo copies no code from these projects. It takes values only:

| What | Value | Source |
| --- | --- | --- |
| Window open and close | 200 ms, opacity and scale from 0.95 | [daedalOS](https://github.com/DustinBrett/daedalOS) (MIT) |
| Notification banner | 400 ms, ease-out | [Sonner](https://github.com/emilkowalski/sonner) (MIT) |
| Sheet over the iPhone | 500 ms, `cubic-bezier(0.32, 0.72, 0, 1)`, the page behind scaled; 400 ms on a phone | [Vaul](https://github.com/emilkowalski/vaul) (MIT) |
| iPhone frame | 428 wide, island 120 px wide | [devices.css](https://github.com/picturepan2/devices.css) (MIT) |

[macOS Web](https://github.com/PuruVJ/macos-web) (MIT) and
[ryOS](https://github.com/ryokun6/ryos) (AGPL-3.0) were read for comparison
only. Nothing of either is in the demo. The icons in `desktop.ts` are drawn
for the demo. scro's mark is `gate/apps/web/public/favicon.svg`.
