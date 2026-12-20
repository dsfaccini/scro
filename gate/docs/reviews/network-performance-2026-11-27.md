# Network performance of the gate app and the vault page

2026-11-27. How long each flow of the gate app and the vault page takes on a
slow or a high-latency link, where the time goes, what is fixed (C235 to
C238, C242), and what is left, ranked. The person uses both mostly from a
phone.

## Summary

| | Slow, before | after | High latency, before | after |
|---|---|---|---|---|
| Approval page usable, cold | 7.5 s | 6.9 s | 2.3 s | 2.5 s |
| Review and approve, cold: tap to the vault page's Approve | 16.0 s | 6.8 s | 5.0 s | 3.0 s |
| Back to scro, cold: the next request usable | 2.2 s | 2.3 s | 1.4 s | 1.4 s |
| Sign in: tap to the vault page's Sign in | 21.1 s | 10.8 s | 5.9 s | 3.8 s |
| History → Now, settled | 0.5 s, loading line 6 of 6 | 0.0 s, loading line 0 of 6 | 0.4 s, loading line 6 of 6 | 0.0 s, loading line 0 of 6 |
| Now → History, layout shift | CLS 0.452 | CLS 0 | CLS 0.849 | CLS 0 |

Before, the vault page sent 617 KiB uncompressed on every tap, and nothing
cached it. Five changes are on `main`:

- C235, the vault page: the page and its assets go out gzipped, its modules
  preload beside `app.js`, and a hand-off leaves the views' lists until a
  view shows.
- C236, the gate app: `@scro/core` declares `sideEffects: false`, so no page
  loads the GitHub classifier and the GraphQL parser any more.
- C237, the gate app: its hashed assets are cached for good.
- C238, the gate app: one read cache for the pages (TanStack Query), for
  C233's rules: a switch between views shows the view's last content at once
  and reads again in place, and a decision updates the cache.
- C242, the gate app: the build writes brotli copies of its scripts at
  quality 11.

The largest gains left touch a security property, so they are David's:
letting a browser keep the vault page's assets (option 1), and the two
round trips the vault page's ceremony waits for in turn (options 3 and 4).

## Method

- The stack is the e2e chain on a Mac (`gate/agent_docs/e2e.md`): the fake
  GitHub, the proxy process's test build, the gate process's production
  build and `scro-proxy-testkit bootstrap`. Caddy 2.11.9 serves both hosts
  with `gate/deploy/Caddyfile`, as production does, on
  `https://cram.perf.test` and `https://vault.cram.perf.test`, with a local
  CA, over HTTP/2.
- A link emulator sits between the browser and Caddy, a TCP relay written
  for this review. Each direction is one shared link: bytes queue at the
  profile's bandwidth, then wait half the RTT. A new connection's first byte
  waits one RTT, the TCP handshake; TLS crosses the link like any bytes.
  Each connection runs TCP slow start: 10 segments in its first RTT,
  doubling each RTT, and again after an idle of max(1 s, 2 RTT), as Linux
  does.
- Profiles: **slow**, 400 kbit/s each way and 400 ms RTT; **high latency**,
  5 Mbit/s each way and 300 ms RTT; **RTT only**, 500 ms RTT with no
  bandwidth limit and no slow start, which counts round trips; **local**,
  no delay.
- The browser is headless Google Chrome through playwright-core 1.65.1, at
  390×844, touch, with an iPhone Safari user agent. The testkit's passkey
  answers the vault page's `navigator.credentials.get`; the prompt time is
  when the page calls it.
- Cold: an empty HTTP cache. Warm: the same flow ran just before. Every leg
  starts with no open connection, as on a phone woken by a notification.
- **Before** is `main` at `9022a81`; **after** is it with C235 to C238.
  C242 came after the UI work that followed, so the step table measures it
  on its own. The step table shows the best of 2 runs: the emulator is
  deterministic, so a disturbance on the Mac only adds time.
  Every other number is a median, of 3 runs for Review and approve and the
  tab switches, 2 for the other flows, 1 for the pages.
- Round trips on the critical path are (RTT-only time − local time) ÷
  500 ms. Bytes are what crossed the link downward, TLS and headers
  included.

Not modeled: DNS, HTTP/3 (fix 11), Safari's loader and its connection
limits, the tailnet's path (direct or a DERP relay), a phone radio's
wake-up, and the time the person reads before a tap.

## Review and approve

The person opens an approval from a notification, taps **Review and
approve**, the vault page opens, they tap its Approve and the passkey
prompt shows, the vault page signs, and **Back to scro** goes on to the
next request. The prompt showed within 50 ms of the vault page's Approve
tap in every run, so the time to Approve is the time to the prompt.

On high latency the cold approval page stays within 0.2 s, before and after:
it is bound by its round trips, 5.0 before and after, not by its bytes.

| Build | Link | Cache | Approval page usable | Tap to the vault page's Approve | Passkey to signed | Back to scro, next request usable | Down, approval page | Down, tap to Approve | Requests, tap to Approve |
|---|---|---|---|---|---|---|---|---|---|
| before | slow | cold | 7.5 s | 16.0 s | 0.6 s | 2.2 s | 269 KiB | 617 KiB | 15 |
| before | slow | warm | 2.5 s | 16.0 s | 0.8 s | 2.0 s | 23 KiB | 617 KiB | 15 |
| before | high latency | cold | 2.3 s | 5.0 s | 0.8 s | 1.4 s | 269 KiB | 617 KiB | 15 |
| before | high latency | warm | 1.3 s | 5.1 s | 0.5 s | 1.1 s | 19 KiB | 616 KiB | 15 |
| after | slow | cold | 6.9 s | 6.8 s | 0.6 s | 2.3 s | 230 KiB | 172 KiB | 12 |
| after | slow | warm | 2.1 s | 6.7 s | 0.6 s | 1.9 s | 19 KiB | 172 KiB | 12 |
| after | high latency | cold | 2.5 s | 3.0 s | 0.5 s | 1.4 s | 230 KiB | 172 KiB | 12 |
| after | high latency | warm | 1.3 s | 3.0 s | 0.5 s | 1.0 s | 19 KiB | 172 KiB | 12 |

One fix at a time, cold cache, the best of 2 runs. The last two rows are
`main` after C239 to C241, the UI work since, so their bytes differ from the
rows above.

| Build | Approval page usable, slow | high latency | Tap to the vault page's Approve, slow | high latency | Down, approval page | Down, tap to Approve |
|---|---|---|---|---|---|---|
| before | 7.5 s | 2.3 s | 16.0 s | 5.0 s | 269 KiB | 617 KiB |
| + the vault page gzipped | 7.5 s | 2.3 s | 7.8 s | 3.3 s | 269 KiB | 205 KiB |
| + its modules preloaded | 7.5 s | 2.3 s | 7.3 s | 3.0 s | 269 KiB | 205 KiB |
| + its lists wait for a view (C235) | 7.6 s | 2.3 s | 6.8 s | 3.0 s | 268 KiB | 172 KiB |
| + `sideEffects: false` (C236) | 6.5 s | 2.3 s | 6.8 s | 3.0 s | 219 KiB | 172 KiB |
| + hashed assets immutable (C237) | 6.5 s | 2.2 s | 6.8 s | 3.0 s | 219 KiB | 172 KiB |
| + read cache (C238) | 6.8 s | 2.5 s | 6.8 s | 3.0 s | 230 KiB | 172 KiB |
| `main` after C241, brotli on the fly at quality 4 | 7.0 s | 2.3 s | 6.8 s | 3.0 s | 243 KiB | 172 KiB |
| + brotli copies at quality 11 (C242) | 6.4 s | 2.5 s | 6.7 s | 3.0 s | 213 KiB | 172 KiB |

Round trips on the critical path, RTT-only profile:

| Build | Approval page, cold | Approval page, warm | Tap to the vault page's Approve | Next request |
|---|---|---|---|---|
| before | 5.0 | 3.7 | 9.1 | 4.0 |
| after | 5.0 | 4.0 | 8.1 | 4.0 |

Where the time went before, slow link, cold:

- The approval page: TCP, TLS and the HTML (10 KiB) at 1.5 s; the scripts
  every page loads, 268 KiB, at 6.8 s; then `/api/approval` and
  `/api/session` at 7.5 s. The chunk every page loaded, 556 KB raw, held
  the GitHub classifier, the GraphQL parser and `yaml`.
- The tap: `POST /api/approvals/choose`, one round trip, then the vault
  page's TCP and TLS, its HTML (54 KiB) at 2.8 s, `style.css` and `app.js`
  (362 KiB) at 11.0 s, then the four modules `app.js` imports, found only
  once it ran, at 14.0 s; then `GET /v1/status`, `approval.begin`, which
  shared the line with the views' lists (`/v1/presets`, 29 KiB), and
  `GET /v1/requests/<id>` after the begin, at 15.9 s.

Where it goes now, same link:

- The approval page: the HTML at 1.5 s, the scripts at 6.2 s (230 KiB in all),
  the reads at 6.7 s.
- The tap: `choose` at 0.4 s, the vault page's HTML (11 KiB) at 1.9 s, its
  assets side by side (150 KiB) at 5.3 s, then three calls in turn: status
  at 5.8 s, begin at 6.3 s and the record at 6.7 s.
- After the passkey: `approval.finish`, one round trip. Back to scro loads
  `/approvals/<id>/next` (0.7 s), its route's chunk (1.1 s), the decided
  approval (1.6 s), then the next approval (2.3 s).

## Moving between views

Now, then History through the menu, then Now again, in one page load.
Before, History drew part of the page and jumped as the rest arrived, and a
switch back to Now showed it empty, then filled it in. **First content** is
when the view first showed more than its loading line; **Settled** is when
it stopped changing; **Loading line shown** counts the switches that showed
one; **Redraws** counts how often the view changed after its first content;
**CLS** is Chrome's layout shift score over the switch. The runs mix cold
and warm caches, 3 each.

| Build | Link | Switch | First content | Settled | Loading line shown | Redraws after the first content | Layout shift (CLS) |
|---|---|---|---|---|---|---|---|
| before | RTT only | Now → History | 0.1 s | 1.4 s | 6 of 6 | 2.5 | 0.452 |
| before | RTT only | History → Now | 0.6 s | 0.6 s | 6 of 6 | 0 | 0 |
| before | slow | Now → History | 0.1 s | 1.4 s | 6 of 6 | 3 | 0.452 |
| before | slow | History → Now | 0.5 s | 0.5 s | 6 of 6 | 0 | 0 |
| before | high latency | Now → History | 0.1 s | 1.0 s | 6 of 6 | 2 | 0.849 |
| before | high latency | History → Now | 0.4 s | 0.4 s | 6 of 6 | 0 | 0 |
| after | RTT only | Now → History | 0.1 s | 0.9 s | 6 of 6 | 1 | 0 |
| after | RTT only | History → Now | 0.0 s | 0.0 s | 0 of 6 | 0 | 0 |
| after | slow | Now → History | 0.1 s | 1.2 s | 6 of 6 | 1 | 0 |
| after | slow | History → Now | 0.0 s | 0.0 s | 0 of 6 | 0 | 0 |
| after | high latency | Now → History | 0.1 s | 0.7 s | 6 of 6 | 1 | 0 |
| after | high latency | History → Now | 0.0 s | 0.0 s | 0 of 6 | 0 | 0 |

Before, History read `/api/activity`, `/api/workflow-scan` one round trip
after it, and the audit log beside them, and drew each part as it arrived:
the workflow scan's card landed above the history and pushed it down. Every
switch started from empty, since each page kept its reads in its own state.
Now a page's reads run side by side and the page draws them together, from
the cache when it holds them, and reads again in place. History is the
page load's first visit to it, so the cache holds nothing and its loading
line shows once; then it draws the whole view at once, with no shift. Back
to Now shows its last content at once.

### Why TanStack Query and not the router's loader cache

TanStack Start runs a route's loaders on the server for the first load.
Every read would need a server-side path with the person's session, and the
approval data would ship inside the HTML, which has no `Cache-Control`
today. Query keeps every read in the browser, as before, in memory only:
one cache per page load, cleared at sign-out. It also shares one read
between components: the session that the lock banner, the passkeys page
and the overview each read, and an approval that the approval page and the
decided line both show. It costs 8.4 KB brotli on every page
(`@tanstack/react-query` 5.107.1), measured on the build: the scripts every
page loads went from 222 KB to 169 KB with C236, and to 177 KB with Query.
The server build bundles it, so the image installs none of its peers. The
proposal page and the policy page keep their own reads for now (C238).

## The other flows

Before → after. The approvals list, the proposals and the vault page open
cold or warm; sign-in always starts signed out, with a cold cache.

| Flow | Slow, cold | Slow, warm | High latency, cold | High latency, warm |
|---|---|---|---|---|
| Now page usable | 7.3 s → 6.6 s | 2.0 s → 2.0 s | 2.3 s → 2.5 s | 1.3 s → 1.3 s |
| then an approval from it | 1.3 s → 1.1 s | 0.6 s → 0.6 s | 0.7 s → 0.4 s | 0.4 s → 0.3 s |
| Proposals usable | 7.1 s → 6.6 s | 2.1 s → 2.4 s | 2.7 s → 2.8 s | 1.7 s → 1.7 s |
| then a proposal | 1.3 s → 1.3 s | 0.8 s → 0.8 s | 0.8 s → 0.9 s | 0.8 s → 0.8 s |
| Vault page, its lists shown | 16.8 s → 8.1 s | 16.8 s → 8.1 s | 5.6 s → 3.6 s | 5.6 s → 3.6 s |
| /login usable | 1.5 s → 1.5 s | – | 0.9 s → 1.0 s | – |
| Sign in, tap to the vault page's Sign in | 21.1 s → 10.8 s | – | 5.9 s → 3.8 s | – |
| then signed in | 2.5 s → 2.5 s | – | 1.6 s → 1.6 s | – |

- The bell's dialog opened within 50 ms of the tap in every run, before and
  after.
- An approval opened from the Now page comes sooner since C238 reads the
  first three waiting approvals before the tap; the runs tap at once, so a
  person who reads the list first gets it from the cache.
- The sign-in rows come from the two builds run back to back, 3 runs each,
  within 0.1 s of each other to signed in. An earlier pair, run while the
  Mac ran a second stack, read the after build 1.0 s slower there.

The first load of each page, one run each (the after build's slow link
twice, the best shown: one run stalled 13 s on `/passkeys`):

| Page | Slow, cold | Slow, warm | High latency, cold | High latency, warm | Down, cold |
|---|---|---|---|---|---|
| `/` | 7.8 s → 6.9 s | 2.5 s → 2.4 s | 2.6 s → 2.8 s | 1.6 s → 1.8 s | 256 KiB → 212 KiB |
| `/history` | 7.4 s → 6.4 s | 2.2 s → 2.0 s | 2.3 s → 2.3 s | 1.3 s → 1.3 s | 270 KiB → 211 KiB |
| `/policy` | 9.0 s → 8.2 s | 2.1 s → 2.1 s | 2.5 s → 2.6 s | 1.4 s → 1.3 s | 341 KiB → 301 KiB |
| `/proposals` | 7.1 s → 6.2 s | 1.9 s → 1.9 s | 2.3 s → 2.2 s | 1.3 s → 1.3 s | 246 KiB → 206 KiB |
| `/passkeys` | 8.4 s → 6.3 s | 3.2 s → 2.0 s | 3.3 s → 2.3 s | 2.3 s → 1.3 s | 253 KiB → 208 KiB |

## Fixes, ranked

Gains are per Review and approve unless the row says otherwise.

| # | Fix | Gain | Status |
|---|---|---|---|
| 1 | The vault page and its assets gzipped (C235) | Measured: tap to Approve 16.0 → 7.8 s slow, 5.0 → 3.3 s high latency; 617 → 205 KiB | Built |
| 2 | A browser keeps the vault page's assets (option 1) | Measured: a warm tap to Approve 6.8 → 3.4 s slow, 3.0 → 2.2 s high latency; 172 → 21 KiB | David's |
| 3 | `@scro/core` free of side effects (C236) | Measured: the approval page, cold, 7.5 → 6.5 s slow; 269 → 219 KiB, and about 50 KiB less on every page | Built |
| 4 | The vault page's modules preloaded (C235) | Measured: 7.8 → 7.3 s slow, 3.3 → 3.0 s high latency; 9.1 → 8.0 round trips | Built |
| 5 | The views' lists wait while a hand-off shows (C235) | Measured: 7.3 → 6.8 s slow; 205 → 172 KiB | Built |
| 6 | One read cache (C238) | Measured: back to Now 0.5 → 0.0 s on the slow link with no loading line (6 of 6 → 0 of 6); Now → History settles 1.4 → 1.2 s slow, 1.0 → 0.7 s high latency, with no layout shift (CLS 0.45 and 0.85 → 0); a cold page loads 11 KiB more, 0.3 s on the slow link | Built |
| 7 | Brotli copies at quality 11 (C242) | Measured: a cold page 0.7 to 1.0 s sooner on the slow link and 0.3 to 0.6 s on high latency, 28 to 44 KiB less | Built |
| 8 | Split the vault page's `app.js`, so a hand-off loads only the ceremony's code | Estimate: `app.js` is 100 KiB of the 172 KiB a tap loads, gzipped, and `dotenv.js` 15 KiB more; if the ceremony needs a third of `app.js`, about 80 KiB and 1.6 s less on the slow link | Not built: the estimate is unverified, and the split moves most of a 7,500-line file |
| 9 | The vault state and the begin side by side (option 3) | Estimate: one round trip, 0.4 s slow, 0.3 s high latency | David's |
| 10 | The proxy's record in the begin's answer (option 4) | Estimate: one round trip, as fix 9 | David's |
| 11 | HTTP/3 | Estimate: one round trip less per new connection, two per Review and approve, once Safari has learned the `Alt-Svc` from an earlier visit | In place: Caddy offers it by default and `gate/deploy/compose.yml` publishes 443/udp; not measured here, and not checked on the phone |
| 12 | Hashed assets cached for good (C237) | Measured: no change: without the header Chrome kept the files anyway, by heuristic freshness from their `Last-Modified` (RFC 9111 suggests a tenth of their age); estimate: one round trip of revalidation saved on each page load once that window has passed | Built |
| 13 | A preconnect to the vault origin from the gate's pages | Not measured: the harness's Chrome opened no early connection in any run, from a `Link` header that Caddy added or from a `<link rel=preconnect>` the page added; estimate: TCP and TLS, two round trips (0.8 s slow, 0.6 s high latency), when the tap comes while the connection is still open | Not built: unmeasured, and on every page that never taps it costs a TLS handshake |
| 14 | API answers compressed (option 5) | Measured: on the slow link, cold, a tap to Approve 6.8 → 6.7 s and Back to scro 2.3 → 2.1 s, 16 KiB less in all (2 runs) | David's |
| 15 | Back to scro straight to the next request | Estimate: two round trips, 0.8 s slow: `/approvals/<id>/next` loads its HTML, then its route's chunk, then the decided approval, then the next approval, each after the one before | Not built: the estimate is unverified |

## Options for David

Each touches a security property, so none is built.

1. **Let a browser keep the vault page's assets.** Measured with Caddy adding
   `Cache-Control: max-age=31536000, immutable` to the vault host's
   `/assets/*`: a warm tap to Approve 6.8 → 3.4 s slow, 3.0 → 2.2 s high
   latency, 172 → 21 KiB; the vault page's lists, warm, 8.1 → 4.8 s slow.
   A real build needs content-hashed names for `app.js` and its modules, or
   a deploy would not reach a cached phone.
   Touches: the vault page's `Cache-Control: no-store`, so the passkey page
   would run a script from the phone's cache rather than from the vault
   listener on every tap.
2. **A service worker on the vault origin** that keeps the page and its
   assets. Gain: option 1's, plus the page itself (11 KiB, one round trip
   less on a warm tap); estimate. Touches: a script that sits between the
   passkey page and every one of its requests.
3. **Read the vault state and begin side by side.** The vault page reads
   `GET /v1/status`, then sends `approval.begin`. Gain: one round trip,
   0.4 s on the slow link and 0.3 s on high latency; estimate from the
   round-trip count. Touches: the ceremony's order, since a begin would go
   out before the page knows the vault is set up and unlocked.
4. **Answer the begin with the proxy's record of the request.** The vault
   page reads `GET /v1/requests/<id>` after `approval.begin` answers, to
   check the request against its own record. Gain: one round trip, as in
   option 3; estimate. Touches: the ceremony's checks, since the record
   would arrive through the relay's answer.
5. **Compress API answers.** Measured with Caddy's `encode gzip` on
   `/api/*` and `/v1/*` (fix 14). Touches: C235's rule that API answers go
   out uncompressed, since one that carries a minted token, or a secret next
   to text an agent wrote, could leak it through its length.
6. **Render the approval into the page on the server**, through the
   router's loaders. Gain: the approval readable as soon as the HTML is in,
   1.5 s on the slow link instead of 6.9 s, cold; the buttons still wait
   for the scripts; estimate. A preload hint in the HTML for the page's
   reads gets part of it: one round trip on every load, 0.4 s slow;
   estimate. Touches: approval data inside the HTML, which
   then needs its own `Cache-Control`, and the session read on the server
   for a page; a preload hint puts the approval in the browser's preload
   cache.

## Not worth doing now

- `Save-Data` and connection hints: Safari sends no `Save-Data` and has no
  `navigator.connection` (`mdn/browser-compat-data`: `version_added: false`
  for both, iOS mirroring desktop), so the phone would never get a lighter
  page.
- Fonts and images: both apps use system fonts, and the only images are
  the favicon and the home-screen icons.
- 103 Early Hints: the gate answers a page's HTML in 6 to 11 ms on the
  local profile, so hints could save at most that.
