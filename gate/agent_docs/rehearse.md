# Autonomous rehearsal

Run the real gate process, the proxy process test build, the UI origin and
vault origin pages in headless Chromium with a CDP virtual passkey, and real
CLIs against local test upstreams — with zero real keys and without the person.
Rehearsal has no live mode.

## Which test layer to run

Pick the lowest test layer that exercises the boundary your change touches. Run
unit tests first when pure logic suffices; run `bun run rehearse` during
iteration whenever a change crosses process, origin, browser, relay,
cache-header or real-CLI boundaries.

| Change surface | Fast check first | Rehearse when | Scenario |
|---|---|---|---|
| Pure classifier, evaluator, diff or handler logic | `bun run check` (`gate/`) or `make check` (`proxy/`) | Decision, diff or refusal must also hold end-to-end across the gate process and proxy process | `losing-allow` or matching gate scenario |
| Single-origin UI layout, axe, CSP | `bun run browser` (`gate/`) | Flow crosses a vault page hand-off, reload caching or real passkey ceremonies | `fly-first-sign` or `policy-matrix` |
| Vault page actions, ceremonies or `Cache-Control` | `make check` and `make browser` (`proxy/`) | Ceremony interacts with the relay, reload readback or expiry recovery | `fly-first-sign`, `policy-matrix` |
| Fly first signing, unsigned baseline, sibling isolation | `bun run check` (`gate/`) | Verifying unsigned `base: null` sign, `no-store` reload and enforcement | `fly-first-sign` |
| Policy pages, ceremony TTL/expiry, Hetzner lookup, multi-gate matrix | `bun run check` (`gate/`) | Changing any policy gate, ceremony expiry or Hetzner lookup path | `policy-matrix` |
| Policy rule specificity ties (Cloudflare) | `bun run check` (`gate/`) | Verifying review diff, evaluator and proxy process enforcement agree | `losing-allow` |
| Hold, `scro approval wait`, deny, exact grant reuse/expiry/timeout | `bun run check` (`gate/`) | Touching approval hold, wait CLI, grants or real-time hold duration | `approvals` (`--real-time` for 50s hold) |
| Wrangler 4.169.0 dashboard drift, account discovery or Cloudflare contracts | `bun run check` (`gate/`) | Touching `hand-rows.ts`, Cloudflare classifier, Wrangler reads or contracts | `cloudflare-dashboard` |
| Content-dependent approval or Vault key-flow layout across phone/desktop light/dark | `bun run preview:ui --pack smoke --skip-build` (`gate/`) | Changing approval rendering, untrusted payload folds, Vault key offers/replace, or adding a gate | `preview:ui` (`smoke` or `all-gates`) |
| Seam changes requiring full multi-provider Vitest coverage | `bun run rehearse` on affected scenario | Pre-merge cross-process seam regression | `bun run e2e` (`agent_docs/e2e.md`) |

## Fixture-driven UI preview (`bun run preview:ui`)

Render arbitrary approval, credential-offer, or credential-request JSON
fixtures on both the built gate app and the real vault page over `OriginBridge`
and `RehearsalBrowser` across phone (`390×844`) and desktop (`1280×800`)
viewports in light and dark modes, writing PNG screenshots plus `report.json`
and `index.html`, and failing non-zero on horizontal overflow, unreachable or
clipped primary actions, text overlap, or WCAG/contrast defects:

```sh
bun run preview:ui --list
bun run preview:ui --pack smoke --skip-build --out /tmp/scro-ui-preview
bun run preview:ui --pack all-gates --skip-build --out /tmp/scro-ui-preview-all
bun run preview:ui --fixture path/to/fixture.json --out /tmp/scro-ui-custom
# Or from repo root:
node scripts/ui-fixture-preview.mjs --pack smoke --out /tmp/scro-ui-preview
```

## Fast edit–verify loop

Run from `gate/`. Go must be on `PATH` (or in `~/.local/go/bin`), and
Playwright's headless Chromium must be installed for `playwright-core@1.65.1`.

```sh
bun run rehearse --list
bun run rehearse fly-first-sign --seed 17 --reuse-build
bun run rehearse policy-matrix --seed 17 --reuse-build
bun run rehearse losing-allow --seed 17 --reuse-build
bun run rehearse approvals --seed 17 --reuse-build
bun run rehearse approvals --seed 17 --reuse-build --real-time
bun run rehearse cloudflare-dashboard --seed 17 --reuse-build
```

Flags:

- `--list` — print all registered scenarios and exit.
- `--seed <n>` — deterministic integer seed for fixture IDs and names (default `17`).
- `--reuse-build` — reuse content-hashed build outputs when Go/TS sources,
  vendored schemas, configs, lockfiles, toolchain versions and build flags match;
  rebuilds whenever any tracked input changes or in-place web/CLI `dist/` stamps
  differ, and never reuses mutable scenario state. Rejected in Tier 2
  (`offline-qualification`).
- `--keep` — retain scrubbed diagnostics only (verdict JSON, redacted logs,
  and scrubbed failure screenshots on failure). Credentials, browser profiles,
  SQLite databases and child processes are still destroyed on exit.
- `--real-time` — opt into real-clock hold checks (for example, the 50-second
  Cloudflare hold in `approvals`).

With `--reuse-build`, typical local iteration runs take 6–18 seconds per
scenario (excluding `--real-time`).

## Reading verdicts and failures

On failure, `bun run rehearse` prints a self-diagnosing block naming the
isolation tier, failing stage, expected vs actual summary, redacted log path,
scrubbed failure screenshot path (when captured), verdict JSON path and exact
rerun command (`bun run rehearse <scenario> --seed <n> [--real-time] --keep`).

Verdict JSON fields:

- `schemaVersion`, `tier` (`"local-rehearsal"` or `"offline-qualification"`),
  `scenario`, `passed`, `seed`, `realTime`, `durationMs`, `rerunCommand`.
- `buildDigest`, `buildReused` — SHA-256 of tracked build inputs and cache hit boolean.
- `preflight` — `tier`, `passed` and `checks[]` (`name`, `ok`, optional `detail`
  naming rejected env keys or pre-existing credential paths, never values).
- `stages` — ordered stage entries (`name`, `ok`, `durationMs`, optional `detail`).
- `failingStage`, `expected`, `actual` — populated on failure, secret-scrubbed.
- `diagnostics` — `dir`, `verdictPath`, `logPath`, and `screenshotPath`
  (non-null only when a failure screenshot was captured; `null` on passing `--keep` runs).

Redaction invariant: raw credentials, setup codes, machine tokens, cookies,
authorization headers, browser profiles and SQLite databases are never written
into diagnostics and are always deleted on exit, failure or signal.

## Adding or extending a scenario

1. Read root `AGENTS.md`, `## Testing`, and consider TLA+ before writing tests
   for event-ordering or recovery properties.
2. Implement `RehearsalScenario` (`e2e/src/rehearse/types.ts`) under
   `e2e/src/rehearse/scenarios/` and register it in `e2e/src/rehearse/cli.ts`.
3. Launch the gate process and proxy process test build through `startTopology`
   (`e2e/src/topology.ts`) with `strictUpstreams: true` and `pushRelayUrl: "off"`.
   Share test upstreams across `Stack.start` and `rehearse` rather than
   duplicating topology scripts.
4. Keep `RehearsalBrowser` unrouted (do not call `context.route(...)`):
   Playwright routing disables Chromium's HTTP cache and hides `Cache-Control`
   regressions. Verify `Cache-Control: no-store` and ordinary reload origin hits
   through `OriginBridge`.
5. Never add production test-clock flags to the gate process. For deterministic
   TTL boundaries, keep a `TestClock` unit test (as in
   `apps/web/src/server/fly/first-sign.test.ts`); for end-to-end expiry
   recovery, mutate `expires_at` on the exact identified row in the scenario's
   disposable SQLite database and assert `changes === 1`.
6. Back provider API shape assumptions with sanitized contracts and mutated
   negative controls under `e2e/src/rehearse/contracts/`, plus a fast
   `*.unit.test.ts` that runs under `bun run check`.
7. Update this file's decision matrix and command list in the same commit as
   any new scenario or flag, and check `.github/workflows/seam-e2e.yml` `paths`
   when moving seam or runtime files.

## Isolation tiers and limits

- Tier 1 (`local-rehearsal`, default on macOS and Linux): builds child
  environments from an empty map plus an explicit allowlist, runs a sentinel
  preflight check rejecting disallowed env names and host credential files, sets
  `SCRO_PROXY_TEST_UPSTREAM_STRICT=1` on the proxy process test build, sets
  `SCRO_GATE_PUSH_RELAY_URL=off` on the gate process, launches Chromium with
  `--no-proxy-server` and `--host-resolver-rules="..., MAP * ~NOTFOUND"`,
  asserts proxy tunnel hosts and browser origins on every scenario, and preloads
  `connections.js` on Node/Wrangler scenarios to verify client TCP egress. Tier 1
  cannot enforce OS-level network isolation for arbitrary child binaries.
- Tier 2 (`offline-qualification`, `SCRO_REHEARSE_TIER=offline-qualification`):
  the caller supplies the network-isolated Linux namespace or disposable VM and
  preloaded artifacts; the runner rejects `--reuse-build` and labels the verdict
  `offline-qualification`.
- Limits: rehearsal cannot prove live provider account permissions today,
  real-device passkey biometrics or OS sheets, real push delivery, billing or
  the person's informed consent. Keep live acceptance and spending outside
  rehearsal.
