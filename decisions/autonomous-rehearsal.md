- C-autonomous-rehearsal [tests] Run autonomous rehearsal (`bun run rehearse`) over shared topology primitives, an unrouted Chromium CDP virtual passkey, strict test upstreams and scrubbed diagnostics, with no live mode — agents verify cross-process and real-CLI flows locally without real keys or the person.

Every run executes Tier 1 preflight isolation (empty-map allowlisted child env,
disallowed credential-file check, sentinel self-test), starts the proxy process
test build with `SCRO_PROXY_TEST_UPSTREAM_STRICT=1` and the gate process with
`SCRO_GATE_PUSH_RELAY_URL=off`, and launches Chromium without `context.route()`
so HTTP caching remains active for `Cache-Control: no-store` and ordinary reload
checks across the UI origin and vault origin.

Verdicts report the active isolation tier (`local-rehearsal` or
`offline-qualification`), content-addressed build digest, failing stage and
exact rerun command. `--reuse-build` is rejected in `offline-qualification`.
`--keep` retains scrubbed diagnostics only while always destroying credentials,
browser profiles, SQLite databases and child processes on exit.
