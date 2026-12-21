- C-proxy-test-upstream-strict [proxy] Add `SCRO_PROXY_TEST_UPSTREAM_STRICT=1` to the test build so unmapped DNS lookups and direct unmapped dials fail closed instead of falling back to `net.DefaultResolver` — autonomous rehearsals must never leak traffic to live providers or public hosts.

Only the test build (`-tags proxytest`) reads `SCRO_PROXY_TEST_UPSTREAM_STRICT`,
alongside `SCRO_PROXY_TEST_UPSTREAM` and `SCRO_PROXY_TEST_UPSTREAM_CA`. Setting
it to any value other than `"1"`, or without both the upstream map and CA file,
fails startup. The production build (`!proxytest`) leaves it in the environment
so `config.Parse` rejects it as an unknown variable.

Verified by `TestTestUpstreamsStrict` and `TestTestUpstreamsRejects` in
`proxy/internal/server/testupstream_on_test.go`, and
`TestTestUpstreamsOffInDefaultBuild` in
`proxy/internal/server/testupstream_off_test.go`.
