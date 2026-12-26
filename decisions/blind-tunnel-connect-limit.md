- C-blind-tunnel-connect-limit [proxy] Rate-limit blind-tunnel CONNECT attempts per machine token and run pre-dial host checks before DNS resolution — prevent a compromised machine token, including while the vault is locked, from flooding the proxy VM's DNS resolver or leaking refused hostnames via DNS.

`handleConnect` (`proxy/internal/proxy/proxy.go`) enforces a bounded per-token
token bucket (`tunnelRateLimiter` in `proxy/internal/proxy/guard.go`, defaulting
to `DefaultTunnelRatePerMin` = 120/min and `DefaultTunnelBurst` = 40, bounded to
4096 token entries with 5-minute idle sweep and LRU eviction triggered when the
table reaches capacity) on `routeTunnel` connections only, returning
`429 Too Many Requests` with `Retry-After` and `tunnelRateLimitRefusal` once
exceeded. Terminated routes — credentialed hosts, the agent host, the
PostgreSQL broker virtual host, and pending MCP OAuth enrollment hosts — do not
share or spend this budget, so gated workflows and `scro vault wait` never
stall.

Ordering invariant: both `tunnelRateLimiter.allow` (in `handleConnect`) and any
pre-dial blind-tunnel host check (`Config.CheckTunnelHost` in `dialTunnel`) run
before `dialGuarded` calls `resolve` (`Resolver.LookupNetIP`), so refused
blind-tunnel `CONNECT` attempts emit zero DNS queries. `dialPublic` (used by
the MCP OAuth broker) calls `dialGuarded` directly so blind-tunnel host checks
do not interfere with OAuth endpoints while keeping SSRF checks intact.

Tests: `TestTunnelRateLimiterRefillAndEviction`,
`TestBlindTunnelRateLimitZeroDNS`,
`TestBlindTunnelRateLimitLeavesCredentialedAndAgentHostsUnaffected`,
`TestBlindTunnelPreDialHostCheckZeroDNS`, and
`TestBlindTunnelRateLimitConcurrentRace` in
`proxy/internal/proxy/tunnel_limit_test.go`.
