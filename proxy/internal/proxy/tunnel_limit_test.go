package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/azure"
	"github.com/dsfaccini/scro/proxy/internal/jwttrust"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

type mapExchanger struct {
	mu     sync.Mutex
	tokens map[string]jwttrust.EphemeralToken
}

func (e *mapExchanger) Exchange(context.Context, string, string, int64, string, string) (ExchangeAnswer, *jwttrust.VerifyError) {
	return ExchangeAnswer{}, &jwttrust.VerifyError{Status: http.StatusServiceUnavailable, Code: "unconfigured", Message: "unused"}
}

func (e *mapExchanger) LookupEphemeral(tokenID string) (jwttrust.EphemeralToken, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	et, ok := e.tokens[tokenID]
	return et, ok
}

func (e *mapExchanger) RevokeEphemeral(tokenID string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.tokens[tokenID]
	delete(e.tokens, tokenID)
	return ok
}

type countingResolver struct {
	mu    sync.Mutex
	calls atomic.Int64
	hosts []string
	addr  netip.Addr
	base  Resolver
}

func (r *countingResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r.calls.Add(1)
	r.mu.Lock()
	r.hosts = append(r.hosts, host)
	r.mu.Unlock()
	if r.base != nil {
		if addrs, err := r.base.LookupNetIP(ctx, network, host); err == nil {
			return addrs, nil
		}
	}
	if r.addr.IsValid() {
		return []netip.Addr{r.addr}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (r *countingResolver) countForSuffix(suffix string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, h := range r.hosts {
		if strings.HasSuffix(h, suffix) {
			n++
		}
	}
	return n
}

// pipeDial returns an immediately-closable in-memory net.Conn so blind-tunnel
// CONNECT tests succeed without opening real network sockets.
func pipeDial(_ context.Context, _, _ string) (net.Conn, error) {
	a, b := net.Pipe()
	b.Close()
	return a, nil
}

func plainConnect(proxyAddr, target, proxyAuth string) (int, http.Header, string, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return 0, nil, "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if proxyAuth != "" {
		req += "Proxy-Authorization: " + proxyAuth + "\r\n"
	}
	if _, err := io.WriteString(conn, req+"\r\n"); err != nil {
		return 0, nil, "", err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return 0, nil, "", err
	}
	var body string
	if resp.StatusCode != http.StatusOK {
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			return resp.StatusCode, resp.Header, "", err
		}
		body = string(raw)
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header, body, nil
}

// TestTunnelRateLimiterRefillAndEviction verifies per-token burst, refill,
// Retry-After calculation, backward clock skew handling, idle sweep, and LRU
// eviction when the token table is full.
func TestTunnelRateLimiterRefillAndEviction(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	l := newTunnelRateLimiter(func() time.Time { return now }, 0, 0)

	// Default burst is allowed, then denied with Retry-After >= 1.
	for i := range DefaultTunnelBurst {
		ok, retry := l.allow("tok-a")
		if !ok || retry != 0 {
			t.Fatalf("attempt %d = (%v, %d), want (true, 0)", i, ok, retry)
		}
	}
	if ok, retry := l.allow("tok-a"); ok || retry < 1 {
		t.Fatalf("past burst = (%v, %d), want (false, >=1)", ok, retry)
	}

	// Exhausting tok-a does not affect tok-b.
	if ok, retry := l.allow("tok-b"); !ok || retry != 0 {
		t.Fatalf("tok-b = (%v, %d), want (true, 0)", ok, retry)
	}

	// Clock moving backward does not add tokens.
	now = now.Add(-10 * time.Second)
	if ok, retry := l.allow("tok-a"); ok || retry < 1 {
		t.Fatalf("after backward clock = (%v, %d), want (false, >=1)", ok, retry)
	}

	// Advance back to original time plus one refill interval: allows one token.
	now = now.Add(10*time.Second + time.Minute/DefaultTunnelRatePerMin)
	if ok, retry := l.allow("tok-a"); !ok || retry != 0 {
		t.Fatalf("after 1 refill interval = (%v, %d), want (true, 0)", ok, retry)
	}
	if ok, _ := l.allow("tok-a"); ok {
		t.Fatal("second attempt after 1 refill interval should be refused")
	}

	// Long idle caps tokens at burst.
	now = now.Add(time.Hour)
	for i := range DefaultTunnelBurst {
		if ok, _ := l.allow("tok-a"); !ok {
			t.Fatalf("post-idle attempt %d refused within burst", i)
		}
	}
	if ok, _ := l.allow("tok-a"); ok {
		t.Fatal("post-idle attempt past burst should be refused")
	}

	// Table eviction: LRU when full, and idle sweep after tunnelLimitIdleEvict.
	ev := newTunnelRateLimiter(func() time.Time { return now }, 60, 5)
	for i := range tunnelLimitMaxTokens {
		now = now.Add(time.Millisecond)
		if ok, _ := ev.allow(fmt.Sprintf("tok-%d", i)); !ok {
			t.Fatalf("tok-%d refused while filling table", i)
		}
	}
	// Touch tok-0 so tok-1 becomes the least recently used entry.
	now = now.Add(time.Millisecond)
	if ok, _ := ev.allow("tok-0"); !ok {
		t.Fatal("tok-0 refused when refreshed")
	}
	now = now.Add(time.Millisecond)
	if ok, _ := ev.allow("tok-new"); !ok {
		t.Fatal("tok-new refused with table full")
	}
	if got := len(ev.buckets); got != tunnelLimitMaxTokens {
		t.Fatalf("table size = %d, want %d", got, tunnelLimitMaxTokens)
	}
	if _, ok := ev.buckets["tok-1"]; ok {
		t.Fatal("least recently used entry tok-1 was not evicted")
	}
	if _, ok := ev.buckets["tok-0"]; !ok {
		t.Fatal("recently used entry tok-0 was evicted")
	}

	// Idle sweep removes entries idle longer than tunnelLimitIdleEvict.
	now = now.Add(tunnelLimitIdleEvict + time.Second)
	if ok, _ := ev.allow("tok-after-idle"); !ok {
		t.Fatal("tok-after-idle refused after idle sweep")
	}
	if got := len(ev.buckets); got != 1 {
		t.Fatalf("table size after idle sweep = %d, want 1", got)
	}
}

// TestBlindTunnelRateLimitZeroDNS proves that rate-limited blind-tunnel CONNECT
// attempts return 429 Too Many Requests with Retry-After and a scro: refusal
// message while emitting zero DNS queries, both unlocked and locked. It also
// verifies per-token isolation and that session labels (+label) cannot bypass
// the per-token bucket.
func TestBlindTunnelRateLimitZeroDNS(t *testing.T) {
	t.Parallel()
	for _, locked := range []bool{false, true} {
		name := "unlocked"
		if locked {
			name = "locked"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			const (
				ratePerMin = 60
				burst      = 5
			)
			res := &countingResolver{addr: netip.MustParseAddr("93.184.216.34")}
			h := newHarness(t, func(cfg *Config) {
				cfg.Resolver = res
				cfg.Dial = pipeDial
				cfg.TunnelRatePerMin = ratePerMin
				cfg.TunnelBurst = burst
			})
			if locked {
				h.state.setUnlocked(false)
			}

			// Add a second machine token to verify per-token isolation.
			tok2ID, tok2Sec, err := store.NewTokenSecret()
			if err != nil {
				t.Fatal(err)
			}
			rawTok2 := store.FormatToken(tok2ID, tok2Sec)
			h.state.mu.Lock()
			h.state.tokens[tok2ID] = store.Token{
				ID:          tok2ID,
				AgentID:     "other-agent",
				SecretHash:  store.HashSecret(tok2Sec),
				Credentials: []string{"github-main"},
				ExpiresAt:   h.clock().Add(time.Hour),
			}
			h.state.mu.Unlock()

			// Unauthenticated CONNECTs (407) must emit zero DNS queries and
			// must not spend the valid token's blind-tunnel budget.
			for i := range 2 * burst {
				c, r := h.connect(fmt.Sprintf("unauth-%d.example:443", i), "")
				c.Close()
				if r.StatusCode != http.StatusProxyAuthRequired {
					t.Fatalf("unauthenticated CONNECT %d = %d, want 407", i, r.StatusCode)
				}
			}
			if got := res.calls.Load(); got != 0 {
				t.Fatalf("unauthenticated CONNECTs triggered %d DNS lookups, want 0", got)
			}

			auth1 := basicAuth(agentID, h.token)
			for i := range burst {
				target := fmt.Sprintf("rnd-%d.example:443", i)
				conn, resp := h.connect(target, auth1)
				conn.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("within burst CONNECT %d = %d, want 200", i, resp.StatusCode)
				}
			}
			dnsAfterBurst := res.calls.Load()
			if dnsAfterBurst != burst {
				t.Fatalf("DNS lookups after burst = %d, want %d", dnsAfterBurst, burst)
			}

			// Subsequent blind-tunnel CONNECTs must return 429 with zero DNS queries.
			for i := range 20 {
				target := fmt.Sprintf("flood-%d.example:443", i)
				conn, resp := h.connect(target, auth1)
				body, _ := io.ReadAll(resp.Body)
				conn.Close()
				if resp.StatusCode != http.StatusTooManyRequests {
					t.Fatalf("flood CONNECT %d = %d, want 429", i, resp.StatusCode)
				}
				if got := strings.TrimSpace(string(body)); got != tunnelRateLimitRefusal {
					t.Fatalf("429 body = %q, want %q", got, tunnelRateLimitRefusal)
				}
				ra, err := strconv.Atoi(resp.Header.Get("Retry-After"))
				if err != nil || ra < 1 {
					t.Fatalf("Retry-After = %q (err=%v), want positive integer", resp.Header.Get("Retry-After"), err)
				}
			}
			if got := res.calls.Load(); got != dnsAfterBurst {
				t.Fatalf("rate-limited CONNECTs triggered %d DNS lookups, want 0", got-dnsAfterBurst)
			}

			// Changing the +label session hint cannot bypass the per-token limit.
			conn, resp := h.connect("label-bypass.example:443", basicAuth(agentID+"+other-session", h.token))
			conn.Close()
			if resp.StatusCode != http.StatusTooManyRequests {
				t.Fatalf("CONNECT with +label after burst = %d, want 429", resp.StatusCode)
			}
			if got := res.calls.Load(); got != dnsAfterBurst {
				t.Fatalf("+label bypass attempt triggered %d DNS lookups, want 0", got-dnsAfterBurst)
			}

			// A different machine token still gets its own blind-tunnel budget.
			conn, resp = h.connect("other-token.example:443", basicAuth("other-agent", rawTok2))
			conn.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("other token CONNECT = %d, want 200", resp.StatusCode)
			}
			if got := res.calls.Load(); got != dnsAfterBurst+1 {
				t.Fatalf("DNS lookups after other token = %d, want %d", got, dnsAfterBurst+1)
			}

			// Advancing the clock by one refill interval allows one blind-tunnel CONNECT.
			h.advance(time.Minute / ratePerMin)
			conn, resp = h.connect("refilled.example:443", auth1)
			conn.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT after refill = %d, want 200", resp.StatusCode)
			}
			if got := res.calls.Load(); got != dnsAfterBurst+2 {
				t.Fatalf("DNS lookups after refill = %d, want %d", got, dnsAfterBurst+2)
			}

			// Structured log records the rate-limit refusal.
			logs := h.logs.String()
			if !strings.Contains(logs, "reason=tunnel_rate_limit") || !strings.Contains(logs, "status=429") {
				t.Fatalf("logs missing tunnel_rate_limit 429 entry:\n%s", logs)
			}
		})
	}
}

// TestBlindTunnelRateLimitEphemeralSharesInstanceBucket proves that multiple
// ephemeral tokens minted for the same verified InstanceID (or TrustID when
// InstanceID is empty) share one blind-tunnel rate-limit bucket, preventing a
// workload from resetting its burst or churning the limiter table via repeated
// JWT exchanges, while distinct runs keep independent buckets.
func TestBlindTunnelRateLimitEphemeralSharesInstanceBucket(t *testing.T) {
	t.Parallel()
	const burst = 4
	res := &countingResolver{addr: netip.MustParseAddr("93.184.216.34")}
	exch := &mapExchanger{tokens: map[string]jwttrust.EphemeralToken{}}
	h := newHarness(t, func(cfg *Config) {
		cfg.Resolver = res
		cfg.Dial = pipeDial
		cfg.JWTExchanger = exch
		cfg.TunnelRatePerMin = 60
		cfg.TunnelBurst = burst
	})

	mintEphemeral := func(agent, trustID, instanceID string) string {
		t.Helper()
		id, sec, err := store.NewTokenSecret()
		if err != nil {
			t.Fatal(err)
		}
		tok := store.Token{
			ID:         id,
			AgentID:    agent,
			SecretHash: store.HashSecret(sec),
			ExpiresAt:  h.clock().Add(time.Hour),
		}
		h.state.mu.Lock()
		h.state.tokens[id] = tok
		h.state.mu.Unlock()
		exch.mu.Lock()
		exch.tokens[id] = jwttrust.EphemeralToken{
			Token:      tok,
			TrustID:    trustID,
			InstanceID: instanceID,
		}
		exch.mu.Unlock()
		return basicAuth(agent, store.FormatToken(id, sec))
	}

	// Exhaust burst with ephemeral token #1 for run:100.
	ephRun1A := mintEphemeral("ci-runner", "trust-ci", "run:100")
	for i := range burst {
		c, r := h.connect(fmt.Sprintf("eph1-%d.example:443", i), ephRun1A)
		c.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("eph1 CONNECT %d = %d, want 200", i, r.StatusCode)
		}
	}
	dnsAfterBurst := res.calls.Load()
	if dnsAfterBurst != burst {
		t.Fatalf("DNS lookups after burst = %d, want %d", dnsAfterBurst, burst)
	}

	// A freshly minted ephemeral token #2 for the SAME run:100 must share the
	// exhausted bucket and get 429 with zero DNS lookups.
	ephRun1B := mintEphemeral("ci-runner", "trust-ci", "run:100")
	c, r := h.connect("eph2-bypass.example:443", ephRun1B)
	body, _ := io.ReadAll(r.Body)
	c.Close()
	if r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second ephemeral token for same InstanceID = %d, want 429", r.StatusCode)
	}
	if got := strings.TrimSpace(string(body)); got != tunnelRateLimitRefusal {
		t.Fatalf("429 body = %q, want %q", got, tunnelRateLimitRefusal)
	}
	if got := res.calls.Load(); got != dnsAfterBurst {
		t.Fatalf("second ephemeral token triggered %d DNS lookups, want 0", got-dnsAfterBurst)
	}

	// A different run (run:200) under the same trust gets its own independent bucket.
	ephRun2 := mintEphemeral("ci-runner", "trust-ci", "run:200")
	c, r = h.connect("eph-other-run.example:443", ephRun2)
	c.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("distinct InstanceID CONNECT = %d, want 200", r.StatusCode)
	}

	// Ephemeral tokens with empty InstanceID fall back to TrustID sharing.
	ephTrustA1 := mintEphemeral("oidc-job", "trust-no-inst", "")
	ephTrustA2 := mintEphemeral("oidc-job", "trust-no-inst", "")
	for i := range burst {
		c, r := h.connect(fmt.Sprintf("trust1-%d.example:443", i), ephTrustA1)
		c.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("trust-fallback CONNECT %d = %d, want 200", i, r.StatusCode)
		}
	}
	dnsBeforeTrust2 := res.calls.Load()
	c, r = h.connect("trust2-bypass.example:443", ephTrustA2)
	c.Close()
	if r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second ephemeral token for same TrustID (empty InstanceID) = %d, want 429", r.StatusCode)
	}
	if got := res.calls.Load(); got != dnsBeforeTrust2 {
		t.Fatalf("trust-fallback rate-limited CONNECT triggered %d DNS lookups, want 0", got-dnsBeforeTrust2)
	}
}

// TestBlindTunnelRateLimitUnnamedAzureVaultZeroDNS proves that wildcard
// unnamed Azure Key Vault hosts (<random>.vault.azure.net) for an Azure-enabled
// token share the per-caller blind-tunnel rate limit and enforce
// Config.CheckTunnelHost before TLS termination and DNS resolution (both
// unlocked and locked), while named credentialed Key Vaults remain unaffected.
func TestBlindTunnelRateLimitUnnamedAzureVaultZeroDNS(t *testing.T) {
	t.Parallel()
	const (
		namedVault   = "named-vault.vault.azure.net"
		blockedVault = "blocked-vault.vault.azure.net"
		burst        = 3
	)
	for _, locked := range []bool{false, true} {
		name := "unlocked"
		if locked {
			name = "locked"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			res := &countingResolver{addr: netip.MustParseAddr("93.184.216.34")}
			h := newHarness(t, func(cfg *Config) {
				cfg.Resolver = res
				cfg.Dial = pipeDial
				cfg.TunnelRatePerMin = 60
				cfg.TunnelBurst = burst
				cfg.CheckTunnelHost = func(hostName, _ string) error {
					if hostName == blockedVault {
						return errors.New("vault host is not allowed")
					}
					return nil
				}
			})
			// Add an Azure credential naming named-vault.vault.azure.net and grant
			// the machine token access to it so other *.vault.azure.net hosts route
			// through s.unnamedVault.
			h.state.mu.Lock()
			h.state.creds = append(h.state.creds, store.Credential{
				ID:     "azure-main",
				Allow:  []allowlist.Rule{{Host: namedVault, Methods: []string{"*"}, Path: "/**"}},
				Inject: []store.Injection{{Host: namedVault, Scheme: store.SchemeAzureOAuth}},
				Gate:   azure.Gate,
			})
			tok := h.state.tokens[h.tokenID]
			tok.Credentials = append(tok.Credentials, "azure-main")
			h.state.tokens[h.tokenID] = tok
			h.state.mu.Unlock()
			if locked {
				h.state.setUnlocked(false)
			}
			auth := basicAuth(agentID, h.token)

			// 1. CheckTunnelHost refuses blocked unnamed vault with 403 and zero DNS.
			c, r := h.connect(blockedVault+":443", auth)
			body, _ := io.ReadAll(r.Body)
			c.Close()
			if r.StatusCode != http.StatusForbidden {
				t.Fatalf("blocked unnamed vault CONNECT = %d, want 403", r.StatusCode)
			}
			if !strings.HasPrefix(string(body), "scro:") {
				t.Fatalf("blocked unnamed vault body = %q, want scro: prefix", string(body))
			}
			if got := res.calls.Load(); got != 0 {
				t.Fatalf("blocked unnamed vault triggered %d DNS lookups, want 0", got)
			}

			// 2. Remaining burst (burst - 1) unnamed vault CONNECTs succeed.
			for i := range burst - 1 {
				c, r := h.connect(fmt.Sprintf("rnd-%d.vault.azure.net:443", i), auth)
				c.Close()
				if r.StatusCode != http.StatusOK {
					t.Fatalf("unnamed vault CONNECT %d = %d, want 200", i, r.StatusCode)
				}
			}

			// 3. Past burst, further unnamed vault CONNECTs return 429 with zero DNS.
			dnsBeforeFlood := res.calls.Load()
			for i := range 10 {
				c, r := h.connect(fmt.Sprintf("flood-%d.vault.azure.net:443", i), auth)
				body, _ := io.ReadAll(r.Body)
				c.Close()
				if r.StatusCode != http.StatusTooManyRequests {
					t.Fatalf("flood unnamed vault CONNECT %d = %d, want 429", i, r.StatusCode)
				}
				if got := strings.TrimSpace(string(body)); got != tunnelRateLimitRefusal {
					t.Fatalf("429 body = %q, want %q", got, tunnelRateLimitRefusal)
				}
				if ra, err := strconv.Atoi(r.Header.Get("Retry-After")); err != nil || ra < 1 {
					t.Fatalf("Retry-After = %q (err=%v), want positive integer", r.Header.Get("Retry-After"), err)
				}
			}
			if got := res.calls.Load(); got != dnsBeforeFlood {
				t.Fatalf("rate-limited unnamed vault CONNECTs triggered %d DNS lookups, want 0", got-dnsBeforeFlood)
			}

			// 4. Explicitly named Key Vault remains completely unaffected (200 OK).
			for i := range 5 {
				c, r := h.connect(namedVault+":443", auth)
				c.Close()
				if r.StatusCode != http.StatusOK {
					t.Fatalf("named Key Vault CONNECT %d = %d, want 200", i, r.StatusCode)
				}
			}
		})
	}
}

// TestBlindTunnelRateLimitLeavesCredentialedAndAgentHostsUnaffected verifies
// that credentialed/gated hosts and scro.agent neither spend nor stall on the
// blind-tunnel per-token rate limit, both unlocked and locked.
func TestBlindTunnelRateLimitLeavesCredentialedAndAgentHostsUnaffected(t *testing.T) {
	t.Parallel()
	for _, locked := range []bool{false, true} {
		name := "unlocked"
		if locked {
			name = "locked"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			const burst = 3
			res := &countingResolver{
				addr: netip.MustParseAddr("93.184.216.34"),
				base: fakeResolver{"api.github.com": netip.MustParseAddr("127.0.0.1")},
			}
			h := newHarness(t, func(cfg *Config) {
				cfg.Resolver = res
				cfg.TunnelRatePerMin = 60
				cfg.TunnelBurst = burst
				cfg.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
					if strings.HasPrefix(address, "127.0.0.1:") {
						var d net.Dialer
						return d.DialContext(ctx, network, address)
					}
					return pipeDial(ctx, network, address)
				}
			})
			if locked {
				h.state.setUnlocked(false)
			}
			auth := basicAuth(agentID, h.token)

			// Opening many credentialed and agent-host CONNECTs must not spend
			// the blind-tunnel budget.
			for i := range 2 * burst {
				c1, r1 := h.connect(agentHostName+":443", auth)
				c1.Close()
				if r1.StatusCode != http.StatusOK {
					t.Fatalf("pre-burst agent CONNECT %d = %d, want 200", i, r1.StatusCode)
				}
				c2, r2 := h.connect(h.ghHost, auth)
				c2.Close()
				if r2.StatusCode != http.StatusOK {
					t.Fatalf("pre-burst credentialed CONNECT %d = %d, want 200", i, r2.StatusCode)
				}
			}

			// Full blind-tunnel burst is still available.
			for i := range burst {
				c, r := h.connect(fmt.Sprintf("ok-%d.example:443", i), auth)
				c.Close()
				if r.StatusCode != http.StatusOK {
					t.Fatalf("blind-tunnel CONNECT %d = %d, want 200", i, r.StatusCode)
				}
			}
			// Next blind-tunnel CONNECT is rate limited.
			c, r := h.connect("over.example:443", auth)
			c.Close()
			if r.StatusCode != http.StatusTooManyRequests {
				t.Fatalf("blind-tunnel CONNECT past burst = %d, want 429", r.StatusCode)
			}

			// Agent host and credentialed/gated host remain completely unaffected.
			for i := range 5 {
				c1, r1 := h.connect(agentHostName+":443", auth)
				c1.Close()
				if r1.StatusCode != http.StatusOK {
					t.Fatalf("post-exhaustion agent CONNECT %d = %d, want 200", i, r1.StatusCode)
				}
				c2, r2 := h.connect(h.ghHost, auth)
				c2.Close()
				if r2.StatusCode != http.StatusOK {
					t.Fatalf("post-exhaustion credentialed CONNECT %d = %d, want 200", i, r2.StatusCode)
				}
			}

			// Verify end-to-end request over terminated credentialed host still works.
			tc, br := h.terminated(h.ghHost)
			defer tc.Close()
			got := do(t, tc, br, http.MethodGet, "https://"+h.ghHost+"/repos/o/r", nil, "")
			wantStatus := http.StatusOK
			if locked {
				wantStatus = http.StatusServiceUnavailable
			}
			if got.status != wantStatus {
				t.Fatalf("credentialed request status = %d, want %d (body=%q)", got.status, wantStatus, got.body)
			}
		})
	}
}

// TestBlindTunnelPreDialHostCheckZeroDNS enforces the ordering invariant that
// both per-token blind-tunnel rate limiting and any pre-dial host check
// (Config.CheckTunnelHost) run before dialTunnel calls Resolver.LookupNetIP,
// emitting zero DNS queries for refused hostnames while leaving dialPublic
// (MCP OAuth broker) unaffected.
func TestBlindTunnelPreDialHostCheckZeroDNS(t *testing.T) {
	t.Parallel()
	res := &countingResolver{addr: netip.MustParseAddr("93.184.216.34")}
	var hostCheckCalls atomic.Int64
	h := newHarness(t, func(cfg *Config) {
		cfg.Resolver = res
		cfg.Dial = pipeDial
		cfg.TunnelRatePerMin = 60
		cfg.TunnelBurst = 2
		cfg.CheckTunnelHost = func(name, hostport string) error {
			hostCheckCalls.Add(1)
			if name == "blocked.example" {
				return errors.New("host blocked.example is not allowed")
			}
			return nil
		}
	})
	auth := basicAuth(agentID, h.token)

	// 1. Pre-dial host check refuses blocked.example with 403 and zero DNS calls.
	c, r := h.connect("blocked.example:443", auth)
	body, _ := io.ReadAll(r.Body)
	c.Close()
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("blocked host CONNECT = %d, want 403", r.StatusCode)
	}
	if !strings.HasPrefix(string(body), "scro:") {
		t.Fatalf("blocked host body = %q, want scro: prefix", string(body))
	}
	if got := res.calls.Load(); got != 0 {
		t.Fatalf("blocked host emitted %d DNS queries, want 0", got)
	}
	if got := hostCheckCalls.Load(); got != 1 {
		t.Fatalf("CheckTunnelHost calls = %d, want 1", got)
	}

	// 2. Direct dialTunnel call also enforces CheckTunnelHost before DNS lookup.
	if _, err := h.proxy.dialTunnel(context.Background(), "blocked.example", "blocked.example:443"); !errors.Is(err, errRefused) {
		t.Fatalf("dialTunnel(blocked.example) err = %v, want errRefused", err)
	}
	if got := res.calls.Load(); got != 0 {
		t.Fatalf("direct dialTunnel(blocked.example) emitted %d DNS queries, want 0", got)
	}

	// 3. Allowed host passes CheckTunnelHost, then resolves once and connects.
	c, r = h.connect("allowed.example:443", auth)
	c.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("allowed host CONNECT = %d, want 200", r.StatusCode)
	}
	if got := res.calls.Load(); got != 1 {
		t.Fatalf("DNS lookups after allowed host = %d, want 1", got)
	}

	// 4. Now burst (2) is exhausted: rate limit runs BEFORE CheckTunnelHost and DNS.
	checksBefore := hostCheckCalls.Load()
	dnsBefore := res.calls.Load()
	c, r = h.connect("blocked.example:443", auth)
	c.Close()
	if r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("CONNECT past burst to blocked host = %d, want 429", r.StatusCode)
	}
	if got := hostCheckCalls.Load(); got != checksBefore {
		t.Fatalf("rate-limited CONNECT called CheckTunnelHost %d times, want 0", got-checksBefore)
	}
	if got := res.calls.Load(); got != dnsBefore {
		t.Fatalf("rate-limited CONNECT emitted %d DNS queries, want 0", got-dnsBefore)
	}

	// 5. dialPublic (MCP OAuth broker path) bypasses CheckTunnelHost while
	// preserving SSRF checks.
	pubConn, err := h.proxy.dialPublic(context.Background(), "tcp", "blocked.example:443")
	if err != nil {
		t.Fatalf("dialPublic(blocked.example) = %v, want nil", err)
	}
	pubConn.Close()
	if got := res.calls.Load(); got != dnsBefore+1 {
		t.Fatalf("dialPublic DNS lookups = %d, want %d", got, dnsBefore+1)
	}
}

// TestBlindTunnelRateLimitConcurrentRace hammers the blind-tunnel rate limiter
// and CONNECT handler with 1000 concurrent iterations under -race (both
// unlocked and locked), verifying exact zero-DNS refusal counts and unaffected
// credentialed and agent-host CONNECT traffic.
func TestBlindTunnelRateLimitConcurrentRace(t *testing.T) {
	t.Parallel()

	// Part 1: 1000-iteration direct concurrent hammer on tunnelRateLimiter.
	t.Run("limiter_1000", func(t *testing.T) {
		t.Parallel()
		const (
			iterations = 1000
			burst      = 37
			workers    = 16
		)
		var mu sync.Mutex
		now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
		l := newTunnelRateLimiter(func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}, 120, burst)

		var allowed, denied atomic.Int64
		var wg sync.WaitGroup
		jobs := make(chan int, iterations)
		for i := range iterations {
			jobs <- i
		}
		close(jobs)
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range jobs {
					if ok, ra := l.allow("tok-hot"); ok {
						allowed.Add(1)
					} else {
						if ra < 1 {
							t.Errorf("invalid retryAfter %d", ra)
						}
						denied.Add(1)
					}
					// Exercise concurrent distinct-token insertions alongside hot token.
					_, _ = l.allow(fmt.Sprintf("tok-bg-%d", i%64))
				}
			}()
		}
		wg.Wait()
		if allowed.Load() != burst {
			t.Fatalf("allowed = %d, want %d", allowed.Load(), burst)
		}
		if denied.Load() != iterations-burst {
			t.Fatalf("denied = %d, want %d", denied.Load(), iterations-burst)
		}
	})

	// Part 2: 1000-iteration concurrent CONNECT race test (unlocked and locked).
	for _, locked := range []bool{false, true} {
		name := "connect_unlocked_1000"
		if locked {
			name = "connect_locked_1000"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			const (
				totalBlind = 1000
				burst      = 25
				workers    = 16
				otherCalls = 40
			)
			res := &countingResolver{
				addr: netip.MustParseAddr("93.184.216.34"),
				base: fakeResolver{"api.github.com": netip.MustParseAddr("127.0.0.1")},
			}
			h := newHarness(t, func(cfg *Config) {
				cfg.TLS = false
				cfg.Resolver = res
				cfg.Dial = pipeDial
				cfg.TunnelRatePerMin = 60
				cfg.TunnelBurst = burst
			})
			if locked {
				h.state.setUnlocked(false)
			}
			auth := basicAuth(agentID, h.token)

			var (
				blindOK       atomic.Int64
				blindLimited  atomic.Int64
				agentOK       atomic.Int64
				credOK        atomic.Int64
				errCount      atomic.Int64
				firstErr      sync.Once
				capturedError error
			)
			recordErr := func(err error) {
				errCount.Add(1)
				firstErr.Do(func() { capturedError = err })
			}

			type job struct {
				kind   string
				target string
			}
			jobs := make(chan job, totalBlind+2*otherCalls)
			for i := range totalBlind {
				jobs <- job{kind: "blind", target: fmt.Sprintf("r-%d.flood.example:443", i)}
			}
			for range otherCalls {
				jobs <- job{kind: "agent", target: agentHostName + ":443"}
				jobs <- job{kind: "cred", target: h.ghHost}
			}
			close(jobs)

			var wg sync.WaitGroup
			for range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for j := range jobs {
						status, hdr, body, err := plainConnect(h.proxyAddr, j.target, auth)
						if err != nil {
							recordErr(fmt.Errorf("%s %s: %w", j.kind, j.target, err))
							continue
						}
						switch j.kind {
						case "blind":
							switch status {
							case http.StatusOK:
								blindOK.Add(1)
							case http.StatusTooManyRequests:
								if strings.TrimSpace(body) != tunnelRateLimitRefusal {
									recordErr(fmt.Errorf("unexpected 429 body %q", body))
									continue
								}
								if ra, err := strconv.Atoi(hdr.Get("Retry-After")); err != nil || ra < 1 {
									recordErr(fmt.Errorf("invalid Retry-After %q", hdr.Get("Retry-After")))
									continue
								}
								blindLimited.Add(1)
							default:
								recordErr(fmt.Errorf("blind CONNECT %s = %d (body=%q)", j.target, status, body))
							}
						case "agent":
							if status != http.StatusOK {
								recordErr(fmt.Errorf("agent CONNECT = %d (body=%q)", status, body))
								continue
							}
							agentOK.Add(1)
						case "cred":
							if status != http.StatusOK {
								recordErr(fmt.Errorf("credentialed CONNECT = %d (body=%q)", status, body))
								continue
							}
							credOK.Add(1)
						}
					}
				}()
			}
			wg.Wait()

			if errCount.Load() > 0 {
				t.Fatalf("encountered %d errors (first: %v)", errCount.Load(), capturedError)
			}
			if got := blindOK.Load(); got != burst {
				t.Fatalf("blind CONNECT 200 count = %d, want %d", got, burst)
			}
			if got := blindLimited.Load(); got != totalBlind-burst {
				t.Fatalf("blind CONNECT 429 count = %d, want %d", got, totalBlind-burst)
			}
			if got := res.countForSuffix(".flood.example"); got != burst {
				t.Fatalf("DNS lookups for blind-tunnel hosts = %d, want %d (zero on 429s)", got, burst)
			}
			if got := agentOK.Load(); got != otherCalls {
				t.Fatalf("agent host CONNECT 200 count = %d, want %d", got, otherCalls)
			}
			if got := credOK.Load(); got != otherCalls {
				t.Fatalf("credentialed host CONNECT 200 count = %d, want %d", got, otherCalls)
			}
		})
	}
}
