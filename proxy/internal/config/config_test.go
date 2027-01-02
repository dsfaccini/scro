package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/dsfaccini/scro/proxy/internal/polar"
	"github.com/dsfaccini/scro/proxy/internal/route"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/azure"
)

const (
	testSecret = "s3cr3t-0123456789abcdef0123456789abcdef"
	hashA      = "0000000000000000000000000000000000000000000000000000000000000000"
	hashB      = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

func base(extra ...string) []string {
	return append([]string{"PATH=/usr/bin", "SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com"}, extra...)
}

func TestHostedClaimSettings(t *testing.T) {
	const mode = "SCRO_PROXY_HOSTED_CLAIM=on"
	const expiry = "SCRO_PROXY_HOSTED_CLAIM_EXPIRES_AT=2027-01-01T00:00:00Z"
	const op = "SCRO_PROXY_HOSTED_CLAIM_OPERATION=create"
	const hash = "SCRO_PROXY_HOSTED_CLAIM_HASH=" + hashB
	cfg, err := Parse(base(mode, expiry, op, hash, "SCRO_PROXY_HOSTED_CLAIM_SOCKET=on"))
	if err != nil || cfg.HostedClaim == nil || cfg.HostedClaim.Hash != hashB || !cfg.HostedClaimSocket || cfg.HostedClaimSocketPath != "" {
		t.Fatalf("valid hosted claim settings failed: %v", err)
	}
	cfgPath, err := Parse(base(mode, expiry, op, hash, "SCRO_PROXY_HOSTED_CLAIM_SOCKET=on", "SCRO_PROXY_HOSTED_CLAIM_SOCKET_PATH=/run/scro-claim/claim.sock"))
	if err != nil || cfgPath.HostedClaimSocketPath != "/run/scro-claim/claim.sock" {
		t.Fatalf("valid hosted claim socket path failed: %v", err)
	}
	raw, err := json.Marshal(cfg)
	if err != nil || strings.Contains(string(raw), hashB) || strings.Contains(cfg.String(), hashB) {
		t.Fatal("config output exposed the claim hash")
	}
	for _, env := range [][]string{
		{mode},
		{"SCRO_PROXY_HOSTED_CLAIM="},
		{mode, expiry, op},
		{mode, expiry, op, "SCRO_PROXY_HOSTED_CLAIM_HASH=" + hashA},
		{mode, expiry, op, "SCRO_PROXY_HOSTED_CLAIM_HASH=" + testSecret},
		{mode, op, hash, "SCRO_PROXY_HOSTED_CLAIM_EXPIRES_AT=" + testSecret},
		{expiry, op, hash},
		{"SCRO_PROXY_HOSTED_CLAIM_SOCKET=on"},
		{mode, expiry, op, hash, "SCRO_PROXY_HOSTED_CLAIM_SOCKET_PATH=/run/scro-claim/claim.sock"},
		{mode, expiry, op, hash, "SCRO_PROXY_HOSTED_CLAIM_SOCKET=on", "SCRO_PROXY_HOSTED_CLAIM_SOCKET_PATH=claim.sock"},
		{mode, expiry, op, hash, "SCRO_PROXY_HOSTED_CLAIM_SOCKET=on", "SCRO_PROXY_HOSTED_CLAIM_SOCKET_PATH=/run/scro-claim/"},
		{mode, expiry, op, hash, "SCRO_PROXY_HOSTED_CLAIM_SOCKET=on", "SCRO_PROXY_HOSTED_CLAIM_SOCKET_PATH=/"},
		{mode, expiry, op, hash, "SCRO_PROXY_HOSTED_CLAIM_SOCKET=on", "SCRO_PROXY_HOSTED_CLAIM_SOCKET_PATH="},
	} {
		_, err := Parse(base(env...))
		if err == nil || strings.Contains(err.Error(), testSecret) || strings.Contains(err.Error(), hashB) {
			t.Fatal("invalid hosted claim settings were accepted or exposed")
		}
	}
}

func TestDefaults(t *testing.T) {
	c, err := Parse(base())
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		DataDir:     "/data",
		ProxyAddr:   ":8080",
		AdminAddr:   ":8081",
		ProxyTLS:    true,
		AdminOrigin: "https://vault.example.com",
		RPID:        "vault.example.com",
		GateTimeout: 120 * time.Second,
	}
	// D99: the fetch listener binds loopback unless a compose file overrides it.
	if c.FetchAddr != "127.0.0.1:8082" || len(c.SelfAddrs) != 0 || c.AdminTLSCert != "" || c.MaxWindow != 7*24*time.Hour || c.MaxTokenTTL != 30*24*time.Hour || !c.TokenSetCredentials || c.PasskeyOffers {
		t.Fatalf("got %s", c)
	}
	if c.DataDir != want.DataDir || c.ProxyAddr != want.ProxyAddr || c.AdminAddr != want.AdminAddr ||
		c.ProxyTLS != want.ProxyTLS || c.AdminOrigin != want.AdminOrigin || c.RPID != want.RPID ||
		c.GateTimeout != want.GateTimeout || c.GateProcess != nil {
		t.Fatalf("got %s\nwant %s", c, want)
	}
	// Each gate a preset names has its fetch settings, empty until set.
	if _, ok := c.Gates["aws"]; !ok {
		t.Fatalf("gates: %+v", c.Gates)
	}
	g, ok := c.Gates["github"]
	if len(c.Gates) != 15 || !ok || g.ID != "github" || len(g.FetchQueries) != 0 || len(g.FetchPaths) != 0 || g.FetchGetPerMinute != DefaultFetchGetPerMinute {
		t.Fatalf("gates: %+v", c.Gates)
	}
	if _, ok := c.Gates["llm"]; !ok {
		t.Fatalf("llm gate missing: %+v", c.Gates)
	}
	if ag := c.Gates["azure"]; !slices.Equal(ag.FetchPaths, azure.DefaultFetchPaths) {
		t.Fatalf("azure gate: %+v", ag)
	}
	if mg, ok := c.Gates["mcp"]; !ok || mg.FetchGetPerMinute != DefaultFetchGetPerMinute {
		t.Fatalf("mcp gate: %+v", mg)
	}
	if rg, ok := c.Gates["route"]; !ok || !slices.Equal(rg.FetchPaths, route.DefaultFetchPaths) || rg.FetchGetPerMinute != DefaultFetchGetPerMinute {
		t.Fatalf("route gate: %+v", rg)
	}
	if hg, ok := c.Gates["hetzner"]; !ok || len(hg.FetchPaths) != 1 || hg.FetchPaths[0] != "/v1/servers/*" || hg.FetchGetPerMinute != DefaultFetchGetPerMinute {
		t.Fatalf("hetzner gate: %+v", hg)
	}
	if pg, ok := c.Gates["polar"]; !ok || !slices.Equal(pg.FetchPaths, polar.DefaultFetchPaths) || pg.FetchGetPerMinute != DefaultFetchGetPerMinute {
		t.Fatalf("polar gate: %+v", pg)
	}
}

// TestDefaultFetchBudget: every gate a preset names, the gate cloudflare's
// too, starts from a fetch budget of 60 a minute (D117,
// docs/design/cloudflare.md §8.4), but the gate railway, from 20, since its
// every lookup is a POST against Railway's hourly limit
// (docs/design/railway.md §8.3); the variable sets either.
func TestDefaultFetchBudget(t *testing.T) {
	c, err := Parse(base())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Gates["cloudflare"]; !ok {
		t.Fatalf("gates: %+v", c.Gates)
	}
	for id, g := range c.Gates {
		want := DefaultFetchGetPerMinute
		if id == "railway" {
			want = 20
		}
		if g.FetchGetPerMinute != want {
			t.Errorf("gate %s: %d", id, g.FetchGetPerMinute)
		}
	}
	c, err = Parse(base("SCRO_PROXY_GATE_RAILWAY_FETCH_GET_PER_MINUTE=5"))
	if err != nil || c.Gates["railway"].FetchGetPerMinute != 5 {
		t.Fatalf("railway: %+v %v", c.Gates["railway"], err)
	}
}

// TestSlackFetchLists: the gate slack's lookups are fixed, so it takes a
// fetch budget and no fetch list.
func TestSlackFetchLists(t *testing.T) {
	for _, v := range []string{"_FETCH_PATHS=/api/auth.test", "_FETCH_PATHS=", "_FETCH_QUERIES=" + strings.Repeat("a", 64)} {
		if _, err := Parse(base("SCRO_PROXY_GATE_SLACK" + v)); err == nil || !strings.Contains(err.Error(), "its lookups are fixed") {
			t.Errorf("%s: %v", v, err)
		}
	}
	c, err := Parse(base("SCRO_PROXY_GATE_SLACK_FETCH_GET_PER_MINUTE=90"))
	if err != nil || c.Gates["slack"].FetchGetPerMinute != 90 {
		t.Fatalf("slack: %+v %v", c.Gates["slack"], err)
	}
}

// TestBodyPreviewLimits checks global and per-gate body preview cap parsing.
func TestBodyPreviewLimits(t *testing.T) {
	c, err := Parse(base(
		"SCRO_PROXY_BODY_PREVIEW_LIMIT=256KiB",
		"SCRO_PROXY_GATE_CLOUDFLARE_BODY_PREVIEW_LIMIT=524288",
		"SCRO_PROXY_GATE_LLM_BODY_PREVIEW_LIMIT=2MiB",
		"SCRO_PROXY_GATE_GITHUB_BODY_PREVIEW_LIMIT=131072B",
		"SCRO_PROXY_GATE_MCP_BODY_PREVIEW_LIMIT=4kib",
		"SCRO_PROXY_GATE_AWS_BODY_PREVIEW_LIMIT=4mib",
	))
	if err != nil {
		t.Fatalf("valid body preview limits rejected: %v", err)
	}
	if c.BodyPreviewLimit != 256<<10 {
		t.Errorf("BodyPreviewLimit = %d, want %d", c.BodyPreviewLimit, 256<<10)
	}
	for id, want := range map[string]int{
		"cloudflare": 524288,
		"llm":        2 << 20,
		"github":     131072,
		"mcp":        4 << 10,
		"aws":        4 << 20,
		"railway":    0,
	} {
		if got := c.Gates[id].BodyPreviewLimit; got != want {
			t.Errorf("gate %s BodyPreviewLimit = %d, want %d", id, got, want)
		}
	}
	if !strings.Contains(c.String(), "body_preview_limit=262144") {
		t.Errorf("String() missing body_preview_limit: %s", c.String())
	}

	// Empty is treated as unset.
	cEmpty, err := Parse(base("SCRO_PROXY_BODY_PREVIEW_LIMIT=", "SCRO_PROXY_GATE_AWS_BODY_PREVIEW_LIMIT="))
	if err != nil || cEmpty.BodyPreviewLimit != 0 || cEmpty.Gates["aws"].BodyPreviewLimit != 0 {
		t.Fatalf("empty body preview limits: %+v %v", cEmpty, err)
	}

	for _, bad := range []string{
		"0",
		"-1",
		"4095",
		"3KiB",
		"4194305",
		"5MiB",
		"64KB",
		"1MB",
		"1.5MiB",
		" 64KiB",
		"+64KiB",
		"abc",
		"99999999999999999999999",
	} {
		if _, err := Parse(base("SCRO_PROXY_BODY_PREVIEW_LIMIT=" + bad)); err == nil {
			t.Errorf("SCRO_PROXY_BODY_PREVIEW_LIMIT=%q unexpectedly accepted", bad)
		}
		if _, err := Parse(base("SCRO_PROXY_GATE_CLOUDFLARE_BODY_PREVIEW_LIMIT=" + bad)); err == nil {
			t.Errorf("SCRO_PROXY_GATE_CLOUDFLARE_BODY_PREVIEW_LIMIT=%q unexpectedly accepted", bad)
		}
	}
	if _, err := Parse(base("SCRO_PROXY_GATE_UNKNOWN_BODY_PREVIEW_LIMIT=128KiB")); err == nil || !strings.Contains(err.Error(), "no preset names the gate unknown") {
		t.Errorf("unknown gate body preview limit: %v", err)
	}
}

// ProxyPort is the port of SCRO_PROXY_PROXY_ADDR, which GET /v1/status reports.
func TestProxyPort(t *testing.T) {
	for addr, want := range map[string]int{":8080": 8080, "0.0.0.0:9000": 9000, "[::1]:8443": 8443} {
		c, err := Parse(base("SCRO_PROXY_PROXY_ADDR=" + addr))
		if err != nil || c.ProxyPort() != want {
			t.Errorf("%s: ProxyPort() = %d, %v, want %d", addr, c.ProxyPort(), err, want)
		}
	}
	if got := (Config{}).ProxyPort(); got != 0 {
		t.Errorf("no ProxyAddr: ProxyPort() = %d, want 0", got)
	}
	c, err := Parse(base("SCRO_PROXY_PROXY_ADDR=:8080", "SCRO_PROXY_PROXY_PORT=48386"))
	if err != nil || c.ProxyPort() != 48386 {
		t.Errorf("SCRO_PROXY_PROXY_PORT=48386: ProxyPort() = %d, %v, want 48386", c.ProxyPort(), err)
	}
	for _, v := range []string{"0", "65536", "port", "8080 "} {
		if _, err := Parse(base("SCRO_PROXY_PROXY_PORT=" + v)); err == nil || !strings.Contains(err.Error(), "SCRO_PROXY_PROXY_PORT") {
			t.Errorf("SCRO_PROXY_PROXY_PORT=%q: err = %v, want an error naming it", v, err)
		}
	}
}

func TestOverrides(t *testing.T) {
	c, err := Parse(base(
		"SCRO_PROXY_DATA_DIR=/var/lib/broker/",
		"SCRO_PROXY_PROXY_ADDR=0.0.0.0:9000",
		"SCRO_PROXY_VAULT_ADDR=127.0.0.1:9001",
		"SCRO_PROXY_PROXY_TLS=false",
		"SCRO_PROXY_FETCH_ADDR=10.0.0.2:9002",
		"SCRO_PROXY_VAULT_TLS_CERT=/etc/broker/cert.pem",
		"SCRO_PROXY_VAULT_TLS_KEY=/etc/broker/key.pem",
		"SCRO_PROXY_MAX_WINDOW=1h",
		"SCRO_PROXY_MAX_TOKEN_TTL=24h",
		"SCRO_PROXY_GATE_TIMEOUT=95s",
		"SCRO_PROXY_SELF_ADDRS=203.0.113.7,2001:db8::/64,198.51.100.0/24",
		"SCRO_PROXY_TOKEN_SET_CREDENTIALS=off",
	))
	if err != nil {
		t.Fatal(err)
	}
	if c.TokenSetCredentials {
		t.Fatal("SCRO_PROXY_TOKEN_SET_CREDENTIALS=off left token.set_credentials on")
	}
	if on, err := Parse(base("SCRO_PROXY_TOKEN_SET_CREDENTIALS=on")); err != nil || !on.TokenSetCredentials {
		t.Fatalf("SCRO_PROXY_TOKEN_SET_CREDENTIALS=on: %v, %v", on.TokenSetCredentials, err)
	}
	// Passkey offers are off unless set to on (docs/design/ui-merge.md §8).
	if c.PasskeyOffers {
		t.Fatal("passkey offers are on without SCRO_PROXY_PASSKEY_OFFERS=on")
	}
	for v, want := range map[string]bool{"on": true, "off": false} {
		if got, err := Parse(base("SCRO_PROXY_PASSKEY_OFFERS=" + v)); err != nil || got.PasskeyOffers != want || !strings.Contains(got.String(), fmt.Sprintf("passkey_offers=%t", want)) {
			t.Fatalf("SCRO_PROXY_PASSKEY_OFFERS=%s: %v, %v", v, got.PasskeyOffers, err)
		}
	}
	// Breach canaries are off unless set to on.
	if c.BreachCanaries {
		t.Fatal("breach canaries are on without SCRO_PROXY_BREACH_CANARIES=on")
	}
	for v, want := range map[string]bool{"": false, "off": false, "on": true} {
		if got, err := Parse(base("SCRO_PROXY_BREACH_CANARIES=" + v)); err != nil || got.BreachCanaries != want || !strings.Contains(got.String(), fmt.Sprintf("breach_canaries=%t", want)) {
			t.Fatalf("SCRO_PROXY_BREACH_CANARIES=%q: %v, %v", v, got.BreachCanaries, err)
		}
	}
	if got := fmt.Sprint(c.SelfAddrs); got != "[203.0.113.7/32 2001:db8::/64 198.51.100.0/24]" {
		t.Fatalf("SelfAddrs = %s", got)
	}
	if c.DataDir != "/var/lib/broker" || c.ProxyAddr != "0.0.0.0:9000" || c.AdminAddr != "127.0.0.1:9001" ||
		c.ProxyTLS || c.FetchAddr != "10.0.0.2:9002" || c.AdminTLSCert != "/etc/broker/cert.pem" || c.AdminTLSKey != "/etc/broker/key.pem" ||
		c.MaxWindow != time.Hour || c.MaxTokenTTL != 24*time.Hour || c.GateTimeout != 95*time.Second {
		t.Fatalf("got %s", c)
	}
}

// The proxy hosts the proxy listener's leaf names for a client without SNI:
// the vault origin's host, or SCRO_PROXY_PROXY_HOSTS in its place; none
// without TLS.
func TestProxyHosts(t *testing.T) {
	for _, tt := range []struct {
		env  []string
		want []string
	}{
		{base(), []string{"vault.example.com"}},
		{[]string{"SCRO_PROXY_VAULT_ORIGIN=https://Vault.Example.com:8443"}, []string{"vault.example.com"}},
		{base("SCRO_PROXY_PROXY_HOSTS=you-proxy.fly.dev"), []string{"you-proxy.fly.dev"}},
		{base("SCRO_PROXY_PROXY_HOSTS=you-proxy.fly.dev,vault.example.com"), []string{"you-proxy.fly.dev", "vault.example.com"}},
		{base("SCRO_PROXY_PROXY_HOSTS=scro-vm"), []string{"scro-vm"}},
		{base("SCRO_PROXY_PROXY_HOSTS=a,b,c,d,e,f,g,h"), []string{"a", "b", "c", "d", "e", "f", "g", "h"}},
		{base("SCRO_PROXY_PROXY_TLS=false"), nil},
	} {
		c, err := Parse(tt.env)
		if err != nil {
			t.Errorf("%v: %v", tt.env, err)
			continue
		}
		if !slices.Equal(c.ProxyHosts, tt.want) {
			t.Errorf("%v: ProxyHosts = %v, want %v", tt.env, c.ProxyHosts, tt.want)
		}
		if !strings.Contains(c.String(), " proxy_hosts="+strings.Join(tt.want, ",")+" ") {
			t.Errorf("%v: String() = %s", tt.env, c)
		}
	}
}

func TestAdminOrigin(t *testing.T) {
	tests := []struct {
		origin, wantOrigin, wantRPID string
	}{
		{"https://vault.example.com", "https://vault.example.com", "vault.example.com"},
		{"https://Vault.Example.com:8443/", "https://vault.example.com:8443", "vault.example.com"},
	}
	for _, tt := range tests {
		c, err := Parse([]string{"SCRO_PROXY_VAULT_ORIGIN=" + tt.origin})
		if err != nil {
			t.Errorf("%s: %v", tt.origin, err)
			continue
		}
		if c.AdminOrigin != tt.wantOrigin || c.RPID != tt.wantRPID {
			t.Errorf("%s: origin %q rp id %q", tt.origin, c.AdminOrigin, c.RPID)
		}
	}
}

func TestGateProcess(t *testing.T) {
	c, err := Parse(base(
		"SCRO_PROXY_GATE_URL=http://gate:8787/",
		"SCRO_PROXY_SEAM_SECRET="+testSecret,
		"SCRO_PROXY_AGENT_HOST=scro.agent",
		"SCRO_PROXY_GATE_GITHUB_FETCH_QUERIES="+hashA+","+hashB,
		"SCRO_PROXY_GATE_GITHUB_FETCH_PATHS=/repos/*/*,/repos/*/*/pulls/*",
		"SCRO_PROXY_GATE_GITHUB_FETCH_GET_PER_MINUTE=120",
		"SCRO_PROXY_GATE_CLOUDFLARE_FETCH_PATHS=/client/v4/zones/*,/client/v4/zones/*/dns_records/*",
	))
	if err != nil {
		t.Fatal(err)
	}
	p := c.GateProcess
	if p == nil || p.URL.String() != "http://gate:8787" || p.SeamSecret.Reveal() != testSecret || p.AgentHost != "scro.agent:443" {
		t.Fatalf("gate process: %+v", p)
	}
	g := c.Gates["github"]
	if len(c.Gates) != 15 || g.ID != "github" || len(g.FetchQueries) != 2 || len(g.FetchPaths) != 2 || g.FetchPaths[1] != "/repos/*/*/pulls/*" || g.FetchGetPerMinute != 120 {
		t.Fatalf("github: %+v", g)
	}
	if cf := c.Gates["cloudflare"]; len(cf.FetchPaths) != 2 || cf.FetchPaths[1] != "/client/v4/zones/*/dns_records/*" {
		t.Fatalf("cloudflare: %+v", cf)
	}
	if !g.AllowsFetchQuery(hashA) || !g.AllowsFetchQuery(hashB) || g.AllowsFetchQuery(strings.ToUpper(hashB)) {
		t.Fatal("fetch query set wrong")
	}
	if (Gate{}).AllowsFetchQuery(hashA) {
		t.Fatal("empty fetch query set must reject every query")
	}
}

// The agent host is optional; https and a private http host both work.
func TestGateProcessMinimal(t *testing.T) {
	for _, u := range []string{"https://gate.example.com/hook", "http://127.0.0.1:8787", "http://10.0.0.5:8787", "http://gate.railway.internal:3000", "http://you-gate.internal:3000"} {
		c, err := Parse(base("SCRO_PROXY_GATE_URL="+u, "SCRO_PROXY_SEAM_SECRET="+testSecret))
		if err != nil {
			t.Errorf("%s: %v", u, err)
			continue
		}
		if c.GateProcess == nil || c.GateProcess.URL.String() != u || c.GateProcess.AgentHost != "" {
			t.Errorf("%s: gate process %+v", u, c.GateProcess)
		}
	}
}

// The AWS gate's fetch lists: the operations, the service-scoped paths and the
// S3 subresources of gate/docs/design/aws-gate.md §8.
func TestAWSGateFetch(t *testing.T) {
	c, err := Parse(base(
		"SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS=iam:GetRole,iam:GetPolicyVersion,iam:ListRolePolicies,sts:GetCallerIdentity,secretsmanager:GetResourcePolicy",
		"SCRO_PROXY_GATE_AWS_FETCH_PATHS=bedrock:/logging/modelinvocations",
		"SCRO_PROXY_GATE_AWS_FETCH_SUBRESOURCES=policy,acl,publicAccessBlock,ownershipControls",
		"SCRO_PROXY_GATE_AWS_FETCH_GET_PER_MINUTE=30",
	))
	if err != nil {
		t.Fatal(err)
	}
	g := c.Gates["aws"]
	if len(g.FetchOperations) != 5 || !g.AllowsFetchOperation("iam:GetRole") || !g.AllowsFetchOperation("secretsmanager:GetResourcePolicy") ||
		g.AllowsFetchOperation("iam:getrole") || g.AllowsFetchOperation("GetRole") || len(g.FetchQueries) != 0 {
		t.Fatalf("aws operations: %+v", g)
	}
	if len(g.FetchPaths) != 1 || g.FetchPaths[0] != "bedrock:/logging/modelinvocations" ||
		strings.Join(g.FetchSubresources, ",") != "policy,acl,publicAccessBlock,ownershipControls" || g.FetchGetPerMinute != 30 {
		t.Fatalf("aws paths and subresources: %+v", g)
	}
	if gh := c.Gates["github"]; len(gh.FetchOperations) != 0 || len(gh.FetchSubresources) != 0 {
		t.Fatalf("github: %+v", gh)
	}
	if !strings.Contains(c.String(), "gate[aws]={fetch_queries=0 fetch_paths=1 fetch_operations=5 fetch_subresources=4 fetch_get_per_minute=30}") {
		t.Fatalf("config string %s", c)
	}
}

// The per-gate fetch settings are read without a gate process too: they
// describe the gate, and a fetch needs the seam secret anyway.
func TestGateFetchWithoutGateProcess(t *testing.T) {
	c, err := Parse(base("SCRO_PROXY_GATE_GITHUB_FETCH_PATHS=/repos/*/*"))
	if err != nil {
		t.Fatal(err)
	}
	if c.GateProcess != nil || len(c.Gates["github"].FetchPaths) != 1 {
		t.Fatalf("got %s", c)
	}
}

// The per-gate settings that one gate process replaced stop Parse with the
// variable to set instead (C4).
func TestRetiredGateSettings(t *testing.T) {
	for _, tt := range []struct{ key, want string }{
		{"SCRO_PROXY_GATE_GITHUB_URL", "SCRO_PROXY_GATE_URL"},
		{"SCRO_PROXY_GATE_GITHUB_SECRET", "SCRO_PROXY_SEAM_SECRET"},
		{"SCRO_PROXY_GATE_GITHUB_AGENT_HOST", "SCRO_PROXY_AGENT_HOST"},
		{"SCRO_PROXY_GATE_GITHUB_DASHBOARD_URL", "no replacement"},
		{"SCRO_PROXY_GATE_OTHER_URL", "SCRO_PROXY_GATE_URL"},
	} {
		_, err := Parse(base(
			"SCRO_PROXY_GATE_URL=http://gate:8787",
			"SCRO_PROXY_SEAM_SECRET="+testSecret,
			tt.key+"="+testSecret,
		))
		if err == nil || !strings.Contains(err.Error(), tt.key+": no longer read") || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error %v does not name %s", tt.key, err, tt.want)
		}
		if err != nil && strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("%s: error leaks the value: %q", tt.key, err)
		}
	}
}

func TestInvalid(t *testing.T) {
	auth := func(extra ...string) []string {
		return base(append([]string{
			"SCRO_PROXY_GATE_URL=http://gate:8787",
			"SCRO_PROXY_SEAM_SECRET=" + testSecret,
		}, extra...)...)
	}
	tests := []struct {
		name   string
		env    []string
		errHas string
	}{
		{"origin missing", []string{}, "SCRO_PROXY_VAULT_ORIGIN"},
		{"origin http remote", []string{"SCRO_PROXY_VAULT_ORIGIN=http://vault.example.com"}, "SCRO_PROXY_VAULT_ORIGIN"},
		{"origin with path", []string{"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com/admin"}, "SCRO_PROXY_VAULT_ORIGIN"},
		{"origin with user", []string{"SCRO_PROXY_VAULT_ORIGIN=https://u:p@vault.example.com"}, "SCRO_PROXY_VAULT_ORIGIN"},
		{"origin with query", []string{"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com?x"}, "SCRO_PROXY_VAULT_ORIGIN"},
		{"origin no scheme", []string{"SCRO_PROXY_VAULT_ORIGIN=vault.example.com"}, "SCRO_PROXY_VAULT_ORIGIN"},
		{"origin ftp", []string{"SCRO_PROXY_VAULT_ORIGIN=ftp://vault.example.com"}, "SCRO_PROXY_VAULT_ORIGIN"},
		{"origin http localhost", []string{"SCRO_PROXY_VAULT_ORIGIN=http://localhost:8081"}, "SCRO_PROXY_VAULT_ORIGIN"},
		{"origin https localhost", []string{"SCRO_PROXY_VAULT_ORIGIN=https://localhost:8081"}, "SCRO_PROXY_VAULT_ORIGIN"},
		{"origin sub localhost", []string{"SCRO_PROXY_VAULT_ORIGIN=https://broker.localhost"}, "SCRO_PROXY_VAULT_ORIGIN"},
		{"origin ip", []string{"SCRO_PROXY_VAULT_ORIGIN=https://203.0.113.5"}, "SCRO_PROXY_VAULT_ORIGIN"},
		{"origin ipv6", []string{"SCRO_PROXY_VAULT_ORIGIN=https://[2001:db8::1]"}, "SCRO_PROXY_VAULT_ORIGIN"},
		{"origin single label", []string{"SCRO_PROXY_VAULT_ORIGIN=https://broker"}, "SCRO_PROXY_VAULT_ORIGIN"},
		{"rp id is not configurable", base("SCRO_PROXY_RP_ID=example.com"), "SCRO_PROXY_RP_ID"},
		{"admin tls cert without key", base("SCRO_PROXY_VAULT_TLS_CERT=/c.pem"), "SCRO_PROXY_VAULT_TLS_CERT"},
		{"empty fence path", base("SCRO_PROXY_FENCE_PATH="), "SCRO_PROXY_FENCE_PATH: must be an absolute path"},
		{"empty admission key path", base("SCRO_PROXY_ADMISSION_KEY_FILE="), "SCRO_PROXY_ADMISSION_KEY_FILE: must be an absolute path"},
		{"admin tls key without cert", base("SCRO_PROXY_VAULT_TLS_KEY=/k.pem"), "SCRO_PROXY_VAULT_TLS_CERT"},
		{"fetch addr no port", base("SCRO_PROXY_FETCH_ADDR=0.0.0.0"), "SCRO_PROXY_FETCH_ADDR"},
		{"self addrs name", base("SCRO_PROXY_SELF_ADDRS=vault.example.com"), "SCRO_PROXY_SELF_ADDRS"},
		{"self addrs space", base("SCRO_PROXY_SELF_ADDRS=203.0.113.7, 203.0.113.8"), "SCRO_PROXY_SELF_ADDRS"},
		{"self addrs empty item", base("SCRO_PROXY_SELF_ADDRS=203.0.113.7,"), "SCRO_PROXY_SELF_ADDRS"},
		{"self addrs host bits", base("SCRO_PROXY_SELF_ADDRS=203.0.113.7/24"), "SCRO_PROXY_SELF_ADDRS"},
		{"self addrs mapped", base("SCRO_PROXY_SELF_ADDRS=::ffff:203.0.113.7"), "SCRO_PROXY_SELF_ADDRS"},
		{"self addrs zone", base("SCRO_PROXY_SELF_ADDRS=fe80::1%eth0"), "SCRO_PROXY_SELF_ADDRS"},
		{"max window zero", base("SCRO_PROXY_MAX_WINDOW=0s"), "SCRO_PROXY_MAX_WINDOW"},
		{"max token ttl bare", base("SCRO_PROXY_MAX_TOKEN_TTL=7"), "SCRO_PROXY_MAX_TOKEN_TTL"},
		{"gate url http public", base("SCRO_PROXY_GATE_URL=http://scro.example.com", "SCRO_PROXY_SEAM_SECRET="+testSecret), "SCRO_PROXY_GATE_URL"},
		{"gate url http public ip", base("SCRO_PROXY_GATE_URL=http://203.0.113.9", "SCRO_PROXY_SEAM_SECRET="+testSecret), "SCRO_PROXY_GATE_URL"},
		{"gate url http internal as a label", base("SCRO_PROXY_GATE_URL=http://gate.internal.example.com", "SCRO_PROXY_SEAM_SECRET="+testSecret), "SCRO_PROXY_GATE_URL"},
		{"fetch path relative", auth("SCRO_PROXY_GATE_GITHUB_FETCH_PATHS=repos/*"), "SCRO_PROXY_GATE_GITHUB_FETCH_PATHS"},
		{"fetch path inner globstar", auth("SCRO_PROXY_GATE_GITHUB_FETCH_PATHS=/**/x"), "SCRO_PROXY_GATE_GITHUB_FETCH_PATHS"},
		{"data dir relative", base("SCRO_PROXY_DATA_DIR=data"), "SCRO_PROXY_DATA_DIR"},
		{"data dir empty", base("SCRO_PROXY_DATA_DIR="), "SCRO_PROXY_DATA_DIR"},
		{"proxy addr no port", base("SCRO_PROXY_PROXY_ADDR=0.0.0.0"), "SCRO_PROXY_PROXY_ADDR"},
		{"proxy addr port zero", base("SCRO_PROXY_PROXY_ADDR=:0"), "SCRO_PROXY_PROXY_ADDR"},
		{"admin addr bad port", base("SCRO_PROXY_VAULT_ADDR=:http"), "SCRO_PROXY_VAULT_ADDR"},
		{"admin plaintext other value", base("SCRO_PROXY_VAULT_PLAINTEXT=true"), "SCRO_PROXY_VAULT_PLAINTEXT"},
		{"admin plaintext partial", base("SCRO_PROXY_VAULT_PLAINTEXT=private"), "SCRO_PROXY_VAULT_PLAINTEXT"},
		{"proxy tls", base("SCRO_PROXY_PROXY_TLS=maybe"), "SCRO_PROXY_PROXY_TLS"},
		{"proxy tls empty", base("SCRO_PROXY_PROXY_TLS="), "SCRO_PROXY_PROXY_TLS"},
		{"proxy hosts ip", base("SCRO_PROXY_PROXY_HOSTS=203.0.113.7"), "SCRO_PROXY_PROXY_HOSTS: item 0 is an IP address"},
		{"proxy hosts ipv6", base("SCRO_PROXY_PROXY_HOSTS=you-proxy.fly.dev,2001:db8::1"), "SCRO_PROXY_PROXY_HOSTS: item 1 is an IP address"},
		{"proxy hosts port", base("SCRO_PROXY_PROXY_HOSTS=you-proxy.fly.dev:8080"), "SCRO_PROXY_PROXY_HOSTS: item 0 must be a host name"},
		{"proxy hosts wildcard", base("SCRO_PROXY_PROXY_HOSTS=*.fly.dev"), "SCRO_PROXY_PROXY_HOSTS: item 0"},
		{"proxy hosts upper case", base("SCRO_PROXY_PROXY_HOSTS=You-Proxy.fly.dev"), "SCRO_PROXY_PROXY_HOSTS: item 0"},
		{"proxy hosts space", base("SCRO_PROXY_PROXY_HOSTS=a.example, b.example"), "SCRO_PROXY_PROXY_HOSTS: item 1"},
		{"proxy hosts empty item", base("SCRO_PROXY_PROXY_HOSTS=a.example,"), "SCRO_PROXY_PROXY_HOSTS: item 1"},
		{"proxy hosts duplicate", base("SCRO_PROXY_PROXY_HOSTS=a.example,b.example,a.example"), "SCRO_PROXY_PROXY_HOSTS: item 2 repeats"},
		{"proxy hosts trailing dot", base("SCRO_PROXY_PROXY_HOSTS=you-proxy.fly.dev."), "SCRO_PROXY_PROXY_HOSTS: item 0"},
		{"proxy hosts scheme", base("SCRO_PROXY_PROXY_HOSTS=https://you-proxy.fly.dev"), "SCRO_PROXY_PROXY_HOSTS: item 0"},
		{"proxy hosts dash label", base("SCRO_PROXY_PROXY_HOSTS=-proxy.fly.dev"), "SCRO_PROXY_PROXY_HOSTS: item 0"},
		{"proxy hosts long label", base("SCRO_PROXY_PROXY_HOSTS=" + strings.Repeat("a", 64) + ".dev"), "SCRO_PROXY_PROXY_HOSTS: item 0"},
		{"proxy hosts long name", base("SCRO_PROXY_PROXY_HOSTS=" + strings.Repeat("a.", 127) + "a"), "SCRO_PROXY_PROXY_HOSTS: item 0"},
		{"proxy hosts nine", base("SCRO_PROXY_PROXY_HOSTS=a,b,c,d,e,f,g,h,i"), "SCRO_PROXY_PROXY_HOSTS: must be at most 8"},
		{"proxy hosts empty", base("SCRO_PROXY_PROXY_HOSTS="), "SCRO_PROXY_PROXY_HOSTS: must be 1 to 8"},
		{"proxy hosts without tls", base("SCRO_PROXY_PROXY_TLS=false", "SCRO_PROXY_PROXY_HOSTS=you-proxy.fly.dev"), "SCRO_PROXY_PROXY_HOSTS: set only while the proxy listener serves TLS"},
		{"token set credentials true", base("SCRO_PROXY_TOKEN_SET_CREDENTIALS=true"), "SCRO_PROXY_TOKEN_SET_CREDENTIALS"},
		{"token set credentials upper", base("SCRO_PROXY_TOKEN_SET_CREDENTIALS=OFF"), "SCRO_PROXY_TOKEN_SET_CREDENTIALS"},
		{"token set credentials empty", base("SCRO_PROXY_TOKEN_SET_CREDENTIALS="), "SCRO_PROXY_TOKEN_SET_CREDENTIALS"},
		{"passkey offers true", base("SCRO_PROXY_PASSKEY_OFFERS=true"), "SCRO_PROXY_PASSKEY_OFFERS"},
		{"passkey offers upper", base("SCRO_PROXY_PASSKEY_OFFERS=ON"), "SCRO_PROXY_PASSKEY_OFFERS"},
		{"passkey offers empty", base("SCRO_PROXY_PASSKEY_OFFERS="), "SCRO_PROXY_PASSKEY_OFFERS"},
		{"breach canaries true", base("SCRO_PROXY_BREACH_CANARIES=true"), "SCRO_PROXY_BREACH_CANARIES"},
		{"breach canaries upper", base("SCRO_PROXY_BREACH_CANARIES=ON"), "SCRO_PROXY_BREACH_CANARIES"},
		{"breach canaries maybe", base("SCRO_PROXY_BREACH_CANARIES=maybe"), "SCRO_PROXY_BREACH_CANARIES"},
		{"timeout bare number", base("SCRO_PROXY_GATE_TIMEOUT=120"), "SCRO_PROXY_GATE_TIMEOUT"},
		{"timeout zero", base("SCRO_PROXY_GATE_TIMEOUT=0s"), "SCRO_PROXY_GATE_TIMEOUT"},
		{"timeout negative", base("SCRO_PROXY_GATE_TIMEOUT=-1s"), "SCRO_PROXY_GATE_TIMEOUT"},
		{"unknown variable", base("SCRO_PROXY_PROXY_TSL=false"), "SCRO_PROXY_PROXY_TSL"},
		// C147: an old name fails closed and names its new one, under any CRAM_ prefix.
		{"old proxy name", base("CRAM_PROXY_SELF_ADDRS=203.0.113.7"), "CRAM_PROXY_SELF_ADDRS: an old name, refused since cram became scro; set SCRO_PROXY_SELF_ADDRS instead"},
		{"old gate name", base("CRAM_GATE_SEAM_SECRET=" + testSecret), "set SCRO_GATE_SEAM_SECRET instead"},
		{"duplicate variable", base("SCRO_PROXY_PROXY_TLS=true", "SCRO_PROXY_PROXY_TLS=false"), "more than once"},
		{"gate unknown suffix", base("SCRO_PROXY_GATE_GITHUB_TOKEN=x"), "SCRO_PROXY_GATE_GITHUB_TOKEN"},
		{"gate no id", base("SCRO_PROXY_GATE__FETCH_PATHS=/x"), "gate id"},
		{"gate lowercase id", base("SCRO_PROXY_GATE_github_FETCH_PATHS=/x"), "gate id"},
		{"gate underscore id", base("SCRO_PROXY_GATE_GIT_HUB_FETCH_PATHS=/x"), "gate id"},
		// D32: a gate no preset names stops serve.
		{"gate no preset names", base("SCRO_PROXY_GATE_OTHER_FETCH_PATHS=/x"), "no preset names the gate other"},
		{"gate no preset names budget", base("SCRO_PROXY_GATE_NONE_FETCH_GET_PER_MINUTE=5"), "SCRO_PROXY_GATE_NONE_FETCH_GET_PER_MINUTE"},
		{"seam secret without gate url", base("SCRO_PROXY_SEAM_SECRET=" + testSecret), "SCRO_PROXY_SEAM_SECRET: set only with SCRO_PROXY_GATE_URL"},
		{"agent host without gate url", base("SCRO_PROXY_AGENT_HOST=scro.agent"), "SCRO_PROXY_AGENT_HOST: set only with SCRO_PROXY_GATE_URL"},
		{"gate url without seam secret", base("SCRO_PROXY_GATE_URL=http://scro"), "SCRO_PROXY_SEAM_SECRET"},
		{"gate url empty", base("SCRO_PROXY_GATE_URL=", "SCRO_PROXY_SEAM_SECRET="+testSecret), "SCRO_PROXY_GATE_URL"},
		{"seam secret short", base("SCRO_PROXY_GATE_URL=http://scro", "SCRO_PROXY_SEAM_SECRET=short"), "at least 32"},
		{"seam secret whitespace", base("SCRO_PROXY_GATE_URL=http://scro", "SCRO_PROXY_SEAM_SECRET= "+testSecret), "whitespace"},
		{"gate url relative", base("SCRO_PROXY_GATE_URL=/v1", "SCRO_PROXY_SEAM_SECRET="+testSecret), "SCRO_PROXY_GATE_URL"},
		{"gate url scheme", base("SCRO_PROXY_GATE_URL=ftp://scro", "SCRO_PROXY_SEAM_SECRET="+testSecret), "SCRO_PROXY_GATE_URL"},
		{"gate url userinfo", base("SCRO_PROXY_GATE_URL=http://u:p@scro", "SCRO_PROXY_SEAM_SECRET="+testSecret), "SCRO_PROXY_GATE_URL"},
		{"gate url query", base("SCRO_PROXY_GATE_URL=http://scro?x=1", "SCRO_PROXY_SEAM_SECRET="+testSecret), "SCRO_PROXY_GATE_URL"},
		{"gate url fragment", base("SCRO_PROXY_GATE_URL=http://scro#x", "SCRO_PROXY_SEAM_SECRET="+testSecret), "SCRO_PROXY_GATE_URL"},
		{"agent host uppercase", auth("SCRO_PROXY_AGENT_HOST=Scro.agent"), "SCRO_PROXY_AGENT_HOST"},
		{"agent host url", auth("SCRO_PROXY_AGENT_HOST=https://scro.agent"), "SCRO_PROXY_AGENT_HOST"},
		{"fetch queries uppercase", auth("SCRO_PROXY_GATE_GITHUB_FETCH_QUERIES=" + strings.ToUpper(hashB)), "FETCH_QUERIES"},
		{"fetch queries short", auth("SCRO_PROXY_GATE_GITHUB_FETCH_QUERIES=" + hashB[:63]), "FETCH_QUERIES"},
		{"fetch queries long", auth("SCRO_PROXY_GATE_GITHUB_FETCH_QUERIES=" + hashB + "0"), "FETCH_QUERIES"},
		{"fetch queries not hex", auth("SCRO_PROXY_GATE_GITHUB_FETCH_QUERIES=" + strings.Repeat("g", 64)), "FETCH_QUERIES"},
		{"fetch queries trailing comma", auth("SCRO_PROXY_GATE_GITHUB_FETCH_QUERIES=" + hashA + ","), "FETCH_QUERIES"},
		{"fetch queries space", auth("SCRO_PROXY_GATE_GITHUB_FETCH_QUERIES=" + hashA + ", " + hashB), "FETCH_QUERIES"},
		{"fetch get budget zero", auth("SCRO_PROXY_GATE_GITHUB_FETCH_GET_PER_MINUTE=0"), "FETCH_GET_PER_MINUTE"},
		{"fetch get budget negative", auth("SCRO_PROXY_GATE_GITHUB_FETCH_GET_PER_MINUTE=-5"), "FETCH_GET_PER_MINUTE"},
		{"fetch get budget fraction", auth("SCRO_PROXY_GATE_GITHUB_FETCH_GET_PER_MINUTE=1.5"), "FETCH_GET_PER_MINUTE"},
		{"fetch get budget word", auth("SCRO_PROXY_GATE_GITHUB_FETCH_GET_PER_MINUTE=sixty"), "FETCH_GET_PER_MINUTE"},
		{"fetch get budget empty", auth("SCRO_PROXY_GATE_GITHUB_FETCH_GET_PER_MINUTE="), "FETCH_GET_PER_MINUTE"},
		{"fetch queries sha1", auth("SCRO_PROXY_GATE_GITHUB_FETCH_QUERIES=da39a3ee5e6b4b0d3255bfef95601890afd80709"), "FETCH_QUERIES"},
		// The floor of docs/design/aws-proxy.md §9 stops serve.
		{"aws operation not a read", auth("SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS=iam:GetRole,iam:CreateAccessKey"), "SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS: item 1: an operation fetch is a Get, List or Describe read"},
		{"aws operation data read", auth("SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS=secretsmanager:GetSecretValue"), "never-fetch"},
		{"aws operation command output", auth("SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS=ssm:GetCommandInvocation"), "never-fetch"},
		{"aws operation mint", auth("SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS=sts:GetSessionToken"), "never-fetch"},
		{"aws operation never-fetch in another case", auth("SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS=ssm:GetPARAMETER"), "never-fetch"},
		{"aws operation ssm mint", auth("SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS=ssm:GetAccessToken"), "never-fetch"},
		{"aws operation fresh secret", auth("SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS=secretsmanager:GetRandomPassword"), "never-fetch"},
		{"aws operation off the table", auth("SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS=lambda:GetFunction"), "SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS"},
		{"aws operation on rest-json", auth("SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS=bedrock:GetModelInvocationLoggingConfiguration"), "SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS"},
		{"aws operation without service model", auth("SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS=GetRole"), "SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS"},
		{"aws operation empty item", auth("SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS=iam:GetRole,"), "SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS"},
		{"aws subresource returns object data", auth("SCRO_PROXY_GATE_AWS_FETCH_SUBRESOURCES=policy,torrent"), "SCRO_PROXY_GATE_AWS_FETCH_SUBRESOURCES: item 1"},
		{"aws subresource with a value", auth("SCRO_PROXY_GATE_AWS_FETCH_SUBRESOURCES=policy="), "SCRO_PROXY_GATE_AWS_FETCH_SUBRESOURCES"},
		{"aws path without service model", auth("SCRO_PROXY_GATE_AWS_FETCH_PATHS=/logging/modelinvocations"), "SCRO_PROXY_GATE_AWS_FETCH_PATHS: item 0 must be {service model}:{glob}"},
		{"aws path off the table", auth("SCRO_PROXY_GATE_AWS_FETCH_PATHS=lambda:/2015-03-31/functions"), "SCRO_PROXY_GATE_AWS_FETCH_PATHS"},
		{"aws path on s3", auth("SCRO_PROXY_GATE_AWS_FETCH_PATHS=s3:/**"), "SCRO_PROXY_GATE_AWS_FETCH_PATHS"},
		{"aws path on iam", auth("SCRO_PROXY_GATE_AWS_FETCH_PATHS=iam:/"), "SCRO_PROXY_GATE_AWS_FETCH_PATHS"},
		{"aws path bad glob", auth("SCRO_PROXY_GATE_AWS_FETCH_PATHS=bedrock:/**/x"), "SCRO_PROXY_GATE_AWS_FETCH_PATHS"},
		{"aws fetch queries", auth("SCRO_PROXY_GATE_AWS_FETCH_QUERIES=" + hashA), "SCRO_PROXY_GATE_AWS_FETCH_QUERIES: the gate aws takes no fetch queries"},
		{"aws fetch queries empty", auth("SCRO_PROXY_GATE_AWS_FETCH_QUERIES="), "SCRO_PROXY_GATE_AWS_FETCH_QUERIES"},
		{"operations for github", auth("SCRO_PROXY_GATE_GITHUB_FETCH_OPERATIONS=iam:GetRole"), "SCRO_PROXY_GATE_GITHUB_FETCH_OPERATIONS: only the gate aws takes it"},
		{"subresources for github", auth("SCRO_PROXY_GATE_GITHUB_FETCH_SUBRESOURCES=policy"), "SCRO_PROXY_GATE_GITHUB_FETCH_SUBRESOURCES: only the gate aws takes it"},
		{"github path with service model", auth("SCRO_PROXY_GATE_GITHUB_FETCH_PATHS=bedrock:/logging/modelinvocations"), "SCRO_PROXY_GATE_GITHUB_FETCH_PATHS"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(tt.env)
			if err == nil {
				t.Fatal("Parse succeeded")
			}
			if !strings.Contains(err.Error(), tt.errHas) {
				t.Fatalf("error %q does not mention %q", err, tt.errHas)
			}
			if strings.Contains(err.Error(), "s3cr3t") {
				t.Fatalf("error leaks the secret: %q", err)
			}
		})
	}
}

func TestErrorsNeverEchoValues(t *testing.T) {
	// A secret pasted into the wrong variable must not reach the error.
	for _, k := range []string{
		"SCRO_PROXY_DATA_DIR", "SCRO_PROXY_PROXY_ADDR", "SCRO_PROXY_VAULT_ADDR", "SCRO_PROXY_PROXY_TLS",
		"SCRO_PROXY_VAULT_ORIGIN", "SCRO_PROXY_UI_ORIGIN", "SCRO_PROXY_VAULT_TRUSTED_PROXY", "SCRO_PROXY_RP_ID", "SCRO_PROXY_GATE_TIMEOUT", "SCRO_PROXY_UNKNOWN",
		"SCRO_PROXY_GATE_URL", "SCRO_PROXY_SEAM_SECRET", "SCRO_PROXY_AGENT_HOST",
		"SCRO_PROXY_GATE_X_URL", "SCRO_PROXY_GATE_X_SECRET", "SCRO_PROXY_GATE_X_AGENT_HOST", "SCRO_PROXY_GATE_X_DASHBOARD_URL",
		"SCRO_PROXY_GATE_X_FETCH_QUERIES", "SCRO_PROXY_GATE_GITHUB_FETCH_QUERIES", "SCRO_PROXY_GATE_GITHUB_FETCH_PATHS",
		"SCRO_PROXY_GATE_X_FETCH_GET_PER_MINUTE", "SCRO_PROXY_GATE_GITHUB_FETCH_GET_PER_MINUTE", "SCRO_PROXY_GATE_X_TOKEN",
		"SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS", "SCRO_PROXY_GATE_AWS_FETCH_SUBRESOURCES", "SCRO_PROXY_GATE_AWS_FETCH_PATHS",
		"SCRO_PROXY_GATE_AWS_FETCH_QUERIES", "SCRO_PROXY_GATE_GITHUB_FETCH_OPERATIONS", "CRAM_PROXY_SEAM_SECRET",
	} {
		_, err := Parse(base(k + "=" + testSecret))
		if err == nil {
			t.Errorf("%s: Parse succeeded", k)
			continue
		}
		if strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("%s: error leaks the value: %q", k, err)
		}
	}
	// A single label in lower case is a proxy host, so the secret goes in with a port.
	if _, err := Parse(base("SCRO_PROXY_PROXY_HOSTS=" + testSecret + ":8080")); err == nil || strings.Contains(err.Error(), "s3cr3t") {
		t.Errorf("SCRO_PROXY_PROXY_HOSTS: %v", err)
	}
	_, err := Parse(base("SCRO_PROXY_GATE_URL=http://x", "SCRO_PROXY_SEAM_SECRET=s3cr3t-short"))
	if err == nil || strings.Contains(err.Error(), "s3cr3t") {
		t.Errorf("short secret error: %v", err)
	}
}

func TestSecretNeverPrinted(t *testing.T) {
	c, err := Parse(base(
		"SCRO_PROXY_GATE_URL=http://gate:8787",
		"SCRO_PROXY_SEAM_SECRET="+testSecret,
	))
	if err != nil {
		t.Fatal(err)
	}
	a := c.GateProcess
	var outputs []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		outputs = append(outputs, fmt.Sprintf(verb, c), fmt.Sprintf(verb, &c), fmt.Sprintf(verb, a), fmt.Sprintf(verb, *a), fmt.Sprintf(verb, a.SeamSecret))
	}
	outputs = append(outputs, c.String(), fmt.Sprint(c.GateProcess))
	j, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	outputs = append(outputs, string(j))
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	logger.Info("config", "secret", a.SeamSecret, "gate_process", a)
	slog.New(slog.NewTextHandler(&buf, nil)).Info("config", "secret", a.SeamSecret, "gate_process", a)
	outputs = append(outputs, buf.String())
	hexSecret := fmt.Sprintf("%x", testSecret)
	for _, out := range outputs {
		if strings.Contains(out, "s3cr3t") || strings.Contains(strings.ToLower(out), hexSecret) {
			t.Fatalf("secret printed: %s", out)
		}
	}
	if !strings.Contains(c.String(), "[redacted]") {
		t.Fatalf("String does not show the redaction marker: %s", c)
	}
}

func TestCheckAdminTransport(t *testing.T) {
	for _, tt := range []struct {
		name string
		env  []string
		ok   bool
	}{
		{"default all interfaces", nil, false},
		{"wildcard ipv4", []string{"SCRO_PROXY_VAULT_ADDR=0.0.0.0:8081"}, false},
		{"wildcard ipv6", []string{"SCRO_PROXY_VAULT_ADDR=[::]:8081"}, false},
		{"private address", []string{"SCRO_PROXY_VAULT_ADDR=10.0.0.2:8081"}, false},
		{"localhost name", []string{"SCRO_PROXY_VAULT_ADDR=localhost:8081"}, false},
		{"loopback ipv4", []string{"SCRO_PROXY_VAULT_ADDR=127.0.0.1:8081"}, true},
		{"loopback ipv6", []string{"SCRO_PROXY_VAULT_ADDR=[::1]:8081"}, true},
		{"private network opt-in", []string{"SCRO_PROXY_VAULT_PLAINTEXT=private-network"}, true},
		{"admin tls", []string{"SCRO_PROXY_VAULT_TLS_CERT=/c.pem", "SCRO_PROXY_VAULT_TLS_KEY=/k.pem"}, true},
		{"direct TLS private approvals", []string{"SCRO_PROXY_VAULT_TLS_CERT=/c.pem", "SCRO_PROXY_VAULT_TLS_KEY=/k.pem", "SCRO_PROXY_VAULT_PRIVATE_APPROVAL_CIDR=100.64.0.0/24"}, true},
		{"private approvals over plaintext", []string{"SCRO_PROXY_VAULT_PLAINTEXT=private-network", "SCRO_PROXY_VAULT_PRIVATE_APPROVAL_CIDR=100.64.0.0/24"}, false},
		{"private approvals with trusted proxy", []string{"SCRO_PROXY_VAULT_TLS_CERT=/c.pem", "SCRO_PROXY_VAULT_TLS_KEY=/k.pem", "SCRO_PROXY_VAULT_TRUSTED_PROXY=10.0.0.1", "SCRO_PROXY_VAULT_PRIVATE_APPROVAL_CIDR=100.64.0.0/24"}, false},
	} {
		c, err := Parse(base(tt.env...))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if err := c.CheckAdminTransport(); (err == nil) != tt.ok {
			t.Errorf("%s: CheckAdminTransport() = %v, want ok %v", tt.name, err, tt.ok)
		}
	}
}

func TestPrivateApprovalCIDR(t *testing.T) {
	for _, v := range []string{"0.0.0.0/0", "10.0.0.1/7", "203.0.113.0/24", "10.0.0.1", "::/0"} {
		if _, err := Parse(base("SCRO_PROXY_VAULT_PRIVATE_APPROVAL_CIDR=" + v)); err == nil {
			t.Errorf("accepted %q", v)
		}
	}
}

// SCRO_PROXY_UI_ORIGIN is optional: an https origin, or http on a loopback
// host. serve stops when its host is the vault host or a name below it, which
// could claim the vault's RP ID (docs/design/ui-merge.md §5).
func TestUIOrigin(t *testing.T) {
	if c, err := Parse(base()); err != nil || c.UIOrigin != "" {
		t.Fatalf("unset: %q, %v", c.UIOrigin, err)
	}
	for in, want := range map[string]string{
		"https://scro.example.com":        "https://scro.example.com",
		"https://Scro.Example.com:8443":   "https://scro.example.com:8443",
		"https://scro.example.com/":       "https://scro.example.com",
		"https://example.com":             "https://example.com",
		"https://ui.example.com":          "https://ui.example.com",
		"https://vault.example.org":       "https://vault.example.org",
		"https://avault.example.com":      "https://avault.example.com",
		"http://localhost:3000":           "http://localhost:3000",
		"http://127.0.0.1:3000":           "http://127.0.0.1:3000",
		"http://[::1]:3000":               "http://[::1]:3000",
		"http://scro-gate.localhost:8444": "http://scro-gate.localhost:8444",
		"http://SCRO-GATE.LOCALHOST:8444": "http://scro-gate.localhost:8444",
	} {
		c, err := Parse(base("SCRO_PROXY_UI_ORIGIN=" + in))
		if err != nil || c.UIOrigin != want {
			t.Errorf("%s: %q, %v; want %q", in, c.UIOrigin, err, want)
		}
	}
	for _, in := range []string{
		"",
		"scro.example.com",
		"http://scro.example.com",
		"http://other.localhost:8444",
		"http://sub.scro-gate.localhost:8444",
		"http://10.0.0.5:3000",
		"ftp://scro.example.com",
		"https://scro.example.com/ui",
		"https://u:p@scro.example.com",
		"https://scro.example.com?x",
		"https://scro.example.com#x",
		"https://vault.example.com",
		"https://VAULT.example.com",
		"https://vault.example.com:8443",
		"https://vault.example.com.",
		"https://ui.vault.example.com",
		"https://a.b.vault.example.com.",
	} {
		_, err := Parse(base("SCRO_PROXY_UI_ORIGIN=" + in))
		if err == nil || !strings.Contains(err.Error(), "SCRO_PROXY_UI_ORIGIN") {
			t.Errorf("%q: %v, want an error naming SCRO_PROXY_UI_ORIGIN", in, err)
		}
	}
}

// SCRO_PROXY_VAULT_TRUSTED_PROXY is optional: one loopback or private address,
// kept unmapped, never a public one, a prefix, a port, a zone or a name.
func TestVaultTrustedProxy(t *testing.T) {
	if c, err := Parse(base()); err != nil || c.VaultTrustedProxy.IsValid() {
		t.Fatalf("unset: %v, %v", c.VaultTrustedProxy, err)
	}
	for in, want := range map[string]string{
		"172.30.0.10":        "172.30.0.10",
		"10.0.0.2":           "10.0.0.2",
		"192.168.1.1":        "192.168.1.1",
		"127.0.0.1":          "127.0.0.1",
		"::1":                "::1",
		"fd00::5":            "fd00::5",
		"::ffff:172.30.0.10": "172.30.0.10",
	} {
		c, err := Parse(base("SCRO_PROXY_VAULT_TRUSTED_PROXY=" + in))
		if err != nil || c.VaultTrustedProxy.String() != want {
			t.Errorf("%s: %v, %v; want %s", in, c.VaultTrustedProxy, err, want)
		}
		if !strings.Contains(c.String(), "vault_trusted_proxy="+want) {
			t.Errorf("%s: String() = %s", in, c.String())
		}
	}
	for _, in := range []string{"", "203.0.113.7", "8.8.8.8", "2001:db8::1", "172.30.0.0/24", "172.30.0.10:443", "fe80::1%eth0", "caddy", "169.254.1.1", "0.0.0.0"} {
		_, err := Parse(base("SCRO_PROXY_VAULT_TRUSTED_PROXY=" + in))
		if err == nil || !strings.Contains(err.Error(), "SCRO_PROXY_VAULT_TRUSTED_PROXY") {
			t.Errorf("%q: %v, want an error naming SCRO_PROXY_VAULT_TRUSTED_PROXY", in, err)
		}
	}
}

func TestProxyProtocolV2Settings(t *testing.T) {
	// Self-hosted default: disabled, no trusted routers.
	def, err := Parse(base())
	if err != nil {
		t.Fatal(err)
	}
	if def.RequireProxyProtocolV2 || len(def.TrustedRouters) != 0 {
		t.Fatalf("default: require=%t routers=%v", def.RequireProxyProtocolV2, def.TrustedRouters)
	}
	if !strings.Contains(def.String(), "require_proxy_protocol_v2=false") {
		t.Fatalf("default String() = %s", def.String())
	}

	// Explicit off with no trusted routers is valid.
	off, err := Parse(base("SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=off"))
	if err != nil || off.RequireProxyProtocolV2 || len(off.TrustedRouters) != 0 {
		t.Fatalf("explicit off: %+v %v", off, err)
	}

	// Valid enabled configs: exact IPs, IPv6, CIDRs.
	c, err := Parse(base(
		"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on",
		"SCRO_PROXY_TRUSTED_ROUTERS=10.0.0.10,10.0.0.11,172.16.0.0/30,fd00::1,2001:db8::/64",
	))
	if err != nil {
		t.Fatalf("valid trusted routers failed: %v", err)
	}
	if !c.RequireProxyProtocolV2 {
		t.Fatal("RequireProxyProtocolV2 was false")
	}
	if got := fmt.Sprint(c.TrustedRouters); got != "[10.0.0.10/32 10.0.0.11/32 172.16.0.0/30 fd00::1/128 2001:db8::/64]" {
		t.Fatalf("TrustedRouters = %s", got)
	}
	if !strings.Contains(c.String(), "require_proxy_protocol_v2=true trusted_routers=10.0.0.10/32,10.0.0.11/32,172.16.0.0/30,fd00::1/128,2001:db8::/64") {
		t.Fatalf("String() = %s", c.String())
	}

	// Fail-closed invalid combinations.
	invalid := []struct {
		name   string
		env    []string
		errHas string
	}{
		{"invalid mode true", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=true", "SCRO_PROXY_TRUSTED_ROUTERS=10.0.0.10"}, "SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2"},
		{"invalid mode empty", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2="}, "SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2"},
		{"on without routers", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on"}, "SCRO_PROXY_TRUSTED_ROUTERS"},
		{"on with empty routers", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on", "SCRO_PROXY_TRUSTED_ROUTERS="}, "SCRO_PROXY_TRUSTED_ROUTERS"},
		{"routers while off", []string{"SCRO_PROXY_TRUSTED_ROUTERS=10.0.0.10"}, "SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2"},
		{"routers with explicit off", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=off", "SCRO_PROXY_TRUSTED_ROUTERS=10.0.0.10"}, "SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2"},
		{"wildcard ipv4 cidr", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on", "SCRO_PROXY_TRUSTED_ROUTERS=0.0.0.0/0"}, "SCRO_PROXY_TRUSTED_ROUTERS"},
		{"wildcard ipv6 cidr", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on", "SCRO_PROXY_TRUSTED_ROUTERS=::/0"}, "SCRO_PROXY_TRUSTED_ROUTERS"},
		{"wildcard mixed with valid", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on", "SCRO_PROXY_TRUSTED_ROUTERS=10.0.0.10,0.0.0.0/0"}, "SCRO_PROXY_TRUSTED_ROUTERS"},
		{"unspecified ipv4", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on", "SCRO_PROXY_TRUSTED_ROUTERS=0.0.0.0"}, "SCRO_PROXY_TRUSTED_ROUTERS"},
		{"unspecified ipv6", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on", "SCRO_PROXY_TRUSTED_ROUTERS=::"}, "SCRO_PROXY_TRUSTED_ROUTERS"},
		{"unspecified ipv4 cidr", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on", "SCRO_PROXY_TRUSTED_ROUTERS=0.0.0.0/8"}, "SCRO_PROXY_TRUSTED_ROUTERS"},
		{"host bits set", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on", "SCRO_PROXY_TRUSTED_ROUTERS=10.0.0.10/24"}, "SCRO_PROXY_TRUSTED_ROUTERS"},
		{"mapped ipv4", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on", "SCRO_PROXY_TRUSTED_ROUTERS=::ffff:10.0.0.10"}, "SCRO_PROXY_TRUSTED_ROUTERS"},
		{"zone id", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on", "SCRO_PROXY_TRUSTED_ROUTERS=fe80::1%eth0"}, "SCRO_PROXY_TRUSTED_ROUTERS"},
		{"multicast ipv4", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on", "SCRO_PROXY_TRUSTED_ROUTERS=224.0.0.1"}, "SCRO_PROXY_TRUSTED_ROUTERS"},
		{"multicast ipv6", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on", "SCRO_PROXY_TRUSTED_ROUTERS=ff02::1"}, "SCRO_PROXY_TRUSTED_ROUTERS"},
		{"port included", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on", "SCRO_PROXY_TRUSTED_ROUTERS=10.0.0.10:8080"}, "SCRO_PROXY_TRUSTED_ROUTERS"},
		{"space in list", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on", "SCRO_PROXY_TRUSTED_ROUTERS=10.0.0.10, 10.0.0.11"}, "SCRO_PROXY_TRUSTED_ROUTERS"},
		{"trailing comma", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on", "SCRO_PROXY_TRUSTED_ROUTERS=10.0.0.10,"}, "SCRO_PROXY_TRUSTED_ROUTERS"},
		{"secret leaked check", []string{"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on", "SCRO_PROXY_TRUSTED_ROUTERS=" + testSecret}, "SCRO_PROXY_TRUSTED_ROUTERS"},
	}
	for _, tt := range invalid {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(base(tt.env...))
			if err == nil {
				t.Fatal("Parse succeeded")
			}
			if !strings.Contains(err.Error(), tt.errHas) {
				t.Fatalf("error %q does not mention %q", err, tt.errHas)
			}
			if strings.Contains(err.Error(), "s3cr3t") {
				t.Fatalf("error leaks value: %q", err)
			}
		})
	}
	// Mode value must never echo in error either.
	if _, err := Parse(base("SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=" + testSecret)); err == nil || strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("mode error leaked value: %v", err)
	}
}

func TestPGBrokerFlag(t *testing.T) {
	c, err := Parse(base())
	if err != nil {
		t.Fatal(err)
	}
	if c.PGBroker {
		t.Fatal("PGBroker must default to false")
	}
	c, err = Parse(base("SCRO_PROXY_PG_BROKER=on"))
	if err != nil || !c.PGBroker {
		t.Fatalf("SCRO_PROXY_PG_BROKER=on failed: %v %+v", err, c.PGBroker)
	}
	c, err = Parse(base("SCRO_PROXY_PG_BROKER=off"))
	if err != nil || c.PGBroker {
		t.Fatalf("SCRO_PROXY_PG_BROKER=off failed: %v %+v", err, c.PGBroker)
	}
	if _, err := Parse(base("SCRO_PROXY_PG_BROKER=yes")); err == nil || !strings.Contains(err.Error(), "SCRO_PROXY_PG_BROKER") {
		t.Fatalf("expected invalid SCRO_PROXY_PG_BROKER error, got %v", err)
	}
}

func TestSSHSettings(t *testing.T) {
	for setting, want := range map[string][2]bool{
		"":                               {true, false},
		"SCRO_PROXY_SSH_BROKER=off":      {false, false},
		"SCRO_PROXY_SSH_BROKER=on":       {true, false},
		"SCRO_PROXY_BLOCK_BLIND_SSH=on":  {true, true},
		"SCRO_PROXY_BLOCK_BLIND_SSH=off": {true, false},
	} {
		env := base()
		if setting != "" {
			env = base(setting)
		}
		c, err := Parse(env)
		if err != nil || c.SSHBroker != want[0] || c.BlockBlindSSH != want[1] {
			t.Errorf("%q: broker %t, block blind ssh %t, %v", setting, c.SSHBroker, c.BlockBlindSSH, err)
		}
	}
	for _, name := range []string{"SCRO_PROXY_SSH_BROKER", "SCRO_PROXY_BLOCK_BLIND_SSH"} {
		if _, err := Parse(base(name + "=yes")); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s=yes: %v", name, err)
		}
	}
	for _, floor := range []string{"any_passkey", "ios_if_paired", "ios_required"} {
		c, err := Parse(base("SCRO_PROXY_SSH_APPROVER_FLOOR=" + floor))
		if err != nil || c.SSHApproverFloor != floor {
			t.Errorf("SCRO_PROXY_SSH_APPROVER_FLOOR=%s: %q, %v", floor, c.SSHApproverFloor, err)
		}
	}
	if _, err := Parse(base("SCRO_PROXY_SSH_APPROVER_FLOOR=phone")); err == nil || !strings.Contains(err.Error(), "SCRO_PROXY_SSH_APPROVER_FLOOR") {
		t.Errorf("SCRO_PROXY_SSH_APPROVER_FLOOR=phone: %v", err)
	}
}

func TestUnixSocketConfig(t *testing.T) {
	c, err := Parse(base(
		"SCRO_PROXY_GATE_SOCKET=/tmp/scro/gate.sock",
		"SCRO_PROXY_FETCH_SOCKET=/tmp/scro/fetch.sock",
		"SCRO_PROXY_SEAM_SECRET="+testSecret,
		"SCRO_PROXY_AGENT_HOST=scro.agent",
	))
	if err != nil {
		t.Fatalf("valid UDS config failed: %v", err)
	}
	if c.GateProcess == nil || c.GateProcess.UnixSocket != "/tmp/scro/gate.sock" {
		t.Fatalf("unexpected GateProcess: %+v", c.GateProcess)
	}
	if c.GateProcess.URL == nil || c.GateProcess.URL.String() != "http://gate.invalid" || c.GateProcess.URL.Path != "" {
		t.Fatalf("unexpected GateProcess.URL: %v", c.GateProcess.URL)
	}
	if c.GateProcess.AgentHost != "scro.agent:443" {
		t.Fatalf("unexpected AgentHost: %q", c.GateProcess.AgentHost)
	}
	if c.FetchUnixSocket != "/tmp/scro/fetch.sock" || c.FetchAddr != "" {
		t.Fatalf("unexpected fetch config: sock=%q addr=%q", c.FetchUnixSocket, c.FetchAddr)
	}
	if strings.Contains(c.String(), "s3cr3t") || !strings.Contains(c.String(), "unix_socket=/tmp/scro/gate.sock") || !strings.Contains(c.String(), "fetch_unix_socket=/tmp/scro/fetch.sock") {
		t.Fatalf("unexpected config String: %s", c.String())
	}

	// Mutual exclusion.
	if _, err := Parse(base(
		"SCRO_PROXY_GATE_URL=http://127.0.0.1:8787",
		"SCRO_PROXY_GATE_SOCKET=/tmp/scro/gate.sock",
		"SCRO_PROXY_SEAM_SECRET="+testSecret,
	)); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected gate mutual exclusion error, got %v", err)
	}
	if _, err := Parse(base(
		"SCRO_PROXY_FETCH_ADDR=127.0.0.1:8082",
		"SCRO_PROXY_FETCH_SOCKET=/tmp/scro/fetch.sock",
	)); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected fetch mutual exclusion error, got %v", err)
	}
	if _, err := Parse(base("SCRO_PROXY_GATE_SOCKET=/tmp/scro/gate.sock")); err == nil || !strings.Contains(err.Error(), "SCRO_PROXY_SEAM_SECRET") {
		t.Fatalf("expected missing seam secret error, got %v", err)
	}

	// Length boundary: 103 bytes ok, 104 rejected.
	exact103 := "/" + strings.Repeat("a", 102)
	if _, err := Parse(base("SCRO_PROXY_FETCH_SOCKET=" + exact103)); err != nil {
		t.Fatalf("103-byte socket path rejected: %v", err)
	}
	tooLong104 := "/" + strings.Repeat("a", 103)

	badPaths := []string{
		"",
		"relative/gate.sock",
		"/",
		"/tmp/scro/",
		"/tmp/../tmp/gate.sock",
		"/tmp/./gate.sock",
		"/tmp//gate.sock",
		"/tmp/gate\x00.sock",
		tooLong104,
	}
	for _, bad := range badPaths {
		if _, err := Parse(base("SCRO_PROXY_GATE_SOCKET="+bad, "SCRO_PROXY_SEAM_SECRET="+testSecret)); err == nil {
			t.Errorf("SCRO_PROXY_GATE_SOCKET=%q accepted", bad)
		}
		if _, err := Parse(base("SCRO_PROXY_FETCH_SOCKET=" + bad)); err == nil {
			t.Errorf("SCRO_PROXY_FETCH_SOCKET=%q accepted", bad)
		}
	}
}

func TestBlockedEndpointsConfig(t *testing.T) {
	c, err := Parse(base("SCRO_PROXY_BLOCKED_ENDPOINTS="))
	if err != nil || len(c.BlockedEndpoints) != 0 {
		t.Fatalf("empty blocked endpoints: %v %v", c.BlockedEndpoints, err)
	}
	c, err = Parse(base("SCRO_PROXY_BLOCKED_ENDPOINTS=127.0.0.1:3000,[::1]:3000,[::ffff:127.0.0.1]:4000,0.0.0.0:5000,[::]:6000"))
	if err != nil {
		t.Fatalf("valid blocked endpoints failed: %v", err)
	}
	if len(c.BlockedEndpoints) != 5 {
		t.Fatalf("got %d blocked endpoints: %v", len(c.BlockedEndpoints), c.BlockedEndpoints)
	}
	if c.BlockedEndpoints[2].String() != "127.0.0.1:4000" {
		t.Fatalf("expected unmapped IPv4-mapped address, got %s", c.BlockedEndpoints[2])
	}
	for _, bad := range []string{
		"not-an-addr",
		"127.0.0.1",
		"127.0.0.1:0",
		"localhost:3000",
		"[fe80::1%eth0]:3000",
		"127.0.0.1:3000,",
		",127.0.0.1:3000",
	} {
		if _, err := Parse(base("SCRO_PROXY_BLOCKED_ENDPOINTS=" + bad)); err == nil {
			t.Errorf("SCRO_PROXY_BLOCKED_ENDPOINTS=%q accepted", bad)
		}
	}
}

func TestCorporateNetworkSettings(t *testing.T) {
	// Valid settings parse cleanly and strip userinfo from every string/log output.
	c, err := Parse(base(
		"SCRO_PROXY_UPSTREAM_CA_FILE=/etc/ssl/corp-root.pem",
		"SCRO_PROXY_UPSTREAM_PROXY_URL=https://alice:top-secret-pw@proxy.corp.internal:8443/",
		"SCRO_PROXY_JWKS_ALLOW_CIDRS=10.20.0.0/16, fd00:1::/48",
	))
	if err != nil {
		t.Fatalf("valid corporate network settings failed: %v", err)
	}
	if c.UpstreamCAFile != "/etc/ssl/corp-root.pem" {
		t.Fatalf("UpstreamCAFile = %q", c.UpstreamCAFile)
	}
	if c.RedactedUpstreamProxyURL() != "https://proxy.corp.internal:8443" {
		t.Fatalf("RedactedUpstreamProxyURL = %q", c.RedactedUpstreamProxyURL())
	}
	if len(c.JWKSAllowCIDRs) != 2 || c.JWKSAllowCIDRs[0].String() != "10.20.0.0/16" || c.JWKSAllowCIDRs[1].String() != "fd00:1::/48" {
		t.Fatalf("JWKSAllowCIDRs = %v", c.JWKSAllowCIDRs)
	}
	for _, out := range []string{c.String(), c.GoString(), fmt.Sprintf("%+v", c)} {
		if strings.Contains(out, "top-secret-pw") || strings.Contains(out, "alice:") {
			t.Fatalf("config output leaked proxy credentials: %q", out)
		}
		if strings.Contains(out, "alice@") {
			t.Fatalf("config output leaked proxy username: %q", out)
		}
	}

	// Relative CA file fails closed.
	if _, err := Parse(base("SCRO_PROXY_UPSTREAM_CA_FILE=corp-root.pem")); err == nil || !strings.Contains(err.Error(), "SCRO_PROXY_UPSTREAM_CA_FILE") {
		t.Fatalf("relative CA file accepted: %v", err)
	}

	// Invalid proxy URLs fail closed and never echo embedded secrets.
	for _, bad := range []string{
		"",
		"file:///etc/passwd",
		"socks5://alice:top-secret-pw@proxy.corp.internal:1080",
		"ftp://alice:top-secret-pw@proxy.corp.internal:21",
		"http://",
		"https://alice:top-secret-pw@proxy.corp.internal:8443\r\nInjected: 1",
		"https://alice:top-secret-pw@proxy.corp.internal:8443/path",
		"https://alice:top-secret-pw@proxy.corp.internal:8443?k=v",
		"https://alice:top-secret-pw@proxy.corp.internal:99999",
		"not a url top-secret-pw",
	} {
		_, err := Parse(base("SCRO_PROXY_UPSTREAM_PROXY_URL=" + bad))
		if err == nil {
			t.Fatalf("expected invalid SCRO_PROXY_UPSTREAM_PROXY_URL %q to fail", bad)
		}
		if strings.Contains(err.Error(), "top-secret-pw") || strings.Contains(err.Error(), "alice") {
			t.Fatalf("error leaked proxy credentials for %q: %v", bad, err)
		}
	}

	// Invalid JWKS CIDRs (wildcards, broad, loopback, link-local, IMDS, cloud-internal) fail closed.
	for _, bad := range []string{
		"",
		"0.0.0.0/0",
		"::/0",
		"128.0.0.0/1",
		"127.0.0.0/8",
		"::1/128",
		"169.254.0.0/16",
		"fe80::/10",
		"168.63.129.16/32",
		"161.26.0.0/16",
		"166.8.0.0/14",
		"203.0.113.0/24",
		"10.0.0.1/8",
		"10.0.0.0/8,",
		"not-a-cidr",
		"224.0.0.0/4",
		"::ffff:10.0.0.0/104",
	} {
		if _, err := Parse(base("SCRO_PROXY_JWKS_ALLOW_CIDRS=" + bad)); err == nil {
			t.Fatalf("expected invalid SCRO_PROXY_JWKS_ALLOW_CIDRS %q to fail", bad)
		}
	}
}

func TestUpstreamRemoteDNS(t *testing.T) {
	const proxyURL = "SCRO_PROXY_UPSTREAM_PROXY_URL=http://proxy.corp.example:3128"
	const key = "SCRO_PROXY_UPSTREAM_PROXY_REMOTE_DNS="
	for _, tc := range []struct {
		env []string
		on  bool
	}{
		{[]string{proxyURL}, false},
		{[]string{proxyURL, key}, false},
		{[]string{proxyURL, key + "0"}, false},
		{[]string{key + "0", "SCRO_PROXY_BLOCKED_ENDPOINTS=127.0.0.1:3000"}, false},
		{[]string{proxyURL, key + "1"}, true},
	} {
		c, err := Parse(base(tc.env...))
		if err != nil || c.UpstreamProxyRemoteDNS != tc.on {
			t.Errorf("%v: remote DNS = %t, err %v; want %t", tc.env, c.UpstreamProxyRemoteDNS, err, tc.on)
		}
		if strings.Contains(c.String(), "upstream_proxy_remote_dns=true") != tc.on {
			t.Errorf("%v: String() = %s", tc.env, c)
		}
	}
	for _, tc := range []struct {
		env  []string
		want string
	}{
		{[]string{key + "1"}, "requires SCRO_PROXY_UPSTREAM_PROXY_URL"},
		{[]string{proxyURL, key + "1", "SCRO_PROXY_BLOCKED_ENDPOINTS=127.0.0.1:3000"}, "SCRO_PROXY_BLOCKED_ENDPOINTS"},
		{[]string{proxyURL, key + "true"}, "must be 1, 0 or unset"},
	} {
		if _, err := Parse(base(tc.env...)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: err = %v, want %q", tc.env, err, tc.want)
		}
	}
}
