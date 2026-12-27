package fetch

import (
	"context"
	"maps"
	"net"
	"net/http"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/cloudflare"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// cloudflareFetchPaths are the gate cloudflare's lookups
// (docs/design/cloudflare.md §8.4): a zone, a DNS record by id, a Workers v2
// Worker, a Worker's settings, and an advisory D1 database metadata read; and
// the accounts a token reaches, which the store choice reads (C370).
var cloudflareFetchPaths = []string{
	"/client/v4/zones/*",
	"/client/v4/zones/*/dns_records/*",
	"/client/v4/accounts/*/workers/workers/*",
	"/client/v4/accounts/*/workers/scripts/*/settings",
	"/client/v4/accounts/*/d1/database/*",
	"/client/v4/accounts",
}

// TestCloudflareFetch: the gate cloudflare reads its lookups through the
// read-through fetch with its credential's bearer token, nothing else, and at
// its default budget of 60 a minute, which covers one call's zone lookup and
// 50 record lookups.
func TestCloudflareFetch(t *testing.T) {
	hs := newHarness(t)
	cfg := hs.h.cfg
	cfg.Gates = maps.Clone(cfg.Gates)
	cfg.Gates[cloudflare.Gate] = config.Gate{ID: cloudflare.Gate, FetchPaths: cloudflareFetchPaths, FetchGetPerMinute: config.DefaultFetchGetPerMinute}
	dial := cfg.Dial
	cfg.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == cloudflare.Host+":443" {
			address = "cloudflare.amazonaws.com:443"
		}
		return dial(ctx, network, address)
	}
	var err error
	if hs.h, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	hs.state.mu.Lock()
	hs.state.creds = append(hs.state.creds, store.Credential{
		ID: "cloudflare-gated", Gate: cloudflare.Gate, Ciphertext: []byte("sealed cloudflare-gated"),
		Allow:  []allowlist.Rule{{Host: cloudflare.Host, Methods: []string{"*"}, Path: "/client/v4/**"}},
		Inject: []store.Injection{{Host: cloudflare.Host, Scheme: store.SchemeBearer}},
	})
	hs.state.mu.Unlock()
	get := func(path string) int {
		w := hs.do(t, seamSecret, fetchBody("cloudflare-gated", "GET", "https://"+cloudflare.Host+path, ""))
		return w.Code
	}
	for _, path := range []string{
		"/client/v4/zones/023e105f4ecef8ad9ca31a8372d0c353",
		"/client/v4/zones/z/dns_records/372e67954025e0ba6aaa6d586b9e0b59",
		"/client/v4/accounts/a/workers/workers/w",
		"/client/v4/accounts/a/workers/scripts/api/settings",
		"/client/v4/accounts/a/d1/database/db-uuid",
		"/client/v4/accounts",
	} {
		decode(t, hs.do(t, seamSecret, fetchBody("cloudflare-gated", "GET", "https://"+cloudflare.Host+path, "")))
		hits := hs.aws.received()
		if last := hits[len(hits)-1]; last.uri != path || last.header.Get("Authorization") != "Bearer "+credSecret {
			t.Fatalf("%s: upstream %s %q", path, last.uri, last.header.Get("Authorization"))
		}
	}
	for _, path := range []string{
		"/client/v4/zones/z/dns_records",
		"/client/v4/zones/z?x=1",
		"/client/v4/accounts/a/workers/scripts/api/content",
		"/client/v4/accounts/a/d1/database/db-uuid/query",
		"/client/v4/accounts/a/d1/database/db-uuid/export",
		"/client/v4/zones/a%2Fb",
	} {
		if code := get(path); code != http.StatusForbidden && code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want refused", path, code)
		}
	}
	if code := hs.do(t, seamSecret, fetchBody("cloudflare-gated", "POST", "https://"+cloudflare.Host+"/client/v4/accounts/a/d1/database/db-uuid", "{}")).Code; code != http.StatusForbidden && code != http.StatusBadRequest {
		t.Errorf("POST d1 database: status %d, want refused", code)
	}
	for range config.DefaultFetchGetPerMinute - 6 {
		if code := get("/client/v4/zones/z"); code != http.StatusOK {
			t.Fatalf("status %d inside the budget", code)
		}
	}
	if code := get("/client/v4/zones/z"); code != http.StatusTooManyRequests {
		t.Fatalf("status %d past the budget of 60", code)
	}
}
