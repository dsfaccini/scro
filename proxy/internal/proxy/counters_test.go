package proxy

import (
	"encoding/base64"
	"net/http"
	"slices"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/counters"
	"github.com/dsfaccini/scro/proxy/internal/presets"
)

// TestEveryRefusalHasAKind: each refusal, and each 407, counts under a kind
// on the closed list, and the list holds no kind nothing uses.
func TestEveryRefusalHasAKind(t *testing.T) {
	used := []string{
		counters.RefusalExchangeAuth, counters.RefusalExchangeRateLimit, counters.RefusalEnrollAuth,
		counters.RefusalEnrollRateLimit, counters.RefusalTunnelRateLimit, counters.RefusalTunnelHost,
	}
	for kind := range refusals {
		name := refusalKinds[kind]
		if !slices.Contains(counters.RefusalKinds, name) {
			t.Errorf("refusal %q counts under %q, which is not on counters.RefusalKinds", refusals[kind].reason, name)
		}
		used = append(used, name)
	}
	for reason, name := range connectRefusalKinds {
		if !slices.Contains(counters.RefusalKinds, name) {
			t.Errorf("407 %q counts under %q, which is not on counters.RefusalKinds", reason, name)
		}
		used = append(used, name)
	}
	slices.Sort(used)
	if got := slices.Compact(used); !slices.Equal(got, counters.RefusalKinds) {
		t.Errorf("counters.RefusalKinds is not the sorted kinds in use:\n got %v\nwant %v", counters.RefusalKinds, got)
	}
}

func TestProxyCounts(t *testing.T) {
	t.Parallel()
	set := counters.New(presets.Names())
	h := newHarness(t, func(c *Config) { c.Counters = set })
	conn, br := h.terminated(h.ghHost)
	if r := raw(t, conn, br, "GET /nowhere HTTP/1.1\r\nHost: "+h.ghHost+"\r\nAuthorization: token scro\r\n\r\n"); r.status != http.StatusForbidden {
		t.Fatalf("no rule: %d %s", r.status, r.body)
	}
	if got := set.Snapshot().Refusals; got["no_rule"] != 1 || len(got) != 1 {
		t.Fatalf("refusals = %v", got)
	}
	if status, _ := h.refusal("Basic " + base64.StdEncoding.EncodeToString([]byte("machine:scro_unknown"))); status != http.StatusProxyAuthRequired {
		t.Fatalf("unknown token: %d", status)
	}
	// A CONNECT without credentials asks for the challenge; it is no refusal.
	if _, resp := h.connect(h.ghHost, ""); resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("no credentials: %d", resp.StatusCode)
	}
	if got := set.Snapshot().Refusals; got["token_unknown"] != 1 || got["no_rule"] != 1 {
		t.Fatalf("refusals = %v", got)
	}
}
