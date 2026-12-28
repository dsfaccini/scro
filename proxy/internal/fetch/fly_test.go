package fetch

import (
	"context"
	"net"
	"net/http"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/fly"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// TestFlyFetch: the gate fly's lookups are GETs on the Machines API with its
// credential's flyv1 injection, the token as FlyV1, on the paths
// SCRO_PROXY_GATE_FLY_FETCH_PATHS lists (docs/design/fly.md §6.3); any other
// path is refused.
func TestFlyFetch(t *testing.T) {
	hs := newHarness(t, "SCRO_PROXY_GATE_FLY_FETCH_PATHS=/v1/apps/*,/v1/apps/*/volumes,/v1/apps/*/volumes/*,/v1/tokens/current")
	cfg := hs.h.cfg
	dial := cfg.Dial
	cfg.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == fly.MachinesHost+":443" {
			address = "fly.amazonaws.com:443"
		}
		return dial(ctx, network, address)
	}
	var err error
	if hs.h, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	p := presets.Fly()
	hs.state.mu.Lock()
	hs.state.creds = append(hs.state.creds, store.Credential{ID: "fly-org", Gate: fly.Gate, Ciphertext: []byte("sealed fly-org"), Allow: p.Allow, Deny: p.Deny, Inject: p.Inject})
	hs.state.secrets["fly-org"] = "fm2_realpermission,fm2_realdischarge"
	hs.state.mu.Unlock()
	for i, path := range []string{"/v1/apps/shop", "/v1/apps/shop/volumes", "/v1/apps/shop/volumes/vol_1", "/v1/tokens/current"} {
		resp, _ := decode(t, hs.do(t, seamSecret, fetchBody("fly-org", "GET", "https://"+fly.MachinesHost+path, "")))
		hit := hs.aws.received()[i]
		if resp.Status != http.StatusOK || hit.uri != path || hit.header.Get("Authorization") != "FlyV1 fm2_realpermission,fm2_realdischarge" {
			t.Fatalf("%s: %+v, upstream %+v", path, resp, hit)
		}
	}
	for _, path := range []string{"/v1/apps/shop/secrets", "/v1/apps/shop/machines", "/v1/apps/shop?show_secrets=true"} {
		if w := hs.do(t, seamSecret, fetchBody("fly-org", "GET", "https://"+fly.MachinesHost+path, "")); w.Code != http.StatusForbidden && w.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d %s", path, w.Code, w.Body)
		}
	}
	if w := hs.do(t, seamSecret, fetchBody("fly-org", "POST", "https://"+fly.APIHost+"/graphql", `{"query":"{ viewer { id } }"}`)); w.Code != http.StatusForbidden && w.Code != http.StatusBadRequest {
		t.Errorf("a GraphQL POST: status %d %s", w.Code, w.Body)
	}
}
