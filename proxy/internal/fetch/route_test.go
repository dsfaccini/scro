package fetch

import (
	"net/http"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// TestRouteGateFetch verifies that a credential without a service gate can use
// POST /v1/fetch under the generic "route" gate ONLY when it carries ask rules
// and only for GETs on the route gate's fetch paths.
func TestRouteGateFetch(t *testing.T) {
	hs := newHarness(t)
	ts := presets.Tailscale()
	hz := presets.HetznerCloud()
	hs.state.mu.Lock()
	hs.state.creds = append(hs.state.creds,
		store.Credential{
			ID: "ts-ask", Ciphertext: []byte("sealed ts"),
			Allow:  []allowlist.Rule{{Host: apiHost, Methods: []string{"*"}, Path: "/api/v2/**"}},
			Ask:    []allowlist.Rule{{Host: apiHost, Methods: []string{"DELETE"}, Path: "/api/v2/device/*"}},
			Deny:   ts.Deny,
			Inject: []store.Injection{{Host: apiHost, Scheme: store.SchemeBearer}},
		},
		store.Credential{
			ID: "hz-ask", Ciphertext: []byte("sealed hz"),
			Allow:  []allowlist.Rule{{Host: apiHost, Methods: []string{"*"}, Path: "/v1/**"}},
			Ask:    []allowlist.Rule{{Host: apiHost, Methods: []string{"DELETE"}, Path: "/v1/servers/*"}},
			Deny:   hz.Deny,
			Inject: []store.Injection{{Host: apiHost, Scheme: store.SchemeBearer}},
		},
	)
	hs.state.mu.Unlock()

	// Allowed GET on route gate's default fetch paths succeeds and logs audit fetch.get under gate "route".
	rec := hs.do(t, seamSecret, `{"credential_id":"ts-ask","method":"GET","url":"https://`+apiHost+`/api/v2/device/nX7kq2CNTRL"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("ts lookup = %d %s", rec.Code, rec.Body.String())
	}
	rec = hs.do(t, seamSecret, `{"credential_id":"hz-ask","method":"GET","url":"https://`+apiHost+`/v1/servers/42"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("hz lookup = %d %s", rec.Code, rec.Body.String())
	}
	if recs := hs.audit.records(); len(recs) != 2 || recs[0].Kind != "fetch.get" {
		t.Fatalf("audit records = %+v", recs)
	}

	// Path outside route fetch paths is refused.
	rec = hs.do(t, seamSecret, `{"credential_id":"ts-ask","method":"GET","url":"https://`+apiHost+`/api/v2/tailnet/-/devices"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unlisted path = %d %s", rec.Code, rec.Body.String())
	}

	// POST is refused on the generic gate.
	rec = hs.do(t, seamSecret, `{"credential_id":"ts-ask","method":"POST","url":"https://`+apiHost+`/graphql","body_b64":""}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST on route = %d %s", rec.Code, rec.Body.String())
	}

	// Credential with no gate AND no ask rules is still refused.
	rec = hs.do(t, seamSecret, `{"credential_id":"github-none","method":"GET","url":"https://`+apiHost+`/v1/servers/42"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("no-ask cred = %d %s", rec.Code, rec.Body.String())
	}
}
