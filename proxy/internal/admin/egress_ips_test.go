package admin_test

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// The signed-in status serves the vault egress IPs, and the status anyone can
// read never does (C-vault-egress-ips).
func TestStatusEgressIPs(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ips := []string{"8.8.4.4", "2001:4860:4860::/64"}
	e.egressIPs = func() []string { return ips }
	e.open()
	p, _ := e.setUp()
	e.unlock(p, 3600)

	signedIn := func() any {
		t.Helper()
		code, got := e.do("GET", "/v1/status", nil)
		if code != http.StatusOK || got["state_seq"] == nil {
			t.Fatalf("signed-in status: %d %v", code, got)
		}
		return got["egress_ips"]
	}
	if got, want := signedIn(), []any{ips[0], ips[1]}; !reflect.DeepEqual(got, want) {
		t.Errorf("signed in: egress_ips = %v, want %v", got, want)
	}

	// get sends no read cookie.
	body := e.get("/v1/status").Body.String()
	if !strings.Contains(body, `"vault":"unlocked"`) || strings.Contains(body, "state_seq") {
		t.Fatalf("not the bootstrap view: %s", body)
	}
	if strings.Contains(body, "egress") || strings.Contains(body, ips[0]) || strings.Contains(body, "2001:4860") {
		t.Errorf("without a read cookie the status holds the egress IPs: %s", body)
	}

	// Behind NAT with SCRO_EGRESS_IPS unset: both nil and empty slices omit egress_ips completely.
	for _, empty := range [][]string{nil, {}} {
		ips = empty
		if got := signedIn(); got != nil {
			t.Errorf("unknown (%#v): egress_ips = %v, want it absent", empty, got)
		}
		if raw := e.responses[len(e.responses)-1]; strings.Contains(raw, "egress_ips") {
			t.Errorf("unknown (%#v): status includes egress_ips: %s", empty, raw)
		}
	}
}
