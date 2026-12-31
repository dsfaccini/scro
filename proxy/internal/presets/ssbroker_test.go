package presets

import (
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/ssbroker"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const brokerHost = "broker-admin.example.com"

// The preset filled for one host allows the gate's ten admin routes there,
// and no other route or method.
func TestSSBrokerRoutes(t *testing.T) {
	p := SSBroker().ForRegions([]string{brokerHost})
	if got := p.Hosts(); !slices.Equal(got, []string{brokerHost + ":443"}) {
		t.Fatalf("hosts = %v", got)
	}
	if len(p.Inject) != 1 || !reflect.DeepEqual(p.Inject[0], store.Injection{Host: brokerHost, Scheme: store.SchemeBearer}) {
		t.Fatalf("inject = %+v", p.Inject)
	}
	allowed := func(method, path string) bool {
		return slices.ContainsFunc(p.Allow, func(r allowlist.Rule) bool {
			ok := slices.Contains(r.Methods, method)
			want, got := strings.Split(r.Path, "/"), strings.Split(path, "/")
			if !ok || len(want) != len(got) {
				return false
			}
			for i := range want {
				if want[i] != "*" && want[i] != got[i] {
					return false
				}
			}
			return true
		})
	}
	for _, r := range []string{
		"GET /v1/admin/machines", "GET /v1/admin/machines/box-1", "GET /v1/admin/audit", "GET /v1/admin/directory",
		"GET /v1/admin/pending-devices", "GET /v1/admin/pending-devices/dev-0a1b2c3d",
		"POST /v1/admin/enroll", "POST /v1/admin/revoke", "POST /v1/admin/directory", "DELETE /v1/admin/pending-devices/dev-0a1b2c3d",
	} {
		method, path, _ := strings.Cut(r, " ")
		if !allowed(method, path) {
			t.Errorf("%s is not allowed", r)
		}
	}
	for _, r := range []string{
		"POST /v1/admin/machines", "DELETE /v1/admin/machines/box-1", "PUT /v1/admin/directory", "GET /v1/admin/enroll",
		"DELETE /v1/admin/pending-devices", "GET /v1/admin/keys", "GET /v1/send", "GET /v1/admin/machines/box-1/keys",
	} {
		method, path, _ := strings.Cut(r, " ")
		if allowed(method, path) {
			t.Errorf("%s is allowed", r)
		}
	}
	for _, r := range p.Allow {
		if slices.Contains(r.Methods, "*") {
			t.Errorf("rule %v names any method", r)
		}
	}
}

func TestSSBrokerHostPattern(t *testing.T) {
	re := regexp.MustCompile(ssbroker.HostPattern)
	tooLong := strings.Repeat(strings.Repeat("a", 60)+".", 4) + "example.com" // 255 bytes
	for host, want := range map[string]bool{
		"broker-admin.example.com": true, "a.example.com": true, "example.com": true, "x1.y2.xn--p1ai": true,
		"": false, "localhost": false, "Broker.example.com": false, "example.com:443": false, "example.com:8443": false, "example.com.": false,
		"10.0.0.1": false, "192.168.1.20": false, "*.example.com": false, "-a.example.com": false, "a-.example.com": false, "a..example.com": false,
		"https://example.com": false, "example.com/v1": false, "user@example.com": false, "example.com\n": false, "ex ample.com": false, "a_b.example.com": false,
	} {
		if re.MatchString(host) != want || ssbroker.ValidHost(host) != want {
			t.Errorf("host pattern on %q = (%v, %v), want %v", host, re.MatchString(host), ssbroker.ValidHost(host), want)
		}
	}
	if ssbroker.ValidHost(tooLong) {
		t.Errorf("ValidHost accepted %d-byte host", len(tooLong))
	}
	if _, ok := SSBroker().bind("{h}", tooLong); ok {
		t.Errorf("bind accepted %d-byte host", len(tooLong))
	}
}

// A credential is of the preset by its gate, never by its host: no other
// host names it, and its own host names nothing.
func TestSSBrokerNamedByGate(t *testing.T) {
	p := SSBroker().ForRegions([]string{brokerHost})
	c := store.Credential{ID: "ss-broker-k3n9x2ab", Gate: p.Gate, Allow: p.Allow, Inject: p.Inject}
	if got := PresetOf(c); got != "ss-broker" {
		t.Errorf("PresetOf(broker credential) = %s", got)
	}
	c.Gate = ""
	if got := PresetOf(c); got != Custom {
		t.Errorf("PresetOf(the same rules without the gate) = %s, want custom", got)
	}
	for _, q := range Naming(OpenAI().Allow, OpenAI().Inject) {
		if q.Name == "ss-broker" {
			t.Error("an OpenAI host names ss-broker")
		}
	}
}
