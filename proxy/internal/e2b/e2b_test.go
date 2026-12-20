package e2b

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/bodyfield"
)

func TestLookupCreate(t *testing.T) {
	matches := []struct {
		method string
		rawURL string
	}{
		{http.MethodPost, "https://api.e2b.app/sandboxes"},
		{http.MethodPost, "https://api.e2b.app/v2/sandboxes"},
		{http.MethodPost, "https://API.E2B.APP:443/V2/SANDBOXES."},
		{http.MethodPost, "https://api.e2b.app/v2/%73andboxes"},
		{http.MethodPost, "https://api.e2b.app/a/../v2/sandboxes"},
		{"post", "https://api.e2b.app/sandboxes;v=1"},
	}
	for _, tc := range matches {
		u, err := url.Parse(tc.rawURL)
		if err != nil {
			t.Fatalf("parse %s: %v", tc.rawURL, err)
		}
		if _, ok := LookupCreate(tc.method, u); !ok {
			t.Errorf("LookupCreate(%s %s) = false, want true", tc.method, tc.rawURL)
		}
	}

	misses := []struct {
		method string
		rawURL string
	}{
		{http.MethodGet, "https://api.e2b.app/v2/sandboxes"},
		{http.MethodGet, "https://api.e2b.app/sandboxes"},
		{http.MethodDelete, "https://api.e2b.app/sandboxes/sbx1"},
		{http.MethodPost, "https://api.e2b.app/sandboxes/sbx1/pause"},
		{http.MethodPost, "https://api.e2b.dev/v2/sandboxes"},
	}
	for _, tc := range misses {
		u, err := url.Parse(tc.rawURL)
		if err != nil {
			t.Fatalf("parse %s: %v", tc.rawURL, err)
		}
		if _, ok := LookupCreate(tc.method, u); ok {
			t.Errorf("LookupCreate(%s %s) = true, want false", tc.method, tc.rawURL)
		}
	}
}

func TestCheckAllowed(t *testing.T) {
	u, _ := url.Parse("https://api.e2b.app/v2/sandboxes")
	r, ok := LookupCreate(http.MethodPost, u)
	if !ok {
		t.Fatal("LookupCreate missed POST /v2/sandboxes")
	}

	bodies := []struct {
		name string
		body string
	}{
		{"minimal create", `{"templateID":"base"}`},
		{"ordinary create options", `{"templateID":"base","timeout":300,"cpuCount":2,"memoryMB":512,"autoPause":false,"envVars":{"FOO":"bar"},"metadata":{"k":"v"}}`},
		{"explicit null iam and network", `{"templateID":"base","iam":null,"network":null}`},
		{"ordinary network options", `{"templateID":"base","network":{"allowOut":["example.com"],"denyOut":["10.0.0.0/8"],"allowPublicTraffic":false,"exposeLocalhostPorts":false,"httpsPorts":[3000],"dnsServers":["8.8.8.8"],"maskRequestHost":"host.example"}}`},
		{"network with explicit null rules and egressProxy", `{"templateID":"base","network":{"allowOut":["example.com"],"rules":null,"egressProxy":null}}`},
	}
	for _, tc := range bodies {
		if err := r.Check(nil, []byte(tc.body)); err != nil {
			t.Errorf("%s: Check = %v, want nil", tc.name, err)
		}
	}
}

func TestCheckRefused(t *testing.T) {
	u, _ := url.Parse("https://api.e2b.app/v2/sandboxes")
	r, _ := LookupCreate(http.MethodPost, u)

	deep := strings.Repeat(`{"a":`, bodyfield.MaxDepth+1) + `1` + strings.Repeat(`}`, bodyfield.MaxDepth+1)
	cases := []struct {
		name string
		enc  []string
		body string
		want Refusal
	}{
		{"content encoding", []string{"gzip"}, `{"templateID":"base"}`, RefContentEncoding},
		{"empty body", nil, "", RefNotObject},
		{"whitespace-only body", nil, "   ", RefNotObject},
		{"non-object JSON array", nil, `[{"templateID":"base"}]`, RefNotObject},
		{"invalid JSON", nil, `{"templateID":`, RefNotObject},
		{"trailing JSON", nil, `{"templateID":"base"}{"iam":{}}`, RefNotObject},
		{"invalid UTF-8", nil, "{\"templateID\":\"\xff\"}", RefNotObject},
		{"too deep", nil, deep, RefTooDeep},
		{"iam object with token", nil, `{"templateID":"base","iam":{"tokens":{"aws":{"audience":"sts.amazonaws.com","tokenType":"aws"}}}}`, RefIAM},
		{"iam empty object", nil, `{"templateID":"base","iam":{}}`, RefIAM},
		{"iam boolean", nil, `{"templateID":"base","iam":true}`, RefIAM},
		{"iam alternate spelling", nil, `{"templateID":"base","IAM":{"tokens":{}}}`, RefKeySpelling},
		{"iam underscore spelling", nil, `{"templateID":"base","i_a_m":{}}`, RefKeySpelling},
		{"duplicate iam key", nil, `{"templateID":"base","iam":null,"iam":{"tokens":{}}}`, RefDuplicateKey},
		{"network not object", nil, `{"templateID":"base","network":"allow"}`, RefNetwork},
		{"network array", nil, `{"templateID":"base","network":[]}`, RefNetwork},
		{"network alternate spelling", nil, `{"templateID":"base","Network":{"rules":{}}}`, RefKeySpelling},
		{"duplicate network key", nil, `{"templateID":"base","network":{},"network":{"rules":{}}}`, RefDuplicateKey},
		{"network.rules non-empty", nil, `{"templateID":"base","network":{"rules":{"*.example.com":[{"transform":{"headers":{"Authorization":"Bearer ${e2b.secrets.v2.abc}"}}}]}}}`, RefNetworkRules},
		{"network.rules empty object", nil, `{"templateID":"base","network":{"rules":{}}}`, RefNetworkRules},
		{"network.rules alternate spelling", nil, `{"templateID":"base","network":{"Rules":{}}}`, RefKeySpelling},
		{"duplicate network.rules key", nil, `{"templateID":"base","network":{"rules":null,"rules":{}}}`, RefDuplicateKey},
		{"network.egressProxy object", nil, `{"templateID":"base","network":{"egressProxy":{"address":"proxy.example.com:1080"}}}`, RefEgressProxy},
		{"network.egressProxy alternate spelling", nil, `{"templateID":"base","network":{"egress_proxy":{"address":"proxy.example.com:1080"}}}`, RefKeySpelling},
		{"duplicate network.egressProxy key", nil, `{"templateID":"base","network":{"egressProxy":null,"egressProxy":{"address":"proxy.example.com:1080"}}}`, RefDuplicateKey},
	}
	for _, tc := range cases {
		err := r.Check(tc.enc, []byte(tc.body))
		if err == nil {
			t.Errorf("%s: Check = nil, want %v", tc.name, tc.want)
			continue
		}
		e, ok := errors.AsType[*Error](err)
		if !ok {
			t.Errorf("%s: Check error type = %T, want *Error", tc.name, err)
			continue
		}
		if e.Refusal != tc.want {
			t.Errorf("%s: Refusal = %v (%s), want %v", tc.name, e.Refusal, e.Error(), tc.want)
		}
	}
}
