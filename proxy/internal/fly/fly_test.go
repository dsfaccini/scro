package fly

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
)

// TestHeadersFile pins DeclaredNames to docs/testdata/fly_headers.json, which
// the gate fly reads too.
func TestHeadersFile(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/fly_headers.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Names []string `json:"names"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.Names, DeclaredNames) {
		t.Fatal("internal/fly differs from docs/testdata/fly_headers.json")
	}
	if !slices.IsSorted(DeclaredNames) {
		t.Fatal("DeclaredNames is not sorted")
	}
}

// TestCheckToken: the stored secret is the macaroons without the scheme word;
// StripScheme gives it from what fly tokens create prints.
func TestCheckToken(t *testing.T) {
	for _, s := range []string{"fm2_abc", "fm2_abc,fm2_dis", "fm1r_x", "fm1a_x,fm2_y"} {
		if err := CheckToken([]byte(s)); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"FlyV1 fm2_abc", "Bearer fm2_abc", "fm2_abc, fm2_dis", "fm2_abc,", ",fm2_abc", "scro", "fo1_legacy", "fm2_a\tb", "fm2"} {
		if err := CheckToken([]byte(s)); !errors.Is(err, ErrToken) {
			t.Errorf("%q: %v, want ErrToken", s, err)
		}
	}
	for in, want := range map[string]string{
		"FlyV1 fm2_abc,fm2_dis": "fm2_abc,fm2_dis",
		"  flyv1   fm2_abc ":    "fm2_abc",
		"Bearer FlyV1 fm2_abc":  "fm2_abc",
		"fm2_abc":               "fm2_abc",
		"FlyV1":                 "FlyV1",
	} {
		if got := StripScheme(in); got != want {
			t.Errorf("StripScheme(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestSurfaceOf: GraphQL on api.fly.io's /graphql, the registry on its host,
// flaps' shape on every other route.
func TestSurfaceOf(t *testing.T) {
	for _, c := range []struct {
		host, path string
		want       Surface
	}{
		{APIHost, "/graphql", SurfaceGraphQL},
		{APIHost, "/graphql/", SurfaceGraphQL},
		{APIHost, "/api/v1/apps/a/logs", SurfaceREST},
		{MachinesHost, "/v1/apps/a/machines", SurfaceREST},
		{MachinesHost, "/graphql", SurfaceREST},
		{RegistryHost, "/v2/", SurfaceRegistry},
		{WebHost, "/api/v1/organizations/personal/billing", SurfaceREST},
		{WebHost, "/api/v1/organizations/personal/billing/usage", SurfaceREST},
	} {
		if got := SurfaceOf(c.host, c.path); got != c.want {
			t.Errorf("%s%s = %d, want %d", c.host, c.path, got, c.want)
		}
	}
	for _, h := range []string{APIHost, MachinesHost, RegistryHost, WebHost} {
		if !IsHost(h) {
			t.Errorf("IsHost(%q) = false", h)
		}
	}
	if IsHost("example.com") {
		t.Error("IsHost(example.com) = true")
	}
}

// TestBodies pins the three envelopes byte for byte.
func TestBodies(t *testing.T) {
	for got, want := range map[string]string{
		string(GraphQLErrorBody(CodeDenied, "scro: <x>", "")):                            `{"data":null,"errors":[{"message":"scro: <x>","extensions":{"code":"SCRO_DENIED"}}]}`,
		string(GraphQLErrorBody(CodeApprovalPending, "scro: x", "apr_0123456789abcdef")): `{"data":null,"errors":[{"message":"scro: x","extensions":{"code":"SCRO_APPROVAL_PENDING","approval":"apr_0123456789abcdef"}}]}`,
		string(RESTErrorBody(StatusDenied, "scro: x", "")):                               `{"error":"scro: x","status":"scro_denied"}`,
		string(RESTErrorBody(StatusApprovalPending, "scro: x", "apr_0123456789abcdef")):  `{"error":"scro: x","status":"scro_approval_pending","approval":"apr_0123456789abcdef"}`,
		string(RegistryErrorBody("scro: x", "")):                                         `{"errors":[{"code":"DENIED","message":"scro: x"}]}`,
		string(RegistryErrorBody("scro: x", "apr_0123456789abcdef")):                     `{"errors":[{"code":"DENIED","message":"scro: x","detail":{"approval":"apr_0123456789abcdef"}}]}`,
	} {
		if got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
	if status, _ := RefusalBody(SurfaceGraphQL, 503, "scro: x"); status != 200 {
		t.Errorf("GraphQL refusal status %d", status)
	}
	if status, _ := RefusalBody(SurfaceREST, 503, "scro: x"); status != 503 {
		t.Errorf("REST refusal status %d", status)
	}
}
