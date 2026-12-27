package polar

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// TestHeadersFile pins DeclaredNames to docs/testdata/polar_headers.json,
// which the gate process reads in place.
func TestHeadersFile(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/polar_headers.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Names []string `json:"names"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.Names, DeclaredNames) || !slices.IsSorted(DeclaredNames) {
		t.Fatalf("internal/polar %v differs from docs/testdata/polar_headers.json %v, or is not sorted", DeclaredNames, f.Names)
	}
}

func TestHostAndErrorBody(t *testing.T) {
	if !IsHost("api.polar.sh") || IsHost("sandbox-api.polar.sh") || IsHost("polar.sh") {
		t.Fatal("IsHost must name the production API host alone")
	}
	status, body := RefusalBody(403, "scro: a <b> & c")
	if status != 403 || string(body) != `{"error":"ScroDenied","detail":"scro: a <b> & c"}` {
		t.Fatalf("RefusalBody = %d %s", status, body)
	}
	if got := LostAnswer("/v1/refunds/"); !strings.Contains(got, "GET /v1/refunds/?order_id=…") {
		t.Fatalf("LostAnswer refunds = %q", got)
	}
	if got := LostAnswer("/v2/refunds/"); strings.Contains(got, "GET /v1/refunds/") {
		t.Fatalf("LostAnswer non-v1 refunds = %q", got)
	}
	if got := LostAnswer("/v1/orders/o1/finalize"); !strings.Contains(got, "GET /v1/orders/{id}") {
		t.Fatalf("LostAnswer finalize = %q", got)
	}
}

// TestFetchPathsAreSingleItems: no default fetch path is a list route, which
// a lookup must never page through.
func TestFetchPathsAreSingleItems(t *testing.T) {
	for _, p := range DefaultFetchPaths {
		if !strings.HasPrefix(p, "/v1/") || !strings.Contains(p, "*") || strings.Contains(p, "**") {
			t.Errorf("fetch path %q is not one item under /v1/", p)
		}
	}
}
