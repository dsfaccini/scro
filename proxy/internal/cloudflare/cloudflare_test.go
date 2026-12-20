package cloudflare

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"slices"
	"testing"
)

// TestHeadersFile pins the declared, credential and refused headers to
// docs/testdata/cloudflare_headers.json, which the gate cloudflare reads too.
func TestHeadersFile(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/cloudflare_headers.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Names           []string `json:"names"`
		CredentialNames []string `json:"credential_names"`
		RefusedPrefixes []string `json:"refused_prefixes"`
		RefusedNames    []string `json:"refused_names"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.Names, DeclaredNames) || !slices.Equal(f.CredentialNames, CredentialNames) ||
		!slices.Equal(f.RefusedPrefixes, RefusedPrefixes) || !slices.Equal(f.RefusedNames, R2KeyNames) {
		t.Fatal("internal/cloudflare differs from docs/testdata/cloudflare_headers.json")
	}
	if !slices.IsSorted(DeclaredNames) {
		t.Fatal("DeclaredNames is not sorted")
	}
	for _, n := range CredentialNames {
		if !slices.Contains(DeclaredNames, n) {
			t.Errorf("credential header %s is not declared", n)
		}
	}
}

func TestCheck(t *testing.T) {
	const acct = "/client/v4/accounts/023e105f4ecef8ad9ca31a8372d0c353"
	put := "https://api.cloudflare.com" + acct + "/r2/buckets/assets/objects/dir/page.html.gz"
	dns := "https://api.cloudflare.com/client/v4/zones/z/dns_records"
	cases := map[string]struct {
		method, url string
		header      http.Header
		want        Refusal
	}{
		"declared":                  {"PUT", put, http.Header{"Cf-R2-Jurisdiction": {"eu"}, "Cache-Control": {"max-age=60"}, "Upload-Creator": {"c"}}, RefNone},
		"other headers dropped":     {"GET", dns, http.Header{"X-Unknown": {"v"}, "Authorization": {"Bearer p"}}, RefNone},
		"undeclared cf-":            {"GET", dns, http.Header{"Cf-Access-Client-Secret": {"s"}}, RefHeader},
		"undeclared upload-":        {"POST", dns, http.Header{"Upload-Offset": {"0"}}, RefHeader},
		"undeclared tus-":           {"POST", dns, http.Header{"Tus-Version": {"1"}}, RefHeader},
		"cf-async-upload":           {"PUT", dns, http.Header{"Cf-Async-Upload": {"true"}}, RefHeader},
		"name not a token":          {"GET", dns, http.Header{"cf-r2-jurisdiction ": {"eu"}}, RefHeader},
		"R2 key":                    {"GET", dns, http.Header{"R2-Secret-Access-Key": {"s"}}, RefR2Key},
		"encoding on an object put": {"PUT", put, http.Header{"Content-Encoding": {"gzip"}}, RefNone},
		"encoding on a DNS write":   {"POST", dns, http.Header{"Content-Encoding": {"gzip"}}, RefContentEncoding},
		"encoding on an object get": {"GET", put, http.Header{"Content-Encoding": {"gzip"}}, RefContentEncoding},
		"encoding, encoded bucket":  {"PUT", "https://api.cloudflare.com" + acct + "/r2/buckets/a%73sets/objects/k", http.Header{"Content-Encoding": {"gzip"}}, RefContentEncoding},
		"encoding, no key":          {"PUT", "https://api.cloudflare.com" + acct + "/r2/buckets/assets/objects/", http.Header{"Content-Encoding": {"gzip"}}, RefContentEncoding},
	}
	for name, c := range cases {
		u, err := url.Parse(c.url)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := Check(c.method, u, c.header); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestErrorBody(t *testing.T) {
	for _, c := range []struct {
		got  []byte
		want string
	}{
		{ErrorBody(CodeDenied, "scro: denied <x> & y", ""), `{"success":false,"errors":[{"code":9403,"message":"scro: denied <x> & y"}],"messages":[],"result":null}`},
		{ErrorBody(CodeApprovalPending, "scro: ask", "apr_0123456789abcdef", "scro: approve at https://gate.example/approvals/apr_0123456789abcdef"),
			`{"success":false,"errors":[{"code":9428,"message":"scro: ask","meta":{"approval":"apr_0123456789abcdef"}}],"messages":[{"code":9428,"message":"scro: approve at https://gate.example/approvals/apr_0123456789abcdef"}],"result":null}`},
	} {
		if string(c.got) != c.want {
			t.Errorf("got  %s\nwant %s", c.got, c.want)
		}
	}
}
