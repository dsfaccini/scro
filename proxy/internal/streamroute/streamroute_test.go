package streamroute

import (
	"net/url"
	"testing"
)

// TestLookup: a blob upload's PATCH and PUT on registry.fly.io are stream
// routes, with any query; nothing else is.
func TestLookup(t *testing.T) {
	for _, c := range []struct {
		method, url string
		want        bool
	}{
		{"PATCH", "https://registry.fly.io/v2/shop/blobs/uploads/0b1e6f0c-1d4a-4c2b?_state=abc", true},
		{"PUT", "https://registry.fly.io/v2/shop/blobs/uploads/0b1e6f0c?_state=abc&digest=sha256:00", true},
		{"POST", "https://registry.fly.io/v2/shop/blobs/uploads/", false},
		{"PATCH", "https://registry.fly.io/v2/shop/blobs/uploads/", false},
		{"PUT", "https://registry.fly.io/v2/shop/manifests/deployment-01", false},
		{"PATCH", "https://registry.fly.io/v2/a/b/blobs/uploads/u", false},
		{"PATCH", "https://registry.fly.io/v2/shop/blobs/uploads/u%2Fv", false},
		{"PATCH", "https://registry.fly.io/v2/Shop/blobs/uploads/u", false},
		{"PATCH", "https://registry.fly.io:8443/v2/shop/blobs/uploads/u", false},
		{"PATCH", "https://api.machines.dev/v2/shop/blobs/uploads/u", false},
		{"DELETE", "https://registry.fly.io/v2/shop/blobs/uploads/u", false},
	} {
		u, err := url.Parse(c.url)
		if err != nil {
			t.Fatal(err)
		}
		if _, got := Lookup(c.method, u); got != c.want {
			t.Errorf("%s %s = %t, want %t", c.method, c.url, got, c.want)
		}
	}
}
