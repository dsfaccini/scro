// Package streamroute is the stream route table: the requests on a gated host
// whose body the proxy process streams upstream after the gate decides them
// from the method, the URL and the headers alone, with no 64 MiB cap and no
// room in the body budget (docs/design/fly.md §7). A route is a row of this
// table, never a field of a credential record. Pure.
package streamroute

import (
	"net/url"
	"regexp"
	"slices"

	"github.com/dsfaccini/scro/proxy/internal/fly"
)

// Route is what the request log names a stream route by.
type Route struct {
	Name string
}

type row struct {
	host    string
	methods []string
	path    *regexp.Regexp
	route   Route
}

// rows: a registry blob upload's PATCH and final PUT on registry.fly.io,
// /v2/{app}/blobs/uploads/{upload id}, the app one segment as Fly names
// apps. The registry checks a blob against the digest its final PUT names,
// and nothing serves a blob until a manifest names it, whose PUT the gate
// reads whole. The query, such as the registry's _state and the PUT's
// digest, is free: the gate reads it.
var rows = []row{{
	host:    fly.RegistryHost,
	methods: []string{"PATCH", "PUT"},
	path:    regexp.MustCompile(`^/v2/[a-z0-9][a-z0-9-]*/blobs/uploads/[A-Za-z0-9_.=-]+$`),
	route:   Route{Name: "registry blob upload"},
}}

// Lookup returns the stream route of method and u, whose host has no port
// but 443 and whose escaped path holds no percent-encoding.
func Lookup(method string, u *url.URL) (Route, bool) {
	for _, r := range rows {
		if u.Host == r.host && slices.Contains(r.methods, method) && r.path.MatchString(u.EscapedPath()) {
			return r.route, true
		}
	}
	return Route{}, false
}
