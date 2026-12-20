// Package e2b is the E2B sandbox-create check: the routes on api.e2b.app whose
// JSON request body may enable signed workload identity tokens (iam), egress
// credential transforms (network.rules) or an upstream SOCKS5 egress proxy
// (network.egressProxy), and the fail-closed check that refuses those fields
// while allowing ordinary sandbox creation (C-e2b-preset). Pure.
//
// LookupCreate finds a route as bodyfield.Route.On does, so that no spelling
// of the path a server may route to the call steps around the check.
//
// Check fails closed. It lets a request through when its body leaves iam and
// network out (or null), or sets network to an object whose rules and
// egressProxy members are absent (or null). It refuses:
//   - a request with a Content-Encoding;
//   - an empty body, or a body bodyfield.Read refuses (not one UTF-8 JSON
//     object, too deep, duplicate key or alternate key spelling on any checked
//     path);
//   - a non-null iam member;
//   - a non-null network member that is not a JSON object;
//   - a non-null network.rules member;
//   - a non-null network.egressProxy member.
package e2b

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"

	"github.com/dsfaccini/scro/proxy/internal/bodyfield"
)

// Route is a row of the E2B sandbox-create table.
type Route struct {
	bodyfield.Route
}

var createTable = []Route{
	// Both NewSandbox (POST /sandboxes) and NewSandboxV2 (POST /v2/sandboxes)
	// accept iam, network.rules and network.egressProxy
	// (e2b-dev/E2B spec/openapi.yml at 67221bb43a8e1acb4c2eeeafa48ecc04cae3a670).
	{Route: bodyfield.Route{Host: "api.e2b.app", Method: http.MethodPost, Path: "/sandboxes"}},
	{Route: bodyfield.Route{Host: "api.e2b.app", Method: http.MethodPost, Path: "/v2/sandboxes"}},
}

// LookupCreate returns the sandbox-create route that method and u are on, by
// bodyfield.Route.On.
func LookupCreate(method string, u *url.URL) (Route, bool) {
	for _, r := range createTable {
		if r.On(method, u) {
			return r, true
		}
	}
	return Route{}, false
}

// Refusal is the rule of Check a request fails.
type Refusal int

const (
	// RefContentEncoding: the request has a Content-Encoding.
	RefContentEncoding Refusal = iota + 1
	// RefNotObject: the body is not exactly one JSON object in UTF-8.
	RefNotObject
	// RefTooDeep: the body nests arrays and objects deeper than
	// bodyfield.MaxDepth.
	RefTooDeep
	// RefDuplicateKey: an object on a checked field's path holds a key twice.
	RefDuplicateKey
	// RefKeySpelling: an object on a checked field's path holds a key that
	// spells a checked key another way.
	RefKeySpelling
	// RefIAM: iam is set to a non-null value, enabling workload identity.
	RefIAM
	// RefNetwork: network is set to a non-null value that is not a JSON object.
	RefNetwork
	// RefNetworkRules: network.rules is set to a non-null value, configuring
	// egress credential transforms.
	RefNetworkRules
	// RefEgressProxy: network.egressProxy is set to a non-null value, routing
	// sandbox egress through a caller-chosen SOCKS5 proxy.
	RefEgressProxy
)

var reasons = map[Refusal]string{
	RefContentEncoding: "the request has a Content-Encoding",
	RefNotObject:       "the body is not exactly one JSON object in UTF-8",
	RefTooDeep:         "the body nests too deeply",
	RefDuplicateKey:    "an object on a checked field's path holds a key twice",
	RefKeySpelling:     "an object on a checked field's path holds another spelling of a checked key",
	RefIAM:             "iam enables signed workload identity tokens for the sandbox",
	RefNetwork:         "network is not a JSON object",
	RefNetworkRules:    "network.rules configures egress credential transforms",
	RefEgressProxy:     "network.egressProxy sets an upstream SOCKS5 proxy for sandbox egress",
}

// Error is a request Check refuses.
type Error struct {
	Refusal Refusal
}

func (e *Error) Error() string { return "e2b: " + reasons[e.Refusal] }

var fromBody = map[bodyfield.Refusal]Refusal{
	bodyfield.RefNotObject:    RefNotObject,
	bodyfield.RefTooDeep:      RefTooDeep,
	bodyfield.RefDuplicateKey: RefDuplicateKey,
	bodyfield.RefKeySpelling:  RefKeySpelling,
}

// Check returns nil when a sandbox-create request on r with contentEncoding
// and body is a UTF-8 JSON object setting none of iam, network.rules or
// network.egressProxy, or else an *Error. Both create endpoints require a
// request body, so an empty body is refused as RefNotObject.
func (r Route) Check(contentEncoding []string, body []byte) error {
	if len(contentEncoding) > 0 {
		return &Error{Refusal: RefContentEncoding}
	}
	if len(body) == 0 {
		return &Error{Refusal: RefNotObject}
	}
	iam, err := read(body, "iam")
	if err != nil {
		return err
	}
	if iam.Found && iam.Value != nil {
		return &Error{Refusal: RefIAM}
	}
	netCfg, err := read(body, "network")
	if err != nil {
		return err
	}
	if !netCfg.Found || netCfg.Value == nil {
		return nil
	}
	if netCfg.Value != json.Delim('{') {
		return &Error{Refusal: RefNetwork}
	}
	rules, err := read(body, "network", "rules")
	if err != nil {
		return err
	}
	if rules.Found && rules.Value != nil {
		return &Error{Refusal: RefNetworkRules}
	}
	egressProxy, err := read(body, "network", "egressProxy")
	if err != nil {
		return err
	}
	if egressProxy.Found && egressProxy.Value != nil {
		return &Error{Refusal: RefEgressProxy}
	}
	return nil
}

func read(body []byte, path ...string) (bodyfield.Field, error) {
	f, err := bodyfield.Read(body, path...)
	if e, ok := errors.AsType[*bodyfield.Error](err); ok {
		return f, &Error{Refusal: fromBody[e.Refusal]}
	}
	if err != nil {
		return f, &Error{Refusal: RefNotObject}
	}
	return f, nil
}
