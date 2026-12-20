// Package sipcall is the SIP call table: the routes whose request body may
// ask the provider to place a phone call over SIP, and the check that a
// request on one names a transport the provider documents as not SIP. A
// phone call's audio flows outside scro, to a number the agent picks, so no
// rule lets one through. A route is a row of this table, never a field of a
// credential record, and it applies to every credential on its host. Pure.
//
// Lookup finds a route as bodyfield.Route.On does, so that no spelling of the
// path a server may route to the call steps around the table.
//
// Check reads one string and fails closed. It lets a request through when
// its body leaves the transport out, or names as the transport's type a value
// of the route's NotSIP. It refuses:
//   - a request with a Content-Encoding;
//   - a body bodyfield.Read refuses;
//   - a transport that is not an object, or that leaves its type out;
//   - a type that is not a string of NotSIP, "sip" among them.
//
// It reads no other field.
package sipcall

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"

	"github.com/dsfaccini/scro/proxy/internal/bodyfield"
)

// Route is a row of the table: a route whose request body names a call's
// transport.
type Route struct {
	bodyfield.Route
	// Field is the key in the body's object, then the key in that member's
	// object, of the transport's type.
	Field [2]string
	// NotSIP are the types the provider documents as a transport other than
	// SIP. Any other value may place a phone call.
	NotSIP []string
}

var table = []Route{
	// GPT-Live: transport.type "webrtc" answers a browser's SDP offer
	// (openai-python v3.66.0 src/openai/types/live/live_create_params.py,
	// Transport: "The transport used for the Live session. Always `webrtc`."),
	// and "sip" places an outbound phone call to transport.destination
	// (https://developers.openai.com/api/docs/guides/voice-sip.md, "Place an
	// outbound call").
	{
		Route:  bodyfield.Route{Host: "api.openai.com", Method: http.MethodPost, Path: "/v1/live/sessions"},
		Field:  [2]string{"transport", "type"},
		NotSIP: []string{"webrtc"},
	},
}

// Lookup returns the route that method and u are on, by bodyfield.Route.On.
func Lookup(method string, u *url.URL) (Route, bool) {
	for _, r := range table {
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
	// RefDuplicateKey: an object on the field's path holds a key twice.
	RefDuplicateKey
	// RefKeySpelling: an object on the field's path holds a key that spells
	// the path's key another way.
	RefKeySpelling
	// RefSIP: the transport's type is "sip".
	RefSIP
	// RefTransport: the transport is not an object, leaves its type out, or
	// names a type that is not one of NotSIP and not "sip".
	RefTransport
)

var reasons = map[Refusal]string{
	RefContentEncoding: "the request has a Content-Encoding",
	RefNotObject:       "the body is not exactly one JSON object in UTF-8",
	RefTooDeep:         "the body nests too deeply",
	RefDuplicateKey:    "an object on the transport type's path holds a key twice",
	RefKeySpelling:     "an object on the transport type's path holds another spelling of its key",
	RefSIP:             "the transport is SIP",
	RefTransport:       "the transport's type is not one documented as other than SIP",
}

// Error is a request Check refuses.
type Error struct {
	Refusal Refusal
}

func (e *Error) Error() string { return "sipcall: " + reasons[e.Refusal] }

// fromBody is the refusal for each of bodyfield.Read's.
var fromBody = map[bodyfield.Refusal]Refusal{
	bodyfield.RefNotObject:    RefNotObject,
	bodyfield.RefTooDeep:      RefTooDeep,
	bodyfield.RefDuplicateKey: RefDuplicateKey,
	bodyfield.RefKeySpelling:  RefKeySpelling,
}

// Check returns nil when a request on r with the Content-Encoding values
// contentEncoding and body places no phone call over SIP, or else an *Error.
func (r Route) Check(contentEncoding []string, body []byte) error {
	if len(contentEncoding) > 0 {
		return &Error{Refusal: RefContentEncoding}
	}
	transport, err := read(body, r.Field[0])
	switch {
	case err != nil:
		return err
	case !transport.Found:
		return nil
	case transport.Value != json.Delim('{'):
		return &Error{Refusal: RefTransport}
	}
	typ, err := read(body, r.Field[:]...)
	if err != nil {
		return err
	}
	switch v, _ := typ.Value.(string); {
	case typ.Found && slices.Contains(r.NotSIP, v):
		return nil
	case typ.Found && v == "sip":
		return &Error{Refusal: RefSIP}
	}
	return &Error{Refusal: RefTransport}
}

// read is bodyfield.Read with its refusals as Check's.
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
