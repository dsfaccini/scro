// Package lifetimecap is the lifetime cap table: the routes that mint a
// client secret whose request body names the secret's lifetime, and the check
// that a request on one asks for at most the cap (docs/design/websocket.md
// §8.1). A route is a row of this table, never a field of a credential
// record, and it applies to every credential on its host. Pure.
//
// Lookup finds a route as bodyfield.Route.On does, so that no spelling of the
// path a server may route to the mint steps around the table.
//
// Check reads one number and fails closed. It refuses:
//   - a request with a Content-Encoding;
//   - a body bodyfield.Read refuses;
//   - a field that is not a whole number of seconds from 1 to the cap, or
//     whose parent member is not an object;
//   - a body that leaves the field out, where the route refuses that. An empty
//     body leaves it out.
//
// It reads no other field.
package lifetimecap

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/bodyfield"
)

// Cap is the lifetime cap of every route of the table, in seconds.
const Cap = 600

// MaxDepth is the deepest nesting of arrays and objects Check reads; the
// body's object is at depth 1.
const MaxDepth = bodyfield.MaxDepth

// Route is a row of the table: a route that mints a client secret, and the
// field of its JSON body that holds the secret's lifetime.
type Route struct {
	// Host is lowercase, without a port.
	Host   string
	Method string
	Path   string
	// Field is the key in the body's object, then the key in that member's
	// object, of the lifetime in seconds.
	Field [2]string
	Cap   int64
	// MayOmit says whether the body may leave the field out.
	MayOmit bool
}

// providerDefault is the lifetime OpenAI and xAI give a secret whose request
// leaves the field out, in seconds.
const providerDefault = 600

var expiresAfter = [2]string{"expires_after", "seconds"}

var table = []Route{
	// https://developers.openai.com/api/reference/resources/realtime/subresources/client_secrets/methods/create.md
	{Host: "api.openai.com", Method: http.MethodPost, Path: "/v1/realtime/client_secrets", Field: expiresAfter, Cap: Cap, MayOmit: providerDefault <= Cap},
	// https://developers.openai.com/api/reference/resources/realtime/subresources/translations/subresources/client_secrets/methods/create.md
	{Host: "api.openai.com", Method: http.MethodPost, Path: "/v1/realtime/translations/client_secrets", Field: expiresAfter, Cap: Cap, MayOmit: providerDefault <= Cap},
	// https://docs.grok.com/developers/rest-api-reference/inference/voice.md ("Create client secret"), on both xAI hosts
	{Host: "api.x.ai", Method: http.MethodPost, Path: "/v1/realtime/client_secrets", Field: expiresAfter, Cap: Cap, MayOmit: providerDefault <= Cap},
	{Host: "us.api.x.ai", Method: http.MethodPost, Path: "/v1/realtime/client_secrets", Field: expiresAfter, Cap: Cap, MayOmit: providerDefault <= Cap},
	// https://api.elevenlabs.io/openapi.json (CreateClientSecretRequest, which
	// documents no default) and
	// https://elevenlabs.io/docs/eleven-agents/guides/openai-realtime-compatibility.md
	{Host: "api.elevenlabs.io", Method: http.MethodPost, Path: "/v1/convai/realtime/client_secrets", Field: expiresAfter, Cap: Cap, MayOmit: false},
}

// Lookup returns the route that method and u are on, by bodyfield.Route.On.
func Lookup(method string, u *url.URL) (Route, bool) {
	for _, r := range table {
		if (bodyfield.Route{Host: r.Host, Method: r.Method, Path: r.Path}).On(method, u) {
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
	// RefTooDeep: the body nests arrays and objects deeper than MaxDepth.
	RefTooDeep
	// RefDuplicateKey: an object on the field's path holds a key twice.
	RefDuplicateKey
	// RefKeySpelling: an object on the field's path holds a key that spells
	// the path's key another way.
	RefKeySpelling
	// RefNotWhole: the field is not a whole number, or its parent member is
	// not an object.
	RefNotWhole
	// RefTooShort: the field is a whole number below 1.
	RefTooShort
	// RefTooLong: the field is a whole number above the route's cap.
	RefTooLong
	// RefMissing: the body leaves the field out, and the route refuses that.
	RefMissing
)

var reasons = map[Refusal]string{
	RefContentEncoding: "the request has a Content-Encoding",
	RefNotObject:       "the body is not exactly one JSON object in UTF-8",
	RefTooDeep:         "the body nests deeper than " + strconv.Itoa(MaxDepth) + " levels",
	RefDuplicateKey:    "an object on the lifetime's path holds a key twice",
	RefKeySpelling:     "an object on the lifetime's path holds another spelling of its key",
	RefNotWhole:        "the lifetime is not a whole number of seconds",
	RefTooShort:        "the lifetime is under 1 s",
	RefTooLong:         "the lifetime is over the cap",
	RefMissing:         "the body leaves the lifetime out",
}

// Error is a request Check refuses.
type Error struct {
	Refusal Refusal
	// Seconds is the lifetime the body asks for, on RefTooLong, or 0 when
	// that number does not fit an int64.
	Seconds int64
}

func (e *Error) Error() string {
	if e.Refusal == RefTooLong && e.Seconds != 0 {
		return "lifetimecap: the lifetime is " + strconv.FormatInt(e.Seconds, 10) + " s, over the cap"
	}
	return "lifetimecap: " + reasons[e.Refusal]
}

// fromBody is the refusal for each of bodyfield.Read's.
var fromBody = map[bodyfield.Refusal]Refusal{
	bodyfield.RefNotObject:    RefNotObject,
	bodyfield.RefTooDeep:      RefTooDeep,
	bodyfield.RefDuplicateKey: RefDuplicateKey,
	bodyfield.RefKeySpelling:  RefKeySpelling,
}

// Check returns nil when a request on r with the Content-Encoding values
// contentEncoding and body asks for a lifetime r allows, or else an *Error.
func (r Route) Check(contentEncoding []string, body []byte) error {
	if len(contentEncoding) > 0 {
		return &Error{Refusal: RefContentEncoding}
	}
	f, err := bodyfield.Read(body, r.Field[:]...)
	if e, ok := errors.AsType[*bodyfield.Error](err); ok {
		return &Error{Refusal: fromBody[e.Refusal]}
	}
	switch {
	case err != nil:
		return &Error{Refusal: RefNotObject}
	case f.NotObject:
		return &Error{Refusal: RefNotWhole}
	case !f.Found && !r.MayOmit:
		return &Error{Refusal: RefMissing}
	case !f.Found:
		return nil
	}
	return seconds(f.Value, r.Cap)
}

// seconds checks v, the field's first token, against the cap limit.
func seconds(v json.Token, limit int64) error {
	n, ok := v.(json.Number)
	if !ok {
		return &Error{Refusal: RefNotWhole}
	}
	digits := strings.TrimPrefix(n.String(), "-")
	switch {
	case strings.ContainsAny(digits, ".eE"):
		return &Error{Refusal: RefNotWhole}
	case digits != n.String():
		return &Error{Refusal: RefTooShort}
	}
	s, err := strconv.ParseInt(digits, 10, 64)
	switch {
	case err != nil:
		return &Error{Refusal: RefTooLong}
	case s < 1:
		return &Error{Refusal: RefTooShort}
	case s > limit:
		return &Error{Refusal: RefTooLong, Seconds: s}
	}
	return nil
}
