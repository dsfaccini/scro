package sipcall

import (
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/bodyfield"
	"github.com/dsfaccini/scro/proxy/internal/passroute"
	"github.com/dsfaccini/scro/proxy/internal/streamroute"
)

func lookup(t *testing.T, method, raw string) bool {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, ok := Lookup(method, u)
	return ok
}

// TestTable: GPT-Live's session create, on transport.type with webrtc the
// one type documented as other than SIP.
func TestTable(t *testing.T) {
	if len(table) != 1 {
		t.Fatalf("table has %d rows", len(table))
	}
	r := table[0]
	if r.Host != "api.openai.com" || r.Method != "POST" || r.Path != "/v1/live/sessions" || r.Field != [2]string{"transport", "type"} ||
		len(r.NotSIP) != 1 || r.NotSIP[0] != "webrtc" {
		t.Fatalf("row %+v", r)
	}
}

// TestLookup: the spellings a server may route to the session create find
// the row; a near miss finds none.
func TestLookup(t *testing.T) {
	const oa = "https://api.openai.com"
	for _, c := range []struct {
		method, url string
		want        bool
	}{
		{"POST", oa + "/v1/live/sessions", true},
		{"post", oa + "/v1/live/sessions?x=1", true},
		{"POST", "https://API.openai.com:443/v1/live/sessions/", true},
		{"POST", oa + "/v1/live/sessions.json", true},
		{"POST", oa + "/V1/Live/Sessions", true},
		{"POST", oa + "/v1/live%2Fsessions", true},
		{"POST", oa + "/v1/x/../live/sessions", true},
		{"POST", oa + "/v1/live/%73essions", true},

		{"GET", oa + "/v1/live/sessions", false},
		{"POST", oa + "/v1/live/sessions/s_1/hangup", false},
		{"POST", oa + "/v1/live", false},
		{"POST", oa + "/v1/realtime/calls", false},
		{"POST", "https://api.x.ai/v1/live/sessions", false},
	} {
		if got := lookup(t, c.method, c.url); got != c.want {
			t.Errorf("%s %s = %t, want %t", c.method, c.url, got, c.want)
		}
	}
}

func refusal(t *testing.T, err error) Refusal {
	t.Helper()
	if err == nil {
		return 0
	}
	e, ok := errors.AsType[*Error](err)
	if !ok {
		t.Fatalf("error %v is not an *Error", err)
	}
	return e.Refusal
}

// TestCheck: a WebRTC transport, or none, passes; SIP, any other type, a
// transport that is not an object or has no type, and a body the strict read
// refuses do not.
func TestCheck(t *testing.T) {
	r := table[0]
	for _, c := range []struct {
		name, body string
		want       Refusal
	}{
		{"webrtc", `{"session":{"model":"gpt-live-1"},"transport":{"type":"webrtc","sdp":"v=0"}}`, 0},
		{"webrtc first", `{"transport":{"sdp":"v=0","type":"webrtc"},"session":{}}`, 0},
		{"no transport", `{"session":{"model":"gpt-live-1"}}`, 0},
		{"empty object", `{}`, 0},
		{"empty", ``, 0},
		{"type elsewhere", `{"session":{"transport":{"type":"sip"}},"transport":{"type":"webrtc"}}`, 0},

		{"sip", `{"transport":{"type":"sip","destination":"+14155550123"}}`, RefSIP},
		{"SIP", `{"transport":{"type":"SIP"}}`, RefTransport},
		{"sips", `{"transport":{"type":"sips"}}`, RefTransport},
		{"WebRTC", `{"transport":{"type":"WebRTC"}}`, RefTransport},
		{"webrtc space", `{"transport":{"type":"webrtc "}}`, RefTransport},
		{"no type", `{"transport":{"sdp":"v=0"}}`, RefTransport},
		{"empty transport", `{"transport":{}}`, RefTransport},
		{"null type", `{"transport":{"type":null}}`, RefTransport},
		{"number type", `{"transport":{"type":1}}`, RefTransport},
		{"array type", `{"transport":{"type":["webrtc"]}}`, RefTransport},
		{"object type", `{"transport":{"type":{"name":"webrtc"}}}`, RefTransport},
		{"transport string", `{"transport":"webrtc"}`, RefTransport},
		{"transport null", `{"transport":null}`, RefTransport},
		{"transport array", `{"transport":[{"type":"webrtc"}]}`, RefTransport},

		{"duplicate transport", `{"transport":{"type":"webrtc"},"transport":{"type":"sip"}}`, RefDuplicateKey},
		{"duplicate type", `{"transport":{"type":"webrtc","type":"sip"}}`, RefDuplicateKey},
		{"escaped duplicate type", `{"transport":{"type":"webrtc","type":"sip"}}`, RefDuplicateKey},
		{"Transport", `{"transport":{"type":"webrtc"},"Transport":{"type":"sip"}}`, RefKeySpelling},
		{"TYPE", `{"transport":{"type":"webrtc","TYPE":"sip"}}`, RefKeySpelling},
		{"type_", `{"transport":{"type_":"sip","type":"webrtc"}}`, RefKeySpelling},

		{"array body", `[{"transport":{"type":"webrtc"}}]`, RefNotObject},
		{"trailing data", `{"transport":{"type":"webrtc"}} x`, RefNotObject},
		{"two objects", `{"transport":{"type":"webrtc"}}{"transport":{"type":"sip"}}`, RefNotObject},
		{"invalid UTF-8", "{\"session\":\"\xff\",\"transport\":{\"type\":\"webrtc\"}}", RefNotObject},
		{"form", `transport[type]=sip`, RefNotObject},
		{"too deep", `{"transport":{"type":"webrtc"},"x":` + strings.Repeat("[", bodyfield.MaxDepth) + strings.Repeat("]", bodyfield.MaxDepth) + `}`, RefTooDeep},
	} {
		if got := refusal(t, r.Check(nil, []byte(c.body))); got != c.want {
			t.Errorf("%s: refusal %d, want %d", c.name, got, c.want)
		}
	}
	for _, enc := range [][]string{{"gzip"}, {"identity"}, {""}} {
		if got := refusal(t, r.Check(enc, []byte(`{"transport":{"type":"webrtc"}}`))); got != RefContentEncoding {
			t.Errorf("Content-Encoding %q: refusal %d", enc, got)
		}
	}
}

// TestNoStreamOrPassRoute: no route of the table is a stream route or a pass
// route, so serveCredentialed always holds the whole body it checks.
func TestNoStreamOrPassRoute(t *testing.T) {
	for _, r := range table {
		u, err := url.Parse("https://" + r.Host + r.Path)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := streamroute.Lookup(r.Method, u); ok {
			t.Errorf("%s %s is a stream route", r.Method, u)
		}
		if _, ok := passroute.Lookup(r.Method, u); ok {
			t.Errorf("%s %s is a pass route", r.Method, u)
		}
	}
}
