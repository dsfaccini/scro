package proxy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// newMintHarness is the harness with credentials on the hosts of the
// lifetime cap's table: openai and elevenlabs with their presets and no gate,
// and xai with the gate github. Every upstream request to port 443 goes to
// one provider, whose requests the counter counts.
func newMintHarness(t *testing.T) (*harness, *atomic.Int32) {
	t.Helper()
	upCA, err := ca.LoadOrCreate(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"value":"ek_test"}`))
	}))
	srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(hello.ServerName) }}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	local := netip.MustParseAddr("127.0.0.1")
	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(upCA.Certificate())
		c.Resolver = fakeResolver{"api.openai.com": local, "api.x.ai": local, "api.elevenlabs.io": local}
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = addr
			}
			return d.DialContext(ctx, network, address)
		}
	})
	add := func(id string, p presets.Preset, gate string) {
		h.state.creds = append(h.state.creds, store.Credential{ID: id, Allow: p.Allow, Deny: p.Deny, Inject: p.Inject, Gate: gate})
		h.state.secrets[id] = []byte("real-" + id + "-secret")
	}
	h.state.mu.Lock()
	add("openai", presets.OpenAI(), "")
	add("elevenlabs", presets.ElevenLabs(), "")
	add("xai", presets.XAI(), "github")
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "openai", "elevenlabs", "xai")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	return h, &hits
}

// TestLifetimeCap: a request on a route that mints a client secret goes
// upstream only with a lifetime the proxy process read and found within the
// lifetime cap, gated credential or not (docs/design/websocket.md §8.1).
func TestLifetimeCap(t *testing.T) {
	const path = "/v1/realtime/client_secrets"
	h, hits := newMintHarness(t)
	for name, c := range map[string]struct {
		host, path, head, body string
		want                   string // "" for allowed
	}{
		"allowed":           {host: "api.openai.com", body: `{"expires_after":{"anchor":"created_at","seconds":600},"session":{"type":"realtime"}}`},
		"omitted, allowed":  {host: "api.openai.com", body: `{"session":{"type":"realtime"}}`},
		"translations":      {host: "api.openai.com", path: "/v1/realtime/translations/client_secrets", body: `{"expires_after":{"seconds":60}}`},
		"charset":           {host: "api.openai.com", head: "Content-Type: application/json; charset=utf-8\r\n", body: `{"expires_after":{"seconds":60}}`},
		"too long":          {host: "api.openai.com", body: `{"expires_after":{"seconds":601}}`, want: "scro: POST " + path + " asks for a client secret that lasts 601 s; scro allows at most 600 s, so send expires_after.seconds of 600 or less"},
		"too long, gated":   {host: "api.x.ai", body: `{"expires_after":{"seconds":3600}}`, want: "lasts 3600 s; scro allows at most 600 s"},
		"missing":           {host: "api.elevenlabs.io", path: "/v1/convai/realtime/client_secrets", body: `{"session":{}}`, want: "so set expires_after.seconds to 600 or less"},
		"query string":      {host: "api.openai.com", path: path + "?expires_after.seconds=7200", body: `{"expires_after":{"seconds":60}}`, want: "with a query string"},
		"wrong type":        {host: "api.openai.com", head: "Content-Type: text/plain\r\n", body: `{"expires_after":{"seconds":60}}`, want: "not application/json"},
		"no type":           {host: "api.openai.com", head: "-", body: `{"expires_after":{"seconds":60}}`, want: "not application/json"},
		"other charset":     {host: "api.openai.com", head: "Content-Type: application/json; charset=utf-16\r\n", body: `{"expires_after":{"seconds":60}}`, want: "not application/json"},
		"encoded":           {host: "api.openai.com", head: "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", body: `{"expires_after":{"seconds":60}}`, want: "without a Content-Encoding"},
		"duplicate key":     {host: "api.openai.com", body: `{"expires_after":{"seconds":60,"seconds":7200}}`, want: "a key twice"},
		"not whole":         {host: "api.openai.com", body: `{"expires_after":{"seconds":60.5}}`, want: "not a whole number"},
		"zero":              {host: "api.openai.com", body: `{"expires_after":{"seconds":0}}`, want: "under 1 s"},
		"not an object":     {host: "api.openai.com", body: `[]`, want: "not one JSON object"},
		"another route, ok": {host: "api.openai.com", path: "/v1/chat/completions", head: "Content-Type: text/plain\r\n", body: `{}`},
	} {
		t.Run(name, func(t *testing.T) {
			before := hits.Load()
			p := c.path
			if p == "" {
				p = path
			}
			head := c.head
			switch head {
			case "":
				head = "Content-Type: application/json\r\n"
			case "-":
				head = ""
			}
			r := h.awsDo(c.host, "POST "+p+" HTTP/1.1\r\nHost: {host}\r\n"+head+"Content-Length: "+strconv.Itoa(len(c.body))+"\r\n\r\n"+c.body)
			if c.want == "" {
				if r.status != http.StatusOK || hits.Load() != before+1 {
					t.Fatalf("got %d %q, want it sent upstream", r.status, r.body)
				}
				return
			}
			if r.status != http.StatusForbidden || !strings.Contains(r.body, `"message":"scro: POST `) || !strings.Contains(r.body, c.want) {
				t.Fatalf("got %d %q, want 403 with %q", r.status, r.body, c.want)
			}
			if hits.Load() != before {
				t.Fatal("a refused request reached the provider")
			}
		})
	}
	if n := len(h.authorizeCalls()); n != 0 {
		t.Errorf("the gate was asked %d times, before the lifetime cap", n)
	}
	if logs := h.logs.String(); strings.Contains(logs, "7200") || strings.Contains(logs, "3600") {
		t.Error("a lifetime from a body reached the log")
	}
}

// refusalMessage is the message of a refusal's JSON body.
func refusalMessage(t *testing.T, r result) string {
	t.Helper()
	var body struct{ Message string }
	if err := json.Unmarshal([]byte(r.body), &body); err != nil {
		t.Fatalf("got %d %q, want a refusal", r.status, r.body)
	}
	return body.Message
}

// TestSIPCall: GPT-Live's session create goes upstream with a WebRTC
// transport or none, and is refused when its body may place a phone call
// over SIP or scro cannot read it; OpenAI's WebRTC call routes go upstream,
// and its SIP call routes are denied.
func TestSIPCall(t *testing.T) {
	const path = "/v1/live/sessions"
	h, hits := newMintHarness(t)
	for name, c := range map[string]struct {
		path, head, body string
		want             string // "" for allowed
	}{
		"webrtc":          {body: `{"session":{"model":"gpt-live-1"},"transport":{"type":"webrtc","sdp":"v=0"}}`},
		"no transport":    {body: `{"session":{"model":"gpt-live-1"}}`},
		"realtime call":   {path: "/v1/realtime/calls", head: "Content-Type: multipart/form-data; boundary=b\r\n", body: "--b--\r\n"},
		"realtime hangup": {path: "/v1/realtime/calls/rtc_1/hangup", body: `{}`},
		"sip": {body: `{"transport":{"type":"sip","destination":"+14155550123"}}`,
			want: `scro: POST /v1/live/sessions asks for a phone call over SIP, which no rule allows; send transport.type "webrtc", or hand the step to the person`},
		"other type":    {body: `{"transport":{"type":"pstn"}}`, want: `scro: POST /v1/live/sessions asks for a call over a transport scro cannot tell from SIP, which may place a phone call; send transport.type "webrtc"`},
		"duplicate key": {body: `{"transport":{"type":"webrtc","type":"sip"}}`, want: "with a key twice on the path to transport.type"},
		"spelling":      {body: `{"transport":{"type":"webrtc"},"Transport":{"type":"sip"}}`, want: "another spelling of a key of transport.type"},
		"not an object": {body: `[]`, want: "not one JSON object in UTF-8"},
		"query string":  {path: path + "?transport.type=sip", body: `{}`, want: "with a query string, where scro cannot read its transport"},
		"wrong type":    {head: "Content-Type: text/plain\r\n", body: `{}`, want: "not application/json"},
		"encoded":       {head: "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", body: `{}`, want: "without a Content-Encoding"},
		"realtime refer": {path: "/v1/realtime/calls/rtc_1/refer", body: `{"target_uri":"tel:+14155550123"}`,
			want: "scro: no credential allows POST /v1/realtime/calls/rtc_1/refer: a deny rule matches: it transfers a SIP phone call to another number; phone calls stay outside scro. The person can allow this route in Edit rules on the vault page."},
		"live accept": {path: path + "/s_1/accept", body: `{}`, want: "a deny rule matches: it answers a SIP phone call; phone calls stay outside scro."},
	} {
		t.Run(name, func(t *testing.T) {
			before := hits.Load()
			p := c.path
			if p == "" {
				p = path
			}
			head := c.head
			if head == "" {
				head = "Content-Type: application/json\r\n"
			}
			r := h.awsDo("api.openai.com", "POST "+p+" HTTP/1.1\r\nHost: {host}\r\n"+head+"Content-Length: "+strconv.Itoa(len(c.body))+"\r\n\r\n"+c.body)
			if c.want == "" {
				if r.status != http.StatusOK || hits.Load() != before+1 {
					t.Fatalf("got %d %q, want it sent upstream", r.status, r.body)
				}
				return
			}
			if msg := refusalMessage(t, r); r.status != http.StatusForbidden || !strings.Contains(msg, c.want) {
				t.Fatalf("got %d %q, want 403 with %q", r.status, msg, c.want)
			}
			if hits.Load() != before {
				t.Fatal("a refused request reached the provider")
			}
		})
	}
	if logs := h.logs.String(); strings.Contains(logs, "4155550123") || strings.Contains(logs, "pstn") {
		t.Error("a value from a body reached the log")
	}
}

// TestDenyNoteRefusal: a deny rule a preset notes refuses with the note's
// reason and what to do instead; a deny rule with no note, or one a person
// wrote, refuses as before.
func TestDenyNoteRefusal(t *testing.T) {
	h, _ := newMintHarness(t)
	h.state.mu.Lock()
	for i := range h.state.creds {
		if h.state.creds[i].ID == "openai" {
			h.state.creds[i].Deny = append(h.state.creds[i].Deny, allowlist.Rule{Host: "api.openai.com", Methods: []string{"POST"}, Path: "/v1/files"})
		}
	}
	h.state.mu.Unlock()
	for _, c := range []struct{ host, path, want string }{
		{"api.openai.com", "/v1/realtime/sessions", "scro: no credential allows POST /v1/realtime/sessions: a deny rule matches: it answers a client secret whose lifetime scro cannot cap; " +
			"use POST /v1/realtime/client_secrets. The person can allow this route in Edit rules on the vault page."},
		{"api.openai.com", "/v1/realtime/calls/rtc_1/x/y", "scro: no credential allows POST /v1/realtime/calls/rtc_1/x/y: a deny rule matches: OpenAI documents no such call route. " +
			"The person can allow this route in Edit rules on the vault page."},
		{"api.elevenlabs.io", "/v1/convai/conversation/token", "scro: no credential allows POST /v1/convai/conversation/token: a deny rule matches: " +
			"it answers a WebRTC token that works without scro for a time scro cannot cap; use GET /v1/convai/conversation/get-signed-url. The person can allow this route in Edit rules on the vault page."},
		{"api.x.ai", "/v1/realtime/calls/c_1/refer", "a deny rule matches: it controls a call whose audio flows outside scro and may reach a phone number. The person can allow"},
		{"api.openai.com", "/v1/organization/admin_api_keys", "scro: no credential allows POST /v1/organization/admin_api_keys: a deny rule matches; this route is not available through the proxy process"},
		{"api.openai.com", "/v1/files", "scro: no credential allows POST /v1/files: a deny rule matches; this route is not available through the proxy process"},
	} {
		r := h.awsDo(c.host, "POST "+c.path+" HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
		if msg := refusalMessage(t, r); r.status != http.StatusForbidden || !strings.Contains(msg, c.want) {
			t.Errorf("%s %s: got %d %q, want %q", c.host, c.path, r.status, msg, c.want)
		}
	}
	r := h.awsDo("api.openai.com", "GET /v1/realtime/calls/rtc_1/accept HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: "+wsKey+"\r\n\r\n")
	if msg := refusalMessage(t, r); r.status != http.StatusForbidden || msg != "scro: no credential allows GET /v1/realtime/calls/rtc_1/accept: a deny rule matches: "+
		"it answers a SIP phone call; phone calls stay outside scro. The person can allow this route in Edit rules on the vault page." {
		t.Errorf("upgrade: got %d %q", r.status, msg)
	}
}
