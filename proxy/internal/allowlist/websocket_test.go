package allowlist

import "testing"

func outcome(d Decision) string {
	switch {
	case d.DenyRule:
		return "deny"
	case d.AskRule:
		return "ask"
	case d.Allowed:
		return "allow"
	}
	return "none"
}

// TestMatchWebSocket: an allow rule matches an upgrade only by WEBSOCKET; a
// deny or ask rule matches one on its host and path whatever its methods,
// with its suffix and encoded-slash strictness; a request that is not an
// upgrade never matches WEBSOCKET (docs/design/websocket.md §3).
func TestMatchWebSocket(t *testing.T) {
	const h = "api.example.com"
	rules := func(rs ...Rule) []Rule { return rs }
	for _, tt := range []struct {
		name               string
		allow, ask, deny   []Rule
		host, method, path string
		webSocket, encode  bool
		want               string
	}{
		// Allow rules.
		{name: "allow websocket", allow: rules(r(h, "WEBSOCKET", "/v1/realtime")), method: "GET", path: "/v1/realtime", webSocket: true, want: "allow"},
		{name: "allow star never", allow: rules(r(h, "*", "/v1/**")), method: "GET", path: "/v1/realtime", webSocket: true, want: "none"},
		{name: "allow get never", allow: rules(r(h, "GET", "/v1/realtime")), method: "GET", path: "/v1/realtime", webSocket: true, want: "none"},
		{name: "allow head never", allow: rules(r(h, "HEAD", "/v1/realtime")), method: "GET", path: "/v1/realtime", webSocket: true, want: "none"},
		{name: "allow websocket and get, upgrade", allow: rules(r(h, "WEBSOCKET,GET", "/v1/realtime")), method: "GET", path: "/v1/realtime", webSocket: true, want: "allow"},
		{name: "allow websocket and get, plain get", allow: rules(r(h, "WEBSOCKET,GET", "/v1/realtime")), method: "GET", path: "/v1/realtime", want: "allow"},
		{name: "allow websocket, plain get", allow: rules(r(h, "WEBSOCKET", "/v1/realtime")), method: "GET", path: "/v1/realtime", want: "none"},
		{name: "allow websocket, plain method named websocket", allow: rules(r(h, "WEBSOCKET", "/v1/realtime")), method: "WEBSOCKET", path: "/v1/realtime", want: "none"},
		{name: "allow websocket, plain method named websocket lowercase", allow: rules(r(h, "WEBSOCKET", "/v1/realtime")), method: "websocket", path: "/v1/realtime", want: "none"},
		{name: "allow star, plain method named websocket", allow: rules(r(h, "*", "/v1/**")), method: "WEBSOCKET", path: "/v1/realtime", want: "allow"},
		{name: "allow websocket, upgrade method case", allow: rules(r(h, "WEBSOCKET", "/v1/realtime")), method: "get", path: "/v1/realtime", webSocket: true, want: "allow"},
		{name: "allow websocket, upgrade not get", allow: rules(r(h, "WEBSOCKET", "/v1/realtime")), method: "POST", path: "/v1/realtime", webSocket: true, want: "none"},
		{name: "allow websocket, upgrade head", allow: rules(r(h, "WEBSOCKET", "/v1/realtime")), method: "HEAD", path: "/v1/realtime", webSocket: true, want: "none"},
		{name: "allow websocket, other path", allow: rules(r(h, "WEBSOCKET", "/v1/realtime")), method: "GET", path: "/v1/realtime/x", webSocket: true, want: "none"},
		{name: "allow websocket, double star", allow: rules(r(h, "WEBSOCKET", "/v1/**")), method: "GET", path: "/v1/realtime/x", webSocket: true, want: "allow"},
		{name: "allow websocket, query ignored", allow: rules(r(h, "WEBSOCKET", "/v1/realtime")), method: "GET", path: "/v1/realtime?model=m&key=k", webSocket: true, want: "allow"},
		{name: "allow websocket ignores suffix", allow: rules(r(h, "WEBSOCKET", "/v1/realtime")), method: "GET", path: "/v1/realtime.json", webSocket: true, want: "none"},
		{name: "allow websocket, other host", allow: rules(r(h, "WEBSOCKET", "/v1/realtime")), host: "other.example.com", method: "GET", path: "/v1/realtime", webSocket: true, want: "none"},

		// Deny rules, under an allow rule that would carry the upgrade.
		{name: "deny star", allow: rules(r(h, "WEBSOCKET", "/v1/**")), deny: rules(r(h, "*", "/v1/admin")), method: "GET", path: "/v1/admin", webSocket: true, want: "deny"},
		{name: "deny get", allow: rules(r(h, "WEBSOCKET", "/v1/**")), deny: rules(r(h, "GET", "/v1/admin")), method: "GET", path: "/v1/admin", webSocket: true, want: "deny"},
		{name: "deny websocket", allow: rules(r(h, "WEBSOCKET", "/v1/**")), deny: rules(r(h, "WEBSOCKET", "/v1/admin")), method: "GET", path: "/v1/admin", webSocket: true, want: "deny"},
		{name: "deny post", allow: rules(r(h, "WEBSOCKET", "/v1/**")), deny: rules(r(h, "POST", "/v1/admin")), method: "GET", path: "/v1/admin", webSocket: true, want: "deny"},
		{name: "deny head", allow: rules(r(h, "WEBSOCKET", "/v1/**")), deny: rules(r(h, "HEAD", "/v1/admin")), method: "GET", path: "/v1/admin", webSocket: true, want: "deny"},
		{name: "deny post and delete", allow: rules(r(h, "WEBSOCKET", "/v1/**")), deny: rules(r(h, "POST,DELETE", "/v1/responses")), method: "GET", path: "/v1/responses", webSocket: true, want: "deny"},
		{name: "deny post, plain get", allow: rules(r(h, "*", "/v1/**")), deny: rules(r(h, "POST", "/v1/admin")), method: "GET", path: "/v1/admin", want: "allow"},
		{name: "deny post, other path", allow: rules(r(h, "WEBSOCKET", "/v1/**")), deny: rules(r(h, "POST", "/v1/admin")), method: "GET", path: "/v1/other", webSocket: true, want: "allow"},
		{name: "deny post, other host", allow: rules(r(h, "WEBSOCKET", "/v1/**"), r("other.example.com", "WEBSOCKET", "/v1/**")), deny: rules(r(h, "POST", "/v1/admin")), host: "other.example.com", method: "GET", path: "/v1/admin", webSocket: true, want: "allow"},
		{name: "deny websocket, plain get", allow: rules(r(h, "GET", "/v1/**")), deny: rules(r(h, "WEBSOCKET", "/v1/admin")), method: "GET", path: "/v1/admin", want: "allow"},
		{name: "deny websocket, plain method named websocket", allow: rules(r(h, "*", "/v1/**")), deny: rules(r(h, "WEBSOCKET", "/v1/admin")), method: "WEBSOCKET", path: "/v1/admin", want: "allow"},
		{name: "deny double star", allow: rules(r(h, "WEBSOCKET", "/v1/**")), deny: rules(r(h, "GET", "/v1/realtime/sessions/**")), method: "GET", path: "/v1/realtime/sessions/x", webSocket: true, want: "deny"},
		{name: "deny format suffix", allow: rules(r(h, "WEBSOCKET", "/v1/**")), deny: rules(r(h, "*", "/v1/realtime/sessions")), method: "GET", path: "/v1/realtime/sessions.json", webSocket: true, want: "deny"},
		{name: "deny custom method suffix", allow: rules(r(h, "WEBSOCKET", "/v1/**")), deny: rules(r(h, "WEBSOCKET", "/v1/realtime/sessions")), method: "GET", path: "/v1/realtime/sessions:create", webSocket: true, want: "deny"},
		{name: "deny encoded slash", allow: rules(r(h, "WEBSOCKET", "/v1/**")), deny: rules(r(h, "*", "/v1/realtime/sessions")), method: "GET", path: "/v1/realtime%2Fsessions", webSocket: true, encode: true, want: "deny"},
		{name: "deny case", allow: rules(r(h, "WEBSOCKET", "/v1/**")), deny: rules(r(h, "GET", "/v1/admin")), method: "GET", path: "/V1/ADMIN", webSocket: true, want: "deny"},

		// Ask rules match as deny rules do.
		{name: "ask star", allow: rules(r(h, "WEBSOCKET", "/v1/**")), ask: rules(r(h, "*", "/v1/x")), method: "GET", path: "/v1/x", webSocket: true, want: "ask"},
		{name: "ask get", allow: rules(r(h, "WEBSOCKET", "/v1/**")), ask: rules(r(h, "GET", "/v1/x")), method: "GET", path: "/v1/x", webSocket: true, want: "ask"},
		{name: "ask websocket", allow: rules(r(h, "WEBSOCKET", "/v1/**")), ask: rules(r(h, "WEBSOCKET", "/v1/x")), method: "GET", path: "/v1/x", webSocket: true, want: "ask"},
		{name: "ask post", allow: rules(r(h, "WEBSOCKET", "/v1/**")), ask: rules(r(h, "POST", "/v1/x")), method: "GET", path: "/v1/x", webSocket: true, want: "ask"},
		{name: "ask post, plain get", allow: rules(r(h, "*", "/v1/**")), ask: rules(r(h, "POST", "/v1/x")), method: "GET", path: "/v1/x", want: "allow"},
		{name: "ask websocket, plain get", allow: rules(r(h, "GET", "/v1/**")), ask: rules(r(h, "WEBSOCKET", "/v1/x")), method: "GET", path: "/v1/x", want: "allow"},
		{name: "ask format suffix", allow: rules(r(h, "WEBSOCKET", "/v1/**")), ask: rules(r(h, "*", "/v1/x")), method: "GET", path: "/v1/x.json", webSocket: true, want: "ask"},
		{name: "ask with no allow rule", ask: rules(r(h, "*", "/v1/x")), method: "GET", path: "/v1/x", webSocket: true, want: "ask"},
		{name: "deny over ask", allow: rules(r(h, "WEBSOCKET", "/v1/**")), ask: rules(r(h, "*", "/v1/x")), deny: rules(r(h, "WEBSOCKET", "/v1/x")), method: "GET", path: "/v1/x", webSocket: true, want: "deny"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			host := tt.host
			if host == "" {
				host = h
			}
			req := Request{Method: tt.method, Host: host, Path: tt.path, WebSocket: tt.webSocket, EncodedSlash: tt.encode}
			d := MatchWithAsk(req, tt.allow, tt.ask, tt.deny)
			if got := outcome(d); got != tt.want {
				t.Fatalf("MatchWithAsk(%+v) = %+v, want %s", req, d, tt.want)
			}
			if d.Reason == "" {
				t.Fatal("empty reason")
			}
		})
	}
}

// TestMatchWebSocketAskRule: MatchWithAsk reports the ask rule an upgrade
// matched, so the proxy process can name it in its refusal.
func TestMatchWebSocketAskRule(t *testing.T) {
	const h = "api.example.com"
	allow := []Rule{r(h, "WEBSOCKET", "/v1/**")}
	ask := []Rule{r(h, "GET", "/v1/y"), r(h, "POST", "/v1/x"), r(h, "*", "/v1/x")}
	d := MatchWithAsk(Request{Method: "GET", Host: h, Path: "/v1/x", WebSocket: true}, allow, ask, nil)
	if !d.Allowed || !d.AskRule || d.MatchedRule == nil || FormatRule(*d.MatchedRule) != "POST api.example.com/v1/x" {
		t.Fatalf("ask match = %+v", d)
	}
}

// TestMatchDenyRule: MatchWithAsk reports the deny rule that refused a
// request, so the proxy process can find the note on it.
func TestMatchDenyRule(t *testing.T) {
	const h = "api.example.com"
	allow := []Rule{r(h, "*", "/v1/**")}
	deny := []Rule{r(h, "GET", "/v1/x"), r(h, "POST", "/v1/x/**")}
	d := MatchWithAsk(Request{Method: "POST", Host: h, Path: "/v1/x/y"}, allow, nil, deny)
	if d.Allowed || !d.DenyRule || d.MatchedRule == nil || FormatRule(*d.MatchedRule) != "POST api.example.com/v1/x/**" {
		t.Fatalf("deny match = %+v", d)
	}
	if d := MatchWithAsk(Request{Method: "GET", Host: h, Path: "/v1/z"}, allow, nil, deny); d.MatchedRule != nil {
		t.Fatalf("allow match = %+v", d)
	}
}

// TestMatchWebSocketNotGet: an upgrade whose method is not GET is refused
// with a reason, whatever the rules.
func TestMatchWebSocketNotGet(t *testing.T) {
	allow := []Rule{r("a.example", "WEBSOCKET", "/**"), r("a.example", "*", "/x")}
	d := Match(Request{Method: "POST", Host: "a.example", Path: "/x", WebSocket: true}, allow, nil)
	if d.Allowed || d.Reason != "request method of a WebSocket upgrade is not GET" {
		t.Fatalf("POST upgrade = %+v", d)
	}
}

// TestValidateWebSocketMethod: a stored rule may name WEBSOCKET, alone or
// beside other methods.
func TestValidateWebSocketMethod(t *testing.T) {
	for _, methods := range []string{"WEBSOCKET", "WEBSOCKET,GET", "GET,WEBSOCKET"} {
		if err := Validate(r("a.example", methods, "/v1/realtime")); err != nil {
			t.Errorf("%s: %v", methods, err)
		}
	}
}
