package fetch

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/workspace"
)

// googleTokens exchanges any root for a fixed token, or fails with err.
type googleTokens struct {
	err    error
	forgot int
}

func (g *googleTokens) GoogleToken(context.Context, store.Credential, []byte) ([]byte, [][]byte, error) {
	if g.err != nil {
		return nil, nil, g.err
	}
	return []byte("ya29.real"), [][]byte{[]byte("1//refresh")}, nil
}

func (g *googleTokens) ForgetGoogleToken(store.Credential, []byte) { g.forgot++ }

// TestWorkspaceFetch: the gate googleworkspace reads one Drive file and one
// Calendar event with the access token, never the root; each read is recorded,
// and any other request is refused.
func TestWorkspaceFetch(t *testing.T) {
	hs := newHarness(t)
	cfg := hs.h.cfg
	dial := cfg.Dial
	cfg.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == workspace.APIHost+":443" {
			address = "workspace.amazonaws.com:443"
		}
		return dial(ctx, network, address)
	}
	tokens := &googleTokens{}
	cfg.GoogleTokens = tokens
	var err error
	if hs.h, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	p := presets.GoogleWorkspace()
	hs.state.mu.Lock()
	hs.state.creds = append(hs.state.creds, store.Credential{ID: "ws", Gate: p.Gate, Ciphertext: []byte("sealed ws"), Allow: p.Allow, Deny: p.Deny, Inject: p.Inject})
	hs.state.secrets["ws"] = "the-root"
	hs.state.mu.Unlock()
	answer := http.StatusOK
	hs.aws.setAnswer(func(w http.ResponseWriter) {
		w.WriteHeader(answer)
		w.Write([]byte(`{"id":"f1","leak":"ya29.real 1//refresh"}`))
	})
	const file, event = "/drive/v3/files/f1?supportsAllDrives=true", "/calendar/v3/calendars/ana%40example.com/events/e1"
	for i, path := range []string{file, event} {
		resp, got := decode(t, hs.do(t, seamSecret, fetchBody("ws", "GET", "https://"+workspace.APIHost+path, "")))
		hit := hs.aws.received()[i]
		if resp.Status != http.StatusOK || strings.Contains(string(got), "ya29") || strings.Contains(string(got), "refresh") ||
			hit.uri != path || hit.header.Get("Authorization") != "Bearer ya29.real" {
			t.Fatalf("%s: %+v %s, upstream %+v", path, resp, got, hit)
		}
		if recs := hs.audit.records(); len(recs) != i+1 || recs[i].Kind != audit.KindFetchGet {
			t.Fatalf("%s: audit records %+v", path, recs)
		}
	}
	for name, c := range map[string]struct{ method, url string }{
		"a file's content":   {"GET", "https://" + workspace.APIHost + "/drive/v3/files/f1?alt=media"},
		"a file list":        {"GET", "https://" + workspace.APIHost + "/drive/v3/files?supportsAllDrives=true"},
		"an event list":      {"GET", "https://" + workspace.APIHost + "/calendar/v3/calendars/primary/events"},
		"a mail":             {"GET", "https://" + workspace.GmailHost + "/gmail/v1/users/me/messages/m1"},
		"a delete":           {"DELETE", "https://" + workspace.APIHost + "/drive/v3/files/f1?supportsAllDrives=true"},
		"a POST with a body": {"POST", "https://" + workspace.APIHost + event},
	} {
		if w := hs.do(t, seamSecret, fetchBody("ws", c.method, c.url, "")); w.Code != http.StatusForbidden {
			t.Errorf("%s: status %d %s", name, w.Code, w.Body)
		}
	}
	// A deny rule of the credential holds here too.
	hs.state.mu.Lock()
	hs.state.creds[len(hs.state.creds)-1].Deny = p.Allow[2:3]
	hs.state.mu.Unlock()
	if w := hs.do(t, seamSecret, fetchBody("ws", "GET", "https://"+workspace.APIHost+file, "")); w.Code != http.StatusForbidden {
		t.Errorf("a denied path: status %d %s", w.Code, w.Body)
	}
	if n := len(hs.aws.received()); n != 2 {
		t.Fatalf("%d requests reached Google, want 2", n)
	}
	answer = http.StatusUnauthorized
	hs.do(t, seamSecret, fetchBody("ws", "GET", "https://"+workspace.APIHost+event, ""))
	if tokens.forgot != 1 {
		t.Error("a token Google refused is kept")
	}
	tokens.err = errors.New("refused")
	if w := hs.do(t, seamSecret, fetchBody("ws", "GET", "https://"+workspace.APIHost+event, "")); w.Code != http.StatusServiceUnavailable {
		t.Errorf("no token: status %d %s", w.Code, w.Body)
	}
}
