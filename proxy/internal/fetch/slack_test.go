package fetch

import (
	"context"
	"net"
	"net/http"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/slack"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// TestSlackFetch: the gate slack reads who sees a message with a closed list
// of GETs, the one kind but S3's that carries a query, sent as given with the
// token as a bearer token; no other Slack method or argument passes
// (docs/seam.md §2).
func TestSlackFetch(t *testing.T) {
	hs := newHarness(t)
	cfg := hs.h.cfg
	dial := cfg.Dial
	cfg.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == slack.APIHost+":443" {
			address = "slack.amazonaws.com:443"
		}
		return dial(ctx, network, address)
	}
	var err error
	if hs.h, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	p := presets.Slack()
	denied := append(presets.Slack().Deny, p.Deny[0])
	denied[len(denied)-1].Path = "/api/users.info"
	hs.state.mu.Lock()
	hs.state.creds = append(hs.state.creds,
		store.Credential{ID: "slack-bot", Gate: slack.Gate, Ciphertext: []byte("sealed slack-bot"), Allow: p.Allow, Deny: p.Deny, Inject: p.Inject},
		store.Credential{ID: "slack-narrow", Gate: slack.Gate, Ciphertext: []byte("sealed slack-narrow"), Allow: p.Allow, Deny: denied, Inject: p.Inject})
	hs.state.secrets["slack-bot"] = "xoxb-1-real"
	hs.state.secrets["slack-narrow"] = "xoxb-1-narrow"
	hs.state.mu.Unlock()
	const api = "https://" + slack.APIHost
	for i, target := range []string{
		"/api/auth.test",
		"/api/team.info",
		"/api/conversations.info?channel=C0EXAMPLE1&include_num_members=true",
		"/api/users.info?user=U0EXAMPLE1",
		"/api/files.info?file=F0EXAMPLE1",
	} {
		resp, _ := decode(t, hs.do(t, seamSecret, fetchBody("slack-bot", "GET", api+target, "")))
		hit := hs.aws.received()[i]
		if resp.Status != http.StatusOK || hit.uri != target || hit.header.Get("Authorization") != "Bearer xoxb-1-real" {
			t.Fatalf("%s: %+v, upstream %+v", target, resp, hit)
		}
	}
	if recs := hs.audit.records(); len(recs) != 5 || recs[2].Kind != "fetch.get" {
		t.Fatalf("audit records = %+v", recs)
	}
	for _, c := range []struct{ cred, method, url, body string }{
		{"slack-bot", "GET", api + "/api/conversations.history?channel=C0EXAMPLE1", ""},
		{"slack-bot", "GET", api + "/api/chat.postMessage?channel=C0EXAMPLE1&text=x", ""},
		{"slack-bot", "GET", api + "/api/conversations.info?channel=C0EXAMPLE1", ""},
		{"slack-bot", "GET", api + "/api/users.info?user=U0EXAMPLE1&token=x", ""},
		{"slack-bot", "GET", "https://" + slack.FilesHost + "/files-pri/T1-F1/a.png", ""},
		{"slack-bot", "POST", api + "/api/auth.test", "x"},
		{"slack-bot", "POST", api + "/graphql", `{"query":"{ viewer { id } }"}`},
		{"slack-narrow", "GET", api + "/api/users.info?user=U0EXAMPLE1", ""},
		// Another gate's credential takes no query, on Slack's host either.
		{"github-main", "GET", api + "/api/users.info?user=U0EXAMPLE1", ""},
	} {
		if w := hs.do(t, seamSecret, fetchBody(c.cred, c.method, c.url, c.body)); w.Code != http.StatusForbidden {
			t.Errorf("%s %s with %s: status %d %s", c.method, c.url, c.cred, w.Code, w.Body)
		}
	}
	if n := len(hs.aws.received()); n != 5 {
		t.Fatalf("%d upstream requests, want 5", n)
	}
}
