package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/slack"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	slackBot  = "xoxb-scro-slack-bot"
	slackUser = "xoxp-scro-slack-me"
)

// newSlackHarness is a harness whose token holds slack-bot, a bot token, and
// slack-me, a user token, in front of a fake Slack.
func newSlackHarness(t *testing.T) (*harness, *flyUpstream) {
	t.Helper()
	h, up := newUpstreamHarness(t, slack.APIHost, slack.FilesHost)
	h.state.mu.Lock()
	for id, c := range map[string]struct {
		p                   presets.Preset
		placeholder, secret string
	}{"slack-bot": {presets.Slack(), slackBot, "xoxb-1-real"}, "slack-me": {presets.SlackUser(), slackUser, "xoxp-1-real"}} {
		h.state.creds = append(h.state.creds, store.Credential{ID: id, Allow: c.p.Allow, Deny: c.p.Deny, Inject: c.p.Inject, Gate: c.p.Gate, Placeholder: c.placeholder, Ciphertext: []byte("sealed " + id)})
		h.state.secrets[id] = []byte(c.secret)
	}
	h.state.mu.Unlock()
	h.setToken(func(tok *store.Token) { tok.Credentials = append(tok.Credentials, "slack-bot", "slack-me") })
	return h, up
}

// checkSlackRefusal checks that r is kind as the proxy process writes it on
// host: Slack's error shape, with status 200 on slack.com and the refusal's
// status on files.slack.com.
func checkSlackRefusal(t *testing.T, r result, host string, kind refusal, holds string) {
	t.Helper()
	status := refusals[kind].status
	if host == slack.APIHost {
		status = http.StatusOK
	}
	var e struct {
		Metadata slack.ResponseMetadata `json:"response_metadata"`
	}
	if err := json.Unmarshal([]byte(r.body), &e); err != nil || len(e.Metadata.Messages) != 1 {
		t.Fatalf("refusal %d %q", r.status, r.body)
	}
	msg := strings.TrimPrefix(e.Metadata.Messages[0], slack.MessagePrefix)
	if r.status != status || r.header.Get("Content-Type") != "application/json" || r.body != string(slack.ErrorBody(slack.CodeDenied, msg)) ||
		!strings.HasPrefix(msg, "scro: ") || !strings.Contains(msg, holds) {
		t.Fatalf("got %d %q, want %d with %q", r.status, r.body, status, holds)
	}
}

// TestSlackCredential: the placeholder a request carries picks the bot's or
// the user's token, so the gate slack sees one candidate, with the query and
// body as sent; a request that carries neither is refused.
func TestSlackCredential(t *testing.T) {
	t.Parallel()
	h, up := newSlackHarness(t)
	const form = "channel=C0EXAMPLE1&text=hi"
	for i, s := range []struct{ host, method, target, placeholder, body, cred, secret string }{
		{slack.APIHost, "POST", "/api/chat.postMessage", slackBot, form, "slack-bot", "xoxb-1-real"},
		{slack.APIHost, "GET", "/api/conversations.history?channel=D0EXAMPLE1", slackUser, "", "slack-me", "xoxp-1-real"},
		// The gate refuses the verb: Slack would run the method all the same.
		{slack.APIHost, "PUT", "/api/chat.postMessage", slackBot, form, "slack-bot", "xoxb-1-real"},
		{slack.FilesHost, "GET", "/files-pri/T1-F1/download/a.png", slackBot, "", "slack-bot", "xoxb-1-real"},
	} {
		r := h.flyDo(s.host, s.method, s.target, "Authorization: Bearer "+s.placeholder+"\r\nContent-Type: application/x-www-form-urlencoded\r\n", s.body)
		hits, calls := up.received(), h.authorizeCalls()
		if r.status != http.StatusOK || len(hits) != i+1 || len(calls) != i+1 {
			t.Fatalf("%s %s: %d %q, %d upstream, %d calls", s.method, s.target, r.status, r.body, len(hits), len(calls))
		}
		if hit := hits[i]; hit.host != s.host || hit.uri != s.target || hit.body != s.body || hit.header.Get("Authorization") != "Bearer "+s.secret {
			t.Fatalf("%s %s: upstream %+v", s.method, s.target, hit)
		}
		req := calls[i].req
		if ids, _ := req["credential_ids"].([]any); len(ids) != 1 || ids[0] != s.cred || req["gate"] != slack.Gate || req["url"] != "https://"+s.host+s.target {
			t.Fatalf("authorize call %v", req)
		}
	}
	checkSlackRefusal(t, h.flyDo(slack.APIHost, "POST", "/api/chat.postMessage", "", form), slack.APIHost, refSeveralCredentials, "several credentials match")
	if len(up.received()) != 4 {
		t.Fatal("a refused request reached Slack")
	}
	h.checkLogs()
}

// TestSlackUpload: the upload URL authorizes an upload, so it goes to Slack
// with neither the token nor the placeholder, and with no gate call.
func TestSlackUpload(t *testing.T) {
	t.Parallel()
	h, up := newSlackHarness(t)
	r := h.flyDo(slack.FilesHost, "POST", "/upload/v1/CwABAAAA", "Authorization: Bearer "+slackBot+"\r\nContent-Type: application/octet-stream\r\n", "file bytes")
	hits := up.received()
	if r.status != http.StatusOK || len(hits) != 1 || len(h.authorizeCalls()) != 0 {
		t.Fatalf("%d %q, %d upstream, %d calls", r.status, r.body, len(hits), len(h.authorizeCalls()))
	}
	if hits[0].body != "file bytes" || hits[0].header.Get("Content-Type") != "application/octet-stream" || len(hits[0].header.Values("Authorization")) != 0 {
		t.Fatalf("upstream %+v", hits[0])
	}
}

// TestSlackRefusals: the floor, whose deny segments cover each method below
// them and whose refusals say why, and the proxy process's own refusals.
func TestSlackRefusals(t *testing.T) {
	t.Parallel()
	h, up := newSlackHarness(t)
	auth := "Authorization: Bearer " + slackBot + "\r\n"
	for method, why := range map[string]string{
		"admin.users.list":       "manages the whole Slack organization",
		"oauth.v2.access":        "a Slack token that works without scro",
		"OAuth.v2.access":        "a Slack token that works without scro",
		"openid.connect.token":   "a Slack token that works without scro",
		"tooling.tokens.rotate":  "an app configuration token",
		"apps.manifest.create":   "creates or changes a Slack app",
		"apps.auth.external.get": "another service's token",
		"apps.connections.open":  "a WebSocket address",
		"rtm.connect":            "a WebSocket address",
	} {
		checkSlackRefusal(t, h.flyDo(slack.APIHost, "POST", "/api/"+method, auth, ""), slack.APIHost, refDenyRule, why)
	}
	checkSlackRefusal(t, h.flyDo(slack.APIHost, "GET", "/signin", auth, ""), slack.APIHost, refNotAllowed, "no credential allows")
	checkSlackRefusal(t, h.flyDo(slack.FilesHost, "POST", "/files-pri/T1-F1/a.png", auth, ""), slack.FilesHost, refNotAllowed, "no credential allows")
	h.state.setUnlocked(false)
	checkSlackRefusal(t, h.flyDo(slack.APIHost, "POST", "/api/auth.test", auth, ""), slack.APIHost, refVaultLocked, "locked")
	checkSlackRefusal(t, h.flyDo(slack.FilesHost, "GET", "/files-pri/T1-F1/a.png", auth, ""), slack.FilesHost, refVaultLocked, "locked")
	if len(up.received()) != 0 || len(h.authorizeCalls()) != 0 {
		t.Fatal("a refused request reached Slack or the gate")
	}
}

// TestSlackGateDeny: a deny of the gate slack reaches the agent verbatim; one
// outside its host's shape fails closed.
func TestSlackGateDeny(t *testing.T) {
	t.Parallel()
	h, up := newSlackHarness(t)
	auth := "Authorization: Bearer " + slackBot + "\r\n"
	ask := string(slack.ErrorBody(slack.CodeApprovalPending, "scro: message.post to #general is waiting for approval (approval apr_1)."))
	deny := func(status int) {
		h.setAuthorize(func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "status": status, "content_type": "application/json", "body": ask, "pending_approval": true})
		})
	}
	deny(200)
	if r := h.flyDo(slack.APIHost, "POST", "/api/chat.postMessage", auth, ""); r.status != http.StatusOK || r.body != ask {
		t.Fatalf("slack.com: got %d %q", r.status, r.body)
	}
	checkSlackRefusal(t, h.flyDo(slack.FilesHost, "GET", "/files-pri/T1-F1/a.png", auth, ""), slack.FilesHost, refGateUnavailable, "")
	deny(403)
	if r := h.flyDo(slack.FilesHost, "GET", "/files-pri/T1-F1/a.png", auth, ""); r.status != http.StatusForbidden || r.body != ask {
		t.Fatalf("files.slack.com: got %d %q", r.status, r.body)
	}
	checkSlackRefusal(t, h.flyDo(slack.APIHost, "POST", "/api/chat.postMessage", auth, ""), slack.APIHost, refGateUnavailable, "")
	if n := len(up.received()); n != 0 {
		t.Fatalf("%d upstream requests", n)
	}
}

// slackVector is one body of docs/testdata/slack_denies.json.
type slackVector struct {
	Name            string `json:"name"`
	URL             string `json:"url"`
	Status          int    `json:"status"`
	ContentType     string `json:"content_type"`
	PendingApproval bool   `json:"pending_approval"`
	Body            string `json:"body"`
}

// TestSlackVectors writes and checks docs/testdata/slack_denies.json: the
// gate slack's denies the proxy process accepts and one deny per rule it
// refuses, which internal/gate TestSlackDenyVectors runs, and the proxy
// process's own refusals on Slack's hosts as it writes them.
func TestSlackVectors(t *testing.T) {
	t.Parallel()
	const path = "../../docs/testdata/slack_denies.json"
	post, file := "https://"+slack.APIHost+"/api/chat.postMessage", "https://"+slack.FilesHost+"/files-pri/T0EXAMPLE1-F0EXAMPLE1/report.pdf"
	vec := func(name, u string, status int, pending bool, body []byte) slackVector {
		return slackVector{name, u, status, "application/json", pending, string(body)}
	}
	denied := func(msg string) []byte { return slack.ErrorBody(slack.CodeDenied, msg) }
	waiting := func(msg string) []byte { return slack.ErrorBody(slack.CodeApprovalPending, msg) }
	refusal := func(name, u string, kind refusal) slackVector {
		req, err := http.NewRequest("GET", u, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.RequestURI = req.URL.RequestURI()
		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		writeRefusal(bw, req, kind, kind.message(req), &session{slack: true, name: req.URL.Hostname()})
		bw.Flush()
		resp, err := http.ReadResponse(bufio.NewReader(&buf), req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		return slackVector{name, u, resp.StatusCode, resp.Header.Get("Content-Type"), false, string(b)}
	}
	f := struct {
		Comment  string        `json:"comment"`
		Accepted []slackVector `json:"accepted"`
		Refused  []slackVector `json:"refused"`
		Refusals []slackVector `json:"refusals"`
	}{
		Comment: "The Web API's error shape on Slack's hosts (docs/formats.md \"Deny shapes\"): status 200 on slack.com, the one status whose body the Node SDK keeps, and 403 on files.slack.com, which answers files. accepted: denies of the gate slack the proxy process passes to the agent, byte for byte as slack.ErrorBody writes them, which the gate's deny answers must produce. refused: one deny per rule the proxy process fails closed on, with its own 503 refusal. refusals: the proxy process's own refusals there. internal/proxy TestSlackVectors writes this file (go test ./internal/proxy -run TestSlackVectors -update); internal/gate TestSlackDenyVectors runs accepted and refused.",
		Accepted: []slackVector{
			vec("policy deny", post, 200, false, denied("scro: denied message.post to <C0EXAMPLE1> & its threads: the policy denies it")),
			vec("ask refusal", post, 200, true, waiting("scro: message.post to #general is waiting for approval (approval apr_0123456789abcdef). Run scro approval wait apr_0123456789abcdef, then send the same request again.")),
			vec("two lines", post, 200, false, denied("scro: this message is too long to review.\nSplit it, or upload it as a file.")),
			vec("file download deny", file, 403, false, denied("scro: denied message.read: the policy denies it")),
			vec("file download ask refusal", file, 403, true, waiting("scro: message.read is waiting for approval (approval apr_0123456789abcdef).")),
		},
		Refused: []slackVector{
			vec("403 on slack.com", post, 403, false, denied("scro: x")),
			vec("200 on files.slack.com", file, 200, false, denied("scro: x")),
			vec("429 on files.slack.com", file, 429, false, denied("scro: x")),
			{"text/plain", post, 200, "text/plain", false, string(denied("scro: x"))},
			vec("pending with scro_denied", post, 200, true, denied("scro: x")),
			vec("not pending with scro_approval_pending", post, 200, false, waiting("scro: x")),
			vec("another error", post, 200, false, slack.ErrorBody("not_authed", "scro: x")),
			vec("ok true", post, 200, false, []byte(`{"ok":true,"error":"scro_denied","response_metadata":{"messages":["[ERROR] scro: x"]}}`)),
			vec("an extra member", post, 200, false, []byte(`{"ok":false,"error":"scro_denied","response_metadata":{"messages":["[ERROR] scro: x"]},"x":1}`)),
			vec("a key twice", post, 200, false, []byte(`{"ok":false,"ok":false,"error":"scro_denied","response_metadata":{"messages":["[ERROR] scro: x"]}}`)),
			vec("no message", post, 200, false, []byte(`{"ok":false,"error":"scro_denied","response_metadata":{"messages":[]}}`)),
			vec("two messages", post, 200, false, []byte(`{"ok":false,"error":"scro_denied","response_metadata":{"messages":["[ERROR] scro: x","[ERROR] scro: y"]}}`)),
			vec("no [ERROR] prefix", post, 200, false, []byte(`{"ok":false,"error":"scro_denied","response_metadata":{"messages":["scro: x"]}}`)),
			vec("no scro prefix", post, 200, false, denied("x")),
			vec("a control character", post, 200, false, denied("scro: x\ty")),
		},
		Refusals: []slackVector{
			refusal("vault locked", post, refVaultLocked),
			refusal("deny rule", "https://"+slack.APIHost+"/api/admin.users.list", refDenyRule),
			refusal("file download, vault locked", file, refVaultLocked),
		},
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	onDisk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, buf.Bytes()) {
		t.Fatalf("%s differs from what the Go code produces; regenerate with -update and review the diff", path)
	}
}
