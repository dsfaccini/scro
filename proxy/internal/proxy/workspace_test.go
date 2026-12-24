package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/workspace"
)

const (
	wsPlaceholder = "scro-ws-main"
	// wsRefresh is ws-main's refresh token; never real.
	wsRefresh = "1//test-workspace-refresh"
	wsAccount = "ana@example.com"
	wsSend    = "/gmail/v1/users/me/messages/send"
)

var wsScopes = []string{"https://www.googleapis.com/auth/drive", "https://www.googleapis.com/auth/gmail.modify"}

// addWorkspace stores ws-main, a credential of the preset google-workspace,
// for the harness's token, beside gcp-main.
func addWorkspace(h *harness) {
	p := presets.GoogleWorkspace()
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	h.state.creds = append(h.state.creds, store.Credential{ID: "ws-main", Gate: p.Gate, Placeholder: wsPlaceholder, Allow: p.Allow, Inject: p.Inject,
		GoogleGrant: &store.GoogleGrant{Account: wsAccount, Scopes: wsScopes}})
	h.state.secrets["ws-main"] = []byte(`{"type":"authorized_user","client_id":"ws.apps.googleusercontent.com","client_secret":"ws-client-secret","refresh_token":"` + wsRefresh + `"}`)
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "ws-main")
	h.state.tokens[h.tokenID] = tok
}

func newWorkspaceHarness(t *testing.T) (*harness, *googleUpstream) {
	t.Helper()
	h, up := newGoogleHarness(t)
	addWorkspace(h)
	return h, up
}

func wsRequest(method, target, placeholder, contentType, body string) string {
	req := method + " " + target + " HTTP/1.1\r\nHost: {host}\r\n"
	if placeholder != "" {
		req += "Authorization: Bearer " + placeholder + "\r\n"
	}
	if contentType != "" {
		req += "Content-Type: " + contentType + "\r\nContent-Length: " + fmt.Sprint(len(body)) + "\r\n"
	}
	return req + "\r\n" + body
}

func rawMessage(message string) string {
	return `{"raw":"` + base64.URLEncoding.EncodeToString([]byte(message)) + `"}`
}

func apiHits(up *googleUpstream) []googleHit {
	var out []googleHit
	for _, hit := range up.received() {
		if hit.host != gcpToken {
			out = append(out, hit)
		}
	}
	return out
}

// TestWorkspaceBesideGCP: a token that holds a credential of each Google gate
// refreshes both placeholders at the token host, and neither placeholder works
// on the other's hosts.
func TestWorkspaceBesideGCP(t *testing.T) {
	t.Parallel()
	h, up := newWorkspaceHarness(t)
	for _, placeholder := range []string{gcpPlaceholder, wsPlaceholder} {
		if r := h.awsDo(gcpToken, refreshRequest(placeholder)); r.status != http.StatusOK || !strings.Contains(r.body, `"`+placeholder+`"`) {
			t.Fatalf("refresh of %s: %d %s", placeholder, r.status, r.body)
		}
	}
	checkGoogleRefusal(t, h.awsDo(workspace.GmailHost, wsRequest("GET", "/gmail/v1/users/me/labels", gcpPlaceholder, "", "")), refWorkspaceBearer)
	checkGoogleRefusal(t, h.awsDo(workspace.APIHost, wsRequest("GET", "/drive/v3/files", gcpPlaceholder, "", "")), refWorkspaceBearer)
	checkGoogleRefusal(t, h.awsDo(gcpStorage, wsRequest("GET", "/storage/v1/b/bkt/o", wsPlaceholder, "", "")), refGoogleBearer)
	if len(up.received()) != 0 || len(h.authorizeCalls()) != 0 {
		t.Fatal("a refused placeholder reached Google or the gate")
	}
	r := h.awsDo(workspace.APIHost, wsRequest("GET", "/drive/v3/files?q=x", wsPlaceholder, "", ""))
	if r.status != http.StatusOK || strings.Contains(r.body, "ya29.") {
		t.Fatalf("drive: %d %s", r.status, r.body)
	}
	if hits := apiHits(up); len(hits) != 1 || !strings.HasPrefix(hits[0].header.Get("Authorization"), "Bearer ya29.workspace-") {
		t.Fatalf("upstream got %+v", hits)
	}
	call := h.authorizeCalls()[0].req
	if call["gate"] != workspace.Gate || call["google_account"] != wsAccount || call["mail"] != nil {
		t.Fatalf("authorize call %v", call)
	}
	if r := h.awsDo(gcpStorage, wsRequest("GET", "/storage/v1/b/bkt/o", gcpPlaceholder, "", "")); r.status != http.StatusOK {
		t.Fatalf("storage: %d %s", r.status, r.body)
	}
	if call := h.authorizeCalls()[1].req; call["google_account"] != nil {
		t.Fatalf("a gcp call names a Google account: %v", call)
	}
}

// TestWorkspaceMailPreview: the gate gets the preview in place of the body,
// and Google gets the agent's exact bytes, a 20 MiB attachment included.
func TestWorkspaceMailPreview(t *testing.T) {
	t.Parallel()
	h, up := newWorkspaceHarness(t)
	data := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("0123456789abcdef"), 20<<20/16))
	message := "To: bo@example.com\r\nBcc: Spy <spy@evil.example>\r\nSubject: Report\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" +
		"--b\r\nContent-Type: text/plain\r\n\r\nSee attached.\r\n" +
		"--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=r.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\n" + data + "\r\n--b--\r\n"
	target := "/upload" + wsSend + "?uploadType=media"
	if r := h.awsDo(workspace.GmailHost, wsRequest("POST", target, wsPlaceholder, "message/rfc822", message)); r.status != http.StatusOK {
		t.Fatalf("send: %d %s", r.status, r.body)
	}
	if hits := apiHits(up); len(hits) != 1 || hits[0].body != message || hits[0].uri != target {
		t.Fatal("Google did not get the message byte for byte")
	}
	call := h.authorizeCalls()[0].req
	sum := sha256.Sum256([]byte(message))
	if call["body_b64"] != "" || call["body_truncated"] != true || call["body_sha256"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("body members %v %v %v", call["body_b64"], call["body_truncated"], call["body_sha256"])
	}
	raw, err := json.Marshal(call["mail"])
	if err != nil {
		t.Fatal(err)
	}
	var mail workspace.Mail
	if err := json.Unmarshal(raw, &mail); err != nil || mail.Message == nil {
		t.Fatalf("mail %s %v", raw, err)
	}
	if m := mail.Message; len(m.Bcc) != 1 || m.Bcc[0].Address != "spy@evil.example" || m.Text != "See attached." || len(m.Attachments) != 1 || m.Attachments[0].Bytes != 20<<20 {
		t.Fatalf("mail %s", raw)
	}
}

func TestWorkspaceRefusals(t *testing.T) {
	t.Parallel()
	h, up := newWorkspaceHarness(t)
	plain := rawMessage("To: bo@example.com\r\n\r\nhi")
	for name, c := range map[string]struct {
		host, method, target, ct, body string
		kind                           refusal
	}{
		"batch on Gmail":       {workspace.GmailHost, "POST", "/batch", "multipart/mixed; boundary=b", "--b--", refWorkspaceBatch},
		"batch on Drive":       {workspace.APIHost, "POST", "/batch/drive/v3", "multipart/mixed; boundary=b", "--b--", refWorkspaceBatch},
		"an old token URL":     {workspace.APIHost, "POST", "/oauth2/v4/token", "application/x-www-form-urlencoded", "x=1", refWorkspaceLegacyToken},
		"Drive v2":             {workspace.APIHost, "GET", "/drive/v2/files", "", "", refWorkspaceDriveV2},
		"another Google API":   {workspace.APIHost, "GET", "/youtube/v3/videos", "", "", refWorkspacePath},
		"an empty segment":     {workspace.APIHost, "GET", "/drive/v3//files", "", "", refWorkspacePath},
		"a resumable message":  {workspace.GmailHost, "POST", "/upload" + wsSend + "?uploadType=resumable", "application/json", "{}", refWorkspaceResumableMail},
		"gRPC":                 {workspace.GmailHost, "POST", wsSend, "application/grpc", "x", refGoogleGRPC},
		"a token in the query": {workspace.APIHost, "GET", "/drive/v3/files?access_token=x", "", "", refGoogleQueryAuth},
		"a system parameter":   {workspace.APIHost, "GET", "/drive/v3/files?$key=x", "", "", refGoogleQuery},
		"a repeated header":    {workspace.GmailHost, "POST", wsSend, "application/json", rawMessage("To: a@example.com\r\nTo: b@example.com\r\n\r\nhi"), refWorkspaceMail},
		"a bare LF":            {workspace.GmailHost, "POST", wsSend, "application/json", rawMessage("To: a@example.com\r\nX: y\nBcc: b@example.com\r\n\r\nhi"), refWorkspaceMail},
		"an unknown member":    {workspace.GmailHost, "POST", wsSend, "application/json", `{"payload":{},` + plain[1:], refWorkspaceMail},
		"raw beside an upload": {workspace.GmailHost, "POST", "/upload" + wsSend + "?uploadType=multipart", "multipart/related; boundary=up", "--up\r\nContent-Type: application/json\r\n\r\n" + plain + "\r\n--up\r\nContent-Type: message/rfc822\r\n\r\nTo: a@example.com\r\n\r\nhi\r\n--up--", refWorkspaceMail},
		"a real token":         {workspace.APIHost, "GET", "/drive/v3/files", "", "", refWorkspaceBearer},
	} {
		placeholder := wsPlaceholder
		if c.kind == refWorkspaceBearer {
			placeholder = "ya29.stolen"
		}
		r := h.awsDo(c.host, wsRequest(c.method, c.target, placeholder, c.ct, c.body))
		if c.kind == refWorkspaceMail {
			if r.status != http.StatusBadRequest || !strings.Contains(r.body, "cannot read this message") || strings.Contains(r.body, "{what}") {
				t.Errorf("%s: %d %s", name, r.status, r.body)
			}
			continue
		}
		t.Run(name, func(t *testing.T) { checkGoogleRefusal(t, r, c.kind) })
	}
	if len(up.received()) != 0 || len(h.authorizeCalls()) != 0 {
		t.Fatalf("a refused request reached Google (%d) or the gate (%d)", len(up.received()), len(h.authorizeCalls()))
	}
	// A public document needs no credential.
	if r := h.awsDo(workspace.APIHost, wsRequest("GET", "/discovery/v1/apis/drive/v3/rest", "", "", "")); r.status != http.StatusOK {
		t.Fatalf("discovery: %d %s", r.status, r.body)
	}
	if hits := up.received(); len(hits) != 1 || hits[0].header.Get("Authorization") != "" || len(h.authorizeCalls()) != 0 {
		t.Fatalf("discovery went with a credential: %+v", hits)
	}
	h.proxy.cfg.MaxBodyBytes = 4
	checkGoogleRefusal(t, h.awsDo(workspace.APIHost, wsRequest("POST", "/drive/v3/files", wsPlaceholder, "application/json", `{"name":"x"}`)), refWorkspaceBodyTooLarge)
}

// TestWorkspaceSignInEnded: once the person changes their password Google
// refuses the access token, then the root, and the agent is told how the
// person reconnects the credential.
func TestWorkspaceSignInEnded(t *testing.T) {
	t.Parallel()
	h, up := newWorkspaceHarness(t)
	list := wsRequest("GET", "/gmail/v1/users/me/labels", wsPlaceholder, "", "")
	if r := h.awsDo(workspace.GmailHost, list); r.status != http.StatusOK {
		t.Fatalf("list: %d %s", r.status, r.body)
	}
	up.mu.Lock()
	up.tokenStatus = http.StatusBadRequest
	up.answer = func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"error":{"code":401}}`)
	}
	up.mu.Unlock()
	if r := h.awsDo(workspace.GmailHost, list); r.status != http.StatusUnauthorized {
		t.Fatalf("Google's own answer: %d %s", r.status, r.body)
	}
	r := h.awsDo(workspace.GmailHost, list)
	if r.status != http.StatusForbidden || !strings.Contains(r.body, "changed Google password") || !strings.Contains(r.body, "scro key replace ws-main --client FILE") {
		t.Fatalf("after a password change: %d %s", r.status, r.body)
	}
}

// TestWorkspaceUploadSession: a Drive upload session's continuation carries no
// credential and asks no gate.
func TestWorkspaceUploadSession(t *testing.T) {
	t.Parallel()
	h, up := newWorkspaceHarness(t)
	target := "/upload/drive/v3/files?uploadType=resumable&upload_id=" + url.QueryEscape("AB_c")
	if r := h.awsDo(workspace.APIHost, wsRequest("PUT", target, wsPlaceholder, "text/plain", "data")); r.status != http.StatusOK {
		t.Fatalf("continuation: %d %s", r.status, r.body)
	}
	if hits := up.received(); len(hits) != 1 || hits[0].header.Get("Authorization") != "" || hits[0].body != "data" || len(h.authorizeCalls()) != 0 {
		t.Fatalf("continuation %+v", hits)
	}
}

// TestWorkspaceWithoutGrant: a record with no Google grant attaches nothing.
func TestWorkspaceWithoutGrant(t *testing.T) {
	t.Parallel()
	h, up := newWorkspaceHarness(t)
	h.state.mu.Lock()
	h.state.creds[len(h.state.creds)-1].GoogleGrant = nil
	h.state.mu.Unlock()
	checkGoogleRefusal(t, h.awsDo(workspace.APIHost, wsRequest("GET", "/drive/v3/files", wsPlaceholder, "", "")), refNotWorkspaceCredential)
	if len(up.received()) != 0 {
		t.Fatal("the request reached Google")
	}
}

// TestWorkspacePreviewLimit: the preview fits the authorize call's body bound.
func TestWorkspacePreviewLimit(t *testing.T) {
	t.Parallel()
	if workspace.MailLimit > gate.BodyPreviewLimit {
		t.Fatalf("MailLimit %d is over %d", workspace.MailLimit, gate.BodyPreviewLimit)
	}
}
