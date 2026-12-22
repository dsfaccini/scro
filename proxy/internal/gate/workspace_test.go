package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/workspace"
)

const workspaceDeniesPath = "../../docs/testdata/googleworkspace_denies.json"

func buildWorkspaceDenies() gcpDenyFile {
	body := func(status int, reason, msg string, meta map[string]string) string {
		return string(gcp.ErrorBody(status, gcp.StatusName(status), reason, msg, meta))
	}
	ask := map[string]string{"approval": "apr_0123456789abcdef"}
	return gcpDenyFile{
		Comment: "Google's error shape for a deny of the gate googleworkspace (docs/seam.md §1): the denies the proxy process accepts, byte for byte as gcp.ErrorBody writes them, and one refusal per rule. internal/gate TestWorkspaceDenyVectors writes and checks this file; the gate googleworkspace's deny answers must produce the accepted bodies byte for byte.",
		Accepted: []gcpDenyCase{
			{"policy deny", 403, "application/json", body(403, "SCRO_DENIED", "scro: denied mail.send to eve@evil.example: the policy denies it", nil)},
			{"locked", 403, "application/json", body(403, "SCRO_LOCKED", "scro: denied mail.settings_write on ana@example.com: the action is locked and no policy can allow it", nil)},
			{"ask refusal", 403, "application/json", body(403, "SCRO_APPROVAL_PENDING", "scro: mail.send to bo@example.com is waiting for approval (approval apr_0123456789abcdef); run scro approval wait apr_0123456789abcdef, then send the request again", ask)},
			{"unclassified", 400, "application/json", body(400, "SCRO_DENIED", "scro: denied: the gate googleworkspace does not know this method <x> & \"y\"", nil)},
		},
		Refused: []gcpDenyCase{
			{"429", 429, "application/json", body(429, "SCRO_DENIED", "scro: x", nil)},
			{"5xx", 503, "application/json", body(503, "SCRO_DENIED", "scro: x", nil)},
			{"text/plain", 403, "text/plain", body(403, "SCRO_DENIED", "scro: x", nil)},
			{"ask without its approval", 403, "application/json", body(403, "SCRO_APPROVAL_PENDING", "scro: x", nil)},
			{"metadata on a deny", 403, "application/json", body(403, "SCRO_DENIED", "scro: x", ask)},
			{"unknown reason", 403, "application/json", body(403, "SCRO_NOPE", "scro: x", nil)},
			{"no scro prefix", 403, "application/json", body(403, "SCRO_DENIED", "denied", nil)},
			{"status name off", 403, "application/json", string(gcp.ErrorBody(403, "UNAUTHENTICATED", "SCRO_DENIED", "scro: x", nil))},
		},
	}
}

// TestWorkspaceDenyVectors writes and runs docs/testdata/googleworkspace_denies.json.
func TestWorkspaceDenyVectors(t *testing.T) {
	f := buildWorkspaceDenies()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(workspaceDeniesPath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	onDisk, err := os.ReadFile(workspaceDeniesPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, buf.Bytes()) {
		t.Fatalf("%s differs from what the Go code produces; regenerate with -update and review the diff", workspaceDeniesPath)
	}
	for _, c := range f.Accepted {
		if err := checkGoogleDeny(Decision{Status: c.Status, ContentType: c.ContentType, Body: []byte(c.Body)}); err != nil {
			t.Errorf("accepted %s: %v", c.Name, err)
		}
	}
	for _, c := range f.Refused {
		if err := checkGoogleDeny(Decision{Status: c.Status, ContentType: c.ContentType, Body: []byte(c.Body)}); err == nil {
			t.Errorf("refused %s: accepted", c.Name)
		}
	}
}

// TestWorkspaceAuthorizeCall: a mail preview takes the place of the body
// preview, body_sha256 and request_hash still cover the whole body, and a deny
// outside Google's shape is refused.
func TestWorkspaceAuthorizeCall(t *testing.T) {
	answer := `{"decision":"deny","status":403,"content_type":"text/plain","body":"scro: no","pending_approval":false}`
	srv, calls := fakeGateProcess(t, func(w http.ResponseWriter, _ wireRequest) { io.WriteString(w, answer) })
	r := Request{RequestID: "req_1", Gate: workspace.Gate, AgentID: "laptop", CredentialIDs: []string{"ws"}, CredentialStamps: map[string]string{"ws": "s"},
		Method: "POST", URL: "https://gmail.googleapis.com/gmail/v1/users/me/messages/send", Body: []byte("the body"),
		GoogleAccount: "ana@example.com", Mail: &workspace.Mail{LabelIDs: []string{}}}
	c := New(testGateProcess(t, srv.URL), time.Minute, nil, nil)
	if _, err := c.Authorize(context.Background(), r); err == nil {
		t.Error("a text/plain deny is accepted")
	}
	sent := (*calls)[0].body
	if sent.BodyB64 != "" || !sent.BodyTruncated || sent.BodySHA256 != BodySHA256(r.Body) || sent.GoogleAccount != "ana@example.com" || sent.Mail == nil {
		t.Fatalf("authorize call %+v", sent)
	}
}
