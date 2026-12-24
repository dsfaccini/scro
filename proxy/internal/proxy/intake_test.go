package proxy

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/intake"
)

// newIntakeHarness is the harness with an intake box on the agent host.
func newIntakeHarness(t *testing.T) (*harness, *intake.Box) {
	t.Helper()
	var box *intake.Box
	h := newHarness(t, func(c *Config) {
		var err error
		box, err = intake.NewBox(intake.Options{Now: c.Now, Unlocked: c.Vault.Unlocked})
		if err != nil {
			t.Fatal(err)
		}
		c.Intakes = box
	})
	return h, box
}

func p256(t *testing.T) []byte {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes()
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// intakePost sends one request to the agent host on a new connection.
func (h *harness) intakePost(method, target, body string) result {
	h.t.Helper()
	conn, br := h.terminated(agentHostName + ":443")
	return raw(h.t, conn, br, fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		method, target, agentHostName, len(body), body))
}

func codeBody(code string) string { return `{"code":"` + code + `"}` }

// refusal decodes an intake refusal, which is exactly {error, message}.
func intakeRefused(t *testing.T, what string, r result, status int, code string) {
	t.Helper()
	var body map[string]string
	if err := json.Unmarshal([]byte(r.body), &body); err != nil || r.status != status || body["error"] != code ||
		!strings.HasPrefix(body["message"], "scro: ") || len(body) != 2 || r.header.Get("Content-Type") != "application/json" {
		t.Fatalf("%s: %d %s, want %d {error: %s, message}", what, r.status, r.body, status, code)
	}
}

// TestIntakeRoutes: key, upload and result as scro import calls them, served
// by the proxy process itself, the code in the body, the uploading token's
// agent id and agent addr recorded.
func TestIntakeRoutes(t *testing.T) {
	t.Parallel()
	h, box := newIntakeHarness(t)
	pk := p256(t)
	o, err := box.Open(pk)
	if err != nil {
		t.Fatal(err)
	}
	r := h.intakePost("POST", "/v1/intake/key", codeBody(strings.ToLower(o.Code[:5])+"-"+o.Code[5:]))
	var key map[string]string
	if err := json.Unmarshal([]byte(r.body), &key); r.status != http.StatusOK || err != nil ||
		key["intake_id"] != b64u(o.ID) || key["public_key"] != b64u(pk) || len(key) != 2 {
		t.Fatalf("key = %d %s", r.status, r.body)
	}
	if r.header.Get("Content-Type") != "application/json" {
		t.Fatalf("key content type %q", r.header.Get("Content-Type"))
	}

	enc, ct := p256(t), bytes.Repeat([]byte{0xa5}, 300)
	upload := `{"code":"` + o.Code + `","enc":"` + b64u(enc) + `","ciphertext":"` + b64u(ct) + `"}`
	if r := h.intakePost("POST", "/v1/intake/upload", upload); r.status != http.StatusAccepted || strings.TrimSpace(r.body) != "{}" {
		t.Fatalf("upload = %d %s", r.status, r.body)
	}
	rec, err := box.Read(o.ID)
	if err != nil || rec.State != intake.Uploaded || rec.Upload.AgentID != agentID || rec.Upload.AgentAddr != "127.0.0.1" ||
		!bytes.Equal(rec.Upload.Enc, enc) || !bytes.Equal(rec.Upload.Ciphertext, ct) || !rec.UploadedAt.Equal(h.clock()) {
		t.Fatalf("recorded = %+v, %v", rec, err)
	}
	intakeRefused(t, "a second upload", h.intakePost("POST", "/v1/intake/upload", upload), http.StatusConflict, "already_uploaded")

	if r := h.intakePost("POST", "/v1/intake/result", codeBody(o.Code)); r.status != http.StatusOK || strings.TrimSpace(r.body) != `{"state":"uploaded","entries":[],"setup":[]}` {
		t.Fatalf("result while uploaded = %d %s", r.status, r.body)
	}
	err = box.Seal(o.ID, []intake.SealedEntry{{Index: 1, CredentialID: "huggingface", EnvName: "HF_TOKEN", Placeholder: "hf_scro"}},
		[]string{"export HF_HUB_DISABLE_XET=1", "export HF_TOKEN=hf_scro"})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"state":"sealed","entries":[{"index":1,"credential_id":"huggingface","env_name":"HF_TOKEN","placeholder":"hf_scro"}],"setup":["export HF_HUB_DISABLE_XET=1","export HF_TOKEN=hf_scro"]}`
	for range 2 {
		if r := h.intakePost("POST", "/v1/intake/result", codeBody(o.Code)); r.status != http.StatusOK || strings.TrimSpace(r.body) != want {
			t.Fatalf("sealed result = %d %s", r.status, r.body)
		}
	}
	if err := box.Cancel(o.ID); err != nil {
		t.Fatal(err)
	}
	intakeRefused(t, "result after cancel", h.intakePost("POST", "/v1/intake/result", codeBody(o.Code)), http.StatusNotFound, "not_found")

	h.mu.Lock()
	forwarded := len(h.agent)
	h.mu.Unlock()
	if forwarded != 0 || len(h.authorizeCalls()) != 0 {
		t.Fatalf("an intake route reached the gate process: %d agent calls", forwarded)
	}
	if logs := h.logs.String(); strings.Contains(logs, o.Code) || strings.Contains(logs, b64u(pk)) || strings.Contains(logs, b64u(o.ID)) ||
		strings.Contains(logs, b64u(ct)) || !strings.Contains(logs, "path=/v1/intake/upload") {
		t.Fatalf("the request log holds the code, key, id or ciphertext, or lacks the route:\n%s", logs)
	}
}

// TestIntakeRouteRefusals: query strings, other routes and methods, bodies
// that are not strict JSON or over their bound, malformed uploads, and wrong
// codes, of which five close the intake. None reaches the gate process.
func TestIntakeRouteRefusals(t *testing.T) {
	t.Parallel()
	h, box := newIntakeHarness(t)
	o, err := box.Open(p256(t))
	if err != nil {
		t.Fatal(err)
	}
	refuse := func(what, method, target, body string, status int, code string) {
		t.Helper()
		intakeRefused(t, what, h.intakePost(method, target, body), status, code)
	}
	right := codeBody(o.Code)
	refuse("a query string", "POST", "/v1/intake/key?code="+o.Code, right, http.StatusBadRequest, "bad_request")
	refuse("a bare ?", "POST", "/v1/intake/result?", right, http.StatusBadRequest, "bad_request")
	refuse("another route", "POST", "/v1/intake/list", right, http.StatusNotFound, "not_found")
	refuse("a trailing slash", "POST", "/v1/intake/key/", right, http.StatusNotFound, "not_found")
	refuse("a dot segment", "POST", "/v1/intake/../intake/key", right, http.StatusNotFound, "not_found")
	refuse("GET", "GET", "/v1/intake/key", right, http.StatusMethodNotAllowed, "method_not_allowed")
	refuse("a duplicate key", "POST", "/v1/intake/key", `{"code":"`+o.Code+`","code":"`+o.Code+`"}`, http.StatusBadRequest, "bad_request")
	refuse("an unknown member", "POST", "/v1/intake/key", `{"code":"`+o.Code+`","nonce":"x"}`, http.StatusBadRequest, "bad_request")
	refuse("a case-folded member", "POST", "/v1/intake/key", `{"Code":"`+o.Code+`"}`, http.StatusBadRequest, "bad_request")
	refuse("no code", "POST", "/v1/intake/result", `{}`, http.StatusBadRequest, "bad_request")
	refuse("trailing data", "POST", "/v1/intake/result", right+"{}", http.StatusBadRequest, "bad_request")
	refuse("a key body over 1 KiB", "POST", "/v1/intake/key", `{"code":"`+strings.Repeat("A", 1<<10)+`"}`, http.StatusRequestEntityTooLarge, "too_large")
	enc := b64u(p256(t))
	upload := func(code, enc string, ct []byte) string {
		return `{"code":"` + code + `","enc":"` + enc + `","ciphertext":"` + b64u(ct) + `"}`
	}
	refuse("an upload without enc", "POST", "/v1/intake/upload", `{"code":"`+o.Code+`","ciphertext":"AAAA"}`, http.StatusBadRequest, "bad_request")
	refuse("enc of 64 bytes", "POST", "/v1/intake/upload", upload(o.Code, enc[:85], make([]byte, 100)), http.StatusBadRequest, "bad_request")
	refuse("enc in padded base64", "POST", "/v1/intake/upload", upload(o.Code, enc+"=", make([]byte, 100)), http.StatusBadRequest, "bad_request")
	refuse("a 16-byte ciphertext", "POST", "/v1/intake/upload", upload(o.Code, enc, make([]byte, 16)), http.StatusBadRequest, "bad_request")
	refuse("a 64 KiB + 1 ciphertext", "POST", "/v1/intake/upload", upload(o.Code, enc, make([]byte, 64<<10+1)), http.StatusBadRequest, "bad_request")
	refuse("an upload body over 96 KiB", "POST", "/v1/intake/upload", upload(o.Code, enc, make([]byte, 80<<10)), http.StatusRequestEntityTooLarge, "too_large")
	// None of those counted as a wrong code.
	if _, err := box.Key(o.Code); err != nil {
		t.Fatalf("the refusals above counted: %v", err)
	}

	wrong := "0000000000"
	if o.Code == wrong {
		wrong = "1111111111"
	}
	refuse("wrong code 1, key", "POST", "/v1/intake/key", codeBody(wrong), http.StatusNotFound, "not_found")
	refuse("wrong code 2, upload", "POST", "/v1/intake/upload", upload(wrong, enc, make([]byte, 100)), http.StatusNotFound, "not_found")
	refuse("wrong code 3, result", "POST", "/v1/intake/result", codeBody(wrong), http.StatusNotFound, "not_found")
	refuse("wrong code 4, empty", "POST", "/v1/intake/result", codeBody(""), http.StatusNotFound, "not_found")
	if r := h.intakePost("POST", "/v1/intake/key", right); r.status != http.StatusOK {
		t.Fatalf("after four wrong codes: %d %s", r.status, r.body)
	}
	refuse("wrong code 5", "POST", "/v1/intake/key", codeBody(wrong), http.StatusNotFound, "not_found")
	refuse("the right code once closed", "POST", "/v1/intake/key", right, http.StatusNotFound, "not_found")
	if _, err := box.Read(o.ID); err == nil {
		t.Fatal("five wrong codes left the intake open")
	}
	h.mu.Lock()
	forwarded := len(h.agent)
	h.mu.Unlock()
	if forwarded != 0 {
		t.Fatalf("an intake route reached the gate process: %d calls", forwarded)
	}
}

// The intake routes need the agent host's capability token and an unlocked
// vault (proxy D58); their refusals are {error, message} too.
// TestIntakeTokenWithoutCredentials: a capability token with no credentials
// (C138) reaches the intake routes, so scro import can bring in the first
// credential, and a credentialed host gives it none.
func TestIntakeTokenWithoutCredentials(t *testing.T) {
	t.Parallel()
	h, box := newIntakeHarness(t)
	h.state.mu.Lock()
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = []string{}
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	o, err := box.Open(p256(t))
	if err != nil {
		t.Fatal(err)
	}
	if r := h.intakePost("POST", "/v1/intake/key", codeBody(o.Code)); r.status != http.StatusOK {
		t.Fatalf("key = %d %s", r.status, r.body)
	}
	upload := `{"code":"` + o.Code + `","enc":"` + b64u(p256(t)) + `","ciphertext":"` + b64u(bytes.Repeat([]byte{0xa5}, 64)) + `"}`
	if r := h.intakePost("POST", "/v1/intake/upload", upload); r.status != http.StatusAccepted {
		t.Fatalf("upload = %d %s", r.status, r.body)
	}
	if rec, err := box.Read(o.ID); err != nil || rec.State != intake.Uploaded || rec.Upload.AgentID != agentID {
		t.Fatalf("recorded = %+v, %v", rec, err)
	}
	if r := h.get("/repos/o/r", nil); r.status != http.StatusForbidden || len(h.hits()) != 0 || len(h.authorizeCalls()) != 0 {
		t.Fatalf("a credentialed host for a token with no credentials = %d %s, %d upstream hits", r.status, r.body, len(h.hits()))
	}
}

func TestIntakeRouteTokenAndVault(t *testing.T) {
	t.Parallel()
	h, box := newIntakeHarness(t)
	o, err := box.Open(p256(t))
	if err != nil {
		t.Fatal(err)
	}
	conn, resp := h.connect(agentHostName+":443", "")
	conn.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("CONNECT without a token = %d", resp.StatusCode)
	}
	h.state.setUnlocked(false)
	intakeRefused(t, "vault locked", h.intakePost("POST", "/v1/intake/key", codeBody(o.Code)), http.StatusServiceUnavailable, "vault_locked")
	if _, err := box.Key(o.Code); err == nil {
		t.Fatal("the intake outlived the lock")
	}
	h.state.setUnlocked(true)
	o, err = box.Open(p256(t))
	if err != nil {
		t.Fatal(err)
	}
	// A token that expires while its connection is open.
	conn2, br := h.terminated(agentHostName + ":443")
	h.advance(2 * time.Hour)
	body := codeBody(o.Code)
	r := raw(t, conn2, br, fmt.Sprintf("POST /v1/intake/key HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", agentHostName, len(body), body))
	intakeRefused(t, "an expired token", r, http.StatusForbidden, "token_invalid")

	// Without a box the routes answer 404 and still forward nothing.
	plain := newHarness(t)
	intakeRefused(t, "no intake box", plain.intakePost("POST", "/v1/intake/key", codeBody(o.Code)), http.StatusNotFound, "not_found")
	if r := plain.intakePost("GET", "/v1/intake", ""); r.status != http.StatusForbidden || !strings.Contains(r.body, "/v1/agent/ and /v1/intake/") {
		t.Fatalf("/v1/intake without its slash = %d %s", r.status, r.body)
	}
}
