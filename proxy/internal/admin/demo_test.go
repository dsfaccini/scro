package admin_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/keycheck"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// TestDemoVault plays the key beat of the website demo
// through the real admin handler: an unlocked vault with the GitHub
// credential, the tokens of laptop and ci-web, laptop's scro request-key
// openai, and the person storing the key it asks for, which the key check
// finds valid at a fake api.openai.com. It checks the reads the vault page
// makes, and that it records each one (checkPageReads), and with
// SCRO_DEMO_VAULT_FIXTURE set to a path it writes them there for the demo's
// fake backend.
func TestDemoVault(t *testing.T) {
	t.Parallel()
	const secret = "sk-proj-DEMO-not-a-real-key"
	e := newEnvWith(t, []string{"github"})
	e.uiOrigin = "https://scro.example.com"
	e.keyChecker = fakeOpenAI(t, secret)
	e.open()
	first, vaultKey := e.setUp()
	e.unlock(first, 10*3600)
	ct, _ := vault.SealCredential(vaultKey, "github-main", []byte("github_pat_demo"))
	e.mustAct(credentialPut("github-main", ct), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	mint := tokenMint()
	mint["agent_id"], mint["ttl_s"] = "laptop", 30*86400
	laptop := e.mustAct(mint, first.cred, nil, nil)["id"].(string)
	mint["agent_id"], mint["credentials"] = "ci-web", []string{}
	e.mustAct(mint, first.cred, nil, nil)

	asked, _, err := e.keys.Ask("openai", "", nil, keybox.Sender{AgentID: "laptop", TokenID: laptop, AgentAddr: "100.64.0.7"})
	if err != nil {
		t.Fatal(err)
	}
	requestID := base64.RawURLEncoding.EncodeToString(asked.ID)
	// Each read as {status, body}; no passkey offer is open, so their list is empty.
	reads := map[string]any{}
	read := func(key, path string, want int) {
		t.Helper()
		status, body := e.do("GET", path, nil)
		if status != want {
			t.Fatalf("GET %s: %d %v", path, status, body)
		}
		reads[key] = map[string]any{"status": status, "body": body}
	}
	readAll := func(at string) {
		for _, path := range []string{"/v1/status", "/v1/tokens", "/v1/jwt-trusts", "/v1/blocks", "/v1/credentials", "/v1/credential-requests", "/v1/credential-offers", "/v1/machine-offers", "/v1/ssh-targets", "/v1/audit?limit=50&fetch=exclude"} {
			read(at+" "+path, path, 200)
		}
		read(at+" /v1/passkey-offers", "/v1/passkey-offers", 200)
		read(at+" /v1/credential-requests/{id}", "/v1/credential-requests/"+requestID, 200)
	}
	readAll("asked")
	read("/v1/presets", "/v1/presets", 200)
	read("/v1/wrapped-vault-keys", "/v1/wrapped-vault-keys", 200)
	if v := reads["asked /v1/credential-requests/{id}"].(map[string]any)["body"].(map[string]any); v["title"] != "OpenAI" || v["agent_id"] != "laptop" || v["answered"] != false {
		t.Fatalf("the request as the vault page reads it: %v", v)
	}

	const id = "openai-demo0000"
	enc, sealed, _ := vault.SealToKey(e.sealKey(), vault.AddInfo(id), []byte(secret))
	sealedBody := map[string]any{"enc": webauthn.Base64URL(enc), "ciphertext": webauthn.Base64URL(sealed)}
	status, checked := e.do("POST", "/v1/check-key", map[string]any{"preset": "openai", "id": id, "sealed": sealedBody, "env": []string{"OPENAI_API_KEY"}, "request": requestID})
	if status != 200 || checked["status"] != "ok" {
		t.Fatalf("POST /v1/check-key: %d %v", status, checked)
	}
	reads["POST /v1/check-key"] = map[string]any{"status": status, "body": checked}
	add := addAction(id, presets.OpenAI(), enc, sealed, []string{"OPENAI_API_KEY"})
	add["tokens"], add["label"] = []string{laptop}, "demo-label"
	added := e.mustAct(add, first.cred, nil, map[string]any{"sealed": sealedBody})
	reads["credential.add"] = map[string]any{"status": 200, "body": added}
	readAll("stored")
	if v := reads["stored /v1/credential-requests/{id}"].(map[string]any)["body"].(map[string]any); v["answered"] != true || v["credential_id"] != id {
		t.Fatalf("the answered request: %v", v)
	}

	checkPageReads(t, reads)

	if path := os.Getenv("SCRO_DEMO_VAULT_FIXTURE"); path != "" {
		out, err := json.Marshal(map[string]any{"requestId": requestID, "credentialId": id, "reads": reads})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// pageRead matches the vault page's calls that read, api("GET", …),
// readJSON("GET", …) and readList(…), and takes the path: a string, a
// template, or a name.
var pageRead = regexp.MustCompile("\\b(?:(?:api|readJSON)\\(\\s*\"GET\"\\s*,|readList\\()\\s*(?:[\"`](/v1/[^\"`?]*)|(\\w+)|)")

// pathID matches an id in a path: a template's value, or {id} in a key of the
// recorded reads.
var pathID = regexp.MustCompile(`\$?\{[^}]*\}`)

// checkPageReads fails on a read in the vault page's code that has no
// recorded answer, since the demo's vault page breaks on one.
func checkPageReads(t *testing.T, reads map[string]any) {
	t.Helper()
	known := map[string]bool{
		// The demo's backend answers it from the gate's recorded data.
		"/v1/requests/{id}": true,
		// Read only in a flow the demo leaves out.
		"/v1/intakes/{id}":           true,
		"/v1/credential-offers/{id}": true,
		"/v1/pg-target-offers/{id}":  true,
		"/v1/ssh-key-offers/{id}":    true,
		"/v1/ssh-target-offers/{id}": true,
		"/v1/canaries":               true,
	}
	for key := range reads {
		if _, path, ok := strings.Cut(key, "/v1/"); ok {
			path, _, _ = strings.Cut(path, "?")
			known["/v1/"+pathID.ReplaceAllString(path, "{id}")] = true
		}
	}
	files, err := filepath.Glob("assets/*.js")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, file := range files {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range pageRead.FindAllStringSubmatch(string(src), -1) {
			path, name := pathID.ReplaceAllString(m[1], "{id}"), m[2]
			switch {
			case name == "path": // readList itself
			case path == "":
				t.Errorf("%s: %s reads a path this test cannot tell: write the path in the call", file, m[0])
			case !known[path]:
				t.Errorf("%s reads GET %s, which the docs site's demo has no recorded answer for, so the demo's vault page breaks: add the path to readAll in TestDemoVault, or, when the demo never makes the read, to known in checkPageReads", file, path)
			default:
				found++
			}
		}
	}
	if found == 0 {
		t.Error("found no read in the vault page's code: pageRead no longer matches how it reads")
	}
}

// fakeOpenAI is the proxy's key checker with every dial sent to a fake
// api.openai.com, whose certificate a CA of the test's own issues: it lists
// models for key and refuses any other.
func fakeOpenAI(t *testing.T, key string) *keycheck.Checker {
	t.Helper()
	upstream, err := loadAdminTestCA(t, t.TempDir(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "api.openai.com" || r.URL.Path != "/v1/models" || r.Header.Get("Authorization") != "Bearer "+key {
			http.Error(w, `{"error":{"code":"invalid_api_key"}}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[]}`))
	}))
	srv.TLS = &tls.Config{GetCertificate: upstream.GetCertificate}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	return keycheck.New(keycheck.Options{UpstreamRoots: roots, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, srv.Listener.Addr().String())
	}})
}
