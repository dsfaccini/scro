package admin_test

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// providers answers the key hint's provider reads as GitHub and Cloudflare
// do, for an account token on Cloudflare, and records each request.
type providers struct {
	seen []string
}

const (
	cfAccount = "0123456789abcdef0123456789abcdef"
	cfTokenID = "fedcba9876543210fedcba9876543210"
)

func (p *providers) RoundTrip(r *http.Request) (*http.Response, error) {
	p.seen = append(p.seen, r.Method+" "+r.URL.Host+r.URL.RequestURI()+" "+r.Header.Get("Authorization"))
	answer := func(code int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}, nil
	}
	switch r.URL.Host + r.URL.Path {
	case "api.github.com/user":
		return answer(200, `{"login":"octocat","id":1}`)
	case "api.cloudflare.com/client/v4/user/tokens/verify":
		return answer(401, `{"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}]}`)
	case "api.cloudflare.com/client/v4/accounts":
		return answer(200, `{"success":true,"result":[{"id":"`+cfAccount+`","name":"x"}]}`)
	case "api.cloudflare.com/client/v4/accounts/" + cfAccount + "/tokens/verify":
		return answer(200, `{"success":true,"result":{"id":"`+cfTokenID+`","status":"active"}}`)
	}
	return answer(404, `{}`)
}

// TestKeyHint (C472): a stored key keeps the last 4 characters of a
// high-entropy secret and the provider's own id, which the credential read
// serves; a short secret keeps none; the record MACs verify.
func TestKeyHint(t *testing.T) {
	t.Parallel()
	p := &providers{}
	e := newEnv(t)
	e.hintClient = &http.Client{Transport: p}
	e.open()
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	put := func(a map[string]any, id, secret string) {
		t.Helper()
		ct, _ := vault.SealCredential(vaultKey, id, []byte(secret))
		a["ciphertext_sha256"] = credentialPut(id, ct)["ciphertext_sha256"]
		e.mustAct(a, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	}
	ghSecret := "ghp_" + strings.Repeat("a", 32) + "Wx9z"
	put(credentialPut("github-main", nil), "github-main", ghSecret)
	cfSecret := strings.Repeat("c", 36) + "Q7rT"
	put(presetPut("cloudflare", presets.Cloudflare(), nil, []string{"CLOUDFLARE_API_TOKEN"}), "cloudflare", cfSecret)
	put(presetPut("short", presets.OpenAI(), nil, []string{"OPENAI_API_KEY"}), "short", "sk-short")

	want := map[string]store.KeyHint{
		"github-main": {Last4: "Wx9z", ProviderID: "octocat"},
		"cloudflare":  {Last4: "Q7rT", ProviderID: cfTokenID},
		"short":       {},
	}
	for _, c := range e.store.Snapshot().Credentials {
		if c.Hint != want[c.ID] {
			t.Errorf("%s: hint %+v, want %+v", c.ID, c.Hint, want[c.ID])
		}
	}
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatalf("state with hints: %v", err)
	}
	_, resp := e.do("GET", "/v1/credentials", nil)
	served := map[string]any{}
	for _, c := range resp["credentials"].([]any) {
		m := c.(map[string]any)
		served[m["id"].(string)] = m["hint"]
	}
	if h := served["cloudflare"].(map[string]any); h["last4"] != "Q7rT" || h["provider_id"] != cfTokenID {
		t.Errorf("credential read serves cloudflare's hint as %v", h)
	}
	wantSeen := []string{
		"GET api.github.com/user token " + ghSecret,
		"GET api.cloudflare.com/client/v4/user/tokens/verify Bearer " + cfSecret,
		"GET api.cloudflare.com/client/v4/accounts?per_page=2 Bearer " + cfSecret,
		"GET api.cloudflare.com/client/v4/accounts/" + cfAccount + "/tokens/verify Bearer " + cfSecret,
	}
	if strings.Join(p.seen, "\n") != strings.Join(wantSeen, "\n") {
		t.Errorf("provider reads:\n%s\nwant:\n%s", strings.Join(p.seen, "\n"), strings.Join(wantSeen, "\n"))
	}
	for _, out := range append(e.responses, e.logs.String()) {
		for _, secret := range []string{ghSecret, cfSecret} {
			if strings.Contains(out, secret) {
				t.Fatal("a response or the log holds a secret")
			}
		}
	}
}

// TestKeyHintKeptByRuleEdits: an edit that keeps the secret keeps its hint.
func TestKeyHintKeptByRuleEdits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	secret := "ghp_" + strings.Repeat("b", 32) + "k3Y4"
	ct, _ := vault.SealCredential(vaultKey, "github-main", []byte(secret))
	e.mustAct(credentialPut("github-main", ct), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	e.mustAct(map[string]any{"kind": "credential.set_label", "id": "github-main", "label": "Work"}, first.cred, nil, nil)
	e.mustAct(map[string]any{"kind": "credential.set_env", "id": "github-main", "env": []string{"GITHUB_TOKEN"}}, first.cred, nil, nil)
	c, _ := e.store.Credential("github-main")
	if c.Hint != (store.KeyHint{Last4: "k3Y4"}) {
		t.Fatalf("hint after label and placeholder edits: %+v", c.Hint)
	}
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatal(err)
	}
}
