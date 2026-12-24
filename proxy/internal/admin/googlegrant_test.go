package admin_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const (
	wsClient = "ws.apps.googleusercontent.com"
	gmailAPI = "https://www.googleapis.com/auth/gmail.modify"
)

// googleSignIn answers the token refresh of a Google sign-in.
type googleSignIn struct {
	status        int
	email, scopes string
}

func (g *googleSignIn) RoundTrip(r *http.Request) (*http.Response, error) {
	body := "{}"
	if r.URL.Host == "oauth2.googleapis.com" {
		claims, _ := json.Marshal(map[string]any{"aud": wsClient, "email": g.email, "email_verified": true})
		token := map[string]any{"access_token": "ya29.x", "expires_in": 3599, "token_type": "Bearer", "scope": g.scopes,
			"id_token": "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".sig"}
		b, _ := json.Marshal(token)
		body = string(b)
	}
	return &http.Response{StatusCode: g.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// TestGoogleWorkspaceStore: a sign-in is stored with the account and scopes
// Google names, only when they are the offer's and hold no cloud-platform, and
// is replaced only by one of the same account.
func TestGoogleWorkspaceStore(t *testing.T) {
	t.Parallel()
	google := &googleSignIn{status: 200, email: "ana@example.com", scopes: "openid " + gmailAPI + " openid"}
	e := newEnv(t)
	e.hintClient = &http.Client{Transport: google}
	e.open()
	first, _ := e.setUp()
	e.unlock(first, 3600)
	pk := e.sealKey()
	root := func(kind string) []byte {
		return []byte(`{"type":"` + kind + `","client_id":"` + wsClient + `","client_secret":"s","refresh_token":"1//real"}`)
	}
	next := byte(10)
	offer := func(account, replaces string, scopes ...string) ([]byte, []byte, []byte) {
		t.Helper()
		next++
		id := bytes.Repeat([]byte{next}, 16)
		named := keybox.GoogleRoot{Type: "authorized_user", ClientID: wsClient, Account: account, Scopes: scopes}
		if err := named.Check("googleworkspace"); err != nil {
			t.Fatal(err)
		}
		enc, ct, _ := vault.SealToKey(pk, vault.OfferInfo(id, "google-workspace"), root("authorized_user"))
		if _, err := e.keys.Send(keybox.Offer{ID: id, Preset: "google-workspace", GoogleRoot: &named, Replaces: replaces, Enc: enc, Ciphertext: ct,
			SealedSHA256: vault.SealedSHA256(enc, ct)}, vault.OfferCode); err != nil {
			t.Fatal(err)
		}
		return id, enc, ct
	}
	const id = "google-workspace-k3n9x2ab"
	add := func(account string, scopes ...string) (int, map[string]any) {
		offerID, enc, ct := offer(account, "", scopes...)
		a := addAction(id, presets.GoogleWorkspace(), enc, ct, []string{"GOG_ACCESS_TOKEN"})
		a["offer"] = webauthn.Base64URL(offerID)
		return e.tryAct(a, first.cred, nil)
	}
	refused := func(what, want string, status int, resp map[string]any) {
		t.Helper()
		wantError(t, what, status, resp, 400, "bad_request")
		if msg, _ := resp["message"].(string); !strings.Contains(msg, want) {
			t.Fatalf("%s: message %q lacks %q", what, msg, want)
		}
		if c, ok := e.store.Credential(id); ok && c.GoogleGrant.Account != "ana@example.com" {
			t.Fatalf("%s: stored %+v", what, c)
		}
	}

	status, resp := add("eve@example.com", gmailAPI, "openid")
	refused("another account", "another account or other scopes", status, resp)
	status, resp = add("ana@example.com", "openid")
	refused("other scopes", "another account or other scopes", status, resp)
	google.scopes = "openid https://www.googleapis.com/auth/cloud-platform"
	status, resp = add("ana@example.com", "openid")
	refused("cloud-platform", "cloud-platform", status, resp)
	google.scopes, google.email = "openid "+gmailAPI, ""
	status, resp = add("ana@example.com", gmailAPI, "openid")
	refused("no account", "openid and email", status, resp)
	google.email, google.status = "ana@example.com", 400
	status, resp = add("ana@example.com", gmailAPI, "openid")
	refused("a refused root", "Google refused this sign-in", status, resp)
	google.status = 200
	if status, resp = add("ana@example.com", gmailAPI, "openid"); status != 200 {
		t.Fatalf("add: %d %v", status, resp)
	}
	c, _ := e.store.Credential(id)
	if c.Gate != "googleworkspace" || c.GoogleGrant == nil || c.GoogleGrant.Account != "ana@example.com" || !slices.Equal(c.GoogleGrant.Scopes, []string{gmailAPI, "openid"}) {
		t.Fatalf("stored %+v", c)
	}
	_, list := e.do("GET", "/v1/credentials", nil)
	if grant, _ := list["credentials"].([]any)[0].(map[string]any)["google_grant"].(map[string]any); grant["account"] != "ana@example.com" {
		t.Fatalf("credential view %v", list)
	}

	replace := func(account string) (int, map[string]any) {
		offerID, enc, ct := offer(account, id, gmailAPI, "openid")
		sum := vault.SealedSHA256(enc, ct)
		return e.tryAct(map[string]any{"kind": admin.KindCredentialReplace, "id": id, "offer": webauthn.Base64URL(offerID),
			"sealed_sha256": hex.EncodeToString(sum[:])}, first.cred, nil)
	}
	google.email = "eve@example.com"
	status, resp = replace("eve@example.com")
	refused("a replacement of another account", "add it as a new credential", status, resp)
	google.email = "ana@example.com"
	if status, resp = replace("ana@example.com"); status != 200 {
		t.Fatalf("replace: %d %v", status, resp)
	}
}
