package admin_test

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// flyPut is a credential.put of the preset fly.
func flyPut(id string, ciphertext []byte) map[string]any {
	sum := sha256.Sum256(ciphertext)
	p := presets.Fly()
	return map[string]any{
		"kind":              admin.KindCredentialPut,
		"id":                id,
		"ciphertext_sha256": hex.EncodeToString(sum[:]),
		"allow":             p.Allow,
		"deny":              p.Deny,
		"inject":            p.Inject,
		"gate":              p.Gate,
		"group":             "",
		"env":               p.Env,
	}
}

// TestCredentialPutFly: credential.put stores a Fly token as its macaroons
// without the scheme word, which the flyv1 injection writes and the
// registry's basic injection must not send, and refuses any other secret
// once it opens (docs/design/fly.md §5.1). A flyv1 injection takes no name.
func TestCredentialPutFly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 600)
	put := func(id, secret string, edit func(map[string]any)) (int, map[string]any) {
		ct, err := vault.SealCredential(vaultKey, id, []byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		a := flyPut(id, ct)
		if edit != nil {
			edit(a)
		}
		return e.act(a, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	}
	for name, secret := range map[string]string{
		"the FlyV1 scheme word": "FlyV1 fm2_permission,fm2_discharge",
		"a bearer scheme word":  "Bearer fm2_permission",
		"a space after a comma": "fm2_permission, fm2_discharge",
		"a legacy user token":   "1a2b3c4d5e6f",
		"the placeholder":       "scro",
	} {
		status, resp := put("fly-main", secret, nil)
		wantError(t, name, status, resp, 400, "bad_request")
		if msg, _ := resp["message"].(string); !strings.Contains(msg, "not a Fly token") {
			t.Errorf("%s: message %q", name, msg)
		}
	}
	named := flyPut("fly-main", []byte("x"))
	named["inject"] = []store.Injection{{Host: "api.fly.io", Scheme: store.SchemeFlyV1, Name: "x"}, {Host: "api.machines.dev", Scheme: store.SchemeFlyV1}, {Host: "registry.fly.io", Scheme: store.SchemeBasic, Name: "x"}}
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": named})
	wantError(t, "flyv1 with a name", status, resp, 400, "bad_request")
	if status, resp := put("fly-main", "fm2_permission,fm2_discharge", nil); status != 200 {
		t.Fatalf("put: %d %v", status, resp)
	}
	creds := e.store.Snapshot().Credentials
	if len(creds) != 1 || creds[0].Gate != "fly" || creds[0].Inject[0].Scheme != store.SchemeFlyV1 {
		t.Fatalf("stored %+v", creds)
	}
	for _, out := range append(e.responses, e.logs.String()) {
		if strings.Contains(out, "fm2_permission") {
			t.Fatalf("a response or the log names the token: %s", out)
		}
	}
}
