package admin_test

import (
	"bytes"
	"reflect"
	"slices"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// TestCredentialDeleteDropsItFromTokens (C463): deleting a credential drops
// its id from every token that lists it, with the token's record MAC sealed
// again, and leaves every other token as it was.
func TestCredentialDeleteDropsItFromTokens(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	gh, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	e.mustAct(credentialPut("github-main", gh), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(gh)})
	oai, _ := vault.SealCredential(vaultKey, "openai", []byte("sk-x"))
	e.mustAct(presetPut("openai", presets.OpenAI(), oai, []string{"OPENAI_API_KEY"}), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(oai)})
	mint := func(credentials ...string) store.Token {
		t.Helper()
		a := tokenMint()
		a["credentials"] = credentials
		id, _, err := store.ParseToken(e.mustAct(a, first.cred, nil, nil)["token"].(string))
		if err != nil {
			t.Fatal(err)
		}
		tok, _ := e.store.Token(id)
		return tok
	}
	both := mint("github-main", "openai")
	other := mint("openai")

	e.mustAct(map[string]any{"kind": admin.KindCredentialDelete, "id": "github-main"}, first.cred, nil, nil)
	dropped, _ := e.store.Token(both.ID)
	if !slices.Equal(dropped.Credentials, []string{"openai"}) {
		t.Fatalf("token credentials after the delete = %v, want [openai]", dropped.Credentials)
	}
	same := dropped
	same.Credentials, same.MAC = both.Credentials, both.MAC
	if !reflect.DeepEqual(same, both) || bytes.Equal(dropped.MAC, both.MAC) {
		t.Fatal("the delete changed more of the token than its credentials and record MAC")
	}
	if err := store.CheckTokenMAC(e.vault, dropped); err != nil {
		t.Fatalf("token MAC after the delete: %v", err)
	}
	if kept, _ := e.store.Token(other.ID); !reflect.DeepEqual(kept, other) {
		t.Fatal("the delete changed a token that did not list the credential")
	}
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatalf("state after the delete: %v", err)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
}
