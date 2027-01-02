package admin_test

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

func TestCredentialPutAndPutManyEvictOnReplace(t *testing.T) {
	var evicted []string
	e := fixtureEnv(t, []string{"github"})
	e.onCredentialEvict = func(id string) {
		evicted = append(evicted, id)
	}
	e.open()
	first, vk := e.setUp()
	e.unlock(first, 3600)

	seal := func(id string, secret []byte) ([]byte, string) {
		ct, err := vault.SealCredential(vk, id, secret)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(ct)
		return ct, hex.EncodeToString(sum[:])
	}
	allow := []allowlist.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Path: "/**"}}
	inject := []store.Injection{{Host: "api.example.com", Scheme: store.SchemeBearer}}

	// 1. Initial credential.put (replaces=false) does not fire eviction.
	ct1, sum1 := seal("custom-one", []byte("sk-first-secret-0123456789"))
	e.mustAct(map[string]any{
		"kind":              admin.KindCredentialPut,
		"id":                "custom-one",
		"ciphertext_sha256": sum1,
		"allow":             allow,
		"deny":              []allowlist.Rule{},
		"inject":            inject,
		"gate":              "",
		"group":             "",
		"env":               []string{"ONE_KEY"},
	}, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct1)})
	if len(evicted) != 0 {
		t.Fatalf("evicted on initial credential.put = %v, want empty", evicted)
	}

	// 2. Replacing via credential.put (replaces=true) immediately evicts the id.
	ct1v2, sum1v2 := seal("custom-one", []byte("sk-first-secret-rotated-9876"))
	e.mustAct(map[string]any{
		"kind":              admin.KindCredentialPut,
		"id":                "custom-one",
		"replaces":          true,
		"ciphertext_sha256": sum1v2,
		"allow":             allow,
		"deny":              []allowlist.Rule{},
		"inject":            inject,
		"gate":              "",
		"group":             "",
		"env":               []string{"ONE_KEY"},
	}, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct1v2)})
	if !slices.Equal(evicted, []string{"custom-one"}) {
		t.Fatalf("evicted after credential.put replace = %v, want [custom-one]", evicted)
	}
	evicted = nil

	// 3. credential.put_many evicts only items with replaces=true.
	ct1v3, sum1v3 := seal("custom-one", []byte("sk-first-secret-v3-55555"))
	ct2, sum2 := seal("custom-two", []byte("sk-second-secret-0123456789"))
	e.mustAct(map[string]any{
		"kind": admin.KindCredentialPutMany,
		"credentials": []map[string]any{
			{
				"id":                "custom-one",
				"replaces":          true,
				"ciphertext_sha256": sum1v3,
				"allow":             allow,
				"deny":              []allowlist.Rule{},
				"inject":            inject,
				"gate":              "",
				"group":             "",
				"env":               []string{"ONE_KEY"},
			},
			{
				"id":                "custom-two",
				"replaces":          false,
				"ciphertext_sha256": sum2,
				"allow":             allow,
				"deny":              []allowlist.Rule{},
				"inject":            inject,
				"gate":              "",
				"group":             "",
				"env":               []string{"TWO_KEY"},
			},
		},
	}, first.cred, nil, map[string]any{
		"ciphertexts": []webauthn.Base64URL{webauthn.Base64URL(ct1v3), webauthn.Base64URL(ct2)},
	})
	if !slices.Equal(evicted, []string{"custom-one"}) {
		t.Fatalf("evicted after credential.put_many = %v, want [custom-one]", evicted)
	}
}
