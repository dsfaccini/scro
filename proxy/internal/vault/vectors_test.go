package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// The vector file pins docs/formats.md for the vault page JavaScript as well as
// for Go. Regenerate with: go test ./internal/vault -run TestVectors -update
var update = flag.Bool("update", false, "rewrite docs/testdata/vectors.json")

const vectorPath = "../../docs/testdata/vectors.json"

type vaultVectors struct {
	PRFOutput            webauthn.Base64URL `json:"prf_output"`
	KEK                  webauthn.Base64URL `json:"kek"`
	VaultKey             webauthn.Base64URL `json:"vault_key"`
	WrapNonce            webauthn.Base64URL `json:"wrap_nonce"`
	WrappedVaultKey      webauthn.Base64URL `json:"wrapped_vault_key"`
	CheckNonce           webauthn.Base64URL `json:"check_nonce"`
	VaultCheck           webauthn.Base64URL `json:"vault_check"`
	CredentialID         string             `json:"credential_id"`
	Secret               string             `json:"secret"`
	CredentialNonce      webauthn.Base64URL `json:"credential_nonce"`
	CredentialCiphertext webauthn.Base64URL `json:"credential_ciphertext"`
}

type actionVector struct {
	Name      string             `json:"name"`
	Input     string             `json:"input"`
	Canonical string             `json:"canonical"`
	Nonce     webauthn.Base64URL `json:"nonce"`
	Challenge webauthn.Base64URL `json:"challenge"`
}

// passkeyMACVector is the record MAC the vault page computes for the first
// passkey at setup (docs/formats.md, "Record MAC"), under the vault vectors' vault key.
type passkeyMACVector struct {
	CredentialID    webauthn.Base64URL `json:"credential_id"`
	Name            string             `json:"name"`
	PublicKey       webauthn.Base64URL `json:"public_key"`
	Alg             int                `json:"alg"`
	PRFSalt         webauthn.Base64URL `json:"prf_salt"`
	WrappedVaultKey webauthn.Base64URL `json:"wrapped_vault_key"`
	// BackupEligible is the record's BE flag; absent as on a record stored
	// before it was read (C280).
	BackupEligible *bool              `json:"backup_eligible,omitempty"`
	MACMessage     string             `json:"mac_message"`
	RecordMAC      webauthn.Base64URL `json:"record_mac"`
}

// putManyVector pins credential.put_many as the vault page builds it: items in
// the order the page holds them, each sealed under the vault vectors' vault
// key, then the canonical action (items sorted by id), its ciphertexts in
// action order, and the challenge.
type putManyVector struct {
	Items       []putManyVectorItem  `json:"items"`
	Canonical   string               `json:"canonical"`
	Ciphertexts []webauthn.Base64URL `json:"ciphertexts"`
	Nonce       webauthn.Base64URL   `json:"nonce"`
	Challenge   webauthn.Base64URL   `json:"challenge"`
}

type putManyVectorItem struct {
	ID         string             `json:"id"`
	Secret     string             `json:"secret"`
	SealNonce  webauthn.Base64URL `json:"seal_nonce"`
	Ciphertext webauthn.Base64URL `json:"ciphertext"`
	Allow      json.RawMessage    `json:"allow"`
	Deny       json.RawMessage    `json:"deny"`
	Inject     json.RawMessage    `json:"inject"`
	Gate       string             `json:"gate"`
	Group      string             `json:"group"`
	Env        []string           `json:"env"`
	Replaces   bool               `json:"replaces"`
}

type vectorFile struct {
	Comment    string           `json:"comment"`
	Vault      vaultVectors     `json:"vault"`
	Actions    []actionVector   `json:"actions"`
	PasskeyMAC passkeyMACVector `json:"passkey_mac"`
	// PasskeyMACSynced is PasskeyMAC's passkey with backup_eligible true.
	PasskeyMACSynced passkeyMACVector `json:"passkey_mac_synced"`
	PutMany          putManyVector    `json:"put_many"`
	AppPairing       appPairingVector `json:"app_pairing"`
}

// appPairingVector pins a scro app passkey's pairing (docs/formats.md,
// "Passkey offers" and "Vault crypto"): the offer challenge over the unwrap
// key, and the vault key sealed to it with the ephemeral key pair
// DeriveKeyPair(ephemeral_ikm), whose private half is ephemeral_sk and public
// half the first 65 bytes of wrapped_vault_key. The app opens
// wrapped_vault_key with unwrap_sk; the vault page seals with the same
// ephemeral key in its test.
type appPairingVector struct {
	OfferID         webauthn.Base64URL `json:"offer_id"`
	CredentialID    webauthn.Base64URL `json:"credential_id"`
	Name            string             `json:"name"`
	PublicKey       webauthn.Base64URL `json:"public_key"`
	Alg             int                `json:"alg"`
	UnwrapIKM       webauthn.Base64URL `json:"unwrap_ikm"`
	UnwrapSK        webauthn.Base64URL `json:"unwrap_sk"`
	UnwrapKey       webauthn.Base64URL `json:"unwrap_key"`
	Challenge       webauthn.Base64URL `json:"challenge"`
	Code            string             `json:"code"`
	VaultKey        webauthn.Base64URL `json:"vault_key"`
	Info            string             `json:"info"`
	EphemeralIKM    webauthn.Base64URL `json:"ephemeral_ikm"`
	EphemeralSK     webauthn.Base64URL `json:"ephemeral_sk"`
	WrappedVaultKey webauthn.Base64URL `json:"wrapped_vault_key"`
	MACMessage      string             `json:"mac_message"`
	RecordMAC       webauthn.Base64URL `json:"record_mac"`
}

func buildPutManyVector(t *testing.T, vaultKey []byte) putManyVector {
	t.Helper()
	item := func(id, host, inject string, n byte, env ...string) putManyVectorItem {
		return putManyVectorItem{
			ID: id, Secret: "sk-" + id + "-testvector", SealNonce: seq(n, 12),
			Allow:  json.RawMessage(`[{"host":"` + host + `","methods":["*"],"path":"/v1/**"}]`),
			Deny:   json.RawMessage(`[{"host":"` + host + `","methods":["*"],"path":"/v1/organization/**"}]`),
			Inject: json.RawMessage(`[{"host":"` + host + `",` + inject + `}]`),
			Env:    append([]string{}, env...),
		}
	}
	// The page holds env names in any order; the action carries them sorted.
	v := putManyVector{
		Items: []putManyVectorItem{
			item("openai", "api.openai.com", `"scheme":"bearer"`, 0xa0, "OPENAI_API_KEY"),
			item("gemini", "generativelanguage.googleapis.com", `"name":"x-goog-api-key","scheme":"header"`, 0xb0, "GOOGLE_API_KEY", "GEMINI_API_KEY"),
			item("anthropic", "api.anthropic.com", `"name":"x-api-key","scheme":"header"`, 0xc0),
		},
		Nonce: seq(0x11, 32),
	}
	v.Items[1].Replaces = true
	byID := map[string]int{}
	ids := []string{}
	for i := range v.Items {
		it := &v.Items[i]
		ct, err := sealCredential(bytes.NewReader(it.SealNonce), vaultKey, it.ID, []byte(it.Secret))
		if err != nil {
			t.Fatal(err)
		}
		it.Ciphertext = ct
		byID[it.ID] = i
		ids = append(ids, it.ID)
	}
	slices.Sort(ids)
	creds := []map[string]any{}
	for _, id := range ids {
		it := v.Items[byID[id]]
		sum := sha256.Sum256(it.Ciphertext)
		creds = append(creds, map[string]any{
			"id": it.ID, "ciphertext_sha256": hex.EncodeToString(sum[:]), "allow": it.Allow, "deny": it.Deny,
			"inject": it.Inject, "gate": it.Gate, "group": it.Group, "env": append([]string{}, slices.Sorted(slices.Values(it.Env))...), "replaces": it.Replaces,
		})
		v.Ciphertexts = append(v.Ciphertexts, it.Ciphertext)
	}
	raw, err := json.Marshal(map[string]any{"kind": "credential.put_many", "credentials": creds})
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := webauthn.CanonicalAction(raw)
	if err != nil {
		t.Fatal(err)
	}
	v.Canonical = string(canonical)
	if v.Challenge, err = webauthn.ChallengeFor(canonical, v.Nonce); err != nil {
		t.Fatal(err)
	}
	return v
}

func seq(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func buildVectors(t *testing.T) vectorFile {
	t.Helper()
	must := func(b []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	v := vaultVectors{
		PRFOutput:       seq(0x00, 32),
		VaultKey:        seq(0x20, 32),
		WrapNonce:       seq(0x40, 12),
		CheckNonce:      seq(0x50, 12),
		CredentialNonce: seq(0x60, 12),
		CredentialID:    "github-main",
		Secret:          "ghp_testvector0000000000000000000000",
	}
	v.KEK = must(DeriveKEK(v.PRFOutput))
	v.WrappedVaultKey = must(wrapVaultKey(bytes.NewReader(v.WrapNonce), v.KEK, v.VaultKey))
	v.VaultCheck = must(sealVaultCheck(bytes.NewReader(v.CheckNonce), v.VaultKey))
	v.CredentialCiphertext = must(sealCredential(bytes.NewReader(v.CredentialNonce), v.VaultKey, v.CredentialID, []byte(v.Secret)))

	inputs := []struct{ name, input string }{
		{"vault.unlock", `{ "kind": "vault.unlock", "duration_s": 3600 }`},
		{"vault.lock", `{"kind":"vault.lock"}`},
		{"passkey.add", `{"name":"Dave's <laptop> & phone é😀` + " " + `","kind":"passkey.add","alg":-7,` +
			`"credential_id":"AQIDBA","public_key":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE","prf_salt":"BQYHCA","wrapped_vault_key":"CQoLDA"}`},
		{"credential.put", `{"kind":"credential.put","id":"github-main","ciphertext_sha256":"00ff",` +
			`"allow":[{"path":"/repos/*/*/pulls/**","methods":["GET","POST"],"host":"api.github.com"}],` +
			`"deny":[],"inject":[{"scheme":"token","host":"api.github.com"}],"gate":"github","group":"github","env":["GH_TOKEN"]}`},
		{"token.mint", `{"kind":"token.mint","agent_id":"laptop\tagent\u0001","credentials":["github-main"],"ttl_s":86400,"source_cidrs":["203.0.113.0/24"]}`},
		{"token.renew", `{"ttl_s":604800,"kind":"token.renew","id":"AAECAwQFBgc"}`},
		{"token.set_credentials", `{"credentials":["github-main","openai"],"kind":"token.set_credentials","id":"AAECAwQFBgc"}`},
		{"credential.set_folder", `{"kind":"credential.set_folder","ids":["anthropic","openai"],"folder":"Work keys é"}`},
		{"token.set_label", `{"label":"Laptop · Claude","kind":"token.set_label","id":"AAECAwQFBgc"}`},
		{"token.set_cidrs", `{"source_cidrs":["127.0.0.1/32","::1/128"],"kind":"token.set_cidrs","id":"AAECAwQFBgc"}`},
		{"credential.set_label", `{"label":"acme org · rotates in March","kind":"credential.set_label","id":"github-k3n9x2ab"}`},
		{"credential.put label", `{"kind":"credential.put","id":"github-k3n9x2ab","ciphertext_sha256":"00ff",` +
			`"allow":[{"path":"/repos/*/*/pulls/**","methods":["GET","POST"],"host":"api.github.com"}],` +
			`"deny":[],"inject":[{"scheme":"token","host":"api.github.com"}],"gate":"github","group":"github","env":["GH_TOKEN"],"label":"acme org"}`},
		{"credential.put replaces", `{"replaces":true,"kind":"credential.put","id":"github-k3n9x2ab","ciphertext_sha256":"00ff",` +
			`"allow":[{"path":"/repos/*/*/pulls/**","methods":["GET","POST"],"host":"api.github.com"}],` +
			`"deny":[],"inject":[{"scheme":"token","host":"api.github.com"}],"gate":"github","group":"github","env":["GH_TOKEN"]}`},
		{"token.set_alerts", `{"alerts_s":[86400,14400],"kind":"token.set_alerts","id":"AAECAwQFBgc"}`},
		{"credential.set_rules", `{"inject":[{"scheme":"bearer","host":"api.cloudflare.com"}],"kind":"credential.set_rules","id":"cloudflare-k3n9x2ab",` +
			`"deny":[{"path":"/client/v4/user/tokens","methods":["POST"],"host":"api.cloudflare.com"}],` +
			`"allow":[{"path":"/client/v4/**","methods":["*"],"host":"api.cloudflare.com"}]}`},
		{"credential.set_env", `{"kind":"credential.set_env","id":"cloudflare-k3n9x2ab","env":["CF_API_TOKEN","CLOUDFLARE_API_TOKEN"]}`},
		{"credential.add", `{"kind":"credential.add","id":"typesafe-k3n9x2ab","sealed_sha256":"00ff",` +
			`"allow":[{"path":"/v1/systemone","methods":["POST"],"host":"api.typesafe.ai"},{"path":"/v1/models","methods":["GET"],"host":"api.typesafe.ai"}],` +
			`"deny":[],"inject":[{"scheme":"bearer","host":"api.typesafe.ai"}],"gate":"","group":"","env":["TYPESAFE_API_KEY"],` +
			`"placeholder":"scro-typesafe-k3n9x2ab","tokens":["AAECAwQFBgc"],"offer":"AAECAwQFBgcICQoLDA0ODw"}`},
		{"credential.set_tokens", `{"remove":[{"stamp":"f0e0d0c0b0a090807060504030201000","id":"BBECAwQFBgc"}],"kind":"credential.set_tokens","id":"openai",` +
			`"add":[{"stamp":"000102030405060708090a0b0c0d0e0f","id":"AAECAwQFBgc"}]}`},
		{"credential.set_rules gate", `{"inject":[{"scheme":"bearer","host":"api.cloudflare.com"}],"kind":"credential.set_rules","id":"cloudflare-k3n9x2ab",` +
			`"group":"cloudflare","gate":"cloudflare","deny":[],"allow":[{"path":"/client/v4/**","methods":["*"],"host":"api.cloudflare.com"}]}`},
	}
	var actions []actionVector
	for i, in := range inputs {
		nonce := seq(byte(0x80+i*0x10), 32)
		actions = append(actions, actionVector{
			Name:      in.name,
			Input:     in.input,
			Canonical: string(must(webauthn.CanonicalAction([]byte(in.input)))),
			Nonce:     nonce,
			Challenge: must(webauthn.ChallengeFor([]byte(in.input), nonce)),
		})
	}
	pk := store.Passkey{
		CredentialID: seq(0x01, 16), Name: "Dave's <phone> & é😀", PublicKey: seq(0x30, 91), Alg: -7,
		PRFSalt: seq(0x70, 32), WrappedVaultKey: v.WrappedVaultKey,
	}
	msg := must(pk.MACMessage())
	macKey := must(deriveRecordMACKey(v.VaultKey))
	pkVector := passkeyMACVector{
		CredentialID: pk.CredentialID, Name: pk.Name, PublicKey: pk.PublicKey, Alg: pk.Alg,
		PRFSalt: pk.PRFSalt, WrappedVaultKey: pk.WrappedVaultKey,
		MACMessage: string(msg), RecordMAC: recordMAC(macKey, msg),
	}
	synced := true
	pk.BackupEligible = &synced
	msg = must(pk.MACMessage())
	syncedVector := pkVector
	syncedVector.BackupEligible, syncedVector.MACMessage, syncedVector.RecordMAC = &synced, string(msg), recordMAC(macKey, msg)
	return vectorFile{
		AppPairing:       buildAppPairingVector(t, v.VaultKey),
		PasskeyMAC:       pkVector,
		PasskeyMACSynced: syncedVector,
		PutMany:          buildPutManyVector(t, v.VaultKey),
		Comment: "Test vectors for docs/formats.md. Binary values are base64url without padding. " +
			"Generated by internal/vault/vectors_test.go; the admin page JavaScript must reproduce every output.",
		Vault:   v,
		Actions: actions,
	}
}

func buildAppPairingVector(t *testing.T, vaultKey []byte) appPairingVector {
	t.Helper()
	a := appPairingVector{
		OfferID: seq(0x00, webauthn.OfferIDSize), CredentialID: seq(0x01, 16), Name: "scro app · iPhone",
		PublicKey: seq(0x30, 91), Alg: -7, UnwrapIKM: seq(0xa0, 32), VaultKey: vaultKey, EphemeralIKM: seq(0xc0, 32),
	}
	sk, err := sealKEM.DeriveKeyPair(a.UnwrapIKM)
	if err != nil {
		t.Fatal(err)
	}
	if a.UnwrapSK, err = sk.Bytes(); err != nil {
		t.Fatal(err)
	}
	a.UnwrapKey = sk.PublicKey().Bytes()
	a.Challenge = webauthn.OfferChallenge(a.OfferID, a.PublicKey, a.UnwrapKey)
	a.Code = webauthn.OfferCode(a.Challenge)
	a.Info = string(AppVaultKeyInfo(a.CredentialID))
	ske, err := sealKEM.DeriveKeyPair(a.EphemeralIKM)
	if err != nil {
		t.Fatal(err)
	}
	if a.EphemeralSK, err = ske.Bytes(); err != nil {
		t.Fatal(err)
	}
	enc, ct := fixedSeal(t, a.UnwrapKey, a.EphemeralIKM, a.Info, string(vaultKey))
	a.WrappedVaultKey = append(enc, ct...)
	opened, err := OpenAppVaultKey(sk, a.CredentialID, a.WrappedVaultKey)
	if err != nil || !bytes.Equal(opened, vaultKey) {
		t.Fatalf("the sealed vault key opens to %x, %v", opened, err)
	}
	be := false
	pk := store.Passkey{
		CredentialID: a.CredentialID, Name: a.Name, PublicKey: a.PublicKey, Alg: a.Alg,
		UnwrapKey: a.UnwrapKey, WrappedVaultKey: a.WrappedVaultKey, BackupEligible: &be,
	}
	msg, err := pk.MACMessage()
	if err != nil {
		t.Fatal(err)
	}
	macKey, err := deriveRecordMACKey(vaultKey)
	if err != nil {
		t.Fatal(err)
	}
	a.MACMessage, a.RecordMAC = string(msg), recordMAC(macKey, msg)
	return a
}

func TestVectors(t *testing.T) {
	vf := buildVectors(t)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(vf); err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(vectorPath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	onDisk, err := os.ReadFile(vectorPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, buf.Bytes()) {
		t.Fatalf("%s differs from what the Go code produces; regenerate with -update and review the diff", vectorPath)
	}

	// The proxy process side opens what the vectors seal.
	var file vectorFile
	if err := json.Unmarshal(onDisk, &file); err != nil {
		t.Fatal(err)
	}
	vv := file.Vault
	key, err := UnwrapVaultKey(vv.KEK, vv.WrappedVaultKey)
	if err != nil || !bytes.Equal(key, vv.VaultKey) {
		t.Fatalf("unwrap vector = %x, %v", key, err)
	}
	v := New(vv.VaultCheck, SystemClock(), nil)
	if err := v.Unlock(vv.VaultKey, time.Minute); err != nil {
		t.Fatalf("vector vault key does not open the vector vault check: %v", err)
	}
	defer v.Lock(EventLock)
	secret, err := v.openUnverified(vv.CredentialID, vv.CredentialCiphertext)
	if err != nil || string(secret) != vv.Secret {
		t.Fatalf("open vector credential = %q, %v", secret, err)
	}
	for _, it := range file.PutMany.Items {
		if secret, err := v.openUnverified(it.ID, it.Ciphertext); err != nil || string(secret) != it.Secret {
			t.Fatalf("open put_many vector %s = %q, %v", it.ID, secret, err)
		}
	}
}
