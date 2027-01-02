package admin_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/sshkey"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

func testSSHKey(t *testing.T) (*sshkey.PublicKey, []byte) {
	t.Helper()
	key, err := sshkey.Generate(sshkey.DefaultType)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	file, err := key.MarshalOpenSSH("me@laptop")
	if err != nil {
		t.Fatal(err)
	}
	return key.Public(), file
}

func sshTarget(t *testing.T, id string, creds ...string) store.SSHTarget {
	t.Helper()
	host, _ := testSSHKey(t)
	return store.SSHTarget{
		ID: id, Env: "production", DialHost: "box.example.com", AllowedUsers: []string{"deploy"}, AllowedCredentialIDs: creds,
		HostKeys: []store.SSHTargetHostKey{{PublicKeyB64: base64.StdEncoding.EncodeToString(host.Blob())}},
	}
}

// offerTarget offers t as a machine does and returns the completed target the
// vault page signs, with its offer id.
func (e *env) offerTarget(t store.SSHTarget) (string, map[string]any) {
	e.t.Helper()
	reply, err := e.h.OfferSSHTarget(t, keybox.Sender{TokenID: "tok", AgentID: "laptop"})
	if err != nil {
		e.t.Fatal(err)
	}
	status, view := e.do("GET", "/v1/ssh-target-offers/"+reply.OfferID, nil)
	target, ok := view["target"].(map[string]any)
	if status != 200 || !ok || view["code"] != reply.Code {
		e.t.Fatalf("offer read: %d %v", status, view)
	}
	return reply.OfferID, target
}

// A key made in the vault is stored sealed, given to the machine that asked,
// and shown to nobody: the page and the machine read its public half only.
func TestSSHKeyGenerate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	ask := keybox.SSHKeyRequest{ID: "build-box", Label: "Build box"}
	if _, err := e.h.OfferSSHKey(ask, keybox.Sender{}); !errors.Is(err, vault.ErrLocked) {
		t.Fatalf("offer while locked: %v", err)
	}
	e.unlock(first, 3600)
	mint := tokenMint()
	mint["credentials"] = []string{}
	tok := e.mustAct(mint, first.cred, nil, nil)["id"].(string)
	reply, err := e.h.OfferSSHKey(ask, keybox.Sender{TokenID: tok, AgentID: "laptop"})
	if err != nil || reply.State != "waiting" {
		t.Fatalf("offer: %+v %v", reply, err)
	}
	status, view := e.do("GET", "/v1/ssh-key-offers/"+reply.OfferID, nil)
	if status != 200 || view["token_id"] != tok || view["key"].(map[string]any)["type"] != sshkey.DefaultType {
		t.Fatalf("offer read: %d %v", status, view)
	}
	generate := map[string]any{"kind": admin.KindSSHKeyGenerate, "id": "build-box", "type": sshkey.DefaultType, "label": "Build box", "offer_id": reply.OfferID, "tokens": []string{tok}}
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "teammate"), first.cred, approver.cred, map[string]any{"registration": approver.reg})
	status, resp := e.tryAct(generate, approver.cred, nil)
	wantError(t, "approves only", status, resp, 403, "approves_only")
	other := maps.Clone(generate)
	other["type"] = sshkey.TypeP521
	status, resp = e.tryAct(other, first.cred, nil)
	wantError(t, "another type than the offer", status, resp, 400, "bad_request")

	out := e.mustAct(generate, first.cred, nil, nil)
	cred, ok := e.store.Credential("build-box")
	if !ok || cred.Gate != store.SSHGate || cred.SSH == nil || cred.Hint != (store.KeyHint{}) || cred.Label != "Build box" {
		t.Fatalf("stored %+v", cred)
	}
	secret, err := store.OpenCredential(e.vault, cred)
	if err != nil {
		t.Fatal(err)
	}
	key, err := sshkey.ParsePrivateKey(secret)
	if err != nil || key.Public().Fingerprint() != cred.SSH.FingerprintSHA256 {
		t.Fatalf("the sealed key does not match its public half: %v", err)
	}
	if m, _ := e.store.Token(tok); len(m.Credentials) != 1 || m.Credentials[0] != "build-box" {
		t.Fatalf("the machine did not get the key: %v", m.Credentials)
	}
	if got := out["ssh"].(map[string]any)["public_key"]; got != cred.SSH.PublicKey {
		t.Fatalf("answered public key %v", got)
	}
	result, err := e.h.SSHKeyOfferResult(reply.OfferID, tok)
	if err != nil || result.State != "stored" || result.PublicKey != cred.SSH.PublicKey {
		t.Fatalf("result: %+v %v", result, err)
	}
	if _, err := e.h.SSHKeyOfferResult(reply.OfferID, "another"); !errors.Is(err, keybox.ErrNoSSHOffer) {
		t.Fatalf("another machine reads the offer: %v", err)
	}
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(e.logs.String(), "PRIVATE KEY") {
		t.Fatal("the log holds the key")
	}
	status, resp = e.tryAct(generate, first.cred, nil)
	wantError(t, "a stored offer again", status, resp, 404, "not_found")
}

// An imported key is stored only when the sealed file is the private half of
// the public key the person saw.
func TestSSHKeyImport(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	pub, file := testSSHKey(t)
	wrong, _ := testSSHKey(t)
	line := pub.AuthorizedKey("")
	send := func(id byte, secret []byte, named string) map[string]any {
		t.Helper()
		offerID := bytes.Repeat([]byte{id}, keybox.IDSize)
		enc, ct, err := vault.SealToKey(e.sealKey(), vault.OfferInfo(offerID, keybox.SSHPreset), secret)
		if err != nil {
			t.Fatal(err)
		}
		offer := keybox.SSHOffer{CredentialID: "old-laptop", PublicKey: named}
		if err := admin.CheckSSHOffer(offer); err != nil {
			t.Fatal(err)
		}
		sum := vault.SealedSHA256(enc, ct)
		if _, err := e.keys.Send(keybox.Offer{ID: offerID, Preset: keybox.SSHPreset, SSH: &offer, Enc: enc, Ciphertext: ct, SealedSHA256: sum}, vault.OfferCode); err != nil {
			t.Fatal(err)
		}
		return map[string]any{
			"kind": admin.KindCredentialAdd, "id": "old-laptop", "sealed_sha256": hex.EncodeToString(sum[:]), "offer": webauthn.Base64URL(offerID),
			"allow": []any{}, "deny": []any{}, "inject": []any{}, "env": []any{}, "gate": "ssh", "group": "", "ssh": map[string]any{"public_key": named},
		}
	}
	status, resp := e.tryAct(send(1, file, wrong.AuthorizedKey("")), first.cred, nil)
	wantError(t, "another key than shown", status, resp, 400, "bad_request")
	status, resp = e.tryAct(send(2, []byte("not a key"), line), first.cred, nil)
	wantError(t, "not a key", status, resp, 400, "bad_request")
	good := send(3, file, line)
	for name, edit := range map[string]func(map[string]any){
		"another public key": func(a map[string]any) { a["ssh"] = map[string]any{"public_key": wrong.AuthorizedKey("")} },
		"unbound, no target": func(a map[string]any) {
			a["ssh"] = map[string]any{"public_key": line, "allow_legacy_unbound": true}
		},
		"no ssh member": func(a map[string]any) { delete(a, "ssh") },
		"an HTTP rule": func(a map[string]any) {
			a["allow"] = []any{map[string]any{"host": "a.example", "methods": []string{"GET"}, "path": "/"}}
		},
		"a placeholder": func(a map[string]any) { a["env"] = []string{"SSH_KEY"} },
		"no gate":       func(a map[string]any) { a["gate"] = "" },
	} {
		a := maps.Clone(good)
		edit(a)
		status, resp = e.tryAct(a, first.cred, nil)
		wantError(t, name, status, resp, 400, "bad_request")
	}
	if len(e.store.Snapshot().Credentials) != 0 {
		t.Fatal("a refused import was stored")
	}
	dismissed := send(4, file, line)
	if status, resp := e.do("DELETE", "/v1/credential-offers/"+base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{4}, keybox.IDSize)), nil); status != 200 {
		t.Fatalf("dismiss: %d %v", status, resp)
	}
	status, resp = e.tryAct(dismissed, first.cred, nil)
	wantError(t, "a dismissed import", status, resp, 404, "not_found")
	e.mustAct(good, first.cred, nil, nil)
	cred, _ := e.store.Credential("old-laptop")
	if cred.SSH == nil || cred.SSH.PublicKey != line {
		t.Fatalf("stored %+v", cred)
	}
	if status, list := e.do("GET", "/v1/credentials", nil); status != 200 || list["credentials"].([]any)[0].(map[string]any)["ssh"].(map[string]any)["fingerprint_sha256"] != pub.Fingerprint() {
		t.Fatalf("credentials: %d %v", status, list)
	}

	// Nothing turns a stored SSH key into an HTTP credential.
	ct, err := vault.SealCredential(vaultKey, "old-laptop", []byte("ghp_x"))
	if err != nil {
		t.Fatal(err)
	}
	put := credentialPut("old-laptop", ct)
	put["replaces"] = true
	status, resp = e.tryAct(put, first.cred, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	wantError(t, "a put over the key", status, resp, 409, "ssh_key")
	status, resp = e.tryAct(setEnv("old-laptop", []string{"SSH_KEY"}), first.cred, nil)
	wantError(t, "set_env on the key", status, resp, 409, "ssh_key")
	status, resp = e.tryAct(map[string]any{"kind": admin.KindCredentialReplace, "id": "old-laptop", "sealed_sha256": strings.Repeat("a", 64)}, first.cred, map[string]any{"sealed": map[string]any{"enc": webauthn.Base64URL(make([]byte, 65)), "ciphertext": webauthn.Base64URL(make([]byte, 32))}})
	wantError(t, "replace on the key", status, resp, 409, "ssh_key")
}

func TestSSHTargetCeremonies(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	e.mustAct(map[string]any{"kind": admin.KindSSHKeyGenerate, "id": "box-key", "type": sshkey.DefaultType}, first.cred, nil, nil)
	proposed := sshTarget(t, "box", "box-key")
	offerID, target := e.offerTarget(proposed)
	if target["revision"] != float64(1) || target["port"] != float64(22) || target["approver_requirement"] != store.ApproverIOSIfPaired || target["label"] != "box" {
		t.Fatalf("completed target: %v", target)
	}
	put := map[string]any{"kind": admin.KindSSHTargetPut, "offer_id": offerID, "target": target}
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "teammate"), first.cred, approver.cred, map[string]any{"registration": approver.reg})
	status, resp := e.tryAct(put, approver.cred, nil)
	wantError(t, "approves only", status, resp, 403, "approves_only")
	e.mustAct(put, first.cred, nil, nil)
	if r, err := e.h.SSHTargetOfferResult(offerID, "tok"); err != nil || r.State != "stored" || r.Stored != "box" {
		t.Fatalf("result: %+v %v", r, err)
	}
	status, resp = e.tryAct(map[string]any{"kind": admin.KindSSHTargetPut, "target": target}, first.cred, nil)
	wantError(t, "the same revision again", status, resp, 409, "stale_target_revision")
	status, resp = e.tryAct(map[string]any{"kind": admin.KindCredentialDelete, "id": "box-key"}, first.cred, nil)
	wantError(t, "delete a key a target allows", status, resp, 409, "credential_in_use")

	// Another target cannot claim the same host key.
	twin := proposed.Clone()
	twin.ID = "twin"
	if _, err := e.h.OfferSSHTarget(twin, keybox.Sender{}); err == nil {
		t.Fatal("two targets with one host key")
	}
	proposed.AllowedUsers = []string{"deploy", "root"}
	offerID, target = e.offerTarget(proposed)
	if target["revision"] != float64(2) {
		t.Fatalf("next revision: %v", target["revision"])
	}
	created := e.store.Snapshot().SSHTargets[0].CreatedAt
	e.mustAct(map[string]any{"kind": admin.KindSSHTargetPut, "offer_id": offerID, "target": target}, first.cred, nil, nil)
	st := e.store.Snapshot()
	if len(st.SSHTargets) != 1 || len(st.SSHTargets[0].AllowedUsers) != 2 || !st.SSHTargets[0].CreatedAt.Equal(created) {
		t.Fatalf("stored %+v", st.SSHTargets)
	}
	if err := st.CheckRecords(e.vault); err != nil {
		t.Fatal(err)
	}
	tampered := st.Clone()
	tampered.SSHTargets[0].AllowedUsers[0] = "root2"
	if err := tampered.CheckRecords(e.vault); !errors.Is(err, vault.ErrRecordMAC) {
		t.Fatalf("a changed target verifies: %v", err)
	}
	if status, list := e.do("GET", "/v1/ssh-targets", nil); status != 200 || len(list["ssh_targets"].([]any)) != 1 {
		t.Fatalf("targets: %d %v", status, list)
	}
	e.mustAct(map[string]any{"kind": admin.KindSSHTargetDelete, "id": "box"}, first.cred, nil, nil)
	status, resp = e.tryAct(map[string]any{"kind": admin.KindSSHTargetDelete, "id": "box"}, first.cred, nil)
	wantError(t, "delete twice", status, resp, 404, "not_found")
	e.mustAct(map[string]any{"kind": admin.KindCredentialDelete, "id": "box-key"}, first.cred, nil, nil)
}

func TestSSHOffersBoundAndCleared(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	var last keybox.SSHOfferReply
	for range admin.MaxSSHOffers {
		var err error
		if last, err = e.h.OfferSSHKey(keybox.SSHKeyRequest{ID: "k"}, keybox.Sender{TokenID: "tok"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.h.OfferSSHKey(keybox.SSHKeyRequest{ID: "k"}, keybox.Sender{}); !errors.Is(err, keybox.ErrSSHOffersFull) {
		t.Fatalf("past the bound: %v", err)
	}
	e.h.ClearSSHOffers()
	if _, err := e.h.SSHKeyOfferResult(last.OfferID, "tok"); !errors.Is(err, keybox.ErrNoSSHOffer) {
		t.Fatalf("after clear: %v", err)
	}
	if last, err := e.h.OfferSSHKey(keybox.SSHKeyRequest{ID: "k"}, keybox.Sender{TokenID: "tok"}); err != nil {
		t.Fatal(err)
	} else {
		e.clock.Advance(admin.SSHOfferTTL)
		if _, err := e.h.SSHKeyOfferResult(last.OfferID, "tok"); !errors.Is(err, keybox.ErrNoSSHOffer) {
			t.Fatalf("after %s: %v", admin.SSHOfferTTL, err)
		}
	}
}

// A dismissed offer frees its slot at once, stores nothing, and tells the
// machine that sent it.
func TestSSHOfferDismissed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	sender := keybox.Sender{TokenID: "tok", AgentID: "laptop"}
	var key keybox.SSHOfferReply
	var targets []keybox.SSHOfferReply
	for range admin.MaxSSHOffers {
		var err error
		if key, err = e.h.OfferSSHKey(keybox.SSHKeyRequest{ID: "k"}, sender); err != nil {
			t.Fatal(err)
		}
		target, err := e.h.OfferSSHTarget(sshTarget(t, "box"), sender)
		if err != nil {
			t.Fatal(err)
		}
		targets = append(targets, target)
	}
	dismiss := func(path string) {
		t.Helper()
		if status, resp := e.do("DELETE", path, nil); status != 200 {
			t.Fatalf("dismiss: %d %v", status, resp)
		}
		status, resp := e.do("DELETE", path, nil)
		wantError(t, "dismiss twice", status, resp, 404, "not_found")
	}
	dismiss("/v1/ssh-key-offers/" + key.OfferID)
	dismiss("/v1/ssh-target-offers/" + targets[0].OfferID)
	if r, err := e.h.SSHKeyOfferResult(key.OfferID, "tok"); err != nil || r.State != "rejected" || r.Stored != "" {
		t.Fatalf("key result: %+v %v", r, err)
	}
	if r, err := e.h.SSHTargetOfferResult(targets[0].OfferID, "tok"); err != nil || r.State != "rejected" {
		t.Fatalf("target result: %+v %v", r, err)
	}
	status, resp := e.tryAct(map[string]any{"kind": admin.KindSSHKeyGenerate, "id": "k", "type": sshkey.DefaultType, "offer_id": key.OfferID}, first.cred, nil)
	wantError(t, "store a dismissed key", status, resp, 404, "not_found")
	if _, err := e.h.OfferSSHKey(keybox.SSHKeyRequest{ID: "k"}, sender); err != nil {
		t.Fatalf("the key slot is still taken: %v", err)
	}
	if _, err := e.h.OfferSSHTarget(sshTarget(t, "box"), sender); err != nil {
		t.Fatalf("the target slot is still taken: %v", err)
	}
	if _, err := e.h.OfferSSHKey(keybox.SSHKeyRequest{ID: "k"}, sender); !errors.Is(err, keybox.ErrSSHOffersFull) {
		t.Fatalf("one dismissal freed more than one slot: %v", err)
	}
}

// With the SSH broker off, the vault takes no SSH key and no SSH target.
func TestSSHBrokerOff(t *testing.T) {
	t.Parallel()
	e := fixtureEnv(t, []string{"github"})
	e.sshOff = true
	e.open()
	first, _ := e.setUp()
	e.unlock(first, 3600)
	pub, _ := testSSHKey(t)
	offerID := webauthn.Base64URL(bytes.Repeat([]byte{1}, keybox.IDSize))
	for name, action := range map[string]map[string]any{
		"generate": {"kind": admin.KindSSHKeyGenerate, "id": "box-key", "type": sshkey.DefaultType},
		"import": {
			"kind": admin.KindCredentialAdd, "id": "box-key", "sealed_sha256": strings.Repeat("0", 64), "offer": offerID,
			"allow": []any{}, "deny": []any{}, "inject": []any{}, "env": []any{}, "gate": "ssh", "group": "", "ssh": map[string]any{"public_key": pub.AuthorizedKey("")},
		},
	} {
		status, resp := e.tryAct(action, first.cred, nil)
		wantError(t, name, status, resp, 503, "ssh_broker_disabled")
	}
}

func TestSSHMutationCallbacksAndIPv6Canonicalization(t *testing.T) {
	t.Parallel()
	var targetEvents, credEvents []string
	e := fixtureEnv(t, []string{"github"})
	e.onSSHTargetChanged = func(id string) { targetEvents = append(targetEvents, id) }
	e.onSSHCredentialChanged = func(id string) { credEvents = append(credEvents, id) }
	e.open()
	first, _ := e.setUp()
	e.unlock(first, 3600)

	e.mustAct(map[string]any{"kind": admin.KindSSHKeyGenerate, "id": "box-key", "type": sshkey.DefaultType}, first.cred, nil, nil)
	proposed := sshTarget(t, "box", "box-key")
	proposed.DialHost = "2001:0DB8::1"
	offerID, target := e.offerTarget(proposed)
	if target["dial_host"] != "2001:db8::1" {
		t.Fatalf("expected canonicalized IPv6 dial_host, got %v", target["dial_host"])
	}
	e.mustAct(map[string]any{"kind": admin.KindSSHTargetPut, "offer_id": offerID, "target": target}, first.cred, nil, nil)
	e.mustAct(map[string]any{"kind": admin.KindSSHTargetDelete, "id": "box"}, first.cred, nil, nil)
	e.mustAct(map[string]any{"kind": admin.KindCredentialDelete, "id": "box-key"}, first.cred, nil, nil)

	if strings.Join(targetEvents, ",") != "box,box" {
		t.Fatalf("OnSSHTargetChanged = %v, want [box box]", targetEvents)
	}
	if strings.Join(credEvents, ",") != "box-key" {
		t.Fatalf("OnSSHCredentialChanged = %v, want [box-key]", credEvents)
	}
}

func TestSSHTokenDetachmentNotifiesCredentialChanged(t *testing.T) {
	t.Parallel()
	var credEvents []string
	e := fixtureEnv(t, []string{"github"})
	e.onSSHCredentialChanged = func(id string) { credEvents = append(credEvents, id) }
	e.open()
	first, _ := e.setUp()
	e.unlock(first, 3600)

	e.mustAct(map[string]any{"kind": admin.KindSSHKeyGenerate, "id": "box-key", "type": sshkey.DefaultType}, first.cred, nil, nil)
	mint := tokenMint()
	mint["credentials"] = []string{"box-key"}
	tok := e.mustAct(mint, first.cred, nil, nil)["id"].(string)

	// Removing via token.set_credentials notifies OnSSHCredentialChanged.
	e.mustAct(map[string]any{"kind": admin.KindTokenSetCredentials, "id": tok, "credentials": []string{}}, first.cred, nil, nil)
	if strings.Join(credEvents, ",") != "box-key" {
		t.Fatalf("after token.set_credentials removal: OnSSHCredentialChanged = %v, want [box-key]", credEvents)
	}

	// Re-adding and removing via credential.set_tokens notifies OnSSHCredentialChanged.
	tokenStamp := func() string {
		status, list := e.do("GET", "/v1/tokens", nil)
		if status != 200 {
			t.Fatalf("GET /v1/tokens: %d %v", status, list)
		}
		for _, raw := range list["tokens"].([]any) {
			m := raw.(map[string]any)
			if m["id"] == tok {
				return m["stamp"].(string)
			}
		}
		t.Fatalf("token %s not found", tok)
		return ""
	}
	e.mustAct(map[string]any{"kind": admin.KindCredentialSetTokens, "id": "box-key", "add": []any{map[string]any{"id": tok, "stamp": tokenStamp()}}}, first.cred, nil, nil)
	if len(credEvents) != 1 {
		t.Fatalf("adding credential to token should not notify removal: %v", credEvents)
	}
	e.mustAct(map[string]any{"kind": admin.KindCredentialSetTokens, "id": "box-key", "remove": []any{map[string]any{"id": tok, "stamp": tokenStamp()}}}, first.cred, nil, nil)
	if strings.Join(credEvents, ",") != "box-key,box-key" {
		t.Fatalf("after credential.set_tokens removal: OnSSHCredentialChanged = %v, want [box-key box-key]", credEvents)
	}
}
