package admin_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/intake"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

func newPoint(t *testing.T) []byte {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes()
}

func intakeOpen(pk []byte) map[string]any {
	return map[string]any{"kind": admin.KindIntakeOpen, "public_key": webauthn.Base64URL(pk)}
}

func intakeCancel(id []byte) map[string]any {
	return map[string]any{"kind": admin.KindIntakeCancel, "intake_id": webauthn.Base64URL(id)}
}

// openedIntake is an intake the page opened: its public key and the answer.
type openedIntake struct {
	pk, id []byte
	code   string
}

func (e *env) openIntake(signer passkey) openedIntake {
	e.t.Helper()
	pk := newPoint(e.t)
	resp := e.mustAct(intakeOpen(pk), signer.cred, nil, nil)
	return openedIntake{pk: pk, id: fromB64(e.t, resp["intake_id"]), code: resp["code"].(string)}
}

// upload is what scro import's upload would put in the box.
func (e *env) upload(o openedIntake) intake.Upload {
	e.t.Helper()
	u := intake.Upload{AgentID: "laptop-claude", AgentAddr: "203.0.113.7", Enc: newPoint(e.t), Ciphertext: bytes.Repeat([]byte{0x5a}, 200)}
	if err := e.intakes.Upload(o.code, u); err != nil {
		e.t.Fatal(err)
	}
	return u
}

func (e *env) readIntake(id []byte) (int, map[string]any) {
	e.t.Helper()
	return e.do("GET", "/v1/intakes/"+b64(id), nil)
}

// TestIntakeOpenAndCancel: intake.open answers {intake_id, code, expires_at}
// for 10 minutes, one intake at a time; intake.cancel closes it. Each takes
// an assertion over its own challenge, either passkey kind may sign, and
// neither writes the intake to disk.
func TestIntakeOpenAndCancel(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "laptop"), first.cred, approver.cred, map[string]any{"registration": approver.reg})
	records := countAudit(t, e)
	seq := e.stateSeq()

	pk := newPoint(t)
	resp := e.mustAct(intakeOpen(pk), approver.cred, nil, nil)
	id := fromB64(t, resp["intake_id"])
	code, _ := resp["code"].(string)
	expires, err := time.Parse(time.RFC3339Nano, resp["expires_at"].(string))
	if len(id) != intake.IDSize || len(code) != intake.CodeLength || strings.Trim(code, intake.CodeAlphabet) != "" ||
		err != nil || !expires.Equal(e.clock.Now().Add(10*time.Minute)) || len(resp) != 3 {
		t.Fatalf("intake.open answered %v", resp)
	}
	status, view := e.readIntake(id)
	if status != http.StatusOK || view["state"] != "open" || len(view) != 6 {
		t.Fatalf("read = %d %v", status, view)
	}
	for _, k := range []string{"agent_id", "agent_addr", "uploaded_at", "enc", "ciphertext"} {
		if v, ok := view[k]; !ok || v != nil {
			t.Fatalf("read of an open intake: %s = %v, want null", k, v)
		}
	}
	status, resp = e.act(intakeOpen(newPoint(t)), first.cred, nil, nil)
	wantError(t, "second intake.open", status, resp, http.StatusConflict, "intake_open")

	status, resp = e.act(intakeCancel(append(bytes.Clone(id[:15]), id[15]^1)), first.cred, nil, nil)
	wantError(t, "cancel another id", status, resp, http.StatusNotFound, "not_found")
	e.mustAct(intakeCancel(id), first.cred, nil, nil)
	status, resp = e.readIntake(id)
	wantError(t, "read after cancel", status, resp, http.StatusNotFound, "not_found")
	status, resp = e.act(intakeCancel(id), first.cred, nil, nil)
	wantError(t, "cancel twice", status, resp, http.StatusNotFound, "not_found")
	if _, err := e.intakes.Key(code); err == nil {
		t.Fatal("the cancelled intake's code still answers")
	}

	// No audit record and nothing of the intake in state.json; the sign
	// counts are stored.
	if n := countAudit(t, e); n != records {
		t.Fatalf("audit records = %d, want %d: an intake writes none", n, records)
	}
	if got := e.stateSeq(); got <= seq {
		t.Fatalf("state_seq = %d, want above %d: the sign counts are stored", got, seq)
	}
	raw, err := os.ReadFile(filepath.Join(e.dir, store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	auditRaw, err := os.ReadFile(filepath.Join(e.dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{b64(pk), base64.StdEncoding.EncodeToString(pk), b64(id), base64.StdEncoding.EncodeToString(id), code} {
		for name, b := range map[string][]byte{"state.json": raw, "audit.jsonl": auditRaw, "the log": []byte(e.logs.String())} {
			if bytes.Contains(b, []byte(secret)) {
				t.Fatalf("%s holds the intake's key, id or code", name)
			}
		}
	}
	if !strings.Contains(e.logs.String(), "kind=intake.open") || !strings.Contains(e.logs.String(), "kind=intake.cancel") {
		t.Fatal("the actions are not logged")
	}
	// A new intake opens once the last one closed.
	e.openIntake(first)
}

// An intake action needs an unlocked vault and a public key that is a P-256 point.
func TestIntakeOpenRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	status, resp := e.act(intakeOpen(newPoint(t)), first.cred, nil, nil)
	wantError(t, "intake.open while locked", status, resp, http.StatusConflict, "vault_locked")
	e.unlock(first, 600)
	pk := newPoint(t)
	for name, bad := range map[string][]byte{"64 bytes": pk[:64], "compressed": append([]byte{0x03}, pk[1:33]...), "off the curve": append([]byte{4}, bytes.Repeat([]byte{9}, 64)...)} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": intakeOpen(bad)})
		wantError(t, name, status, resp, http.StatusBadRequest, "bad_request")
	}
	status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": map[string]any{"kind": admin.KindIntakeCancel, "intake_id": b64(make([]byte, 15))}})
	wantError(t, "a 15-byte intake id", status, resp, http.StatusBadRequest, "bad_request")
	status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": map[string]any{"kind": admin.KindIntakeOpen, "public_key": b64(pk), "code": "x"}})
	wantError(t, "an unknown member", status, resp, http.StatusBadRequest, "bad_request")

	// Without an agent host there is no intake to open.
	off := newEnv(t)
	off.noIntakes = true
	off.open()
	p, _ := off.setUp()
	off.unlock(p, 600)
	status, resp = off.do("POST", "/v1/challenges", map[string]any{"action": intakeOpen(newPoint(t))})
	wantError(t, "intake.open without an agent host", status, resp, http.StatusNotFound, "intakes_off")
	status, resp = off.readIntake(make([]byte, 16))
	wantError(t, "read without an agent host", status, resp, http.StatusNotFound, "intakes_off")
}

// The read serves an uploaded intake's upload and the uploading token's agent
// id and agent addr; a closed or unknown intake gets 404.
func TestIntakeRead(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	o := e.openIntake(first)
	e.clock.Advance(time.Minute)
	u := e.upload(o)
	status, view := e.readIntake(o.id)
	if status != http.StatusOK || view["state"] != "uploaded" || view["agent_id"] != "laptop-claude" || view["agent_addr"] != "203.0.113.7" ||
		view["uploaded_at"] != e.clock.Now().Format(time.RFC3339) || view["enc"] != b64(u.Enc) || view["ciphertext"] != b64(u.Ciphertext) {
		t.Fatalf("read = %d %v", status, view)
	}
	for _, path := range []string{"/v1/intakes/" + b64(make([]byte, 16)), "/v1/intakes/" + b64(o.id[:15]), "/v1/intakes/" + b64(o.id) + "=", "/v1/intakes/x"} {
		status, resp := e.do("GET", path, nil)
		wantError(t, path, status, resp, http.StatusNotFound, "not_found")
	}
	e.clock.Advance(9 * time.Minute)
	status, resp := e.readIntake(o.id)
	wantError(t, "read 10 minutes after open", status, resp, http.StatusNotFound, "not_found")
}

// A vault lock, by the page, locally or by the window's end, closes the
// intake, and a new unlock does not bring it back.
func TestIntakeClosesOnLock(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	for name, lock := range map[string]func(){
		"vault.lock":  func() { e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil) },
		"local lock":  func() { e.h.LocalLock() },
		"window ends": func() { e.clock.Advance(2 * time.Minute) },
	} {
		e.unlock(first, 120)
		o := e.openIntake(first)
		lock()
		e.unlock(first, 120)
		status, resp := e.readIntake(o.id)
		wantError(t, name, status, resp, http.StatusNotFound, "not_found")
		if _, err := e.intakes.Key(o.code); err == nil {
			t.Fatalf("%s: the code still answers", name)
		}
		e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	}
}

// sealAction is a credential.put_many over items with intake member in.
func sealAction(id []byte, entries []map[string]any, items ...bulkItem) (map[string]any, map[string]any) {
	action, extra := putMany(items...)
	action["intake"] = map[string]any{"id": webauthn.Base64URL(id), "entries": entries}
	return action, extra
}

func entry(credentialID string, index int, envName string) map[string]any {
	return map[string]any{"credential_id": credentialID, "index": index, "env_name": envName}
}

// TestIntakeSeal: a credential.put_many naming an uploaded intake stores its
// credentials, seals the intake with the mapping, and the result serves each
// entry's placeholder and the setup lines (D163): the credential's own
// placeholder in the D163 shape, else the preset's (C93). One seal per intake.
func TestIntakeSeal(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	o := e.openIntake(first)
	e.upload(o)
	gemini := presetItem(t, vaultKey, "gemini", presets.Gemini(), "AIza-intake", false)
	// A placeholder of 100 characters is printed as it is (C106's 128).
	hfPlaceholder := "hf_scro-" + strings.Repeat("h", 92)
	hf := withMembers(presetItem(t, vaultKey, "huggingface", presets.HuggingFace(), "hf_intake", false), hfPlaceholder, "")
	openai := withMembers(presetItem(t, vaultKey, "openai", presets.OpenAI(), "sk-proj-intake", false), "scro-openai", "folder-1")
	// Entries 0 and 3 held one Gemini key under its two names.
	action, extra := sealAction(o.id, []map[string]any{
		entry("gemini", 0, "GEMINI_API_KEY"), entry("openai", 1, "OPENAI_API_KEY"), entry("gemini", 3, "GOOGLE_API_KEY"), entry("huggingface", 5, "HF_TOKEN"),
	}, gemini, hf, openai)
	records := countAudit(t, e)
	e.mustAct(action, first.cred, nil, extra)
	if n := countAudit(t, e); n != records+1 {
		t.Fatalf("audit records = %d, want one credential.put_many", n)
	}
	for id, secret := range map[string]string{"gemini": "AIza-intake", "huggingface": "hf_intake", "openai": "sk-proj-intake"} {
		c, ok := e.store.Credential(id)
		if !ok || string(must(store.OpenCredential(e.vault, c))) != secret {
			t.Fatalf("%s not stored", id)
		}
	}
	res, err := e.intakes.Result(o.code)
	if err != nil || res.State != intake.Sealed {
		t.Fatalf("result = %+v, %v", res, err)
	}
	want := []intake.SealedEntry{
		{Index: 0, CredentialID: "gemini", EnvName: "GEMINI_API_KEY", Placeholder: "scro"},
		{Index: 1, CredentialID: "openai", EnvName: "OPENAI_API_KEY", Placeholder: "scro-openai"},
		{Index: 3, CredentialID: "gemini", EnvName: "GOOGLE_API_KEY", Placeholder: "scro"},
		{Index: 5, CredentialID: "huggingface", EnvName: "HF_TOKEN", Placeholder: hfPlaceholder},
	}
	if len(res.Entries) != len(want) {
		t.Fatalf("entries = %+v", res.Entries)
	}
	for i := range want {
		if res.Entries[i] != want[i] {
			t.Fatalf("entry %d = %+v, want %+v", i, res.Entries[i], want[i])
		}
	}
	wantSetup := "export HF_HUB_DISABLE_XET=1\nexport GEMINI_API_KEY=scro\nexport OPENAI_API_KEY=scro-openai\nexport GOOGLE_API_KEY=scro\nexport HF_TOKEN=" + hfPlaceholder
	if got := strings.Join(res.Setup, "\n"); got != wantSetup {
		t.Fatalf("setup =\n%s\nwant\n%s", got, wantSetup)
	}
	if status, view := e.readIntake(o.id); status != http.StatusOK || view["state"] != "sealed" {
		t.Fatalf("read after the seal = %d %v", status, view)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatalf("audit verify: %v", err)
	}
	raw, _ := os.ReadFile(filepath.Join(e.dir, store.FileName))
	if bytes.Contains(raw, []byte("intake")) || bytes.Contains(raw, []byte(b64(o.id))) {
		t.Fatal("state.json holds the intake")
	}

	// One seal per intake: a second put_many naming it is refused at the challenge.
	again := presetItem(t, vaultKey, "openai-2", presets.OpenAI(), "sk-proj-again", false)
	action, _ = sealAction(o.id, []map[string]any{entry("openai-2", 2, "OPENAI_API_KEY")}, again)
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": action})
	wantError(t, "a second seal", status, resp, http.StatusConflict, "intake_not_uploaded")
}

// TestIntakeSealAWS: an AWS profile's two entries seal into one credential
// from the preset aws, each with its own placeholder name (C31), and the
// result's setup lines carry the preset's lines with the region its hosts
// name; with two regions across the sealed AWS credentials, the region
// lines are left out.
func TestIntakeSealAWS(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		regions [][]string
		region  string
	}{{[][]string{{"eu-west-1"}}, "eu-west-1"}, {[][]string{{"eu-west-1"}, {"us-east-1"}}, ""}} {
		e := newEnv(t)
		first, vaultKey := e.setUp()
		e.unlock(first, 3600)
		o := e.openIntake(first)
		e.upload(o)
		var items []bulkItem
		var entries []map[string]any
		for i, regions := range tt.regions {
			id := fmt.Sprintf("aws-%d", i)
			p := presets.AWS().Fill(map[string][]string{presets.RegionParam: regions}, nil)
			items = append(items, presetItem(t, vaultKey, id, p, awsKeyID+":"+awsSecret, false))
			entries = append(entries, entry(id, 2*i, "AWS_ACCESS_KEY_ID"), entry(id, 2*i+1, "AWS_SECRET_ACCESS_KEY"))
		}
		action, extra := sealAction(o.id, entries, items...)
		e.mustAct(action, first.cred, nil, extra)
		res, err := e.intakes.Result(o.code)
		if err != nil || res.State != intake.Sealed || len(res.Entries) != len(entries) {
			t.Fatalf("result = %+v, %v", res, err)
		}
		for i, got := range res.Entries {
			if got.CredentialID != entries[i]["credential_id"] || got.EnvName != entries[i]["env_name"] || got.Placeholder != "scro" {
				t.Fatalf("entry %d = %+v", i, got)
			}
		}
		want := []string{`export AWS_CA_BUNDLE="$SSL_CERT_FILE"`}
		if tt.region != "" {
			want = append(want, "export AWS_DEFAULT_REGION="+tt.region, "export AWS_REGION="+tt.region)
		}
		want = append(want, "export AWS_REQUEST_CHECKSUM_CALCULATION=when_required", "export AWS_STS_REGIONAL_ENDPOINTS=regional",
			"export AWS_ACCESS_KEY_ID=scro", "export AWS_SECRET_ACCESS_KEY=scro")
		if got := strings.Join(res.Setup, "\n"); got != strings.Join(want, "\n") {
			t.Fatalf("%v: setup =\n%s\nwant\n%s", tt.regions, got, strings.Join(want, "\n"))
		}
	}
}

// The seal's refusals (docs/intake.md §4): an intake not uploaded, a
// credential_id not in the items, an index twice, an env_name not in its
// item's env. Each comes at the challenge, before any tap. A host of a preset
// with a gate stays refused (D134, C11).
func TestIntakeSealRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	o := e.openIntake(first)
	openai := presetItem(t, vaultKey, "openai", presets.OpenAI(), "sk-proj-intake", false)
	anthropic := presetItem(t, vaultKey, "anthropic", presets.Anthropic(), "sk-ant-intake", false)
	challenge := func(name string, wantStatus int, wantCode string, entries []map[string]any, items ...bulkItem) {
		t.Helper()
		action, _ := sealAction(o.id, entries, items...)
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": action})
		wantError(t, name, status, resp, wantStatus, wantCode)
	}
	one := []map[string]any{entry("openai", 0, "OPENAI_API_KEY")}
	challenge("an open intake", http.StatusConflict, "intake_not_uploaded", one, openai)

	e.upload(o)
	for _, tt := range []struct {
		name    string
		entries []map[string]any
	}{
		{"a credential_id not in the items", []map[string]any{entry("openai", 0, "OPENAI_API_KEY"), entry("gemini", 1, "GEMINI_API_KEY")}},
		{"an index twice", []map[string]any{entry("openai", 0, "OPENAI_API_KEY"), entry("anthropic", 0, "ANTHROPIC_API_KEY")}},
		{"indexes out of order", []map[string]any{entry("openai", 1, "OPENAI_API_KEY"), entry("anthropic", 0, "ANTHROPIC_API_KEY")}},
		{"an env_name not in its item's env", []map[string]any{entry("openai", 0, "ANTHROPIC_API_KEY")}},
		{"an index past the 64 entries", []map[string]any{entry("openai", 64, "OPENAI_API_KEY")}},
		{"a negative index", []map[string]any{entry("openai", -1, "OPENAI_API_KEY")}},
		{"no entries", []map[string]any{}},
	} {
		challenge(tt.name, http.StatusBadRequest, "bad_request", tt.entries, openai, anthropic)
	}
	for name, in := range map[string]map[string]any{
		"an unknown member":     {"id": webauthn.Base64URL(o.id), "entries": one, "agent_id": "x"},
		"no entries member":     {"id": webauthn.Base64URL(o.id)},
		"a 15-byte id":          {"id": webauthn.Base64URL(o.id[:15]), "entries": one},
		"entries null":          {"id": webauthn.Base64URL(o.id), "entries": nil},
		"an entry without env":  {"id": webauthn.Base64URL(o.id), "entries": []map[string]any{{"credential_id": "openai", "index": 0}}},
		"an entry with a extra": {"id": webauthn.Base64URL(o.id), "entries": []map[string]any{{"credential_id": "openai", "index": 0, "env_name": "OPENAI_API_KEY", "x": 1}}},
	} {
		action, _ := putMany(openai)
		action["intake"] = in
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": action})
		wantError(t, name, status, resp, http.StatusBadRequest, "bad_request")
	}
	// A GitHub token is never sealed through the intake.
	gh := presetItem(t, vaultKey, "github-main", presets.GitHub(), "ghp_intake", false)
	challenge("a host of a preset with a gate", http.StatusBadRequest, "bad_request", []map[string]any{entry("github-main", 0, "GH_TOKEN")}, gh)

	unknown := append(bytes.Clone(o.id[:15]), o.id[15]^1)
	action, _ := sealAction(unknown, one, openai)
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": action})
	wantError(t, "an unknown intake", status, resp, http.StatusNotFound, "not_found")

	// The intake is still uploaded: none of the refusals touched it.
	action, extra := sealAction(o.id, one, openai)
	e.mustAct(action, first.cred, nil, extra)

	off := newEnv(t)
	off.noIntakes = true
	off.open()
	p, key := off.setUp()
	off.unlock(p, 600)
	action, _ = sealAction(o.id, one, presetItem(t, key, "openai", presets.OpenAI(), "sk", false))
	status, resp = off.do("POST", "/v1/challenges", map[string]any{"action": action})
	wantError(t, "a seal without an agent host", status, resp, http.StatusNotFound, "intakes_off")
}

// An intake that closes between the challenge and the tap refuses the
// action, and nothing is stored.
func TestIntakeSealAfterClose(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	o := e.openIntake(first)
	e.upload(o)
	action, extra := sealAction(o.id, []map[string]any{entry("openai", 0, "OPENAI_API_KEY")}, presetItem(t, vaultKey, "openai", presets.OpenAI(), "sk-proj", false))
	iss := e.challenge(action)
	if err := e.intakes.Cancel(o.id); err != nil {
		t.Fatal(err)
	}
	status, resp := e.do("POST", "/v1/actions", e.request(action, iss, first.cred, nil, extra))
	wantError(t, "a seal of an intake closed after its challenge", status, resp, http.StatusNotFound, "not_found")
	if _, ok := e.store.Credential("openai"); ok {
		t.Fatal("the refused seal stored its credential")
	}
}

// TestIntakeCanonicalForms pins the canonical actions and challenges of
// intake.open, intake.cancel and a credential.put_many with intake, which
// docs/testdata/vectors.json does not hold; internal/admin/intake.test.mjs
// reproduces them in vault.js. The challenge route builds the same bytes.
func TestIntakeCanonicalForms(t *testing.T) {
	t.Parallel()
	nonce := make([]byte, 56)
	for i := range nonce {
		nonce[i] = byte(i)
	}
	pk, _ := base64.RawURLEncoding.DecodeString(canonicalPublicKey)
	id, _ := base64.RawURLEncoding.DecodeString(canonicalIntakeID)
	item := map[string]any{
		"id": "example", "ciphertext_sha256": strings.Repeat("ab", 32),
		"allow":  []map[string]any{{"host": "api.example.com", "methods": []string{"*"}, "path": "/v1/**"}},
		"deny":   []map[string]any{},
		"inject": []map[string]any{{"host": "api.example.com", "scheme": "bearer"}},
		"gate":   "", "group": "", "env": []string{"EXAMPLE_API_KEY", "EXAMPLE_KEY"}, "replaces": false,
	}
	for _, tt := range []struct {
		name               string
		action             map[string]any
		canonical, wantHex string
	}{
		{"intake.open", intakeOpen(pk), `{"kind":"intake.open","public_key":"` + canonicalPublicKey + `"}`, canonicalOpenChallenge},
		{"intake.cancel", intakeCancel(id), `{"intake_id":"` + canonicalIntakeID + `","kind":"intake.cancel"}`, canonicalCancelChallenge},
		{"credential.put_many with intake", map[string]any{"kind": admin.KindCredentialPutMany, "credentials": []map[string]any{item},
			"intake": map[string]any{"id": webauthn.Base64URL(id), "entries": []map[string]any{entry("example", 0, "EXAMPLE_API_KEY"), entry("example", 2, "EXAMPLE_KEY")}}}, canonicalSealAction, canonicalSealChallenge},
	} {
		raw := mustJSON(t, tt.action)
		canonical, err := webauthn.CanonicalAction(raw)
		if err != nil {
			t.Fatal(err)
		}
		if tt.canonical != "" && string(canonical) != tt.canonical {
			t.Errorf("%s canonical = %s, want %s", tt.name, canonical, tt.canonical)
		}
		ch, err := webauthn.ChallengeFor(canonical, nonce)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(ch); got != tt.wantHex {
			t.Errorf("%s challenge = %s, want %s (canonical %s)", tt.name, got, tt.wantHex, canonical)
		}
	}
	// Absent, the intake member leaves a put_many's canonical action as it was.
	plain, err := webauthn.CanonicalAction(mustJSON(t, map[string]any{"kind": admin.KindCredentialPutMany, "credentials": []map[string]any{item}}))
	if err != nil || strings.Contains(string(plain), "intake") || !strings.HasPrefix(canonicalSealAction, strings.TrimSuffix(string(plain), `,"kind":"credential.put_many"}`)) {
		t.Errorf("put_many without intake = %s, %v", plain, err)
	}
	// The challenge route builds the same canonical bytes from the action.
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 600)
	iss := e.challenge(intakeOpen(pk))
	if want, _ := webauthn.ChallengeFor([]byte(`{"kind":"intake.open","public_key":"`+canonicalPublicKey+`"}`), iss.nonce); !bytes.Equal(iss.challenge, want) {
		t.Errorf("the challenge route's intake.open challenge differs")
	}
}

// The pinned inputs and outputs of TestIntakeCanonicalForms. The nonce is
// 0x00…0x37; the public key is intake.json's ".env entry" pk_r.
const (
	canonicalPublicKey       = "BBU61qNeeiSb_l3Av0CdOaSGmyGi9jURSK9_kWKfA6EHG7DvbB6p1L7Mjz9S6LhfaAcqxiKxSxPN6ZeCrVLS7D0"
	canonicalIntakeID        = "AAECAwQFBgcICQoLDA0ODw"
	canonicalOpenChallenge   = "c2ca943cd797f042208a55a6e8b0e429178ec0b9b8271ac288fbe9621bc0d0b9"
	canonicalCancelChallenge = "8f156021745f0bfb294ade1d8ef7ec6d2ffddcd30ddd954c2091b901385ea6ac"
	canonicalSealChallenge   = "e94167405ccf94317c6789b6e5ccb9d849dc157f1ac0097d9a5fed92950765d2"
	canonicalSealAction      = `{"credentials":[{"allow":[{"host":"api.example.com","methods":["*"],"path":"/v1/**"}],"ciphertext_sha256":"abababababababababababababababababababababababababababababababab","deny":[],"env":["EXAMPLE_API_KEY","EXAMPLE_KEY"],"gate":"","group":"","id":"example","inject":[{"host":"api.example.com","scheme":"bearer"}],"replaces":false}],"intake":{"entries":[{"credential_id":"example","env_name":"EXAMPLE_API_KEY","index":0},{"credential_id":"example","env_name":"EXAMPLE_KEY","index":2}],"id":"AAECAwQFBgcICQoLDA0ODw"},"kind":"credential.put_many"}`
)

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
