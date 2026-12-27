package admin_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/keycheck"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// refusingChecker fails the keys in refused, and counts its checks.
type refusingChecker struct {
	mu      sync.Mutex
	refused string
	checks  int
}

func (c *refusingChecker) Check(_ context.Context, in keycheck.Input) keycheck.Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.checks++
	if c.refused != "" && string(in.Secret) == c.refused {
		return keycheck.Result{Status: keycheck.StatusFailed, Summary: "The service refused this key."}
	}
	return keycheck.Result{Status: keycheck.StatusOK, Summary: "Valid key."}
}

const (
	sharedSecret = "ts_live_shared"
	secondSecret = "sk-second"
)

type batchEnv struct {
	*env
	checker  *refusingChecker
	signer   *softpasskey.Credential
	buildbox string
	disk     *fullDisk
}

// fullDisk is a store whose write fails once the change is made, while full.
type fullDisk struct {
	admin.Store
	full bool
}

var errDiskFull = errors.New("no space left on device")

func (d *fullDisk) Update(f func(*store.State) error) error {
	return d.Store.Update(func(st *store.State) error {
		if err := f(st); err != nil || !d.full {
			return err
		}
		return errDiskFull
	})
}

func newBatchEnv(t *testing.T) *batchEnv {
	t.Helper()
	b := &batchEnv{env: fixtureEnv(t, []string{"github"}), checker: &refusingChecker{}}
	b.keyChecker = b.checker
	b.wrapStore = func(s admin.Store) admin.Store {
		b.disk = &fullDisk{Store: s}
		return b.disk
	}
	b.open()
	first, _ := b.setUp()
	b.unlock(first, 3600)
	b.signer = first.cred
	mint := tokenMint()
	mint["credentials"], mint["agent_id"] = []string{}, "buildbox"
	b.buildbox = b.mustAct(mint, b.signer, nil, nil)["id"].(string)
	return b
}

// sendBatch sends batch offer n: two TypeSafe entries that share value 0 and
// an OpenAI entry with value 1. uses are what each value is sealed for, by
// default its own place in the batch.
func (b *batchEnv) sendBatch(n byte, uses ...string) keybox.Offer {
	b.t.Helper()
	id := bytes.Repeat([]byte{n}, 16)
	if uses == nil {
		uses = []string{keybox.BatchValueUse(0), keybox.BatchValueUse(1)}
	}
	var values []keybox.SealedValue
	for i, secret := range []string{sharedSecret, secondSecret} {
		enc, ct, err := vault.SealToKey(b.sealKey(), vault.OfferInfo(id, uses[i]), []byte(secret))
		if err != nil {
			b.t.Fatal(err)
		}
		values = append(values, keybox.SealedValue{Enc: enc, Ciphertext: ct, SealedSHA256: vault.SealedSHA256(enc, ct)})
	}
	entry := func(preset, label, env string, value int) keybox.BatchEntry {
		return keybox.BatchEntry{Offer: keybox.Offer{Preset: preset, Label: label, Env: []string{env}, For: []string{"buildbox"}}, Value: value}
	}
	o, err := b.keys.Send(keybox.Offer{ID: id, Preset: keybox.BatchPreset, SealedSHA256: keybox.BatchSHA256(values),
		Sender: keybox.Sender{AgentID: "mac", TokenID: "AAECAwQFBgc"},
		Batch: &keybox.Batch{Values: values, Entries: []keybox.BatchEntry{
			entry("typesafe", "read", "READ_API_KEY", 0), entry("typesafe", "write", "WRITE_API_KEY", 0), entry("openai", "ci", "OPENAI_API_KEY", 1),
		}}}, vault.OfferCode)
	if err != nil {
		b.t.Fatal(err)
	}
	return o
}

// action is the credential.add_many that stores batch o as it proposes.
func (b *batchEnv) action(o keybox.Offer) map[string]any {
	values := o.Batch.Values
	item := func(id string, p presets.Preset, value int, label, env string) map[string]any {
		a := addAction(id, p, values[value].Enc, values[value].Ciphertext, []string{env})
		delete(a, "kind")
		a["label"], a["tokens"] = label, []string{b.buildbox}
		return a
	}
	openai, _ := presets.Named("openai")
	return map[string]any{"kind": admin.KindCredentialAddMany, "offer": webauthn.Base64URL(o.ID), "credentials": []map[string]any{
		item("typesafe-aaaaaaaa", presets.TypeSafe(), 0, "read", "READ_API_KEY"),
		item("typesafe-bbbbbbbb", presets.TypeSafe(), 0, "write", "WRITE_API_KEY"),
		item("openai-cccccccc", openai, 1, "ci", "OPENAI_API_KEY"),
	}}
}

func (b *batchEnv) check(o keybox.Offer) []any {
	b.t.Helper()
	status, resp := b.do("POST", "/v1/check-key", map[string]any{"offer": webauthn.Base64URL(o.ID)})
	entries, _ := resp["entries"].([]any)
	if status != 200 || len(entries) != 3 {
		b.t.Fatalf("check-key = %d %v", status, resp)
	}
	return entries
}

// wantNothing fails when anything of the batch o is stored or it stopped waiting.
func (b *batchEnv) wantNothing(name string, o keybox.Offer, records int) {
	b.t.Helper()
	tok, _ := b.store.Token(b.buildbox)
	if n := len(b.store.Snapshot().Credentials); n != 0 || len(tok.Credentials) != 0 {
		b.t.Errorf("%s: %d credentials stored, token holds %v", name, n, tok.Credentials)
	}
	if got := countAudit(b.t, b.env); got != records {
		b.t.Errorf("%s: %d audit records, want %d", name, got, records)
	}
	if left, err := b.keys.Offer(o.ID); err != nil || left.State != keybox.Waiting {
		b.t.Errorf("%s: the batch is %v, %v", name, left.State, err)
	}
}

func items(a map[string]any) []map[string]any { return a["credentials"].([]map[string]any) }

// TestCredentialAddMany (C-batch-key-add): one tap stores every entry of a
// batch. Entries that share a value become credentials of their own, each
// with its id, ciphertext, rules and place on the token, and one audit record
// names every stored ciphertext.
func TestCredentialAddMany(t *testing.T) {
	t.Parallel()
	b := newBatchEnv(t)
	o := b.sendBatch(1)
	add := b.action(o)

	status, view := b.do("GET", "/v1/credential-offers/"+base64.RawURLEncoding.EncodeToString(o.ID), nil)
	entries, _ := view["batch"].([]any)
	if status != 200 || view["title"] != "3 credentials" || len(entries) != 3 {
		t.Fatalf("batch view = %d %v", status, view)
	}
	for i, want := range []struct {
		value  float64
		label  string
		length int
	}{{0, "read", len(sharedSecret)}, {0, "write", len(sharedSecret)}, {1, "ci", len(secondSecret)}} {
		e := entries[i].(map[string]any)
		if e["value"] != want.value || e["label"] != want.label || e["length"] != float64(want.length) || e["sealed_sha256"] != items(add)[i]["sealed_sha256"] {
			t.Errorf("entry %d view = %v", i, e)
		}
	}

	records := countAudit(t, b.env)
	status, resp := b.tryAct(add, b.signer, nil)
	wantError(t, "unchecked keys", status, resp, 409, "key_unchecked")
	b.wantNothing("unchecked keys", o, records)

	b.check(o)
	if b.checker.checks != 3 {
		t.Errorf("%d service checks, want one per value, preset and names", b.checker.checks)
	}
	out := b.mustAct(add, b.signer, nil, nil)
	if stored, _ := out["credentials"].([]any); len(stored) != 3 {
		t.Fatalf("add_many answered %v", out)
	}
	want := map[string]string{"typesafe-aaaaaaaa": sharedSecret, "typesafe-bbbbbbbb": sharedSecret, "openai-cccccccc": secondSecret}
	ciphertexts := map[string]bool{}
	for id, secret := range want {
		cred, ok := b.store.Credential(id)
		if !ok {
			t.Fatalf("%s is not stored", id)
		}
		if got, err := store.OpenCredential(b.vault, cred); err != nil || string(got) != secret {
			t.Errorf("%s opens to another secret: %v", id, err)
		}
		ciphertexts[hex.EncodeToString(cred.Ciphertext)] = true
	}
	if len(ciphertexts) != 3 {
		t.Error("credentials that share a value share a ciphertext")
	}
	tok, _ := b.store.Token(b.buildbox)
	if !slices.Equal(tok.Credentials, []string{"typesafe-aaaaaaaa", "typesafe-bbbbbbbb", "openai-cccccccc"}) {
		t.Errorf("token holds %v", tok.Credentials)
	}
	if got := countAudit(t, b.env); got != records+1 {
		t.Errorf("%d audit records, want %d", got, records+1)
	}
	if err := b.store.Snapshot().CheckRecords(b.vault); err != nil {
		t.Error(err)
	}
	if _, err := server.VerifyAudit(b.dir); err != nil {
		t.Error(err)
	}
	res, err := b.keys.Result(o.ID, "AAECAwQFBgc")
	if err != nil || res.State != keybox.Stored || len(res.Batch.Results) != 3 || res.Batch.Results[1].CredentialID != "typesafe-bbbbbbbb" ||
		!slices.Equal(res.Batch.Results[1].Agents, []string{"buildbox"}) {
		t.Fatalf("result = %+v, %v", res, err)
	}

	// Each has a lifecycle of its own.
	b.mustAct(map[string]any{"kind": admin.KindCredentialDelete, "id": "typesafe-aaaaaaaa"}, b.signer, nil, nil)
	if _, ok := b.store.Credential("typesafe-bbbbbbbb"); !ok {
		t.Error("deleting one credential took the other that shares its value")
	}
}

// TestCredentialAddManyAllOrNothing: a fault at any entry, whether its spec,
// its key's check or its sealed value, stores none of the batch.
func TestCredentialAddManyAllOrNothing(t *testing.T) {
	t.Parallel()
	b := newBatchEnv(t)
	o := b.sendBatch(1)
	b.check(o)
	records := countAudit(t, b.env)
	for name, c := range map[string]struct {
		edit   func(map[string]any)
		status int
		code   string
	}{
		"an entry left out":     {func(a map[string]any) { a["credentials"] = items(a)[:2] }, 400, "bad_request"},
		"one id twice":          {func(a map[string]any) { items(a)[2]["id"] = items(a)[0]["id"] }, 400, "bad_request"},
		"another entry's value": {func(a map[string]any) { items(a)[2]["sealed_sha256"] = items(a)[0]["sealed_sha256"] }, 400, "bad_request"},
		"an unknown token":      {func(a map[string]any) { items(a)[2]["tokens"] = []string{"AAAAAAAAAAA"} }, 400, "bad_request"},
		"a refused name":        {func(a map[string]any) { items(a)[2]["env"] = []string{"PATH"} }, 400, "bad_request"},
		"one name twice":        {func(a map[string]any) { items(a)[1]["env"] = []string{"READ_API_KEY"} }, 409, "name_taken"},
		"a host of another preset": {func(a map[string]any) {
			items(a)[2]["allow"] = append(slices.Clone(items(a)[2]["allow"].([]allowlist.Rule)), allowlist.Rule{Host: "api.example.com", Methods: []string{"*"}, Path: "/**"})
			items(a)[2]["inject"] = append(slices.Clone(items(a)[2]["inject"].([]store.Injection)), store.Injection{Host: "api.example.com", Scheme: store.SchemeBearer})
		}, 400, "bad_request"},
	} {
		add := b.action(o)
		c.edit(add)
		status, resp := b.tryAct(add, b.signer, nil)
		wantError(t, name, status, resp, c.status, c.code)
		b.wantNothing(name, o, records)
	}

	// The last entry's service refuses its key.
	b.checker.refused = secondSecret
	last := b.check(o)[2].(map[string]any)
	if last["status"] != string(keycheck.StatusFailed) {
		t.Fatalf("check of the refused key = %v", last)
	}
	add := b.action(o)
	status, resp := b.tryAct(add, b.signer, nil)
	wantError(t, "a refused key", status, resp, 409, "key_check_failed")
	b.wantNothing("a refused key", o, records)
	b.checker.refused = ""

	// The last value is sealed for another place in the batch: the first two
	// entries open and reseal, and still nothing is stored.
	swapped := b.sendBatch(2, keybox.BatchValueUse(0), keybox.BatchValueUse(0))
	status, resp = b.do("POST", "/v1/check-key", map[string]any{"offer": webauthn.Base64URL(swapped.ID)})
	wantError(t, "checking a value sealed for another place", status, resp, 400, "bad_request")
	if err := b.keys.SetChecks(swapped.ID, []keybox.CheckState{keybox.CheckPassed, keybox.CheckPassed, keybox.CheckPassed}); err != nil {
		t.Fatal(err)
	}
	status, resp = b.tryAct(b.action(swapped), b.signer, nil)
	wantError(t, "a value sealed for another place", status, resp, 400, "bad_request")
	if msg, _ := resp["message"].(string); !strings.HasPrefix(msg, "credentials[2]: ") {
		t.Errorf("the refusal does not name the entry: %v", resp)
	}
	b.wantNothing("a value sealed for another place", swapped, records)

	// The write fails after every entry was put in the state. The audit log
	// records an action before its commit, so it holds the attempt.
	b.check(o)
	b.disk.full = true
	if status, _ = b.tryAct(b.action(o), b.signer, nil); status != 500 {
		t.Errorf("a failed write answered %d", status)
	}
	b.wantNothing("a failed write", o, records+1)
	b.disk.full = false
	b.mustAct(b.action(o), b.signer, nil, nil)
	if n := len(b.store.Snapshot().Credentials); n != 3 {
		t.Errorf("the batch stored %d credentials once every entry was good", n)
	}
}

// TestCredentialAddManyReject: a rejected batch stores nothing, even with a
// tap prepared before the rejection, and an offer of one key has no reject.
func TestCredentialAddManyReject(t *testing.T) {
	t.Parallel()
	b := newBatchEnv(t)
	o := b.sendBatch(1)
	add := b.action(o)
	b.check(o)
	records := countAudit(t, b.env)
	path := "/v1/credential-offers/" + base64.RawURLEncoding.EncodeToString(o.ID)
	if status, resp := b.do("DELETE", path, nil); status != 200 {
		t.Fatalf("reject = %d %v", status, resp)
	}
	status, resp := b.tryAct(add, b.signer, nil)
	wantError(t, "a rejected batch", status, resp, 404, "not_found")
	status, resp = b.do("DELETE", path, nil)
	wantError(t, "rejecting it twice", status, resp, 404, "not_found")
	if res, err := b.keys.Result(o.ID, "AAECAwQFBgc"); err != nil || res.State != keybox.Rejected {
		t.Fatalf("result = %+v, %v", res, err)
	}
	if n := len(b.store.Snapshot().Credentials); n != 0 || countAudit(t, b.env) != records {
		t.Fatalf("a rejected batch stored %d credentials", n)
	}

	one := bytes.Repeat([]byte{7}, 16)
	if _, err := b.keys.Send(keybox.Offer{ID: one, Preset: "typesafe", Enc: []byte{1}, Ciphertext: bytes.Repeat([]byte{1}, 40)}, vault.OfferCode); err != nil {
		t.Fatal(err)
	}
	status, resp = b.do("DELETE", "/v1/credential-offers/"+base64.RawURLEncoding.EncodeToString(one), nil)
	wantError(t, "an offer of one key", status, resp, 404, "not_found")
}

// TestBatchOverlapAndSingleOfferRefusal verifies CheckBatchOverlap detects
// intra-batch and existing-credential placeholder clashes while allowing
// gate-selected presets (github), and verifies single credential.add/replace
// actions cannot target a batch offer id.
func TestBatchOverlapAndSingleOfferRefusal(t *testing.T) {
	t.Parallel()
	b := newBatchEnv(t)

	// Intra-batch clash on default OPENAI_API_KEY for the same machine.
	code, msg := b.h.CheckBatchOverlap([]keybox.BatchEntry{
		{Offer: keybox.Offer{Preset: "openai", Label: "a", For: []string{"buildbox"}}, Value: 0},
		{Offer: keybox.Offer{Preset: "openai", Label: "b", For: []string{"buildbox"}}, Value: 1},
	})
	if code != "name_taken" || !strings.Contains(msg, "OPENAI_API_KEY") || strings.Contains(msg, "Edit placeholders") {
		t.Fatalf("intra-batch clash = %q %q", code, msg)
	}

	// Gate-selected presets (github) may share placeholder names on one machine.
	if code, msg := b.h.CheckBatchOverlap([]keybox.BatchEntry{
		{Offer: keybox.Offer{Preset: "github", Label: "org-a", For: []string{"buildbox"}}, Value: 0},
		{Offer: keybox.Offer{Preset: "github", Label: "org-b", For: []string{"buildbox"}}, Value: 1},
	}); code != "" {
		t.Fatalf("two github entries clashed: %q %q", code, msg)
	}

	// Store a batch, then check a new batch clashing with a stored credential on buildbox.
	o := b.sendBatch(1)
	b.check(o)
	b.mustAct(b.action(o), b.signer, nil, nil)
	code, msg = b.h.CheckBatchOverlap([]keybox.BatchEntry{
		{Offer: keybox.Offer{Preset: "typesafe", Label: "dup", Env: []string{"READ_API_KEY"}, For: []string{"buildbox"}}, Value: 0},
		{Offer: keybox.Offer{Preset: "openai", Label: "other", Env: []string{"OTHER_OPENAI_KEY"}, For: []string{"buildbox"}}, Value: 1},
	})
	if code != "name_taken" || !strings.Contains(msg, "READ_API_KEY") {
		t.Fatalf("existing-credential clash = %q %q", code, msg)
	}

	// Single credential.add and credential.replace refuse a waiting batch offer id.
	waiting := b.sendBatch(2)
	singleAdd := addAction("typesafe-dddddddd", presets.TypeSafe(), waiting.Batch.Values[0].Enc, waiting.Batch.Values[0].Ciphertext, []string{"OTHER_KEY"})
	singleAdd["offer"] = webauthn.Base64URL(waiting.ID)
	status, resp := b.tryAct(singleAdd, b.signer, nil)
	wantError(t, "credential.add naming batch offer", status, resp, 404, "not_found")

	singleReplace := map[string]any{
		"kind":          admin.KindCredentialReplace,
		"id":            "typesafe-aaaaaaaa",
		"sealed_sha256": hex.EncodeToString(waiting.SealedSHA256[:]),
		"offer":         webauthn.Base64URL(waiting.ID),
	}
	status, resp = b.tryAct(singleReplace, b.signer, nil)
	wantError(t, "credential.replace naming batch offer", status, resp, 404, "not_found")
}
