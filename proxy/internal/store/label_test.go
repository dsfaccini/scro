package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/vault"
)

// TestLabelOutsideRecord (C149): a credential's display label is no part of
// its record. The record MAC message, and so the record MAC that
// credential.put signs for, is the same with any label, while the state MAC
// covers every label, so a label changed in state.json outside the admin API
// fails the state check as any other change does. A state with no label or
// retired id keeps its state MAC message.
func TestLabelOutsideRecord(t *testing.T) {
	var c Credential
	dec := json.NewDecoder(strings.NewReader(storedBeforeEnv))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		t.Fatal(err)
	}
	key, err := vault.NewMACKey(bytes.Repeat([]byte{7}, vault.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"", "Work key", "acme org, rotates in March"} {
		c.Label = label
		msg, err := c.MACMessage()
		if err != nil {
			t.Fatal(err)
		}
		if string(msg) != macMessageBeforeEnv {
			t.Fatalf("label %q: record MAC message = %q, want %q", label, msg, macMessageBeforeEnv)
		}
		if err := key.CheckRecordMAC(msg, c.MAC); err != nil {
			t.Fatalf("label %q: the record MAC no longer verifies: %v", label, err)
		}
		raw, _ := json.Marshal(c)
		if (label == "") == bytes.Contains(raw, []byte(`"label"`)) {
			t.Fatalf("label %q: state.json encoding %s", label, raw)
		}
	}

	st := State{Version: stateVersion}
	if err := setUp(&st); err != nil {
		t.Fatal(err)
	}
	pmsg, _ := st.Passkeys[0].MACMessage()
	if st.Passkeys[0].MAC, err = key.RecordMAC(pmsg); err != nil {
		t.Fatal(err)
	}
	c.Label = ""
	st.Credentials = []Credential{c}
	plain, err := st.MACMessage()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(plain, []byte("credential_labels")) || bytes.Contains(plain, []byte("retired_credential_ids")) {
		t.Fatalf("state MAC message without labels or retired ids = %q", plain)
	}
	if err := st.Seal(key); err != nil {
		t.Fatal(err)
	}
	if err := st.CheckRecords(key); err != nil {
		t.Fatal(err)
	}
	st.Credentials[0].Label = "Work key"
	if err := st.CheckRecords(key); !errors.Is(err, vault.ErrRecordMAC) {
		t.Fatalf("a label changed outside the admin API: %v, want the state MAC to fail", err)
	}
	if err := st.Seal(key); err != nil {
		t.Fatal(err)
	}
	if err := st.CheckRecords(key); err != nil {
		t.Fatalf("after sealing the label: %v", err)
	}
	labelled, _ := st.MACMessage()
	if !bytes.Contains(labelled, []byte(`"credential_labels":["Work key"]`)) {
		t.Fatalf("state MAC message = %q, want the label", labelled)
	}
	st.RetiredCredentialIDs = []string{"github-main"}
	if err := st.CheckRecords(key); !errors.Is(err, vault.ErrRecordMAC) {
		t.Fatalf("a retired id added outside the admin API: %v, want the state MAC to fail", err)
	}
	if err := st.Seal(key); err != nil {
		t.Fatal(err)
	}
	st.RetiredCredentialIDs = nil
	if err := st.CheckRecords(key); !errors.Is(err, vault.ErrRecordMAC) {
		t.Fatalf("a retired id removed outside the admin API: %v, want the state MAC to fail", err)
	}
}

// TestRetiredCredentialIDs: retired ids are sorted, unique and never a
// stored credential's; Retire keeps them so and CredentialIDTaken reads them.
func TestRetiredCredentialIDs(t *testing.T) {
	cred := func(id string) Credential {
		return Credential{ID: id, Ciphertext: []byte{1}, MAC: make([]byte, 32)}
	}
	st := State{Version: stateVersion}
	if err := setUp(&st); err != nil {
		t.Fatal(err)
	}
	st.Credentials = []Credential{cred("aws-p7q4m1zz"), cred("github-k3n9x2ab"), cred("openai-x8k2m4pq")}
	st.Retire("openai-x8k2m4pq")
	st.Retire("aws-p7q4m1zz")
	st.Retire("aws-p7q4m1zz")
	if len(st.Credentials) != 1 || strings.Join(st.RetiredCredentialIDs, " ") != "aws-p7q4m1zz openai-x8k2m4pq" {
		t.Fatalf("after Retire: %d credentials, retired %v", len(st.Credentials), st.RetiredCredentialIDs)
	}
	if err := st.Validate(); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string][2]bool{
		"github-k3n9x2ab": {true, false},
		"aws-p7q4m1zz":    {false, true},
		"openai-x8k2m4pq": {false, true},
		"openai-new":      {false, false},
	} {
		if stored, retired := st.CredentialIDTaken(id); [2]bool{stored, retired} != want {
			t.Errorf("%s: stored %v retired %v, want %v", id, stored, retired, want)
		}
	}
	for name, retired := range map[string][]string{
		"unsorted":  {"openai-x8k2m4pq", "aws-p7q4m1zz"},
		"duplicate": {"aws-p7q4m1zz", "aws-p7q4m1zz"},
		"empty":     {""},
		"stored":    {"github-k3n9x2ab"},
	} {
		bad := st.Clone()
		bad.RetiredCredentialIDs = retired
		if err := bad.Validate(); !errors.Is(err, ErrInvalidState) {
			t.Errorf("%s: Validate = %v", name, err)
		}
	}
	if (State{Version: stateVersion, RetiredCredentialIDs: []string{"x"}}).Validate() == nil {
		t.Error("retired ids without a vault check validated")
	}
}
