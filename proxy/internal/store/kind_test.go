package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func validPasskey(id byte, unlocks bool) Passkey {
	p := Passkey{
		CredentialID: []byte{id}, Name: "p", PublicKey: []byte{0x30, id}, Alg: -7,
		CreatedAt: time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC), MAC: bytes.Repeat([]byte{id}, 32),
	}
	if unlocks {
		p.PRFSalt, p.WrappedVaultKey = bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 60)
	}
	return p
}

// TestPasskeyKinds: a passkey with a PRF salt and a wrapped vault key
// unlocks, one with neither approves only (C2). The approves only record has
// no prf_salt or wrapped_vault_key in state.json or in its canonical record,
// while a passkey that unlocks keeps both, so its record MAC is unchanged.
func TestPasskeyKinds(t *testing.T) {
	unlocks, approves := validPasskey(1, true), validPasskey(2, false)
	if !unlocks.Unlocks() || unlocks.Kind() != PasskeyUnlocks || approves.Unlocks() || approves.Kind() != PasskeyApprovesOnly {
		t.Fatalf("kinds = %q, %q", unlocks.Kind(), approves.Kind())
	}
	for _, tt := range []struct {
		p    Passkey
		want string
	}{
		{unlocks, `{"alg":-7,"credential_id":"AQ==","name":"p","prf_salt":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","public_key":"MAE=","wrapped_vault_key":"` +
			strings.Repeat("AgIC", 20) + `"}`},
		{approves, `{"alg":-7,"credential_id":"Ag==","name":"p","public_key":"MAI="}`},
	} {
		msg, err := tt.p.MACMessage()
		if err != nil {
			t.Fatal(err)
		}
		if want := "egress-broker/v1/passkey\x00" + tt.want; string(msg) != want {
			t.Errorf("%s MAC message\n got %q\nwant %q", tt.p.Kind(), msg, want)
		}
	}
	raw, err := json.Marshal(approves)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("prf_salt")) || bytes.Contains(raw, []byte("wrapped_vault_key")) {
		t.Fatalf("approves only record in state.json: %s", raw)
	}
}

// State.Validate accepts passkeys of both kinds, refuses a record with one of
// the two members but not the other, and a state with no passkey that unlocks.
func TestValidatePasskeyKinds(t *testing.T) {
	st := func(ps ...Passkey) State {
		return State{Version: stateVersion, VaultCheck: []byte{1}, Passkeys: ps, StateSeq: 2, StateMAC: bytes.Repeat([]byte{3}, 32)}
	}
	if err := st(validPasskey(1, true), validPasskey(2, false)).Validate(); err != nil {
		t.Fatalf("both kinds: %v", err)
	}
	half := validPasskey(2, false)
	half.PRFSalt = bytes.Repeat([]byte{1}, 32)
	saltOnly := validPasskey(3, true)
	saltOnly.WrappedVaultKey = nil
	for name, s := range map[string]State{
		"PRF salt without wrapped vault key on an approves only record": st(validPasskey(1, true), half),
		"PRF salt without wrapped vault key":                            st(validPasskey(1, true), saltOnly),
		"no passkey that unlocks":                                       st(validPasskey(2, false)),
	} {
		if err := s.Validate(); !errors.Is(err, ErrInvalidState) {
			t.Errorf("%s: Validate = %v", name, err)
		}
	}
}

// A state.json written with a passkey that approves only reloads with it.
func TestApprovesOnlyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	err = s.Update(func(st *State) error {
		st.VaultCheck = []byte{1}
		st.Passkeys = []Passkey{validPasskey(1, true), validPasskey(2, false)}
		st.StateSeq, st.StateMAC = 2, bytes.Repeat([]byte{3}, 32)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(raw, []byte(`"prf_salt"`)); n != 1 {
		t.Fatalf("state.json holds %d prf_salt members, want 1:\n%s", n, raw)
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	ps := again.Snapshot().Passkeys
	if len(ps) != 2 || ps[0].Kind() != PasskeyUnlocks || ps[1].Kind() != PasskeyApprovesOnly {
		t.Fatalf("reloaded passkeys: %+v", ps)
	}
}
