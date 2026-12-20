package store

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/vault"
)

// TestSecurityChangesUnderStateMAC (C289): a state without security
// changes keeps its state MAC message, one with them carries them in full,
// and a change written outside the admin API fails the state MAC.
func TestSecurityChangesUnderStateMAC(t *testing.T) {
	key, err := vault.NewMACKey(bytes.Repeat([]byte{7}, vault.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	st := State{Version: stateVersion}
	if err := setUp(&st); err != nil {
		t.Fatal(err)
	}
	pmsg, _ := st.Passkeys[0].MACMessage()
	if st.Passkeys[0].MAC, err = key.RecordMAC(pmsg); err != nil {
		t.Fatal(err)
	}
	plain, _ := st.MACMessage()
	if bytes.Contains(plain, []byte("security_changes")) {
		t.Fatalf("state MAC message without security changes = %q", plain)
	}
	at := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	st.SecurityChanges = []SecurityChange{{
		ID: SecurityChangeID([]byte("nonce")), Kind: "passkey.remove", Signer: st.Passkeys[0].CredentialID, Target: []byte{2},
		StartedAt: at, EarliestFinishAt: at.Add(SecurityDelay), LatestFinishAt: at.Add(SecurityDelay + SecurityFinishWindow),
	}}
	if err := st.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := st.Seal(key); err != nil {
		t.Fatal(err)
	}
	if err := st.CheckRecords(key); err != nil {
		t.Fatal(err)
	}
	with, _ := st.MACMessage()
	if !bytes.Contains(with, []byte(`"security_changes":[{`)) {
		t.Fatalf("state MAC message = %q, want the security changes", with)
	}
	st.SecurityChanges[0].EarliestFinishAt = at
	if err := st.CheckRecords(key); !errors.Is(err, vault.ErrRecordMAC) {
		t.Fatalf("a security change edited outside the admin API: %v, want the state MAC to fail", err)
	}
	if err := st.Validate(); err == nil {
		t.Fatal("a security change that can finish at its start validates")
	}
	st.SecurityChanges[0].EarliestFinishAt, st.SecurityChanges[0].Kind = at.Add(SecurityDelay), "passkey.add"
	if err := st.Validate(); err == nil {
		t.Fatal("an add that holds no passkey validates")
	}

	// A cancel holds the signer's cooldown, then goes; a lapsed change goes.
	cancelled := at.Add(time.Hour)
	st.SecurityChanges[0].Kind, st.SecurityChanges[0].CancelledAt = "passkey.remove", &cancelled
	st.PruneSecurityChanges(cancelled.Add(SecurityCooldown - time.Second))
	if len(st.SecurityChanges) != 1 || st.SecurityChanges[0].Pending(cancelled) {
		t.Fatalf("a cancelled change within its cooldown: %+v", st.SecurityChanges)
	}
	st.PruneSecurityChanges(cancelled.Add(SecurityCooldown))
	if st.SecurityChanges != nil {
		t.Fatalf("a cancelled change after its cooldown: %+v", st.SecurityChanges)
	}
}
