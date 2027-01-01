package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// Record MAC domains (docs/formats.md, "Record MAC"). Each is a signed domain label kept across the scro rename.
const (
	credentialMACDomain = "egress-broker/v1/credential"
	tokenMACDomain      = "egress-broker/v1/token"
	passkeyMACDomain    = "egress-broker/v1/passkey"
	jwtTrustMACDomain   = "scro/v1/jwt-trust"
	pgTargetMACDomain   = "scro/v1/pg-target"
	sshTargetMACDomain  = "scro/v1/ssh-target"
	stateMACDomain      = "egress-broker/v1/state"
)

// MACMessage returns what the record MAC of c covers: the domain, 0x00 and the
// canonical record, which is c's state.json encoding without mac, ciphertext,
// updated_at and label, plus ciphertext_sha256. The display label is not part
// of the record (C149).
func (c Credential) MACMessage() ([]byte, error) {
	sum := sha256.Sum256(c.Ciphertext)
	return macMessage(credentialMACDomain, c, map[string]any{"ciphertext_sha256": hex.EncodeToString(sum[:])},
		"mac", "ciphertext", "updated_at", "label")
}

// MACMessage returns what the record MAC of t covers: the domain, 0x00 and the
// canonical record, which is t's state.json encoding without mac and created_at.
func (t Token) MACMessage() ([]byte, error) {
	return macMessage(tokenMACDomain, t, nil, "mac", "created_at")
}

// MACMessage returns what the record MAC of p covers: the domain, 0x00 and the
// canonical record, which is p's state.json encoding without mac, sign_count
// and created_at. Because principal_id and roles carry omitempty, legacy
// passkeys without them keep their record MACs unchanged, while any explicit
// principal_id or roles (including "owner") is bound into the MAC.
func (p Passkey) MACMessage() ([]byte, error) {
	return macMessage(passkeyMACDomain, p, nil, "mac", "sign_count", "created_at")
}

// MACMessage returns what the record MAC of jt covers: the domain, 0x00 and the
// canonical record, which is jt's state.json encoding without mac, created_at
// and updated_at.
func (jt JWTTrust) MACMessage() ([]byte, error) {
	return macMessage(jwtTrustMACDomain, jt, nil, "mac", "created_at", "updated_at")
}

// MACMessage returns what the record MAC of pt covers: the domain, 0x00 and the
// canonical record, which is pt's state.json encoding without mac.
func (pt PGTarget) MACMessage() ([]byte, error) {
	return macMessage(pgTargetMACDomain, pt, nil, "mac")
}

// MACMessage returns what the state MAC of st covers: the domain, 0x00 and the
// canonical object of state_seq, the vault check and every record MAC by kind
// in state.json order, plus every credential's display label in state.json
// order, the retired credential ids and the security changes in full, each
// only when it holds something, so a state from before any of them keeps its
// state MAC (docs/formats.md, "State MAC").
func (st State) MACMessage() ([]byte, error) {
	macs := func(n int, mac func(i int) []byte) [][]byte {
		out := make([][]byte, n)
		for i := range out {
			out[i] = mac(i)
		}
		return out
	}
	canonical := map[string]any{
		"state_seq":   st.StateSeq,
		"vault_check": st.VaultCheck,
		"passkeys":    macs(len(st.Passkeys), func(i int) []byte { return st.Passkeys[i].MAC }),
		"credentials": macs(len(st.Credentials), func(i int) []byte { return st.Credentials[i].MAC }),
		"tokens":      macs(len(st.Tokens), func(i int) []byte { return st.Tokens[i].MAC }),
	}
	if slices.ContainsFunc(st.Credentials, func(c Credential) bool { return c.Label != "" }) {
		labels := make([]string, len(st.Credentials))
		for i, c := range st.Credentials {
			labels[i] = c.Label
		}
		canonical["credential_labels"] = labels
	}
	if len(st.RetiredCredentialIDs) > 0 {
		canonical["retired_credential_ids"] = st.RetiredCredentialIDs
	}
	if len(st.SecurityChanges) > 0 {
		canonical["security_changes"] = st.SecurityChanges
	}
	if len(st.PasskeyOfferStatuses) > 0 {
		canonical["passkey_offer_statuses"] = st.PasskeyOfferStatuses
	}
	if len(st.JWTTrusts) > 0 {
		canonical["jwt_trusts"] = macs(len(st.JWTTrusts), func(i int) []byte { return st.JWTTrusts[i].MAC })
	}
	if len(st.PGTargets) > 0 {
		canonical["pg_targets"] = macs(len(st.PGTargets), func(i int) []byte { return st.PGTargets[i].MAC })
	}
	if len(st.SSHTargets) > 0 {
		canonical["ssh_targets"] = macs(len(st.SSHTargets), func(i int) []byte { return st.SSHTargets[i].MAC })
	}
	if st.ReviewDemo {
		canonical["review_demo"] = true
	}
	return macMessage(stateMACDomain, canonical, nil)
}

func macMessage(domain string, record any, add map[string]any, drop ...string) ([]byte, error) {
	raw, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	for _, k := range drop {
		delete(fields, k)
	}
	for k, v := range add {
		if fields[k], err = json.Marshal(v); err != nil {
			return nil, err
		}
	}
	if raw, err = json.Marshal(fields); err != nil {
		return nil, err
	}
	canonical, err := webauthn.CanonicalObject(raw)
	if err != nil {
		return nil, err
	}
	return append(append([]byte(domain), 0), canonical...), nil
}

// RecordMACer computes and checks record MACs; *vault.Vault and vault.MACKey
// implement it.
type RecordMACer interface {
	RecordMAC(macMessage []byte) ([]byte, error)
	CheckRecordMAC(macMessage, mac []byte) error
}

// Seal counts one more change in st and computes its state MAC (D82).
func (st *State) Seal(m RecordMACer) error {
	st.StateSeq++
	msg, err := st.MACMessage()
	if err != nil {
		return err
	}
	st.StateMAC, err = m.RecordMAC(msg)
	return err
}

// ErrNoStateMAC means a state that needs a state MAC has none.
var ErrNoStateMAC = errors.New("state has no state MAC")

// CheckRecords verifies every record MAC in st and its state MAC. A state
// vault.setup wrote has no state MAC yet; its one passkey must verify.
func (st State) CheckRecords(m RecordMACer) error {
	check := func(what string, msg func() ([]byte, error), mac []byte) error {
		b, err := msg()
		if err != nil {
			return err
		}
		if err := m.CheckRecordMAC(b, mac); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		return nil
	}
	for i, p := range st.Passkeys {
		if err := check(fmt.Sprintf("passkey %d", i), p.MACMessage, p.MAC); err != nil {
			return err
		}
	}
	for _, c := range st.Credentials {
		if err := check("credential "+c.ID, c.MACMessage, c.MAC); err != nil {
			return err
		}
	}
	for _, t := range st.Tokens {
		if err := check("token "+t.ID, t.MACMessage, t.MAC); err != nil {
			return err
		}
	}
	for _, jt := range st.JWTTrusts {
		if err := check("cloud job "+jt.ID, jt.MACMessage, jt.MAC); err != nil {
			return err
		}
	}
	for _, pt := range st.PGTargets {
		if err := check("pg target "+pt.TargetID, pt.MACMessage, pt.MAC); err != nil {
			return err
		}
	}
	for _, t := range st.SSHTargets {
		if err := check("ssh target "+t.ID, t.MACMessage, t.MAC); err != nil {
			return err
		}
	}
	if st.StateMAC == nil {
		if st.SetupOnly() {
			return nil
		}
		return ErrNoStateMAC
	}
	return check("state", st.MACMessage, st.StateMAC)
}

// RecordVault is the vault side of record MACs; *vault.Vault implements it.
type RecordVault interface {
	OpenCredential(credentialID string, ciphertext, macMessage, mac []byte) ([]byte, error)
	CheckRecordMAC(macMessage, mac []byte) error
}

// OpenCredential opens c's secret only if its record MAC verifies. This is the
// one way the proxy and fetch adapters should open a credential.
func OpenCredential(v RecordVault, c Credential) ([]byte, error) {
	msg, err := c.MACMessage()
	if err != nil {
		return nil, err
	}
	return v.OpenCredential(c.ID, c.Ciphertext, msg, c.MAC)
}

// CheckTokenMAC verifies t's record MAC. It returns vault.ErrLocked while the
// vault is locked, when a token is usable only for blind tunnels and own
// logins (D48, C557), and
// vault.ErrRecordMAC when the record was changed outside the admin API.
func CheckTokenMAC(v RecordVault, t Token) error {
	msg, err := t.MACMessage()
	if err != nil {
		return err
	}
	return v.CheckRecordMAC(msg, t.MAC)
}

// CheckJWTTrustMAC verifies jt's record MAC against the unlocked vault.
func CheckJWTTrustMAC(v RecordVault, jt JWTTrust) error {
	msg, err := jt.MACMessage()
	if err != nil {
		return err
	}
	return v.CheckRecordMAC(msg, jt.MAC)
}

// CheckPGTargetMAC verifies pt's record MAC against the unlocked vault.
func CheckPGTargetMAC(v RecordVault, pt PGTarget) error {
	msg, err := pt.MACMessage()
	if err != nil {
		return err
	}
	return v.CheckRecordMAC(msg, pt.MAC)
}
