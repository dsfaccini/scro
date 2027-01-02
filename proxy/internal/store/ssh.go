package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/sshkey"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// SSHGate is the gate id every SSH key credential carries.
const SSHGate = "ssh"

// SSHTargetSchema is the contract schema identifier of an SSH target.
const SSHTargetSchema = "ssh.target.v1"

// Approver requirements, loosest first: which passkeys may approve an SSH
// login (docs/design/ssh-keys.md, "Who may approve").
const (
	// ApproverAnyPasskey takes any passkey on the list.
	ApproverAnyPasskey = "any_passkey"
	// ApproverIOSIfPaired takes only a scro app passkey once one is paired.
	ApproverIOSIfPaired = "ios_if_paired"
	// ApproverIOSRequired takes only a scro app passkey, paired or not.
	ApproverIOSRequired = "ios_required"
)

// SSHEnvironments are the environments an SSH target may name.
var SSHEnvironments = []string{"production", "staging", "development"}

const (
	// MaxSSHTargets bounds the SSH targets one vault holds.
	MaxSSHTargets = 256
	// MaxSSHHostKeys bounds the host keys one target pins.
	MaxSSHHostKeys = 16
	// MaxSSHUsers bounds the remote users, and the credential ids, one target allows.
	MaxSSHUsers = 32
	// DefaultSSHPort is the port of a target that names none.
	DefaultSSHPort = 22
)

var (
	sshTargetIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	sshUserPattern     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@+-]{0,63}$`)
	sshHostPattern     = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_.-]{0,251}[a-z0-9_])?$`)
)

// SSHKeyMeta is the public half of an SSH key credential. It is covered by
// the credential's record MAC, so a route reads it without opening the key.
type SSHKeyMeta struct {
	// Algorithm is the SSH key algorithm, such as ecdsa-sha2-nistp384.
	Algorithm string `json:"algorithm"`
	// PublicKey is the authorized_keys line without a comment.
	PublicKey string `json:"public_key"`
	// FingerprintSHA256 is the fingerprint ssh-keygen -l prints, SHA256:….
	FingerprintSHA256 string `json:"fingerprint_sha256"`
	// DeprecatedAfter is the last day scro recommends the algorithm, absent
	// for one it still recommends.
	DeprecatedAfter string `json:"deprecated_after,omitempty"`
	// AllowLegacyUnbound lets the key sign a login that does not name the
	// server's host key, which a client or server before OpenSSH 8.9 sends. It
	// needs PinnedTargetID, the one target such a login is shown as.
	AllowLegacyUnbound bool   `json:"allow_legacy_unbound,omitempty"`
	PinnedTargetID     string `json:"pinned_target_id,omitempty"`
}

// NewSSHKeyMeta builds the metadata of the key whose public half is line, an
// authorized_keys line whose comment it drops.
func NewSSHKeyMeta(line string, allowLegacyUnbound bool, pinnedTargetID string) (*SSHKeyMeta, error) {
	pub, _, err := sshkey.ParseAuthorizedKey(line)
	if err != nil {
		return nil, err
	}
	m := &SSHKeyMeta{
		Algorithm:          pub.Algorithm(),
		PublicKey:          pub.AuthorizedKey(""),
		FingerprintSHA256:  pub.Fingerprint(),
		DeprecatedAfter:    sshkey.DeprecatedAfter(pub.Algorithm()),
		AllowLegacyUnbound: allowLegacyUnbound,
		PinnedTargetID:     pinnedTargetID,
	}
	if err := checkSSHUnbound(m); err != nil {
		return nil, err
	}
	return m, nil
}

func checkSSHUnbound(m *SSHKeyMeta) error {
	if m.AllowLegacyUnbound != (m.PinnedTargetID != "") {
		return errors.New("ssh: allow_legacy_unbound and pinned_target_id go together")
	}
	if m.PinnedTargetID != "" && !sshTargetIDPattern.MatchString(m.PinnedTargetID) {
		return errors.New("ssh: pinned_target_id is not a target id")
	}
	return nil
}

// Key parses the public key m holds.
func (m SSHKeyMeta) Key() (*sshkey.PublicKey, error) {
	pub, _, err := sshkey.ParseAuthorizedKey(m.PublicKey)
	return pub, err
}

// ValidateSSHCredential checks that c is an SSH key credential in full or not
// at all: an SSH key carries the gate ssh and its public half, and nothing
// that attaches a secret to an HTTP request.
func ValidateSSHCredential(c Credential) error {
	if slices.ContainsFunc(c.Inject, func(in Injection) bool { return in.Scheme == SchemeSSHPrivateKey }) {
		return errors.New("an SSH key never attaches to an HTTP request")
	}
	if (c.SSH != nil) != (c.Gate == SSHGate) {
		return errors.New(`an SSH key credential carries gate "ssh" and its public key, and only it does`)
	}
	if c.SSH == nil {
		return nil
	}
	if len(c.Allow) > 0 || len(c.Ask) > 0 || len(c.Deny) > 0 || len(c.Inject) > 0 || len(c.Env) > 0 || len(c.Fields) > 0 ||
		c.Placeholder != "" || c.MCPOAuth != nil || c.GoogleGrant != nil || c.Azure != nil || c.PGPrincipal != nil {
		return errors.New("an SSH key credential takes no rules, injections, placeholder names or fields")
	}
	want, err := NewSSHKeyMeta(c.SSH.PublicKey, c.SSH.AllowLegacyUnbound, c.SSH.PinnedTargetID)
	if err != nil {
		return err
	}
	if *want != *c.SSH {
		return errors.New("ssh: the key's algorithm, fingerprint or deprecation date is not its public key's")
	}
	return nil
}

// SSHUnknownTarget is the target id an action.v1 call gives a server no SSH
// target names, so no target may take it.
const SSHUnknownTarget = "unknown"

// SSHTargetHostKey is one host key an SSH target pins.
type SSHTargetHostKey struct {
	Algorithm         string `json:"algorithm"`
	PublicKeyB64      string `json:"public_key_b64"`
	FingerprintSHA256 string `json:"fingerprint_sha256"`
}

// Blob returns the host key's wire encoding.
func (k SSHTargetHostKey) Blob() ([]byte, error) {
	return base64.StdEncoding.Strict().DecodeString(k.PublicKeyB64)
}

// SSHTarget is a server the person enrolled with a passkey (ssh.target.v1).
// scro recognizes the server by its host key, whatever name or address the
// client dialed.
type SSHTarget struct {
	Schema string `json:"schema"`
	ID     string `json:"id"`
	Label  string `json:"label"`
	Env    string `json:"env"`
	// DialHost and Port are where the person's machines reach the server.
	// They are never what proves its identity.
	DialHost string             `json:"dial_host,omitempty"`
	Port     int                `json:"port"`
	HostKeys []SSHTargetHostKey `json:"host_keys"`
	// AllowedUsers are the remote users an agent may ask to log in as.
	AllowedUsers []string `json:"allowed_users"`
	// AllowedCredentialIDs are the SSH keys the target takes. Empty allows any
	// SSH key the machine may use.
	AllowedCredentialIDs []string  `json:"allowed_credential_ids,omitempty"`
	ApproverRequirement  string    `json:"approver_requirement"`
	Revision             int64     `json:"revision"`
	CreatedAt            time.Time `json:"created_at,omitzero"`
	UpdatedAt            time.Time `json:"updated_at,omitzero"`
	MAC                  []byte    `json:"mac,omitempty"`
}

// SSHTargetSummary is the projection GET /v1/ssh-targets returns.
type SSHTargetSummary struct {
	ID                   string             `json:"id"`
	Label                string             `json:"label"`
	Env                  string             `json:"env"`
	DialHost             string             `json:"dial_host"`
	Port                 int                `json:"port"`
	HostKeys             []SSHTargetHostKey `json:"host_keys"`
	AllowedUsers         []string           `json:"allowed_users"`
	AllowedCredentialIDs []string           `json:"allowed_credential_ids"`
	ApproverRequirement  string             `json:"approver_requirement"`
	Revision             int64              `json:"revision"`
	ContractSHA256       string             `json:"contract_sha256"`
	UpdatedAt            time.Time          `json:"updated_at"`
}

// ContractSHA256 is the lowercase hex SHA-256 of t's canonical JSON without
// its times and MAC: what an approval of a login to t commits to.
func (t SSHTarget) ContractSHA256() (string, error) {
	t.MAC, t.CreatedAt, t.UpdatedAt = nil, time.Time{}, time.Time{}
	raw, err := json.Marshal(t)
	if err != nil {
		return "", err
	}
	canonical, err := webauthn.CanonicalObject(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// Summary returns t's projection for the gate process, the vault page and scro ssh target list.
func (t SSHTarget) Summary() (SSHTargetSummary, error) {
	contract, err := t.ContractSHA256()
	if err != nil {
		return SSHTargetSummary{}, err
	}
	list := func(s []string) []string { return append([]string{}, s...) }
	return SSHTargetSummary{
		ID: t.ID, Label: t.Label, Env: t.Env, DialHost: t.DialHost, Port: t.Port,
		HostKeys: append([]SSHTargetHostKey{}, t.HostKeys...), AllowedUsers: list(t.AllowedUsers), AllowedCredentialIDs: list(t.AllowedCredentialIDs),
		ApproverRequirement: t.ApproverRequirement, Revision: t.Revision, ContractSHA256: contract, UpdatedAt: t.UpdatedAt.UTC(),
	}, nil
}

// HasHostKey reports whether t pins the host key blob.
func (t SSHTarget) HasHostKey(blob []byte) bool {
	fingerprint := sshkey.Fingerprint(blob)
	return slices.ContainsFunc(t.HostKeys, func(k SSHTargetHostKey) bool {
		pinned, err := k.Blob()
		return err == nil && k.FingerprintSHA256 == fingerprint && bytes.Equal(pinned, blob)
	})
}

// Clone returns a deep copy of t.
func (t SSHTarget) Clone() SSHTarget {
	t.HostKeys = slices.Clone(t.HostKeys)
	t.AllowedUsers = slices.Clone(t.AllowedUsers)
	t.AllowedCredentialIDs = slices.Clone(t.AllowedCredentialIDs)
	t.MAC = bytes.Clone(t.MAC)
	return t
}

// ValidateApproverRequirement checks an approver requirement.
func ValidateApproverRequirement(r string) error {
	switch r {
	case ApproverAnyPasskey, ApproverIOSIfPaired, ApproverIOSRequired:
		return nil
	}
	return errors.New(`approver_requirement must be "ios_if_paired", "ios_required" or "any_passkey"`)
}

// StricterApprover returns the stricter of two approver requirements. A value
// that is none of the three counts as the strictest.
func StricterApprover(a, b string) string {
	rank := func(r string) int {
		return slices.Index([]string{ApproverIOSRequired, ApproverIOSIfPaired, ApproverAnyPasskey}, r)
	}
	if rank(a) < 0 || rank(b) < 0 {
		return ApproverIOSRequired
	}
	if rank(a) < rank(b) {
		return a
	}
	return b
}

// CanonicalSSHHost checks and canonicalizes a host an SSH client may dial: a
// lowercase name or a canonical IP address without a zone (unmapping
// IPv4-mapped IPv6 addresses).
func CanonicalSSHHost(host string) (string, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return "", errors.New("an IP address must not name a zone")
		}
		return addr.Unmap().String(), nil
	}
	if !sshHostPattern.MatchString(host) || strings.Contains(host, "..") {
		return "", errors.New("must be a lowercase host name or an IP address")
	}
	return host, nil
}

// ValidateSSHHost checks a host an SSH client may dial: a lowercase name or an
// IP address without a zone.
func ValidateSSHHost(host string) error {
	_, err := CanonicalSSHHost(host)
	return err
}

// ValidateSSHUser checks a remote user name.
func ValidateSSHUser(user string) error {
	if !sshUserPattern.MatchString(user) {
		return errors.New("a remote user is 1 to 64 of A-Z, a-z, 0-9, '_', '.', '@', '+' and '-', and starts with a letter, a digit or '_'")
	}
	return nil
}

// ValidateSSHTarget checks the fields the person signs: all but the MAC and
// the times, which the proxy process sets.
func ValidateSSHTarget(t SSHTarget) error {
	if t.Schema != SSHTargetSchema {
		return fmt.Errorf("schema must be %q", SSHTargetSchema)
	}
	if !sshTargetIDPattern.MatchString(t.ID) {
		return errors.New("id must be 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a letter or digit")
	}
	if t.ID == SSHUnknownTarget {
		return fmt.Errorf("id %q stands for a server no SSH target names; choose another", SSHUnknownTarget)
	}
	if t.Label == "" || strings.TrimSpace(t.Label) != t.Label {
		return errors.New("label must not be empty, or start or end with a space")
	}
	if err := ValidateLabel(t.Label); err != nil {
		return err
	}
	if !slices.Contains(SSHEnvironments, t.Env) {
		return errors.New(`env must be "production", "staging" or "development"`)
	}
	if t.DialHost != "" {
		if err := ValidateSSHHost(t.DialHost); err != nil {
			return fmt.Errorf("dial_host: %w", err)
		}
	}
	if t.Port < 1 || t.Port > 65535 {
		return errors.New("port must be from 1 to 65535")
	}
	if t.Revision < 1 {
		return errors.New("revision must be at least 1")
	}
	if len(t.HostKeys) == 0 || len(t.HostKeys) > MaxSSHHostKeys {
		return fmt.Errorf("host_keys must hold 1 to %d host keys", MaxSSHHostKeys)
	}
	seen := map[string]bool{}
	for i, k := range t.HostKeys {
		blob, err := k.Blob()
		if err != nil {
			return fmt.Errorf("host_keys[%d]: public_key_b64 is not base64", i)
		}
		pub, err := sshkey.ParsePublicKey(blob)
		if err != nil {
			return fmt.Errorf("host_keys[%d]: %w", i, err)
		}
		if k.Algorithm != pub.Algorithm() || k.FingerprintSHA256 != pub.Fingerprint() {
			return fmt.Errorf("host_keys[%d]: algorithm or fingerprint_sha256 is not the key's", i)
		}
		if seen[k.FingerprintSHA256] {
			return fmt.Errorf("host_keys[%d]: the same host key twice", i)
		}
		seen[k.FingerprintSHA256] = true
	}
	if len(t.AllowedUsers) == 0 || len(t.AllowedUsers) > MaxSSHUsers {
		return fmt.Errorf("allowed_users must hold 1 to %d users", MaxSSHUsers)
	}
	for i, u := range t.AllowedUsers {
		if err := ValidateSSHUser(u); err != nil {
			return fmt.Errorf("allowed_users[%d]: %w", i, err)
		}
		if slices.Contains(t.AllowedUsers[:i], u) {
			return fmt.Errorf("allowed_users[%d]: the same user twice", i)
		}
	}
	if len(t.AllowedCredentialIDs) > MaxSSHUsers {
		return fmt.Errorf("allowed_credential_ids must hold at most %d ids", MaxSSHUsers)
	}
	for i, id := range t.AllowedCredentialIDs {
		if id == "" || slices.Contains(t.AllowedCredentialIDs[:i], id) {
			return fmt.Errorf("allowed_credential_ids[%d]: an empty id, or the same id twice", i)
		}
	}
	return ValidateApproverRequirement(t.ApproverRequirement)
}

// CheckSSHTargets checks every target, that no two share an id or a host key,
// and that each credential a target names is a stored SSH key.
func CheckSSHTargets(targets []SSHTarget, creds []Credential) error {
	if len(targets) > MaxSSHTargets {
		return fmt.Errorf("a vault holds at most %d SSH targets", MaxSSHTargets)
	}
	ids, keys := map[string]bool{}, map[string]string{}
	for _, t := range targets {
		if ids[t.ID] {
			return fmt.Errorf("ssh target %q is a duplicate", t.ID)
		}
		ids[t.ID] = true
		if len(t.MAC) != 32 {
			return fmt.Errorf("ssh target %q has an empty or invalid MAC", t.ID)
		}
		if err := ValidateSSHTarget(t); err != nil {
			return fmt.Errorf("ssh target %q: %w", t.ID, err)
		}
		for _, k := range t.HostKeys {
			if other, ok := keys[k.FingerprintSHA256]; ok {
				return fmt.Errorf("ssh targets %q and %q have the same host key, %s: give each server its own host key, or put both users on one target", other, t.ID, k.FingerprintSHA256)
			}
			keys[k.FingerprintSHA256] = t.ID
		}
		for _, id := range t.AllowedCredentialIDs {
			if !slices.ContainsFunc(creds, func(c Credential) bool { return c.ID == id && c.SSH != nil }) {
				return fmt.Errorf("ssh target %q: %q is not a stored SSH key", t.ID, id)
			}
		}
	}
	return nil
}

// MACMessage returns what the record MAC of t covers: the domain, 0x00 and the
// canonical record, which is t's state.json encoding without mac.
func (t SSHTarget) MACMessage() ([]byte, error) {
	return macMessage(sshTargetMACDomain, t, nil, "mac")
}

// CheckSSHTargetMAC verifies t's record MAC against the unlocked vault.
func CheckSSHTargetMAC(v RecordVault, t SSHTarget) error {
	msg, err := t.MACMessage()
	if err != nil {
		return err
	}
	return v.CheckRecordMAC(msg, t.MAC)
}

// SSHTargets returns copies of every stored SSH target.
func (s *Store) SSHTargets() []SSHTarget {
	snap := s.snap.Load()
	out := make([]SSHTarget, len(snap.state.SSHTargets))
	for i, t := range snap.state.SSHTargets {
		out[i] = t.Clone()
	}
	runtime.KeepAlive(snap)
	return out
}
