package store

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"regexp"
	"strings"
)

// Machine key custody tiers for hardware-bound and forwarder-bound machine tokens.
const (
	KeyTierSecureEnclave = "secure_enclave"
	KeyTierTPM2          = "tpm2"
	KeyTierForwarder     = "forwarder"
)

// ForwarderInstancePrefix is the prefix of verified forwarder-minted session
// and group instance ids: fw:<token_id>:g_<group>[/m_<member>].
const ForwarderInstancePrefix = "fw:"

var (
	forwarderSuffixPattern      = regexp.MustCompile(`^g_[A-Za-z0-9_-]{4,32}(/m_[A-Za-z0-9_-]{1,32})?$`)
	forwarderBlockSuffixPattern = regexp.MustCompile(`^g_[A-Za-z0-9_-]{4,32}(/(m_[A-Za-z0-9_-]{1,32}|\*))?$`)
	forwarderInstancePattern    = regexp.MustCompile(`^fw:[A-Za-z0-9_-]{11}:g_[A-Za-z0-9_-]{4,32}(/m_[A-Za-z0-9_-]{1,32})?$`)
	forwarderGroupBlockPattern  = regexp.MustCompile(`^fw:[A-Za-z0-9_-]{11}:g_[A-Za-z0-9_-]{4,32}/\*$`)
)

// ValidateKeyTier checks a machine key custody tier. Empty means unset.
func ValidateKeyTier(tier string) error {
	switch tier {
	case "", KeyTierSecureEnclave, KeyTierTPM2, KeyTierForwarder:
		return nil
	default:
		return errors.New("key_tier must be secure_enclave, tpm2, or forwarder")
	}
}

// ValidateMachinePublicKey checks an SPKI DER ECDSA P-256 public key for a
// hardware-bound or forwarder-bound machine token.
func ValidateMachinePublicKey(spki []byte) error {
	if len(spki) == 0 {
		return errors.New("public_key is required")
	}
	if len(spki) > 256 {
		return errors.New("public_key is too large")
	}
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return errors.New("public_key must be valid SPKI DER")
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P256() {
		return errors.New("public_key must be an ECDSA P-256 key")
	}
	// Require canonical SPKI re-encoding so non-canonical DER cannot slip in.
	canon, err := x509.MarshalPKIXPublicKey(ecPub)
	if err != nil || string(canon) != string(spki) {
		return errors.New("public_key must be canonical P-256 SPKI DER")
	}
	return nil
}

// ParseMachinePublicKey validates and returns the P-256 public key from SPKI DER.
func ParseMachinePublicKey(spki []byte) (*ecdsa.PublicKey, error) {
	if err := ValidateMachinePublicKey(spki); err != nil {
		return nil, err
	}
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, err
	}
	return pub.(*ecdsa.PublicKey), nil
}

// GroupOfInstance returns the group scope of a caller instance_id.
// Only canonical forwarder caller instance IDs (fw:<tok>:g_<group>[/m_<member>])
// are split on '/'; explicit block selectors (fw:<tok>:g_<group>/*) are NOT
// caller instance IDs (use GroupOfBlockSelector for block selectors), and
// cloud-job JWT instance IDs (which may contain '/' in repo subjects such as
// jwt:ci:repo:octo/hello:pull_request) are returned whole.
func GroupOfInstance(instanceID string) string {
	if instanceID == "" {
		return ""
	}
	if forwarderInstancePattern.MatchString(instanceID) {
		if i := strings.IndexByte(instanceID, '/'); i >= 0 {
			return instanceID[:i]
		}
	}
	return instanceID
}

// GroupOfBlockSelector returns the forwarder group scope (fw:<tok>:g_<group>)
// for an explicit group block selector (fw:<tok>:g_<group>/*), or "" otherwise.
func GroupOfBlockSelector(selector string) string {
	if forwarderGroupBlockPattern.MatchString(selector) {
		return strings.TrimSuffix(selector, "/*")
	}
	return ""
}

// ValidForwarderSuffix reports whether s matches g_<group>[/m_<member>].
func ValidForwarderSuffix(s string) bool {
	return forwarderSuffixPattern.MatchString(s)
}

// ValidForwarderBlockSuffix reports whether s matches g_<group>,
// g_<group>/m_<member>, or the explicit group block selector g_<group>/*.
func ValidForwarderBlockSuffix(s string) bool {
	return forwarderBlockSuffixPattern.MatchString(s)
}

// IsGroupBlockSelector reports whether instanceID is an explicit forwarder
// group block selector (fw:<tok>:g_<group>/*).
func IsGroupBlockSelector(instanceID string) bool {
	return forwarderGroupBlockPattern.MatchString(instanceID)
}

// IsBlockableInstanceID reports whether instanceID carries a supported verified
// instance prefix ("jwt:" or "fw:").
func IsBlockableInstanceID(instanceID string) bool {
	return strings.HasPrefix(instanceID, InstanceIDPrefix) || strings.HasPrefix(instanceID, ForwarderInstancePrefix)
}
