package store

import (
	"errors"
	"strings"
)

// Placeholder format identifiers. The empty string preserves the existing
// preset placeholder format; "jwt" wraps the base placeholder as the third
// dot-separated segment of an unsigned JWT shell.
const (
	PlaceholderFormatDefault = ""
	PlaceholderFormatJWT     = "jwt"

	// JWTPlaceholderHeader is base64url({"alg":"none","typ":"JWT"}).
	JWTPlaceholderHeader = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"
	// JWTPlaceholderPayload is base64url({"sub":"0","iat":0,"exp":4102444800}).
	JWTPlaceholderPayload = "eyJzdWIiOiIwIiwiaWF0IjowLCJleHAiOjQxMDI0NDQ4MDB9"
	// JWTPlaceholderPrefix is "<header>.<payload>." (85 bytes).
	JWTPlaceholderPrefix = JWTPlaceholderHeader + "." + JWTPlaceholderPayload + "."
)

// ValidatePlaceholderFormat accepts "" (default) or "jwt".
func ValidatePlaceholderFormat(format string) error {
	switch format {
	case PlaceholderFormatDefault, PlaceholderFormatJWT:
		return nil
	default:
		return errors.New(`placeholder_format must be empty or "jwt"`)
	}
}

// EffectivePlaceholderFormat normalizes a placeholder format string to its
// canonical value: PlaceholderFormatJWT ("jwt") for "jwt", else
// PlaceholderFormatDefault ("").
func EffectivePlaceholderFormat(format string) string {
	if format == PlaceholderFormatJWT {
		return PlaceholderFormatJWT
	}
	return PlaceholderFormatDefault
}

// CredentialPlaceholderFormat reports the effective placeholder format of c's
// stored placeholder.
func CredentialPlaceholderFormat(c Credential) string {
	if IsJWTPlaceholder(c.Placeholder) {
		return PlaceholderFormatJWT
	}
	return PlaceholderFormatDefault
}

// MatchesPlaceholderFormat reports whether c's stored placeholder matches
// wantFormat after normalization.
func MatchesPlaceholderFormat(c Credential, wantFormat string) bool {
	return CredentialPlaceholderFormat(c) == EffectivePlaceholderFormat(wantFormat)
}

// FormatJWTPlaceholder builds a strictly three-segment JWT-shaped placeholder
// from base. Dots inside base are replaced with '-' so credential IDs like
// "api.prod" never add a fourth segment. The third segment is padded to a
// multiple of four characters using "-AA" (len%4==1), "-A" (len%4==2), or "-"
// (len%4==3) so all three segments are canonical RFC 4648 §3.5 base64url with
// zero unused trailing pad bits while preserving marker word boundaries.
// The result is checked with ValidatePlaceholder so it stays printable in shell
// lines, holds the marker word ("scro" or "cram"), and fits within
// MaxPlaceholderLen.
func FormatJWTPlaceholder(base string) (string, error) {
	if base == "" {
		return "", errors.New("placeholder base must not be empty")
	}
	if strings.HasPrefix(base, JWTPlaceholderPrefix) {
		return "", errors.New("placeholder base is already JWT-formatted")
	}
	tail := strings.ReplaceAll(base, ".", "-")
	switch len(tail) % 4 {
	case 1:
		tail += "-AA"
	case 2:
		tail += "-A"
	case 3:
		tail += "-"
	}
	candidate := JWTPlaceholderPrefix + tail
	if err := ValidatePlaceholder(candidate); err != nil {
		return "", err
	}
	return candidate, nil
}

// IsJWTPlaceholder reports whether p is a valid three-segment JWT-shaped
// placeholder using the canonical header and payload prefix.
func IsJWTPlaceholder(p string) bool {
	_, ok := JWTPlaceholderTail(p)
	return ok
}

// JWTPlaceholderTail returns the third segment of a valid three-segment
// JWT-shaped placeholder, or ("", false) otherwise.
func JWTPlaceholderTail(p string) (string, bool) {
	if !strings.HasPrefix(p, JWTPlaceholderPrefix) {
		return "", false
	}
	tail := strings.TrimPrefix(p, JWTPlaceholderPrefix)
	if tail == "" || strings.Contains(tail, ".") {
		return "", false
	}
	if ValidatePlaceholder(p) != nil {
		return "", false
	}
	return tail, true
}
