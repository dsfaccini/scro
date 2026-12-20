package sigv4

import (
	"bytes"
	"errors"
	"regexp"
)

// KeyPair is an AWS access key pair parsed from a credential's secret. Its
// slices alias the secret, so clearing the secret clears them.
type KeyPair struct {
	id, secret []byte
}

// AccessKeyID is the access key id, aliasing the secret.
func (k KeyPair) AccessKeyID() []byte { return k.id }

// SecretAccessKey is the secret access key, aliasing the secret.
func (k KeyPair) SecretAccessKey() []byte { return k.secret }

// accessKeyIDPattern is a long-term access key id: AKIA, then the rest of
// IAM's accessKeyIdType, [\w]+ of 16 to 128 characters (C31).
var accessKeyIDPattern = regexp.MustCompile(`^AKIA[A-Za-z0-9_]{12,124}$`)

const maxSecretAccessKey = 128

// ParseSecret splits an AWS credential's secret, {access key id}:{secret
// access key}, at its first ':' (docs/design/aws-proxy.md §6). The key id is a
// long-term AKIA key; a temporary ASIA key is refused (C31). The secret access
// key is 1 to 128 printable ASCII characters other than space. An error never
// names the secret or the key id.
func ParseSecret(secret []byte) (KeyPair, error) {
	i := bytes.IndexByte(secret, ':')
	if i < 0 {
		return KeyPair{}, errors.New("an AWS secret must be {access key id}:{secret access key}")
	}
	id, key := secret[:i], secret[i+1:]
	if !accessKeyIDPattern.Match(id) {
		if bytes.HasPrefix(id, []byte("ASIA")) {
			return KeyPair{}, errors.New("the access key id is a temporary ASIA key; store a long-term AKIA key (C31)")
		}
		return KeyPair{}, errors.New("the access key id must be a long-term key: AKIA, then 12 to 124 of A-Z, a-z, 0-9 and '_'")
	}
	if len(key) == 0 || len(key) > maxSecretAccessKey {
		return KeyPair{}, errors.New("the secret access key must be 1 to 128 characters")
	}
	for _, c := range key {
		if c <= ' ' || c > '~' {
			return KeyPair{}, errors.New("the secret access key must be printable ASCII with no space")
		}
	}
	return KeyPair{id: id, secret: key}, nil
}
