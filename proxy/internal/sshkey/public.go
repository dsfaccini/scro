package sshkey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// Key algorithms, as the first field of a public key blob names them.
const (
	AlgP256           = "ecdsa-sha2-nistp256"
	AlgP384           = "ecdsa-sha2-nistp384"
	AlgP521           = "ecdsa-sha2-nistp521"
	AlgEd25519        = "ssh-ed25519"
	AlgMLDSA44Ed25519 = "ssh-mldsa44-ed25519"
	AlgRSA            = "ssh-rsa"
)

// Signature algorithms of an AlgRSA key (RFC 8332). scro never signs with or
// accepts the SHA-1 signature algorithm, which shares its name with AlgRSA.
const (
	SigRSASHA256 = "rsa-sha2-256"
	SigRSASHA512 = "rsa-sha2-512"
)

// RSA modulus sizes.
const (
	MinRSABits = 2048
	MaxRSABits = 8192
)

// LegacyDeprecatedAfter is the last day scro recommends the import-only
// algorithms, AlgEd25519 and AlgP256.
const LegacyDeprecatedAfter = "2027-12-31"

// DeprecatedAfter returns the last day scro recommends algorithm, or "".
func DeprecatedAfter(algorithm string) string {
	if algorithm == AlgEd25519 || algorithm == AlgP256 {
		return LegacyDeprecatedAfter
	}
	return ""
}

// PublicKey is a parsed SSH public key.
type PublicKey struct {
	algorithm string
	blob      []byte
	ecdsa     *ecdsa.PublicKey
	ed25519   ed25519.PublicKey
	mldsa     *mldsa.PublicKey
	rsa       *rsa.PublicKey
}

func curveOf(algorithm string) (elliptic.Curve, string) {
	switch algorithm {
	case AlgP256:
		return elliptic.P256(), "nistp256"
	case AlgP384:
		return elliptic.P384(), "nistp384"
	case AlgP521:
		return elliptic.P521(), "nistp521"
	}
	return nil, ""
}

// ParsePublicKey reads a public key blob. It refuses certificates, DSA,
// security-key types, and RSA keys outside MinRSABits to MaxRSABits.
func ParsePublicKey(blob []byte) (*PublicKey, error) {
	r := NewReader(blob)
	k := &PublicKey{algorithm: string(r.String()), blob: bytes.Clone(blob)}
	if err := r.Err(); err != nil {
		return nil, err
	}
	switch k.algorithm {
	case AlgP256, AlgP384, AlgP521:
		curve, name := curveOf(k.algorithm)
		gotName, point := string(r.String()), r.String()
		if err := r.Done(); err != nil {
			return nil, err
		}
		if gotName != name {
			return nil, errors.New("ssh ecdsa key names another curve")
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, point)
		if err != nil {
			return nil, errors.New("ssh ecdsa key is not a point on its curve")
		}
		k.ecdsa = pub
	case AlgEd25519:
		pub := r.String()
		if err := r.Done(); err != nil {
			return nil, err
		}
		if len(pub) != ed25519.PublicKeySize {
			return nil, errors.New("ssh ed25519 key has the wrong size")
		}
		k.ed25519 = bytes.Clone(pub)
	case AlgMLDSA44Ed25519:
		pub := r.String()
		if err := r.Done(); err != nil {
			return nil, err
		}
		if len(pub) != mldsa44PublicKeySize+ed25519.PublicKeySize {
			return nil, errors.New("ssh mldsa44-ed25519 key has the wrong size")
		}
		pq, err := mldsa.NewPublicKey(mldsa.MLDSA44(), pub[:mldsa44PublicKeySize])
		if err != nil {
			return nil, errors.New("ssh mldsa44-ed25519 key has an invalid ML-DSA part")
		}
		k.mldsa, k.ed25519 = pq, bytes.Clone(pub[mldsa44PublicKeySize:])
	case AlgRSA:
		e, n := r.Mpint(), r.Mpint()
		if err := r.Done(); err != nil {
			return nil, err
		}
		if !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 || e.Bit(0) == 0 {
			return nil, errors.New("ssh rsa key has an unsupported exponent")
		}
		if n.BitLen() < MinRSABits || n.BitLen() > MaxRSABits {
			return nil, fmt.Errorf("ssh rsa key must have %d to %d bits", MinRSABits, MaxRSABits)
		}
		k.rsa = &rsa.PublicKey{N: n, E: int(e.Int64())}
	case "ssh-dss":
		return nil, errors.New("ssh-dss keys are not supported")
	default:
		return nil, errors.New("unsupported ssh key algorithm")
	}
	return k, nil
}

// ParseAuthorizedKey reads one "algorithm base64 [comment]" line.
func ParseAuthorizedKey(line string) (*PublicKey, string, error) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return nil, "", errors.New("ssh public key line needs an algorithm and a key")
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(fields[1])
	if err != nil {
		return nil, "", errors.New("ssh public key line is not valid base64")
	}
	k, err := ParsePublicKey(blob)
	if err != nil {
		return nil, "", err
	}
	if k.algorithm != fields[0] {
		return nil, "", errors.New("ssh public key line names another algorithm than its key")
	}
	return k, strings.Join(fields[2:], " "), nil
}

// Algorithm returns the key algorithm.
func (k *PublicKey) Algorithm() string { return k.algorithm }

// Blob returns a copy of the wire encoding.
func (k *PublicKey) Blob() []byte { return bytes.Clone(k.blob) }

// Bits returns the RSA modulus size, or 0 for every other algorithm.
func (k *PublicKey) Bits() int {
	if k.rsa == nil {
		return 0
	}
	return k.rsa.N.BitLen()
}

// Fingerprint returns the SHA256:… fingerprint ssh-keygen -l prints.
func (k *PublicKey) Fingerprint() string { return Fingerprint(k.blob) }

// Fingerprint returns the SHA256:… fingerprint of a public key blob.
func Fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// AuthorizedKey returns the authorized_keys line of k without a newline.
func (k *PublicKey) AuthorizedKey(comment string) string {
	line := k.algorithm + " " + base64.StdEncoding.EncodeToString(k.blob)
	if comment != "" {
		line += " " + comment
	}
	return line
}

// SignatureAlgorithms lists the algorithms k's signatures may name.
func (k *PublicKey) SignatureAlgorithms() []string {
	if k.algorithm == AlgRSA {
		return []string{SigRSASHA512, SigRSASHA256}
	}
	return []string{k.algorithm}
}

// ErrBadSignature means a signature does not verify.
var ErrBadSignature = errors.New("ssh signature does not verify")

// Verify checks a wire signature over data and returns its algorithm.
func (k *PublicKey) Verify(data, signature []byte) (string, error) {
	r := NewReader(signature)
	alg, sig := string(r.String()), r.String()
	if err := r.Done(); err != nil {
		return "", err
	}
	ok := false
	switch k.algorithm {
	case AlgP256, AlgP384, AlgP521:
		if alg != k.algorithm {
			return "", ErrBadSignature
		}
		sr := NewReader(sig)
		rInt, sInt := sr.Mpint(), sr.Mpint()
		if err := sr.Done(); err != nil {
			return "", err
		}
		ok = ecdsa.Verify(k.ecdsa, ecdsaDigest(k.algorithm, data), rInt, sInt)
	case AlgEd25519:
		ok = alg == AlgEd25519 && len(sig) == ed25519.SignatureSize && ed25519.Verify(k.ed25519, data, sig)
	case AlgMLDSA44Ed25519:
		ok = alg == AlgMLDSA44Ed25519 && verifyComposite(k.mldsa, k.ed25519, data, sig)
	case AlgRSA:
		hash, digest := rsaDigest(alg, data)
		ok = hash != 0 && rsa.VerifyPKCS1v15(k.rsa, hash, digest, sig) == nil
	}
	if !ok {
		return "", ErrBadSignature
	}
	return alg, nil
}

// VerifyHostSignature checks a host key's signature over an SSH session id,
// as a session-bind@openssh.com message carries it.
func VerifyHostSignature(hostKey, sessionID, signature []byte) error {
	k, err := ParsePublicKey(hostKey)
	if err != nil {
		return err
	}
	_, err = k.Verify(sessionID, signature)
	return err
}

func ecdsaDigest(algorithm string, data []byte) []byte {
	switch algorithm {
	case AlgP256:
		sum := sha256.Sum256(data)
		return sum[:]
	case AlgP384:
		sum := sha512.Sum384(data)
		return sum[:]
	}
	sum := sha512.Sum512(data)
	return sum[:]
}

func rsaDigest(sigAlg string, data []byte) (crypto.Hash, []byte) {
	switch sigAlg {
	case SigRSASHA256:
		sum := sha256.Sum256(data)
		return crypto.SHA256, sum[:]
	case SigRSASHA512:
		sum := sha512.Sum512(data)
		return crypto.SHA512, sum[:]
	}
	return 0, nil
}

func ecdsaBlob(algorithm string, point []byte) []byte {
	_, name := curveOf(algorithm)
	b := AppendString(nil, algorithm)
	b = AppendString(b, name)
	return AppendString(b, point)
}

func rsaBlob(pub *rsa.PublicKey) []byte {
	b := AppendString(nil, AlgRSA)
	b = AppendMpint(b, big.NewInt(int64(pub.E)))
	return AppendMpint(b, pub.N)
}

func rawBlob(algorithm string, parts ...[]byte) []byte {
	return AppendString(AppendString(nil, algorithm), bytes.Join(parts, nil))
}
