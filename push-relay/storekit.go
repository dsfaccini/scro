package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"strings"
	"time"
)

// appleRootG3DER is Apple Root CA - G3, downloaded from
// https://www.apple.com/certificateauthority/AppleRootCA-G3.cer. Its SHA-256
// fingerprint, appleRootG3SHA256, is the one Apple publishes in its root store
// list, https://support.apple.com/en-us/126047; the certificate authority page
// https://www.apple.com/certificateauthority/ links the file but lists no
// fingerprint.
//
//go:embed AppleRootCA-G3.cer
var appleRootG3DER []byte

const appleRootG3SHA256 = "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179"

// appleRoots returns a pool that holds the embedded Apple Root CA - G3 only,
// once its bytes match the published fingerprint.
func appleRoots() (*x509.CertPool, error) {
	sum := sha256.Sum256(appleRootG3DER)
	if hex.EncodeToString(sum[:]) != appleRootG3SHA256 {
		return nil, errors.New("the embedded Apple Root CA - G3 does not match its published fingerprint")
	}
	root, err := x509.ParseCertificate(appleRootG3DER)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return pool, nil
}

var (
	// The App Store's receipt-signing leaf and the Apple Worldwide Developer
	// Relations intermediate carry these extensions (push-relay.md §2, check 2).
	oidStoreKitLeaf         = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 11, 1}
	oidStoreKitIntermediate = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 2, 1}
)

// storeKitPolicy is what a StoreKit proof's transaction must hold
// (push-relay.md §2, check 4).
type storeKitPolicy struct {
	bundleID     string
	productIDs   map[string]bool
	environments map[string]bool
}

// proofError names the check of push-relay.md §2 a proof failed.
type proofError struct {
	check  string
	detail string
}

func (e *proofError) Error() string {
	return "The proof fails the " + e.check + " check: " + e.detail + "."
}

func proofFails(check, detail string) (time.Time, error) {
	return time.Time{}, &proofError{check: check, detail: detail}
}

// transaction holds the fields of a JWSTransaction payload the relay checks.
type transaction struct {
	BundleID       string `json:"bundleId"`
	ProductID      string `json:"productId"`
	Environment    string `json:"environment"`
	Type           string `json:"type"`
	ExpiresDate    *int64 `json:"expiresDate"`
	RevocationDate *int64 `json:"revocationDate"`
	SignedDate     *int64 `json:"signedDate"`
}

// maxClockSkew is how far ahead of the relay's clock a signedDate may be.
const maxClockSkew = 5 * time.Minute

var b64url = base64.RawURLEncoding.Strict()

// verifyStoreKit checks a StoreKit Transaction.jwsRepresentation against
// roots, in the order of push-relay.md §2, and returns the subscription's
// expiry. The chain is checked at the payload's signedDate, as Apple's App
// Store Server Library does offline: a yearly subscription's JWS can outlive
// its leaf certificate, and expiresDate, checked at now, bounds the proof.
// Each failure is a *proofError.
func verifyStoreKit(jws string, roots *x509.CertPool, policy storeKitPolicy, now time.Time) (time.Time, error) {
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		return proofFails("jws", "it is not a compact JWS")
	}
	var header struct {
		Alg string   `json:"alg"`
		X5c []string `json:"x5c"`
	}
	headerJSON, err := b64url.DecodeString(parts[0])
	if err != nil || json.Unmarshal(headerJSON, &header) != nil {
		return proofFails("jws", "its header is not base64url JSON")
	}

	// 1. alg and x5c.
	if header.Alg != "ES256" {
		return proofFails("alg", "the header's alg is not ES256")
	}
	if len(header.X5c) != 3 {
		return proofFails("x5c", "the header's x5c does not hold three certificates")
	}
	certs := make([]*x509.Certificate, len(header.X5c))
	for i, s := range header.X5c {
		der, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return proofFails("x5c", "a certificate in x5c is not base64")
		}
		if certs[i], err = x509.ParseCertificate(der); err != nil {
			return proofFails("x5c", "a certificate in x5c does not parse")
		}
	}
	leaf, intermediate := certs[0], certs[1]

	// The payload is read before its signature is checked, for signedDate:
	// the signature check below binds it.
	var tx transaction
	payloadJSON, err := b64url.DecodeString(parts[1])
	if err != nil || json.Unmarshal(payloadJSON, &tx) != nil {
		return proofFails("jws", "its payload is not base64url JSON")
	}

	// 2. The chain, at signedDate, to the embedded root, through x5c's
	// intermediate.
	if tx.SignedDate == nil {
		return proofFails("signedDate", "the transaction has no signedDate")
	}
	signed := time.UnixMilli(*tx.SignedDate)
	if signed.After(now.Add(maxClockSkew)) {
		return proofFails("signedDate", "the transaction's signedDate is in the future")
	}
	intermediates := x509.NewCertPool()
	intermediates.AddCert(intermediate)
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   signed,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil || !slices.ContainsFunc(chains, func(c []*x509.Certificate) bool {
		return len(c) == 3 && c[1].Equal(intermediate)
	}) {
		return proofFails("chain", "its x5c chain does not verify to Apple Root CA - G3 at its signedDate")
	}
	if !hasExtension(leaf, oidStoreKitLeaf) {
		return proofFails("chain", "its leaf certificate lacks the App Store extension")
	}
	if !hasExtension(intermediate, oidStoreKitIntermediate) {
		return proofFails("chain", "its intermediate certificate lacks the Apple WWDR extension")
	}

	// 3. The leaf's key over header.payload.
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return proofFails("signature", "its leaf key is not P-256")
	}
	sig, err := b64url.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return proofFails("signature", "its signature is not 64 bytes of base64url")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return proofFails("signature", "its signature does not verify with the leaf's key")
	}

	// 4. The transaction.
	switch {
	case tx.BundleID != policy.bundleID:
		return proofFails("bundleId", "the transaction is for another app")
	case !policy.productIDs[tx.ProductID]:
		return proofFails("productId", "the transaction is for another product")
	case !policy.environments[tx.Environment]:
		return proofFails("environment", "the relay does not accept the transaction's environment")
	case tx.Type != "Auto-Renewable Subscription":
		return proofFails("type", "the transaction is not an auto-renewable subscription")
	case tx.ExpiresDate == nil || !time.UnixMilli(*tx.ExpiresDate).After(now):
		return proofFails("expiresDate", "the subscription has expired")
	case tx.RevocationDate != nil:
		return proofFails("revocationDate", "the App Store refunded the transaction")
	}
	return time.UnixMilli(*tx.ExpiresDate), nil
}

func hasExtension(cert *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	return slices.ContainsFunc(cert.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oid) })
}
