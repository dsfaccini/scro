package sshkey

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
)

// Sizes of the ML-DSA-44 part of AlgMLDSA44Ed25519 (FIPS 204).
const (
	mldsa44PublicKeySize = 1312
	mldsa44SignatureSize = 2420
)

// A composite signature covers the prefix, this label, an empty context and
// the SHA-512 of the message. The ML-DSA part also takes the label as its
// context string, so neither part verifies alone as a plain signature.
const (
	compositePrefix = "CompositeAlgorithmSignatures2025"
	compositeLabel  = "COMPSIG-MLDSA44-Ed25519-SHA512"
)

func compositeMessage(data []byte) []byte {
	digest := sha512.Sum512(data)
	m := make([]byte, 0, len(compositePrefix)+len(compositeLabel)+1+len(digest))
	m = append(m, compositePrefix...)
	m = append(m, compositeLabel...)
	m = append(m, 0)
	return append(m, digest[:]...)
}

func signComposite(pq *mldsa.PrivateKey, ec ed25519.PrivateKey, data []byte) ([]byte, error) {
	m := compositeMessage(data)
	sig, err := pq.Sign(nil, m, &mldsa.Options{Context: compositeLabel})
	if err != nil {
		return nil, err
	}
	return append(sig, ed25519.Sign(ec, m)...), nil
}

func verifyComposite(pq *mldsa.PublicKey, ec ed25519.PublicKey, data, sig []byte) bool {
	if len(sig) != mldsa44SignatureSize+ed25519.SignatureSize {
		return false
	}
	m := compositeMessage(data)
	pqOK := mldsa.Verify(pq, m, sig[:mldsa44SignatureSize], &mldsa.Options{Context: compositeLabel}) == nil
	ecOK := ed25519.Verify(ec, m, sig[mldsa44SignatureSize:])
	return pqOK && ecOK
}
