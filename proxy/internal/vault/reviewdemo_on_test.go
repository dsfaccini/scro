//go:build scrodemo

package vault

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"testing"
	"time"
)

// The review demo's seal opens as the vault page's does (OpenAppVaultKey,
// docs/formats.md "Vault crypto"), only for its credential id, and only while
// unlocked.
func TestSealAppVaultKeyForReviewDemo(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	check, err := SealVaultCheck(key)
	if err != nil {
		t.Fatal(err)
	}
	v := New(check, newFakeClock(), nil)
	unwrap, err := hpke.DHKEM(ecdh.P256()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	id := []byte("app credential id")
	if _, err := v.SealAppVaultKeyForReviewDemo(unwrap.PublicKey().Bytes(), id); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked: %v, want ErrLocked", err)
	}
	if err := v.Unlock(key, time.Hour); err != nil {
		t.Fatal(err)
	}
	sealed, err := v.SealAppVaultKeyForReviewDemo(unwrap.PublicKey().Bytes(), id)
	if err != nil || len(sealed) != SealedEncSize+KeySize+sealTagSize {
		t.Fatalf("sealed %d bytes, %v", len(sealed), err)
	}
	if opened, err := OpenAppVaultKey(unwrap, id, sealed); err != nil || !bytes.Equal(opened, key) {
		t.Fatalf("open: %x %v", opened, err)
	}
	if _, err := OpenAppVaultKey(unwrap, []byte("another id"), sealed); err == nil {
		t.Fatal("the seal opened for another credential id")
	}
	pq, err := v.SealKeyPQ()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.SealAppVaultKeyForReviewDemo(pq, id); !errors.Is(err, ErrSealed) {
		t.Fatalf("a post-quantum key: %v, want ErrSealed", err)
	}
}
