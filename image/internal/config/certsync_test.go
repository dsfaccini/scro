package config

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func genSelfSignedPair(t *testing.T, dnsName string, serial int64, notBefore, notAfter time.Time) (crtPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
}

func TestFindLatestKeyPairAndSyncRelay(t *testing.T) {
	const host = "vault-t1.scro.example"
	now := time.Now()
	base := t.TempDir()
	certDir := filepath.Join(base, "certs")
	outDir := filepath.Join(base, "relay-fallback")
	if err := os.Mkdir(outDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outDir, 0o750); err != nil {
		t.Fatal(err)
	}

	// Missing cert dir returns ErrCertNotFound.
	if err := SyncRelayKeyPair(certDir, host, outDir, os.Getegid(), now); !errors.Is(err, ErrCertNotFound) {
		t.Fatalf("expected ErrCertNotFound, got %v", err)
	}

	// Valid cert plus a symlinked newer cert outside certDir (must be rejected by os.OpenRoot).
	ca1 := filepath.Join(certDir, "ca-one", host)
	if err := os.MkdirAll(ca1, 0o700); err != nil {
		t.Fatal(err)
	}
	c1, k1 := genSelfSignedPair(t, host, 10, now.Add(-time.Hour), now.Add(2*time.Hour))
	if err := os.WriteFile(filepath.Join(ca1, host+".crt"), c1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ca1, host+".key"), k1, 0o600); err != nil {
		t.Fatal(err)
	}

	// Symlink escape attempt with much later expiry.
	outside := filepath.Join(base, "outside.crt")
	cSym, kSym := genSelfSignedPair(t, host, 99, now.Add(-time.Hour), now.Add(48*time.Hour))
	if err := os.WriteFile(outside, cSym, 0o600); err != nil {
		t.Fatal(err)
	}
	caSym := filepath.Join(certDir, "ca-sym", host)
	if err := os.MkdirAll(caSym, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(caSym, host+".crt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caSym, host+".key"), kSym, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := SyncRelayKeyPair(certDir, host, outDir, os.Getegid(), now); err != nil {
		t.Fatalf("SyncRelayKeyPair failed: %v", err)
	}
	dstDir := filepath.Join(outDir, RelayCertSubdir, host)
	gotCrt, err := os.ReadFile(filepath.Join(dstDir, host+".crt"))
	if err != nil || !bytes.Equal(gotCrt, c1) {
		t.Fatalf("synced cert mismatch (symlink must be ignored): err=%v", err)
	}
	gotKey, err := os.ReadFile(filepath.Join(dstDir, host+".key"))
	if err != nil || !bytes.Equal(gotKey, k1) {
		t.Fatalf("synced key mismatch: err=%v", err)
	}
	for _, name := range []string{host + ".crt", host + ".key"} {
		info, err := os.Lstat(filepath.Join(dstDir, name))
		if err != nil || info.Mode().Perm() != 0o640 {
			t.Fatalf("%s mode = %v, err=%v, want 0640", name, info, err)
		}
	}

	// Idempotent sync preserves inode / modtime when bytes are unchanged.
	before, err := os.Lstat(filepath.Join(dstDir, host+".crt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := SyncRelayKeyPair(certDir, host, outDir, os.Getegid(), now); err != nil {
		t.Fatalf("second SyncRelayKeyPair failed: %v", err)
	}
	after, err := os.Lstat(filepath.Join(dstDir, host+".crt"))
	if err != nil || !before.ModTime().Equal(after.ModTime()) {
		t.Fatalf("expected unchanged file on idempotent sync")
	}

	// Newer valid cert replaces synced pair.
	ca2 := filepath.Join(certDir, "ca-two", host)
	if err := os.MkdirAll(ca2, 0o700); err != nil {
		t.Fatal(err)
	}
	c2, k2 := genSelfSignedPair(t, host, 20, now.Add(-time.Hour), now.Add(6*time.Hour))
	if err := os.WriteFile(filepath.Join(ca2, host+".crt"), c2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ca2, host+".key"), k2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SyncRelayKeyPair(certDir, host, outDir, os.Getegid(), now); err != nil {
		t.Fatalf("renewal SyncRelayKeyPair failed: %v", err)
	}
	gotCrt2, err := os.ReadFile(filepath.Join(dstDir, host+".crt"))
	if err != nil || !bytes.Equal(gotCrt2, c2) {
		t.Fatalf("expected renewed cert c2, err=%v", err)
	}

	// Group/world-writable outDir is refused.
	badOut := filepath.Join(base, "bad-out")
	if err := os.Mkdir(badOut, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badOut, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := SyncRelayKeyPair(certDir, host, badOut, os.Getegid(), now); err == nil {
		t.Fatal("expected error for group-writable outDir")
	}

	// Symlinked outDir is refused.
	symOut := filepath.Join(base, "sym-out")
	if err := os.Symlink(outDir, symOut); err != nil {
		t.Fatal(err)
	}
	if err := SyncRelayKeyPair(certDir, host, symOut, os.Getegid(), now); err == nil {
		t.Fatal("expected error for symlinked outDir")
	}
}

func TestExportPublicCerts(t *testing.T) {
	const vaultHost = "vault-t1.scro.example"
	const uiHost = "app-t1.scro.example"
	now := time.Now()
	base := t.TempDir()
	certDir := filepath.Join(base, "certs")
	outDir := filepath.Join(base, "tls-public")
	if err := os.Mkdir(outDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outDir, 0o750); err != nil {
		t.Fatal(err)
	}

	caDir := filepath.Join(certDir, "ca-prod")
	vDir := filepath.Join(caDir, vaultHost)
	uDir := filepath.Join(caDir, uiHost)
	if err := os.MkdirAll(vDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(uDir, 0o700); err != nil {
		t.Fatal(err)
	}
	vc, vk := genSelfSignedPair(t, vaultHost, 1, now.Add(-time.Hour), now.Add(2*time.Hour))
	uc, _ := genSelfSignedPair(t, uiHost, 2, now.Add(-time.Hour), now.Add(2*time.Hour))
	// Intentionally append a private key block to a bogus newer .crt: it MUST be rejected!
	badDir := filepath.Join(certDir, "ca-poison", vaultHost)
	if err := os.MkdirAll(badDir, 0o700); err != nil {
		t.Fatal(err)
	}
	poisonC, poisonK := genSelfSignedPair(t, vaultHost, 99, now.Add(-time.Hour), now.Add(48*time.Hour))
	if err := os.WriteFile(filepath.Join(badDir, vaultHost+".crt"), append(bytes.Clone(poisonC), poisonK...), 0o600); err != nil {
		t.Fatal(err)
	}
	// Write valid vault cert with NO .key file to prove ExportPublicCerts never opens .key files.
	if err := os.WriteFile(filepath.Join(vDir, vaultHost+".crt"), vc, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(uDir, uiHost+".crt"), uc, 0o600); err != nil {
		t.Fatal(err)
	}
	// Confirm vk unused isn't an issue; also ensure key file is never exported.
	_ = vk

	if err := ExportPublicCerts(certDir, vaultHost, uiHost, outDir, os.Getegid(), now); err != nil {
		t.Fatalf("ExportPublicCerts failed: %v", err)
	}
	gotV, err := os.ReadFile(filepath.Join(outDir, "vault.crt"))
	if err != nil || !bytes.Equal(gotV, vc) || bytes.Contains(gotV, []byte("PRIVATE KEY")) {
		t.Fatalf("exported vault.crt mismatch or leaked private key: err=%v", err)
	}
	gotU, err := os.ReadFile(filepath.Join(outDir, "ui.crt"))
	if err != nil || !bytes.Equal(gotU, uc) || bytes.Contains(gotU, []byte("PRIVATE KEY")) {
		t.Fatalf("exported ui.crt mismatch or leaked private key: err=%v", err)
	}
	entries, err := os.ReadDir(outDir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected exactly 2 exported files (vault.crt, ui.crt), got %v err=%v", entries, err)
	}
	for _, name := range []string{"vault.crt", "ui.crt"} {
		info, err := os.Lstat(filepath.Join(outDir, name))
		if err != nil || info.Mode().Perm() != 0o640 {
			t.Fatalf("%s mode = %v err=%v, want 0640", name, info, err)
		}
	}
}
