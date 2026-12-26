package attestation

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type stubReporter struct {
	fn func(userData [UserDataSize]byte) (RawEvidence, error)
}

func (s stubReporter) GetExtReport(userData [UserDataSize]byte) (RawEvidence, error) {
	return s.fn(userData)
}

type tableEntry struct {
	guid [16]byte
	data []byte
}

func buildCertTable(entries []tableEntry) []byte {
	headerLen := (len(entries) + 1) * certEntrySize
	var out bytes.Buffer
	out.Grow(headerLen + 256)
	pos := uint32(headerLen)
	for _, e := range entries {
		out.Write(e.guid[:])
		_ = binary.Write(&out, binary.LittleEndian, pos)
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(e.data)))
		pos += uint32(len(e.data))
	}
	out.Write(make([]byte, certEntrySize))
	for _, e := range entries {
		out.Write(e.data)
	}
	return out.Bytes()
}

func makeTestCert(t *testing.T, cn string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestValidateNonce(t *testing.T) {
	for _, ok := range []string{"a", "abc-123_XYZ.~", strings.Repeat("n", MaxNonceLen)} {
		if !ValidateNonce(ok) {
			t.Errorf("ValidateNonce(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"", strings.Repeat("n", MaxNonceLen+1), "a b", "a/b", "a?b", "a\nb"} {
		if ValidateNonce(bad) {
			t.Errorf("ValidateNonce(%q) = true, want false", bad)
		}
	}
}

func TestParseCertTable(t *testing.T) {
	leafBytes := []byte("vlek")
	askBytes := []byte("ask")
	arkBytes := []byte("ark")

	tbl := buildCertTable([]tableEntry{{vlekGUID, leafBytes}})
	l, i, r, err := ParseCertTable(tbl)
	if err != nil || !bytes.Equal(l, leafBytes) || i != nil || r != nil {
		t.Fatalf("VLEK-only parse got (%q, %q, %q, %v)", l, i, r, err)
	}

	full := buildCertTable([]tableEntry{
		{vlekGUID, leafBytes},
		{askGUID, askBytes},
		{arkGUID, arkBytes},
	})
	l, i, r, err = ParseCertTable(full)
	if err != nil || !bytes.Equal(l, leafBytes) || !bytes.Equal(i, askBytes) || !bytes.Equal(r, arkBytes) {
		t.Fatalf("full chain parse got (%q, %q, %q, %v)", l, i, r, err)
	}

	// Negative cases: truncated, missing terminator, duplicate GUID, header aliasing, overflow.
	if _, _, _, err := ParseCertTable(make([]byte, 10)); err == nil {
		t.Fatal("expected error for truncated table")
	}
	unterm := make([]byte, certEntrySize)
	copy(unterm[:16], vlekGUID[:])
	if _, _, _, err := ParseCertTable(unterm); err == nil {
		t.Fatal("expected error for missing terminator")
	}
	dup := buildCertTable([]tableEntry{{vlekGUID, leafBytes}, {vlekGUID, leafBytes}})
	if _, _, _, err := ParseCertTable(dup); err == nil {
		t.Fatal("expected error for duplicate VLEK entry")
	}
	alias := make([]byte, certEntrySize*2+4)
	copy(alias[:16], vlekGUID[:])
	binary.LittleEndian.PutUint32(alias[16:20], 0)
	binary.LittleEndian.PutUint32(alias[20:24], 4)
	if _, _, _, err := ParseCertTable(alias); err == nil {
		t.Fatal("expected error for header-aliasing offset")
	}
	overflow := make([]byte, certEntrySize*2+4)
	copy(overflow[:16], vlekGUID[:])
	binary.LittleEndian.PutUint32(overflow[16:20], 0xfffffff0)
	binary.LittleEndian.PutUint32(overflow[20:24], 0x20)
	if _, _, _, err := ParseCertTable(overflow); err == nil {
		t.Fatal("expected error for offset+length overflow")
	}
}

func TestBuildBundleAndRuntimeDataBinding(t *testing.T) {
	report := bytes.Repeat([]byte{0x42}, ReportSize)
	vlek := []byte("vlek-der")
	inter := []byte("ask-der")
	root := []byte("ark-der")
	caDERHash := strings.Repeat("a", 64)

	var seenUserData [UserDataSize]byte
	svc := NewService(stubReporter{fn: func(ud [UserDataSize]byte) (RawEvidence, error) {
		seenUserData = ud
		return RawEvidence{Report: report, Certs: buildCertTable([]tableEntry{{vlekGUID, vlek}})}, nil
	}}, inter, root, func() string { return caDERHash })

	b, err := svc.BuildBundle("challenge-1")
	if err != nil {
		t.Fatalf("BuildBundle failed: %v", err)
	}
	if b.Version != 1 || b.Provider != "aws" || b.Nonce != "challenge-1" {
		t.Fatalf("unexpected bundle header: %+v", b)
	}
	rawRuntime, err := base64.StdEncoding.DecodeString(b.RuntimeData)
	if err != nil {
		t.Fatal(err)
	}
	var rd map[string]string
	if err := json.Unmarshal(rawRuntime, &rd); err != nil {
		t.Fatal(err)
	}
	if rd["nonce"] != "challenge-1" || rd["proxy_ca_sha256"] != caDERHash {
		t.Fatalf("unexpected runtimeData: %v", rd)
	}
	wantRDHash := sha256.Sum256(rawRuntime)
	if !bytes.Equal(seenUserData[:32], wantRDHash[:]) || !bytes.Equal(seenUserData[32:], make([]byte, 32)) {
		t.Fatalf("REPORT_DATA mismatch: got %x", seenUserData)
	}
	if b.Certificates.Leaf != base64.StdEncoding.EncodeToString(vlek) ||
		b.Certificates.Intermediate != base64.StdEncoding.EncodeToString(inter) ||
		b.Certificates.Root != base64.StdEncoding.EncodeToString(root) {
		t.Fatalf("unexpected certificates: %+v", b.Certificates)
	}

	// Missing fallback chain fails closed.
	noChain := NewService(stubReporter{fn: func(_ [UserDataSize]byte) (RawEvidence, error) {
		return RawEvidence{Report: report, Certs: buildCertTable([]tableEntry{{vlekGUID, vlek}})}, nil
	}}, nil, nil, nil)
	if _, err := noChain.BuildBundle("c2"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable when chain missing, got %v", err)
	}

	// Wrong report length fails closed.
	badLen := NewService(stubReporter{fn: func(_ [UserDataSize]byte) (RawEvidence, error) {
		return RawEvidence{Report: make([]byte, 10), Certs: buildCertTable([]tableEntry{{vlekGUID, vlek}})}, nil
	}}, inter, root, nil)
	if _, err := badLen.BuildBundle("c3"); err == nil {
		t.Fatal("expected error for wrong report length")
	}

	// Busy lock rejects concurrent call immediately.
	started := make(chan struct{})
	release := make(chan struct{})
	busySvc := NewService(stubReporter{fn: func(_ [UserDataSize]byte) (RawEvidence, error) {
		close(started)
		<-release
		return RawEvidence{Report: report, Certs: buildCertTable([]tableEntry{{vlekGUID, vlek}})}, nil
	}}, inter, root, nil)
	done := make(chan error, 1)
	go func() {
		_, err := busySvc.BuildBundle("first")
		done <- err
	}()
	<-started
	if _, err := busySvc.BuildBundle("second"); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected ErrBusy, got %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("first BuildBundle failed: %v", err)
	}
}

func TestLoadCertFileDER(t *testing.T) {
	der, pemBytes := makeTestCert(t, "test-amd")
	dir := t.TempDir()
	derPath := filepath.Join(dir, "cert.der")
	pemPath := filepath.Join(dir, "cert.crt")
	multiPath := filepath.Join(dir, "multi.crt")
	badPath := filepath.Join(dir, "bad.bin")
	if err := os.WriteFile(derPath, der, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pemPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(multiPath, append(bytes.Clone(pemBytes), pemBytes...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badPath, []byte("not-a-cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	gotDER, err := LoadCertFileDER(derPath)
	if err != nil || !bytes.Equal(gotDER, der) {
		t.Fatalf("DER load failed: %v", err)
	}
	gotPEM, err := LoadCertFileDER(pemPath)
	if err != nil || !bytes.Equal(gotPEM, der) {
		t.Fatalf("PEM load failed: %v", err)
	}
	if _, err := LoadCertFileDER(multiPath); err == nil {
		t.Fatal("expected error for multi-cert PEM")
	}
	if _, err := LoadCertFileDER(badPath); err == nil {
		t.Fatal("expected error for invalid cert bytes")
	}
}

func TestLeafSPKISHA256FromFileAndHostedBindingsFailClosed(t *testing.T) {
	vaultDER, vaultPEM := makeTestCert(t, "vault.example.test")
	uiDER, uiPEM := makeTestCert(t, "app.example.test")
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.crt")
	uiPath := filepath.Join(dir, "ui.crt")
	keyPath := filepath.Join(dir, "bad.crt")
	if err := os.WriteFile(vaultPath, vaultPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(uiPath, uiPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vaultCert, err := x509.ParseCertificate(vaultDER)
	if err != nil {
		t.Fatal(err)
	}
	uiCert, err := x509.ParseCertificate(uiDER)
	if err != nil {
		t.Fatal(err)
	}
	wantVaultSum := sha256.Sum256(vaultCert.RawSubjectPublicKeyInfo)
	wantUISum := sha256.Sum256(uiCert.RawSubjectPublicKeyInfo)
	wantVault := string(bytes.ToLower([]byte(hexEncode(wantVaultSum[:]))))
	wantUI := string(bytes.ToLower([]byte(hexEncode(wantUISum[:]))))

	gotVault, err := LeafSPKISHA256FromFile(vaultPath)
	if err != nil || gotVault != wantVault {
		t.Fatalf("vault SPKI = %q err=%v, want %q", gotVault, err, wantVault)
	}
	if _, err := LeafSPKISHA256FromFile(keyPath); err == nil {
		t.Fatal("expected error when certificate file contains a private key PEM block")
	}

	report := bytes.Repeat([]byte{0x42}, ReportSize)
	vlek := []byte("vlek-der")
	inter := []byte("ask-der")
	root := []byte("ark-der")
	caHash := strings.Repeat("a", 64)
	settingsHash := strings.Repeat("b", 64)
	var seenUD [UserDataSize]byte

	svc := NewService(stubReporter{fn: func(ud [UserDataSize]byte) (RawEvidence, error) {
		seenUD = ud
		return RawEvidence{Report: report, Certs: buildCertTable([]tableEntry{{vlekGUID, vlek}})}, nil
	}}, inter, root, func() string { return caHash })
	svc.SetHostedBindings(HostedBindings{
		Required:       true,
		SettingsSHA256: settingsHash,
		VaultTLSSPKI:   func() (string, error) { return LeafSPKISHA256FromFile(vaultPath) },
		UITLSSPKI:      func() (string, error) { return LeafSPKISHA256FromFile(uiPath) },
	})

	b, err := svc.BuildBundle("hosted-nonce-1")
	if err != nil {
		t.Fatalf("hosted BuildBundle failed: %v", err)
	}
	rawRD, err := base64.StdEncoding.DecodeString(b.RuntimeData)
	if err != nil {
		t.Fatal(err)
	}
	var rd map[string]string
	if err := json.Unmarshal(rawRD, &rd); err != nil {
		t.Fatal(err)
	}
	if len(rd) != 5 ||
		rd["nonce"] != "hosted-nonce-1" ||
		rd["proxy_ca_sha256"] != caHash ||
		rd["settings_sha256"] != settingsHash ||
		rd["vault_tls_spki_sha256"] != wantVault ||
		rd["ui_tls_spki_sha256"] != wantUI {
		t.Fatalf("unexpected hosted runtimeData: %v", rd)
	}
	wantRDHash := sha256.Sum256(rawRD)
	if !bytes.Equal(seenUD[:32], wantRDHash[:]) || !bytes.Equal(seenUD[32:], make([]byte, 32)) {
		t.Fatalf("REPORT_DATA mismatch: got %x", seenUD)
	}

	// Missing each individual required binding in hosted mode fails closed with ErrUnavailable.
	cases := []struct {
		name string
		ca   func() string
		b    HostedBindings
	}{
		{"missing proxy_ca_sha256", nil, HostedBindings{Required: true, SettingsSHA256: settingsHash, VaultTLSSPKI: func() (string, error) { return wantVault, nil }, UITLSSPKI: func() (string, error) { return wantUI, nil }}},
		{"missing settings_sha256", func() string { return caHash }, HostedBindings{Required: true, SettingsSHA256: "", VaultTLSSPKI: func() (string, error) { return wantVault, nil }, UITLSSPKI: func() (string, error) { return wantUI, nil }}},
		{"missing vault_tls_spki_sha256", func() string { return caHash }, HostedBindings{Required: true, SettingsSHA256: settingsHash, VaultTLSSPKI: nil, UITLSSPKI: func() (string, error) { return wantUI, nil }}},
		{"missing ui_tls_spki_sha256", func() string { return caHash }, HostedBindings{Required: true, SettingsSHA256: settingsHash, VaultTLSSPKI: func() (string, error) { return wantVault, nil }, UITLSSPKI: nil}},
		{"unreadable vault cert", func() string { return caHash }, HostedBindings{Required: true, SettingsSHA256: settingsHash, VaultTLSSPKI: func() (string, error) { return LeafSPKISHA256FromFile(filepath.Join(dir, "absent.crt")) }, UITLSSPKI: func() (string, error) { return wantUI, nil }}},
		{"uppercase settings digest", func() string { return caHash }, HostedBindings{Required: true, SettingsSHA256: strings.Repeat("B", 64), VaultTLSSPKI: func() (string, error) { return wantVault, nil }, UITLSSPKI: func() (string, error) { return wantUI, nil }}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			s := NewService(stubReporter{fn: func(_ [UserDataSize]byte) (RawEvidence, error) {
				called = true
				return RawEvidence{Report: report, Certs: buildCertTable([]tableEntry{{vlekGUID, vlek}})}, nil
			}}, inter, root, tc.ca)
			s.SetHostedBindings(tc.b)
			if _, err := s.BuildBundle("n"); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("expected ErrUnavailable for %s, got %v", tc.name, err)
			}
			if called {
				t.Fatalf("reporter must not be called when hosted binding fails closed (%s)", tc.name)
			}
		})
	}
	_ = gotVault
}

func hexEncode(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0x0f]
	}
	return string(out)
}
