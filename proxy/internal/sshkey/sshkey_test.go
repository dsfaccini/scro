package sshkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// keygen runs the real ssh-keygen with a throwaway HOME.
func keygen(t *testing.T, stdin []byte, args ...string) []byte {
	t.Helper()
	out, err := tryKeygen(t, stdin, args...)
	if err != nil {
		t.Fatalf("ssh-keygen %v: %v\n%s", args, err, out)
	}
	return out
}

func tryKeygen(t *testing.T, stdin []byte, args ...string) ([]byte, error) {
	t.Helper()
	cmd := exec.Command("ssh-keygen", args...)
	cmd.Env = []string{"HOME=" + tempHome(t), "PATH=" + os.Getenv("PATH")}
	cmd.Stdin = bytes.NewReader(stdin)
	return cmd.CombinedOutput()
}

func tempHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// needOpenSSH skips when this machine's OpenSSH lacks algorithm.
func needOpenSSH(t *testing.T, algorithm string) {
	t.Helper()
	out, err := exec.Command("ssh", "-F", "none", "-Q", "key").Output()
	if err != nil {
		t.Skip("OpenSSH is not installed")
	}
	if !slices.Contains(strings.Fields(string(out)), algorithm) {
		t.Skipf("this OpenSSH has no %s", algorithm)
	}
}

func write(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(tempHome(t), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// sshsigData is what ssh-keygen -Y signs for message (PROTOCOL.sshsig).
func sshsigData(message []byte) []byte {
	sum := sha512.Sum512(message)
	b := []byte("SSHSIG")
	b = AppendString(b, "scro-test")
	b = AppendString(b, "")
	b = AppendString(b, "sha512")
	return AppendString(b, sum[:])
}

func TestGeneratedKeysInteroperateWithOpenSSH(t *testing.T) {
	for _, keyType := range GenerateTypes {
		t.Run(keyType, func(t *testing.T) {
			k, err := Generate(keyType)
			if err != nil {
				t.Fatal(err)
			}
			pub := k.Public()
			needOpenSSH(t, pub.Algorithm())
			file, err := k.MarshalOpenSSH("a comment")
			if err != nil {
				t.Fatal(err)
			}
			path := write(t, "key", file)
			if got, want := strings.TrimSpace(string(keygen(t, nil, "-y", "-f", path))), pub.AuthorizedKey("a comment"); got != want {
				t.Fatalf("ssh-keygen reads another public key\n got %s\nwant %s", got, want)
			}
			if out := keygen(t, nil, "-l", "-f", path); !strings.Contains(string(out), pub.Fingerprint()+" ") {
				t.Fatalf("fingerprint %s not in %s", pub.Fingerprint(), out)
			}

			// OpenSSH verifies a signature this package makes.
			message := []byte("signed by scro")
			sig, err := k.Sign(sshsigData(message), "")
			if err != nil {
				t.Fatal(err)
			}
			armored := []byte("SSHSIG\x00\x00\x00\x01")
			armored = AppendString(armored, pub.Blob())
			armored = AppendString(armored, "scro-test")
			armored = AppendString(armored, "")
			armored = AppendString(armored, "sha512")
			armored = AppendString(armored, sig)
			sigPath := write(t, "sig", pem.EncodeToMemory(&pem.Block{Type: "SSH SIGNATURE", Bytes: armored}))
			signers := write(t, "signers", []byte("me "+pub.AuthorizedKey("")+"\n"))
			verify := []string{"-Y", "verify", "-f", signers, "-I", "me", "-n", "scro-test", "-s", sigPath}
			keygen(t, message, verify...)
			if out, err := tryKeygen(t, []byte("another message"), verify...); err == nil {
				t.Fatalf("ssh-keygen accepted a signature over another message: %s", out)
			}

			// This package verifies a signature OpenSSH makes.
			msgPath := write(t, "message", message)
			keygen(t, nil, "-Y", "sign", "-f", path, "-n", "scro-test", msgPath)
			made, err := os.ReadFile(msgPath + ".sig")
			if err != nil {
				t.Fatal(err)
			}
			block, _ := pem.Decode(made)
			if block == nil {
				t.Fatal("no signature block")
			}
			r := NewReader(block.Bytes[len("SSHSIG")+4:])
			blob, _, _, _, theirs := r.String(), r.String(), r.String(), r.String(), r.String()
			if err := r.Done(); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(blob, pub.Blob()) {
				t.Fatal("signature names another key")
			}
			if err := VerifyHostSignature(blob, sshsigData(message), theirs); err != nil {
				t.Fatal(err)
			}
			if err := VerifyHostSignature(blob, sshsigData([]byte("another message")), theirs); !errors.Is(err, ErrBadSignature) {
				t.Fatalf("another message: %v", err)
			}
		})
	}
}

func TestOpenSSHKeysParse(t *testing.T) {
	for _, tt := range []struct {
		alg  string
		args []string
	}{
		{AlgP256, []string{"-t", "ecdsa", "-b", "256"}},
		{AlgP384, []string{"-t", "ecdsa", "-b", "384"}},
		{AlgP521, []string{"-t", "ecdsa", "-b", "521"}},
		{AlgEd25519, []string{"-t", "ed25519"}},
		{AlgMLDSA44Ed25519, []string{"-t", AlgMLDSA44Ed25519}},
		{AlgRSA, []string{"-t", "rsa", "-b", "2048"}},
		{AlgP384, []string{"-t", "ecdsa", "-b", "384", "-m", "PEM"}},
		{AlgP384, []string{"-t", "ecdsa", "-b", "384", "-m", "PKCS8"}},
		{AlgRSA, []string{"-t", "rsa", "-b", "3072", "-m", "PEM"}},
		{AlgRSA, []string{"-t", "rsa", "-b", "3072", "-m", "PKCS8"}},
	} {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			needOpenSSH(t, tt.alg)
			path := filepath.Join(tempHome(t), "key")
			keygen(t, nil, append(tt.args, "-q", "-N", "", "-C", "c", "-f", path)...)
			file, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			k, err := ParsePrivateKey(file)
			if errors.Is(err, ErrConvert) && slices.Contains(tt.args, "ecdsa") {
				// LibreSSL spells the curve out. The advice in the error works.
				keygen(t, nil, "-q", "-p", "-P", "", "-N", "", "-f", path)
				if file, err = os.ReadFile(path); err != nil {
					t.Fatal(err)
				}
				k, err = ParsePrivateKey(file)
			}
			if err != nil {
				t.Fatal(err)
			}
			line, err := os.ReadFile(path + ".pub")
			if err != nil {
				t.Fatal(err)
			}
			pub, _, err := ParseAuthorizedKey(string(line))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pub.Blob(), k.Public().Blob()) || pub.Algorithm() != tt.alg {
				t.Fatalf("parsed %s with another public key", pub.Algorithm())
			}
			if got, want := DeprecatedAfter(pub.Algorithm()) != "", tt.alg == AlgP256 || tt.alg == AlgEd25519; got != want {
				t.Fatalf("deprecated = %v, want %v", got, want)
			}
			// The stored form is the OpenSSH format, whatever came in.
			again, err := k.MarshalOpenSSH("c")
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.TrimSpace(string(keygen(t, nil, "-y", "-f", write(t, "again", again)))); got != pub.AuthorizedKey("c") {
				t.Fatalf("stored form reads as %s", got)
			}
			for _, alg := range pub.SignatureAlgorithms() {
				sig, err := k.Sign([]byte("data"), alg)
				if err != nil {
					t.Fatal(err)
				}
				if got, err := pub.Verify([]byte("data"), sig); err != nil || got != alg {
					t.Fatalf("verify %s: %s, %v", alg, got, err)
				}
				sig[len(sig)-1] ^= 1
				if _, err := pub.Verify([]byte("data"), sig); err == nil {
					t.Fatal("a changed signature verifies")
				}
			}
		})
	}
}

// explicitECKey is key in SEC 1 with its curve spelled out instead of named,
// as macOS ssh-keygen writes it.
func explicitECKey(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	type fieldID struct {
		Type  asn1.ObjectIdentifier
		Prime *big.Int
	}
	type curve struct{ A, B []byte }
	type parameters struct {
		Version  int
		Field    fieldID
		Curve    curve
		Base     []byte
		Order    *big.Int
		Cofactor int
	}
	type ecPrivateKey struct {
		Version    int
		PrivateKey []byte
		Parameters parameters     `asn1:"explicit,tag:0"`
		PublicKey  asn1.BitString `asn1:"explicit,tag:1"`
	}
	c := key.Params()
	size := (c.BitSize + 7) / 8
	point := func(x, y *big.Int) []byte {
		return slices.Concat([]byte{4}, x.FillBytes(make([]byte, size)), y.FillBytes(make([]byte, size)))
	}
	secret, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(ecPrivateKey{
		Version: 1, PrivateKey: secret,
		Parameters: parameters{
			Version: 1, Field: fieldID{asn1.ObjectIdentifier{1, 2, 840, 10045, 1, 1}, c.P},
			Curve: curve{new(big.Int).Sub(c.P, big.NewInt(3)).FillBytes(make([]byte, size)), c.B.FillBytes(make([]byte, size))},
			Base:  point(c.Gx, c.Gy), Order: c.N, Cofactor: 1,
		},
		PublicKey: asn1.BitString{Bytes: public, BitLength: len(public) * 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

// A PEM key that names its curve imports as it is. One that spells the curve
// out asks for a converted copy.
func TestPEMCurveParameters(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, block := range []*pem.Block{{Type: "EC PRIVATE KEY", Bytes: sec1}, {Type: "PRIVATE KEY", Bytes: pkcs8}} {
		k, err := ParsePrivateKey(pem.EncodeToMemory(block))
		if err != nil || k.Public().Algorithm() != AlgP384 {
			t.Fatalf("%s with a named curve: %v", block.Type, err)
		}
	}
	if _, err := ParsePrivateKey(explicitECKey(t, key)); !errors.Is(err, ErrConvert) {
		t.Fatalf("explicit parameters: %v", err)
	}
}

func TestPrivateKeyRefusals(t *testing.T) {
	needOpenSSH(t, AlgP384)
	path := filepath.Join(tempHome(t), "key")
	keygen(t, nil, "-q", "-t", "ecdsa", "-b", "384", "-N", "a passphrase", "-f", path)
	locked, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePrivateKey(locked); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("passphrase: %v", err)
	}

	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err == nil {
		file := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(small)})
		if _, err := ParsePrivateKey(file); err == nil {
			t.Fatal("a 1024-bit RSA key was accepted")
		}
	}

	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(p224)
	if err != nil {
		t.Fatal(err)
	}

	one, err := Generate(TypeP384)
	if err != nil {
		t.Fatal(err)
	}
	two, err := Generate(TypeP384)
	if err != nil {
		t.Fatal(err)
	}
	good, err := one.MarshalOpenSSH("")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(good)
	mixed := bytes.Replace(block.Bytes, one.Public().Blob(), two.Public().Blob(), 1)
	overPadded := func() []byte {
		body := bytes.TrimPrefix(block.Bytes, []byte(openSSHMagic))
		r := NewReader(body)
		ciph, kdf, kdfOpt, n, pub, priv := r.String(), r.String(), r.String(), r.Uint32(), r.String(), r.String()
		trimmed := bytes.Clone(priv)
		if k := int(priv[len(priv)-1]); k > 0 && k < 8 {
			ok := true
			for j := range k {
				if priv[len(priv)-k+j] != byte(j+1) {
					ok = false
					break
				}
			}
			if ok {
				trimmed = priv[:len(priv)-k]
			}
		}
		ext := append(bytes.Clone(trimmed), 1, 2, 3, 4, 5, 6, 7, 8)
		out := []byte(openSSHMagic)
		out = AppendString(out, ciph)
		out = AppendString(out, kdf)
		out = AppendString(out, kdfOpt)
		out = append(out, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
		out = AppendString(out, pub)
		out = AppendString(out, ext)
		return pem.EncodeToMemory(&pem.Block{Type: openSSHPEMType, Bytes: out})
	}()
	for name, file := range map[string][]byte{
		"empty":             nil,
		"not PEM":           []byte("hello"),
		"two keys":          append(bytes.Clone(good), good...),
		"curve P-224":       pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		"two different key": pem.EncodeToMemory(&pem.Block{Type: openSSHPEMType, Bytes: mixed}),
		"over-padded":       overPadded,
		"truncated":         pem.EncodeToMemory(&pem.Block{Type: openSSHPEMType, Bytes: block.Bytes[:len(block.Bytes)-9]}),
		"DSA":               pem.EncodeToMemory(&pem.Block{Type: "DSA PRIVATE KEY", Bytes: []byte{1}}),
		"too large":         bytes.Repeat([]byte("a"), MaxPrivateKeyBytes+1),
	} {
		if _, err := ParsePrivateKey(file); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPublicKeyRefusals(t *testing.T) {
	k, err := Generate(TypeP384)
	if err != nil {
		t.Fatal(err)
	}
	blob := k.Public().Blob()
	bent := bytes.Clone(blob)
	bent[len(bent)-1] ^= 1
	smallRSA := AppendString(nil, AlgRSA)
	smallRSA = AppendString(smallRSA, []byte{1, 0, 1})
	smallRSA = AppendString(smallRSA, append([]byte{0}, bytes.Repeat([]byte{0xff}, 128)...))
	for name, b := range map[string][]byte{
		"empty":         nil,
		"trailing byte": append(bytes.Clone(blob), 0),
		"off the curve": bent,
		"dsa":           AppendString(nil, "ssh-dss"),
		"certificate":   AppendString(nil, "ecdsa-sha2-nistp384-cert-v01@openssh.com"),
		"rsa 1024":      smallRSA,
		"short ed25519": AppendString(AppendString(nil, AlgEd25519), make([]byte, 31)),
		"huge length":   {0xff, 0xff, 0xff, 0xff},
	} {
		if _, err := ParsePublicKey(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A SHA-1 RSA signature, or one under another algorithm's name, never passes.
func TestSignatureAlgorithmIsBound(t *testing.T) {
	k, err := Generate(TypeRSA3072)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Sign([]byte("x"), AlgRSA); err == nil {
		t.Fatal("signed with SHA-1")
	}
	sig, err := k.Sign([]byte("x"), SigRSASHA256)
	if err != nil {
		t.Fatal(err)
	}
	r := NewReader(sig)
	_, raw := r.String(), r.String()
	for _, alg := range []string{AlgRSA, SigRSASHA512, AlgP384, ""} {
		if _, err := k.Public().Verify([]byte("x"), AppendString(AppendString(nil, alg), raw)); err == nil {
			t.Errorf("accepted under %q", alg)
		}
	}
}

// Both halves of a composite signature must verify.
func TestCompositeNeedsBothHalves(t *testing.T) {
	k, err := Generate(TypeMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := k.Sign([]byte("x"), "")
	if err != nil {
		t.Fatal(err)
	}
	head := len(sig) - mldsa44SignatureSize - 64
	for _, at := range []int{head, len(sig) - 64} {
		bad := bytes.Clone(sig)
		bad[at] ^= 1
		if _, err := k.Public().Verify([]byte("x"), bad); !errors.Is(err, ErrBadSignature) {
			t.Errorf("byte %d: %v", at, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	k, err := Generate(TypeP384)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(k.Public().Blob())
	f.Fuzz(func(t *testing.T, b []byte) {
		if k, err := ParsePublicKey(b); err == nil && !bytes.Equal(k.Blob(), b) {
			t.Fatal("blob changed")
		}
		_, _ = parseOpenSSH(b)
		_ = VerifyHostSignature(b, b, b)
	})
}
