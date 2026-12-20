package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestVerifyStoreKitAccepts(t *testing.T) {
	c := newTestChain(t, nil)
	expires := testNow.AddDate(0, 0, 7).Truncate(time.Millisecond)
	for _, env := range []string{"Production", "Sandbox"} {
		tx := validTransaction(expires)
		tx.Environment = env
		got, err := verifyStoreKit(signJWS(t, c.leafKey, c.header(), tx), c.roots, testPolicy(), testNow)
		if err != nil {
			t.Fatalf("%s: %v", env, err)
		}
		if !got.Equal(expires) {
			t.Fatalf("%s: expiry %v, want %v", env, got, expires)
		}
	}
}

// TestVerifyStoreKitChainAtSignedDate: the chain must hold when the JWS was
// signed, not now, while expiresDate still counts at now.
func TestVerifyStoreKitChainAtSignedDate(t *testing.T) {
	root := newTestRoot(t)
	expired := newTestChainUnder(t, root, func(leaf, inter *x509.Certificate) {
		leaf.NotAfter = testSignedDate.Add(time.Minute)
		inter.NotAfter = testSignedDate.Add(time.Minute)
	})
	jws := signJWS(t, expired.leafKey, expired.header(), validTransaction(testNow.AddDate(0, 0, 7)))
	if _, err := verifyStoreKit(jws, root.pool, testPolicy(), testNow); err != nil {
		t.Fatalf("a leaf and an intermediate that expired after signedDate: %v", err)
	}

	c := newTestChainUnder(t, root, nil)
	tx := validTransaction(testNow.AddDate(0, 0, 7))
	skewed := testNow.Add(maxClockSkew - time.Second).UnixMilli()
	tx.SignedDate = &skewed
	if _, err := verifyStoreKit(signJWS(t, c.leafKey, c.header(), tx), root.pool, testPolicy(), testNow); err != nil {
		t.Fatalf("a signedDate within the clock skew: %v", err)
	}
}

// TestVerifyStoreKitRefuses covers each check of push-relay.md §2.
func TestVerifyStoreKitRefuses(t *testing.T) {
	root := newTestRoot(t)
	c := newTestChainUnder(t, root, nil)
	valid := validTransaction(testNow.AddDate(0, 0, 7))
	past := testNow.Add(-time.Second).UnixMilli()
	revoked := testNow.Add(-time.Hour).UnixMilli()
	future := testNow.Add(maxClockSkew + time.Second).UnixMilli()
	withTx := func(edit func(*testTransaction)) string {
		tx := valid
		edit(&tx)
		return signJWS(t, c.leafKey, c.header(), tx)
	}
	withHeader := func(edit func(*jwsHeader)) string {
		h := c.header()
		edit(&h)
		return signJWS(t, c.leafKey, h, valid)
	}
	withChain := func(other testChain) string {
		return signJWS(t, other.leafKey, other.header(), valid)
	}
	good := signJWS(t, c.leafKey, c.header(), valid)

	// A leaf the root signs itself verifies by a two-certificate path, though
	// x5c holds an intermediate with its extension.
	directKey := newKey(t)
	direct := signCert(t, &x509.Certificate{
		SerialNumber:    big.NewInt(4),
		Subject:         pkix.Name{CommonName: "Test StoreKit Signing, no intermediate"},
		NotBefore:       testNow.AddDate(-1, 0, 0),
		NotAfter:        testNow.AddDate(1, 0, 0),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{{Id: oidStoreKitLeaf, Value: asn1Null}},
	}, root.cert, &directKey.PublicKey, root.key)
	directHeader := c.header()
	directHeader.X5c[0] = base64.StdEncoding.EncodeToString(direct.Raw)
	skipsIntermediate := signJWS(t, directKey, directHeader, valid)
	parts := strings.Split(good, ".")
	otherPayload := strings.Split(withTx(func(tx *testTransaction) { tx.ProductID = "other" }), ".")[1]

	cases := []struct {
		name  string
		jws   string
		check string
		// detail, when set, tells apart failures of one check.
		detail string
	}{
		{"not a JWS", "abc.def", "jws", ""},
		{"header not JSON", "e30x." + parts[1] + "." + parts[2], "jws", ""},
		{"alg ES384", withHeader(func(h *jwsHeader) { h.Alg = "ES384" }), "alg", ""},
		{"alg none", withHeader(func(h *jwsHeader) { h.Alg = "none" }), "alg", ""},
		{"x5c of two", withHeader(func(h *jwsHeader) { h.X5c = h.X5c[:2] }), "x5c", ""},
		{"x5c of four", withHeader(func(h *jwsHeader) { h.X5c = append(h.X5c, h.X5c[2]) }), "x5c", ""},
		{"x5c not base64", withHeader(func(h *jwsHeader) { h.X5c[1] = "!!" }), "x5c", ""},
		{"x5c not a certificate", withHeader(func(h *jwsHeader) { h.X5c[1] = "AAAA" }), "x5c", ""},
		{"another root", withChain(newTestChain(t, nil)), "chain", "does not verify"},
		{"signedDate missing", withTx(func(tx *testTransaction) { tx.SignedDate = nil }), "signedDate", "no signedDate"},
		{"signedDate in the future", withTx(func(tx *testTransaction) { tx.SignedDate = &future }), "signedDate", "in the future"},
		{"leaf expired before signedDate", withChain(newTestChainUnder(t, root, func(leaf, _ *x509.Certificate) {
			leaf.NotAfter = testSignedDate.Add(-time.Minute)
		})), "chain", "does not verify"},
		{"leaf not yet valid at signedDate", withChain(newTestChainUnder(t, root, func(leaf, _ *x509.Certificate) {
			leaf.NotBefore = testSignedDate.Add(time.Minute)
		})), "chain", "does not verify"},
		{"intermediate expired before signedDate", withChain(newTestChainUnder(t, root, func(_, inter *x509.Certificate) {
			inter.NotAfter = testSignedDate.Add(-time.Minute)
		})), "chain", "does not verify"},
		{"leaf signed by the root", skipsIntermediate, "chain", "does not verify"},
		{"intermediate swapped for the root", withHeader(func(h *jwsHeader) { h.X5c[1] = h.X5c[2] }), "chain", "does not verify"},
		{"leaf lacks its OID", withChain(newTestChainUnder(t, root, func(leaf, _ *x509.Certificate) {
			leaf.ExtraExtensions = nil
		})), "chain", "leaf certificate lacks"},
		{"intermediate lacks its OID", withChain(newTestChainUnder(t, root, func(_, inter *x509.Certificate) {
			inter.ExtraExtensions = []pkix.Extension{{Id: oidStoreKitLeaf, Value: asn1Null}}
		})), "chain", "intermediate certificate lacks"},
		{"payload changed after signing", parts[0] + "." + otherPayload + "." + parts[2], "signature", ""},
		{"signed by another key", signJWS(t, newKey(t), c.header(), valid), "signature", ""},
		{"signature truncated", parts[0] + "." + parts[1] + "." + parts[2][:40], "signature", ""},
		{"bundleId", withTx(func(tx *testTransaction) { tx.BundleID = "com.example.other" }), "bundleId", ""},
		{"productId", withTx(func(tx *testTransaction) { tx.ProductID = "dev.scro.app.tip" }), "productId", ""},
		{"environment Xcode", withTx(func(tx *testTransaction) { tx.Environment = "Xcode" }), "environment", ""},
		{"environment missing", withTx(func(tx *testTransaction) { tx.Environment = "" }), "environment", ""},
		{"type", withTx(func(tx *testTransaction) { tx.Type = "Non-Renewing Subscription" }), "type", ""},
		{"expiresDate past", withTx(func(tx *testTransaction) { tx.ExpiresDate = &past }), "expiresDate", ""},
		{"expiresDate missing", withTx(func(tx *testTransaction) { tx.ExpiresDate = nil }), "expiresDate", ""},
		{"revocationDate", withTx(func(tx *testTransaction) { tx.RevocationDate = &revoked }), "revocationDate", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := verifyStoreKit(tc.jws, c.roots, testPolicy(), testNow)
			var failed *proofError
			if !errors.As(err, &failed) {
				t.Fatalf("got %v, want a proof error", err)
			}
			if failed.check != tc.check || !strings.Contains(failed.detail, tc.detail) {
				t.Fatalf("got %q, want the %s check %q", err, tc.check, tc.detail)
			}
		})
	}
}

func TestVerifyStoreKitEnvironmentPolicy(t *testing.T) {
	c := newTestChain(t, nil)
	tx := validTransaction(testNow.AddDate(0, 0, 7))
	tx.Environment = "Sandbox"
	policy := testPolicy()
	policy.environments = map[string]bool{"Production": true}
	_, err := verifyStoreKit(signJWS(t, c.leafKey, c.header(), tx), c.roots, policy, testNow)
	var failed *proofError
	if !errors.As(err, &failed) || failed.check != "environment" {
		t.Fatalf("got %v, want the environment check", err)
	}
}

func TestEmbeddedAppleRoot(t *testing.T) {
	sum := sha256.Sum256(appleRootG3DER)
	if got := hex.EncodeToString(sum[:]); got != appleRootG3SHA256 {
		t.Fatalf("embedded root's SHA-256 is %s, want %s", got, appleRootG3SHA256)
	}
	pool, err := appleRoots()
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(appleRootG3DER)
	if err != nil {
		t.Fatal(err)
	}
	if root.Subject.CommonName != "Apple Root CA - G3" || !root.IsCA {
		t.Fatalf("embedded root is %q", root.Subject.CommonName)
	}

	// A chain under a test root fails against the embedded root.
	c := newTestChain(t, nil)
	_, err = verifyStoreKit(signJWS(t, c.leafKey, c.header(), validTransaction(testNow.AddDate(0, 0, 7))), pool, testPolicy(), testNow)
	var failed *proofError
	if !errors.As(err, &failed) || failed.check != "chain" {
		t.Fatalf("got %v, want the chain check", err)
	}
}

// TestNewRelayUsesEmbeddedRoot pins production to the embedded root: only
// tests reach buildRelay with another pool.
func TestNewRelayUsesEmbeddedRoot(t *testing.T) {
	env := testEnv(t, newKey(t))
	cfg, err := loadConfig(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	r, err := newRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	want, err := appleRoots()
	if err != nil {
		t.Fatal(err)
	}
	if !r.roots.Equal(want) {
		t.Fatal("newRelay does not check proofs against the embedded Apple Root CA - G3 alone")
	}
}

// The App Store's x5c chain as Apple ships it: the REAL_APPLE_* constants of
// tests/test_x509_verification.py in Apple's App Store Server Library,
// https://github.com/apple/app-store-server-library-python/blob/ed78a17713917ceace65d71b2d0f7afaaa8a0385/tests/test_x509_verification.py.
// The leaf, "Prod ECC Mac App Store and iTunes Store Receipt Signing", is
// valid from 2025-09-19 19:44:51 to 2027-10-13 17:47:23 UTC.
const (
	realAppleLeaf         = "MIIEMTCCA7agAwIBAgIQR8KHzdn554Z/UoradNx9tzAKBggqhkjOPQQDAzB1MUQwQgYDVQQDDDtBcHBsZSBXb3JsZHdpZGUgRGV2ZWxvcGVyIFJlbGF0aW9ucyBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTELMAkGA1UECwwCRzYxEzARBgNVBAoMCkFwcGxlIEluYy4xCzAJBgNVBAYTAlVTMB4XDTI1MDkxOTE5NDQ1MVoXDTI3MTAxMzE3NDcyM1owgZIxQDA+BgNVBAMMN1Byb2QgRUNDIE1hYyBBcHAgU3RvcmUgYW5kIGlUdW5lcyBTdG9yZSBSZWNlaXB0IFNpZ25pbmcxLDAqBgNVBAsMI0FwcGxlIFdvcmxkd2lkZSBEZXZlbG9wZXIgUmVsYXRpb25zMRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABNnVvhcv7iT+7Ex5tBMBgrQspHzIsXRi0Yxfek7lv8wEmj/bHiWtNwJqc2BoHzsQiEjP7KFIIKg4Y8y0/nynuAmjggIIMIICBDAMBgNVHRMBAf8EAjAAMB8GA1UdIwQYMBaAFD8vlCNR01DJmig97bB85c+lkGKZMHAGCCsGAQUFBwEBBGQwYjAtBggrBgEFBQcwAoYhaHR0cDovL2NlcnRzLmFwcGxlLmNvbS93d2RyZzYuZGVyMDEGCCsGAQUFBzABhiVodHRwOi8vb2NzcC5hcHBsZS5jb20vb2NzcDAzLXd3ZHJnNjAyMIIBHgYDVR0gBIIBFTCCAREwggENBgoqhkiG92NkBQYBMIH+MIHDBggrBgEFBQcCAjCBtgyBs1JlbGlhbmNlIG9uIHRoaXMgY2VydGlmaWNhdGUgYnkgYW55IHBhcnR5IGFzc3VtZXMgYWNjZXB0YW5jZSBvZiB0aGUgdGhlbiBhcHBsaWNhYmxlIHN0YW5kYXJkIHRlcm1zIGFuZCBjb25kaXRpb25zIG9mIHVzZSwgY2VydGlmaWNhdGUgcG9saWN5IGFuZCBjZXJ0aWZpY2F0aW9uIHByYWN0aWNlIHN0YXRlbWVudHMuMDYGCCsGAQUFBwIBFipodHRwOi8vd3d3LmFwcGxlLmNvbS9jZXJ0aWZpY2F0ZWF1dGhvcml0eS8wHQYDVR0OBBYEFIFioG4wMMVA1ku9zJmGNPAVn3eqMA4GA1UdDwEB/wQEAwIHgDAQBgoqhkiG92NkBgsBBAIFADAKBggqhkjOPQQDAwNpADBmAjEA+qXnREC7hXIWVLsLxznjRpIzPf7VHz9V/CTm8+LJlrQepnmcPvGLNcX6XPnlcgLAAjEA5IjNZKgg5pQ79knF4IbTXdKv8vutIDMXDmjPVT3dGvFtsGRwXOywR2kZCdSrfeot"
	realAppleIntermediate = "MIIDFjCCApygAwIBAgIUIsGhRwp0c2nvU4YSycafPTjzbNcwCgYIKoZIzj0EAwMwZzEbMBkGA1UEAwwSQXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcNMjEwMzE3MjAzNzEwWhcNMzYwMzE5MDAwMDAwWjB1MUQwQgYDVQQDDDtBcHBsZSBXb3JsZHdpZGUgRGV2ZWxvcGVyIFJlbGF0aW9ucyBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTELMAkGA1UECwwCRzYxEzARBgNVBAoMCkFwcGxlIEluYy4xCzAJBgNVBAYTAlVTMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEbsQKC94PrlWmZXnXgtxzdVJL8T0SGYngDRGpngn3N6PT8JMEb7FDi4bBmPhCnZ3/sq6PF/cGcKXWsL5vOteRhyJ45x3ASP7cOB+aao90fcpxSv/EZFbniAbNgZGhIhpIo4H6MIH3MBIGA1UdEwEB/wQIMAYBAf8CAQAwHwYDVR0jBBgwFoAUu7DeoVgziJqkipnevr3rr9rLJKswRgYIKwYBBQUHAQEEOjA4MDYGCCsGAQUFBzABhipodHRwOi8vb2NzcC5hcHBsZS5jb20vb2NzcDAzLWFwcGxlcm9vdGNhZzMwNwYDVR0fBDAwLjAsoCqgKIYmaHR0cDovL2NybC5hcHBsZS5jb20vYXBwbGVyb290Y2FnMy5jcmwwHQYDVR0OBBYEFD8vlCNR01DJmig97bB85c+lkGKZMA4GA1UdDwEB/wQEAwIBBjAQBgoqhkiG92NkBgIBBAIFADAKBggqhkjOPQQDAwNoADBlAjBAXhSq5IyKogMCPtw490BaB677CaEGJXufQB/EqZGd6CSjiCtOnuMTbXVXmxxcxfkCMQDTSPxarZXvNrkxU3TkUMI33yzvFVVRT4wxWJC994OsdcZ4+RGNsYDyR5gmdr0nDGg="
	realAppleRoot         = "MIICQzCCAcmgAwIBAgIILcX8iNLFS5UwCgYIKoZIzj0EAwMwZzEbMBkGA1UEAwwSQXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcNMTQwNDMwMTgxOTA2WhcNMzkwNDMwMTgxOTA2WjBnMRswGQYDVQQDDBJBcHBsZSBSb290IENBIC0gRzMxJjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9yaXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzB2MBAGByqGSM49AgEGBSuBBAAiA2IABJjpLz1AcqTtkyJygRMc3RCV8cWjTnHcFBbZDuWmBSp3ZHtfTjjTuxxEtX/1H7YyYl3J6YRbTzBPEVoA/VhYDKX1DyxNB0cTddqXl5dvMVztK517IDvYuVTZXpmkOlEKMaNCMEAwHQYDVR0OBBYEFLuw3qFYM4iapIqZ3r6966/ayySrMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMDA2gAMGUCMQCD6cHEFl4aXTQY2e3v9GwOAEZLuN+yRhHFD/3meoyhpmvOwgPUnPWTxnS4at+qIxUCMG1mihDK1A3UT82NQz60imOlM27jbdoXt2QfyFMm+YhidDkLF1vLUagM6BgD56KyKA=="
)

// TestVerifyStoreKitRealAppleChain checks verifyStoreKit against Apple's own
// chain, which the test chains only imitate. At a signedDate inside the
// leaf's validity the chain and both extension checks pass, so a junk
// signature is the first check that fails; after the leaf expires, the
// chain fails.
func TestVerifyStoreKitRealAppleChain(t *testing.T) {
	if root, err := base64.StdEncoding.DecodeString(realAppleRoot); err != nil || !bytes.Equal(root, appleRootG3DER) {
		t.Fatal("the fixture's root is not the embedded Apple Root CA - G3")
	}
	leafDER, err := base64.StdEncoding.DecodeString(realAppleLeaf)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := appleRoots()
	if err != nil {
		t.Fatal(err)
	}
	header := jwsHeader{Alg: "ES256", X5c: []string{realAppleLeaf, realAppleIntermediate, realAppleRoot}}
	junk := b64url.EncodeToString(bytes.Repeat([]byte{0x5a}, 64))
	cases := []struct {
		name   string
		signed time.Time
		check  string
		detail string
	}{
		{"signedDate inside the leaf's validity", testNow, "signature", "does not verify with the leaf's key"},
		{"signedDate after the leaf expired", leaf.NotAfter.Add(time.Hour), "chain", "does not verify"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx := validTransaction(tc.signed.AddDate(0, 0, 7))
			signed := tc.signed.UnixMilli()
			tx.SignedDate = &signed
			h, p := mustJSON(t, header, tx)
			jws := b64url.EncodeToString(h) + "." + b64url.EncodeToString(p) + "." + junk
			_, err := verifyStoreKit(jws, roots, testPolicy(), tc.signed.Add(time.Minute))
			var failed *proofError
			if !errors.As(err, &failed) || failed.check != tc.check || !strings.Contains(failed.detail, tc.detail) {
				t.Fatalf("got %v, want the %s check %q", err, tc.check, tc.detail)
			}
		})
	}
}
