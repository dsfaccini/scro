package ca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTestCA(t *testing.T) (*CA, string, *clock) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	clk := &clock{t: time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)}
	c, err := LoadOrCreate(dir, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	return c, dir, clk
}

func verify(t *testing.T, c *CA, leaf *tls.Certificate, name string, at time.Time) error {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(c.PEM()) {
		t.Fatal("PEM did not parse")
	}
	inter := x509.NewCertPool()
	for _, der := range leaf.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		inter.AddCert(cert)
	}
	_, err := leaf.Leaf.Verify(x509.VerifyOptions{
		DNSName:       name,
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err
}

func TestLeafVerifies(t *testing.T) {
	c, _, clk := newTestCA(t)
	for _, name := range []string{"api.github.com", "scro.agent", "127.0.0.1", "::1"} {
		leaf, err := c.Leaf(name)
		if err != nil {
			t.Fatalf("Leaf(%q): %v", name, err)
		}
		if err := verify(t, c, leaf, name, clk.t); err != nil {
			t.Errorf("verify %q: %v", name, err)
		}
		if err := verify(t, c, leaf, "evil.example", clk.t); err == nil {
			t.Errorf("leaf for %q verified for another name", name)
		}
	}
}

func TestLeafForTLSHandshake(t *testing.T) {
	c, err := LoadOrCreate(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	srvConn, cliConn := net.Pipe()
	defer srvConn.Close()
	defer cliConn.Close()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(c.PEM())
	errc := make(chan error, 1)
	go func() {
		errc <- tls.Server(srvConn, &tls.Config{GetCertificate: c.GetCertificate}).Handshake()
	}()
	if err := tls.Client(cliConn, &tls.Config{ServerName: "api.github.com", RootCAs: roots}).Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
}

func TestLeafCacheAndRenewal(t *testing.T) {
	c, _, clk := newTestCA(t)
	a, err := c.Leaf("api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.Leaf("API.GitHub.com.")
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatal("second call did not hit the cache")
	}
	if life := a.Leaf.NotAfter.Sub(clk.t); life != LeafLifetime {
		t.Fatalf("leaf lifetime %v, want %v", life, LeafLifetime)
	}
	clk.t = clk.t.Add(LeafLifetime - leafRenewBefore - time.Minute)
	if b, _ := c.Leaf("api.github.com"); b != a {
		t.Fatal("leaf replaced before the renewal point")
	}
	clk.t = clk.t.Add(2 * time.Minute)
	b, err = c.Leaf("api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	if b == a {
		t.Fatal("leaf not replaced near expiry")
	}
	if err := verify(t, c, b, "api.github.com", clk.t.Add(leafRenewBefore)); err != nil {
		t.Fatalf("renewed leaf: %v", err)
	}
}

func TestLeafCacheBounded(t *testing.T) {
	c, _, _ := newTestCA(t)
	for i := 0; i < maxCachedLeaves+10; i++ {
		if _, err := c.Leaf(fmt.Sprintf("h%d.example", i)); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(c.leaves); n > maxCachedLeaves {
		t.Fatalf("cache holds %d leaves", n)
	}
}

func TestLeafRejectsBadNames(t *testing.T) {
	c, _, _ := newTestCA(t)
	for _, name := range []string{"", ".", "a..b", "*.github.com", "a b", "a/b", "fe80::1%eth0"} {
		if _, err := c.Leaf(name); err == nil {
			t.Errorf("Leaf(%q) succeeded", name)
		}
	}
}

func TestGetCertificateWithoutSNI(t *testing.T) {
	c, _, _ := newTestCA(t)
	if _, err := c.GetCertificate(&tls.ClientHelloInfo{}); err == nil {
		t.Fatal("no SNI and no connection must fail")
	}
}

// leafServer serves TLS on loopback with c.GetCertificate and returns a func
// that handshakes with SNI sni, none for "", and returns the leaf it got.
func leafServer(t *testing.T, c *CA) func(sni string) *x509.Certificate {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = tls.Server(conn, &tls.Config{GetCertificate: c.GetCertificate}).Handshake()
			}()
		}
	}()
	return func(sni string) *x509.Certificate {
		t.Helper()
		// tls.Dial sends no SNI for an IP address.
		conn, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{ServerName: sni, InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0]
	}
}

// A client without SNI, such as Node's https module through a TLS proxy, gets
// a leaf for the local IP address and every proxy host; a client with SNI
// gets the leaf for its name alone.
func TestGetCertificateNamesProxyHosts(t *testing.T) {
	c, _, _ := newTestCA(t)
	c.SetProxyHosts([]string{"vault.example.com", "you-proxy.fly.dev"})
	leaf := leafServer(t, c)
	noSNI := leaf("")
	if !slices.Equal(noSNI.DNSNames, []string{"vault.example.com", "you-proxy.fly.dev"}) || len(noSNI.IPAddresses) != 1 || !noSNI.IPAddresses[0].Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("leaf without SNI: DNS %v, IP %v", noSNI.DNSNames, noSNI.IPAddresses)
	}
	for _, name := range []string{"127.0.0.1", "vault.example.com", "you-proxy.fly.dev"} {
		if err := noSNI.VerifyHostname(name); err != nil {
			t.Errorf("leaf without SNI for %s: %v", name, err)
		}
	}
	if again := leaf(""); !again.Equal(noSNI) {
		t.Error("leaf without SNI was not cached")
	}
	withSNI := leaf("api.github.com")
	if !slices.Equal(withSNI.DNSNames, []string{"api.github.com"}) || len(withSNI.IPAddresses) != 0 {
		t.Fatalf("leaf with SNI: DNS %v, IP %v", withSNI.DNSNames, withSNI.IPAddresses)
	}
	// Leaf(ip), as for a CONNECT to that IP, is cached apart and names the IP alone.
	ipLeaf, err := c.Leaf("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(ipLeaf.Leaf.DNSNames) != 0 || ipLeaf.Leaf.Equal(noSNI) {
		t.Fatalf("Leaf(127.0.0.1) names %v", ipLeaf.Leaf.DNSNames)
	}
}

// Without proxy hosts the leaf without SNI names the local IP address alone.
func TestGetCertificateWithoutProxyHosts(t *testing.T) {
	c, _, _ := newTestCA(t)
	l := leafServer(t, c)("")
	if len(l.DNSNames) != 0 || len(l.IPAddresses) != 1 || !l.IPAddresses[0].Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("leaf without SNI: DNS %v, IP %v", l.DNSNames, l.IPAddresses)
	}
}

// SubjectHash matches openssl x509 -hash for the proxy CA's subjects, those
// made before the scro rename included, whatever the string type, case and
// white space.
func TestSubjectHash(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ org, cn, want string }{
		{"scro", "scro CA", "a34fd6f2"},
		{"cram", "cram CA", "b9c6da09"},
		{"egress-broker", "egress-broker CA", "d1bb8ca8"},
		{"egress-broker", "Egress  Broker CA", "fe9c78d9"},
	} {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: tt.cn, Organization: []string{tt.org}},
			NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := newCA(cert, key, nil, time.Now).SubjectHash(); err != nil || got != tt.want {
			t.Errorf("O=%s, CN=%s: SubjectHash() = %q, %v, want %s", tt.org, tt.cn, got, err, tt.want)
		}
	}
	c, _, _ := newTestCA(t)
	if got, err := c.SubjectHash(); err != nil || got != "a34fd6f2" {
		t.Errorf("a new proxy CA: SubjectHash() = %q, %v", got, err)
	}
}

func TestReloadYieldsSameCA(t *testing.T) {
	c, dir, clk := newTestCA(t)
	again, err := LoadOrCreate(dir, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.PEM(), again.PEM()) || !c.Certificate().Equal(again.Certificate()) {
		t.Fatal("reload produced a different CA")
	}
	leaf, err := again.Leaf("api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(t, c, leaf, "api.github.com", clk.t); err != nil {
		t.Fatalf("leaf from reloaded CA does not chain to the original: %v", err)
	}
}

func TestFileModes(t *testing.T) {
	_, dir, _ := newTestCA(t)
	for file, want := range map[string]os.FileMode{KeyFile: 0o600, CertFile: 0o644} {
		info, err := os.Stat(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s mode %o, want %o", file, got, want)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Errorf("data directory holds %d entries, want 2", len(entries))
	}
}

func TestCACertificate(t *testing.T) {
	c, _, _ := newTestCA(t)
	cert := c.Certificate()
	caPub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !cert.IsCA || !ok || caPub.Curve != elliptic.P384() {
		t.Fatalf("CA certificate: IsCA=%v pub=%T curve=%v", cert.IsCA, cert.PublicKey, caPub)
	}
	leaf, err := c.Leaf("api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	leafPub, ok := leaf.Leaf.PublicKey.(*ecdsa.PublicKey)
	if leaf.Leaf.IsCA || !ok || leafPub.Curve != elliptic.P384() {
		t.Fatalf("leaf must be a non-CA ECDSA P-384 certificate: IsCA=%v pub=%T", leaf.Leaf.IsCA, leaf.Leaf.PublicKey)
	}
}

func writeCurveCA(t *testing.T, dir string, curve elliptic.Curve, now time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "scro CA", Organization: []string{"scro"}},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(caLifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, KeyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, CertFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Existing installs with a P-256 CA keep loading until rotated with scro-host rotate,
// and mint P-384 leaves chained to that CA.
func TestLegacyP256CALoadsAndMintsP384Leaf(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t: time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)}
	writeCurveCA(t, dir, elliptic.P256(), clk.t)
	c, err := LoadOrCreate(dir, clk.now)
	if err != nil {
		t.Fatalf("LoadOrCreate P-256 CA: %v", err)
	}
	caPub, ok := c.Certificate().PublicKey.(*ecdsa.PublicKey)
	if !ok || caPub.Curve != elliptic.P256() {
		t.Fatalf("loaded CA curve = %v, want P-256", caPub)
	}
	leaf, err := c.Leaf("api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	leafPub, ok := leaf.Leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || leafPub.Curve != elliptic.P384() {
		t.Fatalf("leaf curve = %v, want P-384", leafPub)
	}
	if err := verify(t, c, leaf, "api.github.com", clk.t); err != nil {
		t.Fatalf("P-384 leaf under P-256 CA did not verify: %v", err)
	}
}

func TestLoadFailsClosed(t *testing.T) {
	t.Run("loose key mode", func(t *testing.T) {
		_, dir, clk := newTestCA(t)
		if err := os.Chmod(filepath.Join(dir, KeyFile), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadOrCreate(dir, clk.now); err == nil {
			t.Fatal("loaded a world-readable ca.key")
		}
	})
	t.Run("missing cert", func(t *testing.T) {
		_, dir, clk := newTestCA(t)
		os.Remove(filepath.Join(dir, CertFile))
		if _, err := LoadOrCreate(dir, clk.now); err == nil {
			t.Fatal("loaded a key without a certificate")
		}
	})
	t.Run("missing key", func(t *testing.T) {
		_, dir, clk := newTestCA(t)
		os.Remove(filepath.Join(dir, KeyFile))
		if _, err := LoadOrCreate(dir, clk.now); err == nil {
			t.Fatal("loaded a certificate without a key")
		}
	})
	t.Run("mismatched pair", func(t *testing.T) {
		_, dir1, clk := newTestCA(t)
		_, dir2, _ := newTestCA(t)
		pemBytes, err := os.ReadFile(filepath.Join(dir2, CertFile))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir1, CertFile), pemBytes, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadOrCreate(dir1, clk.now); err == nil {
			t.Fatal("loaded a key and certificate that do not match")
		}
	})
	t.Run("garbage key", func(t *testing.T) {
		_, dir, clk := newTestCA(t)
		if err := os.WriteFile(filepath.Join(dir, KeyFile), []byte("nope"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadOrCreate(dir, clk.now); err == nil {
			t.Fatal("loaded a garbage key")
		}
	})
	t.Run("unsupported curve", func(t *testing.T) {
		dir := t.TempDir()
		clk := &clock{t: time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)}
		writeCurveCA(t, dir, elliptic.P521(), clk.t)
		if _, err := LoadOrCreate(dir, clk.now); err == nil {
			t.Fatal("loaded a P-521 CA key")
		}
	})
}

func TestPEMReturnsCopy(t *testing.T) {
	c, _, _ := newTestCA(t)
	p := c.PEM()
	p[0] = 'X'
	if c.PEM()[0] == 'X' {
		t.Fatal("PEM exposes internal state")
	}
}

// TestRotate: Rotate generates a new P-384 CA, writes ca.key (0600) and ca.pem
// (0644), clears the leaf cache so the next Leaf chains to the new CA and fails
// verification under the old CA, persists across LoadOrCreate, and upgrades a
// legacy P-256 CA to P-384 without a restart.
func TestRotate(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t: time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)}
	writeCurveCA(t, dir, elliptic.P256(), clk.t)
	c, err := LoadOrCreate(dir, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	if c.CurveName() != "P-256" {
		t.Fatalf("initial CurveName = %q, want P-256", c.CurveName())
	}
	oldPEM := c.PEM()
	oldSHA := c.SHA256Hex()
	oldLeaf, err := c.Leaf("api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(t, c, oldLeaf, "api.github.com", clk.t); err != nil {
		t.Fatalf("old leaf did not verify under old CA: %v", err)
	}

	if err := c.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if c.CurveName() != "P-384" {
		t.Fatalf("rotated CurveName = %q, want P-384", c.CurveName())
	}
	if bytes.Equal(c.PEM(), oldPEM) || c.SHA256Hex() == oldSHA {
		t.Fatal("Rotate kept the old CA")
	}
	newLeaf, err := c.Leaf("api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	if newLeaf == oldLeaf {
		t.Fatal("Rotate did not clear the cached leaf")
	}
	if err := verify(t, c, newLeaf, "api.github.com", clk.t); err != nil {
		t.Fatalf("new leaf did not verify under new CA: %v", err)
	}
	oldRoots := x509.NewCertPool()
	oldRoots.AppendCertsFromPEM(oldPEM)
	if _, err := newLeaf.Leaf.Verify(x509.VerifyOptions{DNSName: "api.github.com", Roots: oldRoots, CurrentTime: clk.t}); err == nil {
		t.Fatal("new leaf still verified under old CA")
	}
	// Reloading from disk loads the rotated CA with intact permissions.
	reloaded, err := LoadOrCreate(dir, clk.now)
	if err != nil {
		t.Fatalf("reload after Rotate: %v", err)
	}
	if !bytes.Equal(reloaded.PEM(), c.PEM()) || reloaded.CurveName() != "P-384" {
		t.Fatal("reloaded CA does not match rotated CA")
	}
	for file, want := range map[string]os.FileMode{KeyFile: 0o600, CertFile: 0o644} {
		info, err := os.Stat(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s mode after Rotate = %o, want %o", file, got, want)
		}
	}
}

// TestInfoSingleGeneration verifies that Info captures subject hash, curve
// name, and SHA-256 fingerprint from one CA generation under a single lock,
// never mixing a legacy subject/curve with a rotated CA's fingerprint.
func TestInfoSingleGeneration(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "cram CA", Organization: []string{"cram"}},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(caLifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	c := newCA(cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), func() time.Time { return now })
	oldHash, oldCurve, oldSHA, err := c.Info()
	if err != nil {
		t.Fatal(err)
	}
	if oldHash != "b9c6da09" || oldCurve != "P-256" || len(oldSHA) != 64 {
		t.Fatalf("legacy Info = (%q, %q, %q)", oldHash, oldCurve, oldSHA)
	}

	var stop atomic.Bool
	var wg sync.WaitGroup
	errCh := make(chan string, 1)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				hash, curve, sha, err := c.Info()
				if err != nil {
					select {
					case errCh <- err.Error():
					default:
					}
					return
				}
				oldGen := hash == oldHash && curve == "P-256" && sha == oldSHA
				newGen := hash == "a34fd6f2" && curve == "P-384" && sha != oldSHA && len(sha) == 64
				if !oldGen && !newGen {
					select {
					case errCh <- fmt.Sprintf("mixed generation: hash=%s curve=%s sha=%s", hash, curve, sha):
					default:
					}
					return
				}
			}
		}()
	}
	for range 20 {
		if err := c.Rotate(); err != nil {
			stop.Store(true)
			wg.Wait()
			t.Fatal(err)
		}
	}
	stop.Store(true)
	wg.Wait()
	select {
	case msg := <-errCh:
		t.Fatal(msg)
	default:
	}
}
