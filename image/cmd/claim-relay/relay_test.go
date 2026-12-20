package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func genCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func issueCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, ip net.IP, server bool) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	eku := x509.ExtKeyUsageClientAuth
	if server {
		eku = x509.ExtKeyUsageServerAuth
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{eku},
	}
	if ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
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

func startFakeClaimSock(t *testing.T, h http.Handler) string {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "claim.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

func TestParsePrivateListenAddr(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:8443", "10.10.0.5:8443", "172.16.1.2:9000", "[::1]:8443"} {
		if _, err := parsePrivateListenAddr(ok); err != nil {
			t.Errorf("expected %s valid, got %v", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:8443", "[::]:8443", ":8443", "203.0.113.10:8443", "localhost:8443", "10.10.0.5:0"} {
		if _, err := parsePrivateListenAddr(bad); err == nil {
			t.Errorf("expected %s rejected", bad)
		}
	}
}

func TestRelayRoutesAndValidation(t *testing.T) {
	hash := strings.Repeat("b", 64)
	hits := 0
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/claim", func(w http.ResponseWriter, _ *http.Request) {
		hits++
		_ = json.NewEncoder(w).Encode(map[string]any{"generation": 1, "ready": true, "setup": "empty"})
	})
	mux.HandleFunc("POST /v1/claim/receipt", func(w http.ResponseWriter, _ *http.Request) {
		hits++
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "committed", "generation": 1, "link": "active"})
	})
	mux.HandleFunc("POST /v1/claim/rotate", func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "setup_done"})
	})
	sock := startFakeClaimSock(t, mux)
	rl := newRelay(sock)
	srv := httptest.NewServer(rl.handler())
	defer srv.Close()

	// Valid GET /v1/claim
	res, err := http.Get(srv.URL + "/v1/claim")
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("GET /v1/claim: %v status=%v", err, res.StatusCode)
	}
	res.Body.Close()

	// Valid POST /v1/claim/receipt
	recBody := `{"kind":"create","operation_id":"op-1","claim_hash":"` + hash + `"}`
	res, err = http.Post(srv.URL+"/v1/claim/receipt", "application/json", strings.NewReader(recBody))
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("POST /v1/claim/receipt: %v status=%v", err, res.StatusCode)
	}
	res.Body.Close()

	// Valid POST /v1/claim/rotate returning 409 passthrough
	rotBody := `{"operation_id":"op-2","claim_hash":"` + hash + `","expires_at":"2027-01-01T00:00:00Z","expected_generation":1}`
	res, err = http.Post(srv.URL+"/v1/claim/rotate", "application/json", strings.NewReader(rotBody))
	if err != nil || res.StatusCode != 409 {
		t.Fatalf("POST /v1/claim/rotate: %v status=%v", err, res.StatusCode)
	}
	res.Body.Close()

	if hits != 3 {
		t.Fatalf("expected 3 upstream hits, got %d", hits)
	}

	// Reject disallowed routes, methods, unknown fields, bad hashes, oversized body
	rejects := []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{"GET", "/v1/status", "", 404},
		{"POST", "/v1/claim", "{}", 405},
		{"GET", "/v1/claim/receipt", "", 405},
		{"POST", "/v1/claim/receipt", `{"kind":"create","operation_id":"op-1","claim_hash":"` + hash + `","extra":1}`, 400},
		{"POST", "/v1/claim/receipt", `{"kind":"create","operation_id":"op-1","claim_hash":"` + strings.Repeat("0", 64) + `"}`, 400},
		{"POST", "/v1/claim/rotate", `{"operation_id":"op-2","claim_hash":"` + hash + `","expires_at":"nope","expected_generation":1}`, 400},
		{"POST", "/v1/claim/rotate", `{"operation_id":"op-2","claim_hash":"` + hash + `","expires_at":"2027-01-01T00:00:00Z","expected_generation":0}`, 400},
		{"POST", "/v1/claim/receipt", `{"a":"` + strings.Repeat("x", 5000) + `"}`, 413},
	}
	for _, tc := range rejects {
		req, _ := http.NewRequest(tc.method, srv.URL+tc.path, bytes.NewBufferString(tc.body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, resp.StatusCode, tc.want)
		}
	}
	if hits != 3 {
		t.Fatalf("rejected requests must not reach claim.sock, got hits=%d", hits)
	}
}

func TestRelayRejectsMalformedAndOversizedReply(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/claim", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"generation": 1, "ready": false, "setup": "done"})
	})
	mux.HandleFunc("POST /v1/claim/receipt", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"pad":"` + strings.Repeat("a", maxReplyBytes+10) + `"}`))
	})
	sock := startFakeClaimSock(t, mux)
	srv := httptest.NewServer(newRelay(sock).handler())
	defer srv.Close()

	res, err := http.Get(srv.URL + "/v1/claim")
	if err != nil || res.StatusCode != 502 {
		t.Fatalf("expected 502 on invalid status reply, got %v %d", err, res.StatusCode)
	}
	res.Body.Close()

	body := `{"kind":"create","operation_id":"op-1","claim_hash":"` + strings.Repeat("c", 64) + `"}`
	res, err = http.Post(srv.URL+"/v1/claim/receipt", "application/json", strings.NewReader(body))
	if err != nil || res.StatusCode != 502 {
		t.Fatalf("expected 502 on oversized reply, got %v %d", err, res.StatusCode)
	}
	res.Body.Close()
}

func TestRelayMTLS13(t *testing.T) {
	dir := t.TempDir()
	srvCA, srvCAKey, srvCAPEM := genCA(t, "srv-ca")
	cliCA, cliCAKey, cliCAPEM := genCA(t, "cli-ca")
	_, rogueKey, _ := genCA(t, "rogue-ca")
	rogueCA := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "rogue-ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}

	sCert, sKey := issueCert(t, srvCA, srvCAKey, "relay", net.ParseIP("127.0.0.1"), true)
	cCert, cKey := issueCert(t, cliCA, cliCAKey, "cp", nil, false)
	rCert, rKey := issueCert(t, rogueCA, rogueKey, "rogue", nil, false)

	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	tlsCfg, err := buildTLSConfig(write("s.crt", sCert), write("s.key", sKey), write("ca.pem", cliCAPEM))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/claim", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"generation": 1, "ready": true, "setup": "empty"})
	})
	sock := startFakeClaimSock(t, mux)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: newRelay(sock).handler(), TLSConfig: tlsCfg}
	go srv.Serve(ln)
	defer srv.Close()

	srvPool := x509.NewCertPool()
	srvPool.AppendCertsFromPEM(srvCAPEM)
	url := "https://" + ln.Addr().String() + "/v1/claim"

	// No client cert -> rejected
	noCert := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: srvPool}}}
	if _, err := noCert.Get(url); err == nil {
		t.Fatal("expected rejection without client cert")
	}
	// Untrusted client cert -> rejected
	roguePair, _ := tls.X509KeyPair(rCert, rKey)
	badCli := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: srvPool, Certificates: []tls.Certificate{roguePair}}}}
	if _, err := badCli.Get(url); err == nil {
		t.Fatal("expected rejection with untrusted client cert")
	}
	// Valid TLS 1.3 mTLS client -> accepted
	okPair, _ := tls.X509KeyPair(cCert, cKey)
	okCli := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: srvPool, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{okPair}}}}
	res, err := okCli.Get(url)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("expected 200 with valid mTLS client, got %v %v", err, res)
	}
	res.Body.Close()
}

func issueServerCertForDNS(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, dnsName string, serial int64, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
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
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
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

func TestSelectTLSConfigValidation(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	_, _, cliCAPEM := genCA(t, "cli-ca")
	if err := os.WriteFile(ca, cliCAPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name                             string
		cert, key, certDir, vaultHost, c string
	}{
		{"missing client-ca", "a", "b", "", "", ""},
		{"missing both modes", "", "", "", "", ca},
		{"mutually exclusive", "a", "b", dir, "vault.example.com", ca},
		{"partial static cert only", "a", "", "", "", ca},
		{"partial dynamic dir only", "", "", dir, "", ca},
		{"partial dynamic host only", "", "", "", "vault.example.com", ca},
		{"relative cert dir", "", "", "relative/dir", "vault.example.com", ca},
		{"traversal vault host", "", "", dir, "../evil.example.com", ca},
		{"slash vault host", "", "", dir, "a/b.example.com", ca},
		{"uppercase vault host", "", "", dir, "Vault.Example.Com", ca},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := selectTLSConfig(tc.cert, tc.key, tc.certDir, tc.vaultHost, tc.c); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestRelayDynamicCaddyCertLifecycle(t *testing.T) {
	const vaultHost = "vault-t1.scro.example"
	base := t.TempDir()
	certDir := filepath.Join(base, "certificates")
	caFile := filepath.Join(base, "client-ca.pem")

	srvCA, srvCAKey, srvCAPEM := genCA(t, "srv-ca")
	cliCA, cliCAKey, cliCAPEM := genCA(t, "cli-ca")
	_, rogueKey, _ := genCA(t, "rogue-ca")
	rogueCA := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "rogue-ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	if err := os.WriteFile(caFile, cliCAPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	tlsCfg, mode, err := selectTLSConfig("", "", certDir, vaultHost, caFile)
	if err != nil || mode != "dynamic" {
		t.Fatalf("selectTLSConfig dynamic: mode=%q err=%v", mode, err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/claim", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"generation": 1, "ready": true, "setup": "empty"})
	})
	sock := startFakeClaimSock(t, mux)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: newRelay(sock).handler(), TLSConfig: tlsCfg}
	go srv.Serve(ln)
	defer srv.Close()

	srvPool := x509.NewCertPool()
	srvPool.AppendCertsFromPEM(srvCAPEM)
	okPair, _ := tls.X509KeyPair(issueCert(t, cliCA, cliCAKey, "cp", nil, false))
	roguePair, _ := tls.X509KeyPair(issueCert(t, rogueCA, rogueKey, "rogue", nil, false))
	makeClient := func(pairs ...tls.Certificate) *http.Client {
		return &http.Client{
			Transport: &http.Transport{
				DisableKeepAlives: true,
				TLSClientConfig: &tls.Config{
					RootCAs:      srvPool,
					ServerName:   vaultHost,
					MinVersion:   tls.VersionTLS13,
					Certificates: pairs,
				},
			},
		}
	}
	url := "https://" + ln.Addr().String() + "/v1/claim"

	// 1. Before cert dir exists -> handshake fails closed.
	if _, err := makeClient(okPair).Get(url); err == nil {
		t.Fatal("expected handshake failure when caddy cert dir is absent")
	}

	// 2. Cert for wrong hostname -> handshake fails closed.
	caSub := filepath.Join(certDir, "acme-staging-v02.api.letsencrypt.org-directory", vaultHost)
	if err := os.MkdirAll(caSub, 0o700); err != nil {
		t.Fatal(err)
	}
	wrongCrt, wrongKey := issueServerCertForDNS(t, srvCA, srvCAKey, "other.scro.example", 10, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err := os.WriteFile(filepath.Join(caSub, vaultHost+".crt"), wrongCrt, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caSub, vaultHost+".key"), wrongKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := makeClient(okPair).Get(url); err == nil {
		t.Fatal("expected handshake failure when cert DNSName does not match vaultHost")
	}

	// 3. Expired cert -> handshake fails closed.
	expCrt, expKey := issueServerCertForDNS(t, srvCA, srvCAKey, vaultHost, 11, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	if err := os.WriteFile(filepath.Join(caSub, vaultHost+".crt"), expCrt, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caSub, vaultHost+".key"), expKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := makeClient(okPair).Get(url); err == nil {
		t.Fatal("expected handshake failure for expired cert")
	}

	// 4. Valid cert appears dynamically -> handshake succeeds (TLS 1.3 mTLS).
	c1, k1 := issueServerCertForDNS(t, srvCA, srvCAKey, vaultHost, 100, time.Now().Add(-time.Hour), time.Now().Add(2*time.Hour))
	if err := os.WriteFile(filepath.Join(caSub, vaultHost+".crt"), c1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caSub, vaultHost+".key"), k1, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := makeClient(okPair).Get(url)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("expected 200 after cert appearance, got err=%v res=%v", err, res)
	}
	if res.TLS == nil || res.TLS.Version != tls.VersionTLS13 || res.TLS.PeerCertificates[0].SerialNumber.Int64() != 100 {
		t.Fatalf("unexpected TLS state on cert 100: %+v", res.TLS)
	}
	res.Body.Close()

	// 5. Missing or untrusted client cert still rejected in dynamic mode.
	if _, err := makeClient().Get(url); err == nil {
		t.Fatal("expected rejection without client cert in dynamic mode")
	}
	if _, err := makeClient(roguePair).Get(url); err == nil {
		t.Fatal("expected rejection with rogue client cert in dynamic mode")
	}

	// 6. Renewal hot-swap in same dir (newer NotAfter, serial 200) picked up without restart.
	c2, k2 := issueServerCertForDNS(t, srvCA, srvCAKey, vaultHost, 200, time.Now().Add(-time.Hour), time.Now().Add(4*time.Hour))
	if err := os.WriteFile(filepath.Join(caSub, vaultHost+".crt"), c2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caSub, vaultHost+".key"), k2, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = makeClient(okPair).Get(url)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("expected 200 after renewal, got err=%v res=%v", err, res)
	}
	if res.TLS.PeerCertificates[0].SerialNumber.Int64() != 200 {
		t.Fatalf("expected renewed serial 200, got %d", res.TLS.PeerCertificates[0].SerialNumber.Int64())
	}
	res.Body.Close()

	// 7. Newer cert in second CA subdir (serial 300) wins automatically.
	caSub2 := filepath.Join(certDir, "acme-v02.api.letsencrypt.org-directory", vaultHost)
	if err := os.MkdirAll(caSub2, 0o700); err != nil {
		t.Fatal(err)
	}
	c3, k3 := issueServerCertForDNS(t, srvCA, srvCAKey, vaultHost, 300, time.Now().Add(-time.Hour), time.Now().Add(6*time.Hour))
	if err := os.WriteFile(filepath.Join(caSub2, vaultHost+".crt"), c3, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caSub2, vaultHost+".key"), k3, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = makeClient(okPair).Get(url)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("expected 200 with newer CA subdir cert, got err=%v res=%v", err, res)
	}
	if res.TLS.PeerCertificates[0].SerialNumber.Int64() != 300 {
		t.Fatalf("expected serial 300 from newer CA subdir, got %d", res.TLS.PeerCertificates[0].SerialNumber.Int64())
	}
	res.Body.Close()

	// 8. Symlinked cert file rejected (must be regular file).
	symlinkDir := filepath.Join(certDir, "symlink-ca", vaultHost)
	if err := os.MkdirAll(symlinkDir, 0o700); err != nil {
		t.Fatal(err)
	}
	c4, k4 := issueServerCertForDNS(t, srvCA, srvCAKey, vaultHost, 400, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	realC4 := filepath.Join(base, "outside.crt")
	if err := os.WriteFile(realC4, c4, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realC4, filepath.Join(symlinkDir, vaultHost+".crt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(symlinkDir, vaultHost+".key"), k4, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = makeClient(okPair).Get(url)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("expected fallback to valid regular cert 300 when symlinked 400 ignored, got err=%v res=%v", err, res)
	}
	if res.TLS.PeerCertificates[0].SerialNumber.Int64() != 300 {
		t.Fatalf("symlinked cert 400 must be ignored, got serial %d", res.TLS.PeerCertificates[0].SerialNumber.Int64())
	}
	res.Body.Close()
}
