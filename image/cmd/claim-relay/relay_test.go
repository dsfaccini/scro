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
