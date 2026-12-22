package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func selfSignedTLS(t *testing.T, dnsName string) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{http3.NextProtoH3, "h2", "http/1.1"},
	}
}

func TestValidateEchoedXFF(t *testing.T) {
	cfg := probeConfig{xffEchoHeader: "X-Echo-XFF", expectXFF: "127.0.0.1"}

	good := make(http.Header)
	good.Set("X-Echo-XFF", "127.0.0.1")
	if err := validateEchoedXFF(good, cfg, "good"); err != nil {
		t.Fatalf("unexpected error for valid XFF: %v", err)
	}

	for _, tc := range []struct {
		name   string
		values []string
	}{
		{"missing", nil},
		{"duplicate", []string{"127.0.0.1", "127.0.0.1"}},
		{"spoofed_first", []string{"1.2.3.4"}},
		{"spoofed_second", []string{"5.6.7.8"}},
		{"invalid_ip", []string{"not-an-ip"}},
		{"wrong_ip", []string{"10.0.0.1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := make(http.Header)
			for _, v := range tc.values {
				h.Add("X-Echo-XFF", v)
			}
			if err := validateEchoedXFF(h, cfg, tc.name); err == nil {
				t.Fatalf("expected error for %s (%v)", tc.name, tc.values)
			}
		})
	}
}

func TestResolveMap(t *testing.T) {
	m := make(resolveMap)
	if err := m.Set("Gate.Example.Test=127.0.0.1:18443"); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://gate.example.test/api/health")
	if got := targetAddr(u, m); got != "127.0.0.1:18443" {
		t.Fatalf("got %q, want 127.0.0.1:18443", got)
	}
	if err := m.Set("missing-equals"); err == nil {
		t.Fatal("expected error for malformed --resolve")
	}
}

func TestProbeH3ResumptionAndEarlyData(t *testing.T) {
	for _, tc := range []struct {
		name        string
		allow0RTT   bool
		expectEarly int
	}{
		{"0rtt_disabled_completes_200", false, http.StatusOK},
		{"0rtt_enabled_rejected_425", true, http.StatusTooEarly},
	} {
		t.Run(tc.name, func(t *testing.T) {
			udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer udpConn.Close()
			tlsCfg := selfSignedTLS(t, "probe.test")
			srv := &http3.Server{
				TLSConfig:  tlsCfg,
				QUICConfig: &quic.Config{Allow0RTT: tc.allow0RTT},
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					host, _, _ := net.SplitHostPort(r.RemoteAddr)
					w.Header().Set("X-Echo-XFF", host)
					if tc.allow0RTT && r.TLS != nil && !r.TLS.HandshakeComplete {
						w.WriteHeader(http.StatusTooEarly)
						return
					}
					w.WriteHeader(http.StatusOK)
				}),
			}
			go func() { _ = srv.Serve(udpConn) }()
			defer srv.Close()

			u, _ := url.Parse("https://probe.test/health")
			cfg := probeConfig{
				expectStatus:          http.StatusOK,
				expectEarlyDataStatus: tc.expectEarly,
				insecure:              true,
				resolve:               resolveMap{"probe.test": udpConn.LocalAddr().String()},
				xffEchoHeader:         "X-Echo-XFF",
				expectXFF:             "127.0.0.1",
				timeout:               10 * time.Second,
			}
			if err := runH3And0RTTProbe(context.Background(), u, cfg); err != nil {
				t.Fatalf("runH3And0RTTProbe failed: %v", err)
			}
		})
	}
}
