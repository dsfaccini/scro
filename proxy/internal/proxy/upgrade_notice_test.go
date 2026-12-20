package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/ca"
)

func TestUpgradeNotice(t *testing.T) {
	authority, err := ca.LoadOrCreate(t.TempDir(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	certificate := func(host string) tls.Certificate {
		t.Helper()
		pem, err := authority.IssueServerCertificate([]string{host})
		if err != nil {
			t.Fatal(err)
		}
		pair, err := tls.X509KeyPair(pem, pem)
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}
	agent := certificate(UpgradeAgentHost)
	outer := certificate("127.0.0.1")
	roots := x509.NewCertPool()
	roots.AddCert(authority.Certificate())
	const message = "scro is updating to v0.10.1. It will answer again shortly. Run scro vault wait."

	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			var proxyLeaf *tls.Certificate
			if scheme == "https" {
				proxyLeaf = &outer
			}
			go func() { _ = ServeUpgradeNotice(listener, proxyLeaf, agent, "v0.10.1") }()
			transport := &http.Transport{
				Proxy:           http.ProxyURL(&url.URL{Scheme: scheme, Host: listener.Addr().String()}),
				TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
			notice := func(address string) {
				t.Helper()
				response, err := client.Post(address, "text/plain", strings.NewReader("discard this request"))
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				body, err := io.ReadAll(response.Body)
				if err != nil || response.StatusCode != 503 || response.Header.Get("Retry-After") != "5" ||
					!strings.Contains(string(body), message) || !strings.Contains(string(body), "\"error\":\"updating\"") {
					t.Fatalf("status %d, body %q, error %v", response.StatusCode, body, err)
				}
			}
			notice("https://scro.agent/v1/agent/whoami")
			notice("http://unrelated.invalid/resource")

			request := func(target string) (net.Conn, *bufio.Reader, *http.Response) {
				t.Helper()
				raw, err := net.DialTimeout("tcp", listener.Addr().String(), 3*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { raw.Close() })
				_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
				conn := raw
				if scheme == "https" {
					conn = tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
				}
				if _, err := io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				reader := bufio.NewReader(conn)
				response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { response.Body.Close() })
				return conn, reader, response
			}

			_, _, refusal := request("unrelated.invalid:443")
			body, err := io.ReadAll(refusal.Body)
			if err != nil || refusal.Status != "503 "+message || refusal.Header.Get("Retry-After") != "5" ||
				!strings.Contains(string(body), message) {
				t.Fatalf("unexpected CONNECT refusal: %s, body %q, error %v", refusal.Status, body, err)
			}

			conn, reader, connected := request("scro.agent:443")
			if connected.StatusCode != 200 {
				t.Fatalf("agent CONNECT: %s", connected.Status)
			}
			wrongSNI := tls.Client(&bufferedConn{Conn: conn, r: reader}, &tls.Config{
				RootCAs: roots, ServerName: "unrelated.invalid", MinVersion: tls.VersionTLS12,
			})
			if err := wrongSNI.Handshake(); err == nil || len(wrongSNI.ConnectionState().PeerCertificates) != 0 {
				t.Fatal("unrelated inner SNI received a certificate")
			}

			if scheme == "https" {
				unrelated, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", listener.Addr().String(),
					&tls.Config{RootCAs: roots, ServerName: "unrelated.invalid", MinVersion: tls.VersionTLS12})
				if err == nil {
					unrelated.Close()
					t.Fatal("unrelated outer SNI accepted")
				}
			}
		})
	}
}
