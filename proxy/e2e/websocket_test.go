//go:build e2e

package e2e

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/proxy"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/testing/wsframetest"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
	"github.com/dsfaccini/scro/proxy/internal/wsframe"
)

const (
	wsHost        = "realtime.e2e.example"
	wsPlaceholder = "scro-e2e-realtime"
	// websocketsVersion is the Python client docs/design/websocket.md §11
	// tested through an https:// proxy.
	websocketsVersion = "15.0.1"
)

// echoSocket is a provider of one socket route: it answers a handshake with a
// 101, echoes each text message, answers "auth?" with the Authorization it
// got, and answers a close frame with its own.
type echoSocket struct {
	mu    sync.Mutex
	auths []string
}

func (e *echoSocket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/realtime" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.NotFound(w, r)
		return
	}
	e.mu.Lock()
	e.auths = append(e.auths, r.Header.Get("Authorization"))
	e.mu.Unlock()
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+
		wsframe.AcceptKey(r.Header.Get("Sec-WebSocket-Key"))+"\r\n\r\n")
	rd := wsframetest.NewReader(brw.Reader, true)
	for {
		m, err := rd.Next()
		if err != nil {
			return
		}
		switch {
		case m.Op == wsframe.OpClose:
			conn.Write(wsframetest.Encode(wsframetest.Frame{Fin: true, Op: wsframe.OpClose, Payload: m.Payload}))
			return
		case m.Op == wsframe.OpPing:
			conn.Write(wsframetest.Encode(wsframetest.Frame{Fin: true, Op: wsframe.OpPong, Payload: m.Payload}))
		case string(m.Payload) == "auth?":
			conn.Write(wsframetest.EncodeMessage(wsframe.OpText, []byte("auth: "+r.Header.Get("Authorization")), 7, false))
		case m.Op == wsframe.OpText || m.Op == wsframe.OpBinary:
			conn.Write(wsframetest.EncodeMessage(m.Op, m.Payload, 0, false))
		}
	}
}

func (e *echoSocket) authorizations() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.auths...)
}

// TestWebSocket carries a WebSocket through HTTPS_PROXY to a local TLS echo
// with a Go client of the standard library and wsframetest, and with
// Python's websockets when uv is on PATH (docs/design/websocket.md §13
// "e2e"). The proxy process runs in-process with test hooks that send
// realtime.e2e.example to the echo (D96).
func TestWebSocket(t *testing.T) {
	tmp := t.TempDir()
	upstreamCA, err := ca.LoadOrCreate(filepath.Join(tmp, "upstream-ca"), nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := upstreamCA.Leaf(wsHost)
	if err != nil {
		t.Fatal(err)
	}
	echo := &echoSocket{}
	echoSrv := httptest.NewUnstartedServer(echo)
	echoSrv.TLS = &tls.Config{Certificates: []tls.Certificate{*leaf}}
	echoSrv.StartTLS()
	defer echoSrv.Close()
	upstreamRoots := x509.NewCertPool()
	upstreamRoots.AddCert(upstreamCA.Certificate())

	authz := &fakeGateProcess{secret: "seam-" + randomHex(24)}
	authzSrv := httptest.NewServer(authz)
	defer authzSrv.Close()
	cfg, err := config.Parse([]string{
		"SCRO_PROXY_DATA_DIR=" + filepath.Join(tmp, "data"),
		"SCRO_PROXY_VAULT_ORIGIN=" + origin,
		"SCRO_PROXY_GATE_URL=" + authzSrv.URL,
		"SCRO_PROXY_SEAM_SECRET=" + authz.secret,
		"SCRO_PROXY_AGENT_HOST=" + agentHost,
		"SCRO_PROXY_VAULT_TRUSTED_PROXY=127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg.ProxyAddr, cfg.AdminAddr, cfg.FetchAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"
	echoAddr := echoSrv.Listener.Addr().String()
	var dialer net.Dialer
	logs := &syncBuffer{}
	ready := make(chan server.Addrs, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- server.Run(ctx, cfg, server.Options{
			UpstreamRoots: upstreamRoots,
			Resolver:      resolver{wsHost: netip.MustParseAddr("192.0.2.20")},
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				if address == "192.0.2.20:443" {
					address = echoAddr
				}
				return dialer.DialContext(ctx, network, address)
			},
			Clock: &fakeClock{now: time.Now()},
			Log:   logs,
			Ready: func(a server.Addrs) { ready <- a },
		})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
	}()
	var addrs server.Addrs
	select {
	case addrs = <-ready:
	case err := <-done:
		t.Fatalf("Run returned before ready: %v", err)
	}

	c := &adminClient{t: t, base: "http://" + addrs.Admin.String(), auth: softpasskey.New(rpID, origin)}
	codes := setupCodes(logs.String())
	if len(codes) != 1 {
		t.Fatalf("setup codes in the log = %d, want 1", len(codes))
	}
	first, vaultKey := c.setUp(codes[0])
	c.unlock(first, 3600)
	const id = "realtime-echo"
	secret := "sk-e2e-" + randomHex(18)
	ciphertext, err := vault.SealCredential(vaultKey, id, []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(ciphertext)
	c.act(map[string]any{
		"kind":              admin.KindCredentialPut,
		"id":                id,
		"ciphertext_sha256": hex.EncodeToString(sum[:]),
		"allow":             []allowlist.Rule{{Host: wsHost, Methods: []string{allowlist.MethodWebSocket}, Path: "/v1/realtime"}},
		"deny":              []allowlist.Rule{},
		"inject":            []store.Injection{{Host: wsHost, Scheme: store.SchemeBearer}},
		"gate":              "",
		"group":             "",
		"env":               []string{"REALTIME_API_KEY"},
	}, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ciphertext)})
	minted := c.act(map[string]any{
		"kind":         admin.KindTokenMint,
		"agent_id":     agentID,
		"credentials":  []string{id},
		"ttl_s":        3600,
		"source_cidrs": []string{"127.0.0.1/32"},
	}, first.cred, nil, nil)
	token, _ := minted["token"].(string)
	if !strings.HasPrefix(token, "scro_") {
		t.Fatalf("token.mint = %v", minted)
	}
	code, caPEM := c.do("GET", "/v1/ca.pem", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/ca.pem = %d", code)
	}
	caFile := filepath.Join(tmp, "proxy-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	_, proxyPort, _ := net.SplitHostPort(addrs.Proxy.String())
	proxyURL := fmt.Sprintf("https://%s:%s@127.0.0.1:%s", agentID, token, proxyPort)

	// open opens a socket through the proxy process with the standard
	// library, and returns how to send a message, read the next one, and
	// read it on a goroutine other than the test's.
	open := func(t *testing.T) (func(wsframe.Opcode, []byte), func() wsframetest.Message, func() (wsframetest.Message, error)) {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(caPEM) {
			t.Fatal("the proxy CA does not parse")
		}
		pu, err := url.Parse(proxyURL)
		if err != nil {
			t.Fatal(err)
		}
		tr := &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: roots}}
		t.Cleanup(tr.CloseIdleConnections)
		req, err := http.NewRequest(http.MethodGet, "https://"+wsHost+"/v1/realtime", nil)
		if err != nil {
			t.Fatal(err)
		}
		key := "dGhlIHNhbXBsZSBub25jZQ=="
		req.Header = http.Header{"Upgrade": {"websocket"}, "Connection": {"Upgrade"}, "Sec-Websocket-Version": {"13"},
			"Sec-Websocket-Key": {key}, "Authorization": {"Bearer " + wsPlaceholder}}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		// The standard library hands over the switched connection only as
		// the body's io.ReadWriteCloser.
		rw, ok := resp.Body.(io.ReadWriteCloser)
		if resp.StatusCode != http.StatusSwitchingProtocols || !ok || resp.Header.Get("Sec-WebSocket-Accept") != wsframe.AcceptKey(key) {
			t.Fatalf("handshake = %d %v", resp.StatusCode, resp.Header)
		}
		t.Cleanup(func() { rw.Close() })
		rd := wsframetest.NewReader(bufio.NewReader(rw), false)
		send := func(op wsframe.Opcode, payload []byte) {
			if _, err := rw.Write(wsframetest.EncodeMessage(op, payload, 0, true)); err != nil {
				t.Fatal(err)
			}
		}
		next := func() wsframetest.Message {
			m, err := rd.Next()
			if err != nil {
				t.Fatal(err)
			}
			return m
		}
		return send, next, rd.Next
	}

	t.Run("go", func(t *testing.T) {
		send, next, _ := open(t)
		send(wsframe.OpText, []byte("hello"))
		if m := next(); string(m.Payload) != "hello" {
			t.Fatalf("echo = %q", m.Payload)
		}
		send(wsframe.OpText, []byte("auth?"))
		if m := next(); string(m.Payload) != "auth: "+proxy.Redacted {
			t.Fatalf("got %q, want the injected key scrubbed", m.Payload)
		}
		send(wsframe.OpClose, binary.BigEndian.AppendUint16(nil, 1000))
		if m := next(); m.Op != wsframe.OpClose || binary.BigEndian.Uint16(m.Payload) != 1000 {
			t.Fatalf("close = %v %q", m.Op, m.Payload)
		}
	})

	t.Run("python websockets", func(t *testing.T) {
		uv, err := exec.LookPath("uv")
		if err != nil {
			t.Skip("uv is not on PATH; it runs Python's websockets " + websocketsVersion)
		}
		// uv installs the client without the proxy, which reaches only the
		// echo; the script strips any proxy/CA vars a uv wrapper (such as
		// Socket Firewall) injects before setting HTTPS_PROXY and SSL_CERT_FILE
		// for the test's own scro-proxy.
		script := `import asyncio, os
for _k in ("https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_DIR"):
    os.environ.pop(_k, None)
os.environ["HTTPS_PROXY"] = os.environ.pop("E2E_HTTPS_PROXY")
os.environ["SSL_CERT_FILE"] = os.environ.pop("E2E_SSL_CERT_FILE")
from websockets.asyncio.client import connect

async def main():
    async with connect("wss://` + wsHost + `/v1/realtime", additional_headers={"Authorization": "Bearer ` + wsPlaceholder + `"}) as ws:
        await ws.send("hello")
        print(await ws.recv())
        await ws.send("auth?")
        print(await ws.recv())

asyncio.run(main())
`
		cmd := exec.Command(uv, "run", "--quiet", "--no-project", "--with", "websockets=="+websocketsVersion, "python", "-c", script)
		cmd.Env = append(slices.DeleteFunc(os.Environ(), func(kv string) bool {
			name, _, _ := strings.Cut(kv, "=")
			return slices.Contains([]string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR"}, name)
		}), "E2E_HTTPS_PROXY="+proxyURL, "E2E_SSL_CERT_FILE="+caFile)
		got, err := cmd.CombinedOutput()
		t.Logf("python websockets %s: %s", websocketsVersion, got)
		if err != nil {
			t.Fatalf("python: %v", err)
		}
		if lines := strings.Split(strings.TrimSpace(string(got)), "\n"); len(lines) != 2 || lines[0] != "hello" || lines[1] != "auth: "+proxy.Redacted {
			t.Fatalf("python printed %q", got)
		}
	})

	// The server wires the vault's close to the proxy process's sockets: a
	// lock closes an open socket at once, with no wait for the 30 s check.
	t.Run("vault lock", func(t *testing.T) {
		send, next, read := open(t)
		send(wsframe.OpText, []byte("hello"))
		next()
		c.act(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
		closed := make(chan wsframetest.Message, 1)
		go func() {
			m, _ := read()
			closed <- m
		}()
		select {
		case m := <-closed:
			if m.Op != wsframe.OpClose || len(m.Payload) < 2 || binary.BigEndian.Uint16(m.Payload) != wsframe.ClosePolicyViolation ||
				!strings.Contains(string(m.Payload[2:]), "vault locked: the person locked the vault") {
				t.Fatalf("got %v %q, want the lock's close frame", m.Op, m.Payload)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the socket stays open after the lock")
		}
	})

	for _, a := range echo.authorizations() {
		if a != "Bearer "+secret {
			t.Errorf("the echo got Authorization %q, want the injected key", strings.ReplaceAll(a, secret, "<secret>"))
		}
	}
	if len(echo.authorizations()) == 0 {
		t.Fatal("no socket reached the echo")
	}
	waitFor(t, "the close lines", func() bool {
		return strings.Count(logs.String(), `"decision":"socket_close"`) == len(echo.authorizations())
	})
	l := logs.String()
	if !strings.Contains(l, `"decision":"socket",`) || strings.Contains(l, secret) || strings.Contains(l, token) || strings.Contains(l, "auth?") {
		t.Errorf("logs:\n%s", l)
	}
}
