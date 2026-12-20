package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func publicLoopback(c *Config) {
	c.IsPublic = func(a netip.Addr) bool { return a.IsLoopback() || PublicAddr(a) }
	c.InterfaceAddrs = func() ([]netip.Addr, error) { return nil, nil }
}

// smallRecords sends what a TLS client writes first, its ClientHello, as
// records of at most 100 bytes.
type smallRecords struct {
	net.Conn
	sent bool
}

func (c *smallRecords) Write(b []byte) (int, error) {
	if c.sent {
		return c.Conn.Write(b)
	}
	c.sent = true
	for part := range slices.Chunk(b[5:], 100) {
		if _, err := c.Conn.Write(append([]byte{b[0], b[1], b[2], 0, byte(len(part))}, part...)); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

// TestConnectNames: a CONNECT to a credentialed host with a trailing dot is a
// CONNECT to that host, and a blind tunnel whose ClientHello names one is
// refused. A ClientHello with no name or another host's keeps its blind tunnel
// (DECISIONS.md C567).
func TestConnectNames(t *testing.T) {
	h := newHarness(t, publicLoopback)
	_, port, _ := net.SplitHostPort(h.ghHost)
	const gh = "api.github.com"
	terminated := func(conn net.Conn, sni string) (*tls.Conn, bool) {
		t.Helper()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		tc := tls.Client(conn, &tls.Config{ServerName: sni, InsecureSkipVerify: true})
		if err := tc.Handshake(); err != nil {
			t.Fatalf("server name %q: %v", sni, err)
		}
		_, err := tc.ConnectionState().PeerCertificates[0].Verify(x509.VerifyOptions{Roots: h.brokerRoots, DNSName: gh})
		return tc, err == nil
	}
	const served, refused, tunnelled = "served with the vaulted credential", "refused", "tunnelled"
	for _, tc := range []struct {
		name, connect, sni, host string
		small                    bool
		want                     string
	}{
		{name: "trailing dot", connect: gh + ".", sni: gh, host: gh + ".", want: served},
		{name: "address", connect: "127.0.0.1", sni: gh, host: gh, want: refused},
		{name: "name of the same address", connect: "public.test", sni: gh, host: gh, want: refused},
		{name: "server name in capitals", connect: "127.0.0.1", sni: "API.GITHUB.COM", host: gh, want: refused},
		{name: "ClientHello in several records", connect: "127.0.0.1", sni: gh, host: gh, small: true, want: refused},
		{name: "Host header of the address", connect: "127.0.0.1", sni: gh, host: "127.0.0.1", want: refused},
		{name: "no server name", connect: "127.0.0.1", host: gh, want: tunnelled},
		{name: "another server name", connect: "127.0.0.1", sni: "public.test", host: gh, want: tunnelled},
	} {
		conn, resp := h.connect(tc.connect+":"+port, basicAuth(agentID, h.token))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: CONNECT = %d", tc.name, resp.StatusCode)
		}
		if tc.small {
			conn = &smallRecords{Conn: conn}
		}
		c, byProxy := terminated(conn, tc.sni)
		n := len(h.hits())
		r := raw(t, c, bufio.NewReader(c), "GET /user HTTP/1.1\r\nHost: "+tc.host+":"+port+"\r\nAuthorization: token scro\r\n\r\n")
		hits := h.hits()[n:]
		vaulted := len(hits) == 1 && hits[0].header.Get("Authorization") == "token "+string(h.secretMain)
		got := "something else"
		switch {
		case byProxy && r.status == http.StatusOK && vaulted:
			got = served
		case byProxy && r.status == http.StatusMisdirectedRequest && len(hits) == 0 && strings.Contains(r.body, "open a connection to the server name itself"):
			got = refused
		case !byProxy && r.status == http.StatusOK && len(hits) == 1 && !vaulted:
			got = tunnelled
		}
		if got != tc.want {
			t.Errorf("%s: %s, want %s (status %d %q, upstream saw %d)", tc.name, got, tc.want, r.status, r.body, len(hits))
		}
	}

	// On a host only an ungated credential names, the proxy refuses only a
	// token that may use it (C556).
	h.state.mu.Lock()
	creds := slices.DeleteFunc(slices.Clone(h.state.creds), func(c store.Credential) bool { return c.Gate != "" })
	h.state.mu.Unlock()
	h.setCredentials(creds...)
	for _, holds := range []bool{true, false} {
		if !holds {
			h.state.mu.Lock()
			tok := h.state.tokens[h.tokenID]
			tok.Credentials = nil
			h.state.tokens[h.tokenID] = tok
			h.state.mu.Unlock()
		}
		conn, _ := h.connect("127.0.0.1:"+port, basicAuth(agentID, h.token))
		if _, got := terminated(conn, gh); got != holds {
			t.Errorf("the token holds the host's ungated credential %v: terminated %v", holds, got)
		}
	}
}

// greeter serves a protocol whose server speaks first. It returns the server's
// address and what each client sent until it closed.
func greeter(t *testing.T) (string, <-chan string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got := make(chan string, 2)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, "hello first\n")
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			b, _ := io.ReadAll(c)
			c.Close()
			got <- string(b)
		}
	}()
	return l.Addr().String(), got
}

// dottedHello returns a ClientHello whose server name is name and a final dot,
// which Node and Bun send and crypto/tls does not.
func dottedHello(t *testing.T, name string) string {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go tls.Client(client, &tls.Config{ServerName: name + "x", InsecureSkipVerify: true}).Handshake()
	b := make([]byte, 16<<10)
	n, err := server.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	hello := strings.Replace(string(b[:n]), name+"x", name+".", 1)
	if !strings.Contains(hello, name+".") {
		t.Fatalf("no %q in the ClientHello", name+"x")
	}
	return hello
}

// TestBlindTunnelBytes: what opens no TLS connection passes a blind tunnel as
// sent, after the server spoke first. So does a ClientHello whose server name
// ends in a dot, unless the name is a credentialed host's. A ClientHello that
// is malformed or longer than maxClientHelloBytes closes the tunnel.
func TestBlindTunnelBytes(t *testing.T) {
	h := newHarness(t, publicLoopback)
	addr, got := greeter(t)
	_, port, _ := net.SplitHostPort(addr)
	h.setCredentials(store.Credential{
		ID:    "gated",
		Allow: []allowlist.Rule{{Host: "gated.test:" + port, Methods: []string{"*"}, Path: "/**"}},
		Gate:  "github",
	})
	for _, tc := range []struct {
		send   string
		passes bool
	}{
		{"EHLO me\r\n", true},
		// A MySQL client's first packet can start with a TLS record's first byte.
		{"\x16\x01\x00\x01\x85\xa6login", true},
		{dottedHello(t, "public.test"), true},
		{dottedHello(t, "gated.test"), false},
		{"\x16\x03\x01\x00\x04\x01\x00\x00\x00", false},
		{"\x16\x03\x01\x00\x04\x01\x00\xff\xff" + strings.Repeat("\x16\x03\x01\x00\x01\x00", 30000), false},
	} {
		conn, resp := h.connect(addr, basicAuth(agentID, h.token))
		if resp.StatusCode != http.StatusOK {
			t.Fatal(resp.StatusCode)
		}
		if line, err := bufio.NewReader(conn).ReadString('\n'); err != nil || line != "hello first\n" {
			t.Fatalf("the server's first bytes: %q %v", line, err)
		}
		io.WriteString(conn, tc.send)
		want := tc.send
		if !tc.passes {
			want = ""
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, err := io.ReadAll(conn)
			if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
				t.Errorf("sent %.20q: the tunnel stays open", tc.send)
			}
		}
		conn.Close()
		if b := <-got; b != want {
			t.Errorf("sent %.20q: the server got %.20q, want %.20q", tc.send, b, want)
		}
	}
}

// TestBlindTunnelHandshakeTimeout: handshakeTimeout closes a blind tunnel whose
// ClientHello does not end. It closes none whose client sends nothing, whether
// the server spoke first or not, and none past its ClientHello.
func TestBlindTunnelHandshakeTimeout(t *testing.T) {
	defer func(d time.Duration) { handshakeTimeout = d }(handshakeTimeout)
	handshakeTimeout = time.Second
	h := newHarness(t, publicLoopback)
	_, port, _ := net.SplitHostPort(h.ghHost)
	conn, _ := h.connect("127.0.0.1:"+port, basicAuth(agentID, h.token))
	tc := tls.Client(conn, &tls.Config{ServerName: "public.test", InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	silent, _ := h.connect("127.0.0.1:"+port, basicAuth(agentID, h.token))
	addr, got := greeter(t)
	greeted, _ := h.connect(addr, basicAuth(agentID, h.token))
	if line, err := bufio.NewReader(greeted).ReadString('\n'); err != nil || line != "hello first\n" {
		t.Fatalf("the server's first bytes: %q %v", line, err)
	}
	stalled, _ := h.connect("127.0.0.1:"+port, basicAuth(agentID, h.token))
	io.WriteString(stalled, "\x16\x03\x01")
	stalled.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(stalled); err != nil {
		t.Errorf("a ClientHello that does not end: %v, want the tunnel closed", err)
	}
	if r := raw(t, tc, bufio.NewReader(tc), "GET /user HTTP/1.1\r\nHost: api.github.com\r\n\r\n"); r.status != http.StatusOK {
		t.Errorf("a tunnel past its ClientHello: status %d %q", r.status, r.body)
	}
	silent.SetDeadline(time.Now().Add(5 * time.Second))
	late := tls.Client(silent, &tls.Config{ServerName: "api.github.com", InsecureSkipVerify: true})
	if r := raw(t, late, bufio.NewReader(late), "GET /user HTTP/1.1\r\nHost: api.github.com\r\n\r\n"); r.status != http.StatusMisdirectedRequest {
		t.Errorf("a ClientHello after a silence: status %d %q", r.status, r.body)
	}
	io.WriteString(greeted, "EHLO me\r\n")
	greeted.Close()
	if b := <-got; b != "EHLO me\r\n" {
		t.Errorf("after the server spoke first and a silence: the server got %q", b)
	}
}
