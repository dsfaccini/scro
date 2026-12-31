package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/wsframetest"
	"github.com/dsfaccini/scro/proxy/internal/wsframe"
)

// wsKey is the key of every test handshake (RFC 6455 §1.3).
const wsKey = "dGhlIHNhbXBsZSBub25jZQ=="

// socketRoute adds a WEBSOCKET allow rule for path on the GitHub host to the
// stored credential id.
func (h *harness) socketRoute(id, path string) {
	h.editCredential(id, func(c *store.Credential) {
		c.Allow = append(c.Allow, allowlist.Rule{Host: h.ghHost, Methods: []string{allowlist.MethodWebSocket}, Path: path})
	})
}

func (h *harness) editCredential(id string, edit func(*store.Credential)) {
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	for i := range h.state.creds {
		if h.state.creds[i].ID == id {
			edit(&h.state.creds[i])
		}
	}
}

// okHead is the provider's 101 for r: the accept, the first subprotocol r
// offers, and the Authorization r carried in X-Auth-Echo.
func okHead(r *http.Request) string {
	head := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
		wsframe.AcceptKey(r.Header.Get("Sec-WebSocket-Key")) + "\r\nX-Auth-Echo: " + r.Header.Get("Authorization") + "\r\n"
	if p := r.Header.Get("Sec-WebSocket-Protocol"); p != "" {
		first, _, _ := strings.Cut(p, ",")
		head += "Sec-WebSocket-Protocol: " + strings.TrimSpace(first) + "\r\n"
	}
	return head + "\r\n"
}

// serveSocket makes the harness's provider answer each handshake on /socket/
// with head(r), okHead when nil. After a 101 it echoes each message and
// answers a close frame with its own; on "say-secret" it sends the
// Authorization it got split across frames and in a ping, on "close" a close
// frame 4000, on "drop" it closes the connection, and on "bad-frame" it sends
// a masked frame. The channel gets a value as each connection ends.
func (h *harness) serveSocket(head func(r *http.Request) string) chan struct{} {
	if head == nil {
		head = okHead
	}
	ended := make(chan struct{}, 64)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.socket = func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { ended <- struct{}{} }()
		defer conn.Close()
		answer := head(r)
		if _, err := io.WriteString(conn, answer); err != nil || !strings.HasPrefix(answer, "HTTP/1.1 101 ") {
			return
		}
		send := func(f wsframetest.Frame) { conn.Write(wsframetest.Encode(f)) }
		rd := wsframetest.NewReader(brw.Reader, true)
		for {
			m, err := rd.Next()
			if err != nil {
				return
			}
			switch {
			case m.Op == wsframe.OpClose:
				send(wsframetest.Frame{Fin: true, Op: wsframe.OpClose, Payload: m.Payload})
				return
			case m.Op == wsframe.OpPing:
				send(wsframetest.Frame{Fin: true, Op: wsframe.OpPong, Payload: m.Payload})
			case string(m.Payload) == "say-secret":
				auth := r.Header.Get("Authorization")
				conn.Write(wsframetest.EncodeMessage(wsframe.OpText, []byte("auth: "+auth), 10, false))
				send(wsframetest.Frame{Fin: true, Op: wsframe.OpPing, Payload: []byte(auth)})
			case string(m.Payload) == "close":
				send(wsframetest.Frame{Fin: true, Op: wsframe.OpClose, Payload: binary.BigEndian.AppendUint16(nil, 4000)})
			case string(m.Payload) == "drop":
				return
			case string(m.Payload) == "bad-frame":
				send(wsframetest.Frame{Fin: true, Op: wsframe.OpText, Masked: true, Payload: []byte("masked")})
			default:
				conn.Write(wsframetest.EncodeMessage(m.Op, m.Payload, 0, false))
			}
		}
	}
	return ended
}

// watchSockets shortens the socket checks to a tick of 5 ms and returns a
// channel that gets each closed socket's wire forms.
func (h *harness) watchSockets() chan [][]byte {
	closed := make(chan [][]byte, 64)
	h.proxy.socketTick = 5 * time.Millisecond
	h.proxy.socketClosed = func(forms [][]byte) { closed <- forms }
	return closed
}

// handshake is a WebSocket handshake for path on the GitHub host with the
// extra header lines head.
func (h *harness) handshake(path, head string) string {
	return "GET " + path + " HTTP/1.1\r\nHost: " + h.ghHost + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + wsKey + "\r\n" + head + "\r\n"
}

// openSocket sends handshake(path, head) on a new terminated connection and
// reads the answer.
func (h *harness) openSocket(path, head string) (*wsClient, result) {
	h.t.Helper()
	conn, br := h.terminated(h.ghHost)
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	r := raw(h.t, conn, br, h.handshake(path, head))
	return &wsClient{Conn: conn, br: br, rd: wsframetest.NewReader(br, false)}, r
}

// wsClient is the client's end of a carried socket.
type wsClient struct {
	net.Conn
	br *bufio.Reader
	rd *wsframetest.Reader
}

func (c *wsClient) send(t *testing.T, op wsframe.Opcode, payload []byte) {
	t.Helper()
	if _, err := c.Write(wsframetest.EncodeMessage(op, payload, 0, true)); err != nil {
		t.Fatal(err)
	}
}

func (c *wsClient) next(t *testing.T) wsframetest.Message {
	t.Helper()
	m, err := c.rd.Next()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// closed reads a close frame and then the end of the connection, and
// returns the frame's code and reason.
func (c *wsClient) closed(t *testing.T) (uint16, string) {
	t.Helper()
	m := c.next(t)
	if m.Op != wsframe.OpClose || len(m.Payload) < 2 {
		t.Fatalf("got %v %q, want a close frame", m.Op, m.Payload)
	}
	if _, err := c.br.ReadByte(); err == nil {
		t.Fatal("the connection carries bytes after the close frame")
	}
	return binary.BigEndian.Uint16(m.Payload), string(m.Payload[2:])
}

// waitClosed waits for one socket to close and for its slot to be free, and
// checks that its wire forms were cleared.
func (h *harness) waitClosed(closed chan [][]byte) {
	h.t.Helper()
	select {
	case forms := <-closed:
		if len(forms) == 0 {
			h.t.Error("the socket held no wire forms")
		}
		for _, f := range forms {
			if len(f) == 0 || slices.ContainsFunc(f, func(b byte) bool { return b != 0 }) {
				h.t.Errorf("a wire form was not cleared: %d bytes", len(f))
			}
		}
	case <-time.After(10 * time.Second):
		h.t.Fatal("the socket did not close")
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if n, mine := h.proxy.sockets.count(h.tokenID); n == 0 && mine == 0 {
			return
		} else if time.Now().After(deadline) {
			h.t.Fatalf("%d sockets, %d of the token, still held", n, mine)
		}
	}
}

// TestSocketCarries: the provider gets the secret, the handshake's headers
// and no placeholder or extension offer; the client gets the 101 as RFC 6455
// asks, and frames pass both ways with the secret scrubbed; the log names
// the socket and its close and carries no frame (docs/design/websocket.md
// §13 items 1, 8 and 9).
func TestSocketCarries(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.socketRoute("github-main", "/socket/**")
	h.setPlaceholder("github-main", "scro-main-placeholder")
	ended := h.serveSocket(nil)
	closed := h.watchSockets()
	c, r := h.openSocket("/socket/echo?q=private-query", "Authorization: token scro-main-placeholder\r\nUser-Agent: ua-private-value\r\n"+
		"Sec-WebSocket-Protocol: chat.v1, chat.v2\r\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\nContent-Type: application/json\r\n")
	if r.status != http.StatusSwitchingProtocols || !slices.Equal(r.header.Values("Connection"), []string{"Upgrade"}) || r.header.Get("Upgrade") != "websocket" ||
		r.header.Get("Sec-WebSocket-Accept") != wsframe.AcceptKey(wsKey) || r.header.Get("Sec-WebSocket-Protocol") != "chat.v1" ||
		len(r.header.Values("Sec-WebSocket-Extensions")) != 0 || r.header.Get("X-Auth-Echo") != Redacted {
		t.Fatalf("got %d %v", r.status, r.header)
	}
	hits := h.hits()
	if len(hits) != 1 {
		t.Fatalf("%d upstream requests", len(hits))
	}
	up := hits[0].header
	if up.Get("Authorization") != "token "+string(h.secretMain) || up.Get("Upgrade") != "websocket" || up.Get("Connection") != "Upgrade" ||
		up.Get("Sec-WebSocket-Key") != wsKey || up.Get("Sec-WebSocket-Version") != "13" || up.Get("Sec-WebSocket-Protocol") != "chat.v1, chat.v2" ||
		len(up.Values("Sec-WebSocket-Extensions")) != 0 || up.Get("User-Agent") != "ua-private-value" || hits[0].uri != "/socket/echo?q=private-query" {
		t.Fatalf("upstream got %q %v", hits[0].uri, up)
	}
	for name, vals := range up {
		if slices.ContainsFunc(vals, func(v string) bool { return strings.Contains(v, "scro-main-placeholder") }) {
			t.Errorf("the placeholder reached upstream in %s", name)
		}
	}

	c.send(t, wsframe.OpText, []byte("hello frame-private-value"))
	if m := c.next(t); m.Op != wsframe.OpText || string(m.Payload) != "hello frame-private-value" {
		t.Fatalf("echo %v %q", m.Op, m.Payload)
	}
	big := bytes.Repeat([]byte("0123456789abcdef"), 100<<10/16)
	c.send(t, wsframe.OpBinary, big)
	if m := c.next(t); m.Op != wsframe.OpBinary || !bytes.Equal(m.Payload, big) || len(m.Frames) != 4 {
		t.Fatalf("big echo %v, %d bytes in %d frames", m.Op, len(m.Payload), len(m.Frames))
	}
	c.send(t, wsframe.OpText, []byte("say-secret"))
	if m := c.next(t); string(m.Payload) != "auth: "+Redacted {
		t.Fatalf("got %q, want the secret scrubbed", m.Payload)
	}
	if m := c.next(t); m.Op != wsframe.OpPing || string(m.Payload) != Redacted {
		t.Fatalf("got %v %q, want a ping with the secret scrubbed", m.Op, m.Payload)
	}
	c.send(t, wsframe.OpClose, binary.BigEndian.AppendUint16(nil, 1000))
	if code, reason := c.closed(t); code != 1000 || reason != "" {
		t.Fatalf("close %d %q", code, reason)
	}
	h.waitClosed(closed)
	<-ended
	if u := h.proxy.upstreamFor("github-main", h.state.Credentials()[0].Stamp()); u == nil || u.LastStatus != http.StatusSwitchingProtocols {
		t.Errorf("health record %+v, want the 101", u)
	}
	logs := h.logs.String()
	for _, want := range []string{"decision=socket status=101", "decision=socket_close", "closed_by=upstream", "reason=upstream", "code=1000", "bytes_to_upstream=", "bytes_to_client="} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs lack %q:\n%s", want, logs)
		}
	}
	if strings.Contains(logs, "frame-private-value") || strings.Contains(logs, "chat.v1") {
		t.Error("a frame or a header value reached the log")
	}
}

// TestSocketHandshakeVariants: header names in any case, Connection with
// another token beside upgrade, and Upgrade in any case open a socket.
func TestSocketHandshakeVariants(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.socketRoute("github-main", "/socket/**")
	h.serveSocket(nil)
	closed := h.watchSockets()
	for name, head := range map[string]string{
		"Sec-Websocket-Key":     "GET /socket/a HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-Websocket-Version: 13\r\nSec-Websocket-Key: " + wsKey + "\r\n\r\n",
		"lowercase names":       "GET /socket/a HTTP/1.1\r\nhost: {host}\r\nupgrade: WebSocket\r\nconnection: upgrade\r\nsec-websocket-version: 13\r\nsec-websocket-key: " + wsKey + "\r\n\r\n",
		"keep-alive, Upgrade":   "GET /socket/a HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + wsKey + "\r\n\r\n",
		"Content-Type, no body": "GET /socket/a HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + wsKey + "\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n",
	} {
		conn, br := h.terminated(h.ghHost)
		if r := raw(t, conn, br, strings.ReplaceAll(head, "{host}", h.ghHost)); r.status != http.StatusSwitchingProtocols {
			t.Errorf("%s: got %d %q", name, r.status, r.body)
			continue
		}
		conn.Close()
		h.waitClosed(closed)
	}
}

// TestSocketAnswerNot101: a provider's answer other than a 101 reaches the
// client scrubbed, as any answer does, the health record counts it, and the
// connection keeps serving (§13 item 2).
func TestSocketAnswerNot101(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.socketRoute("github-main", "/socket/**")
	h.serveSocket(func(r *http.Request) string {
		body := "bad key " + r.Header.Get("Authorization")
		return "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nX-Auth-Echo: " + r.Header.Get("Authorization") + "\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
	})
	conn, br := h.terminated(h.ghHost)
	r := raw(t, conn, br, h.handshake("/socket/a", ""))
	if r.status != http.StatusUnauthorized || r.body != "bad key "+Redacted || r.header.Get("X-Auth-Echo") != Redacted {
		t.Fatalf("got %d %v %q", r.status, r.header, r.body)
	}
	if u := h.proxy.upstreamFor("github-main", h.state.Credentials()[0].Stamp()); u == nil || u.LastStatus != http.StatusUnauthorized || u.Last401At == nil {
		t.Errorf("health record %+v, want the 401", u)
	}
	if r := do(t, conn, br, http.MethodGet, "https://"+h.ghHost+"/user", nil, ""); r.status != http.StatusOK {
		t.Fatalf("next request on the connection: %d %q", r.status, r.body)
	}
	if n, _ := h.proxy.sockets.count(h.tokenID); n != 0 {
		t.Errorf("%d sockets held", n)
	}
}

// TestSocketBadAnswer: each 101 that is not one the proxy process carries is
// refused with 502 and both connections close (§13 item 3).
func TestSocketBadAnswer(t *testing.T) {
	t.Parallel()
	accept := "Sec-WebSocket-Accept: " + wsframe.AcceptKey(wsKey) + "\r\n"
	for name, c := range map[string]struct{ offer, answer string }{
		"wrong accept":           {answer: "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsframe.AcceptKey("x") + "\r\n"},
		"two accepts":            {answer: "Upgrade: websocket\r\nConnection: Upgrade\r\n" + accept + accept},
		"extension":              {answer: "Upgrade: websocket\r\nConnection: Upgrade\r\n" + accept + "Sec-WebSocket-Extensions: permessage-deflate\r\n"},
		"protocol not offered":   {offer: "Sec-WebSocket-Protocol: chat.v1\r\n", answer: "Upgrade: websocket\r\nConnection: Upgrade\r\n" + accept + "Sec-WebSocket-Protocol: chat.v2\r\n"},
		"protocol with no offer": {answer: "Upgrade: websocket\r\nConnection: Upgrade\r\n" + accept + "Sec-WebSocket-Protocol: chat.v1\r\n"},
		"no upgrade":             {answer: "Connection: Upgrade\r\n" + accept},
		"connection keep-alive":  {answer: "Upgrade: websocket\r\nConnection: keep-alive\r\n" + accept},
		"upgrade h2c":            {answer: "Upgrade: h2c\r\nConnection: Upgrade\r\n" + accept},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.socketRoute("github-main", "/socket/**")
			ended := h.serveSocket(func(*http.Request) string { return "HTTP/1.1 101 Switching Protocols\r\n" + c.answer + "\r\n" })
			conn, br := h.terminated(h.ghHost)
			r := raw(t, conn, br, h.handshake("/socket/a", c.offer))
			if r.status != http.StatusBadGateway || !strings.HasPrefix(r.body, `{"message":"scro: the provider's WebSocket answer was not one the proxy process carries: `) {
				t.Fatalf("got %d %q", r.status, r.body)
			}
			if _, err := br.ReadByte(); err == nil {
				t.Fatal("the client connection stays open")
			}
			select {
			case <-ended:
			case <-time.After(10 * time.Second):
				t.Fatal("the provider's connection stays open")
			}
		})
	}
}

// TestSocketHandshakeRefusals: each refusal of the handshake answers with its
// kind before the proxy process opens the secret or dials (§13 item 4).
func TestSocketHandshakeRefusals(t *testing.T) {
	t.Parallel()
	base := func(lines ...string) string {
		return "GET /socket/a HTTP/1.1\r\nHost: {host}\r\n" + strings.Join(lines, "\r\n") + "\r\n\r\n"
	}
	const up, conn, ver, key = "Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: " + wsKey
	full := func(path string, extra ...string) string {
		return strings.Replace(base(slices.Concat([]string{up, conn, ver, key}, extra)...), "/socket/a", path, 1)
	}
	type tc struct {
		kind  refusal
		req   string
		host  string
		setup func(h *harness)
		want  string
	}
	cases := map[string]tc{
		"no version":        {kind: refSocketMalformed, req: base(up, conn, key), want: "Sec-WebSocket-Version is not 13"},
		"version 8":         {kind: refSocketMalformed, req: base(up, conn, "Sec-WebSocket-Version: 8", key)},
		"short key":         {kind: refSocketMalformed, req: base(up, conn, ver, "Sec-WebSocket-Key: c2hvcnQ="), want: "Sec-WebSocket-Key"},
		"two keys":          {kind: refSocketMalformed, req: base(up, conn, ver, key, key)},
		"two upgrades":      {kind: refSocketMalformed, req: base(up, "Upgrade: h2c", conn, ver, key)},
		"upgrade h2c":       {kind: refSocketMalformed, req: base("Upgrade: h2c", conn, ver, key)},
		"empty upgrade":     {kind: refSocketMalformed, req: base("Upgrade:", conn, ver, key)},
		"no connection":     {kind: refSocketMalformed, req: base(up, ver, key)},
		"connection close":  {kind: refSocketMalformed, req: base(up, "Connection: close, Upgrade", ver, key), want: "Connection holds close"},
		"HTTP/1.0":          {kind: refSocketMalformed, req: strings.Replace(base(up, conn, ver, key), "HTTP/1.1", "HTTP/1.0", 1)},
		"POST":              {kind: refSocketMalformed, req: strings.Replace(base(up, conn, ver, key, "Content-Length: 0"), "GET", "POST", 1), want: "the method is not GET"},
		"a body":            {kind: refSocketMalformed, req: base(up, conn, ver, key, "Content-Length: 2") + "{}", want: "the request has a body"},
		"chunked body":      {kind: refSocketMalformed, req: base(up, conn, ver, key, "Transfer-Encoding: chunked") + "0\r\n\r\n"},
		"protocol no token": {kind: refSocketMalformed, req: full("/socket/a", "Sec-WebSocket-Protocol: a b"), want: "Sec-WebSocket-Protocol"},
		"bad escape":        {kind: refSocketMalformed, req: full("/socket/a?x=%zz")},
		"GET rule only":     {kind: refSocketRoute, req: full("/user"), want: "no rule allows a WebSocket on GET /user"},
		"deny rule":         {kind: refDenyRule, req: full("/repos/o/r/hooks/1"), setup: func(h *harness) { h.socketRoute("github-main", "/repos/**") }},
		"gated credential": {kind: refSocketGated, req: full("/gated/socket"), setup: func(h *harness) {
			h.editCredential("github-gated", func(c *store.Credential) {
				c.Allow = append(c.Allow, allowlist.Rule{Host: h.ghHost, Methods: []string{allowlist.MethodWebSocket}, Path: "/gated/**"})
			})
		}},
		"ask rule": {kind: refSocketAsk, req: full("/socket/asked"), setup: func(h *harness) {
			h.editCredential("github-main", func(c *store.Credential) {
				c.Ask = append(c.Ask, allowlist.Rule{Host: h.ghHost, Methods: []string{http.MethodGet}, Path: "/socket/asked"})
			})
		}},
		"placeholder in the query":         {kind: refSocketKeyPosition, req: full("/socket/a?key=scro-main-placeholder"), want: "send the key in the Authorization header"},
		"encoded placeholder in the query": {kind: refSocketKeyPosition, req: full("/socket/a?key=%73cro-x")},
		"placeholder in the subprotocol":   {kind: refSocketKeyPosition, req: full("/socket/a", "Sec-WebSocket-Protocol: chat, openai-insecure-api-key.scro-x")},
		"header injection": {kind: refSocketKeyPosition, req: full("/socket/a?api_key=scro-x"), want: "send the key in the X-Api-Key header", setup: func(h *harness) {
			h.editCredential("github-main", func(c *store.Credential) {
				c.Inject[0] = store.Injection{Host: h.ghHost, Scheme: store.SchemeHeader, Name: "X-Api-Key"}
			})
		}},
		"git route":  {kind: refSocketHost, req: full("/o/r.git/info/refs")},
		"agent host": {kind: refSocketHost, host: agentHostName + ":443", req: full("/v1/agent/socket")},
		"token limit": {kind: refSocketTokenLimit, req: full("/socket/a"), want: "this machine token already has 32 WebSockets open", setup: func(h *harness) {
			for range maxSocketsPerToken {
				h.proxy.sockets.open(h.tokenID)
			}
		}},
		"process limit": {kind: refSocketProcessLimit, req: full("/socket/a"), setup: func(h *harness) {
			for i := range maxSockets {
				h.proxy.sockets.open("other-" + strconv.Itoa(i))
			}
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.socketRoute("github-main", "/socket/**")
			h.serveSocket(nil)
			if c.setup != nil {
				c.setup(h)
			}
			target, hostHeader := h.ghHost, h.ghHost
			if c.host != "" {
				target, hostHeader = c.host, agentHostName
			}
			conn, br := h.terminated(target)
			r := raw(t, conn, br, strings.ReplaceAll(c.req, "{host}", hostHeader))
			spec := refusals[c.kind]
			want, _, _ := strings.Cut(spec.reason, "{")
			if r.status != spec.status || !strings.Contains(r.body, "scro: "+want) || c.want != "" && !strings.Contains(r.body, c.want) {
				t.Fatalf("got %d %q, want %d %q", r.status, r.body, spec.status, spec.reason)
			}
			h.state.mu.Lock()
			opens := h.state.opens
			h.state.mu.Unlock()
			if len(h.hits()) != 0 || opens != 0 {
				t.Fatalf("a refused handshake opened %d secrets and sent %d requests", opens, len(h.hits()))
			}
		})
	}
}

// TestSocketPlainGET: a plain GET on a socket route goes as any request: a
// GET rule serves it, and a WEBSOCKET rule alone does not.
func TestSocketPlainGET(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.socketRoute("github-main", "/socket/**")
	if r := h.get("/socket/plain", nil); r.status != refusals[refNotAllowed].status || !strings.Contains(r.body, "no allow rule matches") {
		t.Fatalf("GET with only a WEBSOCKET rule: %d %q", r.status, r.body)
	}
	h.editCredential("github-main", func(c *store.Credential) {
		c.Allow = append(c.Allow, allowlist.Rule{Host: h.ghHost, Methods: []string{http.MethodGet}, Path: "/socket/plain"})
	})
	if r := h.get("/socket/plain", nil); r.status != http.StatusOK || r.body != `{"ok":true}` {
		t.Fatalf("GET with a GET rule: %d %q", r.status, r.body)
	}
}

// TestSocketCloses: each end of the socket's authority closes it with its
// close frame, and every end frees its slot (§13 items 5 and 7).
func TestSocketCloses(t *testing.T) {
	t.Parallel()
	lock := func(by string) func(h *harness) {
		return func(h *harness) {
			h.state.mu.Lock()
			h.state.unlocked, h.state.lockedBy = false, by
			h.state.mu.Unlock()
			h.proxy.WindowClosed()
		}
	}
	for name, c := range map[string]struct {
		act    func(h *harness)
		code   uint16
		phrase string
		cause  socketCause
	}{
		"restart":     {act: lock("start"), code: 1008, phrase: "vault locked: scro restarted", cause: causeVaultRestarted},
		"window":      {act: lock("window"), code: 1008, phrase: "vault locked: its unlock window ended", cause: causeVaultWindowEnded},
		"person lock": {act: lock("passkey"), code: 1008, phrase: "vault locked: the person locked the vault", cause: causeVaultPersonLocked},
		"other lock":  {act: lock(""), code: 1008, phrase: "vault locked", cause: causeVaultLocked},
		"lock seen by the check": {act: func(h *harness) {
			h.state.mu.Lock()
			h.state.unlocked, h.state.lockedBy = false, "window"
			h.state.mu.Unlock()
		}, code: 1008, phrase: "vault locked: its unlock window ended", cause: causeVaultWindowEnded},
		"token expiry": {act: func(h *harness) { h.advance(2 * time.Hour) }, code: 1008, phrase: "machine token expired at 2026-10-23 13:00 UTC", cause: causeTokenExpired},
		"revoke": {act: func(h *harness) {
			h.state.mu.Lock()
			delete(h.state.tokens, h.tokenID)
			h.state.mu.Unlock()
		}, code: 1008, phrase: "machine token expired or revoked", cause: causeTokenInvalid},
		"release": {act: func(h *harness) {
			h.setToken(func(tok *store.Token) {
				tok.Credentials = slices.DeleteFunc(slices.Clone(tok.Credentials), func(id string) bool { return id == "github-main" })
			})
		}, code: 1008, phrase: "no allow rule matches", cause: causeNotAllowed},
		"replace": {act: func(h *harness) {
			h.editCredential("github-main", func(c *store.Credential) { c.Ciphertext = []byte("sealed again") })
		}, code: 1008, phrase: "changed", cause: causeChanged},
		"rule edit": {act: func(h *harness) {
			h.editCredential("github-main", func(c *store.Credential) { c.MAC = []byte("another record") })
		}, code: 1008, phrase: "changed", cause: causeChanged},
		"rule removed": {act: func(h *harness) {
			h.editCredential("github-main", func(c *store.Credential) {
				c.Allow = slices.DeleteFunc(c.Allow, func(r allowlist.Rule) bool { return slices.Contains(r.Methods, allowlist.MethodWebSocket) })
			})
		}, code: 1008, phrase: "no allow rule matches", cause: causeNotAllowed},
		"deny rule": {act: func(h *harness) {
			h.editCredential("github-main", func(c *store.Credential) {
				c.Deny = append(c.Deny, allowlist.Rule{Host: h.ghHost, Methods: []string{"*"}, Path: "/socket/**"})
			})
		}, code: 1008, phrase: "a deny rule matches", cause: causeDenyRule},
		"idle":     {act: func(h *harness) { h.advance(socketIdle + time.Minute) }, code: 1001, phrase: "no byte either way", cause: causeIdle},
		"shutdown": {act: shutdownPromptly, code: 1001, phrase: "the proxy process is restarting", cause: causeStopping},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.socketRoute("github-main", "/socket/**")
			ended := h.serveSocket(nil)
			closed := h.watchSockets()
			s, r := h.openSocket("/socket/a", "")
			if r.status != http.StatusSwitchingProtocols {
				t.Fatalf("got %d %q", r.status, r.body)
			}
			s.send(t, wsframe.OpText, []byte("ping"))
			s.next(t)
			c.act(h)
			code, reason := s.closed(t)
			if code != c.code || !strings.HasPrefix(reason, "scro: ") || !strings.Contains(reason, c.phrase) {
				t.Fatalf("close %d %q, want %d with %q", code, reason, c.code, c.phrase)
			}
			h.waitClosed(closed)
			select {
			case <-ended:
			case <-time.After(10 * time.Second):
				t.Fatal("the provider's connection stays open")
			}
			if logs := h.logs.String(); !strings.Contains(logs, "closed_by=proxy reason="+c.cause.String()+" code="+strconv.Itoa(int(c.code))) {
				t.Errorf("logs lack the close:\n%s", logs)
			}
		})
	}
}

// shutdownPromptly shuts the proxy process down and checks that an open
// socket does not hold it.
func shutdownPromptly(h *harness) {
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		done <- h.proxy.Shutdown(ctx)
	}()
	select {
	case err := <-done:
		if err != nil {
			h.t.Errorf("Shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		h.t.Error("Shutdown waits on an open socket")
	}
}

// TestSocketPeerEnds: either side's end closes the other, and a frame the
// proxy process does not carry closes the socket with 1002 (§13 item 7).
func TestSocketPeerEnds(t *testing.T) {
	t.Parallel()
	open := func(t *testing.T) (*harness, *wsClient, chan struct{}, chan [][]byte) {
		h := newHarness(t)
		h.socketRoute("github-main", "/socket/**")
		ended := h.serveSocket(nil)
		closed := h.watchSockets()
		s, r := h.openSocket("/socket/a", "")
		if r.status != http.StatusSwitchingProtocols {
			t.Fatalf("got %d %q", r.status, r.body)
		}
		return h, s, ended, closed
	}
	t.Run("client gone", func(t *testing.T) {
		h, s, ended, closed := open(t)
		s.Close()
		<-ended
		h.waitClosed(closed)
		if !strings.Contains(h.logs.String(), "closed_by=client reason=client") {
			t.Errorf("logs:\n%s", h.logs.String())
		}
	})
	t.Run("upstream gone", func(t *testing.T) {
		h, s, ended, closed := open(t)
		s.send(t, wsframe.OpText, []byte("drop"))
		if _, err := s.rd.Next(); !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("got %v, want the connection closed", err)
		}
		<-ended
		h.waitClosed(closed)
		if !strings.Contains(h.logs.String(), "closed_by=upstream reason=upstream code=0") {
			t.Errorf("logs:\n%s", h.logs.String())
		}
	})
	t.Run("provider close", func(t *testing.T) {
		h, s, ended, closed := open(t)
		s.send(t, wsframe.OpText, []byte("close"))
		if m := s.next(t); m.Op != wsframe.OpClose || binary.BigEndian.Uint16(m.Payload) != 4000 {
			t.Fatalf("got %v %q", m.Op, m.Payload)
		}
		s.send(t, wsframe.OpClose, binary.BigEndian.AppendUint16(nil, 4000))
		if _, err := s.br.ReadByte(); err == nil {
			t.Fatal("the connection carries bytes after the close frame")
		}
		<-ended
		h.waitClosed(closed)
	})
	t.Run("protocol error", func(t *testing.T) {
		h, s, ended, closed := open(t)
		s.send(t, wsframe.OpText, []byte("bad-frame"))
		if code, reason := s.closed(t); code != wsframe.CloseProtocolError || !strings.HasPrefix(reason, "scro: ") {
			t.Fatalf("close %d %q", code, reason)
		}
		<-ended
		h.waitClosed(closed)
	})
}

// TestSocketCloseReasons: each close frame the proxy process sends holds,
// with "scro: ", at most 123 bytes and the phrase the agent skill keys on.
func TestSocketCloseReasons(t *testing.T) {
	t.Parallel()
	phrases := map[socketCause][]string{
		causeVaultRestarted:    {"vault locked: scro restarted"},
		causeVaultWindowEnded:  {"vault locked: its unlock window ended"},
		causeVaultPersonLocked: {"vault locked: the person locked the vault"},
		causeVaultLocked:       {"vault locked"},
		causeTokenExpired:      {"machine token expired at "},
		causeTokenInvalid:      {"machine token expired or revoked"},
		causeBlocked:           {"the person blocked your requests until 2026-12-31 23:59 UTC"},
		causeNotAllowed:        {"no credential allows", "no allow rule matches"},
		causeDenyRule:          {"no credential allows", "a deny rule matches"},
		causeChanged:           {"changed"},
		causeStopping:          {"the proxy process is restarting"},
		causeIdle:              {"no byte either way"},
		causeProtocol:          {"frame"},
	}
	at := time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)
	for cause := causeProtocol; cause <= causeIdle; cause++ {
		if cause == causeVault {
			continue
		}
		c, ok := socketCloses[cause]
		text := c.text(socketEnd{at: at})
		if !ok || len(text) > 123 || !strings.HasPrefix(text, "scro: ") || !strings.Contains(text, "; ") {
			t.Errorf("%s: %d bytes %q", cause, len(text), text)
		}
		for _, p := range phrases[cause] {
			if !strings.Contains(text, p) {
				t.Errorf("%s: %q lacks %q", cause, text, p)
			}
		}
	}
	for cause, c := range ephemeralCloses {
		if text := c.text(socketEnd{}); len(text) > 123 || !strings.Contains(text, "exchange a new JWT") {
			t.Errorf("ephemeral %s: %d bytes %q", cause, len(text), text)
		}
	}
}

// TestSocketLimitsFree: every way a socket ends frees its slot, under -race.
func TestSocketLimitsFree(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.socketRoute("github-main", "/socket/**")
	h.serveSocket(nil)
	closed := h.watchSockets()
	var socks []*wsClient
	for range 3 {
		s, r := h.openSocket("/socket/a", "")
		if r.status != http.StatusSwitchingProtocols {
			t.Fatalf("got %d", r.status)
		}
		socks = append(socks, s)
	}
	if n, mine := h.proxy.sockets.count(h.tokenID); n != 3 || mine != 3 {
		t.Fatalf("count %d, %d", n, mine)
	}
	socks[0].Close()
	socks[1].send(t, wsframe.OpText, []byte("drop"))
	h.proxy.WindowClosed()
	for range 3 {
		select {
		case <-closed:
		case <-time.After(10 * time.Second):
			t.Fatal("a socket did not close")
		}
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if n, _ := h.proxy.sockets.count(h.tokenID); n == 0 {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("%d sockets held", n)
		}
	}
}

// TestSocketPumpMemory: a carried socket's scrub holds the same buffers for
// every message, so ten thousand 2-byte messages allocate a few hundred
// bytes each at most, not a 32 KiB buffer each; and a form in a message
// that follows another is still scrubbed.
func TestSocketPumpMemory(t *testing.T) {
	const msgs = 10000
	var src bytes.Buffer
	for range msgs {
		src.Write(wsframetest.EncodeMessage(wsframe.OpText, []byte("hi"), 0, false))
	}
	secret := []byte("sk-0123456789abcdefghijklmnopqrstuvwxyz")
	forms := longestFirst([][]byte{append([]byte("Bearer "), secret...), secret})
	red := newRedactor(forms...)
	defer red.Clear()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if _, err := socketPump(red, nil).Run(bytes.NewReader(src.Bytes()), wsframe.NewWriter(io.Discard)); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if per := (after.TotalAlloc - before.TotalAlloc) / msgs; per > 512 {
		t.Fatalf("%d bytes allocated per 2-byte message", per)
	}

	src.Reset()
	src.Write(wsframetest.EncodeMessage(wsframe.OpText, []byte("first"), 0, false))
	src.Write(wsframetest.EncodeMessage(wsframe.OpText, append([]byte("key "), secret...), 3, false))
	var out bytes.Buffer
	socketPump(red, nil).Run(bytes.NewReader(src.Bytes()), wsframe.NewWriter(&out))
	rd := wsframetest.NewReader(bufio.NewReader(&out), false)
	for _, want := range []string{"first", "key " + Redacted} {
		if m, err := rd.Next(); err != nil || string(m.Payload) != want {
			t.Fatalf("got %q, %v; want %q", m.Payload, err, want)
		}
	}
}

// TestSocketSecretSplitAcrossMessagesNotCaught: the scrub reads each message
// on its own, so a secret whose halves the provider sends in two messages
// reaches the client unscrubbed (docs/design/websocket.md §5). This pins
// the gap; a scrub across messages would hold back the end of each message.
func TestSocketSecretSplitAcrossMessagesNotCaught(t *testing.T) {
	t.Parallel()
	secret := []byte("sk-0123456789abcdefghijklmnopqrstuvwxyz")
	half := len(secret) / 2
	var src, out bytes.Buffer
	src.Write(wsframetest.EncodeMessage(wsframe.OpText, append([]byte("a "), secret[:half]...), 0, false))
	src.Write(wsframetest.EncodeMessage(wsframe.OpText, secret[half:], 0, false))
	red := newRedactor(secret)
	defer red.Clear()
	socketPump(red, nil).Run(bytes.NewReader(src.Bytes()), wsframe.NewWriter(&out))
	rd := wsframetest.NewReader(bufio.NewReader(&out), false)
	for _, want := range []string{"a " + string(secret[:half]), string(secret[half:])} {
		if m, err := rd.Next(); err != nil || string(m.Payload) != want {
			t.Fatalf("got %q, %v; want %q", m.Payload, err, want)
		}
	}
}

// fakeSocketTimers makes each carried socket's token expiry timer fire only
// when fire runs and the harness's clock has reached it, and returns fire
// and the times the timers were set for.
func (h *harness) fakeSocketTimers() (fire func(), set func() []time.Time) {
	type timer struct {
		at time.Time
		c  chan time.Time
	}
	var mu sync.Mutex
	var timers []timer
	h.proxy.socketTimer = func(at time.Time) (<-chan time.Time, func()) {
		c := make(chan time.Time, 1)
		mu.Lock()
		timers = append(timers, timer{at, c})
		mu.Unlock()
		return c, func() {}
	}
	fire = func() {
		mu.Lock()
		defer mu.Unlock()
		for _, tm := range timers {
			if !tm.at.After(h.clock()) {
				select {
				case tm.c <- h.clock():
				default:
				}
			}
		}
	}
	set = func() []time.Time {
		mu.Lock()
		defer mu.Unlock()
		var out []time.Time
		for _, tm := range timers {
			out = append(out, tm.at)
		}
		return out
	}
	return fire, set
}

// TestSocketExpiryTimer: the token's expiry closes a socket by its own timer,
// set for the token's expiry, with no tick of the checks.
func TestSocketExpiryTimer(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.socketRoute("github-main", "/socket/**")
	h.serveSocket(nil)
	closed := h.watchSockets()
	h.proxy.socketTick = time.Hour
	fire, set := h.fakeSocketTimers()
	s, r := h.openSocket("/socket/a", "")
	if r.status != http.StatusSwitchingProtocols {
		t.Fatalf("got %d %q", r.status, r.body)
	}
	s.send(t, wsframe.OpText, []byte("ping"))
	s.next(t)
	if at := set(); len(at) != 1 || !at[0].Equal(h.clock().Add(time.Hour)) {
		t.Fatalf("timers set for %v, want the token's expiry", at)
	}
	h.advance(2 * time.Hour)
	fire()
	if code, reason := s.closed(t); code != wsframe.ClosePolicyViolation || !strings.Contains(reason, "machine token expired at 2026-10-23 13:00 UTC") {
		t.Fatalf("close %d %q", code, reason)
	}
	h.waitClosed(closed)
}

// hookedConn is a dialed connection whose Close runs the hook set at that
// time, once, before it closes.
type hookedConn struct {
	net.Conn
	hook *atomic.Pointer[func()]
	once sync.Once
}

func (c *hookedConn) Close() error {
	c.once.Do(func() {
		if f := c.hook.Load(); f != nil {
			(*f)()
		}
	})
	return c.Conn.Close()
}

// withCloseHook dials every connection as a hookedConn on hook.
func withCloseHook(hook *atomic.Pointer[func()]) func(*Config) {
	return func(c *Config) {
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := d.DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &hookedConn{Conn: conn, hook: hook}, nil
		}
	}
}

// lockVault locks the harness's vault as the person did and tells the proxy
// process, as Vault.OnClose does.
func (h *harness) lockVault() {
	h.state.mu.Lock()
	h.state.unlocked, h.state.lockedBy = false, "passkey"
	h.state.mu.Unlock()
	h.proxy.WindowClosed()
}

// TestSocketOneCloseFrame: when the provider's close frame reaches the client
// while the proxy process ends the socket, the client gets that frame alone,
// and the log names the provider as the side that closed.
func TestSocketOneCloseFrame(t *testing.T) {
	t.Parallel()
	var hook atomic.Pointer[func()]
	h := newHarness(t, withCloseHook(&hook))
	h.socketRoute("github-main", "/socket/**")
	closed := h.watchSockets()
	sendClose, release := make(chan struct{}), make(chan struct{})
	h.mu.Lock()
	h.socket = func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, okHead(r))
		select {
		case <-sendClose:
		case <-time.After(10 * time.Second):
			return
		}
		conn.Write(wsframetest.Encode(wsframetest.Frame{Fin: true, Op: wsframe.OpClose, Payload: binary.BigEndian.AppendUint16(nil, 4000)}))
		io.Copy(io.Discard, conn)
	}
	h.mu.Unlock()
	s, r := h.openSocket("/socket/a", "")
	if r.status != http.StatusSwitchingProtocols {
		t.Fatalf("got %d %q", r.status, r.body)
	}
	// Closing the provider's connection waits until the client has the
	// provider's close frame.
	wait := func() {
		close(sendClose)
		select {
		case <-release:
		case <-time.After(10 * time.Second):
		}
	}
	hook.Store(&wait)
	h.lockVault()
	if m := s.next(t); m.Op != wsframe.OpClose || binary.BigEndian.Uint16(m.Payload) != 4000 {
		t.Fatalf("got %v %q, want the provider's close frame", m.Op, m.Payload)
	}
	close(release)
	if b, err := s.br.ReadByte(); err == nil {
		t.Fatalf("the client got a byte %#x after the provider's close frame", b)
	}
	h.waitClosed(closed)
	if logs := h.logs.String(); !strings.Contains(logs, "closed_by=upstream reason=upstream code=4000") || strings.Contains(logs, "closed_by=proxy") {
		t.Errorf("logs:\n%s", logs)
	}
}

// TestSocketCloseFrameDeadline: a provider connection whose close takes
// longer than the close frame's deadline leaves that frame on time.
func TestSocketCloseFrameDeadline(t *testing.T) {
	t.Parallel()
	var hook atomic.Pointer[func()]
	h := newHarness(t, withCloseHook(&hook))
	h.socketRoute("github-main", "/socket/**")
	h.serveSocket(nil)
	closed := h.watchSockets()
	h.proxy.socketCloseWrite = 50 * time.Millisecond
	s, r := h.openSocket("/socket/a", "")
	if r.status != http.StatusSwitchingProtocols {
		t.Fatalf("got %d %q", r.status, r.body)
	}
	slow := func() { time.Sleep(300 * time.Millisecond) }
	hook.Store(&slow)
	h.lockVault()
	if code, reason := s.closed(t); code != wsframe.ClosePolicyViolation || !strings.Contains(reason, "the person locked the vault") {
		t.Fatalf("close %d %q", code, reason)
	}
	h.waitClosed(closed)
}

// TestSocketRoundTripRecheck: when the socket's authority ends while the
// provider answers the handshake, the client gets the refusal the checks
// give, not a 101, and the provider's connection closes.
func TestSocketRoundTripRecheck(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		act  func(h *harness)
		kind refusal
		want string
	}{
		"vault lock":             {act: (*harness).lockVault, kind: refVaultPersonLocked},
		"lock seen by the check": {act: func(h *harness) { h.state.setUnlocked(false) }, kind: refVaultLocked},
		"token expiry":           {act: func(h *harness) { h.advance(2 * time.Hour) }, kind: refTokenExpired, want: "machine token expired at 2026-10-23 13:00 UTC"},
		"rule edit": {act: func(h *harness) {
			h.editCredential("github-main", func(c *store.Credential) { c.MAC = []byte("another record") })
		}, kind: refSocketChanged},
		"deny rule": {act: func(h *harness) {
			h.editCredential("github-main", func(c *store.Credential) {
				c.Deny = append(c.Deny, allowlist.Rule{Host: h.ghHost, Methods: []string{"POST"}, Path: "/socket/**"})
			})
		}, kind: refDenyRule},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.socketRoute("github-main", "/socket/**")
			ended := h.serveSocket(func(r *http.Request) string {
				c.act(h)
				return okHead(r)
			})
			_, r := h.openSocket("/socket/a", "")
			spec := refusals[c.kind]
			want, _, _ := strings.Cut(spec.reason, "{")
			if r.status != spec.status || !strings.Contains(r.body, "scro: "+want) || !strings.Contains(r.body, c.want) {
				t.Fatalf("got %d %q, want %d %q", r.status, r.body, spec.status, spec.reason)
			}
			select {
			case <-ended:
			case <-time.After(10 * time.Second):
				t.Fatal("the provider's connection stays open")
			}
			if n, _ := h.proxy.sockets.count(h.tokenID); n != 0 {
				t.Errorf("%d sockets held", n)
			}
		})
	}
}

// TestSocketPlaceholderWord: the handshake is refused for the placeholder of
// a credential the token holds in the query or a subprotocol, standing as a
// word, and not for a word that holds the marker, nor for the placeholder
// of a credential the token does not hold.
func TestSocketPlaceholderWord(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.socketRoute("github-main", "/socket/**")
	h.setPlaceholder("github-alt", "sk-held-placeholder")
	h.serveSocket(nil)
	closed := h.watchSockets()
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{ID: "not-held", Placeholder: "sk-not-held-placeholder",
		Allow: []allowlist.Rule{{Host: h.ghHost, Methods: []string{"*"}, Path: "/elsewhere"}}, Inject: []store.Injection{{Host: h.ghHost, Scheme: store.SchemeBearer}}})
	h.state.mu.Unlock()
	for name, c := range map[string]struct {
		path, head string
		refused    bool
	}{
		"scroll":                       {path: "/socket/a?q=scroll"},
		"scrolls in a subprotocol":     {path: "/socket/a", head: "Sec-WebSocket-Protocol: scrolls\r\n"},
		"descro":                       {path: "/socket/a?q=descro"},
		"placeholder not held":         {path: "/socket/a?key=sk-not-held-placeholder"},
		"default placeholder":          {path: "/socket/a?q=scro", refused: true},
		"held placeholder":             {path: "/socket/a?key=sk-held-placeholder", refused: true},
		"held placeholder, encoded":    {path: "/socket/a?key=sk-held-%70laceholder", refused: true},
		"held placeholder, protocol":   {path: "/socket/a", head: "Sec-WebSocket-Protocol: chat, x.sk-held-placeholder\r\n", refused: true},
		"held placeholder, in a value": {path: "/socket/a?auth=Bearer%20sk-held-placeholder", refused: true},
	} {
		s, r := h.openSocket(c.path, c.head)
		switch {
		case c.refused && (r.status != refusals[refSocketKeyPosition].status || !strings.Contains(r.body, "send the key in the Authorization header")):
			t.Errorf("%s: got %d %q, want the key position refusal", name, r.status, r.body)
		case !c.refused && r.status != http.StatusSwitchingProtocols:
			t.Errorf("%s: got %d %q, want a 101", name, r.status, r.body)
		case !c.refused:
			s.Close()
			h.waitClosed(closed)
		}
	}
}

// TestSocketGatedHosts: an upgrade to a host of a preset with a gate, or one
// the proxy process serves itself, is refused as a host that carries no
// WebSocket, whatever the credential's gate and rules, before any dial or
// secret: GitHub, AWS, GCP and its pass route, Azure, Cloudflare with and without a
// gate, Railway, Fly, Hetzner, Slack and Polar.
func TestSocketGatedHosts(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		host, path, gate string
		scheme           store.Scheme
	}{
		"github":              {host: "api.github.com", path: "/socket", scheme: store.SchemeToken},
		"github, gated":       {host: "api.github.com", path: "/socket", gate: "github", scheme: store.SchemeToken},
		"github uploads":      {host: "uploads.github.com", path: "/socket", scheme: store.SchemeToken},
		"aws":                 {host: "sts.us-east-1.amazonaws.com", path: "/", gate: "aws", scheme: store.SchemeSigV4},
		"gcp pass route":      {host: "storage.googleapis.com", path: "/upload/storage/v1/b/b1/o?uploadType=resumable&upload_id=u1", gate: "gcp", scheme: store.SchemeGoogleOAuth},
		"azure":               {host: "management.azure.com", path: "/subscriptions", gate: "azure", scheme: store.SchemeAzureOAuth},
		"cloudflare, gated":   {host: "api.cloudflare.com", path: "/client/v4/accounts/a/ai/run", gate: "cloudflare", scheme: store.SchemeBearer},
		"cloudflare, no gate": {host: "api.cloudflare.com", path: "/client/v4/accounts/a/ai/run", scheme: store.SchemeBearer},
		"railway":             {host: "backboard.railway.com", path: "/graphql/v2", gate: "railway", scheme: store.SchemeBearer},
		"fly":                 {host: "api.fly.io", path: "/v1/apps/a/machines", gate: "fly", scheme: store.SchemeBearer},
		"hetzner":             {host: "api.hetzner.cloud", path: "/v1/servers", gate: "hetzner", scheme: store.SchemeBearer},
		"slack":               {host: "slack.com", path: "/api/rtm.connect", gate: "slack", scheme: store.SchemeBearer},
		"polar":               {host: "api.polar.sh", path: "/v1/orders", gate: "polar", scheme: store.SchemeBearer},
	} {
		t.Run(name, func(t *testing.T) {
			var dials atomic.Int32
			h := newHarness(t, func(cfg *Config) {
				cfg.Resolver = fakeResolver{c.host: netip.MustParseAddr("127.0.0.1")}
				cfg.Dial = func(context.Context, string, string) (net.Conn, error) {
					dials.Add(1)
					return nil, errors.New("no dial in this test")
				}
			})
			h.state.mu.Lock()
			h.state.creds = append(h.state.creds, store.Credential{ID: "socket", Gate: c.gate,
				Allow:  []allowlist.Rule{{Host: c.host, Methods: []string{allowlist.MethodWebSocket}, Path: "/**"}},
				Inject: []store.Injection{{Host: c.host, Scheme: c.scheme}}})
			h.state.secrets["socket"] = []byte("socket-secret")
			h.state.mu.Unlock()
			h.setToken(func(tok *store.Token) { tok.Credentials = append(tok.Credentials, "socket") })
			conn, br := h.terminated(c.host + ":443")
			r := raw(t, conn, br, "GET "+c.path+" HTTP/1.1\r\nHost: "+c.host+"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: "+wsKey+"\r\n\r\n")
			want := refusals[refSocketHost].status
			if c.gate == "slack" {
				want = http.StatusOK
			}
			if spec := refusals[refSocketHost]; r.status != want || !strings.Contains(r.body, "scro: "+spec.reason) {
				t.Fatalf("got %d %q, want the socket host refusal", r.status, r.body)
			}
			h.state.mu.Lock()
			opens := h.state.opens
			h.state.mu.Unlock()
			if dials.Load() != 0 || opens != 0 {
				t.Fatalf("%d dials, %d secrets opened", dials.Load(), opens)
			}
		})
	}
}

func TestSocketCarriesKeyScheme(t *testing.T) {
	t.Parallel()
	if !socketInjection(store.Injection{Scheme: store.SchemeKey}) {
		t.Fatal("socketInjection(key) = false, want true")
	}
	h := newHarness(t)
	h.socketRoute("github-main", "/socket/**")
	h.editCredential("github-main", func(c *store.Credential) {
		c.Inject[0] = store.Injection{Host: h.ghHost, Scheme: store.SchemeKey}
	})
	h.setPlaceholder("github-main", "scro-key-placeholder")
	ended := h.serveSocket(nil)
	closed := h.watchSockets()
	c, r := h.openSocket("/socket/fal", "Authorization: Key scro-key-placeholder\r\n")
	if r.status != http.StatusSwitchingProtocols {
		t.Fatalf("got %d %q, want 101", r.status, r.body)
	}
	hits := h.hits()
	if len(hits) != 1 || hits[0].header.Get("Authorization") != "Key "+string(h.secretMain) {
		t.Fatalf("upstream auth = %q, want Key %s", hits[0].header.Get("Authorization"), h.secretMain)
	}
	c.send(t, wsframe.OpText, []byte("say-secret"))
	if m := c.next(t); m.Op != wsframe.OpText || string(m.Payload) != "auth: "+Redacted {
		t.Fatalf("scrubbed echo = %v %q, want auth: %s", m.Op, m.Payload, Redacted)
	}
	c.send(t, wsframe.OpClose, nil)
	<-ended
	h.waitClosed(closed)
}

// TestSocketMultiEncodingDataAndControlFrames verifies that percent-encoded
// and 3-alignment base64 secrets are scrubbed in both fragmented data frames
// and control frames.
func TestSocketMultiEncodingDataAndControlFrames(t *testing.T) {
	t.Parallel()
	secret := []byte("sk-ws-ab/cd+ef 12345")
	red := newRedactor(secret)
	defer red.Clear()

	qUpper := "sk-ws-ab%2Fcd%2Bef%2012345"
	qLower := "sk-ws-ab%2fcd%2bef%2012345"
	b64Off1 := base64.StdEncoding.EncodeToString(append([]byte{0x5A}, secret...))
	b64Off2 := base64.StdEncoding.EncodeToString(append([]byte{0x5A, 0x5B}, secret...))
	core1 := base64.RawStdEncoding.EncodeToString(append([]byte{0x5A}, secret...))
	core1 = core1[2 : len(core1)-1]
	if (1+len(secret))%3 == 0 {
		core1 = base64.RawStdEncoding.EncodeToString(append([]byte{0x5A}, secret...))[2:]
	}

	var src, out bytes.Buffer
	// Fragmented data message carrying offset-1 base64 split mid-token.
	mid := len(b64Off1) / 2
	src.Write(wsframetest.Encode(wsframetest.Frame{Fin: false, Op: wsframe.OpText, Payload: []byte("a=" + b64Off1[:mid])}))
	src.Write(wsframetest.Encode(wsframetest.Frame{Fin: true, Op: wsframe.OpContinuation, Payload: []byte(b64Off1[mid:])}))
	// Control frame (Ping) carrying lowercase percent-encoded secret.
	src.Write(wsframetest.Encode(wsframetest.Frame{Fin: true, Op: wsframe.OpPing, Payload: []byte("p=" + qLower)}))
	// Data frame carrying uppercase percent-encoded and offset-2 base64 secrets.
	src.Write(wsframetest.EncodeMessage(wsframe.OpText, []byte(qUpper+" "+b64Off2), 0, false))

	if _, err := socketPump(red, nil).Run(bytes.NewReader(src.Bytes()), wsframe.NewWriter(&out)); !errors.Is(err, io.EOF) {
		t.Fatalf("pump error = %v, want EOF", err)
	}
	rd := wsframetest.NewReader(bufio.NewReader(&out), false)
	m1, err := rd.Next()
	if err != nil || !strings.Contains(string(m1.Payload), Redacted) || strings.Contains(string(m1.Payload), core1) {
		t.Fatalf("msg1 = %q (err=%v)", m1.Payload, err)
	}
	m2, err := rd.Next()
	if err != nil || m2.Op != wsframe.OpPing || string(m2.Payload) != "p="+Redacted {
		t.Fatalf("ping = %v %q (err=%v)", m2.Op, m2.Payload, err)
	}
	m3, err := rd.Next()
	if err != nil || strings.Contains(string(m3.Payload), qUpper) || strings.Count(string(m3.Payload), Redacted) != 2 {
		t.Fatalf("msg3 = %q (err=%v)", m3.Payload, err)
	}
}
