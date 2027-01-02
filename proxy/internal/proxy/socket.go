package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/passroute"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/redact"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/wsframe"
)

// The limits of carried sockets (docs/design/websocket.md §6).
const (
	maxSocketsPerToken = 32
	maxSockets         = 256
	// socketIdle ends a socket that carried no byte either way for so long.
	socketIdle = 10 * time.Minute
	// socketRecheck is how often a socket runs the handshake's checks again.
	socketRecheck = 30 * time.Second
	// socketCloseWrite bounds the proxy process's close frame to the client,
	// and the wait for the provider to end its connection after its own.
	socketCloseWrite = 2 * time.Second
)

// gatedHosts maps the host:port of each host a preset with a gate names to
// that gate: hosts that carry no socket, whatever the credential.
var gatedHosts = presets.GatedHosts()

// isUpgrade reports whether req asks to switch protocols: it carries an
// Upgrade header, whatever its value.
func isUpgrade(req *http.Request) bool {
	return len(req.Header.Values("Upgrade")) > 0
}

// socketState is where a carried socket is in its life.
type socketState int

const (
	// socketOpening: the socket holds its slot and its handshake runs.
	socketOpening socketState = iota
	// socketCarrying: the 101 went to the client and frames flow.
	socketCarrying
	// socketEnding: a cause ended the socket, and its goroutine closes it.
	socketEnding
	// socketClosed: both connections are closed and the slot is free.
	socketClosed
)

// socketMoves are the moves of a carried socket's state machine. A socket
// that carried frames reaches socketClosed only through socketEnding, which
// records its cause.
var socketMoves = map[socketState][]socketState{
	socketOpening:  {socketCarrying, socketEnding, socketClosed},
	socketCarrying: {socketEnding},
	socketEnding:   {socketClosed},
}

// socketCause is why a carried socket ends: one side, or a check of the
// proxy process. Each cause the proxy process acts on has its close frame in
// socketCloses.
type socketCause int

const (
	causeNone socketCause = iota
	causeClient
	causeUpstream
	causeProtocol
	// causeVault: Vault.OnClose. The socket reads the lock's kind afterwards.
	causeVault
	causeVaultRestarted
	causeVaultWindowEnded
	causeVaultPersonLocked
	causeVaultLocked
	causeTokenExpired
	causeTokenInvalid
	causeBlocked
	causeNotAllowed
	causeDenyRule
	causeChanged
	causeStopping
	causeIdle
)

var socketCauseNames = map[socketCause]string{
	causeNone: "none", causeClient: "client", causeUpstream: "upstream", causeProtocol: "protocol_error",
	causeVault: "vault_locked", causeVaultRestarted: "vault_restarted", causeVaultWindowEnded: "vault_window_ended",
	causeVaultPersonLocked: "vault_person_locked", causeVaultLocked: "vault_locked",
	causeTokenExpired: "token_expired", causeTokenInvalid: "token_invalid", causeBlocked: "blocked",
	causeNotAllowed: "not_allowed", causeDenyRule: "deny_rule", causeChanged: "credential_changed",
	causeStopping: "restarting", causeIdle: "idle",
}

func (c socketCause) String() string { return socketCauseNames[c] }

// carriedSocket is one socket in the registry.
type carriedSocket struct {
	tokenID string
	// state and cause are guarded by the registry's mutex.
	state socketState
	cause socketCause
	// ending closes on the move to socketEnding.
	ending chan struct{}
}

// socketRegistry holds every carried socket of a proxy process and counts
// them against the limits. Under its mutex nothing calls the vault, the
// store or admin, so Vault.OnClose may take it.
type socketRegistry struct {
	mu      sync.Mutex
	sockets map[*carriedSocket]struct{}
	byToken map[string]int
}

// open takes a slot for a socket of tokenID, or returns the over-a-limit
// refusal.
func (r *socketRegistry) open(tokenID string) (*carriedSocket, refusal, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sockets == nil {
		r.sockets, r.byToken = map[*carriedSocket]struct{}{}, map[string]int{}
	}
	switch {
	case r.byToken[tokenID] >= maxSocketsPerToken:
		return nil, refSocketTokenLimit, false
	case len(r.sockets) >= maxSockets:
		return nil, refSocketProcessLimit, false
	}
	c := &carriedSocket{tokenID: tokenID, ending: make(chan struct{})}
	r.sockets[c] = struct{}{}
	r.byToken[tokenID]++
	return c, 0, true
}

// move moves c to next with cause when socketMoves allows it, and reports
// whether it did. The move to socketEnding records the cause, so the first
// cause wins; the move to socketClosed frees the slot.
func (r *socketRegistry) move(c *carriedSocket, next socketState, cause socketCause) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.moveLocked(c, next, cause)
}

func (r *socketRegistry) moveLocked(c *carriedSocket, next socketState, cause socketCause) bool {
	if !slices.Contains(socketMoves[c.state], next) {
		return false
	}
	c.state = next
	switch next {
	case socketEnding:
		c.cause = cause
		close(c.ending)
	case socketClosed:
		delete(r.sockets, c)
		if r.byToken[c.tokenID]--; r.byToken[c.tokenID] <= 0 {
			delete(r.byToken, c.tokenID)
		}
	}
	return true
}

// endAll ends every socket that is opening or carrying, with cause.
func (r *socketRegistry) endAll(cause socketCause) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for c := range r.sockets {
		r.moveLocked(c, socketEnding, cause)
	}
}

// count returns the sockets held and those of tokenID.
func (r *socketRegistry) count(tokenID string) (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sockets), r.byToken[tokenID]
}

// WindowClosed ends every carried socket, each call the gate holds and each
// request that waits for its credential or streams its body, for
// Vault.OnClose: the window that gave each its authority closed. It runs under the vault's mutex, so it only marks each
// socket; the socket's own goroutine closes it and reads the lock's kind from
// LockedBy (docs/design/websocket.md §6).
func (p *Proxy) WindowClosed() {
	close(p.window.Swap(newWindow()).closed)
	p.sockets.endAll(causeVault)
	if p.redactorCache != nil {
		p.redactorCache.clear()
	}
}

// socketEnd is how a carried socket ended: which side ended it, why, the
// close code carried or sent, and the token's expiry for causeTokenExpired.
type socketEnd struct {
	by    string
	cause socketCause
	code  uint16
	at    time.Time
	// frame: the provider's close frame went to the client.
	frame bool
}

func proxyEnd(cause socketCause) socketEnd { return socketEnd{by: "proxy", cause: cause} }

// serveUpgrade serves an upgrade on a terminated connection: the handshake
// of docs/design/websocket.md §4, then the carried socket. Every refusal
// comes before the dial.
func (p *Proxy) serveUpgrade(ctx context.Context, bw *bufio.Writer, req *http.Request, s *session, tok store.Token, l requestLog) bool {
	offered, what := handshakeFault(req)
	if what != "" {
		return p.rejectWith(bw, req, s, refSocketMalformed, refSocketMalformed.messageWith(req, "{what}", what), "", &l)
	}
	u, err := exactURL("https", s.urlHost, req.RequestURI)
	if err != nil {
		return p.reject(bw, req, s, refTargetNotExact, "", &l)
	}
	// The hosts whose credentials carry a gate or that the proxy process
	// serves itself, git, and the pass routes carry no socket.
	if s.route != routeCredentialed || s.aws != nil || s.gcp != nil || s.workspace || s.googleToken || s.azure != nil || s.azureToken || s.cloudflare || s.r2 != nil || s.railway || s.fly || s.hetzner || s.slack || s.ssbroker || s.polar || s.mcp ||
		gatedHosts[s.host] != "" || gitRoute(pathOnly(req.RequestURI)) {
		return p.reject(bw, req, s, refSocketHost, "", &l)
	}
	if _, ok := passroute.Lookup(req.Method, u); ok {
		return p.reject(bw, req, s, refSocketHost, "a pass route", &l)
	}
	cred, kind, detail, ok := p.socketMatch(tok, req, s.host)
	if !ok {
		msg := ""
		switch kind {
		case refSocketRoute:
			msg = p.releasedMatchMessage(tok, req, s.host, false)
		case refDenyRule:
			msg = p.denyNoteFor(tok, req, s.host, false)
		}
		if msg != "" {
			return p.rejectWith(bw, req, s, kind, msg, detail, &l)
		}
		return p.reject(bw, req, s, kind, detail, &l)
	}
	l.credential = cred.ID
	inj, err := InjectionFor(cred, s.host)
	if err != nil || !socketInjection(inj) {
		return p.reject(bw, req, s, refNoInjection, cred.ID, &l)
	}
	if p.keyOutsideHeaders(tok, req) {
		return p.rejectWith(bw, req, s, refSocketKeyPosition, refSocketKeyPosition.messageWith(req, "{header}", injectedHeader(inj)), "", &l)
	}
	sock, kind, ok := p.sockets.open(tok.ID)
	if !ok {
		return p.reject(bw, req, s, kind, "", &l)
	}
	defer p.sockets.move(sock, socketClosed, causeNone)
	if !p.cfg.Vault.Unlocked() {
		return p.reject(bw, req, s, p.lockedRefusal(), "", &l)
	}
	fwd, err := forwarded(req.Header, extraHeaders("", false, false, s.npm))
	if err != nil {
		return p.reject(bw, req, s, headerRefusal(err), "", &l)
	}
	if p.isStopping() {
		return p.reject(bw, req, s, refRestarting, "", &l)
	}
	key := req.Header.Get("Sec-WebSocket-Key")
	// The socket's authority may end while the proxy process connects or
	// during the round trip: the checks run again, as each tick runs them,
	// before the handshake goes out and before the 101.
	check := func() *fault {
		end, _ := p.recheck(s, req, cred)
		if end.by == "" {
			return nil
		}
		kind, msg := p.endRefusal(req, end)
		return &fault{kind, msg, end.cause.String()}
	}
	outCtx, ended, cancel := checkAtSend(s.watch.start(ctx), check)
	defer cancel()
	resp, forms, red, releaseRed, err := p.dialSocket(outCtx, req, u, s, cred, inj, fwd, offered)
	defer clearAll(forms)
	if releaseRed != nil {
		defer releaseRed()
	}
	if f := ended.Load(); f != nil {
		return p.rejectFault(bw, req, s, *f, &l)
	}
	if errors.Is(err, errClientGone) {
		p.logRequest(l, "abandoned", 0, errClientGone.Error())
		return false
	}
	if f, ok := errors.AsType[socketDialError](err); ok {
		if f.kind == refBodyBudget {
			return p.rejectWith(bw, req, s, f.kind, redactorBudgetMessage, f.detail, &l)
		}
		return p.reject(bw, req, s, f.kind, f.detail, &l)
	}
	if err != nil {
		return p.reject(bw, req, s, refUpstreamFailed, "", &l)
	}
	p.RecordUpstream(cred.ID, cred.Stamp(), resp.StatusCode)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer resp.Body.Close()
		if undecodedEncoding(req, resp) {
			return p.reject(bw, req, s, refUpstreamEncoding, "", &l)
		}
		p.logRequest(l, "allow", resp.StatusCode, "")
		return writeUpstream(bw, req, resp, red) == nil && !p.isStopping()
	}
	// The standard library hands over the switched connection only as the
	// body's io.ReadWriteCloser.
	up, switched := resp.Body.(io.ReadWriteCloser)
	protocol, what := answerFault(resp, key, offered)
	if what == "" && !switched {
		what = "the 101 switched no connection"
	}
	if what != "" {
		resp.Body.Close()
		return p.rejectWith(bw, req, s, refSocketBadAnswer, refSocketBadAnswer.messageWith(req, "{what}", what), "", &l)
	}
	// The client's next bytes are frames, which the carry reads.
	s.watch.stop()
	if p.isStopping() {
		up.Close()
		return p.reject(bw, req, s, refRestarting, "", &l)
	}
	f := check()
	if f == nil && !p.sockets.move(sock, socketCarrying, causeNone) {
		kind := p.lockedRefusal()
		f = &fault{kind: kind, msg: kind.message(req), detail: causeVault.String()}
	}
	if f != nil {
		up.Close()
		return p.rejectFault(bw, req, s, *f, &l)
	}
	head := scrubHeader(resp.Header, red)
	for _, name := range []string{"Sec-Websocket-Accept", "Sec-Websocket-Protocol", "Sec-Websocket-Extensions"} {
		head.Del(name)
	}
	bw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsframe.AcceptKey(key) + "\r\n")
	if protocol != "" {
		bw.WriteString("Sec-WebSocket-Protocol: " + protocol + "\r\n")
	}
	head.Write(bw)
	bw.WriteString("\r\n")
	if bw.Flush() != nil {
		up.Close()
		p.sockets.move(sock, socketEnding, causeClient)
		p.logRequest(l, "abandoned", 0, errClientGone.Error())
		return false
	}
	p.cfg.Counters.CarriedSocket(presets.CounterName(cred))
	p.logRequest(l, "socket", http.StatusSwitchingProtocols, "")
	p.carry(sock, s, req, tok, cred, up, forms, red, releaseRed, l)
	return false
}

// socketDialError is a refusal of dialSocket, with a detail for the log.
type socketDialError struct {
	kind   refusal
	detail string
}

func (e socketDialError) Error() string { return e.detail }

// dialSocket sends the handshake upstream with the forwarded headers fwd,
// the handshake's own and the secret (§4 steps 6 and 7). It clears the
// opened secret when the round trip returns and returns the wire forms,
// which the caller clears when the socket closes. Its error is a
// socketDialError, or errClientGone for a client that left during the
// round trip, which gets no answer.
func (p *Proxy) dialSocket(ctx context.Context, req *http.Request, u *url.URL, s *session, cred store.Credential, inj store.Injection, fwd map[string]string, offered []string) (*http.Response, [][]byte, *redact.Redactor, func(), error) {
	secret, err := p.cfg.Vault.OpenSecret(cred)
	defer clear(secret)
	if errors.Is(err, ErrVaultLocked) {
		return nil, nil, nil, nil, socketDialError{kind: p.lockedRefusal()}
	}
	if err != nil {
		return nil, nil, nil, nil, socketDialError{kind: refCredentialUnavailable}
	}
	out, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+s.urlHost+req.RequestURI, nil)
	if err != nil || out.URL.RequestURI() != u.RequestURI() {
		return nil, nil, nil, nil, socketDialError{kind: refTargetNotExact}
	}
	out.Header = headerFrom(fwd)
	out.Header.Set("Upgrade", "websocket")
	out.Header.Set("Connection", "Upgrade")
	out.Header.Set("Sec-WebSocket-Key", req.Header.Get("Sec-WebSocket-Key"))
	out.Header.Set("Sec-WebSocket-Version", "13")
	if len(offered) > 0 {
		out.Header.Set("Sec-WebSocket-Protocol", strings.Join(offered, ", "))
	}
	forms, spec, err := attach(out, cred, inj, secret, p.cfg.Now())
	if err != nil {
		return nil, nil, nil, nil, socketDialError{kind: refInjectionFailed, detail: err.Error()}
	}
	var windowEnd <-chan struct{}
	if s.window != nil {
		windowEnd = s.window.closed
	}
	var (
		red          *redact.Redactor
		releaseRed   func()
		cached       bool
		cacheKey     redactorCacheKey
		cacheGen     uint64
		cacheCredGen uint64
	)
	cacheable := isCacheableRedactorScheme(inj.Scheme)
	if cacheable {
		cacheGen, cacheCredGen = p.redactorCache.generation(cred.ID)
		cacheKey = redactorKeyFor(cred, inj)
		red, releaseRed, cached = p.redactorCache.get(p.redactors, cacheKey, cacheGen, cacheCredGen)
	}
	if !cached {
		red, releaseRed, err = p.compileRedactor(ctx, spec, windowEnd)
		if err != nil {
			if clientGone(ctx) {
				return nil, forms, nil, nil, errClientGone
			}
			if p.isStopping() {
				return nil, forms, nil, nil, socketDialError{kind: refRestarting}
			}
			if s.window != nil && s.window.isClosed() {
				return nil, forms, nil, nil, socketDialError{kind: p.lockedRefusal()}
			}
			return nil, forms, nil, nil, socketDialError{kind: refBodyBudget, detail: err.Error()}
		}
		if cacheable {
			if s.window != nil && s.window.isClosed() {
				releaseRed()
				return nil, forms, nil, nil, socketDialError{kind: p.lockedRefusal()}
			}
			red, releaseRed = p.redactorCache.store(p.redactors, cacheKey, cacheGen, cacheCredGen, red, releaseRed)
		}
	}
	resp, err := p.wsUpstream.Do(out)
	clear(secret)
	if clientGone(ctx) {
		if err == nil {
			resp.Body.Close()
		}
		return nil, forms, red, releaseRed, errClientGone
	}
	if err != nil {
		return nil, forms, red, releaseRed, socketDialError{kind: refUpstreamFailed, detail: upstreamError(err, red)}
	}
	return resp, forms, red, releaseRed, nil
}

// socketMatch runs the handshake's match for req, an upgrade on host (§4
// steps 2 and 3): one credential with no gate and no matching ask rule, or
// the refusal and a detail for the log.
func (p *Proxy) socketMatch(tok store.Token, req *http.Request, host string) (store.Credential, refusal, string, bool) {
	candidates, kind, detail := p.match(tok, req, host, false, pickNone)
	if candidates == nil {
		if kind == refNotAllowed {
			kind = refSocketRoute
		}
		return store.Credential{}, kind, detail, false
	}
	ids := strings.Join(credentialIDs(candidates), ", ")
	if slices.ContainsFunc(candidates, func(c store.Credential) bool { return c.Gate != "" }) {
		return store.Credential{}, refSocketGated, ids, false
	}
	if len(candidates) != 1 {
		return store.Credential{}, refSeveralCredentials, ids, false
	}
	c := candidates[0]
	if allowlist.MatchWithAsk(matchRequest(req, host, false), c.Allow, c.Ask, c.Deny).AskRule {
		return store.Credential{}, refSocketAsk, c.ID, false
	}
	return c, 0, "", true
}

// socketInjection reports whether a socket may carry a secret injected by
// inj: one whose wire form is the secret in a header, or fields with no query
// placement. sigv4 signs a request, and google_oauth and azure_oauth attach a
// token the proxy process exchanges for.
func socketInjection(inj store.Injection) bool {
	switch inj.Scheme {
	case store.SchemeFields:
		return !inj.UsesQuery()
	case store.SchemeBearer, store.SchemeToken, store.SchemeKey, store.SchemeBasic, store.SchemeHeader:
		return true
	}
	return false
}

// handshakeFault returns what makes req not a WebSocket handshake the proxy
// process carries (§4 step 1), or "" and the subprotocols it offers.
func handshakeFault(req *http.Request) ([]string, string) {
	if req.Method != http.MethodGet {
		return nil, "the method is not GET"
	}
	if !req.ProtoAtLeast(1, 1) {
		return nil, "the request is not HTTP/1.1"
	}
	if up := req.Header.Values("Upgrade"); len(up) != 1 || !strings.EqualFold(strings.TrimSpace(up[0]), "websocket") {
		return nil, "Upgrade is not one websocket"
	}
	conn := connectionTokens(req.Header.Values("Connection"))
	if !slices.Contains(conn, "upgrade") {
		return nil, "Connection does not hold upgrade"
	}
	if req.Close || slices.Contains(conn, "close") {
		return nil, "Connection holds close"
	}
	if v := req.Header.Values("Sec-WebSocket-Version"); len(v) != 1 || v[0] != "13" {
		return nil, "Sec-WebSocket-Version is not 13"
	}
	if k := req.Header.Values("Sec-WebSocket-Key"); len(k) != 1 || !wsframe.ValidKey(k[0]) {
		return nil, "Sec-WebSocket-Key is not 16 bytes in base64"
	}
	if len(req.TransferEncoding) > 0 || req.ContentLength != 0 {
		return nil, "the request has a body"
	}
	if _, query, _ := strings.Cut(req.RequestURI, "?"); query != "" {
		if _, err := url.QueryUnescape(query); err != nil {
			return nil, "the query string does not percent-decode"
		}
	}
	var offered []string
	for _, v := range req.Header.Values("Sec-WebSocket-Protocol") {
		for p := range strings.SplitSeq(v, ",") {
			p = strings.TrimSpace(p)
			if !sigv4.FieldName(strings.ToLower(p)) {
				return nil, "Sec-WebSocket-Protocol is not a list of tokens"
			}
			offered = append(offered, p)
		}
	}
	return offered, ""
}

// connectionTokens returns the comma-separated tokens of Connection values,
// trimmed and in lowercase.
func connectionTokens(vals []string) []string {
	var out []string
	for _, v := range vals {
		for t := range strings.SplitSeq(v, ",") {
			out = append(out, strings.ToLower(strings.TrimSpace(t)))
		}
	}
	return out
}

// keyOutsideHeaders reports whether req carries the placeholder of a
// credential tok may use in its query string, as sent or percent-decoded, or
// in Sec-WebSocket-Protocol, where the proxy process injects nothing (§4 step
// 4). A placeholder counts where no letter or digit borders it, as a value
// or after a prefix such as openai-insecure-api-key., so the word scroll in a
// query is no placeholder scro.
func (p *Proxy) keyOutsideHeaders(tok store.Token, req *http.Request) bool {
	_, query, _ := strings.Cut(req.RequestURI, "?")
	decoded, _ := url.QueryUnescape(query)
	places := append([]string{query, decoded}, req.Header.Values("Sec-WebSocket-Protocol")...)
	for _, c := range p.cfg.Credentials.Credentials() {
		if !tok.MayUse(c.ID) {
			continue
		}
		placeholder := presets.PlaceholderOf(c)
		if slices.ContainsFunc(places, func(v string) bool { return holdsWord(v, placeholder) }) {
			return true
		}
	}
	return false
}

// holdsWord reports whether word occurs in s with no letter or digit right
// before or after it.
func holdsWord(s, word string) bool {
	alnum := func(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' }
	for i := 0; word != ""; {
		j := strings.Index(s[i:], word)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(word)
		if (start == 0 || !alnum(s[start-1])) && (end == len(s) || !alnum(s[end])) {
			return true
		}
		i = start + 1
	}
	return false
}

// answerFault returns what makes resp, a 101, not an answer the proxy process
// carries for the client's key and offered subprotocols (§4 "The answer"),
// or "" and the subprotocol it chose.
func answerFault(resp *http.Response, key string, offered []string) (string, string) {
	if up := resp.Header.Values("Upgrade"); len(up) != 1 || !strings.EqualFold(strings.TrimSpace(up[0]), "websocket") {
		return "", "Upgrade is not one websocket"
	}
	if !slices.Contains(connectionTokens(resp.Header.Values("Connection")), "upgrade") {
		return "", "Connection does not hold upgrade"
	}
	if a := resp.Header.Values("Sec-WebSocket-Accept"); len(a) != 1 || strings.TrimSpace(a[0]) != wsframe.AcceptKey(key) {
		return "", "Sec-WebSocket-Accept does not answer the key"
	}
	if len(resp.Header.Values("Sec-WebSocket-Extensions")) > 0 {
		return "", "it takes an extension"
	}
	switch p := resp.Header.Values("Sec-WebSocket-Protocol"); {
	case len(p) == 0:
		return "", ""
	case len(p) == 1 && slices.Contains(offered, strings.TrimSpace(p[0])):
		return strings.TrimSpace(p[0]), ""
	}
	return "", "Sec-WebSocket-Protocol is not one the client offered"
}

// countingWriter counts the bytes written through it, calls activity after
// each write of some, and keeps its first write error, so a copy that ends
// can tell a failed write from a failed read.
type countingWriter struct {
	w        io.Writer
	activity func()
	n        atomic.Int64
	err      error
}

func (c *countingWriter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.n.Add(int64(n))
	if n > 0 {
		c.activity()
	}
	if err != nil && c.err == nil {
		c.err = err
	}
	return n, err
}

type pumped struct {
	code uint16
	err  error
}

// carry carries the frames of an open socket: the client's bytes as they
// come, the provider's frames through the Pump and the scrub of forms (§5).
// It ends when either side ends, or when a cause ends the socket's
// authority (§6), and closes both connections; serveTerminated closes the
// client's.
func (p *Proxy) carry(sock *carriedSocket, s *session, req *http.Request, tok store.Token, cred store.Credential, up io.ReadWriteCloser, forms [][]byte, red *redact.Redactor, releaseRed func(), l requestLog) {
	conn, br := s.watch.conn, s.watch.br
	start := p.cfg.Now()
	// lastByte is when a byte last went either way, by cfg.Now.
	var lastByte atomic.Int64
	lastByte.Store(start.UnixNano())
	activity := func() { lastByte.Store(p.cfg.Now().UnixNano()) }
	toUp := &countingWriter{w: up, activity: activity}
	toClient := wsframe.NewWriter(conn)
	pump, sr := socketPumpWithReader(red, activity)
	// Arm the check ticker and expiry timer before starting the forwarding
	// goroutines so any message exchanged over the socket observes an armed timer.
	tick := time.NewTicker(p.socketTick)
	defer tick.Stop()
	expiry, stopExpiry := p.socketTimer(sessionExpiryDeadline(tok.ExpiresAt, s.sessionExpiresAt))
	defer func() { stopExpiry() }()
	copied := make(chan error, 1)
	go func() {
		_, err := io.Copy(toUp, br)
		copied <- err
	}()
	pumpDone, drained := make(chan pumped, 1), make(chan struct{})
	go func() {
		defer close(drained)
		code, err := pump.Run(up, toClient)
		pumpDone <- pumped{code, err}
		if err == nil {
			// The client's answer to the provider's close frame still goes
			// upstream; the provider ends its connection once it reads it.
			io.Copy(io.Discard, up)
		}
	}()
	copyDone, pumpFinished := false, false
	var pumpResult pumped
	var end socketEnd
	for end.by == "" {
		select {
		case <-copied:
			copyDone = true
			end = socketEnd{by: "client", cause: causeClient}
			if toUp.err != nil {
				end = socketEnd{by: "upstream", cause: causeUpstream}
			}
		case pumpResult = <-pumpDone:
			pumpFinished = true
			end = pumpEnd(pumpResult)
		case <-sock.ending:
			end = p.lockEnd()
		case <-p.stopping:
			end = proxyEnd(causeStopping)
		case <-expiry:
			var renewed store.Token
			if end, renewed = p.recheck(s, req, cred); end.by == "" {
				stopExpiry()
				expiry, stopExpiry = p.socketTimer(later(sessionExpiryDeadline(renewed.ExpiresAt, s.sessionExpiresAt), p.cfg.Now().Add(time.Second)))
			}
		case <-tick.C:
			if end, _ = p.recheck(s, req, cred); end.by == "" && p.cfg.Now().Sub(time.Unix(0, lastByte.Load())) >= socketIdle {
				end = proxyEnd(causeIdle)
			}
		}
	}
	// The deadline also ends a write of the Pump that a slow client holds.
	conn.SetWriteDeadline(time.Now().Add(p.socketCloseWrite))
	switch {
	case end.by == "proxy":
		// The Pump ends before the close frame, so no frame follows it.
		// Closing the provider's connection may wait for it, so the close
		// frame gets a deadline of its own.
		up.Close()
		if !pumpFinished {
			pumpResult = <-pumpDone
			pumpFinished = true
		}
		if pumpResult.err == nil {
			// The Pump carried the provider's close frame first, so that
			// frame ends the socket and the client gets no second one.
			end = pumpEnd(pumpResult)
			break
		}
		c := socketCloses[end.cause]
		if ec, ok := ephemeralCloses[end.cause]; ok && s.ephemeral {
			c = ec
		}
		end.code = c.code
		conn.SetWriteDeadline(time.Now().Add(p.socketCloseWrite))
		toClient.WriteClose(c.code, c.text(end))
	case end.frame:
		grace := time.NewTimer(p.socketCloseWrite)
		select {
		case <-drained:
		case <-copied:
			copyDone = true
		case <-grace.C:
		}
		grace.Stop()
	}
	p.sockets.move(sock, socketEnding, end.cause)
	up.Close()
	conn.SetReadDeadline(time.Unix(1, 0))
	if !copyDone {
		<-copied
	}
	if !pumpFinished {
		<-pumpDone
	}
	<-drained
	sr.Release()
	if releaseRed != nil {
		releaseRed()
	} else {
		red.Clear()
	}
	clearAll(forms)
	if p.socketClosed != nil {
		p.socketClosed(forms)
	}
	p.log.Info("request", "method", l.method, "host", l.host, "path", l.path, "credential", l.credential, "agent", l.agent,
		"decision", "socket_close", "duration", p.cfg.Now().Sub(start).Round(time.Millisecond).String(),
		"bytes_to_upstream", toUp.n.Load(), "bytes_to_client", toClient.BytesWritten(),
		"closed_by", end.by, "reason", end.cause.String(), "code", end.code)
}

// socketPump is the Pump of a carried socket, which scrubs matches from the
// provider's frames: one redact.Reader serves every data message, reset at
// each, as ScrubControl keeps control frames out of it. So the socket's
// memory stays the same however many messages it carries, and a chunk in
// which no pattern occurs is never copied.
func socketPump(red *redact.Redactor, activity func()) *wsframe.Pump {
	pump, _ := socketPumpWithReader(red, activity)
	return pump
}

func socketPumpWithReader(red *redact.Redactor, activity func()) (*wsframe.Pump, *redact.Reader) {
	sr := acquireScrubReader(nil, red)
	return &wsframe.Pump{
		Scrub: func(r io.Reader) io.Reader {
			sr.Reset(r)
			return sr
		},
		ScrubControl: func(b []byte) []byte { return red.RedactBytes(b) },
		Activity:     activity,
	}, sr
}

// later is the later of a and b.
func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// sessionExpiryDeadline returns the earlier of tokExp and sessionExp (when set).
func sessionExpiryDeadline(tokExp, sessionExp time.Time) time.Time {
	if !sessionExp.IsZero() && sessionExp.Before(tokExp) {
		return sessionExp
	}
	return tokExp
}

// clockTimer returns a channel that gets a value once cfg.Now reaches at, and
// a function that stops it: the socketTimer of a running proxy process.
func (p *Proxy) clockTimer(at time.Time) (<-chan time.Time, func()) {
	t := time.NewTimer(at.Sub(p.cfg.Now()))
	return t.C, func() { t.Stop() }
}

// pumpEnd is the end the Pump's result r makes: the provider's close frame
// carried or its connection ended, a frame the Pump refuses, or a client
// that stopped reading.
func pumpEnd(r pumped) socketEnd {
	var protocolErr *wsframe.ProtocolError
	var writeErr *wsframe.WriteError
	switch {
	case r.err == nil:
		return socketEnd{by: "upstream", cause: causeUpstream, code: r.code, frame: true}
	case errors.As(r.err, &protocolErr):
		return proxyEnd(causeProtocol)
	case errors.As(r.err, &writeErr):
		return socketEnd{by: "client", cause: causeClient}
	}
	return socketEnd{by: "upstream", cause: causeUpstream}
}

// lockEnd is the end of a socket whose vault locked, by the lock's kind.
func (p *Proxy) lockEnd() socketEnd {
	switch p.lockedRefusal() {
	case refVaultRestarted:
		return proxyEnd(causeVaultRestarted)
	case refVaultWindowEnded:
		return proxyEnd(causeVaultWindowEnded)
	case refVaultPersonLocked:
		return proxyEnd(causeVaultPersonLocked)
	}
	return proxyEnd(causeVaultLocked)
}

// endRefusal is the refusal of a handshake whose socket's authority ended,
// by end, during its round trip: the one the same check gives a request.
func (p *Proxy) endRefusal(req *http.Request, end socketEnd) (refusal, string) {
	var kind refusal
	switch end.cause {
	case causeTokenExpired:
		return refTokenExpired, expiredMessage(end.at)
	case causeVaultRestarted:
		kind = refVaultRestarted
	case causeVaultWindowEnded:
		kind = refVaultWindowEnded
	case causeVaultPersonLocked:
		kind = refVaultPersonLocked
	case causeBlocked:
		return refBlocked, untilMessage(refBlocked, end.at)
	case causeTokenInvalid:
		kind = refTokenInvalid
	case causeNotAllowed:
		kind = refSocketRoute
	case causeDenyRule:
		kind = refDenyRule
	case causeChanged:
		kind = refSocketChanged
	default:
		kind = p.lockedRefusal()
	}
	return kind, kind.message(req)
}

// recheck runs the handshake's checks again for an open socket on req with
// cred (§6): the token, the blocks, then the match for its route. It returns the end of
// a socket whose authority is gone, or a zero end and the token as it
// stands. Another credential, another secret or a changed record, rules
// included, ends the socket.
func (p *Proxy) recheck(s *session, req *http.Request, cred store.Credential) (socketEnd, store.Token) {
	tok, err := p.verifiedToken(s)
	if errors.Is(err, ErrVaultLocked) {
		return p.lockEnd(), tok
	}
	if expired, ok := errors.AsType[tokenExpiredError](err); ok {
		return socketEnd{by: "proxy", cause: causeTokenExpired, at: expired.at}, tok
	}
	if err != nil {
		return proxyEnd(causeTokenInvalid), tok
	}
	if p.cfg.Blocks != nil {
		if until, ok := p.sessionBlockedUntil(tok.CanonicalAgentID(), s); ok {
			return socketEnd{by: "proxy", cause: causeBlocked, at: until}, tok
		}
	}
	c, kind, _, ok := p.socketMatch(tok, req, s.host)
	switch {
	case !ok && kind == refSocketRoute:
		return proxyEnd(causeNotAllowed), tok
	case !ok && kind == refDenyRule:
		return proxyEnd(causeDenyRule), tok
	case !ok, c.ID != cred.ID, c.Stamp() != cred.Stamp(), !bytes.Equal(c.MAC, cred.MAC), !c.UpdatedAt.Equal(cred.UpdatedAt):
		return proxyEnd(causeChanged), tok
	}
	return socketEnd{}, tok
}
